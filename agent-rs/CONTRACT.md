# Helm agent contract (API version 3)

This is the behaviour of the Helm agent (the Rust `helm-agent`). Order of authority when two sources disagree:

1. the black-box contract suite `contract/` (`sh contract/run.sh`), run against the binary;
2. `openapi.json` (generated from the Rust code by `helm-agent openapi`; types and per-route error lists);
3. this file.

The Rust agent started as a port of the Python agent (`agent/helm_agent.py`, now retired). Where this file still
says "Python", it names the behaviour the port started from; the changes made since are listed in
`agent-rs/STATUS.md` ("Improvements over the Python agent", "Breaking changes for the Android app"). In
particular: invalid JSON bodies answer `400 Invalid JSON body: <parser message>`, an invalid `Content-Length` is a
bare 400 from the HTTP parser, `revoked` is only answered after a valid signature, log streams are capped at 4 per
phone and 16 in all, and connections at 512 in all and 32 per address.

Sections 6 (routes), 7.6 (events), 13 (commands) and OWNERSHIP.md tables are extracted mechanically from
`helm_agent.py` and `openapi.json`; the rest was written by reading the Python.

---------------------------------------------------------------------------------------------------------------------

## 1. Transport

* Listens on `HELM_BIND` (default `127.0.0.1`) port `9311` (`HELM_PORT`, Rust only). HTTP/1.1 only, one request
  per connection is fine (Python's `BaseHTTPRequestHandler` kept connections alive until a reply >= 400).
* Header read timeout 30 s (Python `Handler.timeout`). Graceful stop on SIGTERM/SIGINT: stop accepting, wait up to
  10 s for open requests (SSE streams end), jobs stop at their next sleep (5 s cap).
* The front pipeline, in this exact order (core `app::front`, tested in `crates/core/tests/http.rs`):

| # | Step | Failure |
|---|------|---------|
| 1 | Slot: 64 requests in flight (a slot is held until the response body, SSE included, is finished) | `503`, empty body, `Content-Length: 0`, `Connection: close` |
| 2 | Method: only `GET`, `POST`, `PUT` (`HEAD`, `DELETE`, `OPTIONS`... are refused) | `501 {"error": "Unsupported method ('DELETE')"}` (Python sent an HTML 501 page, see 15) |
| 3 | Body (Python `read_body`) | `400` `Chunked bodies are not accepted` (any `Transfer-Encoding`), an invalid `Content-Length` (empty, not digits) is refused by the HTTP parser with a bare 400, `Body too large` (> 262144), `The request body came too slowly` (15 s total), `The request body was cut short` |
| 4 | `client_ip` (section 2) | - |
| 5 | Budget `ip:<client ip>` 600/min | `429 Too many requests, slow down` |
| 6 | Public routes: `GET /health`, `POST /notify`, anything under `/pair/` (own rate limits) | per route |
| 7 | Signature (section 3), then budget `dev:<device id>` 300/min | `401 <message>` / `429 Too many requests, slow down` |
| 8 | The route | per route |
| 9 | Fallback (no route matched the path or the method), after step 7 | non-GET: the body must be JSON (`400` with Python's `json` error text) and, for POST, an object (`400 Send a JSON object`); then `403 Only the owner phone can do this` when the path starts with `/devices`, `/audit`, `/shield`, `/geo`, `/security`, `/logins` or `/db/`, else `404 Not found` |

* Every reply: `Content-Type: application/json` (SSE: `text/event-stream`), `Cache-Control: no-store`,
  `Content-Length`, and `Connection: close` when the status is >= 400.
* JSON bytes are Python's `json.dumps` defaults: separators `", "` and `": "`, non-ASCII escaped as `\uXXXX`
  (surrogate pairs above U+FFFF), insertion order of keys. Use `helm_core::pyjson` (handlers return `Reply<T>`;
  `Reply::status(body, 202)` for other codes). Floats: Python `repr` (`1.0`, `0.1`); see 15 for exponents.
* French: when `Accept-Language` lower-cased starts with `fr`, the `error` of a JSON object reply is replaced by
  `i18n::to_french(error)` (exact table `FR_ERRORS`, then the Python prefix rules), except the exact word
  `revoked` (the app matches it to unpair) and raw passthrough replies (Dokploy/Coolify, `RawReply`). This applies
  to 200 replies that carry an `error` key too.
* A panic or an unexpected error: `500 The agent hit an internal error, it was logged` (detail logged only).

## 2. Client address, proxies and `X-Forwarded-For`

`client_ip` (Python `Handler.client_ip`): the TCP peer, unless the peer is loopback or one of the local reverse
proxy's addresses (`state.net.proxy_ips`, learnt by shield `agent_firewall_pass` from Traefik's container
networks). Only then:

* `X-Real-Ip` (must parse as an IP, else the peer is used);
* `Cf-Connecting-Ip` replaces it only when the `X-Real-Ip` address is inside Cloudflare's ranges
  (`cf_networks`: `PERIMETER/cloudflare.txt`, else the built-in list; cached 600 s).

`X-Forwarded-For` is NEVER used to find the client. It matters in one place: `POST /notify` refuses (403
`Forbidden`) a request whose TCP peer is a global address OR that carries any `X-Forwarded-For` header (so the
Dokploy hook only works from the host itself, not through Traefik). IPv4-mapped IPv6 peers are unmapped first.

## 3. Signed requests

Every route except `GET /health`, `POST /notify` and `/pair/*`.

| Header | Value |
|---|---|
| `X-Helm-Device` | device id (non-empty) |
| `X-Helm-Time` | unix seconds, ASCII digits only |
| `X-Helm-Nonce` | exactly 32 lowercase hex characters |
| `X-Helm-Signature` | standard base64 (padding required) of a DER-encoded ECDSA P-256 / SHA-256 signature |

Signed message (UTF-8): `METHOD + "\n" + raw request target (path and ?query exactly as sent) + "\n" + X-Helm-Time
+ "\n" + nonce + "\n" + lowercase hex SHA-256 of the raw body`.

Checks, in this order, each `401` with this exact message:

1. any header missing or malformed: `missing signature`;
2. `|now - time| > 60`: `clock skew, check the phone's time`;
3. no such device: `unknown device`; device revoked: `revoked`;
4. signature does not verify against the device's SubjectPublicKeyInfo (base64 DER P-256 in `devices.pubkey`):
   `bad signature` (raw 64-byte `r||s` is refused; high-S is accepted, like OpenSSL);
5. nonce already used in the last 120 s: `replayed request` (nonces are remembered 120 s; housekeeping purges).

On success, in one transaction: `UPDATE devices SET last_seen_at=<now>, last_ip=<client ip>`; `INSERT OR IGNORE
INTO device_ips(device_id, ip, seen_at)`, else `UPDATE device_ips SET seen_at=<now>`; `DELETE FROM device_ips
WHERE seen_at < now - 30 days`. When the address is public and was new for this device, the `firewall_refresh`
hook (shield) runs in the background so the firewall allow lists learn the phone's new address.

On failure: audit row (`-`, `auth_failed`, `<message>`, `<client ip>`) only when the `authfail:<ip>` budget
(20/min) allows; the 401 is sent either way. A verified request is cached in the request extensions so the nonce is
consumed once even when several extractors ask for the device.

Roles: `owner` (the first phone, claimed with the pairing code) and `member` (approved by the owner). An owner can give a member owner rights and take them back, except from the first owner. Owner-only
routes answer `403 Only the owner phone can do this` to members, after the signature check and before anything
else (GET: `OwnerDevice` extractor; POST/PUT: `device.require_owner()?` first line, after body parsing as below).

Body parsing order for signed writes (Python parsed the JSON before the owner check):

* routes of Python's `authed` POST block (`/shield/*`, `/geo/*`, `/db/*/query`, `/devices/*`) and `/notify`:
  `JsonObject` (invalid JSON: 400 Python json message; not an object: `400 Send a JSON object`);
* routes of Python's `extra_routes` (`/vulns/*`, `/updates/*`, `/reboot/*`, `/disk/clean`, `/notes`,
  `/logwatch/settings`): `LenientJson` (invalid JSON: 400; valid JSON that is not an object counts as `{}`).

## 4. Rate limits

Token buckets with Python `rate_ok` semantics (start full, refill continuously, max 10000 keys, eviction of
buckets idle > 120 s, then the oldest half):

| Key | Budget | Where | Reply when empty |
|---|---|---|---|
| `ip:<client ip>` | 600/min | every request, after the body is read | `429 Too many requests, slow down` |
| `dev:<device id>` | 300/min | every signed request, after verification | `429 Too many requests, slow down` |
| `authfail:<ip>` | 20/min | audit of failed signatures only | (401 still sent, not audited) |
| `pairstatus:<ip>` | 40/min | `GET /pair/status` | `429 Too many pairing attempts, wait a minute` |
| `pair:<ip>` | 6/min | other `/pair/*` | `429 Too many pairing attempts, wait a minute` |
| `pair:all` | 3/min | POST `/pair/*`, all addresses together | `429 Too many pairing attempts, wait a minute` |

Wrong pairing codes: `claim_failed` per address (15 min lock: `429 Too many wrong codes from this address, wait
15 minutes`) and a global count that rotates the code (see access).

## 5. Errors

Python exception to HTTP mapping (`helm_core::error::ApiError`): `ValueError` 400, `Unauthorized` 401, `Denied`
403, explicit `reply(404|409|429|503, ...)`, anything else 500 with the generic message. Body is always
`{"error": "<message>"}`. Messages are part of the contract (the app shows them and the French table keys on
them): copy them from the Python, character for character, including the typographic apostrophe `’` in French.

Global messages: `missing signature`, `clock skew, check the phone's time`, `unknown device`, `revoked`,
`bad signature`, `replayed request`, `Too many requests, slow down`, `Only the owner phone can do this`,
`Not found`, `Send a JSON object`, `Chunked bodies are not accepted`, `Bad Content-Length`, `Body too large`,
`The request body came too slowly`, `The request body was cut short`, `The agent hit an internal error, it was
logged`, `Unsupported method ('X')`, `Too many live connections` (SSE, 503).

Per-route messages are listed in section 6 (from the handlers' documentation) and in `openapi.json`.

## 6. Routes

`Auth`: `public` (no signature), `signed` (any paired phone), `owner` (403 `Only the owner phone can do this` for members). The `Crate` column is the OpenAPI tag. Prefix routes: Python took the raw (not percent-decoded) path after a prefix, so `/devices/`, `/shield/ip/`, `/logs/container/` (last segment), `/db/` (first segment), `/dokploy/` and `/coolify/` (everything after the prefix) are mounted twice, the bare prefix and `{*rest}`, and handlers read the remainder with the `Rest` extractor (raw, `""` on the bare prefix). The OpenAPI document names the parameter (`{action}`, `{ip}`, `{name}`, `{container}`, `{procedure}`, `{path}`).

| Method | Path | Crate | Auth | Handler (operationId) | 2xx body | Request |
|---|---|---|---|---|---|---|
| GET | `/audit` | access | signed, owner | `audit` | 200 [AuditRow] | ?limit |
| GET | `/capabilities` | access | signed | `capabilities` | 200 Capabilities |  |
| GET | `/certs` | watch | signed | `certs` | 200 [Cert] |  |
| GET | `/containers` | apps | signed | `containers` | 200 [Container] |  |
| GET | `/containers/history` | apps | signed | `container_history` | 200 [ContainerPoint] | ?name&hours |
| GET | `/coolify/{path}` | proxy | signed | `coolify` | 200 object |  |
| POST | `/coolify/{path}` | proxy | signed | `coolify_post` | 200 object |  |
| GET | `/db/{container}` | ops | signed, owner | `db_info` | 200 DbInfo |  |
| POST | `/db/{container}/query` | ops | signed, owner | `db_query` | 200 SqlResult | SqlBody |
| GET | `/devices` | access | signed, owner | `devices` | 200 Devices |  |
| POST | `/devices/{action}` | access | signed, owner | `device_action` | 200 OkReply | DeviceActionBody |
| POST | `/disk/clean` | ops | signed, owner | `disk_clean` | 200 Cleaned | CleanBody |
| GET | `/disk/preview` | ops | signed | `disk_preview` | 200 DiskPreview |  |
| GET | `/dns` | watch | signed | `dns` | 200 [DnsRow] |  |
| GET | `/dokploy/{procedure}` | proxy | signed | `dokploy_get` | 200 object |  |
| POST | `/dokploy/{procedure}` | proxy | signed | `dokploy` | 200 object |  |
| GET | `/env/diff` | proxy | signed, owner | `env_diff` | 200 [EnvDiffRow] | ?kind&id&a&b&reveal |
| GET | `/env/history` | proxy | signed, owner | `env_history` | 200 [EnvChange] | ?kind&id |
| GET | `/events` | ops | signed | `events` | 200 string (text/event-stream) |  |
| GET | `/events/history` | ops | signed | `events_history` | 200 [EventDoc] |  |
| GET | `/geo` | shield | signed | `geo` | 200 Geo |  |
| POST | `/geo/block` | shield | signed, owner | `geo_block` | 200 GeoBlocked | GeoBlockBody |
| POST | `/geo/lowtrust` | shield | signed, owner | `lowtrust` | 200 PerimeterState | EnabledBody |
| GET | `/health` | access | public | `health` | 200 Health |  |
| GET | `/host` | ops | signed | `host` | 200 Host |  |
| GET | `/incidents` | watch | signed | `incidents` | 200 [Incident] | ?days |
| GET | `/logins` | access | signed, owner | `logins` | 200 [Login] |  |
| GET | `/logs/container/{name}` | apps | signed | `container_logs` | 200 string (text/event-stream) | ?tail |
| GET | `/logs/deployment` | apps | signed | `deployment_logs` | 200 string (text/event-stream) | ?path |
| GET | `/logwatch` | apps | signed | `logwatch` | 200 Logwatch |  |
| PUT | `/logwatch/settings` | apps | signed, owner | `logwatch_settings` | 200 LogwatchSettings | LogwatchSettingsBody |
| GET | `/mail` | watch | signed | `mail` | 200 MailHealth |  |
| GET | `/mail/activity` | watch | signed | `mail_activity` | 200 MailActivity |  |
| GET | `/notes` | apps | signed | `notes` | 200 [Note] |  |
| POST | `/notes` | apps | signed, owner | `notes_set` | 200 OkReply | NoteBody |
| POST | `/notify` | access | public | `notify` | 200 OkReply | NotifyBody |
| POST | `/pair/claim` | access | public | `pair_claim` | 200 Claimed | ClaimBody |
| POST | `/pair/request` | access | public | `pair_request` | 200 PairRequested | PairRequestBody |
| GET | `/pair/status` | access | public | `pair_status` | 200 PairStatus | ?requestId |
| GET | `/probes` | web | signed | `probes` | 200 Probes | ?days |
| POST | `/reboot/cancel` | maint | signed, owner | `reboot_cancel` | 200 Scheduled | CancelBody |
| POST | `/reboot/schedule` | maint | signed, owner | `reboot_schedule` | 200 Scheduled | ScheduleBody |
| GET | `/schedules` | proxy | signed | `schedules` | 200 [Schedule] |  |
| GET | `/secrets/findings` | apps | signed, owner | `secret_findings` | 200 [SecretFinding] |  |
| GET | `/security` | web | signed | `security` | 200 Security |  |
| GET | `/security/live` | web | signed | `live` | 200 [Attacker] |  |
| GET | `/security/log` | web | signed, owner | `security_log` | 200 [SecurityEvent] |  |
| GET | `/shield` | shield | signed | `shield` | 200 Shield |  |
| POST | `/shield/allow` | shield | signed, owner | `allow` | 200 BanState | IpBody |
| POST | `/shield/ban` | shield | signed, owner | `ban` | 200 BanState | BanBody |
| GET | `/shield/ip/{ip}` | shield | signed | `ip_detail` | 200 IpDetail |  |
| POST | `/shield/originlock` | shield | signed, owner | `originlock` | 200 PerimeterState | EnabledBody |
| GET | `/shield/panic` | shield | signed | `panic_get` | 200 PanicState |  |
| POST | `/shield/panic` | shield | signed, owner | `panic_post` | 200 PanicState | PanicBody |
| POST | `/shield/unban` | shield | signed, owner | `unban` | 200 BanState | IpBody |
| GET | `/stats` | ops | signed | `stats` | 200 Stats |  |
| GET | `/updates` | maint | signed | `updates` | 200 Updates |  |
| POST | `/updates/install` | maint | signed, owner | `updates_install` | 202 Started |  |
| PUT | `/updates/settings` | maint | signed, owner | `updates_settings` | 200 AutoRebootBody | AutoRebootBody |
| GET | `/uptime` | watch | signed | `uptime` | 200 Uptime | ?days |
| GET | `/vulns` | maint | signed | `vulns` | 200 Vulns |  |
| PUT | `/vulns/autofix` | maint | signed, owner | `vulns_autofix` | 200 Autofix | AutofixBody |
| POST | `/vulns/fix-host` | maint | signed, owner | `vulns_fix_host` | 202 HostFix |  |
| POST | `/vulns/redeploy` | maint | signed, owner | `vulns_redeploy` | 202 Redeployed | RedeployBody |
| POST | `/vulns/run` | maint | signed, owner | `vulns_run` | 202 Started |  |
| GET | `/watchdog` | ops | signed | `watchdog` | 200 [WatchedFile] |  |
| GET | `/watchdog/diff` | ops | signed, owner | `watchdog_diff` | 200 [DiffLine] |  |
| GET | `/web` | web | signed | `web` | 200 [Site] |  |
| GET | `/web/host` | web | signed | `web_host` | 200 Site | ?name |

* **GET `/audit`** (access; statuses 200, 400, 401, 403): `GET /audit?limit=` (owner): newest first, limit 1..500 (default 100). Python: `authed` `/audit` branch.
* **GET `/capabilities`** (access; statuses 200, 401, 429): `GET /capabilities` (any phone, cached 60 s under `capabilities`). Python: `capabilities()`.
* **GET `/certs`** (watch; statuses 200, 401): `GET /certs` (cached 3600 s under `certs`). Python: `certs()` (Traefik `acme.json`).
* **GET `/containers`** (apps; statuses 200, 401, 429): `GET /containers` (any phone, cached 10 s under `containers`). Python: `containers()`.
* **GET `/containers/history`** (apps; statuses 200, 400, 401): `GET /containers/history?name=&hours=24`. Python: `container_history`. 400 `Bad container name`.
* **GET `/coolify/{path}`** (proxy; statuses 200, 401, 403, 503): `GET\|POST /coolify/{path}`: Coolify API passthrough. Python: `authed` `/coolify/` branch. Actions (GET or POST matching `COOLIFY_ACTION`: `deploy`, `(applications\|services\|databases)/<id>/(start\|stop\|restart)`, `deployments/<id>/cancel`) are audited `coolify.<path>` with the query (200 chars) and drop every `coolify:*` cache key; reads (GET matching `COOLIFY_READ`) are cached 8 s under `coolify:<path>:<query>` and redacted like Dokploy; anything else: 403 `This Coolify action is not allowed from the app`. The body is passed untouched.
* **POST `/coolify/{path}`** (proxy; statuses 200, 401, 403, 503): `GET\|POST /coolify/{path}`: Coolify API passthrough. Python: `authed` `/coolify/` branch. Actions (GET or POST matching `COOLIFY_ACTION`: `deploy`, `(applications\|services\|databases)/<id>/(start\|stop\|restart)`, `deployments/<id>/cancel`) are audited `coolify.<path>` with the query (200 chars) and drop every `coolify:*` cache key; reads (GET matching `COOLIFY_READ`) are cached 8 s under `coolify:<path>:<query>` and redacted like Dokploy; anything else: 403 `This Coolify action is not allowed from the app`. The body is passed untouched.
* **GET `/db/{container}`** (ops; statuses 200, 400, 401, 403): `GET /db/{container}[/...]?database=` (owner; the container is the first segment). 400 `Bad container name`, `That container is not a Postgres database`, `The platform's own database holds its secrets and is not available from the app`, `Unknown database`.
* **POST `/db/{container}/query`** (ops; statuses 200, 400, 401, 403, 404): `POST /db/{container}/query` (owner; any POST under `/db/` not ending in `/query` is 403 then 404 by the fallback). 400 `Write one query, under 4000 characters`, `Only one read-only query: SELECT, WITH, SHOW, EXPLAIN, TABLE or VALUES`, `This function reads server files, ends sessions or changes settings: it is not available from the app`, plus the `GET /db` errors. Audits `sql_query` with the SQL (200 chars).
* **GET `/devices`** (access; statuses 200, 401, 403): `GET /devices` (owner). Python: `devices()`.
* **POST `/devices/{action}`** (access; statuses 200, 400, 401, 403, 404): `POST /devices/{action}` (owner), action = last path segment: `approve`, `deny` (body `requestId`) or `revoke` (body `deviceId`). Python: `Handler.manage_devices`. 404 `That request expired or was already handled`; 400 `You cannot revoke this phone from itself`; 404 `Not found` for another action. Audits `device_approved`, `device_denied`, `device_revoked`; revoke publishes `system/device_revoked` to owners. Since co-owners: `rename` (body `deviceId`, `name`, cut to 60; 400 `Give the phone a name`), `promote` and `demote` (body `deviceId`); 404 `That phone is not paired`; 400 `You cannot change your own rights`, and `The first owner cannot be removed or demoted` for `demote` and `revoke` of the oldest owner. `GET /devices` rows carry `primary`; `GET /capabilities` carries the caller's `role`, never cached.
* **POST `/disk/clean`** (ops; statuses 200, 400, 401, 403): `POST /disk/clean` (owner). 400 `Choose what to clean`, `Busy, try again`. Publishes `cleanup_done`, drops the `dockerdf` and `disk_preview` caches, audits `disk_clean` with the comma-joined items.
* **GET `/disk/preview`** (ops; statuses 200, 401): `GET /disk/preview` (cached 60 s under `disk_preview`). Python: `disk_preview()`.
* **GET `/dns`** (watch; statuses 200, 401): `GET /dns` (cached 300 s under `dns`). Python: `dns_check()`.
* **GET `/dokploy/{procedure}`** (proxy; statuses 200, 401, 403, 503): Same handler, documented for GET.
* **POST `/dokploy/{procedure}`** (proxy; statuses 200, 400, 401, 403, 503, 504): `GET\|POST /dokploy/{procedure}`: Dokploy tRPC passthrough. Python: `authed` `/dokploy/` branch.
* **GET `/env/diff`** (proxy; statuses 200, 400, 401, 403): `GET /env/diff?kind=&id=&a=&b=&reveal=` (owner). Python: `env_diff`.
* **GET `/env/history`** (proxy; statuses 200, 400, 401, 403): `GET /env/history?kind=&id=` (owner). Python: `env_history`.
* **GET `/events`** (ops; statuses 200, 401, 503): `GET /events`: Server-Sent Events. 503 `Too many live connections` past 20 subscribers. Each event is `event: <type>\ndata: <json without "type">\n\n`; `: keepalive\n\n` after 25 s idle; the stream ends when the phone is revoked or the agent stops. Owner-only events reach owner phones only.
* **GET `/events/history`** (ops; statuses 200, 400, 401): `GET /events/history?limit=100`: the last `limit` (1..300) events of the ring buffer (300), newest first. `owners_only` events never enter the history (Python `publish`), so every phone sees the same list.
* **GET `/geo`** (shield; statuses 200, 401): `GET /geo`. Python: `geo_overview()` + `geo_applied()` + `yourCountry`.
* **POST `/geo/block`** (shield; statuses 200, 400, 401, 403): `POST /geo/block` (owner). Python: `authed` `/geo/block` branch, `geo_apply`; saves `geo.json`; drops `geo`, `security`; audits `geo_block countries=<..> continents=<..>` or `geo_block_failed`; publishes `system/geo_changed`.
* **POST `/geo/lowtrust`** (shield; statuses 200, 400, 401, 403): `POST /geo/lowtrust` (owner). Python: `perimeter_set("lowtrust", ...)`; audits `lowtrust on\|off` or `lowtrust_failed <message>`.
* **GET `/health`** (access; statuses 200, 429): `GET /health` (public). Python: `route()` `/health` branch.
* **GET `/host`** (ops; statuses 200, 401): `GET /host` (cached 30 s under `host`). Python: `host()`.
* **GET `/incidents`** (watch; statuses 200, 400, 401): `GET /incidents?days=30`. Python: `incidents(days)`.
* **GET `/logins`** (access; statuses 200, 401, 403): `GET /logins` (owner, cached 30 s under `logins`). Python: `logins()`.
* **GET `/logs/container/{name}`** (apps; statuses 200, 400, 401, 403): `GET /logs/container/{name}?tail=200` (SSE). Python: `Handler.stream_container`. The name is the last path segment; 400 `Bad container name`; members get 403 `Only the owner phone can read this container's logs` for infrastructure containers (`^(dokploy\|coolify\|stalwart\|crowdsec\|traefik\|helm)`, case-insensitive, checked on the `docker inspect` name). Runs `docker logs -f --timestamps --tail <1..2000> <name>` (stderr merged); frames `event: line` `{"t": "<first 19 chars of the stamp>Z", "line": "..."}`; checks the device every 200 lines.
* **GET `/logs/deployment`** (apps; statuses 200, 400, 401): `GET /logs/deployment?path=` (SSE). Python: `Handler.stream_deployment`. The real path must be a file under the deploy logs folder (`$HELM_ROOT/etc/dokploy/logs/`), else 400 `Unknown deployment log`. Follows the file: frames `event: line` `{"t": "<now UTC>Z", "line": "..."}`; after 120 s without a new line (or revocation), `event: end` `{}`.
* **GET `/logwatch`** (apps; statuses 200, 401): `GET /logwatch`. Python: `logwatch_detections`.
* **PUT `/logwatch/settings`** (apps; statuses 200, 400, 401, 403): `PUT /logwatch/settings` (owner). Python: `extra_routes`; saves `logwatch.json`, audits `logwatch_settings` `burst=<n> enabled=<bool>`.
* **GET `/mail`** (watch; statuses 200, 401): `GET /mail` (cached 300 s under `mail`). Python: `mail_health()`.
* **GET `/mail/activity`** (watch; statuses 200, 401): `GET /mail/activity`. Python: `mail_activity()`.
* **GET `/notes`** (apps; statuses 200, 401): `GET /notes`. Python: `notes_list`.
* **POST `/notes`** (apps; statuses 200, 400, 401, 403): `POST /notes` (owner). Python: `notes_set`; audits `note_set` with the service id.
* **POST `/notify`** (access; statuses 200, 400, 401, 403, 429): `POST /notify` (public, local only): Dokploy webhook. Python: `Handler.notify`. 403 `Forbidden` from a global peer or with `X-Forwarded-For`; 401 `Bad hook secret` unless `X-Helm-Hook` equals `HELM_HOOK_SECRET` (constant time, an empty secret refuses all); 400 `Send a JSON object`.
* **POST `/pair/claim`** (access; statuses 200, 400, 401, 409, 429): `POST /pair/claim` (public): the first phone becomes the owner. Python: `pairing` claim branch. 409 `This server already has an owner. Ask them to approve this phone.`; 429 `Too many wrong codes from this address, wait 15 minutes`; 401 `Wrong pairing code` (audited `claim_failed`; the code rotates after too many); 400 `Only P-256 device keys are accepted` / base64 errors.
* **POST `/pair/request`** (access; statuses 200, 400, 409, 429): `POST /pair/request` (public): ask the owner to approve this phone. Python: `pairing` request branch. 409 `No owner yet. Use the pairing code from the server.`, `This phone is already paired`, `This phone is already waiting for approval`; 429 `Too many phones waiting for approval` (3 pending); publishes `system/pair_request` to owners.
* **GET `/pair/status`** (access; statuses 200, 404, 429): `GET /pair/status?requestId=` (public). 404 `Unknown request`.
* **GET `/probes`** (web; statuses 200, 400, 401): `GET /probes?days=7`. Python: `probes(days)`.
* **POST `/reboot/cancel`** (maint; statuses 200, 400, 401, 403): `POST /reboot/cancel` (owner). 400 `No reboot is scheduled`, `This reboot is overdue. Send confirm postpone to cancel it`, `This overdue reboot was already postponed once`. Publishes `reboot_cancelled`, audits `reboot_cancel`.
* **POST `/reboot/schedule`** (maint; statuses 200, 400, 401, 403): `POST /reboot/schedule` (owner). 400 `Choose a reboot time between 1 minute and 48 hours from now` (reboot required) or `... 30 days from now`. Audits `reboot_schedule` with the unix time.
* **GET `/schedules`** (proxy; statuses 200, 401): `GET /schedules` (cached 120 s under `schedules`). Python: `all_schedules`: `schedule.list` of every application and compose service; empty when Dokploy fails.
* **GET `/secrets/findings`** (apps; statuses 200, 401, 403): `GET /secrets/findings` (owner). Python: `secret_findings`.
* **GET `/security`** (web; statuses 200, 401): `GET /security` (cached 15 s under `security`). Python: `security()`.
* **GET `/security/live`** (web; statuses 200, 401): `GET /security/live` (cached 10 s under `live`). Python: `live_attackers()`.
* **GET `/security/log`** (web; statuses 200, 401, 403): `GET /security/log` (owner, cached 30 s under `security_log`). Python: `security_log()`.
* **GET `/shield`** (shield; statuses 200, 401): `GET /shield` (cached 10 s under `shield`). Python: `shield()`.
* **POST `/shield/allow`** (shield; statuses 200, 400, 401, 403): `POST /shield/allow` (owner). Python: `allow`; audits `allow <ip>`. 400 `Not an IP address`, `Only a public IP address can be allowed`.
* **POST `/shield/ban`** (shield; statuses 200, 400, 401, 403): `POST /shield/ban` (owner). Python: `ban_protected`, `near_owner`, `ban`; audits `manual_ban <ip>`; publishes `ban` `{ip, source: manual, reason: "Banned by <name>", reasonFr}`. 400 `Not an IP address`, `This IP is protected (<why>) and cannot be banned`, `This IP is on the same network as one of your devices. Confirm on the IP screen to ban it anyway.`, `A permanent ban needs a confirmation on the IP screen`, `Choose 24h or permanent`, `Not applied by the firewall: <ip>`.
* **GET `/shield/ip/{ip}`** (shield; statuses 200, 400, 401): `GET /shield/ip/{ip}`: the address is the last path segment; 400 `'<text>' does not appear to be an IPv4 or IPv6 address`. Python: `ip_detail(str(ipaddress.ip_address(...)))`.
* **POST `/shield/originlock`** (shield; statuses 200, 400, 401, 403): `POST /shield/originlock` (owner). Python: `perimeter_set("originlock", ..., host=<Host header>)`; audits `originlock on\|off` or `originlock_failed <message>`.
* **GET `/shield/panic`** (shield; statuses 200, 401): `GET /shield/panic`. Python: `panic_state()`.
* **POST `/shield/panic`** (shield; statuses 200, 400, 401, 403): `POST /shield/panic` (owner): lockdown for `minutes` (0 = off). Python: `panic_apply`; audits `panic_on` / `panic_off` `<n> min`; publishes `system/panic_on`. The caller's public address stays allowed.
* **POST `/shield/unban`** (shield; statuses 200, 400, 401, 403): `POST /shield/unban` (owner). Python: `unban`; drops `shield`, `security`, `geo`, `live` from the cache; audits `unban <ip>`. 400 `Not an IP address`, `Still banned after unban: <ip> (<jails or firewall>)`.
* **GET `/stats`** (ops; statuses 200, 401): `GET /stats` (any phone, never cached). Python: `stats()`.
* **GET `/updates`** (maint; statuses 200, 401): `GET /updates`: `{**cached("updates_center", 600), **reboot_status()}` (any phone).
* **POST `/updates/install`** (maint; statuses 202, 400, 401, 403): `POST /updates/install` (owner, 202). 400 `A deployment or update is running, try again after it finishes`, `Updates are already running`. Audits `updates_install`.
* **PUT `/updates/settings`** (maint; statuses 200, 400, 401, 403): `PUT /updates/settings` (owner). 400 `Send autoReboot as true or false`. Audits `auto_reboot` `True`/`False`.
* **GET `/uptime`** (watch; statuses 200, 400, 401): `GET /uptime?days=60` (clamped 1..90). Python: `uptime(days)`.
* **GET `/vulns`** (maint; statuses 200, 401): `GET /vulns` (any phone): the last report plus `installed`, `running`, `autofixOff`, `autofix`.
* **PUT `/vulns/autofix`** (maint; statuses 200, 400, 401, 403): `PUT /vulns/autofix` (owner). 400 `Only applications and compose services can be fixed automatically`, `Bad service id`, `Send enabled and allowStateful as true or false`, `Unknown service`, `Databases are never fixed automatically`. Audits `autofix_settings` `<key> enabled=<True\|False> allowStateful=<True\|False>`.
* **POST `/vulns/fix-host`** (maint; statuses 202, 400, 401, 403): `POST /vulns/fix-host` (owner, 202). 400 `Nothing to fix` plus the `updates_install` errors. Audits `vuln_fix_host` with the package list (200 chars).
* **POST `/vulns/redeploy`** (maint; statuses 202, 400, 401, 403): `POST /vulns/redeploy` (owner, 202). 400 `Send the image target to redeploy`, `A deployment or update is running, try again after it finishes`, `No owning service found, cannot redeploy`, `Only applications and compose services can be redeployed`, `The platform refused the redeploy`. Audits `vuln_redeploy` `<key> <target[:200]>`.
* **POST `/vulns/run`** (maint; statuses 202, 400, 401, 403): `POST /vulns/run` (owner, 202). 400 `Trivy is not installed on the server`, `A scan is already running`, `A scan ran less than 10 minutes ago, try again later`, `A deployment or update is running, try again after it finishes`. Audits `vuln_scan_start`.
* **GET `/watchdog`** (ops; statuses 200, 401): `GET /watchdog`: watched config files and their changes. Python: `watchdog_list()`.
* **GET `/watchdog/diff`** (ops; statuses 200, 400, 401, 403): `GET /watchdog/diff?path=&a=&b=` (owner). 400 `Bad version`, `Unknown version`.
* **GET `/web`** (web; statuses 200, 401): `GET /web` (cached 120 s under `web`, sorted by requests). Python: `web_stats()`.
* **GET `/web/host`** (web; statuses 200, 400, 401, 404): `GET /web/host?name=`. 400 `Bad host name` (not a DOMAIN), 404 `Not found` (no traffic).

## 7. Events

### 7.1 The bus (core `events`)

`publish(topic, data, owners_only=false)` builds `{"type": topic, "id": data.id or "<topic>-<time_ns>", "at":
<unix seconds>, ...data}`: keys of `data` override the first three in place (some events carry their own `at`, the
reboot time). Then:

* unless `owners_only`: appended to the history (last 300) and the whole history is written to
  `STATE/events.json` (a write error is logged, the event still goes out);
* every live `/events` subscriber gets it (members only when not `owners_only`);
* outbox: when `HELM_OUTBOX_URL` is set and `kind` is in `HELM_OUTBOX_KINDS` (default `service_down,service_up,
  server_unreachable,docker_restarted,disk_high,oom,panic_on,updates_failed,vuln_critical`, comma or space
  separated), one `POST` of `{"type", "kind", "title" (or kind), "message" (or ""), "service", "server"
  (hostname), "at"}` with 8 s timeout, directly (never through Traefik), failures logged.

Topics: `system` (alerts, with `kind`), `dokploy` (`/notify` hook), `ban` and threat kinds from shield `emit`
(`{ip, source, reason, reasonFr, ...}`; at most once per IP and kind every 30 min, and past 10 a minute one
`threat_digest` system event instead), `login` and others listed in 7.6.

`owners_only` events: `pair_request` (a phone asks to join) and `device_revoked`. They never enter the history.

### 7.2 `GET /events` (SSE, ops)

* 503 `Too many live connections` when 20 streams are open.
* Headers: `Content-Type: text/event-stream`, `Cache-Control: no-store`, `X-Accel-Buffering: no`,
  `Connection: close`.
* Frame per event: `event: <type>\ndata: <JSON of the event without "type">\n\n` (Python JSON bytes).
* `: keepalive\n\n` after 25 s without an event.
* Ends when the device is revoked (checked after each wait), or the agent stops. A slow reader loses events past a
  1024-event queue (Python's queue was unbounded, see 15).

### 7.3 `GET /events/history?limit=100`

`limit` 1..300 (clamped; not an integer: 400 with Python's `int()` message), the last `limit` history events,
newest first, as JSON objects including `type`. `owners_only` events are never there.

### 7.4 Other SSE streams (apps)

* `GET /logs/container/<name>?tail=200`: `event: line` / `data: {"t": "<first 19 chars of docker timestamp>Z",
  "line": "..."}` from `docker logs -f --timestamps --tail <1..2000> <name>`; revocation checked every 200 lines.
* `GET /logs/deployment?path=<log>`: the realpath must be a file under `/etc/dokploy/logs/` (`400 Unknown
  deployment log`); `event: line` with the current UTC time, then `event: end` / `data: {}` after 120 s idle.

### 7.5 Notices and alerts (core `state`)

* `notice_once(key, every, topic, data)`: publishes unless `notices.key` was set less than `every` seconds ago;
  sets it to now (`INSERT OR REPLACE`).
* `alert_once(service, kind)`: key `alert:<service>:<kind>`; returns true only when the row did not exist (insert);
  an existing row is refreshed (`UPDATE ... SET at=now`) and returns false. Used to send one `service_down`, `oom`,
  `container_died`, `unhealthy` per incident.
* `clear_alerts(con, service, quiet_since)`: deletes the `alert:<service>:` rows unless one was refreshed after
  `quiet_since`; returns whether something was deleted (then `service_up` is published).
* Events with text carry both languages: `title`/`message` and `titleFr`/`messageFr` (Python `ev()` / `fr()`;
  `helm_core::i18n::ev`, `fr`). French uses ` ` before `%` and the `’` apostrophe, exactly as in 7.6.

### 7.6 Every event the Python publishes (extracted)

`publish(topic, data)`, `notice_once(key, every, topic, data)`, `alert_once(service, kind)` (guard before a
publish) and `outbox(event)` (reboot-if-safe writes `STATE/outbox.jsonl`; ops `outbox_pass` re-publishes each
line as `system`). The FR/EN pairs are the `fr(...)`/`ev(...)` arguments.

| line | function | crate | how | call (Python source) |
|---|---|---|---|---|
| 439 | `sample_history` | ops | notice_once | `'disk_high', 86400, 'system', {**fr(f'Disque plein à {used:.0f}\u202f%', 'Nettoyez Docker depuis Maintenance ou agrandissez le disque.'), 'kind': 'disk_high', 'title': f'Disk {used:.0f}% full', 'message': 'Clean Docker from Maintenance or grow the disk.'}` |
| 1039 | `login_watcher` | access | publish | `'system', {**fr(f'Connexion SSH depuis un nouveau pays : {c}', f"{l['user']} depuis {l['ip']} par {l['method']}. Si ce n’était pas vous, révoquez la clé maintenant."), 'kind': 'new_login_place', 'title': f'SSH login from a new country: {c}', 'message': f"{l['user']} from {l['ip']} by {l['method']}. If this was not you, revoke the key now."}` |
| 1364 | `panic_watcher` | shield | publish | `'system', {**fr('Verrouillage terminé', 'Tous les pays peuvent de nouveau joindre le serveur.'), 'kind': 'panic_off', 'title': 'Lockdown ended', 'message': 'All countries can reach the server again.'}` |
| 1671 | `emit` | shield | publish | `'system', ev('threat_digest', f'{len(batch)} more IPs banned or probing', ips, f'{len(batch)} IP de plus bannies ou en sondage', ips)` |
| 1674 | `emit` | shield | publish | `kind, data` |
| 2064 | `uptime_pass` | watch | alert_once | `name, 'service_down'` |
| 2065 | `uptime_pass` | watch | publish | `'system', {**fr(f'{name} est hors service', reason), 'kind': 'service_down', 'title': f'{name} is down', 'message': reason, 'service': name}` |
| 2070 | `uptime_pass` | watch | publish | `'system', {**fr(f'{name} est de retour', 'Fonctionne de nouveau'), 'kind': 'service_up', 'title': f'{name} is back', 'message': 'Running again'}` |
| 2072 | `uptime_pass` | watch | notice_once | `f'cert:{name}', 86400, 'system', {**fr(f'Le certificat de {name} expire bientôt', f'Dans {(expires - now) // 86400} jours'), 'kind': 'cert_expiring', 'title': f'Certificate for {name} expires soon', 'message': f'In {(expires - now) // 86400} days'}` |
| 2122 | `docker_events` | watch | alert_once | `name, 'oom'` |
| 2123 | `docker_events` | watch | publish | `'system', {**fr(f'{name} a manqué de mémoire', 'Le noyau l’a arrêté. Il redémarre si sa politique le permet.'), 'kind': 'oom', 'title': f'{name} ran out of memory', 'message': 'The kernel killed it. It restarts if its policy allows.', 'service': name}` |
| 2124 | `docker_events` | watch | alert_once | `name, 'container_died'` |
| 2125 | `docker_events` | watch | publish | `'system', {**fr(f'{name} a planté', f"Code de sortie {attrs.get('exitCode')}"), 'kind': 'container_died', 'title': f'{name} crashed', 'message': f"Exit code {attrs.get('exitCode')}", 'service': name}` |
| 2126 | `docker_events` | watch | alert_once | `name, 'unhealthy'` |
| 2127 | `docker_events` | watch | publish | `'system', {**fr(f'{name} est en mauvaise santé', 'Son contrôle de santé échoue'), 'kind': 'unhealthy', 'title': f'{name} is unhealthy', 'message': 'Its health check is failing', 'service': name}` |
| 2767 | `updates_job` | maint | publish | `'system', ev('updates_started', 'Updating the server', f'Installing {count} updates', 'Mise à jour du serveur', f'Installation de {count} mises à jour', count=count)` |
| 2775 | `updates_job` | maint | publish | `'system', ev('updates_failed', 'Server update failed', tail, 'La mise à jour du serveur a échoué', tail)` |
| 2782 | `updates_job` | maint | publish | `'system', ev('updates_done', 'Server updated', f'{done} packages updated' + ('. A restart is needed.' if restart else ''), 'Serveur à jour', f'{done} paquets mis à jour' + ('. Un redémarrage est nécessaire.' if restart else ''), count=done, rebootRequired=restart)` |
| 2785 | `updates_job` | maint | publish | `'system', ev('updates_failed', 'Server update failed', str(e)[:200], 'La mise à jour du serveur a échoué', str(e)[:200])` |
| 2844 | `schedule_timer` | maint | publish | `'system', ev('reboot_scheduled', 'Reboot scheduled', f'Automatic restart on {when} to finish the updates', 'Redémarrage programmé', f'Redémarrage automatique le {when} pour terminer les mises à jour', at=at, plan=kind)` |
| 2846 | `schedule_timer` | maint | publish | `'system', ev('reboot_scheduled', 'Reboot scheduled', f'The server restarts on {when}', 'Redémarrage programmé', f'Le serveur redémarre le {when}', at=at, plan=kind)` |
| 2881 | `reboot_cancel` | maint | publish | `'system', ev('reboot_cancelled', 'Reboot cancelled', 'The scheduled restart was removed', 'Redémarrage annulé', 'Le redémarrage programmé a été supprimé')` |
| 2926 | `reboot_plan_pass` | maint | notice_once | `f"reboot_soon:{plan['at']}", 86400, 'system', ev('reboot_soon', 'Server restarts soon', f'The restart is planned at {when} UTC', 'Redémarrage imminent', f'Le redémarrage est prévu à {when} UTC', at=plan['at'])` |
| 2928 | `reboot_plan_pass` | maint | notice_once | `f"reboot_final:{plan['at']}", 86400, 'system', ev('reboot_final', 'Reboot overdue', f'Reboot overdue, it will happen at {when}, cannot be postponed automatically', 'Redémarrage en retard', f'Redémarrage en retard, il aura lieu à {when}, il ne peut plus être reporté automatiquement', at=plan['at'])` |
| 2991 | `reboot_if_safe` | maint | outbox | `ev('reboot_failed', 'Reboot failed', f'The restart could not run: {detail}', 'Le redémarrage a échoué', f'Le redémarrage n’a pas pu se lancer : {detail}')` |
| 3031 | `reboot_decide` | maint | outbox | `ev('reboot_skipped', 'Reboot moved', f'A deployment or update was still running, the restart moves to {when} UTC', 'Redémarrage déplacé', f'Un déploiement ou une mise à jour était encore en cours, le redémarrage est déplacé à {when} UTC', reason=reason, at=at)` |
| 3040 | `reboot_decide` | maint | outbox | `ev('reboot_skipped', 'Reboot postponed', en, 'Redémarrage reporté', fr_text, reason=reason)` |
| 3049 | `reboot_decide` | maint | outbox | `ev('reboot_failed', 'Reboot failed', f'systemctl reboot refused: {detail}', 'Le redémarrage a échoué', f'systemctl reboot a refusé : {detail}')` |
| 3073 | `reboot_followup` | maint | publish | `'system', ev('reboot_ineffective', 'Reboot did not help', 'Restarted but the update still needs a reboot. Automatic reboots paused, check the server.', 'Le redémarrage n’a rien changé', 'Redémarré, mais la mise à jour demande toujours un redémarrage. Redémarrages automatiques en pause, vérifiez le serveur.')` |
| 3078 | `reboot_followup` | maint | publish | `'system', ev('reboot_done', 'Server restarted', f'{up_n} services up, {down_n} down', 'Serveur redémarré', f'{up_n} services en marche, {down_n} en panne')` |
| 3080 | `reboot_followup` | maint | publish | `'system', ev('server_unreachable', 'The server came back with services down', f'{down_n} still down after the reboot, e.g. {first_down}. The site may be unreachable.', 'Le serveur est revenu avec des services en panne', f'{down_n} encore en panne après le redémarrage, par ex. {first_down}. Le site est peut-être injoignable.')` |
| 3268 | `audit_run` | maint | publish | `'system', ev('vuln_critical', 'Critical vulnerability', f'{len(new)} new critical issues with a fix, e.g. {cve} in {pkg} ({target})', 'Faille critique', f'{len(new)} nouvelles failles critiques corrigeables, par ex. {cve} dans {pkg} ({target})', count=len(new))` |
| 3444 | `autofix_one` | maint | publish | `'system', ev('autofix_done', 'Auto-fix applied', f"{svc['name']} redeployed and healthy", 'Correctif automatique appliqué', f"{svc['name']} redéployé et en bonne santé", serviceId=svc['id'])` |
| 3457 | `autofix_one` | maint | publish | `'system', ev('autofix_failed', 'Auto-fix failed', f"{svc['name']}: {en}.{tail_en}", 'Échec du correctif automatique', f"{svc['name']} : {fr_text}.{tail_fr}", serviceId=svc['id'], result=result)` |
| 3490 | `config_pass` | ops | publish | `'system', ev('config_changed', f'{base} changed', f'+{added} −{removed} lines', f'{base} modifié', f'+{added} −{removed} lignes', path=path, critical=path in CONFIG_FIXED)` |
| 3499 | `config_pass` | ops | publish | `'system', ev('docker_restarted', 'Docker restarted', 'daemon.json was changed in the 10 minutes before' if edited else 'Its settings did not change', 'Docker a redémarré', 'daemon.json a été modifié dans les 10 minutes précédentes' if edited else 'Ses réglages n’ont pas changé', daemonConfigChanged=edited)` |
| 3572 | `networks` | ops | notice_once | `f"net:{n['Name']}", 86400, 'system', ev('network_exhausting', f"Network {n['Name']} is {percent:.0f}% full", f'{used} of {capacity} addresses are used. New services may fail to start.', f"Le réseau {n['Name']} est plein à {percent:.0f}\u202f%", f'{used} adresses sur {capacity} sont utilisées. De nouveaux services risquent de ne pas démarrer.', network=n['Name'])` |
| 3666 | `disk_clean` | ops | publish | `'system', ev('cleanup_done', 'Cleanup done', f'Freed {human(freed)}', 'Nettoyage terminé', f'{human(freed, True)} libérés', freedBytes=freed)` |
| 3911 | `secrets_pass` | apps | notice_once | `f'secret:{name}:{key}', 86400, 'system', ev('secret_leak', f'{label} in {name} logs', 'A secret is printed in the logs. Rotate it, then stop logging it.', f'{label_fr} dans les logs de {name}', 'Un secret apparaît dans les logs. Changez-le, puis arrêtez de le journaliser.', container=name, pattern=key)` |
| 3987 | `probe_collector` | web | notice_once | `f'exposure:{host}{path}', 86400, 'system', ev('exposure', f'{host}{path} answered 200 to a scanner, check it', 'Make sure this address is meant to be public.', f'{host}{path} a répondu 200 à un scanner, vérifiez-le', 'Assurez-vous que cette adresse doit être publique.', host=host, path=path)` |
| 4178 | `mail_alerts` | watch | notice_once | `'mail:silent', 6 * 3600, 'system', ev('mail_silent', 'No inbound mail accepted for 6 hours', f'{attempts} senders connected but nothing was queued. Check the firewall and Stalwart.', 'Aucun mail entrant accepté depuis 6 heures', f'{attempts} expéditeurs se sont connectés mais rien n’a été accepté. Vérifiez le pare-feu et Stalwart.')` |
| 4185 | `mail_alerts` | watch | notice_once | `'mail:rejects', 1800, 'system', ev('mail_rejects', f'{len(rejected)} inbound mails rejected in 15 min', f'Mostly from {top}', f'{len(rejected)} mails entrants rejetés en 15 min', f'Surtout depuis {top}')` |
| 4253 | `logwatch_pass` | apps | notice_once | `f'logwatch:{name}:{key}', 1800, 'system', ev('log_crash', f'{name} logged a crash: {label}', line, f'{name} a journalisé un plantage : {label_fr}', line, container=name, signature=key, line=line)` |
| 4262 | `logwatch_pass` | apps | notice_once | `f'logwatch:{name}:burst', 1800, 'system', ev('log_error_burst', f'{name} is logging many errors', f'{total} errors in 5 minutes. First: {line}', f'{name} journalise beaucoup d’erreurs', f'{total} erreurs en 5 minutes. Première : {line}', container=name, signature='error_burst', line=line)` |
| 4361 | `cron_late` | proxy | notice_once | `f"cron:{s['scheduleId']}:{int(expected.timestamp())}", 7 * 86400, 'system', ev('cron_late', f'Scheduled job {label} did not run', f'It was due {late} minutes ago on {service}.', f'La tâche planifiée {label} ne s’est pas exécutée', f'Elle était attendue il y a {late} minutes sur {service}.', scheduleId=s['scheduleId'])` |
| 4811 | `notify` | access | publish | `'dokploy', {'kind': dokploy_kind(f'{title} {message}'), 'title': title, 'message': message}` |
| 4867 | `pairing` | access | publish | `'system', {**fr(f'{name} demande un accès root', f'Code {fingerprint(pubkey)} · depuis {ip}. N’approuvez que si c’est votre téléphone.'), 'kind': 'pair_request', 'title': f'{name} asks for root access', 'message': f'Code {fingerprint(pubkey)} · from {ip}. Approve only if this is your phone.'}, owners_only=True` |
| 5025 | `authed` | agent | publish | `'system', {**fr('Blocage des régions mis à jour', f'{len(blocked_codes(config))} pays bloqués, {count} plages d’IP, par {name}'), 'kind': 'geo_changed', 'title': 'Region blocking updated', 'message': f'{len(blocked_codes(config))} countries blocked, {count} IP ranges, by {name}'}` |
| 5043 | `authed` | agent | publish | `'ban', {'ip': target, 'source': 'manual', 'reason': f'Banned by {name}', 'reasonFr': f'Banni par {name}'}` |
| 5052 | `authed` | agent | publish | `'system', {**fr('Verrouillage activé', f'Seules les IP autorisées pendant {minutes} min, par {name}'), 'kind': 'panic_on', 'title': 'Lockdown on', 'message': f'Only allowed IPs for {minutes} min, by {name}'}` |
| 5085 | `manage_devices` | access | publish | `'system', {**fr(f"{target['name']} a été retiré", f"Par {device['name']}"), 'kind': 'device_revoked', 'title': f"{target['name']} was removed", 'message': f"By {device['name']}"}, owners_only=True` |

## 8. Start-up and background passes

Start-up (Python `serve()`, Rust `helm_agent::startup` before binding; failures logged, never fatal):
`init_db` (core `Db::open`: creates `STATE` 0700, schema, migration), events history from `events.json`, pairing
code when unclaimed (access `startup`), `agent_firewall_pass` once (shield `startup`), `clear_stale_updates_flag`
(maint `startup`), mem/disk histories from `mem.json`/`disk.json` (ops `startup`).

Schedules (core `jobs`): `every(N, D)` waits D seconds, runs, then waits N seconds after each run ends; errors and
panics are logged and the loop goes on. `supervised` runs a long loop; when it returns an error it restarts after
30 s, when it returns Ok it is finished (Python `supervise`). `once(D)` runs once after D seconds.

| Job | Crate | Schedule | Python |
|---|---|---|---|
| `code_pass` | access | every 30 s, delay 0 | rotate the pairing code while unclaimed |
| `housekeeping` | access | every 3600 s, delay 60 | audit rows > `AUDIT_KEEP_DAYS` and beyond 100000, expire pair requests, cache entries > 1 h, nonces |
| `login_watcher` | access | supervised | new SSH logins, `new_login_place` |
| `warm_access` | access | every 8 s | `logins` (30 s) |
| `agent_firewall_pass` | shield | every 60 s, delay 0 (and once at start) | nft table `helm-agent` for port 9311, proxy ips |
| `ban_reconcile` | shield | once at start | re-apply manual bans to `helm-ban` |
| `ban_watcher` | shield | supervised | fail2ban / CrowdSec / Stalwart bans -> `emit` |
| `panic_watcher` | shield | supervised | lockdown expiry, `panic_off` |
| `geo_watcher` | shield | supervised | zone downloads, geo rules refresh |
| `warm_shield` | shield | every 8 s | `shield` (10 s), `geo` (30 s) |
| `traffic_pass` | web | every 600 s, delay 90 | `traffic_slots`, probe hits |
| `threat_pass` | web | every 60 s, delay 30 | attack alerts via `emit` |
| `warm_web` | web | every 8 s | `web` (120 s), `probes:7` (300 s) |
| `sample_containers` | apps | every 300 s, delay 60 | `container_samples` |
| `secrets_pass` | apps | every 1800 s, delay 120 | `secret_findings`, `secret_leak` |
| `logwatch_pass` | apps | every 60 s, delay 45 | `log_crash`, `log_error_burst` |
| `warm_apps` | apps | every 8 s | `containers` (10 s) |
| `env_pass` | proxy | every 900 s, delay 30 | `env_versions` snapshots |
| `cron_check` | proxy | every 300 s, delay 45 | `cron_late` |
| `warm_proxy` | proxy | every 8 s | `proxy:project.all:` (10 s) |
| `uptime_monitor` | watch | supervised | runs `uptime_pass` every 60 s: `service_down`/`service_up`/`cert_expiring`, `uptime_days`, `incidents` |
| `docker_events` | watch | supervised | `docker events` stream: `oom`, `container_died`, `unhealthy` |
| `mail_pass` | watch | every 60 s, delay 15 | Stalwart log, `mail_silent`, `mail_rejects` |
| `warm_watch` | watch | every 8 s | `certs` (3600 s), `mail` (300 s), `dns` (300 s) |
| `reboot_followup` | maint | once at start | `reboot_done`, `reboot_ineffective`, `server_unreachable` |
| `reboot_plan_pass` | maint | every 300 s, delay 20 | plans the automatic reboot, `reboot_soon`, `reboot_final` |
| `audit_pass` | maint | every 600 s, delay 300 | daily Trivy scan (quiet window or > 48 h) |
| `warm_maint` | maint | every 8 s | `updates_center` (600 s) |
| `sampler` | ops | supervised | CPU/net every 5 s, mem/disk points every 900 s (`disk_high`) |
| `config_pass` | ops | every 60 s, delay 5 | `config_versions`, `config_changed`, `docker_restarted` |
| `outbox_pass` | ops | every 30 s, delay 10 | re-publish `STATE/outbox.jsonl` |
| `warm_ops` | ops | every 8 s | `host` (30 s), `networks` (60 s, `network_exhausting`) |

Python's single `warmer()` thread looped over all keys then slept 8 s; the port has one warm job per crate (same
keys and TTLs, same 8 s pause). A warm error is logged (`warm <key>: <error>`).

## 9. Read cache (core `cache`)

Python `cached(key, ttl, fn)`: missing -> compute (errors propagate, nothing stored); fresh -> value; stale ->
value now plus one background refresh per key. Keys and TTLs (some code invalidates by key or prefix):

`capabilities` 60, `certs` 3600, `cert:<name>` 21600, `cf_networks` 600, `containers` 10, `coolify:<field>:` 60,
`coolify:<sub>:<query>` 8, `disk_preview` 60 (dropped by `/disk/clean`), `dns` 300, `dockerdf` 600 (dropped by
`/disk/clean`), `geo` 30, `host` 30, `host_ips` 3600, `live` 10, `logins` 30, `mail` 300, `networks` 60,
`pending` 600, `probes:<days>` 300, `proxy:project.all:` 10, `proxy:<procedure>:<query>` 8 (every `proxy:` key
dropped after a Dokploy write; a failed read is dropped at once), `routed` 120, `schedules` 120, `security` 15,
`security_log` 30, `server_ip` 86400, `shield` 10, `ssh24` 300, `top` 20, `updates` 3600, `updates_center` 600,
`web` 120.

## 10. SQLite (`STATE/helm.db`) and state files

The schema is Python `init_db` verbatim (`helm_core::db::SCHEMA`, WAL, busy timeout 10 s) plus the migration
`ALTER TABLE services ADD COLUMN checked_at INT` when the column is missing. Existing Python databases open
unchanged (tested with fixtures made by the Python `init_db`).

```sql
devices(id TEXT PRIMARY KEY, name TEXT, role TEXT, pubkey TEXT UNIQUE, added_at INT, last_seen_at INT, last_ip TEXT, revoked INT DEFAULT 0)
pair_requests(id TEXT PRIMARY KEY, pubkey TEXT, name TEXT, ip TEXT, requested_at INT, status TEXT, device_id TEXT)
audit(at INT, device TEXT, action TEXT, detail TEXT, ip TEXT)                -- detail cut to 300 chars
uptime_days(day TEXT, service TEXT, up INT, total INT, PRIMARY KEY(day, service))
incidents(service TEXT, start INT, end INT, reason TEXT)
services(name TEXT PRIMARY KEY, kind TEXT, target TEXT, state TEXT, latency INT, cert_expires INT, checked_at INT)
notices(key TEXT PRIMARY KEY, at INT)
config_versions(path TEXT, at INT, sha256 TEXT, content TEXT)               -- index config_versions_path(path)
container_samples(at INT, name TEXT, cpu REAL, mem INT)                     -- index container_samples_at(at)
env_versions(service_id TEXT, kind TEXT, at INT, sha TEXT, content TEXT)    -- index env_versions_service(service_id, kind)
notes(service_id TEXT PRIMARY KEY, text TEXT, author TEXT, at INT)
secret_findings(container TEXT, pattern TEXT, sample TEXT, first_seen INT, last_seen INT, count INT, PRIMARY KEY(container, pattern))
traffic_slots(day TEXT, slot INT, real INT, total INT, PRIMARY KEY(day, slot))
probe_hits(day TEXT, category TEXT, path TEXT, status INT, country TEXT, count INT, PRIMARY KEY(day, category, path, status, country))
probe_ips(day TEXT, category TEXT, ip TEXT, PRIMARY KEY(day, category, ip))
probe_exposed(host TEXT, path TEXT, category TEXT, status INT, bytes INT, at INT, PRIMARY KEY(host, path))
manual_bans(ip TEXT PRIMARY KEY, until INT, by TEXT, at INT)
allowed_ips(ip TEXT PRIMARY KEY, by TEXT, at INT)
device_ips(device_id TEXT, ip TEXT, seen_at INT, PRIMARY KEY(device_id, ip))
```

JSON files in `STATE` (`helm_core::jsonfile`: `load_json` returns the default on a missing or bad file;
`save_json` writes a unique temp file then renames, because the daemon and `reboot-if-safe` share them):
`access_pos.json` (web), `audit.json` (maint, last Trivy report), `autofix.json` (maint), `disk.json` and
`mem.json` (ops), `events.json` (core), `geo.json` (shield, region config), `login_countries.json` (access),
`logwatch.json` (apps), `mail_events.json` and `mail_pos.json` (watch), `panic.json` (shield),
`probe_sizes.json` (web), `reboot.json` (maint; guarded by `flock` on `STATE/reboot.lock`).
Other files: `outbox.jsonl` (+ `.read`), `updates.running` (UPDATES_FLAG), `trivy/` (Trivy cache, 0700),
`zones/<cc>.zone` and `zones6/<cc>.zone` (ipdeny country lists).

## 11. Host paths (`HELM_ROOT`)

`HELM_ROOT` (Rust only, default `/`) prefixes every file or directory the agent opens, so the black-box suite can
run against a temp folder. Strings only handed to the host as argv (unit names, `HELM_AGENT_BIN` given to
`systemd-run`, `nft` table names) are not prefixed. Client-supplied paths (`/logs/deployment?path=`) are accepted
with or without the prefix (`Config::host_from_client`).

| Python constant | Host path | `Config.paths` field | Owner |
|---|---|---|---|
| `STATE` | `/var/lib/helm-agent` | `state` | core |
| `CODE_FILE` | `/etc/helm-agent/pair-code` | `code_file` | access |
| `ENV_FILE` | `/etc/helm-agent/env` | `env_file` | core (reboot-if-safe reads it) |
| `AGENT_FIREWALL` | `/etc/helm-agent/firewall.nft` | `agent_firewall` | shield |
| `F2B_DB` | `/var/lib/fail2ban/fail2ban.sqlite3` | `f2b_db` | shield |
| `JAIL_LOCAL` | `/etc/fail2ban/jail.local` | `jail_local` | shield, core (`ignore_list`) |
| `DEPLOY_LOGS` | `/etc/dokploy/logs/` | `deploy_logs` | apps |
| `TRAEFIK_DYNAMIC` | `/etc/dokploy/traefik/dynamic` | `traefik_dynamic` | watch, ops |
| (acme) | `/etc/dokploy/traefik/dynamic/acme.json` | `acme_json` | watch |
| `CONFIG_FIXED` | `/etc/docker/daemon.json`, `/etc/dokploy/traefik/traefik.yml` | `config_fixed` | ops |
| `ACCESS_LOGS` | `/var/log/traefik/access.log`, `/etc/dokploy/traefik/dynamic/access.log` | `access_logs` | core |
| `PERIMETER` | `/etc/perimeter` (`cloudflare.txt`, perimeter lists) | `perimeter` | shield, core |
| `PERIMETER_BAN` | `/usr/local/sbin/perimeter-ban` | `perimeter_ban` | shield |
| `PERIMETER_UNBAN` | `/usr/local/sbin/perimeter-unban` | `perimeter_unban` | shield |
| `STALWART_BAN_SYNC` | `/usr/local/sbin/stalwart-ban-sync` | `stalwart_ban_sync` | shield |
| `STALWART_LOG` | `/var/log/stalwart/stalwart.log` | `stalwart_log` | watch |
| `UU_LOG` | `/var/log/unattended-upgrades/unattended-upgrades.log` | `uu_log` | maint |
| `SYSTEMD_RUNTIME` | `/run/systemd/system` | `systemd_runtime` | maint |
| `APT_LOCK` | `/var/lib/dpkg/lock-frontend` | `apt_lock` | maint |
| `REQUIRED` | `/var/run/reboot-required` (+ `.pkgs`) | `reboot_required` | maint, ops |
| (apt-check) | `/usr/lib/update-notifier/apt-check` | `apt_check` | ops |
| (cscli) | `/usr/bin/cscli`, `/usr/local/bin/cscli` | `cscli_bins` | shield |
| `/proc/*` | `/proc` (`meminfo`, `stat`, `net/dev`, `loadavg`, `<pid>/cgroup`, `<pid>/cmdline`) | `proc` | ops |
| `UPTIME` | `/proc/uptime` | `uptime` | ops, maint |
| `statvfs("/")` | `/` | `disk_root` | ops |
| `HELM_STALWART_ENV` | (value) | `Config.stalwart_env` | core (Stalwart client) |
| `AGENT_BIN` | `/usr/local/bin/helm-agent` (argv only) | `Config.agent_bin` | maint |

## 12. Environment

| Variable | Default | Meaning |
|---|---|---|
| `HELM_BIND` | `127.0.0.1` | listen address |
| `HELM_DOKPLOY_KEY` | - | Dokploy API key (`x-api-key`) |
| `HELM_COOLIFY_BASE` | `http://127.0.0.1:8000/api/v1/` | Coolify API |
| `HELM_COOLIFY_TOKEN` | - | Coolify bearer token |
| `HELM_HOOK_SECRET` | - | `X-Helm-Hook` secret of `/notify` (compared in constant time); unset: every hook is `401 Bad hook secret` |
| `HELM_OUTBOX_URL` | - | outbox POST target |
| `HELM_OUTBOX_KINDS` | see 7.1 | kinds sent to the outbox |
| `HELM_STALWART_ENV` | - | env file holding the Stalwart admin credentials |
| `HELM_SSH_ALLOW_COUNTRIES` | - | always-allowed countries (`NEVER_BLOCK`), enables the SSH country lock |
| `HELM_SERVER_IPS` | - | extra server addresses (`host_ips`) |
| `HELM_OWN_HOSTS` | - | host names that are the server itself (lower-cased) |
| `HELM_PUBLIC_IP` | - | the server's public address when it cannot be found |
| `HELM_NO_AUTOFIX` | - | `1` disables vulnerability autofix (`autofixOff`) |
| `HELM_NO_EXTERNAL_LOOKUPS` | - | `1`: no ipinfo.io / zone downloads |
| `HELM_ROOT` | `/` | Rust only: prefix of every host path (section 11) |
| `HELM_PORT` | `9311` | Rust only |
| `HELM_DOKPLOY_BASE` | `http://127.0.0.1:3000/api/` | Rust only (Python hard-coded it) |
| `HELM_STALWART_URL` | `http://127.0.0.1:18080/jmap/` | Rust only |
| `HELM_IPINFO_URL` | `https://ipinfo.io/` | Rust only |
| `HELM_ZONES_V4_URL`, `HELM_ZONES_V6_URL` | ipdeny all-zones tarballs | Rust only |
| `HELM_AGENT_BIN` | `/usr/local/bin/helm-agent` | Rust only: binary given to `systemd-run` for `reboot-if-safe` |
| `HELM_LOG` | `info` | Rust only: tracing filter |

`reboot-if-safe` runs outside the service's EnvironmentFile: it reads `/etc/helm-agent/env` for keys missing from
its environment (`KEY=value`, `#` lines skipped, values stripped of spaces and double quotes).

## 13. External commands

Rules for the port: every command goes through `state.runner` (`helm_core::runner`), argv only (never a shell),
stdin `/dev/null` unless input is given, a timeout on every call (Python `run()` default 20 s; `must()` 30 s),
`kill_on_drop`, output capped, decoded as UTF-8 with replacement. `run()` semantics: stdout, or `""` when the
program is missing or timed out (exit code ignored). `must()` semantics: stdout, or `400 Could not run: <cmd>:
<err>` / `400 Command failed: <cmd>: <stderr or stdout, first 200 chars>`.

Notable environments: `apt-get` runs with `DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
APT_LISTCHANGES_FRONTEND=none` and `-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o
DPkg::Lock::Timeout=300`, inside `systemd-run --unit=helm-apt --collect --wait --pipe --quiet -p
TimeoutStartSec=infinity --setenv=K=V ...` when `/run/systemd/system` exists and `systemd-run` is on PATH (after
`systemctl reset-failed helm-apt.service`). `apt list --upgradable` runs with `LC_ALL=C`. Trivy gets a bare
environment (`PATH`, `HOME` and `TMPDIR` = `STATE/trivy`), prefixed by `nice -n 19` and `ionice -c 3` when
present. `psql` runs as `docker exec -e "PGOPTIONS=-c statement_timeout=5000 -c default_transaction_read_only=on"
<container> psql -U <user> -d <db> -X -A -F <TAB> -v ON_ERROR_STOP=1 -c <stmt>...` (15 s, queries 20 s).

Deliberate argv change: the reboot timer runs `systemd-run --unit=helm-quiet-reboot --collect
--timer-property=AccuracySec=1s --on-calendar="<YYYY-MM-DD HH:MM:SS> UTC" <HELM_AGENT_BIN> reboot-if-safe`
(Python: `/usr/bin/python3 -I /usr/local/bin/helm-agent reboot-if-safe`).

Every call in the Python (extracted; `run(...)` defaults to 20 s):

| line | function | crate | call | timeout / stdin |
|---|---|---|---|---|
| 492 | `inspect_all` | core | `run('docker', 'ps', '-aq')` |  |
| 493 | `inspect_all` | core | `run('docker', 'inspect', *ids)` | timeout=60 |
| 500 | `containers` | apps | `run('docker', 'stats', '--no-stream', '--format', '{{json .}}')` | timeout=40 |
| 523 | `top_consumers` | ops | `run('docker', 'ps', '--no-trunc', '--format', '{{.ID}} {{.Names}}')` |  |
| 527 | `top_consumers` | ops | `run('top', '-b', '-n', '2', '-d', '0.5', '-w', '512')` |  |
| 572 | `host` | ops | `subprocess.run(['/usr/lib/update-notifier/apt-check'])` | timeout=60 |
| 579 | `host` | ops | `run('journalctl', '-u', 'ssh', '--since', '-24h', '--no-pager', '-q')` | timeout=60 |
| 583 | `host` | ops | `run('docker', 'system', 'df', '--format', '{{json .}}')` | timeout=120 |
| 815 | `nft_count` | shield | `run('nft', '-j', 'list', 'set', 'inet', table, s)` |  |
| 889 | `ip_detail` | shield | `run('journalctl', '-u', 'ssh', '--since', '-7d', '--no-pager', '-q', '-o', 'short-iso', '--grep', f'(^\|[^0-9A-Fa-f:.]){re.escape(ip)}($\|[^0-9A-Fa-f:.])')` | timeout=60 |
| 901 | `postgres_container` | ops | `run('docker', 'inspect', name)` |  |
| 925 | `db_info` | ops | `psql(name, user, default, ['SELECT datname, pg_database_size(datname) FROM pg_database WHERE NOT datistemplate ORDER BY 2 DESC'])` |  |
| 930 | `db_info` | ops | `psql(name, user, database, ["SELECT pg_database_size(current_database()),\n        (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()),\n        current_setting('max_connections'), split_part(version(), ' ', 2)"])` |  |
| 935 | `db_info` | ops | `psql(name, user, database, ['SELECT relname, pg_total_relation_size(relid), n_live_tup FROM pg_stat_user_tables\n        ORDER BY pg_total_relation_size(relid) DESC LIMIT 10'])` |  |
| 953 | `db_query` | ops | `query_rows(name, user, database, ['BEGIN TRANSACTION READ ONLY', sql, 'ROLLBACK'])` |  |
| 961 | `query_rows` | ops | `psql(name, user, database, statements)` | timeout=20 |
| 965 | `query_rows` | ops | `psql(name, user, database, statements)` | timeout=20 |
| 999 | `ssh_logins` | access | `run('journalctl', '-u', 'ssh', '--since', since, '--no-pager', '-q', '-o', 'short-unix', '--grep', 'Accepted')` | timeout=60 |
| 1101 | `nft_load` | shield | `subprocess.run(['nft', '-f', '-'])` | input=rules, timeout=60 |
| 1108 | `nft_table_live` | shield | `subprocess.run(['nft', 'list', 'table', 'inet', table])` | timeout=10 |
| 1114 | `nft_drop_table` | shield | `run('nft', 'delete', 'table', 'inet', table)` | timeout=10 |
| 1151 | `nft_elements` | shield | `subprocess.run(['nft', '-j', 'list', 'set', 'inet', table, name])` | timeout=30 |
| 1183 | `perimeter_state` | shield | `subprocess.run(['nft', 'list', 'chain', 'inet', table, chain])` | timeout=10 |
| 1205 | `perimeter_set` | shield | `must('nft', '-f', rules)` |  |
| 1233 | `geo_overview` | shield | `run('journalctl', '-u', 'ssh', '--since', '-24h', '--no-pager', '-q', '-o', 'cat')` | timeout=60 |
| 1325 | `panic_expiry` | shield | `run('systemctl', 'stop', f'{PANIC_EXPIRY_UNIT}.timer', f'{PANIC_EXPIRY_UNIT}.service')` |  |
| 1326 | `panic_expiry` | shield | `run('systemctl', 'reset-failed', f'{PANIC_EXPIRY_UNIT}.timer', f'{PANIC_EXPIRY_UNIT}.service')` |  |
| 1330 | `panic_expiry` | shield | `run('systemd-run', f'--unit={PANIC_EXPIRY_UNIT}', '--collect', '--timer-property=AccuracySec=1s', f'--on-calendar={stamp} UTC', shutil.which('nft') or '/usr/sbin/nft', 'delete', 'table', 'inet', 'helm-panic')` |  |
| 1395 | `cscli_cmd` | shield | `run('docker', 'ps', '-q', '--filter', 'name=^crowdsec$')` |  |
| 1400 | `cscli_json` | shield | `must(*cscli_cmd(), *args, '-o', 'json')` | timeout=30 |
| 1405 | `f2b_jails` | shield | `must('fail2ban-client', 'status')` |  |
| 1408 | `f2b_jails` | shield | `must('fail2ban-client', 'status', name)` |  |
| 1417 | `f2b_jails_of` | shield | `must('fail2ban-client', 'banned', ip)` |  |
| 1458 | `firewall_banned` | shield | `must('nft', '-j', 'list', 'tables')` |  |
| 1462 | `firewall_banned` | shield | `must('nft', '-j', 'list', 'table', family, table)` |  |
| 1486 | `ban_element` | shield | `run('nft', 'delete', 'element', 'inet', BAN_TABLE, family, '{', ip, '}')` | timeout=10 |
| 1490 | `ban_element` | shield | `must('nft', 'add', 'element', 'inet', BAN_TABLE, family, '{', ip, *(['timeout', f'{left}s'] if until else []), '}')` | timeout=10 |
| 1553 | `ban` | shield | `must(PERIMETER_BAN, ip, 'perm' if duration == 'permanent' else duration)` | timeout=60 |
| 1565 | `ban` | shield | `run(*cscli_cmd(), 'decisions', 'add', '--ip', ip, '--duration', '24h' if until else '876000h', '--reason', 'helm')` | timeout=30 |
| 1574 | `unban` | shield | `must(PERIMETER_UNBAN, ip)` | timeout=60 |
| 1579 | `unban` | shield | `run('nft', 'delete', 'element', 'inet', BAN_TABLE, 'ban6' if ':' in ip else 'ban4', '{', ip, '}')` | timeout=10 |
| 1582 | `unban` | shield | `must('fail2ban-client', 'set', jail, 'unbanip', ip)` |  |
| 1584 | `unban` | shield | `run(*cscli_cmd(), 'decisions', 'delete', '--ip', ip)` | timeout=30 |
| 1589 | `unban` | shield | `run(STALWART_BAN_SYNC)` | timeout=30 |
| 1641 | `allow` | shield | `run('fail2ban-client', 'set', jail['name'], 'addignoreip', addr)` | timeout=20 |
| 1717 | `exposure` | web | `run(*cmd)` |  |
| 1725 | `exposure` | web | `run('ss', '-tulnpH')` |  |
| 1748 | `gwbridge_ips` | shield | `run('docker', 'ps', '-q', '--no-trunc', '--filter', f)` |  |
| 1750 | `gwbridge_ips` | shield | `run('docker', 'network', 'inspect', 'docker_gwbridge')` |  |
| 1759 | `bridge_ips` | shield | `run('docker', 'inspect', '--format', '{{json .NetworkSettings.Networks}}', name)` |  |
| 1787 | `agent_firewall_pass` | shield | `subprocess.run(['nft', '-f', '-'])` | input=rules, timeout=20 |
| 1804 | `agent_port_state` | shield | `subprocess.run(['nft', 'list', 'table', 'inet', 'helm-agent'])` | timeout=10 |
| 1848 | `host_ips` | core | `run('ip', '-o', 'addr')` |  |
| 1998 | `service_states` | watch | `run('docker', 'service', 'ls', '--format', '{{json .}}')` |  |
| 2108 | `docker_events` | watch | `subprocess.Popen(['docker', 'events', '--format', '{{json .}}', '--filter', 'type=container', '--filter', 'event=die', '--filter', 'event=oom', '--filter', 'event=health_status'])` |  |
| 2224 | `capabilities` | access | `run('docker', 'ps', '--format', '{{.Image}}')` | timeout=10 |
| 2228 | `capabilities` | access | `run('docker', 'version', '--format', '{{.Server.Version}}')` | timeout=10 |
| 2407 | `server_ip` | core | `run('ip', 'route', 'get', '1.1.1.1')` |  |
| 2450 | `banned_ips` | shield | `run('fail2ban-client', 'banned')` |  |
| 2464 | `blocklist_ranges` | shield | `run('nft', '-j', 'list', 'set', 'inet', 'blocklist', 'v4')` | timeout=30 |
| 2620 | `apt_pending` | maint | `subprocess.run(['apt', 'list', '--upgradable'])` | env=env, timeout=60 |
| 2621 | `apt_pending` | maint | `run('apt-mark', 'showhold')` |  |
| 2667 | `stop_timer` | maint | `run('systemctl', 'stop', REBOOT_TIMER, REBOOT_SERVICE)` |  |
| 2668 | `stop_timer` | maint | `run('systemctl', 'reset-failed', REBOOT_TIMER, REBOOT_SERVICE)` |  |
| 2672 | `unit_active` | maint | `run('systemctl', 'is-active', unit)` |  |
| 2680 | `timer_time` | maint | `run('systemctl', 'show', REBOOT_TIMER, '-p', 'NextElapseUSecRealtime', '--value', '--timestamp=unix')` |  |
| 2751 | `host_command` | maint | `run('systemctl', 'reset-failed', f'{unit}.service')` |  |
| 2769 | `updates_job` | maint | `host_command(APT_UNIT, ['apt-get', '-o', 'DPkg::Lock::Timeout=300', '-q', 'update'], APT_ENV, 600)` |  |
| 2772 | `updates_job` | maint | `host_command(APT_UNIT, ['apt-get', *APT_OPTIONS, *command], APT_ENV, 3600)` |  |
| 2832 | `schedule_timer` | maint | `subprocess.run(['systemd-run', f'--unit={REBOOT_UNIT}', '--collect', '--timer-property=AccuracySec=1s', f'--on-calendar={stamp} UTC', '/usr/bin/python3', '-I', AGENT_BIN, 'reboot-if-safe'])` | timeout=20 |
| 3045 | `reboot_decide` | maint | `subprocess.run(['systemctl', 'reboot'])` | timeout=60 |
| 3105 | `unattended_status` | maint | `run('apt-config', 'dump', 'APT::Periodic::Unattended-Upgrade')` |  |
| 3127 | `needrestart_status` | maint | `run('needrestart', '-b', '-r', 'l')` | timeout=120 |
| 3160 | `running_containers` | maint | `run('docker', 'ps', '-q')` |  |
| 3161 | `running_containers` | maint | `run('docker', 'inspect', *ids)` | timeout=60 |
| 3230 | `audit_run` | maint | `trivy_run(['--version'], 30)` |  |
| 3231 | `audit_run` | maint | `trivy_run(['image', '--download-db-only'], 900)` |  |
| 3236 | `audit_run` | maint | `trivy_run([*args[:1], '--scanners', 'vuln', '--severity', 'HIGH,CRITICAL', '--format', 'json', '--skip-db-update', *args[1:]], timeout)` |  |
| 3492 | `config_pass` | ops | `run('systemctl', 'show', 'docker', '-p', 'ActiveEnterTimestamp', '--value')` |  |
| 3553 | `networks` | ops | `run('docker', 'network', 'ls', '--format', '{{json .}}')` |  |
| 3558 | `networks` | ops | `run('docker', 'network', 'inspect', '-v', *ids)` | timeout=60 |
| 3622 | `disk_preview` | ops | `run('docker', 'system', 'df', '--format', '{{json .}}')` | timeout=120 |
| 3627 | `disk_preview` | ops | `run('docker', 'images', '--no-trunc', *flags, '--format', '{{json .}}')` | timeout=60 |
| 3631 | `disk_preview` | ops | `run('docker', 'ps', '-a', '-q', '-f', 'status=exited', '-f', 'status=created', '-f', 'status=dead')` |  |
| 3660 | `disk_clean` | ops | `run(*cmd)` | timeout=900 |
| 3890 | `running_names` | apps | `run('docker', 'ps', '--format', '{{.Names}}')` |  |
| 3901 | `secrets_pass` | apps | `docker_logs(name, '--tail', '2000', '--since', '30m')` |  |
| 4026 | `dns_query` | watch | `subprocess.run(['dig', '+short', '+time=3', '+tries=1', rtype, name])` | timeout=15 |
| 4029 | `dns_query` | watch | `subprocess.run(['host', '-t', rtype, name])` | timeout=15 |
| 4248 | `logwatch_pass` | apps | `docker_logs(name, '--since', f'{log_since.get(name, now - 60):.3f}', '--tail', '2000')` |  |
| 5134 | `stream_container` | apps | `run('docker', 'inspect', '--format', '{{.Name}}', name)` | timeout=10 |
| 5137 | `stream_container` | apps | `subprocess.Popen(['docker', 'logs', '-f', '--timestamps', '--tail', str(min(max(tail, 1), 2000)), name])` |  |
| 5192 | `selftest` | shield | `subprocess.run(['nft', '-c', '-f', '-'])` | input=rules, timeout=120 |

## 14. Command line (`crates/agent`)

| Command | Behaviour | Exit |
|---|---|---|
| `helm-agent` | serve (section 1, 8) | 0 after SIGTERM/SIGINT, 1 when the state or the socket cannot be opened |
| `helm-agent reset` | revoke every device, expire pending requests, audit (`root`, `reset`, `all phones removed`, `local`), new code; prints `All phones removed. New pairing code: <code>` | 0 (1 on error) |
| `helm-agent selftest` | `nft -c` the geo (every continent) and panic rule sets; prints `PASS`/`FAIL <label>: ...` | 0 or 1 |
| `helm-agent reboot-if-safe` | the reboot timer's job (maint); reads `/etc/helm-agent/env` first | always 0 |
| `helm-agent openapi` | prints the OpenAPI 3.1 document (not in the usage line) | 0 |
| `helm-agent --version` (`-V`, `version`) | prints `helm-agent <version>` | 0 |
| `helm-agent --check` (`check`) | loads the configuration and opens the state database without serving; prints the listen address, state directory, the host tools found or missing (missing ones are warnings) and the panels configured; ends with `check: ok` or `check: FAILED` | 0 or 1 |
| anything else | `Usage: helm-agent [reset \| selftest \| reboot-if-safe \| --check \| --version]` on stderr | 2 |

The binary also serves the PWA (feature `pwa`, default on) at `/helm/` without a signature: `/helm` redirects to
`/helm/`, files come from `agent-rs/pwa/dist` embedded at build time, unknown paths without an extension get
`index.html`, a placeholder page when the PWA was not built. Not in the Python agent.

## 15. Deliberate differences from the Python (parity gaps)

| Python | Rust | Why |
|---|---|---|
| Unsupported methods: `BaseHTTPRequestHandler` HTML 501 page | `501 {"error": "Unsupported method ('X')"}` JSON | one error format |
| Invalid JSON: `json.JSONDecodeError` text (`Expecting value: line 1 column 1 (char 0)`) | `Invalid JSON body: <serde message> at line L column C` (French: `Corps JSON invalide : ...`) | says what is wrong and where; one wording |
| Floats with exponents (`1e-05`) | serde/ryu formatting may differ for very small or large floats | rare in this API |
| `urllib` follows redirects | the HTTP client follows none | an internal API never redirects; safer |
| socket timeouts per read | total request timeouts (Dokploy 5 s GET / 60 s POST, Coolify 30 s, outbox 8 s) | bounded |
| `cached()` computed twice on concurrent misses | single flight per key | fewer duplicate commands |
| SSE subscriber queue unbounded | 1024 events per subscriber, then dropped | memory bound |
| base64 signature decoding accepted some non-canonical padding bits | standard alphabet, padding required, trailing bits tolerated like Python | same accepted inputs in practice |
| `HELM_DOKPLOY_BASE`, `HELM_STALWART_URL`, `HELM_IPINFO_URL`, `HELM_ZONES_V*_URL`, `HELM_ROOT`, `HELM_PORT`, `HELM_AGENT_BIN`, `HELM_LOG` | added | testability, packaging |
| reboot timer argv runs `/usr/bin/python3 -I helm-agent reboot-if-safe` | runs `helm-agent reboot-if-safe` | binary |
| no `/helm/` | embedded PWA | new client |

## 16. Python bugs the port fixes (the Rust does the right thing)

* `PUT /dokploy/<procedure>` fell into the write branch without the field allowlist check
  (`These fields cannot be changed from the app`) and without the `dokploy.<procedure>` audit row (only POST had
  them). Rust applies both to PUT.
* `Handler.still_allowed` crashed (`TypeError` on `None`) when the device row no longer existed; Rust ends the
  stream.

