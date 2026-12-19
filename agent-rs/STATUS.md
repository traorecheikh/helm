# Helm agent (Rust): status

Version 3.0.5, `helm-agent` (this directory) replaces `agent/helm_agent.py`. The Python agent is retired: the
contract suite (`contract/`) now runs against the Rust binary only, and every behaviour that used to be pinned to
Python's is either kept (because it is right) or replaced by a better one listed below.

State on 2026-12-19 (3.0.5):

| Check | Command | Result |
|---|---|---|
| Format | `sh agent-rs/dev.sh integ fmt --all -- --check` | clean |
| Lints | `sh agent-rs/dev.sh integ clippy --workspace --all-targets --locked -- -D warnings` | clean |
| Unit and integration tests | `sh agent-rs/dev.sh integ test --workspace --locked` | 1062 passed, 0 failed, 2 ignored (a doctest, a child-process helper) |
| Contract suite, debug build | `sh contract/run.sh` | 539 passed, 0 failed, 0 xfail (3.0.1) |
| Contract suite, release binary | `HELM_CONTRACT_BIN=agent-rs/dist/helm-agent-x86_64-linux-musl sh contract/run.sh` | 539 passed, 0 failed (3.0.5, 10 min 53 s) |
| PWA | `bun run typecheck`, `lint`, `test`, `build`, `e2e` in `agent-rs/pwa` | clean, 185/185 unit (3.0.3); 6/6 e2e (3.0.1) |
| Installer, real systemd (Debian 12 containers) | `python install/tests/run.py` | 7/7 modules pass with the x86_64 release binary and the hardened unit |
| Installer coverage | `python install/tests/run.py --coverage` | 447/447 statements of `install.sh` (100%) |
| Generated clients | `sh agent-rs/gen.sh` | `openapi.json` (65 paths, 70 operations), `schema.d.ts`, Kotlin (158 files) |

## Release artefacts

Built by `sh agent-rs/build-release.sh` and `ARCH=aarch64 sh agent-rs/build-release.sh` into `agent-rs/dist/`:

| File | Size | SHA-256 |
|---|---|---|
| `helm-agent-x86_64-linux-musl` (static-pie, stripped) | 23,463,096 | `862a17fc50aaab0049e27499f0a9a9f9730234b816892570b28b6b9f6cdf0259` |
| `helm-agent-3.0.5-x86_64-linux-musl.tar.gz` | 9,449,413 | `58b4c8e77e8f383817e7ac5f63c03ff43480e1fa9bd68d1e7d3c7f70132b190b` |
| `helm-agent-aarch64-linux-musl` (static, stripped) | 18,511,072 | `a7284aa93e9561e9d4c855f334609fd5d0f7ec3fb1d08302fe7057af730949ef` |
| `helm-agent-3.0.5-aarch64-linux-musl.tar.gz` | 8,664,342 | `3cbc5bc5b3fe3be9688c87b49a7cc094743ba3b2b9e0183b616d493596f82fb9` |

Each tarball holds `helm-agent` (0755) and `helm-agent.service` (0644), owner 0. x86_64 builds in about 3
minutes; aarch64 is a native build in an emulated arm64 container and took 27 minutes on this machine. Checked on
the release binaries: `--version`, `--check` (exit 0, `check: ok`), `GET /health`, `GET /helm/` (index with
`no-cache`), hashed assets (`immutable`), `sw.js` and the manifest (`no-cache`), SPA fallback for
`/helm/server/42`, 404 JSON for `/helm/missing.png`, `/stats` still the API (401 unsigned), clean exit on SIGTERM.

## Routes

Every route the Android app calls is implemented (checked against the paths in `android/`). "Contract" is the
black-box suite: `test_matrix` checks every operation for who may call it (public, any phone, owner only) and that
the owner's request gets a documented status whose body matches the schema; the crate file checks behaviour.

| Route | Crate | Access | Implemented | Contract |
|---|---|---|---|---|
| `GET /audit` | access | owner | yes | pass (`test_matrix`, `test_access`) |
| `GET /capabilities` | access | signed | yes | pass (`test_matrix`, `test_access`) |
| `GET /certs` | watch | signed | yes | pass (`test_matrix`, `test_watch`) |
| `GET /containers` | apps | signed | yes | pass (`test_matrix`, `test_apps`) |
| `GET /containers/history` | apps | signed | yes | pass (`test_matrix`, `test_apps`) |
| `GET /coolify/{path}` | proxy | signed | yes | pass (`test_matrix`, `test_proxy`) |
| `POST /coolify/{path}` | proxy | signed | yes | pass (`test_matrix`, `test_proxy`) |
| `GET /db/{container}` | ops | owner | yes | pass (`test_matrix`, `test_ops`) |
| `POST /db/{container}/query` | ops | owner | yes | pass (`test_matrix`, `test_ops`) |
| `GET /devices` | access | owner | yes | pass (`test_matrix`, `test_access`) |
| `POST /devices/{action}` | access | owner | yes | pass (`test_matrix`, `test_access`) |
| `POST /disk/clean` | ops | owner | yes | pass (`test_matrix`, `test_ops`) |
| `GET /disk/preview` | ops | signed | yes | pass (`test_matrix`, `test_ops`) |
| `GET /dns` | watch | signed | yes | pass (`test_matrix`, `test_watch`) |
| `GET /dokploy/{procedure}` | proxy | signed | yes | pass (`test_matrix`, `test_proxy`) |
| `POST /dokploy/{procedure}` | proxy | signed | yes | pass (`test_matrix`, `test_proxy`) |
| `PUT /dokploy/{procedure}` | proxy | signed | yes | pass (`test_matrix`, `test_proxy`) |
| `GET /env/diff` | proxy | owner | yes | pass (`test_matrix`, `test_proxy`) |
| `GET /env/history` | proxy | owner | yes | pass (`test_matrix`, `test_proxy`) |
| `GET /events` | ops | signed | yes | pass (`test_matrix`, `test_ops`) |
| `GET /events/history` | ops | signed | yes | pass (`test_matrix`, `test_ops`) |
| `GET /geo` | shield | signed | yes | pass (`test_matrix`, `test_shield`) |
| `POST /geo/block` | shield | owner | yes | pass (`test_matrix`, `test_shield`) |
| `POST /geo/lowtrust` | shield | owner | yes | pass (`test_matrix`, `test_shield`) |
| `GET /health` | access | public | yes | pass (`test_matrix`, `test_access`) |
| `GET /host` | ops | signed | yes | pass (`test_matrix`, `test_ops`) |
| `GET /incidents` | watch | signed | yes | pass (`test_matrix`, `test_watch`) |
| `GET /logins` | access | owner | yes | pass (`test_matrix`, `test_access`) |
| `GET /logs/container/{name}` | apps | signed | yes | pass (`test_matrix`, `test_apps`) |
| `GET /logs/deployment` | apps | signed | yes | pass (`test_matrix`, `test_apps`) |
| `GET /logwatch` | apps | signed | yes | pass (`test_matrix`, `test_apps`) |
| `PUT /logwatch/settings` | apps | owner | yes | pass (`test_matrix`, `test_apps`) |
| `GET /mail` | watch | signed | yes | pass (`test_matrix`, `test_watch`) |
| `GET /mail/activity` | watch | signed | yes | pass (`test_matrix`, `test_watch`) |
| `GET /notes` | apps | signed | yes | pass (`test_matrix`, `test_apps`) |
| `POST /notes` | apps | owner | yes | pass (`test_matrix`, `test_apps`) |
| `POST /notify` | access | public | yes | pass (`test_matrix`, `test_access`) |
| `POST /pair/claim` | access | public | yes | pass (`test_matrix`, `test_access`) |
| `POST /pair/request` | access | public | yes | pass (`test_matrix`, `test_access`) |
| `GET /pair/status` | access | public | yes | pass (`test_matrix`, `test_access`) |
| `GET /probes` | web | signed | yes | pass (`test_matrix`, `test_web`) |
| `POST /reboot/cancel` | maint | owner | yes | pass (`test_matrix`, `test_maint`) |
| `POST /reboot/schedule` | maint | owner | yes | pass (`test_matrix`, `test_maint`) |
| `GET /schedules` | proxy | signed | yes | pass (`test_matrix`, `test_proxy`) |
| `GET /secrets/findings` | apps | owner | yes | pass (`test_matrix`, `test_apps`) |
| `GET /security` | web | signed | yes | pass (`test_matrix`, `test_web`) |
| `GET /security/live` | web | signed | yes | pass (`test_matrix`, `test_web`) |
| `GET /security/log` | web | owner | yes | pass (`test_matrix`, `test_web`) |
| `GET /shield` | shield | signed | yes | pass (`test_matrix`, `test_shield`) |
| `POST /shield/allow` | shield | owner | yes | pass (`test_matrix`, `test_shield`) |
| `POST /shield/ban` | shield | owner | yes | pass (`test_matrix`, `test_shield`) |
| `GET /shield/ip/{ip}` | shield | signed | yes | pass (`test_matrix`, `test_shield`) |
| `POST /shield/originlock` | shield | owner | yes | pass (`test_matrix`, `test_shield`) |
| `GET /shield/panic` | shield | signed | yes | pass (`test_matrix`, `test_shield`) |
| `POST /shield/panic` | shield | owner | yes | pass (`test_matrix`, `test_shield`) |
| `POST /shield/unban` | shield | owner | yes | pass (`test_matrix`, `test_shield`) |
| `GET /stats` | ops | signed | yes | pass (`test_matrix`, `test_ops`) |
| `GET /updates` | maint | signed | yes | pass (`test_matrix`, `test_maint`) |
| `POST /updates/install` | maint | owner | yes | pass (`test_matrix`, `test_maint`) |
| `PUT /updates/settings` | maint | owner | yes | pass (`test_matrix`, `test_maint`) |
| `GET /uptime` | watch | signed | yes | pass (`test_matrix`, `test_watch`) |
| `GET /vulns` | maint | signed | yes | pass (`test_matrix`, `test_maint`) |
| `PUT /vulns/autofix` | maint | owner | yes | pass (`test_matrix`, `test_maint`) |
| `POST /vulns/fix-host` | maint | owner | yes | pass (`test_matrix`, `test_maint`) |
| `POST /vulns/redeploy` | maint | owner | yes | pass (`test_matrix`, `test_maint`) |
| `POST /vulns/run` | maint | owner | yes | pass (`test_matrix`, `test_maint`) |
| `GET /watchdog` | ops | signed | yes | pass (`test_matrix`, `test_ops`) |
| `GET /watchdog/diff` | ops | owner | yes | pass (`test_matrix`, `test_ops`) |
| `GET /web` | web | signed | yes | pass (`test_matrix`, `test_web`) |
| `GET /web/host` | web | signed | yes | pass (`test_matrix`, `test_web`) |
| `GET /helm/...` (PWA, not in the API document) | agent | public | yes | pass (`skeleton.rs`, manual check of the release binary) |

Routes missing: none.

## Improvements over the Python agent

Operation

* One static executable (musl, no Python, no `python3-cryptography`, SQLite and TLS built in). It starts in
  milliseconds and needs nothing from the distribution.
* No CA store on the host (no `ca-certificates` package) no longer stops the agent from starting: https falls back
  to the bundled Mozilla roots, still verified (`crates/core/tests/no_ca_store.rs`).
* State files are only written when they change (`reboot.json`, `autofix.json` were rewritten on every pass).
* `helm-agent --version` and `helm-agent --check` (configuration, database, host tools, panels) for the installer
  and for support.
* Graceful stop: on SIGTERM it stops accepting, lets open requests finish (10 s) and stops background jobs (5 s).
* Hardened systemd unit (`packaging/helm-agent.service`): read-only system, capability bounding set, restart
  limits, `UMask=0077`. The Python unit had only a few of these.
* The PWA is served by the agent at `/helm/` (embedded), with the right cache headers: hashed assets are cached
  for a year, `index.html`, `sw.js` and the manifest are revalidated, unknown paths without an extension get
  `index.html`. Security headers on every PWA file (CSP with `frame-ancestors 'none'`, `nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`). It never shadows an API route.

Reliability

* Bounded everywhere: 256 KiB bodies, 64 request slots, connections (512 in all, 32 per address, 30 s to send
  the headers, idle keep-alive connections closed), live log streams (4 per phone, 16 in all), SSE queues (1024
  events per subscriber), command output (lines cut at 64 KiB, total capped), rate-limit tables.
* Every external command has a timeout and is killed when the request goes away (`kill_on_drop`); every HTTP
  call to Dokploy, Coolify, Stalwart or ipinfo has a total timeout and follows no redirect.
* Commands that print invalid UTF-8, `\r` progress lines or endless lines no longer break a pass or a stream:
  output is decoded lossily, `\r` ends a line, stdout and stderr keep their order.
* The read cache is single flight: concurrent misses run the command once.
* A panic in a handler is a 500 for that request, a panic in a background job is logged and the job goes on.
* One bad record no longer stops a whole pass or view. The crate ports fixed these Python crashes:
  * access: the logins view sorted on a `None` timestamp for a phone approved but never seen.
  * shield: `blocklist_ranges`, `stalwart_bans`, `ip_detail`, `selftest` and `f2b_bans` crashed on odd data
    or a missing `nft`; the saved firewall rules failed to write when `/etc/helm-agent` was missing.
  * web: one malformed access-log line stopped the traffic pass for good (the position was never saved) and
    failed `/web`, `/security/live` and `/security/log`; a locked fail2ban database was a 500 for the whole
    view; the visitor set grew without bound under a large DDoS.
  * apps: a `null` service id stored a note under the service `None`; a `logwatch.json` that is valid JSON but
    not an object was a 500.
  * proxy: `cron_check`, `env_pass` and `cron_late` stopped at the first bad record; `project.all` and
    `/schedules` were a 500 when Dokploy answered an odd shape.
  * watch: a mail-log line with an impossible date stopped inbound-mail monitoring for good; a hanging `dig`
    failed `/mail`.
  * maint: the first postpone of an overdue reboot was refused when both package hashes were unknown; Trivy
    reports with odd entries crashed the audit; the apt lock check could not see a lock held by the agent; a
    failed `systemctl reboot` left the follow-up flag set.
  * ops: one invalid byte in `outbox.jsonl` blocked every queued event for good; a JSON list as `database` was
    a 500; a deleted phone's open event stream got a second HTTP response written into it.
* `POST /updates/install` while updates are running answers `Updates are already running` at once.

API

* Invalid JSON bodies say what is wrong and where: `Invalid JSON body: expected value at line 3 column 3`
  (French: `Corps JSON invalide : ...`).
* Unsupported methods get the JSON error format (`501 {"error": "Unsupported method ('DELETE')"}`), not an
  HTML page.
* A typed OpenAPI 3.1 document generated from the code (`openapi.json`), with every status each route can
  return, and generated TypeScript and Kotlin clients.

Performance (below).

## Security findings fixed

Each has a regression test.

| # | Finding | Fix | Test |
|---|---|---|---|
| 1 | Revocation oracle: a revoked device id got `401 revoked` before its signature was checked, so anyone who knew an id (they appear in audit details and logs) could tell a revoked phone from an unknown one and probe the device table. | The signature is verified first; `revoked` is only answered to a request signed by that phone's key. | `crates/core/tests/http.rs` `unknown_and_revoked_devices` (impostor gets `bad signature`); contract `test_auth` |
| 2 | Read-only SQL guard bypass: PostgreSQL `U&"\0070g_terminate_backend"` (Unicode-escaped identifiers and strings) passed the `/db/{container}/query` blocklist. | `U&` identifiers and strings are refused like the functions they spell. | `crates/ops` `sql_guard` cases |
| 3 | Process exhaustion through log streams: every `GET /logs/container/{name}` and `/logs/deployment` spawns a follower; a phone could open hundreds. | 4 live log streams per phone, 16 in all; past that `503 Too many live connections`. The permit lives as long as the stream. | `crates/core/src/sse.rs` `log_streams_are_capped_per_phone_and_in_all` |
| 4 | File-descriptor exhaustion: connections were not capped; idle keep-alive or slow-header connections could take every descriptor. | 512 connections in all, 32 per address (loopback and the local proxy exempt), 30 s to send the headers, idle keep-alive closed. | `crates/core/src/app.rs` `conn_tests` |
| 5 | A revoked phone kept a quiet container log stream: revocation was only checked when a line arrived. | Re-checked after every 30 s of silence; the stream ends on shutdown too. | `crates/apps/tests/logs.rs` |
| 6 | Unbounded memory through command output: one endless line (no newline) from `docker logs` or a host tool grew without limit. | Lines cut at 64 KiB, lossy decoding, one pipe for stdout and stderr. | `crates/core/src/runner.rs` `endless_lines_are_cut`, `merged_streams_keep_order_and_decode_lossily` |
| 7 | `PUT /dokploy/<procedure>` skipped the field allowlist and the audit row (Python bug): a phone could change any field of `application.update`. | PUT is checked and audited like POST; documented in `openapi.json`. | contract `test_proxy::test_put_is_checked_like_post`, `test_matrix[dokploy_put]` |
| 8 | PWA framing and sniffing. | CSP with `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`. | `crates/agent/src/pwa.rs` `cache_headers_by_kind`, `skeleton.rs` |
| 9 | Service privileges: the Python unit ran as root with the whole file system writable. | `packaging/helm-agent.service`: `ProtectSystem=strict` with a short write list, capability bounding set, `NoNewPrivileges`, address families, `UMask=0077`. | reviewed; needs a real host (see "What remains") |

Kept from the port: constant-time comparison of the pairing code and hook secret, ECDSA P-256 with low-S
normalisation, nonce replay table, clock-skew window, `/notify` only from a local, non-forwarded peer,
forwarded addresses trusted only from loopback or the local proxy, `unsafe` forbidden, no `unwrap`/`expect`/
`panic` outside tests.

## Performance

Release binary `dist/helm-agent-x86_64-linux-musl`, measured by `contract/tools/bench.py`
(`HELM_CONTRACT_BIN=agent-rs/dist/helm-agent-x86_64-linux-musl sh contract/run.sh bench`) on loopback inside the
contract container (Docker Desktop, Windows host). Times include the Python client (connection set-up and, for
`/stats`, ECDSA signing).

| Measure | Value |
|---|---|
| Binary size (static, stripped, PWA embedded) | 23,217,080 bytes (22.1 MiB); tarball 9.3 MB |
| RSS idle (3 s after start) | 17.4 MiB (17,788 KiB) |
| RSS after the run below | 17.9 MiB (18,308 KiB) |
| `GET /health`, new connection each (n=500) | p50 0.50 ms, p90 0.61 ms, p99 0.82 ms, max 1.4 ms |
| `GET /stats` signed, new connection each (n=280) | p50 0.85 ms, p90 1.13 ms, p99 1.81 ms, max 18.4 ms (first, cold cache) |
| `GET /health`, one keep-alive connection (n=500) | p50 0.15 ms, p90 0.20 ms, p99 0.69 ms |

The Python agent was not measured side by side (its launcher is gone with the Python mode); a CPython process
with `cryptography` loaded starts at about 30 MB RSS and serves one request per thread.

## Breaking changes for the Android app

The signing scheme and headers (`X-Helm-Device`, `X-Helm-Time`, `X-Helm-Nonce`, `X-Helm-Signature`, message
`METHOD\ntarget\ntime\nnonce\nsha256(body)`), the pairing flow, the `{"error": msg}` shape and every route and
response field the app reads are unchanged. What changed on the wire:

| # | Where | Before (Python) | After (Rust) | App impact |
|---|---|---|---|---|
| 1 | Any request with a body that is not valid JSON | `400 {"error": "Expecting value: line 1 column 1 (char 0)"}` (Python `json` wording) | `400 {"error": "Invalid JSON body: expected value at line 1 column 1"}` (French: `Corps JSON invalide : ...`) | none: the app sends valid JSON and shows `error` as text |
| 2 | Invalid or empty `Content-Length` | invalid: `400 {"error": "Bad Content-Length"}`; empty: read as 0 | bare `400` from the HTTP parser, no JSON body | none: OkHttp always sends a valid length |
| 3 | Request from a revoked phone with a wrong signature | `401 {"error": "revoked"}` | `401 {"error": "bad signature"}`; `revoked` only when the signature is valid | none for a real phone: it signs with its own key, so it still gets `revoked` |
| 4 | Live log streams (`/logs/container/{name}`, `/logs/deployment`) | unlimited | `503 {"error": "Too many live connections"}` past 4 per phone or 16 in all | the app opens one at a time; on 503 it shows the error |
| 5 | Connections | unlimited | past 512 in all or 32 from one address (not via the local proxy), the new connection is closed | none in normal use |
| 6 | `PUT /dokploy/<procedure>` | field allowlist and audit skipped | `403 {"error": "These fields cannot be changed from the app: <fields>"}` for disallowed fields; audited | none: the app sends POST for its writes |
| 7 | Event and log streams (`text/event-stream`) | raw bytes until the connection closes | `Transfer-Encoding: chunked` (same SSE lines) | none: OkHttp de-chunks transparently |
| 8 | Unsupported method (`DELETE`, `PATCH`...) | HTML 501 page | `501 {"error": "Unsupported method ('DELETE')"}` (`HEAD`: 501 without a body) | none: the app does not use them |
| 9 | `/helm/` | 404 | the PWA | none |

Documentation-only fixes (the wire was already like this; the OpenAPI document and generated clients now say
so): `Uptime.since` is an integer (unix seconds), `ScheduleBody.at` is a unix time or an ISO string, probe and
uptime `days` are integers, `Ban.evidence` is optional, Dokploy/Coolify passthrough bodies are free-form JSON
with a `default` response.

## What remains

* The benchmark ran on x86_64 only. The hermetic installer test suite runs on x86_64 only: under user-mode QEMU,
  arm64 `nft` and `ip` cannot open netlink sockets, so arm64 is covered by a real VM instead (see Verification).
* Optional site scripts (`/usr/local/sbin/perimeter-ban`, `perimeter-unban`, `stalwart-ban-sync`) are not
  installed by Helm and were not tested. If one writes outside `ReadWritePaths` on a real server,
  `journalctl -u helm-agent` shows `Read-only file system`; add its path with a `-` prefix in a drop-in
  (`/etc/systemd/system/helm-agent.service.d/override.conf`).
* The Android changes (server-unreachable alert, battery-optimisation request, atomic save of the ML baselines)
  shipped in the v2.3 release (APK only, versionCode 5, same signing key as 2.2).
* 3.0.1 (agent and APK together, APK versionCode 6, versionName 3.0.1): see "3.0.1" below.
* App and agent share one "latest release" channel. The app offers an update when the latest tag is newer than
  its own `versionName`, and the agent's auto-update installs that tag's tarballs when they are newer than its
  version. So the next release that carries an agent (3.0.1 or later) must also carry an APK whose
  `versionName` is at least that tag. Otherwise the app shows an update banner that never goes away.
* Servers on the 2.x (Python) agent upgrade by running `install.sh` once: the 2.x auto-update script cannot
  install the binary release (it finds no `HELM_SHA256` and stops without changing anything).
* Binary size: 22 MiB is mostly reqwest/rustls/aws-lc, hickory DNS and the embedded PWA. `opt-level = "s"` would
  save a few MB at some speed cost; not done.
* The Android app could adopt the generated Kotlin client (`agent-rs/clients/kotlin`); not required.

## 3.0.5

Agent protections, and a new Android signing key.

| Change | Detail |
|---|---|
| Operators are never banned | Every ban-watcher round lifts an automated ban (fail2ban jail, CrowdSec scenario on that exact address) that reached an operator: an address in `{perimeter}/operators.txt` (recent SSH key logins, written by the host's own timer) or an owner phone seen in the last hour. A phone's address alone lifts only web-scan bans (`traefik-*` jails, CrowdSec http-probing/crawl/sensitive-files/bad-user-agent); SSH, recidive and brute-force bans need a key login from that address. A deliberate ban (Helm's table, manual table, Helm or hand-made CrowdSec decision, a range decision) is never lifted: `operator_banned` alert instead. If a source cannot be read, nothing is lifted. |
| Life-ban judge | `judge_pass` (every 60 s) bans permanently only on evidence a browser cannot produce: a dedicated attack tool's User-Agent (zgrab, nuclei, sqlmap, …) on a path no real site serves (`.env`, `.git`, phpunit, traversal, `/etc/passwd`, backup archives). Generic clients (curl, python-requests, Go) and browser headers never count. Skips operators, owner networks and every address `ban_protected` refuses (phones, server, Cloudflare, private, never-blocked countries). `Cf-Ipcountry` is trusted only from Cloudflare edges. |
| Exposure alerts | An attack path answered 2xx raises one alert per known site (routed hosts only) per hour, at most five per pass. |
| New signing key | The release key was lost: 3.0.5 is signed with a new one (`CN=Helm`, SHA-256 `14e9e675…`). Android refuses it as an update to 3.0.4: uninstall the app, install 3.0.5, pair the phone again. |

Unit tests of the touched crates 378/378; contract suite 539/539 on the x86_64 release binary; Android unit tests pass.

## 3.0.4

Android app only (the agent is unchanged; its tarballs ship because app and agent share GitHub's latest release).

| Problem | Fix |
|---|---|
| The phone never offered 3.0.2 or 3.0.3 | The Home banner asked GitHub once per process: Android keeps the app in memory for days, so a release published after the app started was never seen, and a failed ask (offline) was never retried. `data/Releases.kt` now asks at most every 30 minutes while Home is visible and retries a failed ask a minute later. It reads the tag from the `github.com/<repo>/releases/latest` redirect instead of api.github.com (60 calls per hour per IP, which a carrier's shared address can exhaust). `ReleasesTest` covers the tag parsing and version order. |
| Demo mode crashed on Android 10-13 | `Demo.kt` used `LocalDate.ofInstant` (API 34; minSdk is 29) for date stamps in the demo data; it now uses `Instant.atZone().toLocalDate()`. |

Checked on the emulator: a build labelled 3.0.0 showed "Helm 3.0.3 available"; started with the network off, the
banner appeared about 50 s after the network came back, without a restart. Unit tests 52/52.

## 3.0.3

Vite inlined the small font subsets (Geist Mono cyrillic-ext, vietnamese, symbols; some Schibsted Grotesk ranges)
as `data:` URLs, which the CSP refuses (`font-src 'self'` in the page, `default-src 'self'` in the agent's header):
the browser console showed one error per subset. `vite.config.ts` now never inlines fonts
(`build.assetsInlineLimit`), so they are hashed files under `assets/`; the CSP stays strict. `tests/build.test.ts`
checks the setting and that the last build's CSS has no `data:font`. Checked on the e2e server: no font error after
a reload. The embedded browser pane of the Claude desktop app refuses every service worker (any script, any scope);
real Chrome registers `sw.js` behind a Traefik `/helm` route and the page is controlled.

## 3.0.2

The web app was unreachable behind the installer's own routes. Traefik (`stripPrefix`) and Caddy (`handle_path`)
remove `/helm` before the agent sees the request, so `https://<domain>/helm/` arrived as an unsigned `GET /` and
got the API's 401; the agent only served the web app under `/helm/`.

| Problem | Fix |
|---|---|
| `https://<domain>/helm/` answered 401 | A request carrying `X-Forwarded-Prefix: /helm` (Traefik sets it; the Caddy route now sends it) gets the web app for `/` and `/index.html`, for a file of the build, and for a page load (`Sec-Fetch-Mode: navigate` or `Accept: text/html`, no extension) — unsigned GETs only. Signed calls, POSTs, missing assets and everything else still go to the API. The shell then carries `<meta name="helm-prefix" content="/helm">`. |
| The web app's calls would have hit `/stats`, not `/helm/stats` | The PWA reads that meta tag (checked: a path of safe segments, no `..`) and sends every call, typed, raw and SSE, under the prefix; the signature still covers the path without it, as the agent sees it. |

Direct access (`http://<ip>:9311/helm/`) is unchanged and its shell has no meta tag.

Checked on the e2e server (Traefik `stripPrefix /helm` in front of the 3.0.2 release binary): `/helm/`, deep links
(`/helm/server/devices`, `/helm/shield`), assets, `sw.js` and the manifest load; an unsigned `/helm/stats` is still
401. A browser paired through `/helm/pair/*`, was approved from the Android app, then made signed calls (`/stats`,
`/host`, `/shield`, `/dokploy/project.all`, ...) and read the `/events` stream, all 200; reloading `/helm/shield`
gave the app, while the app's own signed `GET /helm/shield` got JSON.

## 3.0.1

Found by driving the debug APK on an emulator against a real agent and a real Dokploy 0.31.7 (a Debian 12 container
with systemd and Docker Swarm), not against fakes:

| Problem | Fix |
|---|---|
| Nothing could be deleted from the phone | Owner-only `application.delete`, `compose.delete` (the app always sends `deleteVolumes: false`), `<db>.remove` and `project.remove` in the proxy allowlist, each limited to its id field(s). The app has Delete on a service and Delete project on an empty project, both behind a hold-to-confirm sheet. |
| Databases always looked stopped, and their Restart, Logs and container dots did nothing | Dokploy 0.31 `project.all` has no `appName` and no database status: the app fills `appName` from `<kind>.one` (cached) and takes a database's status from its running container. |
| Databases had no Start or Stop | Start, Stop and Restart rows for databases. |
| No Start all / Stop all for a project | On the project card, Stop all behind a confirmation. |
| Statuses went stale after an action | Service and Apps screens refresh after each action and every 10 s / 15 s while visible. |
| "Not found" after Hold to patch | The phone talked to a 2.x (Python) agent that has no `/vulns/fix-host`. A 404 from the agent is now "This server runs an older Helm agent that cannot do this", with the install command. |
| Crashes: an exception other than `ApiError` (parse errors, keystore errors, bad URL) escaped a coroutine | `Net.send` turns any `RuntimeException` into an `ApiError`; every screen action and loader also catches `Exception` (cancellation rethrown) and records it with `Diag.note`. |
| The vulnerability Scan button was unreachable before the first scan | Shown when no scan has run. |
| Env: the keyboard's enter key did not move from Name to Value; a first variable was saved after an empty line | Single-line fields use `ImeAction.Next`; an empty env starts with no lines. |
| "0 / 0 Running" in green with no service | Neutral count and Idle when nothing runs. |

Live check (`scratchpad` script `live.py`, reusing `contract/helmc` signing and `openapi.json` validation): a device
paired through `/pair/request` and approved from the app; 28 GET routes answered 200 and every body matched
`openapi.json`; the 6 owner-only routes answered 403 to the member; the member got 403 for the new deletes and
`/vulns/fix-host`; `user.remove` stays refused. Emulator flows passed: pair, Start all / Stop all, database
start/restart/delete, compose logs, env add, redeploy, delete app, delete compose stack, delete project, scan and
Hold to patch (apt upgraded 6 packages on the server). The generated Kotlin client (`clients/kotlin`) is still not
used by the app: the app has its own models, which these runs exercised.

## Verification (2026-12-03)

| Check | Result |
|---|---|
| Contract suite, x86_64 release binary | 535/535 |
| Contract suite, aarch64 release binary (QEMU user mode) | 535/535 in 19 min |
| Installer tests, x86_64 | 7/7 modules, 447/447 statements |
| Public one-liner on Debian 12 x86_64 with systemd | rc 0, 3.0.0 active, `/health` 200, `/helm/` 200, unsigned `/stats` 401 |
| Public one-liner on a Debian 12 arm64 VM (`qemu-system-aarch64`, kernel 6.1) | rc 0, aarch64 ELF installed, 3.0.0 active, 0 restarts, `helm.db` 0600 |
| Host operations under `ProtectSystem=strict`, x86_64 and arm64 (pair, then ban/unban in nftables, lockdown on/off, reboot timer schedule/cancel, settings, notes, 17 read routes) | 32/32 on each; no `Read-only`, `Permission denied` or `Operation not permitted` in the journal |
| Generated Kotlin client (`clients/kotlin`), Gradle 9.9 / JDK 21 | compiles (457 classes) |
| Android app, AGP 9.5.1 / SDK 37 / JDK 21 (`:app:assembleDebug :app:testDebugUnitTest`) | builds; 50/50 unit tests in 8 suites. One test failed first: `File.renameTo` does not replace an existing file on Windows, so the ML baseline save was lost silently; `Anomaly.kt` and `Triage.kt` now use an atomic `Files.move` |

## Installer (done)

`install/install.sh` installs this binary:

* `release()` picks `helm-agent-<version>-<x86_64|aarch64>-linux-musl.tar.gz` from `uname -m` and the matching
  pinned hash (`HELM_SHA256_X86_64`, `HELM_SHA256_AARCH64`); other architectures are refused before any change.
  `HELM_URL` with `HELM_SHA256` installs another tarball.
* `install_agent()` extracts `helm-agent` and `helm-agent.service`, and refuses a binary that does not run here
  (`--version`) or fails `--check` (run with umask 077, its output shown), before it replaces anything.
* `python3` and `python3-cryptography` are no longer installed. The unit is `agent-rs/packaging/helm-agent.service`
  (the tarball's copy is the one installed).
* The auto-update script fetches the tarball for its architecture, reads the hash pinned for it, runs `--check`,
  and keeps the backup, the two `/health` probes and the rollback.
* `helm-release.sh` builds the PWA and both binaries, pins both hashes and uploads both tarballs.
