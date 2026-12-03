# Ownership

Historical: who edited what while the Python agent (`agent/helm_agent.py`, removed on 2026-12-03) was ported in
parallel, and where each Python function went. Kept to trace a behaviour back to its origin; the code and
`STATUS.md` are current.

## Crate -> owner

| Directory | Crate | Owner | Python area |
|---|---|---|---|
| `Cargo.toml`, `Cargo.lock`, `clippy.toml`, `rustfmt.toml`, `dev.sh`, `Dockerfile.dev`, `build-release.sh`, `gen.sh`, `*.md`, `openapi.json` | workspace | architect / integrator | - |
| `crates/core` | `helm-core` | architect / integrator (changes through `core_requests`) | HTTP shell, auth, DB, events, cache, rate limits, runner, clients, i18n, geo index, access log |
| `crates/agent` | `helm-agent` (bin + lib) | architect / integrator | `main`, `serve`, `warmer` wiring, PWA embedding |
| `crates/access` | `helm-access` | agent `access` | pairing, devices, logins, audit, `/health`, `/notify`, `/capabilities`, housekeeping, CLI `reset` |
| `crates/shield` | `helm-shield` | agent `shield` | nftables (geo, panic, bans, agent port, perimeter), fail2ban, CrowdSec, Stalwart bans, `emit`, CLI `selftest` |
| `crates/web` | `helm-web` | agent `web` | security overview, live attackers, security log, probes, traffic and threat passes, per-site stats |
| `crates/apps` | `helm-apps` | agent `apps` | containers, container history, logs SSE, notes, logwatch, secrets in logs |
| `crates/proxy` | `helm-proxy` | agent `proxy` | Dokploy and Coolify passthrough and redaction, schedules and cron checks, env watchdog |
| `crates/watch` | `helm-watch` | agent `watch` | uptime monitor, incidents, certificates, docker events, mail (Stalwart), DNS |
| `crates/maint` | `helm-maint` | agent `maint` | apt updates, reboot planning, `reboot-if-safe`, Trivy scans, autofix |
| `crates/ops` | `helm-ops` | agent `ops` | stats, host, events SSE and history, config watchdog, networks, disk cleanup, Postgres browser, outbox |
| `pwa/` | (web app) | agent `pwa` | the PWA; consumes `pwa/src/api/schema.d.ts` (generated, do not edit) |
| `clients/kotlin/` | (generated) | nobody: `gen.sh` output | Kotlin client for `android/` |
| `tests-e2e/` (to create) | black-box parity suite | agent `parity` | runs `agent/tests` scenarios against the Rust binary (`HELM_ROOT`, fake tools on PATH) |

Dependency direction (no cycles): `core <- apps <- {proxy, watch}`, `watch <- shield <- web`,
`{apps, proxy, web} <- maint`, `shield <- access`, `{apps, proxy} <- ops`, everything `<- agent`.
A crate may call a lower crate's `pub fn`; anything a higher crate needs from a lower one is a request to that
crate's owner. Cross-crate functions already declared (stubs): `apps::containers_cached`,
`proxy::projects_with_app_names`, `watch::routed_hosts`, `watch::dns_cached`, `web::traffic_by_slot`,
`shield::{firewall_refresh, firewall_refresh_hook, geo_applied, perimeter_state, panic_state, f2b_bans, f2b_jails,
crowdsec_state, firewall_banned, agent_port_state, ssh_lock_entries, crowdsec_decisions, crowdsec_alerts,
cscli_cmd, selftest_cli, startup}`, `access::{is_claimed, reset_cli, startup}`, `maint::{reboot_if_safe,
service_owners, startup}`, `ops::startup`.

## Rules for module owners

* Edit only your crate. Never edit `helm_agent.py`, `agent/tests/`, `install/`, `android/`, `site/`.
* Build and test only through Docker: `sh agent-rs/dev.sh <your-crate-name> test -p helm-<crate>` (your own target
  volume), and before handing back `sh agent-rs/dev.sh <name> clippy -p helm-<crate> --all-targets -- -D warnings`.
* Keep the route paths, methods, `operationId`s and DTO names of the stubs. DTO names are global in the OpenAPI
  document: prefix new ones with your area if they could collide. Changing a DTO changes the clients: say so in your
  report; the integrator runs `gen.sh`.
* Every dependency you may need is already in your `Cargo.toml` (so `Cargo.lock` never changes in parallel). Need
  another crate: ask (`core_requests`).
* Need something in core (a helper, an extractor, a constant): ask with the exact signature; meanwhile keep a
  private copy in your crate.
* No `unwrap`/`expect`/`panic!`/indexing that can panic outside tests; `#![forbid(unsafe_code)]` is workspace-wide.
  Every external command through `state.runner` with a timeout. Every input bounded. Secrets compared with
  `subtle::ConstantTimeEq`.
* Port the Python tests listed for your crate below into Rust tests (`helm_core::testing::{TestApp, FakeRunner,
  TestDevice}`); keep their names recognisable.

## Routes -> crate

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

PWA routes (crate `agent`, not in OpenAPI): `GET /helm`, `GET /helm/`, `GET /helm/{*path}`. Unknown routes: core `app::fallback`.

## Python function -> crate

Every `def` in `helm_agent.py` (inner functions included).

| Python function | line | crate | note |
|---|---|---|---|
| `env_list` | 15 | core |  |
| `db` | 98 | core |  |
| `init_db` | 104 | core |  |
| `audit` | 136 | core |  |
| `housekeeping` | 141 | access |  |
| `load_json` | 155 | core |  |
| `save_json` | 163 | core |  |
| `publish` | 178 | core |  |
| `outbox_send` | 197 | core |  |
| `notice_once` | 216 | core |  |
| `alert_once` | 226 | core |  |
| `clear_alerts` | 234 | core |  |
| `run` | 241 | core |  |
| `cached` | 251 | core |  |
| `refresh` | 262 | core | inner function of `cached()` |
| `warmer` | 273 | agent | split: each crate has a `warm_<crate>` job (8 s) for its own cache keys |
| `is_claimed` | 286 | access |  |
| `rotate_code` | 291 | access |  |
| `code_pass` | 301 | access |  |
| `claim_locked` | 316 | access |  |
| `claim_failed` | 322 | access |  |
| `current_code` | 333 | access |  |
| `parse_pubkey` | 344 | access |  |
| `pair_body` | 355 | access |  |
| `expire_requests` | 362 | access |  |
| `fingerprint` | 367 | access |  |
| `rate_ok` | 372 | core |  |
| `meminfo` | 391 | ops |  |
| `net_bytes` | 400 | ops |  |
| `sampler` | 412 | ops |  |
| `cpu` | 414 | ops | inner function of `sampler()` |
| `sample_history` | 435 | ops |  |
| `disk_full_in_days` | 452 | ops |  |
| `stats` | 465 | ops |  |
| `percent` | 476 | core |  |
| `size_bytes` | 483 | core |  |
| `inspect_all` | 491 | core |  |
| `containers` | 496 | apps |  |
| `top_consumers` | 521 | ops |  |
| `host` | 564 | ops |  |
| `updates` | 568 | ops | inner function of `host()` |
| `docker_disk` | 581 | ops | inner function of `host()` |
| `countries_meta` | 614 | core |  |
| `zone_path` | 618 | core |  |
| `ip_or_none` | 622 | core |  |
| `net_or_none` | 633 | core |  |
| `is_public` | 646 | core |  |
| `write_zone` | 651 | shield |  |
| `geo_refresh` | 674 | shield |  |
| `load_geo` | 689 | shield |  |
| `local_country` | 710 | core |  |
| `zones_loaded` | 722 | core |  |
| `country` | 726 | core |  |
| `f2b_bans` | 748 | shield |  |
| `stalwart_call` | 783 | core |  |
| `stalwart_bans` | 792 | shield |  |
| `nft_count` | 811 | shield |  |
| `ignore_list` | 821 | core |  |
| `allowed_ips` | 836 | core |  |
| `zone_size` | 841 | shield |  |
| `shield` | 849 | shield |  |
| `ip_detail` | 868 | shield |  |
| `postgres_container` | 898 | ops |  |
| `psql` | 910 | ops |  |
| `db_info` | 923 | ops |  |
| `db_query` | 943 | ops |  |
| `query_rows` | 958 | ops |  |
| `old_psql_rows` | 974 | ops |  |
| `ssh_logins` | 997 | access |  |
| `logins` | 1006 | access |  |
| `login_watcher` | 1022 | access |  |
| `geo_config` | 1046 | shield |  |
| `blocked_codes` | 1050 | shield |  |
| `zone_ranges` | 1057 | shield |  |
| `nft_set` | 1068 | shield |  |
| `collapse` | 1075 | core |  |
| `phone_ips` | 1080 | core |  |
| `trusted` | 1089 | shield |  |
| `nft_load` | 1100 | shield |  |
| `nft_table_live` | 1106 | shield |  |
| `nft_drop_table` | 1113 | shield |  |
| `geo_apply` | 1121 | shield |  |
| `geo_rules` | 1131 | shield |  |
| `nft_elements` | 1149 | shield |  |
| `geo_applied` | 1162 | shield |  |
| `perimeter_paths` | 1174 | shield |  |
| `perimeter_state` | 1180 | shield |  |
| `perimeter_set` | 1189 | shield |  |
| `unproxied_hosts` | 1214 | web |  |
| `geo_overview` | 1222 | shield |  |
| `bump` | 1226 | shield | inner function of `geo_overview()` |
| `ssh_lock_apply` | 1252 | shield |  |
| `firewall_refresh` | 1279 | shield |  |
| `geo_watcher` | 1297 | shield |  |
| `panic_state` | 1317 | shield |  |
| `panic_expiry` | 1323 | shield |  |
| `panic_apply` | 1334 | shield |  |
| `panic_rules` | 1348 | shield |  |
| `panic_watcher` | 1358 | shield |  |
| `supervise` | 1371 | core |  |
| `must` | 1382 | core |  |
| `cscli_cmd` | 1392 | shield |  |
| `cscli_json` | 1399 | shield |  |
| `f2b_jails` | 1404 | shield |  |
| `f2b_jails_of` | 1416 | shield |  |
| `crowdsec_decisions` | 1421 | shield |  |
| `crowdsec_state` | 1431 | shield |  |
| `f2b_available` | 1452 | shield |  |
| `firewall_banned` | 1456 | shield |  |
| `firewall_has` | 1470 | shield |  |
| `ban_table_rules` | 1477 | shield |  |
| `ban_element` | 1484 | shield |  |
| `ban_reconcile` | 1493 | shield |  |
| `manual_bans` | 1509 | shield |  |
| `is_allowed` | 1517 | core |  |
| `ban_protected` | 1522 | shield |  |
| `ban_state` | 1539 | shield |  |
| `ban` | 1549 | shield |  |
| `unban` | 1572 | shield |  |
| `add_ignoreip` | 1596 | shield |  |
| `allow` | 1631 | shield |  |
| `emit` | 1653 | shield |  |
| `ban_watcher` | 1677 | shield |  |
| `f2b_keys` | 1678 | shield | inner function of `ban_watcher()` |
| `exposure` | 1714 | web |  |
| `gwbridge_ips` | 1745 | shield |  |
| `bridge_ips` | 1756 | shield |  |
| `agent_firewall_pass` | 1769 | shield |  |
| `agent_port_state` | 1796 | shield |  |
| `web_rejections` | 1814 | web |  |
| `host_ips` | 1847 | core |  |
| `owner_networks` | 1851 | core |  |
| `near_owner` | 1865 | core |  |
| `access_by_ip` | 1869 | web |  |
| `live_attackers` | 1898 | web |  |
| `threat_pass` | 1927 | web |  |
| `security_log` | 1955 | web |  |
| `security` | 1978 | web |  |
| `safe` | 1979 | web | inner function of `security()` |
| `service_states` | 1996 | watch |  |
| `http_check` | 2019 | watch |  |
| `cert_expiry` | 2033 | watch |  |
| `uptime_pass` | 2045 | watch |  |
| `uptime_monitor` | 2083 | watch |  |
| `uptime` | 2087 | watch |  |
| `docker_events` | 2105 | watch |  |
| `dokploy_kind` | 2133 | access | classifies `/notify` payloads |
| `never_sent` | 2143 | core |  |
| `dokploy` | 2149 | core |  |
| `coolify` | 2178 | core |  |
| `redact` | 2193 | proxy |  |
| `proxy_view` | 2202 | proxy |  |
| `audit_detail` | 2212 | proxy |  |
| `capabilities` | 2223 | access |  |
| `projects_with_app_names` | 2238 | proxy |  |
| `lookup` | 2249 | proxy | inner function of `projects_with_app_names()` |
| `containers_with_app_names` | 2259 | proxy |  |
| `ev` | 2310 | core |  |
| `human` | 2314 | core |  |
| `percentile` | 2323 | core |  |
| `task_name` | 2330 | core |  |
| `line_at` | 2334 | core |  |
| `every` | 2338 | core |  |
| `rule_hosts` | 2348 | watch |  |
| `routed_hosts` | 2353 | watch |  |
| `cloudflare_ranges` | 2366 | core |  |
| `cf_networks` | 2378 | core |  |
| `access_log` | 2382 | core |  |
| `header` | 2387 | core |  |
| `real_ip` | 2392 | core |  |
| `in_networks` | 2398 | core |  |
| `server_ip` | 2406 | core |  |
| `resolve` | 2411 | core |  |
| `access_lines` | 2418 | core |  |
| `banned_ips` | 2448 | shield |  |
| `blocklist_ranges` | 2462 | shield |  |
| `ip_blocked` | 2492 | shield |  |
| `count_real` | 2503 | web |  |
| `traffic_pass` | 2529 | web |  |
| `new_lines` | 2539 | web |  |
| `backup_slots` | 2560 | proxy |  |
| `slot_name` | 2581 | maint |  |
| `quiet_profile` | 2585 | maint |  |
| `next_slot` | 2608 | maint |  |
| `real_recent` | 2613 | maint |  |
| `apt_pending` | 2618 | maint |  |
| `rb_load` | 2629 | maint |  |
| `rb_save` | 2633 | maint |  |
| `required_hash` | 2645 | maint |  |
| `deadline` | 2654 | maint |  |
| `reboot_final` | 2659 | maint |  |
| `stop_timer` | 2664 | maint |  |
| `unit_active` | 2671 | maint |  |
| `timer_active` | 2675 | maint |  |
| `timer_time` | 2679 | maint |  |
| `outbox` | 2684 | core | `STATE/outbox.jsonl` append, used by reboot-if-safe (maint) and re-published by ops `outbox_pass` |
| `outbox_pass` | 2690 | ops |  |
| `reboot_reason` | 2707 | maint |  |
| `join` | 2715 | maint | inner function of `reboot_reason()` |
| `reboot_status` | 2724 | maint |  |
| `updates_center` | 2739 | maint |  |
| `host_command` | 2746 | maint |  |
| `updates_job` | 2762 | maint |  |
| `clear_stale_updates_flag` | 2798 | maint |  |
| `updates_install` | 2808 | maint |  |
| `vuln_fix_host` | 2818 | maint |  |
| `schedule_timer` | 2827 | maint |  |
| `reboot_schedule` | 2849 | maint |  |
| `reboot_cancel` | 2863 | maint |  |
| `set_auto_reboot` | 2884 | maint |  |
| `reboot_plan_pass` | 2894 | maint |  |
| `apt_locked` | 2938 | maint |  |
| `deploy_running` | 2948 | maint |  |
| `reboot_busy` | 2964 | maint |  |
| `load_env_file` | 2969 | core |  |
| `reboot_if_safe` | 2980 | maint |  |
| `reboot_decide` | 2994 | maint |  |
| `verdict` | 3001 | maint | inner function of `reboot_decide()` |
| `reboot_followup` | 3052 | maint |  |
| `unattended_status` | 3103 | maint |  |
| `needrestart_status` | 3126 | maint |  |
| `trivy_run` | 3132 | maint |  |
| `scan_findings` | 3145 | maint |  |
| `running_containers` | 3159 | maint |  |
| `svc_key` | 3164 | maint |  |
| `service_owners` | 3168 | maint |  |
| `owner_of` | 3185 | maint |  |
| `image_repo` | 3194 | maint |  |
| `critical_keys` | 3198 | maint |  |
| `audit_start` | 3202 | maint |  |
| `audit_pass` | 3215 | maint |  |
| `audit_run` | 3221 | maint |  |
| `scan` | 3234 | maint | inner function of `audit_run()` |
| `in_quiet_window` | 3278 | maint |  |
| `autofix_save` | 3283 | maint |  |
| `autofix_settings` | 3291 | maint |  |
| `autofix_pass` | 3310 | maint |  |
| `service_hosts` | 3337 | maint |  |
| `http_status` | 3348 | maint |  |
| `deploy_state` | 3358 | maint |  |
| `service_container_ids` | 3370 | maint |  |
| `wait_healthy` | 3375 | maint |  |
| `redeploy` | 3393 | maint |  |
| `vuln_redeploy` | 3403 | maint |  |
| `autofix_one` | 3419 | maint |  |
| `diff_counts` | 3461 | ops |  |
| `config_pass` | 3470 | ops |  |
| `watchdog_list` | 3503 | ops |  |
| `watchdog_diff` | 3519 | ops |  |
| `version` | 3521 | ops | inner function of `watchdog_diff()` (ops) and of `env_diff()` (proxy) |
| `networks` | 3552 | ops | only computed by the warmer (`networks`, 60 s): publishes `network_exhausting` |
| `incidents` | 3577 | watch |  |
| `disk_preview` | 3620 | ops |  |
| `images` | 3626 | ops | inner function of `disk_preview()` |
| `disk_clean` | 3640 | ops |  |
| `certs` | 3670 | watch |  |
| `dns_check` | 3695 | watch |  |
| `task_stats` | 3706 | apps |  |
| `sample_containers` | 3710 | apps |  |
| `memory_history` | 3722 | apps |  |
| `container_history` | 3730 | apps |  |
| `new_site` | 3738 | web |  |
| `aggregate_web` | 3742 | web |  |
| `web_stats` | 3792 | web |  |
| `parse_env` | 3796 | proxy |  |
| `secret_sample` | 3805 | apps |  |
| `mask` | 3810 | proxy |  |
| `env_pass` | 3814 | proxy |  |
| `env_target` | 3837 | proxy |  |
| `env_history` | 3844 | proxy |  |
| `env_diff` | 3857 | proxy |  |
| `version` | 3860 | ops | inner function of `watchdog_diff()` (ops) and of `env_diff()` (proxy) |
| `running_names` | 3889 | apps |  |
| `docker_logs` | 3893 | apps |  |
| `secrets_pass` | 3898 | apps |  |
| `secret_findings` | 3917 | apps |  |
| `origin_of` | 3944 | web |  |
| `probe_collector` | 3950 | web |  |
| `observe` | 3952 | web | inner function of `probe_collector()` |
| `finish` | 3971 | web | inner function of `probe_collector()` |
| `probes` | 3999 | web |  |
| `dns_query` | 4024 | watch |  |
| `mail_queue` | 4037 | watch |  |
| `mail_domain` | 4052 | watch |  |
| `check` | 4053 | watch | inner function of `mail_domain()` |
| `mail_field` | 4089 | watch |  |
| `mail_kind` | 4094 | watch |  |
| `mail_pass` | 4111 | watch |  |
| `mail_activity` | 4153 | watch |  |
| `mail_alerts` | 4171 | watch |  |
| `mail_health` | 4189 | watch |  |
| `notes_list` | 4198 | apps |  |
| `notes_set` | 4203 | apps |  |
| `logwatch_settings` | 4228 | apps |  |
| `logwatch_pass` | 4232 | apps |  |
| `logwatch_detections` | 4266 | apps |  |
| `cron_parse` | 4278 | proxy |  |
| `cron_prev` | 4307 | proxy |  |
| `iso_time` | 4322 | core |  |
| `cron_check` | 4327 | proxy |  |
| `cron_late` | 4342 | proxy |  |
| `owner_only` | 4365 | core |  |
| `extra_routes` | 4370 | agent | dispatch: each route lives in its crate's router |
| `to_french` | 4589 | core |  |
| `fr` | 4600 | core |  |
| `all_schedules` | 4604 | proxy |  |
| `log_message` | 4643 | core |  |
| `client_ip` | 4646 | core |  |
| `reply` | 4658 | core |  |
| `read_body` | 4674 | core |  |
| `verify` | 4702 | core |  |
| `handle_one_request` | 4743 | core |  |
| `do_GET` | 4756 | core |  |
| `do_POST` | 4759 | core |  |
| `do_PUT` | 4762 | core |  |
| `route` | 4765 | core | front part only (`app::front` + `app::fallback`); `/health` and `/notify` are access routes |
| `notify` | 4800 | access |  |
| `pairing` | 4814 | access |  |
| `authed` | 4879 | agent | dispatch: each route lives in its crate's router; the 403/404 tail is core `app::fallback` |
| `manage_devices` | 5063 | access |  |
| `start_sse` | 5089 | core |  |
| `sse` | 5099 | core |  |
| `still_allowed` | 5103 | core |  |
| `stream_events` | 5107 | ops |  |
| `stream_container` | 5131 | apps |  |
| `stream_deployment` | 5151 | apps |  |
| `devices` | 5169 | access |  |
| `selftest` | 5178 | shield |  |
| `reset` | 5208 | access |  |
| `main` | 5218 | agent |  |
| `serve` | 5238 | agent |  |

## Python test -> crate

Every test class of `agent/tests/` with its number of `test_*` methods. "per route" classes exercise several crates through the HTTP API: each crate ports the cases of its own routes.

| Python test file | class | tests | crate |
|---|---|---|---|
| test_agent.py | `AgentTest` | 7 | core + agent (front layer, fallback) |
| test_agent.py | `VulnTest` | 7 | maint |
| test_api.py | `FakeDokploy` | 0 | proxy |
| test_api.py | `ProxyTest` | 13 | proxy |
| test_api.py | `RedactTest` | 1 | proxy |
| test_api.py | `BodyTest` | 5 | core |
| test_api.py | `LogsTest` | 3 | apps |
| test_api.py | `DeviceAuditTest` | 1 | access |
| test_api.py | `AgentFirewallTest` | 3 | shield |
| test_core.py | `Case` | 0 | core |
| test_core.py | `StateFilesTest` | 4 | core |
| test_core.py | `PublishTest` | 2 | core |
| test_core.py | `CacheTest` | 3 | core |
| test_core.py | `RateTest` | 1 | core |
| test_core.py | `HostCountersTest` | 3 | ops |
| test_core.py | `SmallParsersTest` | 3 | core |
| test_edges.py | `Stop` | 0 | core |
| test_edges.py | `Case` | 0 | core |
| test_edges.py | `StateFileTest` | 1 | core |
| test_edges.py | `LimitsTest` | 3 | core |
| test_edges.py | `LoopsTest` | 3 | core |
| test_edges.py | `TopTest` | 1 | ops |
| test_edges.py | `AgentFirewallTest` | 1 | shield |
| test_edges.py | `AccessLogTest` | 1 | core |
| test_edges.py | `ClaimRaceTest` | 1 | access |
| test_edges.py | `MainTest` | 1 | agent |
| test_pairing.py | `PairCase` | 0 | access |
| test_pairing.py | `ClaimTest` | 11 | access |
| test_pairing.py | `RequestTest` | 9 | access |
| test_pairing.py | `SignatureTest` | 3 | core |
| test_pairing.py | `HousekeepingTest` | 2 | access |
| test_pairing.py | `SqlGuardTest` | 3 | ops |
| test_platform.py | `SizeBytesTest` | 2 | core |
| test_platform.py | `InspectAllTest` | 3 | core |
| test_platform.py | `HostTest` | 6 | ops |
| test_platform.py | `ContainerSamplesTest` | 5 | apps |
| test_platform.py | `DiskTest` | 9 | ops |
| test_platform.py | `ConfigWatchdogTest` | 7 | ops |
| test_platform.py | `DiffCountsTest` | 1 | ops |
| test_platform.py | `WatchdogViewTest` | 5 | ops |
| test_platform.py | `ParseEnvTest` | 1 | proxy |
| test_platform.py | `MaskTest` | 1 | proxy |
| test_platform.py | `EnvWatchdogTest` | 5 | proxy |
| test_platform.py | `SecretsTest` | 5 | apps |
| test_platform.py | `NotesTest` | 2 | apps |
| test_platform.py | `LogwatchTest` | 9 | apps |
| test_platform.py | `CronParseTest` | 4 | proxy |
| test_platform.py | `CronPrevTest` | 4 | proxy |
| test_platform.py | `CronLateTest` | 11 | proxy |
| test_platform.py | `CronCheckTest` | 4 | proxy |
| test_platform.py | `AllSchedulesTest` | 3 | proxy |
| test_platform.py | `BackupSlotsTest` | 2 | proxy |
| test_platform.py | `AppNamesTest` | 5 | proxy |
| test_platform.py | `CoolifyTest` | 4 | core (client) + proxy |
| test_platform.py | `DokployKindTest` | 1 | access |
| test_platform.py | `PostgresTest` | 16 | ops |
| test_platform.py | `GwbridgeTest` | 2 | shield |
| test_platform.py | `AgentPortStateTest` | 4 | shield |
| test_platform.py | `PlatformRoutesTest` | 4 | per route (ops, apps, proxy) |
| test_reboot.py | `RebootTest` | 37 | maint |
| test_reboot.py | `UpdatesTest` | 7 | maint |
| test_routes.py | `ToFrenchTest` | 4 | core |
| test_routes.py | `ErrorReplyTest` | 14 | core |
| test_routes.py | `SlotsTest` | 2 | core |
| test_routes.py | `NotifyTest` | 8 | access |
| test_routes.py | `AuthedGetTest` | 14 | per route (shield, access, ops, apps, web) |
| test_routes.py | `AuthedPostTest` | 8 | per route (shield, access, ops) |
| test_routes.py | `CoolifyRoutesTest` | 4 | proxy |
| test_routes.py | `ExtraGetTest` | 13 | per route (maint, ops, watch, apps, proxy, web) |
| test_routes.py | `ExtraWriteTest` | 16 | per route (maint, ops, apps) |
| test_routes.py | `StreamEventsTest` | 5 | ops |
| test_routes.py | `StreamContainerTest` | 2 | apps |
| test_routes.py | `StreamDeploymentTest` | 3 | apps |
| test_routes.py | `AllSchedulesTest` | 2 | proxy |
| test_routes.py | `EntryPointsTest` | 7 | agent |
| test_routes.py | `ServeTest` | 2 | agent |
| test_shield.py | `ZonesTest` | 8 | shield |
| test_shield.py | `IgnoreListTest` | 4 | shield |
| test_shield.py | `F2bBansTest` | 2 | shield |
| test_shield.py | `GeoTest` | 7 | shield |
| test_shield.py | `SshLockTest` | 6 | shield |
| test_shield.py | `PanicTest` | 8 | shield |
| test_shield.py | `BanTest` | 15 | shield |
| test_shield.py | `AllowTest` | 4 | shield |
| test_shield.py | `AlertTest` | 5 | shield |
| test_shield.py | `SuperviseTest` | 1 | core |
| test_shield.py | `ClientIpTest` | 1 | core |
| test_shield.py | `ShieldRoutesTest` | 12 | shield |
| test_shield.py | `EdgeTest` | 16 | shield |
| test_threads.py | `ContainersTest` | 3 | apps |
| test_threads.py | `TopTest` | 2 | ops |
| test_threads.py | `SamplerTest` | 4 | ops |
| test_threads.py | `DockerEventsTest` | 2 | watch |
| test_threads.py | `LoginWatcherTest` | 2 | access |
| test_threads.py | `WarmerTest` | 1 | every crate (warm_*) |
| test_threads.py | `EveryTest` | 1 | core |
| test_threads.py | `ServeTest` | 1 | agent |
| test_updates_vulns.py | `OutboxSendTest` | 4 | core |
| test_updates_vulns.py | `OutboxPassTest` | 3 | ops |
| test_updates_vulns.py | `QuietTest` | 7 | maint |
| test_updates_vulns.py | `QuietWindowTest` | 4 | maint |
| test_updates_vulns.py | `RebootReasonTest` | 4 | maint |
| test_updates_vulns.py | `AptTest` | 19 | maint |
| test_updates_vulns.py | `RebootHelpersTest` | 23 | maint |
| test_updates_vulns.py | `UnattendedTest` | 6 | maint |
| test_updates_vulns.py | `TrivyTest` | 5 | maint |
| test_updates_vulns.py | `ScanFindingsTest` | 4 | maint |
| test_updates_vulns.py | `OwnersTest` | 3 | maint |
| test_updates_vulns.py | `AuditTest` | 10 | maint |
| test_updates_vulns.py | `AuditTriggersTest` | 3 | maint |
| test_updates_vulns.py | `AutofixSettingsTest` | 3 | maint |
| test_updates_vulns.py | `AutofixPassTest` | 5 | maint |
| test_updates_vulns.py | `DeployStateTest` | 3 | maint |
| test_updates_vulns.py | `WaitHealthyTest` | 4 | maint |
| test_updates_vulns.py | `RedeployTest` | 2 | maint |
| test_updates_vulns.py | `VulnRedeployTest` | 2 | maint |
| test_updates_vulns.py | `AutofixOneTest` | 13 | maint |
| test_uptime_mail.py | `NoticesTest` | 5 | core |
| test_uptime_mail.py | `ServiceStatesTest` | 3 | watch |
| test_uptime_mail.py | `HttpCheckTest` | 10 | watch |
| test_uptime_mail.py | `CertExpiryTest` | 4 | watch |
| test_uptime_mail.py | `HttpStatusTest` | 3 | watch |
| test_uptime_mail.py | `UptimePassTest` | 11 | watch |
| test_uptime_mail.py | `UptimePassLiveTest` | 1 | watch |
| test_uptime_mail.py | `UptimeTest` | 3 | watch |
| test_uptime_mail.py | `IncidentsTest` | 5 | watch |
| test_uptime_mail.py | `CertsTest` | 3 | watch |
| test_uptime_mail.py | `DnsCheckTest` | 3 | watch |
| test_uptime_mail.py | `NetworksTest` | 3 | ops |
| test_uptime_mail.py | `DnsQueryTest` | 4 | watch |
| test_uptime_mail.py | `MailDomainTest` | 6 | watch |
| test_uptime_mail.py | `MailQueueTest` | 5 | watch |
| test_uptime_mail.py | `MailHealthTest` | 3 | watch |
| test_uptime_mail.py | `MailFieldKindTest` | 2 | watch |
| test_uptime_mail.py | `MailPassTest` | 8 | watch |
| test_uptime_mail.py | `MailActivityTest` | 2 | watch |
| test_uptime_mail.py | `MailAlertsTest` | 6 | watch |
| test_uptime_mail.py | `ServiceHostsTest` | 4 | maint |
| test_uptime_mail.py | `ApiTest` | 2 | per route (watch) |
| test_web_threats.py | `Formatting` | 7 | core |
| test_web_threats.py | `CloudflareAndRealIp` | 4 | core |
| test_web_threats.py | `AccessLog` | 7 | core |
| test_web_threats.py | `Blocklist` | 5 | shield |
| test_web_threats.py | `CountReal` | 3 | web |
| test_web_threats.py | `TrafficPass` | 4 | web |
| test_web_threats.py | `WebStats` | 4 | web |
| test_web_threats.py | `RoutedHosts` | 3 | watch |
| test_web_threats.py | `Probes` | 7 | web |
| test_web_threats.py | `AccessByIp` | 3 | web |
| test_web_threats.py | `WebRejections` | 2 | web |
| test_web_threats.py | `LiveAttackers` | 4 | web |
| test_web_threats.py | `ThreatPass` | 6 | web |
| test_web_threats.py | `Exposure` | 3 | web |
| test_web_threats.py | `Security` | 3 | web |
| test_web_threats.py | `SecurityLog` | 3 | web |
| test_web_threats.py | `Stalwart` | 3 | shield |
| test_web_threats.py | `NftCount` | 1 | shield |
| test_web_threats.py | `Shield` | 2 | shield |
| test_web_threats.py | `IpDetail` | 4 | shield |
| test_web_threats.py | `CrowdSec` | 5 | shield |
| test_web_threats.py | `Logins` | 3 | access |
| test_web_threats.py | `Api` | 3 | per route (web, shield, access) |
