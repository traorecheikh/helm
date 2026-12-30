//! Route handlers of the access module (the original Python function is named in each doc
//! comment). The doc comment of each `#[utoipa::path]` handler is its OpenAPI summary.

use crate::dto;
use crate::pairing::{
    GLOBAL_CODE_FAILURES, MAX_PENDING, PairState, REQUEST_TTL, current_code, device_name, expire_requests, field_str, fingerprint,
    parse_pubkey, py_strip, remove_code_file, rotate_code, token_hex,
};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use helm_core::config::VERSION;
use helm_core::extract::parse_json_body;
use helm_core::prelude::*;
use helm_core::ratelimit::{PAIR_ALL_PER_MINUTE, PAIR_PER_MINUTE, PAIR_STATUS_PER_MINUTE};
use http::{HeaderMap, Method};
use subtle::ConstantTimeEq;

/// 429 of the pairing budgets.
pub const PAIR_SLOW_DOWN: &str = "Too many pairing attempts, wait a minute";

/// `GET /health` (public). Python: `route()` `/health` branch.
#[utoipa::path(get, path = "/health", tag = "access",
    responses((status = 200, body = dto::Health), (status = 429, body = ErrorBody)))]
pub async fn health(State(s): State<AppState>) -> ApiResult<Reply<dto::Health>> {
    Ok(Reply(dto::Health { ok: true, version: VERSION.into(), claimed: crate::is_claimed(&s).await? }))
}

/// `POST /notify` (public, local only): Dokploy webhook. Python: `Handler.notify`.
/// 403 `Forbidden` from a global peer or with `X-Forwarded-For`; 401 `Bad hook secret` unless `X-Helm-Hook` equals
/// `HELM_HOOK_SECRET` (constant time, an empty secret refuses all); 400 `Send a JSON object` (checked after the
/// secret). Publishes `dokploy` `{kind, title, message}`: title from `title` or `event` (default `Dokploy`, 200
/// characters), message from `message` or `description` (1000 characters).
#[utoipa::path(post, path = "/notify", tag = "access", request_body = dto::NotifyBody,
    params(("X-Helm-Hook" = String, Header, description = "Shared secret HELM_HOOK_SECRET")),
    responses((status = 200, body = OkReply), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody), (status = 429, body = ErrorBody)))]
pub async fn notify(State(s): State<AppState>, peer: Peer, headers: HeaderMap, RawBody(body): RawBody) -> ApiResult<Reply<OkReply>> {
    let forwarded = headers.get_all("x-forwarded-for").iter().any(|v| !v.as_bytes().is_empty());
    if helm_core::net::is_global(helm_core::net::unmap(peer.ip())) || forwarded {
        return Err(ApiError::Forbidden("Forbidden".into()));
    }
    let sent = headers.get("x-helm-hook").map(|v| v.as_bytes()).unwrap_or_default();
    let secret = s.config.hook_secret.as_deref().unwrap_or_default().as_bytes();
    if secret.is_empty() || !bool::from(sent.ct_eq(secret)) {
        return Err(ApiError::Unauthorized("Bad hook secret".into()));
    }
    let Value::Object(payload) = parse_json_body(&body)? else { return Err(ApiError::bad("Send a JSON object")) };
    let first = |keys: &[&str], default: &str| {
        keys.iter()
            .filter_map(|k| payload.get(*k))
            .find(|v| helm_core::py::truthy(v))
            .map(crate::pairing::py_str)
            .unwrap_or_else(|| default.to_owned())
    };
    let title = helm_core::py::truncate_chars(&first(&["title", "event"], "Dokploy"), 200);
    let message = helm_core::py::truncate_chars(&first(&["message", "description"], ""), 1000);
    let mut data = Map::new();
    data.insert("kind".into(), json!(crate::caps::dokploy_kind(&format!("{title} {message}"))));
    data.insert("title".into(), json!(title));
    data.insert("message".into(), json!(message));
    s.publish("dokploy", data, false);
    Ok(Reply(OkReply::YES))
}

/// Every `/pair/*` request (public). Python: `Handler.pairing`: budgets first (`pairstatus:<ip>` 40/min for
/// `/pair/status`; `pair:<ip>` 6/min and, for POST, `pair:all` 3/min otherwise: 429 `Too many pairing attempts, wait
/// a minute`), then claim / request / status, else 404 `Not found`.
pub async fn pairing(
    State(s): State<AppState>,
    ClientIp(ip): ClientIp,
    method: Method,
    Rest(rest): Rest,
    q: PyQuery,
    RawBody(body): RawBody,
) -> ApiResult<Response> {
    let path = format!("/pair/{rest}");
    let post = method == Method::POST;
    if path == "/pair/status" {
        if !s.rate.check(&format!("pairstatus:{ip}"), PAIR_STATUS_PER_MINUTE) {
            return Err(ApiError::TooMany(PAIR_SLOW_DOWN.into()));
        }
    } else if !s.rate.check(&format!("pair:{ip}"), PAIR_PER_MINUTE) || (post && !s.rate.check("pair:all", PAIR_ALL_PER_MINUTE)) {
        return Err(ApiError::TooMany(PAIR_SLOW_DOWN.into()));
    }
    match (post, method == Method::GET, path.as_str()) {
        (true, _, "/pair/claim") => Ok(pair_claim(s, ip, body).await?.into_response()),
        (true, _, "/pair/request") => Ok(pair_request(s, ip, body).await?.into_response()),
        (_, true, "/pair/status") => Ok(pair_status(s, q.get("requestId").unwrap_or("").to_owned()).await?.into_response()),
        _ => Err(ApiError::not_found()),
    }
}

/// Python `pair_body(body)`.
fn pair_body(body: &[u8]) -> ApiResult<Map<String, Value>> {
    match parse_json_body(body)? {
        Value::Object(map) => Ok(map),
        _ => Err(ApiError::bad("Send a JSON object")),
    }
}

/// `POST /pair/claim` (public): the first phone becomes the owner. Python: `pairing` claim branch.
/// 400 `Send a JSON object` (or a JSON error); 409 `This server already has an owner. Ask them to approve this
/// phone.`; 429 `Too many wrong codes from this address, wait 15 minutes`; 401 `Wrong pairing code` (audited
/// `claim_failed`, `attempt <n>`; after 30 wrong codes from anywhere the code changes, audited `code_rotated`);
/// 400 `Only P-256 device keys are accepted`, `Invalid EC key`, `Could not deserialize key data...` or a base64
/// error. Success audits `claimed` `fingerprint <XXXXX-XXXXX>` and deletes the code file.
#[utoipa::path(post, path = "/pair/claim", tag = "access", request_body = dto::ClaimBody,
    responses((status = 200, body = dto::Claimed), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 409, body = ErrorBody), (status = 429, body = ErrorBody)))]
pub async fn pair_claim(s: AppState, ip: String, body: Bytes) -> ApiResult<Reply<dto::Claimed>> {
    let data = pair_body(&body)?;
    let pair = s.module::<PairState>();
    let (name, pubkey, device_id) = {
        let _claiming = pair.claim_lock.lock().await;
        if crate::is_claimed(&s).await? {
            return Err(ApiError::Conflict("This server already has an owner. Ask them to approve this phone.".into()));
        }
        if pair.claim_locked(&ip, s.now()) {
            return Err(ApiError::TooMany("Too many wrong codes from this address, wait 15 minutes".into()));
        }
        let sent = py_strip(&field_str(&data, "code")).to_uppercase();
        let code = current_code(&s)?;
        if !bool::from(sent.as_bytes().ct_eq(code.as_bytes())) {
            let total = pair.claim_failed(&ip, s.now());
            s.audit("-", "claim_failed", format!("attempt {total}"), &ip).await?;
            if total >= GLOBAL_CODE_FAILURES {
                rotate_code(&s)?;
                s.audit("-", "code_rotated", "too many wrong codes", &ip).await?;
            }
            return Err(ApiError::Unauthorized("Wrong pairing code".into()));
        }
        let pubkey = parse_pubkey(&field_str(&data, "publicKey"))?;
        let device_id = token_hex(12);
        let name = device_name(&data);
        let now = s.unix();
        let row = (device_id.clone(), name.clone(), pubkey.clone(), ip.clone());
        s.db.call(move |con| {
            let tx = con.transaction()?;
            // A phone that was removed earlier may come back with the same key.
            tx.execute("DELETE FROM devices WHERE pubkey=? AND revoked=1", [&row.2])?;
            tx.execute("INSERT INTO devices VALUES(?,?,?,?,?,?,?,0)", rusqlite::params![row.0, row.1, "owner", row.2, now, now, row.3])?;
            tx.commit()
        })
        .await?;
        if let Err(e) = remove_code_file(&s) {
            // The server is claimed already: the phone must hear so. code_pass removes the file later.
            tracing::warn!("claim: pair-code: {e}");
        }
        pair.clear_addresses();
        (name, pubkey, device_id)
    };
    s.audit(&name, "claimed", format!("fingerprint {}", fingerprint(&pubkey)), &ip).await?;
    Ok(Reply(dto::Claimed { device_id, role: "owner".into() }))
}

enum Asked {
    Paired,
    Waiting,
    Full,
    Created(String),
}

/// `POST /pair/request` (public): ask the owner to approve this phone. Python: `pairing` request branch.
/// 409 `No owner yet. Use the pairing code from the server.` (before the body is read), `This phone is already
/// paired`, `This phone is already waiting for approval`; 429 `Too many phones waiting for approval` (3 pending);
/// 400 body and key errors as for `/pair/claim`. Audits `pair_requested` and publishes `system/pair_request` to
/// owners only.
#[utoipa::path(post, path = "/pair/request", tag = "access", request_body = dto::PairRequestBody,
    responses((status = 200, body = dto::PairRequested), (status = 400, body = ErrorBody), (status = 409, body = ErrorBody),
              (status = 429, body = ErrorBody)))]
pub async fn pair_request(s: AppState, ip: String, body: Bytes) -> ApiResult<Reply<dto::PairRequested>> {
    if !crate::is_claimed(&s).await? {
        return Err(ApiError::Conflict("No owner yet. Use the pairing code from the server.".into()));
    }
    let data = pair_body(&body)?;
    let pubkey = parse_pubkey(&field_str(&data, "publicKey"))?;
    let name = device_name(&data);
    let now = s.unix();
    let row = (pubkey.clone(), name.clone(), ip.clone());
    let asked =
        s.db.call(move |con| {
            // One transaction: two phones asking at once cannot both take the last free place.
            let tx = con.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            expire_requests(&tx, now)?;
            if tx.prepare("SELECT 1 FROM devices WHERE pubkey=? AND revoked=0")?.exists([&row.0])? {
                return Ok(Asked::Paired);
            }
            if tx.prepare("SELECT 1 FROM pair_requests WHERE pubkey=? AND status='pending'")?.exists([&row.0])? {
                return Ok(Asked::Waiting);
            }
            let pending: i64 = tx.query_row("SELECT count(*) n FROM pair_requests WHERE status='pending'", [], |r| r.get(0))?;
            if pending >= MAX_PENDING {
                return Ok(Asked::Full);
            }
            let request_id = token_hex(16);
            tx.execute(
                "INSERT INTO pair_requests VALUES(?,?,?,?,?,'pending',NULL)",
                rusqlite::params![request_id, row.0, row.1, row.2, now],
            )?;
            tx.commit()?;
            Ok(Asked::Created(request_id))
        })
        .await?;
    let request_id = match asked {
        Asked::Paired => return Err(ApiError::Conflict("This phone is already paired".into())),
        Asked::Waiting => return Err(ApiError::Conflict("This phone is already waiting for approval".into())),
        Asked::Full => return Err(ApiError::TooMany("Too many phones waiting for approval".into())),
        Asked::Created(id) => id,
    };
    let fp = fingerprint(&pubkey);
    s.audit(&name, "pair_requested", format!("fingerprint {fp}"), &ip).await?;
    s.publish(
        "system",
        ev(
            "pair_request",
            &format!("{name} asks for root access"),
            &format!("Code {fp} · from {ip}. Approve only if this is your phone."),
            &format!("{name} demande un accès root"),
            &format!("Code {fp} · depuis {ip}. N’approuvez que si c’est votre téléphone."),
            Value::Null,
        ),
        true,
    );
    Ok(Reply(dto::PairRequested { request_id, fingerprint: fp }))
}

/// `GET /pair/status?requestId=` (public): `pending`, `approved` (with `deviceId`), `denied` or `expired`.
/// 404 `Unknown request`.
#[utoipa::path(get, path = "/pair/status", tag = "access", params(dto::PairStatusQuery),
    responses((status = 200, body = dto::PairStatus), (status = 404, body = ErrorBody), (status = 429, body = ErrorBody)))]
pub async fn pair_status(s: AppState, request_id: String) -> ApiResult<Reply<dto::PairStatus>> {
    let now = s.unix();
    let row =
        s.db.call(move |con| {
            expire_requests(con, now)?;
            let mut stmt = con.prepare("SELECT status, device_id FROM pair_requests WHERE id=?")?;
            let mut rows = stmt.query([&request_id])?;
            match rows.next()? {
                Some(r) => Ok(Some((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?))),
                None => Ok(None),
            }
        })
        .await?;
    let Some((status, device_id)) = row else { return Err(ApiError::NotFound("Unknown request".into())) };
    Ok(Reply(dto::PairStatus { status: status.unwrap_or_default(), device_id: device_id.filter(|d| !d.is_empty()) }))
}

/// `GET /capabilities` (any phone, cached 60 s under `capabilities`). Python: `capabilities()`.
#[utoipa::path(get, path = "/capabilities", tag = "access", security(("helm" = [])),
    responses((status = 200, body = dto::Capabilities), (status = 401, body = ErrorBody), (status = 429, body = ErrorBody)))]
pub async fn capabilities(State(s): State<AppState>, device: Device) -> ApiResult<Reply<dto::Capabilities>> {
    let state = s.clone();
    let mut caps: dto::Capabilities = s.cached("capabilities", 60.0, move || crate::caps::capabilities(state)).await?;
    caps.role = Some(if device.is_owner() { "owner" } else { "member" }.into());
    Ok(Reply(caps))
}

/// Python `devices()`.
pub async fn device_list(s: &AppState) -> ApiResult<dto::Devices> {
    let since = s.unix() - REQUEST_TTL;
    s.db.call(move |con| {
        let mut stmt = con.prepare(&format!(
            "SELECT id deviceId, name, role, added_at addedAt, last_seen_at lastSeenAt, last_ip lastIp, \
             id IS ({PRIMARY_SQL}) isPrimary FROM devices WHERE revoked=0",
        ))?;
        let devices = stmt
            .query_map([], |r| {
                Ok(dto::DeviceInfo {
                    device_id: r.get(0)?,
                    name: r.get(1)?,
                    role: r.get(2)?,
                    added_at: r.get(3)?,
                    last_seen_at: r.get(4)?,
                    last_ip: r.get(5)?,
                    primary: r.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut stmt =
            con.prepare("SELECT id, name, ip, requested_at, pubkey FROM pair_requests WHERE status='pending' AND requested_at > ?")?;
        let pending = stmt
            .query_map([since], |r| {
                Ok(dto::PendingRequest {
                    request_id: r.get(0)?,
                    device_name: r.get(1)?,
                    ip: r.get(2)?,
                    requested_at: r.get(3)?,
                    fingerprint: fingerprint(&r.get::<_, Option<String>>(4)?.unwrap_or_default()),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(dto::Devices { devices, pending })
    })
    .await
}

/// `GET /devices` (owner): paired phones (never their keys) and pairing requests waiting for approval. Python:
/// `devices()`.
#[utoipa::path(get, path = "/devices", tag = "access", security(("helm" = [])),
    responses((status = 200, body = dto::Devices), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)))]
pub async fn devices(State(s): State<AppState>, OwnerDevice(_d): OwnerDevice) -> ApiResult<Reply<dto::Devices>> {
    Ok(Reply(device_list(&s).await?))
}

/// Python `str(x)` of a nullable text column.
fn text_or_none(v: Option<&str>) -> &str {
    v.unwrap_or("None")
}

const FIRST_OWNER: &str = "The first owner cannot be removed or demoted";

/// The first owner: the oldest paired phone with owner rights.
const PRIMARY_SQL: &str = "SELECT id FROM devices WHERE role='owner' AND revoked=0 ORDER BY added_at, rowid LIMIT 1";

struct Paired {
    id: String,
    name: Option<String>,
    primary: bool,
}

/// A paired (not revoked) phone, or 404.
async fn paired_phone(s: &AppState, id: String) -> ApiResult<Paired> {
    let found =
        s.db.call(move |con| {
            let sql = format!("SELECT id, name, id IS ({PRIMARY_SQL}) FROM devices WHERE id=? AND revoked=0");
            let mut stmt = con.prepare(&sql)?;
            let mut rows = stmt.query([&id])?;
            match rows.next()? {
                Some(r) => Ok(Some(Paired { id: r.get(0)?, name: r.get(1)?, primary: r.get(2)? })),
                None => Ok(None),
            }
        })
        .await?;
    found.ok_or_else(|| ApiError::NotFound("That phone is not paired".into()))
}

struct Request {
    id: String,
    name: Option<String>,
    pubkey: Option<String>,
}

enum Handled {
    Missing,
    Done(Request),
}

/// `POST /devices/{action}` (owner), action = last path segment: `approve`, `deny` (body `requestId`), `revoke`,
/// `rename` (+ `name`), `promote` or `demote` (body `deviceId`). Nobody removes or demotes the first owner. Python: `Handler.manage_devices`. 404 `That request expired or was already handled`; 400 `You
/// cannot revoke this phone from itself` (also for an unknown device); 404 `Not found` for another action. Audits
/// `device_approved`, `device_denied` (`<name> <fingerprint>`), `device_revoked` (`<name>`); revoke publishes
/// `system/device_revoked` to owners. An approved phone becomes a `member`.
#[utoipa::path(post, path = "/devices/{action}", tag = "access", security(("helm" = [])),
    params(("action" = String, Path, description = "approve, deny or revoke")), request_body = dto::DeviceActionBody,
    responses((status = 200, body = OkReply), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
pub async fn device_action(
    State(s): State<AppState>,
    rest: Rest,
    device: Device,
    JsonObject(data): JsonObject,
) -> ApiResult<Reply<OkReply>> {
    device.require_owner()?;
    let action = rest.last_segment().to_owned();
    let now = s.unix();
    match action.as_str() {
        "approve" | "deny" => {
            let approve = action == "approve";
            let request_id = field_str(&data, "requestId");
            let handled =
                s.db.call(move |con| {
                    let tx = con.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                    expire_requests(&tx, now)?;
                    let found = {
                        let mut stmt = tx.prepare("SELECT id, name, pubkey, ip FROM pair_requests WHERE id=? AND status='pending'")?;
                        let mut rows = stmt.query([&request_id])?;
                        match rows.next()? {
                            Some(r) => {
                                Some((Request { id: r.get(0)?, name: r.get(1)?, pubkey: r.get(2)? }, r.get::<_, Option<String>>(3)?))
                            }
                            None => None,
                        }
                    };
                    let Some((req, ip)) = found else {
                        tx.commit()?;
                        return Ok(Handled::Missing);
                    };
                    if approve {
                        tx.execute("DELETE FROM devices WHERE pubkey=? AND revoked=1", [&req.pubkey])?;
                        let device_id = token_hex(12);
                        tx.execute(
                            "INSERT INTO devices VALUES(?,?,'member',?,?,NULL,?,0)",
                            rusqlite::params![device_id, req.name, req.pubkey, now, ip],
                        )?;
                        tx.execute("UPDATE pair_requests SET status='approved', device_id=? WHERE id=?", [&device_id, &req.id])?;
                    } else {
                        tx.execute("UPDATE pair_requests SET status='denied' WHERE id=?", [&req.id])?;
                    }
                    tx.commit()?;
                    Ok(Handled::Done(req))
                })
                .await?;
            let Handled::Done(req) = handled else {
                return Err(ApiError::NotFound("That request expired or was already handled".into()));
            };
            let detail = format!("{} {}", text_or_none(req.name.as_deref()), fingerprint(req.pubkey.as_deref().unwrap_or_default()));
            s.audit(device.name(), if approve { "device_approved" } else { "device_denied" }, detail, &device.ip).await?;
            Ok(Reply(OkReply::YES))
        }
        "rename" => {
            let name: String = field_str(&data, "name").trim().chars().take(60).collect();
            if name.is_empty() {
                return Err(ApiError::bad("Give the phone a name"));
            }
            let target = paired_phone(&s, field_str(&data, "deviceId")).await?;
            let (id, new_name) = (target.id, name.clone());
            s.db.call(move |con| con.execute("UPDATE devices SET name=? WHERE id=?", [&new_name, &id])).await?;
            let detail = format!("{} -> {name}", text_or_none(target.name.as_deref()));
            s.audit(device.name(), "device_renamed", &detail, &device.ip).await?;
            Ok(Reply(OkReply::YES))
        }
        "promote" | "demote" => {
            let promote = action == "promote";
            let target = paired_phone(&s, field_str(&data, "deviceId")).await?;
            if !promote {
                if target.id == device.id() {
                    return Err(ApiError::bad("You cannot change your own rights"));
                }
                if target.primary {
                    return Err(ApiError::bad(FIRST_OWNER));
                }
            }
            let (id, role) = (target.id, if promote { "owner" } else { "member" });
            s.db.call(move |con| con.execute("UPDATE devices SET role=? WHERE id=?", [role, id.as_str()])).await?;
            let detail = text_or_none(target.name.as_deref());
            s.audit(device.name(), if promote { "device_promoted" } else { "device_demoted" }, detail, &device.ip).await?;
            Ok(Reply(OkReply::YES))
        }
        "revoke" => {
            let target_id = field_str(&data, "deviceId");
            let me = device.id().to_owned();
            if target_id != me && paired_phone(&s, target_id.clone()).await.is_ok_and(|t| t.primary) {
                return Err(ApiError::bad(FIRST_OWNER));
            }
            let target =
                s.db.call(move |con| {
                    let row = {
                        let mut stmt = con.prepare("SELECT id, name FROM devices WHERE id=?")?;
                        let mut rows = stmt.query([&target_id])?;
                        match rows.next()? {
                            Some(r) => Some((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
                            None => None,
                        }
                    };
                    match row {
                        Some((id, name)) if id != me => {
                            con.execute("UPDATE devices SET revoked=1 WHERE id=?", [&id])?;
                            Ok(Some(name))
                        }
                        _ => Ok(None),
                    }
                })
                .await?;
            let Some(target_name) = target else { return Err(ApiError::bad("You cannot revoke this phone from itself")) };
            let target_name = text_or_none(target_name.as_deref()).to_owned();
            s.audit(device.name(), "device_revoked", &target_name, &device.ip).await?;
            let by = device.name();
            s.publish(
                "system",
                ev(
                    "device_revoked",
                    &format!("{target_name} was removed"),
                    &format!("By {by}"),
                    &format!("{target_name} a été retiré"),
                    &format!("Par {by}"),
                    Value::Null,
                ),
                true,
            );
            Ok(Reply(OkReply::YES))
        }
        _ => Err(ApiError::not_found()),
    }
}

/// `GET /logins` (owner, cached 30 s under `logins`): SSH logins of the last 30 days grouped by user and address,
/// plus each paired phone's last request; newest first, at most 100. Python: `logins()`.
#[utoipa::path(get, path = "/logins", tag = "access", security(("helm" = [])),
    responses((status = 200, body = Vec<dto::Login>), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)))]
pub async fn logins(State(s): State<AppState>, OwnerDevice(_d): OwnerDevice) -> ApiResult<Reply<Vec<dto::Login>>> {
    let state = s.clone();
    Ok(Reply(s.cached("logins", 30.0, move || crate::logins::logins(state)).await?))
}

/// `GET /audit?limit=` (owner): newest first, limit 1..500 (default 100). 400 `invalid literal for int() with base
/// 10: '<limit>'`. Python: `authed` `/audit` branch.
#[utoipa::path(get, path = "/audit", tag = "access", security(("helm" = [])), params(dto::AuditQuery),
    responses((status = 200, body = Vec<dto::AuditRow>), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn audit(State(s): State<AppState>, OwnerDevice(_d): OwnerDevice, q: PyQuery) -> ApiResult<Reply<Vec<dto::AuditRow>>> {
    let limit = q.clamped("limit", 100, 1, 500)?;
    let rows =
        s.db.call(move |con| {
            let mut stmt = con.prepare("SELECT at, device deviceName, action, detail, ip FROM audit ORDER BY at DESC LIMIT ?")?;
            stmt.query_map([limit], |r| {
                Ok(dto::AuditRow { at: r.get(0)?, device_name: r.get(1)?, action: r.get(2)?, detail: r.get(3)?, ip: r.get(4)? })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })
        .await?;
    Ok(Reply(rows))
}
