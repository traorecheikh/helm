//! Route handlers of the shield module (Python `Handler.authed` GET and POST branches).

use crate::util::py_str;
use crate::{bans, dto, lockdown, nft, region, summary};
use helm_core::geo::{CONTINENTS, is_country};
use helm_core::hostinfo::{near_owner, phone_ips};
use helm_core::net::{ip_or_none, is_public};
use helm_core::prelude::*;
use std::collections::BTreeSet;

/// Python `ip_or_none(data.get("ip", ""))`, 400 `Not an IP address`.
fn target_ip(b: &Map<String, Value>) -> ApiResult<String> {
    let raw = b.get("ip").map_or_else(String::new, py_str);
    ip_or_none(&raw).ok_or_else(|| ApiError::bad("Not an IP address"))
}

/// Drops cached reads a change made stale (Python `cache.pop(key, None)`).
fn forget(s: &AppState, keys: &[&str]) {
    for k in keys {
        s.cache.pop(k);
    }
}

/// `GET /shield` (cached 10 s under `shield`). Python: `shield()`.
#[utoipa::path(get, path = "/shield", tag = "shield", security(("helm" = [])),
    responses((status = 200, body = dto::Shield), (status = 401, body = ErrorBody)))]
pub async fn shield(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<dto::Shield>> {
    Ok(Reply(summary::shield_cached(&s).await?))
}

/// `GET /shield/ip/{ip}`: the address is the last path segment; 400 `'<text>' does not appear to be an IPv4 or IPv6
/// address`. Python: `ip_detail(str(ipaddress.ip_address(...)))`.
#[utoipa::path(get, path = "/shield/ip/{ip}", tag = "shield", security(("helm" = [])),
    params(("ip" = String, Path, description = "IPv4 or IPv6 address")),
    responses((status = 200, body = dto::IpDetail), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
pub async fn ip_detail(State(s): State<AppState>, _d: Device, rest: Rest) -> ApiResult<Reply<dto::IpDetail>> {
    let ip = summary::canonical_ip(rest.last_segment())?;
    Ok(Reply(summary::ip_detail(&s, &ip).await?))
}

/// `GET /shield/panic`. Python: `panic_state()`.
#[utoipa::path(get, path = "/shield/panic", tag = "shield", security(("helm" = [])),
    responses((status = 200, body = dto::PanicState), (status = 401, body = ErrorBody)))]
pub async fn panic_get(State(s): State<AppState>, _d: Device) -> ApiResult<Reply<dto::PanicState>> {
    Ok(Reply(lockdown::panic_state(&s).await))
}

/// Python's `minutes` check: a JSON integer (not a bool, not a float) in 0..=720, default 60.
fn panic_minutes(b: &Map<String, Value>) -> ApiResult<i64> {
    let bad = || ApiError::bad("Choose between 0 and 720 minutes");
    match b.get("minutes") {
        None => Ok(60),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(m) if (0..=720).contains(&m) && !n.is_f64() => Ok(m),
            _ => Err(bad()),
        },
        Some(_) => Err(bad()),
    }
}

/// `POST /shield/panic` (owner): lockdown for `minutes` (0 = off). Python: `panic_apply`; audits `panic_on` /
/// `panic_off` `<n> min`; publishes `system/panic_on`. The caller's public address stays allowed.
#[utoipa::path(post, path = "/shield/panic", tag = "shield", security(("helm" = [])), request_body = dto::PanicBody,
    responses((status = 200, body = dto::PanicState), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn panic_post(
    State(s): State<AppState>,
    device: Device,
    JsonObject(b): JsonObject,
    ClientIp(ip): ClientIp,
) -> ApiResult<Reply<dto::PanicState>> {
    device.require_owner()?;
    let minutes = panic_minutes(&b)?;
    let until = if minutes != 0 { s.now() + (minutes * 60) as f64 } else { 0.0 };
    let extra = is_public(&ip).then_some(ip.as_str());
    lockdown::panic_apply(&s, until, extra).await?;
    let name = device.name();
    s.audit(name, if minutes != 0 { "panic_on" } else { "panic_off" }, format!("{minutes} min"), &ip).await?;
    if minutes != 0 {
        s.publish(
            "system",
            ev(
                "panic_on",
                "Lockdown on",
                &format!("Only allowed IPs for {minutes} min, by {name}"),
                "Verrouillage activé",
                &format!("Seules les IP autorisées pendant {minutes} min, par {name}"),
                json!({}),
            ),
            false,
        );
    }
    Ok(Reply(lockdown::panic_state(&s).await))
}

/// `GET /geo`. Python: `geo_overview()` + `geo_applied()` + `yourCountry`.
#[utoipa::path(get, path = "/geo", tag = "shield", security(("helm" = [])),
    responses((status = 200, body = dto::Geo), (status = 401, body = ErrorBody)))]
pub async fn geo(State(s): State<AppState>, _d: Device, ClientIp(ip): ClientIp) -> ApiResult<Reply<dto::Geo>> {
    let o = region::geo_overview_cached(&s).await?;
    let applied = region::geo_applied(&s).await;
    let your_country = if is_public(&ip) {
        Some(s.geo.country(&s.config, &s.http, s.now(), &ip).await)
    } else {
        region::never_block(&s).into_iter().next()
    };
    Ok(Reply(dto::Geo {
        countries: o.countries,
        continents: o.continents,
        recent: o.recent,
        blocked_countries: o.blocked_countries,
        total_bans: o.total_bans,
        always_allowed: o.always_allowed,
        zones_loaded: o.zones_loaded,
        applied,
        your_country,
    }))
}

/// `POST /shield/unban` (owner). Python: `unban`; drops `shield`, `security`, `geo`, `live` from the cache; audits
/// `unban <ip>`. 400 `Not an IP address`, `Still banned after unban: <ip> (<jails or firewall>)`.
#[utoipa::path(post, path = "/shield/unban", tag = "shield", security(("helm" = [])), request_body = dto::IpBody,
    responses((status = 200, body = dto::BanState), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn unban(
    State(s): State<AppState>,
    device: Device,
    JsonObject(b): JsonObject,
    ClientIp(ip): ClientIp,
) -> ApiResult<Reply<dto::BanState>> {
    device.require_owner()?;
    let target = target_ip(&b)?;
    let state = bans::unban(&s, &target).await?;
    forget(&s, &["shield", "security", "geo", "live"]);
    s.audit(device.name(), "unban", &target, &ip).await?;
    Ok(Reply(state))
}

/// `POST /shield/allow` (owner). Python: `allow`; audits `allow <ip>`. 400 `Not an IP address`, `Only a public IP
/// address can be allowed`.
#[utoipa::path(post, path = "/shield/allow", tag = "shield", security(("helm" = [])), request_body = dto::IpBody,
    responses((status = 200, body = dto::BanState), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn allow(
    State(s): State<AppState>,
    device: Device,
    JsonObject(b): JsonObject,
    ClientIp(ip): ClientIp,
) -> ApiResult<Reply<dto::BanState>> {
    device.require_owner()?;
    let target = target_ip(&b)?;
    let state = bans::allow(&s, &target, device.name()).await?;
    forget(&s, &["shield", "security", "geo", "live"]);
    s.audit(device.name(), "allow", &target, &ip).await?;
    Ok(Reply(state))
}

/// `POST /shield/ban` (owner). Python: `ban_protected`, `near_owner`, `ban`; audits `manual_ban <ip>`; publishes
/// `ban` `{ip, source: manual, reason: "Banned by <name>", reasonFr}`. 400 `Not an IP address`, `This IP is
/// protected (<why>) and cannot be banned`, `This IP is on the same network as one of your devices. Confirm on the
/// IP screen to ban it anyway.`, `A permanent ban needs a confirmation on the IP screen`, `Choose 24h or permanent`,
/// `Not applied by the firewall: <ip>`.
#[utoipa::path(post, path = "/shield/ban", tag = "shield", security(("helm" = [])), request_body = dto::BanBody,
    responses((status = 200, body = dto::BanState), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn ban(
    State(s): State<AppState>,
    device: Device,
    JsonObject(b): JsonObject,
    ClientIp(ip): ClientIp,
) -> ApiResult<Reply<dto::BanState>> {
    device.require_owner()?;
    let target = target_ip(&b)?;
    if let Some(why) = bans::ban_protected(&s, &target, &ip).await? {
        return Err(ApiError::bad(format!("This IP is protected ({why}) and cannot be banned")));
    }
    let confirmed = |key: &str| b.get(key) == Some(&Value::Bool(true));
    if near_owner(&s, &target).await? && !confirmed("confirmOwnNetwork") {
        return Err(ApiError::bad("This IP is on the same network as one of your devices. Confirm on the IP screen to ban it anyway."));
    }
    if b.get("duration") == Some(&json!("permanent")) && !confirmed("confirmPermanent") {
        return Err(ApiError::bad("A permanent ban needs a confirmation on the IP screen"));
    }
    let duration = b.get("duration").map_or_else(|| "24h".to_owned(), py_str);
    let name = device.name();
    let state = bans::ban(&s, &target, name, &duration).await?;
    forget(&s, &["shield", "geo", "security", "live"]);
    s.audit(name, "manual_ban", &target, &ip).await?;
    let mut event = Map::new();
    event.insert("ip".into(), json!(target));
    event.insert("source".into(), json!("manual"));
    event.insert("reason".into(), json!(format!("Banned by {name}")));
    event.insert("reasonFr".into(), json!(format!("Banni par {name}")));
    s.publish("ban", event, false);
    Ok(Reply(state))
}

/// Python's `/geo/lowtrust` and `/shield/originlock` branch.
async fn perimeter(
    s: &AppState,
    device: &Device,
    b: &Map<String, Value>,
    ip: &str,
    control: &str,
    host: &str,
) -> ApiResult<dto::PerimeterState> {
    let Some(Value::Bool(enabled)) = b.get("enabled") else {
        return Err(ApiError::bad("Send enabled as true or false"));
    };
    let state = match nft::perimeter_set(s, control, *enabled, host).await {
        Ok(state) => state,
        Err(ApiError::BadRequest(m)) => {
            s.audit(device.name(), &format!("{control}_failed"), &m, ip).await?;
            return Err(ApiError::BadRequest(m));
        }
        Err(e) => return Err(e),
    };
    s.cache.pop("security");
    s.audit(device.name(), control, if *enabled { "on" } else { "off" }, ip).await?;
    Ok(state)
}

/// `POST /geo/lowtrust` (owner). Python: `perimeter_set("lowtrust", ...)`; audits `lowtrust on|off` or
/// `lowtrust_failed <message>`. 400 `Send enabled as true or false`, `Missing on the server: <file>`, `The firewall
/// did not take the change, check the agent log`, `Command failed: nft: ...`.
#[utoipa::path(post, path = "/geo/lowtrust", tag = "shield", security(("helm" = [])), request_body = dto::EnabledBody,
    responses((status = 200, body = dto::PerimeterState), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn lowtrust(
    State(s): State<AppState>,
    device: Device,
    headers: http::HeaderMap,
    JsonObject(b): JsonObject,
    ClientIp(ip): ClientIp,
) -> ApiResult<Reply<dto::PerimeterState>> {
    device.require_owner()?;
    let host = headers.get(http::header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    Ok(Reply(perimeter(&s, &device, &b, &ip, "lowtrust", host).await?))
}

/// `POST /shield/originlock` (owner). Python: `perimeter_set("originlock", ..., host=<Host header>)`; audits
/// `originlock on|off` or `originlock_failed <message>`. 400 as `/geo/lowtrust`, plus `This phone reaches the server
/// through <host> without Cloudflare: origin lock would cut it off. Turn on the Cloudflare proxy for it first.`
#[utoipa::path(post, path = "/shield/originlock", tag = "shield", security(("helm" = [])), request_body = dto::EnabledBody,
    responses((status = 200, body = dto::PerimeterState), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn originlock(
    State(s): State<AppState>,
    device: Device,
    headers: http::HeaderMap,
    JsonObject(b): JsonObject,
    ClientIp(ip): ClientIp,
) -> ApiResult<Reply<dto::PerimeterState>> {
    device.require_owner()?;
    let host = headers.get(http::header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    Ok(Reply(perimeter(&s, &device, &b, &ip, "originlock", host).await?))
}

/// Python `sorted({str(c).upper() for c in items})` (or `str(c)` for continents).
fn wanted(items: &[Value], upper: bool) -> Vec<String> {
    let set: BTreeSet<String> = items.iter().map(|c| if upper { py_str(c).to_uppercase() } else { py_str(c) }).collect();
    set.into_iter().collect()
}

/// `POST /geo/block` (owner). Python: `authed` `/geo/block` branch, `geo_apply`; saves `geo.json`; drops `geo`,
/// `security`; audits `geo_block countries=<..> continents=<..>` or `geo_block_failed`; publishes
/// `system/geo_changed`.
#[utoipa::path(post, path = "/geo/block", tag = "shield", security(("helm" = [])), request_body = dto::GeoBlockBody,
    responses((status = 200, body = dto::GeoBlocked), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
              (status = 403, body = ErrorBody)))]
pub async fn geo_block(
    State(s): State<AppState>,
    device: Device,
    JsonObject(b): JsonObject,
    ClientIp(ip): ClientIp,
) -> ApiResult<Reply<dto::GeoBlocked>> {
    device.require_owner()?;
    let unknown = || ApiError::bad("Unknown country or continent");
    let empty = Value::Array(Vec::new());
    let (Value::Array(countries), Value::Array(continents)) = (b.get("countries").unwrap_or(&empty), b.get("continents").unwrap_or(&empty))
    else {
        return Err(unknown());
    };
    let wanted_c = wanted(countries, true);
    let wanted_k = wanted(continents, false);
    if wanted_c.iter().any(|c| !is_country(c)) || wanted_k.iter().any(|k| !CONTINENTS.contains(&k.as_str())) {
        return Err(unknown());
    }
    let never = region::never_block(&s);
    let protected: Vec<&str> = wanted_c.iter().filter(|c| never.contains(*c)).map(String::as_str).collect();
    if !protected.is_empty() {
        return Err(ApiError::bad(format!("Always allowed, cannot be blocked: {}", protected.join(", "))));
    }
    let config = json!({"countries": wanted_c, "continents": wanted_k});
    let blocked = region::blocked_codes(&s, &config);
    if (!wanted_c.is_empty() || !wanted_k.is_empty()) && blocked.is_empty() {
        return Err(ApiError::bad("Nothing to block: every country chosen is always allowed"));
    }
    let mut phones: BTreeSet<String> = BTreeSet::new();
    for x in std::iter::once(ip.clone()).chain(phone_ips(&s).await?) {
        if is_public(&x) {
            let cc = s.geo.local_country(&x);
            if !cc.is_empty() {
                phones.insert(cc);
            }
        }
    }
    let cut: Vec<&str> = blocked.iter().filter(|c| phones.contains(*c)).map(String::as_str).collect();
    if !cut.is_empty() {
        return Err(ApiError::bad(format!("Your phones are in {}: blocking it would cut them off", cut.join(", "))));
    }
    let keep: Vec<String> = if is_public(&ip) { vec![ip.clone()] } else { Vec::new() };
    let name = device.name();
    let count = match region::geo_apply(&s, &config, &keep).await {
        Ok(n) => n,
        Err(ApiError::BadRequest(m)) => {
            s.audit(name, "geo_block_failed", &m, &ip).await?;
            return Err(ApiError::BadRequest(m));
        }
        Err(e) => return Err(e),
    };
    helm_core::jsonfile::save_json(&s.config.paths.state, "geo.json", &config)?;
    forget(&s, &["geo", "security"]);
    s.audit(name, "geo_block", format!("countries={} continents={}", wanted_c.join(","), wanted_k.join(",")), &ip).await?;
    let n = blocked.len();
    s.publish(
        "system",
        ev(
            "geo_changed",
            "Region blocking updated",
            &format!("{n} countries blocked, {count} IP ranges, by {name}"),
            "Blocage des régions mis à jour",
            &format!("{n} pays bloqués, {count} plages d’IP, par {name}"),
            json!({}),
        ),
        false,
    );
    Ok(Reply(dto::GeoBlocked {
        ok: true,
        blocked_countries: blocked,
        ranges: i64::try_from(count).unwrap_or(i64::MAX),
        applied: region::geo_applied(&s).await,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => Map::new(),
        }
    }

    #[test]
    fn minutes() {
        assert_eq!(panic_minutes(&obj(json!({}))).unwrap(), 60);
        assert_eq!(panic_minutes(&obj(json!({"minutes": 0}))).unwrap(), 0);
        assert_eq!(panic_minutes(&obj(json!({"minutes": 720}))).unwrap(), 720);
        for bad in [json!("30"), json!(true), json!(721), json!(-1), json!(1.5), json!(30.0), json!(null), json!([1])] {
            assert!(panic_minutes(&obj(json!({ "minutes": bad }))).is_err(), "{bad}");
        }
    }

    #[test]
    fn targets_and_wanted() {
        assert_eq!(target_ip(&obj(json!({"ip": " ::ffff:45.33.2.3 "}))).unwrap(), "45.33.2.3");
        for bad in
            [json!({}), json!({"ip": "nope"}), json!({"ip": "10.0.0.0/8"}), json!({"ip": ["1.2.3.4"]}), json!({"ip": "fe80::1%eth0"})]
        {
            assert_eq!(target_ip(&obj(bad)).unwrap_err().to_string(), "Not an IP address");
        }
        assert_eq!(wanted(&[json!("fr"), json!("FR"), json!("de")], true), ["DE", "FR"]);
        assert_eq!(wanted(&[json!("Africa"), json!(5)], false), ["5", "Africa"]);
    }
}
