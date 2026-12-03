//! Signed requests (Python `Handler.verify`). Every route except `/health`, `/notify` and `/pair/*` needs:
//!
//! | Header             | Value                                                              |
//! |--------------------|--------------------------------------------------------------------|
//! | `X-Helm-Device`    | device id (non-empty)                                              |
//! | `X-Helm-Time`      | unix seconds, ASCII digits only                                    |
//! | `X-Helm-Nonce`     | 32 lowercase hex characters, never reused within 120 s             |
//! | `X-Helm-Signature` | base64 (standard alphabet, padded) of a DER ECDSA P-256 signature  |
//!
//! signed message: `METHOD\n<raw request target, path and ?query as sent>\n<X-Helm-Time>\n<nonce>\n<sha256 hex of body>`.
//!
//! Checks in this order, each a 401 with this exact message: headers (`missing signature`), clock
//! (`clock skew, check the phone's time`, more than 60 s off), device (`unknown device`), signature (`bad signature`;
//! raw `r||s` signatures are refused, high-S is accepted like OpenSSL), `revoked` (only after a valid signature, so
//! nobody but the phone itself learns it), nonce (`replayed request`).
//! Then `last_seen_at`/`last_ip` are updated, `device_ips` learns the address (rows older than 30 days go), and a
//! public address the device never used triggers the `firewall_refresh` hook in the background.
//! A failure is audited (`-`, `auth_failed`, message, ip) at most 20 times a minute per address. After success the
//! device budget `dev:<id>` (300/min) applies: 429 `Too many requests, slow down`.

use crate::db::DeviceRow;
use crate::error::{ApiError, ApiResult, SLOW_DOWN};
use crate::extract::{ClientIp, RawBody};
use crate::ratelimit::{AUTHFAIL_PER_MINUTE, DEVICE_PER_MINUTE};
use crate::state::{AppState, CLOCK_SKEW};
use axum::extract::FromRequestParts;
use base64::Engine;
use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
use http::request::Parts;
use http::{HeaderMap, Method};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};

/// Header names.
pub const H_DEVICE: &str = "x-helm-device";
/// Header names.
pub const H_TIME: &str = "x-helm-time";
/// Header names.
pub const H_NONCE: &str = "x-helm-nonce";
/// Header names.
pub const H_SIGNATURE: &str = "x-helm-signature";

/// Python `base64.b64decode(s, validate=True)`: standard alphabet, padding required, non-zero trailing bits accepted.
pub const B64: GeneralPurpose =
    GeneralPurpose::new(&base64::alphabet::STANDARD, GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true));

/// A verified device, available to handlers as an extractor.
#[derive(Debug, Clone)]
pub struct Device {
    /// The `devices` row as it was before this request.
    pub row: DeviceRow,
    /// The address this request came from (after the proxy rules).
    pub ip: String,
}

impl Device {
    /// Device id.
    pub fn id(&self) -> &str {
        &self.row.id
    }

    /// Device name (audit rows use it).
    pub fn name(&self) -> &str {
        &self.row.name
    }

    /// True for the owner phone.
    pub fn is_owner(&self) -> bool {
        self.row.is_owner()
    }

    /// 403 `Only the owner phone can do this` for members (Python `owner_only(owner)` / guarded fallback).
    pub fn require_owner(&self) -> ApiResult<()> {
        if self.is_owner() { Ok(()) } else { Err(ApiError::owner_only()) }
    }
}

/// A verified owner device: members get 403 `Only the owner phone can do this`. Use only on routes where Python
/// checked ownership before parsing anything else (GET routes); for POST routes take [`Device`], parse the body,
/// then call [`Device::require_owner`].
#[derive(Debug, Clone)]
pub struct OwnerDevice(pub Device);

/// The bytes a phone signs.
pub fn signing_message(method: &str, target: &str, stamp: &str, nonce: &str, body: &[u8]) -> Vec<u8> {
    let digest = hex::encode(Sha256::digest(body));
    [method, target, stamp, nonce, digest.as_str()].join("\n").into_bytes()
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

fn is_nonce(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Verifies a DER signature over `message` with a base64 DER SubjectPublicKeyInfo P-256 key.
pub fn signature_ok(pubkey_b64: &str, signature_b64: &str, message: &[u8]) -> bool {
    let Ok(der) = B64.decode(pubkey_b64) else { return false };
    let Ok(key) = VerifyingKey::from_public_key_der(&der) else { return false };
    let Ok(raw) = B64.decode(signature_b64) else { return false };
    let Ok(sig) = Signature::from_der(&raw) else { return false };
    // OpenSSL (the Python agent) accepts both S forms; normalising first accepts the high form too.
    let sig = sig.normalize_s();
    key.verify(message, &sig).is_ok()
}

/// Python `verify(body)` without the audit and the device budget (see [`Device`] extractor for those).
pub async fn verify(state: &AppState, method: &Method, target: &str, headers: &HeaderMap, body: &[u8], ip: &str) -> ApiResult<Device> {
    let device_id = header(headers, H_DEVICE).to_owned();
    let stamp = header(headers, H_TIME).to_owned();
    let nonce = header(headers, H_NONCE).to_owned();
    let signature = header(headers, H_SIGNATURE).to_owned();
    if device_id.is_empty() || !crate::py::is_ascii_digits(&stamp) || !is_nonce(&nonce) || signature.is_empty() {
        return Err(ApiError::Unauthorized("missing signature".into()));
    }
    // Digits only, so the only failure is overflow: such a stamp is far off anyway.
    let skewed = match stamp.parse::<i128>() {
        Ok(s) => (state.now() - s as f64).abs() > CLOCK_SKEW as f64,
        Err(_) => true,
    };
    if skewed {
        return Err(ApiError::Unauthorized("clock skew, check the phone's time".into()));
    }
    let id = device_id.clone();
    let row = state
        .db
        .call(move |con| {
            let mut stmt = con.prepare("SELECT * FROM devices WHERE id=?")?;
            let mut rows = stmt.query([&id])?;
            match rows.next()? {
                Some(r) => Ok(Some(DeviceRow::from_row(r)?)),
                None => Ok(None),
            }
        })
        .await?;
    let Some(row) = row else { return Err(ApiError::Unauthorized("unknown device".into())) };
    let message = signing_message(method.as_str(), target, &stamp, &nonce, body);
    // The signature is checked before `revoked` is answered: only the phone itself learns that it was revoked.
    if !signature_ok(&row.pubkey, &signature, &message) {
        return Err(ApiError::Unauthorized("bad signature".into()));
    }
    if row.revoked {
        return Err(ApiError::Unauthorized("revoked".into()));
    }
    let now = state.now();
    if !state.nonces.use_once(&nonce, now) {
        return Err(ApiError::Unauthorized("replayed request".into()));
    }
    let (new_ip, id, at) = (ip.to_owned(), device_id.clone(), now as i64);
    let fresh = state
        .db
        .call(move |con| {
            let tx = con.transaction()?;
            tx.execute("UPDATE devices SET last_seen_at=?, last_ip=? WHERE id=?", rusqlite::params![at, new_ip, id])?;
            let fresh = tx.execute("INSERT OR IGNORE INTO device_ips VALUES(?,?,?)", rusqlite::params![id, new_ip, at])?;
            if fresh == 0 {
                tx.execute("UPDATE device_ips SET seen_at=? WHERE device_id=? AND ip=?", rusqlite::params![at, id, new_ip])?;
            }
            tx.execute("DELETE FROM device_ips WHERE seen_at < ?", [at - 30 * 86400])?;
            tx.commit()?;
            Ok(fresh > 0)
        })
        .await?;
    if fresh && crate::net::is_public(ip) {
        // A new phone address: every Helm rule set that keeps phones reachable must learn it.
        state.spawn_firewall_refresh();
    }
    Ok(Device { row, ip: ip.to_owned() })
}

/// The raw request target as the phone sent it (Python `self.path`).
pub fn request_target(parts: &Parts) -> String {
    let uri = parts.extensions.get::<axum::extract::OriginalUri>().map(|o| &o.0).unwrap_or(&parts.uri);
    uri.path_and_query().map(|p| p.as_str().to_owned()).unwrap_or_else(|| uri.path().to_owned())
}

/// Verifies once per request: the result is cached in the request extensions so `Device` and `OwnerDevice` (or a
/// fallback) never consume the nonce twice.
pub async fn device_from_parts(parts: &mut Parts, state: &AppState) -> ApiResult<Device> {
    if let Some(d) = parts.extensions.get::<Device>() {
        return Ok(d.clone());
    }
    let ip = parts.extensions.get::<ClientIp>().cloned().map(|c| c.0).ok_or_else(|| ApiError::internal("ClientIp missing"))?;
    let body = parts.extensions.get::<RawBody>().cloned().unwrap_or_default();
    let target = request_target(parts);
    match verify(state, &parts.method, &target, &parts.headers, &body.0, &ip).await {
        Ok(device) => {
            if !state.rate.check(&format!("dev:{}", device.id()), DEVICE_PER_MINUTE) {
                return Err(ApiError::TooMany(SLOW_DOWN.into()));
            }
            parts.extensions.insert(device.clone());
            Ok(device)
        }
        Err(ApiError::Unauthorized(msg)) => {
            if state.rate.check(&format!("authfail:{ip}"), AUTHFAIL_PER_MINUTE)
                && let Err(e) = state.audit("-", "auth_failed", &msg, &ip).await
            {
                tracing::warn!("audit auth_failed: {e}");
            }
            Err(ApiError::Unauthorized(msg))
        }
        Err(other) => Err(other),
    }
}

impl FromRequestParts<AppState> for Device {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        device_from_parts(parts, state).await
    }
}

impl FromRequestParts<AppState> for OwnerDevice {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let device = device_from_parts(parts, state).await?;
        device.require_owner()?;
        Ok(Self(device))
    }
}
