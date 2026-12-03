//! Python `certs()` (Traefik's `acme.json`) and `dns_check()` (A/AAAA of every routed host).

use crate::dto;
use crate::probe::{Family, probe};
use crate::uptime::routed_hosts;
use base64::Engine;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use futures::StreamExt;
use helm_core::prelude::*;
use std::collections::BTreeSet;

/// Largest `acme.json` read (Traefik's file holds a few hundred certificates at most).
const ACME_MAX: u64 = 64 << 20;

/// Python `base64.b64decode(text)` (non-strict): characters outside the alphabet are dropped, padding is checked.
pub fn b64decode_lenient(text: &str) -> Option<Vec<u8>> {
    let kept: String = text.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')).collect();
    let engine = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true).with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
    );
    engine.decode(kept).ok()
}

/// One certificate entry of `acme.json`: (not after, issuer) of its first PEM certificate.
pub fn read_pem_cert(pem: &[u8]) -> Option<(i64, String)> {
    let (_, block) = x509_parser::pem::parse_x509_pem(pem).ok()?;
    let cert = block.parse_x509().ok()?;
    let issuer = cert.issuer();
    let name = issuer
        .iter_common_name()
        .next()
        .or_else(|| issuer.iter_organization().next())
        .map(|a| a.as_str().map(str::to_owned).unwrap_or_else(|_| String::from_utf8_lossy(a.as_slice()).into_owned()))
        .unwrap_or_default();
    Some((cert.validity().not_after.timestamp(), name))
}

/// Python `certs()`: every certificate of every resolver, soonest expiry first. A missing or broken file is [].
pub async fn certs(state: &AppState) -> ApiResult<Vec<dto::Cert>> {
    let path = state.config.paths.acme_json.clone();
    let data: Option<Value> = tokio::task::spawn_blocking(move || {
        let meta = std::fs::metadata(&path).ok()?;
        if meta.len() > ACME_MAX {
            return None;
        }
        serde_json::from_slice(&std::fs::read(&path).ok()?).ok()
    })
    .await?;
    let Some(Value::Object(data)) = data else { return Ok(Vec::new()) };
    let hosts: BTreeSet<String> = routed_hosts(state).await?.into_iter().collect();
    let now = state.now();
    let mut out = Vec::new();
    for resolver in data.values() {
        let Some(list) = resolver.get("Certificates").and_then(Value::as_array) else { continue };
        for c in list {
            let Some(c) = c.as_object() else { continue };
            let Some(text) = c.get("certificate").and_then(Value::as_str) else { continue };
            let Some((expires, issuer)) = b64decode_lenient(text).and_then(|pem| read_pem_cert(&pem)) else { continue };
            let domain = c.get("domain").and_then(Value::as_object);
            let main = domain.and_then(|d| d.get("main")).and_then(Value::as_str).unwrap_or("").to_owned();
            let sans: Vec<String> = domain
                .and_then(|d| d.get("sans"))
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_owned)).collect())
                .unwrap_or_default();
            let days = ((expires as f64 - now) / 86400.0).floor() as i64;
            let routed = hosts.contains(&main) || sans.iter().any(|s| hosts.contains(s));
            out.push(dto::Cert {
                domain: main,
                sans: sans.into_iter().take(10).collect(),
                issuer,
                not_after: expires,
                days_left: days,
                routed,
                auto_renew: true,
                renews_in_days: days - 30,
            });
        }
    }
    out.sort_by_key(|c| c.days_left);
    Ok(out)
}

/// Python `cached("server_ip", 86400, server_ip)`.
pub async fn server_ip_cached(state: &AppState) -> ApiResult<String> {
    let s = state.clone();
    state.cached("server_ip", 86400.0, move || async move { Ok(helm_core::hostinfo::server_ip(&s).await) }).await
}

/// Python `dns_check()`: for every routed host, its A and AAAA records and whether they point here (`ok`), at
/// Cloudflare only (`proxied`), nowhere (`missing`) or elsewhere (`mismatch`). Lookups run 8 at a time.
pub async fn dns_check(state: &AppState) -> ApiResult<Vec<dto::DnsRow>> {
    let ip = server_ip_cached(state).await?;
    let nets = helm_core::net::cloudflare_networks(&state.config.paths.perimeter);
    let hosts = routed_hosts(state).await?;
    let net = probe(state);
    let rows: Vec<(String, Vec<String>, Vec<String>)> = futures::stream::iter(hosts)
        .map(|host| {
            let net = net.clone();
            async move {
                let a = net.resolve(&host, Family::V4).await;
                let aaaa = net.resolve(&host, Family::V6).await;
                (host, a, aaaa)
            }
        })
        .buffered(8)
        .collect()
        .await;
    Ok(rows
        .into_iter()
        .map(|(host, a, aaaa)| {
            let status = if a.is_empty() {
                "missing"
            } else if a.contains(&ip) {
                "ok"
            } else if a.iter().all(|x| helm_core::net::in_networks(x, &nets)) {
                "proxied"
            } else {
                "mismatch"
            };
            dto::DnsRow { host, a, aaaa, status: status.into(), server_ip: ip.clone() }
        })
        .collect())
}

/// Python `cached("dns", 300, dns_check)`.
pub async fn dns_cached(state: &AppState) -> ApiResult<Vec<dto::DnsRow>> {
    let s = state.clone();
    state.cached("dns", 300.0, move || async move { dns_check(&s).await }).await
}

/// Python `cached("certs", 3600, certs)`.
pub async fn certs_cached(state: &AppState) -> ApiResult<Vec<dto::Cert>> {
    let s = state.clone();
    state.cached("certs", 3600.0, move || async move { certs(&s).await }).await
}
