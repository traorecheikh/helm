//! The assembled agent: the OpenAPI document builds, every documented operation is mounted behind the front layer
//! and the signature check, every module route is ported (no 501 left), members are refused the owner routes and
//! the PWA is served unsigned without shadowing the API. Each module crate tests its own routes in depth.

use helm_core::testing::TestApp;
use http::Method;
use serde_json::json;
use std::time::Duration;

fn app() -> TestApp {
    let t = TestApp::new(helm_agent::routes());
    helm_agent::register_hooks(&t.state);
    t
}

/// Documented operations, `(method, path with parameters filled in)`.
fn operations() -> Vec<(Method, String)> {
    let doc = helm_agent::openapi();
    let mut out = Vec::new();
    for (path, item) in &doc.paths.paths {
        let concrete = path.split('/').map(|seg| if seg.starts_with('{') { "x" } else { seg }).collect::<Vec<_>>().join("/");
        for (method, present) in [(Method::GET, item.get.is_some()), (Method::POST, item.post.is_some()), (Method::PUT, item.put.is_some())]
        {
            if present {
                out.push((method, concrete.clone()));
            }
        }
    }
    out
}

#[test]
fn openapi_document_is_complete() {
    let doc = helm_agent::openapi();
    let json = doc.to_pretty_json().unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["openapi"], "3.1.0");
    assert!(v["components"]["securitySchemes"]["helm"].is_object());
    assert!(v["components"]["schemas"]["ErrorBody"].is_object());
    // 65 paths / 70 operations: the Python agent's public API plus PUT /dokploy/{procedure}, which Python served
    // undocumented.
    assert_eq!(doc.paths.paths.len(), 65, "{:?}", doc.paths.paths.keys().collect::<Vec<_>>());
    assert_eq!(operations().len(), 70);
    // Every signed operation names the scheme; only /health, /notify and pairing are open.
    let open: Vec<&str> = ["/health", "/notify", "/pair/claim", "/pair/request", "/pair/status"].to_vec();
    for (path, item) in &doc.paths.paths {
        for op in [&item.get, &item.post, &item.put].into_iter().flatten() {
            assert_eq!(op.security.is_none(), open.contains(&path.as_str()), "{path}");
        }
    }
    // Query parameters are documented as query parameters (generated clients build the URL from them).
    for (path, name) in [("/events/history", "limit"), ("/watchdog/diff", "path"), ("/watchdog/diff", "a"), ("/db/{container}", "database")]
    {
        let params = v["paths"][path]["get"]["parameters"].as_array().cloned().unwrap_or_default();
        let p = params.iter().find(|p| p["name"] == name).unwrap_or_else(|| panic!("{path} {name}"));
        assert_eq!(p["in"], "query", "{path} {name}");
    }
}

#[test]
fn every_job_has_a_unique_name() {
    let jobs = helm_agent::jobs();
    let mut names: Vec<_> = jobs.iter().map(|j| j.name).collect();
    names.sort_unstable();
    let before = names.len();
    names.dedup();
    assert_eq!(before, names.len(), "{names:?}");
    assert!(before >= 30);
}

#[tokio::test]
async fn every_operation_is_mounted_and_signed() {
    let t = app();
    let open = ["/health", "/notify", "/pair/claim", "/pair/request", "/pair/status"];
    for (method, path) in operations() {
        let r = t.request(method.clone(), &path).body(if method == Method::GET { "" } else { "{}" }).send().await;
        assert_ne!(r.status.as_u16(), 405, "{method} {path} is not mounted");
        if !open.contains(&path.as_str()) {
            assert_eq!(r.status.as_u16(), 401, "{method} {path} answers unsigned");
            assert_eq!(r.error(), "missing signature", "{method} {path}");
        }
    }
}

#[tokio::test]
async fn owner_reaches_every_handler() {
    // Every route is ported: none answers 501, none falls through to the 404/405 fallback. `/events` is a stream
    // that ends only at shutdown, so it is requested with the agent already stopping (it then ends at once).
    let t = app();
    for (method, path) in operations() {
        let key = format!("{method} {path}");
        if path == "/events" {
            continue;
        }
        let r = match method {
            Method::GET => tokio::time::timeout(Duration::from_secs(60), t.get(&t.owner, &path)).await,
            Method::POST => tokio::time::timeout(Duration::from_secs(60), t.post(&t.owner, &path, &json!({}))).await,
            _ => tokio::time::timeout(Duration::from_secs(60), t.put(&t.owner, &path, &json!({}))).await,
        };
        let r = r.unwrap_or_else(|_| panic!("{key} hung"));
        assert_ne!(r.status.as_u16(), 405, "{key}");
        assert_ne!(r.status.as_u16(), 501, "{key} is still a stub");
        if r.status.as_u16() == 404 {
            // Only a "not found" from the handler itself (e.g. /web/host for an unknown host) is acceptable.
            assert!(
                ["/web/host", "/env/diff", "/devices/x", "/pair/status"].contains(&path.as_str()) || r.status.as_u16() != 404,
                "{key} fell through: {}",
                r.text()
            );
        }
    }
    t.state.shutdown.cancel();
    let r = tokio::time::timeout(Duration::from_secs(10), t.get(&t.owner, "/events")).await.expect("/events hung after shutdown");
    assert_eq!(r.status.as_u16(), 200);
    assert!(r.header("content-type").unwrap_or_default().starts_with("text/event-stream"));
}

#[tokio::test]
async fn owner_routes_refuse_members() {
    let t = app();
    for path in ["/security/log", "/watchdog/diff", "/db/x", "/devices", "/logins", "/audit", "/env/history", "/secrets/findings"] {
        let r = t.get(&t.member, path).await;
        assert_eq!(r.status.as_u16(), 403, "GET {path}");
        assert_eq!(r.error(), "Only the owner phone can do this");
    }
    for path in ["/updates/install", "/vulns/run", "/disk/clean", "/db/x/query", "/reboot/cancel", "/notes", "/shield/ban", "/geo/block"] {
        let r = t.post(&t.member, path, &json!({})).await;
        assert_eq!(r.status.as_u16(), 403, "POST {path}");
    }
}

#[tokio::test]
async fn unknown_routes_follow_the_python_fallback() {
    let t = app();
    assert_eq!(t.get(&t.owner, "/nope").await.status.as_u16(), 404);
    assert_eq!(t.get(&t.member, "/shield/nope").await.status.as_u16(), 403);
    assert_eq!(t.request(Method::DELETE, "/stats").send().await.status.as_u16(), 501);
    // Unsigned unknown paths are 401, not 404: nothing about the route table leaks before authentication.
    assert_eq!(t.request(Method::GET, "/nope").send().await.status.as_u16(), 401);
}

#[cfg(feature = "pwa")]
#[tokio::test]
async fn pwa_is_served_without_a_signature() {
    let t = app();
    let r = t.request(Method::GET, "/helm/").send().await;
    assert_eq!(r.status.as_u16(), 200);
    assert!(r.header("content-type").unwrap_or_default().starts_with("text/html"));
    assert_eq!(r.header("cache-control"), Some("no-cache"));
    assert!(r.header("content-security-policy").unwrap_or_default().contains("default-src 'self'"));
    // Client-side routes get the shell; missing assets are 404.
    let r = t.request(Method::GET, "/helm/server/devices").send().await;
    assert_eq!(r.status.as_u16(), 200);
    assert_eq!(t.request(Method::GET, "/helm/assets/missing.js").send().await.status.as_u16(), 404);
    // Never a way out of the PWA folder, and never an API route through /helm.
    for target in ["/helm/../stats", "/helm/%2e%2e/stats", "/helm//stats", "/helm/..%2fstats"] {
        let r = t.request(Method::GET, target).send().await;
        assert!(r.header("content-type").unwrap_or_default().starts_with("text/html") || r.status.as_u16() >= 400, "{target}");
        assert!(!r.text().contains("\"cpu"), "{target}");
    }
    // The API is still signed: /stats without a signature is 401.
    assert_eq!(t.request(Method::GET, "/stats").send().await.status.as_u16(), 401);
    // Only GET.
    assert_eq!(t.request(Method::POST, "/helm/").body("{}").send().await.status.as_u16(), 401);
}

/// Behind Traefik's or Caddy's route `https://<domain>/helm/...` the proxy strips `/helm` and says so in
/// `X-Forwarded-Prefix`: the browser's `/helm/` reaches the agent as `/`. The web app must load there too, and tell
/// itself (a meta tag) that the API sits under `/helm`; signed requests and API calls never get the shell.
#[cfg(feature = "pwa")]
#[tokio::test]
async fn pwa_is_served_behind_a_prefix_stripping_proxy() {
    let t = app();
    const META: &str = "<meta name=\"helm-prefix\" content=\"/helm\">";
    let proxied = |method: Method, target: &str| t.request(method, target).header("x-forwarded-prefix", "/helm");
    for target in ["/", "/index.html"] {
        let r = proxied(Method::GET, target).send().await;
        assert_eq!(r.status.as_u16(), 200, "{target}");
        assert!(r.header("content-type").unwrap_or_default().starts_with("text/html"), "{target}");
        assert_eq!(r.header("cache-control"), Some("no-cache"), "{target}");
        assert!(r.text().contains(META), "{target}");
    }
    // A page load of a client-side route, even one named like an API route, gets the shell.
    for (target, name, value) in [
        ("/server/devices", "accept", "text/html,application/xhtml+xml,*/*;q=0.8"),
        ("/shield", "sec-fetch-mode", "navigate"),
        ("/stats", "accept", "text/html"),
    ] {
        let r = proxied(Method::GET, target).header(name, value).send().await;
        assert_eq!(r.status.as_u16(), 200, "{target}");
        assert!(r.text().contains(META), "{target}");
    }
    // API calls through the proxy are untouched: unsigned is 401, signed gets JSON even when it accepts HTML,
    // the public routes answer, and a missing asset is not the shell.
    assert_eq!(proxied(Method::GET, "/stats").send().await.status.as_u16(), 401);
    // A signed call is the API's even when it says it accepts HTML (the test host has no /proc: the handler's 500).
    let r = proxied(Method::GET, "/stats").header("accept", "text/html").signed(&t.owner).send().await;
    assert!(r.header("content-type").unwrap_or_default().starts_with("application/json"), "{}", r.status);
    assert!(!r.text().contains(META));
    assert_eq!(proxied(Method::GET, "/health").send().await.json()["ok"], true);
    assert_ne!(proxied(Method::GET, "/assets/missing.js").send().await.status.as_u16(), 200);
    assert_eq!(proxied(Method::POST, "/").body("{}").send().await.status.as_u16(), 401);
    for target in ["/../stats", "/%2e%2e/stats", "//stats"] {
        let r = proxied(Method::GET, target).header("accept", "text/html").send().await;
        assert!(!r.text().contains("\"cpu"), "{target}");
    }
    // Without the header (or with another prefix) nothing changes: `/` is the API's, and `/helm/` has no meta tag.
    assert_eq!(t.request(Method::GET, "/").send().await.status.as_u16(), 401);
    assert_eq!(t.request(Method::GET, "/").header("x-forwarded-prefix", "/other").send().await.status.as_u16(), 401);
    let r = t.request(Method::GET, "/helm/").send().await;
    assert_eq!(r.status.as_u16(), 200);
    assert!(!r.text().contains("helm-prefix"));
}

#[tokio::test]
async fn bare_prefixes_reach_their_handler() {
    // `/devices/`, `/shield/ip/`, `/logs/container/` reach their handler with an empty value, never the 403
    // fallback: an empty action is an unknown action (404 from the handler), an empty IP or name is a 400.
    let t = app();
    let r = t.post(&t.owner, "/devices/", &json!({})).await;
    assert_eq!((r.status.as_u16(), r.error().as_str()), (404, "Not found"), "{}", r.text());
    assert_eq!(t.get(&t.owner, "/shield/ip/").await.status.as_u16(), 400);
    assert_eq!(t.get(&t.owner, "/logs/container/").await.status.as_u16(), 400);
    let r = t.get(&t.owner, "/db/").await;
    assert_eq!((r.status.as_u16(), r.error().as_str()), (400, "Bad container name"));
    let r = t.get(&t.owner, "/dokploy/").await;
    assert_eq!((r.status.as_u16(), r.error().as_str()), (403, "This Dokploy action is not allowed from the app"));
    let r = t.get(&t.owner, "/coolify/").await;
    assert_eq!((r.status.as_u16(), r.error().as_str()), (403, "This Coolify action is not allowed from the app"));
}
