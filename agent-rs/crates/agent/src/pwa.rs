//! The PWA, embedded at build time from `agent-rs/pwa/dist` and served at `/helm/` without a signature (it is
//! static and holds no data; every API call it makes is signed). A build without `pwa/dist` serves a placeholder
//! page, so the workspace builds before the PWA exists. Not part of the Python agent: an addition of the port.

use axum::body::Body;
use axum::extract::Path;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use helm_core::error::ApiError;
use helm_core::state::AppState;
use http::{HeaderValue, StatusCode, header};
use rust_embed::RustEmbed;
use utoipa_axum::router::OpenApiRouter;

#[derive(RustEmbed)]
#[folder = "$CARGO_MANIFEST_DIR/../../pwa/dist"]
#[allow_missing = true]
struct Assets;

/// Served as `/helm/index.html` when the PWA was not built.
pub const PLACEHOLDER: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Helm</title></head>\
<body><p>The Helm web app is not part of this build.</p></body></html>";

/// Longest asset path accepted.
const MAX_PATH: usize = 512;

/// `/helm` (redirect), `/helm/` and `/helm/{*path}`.
pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .route("/helm", get(|| async { Redirect::permanent("/helm/") }))
        .route("/helm/", get(|| async { serve("index.html") }))
        .route("/helm/{*path}", get(|Path(path): Path<String>| async move { serve(&path) }))
}

/// A safe relative asset path: no empty, `.` or `..` segment, no backslash or NUL, bounded.
fn safe(path: &str) -> bool {
    path.len() <= MAX_PATH && !path.contains(['\\', '\0']) && path.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// The Content-Security-Policy of every PWA response (the build also puts it in a meta tag).
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; worker-src 'self'; manifest-src 'self'; base-uri 'self'; form-action 'none'; object-src 'none'; frame-ancestors 'none'";

/// How long a browser may keep a file: hashed build assets forever, the shell, the service worker and the manifest
/// never without asking (so an agent update reaches the phone at the next load), the rest one day.
fn cache_policy(path: &str) -> &'static str {
    if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else if path == "index.html"
        || path == "sw.js"
        || path == "registerSW.js"
        || path.ends_with(".webmanifest")
        || path.starts_with("workbox-")
    {
        "no-cache"
    } else {
        "public, max-age=86400"
    }
}

fn mime_of(path: &str) -> String {
    if path.ends_with(".webmanifest") {
        return "application/manifest+json".to_owned();
    }
    mime_guess::from_path(path).first_or_octet_stream().essence_str().to_owned()
}

fn serve(path: &str) -> Response {
    if !safe(path) {
        return ApiError::not_found().into_response();
    }
    if let Some(file) = Assets::get(path) {
        return file_response(file.data.into_owned(), &mime_of(path), cache_policy(path));
    }
    // A client-side route (no extension in the last segment) gets the app shell; a missing asset is a 404 (never
    // the shell, which a browser would then cache as JavaScript).
    let last = path.rsplit('/').next().unwrap_or(path);
    if path == "index.html" || !last.contains('.') {
        return match Assets::get("index.html") {
            Some(index) => file_response(index.data.into_owned(), "text/html", "no-cache"),
            None => file_response(PLACEHOLDER.as_bytes().to_vec(), "text/html", "no-cache"),
        };
    }
    ApiError::not_found().into_response()
}

/// The path prefix the installer's proxy routes (Traefik `stripPrefix`, Caddy `handle_path`) remove before the agent
/// sees a request, and announce in `X-Forwarded-Prefix`.
pub const PROXY_PREFIX: &str = "/helm";

/// The [`helm_core::state::Hooks::web_shell`] hook. Behind such a proxy the browser's `https://<domain>/helm/...`
/// arrives here without `/helm`, where the API lives too. An unsigned GET announcing the prefix gets the web app when
/// it asks for the shell (`/`, `/index.html`), for a file of the build, or loads a page (a client-side route, even
/// one named like an API route); anything else, signed requests above all, goes to the API as usual.
pub fn behind_proxy(parts: &http::request::Parts) -> Option<Response> {
    let header = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok());
    if parts.method != http::Method::GET || header("x-forwarded-prefix") != Some(PROXY_PREFIX) || header("x-helm-signature").is_some() {
        return None;
    }
    let path = parts.uri.path().strip_prefix('/')?;
    if path.is_empty() || path == "index.html" {
        return Some(proxied_shell());
    }
    if !safe(path) {
        return None;
    }
    if Assets::get(path).is_some() {
        return Some(serve(path));
    }
    let page_load = header("sec-fetch-mode") == Some("navigate") || header("accept").is_some_and(|a| a.contains("text/html"));
    let last = path.rsplit('/').next().unwrap_or(path);
    (page_load && !last.contains('.')).then(proxied_shell)
}

/// The app shell with `<meta name="helm-prefix" content="/helm">`: the web app then sends its calls under the prefix.
fn proxied_shell() -> Response {
    let index = Assets::get("index.html").map_or_else(|| PLACEHOLDER.as_bytes().to_vec(), |f| f.data.into_owned());
    let html = String::from_utf8_lossy(&index);
    let meta = format!("<meta name=\"helm-prefix\" content=\"{PROXY_PREFIX}\">");
    let html = if html.contains("<head>") { html.replacen("<head>", &format!("<head>{meta}"), 1) } else { format!("{meta}{html}") };
    let mut response = file_response(html.into_bytes(), "text/html", "no-cache");
    response.headers_mut().insert(header::VARY, HeaderValue::from_static("X-Forwarded-Prefix"));
    response
}

fn file_response(bytes: Vec<u8>, mime: &str, cache: &'static str) -> Response {
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    let value = if mime.starts_with("text/") || mime == "application/javascript" || mime == "application/manifest+json" {
        format!("{mime}; charset=utf-8")
    } else {
        mime.to_owned()
    };
    let headers = response.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&value) {
        headers.insert(header::CONTENT_TYPE, v);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_checked() {
        assert!(safe("index.html"));
        assert!(safe("assets/app-1.js"));
        for bad in ["", "../x", "a/../b", "a//b", "./a", "a\\b", "a\0b", &"a".repeat(600)] {
            assert!(!safe(bad), "{bad:?}");
        }
    }

    #[test]
    fn shell_or_placeholder_for_routes() {
        let r = serve("settings");
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[header::CONTENT_TYPE], "text/html; charset=utf-8");
        assert_eq!(serve("missing.js").status(), StatusCode::NOT_FOUND);
        assert_eq!(serve("../etc/passwd").status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn cache_headers_by_kind() {
        assert_eq!(cache_policy("assets/index-abc.js"), "public, max-age=31536000, immutable");
        for p in ["index.html", "sw.js", "registerSW.js", "manifest.webmanifest", "workbox-1234.js"] {
            assert_eq!(cache_policy(p), "no-cache", "{p}");
        }
        assert_eq!(cache_policy("icon-192.png"), "public, max-age=86400");
        assert_eq!(mime_of("manifest.webmanifest"), "application/manifest+json");
        let r = serve("settings");
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-cache");
        assert!(r.headers()[header::CONTENT_SECURITY_POLICY].to_str().unwrap().contains("frame-ancestors 'none'"));
    }
}
