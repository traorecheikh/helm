//! Network probes: Python `http_check`, `http_status`, `cert_expiry` and `resolve`.
//!
//! They go through a [`Probe`] kept in the crate state so tests can swap them ([`set_probe`]). The real one
//! ([`RealProbe`]) uses reqwest (rustls, the system's trust store like Python's `ssl.create_default_context()`),
//! follows redirects like urllib (10 at most), sends `User-Agent: helm-agent`, and reports failures with the text
//! Python's `str(e.reason)` gave for the common cases (`[Errno 111] Connection refused`, `timed out`,
//! `[SSL: CERTIFICATE_VERIFY_FAILED] ...`), cut to 80 characters.

use crate::pyfmt::idna_error;
use futures::future::BoxFuture;
use helm_core::AppState;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Address family of a lookup (Python `socket.AF_INET` / `AF_INET6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// A records.
    V4,
    /// AAAA records.
    V6,
}

/// What the watch module asks the network.
pub trait Probe: Send + Sync + 'static {
    /// Python `http_check(hostname)`: `("up" | "down", reason)`; the reason of a site that answered is
    /// `HTTP <status> · <latency ms>`.
    fn http_check<'a>(&'a self, host: &'a str) -> BoxFuture<'a, (String, String)>;
    /// Python `http_status(host)`: the status of `GET https://<host>/`, 0 when it could not be reached.
    fn http_status<'a>(&'a self, host: &'a str) -> BoxFuture<'a, u16>;
    /// Python `cert_expiry(hostname)`: Unix seconds the (valid) certificate served on 443 expires, None on failure.
    fn cert_expiry<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Option<i64>>;
    /// Python `resolve(host, family)`: the addresses, deduplicated and sorted as text; [] on failure.
    fn resolve<'a>(&'a self, host: &'a str, family: Family) -> BoxFuture<'a, Vec<String>>;
}

/// Settings of a [`RealProbe`]. The defaults are the Python timeouts and the system trust store.
#[derive(Debug, Clone)]
pub struct ProbeOptions {
    /// `http_check` timeout (Python 10 s).
    pub check_timeout: Duration,
    /// `http_status` timeout (Python 15 s).
    pub status_timeout: Duration,
    /// `cert_expiry` timeout (Python 5 s).
    pub cert_timeout: Duration,
    /// Lookup timeout (Python had none; the resolver's own retries apply).
    pub resolve_timeout: Duration,
    /// PEM roots that replace the system trust store (tests).
    pub roots_pem: Vec<String>,
    /// Host name -> address used instead of DNS for HTTPS (tests: a local TLS server). The port goes in the URL
    /// (reqwest ignores the port of a DNS override), so the `Host` header carries it too.
    pub overrides: HashMap<String, SocketAddr>,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            check_timeout: Duration::from_secs(10),
            status_timeout: Duration::from_secs(15),
            cert_timeout: Duration::from_secs(5),
            resolve_timeout: Duration::from_secs(10),
            roots_pem: Vec::new(),
            overrides: HashMap::new(),
        }
    }
}

/// The real network.
pub struct RealProbe {
    options: ProbeOptions,
    check: Result<reqwest::Client, String>,
    status: Result<reqwest::Client, String>,
    cert: Result<reqwest::Client, String>,
}

impl std::fmt::Debug for RealProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealProbe").field("options", &self.options).finish_non_exhaustive()
    }
}

fn redirects() -> reqwest::redirect::Policy {
    // urllib's HTTPRedirectHandler: at most 10 redirects; past that the last 3xx is the answer.
    reqwest::redirect::Policy::custom(|attempt| if attempt.previous().len() >= 10 { attempt.stop() } else { attempt.follow() })
}

/// `h09`: a peer that answers something other than HTTP is read as an HTTP/0.9 response instead of an error, so
/// `http_check` can report the line it sent (Python's `BadStatusLine`) and `cert_expiry` still sees the certificate.
fn client(options: &ProbeOptions, timeout: Duration, follow: bool, tls_info: bool, h09: bool) -> Result<reqwest::Client, String> {
    let mut b = reqwest::Client::builder()
        .user_agent("helm-agent")
        .no_proxy()
        .timeout(timeout)
        .connect_timeout(timeout)
        .tls_info(tls_info)
        .redirect(if follow { redirects() } else { reqwest::redirect::Policy::none() });
    if h09 {
        b = b.http09_responses();
    }
    if !options.roots_pem.is_empty() {
        let mut roots = Vec::new();
        for pem in &options.roots_pem {
            roots.push(reqwest::Certificate::from_pem(pem.as_bytes()).map_err(|e| e.to_string())?);
        }
        b = b.tls_certs_only(roots);
    }
    for (host, addr) in &options.overrides {
        b = b.resolve(host, *addr);
    }
    b.build().map_err(|e| e.to_string())
}

impl RealProbe {
    /// A probe with these options.
    pub fn new(options: ProbeOptions) -> Self {
        let check = client(&options, options.check_timeout, true, false, true);
        let status = client(&options, options.status_timeout, true, false, false);
        let cert = client(&options, options.cert_timeout, false, true, true);
        Self { options, check, status, cert }
    }

    /// The production probe.
    pub fn system() -> Self {
        Self::new(ProbeOptions::default())
    }

    /// The URL of a site: `https://<host>/`, with the port of an override when one is set.
    fn url(&self, host: &str) -> Result<reqwest::Url, String> {
        let mut url = site_url(host)?;
        if let Some(addr) = self.options.overrides.get(host) {
            url.set_port(Some(addr.port())).map_err(|()| "cannot set the port".to_owned())?;
        }
        Ok(url)
    }
}

/// `https://<host>/`, or the Python failure text when the name cannot be used.
fn site_url(host: &str) -> Result<reqwest::Url, String> {
    if let Some(e) = idna_error(host) {
        return Err(e);
    }
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
        return Err("no host given".into());
    }
    reqwest::Url::parse(&format!("https://{host}/")).map_err(|e| e.to_string())
}

const SSL: &str = "(_ssl.c:1006)";

/// Python's text for a failed request (`str(getattr(e, "reason", e) or type(e).__name__)`), for the cases that
/// matter: refused, timed out, name lookups, certificate checks, a peer that hangs up.
pub fn failure_text(err: &reqwest::Error, host: &str) -> String {
    if err.is_timeout() {
        return "timed out".into();
    }
    let mut chain: Vec<&(dyn std::error::Error + 'static)> = Vec::new();
    let mut src: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = src {
        chain.push(e);
        src = e.source();
    }
    let whole = chain.iter().map(|e| e.to_string()).collect::<Vec<_>>().join(": ");
    let lower = whole.to_lowercase();
    if lower.contains("invalid peer certificate") {
        let detail = if lower.contains("expired") {
            "certificate has expired".to_owned()
        } else if lower.contains("not valid for name") || lower.contains("notvalidforname") {
            format!("Hostname mismatch, certificate is not valid for '{host}'.")
        } else if lower.contains("not valid yet") || lower.contains("notvalidyet") {
            "certificate is not yet valid".to_owned()
        } else if lower.contains("revoked") {
            "certificate revoked".to_owned()
        } else if lower.contains("unknownissuer") || lower.contains("unknown issuer") {
            "unable to get local issuer certificate".to_owned()
        } else {
            "certificate verify failed".to_owned()
        };
        return format!("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: {detail} {SSL}");
    }
    for e in &chain {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            if io.kind() == std::io::ErrorKind::TimedOut {
                return "timed out".into();
            }
            if let Some(code) = io.raw_os_error() {
                let text = io.to_string();
                let text = text.split(" (os error").next().unwrap_or(&text).to_owned();
                return format!("[Errno {code}] {text}");
            }
        }
    }
    const LOOKUP: &str = "failed to lookup address information: ";
    if let Some(at) = whole.find(LOOKUP) {
        let what = whole.get(at + LOOKUP.len()..).unwrap_or("").split(':').next().unwrap_or("").trim().to_owned();
        let code = match what.as_str() {
            "Temporary failure in name resolution" => -3,
            "No address associated with hostname" => -5,
            _ => -2,
        };
        return format!("[Errno {code}] {what}");
    }
    if lower.contains("corrupt message") || lower.contains("invalidcontenttype") || lower.contains("invalid content type") {
        return format!("[SSL: WRONG_VERSION_NUMBER] wrong version number {SSL}");
    }
    if lower.contains("tls handshake eof") || lower.contains("unexpected eof") || lower.contains("handshake eof") {
        return format!("[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol {SSL}");
    }
    if lower.contains("alert") && lower.contains("handshake") {
        return format!("[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] sslv3 alert handshake failure {SSL}");
    }
    if lower.contains("connection closed before message completed") || lower.contains("incompletemessage") {
        return "Remote end closed connection without response".into();
    }
    if lower.contains("connection reset") {
        return "[Errno 104] Connection reset by peer".into();
    }
    chain.last().map(|e| e.to_string()).filter(|t| !t.is_empty()).unwrap_or_else(|| "Error".into())
}

fn cut(text: &str, n: usize) -> String {
    text.chars().take(n).collect()
}

/// Python's `str(BadStatusLine(line))` for a peer that does not speak HTTP: the first line it sends (up to and
/// including the newline, read as Latin-1, at most 65537 bytes like `http.client`). The HEAD answer carried no body,
/// so the line is read again with a GET. A peer that says nothing gives Python's `RemoteDisconnected` text.
async fn not_http_line(client: &reqwest::Client, url: reqwest::Url, host: &str) -> String {
    const LINE_MAX: usize = 65537;
    let mut resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => return failure_text(&e, host),
    };
    let mut line: Vec<u8> = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        line.extend_from_slice(&chunk);
        if let Some(end) = line.iter().position(|b| *b == b'\n') {
            line.truncate(end + 1);
            break;
        }
        if line.len() >= LINE_MAX {
            return "got more than 65536 bytes when reading status line".into();
        }
    }
    if line.is_empty() {
        return "Remote end closed connection without response".into();
    }
    line.iter().map(|b| char::from(*b)).collect()
}

impl Probe for RealProbe {
    fn http_check<'a>(&'a self, host: &'a str) -> BoxFuture<'a, (String, String)> {
        Box::pin(async move {
            let down = |reason: String| ("down".to_owned(), cut(&reason, 80));
            let url = match self.url(host) {
                Ok(u) => u,
                Err(e) => return down(e),
            };
            let client = match &self.check {
                Ok(c) => c,
                Err(e) => return down(e.clone()),
            };
            let started = Instant::now();
            match client.head(url.clone()).send().await {
                Ok(resp) if resp.version() == reqwest::Version::HTTP_09 => down(not_http_line(client, url, host).await),
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let latency = started.elapsed().as_millis();
                    ((if status < 500 { "up" } else { "down" }).to_owned(), format!("HTTP {status} \u{b7} {latency}"))
                }
                Err(e) => down(failure_text(&e, host)),
            }
        })
    }

    fn http_status<'a>(&'a self, host: &'a str) -> BoxFuture<'a, u16> {
        Box::pin(async move {
            let (Ok(url), Ok(client)) = (self.url(host), &self.status) else { return 0 };
            match client.get(url).send().await {
                Ok(resp) => resp.status().as_u16(),
                Err(_) => 0,
            }
        })
    }

    fn cert_expiry<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Option<i64>> {
        Box::pin(async move {
            let (Ok(url), Ok(client)) = (self.url(host), &self.cert) else { return None };
            let resp = client.head(url).send().await.ok()?;
            let info = resp.extensions().get::<reqwest::tls::TlsInfo>()?;
            let der = info.peer_certificate()?;
            let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
            Some(cert.validity().not_after.timestamp())
        })
    }

    fn resolve<'a>(&'a self, host: &'a str, family: Family) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async move {
            if host.is_empty() || idna_error(host).is_some() {
                return Vec::new();
            }
            let lookup = tokio::net::lookup_host((host, 0));
            let Ok(Ok(addrs)) = tokio::time::timeout(self.options.resolve_timeout, lookup).await else { return Vec::new() };
            let mut out: Vec<String> = addrs
                .map(|a| a.ip())
                .filter(|ip| matches!((ip, family), (IpAddr::V4(_), Family::V4) | (IpAddr::V6(_), Family::V6)))
                .map(|ip| ip.to_string())
                .collect();
            out.sort();
            out.dedup();
            out
        })
    }
}

/// The probe slot in the crate state.
#[derive(Default)]
pub struct ProbeSlot {
    probe: RwLock<Option<Arc<dyn Probe>>>,
}

/// The probe in use (the real one unless a test set another).
pub fn probe(state: &AppState) -> Arc<dyn Probe> {
    let slot = state.module::<ProbeSlot>();
    if let Ok(guard) = slot.probe.read()
        && let Some(p) = guard.as_ref()
    {
        return Arc::clone(p);
    }
    let real: Arc<dyn Probe> = Arc::new(RealProbe::system());
    if let Ok(mut guard) = slot.probe.write() {
        return Arc::clone(guard.get_or_insert(real));
    }
    real
}

/// Replaces the probe (tests).
pub fn set_probe(state: &AppState, probe: Arc<dyn Probe>) {
    if let Ok(mut guard) = state.module::<ProbeSlot>().probe.write() {
        *guard = Some(probe);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(site_url("shop.example.com").unwrap().as_str(), "https://shop.example.com/");
        assert!(site_url("www..example.com").unwrap_err().contains("label empty"));
        assert!(site_url("a b").is_err());
        assert!(site_url("user@evil.example").is_err());
        assert!(site_url("").is_err());
    }
}
