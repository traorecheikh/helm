//! `GET /capabilities` and the Dokploy webhook classifier.
//!
//! Python sources: `capabilities`, `cscli_cmd` (the "is CrowdSec there" half), `dokploy_kind`.

use crate::dto::Capabilities;
use bytes::Bytes;
use helm_core::clients::{coolify, dokploy};
use helm_core::config::VERSION;
use helm_core::prelude::*;
use helm_core::runner::RunnerExt;
use http::{Method, StatusCode};

/// Python `cscli_cmd() is not None`: a host cscli binary, or a running container named exactly `crowdsec`.
/// (Kept here rather than calling `helm_shield::cscli_cmd`, whose signature cannot run a command yet.)
pub async fn crowdsec_installed(state: &AppState) -> bool {
    if state.config.paths.cscli_bins.iter().any(|p| p.exists()) {
        return true;
    }
    let out = state.runner.run_text(&["docker", "ps", "-q", "--filter", "name=^crowdsec$"], 20).await;
    out.split_whitespace().next().is_some()
}

/// Python `capabilities()`: what this server runs, for the app to show the right screens.
pub async fn capabilities(state: AppState) -> ApiResult<Capabilities> {
    let images = state.runner.run_text(&["docker", "ps", "--format", "{{.Image}}"], 10).await;
    let dokploy_ok = dokploy(&state, &Method::GET, "settings.getDokployVersion", "", Bytes::new()).await.status == StatusCode::OK;
    let coolify_ok = coolify(&state, &Method::GET, "version", "", Bytes::new()).await.status == StatusCode::OK;
    let docker = !state.runner.run_text(&["docker", "version", "--format", "{{.Server.Version}}"], 10).await.trim().is_empty();
    let fail2ban = state.runner.which("fail2ban-client").is_some() && state.config.paths.f2b_db.exists();
    let crowdsec = crowdsec_installed(&state).await;
    let traefik = state.config.paths.traefik_dynamic.is_dir() || images.contains("traefik");
    let stalwart = state.config.stalwart_env.as_ref().is_some_and(|p| p.is_file());
    let ssh = !helm_core::geo::never_block(&state.config).is_empty();
    let platform = if dokploy_ok {
        "dokploy"
    } else if coolify_ok {
        "coolify"
    } else {
        "none"
    };
    Ok(Capabilities {
        platform: platform.into(),
        dokploy: dokploy_ok,
        coolify: coolify_ok,
        docker,
        fail2ban,
        crowdsec,
        traefik,
        stalwart,
        ssh,
        version: VERSION.into(),
        role: None,
    })
}

/// Python `dokploy_kind(text)`: the alert kind of a Dokploy notification, from its words (first rule wins).
pub fn dokploy_kind(text: &str) -> &'static str {
    const RULES: &[(&[&str], &str)] = &[
        (&["build", "error"], "build_error"),
        (&["backup", "error"], "backup_error"),
        (&["backup", "fail"], "backup_error"),
        (&["threshold"], "threshold"),
        (&["cpu"], "threshold"),
        (&["memory"], "threshold"),
        (&["backup"], "backup"),
        (&["clean"], "cleanup"),
        (&["restart"], "restart"),
        (&["deploy"], "deploy"),
        (&["build"], "deploy"),
    ];
    let t = text.to_lowercase();
    RULES.iter().find(|(words, _)| words.iter().all(|w| t.contains(w))).map_or("other", |(_, kind)| kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dokploy_kinds() {
        for (text, kind) in [
            ("Build Error Error: npm ERR! missing script", "build_error"),
            ("⚠️ Build Failed ⚠️Error: exit code 1 Build details", "build_error"),
            ("Database Backup Failed postgres", "backup_error"),
            ("Backup error: S3 refused", "backup_error"),
            ("Server Threshold Alert", "threshold"),
            ("CPU usage is 95%", "threshold"),
            ("Memory usage high", "threshold"),
            ("Database Backup Successful", "backup"),
            ("Docker Cleanup done", "cleanup"),
            ("Dokploy Server Restarted", "restart"),
            ("Deployment succeeded for web", "deploy"),
            ("✅ Build Success", "deploy"),
            ("Hello", "other"),
            ("", "other"),
        ] {
            assert_eq!(dokploy_kind(text), kind, "{text}");
        }
    }
}
