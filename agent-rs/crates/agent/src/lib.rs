//! The Helm agent assembled: every module router, every background job, the start-up sequence of Python `serve()`
//! and the embedded PWA. `main.rs` is only the command line around this.

#[cfg(feature = "pwa")]
pub mod pwa;

use helm_core::jobs::Job;
use helm_core::state::AppState;
use utoipa_axum::router::OpenApiRouter;

/// Every API route, documented (the PWA routes are added undocumented when the feature is on).
pub fn routes() -> OpenApiRouter<AppState> {
    let routes = helm_core::openapi::root()
        .merge(helm_access::router())
        .merge(helm_shield::router())
        .merge(helm_web::router())
        .merge(helm_apps::router())
        .merge(helm_proxy::router())
        .merge(helm_watch::router())
        .merge(helm_maint::router())
        .merge(helm_ops::router());
    #[cfg(feature = "pwa")]
    let routes = routes.merge(pwa::router());
    routes
}

/// The OpenAPI 3.1 document of the agent (what `helm-agent openapi` prints).
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut doc = routes().split_for_parts().1;
    helm_core::openapi::finish(&mut doc);
    doc
}

/// Every background job of every module (Python `serve()` threads and `warmer()`).
pub fn jobs() -> Vec<Job> {
    [
        helm_access::jobs(),
        helm_shield::jobs(),
        helm_web::jobs(),
        helm_apps::jobs(),
        helm_proxy::jobs(),
        helm_watch::jobs(),
        helm_maint::jobs(),
        helm_ops::jobs(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Registers the cross-crate hooks core calls into (Python called these functions directly).
pub fn register_hooks(state: &AppState) {
    // Set once per process; a second call (tests) keeps the first hook, which is the same function.
    let _ = state.hooks.firewall_refresh.set(helm_shield::firewall_refresh_hook());
    // The web app behind Traefik's or Caddy's `/helm` route (the proxy strips the prefix).
    #[cfg(feature = "pwa")]
    let _ = state.hooks.web_shell.set(pwa::behind_proxy);
    // The reboot planner needs the uptime monitor's last pass to know whether apps are healthy.
    helm_maint::set_monitor_source(state, std::sync::Arc::new(|s: &AppState| helm_watch::monitor_pass(s).0));
}

/// The synchronous part of Python `serve()` before the threads start: `init_db()` (done by `AppState::new`),
/// pairing code when unclaimed, `agent_firewall_pass()`, `clear_stale_updates_flag()`, events/mem/disk history.
/// Failures are logged, never fatal (Python printed them and went on).
pub async fn startup(state: &AppState) {
    let steps: [(&str, helm_core::ApiResult<()>); 4] = [
        ("pairing code", helm_access::startup(state).await),
        ("agent firewall", helm_shield::startup(state).await),
        ("updates flag", helm_maint::startup(state).await),
        ("history", helm_ops::startup(state).await),
    ];
    for (name, result) in steps {
        if let Err(e) = result {
            tracing::warn!("{name}: {e}");
        }
    }
}

/// The served application (routes, front layer, fallback) for `state`.
pub fn app(state: AppState) -> axum::Router {
    helm_core::app::build(state, routes()).0
}
