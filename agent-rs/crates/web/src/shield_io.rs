//! The shield reads this module depends on, behind one seam.
//!
//! In production every call goes to `helm_shield`. Tests install a fake ([`set_shield`]), the way the Python suite
//! patches `perimeter_state`, `agent_port_state`, `f2b_jails`, `firewall_banned`, `cscli_cmd`, `nft_elements`...: the
//! web module is then tested on its own behaviour, whatever state the shield crate is in.

use futures::future::BoxFuture;
use helm_core::prelude::*;
use helm_shield::dto;
use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

/// Everything web reads from shield.
pub trait ShieldReads: Send + Sync {
    /// Python `geo_applied()`.
    fn geo_applied<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<dto::GeoApplied>>;
    /// Python `perimeter_state(name)`.
    fn perimeter_state<'a>(&'a self, s: &'a AppState, name: &'a str) -> BoxFuture<'a, ApiResult<dto::PerimeterState>>;
    /// Python `panic_state()`.
    fn panic_state<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<dto::PanicState>>;
    /// Python `f2b_bans(limit)`.
    fn f2b_bans<'a>(&'a self, s: &'a AppState, limit: usize) -> BoxFuture<'a, ApiResult<Vec<dto::Ban>>>;
    /// Python `f2b_jails()`.
    fn f2b_jails<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<Vec<dto::F2bJail>>>;
    /// Python `crowdsec_state()`.
    fn crowdsec_state<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<dto::CrowdsecState>>;
    /// Python `firewall_banned()`.
    fn firewall_banned<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<BTreeSet<String>>>;
    /// Python `agent_port_state()`.
    fn agent_port_state<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<dto::AgentPort>>;
    /// Python `nft_elements("helm-ssh", "allow4")`.
    fn ssh_lock_entries<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<Option<i64>>>;
    /// Python `crowdsec_decisions()`.
    fn crowdsec_decisions<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<Vec<Value>>>;
    /// Python `cscli_json("alerts", "list", "--since", since, "-l", limit)`.
    fn crowdsec_alerts<'a>(&'a self, s: &'a AppState, since: &'a str, limit: u32) -> BoxFuture<'a, ApiResult<Vec<Value>>>;
    /// Python `cscli_cmd() is not None`.
    fn crowdsec_installed(&self, s: &AppState) -> bool;
    /// Python `banned_ips()` (runs `fail2ban-client banned`).
    fn banned_ips<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, BTreeSet<String>> {
        Box::pin(helm_shield::nft::banned_ips(s))
    }
    /// Python `blocklist_ranges()` (runs `nft -j list set inet blocklist v4`).
    fn blocklist_ranges<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, (Vec<u128>, Vec<u128>)> {
        Box::pin(helm_shield::nft::blocklist_ranges(s))
    }
    /// Python `emit(batch)`: ban and threat alerts, rate limited.
    fn emit(&self, s: &AppState, batch: Vec<helm_shield::alerts::Alert>) {
        helm_shield::emit(s, batch);
    }
}

/// The production reads: `helm_shield`'s functions.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealShield;

impl ShieldReads for RealShield {
    fn geo_applied<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<dto::GeoApplied>> {
        Box::pin(helm_shield::geo_applied(s))
    }
    fn perimeter_state<'a>(&'a self, s: &'a AppState, name: &'a str) -> BoxFuture<'a, ApiResult<dto::PerimeterState>> {
        Box::pin(helm_shield::perimeter_state(s, name))
    }
    fn panic_state<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<dto::PanicState>> {
        Box::pin(helm_shield::panic_state(s))
    }
    fn f2b_bans<'a>(&'a self, s: &'a AppState, limit: usize) -> BoxFuture<'a, ApiResult<Vec<dto::Ban>>> {
        Box::pin(helm_shield::f2b_bans(s, Some(limit), None, false))
    }
    fn f2b_jails<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<Vec<dto::F2bJail>>> {
        Box::pin(helm_shield::f2b_jails(s))
    }
    fn crowdsec_state<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<dto::CrowdsecState>> {
        Box::pin(helm_shield::crowdsec_state(s))
    }
    fn firewall_banned<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<BTreeSet<String>>> {
        Box::pin(helm_shield::firewall_banned(s))
    }
    fn agent_port_state<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<dto::AgentPort>> {
        Box::pin(helm_shield::agent_port_state(s))
    }
    fn ssh_lock_entries<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<Option<i64>>> {
        Box::pin(helm_shield::ssh_lock_entries(s))
    }
    fn crowdsec_decisions<'a>(&'a self, s: &'a AppState) -> BoxFuture<'a, ApiResult<Vec<Value>>> {
        Box::pin(helm_shield::crowdsec_decisions(s, None))
    }
    fn crowdsec_alerts<'a>(&'a self, s: &'a AppState, since: &'a str, limit: u32) -> BoxFuture<'a, ApiResult<Vec<Value>>> {
        Box::pin(helm_shield::crowdsec_alerts(s, since, limit))
    }
    fn crowdsec_installed(&self, s: &AppState) -> bool {
        helm_shield::cscli_cmd(s).is_some()
    }
}

/// The reads in use for one agent state (module state).
#[derive(Default)]
pub struct ShieldSource(RwLock<Option<Arc<dyn ShieldReads>>>);

impl std::fmt::Debug for ShieldSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShieldSource").finish_non_exhaustive()
    }
}

/// Replaces the shield reads of this agent state (tests).
pub fn set_shield(state: &AppState, reads: Arc<dyn ShieldReads>) {
    let source = state.module::<ShieldSource>();
    if let Ok(mut slot) = source.0.write() {
        *slot = Some(reads);
    }
}

/// The shield reads of this agent state: the installed ones, else [`RealShield`].
pub fn shield(state: &AppState) -> Arc<dyn ShieldReads> {
    let source = state.module::<ShieldSource>();
    let installed = source.0.read().ok().and_then(|slot| slot.clone());
    installed.unwrap_or_else(|| Arc::new(RealShield))
}
