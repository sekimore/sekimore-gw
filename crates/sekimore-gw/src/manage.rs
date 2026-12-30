//! What the API changes in `mode: managed`: tenants are created, stopped and deleted, and
//! approved rules are applied. All of it is in memory only; a restart starts with no tenants.
//!
//! Operations on one tenant run one after the other; those on different tenants do not wait for
//! each other. Each runs to its end whether or not the caller is still there.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use sekimore_gw_config::rules::{self, Project, Settings};
use sekimore_gw_config::{
    ConfigError, MAX_TENANTS, Mode, NewTenant, Tenant, check_unique, is_tenant_name, netns_name,
};
use sekimore_gw_net::netns;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::log::{info, warning};
use crate::serve::{self, State, TenantState, now_unix};
use crate::tenant::{Applied, TenantRules};

#[derive(Default)]
pub struct Manage {
    revision: AtomicU64,
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

/// Why an operation was refused: an HTTP status and one line.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused(pub u16, pub String);

fn refuse<T>(code: u16, why: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(code, why.into()))
}

/// Holds a tenant's turn. The entry goes with the last one waiting for that name.
struct Turn<'a> {
    manage: &'a Manage,
    name: String,
    _guard: tokio::sync::OwnedMutexGuard<()>,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut l = self.manage.locks.lock().unwrap_or_else(|p| p.into_inner());
        // this turn's own guard and the map
        if l.get(&self.name).is_some_and(|m| Arc::strong_count(m) <= 2) {
            l.remove(&self.name);
        }
    }
}

impl Manage {
    async fn turn(&self, name: &str) -> Turn<'_> {
        let m = self
            .locks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(name.to_string())
            .or_default()
            .clone();
        Turn {
            manage: self,
            name: name.to_string(),
            _guard: m.lock_owned().await,
        }
    }
}

/// The body of a rules request. The documents travel as base64 so that what is applied is byte
/// for byte what was approved.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesRequest {
    /// The approved copy of the project's `config.yml`
    config_base64: String,
    /// The person's gateway settings. Required, so that a ceiling is never left out by mistake:
    /// "no settings" is written as an empty document, `{}`.
    settings_base64: String,
    /// Whose section of the settings applies
    project: String,
    /// Whether this tenant is the trusted zone, which gets the `trusted` differences. Required:
    /// the gateway does not guess it from a name or a label.
    trusted: bool,
    /// Top-level keys of `config.yml` the caller reads itself
    #[serde(default)]
    caller_keys: Vec<String>,
}

fn decode(what: &str, b64: &str) -> Result<Vec<u8>, Refused> {
    BASE64_STANDARD
        .decode(b64)
        .or_else(|_| refuse(400, format!("{what}: not base64")))
}

fn body<'a, T: Deserialize<'a>>(b: &'a [u8]) -> Result<T, Refused> {
    serde_json::from_slice(b).or_else(|e| refuse(400, format!("body: {e}")))
}

fn may_write(state: &State, name: &str) -> Result<(), Refused> {
    if state.mode != Mode::Managed {
        return refuse(
            409,
            format!(
                "tenants and rules come from {} in mode {}",
                state.config_path.display(),
                state.mode
            ),
        );
    }
    if !is_tenant_name(name) {
        return refuse(400, "not a tenant name");
    }
    Ok(())
}

/// Creates the tenant, or starts it again once stopped. Either way nothing passes until rules
/// are applied. The same tenant again changes nothing; another wire under a name in use is
/// refused. True if it was brought up now.
pub async fn create(state: &Arc<State>, name: &str, req: &[u8]) -> Result<bool, Refused> {
    may_write(state, name)?;
    let t = body::<NewTenant>(req)?
        .check(name)
        .or_else(|e| refuse(400, e.0))?;
    let _turn = state.manage.turn(name).await;
    let before = {
        let mut ts = state.lock_tenants();
        let before = ts.get(name).cloned();
        match &before {
            Some(st) if *st.cfg() != t => {
                return refuse(
                    409,
                    format!("tenant {name} exists with another definition; delete it first"),
                );
            }
            Some(TenantState::Up(_)) => return Ok(false),
            _ => {}
        }
        if before.is_none() {
            if ts.len() >= MAX_TENANTS {
                return refuse(409, format!("more than {MAX_TENANTS} tenants"));
            }
            let all: Vec<Tenant> = ts
                .values()
                .map(|s| s.cfg().clone())
                .chain([t.clone()])
                .collect();
            check_unique(&all).or_else(|e| refuse(409, e.0))?;
        }
        ts.insert(name.to_string(), TenantState::Starting(t.clone()));
        before
    };
    let restore = || {
        let mut ts = state.lock_tenants();
        match &before {
            Some(b) => ts.insert(name.to_string(), b.clone()),
            None => ts.remove(name),
        };
    };
    // it runs `ip`
    let st = state.clone();
    let fresh = tokio::task::spawn_blocking(move || st.refresh_shared())
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)));
    if let Err(e) = fresh {
        // nothing was touched yet
        restore();
        warning!("tenant {name} not created: {e}");
        return refuse(500, format!("tenant {name}: {e}"));
    }
    match serve::bring_up(state, &t).await {
        Ok(rt) => {
            state
                .lock_tenants()
                .insert(name.to_string(), TenantState::Up(rt));
            Ok(true)
        }
        Err(e) => {
            // nothing half made stays: the interface is parked
            let mut why = e.to_string();
            if let Err(e) = serve::tear_down(t).await {
                why = format!("{why}; cleaning up: {e}");
            }
            restore();
            warning!("tenant {name} not created: {why}");
            refuse(500, format!("tenant {name}: {why}"))
        }
    }
}

/// Closes the tenant: its rules are dropped, its connections and listeners closed, its
/// interface taken down. `create` starts it again, closed.
pub async fn stop(state: &Arc<State>, name: &str) -> Result<(), Refused> {
    may_write(state, name)?;
    let _turn = state.manage.turn(name).await;
    let st = state.lock_tenants().get(name).cloned();
    let t = match st {
        None => return refuse(404, format!("no tenant {name}")),
        Some(TenantState::Stopped(_)) => return Ok(()),
        Some(TenantState::Up(rt)) => rt.cfg.clone(),
        Some(TenantState::Starting(_) | TenantState::Failed(..)) => {
            return refuse(409, format!("tenant {name} is not running; delete it"));
        }
    };
    serve::halt(state, name).await;
    state
        .lock_tenants()
        .insert(name.to_string(), TenantState::Stopped(t.clone()));
    let down = tokio::task::spawn_blocking(move || netns::set_down(&t)).await;
    if let Ok(Err(e)) = down {
        // nothing listens and nothing is forwarded, up or down
        warning!("tenant {name}: its interface did not go down: {e}");
    }
    info!("tenant {name} stopped");
    Ok(())
}

/// Closes the tenant and deletes its namespace; the interface is parked. Also deletes a
/// namespace a previous run of the service left behind.
pub async fn delete(state: &Arc<State>, name: &str) -> Result<(), Refused> {
    may_write(state, name)?;
    let _turn = state.manage.turn(name).await;
    let st = state.lock_tenants().get(name).cloned();
    let Some(st) = st else {
        let ns = netns_name(name);
        if !netns::netns_exists(&ns) {
            return refuse(404, format!("no tenant {name}"));
        }
        return match tokio::task::spawn_blocking(move || netns::tear_down_ns(&ns)).await {
            Ok(Ok(())) => {
                info!("tenant {name}: what a previous run left is removed");
                Ok(())
            }
            Ok(Err(e)) => refuse(500, format!("tenant {name}: {e}")),
            Err(e) => refuse(500, format!("tenant {name}: {e}")),
        };
    };
    let t = st.cfg().clone();
    serve::halt(state, name).await;
    // its MACs and addresses stay taken until the interface is parked
    match serve::tear_down(t.clone()).await {
        Ok(()) => {
            state.lock_tenants().remove(name);
            info!("tenant {name} deleted");
            Ok(())
        }
        Err(e) => {
            warning!("tenant {name} not deleted: {e}");
            state
                .lock_tenants()
                .insert(name.to_string(), TenantState::Failed(t, e.to_string()));
            refuse(500, format!("tenant {name} is closed but not deleted: {e}"))
        }
    }
}

/// The body of a check.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckRequest {
    /// The requested `config.yml`
    config_base64: String,
    /// The approved copy; left out before the first approval
    #[serde(default)]
    approved_base64: Option<String>,
    settings_base64: String,
    #[serde(default)]
    caller_keys: Vec<String>,
}

/// Reads a request the way `apply` would, and says what it would change. Changes nothing.
pub fn check(req: &[u8]) -> Result<Value, Refused> {
    let r: CheckRequest = body(req)?;
    let config = decode("config_base64", &r.config_base64)?;
    let settings = decode("settings_base64", &r.settings_base64)?;
    let approved = match &r.approved_base64 {
        Some(a) => Some(decode("approved_base64", a)?),
        None => None,
    };
    let p = Project::read(&config, &r.caller_keys);
    let s = Settings::read(&settings);
    // if the approved copy does not read (it was approved for another version, say), every line
    // counts as new: the person sees all of it
    let old = approved.map(|a| Project::read(&a, &r.caller_keys));
    let internal = |e: ConfigError| Refused(500, e.0);
    let changes = match (&p, &old) {
        (Ok(p), old) => {
            let old = old.as_ref().and_then(|o| o.as_ref().ok());
            Some(rules::changes(old, p).map_err(internal)?)
        }
        _ => None,
    };
    let cut = match (&p, &s) {
        (Ok(p), Ok(s)) => Some(rules::over_ceiling(p, s).map_err(internal)?),
        _ => None,
    };
    let mut errors = Vec::new();
    if let Err(e) = &p {
        errors.push(format!("config: {e}"));
    }
    if let Err(e) = &s {
        errors.push(format!("settings: {e}"));
    }
    Ok(json!({
        "ok": errors.is_empty(),
        "errors": errors,
        "others_keys": Project::others_keys(&config),
        "changes": changes,
        "over_ceiling": cut,
        "approved_error": old.and_then(Result::err).map(|e| e.0),
    }))
}

/// What applying rules did.
#[derive(Debug)]
pub struct Outcome {
    pub applied: Applied,
    /// Whether the settings have a section for that project
    pub own_section: bool,
}

/// Puts rules in force, all at once. Both documents are read before anything changes, so a
/// refusal leaves the rules there were. Only for a tenant that is running: one stopped or
/// deleted meanwhile stays closed.
pub async fn apply(state: &Arc<State>, name: &str, req: &[u8]) -> Result<Outcome, Refused> {
    may_write(state, name)?;
    let r: RulesRequest = body(req)?;
    let config = decode("config_base64", &r.config_base64)?;
    let settings = decode("settings_base64", &r.settings_base64)?;
    rules::check_project_name(&r.project).or_else(|e| refuse(400, e.0))?;
    let p = Project::read(&config, &r.caller_keys)
        .or_else(|e| refuse(422, format!("config: {e}; nothing applied")))?;
    let s = Settings::read(&settings)
        .or_else(|e| refuse(422, format!("settings: {e}; nothing applied")))?;
    let set = rules::effective(&p, &s, &r.project, r.trusted)
        .or_else(|e| refuse(422, format!("{e}; nothing applied")))?;
    let _turn = state.manage.turn(name).await;
    let st = state.lock_tenants().get(name).cloned();
    let rt = match st {
        None => return refuse(404, format!("no tenant {name}")),
        Some(TenantState::Up(rt)) => rt,
        Some(_) => return refuse(409, format!("tenant {name} is not running")),
    };
    let applied = Applied {
        revision: state.manage.revision.fetch_add(1, Ordering::Relaxed) + 1,
        at_unix: now_unix(),
        trusted: r.trusted,
        project: r.project,
    };
    let own_section = s.projects.contains_key(&applied.project);
    let (names, tcp) = set.counts();
    if !rt.set_rules(TenantRules {
        set,
        applied: Some(applied.clone()),
    }) {
        return refuse(409, format!("tenant {name} is not running"));
    }
    info!(
        "tenant {name} rules revision={} project={} trusted={} allow_domains={names} allow_tcp={tcp}",
        applied.revision, applied.project, applied.trusted
    );
    Ok(Outcome {
        applied,
        own_section,
    })
}
