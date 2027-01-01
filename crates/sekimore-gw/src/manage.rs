//! What the API changes in `mode: managed`: tenants are created, stopped and deleted, and
//! approved rules are applied. All of it is in memory only; a restart starts with no tenants.
//!
//! Rules need a signature of the approval key: access to the API alone does not widen anything. A
//! tenant is created closed, and stopping or deleting one only closes, so those need none.
//!
//! Operations on one tenant run one after the other; those on different tenants do not wait for
//! each other. Each runs to its end whether or not the caller is still there.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use sekimore_gw_approval::{self as approval, Key, Statement};
use sekimore_gw_config::models::ModelBinding;
use sekimore_gw_config::request::{self, Request};
use sekimore_gw_config::rules::{self, Project, Settings};
use sekimore_gw_config::secrets::{As, Binding};
use sekimore_gw_config::yaml::one_line;
use sekimore_gw_config::{
    ConfigError, MAX_TENANTS, Mode, NewTenant, Tenant, check_unique, is_tenant_name, netns_name,
};
use sekimore_gw_core::{HandlerKind, RuleSet};
use sekimore_gw_forge::relay::Relay;
use sekimore_gw_net::netns;
use sekimore_gw_signing::Fingerprint;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::log::{info, warning};
use crate::secrets::Secrets;
use crate::serve::{self, State, TenantState, now_unix};
use crate::tenant::{Applied, TenantRules};

/// Documents of different tenants that are read at once. A tenant has at most one being read
/// (its turn), so one that is given costly documents all the time does not hold up the others.
const READS: usize = 4;
/// Checks at once. Apart from the applies, which do not wait for them.
const CHECKS: usize = 2;
/// Checks that have a place at the API: those being read and those that wait for that. Well below
/// the places there are (`api`), so that an apply or a stop always finds one.
const CHECK_PLACES: usize = CHECKS + 6;

pub struct Manage {
    revision: AtomicU64,
    reads: Readers,
    checks: Readers,
    check_places: Arc<Semaphore>,
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

/// Why an operation was refused: an HTTP status and one line.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused(pub u16, pub String);

fn refuse<T>(code: u16, why: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(code, why.into()))
}

/// Holds a tenant's turn. The entry goes with the last one waiting for that name.
pub struct Turn<'a> {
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

impl Default for Manage {
    fn default() -> Self {
        Manage {
            revision: AtomicU64::new(0),
            reads: Readers::new(READS),
            checks: Readers::new(CHECKS),
            check_places: Arc::new(Semaphore::new(CHECK_PLACES)),
            locks: Mutex::default(),
        }
    }
}

impl Manage {
    /// None when as many checks as may are under way.
    pub fn check_place(&self) -> Option<OwnedSemaphorePermit> {
        self.check_places.clone().try_acquire_owned().ok()
    }

    pub async fn turn(&self, name: &str) -> Turn<'_> {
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
    /// The making of the tenant these are for, as `create` returned it
    instance: String,
    /// The tenant's token, as the create, the last apply or the list returned it: these rules
    /// replace the ones that were in force then
    token: String,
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
    /// What the caller calls the approval. Shown and recorded, and part of what is signed
    approval_id: String,
    /// Over all of the above and the tenant's name and wire (`Statement`)
    signature_base64: String,
}

/// The body of a stop and of a delete.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    /// Has to be there; null only for a namespace an earlier run of the service left
    #[serde(deserialize_with = "Option::deserialize")]
    instance: Option<String>,
}

/// 128 random bits.
pub(crate) fn random() -> std::io::Result<Arc<str>> {
    let mut b = [0u8; 16];
    // waits for the kernel's pool, which may not be ready early at boot; /dev/urandom does not
    // SAFETY: the pointer and the length are those of `b`.
    while unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) } != b.len() as isize {
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    let hex: String = b.iter().map(|b| format!("{b:02x}")).collect();
    Ok(hex.into())
}

/// To be called in the tenant's turn: what it finds stays so until the turn ends.
pub(crate) fn find(
    state: &State,
    name: &str,
    instance: Option<&str>,
) -> Result<TenantState, Refused> {
    let Some(st) = state.lock_tenants().get(name).cloned() else {
        return refuse(404, format!("no tenant {name}"));
    };
    if st.instance().as_deref() != instance {
        return refuse(
            409,
            format!("tenant {name} is another instance than the one named; nothing changed"),
        );
    }
    Ok(st)
}

fn decode(what: &str, b64: &str) -> Result<Vec<u8>, Refused> {
    BASE64_STANDARD
        .decode(b64)
        .or_else(|_| refuse(400, format!("{what}: not base64")))
}

fn body<'a, T: Deserialize<'a>>(b: &'a [u8]) -> Result<T, Refused> {
    serde_json::from_slice(b).or_else(|e| refuse(400, format!("body: {e}")))
}

pub(crate) fn may_write(state: &State, name: &str) -> Result<(), Refused> {
    if state.is_stopping() {
        return refuse(503, "the service is stopping");
    }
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
    let no_random = |e| refuse(500, format!("no random numbers: {e}"));
    let instance = Some(random().or_else(no_random)?);
    let token = random().or_else(no_random)?;
    let _turn = state.manage.turn(name).await;
    let before = {
        let mut ts = state.lock_tenants();
        // asked again under the lock: `serve::halt_all` sees every tenant that gets past this
        if state.is_stopping() {
            return refuse(503, "the service is stopping");
        }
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
        ts.insert(
            name.to_string(),
            TenantState::Starting(t.clone(), instance.clone()),
        );
        before
    };
    let restore = || {
        let mut ts = state.lock_tenants();
        match &before {
            Some(b) => ts.insert(name.to_string(), b.clone()),
            None => {
                state.records.not_there(name);
                ts.remove(name)
            }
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
    match serve::bring_up(state, &t, instance, Some(token)).await {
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
pub async fn stop(state: &Arc<State>, name: &str, req: &[u8]) -> Result<(), Refused> {
    may_write(state, name)?;
    let target: Target = body(req)?;
    let _turn = state.manage.turn(name).await;
    let st = find(state, name, target.instance.as_deref())?;
    let t = match &st {
        TenantState::Stopped(..) => return Ok(()),
        TenantState::Up(rt) => rt.cfg.clone(),
        TenantState::Starting(..) | TenantState::Failed(..) => {
            return refuse(409, format!("tenant {name} is not running; delete it"));
        }
    };
    serve::halt(state, name).await;
    state.lock_tenants().insert(
        name.to_string(),
        TenantState::Stopped(t.clone(), st.instance().clone()),
    );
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
pub async fn delete(state: &Arc<State>, name: &str, req: &[u8]) -> Result<(), Refused> {
    may_write(state, name)?;
    let target: Target = body(req)?;
    let _turn = state.manage.turn(name).await;
    let ns = netns_name(name);
    let left = !state.lock_tenants().contains_key(name) && netns::netns_exists(&ns);
    if left && target.instance.is_none() {
        return match tokio::task::spawn_blocking(move || netns::tear_down_ns(&ns)).await {
            Ok(Ok(())) => {
                state.records.deleted(name);
                info!("tenant {name}: what a previous run left is removed");
                Ok(())
            }
            Ok(Err(e)) => refuse(500, format!("tenant {name}: {e}")),
            Err(e) => refuse(500, format!("tenant {name}: {e}")),
        };
    }
    if !state.lock_tenants().contains_key(name) {
        // of an earlier run there can be the records only
        state.records.deleted(name);
    }
    let st = find(state, name, target.instance.as_deref())?;
    let t = st.cfg().clone();
    serve::halt(state, name).await;
    // its MACs and addresses stay taken until the interface is parked
    match serve::tear_down(t.clone()).await {
        Ok(()) => {
            // before the name is free: who takes it next has it as its own
            state.records.deleted(name);
            state.lock_tenants().remove(name);
            info!("tenant {name} deleted");
            Ok(())
        }
        Err(e) => {
            warning!("tenant {name} not deleted: {e}");
            state.lock_tenants().insert(
                name.to_string(),
                TenantState::Failed(t, st.instance().clone(), e.to_string()),
            );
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
    /// Whose section of the settings applies
    project: String,
    #[serde(default)]
    caller_keys: Vec<String>,
    /// The lines of `forges` put together, in `changes.forges`
    #[serde(default)]
    forges_together: bool,
}

/// Reads a request the way `apply` would, and says what it would change. Changes nothing.
pub async fn check(state: &State, req: &[u8]) -> Result<Value, Refused> {
    let r: CheckRequest = body(req)?;
    rules::check_project_name(&r.project).or_else(|e| refuse(400, e.0))?;
    reading(&state.manage.checks, move || check_documents(&r)).await?
}

fn check_documents(r: &CheckRequest) -> Result<Value, Refused> {
    let config = decode("config_base64", &r.config_base64)?;
    let settings = decode("settings_base64", &r.settings_base64)?;
    let approved = match &r.approved_base64 {
        Some(a) => Some(decode("approved_base64", a)?),
        None => None,
    };
    let Request {
        project: p,
        others_keys,
    } = Request::read(&config, &r.caller_keys);
    let s = Settings::read(&settings);
    // if the approved copy does not read (it was approved for another version, say), every line
    // counts as new: the person sees all of it
    let old = approved.map(|a| Project::read(&a, &r.caller_keys));
    let internal = |e: ConfigError| Refused(500, e.0);
    let (changes, cut, held) = match (&p, &s) {
        (Ok(p), Ok(s)) => {
            let old = old.as_ref().and_then(|o| o.as_ref().ok());
            let mut changes = request::changes(old, p, s, &r.project).map_err(internal)?;
            if r.forges_together {
                changes.put_forges_together();
            }
            (
                Some(changes),
                Some(request::over_ceiling(p, s).map_err(internal)?),
                Some(request::held_back(p, s, &r.project).map_err(internal)?),
            )
        }
        _ => (None, None, None),
    };
    let mut errors = Vec::new();
    if let Err(e) = &p {
        errors.push(one_line(&format!("config: {e}")));
    }
    if let Err(e) = &s {
        errors.push(one_line(&format!("settings: {e}")));
    }
    Ok(json!({
        "ok": errors.is_empty(),
        "errors": errors,
        "others_keys": others_keys,
        "changes": changes,
        "over_ceiling": cut,
        "held_back": held,
        "approved_error": old.and_then(Result::err).map(|e| one_line(&e)),
    }))
}

/// What applying rules did.
#[derive(Debug)]
pub struct Outcome {
    pub instance: String,
    pub applied: Applied,
    /// Whether the settings have a section for that project
    pub own_section: bool,
}

type Work = Box<dyn FnOnce() + Send>;

/// Threads that read documents, always the same few: the allocator keeps memory for each thread
/// that ever read one, and the runtime takes another of its hundreds of threads each time.
struct Readers(std::sync::mpsc::Sender<Work>);

impl Readers {
    fn new(threads: usize) -> Readers {
        let (to, from) = std::sync::mpsc::channel::<Work>();
        let from = Arc::new(Mutex::new(from));
        for _ in 0..threads {
            let from = from.clone();
            // they end with the last sender
            std::thread::spawn(move || {
                loop {
                    let next = from.lock().unwrap_or_else(|e| e.into_inner()).recv();
                    let Ok(work) = next else { return };
                    // a panic costs this answer and not the thread
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
                    // what one took is given back before the next is read
                    #[cfg(target_env = "gnu")]
                    // SAFETY: gives free memory back; may be called at any time from any thread.
                    unsafe {
                        libc::malloc_trim(0);
                    }
                }
            });
        }
        Readers(to)
    }
}

/// Runs `work`, which reads documents, off the async workers once one of `readers` is free.
async fn reading<T: Send + 'static>(
    readers: &Readers,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Refused> {
    let (tell, done) = tokio::sync::oneshot::channel();
    let work: Work = Box::new(move || {
        // nobody waits for it any more: it is not read
        if !tell.is_closed() {
            let _ = tell.send(work());
        }
    });
    let failed = "reading the documents failed";
    readers.0.send(work).or_else(|_| refuse(500, failed))?;
    done.await.or_else(|_| refuse(500, failed))
}

/// The key that signed the request for this tenant as it is here. Any other field, wire, instance
/// or token than the signer meant is another message.
fn check_signature(
    keys: &[Key],
    t: &Tenant,
    r: &RulesRequest,
    config: &[u8],
    settings: &[u8],
) -> Result<Key, Refused> {
    let signature = decode("signature_base64", &r.signature_base64)?;
    if keys.is_empty() {
        return refuse(
            403,
            "no approval.keys in the gateway's configuration; nothing applied",
        );
    }
    let message = Statement {
        tenant: &t.name,
        mac: &t.mac.to_string(),
        address: &format!("{}/{}", t.address, t.prefix),
        peer_mac: &t.peer_mac.to_string(),
        peer_address: &t.peer_address.to_string(),
        instance: &r.instance,
        token: &r.token,
        approval_id: &r.approval_id,
        project: &r.project,
        trusted: r.trusted,
        caller_keys: &r.caller_keys,
        config,
        settings,
    }
    .message();
    match approval::signer(keys, &message, &signature) {
        Some(k) => Ok(k.clone()),
        None => refuse(
            403,
            format!(
                "tenant {}: not signed by an approval key for this tenant, wire, instance, token and content (if none ever is, compare approval.keys with the signer's public key); nothing applied",
                t.name
            ),
        ),
    }
}

/// What a signed request asks for.
struct Signed {
    set: RuleSet,
    secrets: Vec<Binding>,
    models: Vec<ModelBinding>,
    forges: Vec<Arc<Relay>>,
    git_signing: Option<Fingerprint>,
    /// Whether the settings have a section for that project
    own_section: bool,
    key: Key,
}

/// Checks the signature, and only then reads the documents, from the bytes that were signed.
/// Takes a while for a large document: not for the async workers.
fn read_rules(keys: &[Key], t: &Tenant, r: &RulesRequest) -> Result<Signed, Refused> {
    let config = decode("config_base64", &r.config_base64)?;
    let settings = decode("settings_base64", &r.settings_base64)?;
    let key = check_signature(keys, t, r, &config, &settings)?;
    let p = Project::read(&config, &r.caller_keys)
        .or_else(|e| refuse(422, format!("config: {e}; nothing applied")))?;
    let s = Settings::read(&settings)
        .or_else(|e| refuse(422, format!("settings: {e}; nothing applied")))?;
    let set = rules::effective(&p, &s, &r.project, r.trusted)
        .or_else(|e| refuse(422, format!("{e}; nothing applied")))?;
    let secrets = p
        .secrets(r.trusted)
        .or_else(|e| refuse(422, format!("config: {e}; nothing applied")))?;
    let models = p
        .models(r.trusted)
        .or_else(|e| refuse(422, format!("config: {e}; nothing applied")))?;
    let forges = rules::forges_of(&p, &set)
        .or_else(|e| refuse(422, format!("config: {e}; nothing applied")))?;
    let git_signing = rules::git_signing(&p, &s, r.trusted)
        .or_else(|e| refuse(422, format!("{e}; nothing applied")))?;
    Ok(Signed {
        set,
        secrets,
        models,
        forges,
        git_signing,
        own_section: s.projects.contains_key(&r.project),
        key,
    })
}

/// Puts rules in force, all at once. Both documents are read before anything changes, so a
/// refusal leaves the rules there were. Only on what the caller decided about: the tenant
/// running as that instance, with those rules in force. Compared and changed in one turn, so
/// of several decisions made on the same rules one is carried out. Signed for exactly that, so
/// no signature is good a second time.
pub async fn apply(state: &Arc<State>, name: &str, req: &[u8]) -> Result<Outcome, Refused> {
    may_write(state, name)?;
    let r: RulesRequest = body(req)?;
    rules::check_project_name(&r.project).or_else(|e| refuse(400, e.0))?;
    if !approval::is_id(&r.approval_id) {
        return refuse(
            400,
            format!(
                "approval_id: 1 to {} of A-Z a-z 0-9 - _ . : @ /",
                approval::MAX_ID
            ),
        );
    }
    let _turn = state.manage.turn(name).await;
    let TenantState::Up(rt) = find(state, name, Some(&r.instance))? else {
        return refuse(409, format!("tenant {name} is not running"));
    };
    if rt.token().as_deref() != Some(r.token.as_str()) {
        return refuse(
            409,
            format!("tenant {name}: the token is not its present one; nothing applied"),
        );
    }
    let (keys, tenant) = (state.approval_keys(), rt.cfg.clone());
    let (r, read) = reading(&state.manage.reads, move || {
        let read = read_rules(&keys, &tenant, &r);
        (r, read)
    })
    .await?;
    let Signed {
        set,
        secrets,
        models,
        forges,
        git_signing,
        own_section,
        key,
    } = read?;
    let applied = Applied {
        revision: state.manage.revision.fetch_add(1, Ordering::Relaxed) + 1,
        at_unix: now_unix(),
        trusted: r.trusted,
        project: r.project,
        approval_id: r.approval_id,
        key: key.to_string(),
        token: random().or_else(|e| refuse(500, format!("no random numbers: {e}")))?,
    };
    let (names, tcp) = set.counts();
    let private = set.private().len();
    let rules = TenantRules {
        set,
        // the other handlers are not in the rule documents yet
        handlers: secrets
            .iter()
            .filter(|b| b.r#as != As::Forge)
            .map(|b| (b.host.clone(), HandlerKind::ReadOnly))
            .chain(models.iter().map(|b| (b.host.clone(), HandlerKind::Model)))
            .collect(),
        secrets: Secrets::new(secrets),
        models,
        forges,
        git_signing,
        applied: Some(applied.clone()),
    };
    // reading takes a while: the key can have been taken out of the file since
    match state.while_listed(&key, || rt.set_rules(rules)) {
        Some(true) => {}
        Some(false) => return refuse(409, format!("tenant {name} is not running")),
        None => {
            return refuse(
                403,
                format!(
                    "tenant {name}: the key that signed is no longer in approval.keys; nothing applied"
                ),
            );
        }
    }
    info!(
        "tenant {name} rules revision={} project={} trusted={} approval={} key={} allow_domains={names} allow_tcp={tcp} allow_private={private}",
        applied.revision, applied.project, applied.trusted, applied.approval_id, applied.key
    );
    Ok(Outcome {
        instance: r.instance,
        applied,
        own_section,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[tokio::test]
    async fn a_reader_outlives_a_panic_and_skips_what_nobody_waits_for() {
        let readers = Readers::new(1);
        let e = reading(&readers, || -> u8 { panic!("a document") }).await;
        assert_eq!(e.err().map(|e| e.0), Some(500));
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let busy = reading(&readers, move || wait.recv().is_ok());
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mark = ran.clone();
        let gone = async {
            let one = reading(&readers, move || mark.store(true, Ordering::SeqCst));
            // it is sent, and then given up
            let _ = tokio::time::timeout(std::time::Duration::from_millis(20), one).await;
            go.send(()).unwrap();
        };
        let (first, ()) = tokio::join!(busy, gone);
        assert!(first.is_ok_and(|f| f));
        assert!(reading(&readers, || ()).await.is_ok());
        assert!(!ran.load(Ordering::SeqCst));
    }

    #[test]
    fn a_check_takes_a_forge() {
        let check = |config: &str| {
            let b64 = |t: &str| base64::prelude::BASE64_STANDARD.encode(t);
            let r = json!({"config_base64": b64(config), "settings_base64": b64("{}"), "project": "shop"});
            check_documents(&serde_json::from_value(r).unwrap())
                .unwrap_or_else(|e| panic!("{}", e.1))
        };
        let hosts = "allow_domains: [github.com, api.github.com]\n";
        assert_eq!(check(hosts)["ok"], true);
        let v = check(&format!("{hosts}forges: [{{host: github.com}}]\n"));
        assert_eq!(v["ok"], true, "{v}");
        let v = check("allow_domains: [github.com]\nforges: [{host: github.com}]\n");
        let why = "config: forges: api.github.com is not in allow_domains";
        assert_eq!((&v["ok"], &v["errors"]), (&json!(false), &json!([why])));
    }
}
