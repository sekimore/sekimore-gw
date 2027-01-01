//! `sekimore-gw serve`: brings the tenants up, serves them and the API, reloads on SIGHUP.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sekimore_gw_approval::Key;
use sekimore_gw_config::{Config, Mode, Tenant};
use sekimore_gw_core::{AddressFilter, HandlerKind};
use sekimore_gw_dns::upstream::{Resolver, resolv_conf_servers};
use sekimore_gw_forge_http::Room;
use sekimore_gw_net::netns;
use sekimore_gw_records::Kind;
use serde_json::json;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::log::{error, info, warning};
use crate::manage::Refused;
use crate::record;
use crate::tenant::{Runtime, Shared, TenantRules, Token, UpstreamTls};

/// Which making of a tenant this is: a new one each time it is created or started again, never
/// used twice, also not by another run of the service. What a caller decided about one making
/// is not carried out on the next. None for a tenant of the file.
pub type Instance = Option<Arc<str>>;

/// For the last records to be written when the service stops.
const FINISH: Duration = Duration::from_secs(3);
/// Before that, for the connections and questions of all tenants to end.
const HALT_ALL: Duration = Duration::from_millis(1500);

/// A tenant's listeners.
pub type Tasks = Vec<JoinHandle<()>>;

#[derive(Clone)]
pub enum TenantState {
    /// Its name, MACs and addresses are taken; the interface is on its way
    Starting(Tenant, Instance),
    /// Listening. Whether anything passes depends on its rules.
    Up(Arc<Runtime>),
    /// Its interface is down behind the guard and nothing listens. It has no rules.
    Stopped(Tenant, Instance),
    Failed(Tenant, Instance, String),
}

impl TenantState {
    pub fn cfg(&self) -> &Tenant {
        match self {
            TenantState::Up(rt) => &rt.cfg,
            TenantState::Starting(t, _)
            | TenantState::Stopped(t, _)
            | TenantState::Failed(t, _, _) => t,
        }
    }

    pub fn instance(&self) -> &Instance {
        match self {
            TenantState::Up(rt) => &rt.instance,
            TenantState::Starting(_, i)
            | TenantState::Stopped(_, i)
            | TenantState::Failed(_, i, _) => i,
        }
    }
}

pub struct State {
    pub config_path: PathBuf,
    pub mode: Mode,
    pub started: Instant,
    pub started_unix: u64,
    pub tenants: Mutex<BTreeMap<String, TenantState>>,
    pub last_reload: Mutex<Option<(u64, Result<(), String>)>>,
    running: Mutex<BTreeMap<String, Tasks>>,
    /// Set under the lock of `tenants`
    stopping: AtomicBool,
    /// Tenants of which this run set the guard up: what its counters hold is recorded
    guards_known: Mutex<BTreeSet<String>>,
    pub shared: Arc<Shared>,
    /// What the API changes through (`mode: managed`)
    pub manage: crate::manage::Manage,
    pub records: sekimore_gw_records::Records,
    pub records_config: sekimore_gw_config::Records,
    /// Pages of records being read
    pub record_places: Arc<tokio::sync::Semaphore>,
    config: Mutex<Config>,
    /// Those of `config`, apart from it: its lock is held while `ip` runs
    approval_keys: RwLock<Arc<[Key]>>,
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn say_no_key(c: &Config) {
    if c.mode == Mode::Managed && c.approval_keys.is_empty() {
        warning!("no approval.keys in the configuration: rules are refused, nothing will pass");
    }
}

/// What the certificates of real servers are checked with, where TLS is terminated.
fn upstream_tls(c: &Config) -> UpstreamTls {
    let r = sekimore_gw_egress::tls::client(Path::new(sekimore_gw_egress::tls::SYSTEM_ROOTS));
    if let Err(e) = &r {
        if c.tenants
            .iter()
            .any(|t| !t.domain_handlers.is_empty() || !t.forges.is_empty())
        {
            warning!("names with a handler or a forge cannot be reached: {e}");
        }
    }
    r
}

/// The memory of the machine in bytes, or what the service is limited to if that is less. 0 when it
/// cannot be read, which gives the least bound there is.
fn machine_memory() -> u64 {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let group = read("/proc/self/cgroup");
    let group = group.lines().find_map(|l| l.strip_prefix("0::"));
    let limit = |g: &str| read(&format!("/sys/fs/cgroup{g}/memory.max"));
    memory_of(
        &read("/proc/meminfo"),
        &group.map(limit).unwrap_or_default(),
    )
}

fn memory_of(meminfo: &str, limit: &str) -> u64 {
    let total = meminfo.lines().find_map(|l| l.strip_prefix("MemTotal:"));
    let kib = total.and_then(|t| t.trim().strip_suffix("kB")?.trim().parse::<u64>().ok());
    let all = kib.unwrap_or_default().saturating_mul(1024);
    // "max" when there is none
    limit.trim().parse().map_or(all, |l: u64| l.min(all))
}

/// The handlers without those that the hosts of forges have by themselves.
fn written(r: &TenantRules) -> BTreeMap<String, HandlerKind> {
    let mut all = r.handlers.clone();
    all.retain(|_, k| !matches!(k, HandlerKind::Forge | HandlerKind::Model));
    all
}

fn upstream_servers(c: &Config) -> Vec<std::net::Ipv4Addr> {
    if c.dns_upstream.is_empty() {
        resolv_conf_servers(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default())
    } else {
        c.dns_upstream.clone()
    }
}

pub fn run(config_path: PathBuf) -> i32 {
    let t0 = Instant::now();
    let config = match sekimore_gw_config::load(&config_path) {
        Ok(c) => c,
        Err(e) => {
            error!("not starting: {e}");
            return 2;
        }
    };
    let servers = upstream_servers(&config);
    // in managed mode a tenant can come later than the resolvers: they are read again then
    if servers.is_empty() && !config.tenants.is_empty() {
        error!(
            "not starting: no upstream DNS (dns.upstream, or an IPv4 nameserver in /etc/resolv.conf)"
        );
        return 2;
    }
    let way = match crate::way::of_file(&config.upstream_proxy) {
        Ok(w) => w,
        Err(e) => {
            error!("not starting: {e}");
            return 2;
        }
    };
    let memory = crate::secrets::Memory::new();
    let room = match config.forge_memory_mib {
        Some(mib) => Room::new(usize::try_from(mib << 20).unwrap_or(usize::MAX)),
        None => Room::of_machine(machine_memory()),
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            error!("not starting: {e}");
            return 1;
        }
    };
    let records = match record::open(&config.records) {
        Ok(r) => r,
        Err(e) => {
            error!("not starting: records: {e}");
            return 1;
        }
    };
    let code = rt.block_on(async move {
        let state = Arc::new(State {
            config_path,
            mode: config.mode,
            started: t0,
            started_unix: now_unix(),
            tenants: Mutex::new(BTreeMap::new()),
            last_reload: Mutex::new(None),
            running: Mutex::new(BTreeMap::new()),
            stopping: false.into(),
            guards_known: Mutex::default(),
            manage: crate::manage::Manage::default(),
            shared: Arc::new(Shared {
                resolver: RwLock::new(Arc::new(Resolver::new(servers))),
                filter: watch::Sender::new(Arc::new(address_filter(&config, Vec::new()))),
                upstream_tls: RwLock::new(Arc::new(upstream_tls(&config))),
                events: Arc::default(),
                memory,
                logins: Arc::default(),
                signer: crate::signing::Signer::start(&config.api_socket),
                room,
                way: watch::Sender::new(way),
            }),
            records,
            records_config: config.records.clone(),
            record_places: Arc::new(tokio::sync::Semaphore::new(record::PLACES)),
            config: Mutex::new(config.clone()),
            approval_keys: RwLock::new(config.approval_keys.clone().into()),
        });
        say_no_key(&config);
        state.records.manage().push(
            Kind::Done,
            "service started",
            || json!({"version": crate::VERSION, "mode": state.mode.to_string()}),
        );
        tokio::spawn(record::watch_guards(state.clone()));
        tokio::spawn(record::watch_disk(state.clone()));
        let shared = state.shared.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(HOST_EVERY).await;
                shared.see_host();
            }
        });
        let api = match crate::api::listen(&config.api_socket) {
            Ok(l) => l,
            Err(e) => {
                error!(
                    "not starting: api socket {}: {e}",
                    config.api_socket.display()
                );
                return 1;
            }
        };
        let api = tokio::spawn(crate::api::serve(api, state.clone()));
        let (Ok(mut hup), Ok(mut term), Ok(mut int)) = (
            signal(SignalKind::hangup()),
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
        ) else {
            error!("not starting: signal handlers");
            return 1;
        };
        raise_nofile();
        add_all(&state, config.tenants.clone()).await;
        let up = state
            .lock_tenants()
            .values()
            .filter(|t| matches!(t, TenantState::Up(_)))
            .count();
        info!(
            "ready mode={} tenants={}/{} secs={:.3}",
            config.mode,
            up,
            config.tenants.len(),
            t0.elapsed().as_secs_f64()
        );
        notify("READY=1");
        loop {
            tokio::select! {
                _ = hup.recv() => {
                    notify("RELOADING=1");
                    reload(&state).await;
                    notify("READY=1");
                }
                _ = term.recv() => break,
                _ = int.recv() => break,
            }
        }
        notify("STOPPING=1");
        // the namespaces and guards stay; the next start adopts them
        info!("stopping");
        state.stop_changes();
        api.abort();
        let _ = api.await;
        // each connection has an end to record
        let open = halt_all(&state).await;
        let r = state.records.clone();
        r.manage().push(
            Kind::Done,
            "service stopping",
            || json!({"still_open": open}),
        );
        let done = tokio::task::spawn_blocking(move || r.finish(FINISH)).await;
        let done = matches!(done, Ok(true));
        record::say_notes(&state.records);
        let (left, sums) = (state.records.waiting(), state.records.unsaved_sums());
        if !done || left > 0 || sums > 0 || open > 0 {
            warning!(
                "stopped {}with {left} records not written, the sums of {sums} rules not saved, and {open} connections and questions whose end is not recorded",
                if done { "" } else { "before the disk was done, " }
            );
        }
        0
    });
    // what hangs (`ip`, the disk) is left behind: everything that can be written is
    rt.shutdown_background();
    code
}

impl State {
    /// A service with these and no tenants, for tests of the API.
    #[cfg(test)]
    pub(crate) fn for_test(
        config: Config,
        shared: Arc<Shared>,
        records: sekimore_gw_records::Records,
    ) -> Arc<State> {
        Arc::new(State {
            config_path: PathBuf::from("/nowhere/gateway.yml"),
            mode: config.mode,
            started: Instant::now(),
            started_unix: now_unix(),
            tenants: Mutex::new(BTreeMap::new()),
            last_reload: Mutex::new(None),
            running: Mutex::new(BTreeMap::new()),
            stopping: false.into(),
            guards_known: Mutex::default(),
            manage: crate::manage::Manage::default(),
            shared,
            records,
            records_config: config.records.clone(),
            record_places: Arc::new(tokio::sync::Semaphore::new(record::PLACES)),
            approval_keys: RwLock::new(config.approval_keys.clone().into()),
            config: Mutex::new(config),
        })
    }

    pub fn lock_tenants(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, TenantState>> {
        self.tenants.lock().unwrap_or_else(|p| p.into_inner())
    }
    /// From here on nothing is created or changed.
    fn stop_changes(&self) {
        let _tenants = self.lock_tenants();
        self.stopping.store(true, Ordering::Relaxed);
    }
    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Relaxed)
    }
    fn lock_guards_known(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.guards_known.lock().unwrap_or_else(|p| p.into_inner())
    }
    fn lock_running(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Tasks>> {
        self.running.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The upstream resolvers and the host's own addresses as they are now. The host can have
    /// got them after the service started, so this runs before each tenant that comes later.
    pub fn refresh_shared(&self) -> std::io::Result<()> {
        // held to the end, so a reload in between is not undone, nor a zone made at the same time
        let config = self.config.lock().unwrap_or_else(|p| p.into_inner());
        self.shared
            .set_filter(try_address_filter(&config, self.wires())?);
        self.set_upstream(upstream_servers(&config));
        if crate::tenant::read(&self.shared.resolver)
            .servers()
            .is_empty()
        {
            return Err(std::io::Error::other(
                "no upstream DNS (dns.upstream, or an IPv4 nameserver in /etc/resolv.conf)",
            ));
        }
        Ok(())
    }

    /// The networks of the zones there are. Asked for under the lock of `config`.
    fn wires(&self) -> Vec<Network> {
        self.lock_tenants()
            .values()
            .map(|t| wire(t.cfg()))
            .collect()
    }

    /// The keys that sign rules, as the file has them. Nothing the API does changes them.
    pub fn approval_keys(&self) -> Arc<[Key]> {
        crate::tenant::read(&self.approval_keys)
    }

    /// Does `f` if the key is still in the file. A reload that takes it out waits for `f`, so once
    /// that is done nothing the key signed is put in force.
    pub fn while_listed<T>(&self, key: &Key, f: impl FnOnce() -> T) -> Option<T> {
        let keys = self.approval_keys.read().unwrap_or_else(|p| p.into_inner());
        keys.contains(key).then(f)
    }

    /// The way out as the host says it; whether that changed something.
    pub fn set_way(&self, way: crate::way::Way) -> Result<bool, Refused> {
        // a reload in between is not undone
        let config = self.config.lock().unwrap_or_else(|p| p.into_inner());
        if config.upstream_proxy != sekimore_gw_config::UpstreamProxy::FromApi {
            let why = "the configuration does not leave the upstream proxy to the API (upstream_proxy: {from_api: true})";
            return Err(Refused(409, why.into()));
        }
        Ok(self.shared.set_way(way))
    }

    /// An empty list leaves the ones there are.
    fn set_upstream(&self, servers: Vec<std::net::Ipv4Addr>) {
        if servers.is_empty() {
            return;
        }
        let mut g = self
            .shared
            .resolver
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if g.servers() != servers.as_slice() {
            *g = Arc::new(Resolver::new(servers));
        }
    }
}

/// How long an open connection can go on to an address that has become the host's own.
const HOST_EVERY: Duration = Duration::from_secs(2);

type Network = (std::net::Ipv4Addr, u8);

fn wire(t: &Tenant) -> Network {
    (t.address, t.prefix)
}

/// The built-in refused ranges, the configured `deny`, and the host's own IPv4 addresses (an
/// allowed name pointing at the gateway host must not reach its services). No rule for a private
/// range opens the networks the host is on or `wires`, those of the zones. The host's come and go:
/// `Shared::see_host` keeps them as they are.
fn try_address_filter(c: &Config, wires: Vec<Network>) -> std::io::Result<AddressFilter> {
    Ok(without_host(c, wires).with_host(Some(netns::host_addresses()?)))
}

fn without_host(c: &Config, wires: Vec<Network>) -> AddressFilter {
    let near: Vec<_> = c.tenants.iter().map(wire).chain(wires).collect();
    AddressFilter::with_extra(&c.deny, &near)
}

fn address_filter(c: &Config, wires: Vec<Network>) -> AddressFilter {
    try_address_filter(c, wires.clone()).unwrap_or_else(|e| {
        warning!("the host's own addresses are not known: no private address is opened: {e}");
        without_host(c, wires).with_host(None)
    })
}

/// Brings the tenant's interface up behind the guard and listens. No rules are in force yet.
pub async fn bring_up(
    state: &Arc<State>,
    t: &Tenant,
    instance: Instance,
    token: Option<Token>,
) -> std::io::Result<Arc<Runtime>> {
    let (name, wire) = (t.name.clone(), t.clone());
    // setting up the guard sets its counters back
    let known = state.lock_guards_known().contains(&name);
    let left = match known {
        true => None,
        false => record::counters(t.netns()).await,
    };
    let outcome = tokio::task::spawn_blocking(move || netns::bring_up(&wire))
        .await
        .map_err(std::io::Error::other)??;
    // not before: one that does not come up leaves no records
    let streams = state.records.tenant(&name);
    state.lock_guards_known().insert(name.clone());
    if let Some(left) = left {
        record::guard_left(&streams.guard, left);
    }
    record::start(&streams, instance.as_deref());
    let rt = Runtime::new(t.clone(), instance, token, state.shared.clone(), streams);
    let tasks = rt.start()?;
    info!(
        "tenant {name} up ({outcome:?}) netns={} address={}/{}",
        t.netns(),
        t.address,
        t.prefix
    );
    state.lock_running().insert(name, tasks);
    Ok(rt)
}

/// Brings the tenants of the file up in parallel (each runs `ip` and `nft`). Returns the
/// failures.
async fn add_all(state: &Arc<State>, ts: Vec<Tenant>) -> Vec<String> {
    let mut failed = Vec::new();
    let jobs: Vec<_> = ts
        .into_iter()
        .map(|t| {
            let state = state.clone();
            tokio::spawn(async move {
                let r = bring_up(&state, &t, None, None).await;
                (t, r)
            })
        })
        .collect();
    for j in jobs {
        let Ok((t, r)) = j.await else {
            continue;
        };
        let name = t.name.clone();
        file_op(
            state,
            "create",
            &name,
            r.as_ref().err().map(|e| e.to_string()),
        );
        let st = match r {
            Ok(rt) => {
                rt.set_rules(TenantRules {
                    set: t.rule_set(),
                    handlers: t.domain_handlers.clone(),
                    secrets: Default::default(),
                    models: Vec::new(),
                    forges: t.forges.clone(),
                    git_signing: t.git_signing,
                    applied: None,
                });
                TenantState::Up(rt)
            }
            Err(e) => {
                error!("tenant {name} failed: {e}");
                failed.push(format!("tenant {name}: {e}"));
                TenantState::Failed(t, None, e.to_string())
            }
        };
        state.lock_tenants().insert(name, st);
    }
    failed
}

/// Halts every tenant, as the service stops, also one that is just being created. Returns how many connections and questions were
/// still there when the time was up.
async fn halt_all(state: &Arc<State>) -> usize {
    let names: Vec<_> = state.lock_tenants().keys().cloned().collect();
    let mut halts = tokio::task::JoinSet::new();
    for name in names {
        let state = state.clone();
        halts.spawn(async move {
            let _turn = state.manage.turn(&name).await;
            halt(&state, &name).await
        });
    }
    let all = async { while halts.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(HALT_ALL, all).await;
    // one that waits for the slots holds some of them
    halts.shutdown().await;
    let tenants = state.lock_tenants();
    let open = tenants.values().map(|t| match t {
        TenantState::Up(rt) => rt.open(),
        _ => 0,
    });
    open.sum()
}

/// Nothing of the tenant passes any more: its rules are gone, its listeners and connections
/// closed. The interface and the namespace are left as they are.
pub async fn halt(state: &Arc<State>, name: &str) {
    let rt = match state.lock_tenants().get(name) {
        Some(TenantState::Up(rt)) => Some(rt.clone()),
        _ => None,
    };
    if let Some(rt) = &rt {
        rt.stop();
    }
    let tasks = state.lock_running().remove(name).unwrap_or_default();
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        // an aborted task has dropped its socket once it is joined
        let _ = t.await;
    }
    if let Some(rt) = rt {
        if !rt.drained().await {
            warning!("tenant {name}: some connections were slow to close");
        }
        rt.look_at_guard().await;
    }
}

/// Deletes the tenant's namespace; its interface is parked.
pub async fn tear_down(t: Tenant) -> std::io::Result<()> {
    tokio::task::spawn_blocking(move || netns::tear_down(&t))
        .await
        .map_err(std::io::Error::other)?
}

/// Records what a tenant of the file went through.
fn file_op(state: &State, op: &str, name: &str, error: Option<String>) {
    let r = match error {
        None => Ok((200, json!({}))),
        Some(e) => Err(Refused(500, e)),
    };
    record::done(&state.records, "file", op, name, &r);
}

/// Returns the error, if tearing down failed (the tenant is gone from the service either way).
async fn remove(state: &Arc<State>, t: Tenant) -> Option<String> {
    let name = t.name.clone();
    halt(state, &name).await;
    state.lock_tenants().remove(&name);
    let r = tear_down(t).await;
    file_op(
        state,
        "delete",
        &name,
        r.as_ref().err().map(|e| e.to_string()),
    );
    state.records.deleted(&name);
    match r {
        Ok(()) => {
            info!("tenant {name} removed");
            None
        }
        Err(e) => {
            warning!("tenant {name} removed with an error: {e}");
            Some(format!("tenant {name} removal: {e}"))
        }
    }
}

/// Reads the file again. If it does not read, nothing changes. Otherwise per tenant: removed
/// ones go, changed wires are rebuilt, changed rules are swapped in place (open connections
/// that the new rules still allow stay), new ones come up. In managed mode the file has no
/// tenants and those of the API are left alone.
async fn reload(state: &Arc<State>) {
    let new = sekimore_gw_config::load(&state.config_path)
        .map_err(|e| e.to_string())
        .and_then(|c| {
            if c.mode == state.mode {
                Ok(c)
            } else {
                Err(format!(
                    "mode: {} needs a restart (running as {})",
                    c.mode, state.mode
                ))
            }
        })
        .and_then(|c| Ok((crate::way::of_file(&c.upstream_proxy)?, c)));
    let (way, new) = match new {
        Ok(c) => c,
        Err(e) => {
            // the reason can quote the file: it is in the status
            state.records.manage().push(
                Kind::Refused,
                "reload",
                || json!({"ok": false, "error": "configuration refused"}),
            );
            *state.last_reload.lock().unwrap_or_else(|p| p.into_inner()) =
                Some((now_unix(), Err(e.clone())));
            // last, as the line of a reload that is done: the status is that of this one
            warning!("reload refused, configuration unchanged: {e}");
            return;
        }
    };
    {
        let mut config = state.config.lock().unwrap_or_else(|p| p.into_inner());
        if new.api_socket != config.api_socket {
            warning!("api.socket changes on the next start");
        }
        if new.records != state.records_config {
            warning!("records changes on the next start");
        }
        // what the host said stays
        if new.upstream_proxy != config.upstream_proxy || state.mode == Mode::Standalone {
            state.shared.set_way(way);
        }
        state.set_upstream(upstream_servers(&new));
        state.shared.set_filter(address_filter(&new, state.wires()));
        *state
            .shared
            .upstream_tls
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Arc::new(upstream_tls(&new));
        *state
            .approval_keys
            .write()
            .unwrap_or_else(|p| p.into_inner()) = new.approval_keys.clone().into();
        say_no_key(&new);
        *config = new.clone();
    }
    let current = match state.mode {
        Mode::Standalone => state.lock_tenants().clone(),
        Mode::Managed => BTreeMap::new(),
    };
    let mut add = Vec::new();
    let mut failed = Vec::new();
    for (name, st) in &current {
        let old_cfg = st.cfg().clone();
        match new.tenants.iter().find(|t| &t.name == name) {
            None => failed.extend(remove(state, old_cfg).await),
            Some(t) => match st {
                TenantState::Up(rt) if rt.cfg.same_wire(t) => {
                    let now = rt.rules();
                    if now.set != t.rule_set()
                        || written(&now) != t.domain_handlers
                        || now.forges != t.forges
                        || now.git_signing != t.git_signing
                    {
                        file_op(state, "rules", name, None);
                    }
                    rt.set_rules(TenantRules {
                        set: t.rule_set(),
                        handlers: t.domain_handlers.clone(),
                        secrets: Default::default(),
                        models: Vec::new(),
                        forges: t.forges.clone(),
                        git_signing: t.git_signing,
                        applied: None,
                    });
                }
                TenantState::Up(_) => {
                    failed.extend(remove(state, old_cfg).await);
                    add.push(t.clone());
                }
                TenantState::Failed(..) | TenantState::Starting(..) | TenantState::Stopped(..) => {
                    state.lock_tenants().remove(name);
                    add.push(t.clone());
                }
            },
        }
    }
    for t in &new.tenants {
        if !current.contains_key(&t.name) {
            add.push(t.clone());
        }
    }
    failed.extend(add_all(state, add).await);
    state.records.manage().push(
        Kind::Done,
        "reload",
        || json!({"ok": failed.is_empty(), "failed": failed.len()}),
    );
    let result = if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; "))
    };
    *state.last_reload.lock().unwrap_or_else(|p| p.into_inner()) = Some((now_unix(), result));
    info!(
        "reloaded tenants={} failed={}",
        state.lock_tenants().len(),
        failed.len()
    );
}

/// Every tenant holds sockets; the soft limit on open files goes up to the hard one, so one busy
/// tenant does not run the process out of descriptors at the default 1024.
fn raise_nofile() {
    // SAFETY: getrlimit/setrlimit with a valid rlimit struct.
    unsafe {
        let mut r: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut r) == 0 && r.rlim_cur < r.rlim_max {
            r.rlim_cur = r.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &raw const r);
        }
    }
}

/// sd_notify, when systemd asked for it.
fn notify(msg: &str) {
    use std::os::unix::net::UnixDatagram;
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let Ok(sock) = UnixDatagram::unbound() else {
        return;
    };
    let bytes = path.as_encoded_bytes();
    let _ = if let Some(name) = bytes.strip_prefix(b"@") {
        use std::os::linux::net::SocketAddrExt;
        std::os::unix::net::SocketAddr::from_abstract_name(name)
            .and_then(|a| sock.send_to_addr(msg.as_bytes(), &a))
    } else {
        sock.send_to(msg.as_bytes(), &path)
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_memory_is_the_machines_or_what_the_group_may_have() {
        let info = "MemFree:  1 kB\nMemTotal:        2048 kB\nBuffers: 9 kB\n";
        for (limit, bytes) in [
            ("", 2 << 20),
            ("max\n", 2 << 20),
            ("1048576\n", 1 << 20),
            ("99999999999\n", 2 << 20),
        ] {
            assert_eq!(memory_of(info, limit), bytes, "{limit:?}");
        }
        assert_eq!(memory_of("", "max"), 0);
    }
}
