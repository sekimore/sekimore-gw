//! `sekimore-gw serve`: brings the tenants up, serves them and the API, reloads on SIGHUP.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use sekimore_gw_config::{Config, Tenant};
use sekimore_gw_core::AddressFilter;
use sekimore_gw_dns::upstream::{Resolver, resolv_conf_servers};
use sekimore_gw_net::netns;
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinHandle;

use crate::log::{error, info, warning};
use crate::tenant::{Runtime, Shared, TenantRules};

pub struct Running {
    tasks: Vec<JoinHandle<()>>,
}

#[derive(Clone)]
pub enum TenantState {
    Up(Arc<Runtime>),
    Failed(Tenant, String),
}

pub struct State {
    pub config_path: PathBuf,
    pub started: Instant,
    pub started_unix: u64,
    pub tenants: Mutex<BTreeMap<String, TenantState>>,
    pub last_reload: Mutex<Option<(u64, Result<(), String>)>>,
    running: Mutex<BTreeMap<String, Running>>,
    shared: Arc<Shared>,
    config: Mutex<Config>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
    if servers.is_empty() && !config.tenants.is_empty() {
        error!(
            "not starting: no upstream DNS (dns.upstream, or an IPv4 nameserver in /etc/resolv.conf)"
        );
        return 2;
    }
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
    rt.block_on(async move {
        let state = Arc::new(State {
            config_path,
            started: t0,
            started_unix: now_unix(),
            tenants: Mutex::new(BTreeMap::new()),
            last_reload: Mutex::new(None),
            running: Mutex::new(BTreeMap::new()),
            shared: Arc::new(Shared {
                resolver: RwLock::new(Arc::new(Resolver::new(servers))),
                filter: RwLock::new(Arc::new(address_filter(&config))),
            }),
            config: Mutex::new(config.clone()),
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
        tokio::spawn(crate::api::serve(api, state.clone()));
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
            "ready tenants={}/{} secs={:.3}",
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
        0
    })
}

impl State {
    pub fn lock_tenants(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, TenantState>> {
        self.tenants.lock().unwrap_or_else(|p| p.into_inner())
    }
    fn lock_running(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Running>> {
        self.running.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// The built-in refused ranges, the configured `deny`, and the host's own IPv4 addresses (an
/// allowed name pointing at the gateway host must not reach its services).
fn address_filter(c: &Config) -> AddressFilter {
    let mut extra = c.deny.clone();
    match netns::host_addresses() {
        Ok(a) => extra.extend(a.into_iter().map(|ip| (ip, 32))),
        Err(e) => warning!("the host's own addresses are not known, so not refused: {e}"),
    }
    AddressFilter::with_extra(&extra)
}

/// Brings tenants up in parallel (each runs `ip` and `nft`). Returns the failures.
async fn add_all(state: &Arc<State>, ts: Vec<Tenant>) -> Vec<String> {
    let mut failed = Vec::new();
    let jobs: Vec<_> = ts
        .into_iter()
        .map(|t| {
            let shared = state.shared.clone();
            tokio::task::spawn_blocking(move || {
                let r = netns::bring_up(&t);
                (t, r, shared)
            })
        })
        .collect();
    for j in jobs {
        let Ok((t, r, shared)) = j.await else {
            continue;
        };
        let name = t.name.clone();
        let result = r.and_then(|outcome| {
            let rt = Runtime::new(t.clone(), shared);
            let tasks = rt.start()?;
            Ok((outcome, rt, tasks))
        });
        match result {
            Ok((outcome, rt, tasks)) => {
                info!(
                    "tenant {name} up ({outcome:?}) netns={} address={}/{}",
                    t.netns(),
                    t.address,
                    t.prefix
                );
                state
                    .lock_tenants()
                    .insert(name.clone(), TenantState::Up(rt.clone()));
                state.lock_running().insert(name, Running { tasks });
            }
            Err(e) => {
                error!("tenant {name} failed: {e}");
                failed.push(format!("tenant {name}: {e}"));
                state
                    .lock_tenants()
                    .insert(name, TenantState::Failed(t, e.to_string()));
            }
        }
    }
    failed
}

/// Returns the error, if tearing down failed (the tenant is gone from the service either way).
async fn remove(state: &Arc<State>, t: Tenant) -> Option<String> {
    if let Some(r) = state.lock_running().remove(&t.name) {
        for task in r.tasks {
            task.abort();
        }
    }
    if let Some(TenantState::Up(rt)) = state.lock_tenants().remove(&t.name) {
        // closes its open connections
        rt.stop();
    }
    let name = t.name.clone();
    let e = match tokio::task::spawn_blocking(move || netns::tear_down(&t)).await {
        Ok(Ok(())) => {
            info!("tenant {name} removed");
            return None;
        }
        Ok(Err(e)) => e.to_string(),
        Err(e) => e.to_string(),
    };
    warning!("tenant {name} removed with an error: {e}");
    Some(format!("tenant {name} removal: {e}"))
}

/// Reads the file again. If it does not read, nothing changes. Otherwise per tenant: removed
/// ones go, changed wires are rebuilt, changed rules are swapped in place (open connections
/// that the new rules still allow stay), new ones come up.
async fn reload(state: &Arc<State>) {
    let new = match sekimore_gw_config::load(&state.config_path) {
        Ok(c) => c,
        Err(e) => {
            warning!("reload refused, configuration unchanged: {e}");
            *state.last_reload.lock().unwrap_or_else(|p| p.into_inner()) =
                Some((now_unix(), Err(e.to_string())));
            return;
        }
    };
    let old = state
        .config
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if new.api_socket != old.api_socket {
        warning!("api.socket changes on the next start");
    }
    let servers = upstream_servers(&new);
    if !servers.is_empty() {
        let mut g = state
            .shared
            .resolver
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if g.servers() != servers.as_slice() {
            *g = Arc::new(Resolver::new(servers));
        }
    }
    let filter = Arc::new(address_filter(&new));
    *state
        .shared
        .filter
        .write()
        .unwrap_or_else(|p| p.into_inner()) = filter;
    let current: BTreeMap<String, TenantState> = state.lock_tenants().clone();
    let mut add = Vec::new();
    let mut failed = Vec::new();
    for (name, st) in &current {
        let old_cfg = match st {
            TenantState::Up(rt) => rt.cfg.clone(),
            TenantState::Failed(t, _) => t.clone(),
        };
        match new.tenants.iter().find(|t| &t.name == name) {
            None => failed.extend(remove(state, old_cfg).await),
            Some(t) => match st {
                TenantState::Up(rt) if rt.cfg.same_wire(t) => {
                    rt.set_rules(TenantRules::of(t));
                }
                TenantState::Up(_) => {
                    failed.extend(remove(state, old_cfg).await);
                    add.push(t.clone());
                }
                TenantState::Failed(..) => {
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
    *state.config.lock().unwrap_or_else(|p| p.into_inner()) = new;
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
