//! One tenant at run time: its DNS and egress listeners, its rules and its cache. Sockets are
//! opened in the tenant's namespace; the tenant of a query or connection is the socket it
//! arrived on, nothing the client says.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use sekimore_gw_config::Tenant;
use sekimore_gw_config::models::ModelBinding;
use sekimore_gw_config::secrets::{As, Binding};
use sekimore_gw_core::proxy::is_inside_name;
use sekimore_gw_core::{AddressFilter, HandlerKind, RuleSet, Standing};
use sekimore_gw_dns::answer::{self, Plan};
use sekimore_gw_dns::cache::Cache;
use sekimore_gw_dns::upstream::Resolver;
use sekimore_gw_dns::wire::{self, Upstream};
use sekimore_gw_egress::judge::{self, Kind, Rules, Verdict};
use sekimore_gw_egress::tls::Ca;
use sekimore_gw_egress::{Peek, host, sni};
use sekimore_gw_forge::relay::Relay;
use sekimore_gw_forge_http::{Room, Turns};
use sekimore_gw_net::sock::{self, Listeners};
use sekimore_gw_records::Kind::Refused;
use sekimore_gw_records::Tenant as Streams;
use sekimore_gw_signing::Fingerprint;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, timeout};
use tokio_rustls::rustls::ClientConfig;

use crate::credentials::Credentials;
use crate::events::{Events, No, Question as Ask};
use crate::log::{info, warning};
use crate::login::Logins;
use crate::record::{self, Conn, Question};
use crate::secrets::{Known, Memory, Secrets};
use crate::serve::Instance;
use crate::signing;
use crate::terminate::To;
use crate::way::{self, Dest, Taken, Up, Way};

/// Per tenant, so one tenant's flood does not hold up another's.
pub const MAX_DNS_INFLIGHT: usize = 128;
pub const MAX_CONNECTIONS: usize = 512;
pub const PEEK_TIMEOUT: Duration = Duration::from_secs(10);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A passed-through connection with no byte either way for this long is closed.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const TCP_DNS_IDLE: Duration = Duration::from_secs(10);
/// After a plain HTTP response: how long the client's further bytes are read and dropped.
const DRAIN: Duration = Duration::from_secs(1);
/// With an upstream proxy: how long a name the gateway's DNS does not know is not asked for again,
/// and what a zone is told instead of its address counts.
const UNKNOWN: u32 = 30;
/// Log lines of a tenant about questions, as many about requests, and about refused ones: a burst, then this many per second; the rest are counted and the
/// count is reported on the next line, so one zone cannot push the others out of the journal.
const LOG_BURST: f64 = 100.0;
/// A flood is over when no line was wanted for this long.
const LOG_QUIET: Duration = Duration::from_secs(1);
const LOG_PER_SEC: f64 = 20.0;

/// A stopped tenant's sockets are given this long to close on their own.
const STOP_GRACE: Duration = Duration::from_secs(1);
const DRAIN_STOPPED: Duration = Duration::from_secs(5);

/// The rules of a tenant that are in force, replaced as a whole: there is no moment with a part
/// of the old and a part of the new.
#[derive(Debug, Default)]
pub struct TenantRules {
    pub set: RuleSet,
    /// Names whose requests are judged
    pub handlers: BTreeMap<String, HandlerKind>,
    /// The secrets the requests to some of those names get
    pub secrets: Secrets,
    /// The credentials for model providers the requests to some others get (`credentials`)
    pub models: Vec<ModelBinding>,
    /// The forges whose hosts are judged by `forges`
    pub forges: Vec<Arc<Relay>>,
    /// The key git in the zone can have its commits signed with (`signing`)
    pub git_signing: Option<Fingerprint>,
    /// Where they came from, when they came through the API
    pub applied: Option<Applied>,
}

impl TenantRules {
    /// The forge that has its git or its API at `name`.
    pub fn forge(&self, name: &str) -> Option<&Arc<Relay>> {
        self.forges.iter().find(|f| f.host == name || f.api == name)
    }

    /// What judges the requests to `name`: at a host of a forge its handler, whatever else the
    /// rules say.
    pub fn handler(&self, name: &str) -> Option<HandlerKind> {
        match self.forge(name) {
            Some(_) => Some(HandlerKind::Forge),
            None => self.handlers.get(name).copied(),
        }
    }

    /// The credential for a model provider that the requests to `name` get.
    pub fn model(&self, name: &str) -> Option<&ModelBinding> {
        self.models.iter().find(|b| b.host == name)
    }

    /// The same for a connection that is allowed; an error where a secret is for the name and
    /// what would have to judge its requests is not there.
    pub(crate) fn judged_by(&self, name: &str) -> Result<Option<HandlerKind>, String> {
        let kind = self.handler(name);
        if (self.model(name).is_some()) != (kind == Some(HandlerKind::Model)) {
            return Err(format!(
                "{name} has a model credential and not the handler for it"
            ));
        }
        let bad = match self.secrets.for_host(name) {
            None => false,
            Some(b) => {
                kind.is_none() || (b.r#as == As::Forge) != (kind == Some(HandlerKind::Forge))
            }
        };
        match bad {
            true => Err(format!("{name} has a secret and not the handler for it")),
            false => Ok(kind),
        }
    }
}

/// Why there is no connection.
pub(crate) struct NoWay {
    /// What a zone may read: no address
    pub told: String,
    pub full: String,
}

impl NoWay {
    pub fn plain(why: String) -> NoWay {
        NoWay {
            told: why.clone(),
            full: why,
        }
    }
}

/// A random number that cannot be foretold.
pub type Token = Arc<str>;

#[derive(Debug, Clone)]
pub struct Applied {
    pub revision: u64,
    pub at_unix: u64,
    pub project: String,
    pub trusted: bool,
    /// What the caller calls the approval, and the key that signed it
    pub approval_id: String,
    pub key: String,
    /// See `Runtime::token`
    pub token: Token,
}

#[derive(Debug, Clone)]
pub enum InForce {
    /// No rules yet: nothing is answered but NXDOMAIN and nothing passes
    Closed,
    Rules(Arc<TenantRules>),
    /// The tenant is going away. Final: no rules bring this runtime back.
    Stopped,
}

impl InForce {
    fn handler(&self, name: &str) -> Option<HandlerKind> {
        match self {
            InForce::Rules(r) => r.handler(name),
            _ => None,
        }
    }

    /// The secret for the requests to a name.
    fn secret(&self, name: &str) -> Option<&Binding> {
        match self {
            InForce::Rules(r) => r.secrets.for_host(name),
            _ => None,
        }
    }

    fn forge(&self, name: &str) -> Option<&Arc<Relay>> {
        match self {
            InForce::Rules(r) => r.forge(name),
            _ => None,
        }
    }

    fn model(&self, name: &str) -> Option<&ModelBinding> {
        match self {
            InForce::Rules(r) => r.model(name),
            _ => None,
        }
    }

    fn are(&self, rules: &Arc<TenantRules>) -> bool {
        matches!(self, InForce::Rules(r) if Arc::ptr_eq(r, rules))
    }

    /// Whether a connection judged earlier is still allowed.
    fn still_allows(&self, kind: Kind, name: &str, port: u16) -> bool {
        match (self, kind) {
            (InForce::Rules(r), Kind::Tls | Kind::Http) => r.set.allows(name, port),
            (InForce::Rules(r), Kind::NamedTcp) => r.set.allows_tcp(name, port),
            _ => false,
        }
    }
}

/// What every tenant shares: the upstream resolvers and the address filter.
pub struct Shared {
    pub resolver: RwLock<Arc<Resolver>>,
    /// Open connections watch it.
    pub filter: watch::Sender<Arc<AddressFilter>>,
    /// Checks the certificates of the servers where TLS is terminated; why it cannot, if so
    pub upstream_tls: RwLock<Arc<UpstreamTls>>,
    /// Where the host is asked for secrets
    pub events: Arc<Events>,
    pub memory: Memory,
    pub logins: Arc<Logins>,
    /// The way to the ssh-agent of the person
    pub signer: Arc<signing::Signer>,
    /// The memory for what the handlers of the forges hold
    pub room: Arc<Room>,
    /// The way out. Open connections watch it.
    pub way: watch::Sender<Way>,
}

pub type UpstreamTls = Result<Arc<ClientConfig>, String>;

impl Shared {
    /// Reads the host's own addresses again, and has every connection look whether it may go on if
    /// they are others.
    pub fn see_host(&self) {
        let now = sekimore_gw_net::netns::host_addresses();
        let error = now.as_ref().err().map(ToString::to_string);
        let changed = self.filter.send_if_modified(|f| {
            let new = (**f).clone().with_host(now.ok());
            let other = **f != new;
            if other {
                *f = Arc::new(new);
            }
            other
        });
        match error {
            Some(e) if changed => {
                warning!(
                    "the host's own addresses are not known: no private address is opened: {e}"
                );
            }
            None if changed => info!("the host's own addresses changed"),
            _ => {}
        }
    }

    pub fn set_filter(&self, new: AddressFilter) {
        self.filter.send_if_modified(|now| {
            let other = **now != new;
            if other {
                *now = Arc::new(new);
            }
            other
        });
    }

    /// Whether it is another way than before. That ends what is open.
    pub fn set_way(&self, new: Way) -> bool {
        self.way.send_if_modified(|now| {
            let other = !now.is(&new);
            if other {
                *now = new;
            }
            other
        })
    }

    pub fn way(&self) -> Way {
        self.way.borrow().clone()
    }

    /// Where `name` is: at an address of its own or, with an upstream proxy, where that says. The
    /// proxy is not asked for a name that is known here and at a refused address only, nor for one
    /// of a network inside. `may`: which addresses it may be reached at. `own`: a rule has a
    /// private range for the name, so only the gateway looks it up; at an address in there it is
    /// connected to directly, as many proxies refuse those.
    #[allow(clippy::too_many_arguments)]
    pub fn dest(
        &self,
        way: &Way,
        name: &str,
        port: u16,
        prefer: Option<Ipv4Addr>,
        resolved: &Option<Upstream>,
        may: impl Fn(Ipv4Addr) -> bool,
        own: bool,
    ) -> Result<Dest, NoWay> {
        let addrs = match resolved {
            Some(Upstream::Addresses(a)) => a.iter().map(|(ip, _)| *ip).collect::<Vec<_>>(),
            _ => vec![],
        };
        let ip = judge::pick(&addrs, prefer, may);
        let unknown = !own && way.is_proxy() && way::is_unknown(resolved);
        if ip.is_none() && unknown && is_inside_name(name) {
            return Err(NoWay::plain(format!(
                "{name} is a name inside of a network: it is not asked of the upstream proxy"
            )));
        }
        if ip.is_none() && !unknown {
            return Err(NoWay::plain(format!(
                "{name} does not resolve to an address that may be reached"
            )));
        }
        let private = ip.is_some_and(|ip| self.filter.borrow().standing(ip) != Standing::Public);
        Ok(Dest {
            name: name.into(),
            port,
            ip,
            private,
            proxied: way.is_proxy() && !private,
        })
    }

    /// Nothing is sent on it once the way out is another one than `taken`.
    pub async fn connect(&self, taken: &Taken, to: &Dest) -> Result<Up, NoWay> {
        // finding the address took its time
        taken.still()?;
        let up = self.connect_by(&taken.way, to).await?;
        taken.still()?;
        Ok(taken.hold(up))
    }

    async fn connect_by(&self, way: &Way, to: &Dest) -> Result<Up, NoWay> {
        let name = &to.name;
        let ip = match (way, to.ip) {
            (Way::Proxy(p), _) if to.proxied => {
                let plain = judge::kind(to.port) == Some(Kind::Http);
                return p.open(self, name, to.port, plain).await;
            }
            (Way::Direct | Way::Proxy(_), Some(ip)) if !to.proxied => ip,
            _ => return Err(NoWay::plain(format!("no way to {name}"))),
        };
        let at = SocketAddrV4::new(ip, to.port);
        let failed = |short: String, full: String| NoWay {
            told: format!("{name} cannot be reached: {short}"),
            full: format!("connect {at}: {full}"),
        };
        match timeout(CONNECT_TIMEOUT, TcpStream::connect(at)).await {
            Ok(Ok(u)) => Ok(u.into()),
            Ok(Err(e)) => Err(failed(e.kind().to_string(), e.to_string())),
            Err(_) => Err(failed("timed out".into(), "timed out".into())),
        }
    }
}

pub struct Runtime {
    pub cfg: Tenant,
    /// See `serve::Instance`
    pub instance: Instance,
    /// Until rules are applied
    first_token: Option<Token>,
    /// Open connections watch it.
    rules: watch::Sender<InForce>,
    cache: Mutex<Cache>,
    shared: Arc<Shared>,
    dns_slots: Arc<Semaphore>,
    conn_slots: Arc<Semaphore>,
    dns_log: Arc<Mutex<LogBudget>>,
    request_log: Arc<Mutex<LogBudget>>,
    /// Its own, so that refused requests do not push out the lines of the others
    refused_log: Arc<Mutex<LogBudget>>,
    pub(crate) records: Streams,
    pub(crate) signing: signing::Zone,
    /// Made when the first request to a forge comes
    turns: OnceLock<Arc<Turns>>,
    /// Made when it is first asked for
    ca: OnceLock<Result<Ca, String>>,
    /// The number of the next connection
    conns: AtomicU64,
    /// The guard's counters as recorded last
    guard_seen: tokio::sync::Mutex<serde_json::Map<String, serde_json::Value>>,
    /// The values of the credentials for model providers
    pub(crate) credentials: Credentials,
}

pub fn read<T: ?Sized>(l: &RwLock<Arc<T>>) -> Arc<T> {
    l.read()
        .map(|g| g.clone())
        .unwrap_or_else(|p| p.into_inner().clone())
}

struct LogBudget {
    tokens: f64,
    at: Instant,
    suppressed: u64,
    /// Somebody waits for the end of the flood.
    watched: bool,
}

impl LogBudget {
    fn new() -> Arc<Mutex<LogBudget>> {
        Arc::new(Mutex::new(LogBudget {
            tokens: LOG_BURST,
            at: Instant::now(),
            suppressed: 0,
            watched: false,
        }))
    }

    fn lock(this: &Mutex<LogBudget>) -> std::sync::MutexGuard<'_, LogBudget> {
        this.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn say(this: &Arc<Mutex<LogBudget>>, what: &'static str, line: std::fmt::Arguments<'_>) {
        let (budget, watch) = {
            let mut b = LogBudget::lock(this);
            let budget = b.take(Instant::now());
            // one for a flood, however often it lets a line through
            let watch = budget.is_none() && !b.watched;
            b.watched |= watch;
            (budget, watch)
        };
        // so that the number is said also if no other line follows
        if watch {
            let this = this.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(LOG_QUIET).await;
                    let mut b = LogBudget::lock(&this);
                    let n = match b.suppressed {
                        0 => None,
                        _ => match b.quiet(Instant::now()) {
                            None => continue,
                            n => n,
                        },
                    };
                    b.watched = false;
                    drop(b);
                    if let Some(n) = n {
                        info!("{what} lines suppressed: {n}");
                    }
                    return;
                }
            });
        }
        match budget {
            Some(0) => info!("{line}"),
            Some(n) => info!("{line} ({what} lines suppressed before this one: {n})"),
            None => {}
        }
    }

    /// The number of the suppressed ones, once no line was wanted for a while.
    fn quiet(&mut self, now: Instant) -> Option<u64> {
        let quiet = now.saturating_duration_since(self.at) >= LOG_QUIET;
        if quiet { self.take(now) } else { None }
    }

    /// `Some(suppressed so far)` when a line may be written.
    fn take(&mut self, now: Instant) -> Option<u64> {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.at = now;
        self.tokens = (self.tokens + dt * LOG_PER_SEC).min(LOG_BURST);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Some(std::mem::take(&mut self.suppressed))
        } else {
            self.suppressed += 1;
            None
        }
    }
}

impl Runtime {
    /// Closed until `set_rules`.
    pub fn new(
        cfg: Tenant,
        instance: Instance,
        first_token: Option<Token>,
        shared: Arc<Shared>,
        records: Streams,
    ) -> Arc<Runtime> {
        let (rules, _) = watch::channel(InForce::Closed);
        Arc::new(Runtime {
            rules,
            cfg,
            instance,
            first_token,
            cache: Mutex::new(Cache::default()),
            shared,
            dns_slots: Arc::new(Semaphore::new(MAX_DNS_INFLIGHT)),
            conn_slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            dns_log: LogBudget::new(),
            request_log: LogBudget::new(),
            refused_log: LogBudget::new(),
            records,
            signing: signing::Zone::default(),
            turns: OnceLock::new(),
            ca: OnceLock::new(),
            conns: AtomicU64::new(1),
            guard_seen: Default::default(),
            credentials: Credentials::default(),
        })
    }

    /// What signs the certificates this tenant sees where TLS is terminated.
    pub fn ca(&self) -> Result<&Ca, String> {
        let ca = self.ca.get_or_init(|| Ca::new(&self.cfg.name));
        ca.as_ref().map_err(Clone::clone)
    }

    /// The value of one of the secrets of `rules`, if those are still in force once it is there.
    pub(crate) async fn secret(
        &self,
        rules: &Arc<TenantRules>,
        name: &str,
    ) -> Result<Arc<Known>, No> {
        let memory = self.shared.memory.ready();
        memory.map_err(|e| format!("this gateway cannot keep secrets: {e}"))?;
        let ask = Ask {
            tenant: self.cfg.name.clone(),
            instance: self.instance.clone(),
            project: rules
                .applied
                .as_ref()
                .map_or_else(String::new, |a| a.project.clone()),
            name: name.into(),
            rejected: false,
        };
        let (mut now, asked_under) = (self.rules.subscribe(), Arc::downgrade(rules));
        let withdrawn = async move {
            let gone = |n: &InForce| asked_under.upgrade().is_none_or(|r| !n.are(&r));
            let _ = now.wait_for(gone).await;
        };
        let value = rules
            .secrets
            .get(ask, self.shared.events.clone(), withdrawn)
            .await?;
        if !self.rules.borrow().are(rules) {
            return Err("the rules changed meanwhile".to_string().into());
        }
        Ok(value)
    }

    /// Whether there are rules, and `is` says yes to them.
    pub(crate) fn under(&self, is: impl FnOnce(&TenantRules) -> bool) -> bool {
        matches!(&*self.rules.borrow(), InForce::Rules(r) if is(r))
    }

    /// Whether `name` may be connected to at `ip` under the rules in force. Without rules `false`.
    pub(crate) fn may_reach(&self, name: &str, port: u16, ip: Ipv4Addr) -> bool {
        let filter = self.filter();
        self.under(|r| r.set.may_reach(&filter, name, Some(port), ip))
    }

    /// For the records: whether it is one only an entry of `allow_private` opens.
    pub(crate) fn is_private(&self, ip: Ipv4Addr) -> bool {
        self.shared.filter.borrow().standing(ip) == Standing::Private
    }

    /// What this tenant can do at once with all of its forges.
    pub(crate) fn turns(&self) -> Arc<Turns> {
        let new = || Turns::new(self.shared.room.clone());
        self.turns.get_or_init(new).clone()
    }

    pub(crate) fn shared(&self) -> &Shared {
        &self.shared
    }

    /// Records what the guard dropped since the last look.
    pub async fn look_at_guard(&self) {
        let mut seen = self.guard_seen.lock().await;
        if let Some(now) = record::counters(self.cfg.netns()).await {
            record::guard_drops(&self.records.guard, &mut seen, now);
        }
    }

    fn conn(&self) -> Conn {
        let n = self.conns.fetch_add(1, Ordering::Relaxed);
        Conn::new(self.records.clone(), n)
    }

    fn no_dns_slot(&self) {
        self.records.dns.push(
            Refused,
            "dropped",
            || json!({"reason": "too many questions at once"}),
        );
    }

    /// Questions and connections under way.
    pub fn open(&self) -> usize {
        (MAX_DNS_INFLIGHT - self.dns_slots.available_permits())
            + (MAX_CONNECTIONS - self.conn_slots.available_permits())
            + self.signing.open()
    }

    pub(crate) fn watch_rules(&self) -> watch::Receiver<InForce> {
        self.rules.subscribe()
    }

    pub fn in_force(&self) -> InForce {
        self.rules.borrow().clone()
    }

    /// The rules in force; empty when there are none: nothing is allowed.
    pub fn rules(&self) -> Arc<TenantRules> {
        match self.in_force() {
            InForce::Rules(r) => r,
            InForce::Closed | InForce::Stopped => Arc::default(),
        }
    }

    /// What names the rules in force, or that there are none yet: new with each making of the
    /// tenant and each apply. The next apply has to name it.
    /// None for a tenant of the file.
    pub fn token(&self) -> Option<Token> {
        self.token_of(&self.in_force())
    }

    /// The same, for what was in force when the caller looked.
    pub fn token_of(&self, now: &InForce) -> Option<Token> {
        match now {
            InForce::Rules(r) => r.applied.as_ref().map(|a| a.token.clone()),
            InForce::Closed => self.first_token.clone(),
            InForce::Stopped => None,
        }
    }

    /// New rules; open connections they no longer allow are closed. False once stopped.
    ///
    /// The hosts of a forge are put among the names with a handler here, for all who read those.
    pub fn set_rules(&self, mut r: TenantRules) -> bool {
        let hosts = r.forges.iter().flat_map(|f| [&f.host, &f.api]);
        let forges = hosts.map(|h| (h.clone(), HandlerKind::Forge));
        r.handlers.extend(forges.collect::<Vec<_>>());
        self.rules.send_if_modified(|now| {
            if matches!(now, InForce::Stopped) {
                return false;
            }
            self.credentials.keep(&r.models);
            *now = InForce::Rules(Arc::new(r));
            true
        })
    }

    /// The tenant is going away: nothing is allowed any more and every open connection is
    /// closed. `drained` waits for that.
    pub fn stop(&self) {
        self.rules.send_replace(InForce::Stopped);
        self.credentials.clear();
    }

    /// Until every query and connection of a stopped tenant has let go of its sockets, so the
    /// same address can be listened on again. False if some did not in time.
    pub async fn drained(&self) -> bool {
        let all = async {
            let _ = self.dns_slots.acquire_many(MAX_DNS_INFLIGHT as u32).await;
            let _ = self.conn_slots.acquire_many(MAX_CONNECTIONS as u32).await;
            self.signing.drained().await;
        };
        timeout(DRAIN_STOPPED, all).await.is_ok()
    }

    /// Runs `work`, dropping it a moment after the tenant is stopped.
    async fn until_stopped(&self, grace: Duration, work: impl Future<Output = ()>) {
        let mut rx = self.rules.subscribe();
        let stopped = async {
            let _ = rx.wait_for(|r| matches!(r, InForce::Stopped)).await;
            tokio::time::sleep(grace).await;
        };
        tokio::select! {
            _ = work => {}
            _ = stopped => {}
        }
    }

    /// As if a resolver had said so.
    #[cfg(test)]
    pub(crate) fn known_for_test(&self, name: &str, ip: Ipv4Addr) {
        let hour = Duration::from_secs(3600);
        self.cache().put(name, &[ip], hour, Instant::now());
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn filter(&self) -> Arc<AddressFilter> {
        self.shared.filter.borrow().clone()
    }

    /// To be asked right before one of `ips` is answered or connected to: a private address can
    /// have become the host's own since it was looked at last.
    fn filter_for(&self, mut ips: impl Iterator<Item = Ipv4Addr>) -> Arc<AddressFilter> {
        let now = self.filter();
        if !ips.any(|ip| now.standing(ip) == Standing::Private) {
            return now;
        }
        self.shared.see_host();
        self.filter()
    }

    /// Opens the listeners in the namespace and starts serving them.
    pub fn start(self: &Arc<Self>) -> std::io::Result<Vec<JoinHandle<()>>> {
        let Listeners {
            dns_udp,
            dns_tcp,
            egress,
        } = sock::open(&self.cfg.netns(), self.cfg.address)?;
        let udp = UdpSocket::from_std(dns_udp)?;
        let tcp = TcpListener::from_std(dns_tcp)?;
        let eg = TcpListener::from_std(egress)?;
        Ok(vec![
            tokio::spawn(self.clone().dns_udp_loop(Arc::new(udp))),
            tokio::spawn(self.clone().dns_tcp_loop(tcp)),
            tokio::spawn(self.clone().egress_loop(eg)),
            tokio::spawn(self.clone().signing_loop()),
        ])
    }

    /// The A records of an allowed name, from the cache or the upstream: all of them, the caller
    /// asks for each one whether it may be used. The TTL is what is left of the cached one.
    async fn resolve(&self, name: &str, q: &mut Question) -> Option<Upstream> {
        let now = Instant::now();
        let way = self.shared.way();
        if way.closed().is_some() {
            return None;
        }
        // looked up here alone, whatever the proxy knows
        let own = self.under(|r| r.set.names_private(name));
        // none: it was not known, which matters only where the proxy is asked then
        let or_proxy = way.is_proxy() && !own;
        let cached = self.cache().get(name, now);
        if let Some((ips, left)) = cached.filter(|(ips, _)| !ips.is_empty() || or_proxy) {
            return Some(Upstream::Addresses(
                ips.into_iter().map(|ip| (ip, left)).collect(),
            ));
        }
        let resolver = read(&self.shared.resolver);
        q.asking();
        let u = resolver.resolve(name).await;
        if or_proxy && way::is_unknown(&u) {
            let ttl = Duration::from_secs(UNKNOWN.into());
            self.cache().put(name, &[], ttl, now);
        }
        let u = u?;
        if let Upstream::Addresses(all) = &u {
            let (filter, rules) = (self.filter(), self.rules());
            let may = |ip: &Ipv4Addr| rules.set.may_reach(&filter, name, None, *ip);
            let ips: Vec<Ipv4Addr> = all.iter().map(|(ip, _)| *ip).collect();
            let ttl = all
                .iter()
                .map(|(_, t)| *t)
                .min()
                .unwrap_or(0)
                .clamp(1, answer::MAX_TTL);
            // a name that points only at what is refused is asked for again
            if ips.iter().any(may) {
                self.cache()
                    .put(name, &ips, Duration::from_secs(u64::from(ttl)), now);
            }
        }
        Some(u)
    }

    /// With an upstream proxy, what a zone is told for a name whose address only that knows.
    fn stand_in(&self, name: &str, rules: &RuleSet, up: &Option<Upstream>) -> Option<Upstream> {
        let unknown = self.shared.way.borrow().is_proxy() && way::is_unknown(up);
        if !unknown || is_inside_name(name) || rules.names_private(name) {
            return None;
        }
        let ip = self.cache().stand_in(name, rules.is_tcp_name(name))?;
        Some(Upstream::Addresses(vec![(ip, UNKNOWN)]))
    }

    fn dns_log(&self, line: std::fmt::Arguments<'_>) {
        LogBudget::say(&self.dns_log, "dns", line);
    }

    /// A tenant can send requests on a connection as fast as they are refused.
    pub(crate) fn request_log(&self, refused: bool, line: std::fmt::Arguments<'_>) {
        match refused {
            true => LogBudget::say(&self.refused_log, "refused", line),
            false => LogBudget::say(&self.request_log, "request", line),
        }
    }

    async fn answer(&self, query: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
        let rules = self.rules();
        match answer::plan(query, &rules.set) {
            Plan::Drop => {
                self.records.dns.push(
                    Refused,
                    "dropped",
                    || json!({"reason": "not a DNS query", "bytes": query.len()}),
                );
                None
            }
            Plan::Reply(req, rcode, why) => {
                let name = wire::name_text(&req.question.labels);
                self.dns_log(format_args!(
                    "dns tenant={} from={} name={:?} type={} rcode={} {}",
                    self.cfg.name,
                    from.ip(),
                    name,
                    req.question.qtype,
                    rcode,
                    why
                ));
                record::not_forwarded(
                    &self.records,
                    &name,
                    req.question.qtype,
                    rcode,
                    rcode != wire::NOERROR,
                    why,
                );
                Some(wire::reply(&req, rcode, &[]))
            }
            Plan::Resolve(req, name) => {
                let rule = rules.set.rule_for(&name, None);
                let mut q = Question::new(self.records.clone(), &name, rule);
                let up = self.resolve(&name, &mut q).await;
                // the rules may have changed while the upstream was asked
                let rules = self.rules();
                let stand_in = self.stand_in(&name, &rules.set, &up);
                let (reply, ips, why) = if rules.set.resolves(&name) {
                    let known = stand_in.is_none();
                    let up = stand_in.or(up);
                    let given = match &up {
                        Some(Upstream::Addresses(a)) => a.as_slice(),
                        _ => &[],
                    };
                    let filter = self.filter_for(given.iter().map(|(ip, _)| *ip));
                    let may = |ip| rules.set.may_reach(&filter, &name, None, ip);
                    let (r, ips, why) = answer::finish(&req, up, may);
                    let why = match known || ips.is_empty() {
                        true => why,
                        false => "allowed, address known only to the upstream proxy",
                    };
                    (r, ips, why)
                } else {
                    let r = wire::reply(&req, wire::NXDOMAIN, &[]);
                    (r, Vec::new(), "no longer allowed")
                };
                // only names judged by address need remembering
                if !ips.is_empty() && rules.set.is_tcp_name(&name) {
                    self.cache().record_given(
                        &name,
                        &ips,
                        Duration::from_secs(u64::from(answer::MAX_TTL)),
                        Instant::now(),
                    );
                }
                let shown: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
                let private = ips.iter().any(|ip| self.is_private(*ip));
                let rcode = reply.get(3).map_or(0, |b| b & 0x0F);
                q.answered(rcode.into(), &shown, private, why);
                self.dns_log(format_args!(
                    "dns tenant={} from={} name={:?} type=1 rcode={} answers={} {}",
                    self.cfg.name,
                    from.ip(),
                    name,
                    rcode,
                    shown.join(","),
                    why
                ));
                Some(reply)
            }
        }
    }

    async fn dns_udp_loop(self: Arc<Self>, sock: Arc<UdpSocket>) {
        let mut buf = vec![0u8; 1500];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                pause().await;
                continue;
            };
            let Ok(permit) = self.dns_slots.clone().try_acquire_owned() else {
                self.no_dns_slot();
                continue;
            };
            let q = buf.get(..n).unwrap_or_default().to_vec();
            let (me, s) = (self.clone(), sock.clone());
            tokio::spawn(async move {
                let _permit = permit;
                let work = async {
                    // the socket goes before the permit: see `drained`
                    let s = s;
                    if let Some(r) = me.answer(&q, from).await {
                        let r = truncate_udp(r, &q);
                        let _ = s.send_to(&r, from).await;
                    }
                };
                me.until_stopped(Duration::ZERO, work).await;
            });
        }
    }

    async fn dns_tcp_loop(self: Arc<Self>, l: TcpListener) {
        loop {
            let Ok((mut s, from)) = l.accept().await else {
                pause().await;
                continue;
            };
            let Ok(permit) = self.dns_slots.clone().try_acquire_owned() else {
                self.no_dns_slot();
                continue;
            };
            let me = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let work = async {
                    while let Ok(Ok(len)) = timeout(TCP_DNS_IDLE, s.read_u16()).await {
                        let mut q = vec![0u8; usize::from(len)];
                        if !matches!(timeout(TCP_DNS_IDLE, s.read_exact(&mut q)).await, Ok(Ok(_))) {
                            break;
                        }
                        let Some(r) = me.answer(&q, from).await else {
                            break;
                        };
                        let mut out = (r.len() as u16).to_be_bytes().to_vec();
                        out.extend_from_slice(&r);
                        if s.write_all(&out).await.is_err() {
                            break;
                        }
                    }
                };
                me.until_stopped(Duration::ZERO, work).await;
            });
        }
    }

    async fn egress_loop(self: Arc<Self>, l: TcpListener) {
        loop {
            let Ok((s, from)) = l.accept().await else {
                pause().await;
                continue;
            };
            let Ok(slot) = self.conn_slots.clone().try_acquire_owned() else {
                warning!(
                    "conn tenant={} from={} deny reason=\"too many connections\"",
                    self.cfg.name,
                    from.ip()
                );
                let mut rec = self.conn();
                if let Ok(orig) = sock::original_dst(&s) {
                    rec.to(orig);
                }
                rec.no_room();
                continue;
            };
            let me = self.clone();
            let rec = self.conn();
            tokio::spawn(async move {
                let _slot = slot;
                me.until_stopped(STOP_GRACE, me.egress(s, rec)).await;
            });
        }
    }

    /// Connects to `name` as the gateway resolves it. `no_longer`: whether that address may not
    /// be connected to for it any more. `connecting` is told before the first packet.
    pub(crate) async fn reach(
        &self,
        name: &str,
        port: u16,
        prefer: Option<Ipv4Addr>,
        rule: Option<String>,
        no_longer: impl Fn(Ipv4Addr) -> bool,
        connecting: impl FnOnce(&Dest),
    ) -> Result<(Up, Dest), NoWay> {
        let taken = Taken::now(&self.shared.way);
        let way = &taken.way;
        if let Some(no) = way.closed() {
            return Err(no);
        }
        let mut q = Question::new(self.records.clone(), name, rule);
        let resolved = self.resolve(name, &mut q).await;
        q.of_connection();
        if let Some(Upstream::Addresses(a)) = &resolved {
            self.filter_for(a.iter().map(|(ip, _)| *ip));
        }
        let own = self.under(|r| r.set.names_private(name));
        let may = |ip| self.may_reach(name, port, ip);
        let to = self
            .shared
            .dest(way, name, port, prefer, &resolved, may, own)?;
        let gone = || NoWay::plain(format!("{name} is no longer allowed"));
        if no_longer(to.at()) {
            return Err(gone());
        }
        connecting(&to);
        let up = self.shared.connect(&taken, &to).await?;
        if no_longer(to.at()) {
            return Err(gone());
        }
        Ok((up, to))
    }

    async fn egress(self: &Arc<Self>, mut s: TcpStream, mut rec: Conn) {
        let t0 = Instant::now();
        let Ok(orig) = sock::original_dst(&s) else {
            warning!(
                "conn tenant={} deny reason=\"no original destination\"",
                self.cfg.name
            );
            return rec.deny("no original destination");
        };
        rec.to(orig);
        let mut way_rx = self.shared.way.subscribe();
        let mut rules_rx = self.rules.subscribe();
        let mut filter_rx = self.shared.filter.subscribe();
        let rules = self.rules();
        let filter = self.filter();
        let r = Rules {
            own: self.cfg.address,
            allow: &rules.set,
            filter: &filter,
        };
        let log_deny = |why: &str| {
            info!(
                "conn tenant={} orig={} deny reason={:?}",
                self.cfg.name, orig, why
            )
        };
        let deny = |rec: &mut Conn, why: &str| {
            log_deny(why);
            rec.deny(why)
        };
        let kind = match judge::precheck(orig, &r) {
            Ok(k) => k,
            Err(why) => return deny(&mut rec, &why),
        };
        rec.way(kind);
        let mut buf = Vec::new();
        let verdict = match kind {
            Kind::NamedTcp => {
                let given = self.cache().given_for(*orig.ip(), Instant::now());
                judge::named_tcp(orig, &given, &r)
            }
            Kind::Tls | Kind::Http => {
                let peek = match timeout(PEEK_TIMEOUT, peek(&mut s, &mut buf, kind)).await {
                    Ok(p) => p,
                    Err(_) => Peek::Invalid("timed out before the name arrived"),
                };
                if let Peek::Found(raw) = &peek {
                    if !rec.asked(raw) {
                        // the rest of it is not for the log either: it can be a whole URL
                        return deny(&mut rec, "not a host name");
                    }
                }
                judge::by_name(peek, orig, &r)
            }
        };
        let (name, port, prefer) = match verdict {
            Verdict::Deny(why) => {
                return deny(&mut rec, &why);
            }
            Verdict::Connect { name, port, prefer } => (name, port, prefer),
        };
        let rule = if kind == Kind::NamedTcp {
            Some(format!("{name}:{port}"))
        } else {
            rules.set.rule_for(&name, Some(port))
        };
        let handler = match kind {
            Kind::NamedTcp => None,
            Kind::Tls | Kind::Http => match rules.judged_by(&name) {
                Ok(h) => h,
                Err(why) => return deny(&mut rec, &why),
            },
        };
        // rules and refused addresses may have changed while the name was read and resolved, or
        // while connecting; both ways of passing ask again at each change
        let no_longer = |ip: Option<Ipv4Addr>| {
            if ip.is_some_and(|ip| !self.may_reach(&name, port, ip)) {
                return true;
            }
            let now = self.rules.borrow();
            !now.still_allows(kind, &name, port)
                || (kind != Kind::NamedTcp && now.handler(&name) != handler)
                || now.secret(&name) != rules.secrets.for_host(&name)
                || now.forge(&name) != rules.forge(&name)
                || now.model(&name) != rules.model(&name)
        };
        // looks before it waits, so a change since the last look is not missed
        // `reached`: the address it is connected to; 0 while there is none
        let reached = AtomicU32::new(0);
        let mut closed = async || {
            let ip = || Some(reached.load(Ordering::Relaxed)).filter(|ip| *ip != 0);
            while !no_longer(ip().map(Ipv4Addr::from)) {
                let more = tokio::select! {
                    r = rules_rx.changed() => r,
                    r = filter_rx.changed() => r,
                    Ok(()) = way_rx.changed() => return "the way out changed",
                };
                if more.is_err() {
                    break;
                }
            }
            match *self.rules.borrow() {
                InForce::Stopped => "the tenant was stopped",
                _ => "no longer allowed",
            }
        };
        if let Some(handler) = handler {
            if kind != Kind::Tls {
                return deny(&mut rec, &format!("{name} has a handler: only over TLS"));
            }
            let to = To {
                name: &name,
                port,
                rule,
                handler,
                rules: &rules,
                reached: &reached,
            };
            return self.terminate(s, buf, to, rec, no_longer, closed()).await;
        }
        // plain HTTP: one request per connection (see egress::host)
        let mut http = None;
        let (first, client_limit) = if kind == Kind::Http {
            match host::request(&buf) {
                Ok(req) => {
                    let body = buf.get(req.head_len..).unwrap_or_default();
                    let have = body
                        .len()
                        .min(usize::try_from(req.body_len).unwrap_or(usize::MAX));
                    let body = body.get(..have).unwrap_or_default().to_vec();
                    let left = req.body_len - have as u64;
                    http = Some(req);
                    (body, Some(left))
                }
                Err(_) => return deny(&mut rec, "bad HTTP request"),
            }
        } else {
            (std::mem::take(&mut buf), None)
        };
        if kind == Kind::Http {
            if let Some(why) = self.credentials.in_plain(&buf) {
                return deny(&mut rec, &why);
            }
        }
        rec.allowed(&name, rule.clone());
        let fail = |rec: &mut Conn, why: &str| {
            log_deny(why);
            rec.fail(why)
        };
        let connected = self
            .reach(
                &name,
                port,
                prefer,
                rule,
                |ip| no_longer(Some(ip)),
                |to| rec.connecting(to),
            )
            .await;
        let (mut up, to) = match connected {
            Ok(r) => r,
            Err(e) => return fail(&mut rec, &e.full),
        };
        reached.store(to.at().into(), Ordering::Relaxed);
        // without what the gateway adds for a proxy: the credential has a length
        let sent_len = first.len() + http.as_ref().map_or(0, |r| r.forward.len());
        let head = match http.as_ref().map(|r| up.head(r, &self.shared)).transpose() {
            Ok(h) => h.unwrap_or_default(),
            Err(why) => return fail(&mut rec, why),
        };
        rec.passes();
        let sent = async {
            up.write_all(&head).await?;
            up.write_all(&first).await?;
            up.flush().await
        };
        if sent.await.is_err() {
            log_deny(&format!("write to {to} failed"));
            return rec.end(None, "upstream write failed");
        }
        info!(
            "conn tenant={} orig={} allow name={} to={}",
            self.cfg.name, orig, name, to
        );
        let first = sent_len as u64;
        let (a, b, end) = pump(&mut s, &mut up, client_limit, IDLE_TIMEOUT, closed()).await;
        let end = up.why().unwrap_or(end);
        rec.end(Some((a + first, b)), end);
        info!(
            "conn tenant={} orig={} done name={} to={} up={} down={} secs={:.1} end={}",
            self.cfg.name,
            orig,
            name,
            to,
            a + first,
            b,
            t0.elapsed().as_secs_f64(),
            end
        );
    }
}

/// Copies both ways until both sides are done, no byte moved for `idle`, or `closed` is done (it
/// is no longer allowed, and why), which ends it at once, also in the middle of a write the other
/// side does not take. `client_limit` (plain HTTP): forward at most this many more client bytes;
/// what the client sends after that is read and dropped, and once the response is complete the
/// connection ends. Returns the bytes up, down and why it ended.
async fn pump(
    client: &mut TcpStream,
    upstream: &mut Up,
    client_limit: Option<u64>,
    idle: Duration,
    closed: impl Future<Output = &'static str>,
) -> (u64, u64, &'static str) {
    let (up, down) = (AtomicU64::new(0), AtomicU64::new(0));
    let copied = async {
        if let Some(s) = upstream.socket() {
            return copy(client, s.split(), client_limit, idle, &up, &down).await;
        }
        let both = tokio::io::split(upstream);
        copy(client, both, client_limit, idle, &up, &down).await
    };
    let end = tokio::select! {
        biased;
        why = closed => why,
        end = copied => end,
    };
    (up.into_inner(), down.into_inner(), end)
}

async fn copy(
    client: &mut TcpStream,
    (mut ur, mut uw): (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    client_limit: Option<u64>,
    idle: Duration,
    up: &AtomicU64,
    down: &AtomicU64,
) -> &'static str {
    let (mut cr, mut cw) = client.split();
    let (mut b1, mut b2) = (vec![0u8; 16 * 1024], vec![0u8; 16 * 1024]);
    let mut left = client_limit;
    let (mut c_done, mut u_done) = (false, false);
    let mut deadline = tokio::time::Instant::now() + idle;
    while !(c_done && u_done) {
        tokio::select! {
            r = cr.read(&mut b1), if !c_done => match r {
                Ok(0) | Err(_) => {
                    c_done = true;
                    // a complete HTTP request is not followed by a half-close upstream
                    if left.is_none_or(|l| l > 0) {
                        let _ = uw.shutdown().await;
                    }
                }
                Ok(n) => {
                    let n = left.map_or(n, |l| n.min(usize::try_from(l).unwrap_or(usize::MAX)));
                    if n > 0 {
                        let w = timeout(idle, async {
                            uw.write_all(b1.get(..n).unwrap_or_default()).await?;
                            // TLS keeps what the socket did not take
                            uw.flush().await
                        })
                        .await;
                        if !matches!(w, Ok(Ok(()))) {
                            return "upstream write failed";
                        }
                        up.fetch_add(n as u64, Ordering::Relaxed);
                        if let Some(l) = left.as_mut() {
                            *l -= n as u64;
                        }
                    }
                    deadline = tokio::time::Instant::now() + idle;
                }
            },
            r = ur.read(&mut b2), if !u_done => match r {
                Ok(0) | Err(_) => {
                    u_done = true;
                    let _ = cw.shutdown().await;
                    if left.is_some() {
                        // HTTP: the response is complete. Read what the client still sends
                        // for a moment, so closing does not reset the response it is reading.
                        let _ = timeout(DRAIN, async {
                            while matches!(cr.read(&mut b1).await, Ok(n) if n > 0) {}
                        })
                        .await;
                        return "closed";
                    }
                }
                Ok(n) => {
                    let w = timeout(idle, cw.write_all(b2.get(..n).unwrap_or_default())).await;
                    if !matches!(w, Ok(Ok(()))) {
                        return "client write failed";
                    }
                    down.fetch_add(n as u64, Ordering::Relaxed);
                    deadline = tokio::time::Instant::now() + idle;
                }
            },
            _ = sleep_until(deadline) => return "idle",
        }
    }
    "closed"
}

/// After a failed accept or receive (out of descriptors, say): a short pause instead of a spin.
pub async fn pause() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

/// Reads until the parser for `kind` decides, within its cap. The parser runs again only when
/// it can make progress: TLS once the bytes it asked for are there, HTTP once the end of the
/// head is seen (searched only in the new bytes), so a slow drip costs linear work.
async fn peek(s: &mut TcpStream, buf: &mut Vec<u8>, kind: Kind) -> Peek {
    let cap = match kind {
        Kind::Tls => sni::MAX_CLIENT_HELLO + 4 * 1024,
        _ => host::MAX_HEAD,
    };
    let mut chunk = [0u8; 4096];
    let mut want = 1;
    let mut searched = 0;
    loop {
        if buf.len() >= want {
            let p = match kind {
                Kind::Tls => sni::parse(buf),
                _ => {
                    let not_http = buf.first().is_some_and(|b| !b.is_ascii_uppercase());
                    if not_http
                        || host::head_end(buf, searched).is_some()
                        || buf.len() >= host::MAX_HEAD
                    {
                        host::parse(buf)
                    } else {
                        searched = buf.len();
                        Peek::NeedMore(buf.len() + 1)
                    }
                }
            };
            match p {
                Peek::NeedMore(n) => want = n,
                p => return p,
            }
        }
        if buf.len() >= cap {
            return Peek::Invalid("too large before the name");
        }
        match s.read(&mut chunk).await {
            Ok(0) | Err(_) => return Peek::Invalid("closed before the name"),
            Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or_default()),
        }
    }
}

/// A UDP reply over 512 bytes, to a query without EDNS, is cut to the header and question with
/// TC set, so the client retries over TCP.
fn truncate_udp(r: Vec<u8>, q: &[u8]) -> Vec<u8> {
    let has_edns = q.get(10..12).is_some_and(|ar| ar != [0, 0]);
    if r.len() <= 512 || has_edns {
        return r;
    }
    let Ok(req) = wire::parse(q) else { return r };
    let rcode = r.get(3).map_or(0, |b| u16::from(b & 0x0F));
    let mut t = wire::reply(&req, rcode, &[]);
    if let Some(b) = t.get_mut(2) {
        *b |= 0x02;
    }
    t
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use sekimore_gw_core::AllowList;

    #[test]
    fn dns_log_budget_counts_what_it_drops() {
        let t0 = Instant::now();
        let mut b = LogBudget {
            tokens: 2.0,
            at: t0,
            suppressed: 0,
            watched: false,
        };
        assert_eq!(b.take(t0), Some(0));
        assert_eq!(b.take(t0), Some(0));
        assert_eq!(b.take(t0), None);
        assert_eq!(b.take(t0), None);
        // a second later the budget is back, and the next line reports the two dropped
        assert_eq!(b.take(t0 + Duration::from_secs(1)), Some(2));
        assert_eq!(b.take(t0 + Duration::from_secs(1)), Some(0));
    }

    #[test]
    fn a_flood_is_summed_up_once_it_is_over() {
        let t0 = Instant::now();
        let mut b = LogBudget {
            tokens: 0.0,
            at: t0,
            suppressed: 0,
            watched: false,
        };
        let at = |ms| t0 + Duration::from_millis(ms);
        assert_eq!((b.take(at(1)), b.take(at(2))), (None, None));
        assert_eq!(b.quiet(at(900)), None);
        assert_eq!(b.quiet(at(1002)), Some(2));
        assert_eq!(b.suppressed, 0);
    }

    #[tokio::test]
    async fn one_waits_for_the_end_of_a_flood_however_long_it_is() {
        let b = LogBudget::new();
        // each that waits has one of these
        let waiting = || Arc::strong_count(&b) - 1;
        for _ in 0..100 {
            for tokens in [1.0, 0.0, 0.0] {
                LogBudget::lock(&b).tokens = tokens;
                LogBudget::say(&b, "dns", format_args!("a line"));
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(waiting(), 1);
        tokio::time::timeout(Duration::from_secs(20), async {
            while waiting() > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(LogBudget::lock(&b).suppressed, 0);
        // and one for the next flood
        LogBudget::lock(&b).tokens = 0.0;
        LogBudget::say(&b, "dns", format_args!("a line"));
        assert_eq!(waiting(), 1);
    }

    /// A connected pair of loopback sockets.
    async fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (b, _) = l.accept().await.unwrap();
        (a, b)
    }

    fn in_force(names: &[&str], tcp: &[&str]) -> InForce {
        let tcp = tcp.iter().map(|h| (h.to_string(), 22)).collect();
        InForce::Rules(Arc::new(TenantRules {
            set: RuleSet::flat(AllowList::parse(names).unwrap(), tcp),
            applied: None,
            handlers: BTreeMap::new(),
            secrets: Secrets::default(),
            models: vec![],
            forges: vec![],
            git_signing: None,
        }))
    }

    fn rules_tx() -> watch::Sender<InForce> {
        watch::channel(in_force(&["pypi.org"], &[])).0
    }

    /// Done when the rules no longer allow it, as in `egress`.
    async fn until(
        rx: &mut watch::Receiver<InForce>,
        still: impl Fn(&InForce) -> bool,
    ) -> &'static str {
        let _ = rx.wait_for(|r| !still(r)).await;
        "no longer allowed"
    }

    fn allows_pypi(r: &InForce) -> bool {
        r.still_allows(Kind::Tls, "pypi.org", 443)
    }

    #[tokio::test]
    async fn pump_forwards_only_the_announced_bytes_of_a_request() {
        let (mut zone, mut gw_c) = pair().await;
        let (gw_u, mut server) = pair().await;
        let mut gw_u = Up::from(gw_u);
        let tx = rules_tx();
        let mut rx = tx.subscribe();
        // 3 body bytes still to come, then a pipelined second request
        zone.write_all(b"abcGET / HTTP/1.1\r\nHost: other.example\r\n\r\n")
            .await
            .unwrap();
        let srv = tokio::spawn(async move {
            let mut got = [0u8; 3];
            server.read_exact(&mut got).await.unwrap();
            server.write_all(b"response").await.unwrap();
            drop(server);
            got
        });
        let (up, down, end) = pump(
            &mut gw_c,
            &mut gw_u,
            Some(3),
            Duration::from_secs(5),
            until(&mut rx, allows_pypi),
        )
        .await;
        assert_eq!(&srv.await.unwrap(), b"abc");
        assert_eq!((up, down, end), (3, 8, "closed"));
        let mut back = Vec::new();
        zone.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"response");
    }

    #[tokio::test]
    async fn a_large_http_response_survives_a_pipelining_client() {
        const BIG: usize = 4 * 1024 * 1024;
        let (zone, mut gw_c) = pair().await;
        let (gw_u, mut server) = pair().await;
        let mut gw_u = Up::from(gw_u);
        let tx = rules_tx();
        let mut rx = tx.subscribe();
        let srv = tokio::spawn(async move {
            server.write_all(&vec![b'x'; BIG]).await.unwrap();
        });
        let (mut zr, mut zw) = zone.into_split();
        // the client sends further requests while the response is in flight, reading slowly
        let reader = tokio::spawn(async move {
            for _ in 0..20 {
                let _ = zw
                    .write_all(b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n")
                    .await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let mut got = Vec::new();
            zr.read_to_end(&mut got).await.unwrap();
            (got.len(), zw)
        });
        let r = pump(
            &mut gw_c,
            &mut gw_u,
            Some(0),
            Duration::from_secs(5),
            until(&mut rx, allows_pypi),
        )
        .await;
        srv.await.unwrap();
        // the client's further requests were read and dropped, so closing does not reset
        let mut rest = [0u8; 64];
        let pending = timeout(Duration::from_millis(50), gw_c.read(&mut rest)).await;
        assert!(!matches!(pending, Ok(Ok(n)) if n > 0), "{pending:?}");
        drop(gw_c);
        let (got, _zw) = reader.await.unwrap();
        assert_eq!((r.0, r.1, r.2), (0, BIG as u64, "closed"));
        assert_eq!(got, BIG);
    }

    #[tokio::test]
    async fn pump_ends_on_idle_and_on_a_rule_change() {
        let (_zone, mut gw_c) = pair().await;
        let (gw_u, _server) = pair().await;
        let mut gw_u = Up::from(gw_u);
        let tx = rules_tx();
        let mut rx = tx.subscribe();
        let t0 = Instant::now();
        let r = pump(
            &mut gw_c,
            &mut gw_u,
            None,
            Duration::from_millis(200),
            until(&mut rx, allows_pypi),
        )
        .await;
        assert_eq!(r.2, "idle");
        assert!(t0.elapsed() >= Duration::from_millis(200));

        let mut rx = tx.subscribe();
        let tx2 = tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            // a change that still allows the name keeps it open
            tx2.send_replace(in_force(&["pypi.org", "x.example"], &[]));
            tokio::time::sleep(Duration::from_millis(50)).await;
            tx2.send_replace(in_force(&["x.example"], &[]));
        });
        let t0 = Instant::now();
        let r = pump(
            &mut gw_c,
            &mut gw_u,
            None,
            Duration::from_secs(5),
            until(&mut rx, allows_pypi),
        )
        .await;
        assert_eq!(r.2, "no longer allowed");
        assert!(t0.elapsed() >= Duration::from_millis(100));

        let mut rx = tx.subscribe();
        tx.send_replace(InForce::Stopped);
        let r = pump(
            &mut gw_c,
            &mut gw_u,
            None,
            Duration::from_secs(5),
            until(&mut rx, allows_pypi),
        )
        .await;
        assert_eq!(r.2, "no longer allowed");
    }

    #[test]
    fn open_connections_are_rejudged_by_kind() {
        let r = in_force(&["pypi.org"], &["git.example"]);
        for none in [InForce::Closed, InForce::Stopped] {
            assert!(!none.still_allows(Kind::Tls, "pypi.org", 443));
        }
        assert!(r.still_allows(Kind::Tls, "pypi.org", 443));
        assert!(!r.still_allows(Kind::Tls, "git.example", 443));
        assert!(r.still_allows(Kind::NamedTcp, "git.example", 22));
        assert!(!r.still_allows(Kind::NamedTcp, "pypi.org", 22));
    }

    #[tokio::test]
    async fn a_rule_change_ends_a_connection_whose_client_does_not_read() {
        let (_zone, mut gw_c) = pair().await;
        let (gw_u, mut server) = pair().await;
        let mut gw_u = Up::from(gw_u);
        // more than the socket buffers hold, so the copy is stuck writing to the client
        let srv = tokio::spawn(async move {
            let _ = server.write_all(&vec![b'x'; 64 << 20]).await;
        });
        let tx = rules_tx();
        let mut rx = tx.subscribe();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            tx.send_replace(InForce::Closed);
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let t0 = Instant::now();
        let r = pump(
            &mut gw_c,
            &mut gw_u,
            None,
            Duration::from_secs(20),
            until(&mut rx, allows_pypi),
        )
        .await;
        assert_eq!(r.2, "no longer allowed");
        assert!(r.1 > 0 && t0.elapsed() < Duration::from_secs(5));
        srv.abort();
    }

    impl Shared {
        pub(crate) fn for_tests() -> Arc<Shared> {
            Arc::new(Shared {
                resolver: RwLock::new(Arc::new(Resolver::new(vec![]))),
                filter: watch::Sender::new(Arc::default()),
                upstream_tls: RwLock::new(Arc::new(Err("none".into()))),
                events: Arc::default(),
                memory: Memory::new(),
                logins: Arc::default(),
                signer: Arc::default(),
                room: Room::new(0),
                way: watch::Sender::default(),
            })
        }
    }

    pub(crate) fn runtime_with(shared: Arc<Shared>) -> Arc<Runtime> {
        let c = "mode: standalone\ntenants: [{name: a, mac: '02:00:5e:10:01:01', \
                 address: 10.100.1.1/24, peer: {mac: '02:00:5e:10:01:02', address: 10.100.1.2}}]";
        let t = sekimore_gw_config::parse(c).unwrap().tenants.remove(0);
        Runtime::new(t, None, None, shared, record::test_streams())
    }

    #[tokio::test]
    async fn a_stopped_runtime_takes_no_rules() {
        let some = || TenantRules {
            set: RuleSet::flat(AllowList::parse(&["pypi.org"]).unwrap(), vec![]),
            applied: None,
            handlers: BTreeMap::new(),
            secrets: Secrets::default(),
            models: vec![],
            forges: vec![],
            git_signing: None,
        };
        let rt = runtime_with(Shared::for_tests());
        assert!(!rt.rules().set.allows_name("pypi.org"));
        assert!(rt.set_rules(some()));
        assert!(rt.rules().set.allows_name("pypi.org"));
        rt.stop();
        assert!(!rt.set_rules(some()));
        assert!(!rt.rules().set.allows_name("pypi.org"));
        assert!(rt.drained().await);
    }
}
