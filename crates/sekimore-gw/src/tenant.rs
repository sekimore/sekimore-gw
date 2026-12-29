//! One tenant at run time: its DNS and egress listeners, its rules and its cache. Sockets are
//! opened in the tenant's namespace; the tenant of a query or connection is the socket it
//! arrived on, nothing the client says.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use sekimore_gw_config::Tenant;
use sekimore_gw_core::{AddressFilter, AllowList};
use sekimore_gw_dns::answer::{self, Plan};
use sekimore_gw_dns::cache::Cache;
use sekimore_gw_dns::upstream::Resolver;
use sekimore_gw_dns::wire::{self, Upstream};
use sekimore_gw_egress::judge::{self, Kind, Rules, Verdict};
use sekimore_gw_egress::{Peek, host, sni};
use sekimore_gw_net::sock::{self, Listeners};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, timeout};

use crate::log::{info, warning};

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
/// DNS log lines per tenant: a burst, then this many per second; the rest are counted and the
/// count is reported on the next line, so one zone cannot push the others out of the journal.
const DNS_LOG_BURST: f64 = 100.0;
const DNS_LOG_PER_SEC: f64 = 20.0;

/// What may change on reload without touching the wire.
#[derive(Debug)]
pub struct TenantRules {
    pub allow: AllowList,
    pub allow_tcp: Vec<(String, u16)>,
}

impl TenantRules {
    pub fn of(t: &Tenant) -> TenantRules {
        TenantRules {
            allow: t.allow_list(),
            allow_tcp: t.allow_tcp.clone(),
        }
    }

    fn tcp_names(&self) -> Vec<String> {
        self.allow_tcp.iter().map(|(h, _)| h.clone()).collect()
    }

    /// Whether an open connection is still allowed under these rules.
    fn still_allows(&self, kind: Kind, name: &str, port: u16) -> bool {
        match kind {
            Kind::Tls | Kind::Http => self.allow.allows_normalized(name),
            Kind::NamedTcp => self.allow_tcp.iter().any(|(h, p)| h == name && *p == port),
        }
    }
}

/// What every tenant shares: the upstream resolvers and the address filter.
pub struct Shared {
    pub resolver: RwLock<Arc<Resolver>>,
    pub filter: RwLock<Arc<AddressFilter>>,
}

pub struct Runtime {
    pub cfg: Tenant,
    /// The rules in force; `None` once the tenant is stopped. Open connections watch it.
    rules: watch::Sender<Option<Arc<TenantRules>>>,
    cache: Mutex<Cache>,
    shared: Arc<Shared>,
    dns_slots: Arc<Semaphore>,
    conn_slots: Arc<Semaphore>,
    dns_log: Mutex<LogBudget>,
}

pub fn read<T>(l: &RwLock<Arc<T>>) -> Arc<T> {
    l.read()
        .map(|g| g.clone())
        .unwrap_or_else(|p| p.into_inner().clone())
}

struct LogBudget {
    tokens: f64,
    at: Instant,
    suppressed: u64,
}

impl LogBudget {
    /// `Some(suppressed so far)` when a line may be written.
    fn take(&mut self, now: Instant) -> Option<u64> {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.at = now;
        self.tokens = (self.tokens + dt * DNS_LOG_PER_SEC).min(DNS_LOG_BURST);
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
    pub fn new(cfg: Tenant, shared: Arc<Shared>) -> Arc<Runtime> {
        let (rules, _) = watch::channel(Some(Arc::new(TenantRules::of(&cfg))));
        Arc::new(Runtime {
            rules,
            cfg,
            cache: Mutex::new(Cache::default()),
            shared,
            dns_slots: Arc::new(Semaphore::new(MAX_DNS_INFLIGHT)),
            conn_slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            dns_log: Mutex::new(LogBudget {
                tokens: DNS_LOG_BURST,
                at: Instant::now(),
                suppressed: 0,
            }),
        })
    }

    /// The rules in force (empty once stopped: nothing is allowed).
    pub fn rules(&self) -> Arc<TenantRules> {
        self.rules.borrow().clone().unwrap_or_else(|| {
            Arc::new(TenantRules {
                allow: AllowList::default(),
                allow_tcp: Vec::new(),
            })
        })
    }

    /// New rules; open connections they no longer allow are closed.
    pub fn set_rules(&self, r: TenantRules) {
        self.rules.send_replace(Some(Arc::new(r)));
    }

    /// The tenant is going away: every open connection is closed.
    pub fn stop(&self) {
        self.rules.send_replace(None);
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn filter(&self) -> Arc<AddressFilter> {
        read(&self.shared.filter)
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
        ])
    }

    /// The A records of an allowed name, from the cache or the upstream, refused addresses
    /// already dropped. The TTL is what is left of the cached one.
    async fn resolve(&self, name: &str) -> Option<Upstream> {
        let now = Instant::now();
        if let Some((ips, left)) = self.cache().get(name, now) {
            return Some(Upstream::Addresses(
                ips.into_iter().map(|ip| (ip, left)).collect(),
            ));
        }
        let resolver = read(&self.shared.resolver);
        let u = resolver.resolve(name).await?;
        if let Upstream::Addresses(all) = &u {
            let filter = self.filter();
            let kept: Vec<Ipv4Addr> = all
                .iter()
                .map(|(ip, _)| *ip)
                .filter(|ip| !filter.is_denied(*ip))
                .collect();
            let ttl = all
                .iter()
                .map(|(_, t)| *t)
                .min()
                .unwrap_or(0)
                .clamp(1, answer::MAX_TTL);
            if !kept.is_empty() {
                self.cache()
                    .put(name, &kept, Duration::from_secs(u64::from(ttl)), now);
            }
        }
        Some(u)
    }

    fn dns_log(&self, line: std::fmt::Arguments<'_>) {
        let budget = self
            .dns_log
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take(Instant::now());
        match budget {
            Some(0) => info!("{line}"),
            Some(n) => info!("{line} (dns lines suppressed before this one: {n})"),
            None => {}
        }
    }

    async fn answer(&self, query: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
        let rules = self.rules();
        let tcp_names = rules.tcp_names();
        match answer::plan(query, &rules.allow, &tcp_names) {
            Plan::Drop => None,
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
                Some(wire::reply(&req, rcode, &[]))
            }
            Plan::Resolve(req, name) => {
                let up = self.resolve(&name).await;
                let (reply, ips, why) = answer::finish(&req, up, &self.filter());
                // only names judged by address need remembering
                if !ips.is_empty() && tcp_names.contains(&name) {
                    self.cache().record_given(
                        &name,
                        &ips,
                        Duration::from_secs(u64::from(answer::MAX_TTL)),
                        Instant::now(),
                    );
                }
                let shown: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
                self.dns_log(format_args!(
                    "dns tenant={} from={} name={:?} type=1 rcode={} answers={} {}",
                    self.cfg.name,
                    from.ip(),
                    name,
                    reply.get(3).map_or(0, |b| b & 0x0F),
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
                continue;
            };
            let q = buf.get(..n).unwrap_or_default().to_vec();
            let (me, s) = (self.clone(), sock.clone());
            tokio::spawn(async move {
                let _permit = permit;
                if let Some(r) = me.answer(&q, from).await {
                    let r = truncate_udp(r, &q);
                    let _ = s.send_to(&r, from).await;
                }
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
                continue;
            };
            let me = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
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
                continue;
            };
            let me = self.clone();
            tokio::spawn(async move {
                let _slot = slot;
                me.egress(s).await;
            });
        }
    }

    async fn egress(&self, mut s: TcpStream) {
        let t0 = Instant::now();
        let Ok(orig) = sock::original_dst(&s) else {
            warning!(
                "conn tenant={} deny reason=\"no original destination\"",
                self.cfg.name
            );
            return;
        };
        let mut rules_rx = self.rules.subscribe();
        let rules = self.rules();
        let filter = self.filter();
        let r = Rules {
            own: self.cfg.address,
            allow: &rules.allow,
            allow_tcp: &rules.allow_tcp,
            filter: &filter,
        };
        let deny = |why: &str| {
            info!(
                "conn tenant={} orig={} deny reason={:?}",
                self.cfg.name, orig, why
            )
        };
        let kind = match judge::precheck(orig, &r) {
            Ok(k) => k,
            Err(why) => return deny(&why),
        };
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
                judge::by_name(peek, orig, &r)
            }
        };
        let (name, port, prefer) = match verdict {
            Verdict::Deny(why) => return deny(&why),
            Verdict::Connect { name, port, prefer } => (name, port, prefer),
        };
        // plain HTTP: one request per connection (see egress::host)
        let (first, client_limit) = if kind == Kind::Http {
            match host::request(&buf) {
                Ok(req) => {
                    let body = buf.get(req.head_len..).unwrap_or_default();
                    let have = body
                        .len()
                        .min(usize::try_from(req.body_len).unwrap_or(usize::MAX));
                    let mut first = req.forward;
                    first.extend_from_slice(body.get(..have).unwrap_or_default());
                    (first, Some(req.body_len - have as u64))
                }
                Err(_) => return deny("bad HTTP request"),
            }
        } else {
            (std::mem::take(&mut buf), None)
        };
        let addrs = match self.resolve(&name).await {
            Some(Upstream::Addresses(a)) => a.into_iter().map(|(ip, _)| ip).collect::<Vec<_>>(),
            _ => vec![],
        };
        let Some(ip) = judge::pick(&addrs, prefer, &filter) else {
            return deny(&format!(
                "{name} does not resolve to an address that may be reached"
            ));
        };
        let to = SocketAddrV4::new(ip, port);
        let mut up = match timeout(CONNECT_TIMEOUT, TcpStream::connect(to)).await {
            Ok(Ok(u)) => u,
            Ok(Err(e)) => return deny(&format!("connect {to}: {e}")),
            Err(_) => return deny(&format!("connect {to}: timed out")),
        };
        if up.write_all(&first).await.is_err() {
            return deny(&format!("write to {to} failed"));
        }
        info!(
            "conn tenant={} orig={} allow name={} to={}",
            self.cfg.name, orig, name, to
        );
        let still = |r: &Option<Arc<TenantRules>>| {
            r.as_ref()
                .is_some_and(|r| r.still_allows(kind, &name, port))
        };
        let (a, b, end) = pump(
            &mut s,
            &mut up,
            client_limit,
            IDLE_TIMEOUT,
            &mut rules_rx,
            still,
        )
        .await;
        info!(
            "conn tenant={} orig={} done name={} to={} up={} down={} secs={:.1} end={}",
            self.cfg.name,
            orig,
            name,
            to,
            a + first.len() as u64,
            b,
            t0.elapsed().as_secs_f64(),
            end
        );
    }
}

/// Copies both ways until both sides are done, no byte moved for `idle`, or the rules no
/// longer allow the connection. `client_limit` (plain HTTP): forward at most this many more
/// client bytes; what the client sends after that is read and dropped, and once the response
/// is complete the connection ends. Returns the bytes up, down and why it ended.
async fn pump(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    client_limit: Option<u64>,
    idle: Duration,
    rules: &mut watch::Receiver<Option<Arc<TenantRules>>>,
    still: impl Fn(&Option<Arc<TenantRules>>) -> bool,
) -> (u64, u64, &'static str) {
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    let (mut b1, mut b2) = (vec![0u8; 16 * 1024], vec![0u8; 16 * 1024]);
    let (mut up, mut down) = (0u64, 0u64);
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
                        let w = timeout(idle, uw.write_all(b1.get(..n).unwrap_or_default())).await;
                        if !matches!(w, Ok(Ok(()))) {
                            return (up, down, "upstream write failed");
                        }
                        up += n as u64;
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
                        return (up, down, "closed");
                    }
                }
                Ok(n) => {
                    let w = timeout(idle, cw.write_all(b2.get(..n).unwrap_or_default())).await;
                    if !matches!(w, Ok(Ok(()))) {
                        return (up, down, "client write failed");
                    }
                    down += n as u64;
                    deadline = tokio::time::Instant::now() + idle;
                }
            },
            _ = sleep_until(deadline) => return (up, down, "idle"),
            c = rules.changed() => {
                if c.is_err() || !still(&rules.borrow_and_update()) {
                    return (up, down, "no longer allowed");
                }
            }
        }
    }
    (up, down, "closed")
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
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn dns_log_budget_counts_what_it_drops() {
        let t0 = Instant::now();
        let mut b = LogBudget {
            tokens: 2.0,
            at: t0,
            suppressed: 0,
        };
        assert_eq!(b.take(t0), Some(0));
        assert_eq!(b.take(t0), Some(0));
        assert_eq!(b.take(t0), None);
        assert_eq!(b.take(t0), None);
        // a second later the budget is back, and the next line reports the two dropped
        assert_eq!(b.take(t0 + Duration::from_secs(1)), Some(2));
        assert_eq!(b.take(t0 + Duration::from_secs(1)), Some(0));
    }

    /// A connected pair of loopback sockets.
    async fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (b, _) = l.accept().await.unwrap();
        (a, b)
    }

    fn rules_tx() -> watch::Sender<Option<Arc<TenantRules>>> {
        watch::channel(Some(Arc::new(TenantRules {
            allow: AllowList::parse(&["pypi.org"]).unwrap(),
            allow_tcp: vec![],
        })))
        .0
    }

    fn allows_pypi(r: &Option<Arc<TenantRules>>) -> bool {
        r.as_ref()
            .is_some_and(|r| r.still_allows(Kind::Tls, "pypi.org", 443))
    }

    #[tokio::test]
    async fn pump_forwards_only_the_announced_bytes_of_a_request() {
        let (mut zone, mut gw_c) = pair().await;
        let (mut gw_u, mut server) = pair().await;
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
            &mut rx,
            allows_pypi,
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
        let (mut gw_u, mut server) = pair().await;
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
            &mut rx,
            allows_pypi,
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
        let (mut gw_u, _server) = pair().await;
        let tx = rules_tx();
        let mut rx = tx.subscribe();
        let t0 = Instant::now();
        let r = pump(
            &mut gw_c,
            &mut gw_u,
            None,
            Duration::from_millis(200),
            &mut rx,
            allows_pypi,
        )
        .await;
        assert_eq!(r.2, "idle");
        assert!(t0.elapsed() >= Duration::from_millis(200));

        let mut rx = tx.subscribe();
        let tx2 = tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            // a change that still allows the name keeps it open
            tx2.send_replace(Some(Arc::new(TenantRules {
                allow: AllowList::parse(&["pypi.org", "x.example"]).unwrap(),
                allow_tcp: vec![],
            })));
            tokio::time::sleep(Duration::from_millis(50)).await;
            tx2.send_replace(Some(Arc::new(TenantRules {
                allow: AllowList::parse(&["x.example"]).unwrap(),
                allow_tcp: vec![],
            })));
        });
        let t0 = Instant::now();
        let r = pump(
            &mut gw_c,
            &mut gw_u,
            None,
            Duration::from_secs(5),
            &mut rx,
            allows_pypi,
        )
        .await;
        assert_eq!(r.2, "no longer allowed");
        assert!(t0.elapsed() >= Duration::from_millis(100));

        let mut rx = tx.subscribe();
        tx.send_replace(None);
        let r = pump(
            &mut gw_c,
            &mut gw_u,
            None,
            Duration::from_secs(5),
            &mut rx,
            allows_pypi,
        )
        .await;
        assert_eq!(r.2, "no longer allowed");
    }

    #[test]
    fn open_connections_are_rejudged_by_kind() {
        let r = TenantRules {
            allow: AllowList::parse(&["pypi.org"]).unwrap_or_default(),
            allow_tcp: vec![("git.example".into(), 22)],
        };
        assert!(r.still_allows(Kind::Tls, "pypi.org", 443));
        assert!(!r.still_allows(Kind::Tls, "git.example", 443));
        assert!(r.still_allows(Kind::NamedTcp, "git.example", 22));
        assert!(!r.still_allows(Kind::NamedTcp, "pypi.org", 22));
    }
}
