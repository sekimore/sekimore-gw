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
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::log::{info, warning};

/// Per tenant, so one tenant's flood does not hold up another's.
pub const MAX_DNS_INFLIGHT: usize = 128;
pub const MAX_CONNECTIONS: usize = 512;
pub const PEEK_TIMEOUT: Duration = Duration::from_secs(10);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_DNS_IDLE: Duration = Duration::from_secs(10);

/// What may change on reload without touching the wire or open connections.
#[derive(Debug)]
pub struct TenantRules {
    pub allow: AllowList,
    pub allow_ssh: Vec<String>,
}

impl TenantRules {
    pub fn of(t: &Tenant) -> TenantRules {
        TenantRules {
            allow: t.allow_list(),
            allow_ssh: t.allow_ssh.clone(),
        }
    }
}

/// What every tenant shares: the upstream resolvers and the address filter.
pub struct Shared {
    pub resolver: RwLock<Arc<Resolver>>,
    pub filter: AddressFilter,
}

pub struct Runtime {
    pub cfg: Tenant,
    rules: RwLock<Arc<TenantRules>>,
    cache: Mutex<Cache>,
    shared: Arc<Shared>,
    dns_slots: Arc<Semaphore>,
    conn_slots: Arc<Semaphore>,
}

fn read<T>(l: &RwLock<Arc<T>>) -> Arc<T> {
    l.read()
        .map(|g| g.clone())
        .unwrap_or_else(|p| p.into_inner().clone())
}

impl Runtime {
    pub fn new(cfg: Tenant, shared: Arc<Shared>) -> Arc<Runtime> {
        Arc::new(Runtime {
            rules: RwLock::new(Arc::new(TenantRules::of(&cfg))),
            cfg,
            cache: Mutex::new(Cache::default()),
            shared,
            dns_slots: Arc::new(Semaphore::new(MAX_DNS_INFLIGHT)),
            conn_slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        })
    }

    pub fn rules(&self) -> Arc<TenantRules> {
        read(&self.rules)
    }

    pub fn set_rules(&self, r: TenantRules) {
        match self.rules.write() {
            Ok(mut g) => *g = Arc::new(r),
            Err(p) => *p.into_inner() = Arc::new(r),
        }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(|p| p.into_inner())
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
            let kept: Vec<Ipv4Addr> = all
                .iter()
                .map(|(ip, _)| *ip)
                .filter(|ip| !self.shared.filter.is_denied(*ip))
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

    async fn answer(&self, query: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
        let allow = &self.rules().allow;
        match answer::plan(query, allow) {
            Plan::Drop => None,
            Plan::Reply(req, rcode, why) => {
                let name = wire::name_text(&req.question.labels);
                info!(
                    "dns tenant={} from={} name={:?} type={} rcode={} {}",
                    self.cfg.name,
                    from.ip(),
                    name,
                    req.question.qtype,
                    rcode,
                    why
                );
                Some(wire::reply(&req, rcode, &[]))
            }
            Plan::Resolve(req, name) => {
                let up = self.resolve(&name).await;
                let (reply, ips, why) = answer::finish(&req, up, &self.shared.filter);
                if !ips.is_empty() {
                    self.cache().record_given(
                        &name,
                        &ips,
                        Duration::from_secs(u64::from(answer::MAX_TTL)),
                        Instant::now(),
                    );
                }
                let shown: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
                info!(
                    "dns tenant={} from={} name={:?} type=1 rcode={} answers={} {}",
                    self.cfg.name,
                    from.ip(),
                    name,
                    reply.get(3).map_or(0, |b| b & 0x0F),
                    shown.join(","),
                    why
                );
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
        let rules = self.rules();
        let r = Rules {
            own: self.cfg.address,
            allow: &rules.allow,
            allow_ssh: &rules.allow_ssh,
            filter: &self.shared.filter,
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
            Kind::Ssh => {
                let given = self.cache().given_for(*orig.ip(), Instant::now());
                judge::ssh(orig, &given, &r)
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
        let addrs = match self.resolve(&name).await {
            Some(Upstream::Addresses(a)) => a.into_iter().map(|(ip, _)| ip).collect::<Vec<_>>(),
            _ => vec![],
        };
        let Some(ip) = judge::pick(&addrs, prefer, &self.shared.filter) else {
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
        if up.write_all(&buf).await.is_err() {
            return deny(&format!("write to {to} failed"));
        }
        info!(
            "conn tenant={} orig={} allow name={} to={}",
            self.cfg.name, orig, name, to
        );
        let (a, b) = tokio::io::copy_bidirectional(&mut s, &mut up)
            .await
            .unwrap_or((0, 0));
        info!(
            "conn tenant={} orig={} done name={} to={} up={} down={} secs={:.1}",
            self.cfg.name,
            orig,
            name,
            to,
            a + buf.len() as u64,
            b,
            t0.elapsed().as_secs_f64()
        );
    }
}

/// After a failed accept or receive (out of descriptors, say): a short pause instead of a spin.
pub async fn pause() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

/// Reads until the parser for `kind` decides, within its cap.
async fn peek(s: &mut TcpStream, buf: &mut Vec<u8>, kind: Kind) -> Peek {
    let cap = match kind {
        Kind::Tls => sni::MAX_CLIENT_HELLO + 4 * 1024,
        _ => host::MAX_HEAD,
    };
    let mut chunk = [0u8; 4096];
    loop {
        let p = match kind {
            Kind::Tls => sni::parse(buf),
            _ => host::parse(buf),
        };
        if p != Peek::NeedMore {
            return p;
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
