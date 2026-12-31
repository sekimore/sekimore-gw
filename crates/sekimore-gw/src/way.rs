//! The way out: straight to the servers, or through an upstream proxy.
//!
//! With a proxy all that goes out goes through it, and nothing around it when it does not work:
//! `CONNECT name:port` for TLS and SSH, the whole URL for plain HTTP. Only the gateway's DNS
//! questions still go to its DNS servers. The address behind a name is checked here as far as it
//! is known here; the proxy looks it up again, and where only the proxy knows it, it is not
//! checked.
//!
//! The password is asked of the host when it is first needed (`events`), or read from the
//! credential of the service, and is kept in memory only. It goes to the proxy and nowhere else,
//! and one that the proxy refused is not sent again and again: accounts get locked by that.
//!
//! What a zone is told of a proxy that does not work is that there is no way out. Why is for the
//! host: in the records, the journal and the status.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sekimore_gw_config as config;
use sekimore_gw_core::proxy::cannot_be_proxy;
use sekimore_gw_core::{ProxyHost, ProxyUrl};
use sekimore_gw_dns::wire::Upstream;
use sekimore_gw_egress::proxy::{self, Answer, Read, Said};
use sekimore_gw_egress::{host, tls};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{OwnedMutexGuard, oneshot, watch};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{self, CertificateError, ClientConfig};
use zeroize::Zeroizing;

use crate::serve::now_unix;
use crate::tenant::{CONNECT_TIMEOUT, NoWay, Shared, read};

/// For the answer of a proxy: it connects to the server first.
const REPLY_TIME: Duration = Duration::from_secs(30);
/// For its word on a password alone: that comes before it connects to a server.
const PROOF_TIME: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 10 });
/// For another connection that is trying the password.
const TURN_TIME: Duration = Duration::from_secs(45);
/// A password the proxy refused is tried again after that: it can have been the proxy's fault.
const REFUSED_PAUSE: Duration = Duration::from_secs(15 * 60);
/// After there was no password to get.
const NONE_PAUSE: Duration = Duration::from_secs(10);
const MAX_PASSWORD: usize = 1024;
/// Of the head of the answer to `CONNECT`.
const MAX_REPLY: usize = 16 * 1024;
/// Addresses of a proxy that are tried.
const TRIES: usize = 3;
/// The credential of the service (systemd) with the password, where the file names the proxy.
const CREDENTIAL: &str = "upstream-proxy-password";

/// All that a zone gets to know.
const NO_WAY_OUT: &str =
    "the gateway has no way out now; its status and its records on the host say why";
const NOT_SAID: &str = "the host has not said yet whether there is an upstream proxy, so nothing goes out: its program is still starting, or it is too old for this gateway";

const CHANGED: &str = "the way out changed meanwhile";

#[derive(Debug, Clone, Default)]
pub enum Way {
    #[default]
    Direct,
    /// The host is to say it and has not
    NotSaid,
    Proxy(Arc<Proxy>),
}

impl Way {
    pub fn is_proxy(&self) -> bool {
        matches!(self, Way::Proxy(_))
    }

    /// Nothing may leave yet.
    pub fn closed(&self) -> Option<NoWay> {
        matches!(self, Way::NotSaid).then(|| no_way(NOT_SAID.into()))
    }

    pub fn status(&self) -> Value {
        match self {
            Way::Direct => json!({"state": "none"}),
            Way::NotSaid => {
                json!({"state": "not said", "error": {"kind": "not_said", "why": NOT_SAID}})
            }
            Way::Proxy(p) => json!({
                "state": "proxy",
                "url": p.url.to_string(),
                "user": p.user,
                // it looks the names up itself
                "addresses_checked": false,
                "error": p.lock_trouble().clone(),
            }),
        }
    }

    /// Whether `new` is the same way, so that nothing has to change.
    pub fn is(&self, new: &Way) -> bool {
        match (self, new) {
            (Way::Direct, Way::Direct) | (Way::NotSaid, Way::NotSaid) => true,
            (Way::Proxy(a), Way::Proxy(b)) => {
                (&a.url, &a.user, &a.ca_pem) == (&b.url, &b.user, &b.ca_pem)
            }
            _ => false,
        }
    }
}

fn no_way(full: String) -> NoWay {
    NoWay {
        told: NO_WAY_OUT.into(),
        full,
    }
}

/// Where a connection goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dest {
    pub name: String,
    pub port: u16,
    /// As the gateway knows it. None: only the proxy does, and it is not checked
    pub ip: Option<Ipv4Addr>,
    /// Only an entry of `allow_private` opens it. Never through the proxy
    pub private: bool,
    pub proxied: bool,
}

impl Dest {
    /// What the rules are asked about: an address that is not known counts as a public one, which
    /// 192.0.2.1 is to them and no host has (`Cache::stand_in`).
    pub fn at(&self) -> Ipv4Addr {
        self.ip.unwrap_or(Ipv4Addr::new(192, 0, 2, 1))
    }
}

impl fmt::Display for Dest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip.filter(|_| !self.proxied) {
            Some(ip) => write!(f, "{ip}:{}", self.port),
            None => write!(f, "{}:{}", self.name, self.port),
        }
    }
}

/// Whether the gateway's DNS has no address for a name. One that it has and refuses is known.
pub fn is_unknown(u: &Option<Upstream>) -> bool {
    !matches!(u, Some(Upstream::Addresses(a)) if !a.is_empty())
}

/// What the host says through the API.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Told {
    /// `null`: there is none. That has to be said.
    #[serde(deserialize_with = "Option::deserialize")]
    proxy: Option<ToldProxy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToldProxy {
    url: String,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    ca_pem: Option<String>,
}

impl Told {
    pub fn way(self) -> Result<Way, String> {
        let Some(p) = self.proxy else {
            return Ok(Way::Direct);
        };
        let url = ProxyUrl::parse(&p.url).map_err(|e| format!("url: {e}"))?;
        if p.user.as_deref().is_some_and(|u| !config::is_proxy_user(u)) {
            return Err("user: 1 to 256 bytes without `:`".into());
        }
        if p.ca_pem.is_some() && !url.tls {
            return Err("ca_pem: only for a proxy at https://".into());
        }
        Proxy::way(url, p.user, p.ca_pem, None)
    }
}

/// The way the file says; why it cannot be, if so.
pub fn of_file(c: &config::UpstreamProxy) -> Result<Way, String> {
    let p = match c {
        config::UpstreamProxy::None => return Ok(Way::Direct),
        config::UpstreamProxy::FromApi => return Ok(Way::NotSaid),
        config::UpstreamProxy::Is(p) => p,
    };
    let ca = p.ca.as_ref().map(|path| {
        let at = |e| format!("upstream_proxy.ca: {}: {e}", path.display());
        std::fs::read_to_string(path).map_err(at)
    });
    let dir = std::env::var_os("CREDENTIALS_DIRECTORY").unwrap_or_default();
    let file = Path::new(&dir).join(CREDENTIAL);
    Proxy::way(p.url.clone(), p.user.clone(), ca.transpose()?, Some(file))
}

/// For a password that comes from the host. Its text is not said back.
pub fn check_password(v: &[u8]) -> Result<(), &'static str> {
    let ok = (1..=MAX_PASSWORD).contains(&v.len()) && !v.iter().any(u8::is_ascii_control);
    ok.then_some(())
        .ok_or("a password for a proxy is 1 to 1024 bytes without control characters")
}

pub struct Proxy {
    pub url: ProxyUrl,
    user: Option<String>,
    ca_pem: Option<String>,
    tls: Option<Arc<ClientConfig>>,
    /// Where the password is; None: the host is asked
    file: Option<PathBuf>,
    /// Another one once the host says that the password changed
    auth: Mutex<Arc<tokio::sync::Mutex<Auth>>>,
    /// Why it does not work, as the last connection found it. `{at_unix, kind, why}`
    trouble: Mutex<Option<Value>>,
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Proxy({})", self.url)
    }
}

/// The value of `Proxy-Authorization`.
type Basic = Arc<Zeroizing<String>>;

#[derive(Default)]
struct Auth {
    value: Option<Basic>,
    /// The proxy took it. Until then one connection at a time shows it.
    proven: bool,
    /// Why there is none, and until when that is not looked at again
    none: Option<(Trouble, Instant)>,
}

/// The kind of trouble, for programs, and what it is, for people.
type Trouble = (&'static str, String);

/// What a connection shows the proxy.
enum Shown {
    Nothing,
    Proven(Basic),
    /// The others wait until it is settled.
    Trial(Basic, OwnedMutexGuard<Auth>),
}

/// Of a proxy, to a `CONNECT`.
enum Word {
    Said(Said),
    /// It has all of it and says nothing: it connects to the server, which it does only once it took
    /// the password.
    Connecting,
    /// It cannot be asked.
    None,
}

impl Shown {
    fn value(&self) -> Option<&str> {
        match self {
            Shown::Nothing => None,
            Shown::Proven(v) | Shown::Trial(v, _) => Some(v),
        }
    }
}

impl Proxy {
    fn way(
        url: ProxyUrl,
        user: Option<String>,
        ca_pem: Option<String>,
        file: Option<PathBuf>,
    ) -> Result<Way, String> {
        let roots = Path::new(tls::SYSTEM_ROOTS);
        let tls = match url.tls {
            false => None,
            true => {
                let c = tls::client_with(roots, ca_pem.as_deref().map(str::as_bytes));
                Some(c.map_err(|e| format!("the CA of the upstream proxy: {e}"))?)
            }
        };
        Ok(Way::Proxy(Arc::new(Proxy {
            url,
            user,
            ca_pem,
            tls,
            file,
            auth: Mutex::default(),
            trouble: Mutex::default(),
        })))
    }

    fn lock_trouble(&self) -> std::sync::MutexGuard<'_, Option<Value>> {
        self.trouble.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn failed(&self, (kind, why): Trouble) -> NoWay {
        *self.lock_trouble() = Some(json!({"at_unix": now_unix(), "kind": kind, "why": why}));
        no_way(why)
    }

    fn auth(&self) -> Arc<tokio::sync::Mutex<Auth>> {
        let g = self.auth.lock().unwrap_or_else(|p| p.into_inner());
        g.clone()
    }

    /// The host has another password: the next connection asks for it.
    pub fn forget(&self) {
        *self.auth.lock().unwrap_or_else(|p| p.into_inner()) = Arc::default();
        let mut t = self.lock_trouble();
        if t.as_ref().is_some_and(|t| t["kind"] == "password") {
            *t = None;
        }
    }

    /// Whether it can be connected to now, without a word about a password.
    pub async fn check(&self, shared: &Shared) -> Result<(), String> {
        match self.connect(shared).await {
            Ok(_) => {
                let mut t = self.lock_trouble();
                // that is not looked at here
                if t.as_ref().is_some_and(|t| t["kind"] != "password") {
                    *t = None;
                }
                Ok(())
            }
            Err(t) => Err(self.failed(t).full),
        }
    }

    async fn connect(&self, shared: &Shared) -> Result<Up, Trouble> {
        let url = &self.url;
        let ips = match &url.host {
            ProxyHost::Address(ip) => vec![*ip],
            ProxyHost::Name(n) => {
                let vpn = "if its name is known only in a VPN, that may not be up";
                match read(&shared.resolver).resolve(n).await {
                    None | Some(Upstream::Failed(_)) => {
                        let why = format!(
                            "the upstream proxy {url}: no DNS server answers for its name; {vpn}"
                        );
                        return Err(("name", why));
                    }
                    Some(Upstream::Addresses(a)) if !a.is_empty() => {
                        a.into_iter().map(|(ip, _)| ip).collect()
                    }
                    Some(_) => {
                        let why =
                            format!("the upstream proxy {url}: no address for its name; {vpn}");
                        return Err(("name", why));
                    }
                }
            }
        };
        let mut last = String::new();
        // an address in the URL was looked at when that was read
        let is_address = matches!(url.host, ProxyHost::Address(_));
        let ok = |ip: &&Ipv4Addr| is_address || cannot_be_proxy(**ip).is_none();
        let good: Vec<Ipv4Addr> = ips.iter().filter(ok).take(TRIES).copied().collect();
        if let (true, Some(ip)) = (good.is_empty(), ips.first()) {
            let why = cannot_be_proxy(*ip).unwrap_or_default();
            return Err((
                "name",
                format!("the upstream proxy {url} is at {ip}: {why}"),
            ));
        }
        let each = CONNECT_TIMEOUT / u32::try_from(good.len()).unwrap_or(1).max(1);
        for ip in good {
            let to = SocketAddrV4::new(ip, url.port);
            match timeout(each, TcpStream::connect(to)).await {
                Ok(Ok(tcp)) => return self.handshake(tcp).await,
                Ok(Err(e)) => last = format!("{to}: {e}"),
                Err(_) => last = format!("{to}: timed out"),
            }
        }
        let why = format!(
            "no connection to the upstream proxy {url} ({last}); if it is behind a VPN, that may not be up"
        );
        Err(("connect", why))
    }

    async fn handshake(&self, tcp: TcpStream) -> Result<Up, Trouble> {
        let Some(tls) = &self.tls else {
            return Ok(By::Tunnel(tcp).into());
        };
        let url = &self.url;
        let bad = |why: String| ("tls", format!("TLS with the upstream proxy {url}: {why}"));
        let server = match &url.host {
            ProxyHost::Address(ip) => ServerName::from(IpAddr::V4(*ip)),
            ProxyHost::Name(n) => {
                ServerName::try_from(n.clone()).map_err(|e| bad(e.to_string()))?
            }
        };
        let done = TlsConnector::from(tls.clone()).connect(server, tcp);
        match timeout(CONNECT_TIMEOUT, done).await {
            Ok(Ok(s)) => Ok(By::Tls(Box::new(s)).into()),
            Ok(Err(e)) => Err(bad(tls_trouble(&e))),
            Err(_) => Err(bad("timed out".into())),
        }
    }

    /// The password, for one connection. Where it was not taken yet, the others wait.
    async fn shown(&self, shared: &Shared) -> Result<Shown, Trouble> {
        let Some(user) = &self.user else {
            return Ok(Shown::Nothing);
        };
        let turn = timeout(TURN_TIME, self.auth().lock_owned()).await;
        let mut g = turn.map_err(|_| {
            let why = "another connection is still trying the password of the upstream proxy";
            ("busy", why.to_string())
        })?;
        if let Some((t, until)) = &g.none {
            if Instant::now() < *until {
                return Err(t.clone());
            }
            g.none = None;
        }
        // nothing is held that could get to a disk
        shared.memory.ready().map_err(|e| {
            let why = format!("this gateway cannot keep the password of the upstream proxy: {e}");
            ("password", why)
        })?;
        let v = match &g.value {
            Some(v) => v.clone(),
            None => match self.password(shared, user).await {
                Ok(p) => {
                    let both = Zeroizing::new([user.as_bytes(), b":", &p].concat());
                    let mut v = Zeroizing::new(String::with_capacity(both.len() * 2 + 16));
                    v.push_str("Basic ");
                    STANDARD.encode_string(&*both, &mut v);
                    let v = Arc::new(v);
                    g.value = Some(v.clone());
                    v
                }
                Err(why) => {
                    let t = (
                        "password",
                        format!("the password of the upstream proxy: {why}"),
                    );
                    g.none = Some((t.clone(), Instant::now() + NONE_PAUSE));
                    return Err(t);
                }
            },
        };
        Ok(match g.proven {
            true => Shown::Proven(v),
            false => Shown::Trial(v, g),
        })
    }

    async fn password(&self, shared: &Shared, user: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let Some(file) = &self.file else {
            let url = self.url.to_string();
            return shared
                .events
                .ask_proxy(&url, user)
                .await
                .map_err(|no| no.why);
        };
        let mut v = match std::fs::read(file) {
            Ok(v) => Zeroizing::new(v),
            Err(e) => {
                return Err(format!(
                    "no credential {CREDENTIAL} of the service: {}",
                    e.kind()
                ));
            }
        };
        while v.last().is_some_and(|b| matches!(b, b'\n' | b'\r')) {
            v.pop();
        }
        check_password(&v)?;
        Ok(v)
    }

    /// What the proxy says to `CONNECT` for port 443 of `name`, on a connection that is for nothing
    /// else. That is its own word; the answer to a plain request can be the server's.
    async fn asked(&self, shared: &Shared, name: &str, auth: Option<&str>) -> Word {
        let Ok(mut up) = self.connect(shared).await else {
            return Word::None;
        };
        let ask = proxy::connect(name, 443, auth);
        let sent = timeout(PROOF_TIME, async {
            up.write_all(&ask).await?;
            up.flush().await
        });
        if !matches!(sent.await, Ok(Ok(()))) {
            return Word::None;
        }
        match timeout(PROOF_TIME, self.head(&mut up)).await {
            Ok(Ok(said)) => Word::Said(said),
            Ok(Err(_)) => Word::None,
            Err(_) => Word::Connecting,
        }
    }

    /// Has a password that was not taken yet judged before it goes with a plain request.
    async fn prove(&self, shared: &Shared, name: &str, shown: Shown) -> Result<Shown, Trouble> {
        let Shown::Trial(v, mut g) = shown else {
            return Ok(shown);
        };
        let said = match self.asked(shared, name, Some(&v)).await {
            Word::Said(s) => s,
            // a zone can name a server that does not answer: that is not to leave it open. If this
            // was wrong, the next 407 to a CONNECT says so
            Word::Connecting => {
                g.proven = true;
                return Ok(Shown::Proven(v));
            }
            Word::None => return Ok(Shown::Trial(v, g)),
        };
        match said.status {
            407 => {
                self.settle(Shown::Trial(v, g), &said).await;
                Err(self.wants(&said))
            }
            // it tried to connect: many a server of plain HTTP has no port 443
            200..=299 | 500.. => {
                g.proven = true;
                Ok(Shown::Proven(v))
            }
            // it may not have looked at the password
            _ => Ok(Shown::Trial(v, g)),
        }
    }

    /// The answer to a plain request with what was `shown`. Every server can say 407 as well: that
    /// alone takes no password away that the proxy took, and is no trouble with the proxy.
    async fn heard(&self, shared: &Shared, name: &str, shown: Shown, said: Said) {
        let own = match (&shown, said.status) {
            (Shown::Trial(..), _) | (_, ..=406 | 408..) => said,
            (_, 407) => match self.asked(shared, name, shown.value()).await {
                Word::Said(s) if s.status == 407 => s,
                _ => return,
            },
        };
        let wants = (own.status == 407).then(|| self.wants(&own));
        if let (true, Some(t)) = (self.settle(shown, &own).await, wants) {
            self.failed(t);
        }
    }

    /// What the proxy said to a password. False if there is another one by now.
    async fn settle(&self, shown: Shown, said: &Said) -> bool {
        let (v, mut g) = match shown {
            Shown::Nothing => return true,
            Shown::Proven(_) if said.status != 407 => return true,
            Shown::Proven(v) => (v, self.auth().lock_owned().await),
            Shown::Trial(v, g) => (v, g),
        };
        // it may have been replaced meanwhile
        if !g.value.as_ref().is_some_and(|now| Arc::ptr_eq(now, &v)) {
            return false;
        }
        if said.status == 407 {
            let (kind, why) = self.wants(said);
            let t = (
                kind,
                format!(
                    "{why}. It is not tried again for 15 minutes, or until the host has another one"
                ),
            );
            *g = Auth {
                none: Some((t, Instant::now() + REFUSED_PAUSE)),
                ..Auth::default()
            };
        } else if said.status < 400 {
            // it can refuse a server before it looks at a password
            g.proven = true;
        }
        true
    }

    /// Of its 407.
    fn wants(&self, said: &Said) -> Trouble {
        let url = &self.url;
        let basic = said.schemes.iter().any(|s| s.eq_ignore_ascii_case("basic"));
        let why = if !said.schemes.is_empty() && !basic {
            format!(
                "the upstream proxy {url} takes only {}, and the gateway can do only Basic",
                said.schemes.join(", ")
            )
        } else if self.user.is_some() {
            format!("the upstream proxy {url} refused the user name or the password")
        } else {
            format!("the upstream proxy {url} wants a user name and a password, and none is set")
        };
        ("password", why)
    }

    /// A connection to `name` through the proxy; for `plain` HTTP one to the proxy, where the
    /// request itself says the name (`Up::head`).
    pub async fn open(
        self: &Arc<Self>,
        shared: &Shared,
        name: &str,
        port: u16,
        plain: bool,
    ) -> Result<Up, NoWay> {
        let url = &self.url;
        let mut up = self.connect(shared).await.map_err(|t| self.failed(t))?;
        let shown = self.shown(shared).await.map_err(|t| self.failed(t))?;
        if plain {
            let shown = self.prove(shared, name, shown).await;
            let shown = shown.map_err(|t| self.failed(t))?;
            return Ok(By::Plain(Box::new(Plain {
                up,
                name: name.into(),
                proxy: self.clone(),
                answer: Answer::new(shown.value()),
                shown: Some(shown),
                tell: None,
                state: Reading::Head,
                out: Vec::new(),
                at: 0,
                why: None,
            }))
            .into());
        }
        let ask = proxy::connect(name, port, shown.value());
        let said = timeout(REPLY_TIME, async {
            let sent = async {
                up.write_all(&ask).await?;
                up.flush().await
            };
            let sent = sent.await;
            sent.map_err(|e| ("answer", format!("the upstream proxy {url}: {e}")))?;
            self.head(&mut up).await
        });
        let mut said = said
            .await
            .unwrap_or_else(|_| {
                let secs = REPLY_TIME.as_secs();
                Err(("answer", format!("the upstream proxy {url} gave no answer for {name}:{port} within {secs} seconds")))
            })
            .map_err(|t| self.failed(t))?;
        self.without_secret(&mut said, shown.value());
        self.settle(shown, &said).await;
        match said.status {
            407 => Err(self.failed(self.wants(&said))),
            200..=299 => {
                *self.lock_trouble() = None;
                Ok(up)
            }
            _ => {
                *self.lock_trouble() = None;
                let hint = match port {
                    443 => "",
                    _ => " (many proxies connect to port 443 only)",
                };
                Err(NoWay {
                    told: format!(
                        "{name} cannot be reached: refused on the way out ({})",
                        said.status
                    ),
                    full: format!(
                        "the upstream proxy {url} did not connect to {name}:{port}: {}{hint}",
                        said.line()
                    ),
                })
            }
        }
    }

    /// Its words get into the records.
    fn without_secret(&self, said: &mut Said, auth: Option<&str>) {
        if auth.is_some_and(|a| proxy::tells(said.text.as_bytes(), a)) {
            said.text.clear();
        }
    }

    /// Up to the blank line and no further: what follows is the server's.
    async fn head(&self, up: &mut Up) -> Result<Said, Trouble> {
        let url = &self.url;
        let mut all = Vec::with_capacity(512);
        let not_http = |first: Option<&u8>| {
            let hint = match first {
                // an alert
                Some(0x15) => ": it speaks TLS, so its URL begins with https://",
                _ => "",
            };
            (
                "not_a_proxy",
                format!("what answers at {url} is no HTTP proxy{hint}"),
            )
        };
        while !all.ends_with(b"\r\n\r\n") && !all.ends_with(b"\n\n") {
            match up.read_u8().await {
                Ok(b) => all.push(b),
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    let why = format!("the upstream proxy {url} hung up without an answer");
                    return Err(("answer", why));
                }
                Err(e) => return Err(("answer", format!("the upstream proxy {url}: {e}"))),
            }
            let begins = b"HTTP/".iter().zip(&all).all(|(a, b)| a == b);
            if !begins || all.len() > MAX_REPLY {
                return Err(not_http(all.first()));
            }
        }
        proxy::said(&all).ok_or_else(|| not_http(all.first()))
    }
}

fn tls_trouble(e: &io::Error) -> String {
    let inner = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
    match inner {
        Some(rustls::Error::InvalidCertificate(c)) => match c {
            CertificateError::UnknownIssuer => {
                "no CA known here signed its certificate: give the one that did (ca)".into()
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                "its certificate is for another name".into()
            }
            c if format!("{c:?}").contains("CaUsedAsEndEntity") => {
                "its certificate is that of a CA itself: it needs one that a CA signed".into()
            }
            c => format!("its certificate: {c:?}"),
        },
        Some(rustls::Error::InvalidMessage(_)) => {
            "it does not speak TLS: its URL may begin with http://".into()
        }
        Some(rustls::Error::AlertReceived(_) | rustls::Error::PeerIncompatible(_)) => {
            format!(
                "{e}; one that can only do the old RSA key exchange or TLS older than 1.2 is not supported"
            )
        }
        _ => e.to_string(),
    }
}

/// A connection outwards. Nothing more is written to it once the way out is another one.
pub struct Up {
    by: By,
    /// None: of the gateway's own, to the proxy
    way: Option<watch::Receiver<Way>>,
}

enum By {
    /// Straight to the server
    Tcp(TcpStream),
    /// Through a proxy
    Tunnel(TcpStream),
    /// TLS with the proxy; what the server gets is inside
    Tls(Box<TlsStream<TcpStream>>),
    Plain(Box<Plain>),
}

impl From<By> for Up {
    fn from(by: By) -> Up {
        Up { by, way: None }
    }
}

impl From<TcpStream> for Up {
    fn from(s: TcpStream) -> Up {
        By::Tcp(s).into()
    }
}

/// The way out as a connection took it, and whether it still is that.
pub struct Taken {
    pub way: Way,
    rx: watch::Receiver<Way>,
}

impl Taken {
    pub fn now(ways: &watch::Sender<Way>) -> Taken {
        let mut rx = ways.subscribe();
        let way = rx.borrow_and_update().clone();
        Taken { way, rx }
    }

    /// Asked again after each wait: what is not sent yet is not to go the old way.
    pub fn still(&self) -> Result<(), NoWay> {
        match self.rx.has_changed() {
            Ok(true) => Err(no_way(CHANGED.into())),
            _ => Ok(()),
        }
    }

    pub fn hold(&self, mut up: Up) -> Up {
        up.way = Some(self.rx.clone());
        up
    }
}

/// A plain HTTP request to a proxy, and its answer without what is the proxy's.
pub struct Plain {
    up: Up,
    name: String,
    proxy: Arc<Proxy>,
    shown: Option<Shown>,
    /// To settle what was shown
    tell: Option<oneshot::Sender<Said>>,
    answer: Answer,
    state: Reading,
    out: Vec<u8>,
    at: usize,
    why: Option<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Reading {
    Head,
    Rest,
    /// After an answer of the gateway's own
    Ended,
}

impl Up {
    /// The head of a plain HTTP request. To be sent as it is.
    pub fn head(
        &mut self,
        r: &host::Request,
        shared: &Arc<Shared>,
    ) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let By::Plain(p) = &mut self.by else {
            return Ok(Zeroizing::new(r.forward.clone()));
        };
        let shown = p.shown.take().unwrap_or(Shown::Nothing);
        let head = proxy::plain(r, &p.name, shown.value())?;
        let (tell, told) = oneshot::channel();
        p.tell = Some(tell);
        let (proxy, shared, name) = (p.proxy.clone(), shared.clone(), p.name.clone());
        // the answer can take long, and other connections may wait for how it ends
        tokio::spawn(async move {
            if let Ok(Ok(said)) = timeout(REPLY_TIME, told).await {
                proxy.heard(&shared, &name, shown, said).await;
            }
        });
        Ok(head)
    }

    /// The socket, where nothing is between it and what is sent.
    pub fn socket(&mut self) -> Option<&mut TcpStream> {
        match &mut self.by {
            By::Tcp(s) | By::Tunnel(s) => Some(s),
            _ => None,
        }
    }

    pub fn is_proxied(&self) -> bool {
        !matches!(self.by, By::Tcp(_))
    }

    /// Why the zone got an answer of the gateway's own, if it did.
    pub fn why(&self) -> Option<&str> {
        match &self.by {
            By::Plain(p) => p.why.as_deref(),
            _ => None,
        }
    }

    /// `f`, unless the way changed. A change waits until `f` is done, so after it nothing is written.
    fn write<R>(&mut self, f: impl FnOnce(&mut By) -> Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        let now = self.way.as_ref().map(|w| w.borrow());
        match now.as_ref().is_some_and(|w| w.has_changed()) {
            true => Poll::Ready(Err(io::Error::other("the way out changed"))),
            false => f(&mut self.by),
        }
    }
}

impl Plain {
    fn take(&mut self, r: Read) {
        match r {
            Read::More => {}
            Read::Pass(b) => {
                let said = proxy::said(&b);
                self.out = b;
                self.state = Reading::Rest;
                *self.proxy.lock_trouble() = None;
                if let (Some(t), Some(said)) = (self.tell.take(), said) {
                    let _ = t.send(said);
                }
            }
            Read::Not(said) => {
                let (url, name) = (&self.proxy.url, &self.name);
                let (why, told) = match said {
                    Some(said) if said.status == 407 => {
                        // whose word it is comes out later (`Proxy::heard`)
                        if let Some(t) = self.tell.take() {
                            let _ = t.send(said);
                        }
                        let why = format!(
                            "407 for {name}: of the upstream proxy {url} (then its status says why) or of the server"
                        );
                        let told =
                            format!("{name} cannot be reached: refused on the way out (407)");
                        (why, told)
                    }
                    Some(said) => {
                        *self.proxy.lock_trouble() = None;
                        // not its text: it can have the credential in it
                        let why = format!(
                            "the upstream proxy {url} answered itself for {name}: {}",
                            said.status
                        );
                        let told = format!(
                            "{name} cannot be reached: refused on the way out ({})",
                            said.status
                        );
                        (why, told)
                    }
                    None => {
                        let why =
                            format!("no HTTP answer for {name} from the upstream proxy {url}");
                        let no = self.proxy.failed(("answer", why));
                        (no.full, no.told)
                    }
                };
                self.why = Some(why);
                self.state = Reading::Ended;
                self.out = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\nsekimore-gw: {told}\n",
                    told.len() + "sekimore-gw: \n".len(),
                )
                .into_bytes();
            }
        }
    }
}

impl AsyncRead for Plain {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        loop {
            let left = me.out.get(me.at..).unwrap_or_default();
            if !left.is_empty() {
                let n = left.len().min(buf.remaining());
                buf.put_slice(left.get(..n).unwrap_or_default());
                me.at += n;
                return Poll::Ready(Ok(()));
            }
            match me.state {
                Reading::Rest => {
                    me.out = Vec::new();
                    return Pin::new(&mut me.up).poll_read(cx, buf);
                }
                Reading::Ended => return Poll::Ready(Ok(())),
                Reading::Head => {
                    let mut piece = [0u8; 8 * 1024];
                    let mut b = ReadBuf::new(&mut piece);
                    let end = ready!(Pin::new(&mut me.up).poll_read(cx, &mut b)).is_err();
                    let r = match end || b.filled().is_empty() {
                        true => me.answer.end(),
                        false => me.answer.read(b.filled()),
                    };
                    me.take(r);
                }
            }
        }
    }
}

impl AsyncRead for Up {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().by {
            By::Tcp(s) | By::Tunnel(s) => Pin::new(s).poll_read(cx, buf),
            By::Tls(s) => Pin::new(s).poll_read(cx, buf),
            By::Plain(p) => Pin::new(&mut **p).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Up {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        self.get_mut().write(|by| match by {
            By::Tcp(s) | By::Tunnel(s) => Pin::new(s).poll_write(cx, b),
            By::Tls(s) => Pin::new(s).poll_write(cx, b),
            By::Plain(p) => Pin::new(&mut p.up).poll_write(cx, b),
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().write(|by| match by {
            By::Tcp(s) | By::Tunnel(s) => Pin::new(s).poll_flush(cx),
            By::Tls(s) => Pin::new(s).poll_flush(cx),
            By::Plain(p) => Pin::new(&mut p.up).poll_flush(cx),
        })
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().by {
            By::Tcp(s) | By::Tunnel(s) => Pin::new(s).poll_shutdown(cx),
            By::Tls(s) => Pin::new(s).poll_shutdown(cx),
            By::Plain(p) => Pin::new(&mut p.up).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::events::Events;
    use crate::secrets::Memory;
    use sekimore_gw_core::{AllowList, Layer, PrivateHost, RuleSet};
    use sekimore_gw_egress::tls::Ca;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpListener;

    const RIGHT: &str = "Basic Z3c6cmlnaHQgb25l";
    const WANTS: &str = "HTTP/1.1 407 no\r\nProxy-Authenticate: Basic realm=\"x\"\r\n\r\n";

    struct Stage {
        shared: Arc<Shared>,
        port: u16,
        /// The heads of the requests to the proxy
        saw: Arc<Mutex<Vec<String>>>,
        asked: Arc<AtomicUsize>,
    }

    type Says = fn(&str) -> String;

    /// A proxy written from RFC 9110, not from a real one (`test/netns/proxy.py` has squid), and a
    /// host with `password`.
    async fn stage(says: Says, password: Option<&'static str>, ca: Option<Ca>) -> Stage {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let saw: Arc<Mutex<Vec<String>>> = Arc::default();
        let (seen, ca) = (saw.clone(), Arc::new(ca));
        tokio::spawn(async move {
            loop {
                let (tcp, _) = l.accept().await.unwrap();
                let (seen, ca) = (seen.clone(), ca.clone());
                tokio::spawn(async move {
                    match &*ca {
                        None => serve(tcp, says, &seen).await,
                        Some(ca) => {
                            let name = "proxy.example";
                            let a = tokio_rustls::TlsAcceptor::from(ca.server(name).unwrap());
                            if let Ok(s) = a.accept(tcp).await {
                                serve(s, says, &seen).await;
                            }
                        }
                    }
                });
            }
        });
        let (events, asked) = (Arc::new(Events::default()), Arc::<AtomicUsize>::default());
        let (host, gw) = tokio::io::duplex(1 << 16);
        let (ev, n) = (events.clone(), asked.clone());
        tokio::spawn(async move { ev.stream(gw).await });
        let mut lines = BufReader::new(host).lines();
        lines.next_line().await.unwrap();
        let ev = events.clone();
        tokio::spawn(async move {
            while let Ok(Some(l)) = lines.next_line().await {
                let Ok(v) = serde_json::from_str::<Value>(&l) else {
                    continue;
                };
                if v["event"] == "proxy_password" {
                    n.fetch_add(1, Ordering::Relaxed);
                    let mut a = json!({"proxy": v["proxy"]});
                    match password {
                        Some(p) => a["value_base64"] = STANDARD.encode(p).into(),
                        None => a["missing"] = true.into(),
                    }
                    ev.answer(v["id"].as_str().unwrap(), a.to_string().as_bytes())
                        .unwrap();
                }
            }
        });
        let shared = Arc::into_inner(Shared::for_tests()).unwrap();
        let shared = Arc::new(Shared {
            events,
            memory: Memory::for_test(),
            ..shared
        });
        Stage {
            shared,
            port,
            saw,
            asked,
        }
    }

    async fn serve(
        mut s: impl AsyncRead + AsyncWrite + Unpin,
        says: Says,
        saw: &Mutex<Vec<String>>,
    ) {
        let mut head = String::new();
        // or TLS where none was expected
        while !head.ends_with("\r\n\r\n") && !head.starts_with('\u{16}') {
            match s.read_u8().await {
                Ok(b) => head.push(char::from(b)),
                Err(_) => return,
            }
        }
        // so that connections at one time are
        tokio::time::sleep(Duration::from_millis(20)).await;
        let answer = says(&head);
        saw.lock().unwrap().push(head);
        if answer == "never" {
            return std::future::pending().await;
        }
        let _ = s.write_all(answer.as_bytes()).await;
        let _ = s.flush().await;
        if answer.starts_with("HTTP/1.1 200") && answer.ends_with("tunnel") {
            let (mut r, mut w) = tokio::io::split(s);
            let _ = tokio::io::copy(&mut r, &mut w).await;
        } else {
            let _ = s.shutdown().await;
        }
    }

    fn basic(head: &str) -> String {
        match head.contains(&format!("Proxy-Authorization: {RIGHT}\r\n")) {
            true => "HTTP/1.1 200 yes\r\n\r\ntunnel".into(),
            false => WANTS.into(),
        }
    }

    impl Stage {
        fn proxy(&self, tls: bool, user: Option<&str>, ca: Option<String>) -> Arc<Proxy> {
            let url = ProxyUrl {
                tls,
                host: ProxyHost::Address(Ipv4Addr::LOCALHOST),
                port: self.port,
            };
            match Proxy::way(url, user.map(Into::into), ca, None).unwrap() {
                Way::Proxy(p) => p,
                w => panic!("{w:?}"),
            }
        }

        fn shown(&self) -> usize {
            let saw = self.saw.lock().unwrap();
            saw.iter().filter(|h| h.contains("Proxy-Auth")).count()
        }
    }

    /// The error, which no zone is told a word of.
    async fn no(st: &Stage, p: &Arc<Proxy>) -> String {
        let r = p.open(&st.shared, "a.example", 443, false).await;
        let no = r.err().unwrap();
        assert_eq!(no.told, NO_WAY_OUT);
        assert_eq!(p.lock_trouble().as_ref().unwrap()["why"], no.full);
        no.full
    }

    #[tokio::test]
    async fn a_tunnel_begins_where_the_answer_ends() {
        let st = stage(basic, Some("right one"), None).await;
        let p = st.proxy(false, Some("gw"), None);
        *p.lock_trouble() = Some(json!({}));
        let mut up = p
            .open(&st.shared, "a.example", 443, false)
            .await
            .ok()
            .unwrap();
        up.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 10];
        up.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"tunnelping");
        assert!(up.is_proxied() && p.lock_trouble().is_none());
        let head = st.saw.lock().unwrap()[0].clone();
        assert!(
            head.starts_with("CONNECT a.example:443 HTTP/1.1\r\n"),
            "{head}"
        );
        // it was taken: it is not asked for again, and nobody waits
        let more = (0..8).map(|_| {
            let (p, sh) = (p.clone(), st.shared.clone());
            tokio::spawn(async move { p.open(&sh, "b.example", 443, false).await.is_ok() })
        });
        for m in more.collect::<Vec<_>>() {
            assert!(m.await.unwrap());
        }
        assert_eq!(st.asked.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_password_that_is_refused_is_shown_once() {
        let st = stage(basic, Some("wrong one"), None).await;
        let p = st.proxy(false, Some("gw"), None);
        let all = (0..20).map(|i| {
            let (p, sh) = (p.clone(), st.shared.clone());
            // plain HTTP as well
            tokio::spawn(async move {
                match p.open(&sh, "a.example", 443, i % 2 == 0).await {
                    Err(no) => no.full,
                    Ok(mut up) => {
                        let r = host::request(b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n");
                        let head = up.head(&r.unwrap(), &sh).unwrap();
                        up.write_all(&head).await.unwrap();
                        let mut s = String::new();
                        up.read_to_string(&mut s).await.unwrap();
                        assert!(s.contains(NO_WAY_OUT) && !s.contains("127.0.0.1"), "{s}");
                        up.why().unwrap().into()
                    }
                }
            })
        });
        for a in all.collect::<Vec<_>>() {
            let why = a.await.unwrap();
            assert!(
                why.contains("refused the user name or the password"),
                "{why}"
            );
        }
        assert_eq!((st.shown(), st.asked.load(Ordering::Relaxed)), (1, 1));
        // the host has another one
        p.forget();
        assert!(p.lock_trouble().is_none());
        assert!(no(&st, &p).await.contains("refused"));
        assert_eq!((st.shown(), st.asked.load(Ordering::Relaxed)), (2, 2));
    }

    /// What a plain request gets, and why the gateway answered itself if it did.
    async fn plain(st: &Stage, p: &Arc<Proxy>) -> (String, Option<String>) {
        let r = host::request(b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n").unwrap();
        let mut up = match p.open(&st.shared, "a.example", 80, true).await {
            Ok(up) => up,
            Err(no) => return (no.told, Some(no.full)),
        };
        let head = up.head(&r, &st.shared).unwrap();
        up.write_all(&head).await.unwrap();
        let mut s = String::new();
        up.read_to_string(&mut s).await.unwrap();
        (s, up.why().map(Into::into))
    }

    async fn until(what: impl Fn() -> bool) {
        for _ in 0..500 {
            if what() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("it did not come to that");
    }

    #[tokio::test]
    async fn a_servers_407_takes_no_password_away() {
        // the CONNECT that asks for the proxy's own word is refused only for its server
        let says: [(Says, Option<&str>); 4] = [
            (
                |h| {
                    if h.starts_with("CONNECT") {
                        basic(h)
                    } else {
                        WANTS.into()
                    }
                },
                Some("gw"),
            ),
            (
                |h| match (h.starts_with("CONNECT"), basic(h) == WANTS) {
                    (true, false) => "HTTP/1.1 503 no\r\n\r\n".into(),
                    _ => WANTS.into(),
                },
                Some("gw"),
            ),
            (
                |h| {
                    if h.starts_with("CONNECT") {
                        "HTTP/1.1 200 yes\r\n\r\n".into()
                    } else {
                        WANTS.into()
                    }
                },
                None,
            ),
            (
                |h| {
                    if h.starts_with("CONNECT") {
                        "HTTP/1.1 403 no\r\n\r\n".into()
                    } else {
                        WANTS.into()
                    }
                },
                None,
            ),
        ];
        for (f, user) in says {
            let st = stage(f, Some("right one"), None).await;
            let p = st.proxy(false, user, None);
            for n in 1..4 {
                let (s, why) = plain(&st, &p).await;
                assert!(s.contains("refused on the way out (407)"), "{s}");
                assert!(why.unwrap().contains("or of the server"));
                // one asks for the first, and one after each
                let asked = n + usize::from(user.is_some());
                let connects = || {
                    let saw = st.saw.lock().unwrap();
                    saw.iter().filter(|h| h.starts_with("CONNECT")).count()
                };
                until(|| connects() == asked).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(p.lock_trouble().is_none(), "{:?}", p.lock_trouble());
            if user.is_some() {
                assert!(p.auth().lock().await.proven);
                assert_eq!(st.asked.load(Ordering::Relaxed), 1);
            }
        }
    }

    #[tokio::test]
    async fn a_server_that_does_not_answer_and_says_407_takes_no_password_away() {
        let says: Says = |h| match h.starts_with("CONNECT") {
            // it connects to the server
            true if basic(h) != WANTS => "never".into(),
            _ => WANTS.into(),
        };
        let st = stage(says, Some("right one"), None).await;
        let p = st.proxy(false, Some("gw"), None);
        let (s, _) = plain(&st, &p).await;
        assert!(s.contains("(407)"), "{s}");
        // the one before the request, that, and the question that follows; none has an answer
        until(|| st.saw.lock().unwrap().len() == 3).await;
        tokio::time::sleep(PROOF_TIME + Duration::from_millis(300)).await;
        assert!(p.lock_trouble().is_none(), "{:?}", p.lock_trouble());
        assert!(p.auth().lock().await.proven);
        let saw = st.saw.lock().unwrap().clone();
        let asked = |h: &&String| h.starts_with("CONNECT a.example:443 ");
        assert_eq!((saw.len(), saw.iter().filter(asked).count()), (3, 2));
    }

    #[tokio::test]
    async fn the_proxys_407_to_a_plain_request_counts() {
        // no user: the proxy wants one
        let st = stage(basic, None, None).await;
        let p = st.proxy(false, None, None);
        assert!(plain(&st, &p).await.0.contains("(407)"));
        until(|| p.lock_trouble().is_some()).await;
        let why = p.lock_trouble().clone().unwrap()["why"].to_string();
        assert!(why.contains("and none is set"), "{why}");
        // a password that was taken before and is not any more
        let st = stage(basic, Some("wrong one"), None).await;
        let p = st.proxy(false, Some("gw"), None);
        let auth = p.auth();
        *auth.lock().await = Auth {
            value: Some(Arc::new(Zeroizing::new("Basic b2xk".into()))),
            proven: true,
            none: None,
        };
        assert!(plain(&st, &p).await.0.contains("(407)"));
        until(|| p.lock_trouble().is_some()).await;
        assert_eq!(st.shown(), 2);
        assert!(plain(&st, &p).await.1.unwrap().contains("not tried again"));
        assert_eq!((st.shown(), st.asked.load(Ordering::Relaxed)), (2, 0));
        // it does not look at the password for a CONNECT, so its 407 to the request is all there is
        let st = stage(
            |h| match h.starts_with("CONNECT") {
                true => "HTTP/1.1 403 no\r\n\r\n".into(),
                false => WANTS.into(),
            },
            Some("wrong one"),
            None,
        )
        .await;
        let p = st.proxy(false, Some("gw"), None);
        plain(&st, &p).await;
        until(|| p.lock_trouble().is_some()).await;
        let n = st.shown();
        assert!(plain(&st, &p).await.1.unwrap().contains("not tried again"));
        assert_eq!((n, st.shown()), (2, 2));
    }

    #[tokio::test]
    async fn nothing_is_written_the_old_way() {
        let st = stage(basic, None, None).await;
        let p = st.proxy(false, None, None);
        let to = Dest {
            name: "a.example".into(),
            port: 443,
            ip: Some(Ipv4Addr::LOCALHOST),
            private: false,
            proxied: false,
        };
        let sh = &st.shared;
        // while its address was looked up
        let taken = Taken::now(&sh.way);
        assert!(sh.set_way(Way::Proxy(p.clone())));
        let no = sh.connect(&taken, &to).await.err().unwrap();
        assert_eq!((no.told.as_str(), no.full.as_str()), (NO_WAY_OUT, CHANGED));
        // after it was connected, straight or through a proxy
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        for next in [Way::Direct, Way::NotSaid] {
            let taken = Taken::now(&sh.way);
            let tcp = TcpStream::connect(at).await.unwrap();
            let mut up = taken.hold(tcp.into());
            let (mut got, _) = l.accept().await.unwrap();
            up.write_all(b"a").await.unwrap();
            assert!(sh.set_way(next));
            assert!(up.write_all(b"b").await.is_err() && up.flush().await.is_err());
            drop(up);
            let mut all = String::new();
            got.read_to_string(&mut all).await.unwrap();
            assert_eq!(all, "a");
        }
    }

    #[tokio::test]
    async fn what_is_wrong_is_said() {
        let says: [(Says, bool, Option<&str>, &str); 7] = [
            (
                basic,
                false,
                None,
                "wants a user name and a password, and none is set",
            ),
            (
                |_| {
                    "HTTP/1.1 407 no\r\nProxy-Authenticate: Negotiate\r\nProxy-Authenticate: NTLM\r\n\r\n".into()
                },
                false,
                Some("gw"),
                "takes only Negotiate, NTLM",
            ),
            (|_| "SSH-2.0-x\r\n".into(), false, None, "is no HTTP proxy"),
            (
                |_| "\u{15}\u{3}\u{1}".into(),
                false,
                None,
                "begins with https://",
            ),
            (|_| String::new(), false, None, "hung up without an answer"),
            (basic, true, None, "begin with http://"),
            (basic, false, Some("gw"), "not set on the host"),
        ];
        for (f, tls, user, want) in says {
            let password = (want != "not set on the host").then_some("right one");
            let st = stage(f, password, None).await;
            let ca = tls.then(|| Ca::new("x").unwrap().pem());
            let why = no(&st, &st.proxy(tls, user, ca)).await;
            assert!(why.contains(want), "{why}");
        }
        let st = stage(basic, None, None).await;
        let mut p = st.proxy(false, None, None);
        Arc::get_mut(&mut p).unwrap().url.port = 1;
        let why = no(&st, &p).await;
        assert!(why.contains("behind a VPN"), "{why}");
        // a server it does not connect to is no trouble with the proxy
        let st = stage(|_| "HTTP/1.1 503 x\r\n\r\n".into(), None, None).await;
        let p = st.proxy(false, None, None);
        let e = p
            .open(&st.shared, "a.example", 22, false)
            .await
            .err()
            .unwrap();
        assert_eq!(
            e.told,
            "a.example cannot be reached: refused on the way out (503)"
        );
        assert!(e.full.contains("a.example:22: 503 x (many"), "{}", e.full);
        assert!(p.lock_trouble().is_none());
        // nor is the credential in what it says
        let st = stage(
            |_| format!("HTTP/1.1 403 {RIGHT}\r\n\r\n"),
            Some("right one"),
            None,
        )
        .await;
        let p = st.proxy(false, Some("gw"), None);
        let e = p
            .open(&st.shared, "a.example", 443, false)
            .await
            .err()
            .unwrap();
        assert!(!e.full.contains("Z3c6"), "{}", e.full);
    }

    /// The whole of it is in `test/netns/proxy.py`.
    #[tokio::test]
    async fn a_proxy_at_https() {
        let (ca, other) = (Ca::new("proxy").unwrap(), Ca::new("other").unwrap());
        let pem = ca.pem();
        let st = stage(basic, None, Some(ca)).await;
        let p = st.proxy(true, None, Some(pem.clone()));
        let e = p.check(&st.shared).await.unwrap_err();
        assert!(e.contains("for another name"), "{e}");
        let named = async |pem: String| {
            let mut p = st.proxy(true, None, Some(pem));
            Arc::get_mut(&mut p).unwrap().url.host = ProxyHost::Name("proxy.example".into());
            let tcp = TcpStream::connect(("127.0.0.1", st.port)).await.unwrap();
            let mut up = p.handshake(tcp).await?;
            up.write_all(&proxy::connect("a.example", 443, Some(RIGHT)))
                .await
                .unwrap();
            up.flush().await.unwrap();
            p.head(&mut up).await
        };
        assert_eq!(named(pem).await.unwrap().status, 200);
        let e = named(other.pem()).await.unwrap_err().1;
        assert!(e.contains("no CA known here"), "{e}");
    }

    #[test]
    fn where_a_name_is() {
        let sh = Shared::for_tests();
        let st = Told {
            proxy: Some(ToldProxy {
                url: "http://proxy.example:80".into(),
                user: None,
                ca_pem: None,
            }),
        };
        let proxy = st.way().unwrap();
        let at = |ip: &str| Some(Upstream::Addresses(vec![(ip.parse().unwrap(), 9)]));
        let rules = RuleSet::new(
            vec![Layer {
                add: AllowList::parse(&["both.example"]).unwrap(),
                add_private: ["corp.example", "both.example", "db.internal"]
                    .map(|h| PrivateHost::new(h, "10.20.0.0/16", None).unwrap())
                    .into(),
                ..Layer::default()
            }],
            AllowList::default(),
        );
        let dest = |w: &Way, n: &str, u: &Option<Upstream>| {
            let filter = sh.filter.borrow().clone();
            let may = |ip| rules.may_reach(&filter, n, Some(443), ip);
            sh.dest(w, n, 443, None, u, may, rules.names_private(n))
                .map(|d| (d.to_string(), d.ip.is_some()))
                .map_err(|e| e.full)
        };
        let public = at("198.51.100.1");
        assert_eq!(
            dest(&Way::Direct, "a.example", &public),
            Ok(("198.51.100.1:443".into(), true))
        );
        assert_eq!(
            dest(&proxy, "a.example", &public),
            Ok(("a.example:443".into(), true))
        );
        for u in [
            None,
            Some(Upstream::NxDomain),
            Some(Upstream::Failed(2)),
            Some(Upstream::Addresses(vec![])),
        ] {
            assert!(dest(&Way::Direct, "a.example", &u).is_err());
            assert_eq!(
                dest(&proxy, "a.example", &u),
                Ok(("a.example:443".into(), false))
            );
            for n in ["db", "x.internal", "nas.local"] {
                assert!(
                    dest(&proxy, n, &u)
                        .unwrap_err()
                        .contains("inside of a network")
                );
            }
        }
        // known, and refused: the proxy is not asked
        for ip in ["10.0.0.1", "127.0.0.1", "169.254.169.254"] {
            assert!(dest(&proxy, "a.example", &at(ip)).is_err(), "{ip}");
        }
        // opened by a private range: straight there, and looked up by the gateway alone
        for n in ["corp.example", "both.example", "db.internal"] {
            assert_eq!(
                dest(&proxy, n, &at("10.20.0.9")),
                Ok(("10.20.0.9:443".into(), true))
            );
            assert!(dest(&proxy, n, &at("10.21.0.9")).is_err());
            assert!(dest(&proxy, n, &None).is_err());
        }
        assert!(dest(&proxy, "corp.example", &public).is_err());
        assert_eq!(
            dest(&proxy, "both.example", &public),
            Ok(("both.example:443".into(), true))
        );
    }

    #[test]
    fn what_the_host_says() {
        let told = |s: &str| serde_json::from_str::<Told>(s).map_err(|e| e.to_string());
        let way = |s: &str| told(s).and_then(Told::way);
        assert!(matches!(way(r#"{"proxy": null}"#), Ok(Way::Direct)));
        let a = way(r#"{"proxy": {"url": "http://p.example:80", "user": "gw"}}"#).unwrap();
        let b = way(r#"{"proxy": {"url": "http://P.example:80/", "user": "gw"}}"#).unwrap();
        assert!(a.is(&b) && !a.is(&Way::Direct) && !Way::NotSaid.is(&Way::Direct));
        assert_eq!(a.status()["url"], "http://p.example:80");
        for (s, why) in [
            (r#"{"proxy": {"url": "http://127.0.0.1:80"}}"#, "loopback"),
            (
                r#"{"proxy": {"url": "http://p.example:80", "user": "a:b"}}"#,
                "user",
            ),
            (
                r#"{"proxy": {"url": "http://p.example:80", "ca_pem": "x"}}"#,
                "https",
            ),
            (
                r#"{"proxy": {"url": "https://p.example:80", "ca_pem": "x"}}"#,
                "no certificate",
            ),
            (
                r#"{"proxy": {"url": "http://p.example:80", "password": "x"}}"#,
                "password",
            ),
            ("{}", "proxy"),
        ] {
            let e = way(s).unwrap_err();
            assert!(e.contains(why), "{s}: {e}");
        }
        assert!(check_password("p\u{e4}ss %\\\"&".as_bytes()).is_ok());
        for bad in ["", "a\n", "a\0"] {
            assert!(check_password(bad.as_bytes()).is_err());
        }
    }
}
