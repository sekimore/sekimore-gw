//! The strict reader of `/etc/sekimore-gw/gateway.yml`.
//!
//! There is one reader and it refuses rather than guesses: an unknown key, a wrong type, a
//! duplicate key or a value that does not check out fails the whole file. At start the service
//! then does not start; on reload it keeps the configuration it has.
//!
//! ```yaml
//! mode: standalone                 # or managed: no tenants here, they come through the API
//! dns:
//!   upstream: [192.0.2.53]        # optional; default: the IPv4 nameservers of /etc/resolv.conf
//! api:
//!   socket: /run/sekimore-gw/api.sock   # optional
//! records:                         # optional: what each tenant did, on disk
//!   dir: /var/lib/sekimore-gw/records
//!   stream_mib: 64                 # at most, for each stream of a tenant
//!   total_mib: 512                 # at most, for all
//! approval:                        # mode managed only: who signs the rules
//!   keys: ["ed25519:<base64>"]     # public keys; without one no rules are applied
//! deny: [203.0.113.7]             # optional; added to the built-in refused ranges
//! tenants:
//!   - name: sandbox
//!     mac: "02:00:5e:10:01:01"     # the wire interface, found by its MAC
//!     address: 10.100.1.1/24       # the gateway's address on the wire
//!     peer:
//!       mac: "02:00:5e:10:01:02"   # the one host on the other end
//!       address: 10.100.1.2
//!     allow_domains: [pypi.org, .pythonhosted.org]
//!     allow_tcp: ["git.example:22"]  # TCP to these names at the addresses this tenant's DNS
//!                                  # gave for them; only port 22 in this version
//!     allow_private:               # optional: hosts at a private address, as in config.yml
//!       - { host: git.corp.example, range: 10.20.0.0/16 }
//!     domain_handlers:             # optional: TLS to these is terminated, each request judged
//!       api.example: { handler: read-only }   # or forward; also has to be in allow_domains
//!     git_signing: "SHA256:..."    # optional: git there can sign with this key of a person's agent
//! ```

pub mod forges;
pub mod models;
pub mod request;
pub mod rules;
pub mod secrets;
pub mod yaml;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sekimore_gw_approval::Key;
use sekimore_gw_core::{
    AllowList, HandlerKind, Layer, PrivateHost, ProxyUrl, RuleSet, normalize_host, parse_cidr,
};
use sekimore_gw_forge::relay::{Relay, RelayDoc};
use sekimore_gw_signing::Fingerprint;
use serde::Deserialize;

pub const DEFAULT_PATH: &str = "/etc/sekimore-gw/gateway.yml";
pub const DEFAULT_API_SOCKET: &str = "/run/sekimore-gw/api.sock";
pub const DEFAULT_RECORDS_DIR: &str = "/var/lib/sekimore-gw/records";
/// Room for every tenant there can be.
const RECORDS_TOTAL_MIB: std::ops::RangeInclusive<u64> = 64..=1 << 20;
/// Larger than any sensible file; a bigger one is refused before it is parsed.
pub const MAX_BYTES: usize = 1 << 20;
/// `[` and `{` in it (see `yaml`): room for every tenant written with a few of them.
const MAX_BRACKETS: usize = 1000;
/// With the `gwt-` prefix, a namespace name still fits the 15 bytes of an interface name, which
/// tools that name things after the namespace rely on.
pub const MAX_TENANT_NAME: usize = 11;
pub const MAX_TENANTS: usize = 64;
pub const MAX_LABEL: usize = 64;
/// One in use, one it is being changed to, and room.
const MAX_APPROVAL_KEYS: usize = 4;

/// Where tenants and their rules come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// From this file. The API only reads.
    Standalone,
    /// From the API, held in memory only. The file has none.
    Managed,
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Mode::Standalone => "standalone",
            Mode::Managed => "managed",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub mode: Mode,
    pub dns_upstream: Vec<Ipv4Addr>,
    pub api_socket: PathBuf,
    pub records: Records,
    /// Rules that come through the API need a signature of one of these
    pub approval_keys: Vec<Key>,
    /// Ranges no name may resolve to or be connected to, on top of the built-in ones
    pub deny: Vec<(Ipv4Addr, u8)>,
    /// The most memory that what the forges' handlers hold and work on may take, in MiB; by the
    /// machine's when it is left out
    pub forge_memory_mib: Option<u64>,
    pub upstream_proxy: UpstreamProxy,
    pub tenants: Vec<Tenant>,
}

/// Whether what goes out goes through a proxy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UpstreamProxy {
    #[default]
    None,
    /// The host says it through the API (`mode: managed`). Until it has, nothing goes out.
    FromApi,
    Is(Proxy),
}

/// An upstream proxy as the file has it. Its password is no setting: see `packaging/gateway.yml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    pub url: ProxyUrl,
    pub user: Option<String>,
    /// Certificates its own is checked with, besides those of the system
    pub ca: Option<PathBuf>,
}

/// The name before the `:` of Basic.
pub fn is_proxy_user(u: &str) -> bool {
    (1..=256).contains(&u.len()) && !u.contains(|c: char| c == ':' || c.is_control())
}

/// Where what the tenants did is recorded, and how much of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Records {
    pub dir: PathBuf,
    pub stream_mib: u64,
    pub total_mib: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl Mac {
    pub fn parse(s: &str) -> Option<Mac> {
        let mut out = [0u8; 6];
        let mut parts = s.split(':');
        for o in &mut out {
            let p = parts.next()?;
            if p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            *o = u8::from_str_radix(p, 16).ok()?;
        }
        if parts.next().is_some() {
            return None;
        }
        Some(Mac(out))
    }

    fn is_unicast(&self) -> bool {
        self.0[0] & 1 == 0 && self.0 != [0; 6]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tenant {
    pub name: String,
    pub mac: Mac,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub peer_mac: Mac,
    pub peer_address: Ipv4Addr,
    pub allow_domains: Vec<String>,
    /// `(name, port)`: TCP to `name` on `port`, judged by "this tenant's DNS answered that
    /// address for that name". Separate from `allow_domains`: the name is answered, but TLS and
    /// HTTP to it are not allowed unless it is in `allow_domains` as well.
    pub allow_tcp: Vec<(String, u16)>,
    /// Hosts at a private address, each with the range it is in
    pub allow_private: Vec<PrivateHost>,
    /// Names whose requests are judged. Each is in `allow_domains` too.
    pub domain_handlers: BTreeMap<String, HandlerKind>,
    /// The key git in the zone can sign with, through the agent of the person
    pub git_signing: Option<Fingerprint>,
    /// The forges it reaches through the gateway's judgement. Their hosts are in `allow_domains`.
    pub forges: Vec<Arc<Relay>>,
    /// What people call it. For display only: nothing is decided by it.
    pub label: Option<String>,
}

impl Tenant {
    /// The namespace the tenant's interface lives in.
    pub fn netns(&self) -> String {
        netns_name(&self.name)
    }

    /// Whether `other` differs only in its rules (what reloads in place, keeping connections).
    pub fn same_wire(&self, other: &Tenant) -> bool {
        self.name == other.name
            && self.mac == other.mac
            && self.address == other.address
            && self.prefix == other.prefix
            && self.peer_mac == other.peer_mac
            && self.peer_address == other.peer_address
    }

    /// The rules the file gives it.
    pub fn rule_set(&self) -> RuleSet {
        // checked when the file was read
        let allow = AllowList::parse(&self.allow_domains).unwrap_or_default();
        let base = Layer {
            add: allow,
            add_tcp: self.allow_tcp.clone(),
            add_private: self.allow_private.clone(),
            ..Layer::default()
        };
        RuleSet::new(vec![base], AllowList::default())
    }
}

/// A tenant as the API is given it: the wire, and no rules.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewTenant {
    mac: String,
    address: String,
    peer: RawPeer,
    #[serde(default)]
    label: Option<String>,
}

impl NewTenant {
    /// The same checks as for a tenant in the file.
    pub fn check(self, name: &str) -> Result<Tenant, ConfigError> {
        if let Some(l) = &self.label {
            let ok = !l.is_empty()
                && l.len() <= MAX_LABEL
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
            if !ok {
                return Err(ConfigError(format!(
                    "label: 1 to {MAX_LABEL} of A-Z a-z 0-9 - _ ."
                )));
            }
        }
        let mut t = tenant(RawTenant {
            name: name.to_string(),
            mac: self.mac,
            address: self.address,
            peer: self.peer,
            allow_domains: Vec::new(),
            allow_tcp: Vec::new(),
            allow_private: Vec::new(),
            domain_handlers: RawHandlers::default(),
            git_signing: None,
            forges: Vec::new(),
        })?;
        t.label = self.label;
        Ok(t)
    }
}

pub fn netns_name(tenant: &str) -> String {
    format!("gwt-{tenant}")
}

/// The name also names a namespace, so this is checked before it is used for anything.
pub fn is_tenant_name(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= MAX_TENANT_NAME
        && t.starts_with(|c: char| c.is_ascii_lowercase())
        && t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

// --- the file as written: every struct refuses keys it does not know

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    mode: String,
    #[serde(default)]
    dns: Option<RawDns>,
    #[serde(default)]
    api: Option<RawApi>,
    #[serde(default)]
    records: Option<RawRecords>,
    #[serde(default)]
    approval: Option<RawApproval>,
    #[serde(default)]
    deny: Vec<String>,
    #[serde(default)]
    forge_memory_mib: Option<u64>,
    #[serde(default)]
    upstream_proxy: Option<RawProxy>,
    #[serde(default)]
    tenants: Vec<RawTenant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProxy {
    #[serde(default)]
    from_api: bool,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    ca: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDns {
    upstream: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApproval {
    keys: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawRecords {
    #[serde(default)]
    dir: Option<String>,
    #[serde(default)]
    stream_mib: Option<u64>,
    #[serde(default)]
    total_mib: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApi {
    socket: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTenant {
    name: String,
    mac: String,
    address: String,
    peer: RawPeer,
    #[serde(default)]
    allow_domains: Vec<String>,
    #[serde(default)]
    allow_tcp: Vec<String>,
    #[serde(default)]
    allow_private: Vec<rules::PrivateDoc>,
    #[serde(default)]
    domain_handlers: RawHandlers,
    #[serde(default)]
    git_signing: Option<String>,
    #[serde(default)]
    forges: Vec<RelayDoc>,
}

/// All of them as written: in a map the last of two with one name would win.
#[derive(Debug, Default)]
struct RawHandlers(Vec<(String, RawHandler)>);

impl<'de> Deserialize<'de> for RawHandlers {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<RawHandlers, D::Error> {
        struct Pairs;
        impl<'de> serde::de::Visitor<'de> for Pairs {
            type Value = RawHandlers;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a mapping of names to handlers")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut m: A,
            ) -> Result<RawHandlers, A::Error> {
                let mut all = Vec::new();
                while let Some(e) = m.next_entry()? {
                    all.push(e);
                }
                Ok(RawHandlers(all))
            }
        }
        d.deserialize_map(Pairs)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHandler {
    handler: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPeer {
    mac: String,
    address: String,
}

pub fn load(path: &Path) -> Result<Config, ConfigError> {
    let bytes = std::fs::read(path).map_err(|e| ConfigError(format!("{}: {e}", path.display())))?;
    let at = |e: ConfigError| ConfigError(format!("{}: {e}", path.display()));
    parse_bytes(&bytes).map_err(at)
}

pub fn parse_bytes(bytes: &[u8]) -> Result<Config, ConfigError> {
    if bytes.len() > MAX_BYTES {
        return Err(ConfigError(format!("larger than {MAX_BYTES} bytes")));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ConfigError("not UTF-8".into()))?;
    parse(text)
}

pub fn parse(text: &str) -> Result<Config, ConfigError> {
    let raw: RawConfig = yaml::read(text, MAX_BRACKETS)?;
    let mode = match raw.mode.as_str() {
        "standalone" => Mode::Standalone,
        "managed" => Mode::Managed,
        other => {
            return Err(ConfigError(format!(
                "mode: {other:?} is neither \"standalone\" nor \"managed\""
            )));
        }
    };
    if mode == Mode::Managed && !raw.tenants.is_empty() {
        return Err(ConfigError(
            "tenants: not in mode managed, where they come through the API".into(),
        ));
    }
    let approval_keys = match raw.approval {
        None => Vec::new(),
        Some(_) if mode == Mode::Standalone => {
            return Err(ConfigError(
                "approval: only in mode managed; here the rules come from this file".into(),
            ));
        }
        Some(a) => approval_keys(&a.keys)?,
    };
    let dns_upstream = match raw.dns {
        None => Vec::new(),
        Some(d) => {
            if d.upstream.is_empty() {
                return Err(ConfigError("dns.upstream: empty".into()));
            }
            d.upstream
                .iter()
                .map(|s| {
                    s.parse::<Ipv4Addr>().map_err(|_| {
                        ConfigError(format!("dns.upstream: {s:?} is not an IPv4 address"))
                    })
                })
                .collect::<Result<_, _>>()?
        }
    };
    let api_socket = match raw.api {
        None => PathBuf::from(DEFAULT_API_SOCKET),
        Some(a) => {
            if !a.socket.starts_with('/') {
                return Err(ConfigError("api.socket: must be an absolute path".into()));
            }
            PathBuf::from(a.socket)
        }
    };
    let records = records(raw.records.unwrap_or_default())?;
    let deny = raw
        .deny
        .iter()
        .map(|c| {
            parse_cidr(c).ok_or_else(|| {
                ConfigError(format!(
                    "deny: {c:?} is not an IPv4 address or network (a.b.c.d/n)"
                ))
            })
        })
        .collect::<Result<_, _>>()?;
    if raw
        .forge_memory_mib
        .is_some_and(|m| !(256..=1024).contains(&m))
    {
        return Err(ConfigError("forge_memory_mib: 256 to 1024".into()));
    }
    let upstream_proxy = match raw.upstream_proxy {
        None => UpstreamProxy::None,
        Some(p) => upstream_proxy(p, mode)?,
    };
    if raw.tenants.len() > MAX_TENANTS {
        return Err(ConfigError(format!("tenants: more than {MAX_TENANTS}")));
    }
    let tenants = raw
        .tenants
        .into_iter()
        .map(tenant)
        .collect::<Result<Vec<_>, _>>()?;
    check_unique(&tenants)?;
    Ok(Config {
        mode,
        dns_upstream,
        api_socket,
        records,
        approval_keys,
        deny,
        forge_memory_mib: raw.forge_memory_mib,
        upstream_proxy,
        tenants,
    })
}

fn upstream_proxy(p: RawProxy, mode: Mode) -> Result<UpstreamProxy, ConfigError> {
    let e = |m: String| Err(ConfigError(format!("upstream_proxy{m}")));
    let Some(url) = p.url else {
        return match (p.from_api, p.user, p.ca, mode) {
            (true, None, None, Mode::Managed) => Ok(UpstreamProxy::FromApi),
            (true, None, None, _) => e(".from_api: only in mode managed".into()),
            _ => e(": either url, with user and ca if they are needed, or from_api: true".into()),
        };
    };
    if p.from_api {
        return e(": url or from_api, not both".into());
    }
    // the password has no way in there but through the API
    if mode == Mode::Managed {
        return e(".url: not in mode managed: the host says it (from_api: true)".into());
    }
    let url = match ProxyUrl::parse(&url) {
        Ok(u) => u,
        // not the text: people write passwords in it
        Err(why) => return e(format!(".url: {why}")),
    };
    if p.user.as_deref().is_some_and(|u| !is_proxy_user(u)) {
        return e(".user: 1 to 256 bytes without `:`".into());
    }
    if p.ca.as_deref().is_some_and(|c| !c.starts_with('/')) {
        return e(".ca: must be an absolute path".into());
    }
    if p.ca.is_some() && !url.tls {
        return e(".ca: only for a proxy at https://".into());
    }
    Ok(UpstreamProxy::Is(Proxy {
        url,
        user: p.user,
        ca: p.ca.map(PathBuf::from),
    }))
}

fn approval_keys(raw: &[String]) -> Result<Vec<Key>, ConfigError> {
    let e = |m: String| Err(ConfigError(format!("approval.keys: {m}")));
    if raw.is_empty() || raw.len() > MAX_APPROVAL_KEYS {
        return e(format!("1 to {MAX_APPROVAL_KEYS} keys"));
    }
    let mut keys = Vec::new();
    for k in raw {
        match Key::parse(k) {
            Err(why) => return e(format!("{k:?} {why}")),
            Ok(key) if keys.contains(&key) => return e(format!("{k:?} is listed twice")),
            Ok(key) => keys.push(key),
        }
    }
    Ok(keys)
}

fn records(r: RawRecords) -> Result<Records, ConfigError> {
    let dir = r.dir.unwrap_or_else(|| DEFAULT_RECORDS_DIR.into());
    if !dir.starts_with('/') {
        return Err(ConfigError("records.dir: must be an absolute path".into()));
    }
    let total_mib = r.total_mib.unwrap_or(512);
    if !RECORDS_TOTAL_MIB.contains(&total_mib) {
        return Err(ConfigError(format!(
            "records.total_mib: {} to {}",
            RECORDS_TOTAL_MIB.start(),
            RECORDS_TOTAL_MIB.end()
        )));
    }
    let stream_mib = r.stream_mib.unwrap_or((total_mib / 8).min(64));
    if !(1..=total_mib / 8).contains(&stream_mib) {
        return Err(ConfigError(format!(
            "records.stream_mib: 1 to an eighth of total_mib ({})",
            total_mib / 8
        )));
    }
    Ok(Records {
        dir: dir.into(),
        stream_mib,
        total_mib,
    })
}

fn tenant(r: RawTenant) -> Result<Tenant, ConfigError> {
    let t = &r.name;
    let e = |m: String| ConfigError(format!("tenant {t:?}: {m}"));
    if !is_tenant_name(t) {
        return Err(e(format!(
            "name: 1 to {MAX_TENANT_NAME} of a-z 0-9 -, starting with a letter"
        )));
    }
    let mac =
        Mac::parse(&r.mac).ok_or_else(|| e(format!("mac: {:?} is not a MAC address", r.mac)))?;
    let peer_mac = Mac::parse(&r.peer.mac)
        .ok_or_else(|| e(format!("peer.mac: {:?} is not a MAC address", r.peer.mac)))?;
    if !mac.is_unicast() || !peer_mac.is_unicast() {
        return Err(e("mac and peer.mac must be unicast".into()));
    }
    if mac == peer_mac {
        return Err(e("mac and peer.mac are the same".into()));
    }
    let (addr, prefix) = r
        .address
        .split_once('/')
        .and_then(|(a, p)| Some((a.parse::<Ipv4Addr>().ok()?, p.parse::<u8>().ok()?)))
        .filter(|(_, p)| (8..=30).contains(p))
        .ok_or_else(|| {
            e(format!(
                "address: {:?} is not an IPv4 address/8..30",
                r.address
            ))
        })?;
    let peer_address = r.peer.address.parse::<Ipv4Addr>().map_err(|_| {
        e(format!(
            "peer.address: {:?} is not an IPv4 address",
            r.peer.address
        ))
    })?;
    let m = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    let (a, p) = (u32::from(addr), u32::from(peer_address));
    if a & m != p & m {
        return Err(e("peer.address is not in the subnet of address".into()));
    }
    for (what, v) in [("address", a), ("peer.address", p)] {
        if v & !m == 0 || v & !m == !m {
            return Err(e(format!("{what} is the network or broadcast address")));
        }
    }
    if a == p {
        return Err(e("address and peer.address are the same".into()));
    }
    let allow = AllowList::parse(&r.allow_domains).map_err(|x| e(format!("allow_domains: {x}")))?;
    let allow_tcp = parse_tcp(&r.allow_tcp, "allow_tcp").map_err(|x| e(x.0))?;
    let allow_private =
        rules::private_hosts(&r.allow_private, "allow_private").map_err(|x| e(x.0))?;
    let open = Layer {
        add: allow,
        add_private: allow_private.clone(),
        ..Layer::default()
    };
    let opens = |h: &str| rules::opens_web(&open, h);
    let domain_handlers = handlers(r.domain_handlers, opens).map_err(|x| e(x.0))?;
    let git_signing = r.git_signing.as_deref().map(Fingerprint::parse).transpose();
    let git_signing = git_signing.map_err(|x| e(format!("git_signing: {x}")))?;
    let forges = forges::read(&r.forges, opens).map_err(|x| e(x.0))?;
    let both = forges.iter().flat_map(|f| [&f.host, &f.api]);
    if let Some(h) = both.into_iter().find(|h| domain_handlers.contains_key(*h)) {
        return Err(e(format!("{h} is in domain_handlers and in forges")));
    }
    Ok(Tenant {
        name: r.name,
        mac,
        address: addr,
        prefix,
        peer_mac,
        peer_address,
        allow_domains: r.allow_domains,
        allow_tcp,
        allow_private,
        domain_handlers,
        git_signing,
        forges,
        label: None,
    })
}

fn handlers(
    raw: RawHandlers,
    opens: impl Fn(&str) -> bool,
) -> Result<BTreeMap<String, HandlerKind>, ConfigError> {
    let e = |m: String| Err(ConfigError(format!("domain_handlers: {m}")));
    let mut out = BTreeMap::new();
    for (name, h) in raw.0 {
        if normalize_host(&name).as_ref() != Some(&name) {
            return e(format!("{name:?} is not a lower-case host name"));
        }
        if !opens(&name) {
            return e(format!("{name:?} is not in allow_domains"));
        }
        let Some(kind) = HandlerKind::parse(&h.handler) else {
            let known = HandlerKind::ALL.map(HandlerKind::name).join(", ");
            return e(format!(
                "{name}: {:?} is not a handler ({known})",
                h.handler
            ));
        };
        if out.contains_key(&name) {
            return e(format!("{name:?} is listed twice"));
        }
        out.insert(name, kind);
    }
    Ok(out)
}

/// `host:port` entries; only port 22 in this version.
fn parse_tcp<S: AsRef<str>>(entries: &[S], at: &str) -> Result<Vec<(String, u16)>, ConfigError> {
    let e = |m: String| ConfigError(format!("{at}: {m}"));
    let mut out = Vec::new();
    for entry in entries.iter().map(AsRef::as_ref) {
        let bad = || e(format!("{entry:?} is not host:port"));
        let (h, port) = entry.rsplit_once(':').ok_or_else(bad)?;
        let n = normalize_host(h)
            .filter(|n| n == h)
            .ok_or_else(|| e(format!("{h:?} is not a lower-case host name")))?;
        let port: u16 = port.parse().map_err(|_| bad())?;
        if port != 22 {
            return Err(e(format!(
                "{entry:?}: only port 22 is supported in this version"
            )));
        }
        if out.contains(&(n.clone(), port)) {
            return Err(e(format!("{entry:?} is listed twice")));
        }
        out.push((n, port));
    }
    Ok(out)
}

/// No two tenants share a name, a MAC or an address (each other's or their peers').
pub fn check_unique(ts: &[Tenant]) -> Result<(), ConfigError> {
    let mut names = HashSet::new();
    let mut macs = HashSet::new();
    let mut addrs = HashSet::new();
    for t in ts {
        if !names.insert(&t.name) {
            return Err(ConfigError(format!(
                "tenant {:?}: the name is used twice",
                t.name
            )));
        }
        for m in [t.mac, t.peer_mac] {
            if !macs.insert(m) {
                return Err(ConfigError(format!(
                    "tenant {:?}: MAC {m} is used twice",
                    t.name
                )));
            }
        }
        for a in [t.address, t.peer_address] {
            if !addrs.insert(a) {
                return Err(ConfigError(format!(
                    "tenant {:?}: address {a} is used twice",
                    t.name
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const GOOD: &str = r#"
mode: standalone
dns:
  upstream: [192.0.2.53]
tenants:
  - name: sandbox
    mac: "02:00:5e:10:01:01"
    address: 10.100.1.1/24
    peer: { mac: "02:00:5e:10:01:02", address: 10.100.1.2 }
    allow_domains: [pypi.org, "*.pythonhosted.org"]
  - name: trusted
    mac: "02:00:5e:10:02:01"
    address: 10.100.2.1/24
    peer: { mac: "02:00:5e:10:02:02", address: 10.100.2.2 }
    allow_domains: [.github.com]
    allow_tcp: ["github.com:22"]
"#;

    fn err(text: &str) -> String {
        parse(text).unwrap_err().0
    }

    #[test]
    fn an_upstream_proxy_is_read() {
        let of = |more: &str| parse(&format!("upstream_proxy: {more}\n{GOOD}"));
        assert_eq!(parse(GOOD).unwrap().upstream_proxy, UpstreamProxy::None);
        let c = of("{url: 'https://proxy.example:8443', user: gw, ca: /etc/ca.pem}").unwrap();
        let UpstreamProxy::Is(p) = c.upstream_proxy else {
            panic!()
        };
        assert_eq!(p.url.to_string(), "https://proxy.example:8443");
        assert_eq!(
            (p.user.as_deref(), p.ca),
            (Some("gw"), Some("/etc/ca.pem".into()))
        );
        for (more, why) in [
            ("{}", "either url"),
            ("{user: gw}", "either url"),
            ("{from_api: true}", "only in mode managed"),
            ("{url: 'http://p.example:80', from_api: true}", "not both"),
            (
                "{url: 'http://p.example'}",
                "upstream_proxy.url: not http://host:port",
            ),
            (
                "{url: 'http://p.example:80', user: 'a:b'}",
                "upstream_proxy.user",
            ),
            ("{url: 'http://p.example:80', password: x}", "password"),
            (
                "{url: 'http://p.example:80', ca: /x}",
                "only for a proxy at https",
            ),
            ("{url: 'https://p.example:80', ca: x}", "absolute"),
        ] {
            let e = of(more).unwrap_err().0;
            assert!(e.contains(why), "{more}: {e}");
        }
        // a password in the wrong place is not said back
        let e = of("{url: 'http://gw:hunter2@p.example:80'}").unwrap_err().0;
        assert!(e.contains("of their own") && !e.contains("hunter2"), "{e}");
        let managed = |more: &str| parse(&format!("mode: managed\nupstream_proxy: {more}\n"));
        let c = managed("{from_api: true}").unwrap();
        assert_eq!(c.upstream_proxy, UpstreamProxy::FromApi);
        assert!(managed("{url: 'http://p.example:80'}").is_err());
        assert!(managed("{from_api: true, user: a}").is_err());
    }

    #[test]
    fn a_file_with_a_forge_is_read() {
        let own = "    allow_domains: [.github.com]\n";
        let with = |more: &str| {
            GOOD.replace(
                own,
                &format!("    allow_domains: [github.com, api.github.com]\n{more}"),
            )
        };
        let forge = "    forges: [{ host: github.com }]\n";
        assert_eq!(parse(&with(forge)).unwrap().tenants[1].forges.len(), 1);
        let handled = "    domain_handlers: { api.github.com: { handler: forward } }\n";
        assert!(
            err(&with(&format!("{forge}{handled}"))).contains("in domain_handlers and in forges")
        );
        let bound = |m: u64| parse(&format!("forge_memory_mib: {m}\n{}", with(forge)));
        assert_eq!(bound(512).unwrap().forge_memory_mib, Some(512));
        assert_eq!(parse(GOOD).unwrap().forge_memory_mib, None);
        for m in [0, 255, 1025] {
            assert!(bound(m).unwrap_err().0.contains("256 to 1024"), "{m}");
        }
    }

    #[test]
    fn reads_a_good_file() {
        let c = parse(GOOD).unwrap();
        assert_eq!(c.dns_upstream, ["192.0.2.53".parse::<Ipv4Addr>().unwrap()]);
        assert_eq!(c.api_socket, PathBuf::from(DEFAULT_API_SOCKET));
        assert_eq!(c.tenants.len(), 2);
        let t = &c.tenants[1];
        assert_eq!(t.name, "trusted");
        assert_eq!(t.netns(), "gwt-trusted");
        assert_eq!(t.mac.to_string(), "02:00:5e:10:02:01");
        assert_eq!((t.address.to_string(), t.prefix), ("10.100.2.1".into(), 24));
        assert_eq!(t.allow_tcp, [("github.com".to_string(), 22)]);
        assert!(c.deny.is_empty());
        let d = parse(&GOOD.replace("tenants:", "deny: [203.0.113.0/24, 192.0.2.7]\ntenants:"))
            .unwrap();
        assert_eq!(d.deny.len(), 2);
        assert!(t.rule_set().allows_name("api.github.com"));
        // no tenants at all is a valid file (the packaged default)
        assert!(parse("mode: standalone\n").unwrap().tenants.is_empty());
    }

    #[test]
    fn refuses_unknown_keys_at_every_level() {
        assert!(err(&format!("{GOOD}extra: 1\n")).contains("unknown field `extra`"));
        assert!(
            err(&GOOD.replace("  upstream:", "  upsteam:")).contains("unknown field `upsteam`")
        );
        assert!(err(&GOOD.replace("    allow_tcp:", "    allow_ssh:")).contains("allow_ssh"));
        assert!(
            err(&GOOD.replace("address: 10.100.1.2 }", "address: 10.100.1.2, port: 1 }"))
                .contains("unknown field `port`")
        );
        // a key from another tool's format is not quietly skipped
        assert!(
            err(&GOOD.replace("    allow_tcp:", "    ports: [8080]\n    allow_tcp:"))
                .contains("ports")
        );
    }

    #[test]
    fn refuses_duplicate_keys_and_wrong_types() {
        assert!(err("mode: standalone\nmode: standalone\n").contains("duplicate"));
        assert!(
            err(&GOOD.replace("allow_tcp: [\"github.com:22\"]", "allow_tcp: github.com"))
                .contains("allow_tcp")
        );
        assert!(err("mode: standalone\ntenants: {}\n").contains("tenants"));
        assert!(err("mode: [standalone]\n").contains("mode"));
        assert!(err("").contains("mode") || err("").contains("EOF"));
        assert!(err("- a\n").contains("sequence"));
    }

    #[test]
    fn refuses_bad_values() {
        assert!(err("mode: remote\n").contains("neither"));
        assert!(err(&GOOD.replace("standalone", "managed")).contains("through the API"));
        assert_eq!(parse("mode: managed\n").unwrap().mode, Mode::Managed);
        let cases = [
            ("name: sandbox", "name: Sandbox", "name:"),
            ("name: sandbox", "name: averyverylongname", "name:"),
            (
                "mac: \"02:00:5e:10:01:01\"",
                "mac: \"02:00:5e:10:01\"",
                "mac:",
            ),
            (
                "mac: \"02:00:5e:10:01:01\"",
                "mac: \"02:00:5e:10:01:+1\"",
                "mac:",
            ),
            (
                "mac: \"02:00:5e:10:01:01\"",
                "mac: \"03:00:5e:10:01:01\"",
                "unicast",
            ),
            ("address: 10.100.1.1/24", "address: 10.100.1.1", "address:"),
            ("address: 10.100.1.1/24", "address: 10.100.9.1/24", "subnet"),
            ("address: 10.100.1.1/24", "address: 10.100.1.2/24", "same"),
            (
                "address: 10.100.1.1/24",
                "address: 10.100.1.0/24",
                "network",
            ),
            ("[pypi.org,", "[192.0.2.1,", "allow_domains"),
            ("[pypi.org,", "[\"*.org\",", "top-level"),
            ("\"github.com:22\"", "\"github.com:443\"", "only port 22"),
            ("\"github.com:22\"", "\"github.com:2222\"", "only port 22"),
            ("\"github.com:22\"", "\"github.com\"", "host:port"),
            ("\"github.com:22\"", "\"github.com:x\"", "host:port"),
            ("\"github.com:22\"", "\"github.com:\"", "host:port"),
            ("\"github.com:22\"", "\"GitHub.com:22\"", "lower-case"),
            ("\"github.com:22\"", "\"*.github.com:22\"", "lower-case"),
            ("\"github.com:22\"", "\"192.0.2.1:22\"", "lower-case"),
            (
                "\"github.com:22\"",
                "\"github.com:22\", \"github.com:22\"",
                "twice",
            ),
            ("tenants:", "deny: [203.0.113.1/24]\ntenants:", "deny:"),
            ("tenants:", "deny: [example.com]\ntenants:", "deny:"),
            ("upstream: [192.0.2.53]", "upstream: [dns.example]", "IPv4"),
            ("upstream: [192.0.2.53]", "upstream: []", "empty"),
        ];
        for (from, to, want) in cases {
            let text = GOOD.replacen(from, to, 1);
            assert_ne!(text, GOOD, "{from}");
            let e = err(&text);
            assert!(e.contains(want), "{to}: {e}");
        }
    }

    #[test]
    fn records_have_a_place_and_limits() {
        let r = |t: &str| parse(&format!("mode: managed\n{t}")).map(|c| c.records);
        let d = r("").unwrap();
        assert_eq!(d.dir, PathBuf::from(DEFAULT_RECORDS_DIR));
        assert_eq!((d.stream_mib, d.total_mib), (64, 512));
        assert_eq!(r("records: {}").unwrap(), d);
        let c = r("records: {dir: /data/r, stream_mib: 16, total_mib: 128}").unwrap();
        assert_eq!(
            (c.dir, c.stream_mib, c.total_mib),
            ("/data/r".into(), 16, 128)
        );
        for bad in [
            "{dir: data}",
            "{total_mib: 63}",
            "{total_mib: 2000000}",
            "{stream_mib: 0}",
            "{stream_mib: 65}",
            "{total_mib: 64}, records: {}",
            "{stream_mib: -1}",
            "{size: 1}",
        ] {
            assert!(r(&format!("records: {bad}")).is_err(), "{bad}");
        }
        // the default for a stream fits the smallest total
        assert_eq!(r("records: {total_mib: 64}").unwrap().stream_mib, 8);
    }

    #[test]
    fn approval_keys_are_for_managed_mode_and_checked() {
        const K: &str = "ed25519:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
        const L: &str = "ed25519:PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=";
        let read = |a: &str| parse(&format!("mode: managed\n{a}")).map(|c| c.approval_keys);
        // none: it reads, and no rules are applied
        for none in ["", "approval:"] {
            assert!(read(none).unwrap().is_empty());
        }
        let two = read(&format!("approval: {{keys: ['{K}', '{L}']}}")).unwrap();
        assert_eq!(two.iter().map(Key::to_string).collect::<Vec<_>>(), [K, L]);
        let zero = format!("approval: {{keys: ['ed25519:{}=']}}", "A".repeat(43));
        for (bad, want) in [
            ("approval: {}", "keys"),
            ("approval: {keys: []}", "1 to 4"),
            ("approval: {keys: [x]}", "base64"),
            (&format!("approval: {{keys: ['{K}', '{K}']}}"), "twice"),
            (
                &format!("approval: {{keys: ['{K}'], required: false}}"),
                "required",
            ),
            (&zero, "anyone"),
        ] {
            let got = read(bad).unwrap_err().0;
            assert!(got.contains(want), "{bad}: {got}");
        }
        assert!(
            err(&format!("mode: standalone\napproval: {{keys: ['{K}']}}\n")).contains("managed")
        );
    }

    #[test]
    fn refuses_reuse_across_tenants() {
        assert!(err(&GOOD.replace("name: trusted", "name: sandbox")).contains("twice"));
        assert!(err(&GOOD.replace("02:00:5e:10:02:01", "02:00:5e:10:01:02")).contains("twice"));
    }

    #[test]
    fn errors_are_one_line() {
        for bad in [format!("{GOOD}extra: 1\n"), "mode: [\n".to_string()] {
            assert!(!err(&bad).contains('\n'));
        }
        assert!(parse_bytes(&vec![b' '; MAX_BYTES + 1]).is_err());
        assert!(parse_bytes(b"mode: \xff\n").is_err());
    }

    #[test]
    fn handlers_are_for_names_that_are_allowed() {
        let own = "allow_domains: [pypi.org, \"*.pythonhosted.org\"]\n";
        let with = |h: &str| parse(&GOOD.replace(own, &format!("{own}    domain_handlers: {h}\n")));
        let c = with("{pypi.org: {handler: read-only}, x.pythonhosted.org: {handler: forward}}");
        let h = &c.unwrap().tenants[0].domain_handlers;
        assert_eq!(h["pypi.org"], HandlerKind::ReadOnly);
        assert_eq!(h["x.pythonhosted.org"], HandlerKind::Forward);
        for (bad, why) in [
            ("{github.com: {handler: read-only}}", "not in allow_domains"),
            ("{PyPI.org: {handler: read-only}}", "lower-case"),
            (
                "{\"*.pythonhosted.org\": {handler: read-only}}",
                "lower-case",
            ),
            ("{pypi.org: {handler: readonly}}", "read-only, forward"),
            ("{pypi.org: {}}", "handler"),
            ("{pypi.org: {handler: forward, x: 1}}", "unknown field"),
            (
                "{pypi.org: {handler: forward}, pypi.org: {handler: read-only}}",
                "twice",
            ),
        ] {
            let e = with(bad).unwrap_err().0;
            assert!(e.contains(why), "{bad}: {e}");
        }
    }
}
