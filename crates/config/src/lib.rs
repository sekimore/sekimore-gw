//! The strict reader of `/etc/sekimore-gw/gateway.yml`.
//!
//! There is one reader and it refuses rather than guesses: an unknown key, a wrong type, a
//! duplicate key or a value that does not check out fails the whole file. At start the service
//! then does not start; on reload it keeps the configuration it has.
//!
//! ```yaml
//! mode: standalone
//! dns:
//!   upstream: [192.0.2.53]        # optional; default: the IPv4 nameservers of /etc/resolv.conf
//! api:
//!   socket: /run/sekimore-gw/api.sock   # optional
//! tenants:
//!   - name: sandbox
//!     mac: "02:00:5e:10:01:01"     # the wire interface, found by its MAC
//!     address: 10.100.1.1/24       # the gateway's address on the wire
//!     peer:
//!       mac: "02:00:5e:10:01:02"   # the one host on the other end
//!       address: 10.100.1.2
//!     allow_domains: [pypi.org, .pythonhosted.org]
//!     allow_ssh: []                # names (also in allow_domains) reachable on TCP 22
//! ```

use std::collections::HashSet;
use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use sekimore_gw_core::{AllowList, normalize_host};
use serde::Deserialize;

pub const DEFAULT_PATH: &str = "/etc/sekimore-gw/gateway.yml";
pub const DEFAULT_API_SOCKET: &str = "/run/sekimore-gw/api.sock";
/// Larger than any sensible file; a bigger one is refused before it is parsed.
pub const MAX_BYTES: usize = 1 << 20;
/// With the `gwt-` prefix, a namespace name still fits the 15 bytes of an interface name, which
/// tools that name things after the namespace rely on.
pub const MAX_TENANT_NAME: usize = 11;
pub const MAX_TENANTS: usize = 64;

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
    pub dns_upstream: Vec<Ipv4Addr>,
    pub api_socket: PathBuf,
    pub tenants: Vec<Tenant>,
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
    pub allow_ssh: Vec<String>,
}

impl Tenant {
    /// The namespace the tenant's interface lives in.
    pub fn netns(&self) -> String {
        format!("gwt-{}", self.name)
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

    pub fn allow_list(&self) -> AllowList {
        // checked when the file was read
        AllowList::parse(&self.allow_domains).unwrap_or_default()
    }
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
    tenants: Vec<RawTenant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDns {
    upstream: Vec<String>,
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
    allow_ssh: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPeer {
    mac: String,
    address: String,
}

pub fn load(path: &Path) -> Result<Config, ConfigError> {
    let bytes = std::fs::read(path).map_err(|e| ConfigError(format!("{}: {e}", path.display())))?;
    parse_bytes(&bytes).map_err(|e| ConfigError(format!("{}: {e}", path.display())))
}

pub fn parse_bytes(bytes: &[u8]) -> Result<Config, ConfigError> {
    if bytes.len() > MAX_BYTES {
        return Err(ConfigError(format!("larger than {MAX_BYTES} bytes")));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ConfigError("not UTF-8".into()))?;
    parse(text)
}

pub fn parse(text: &str) -> Result<Config, ConfigError> {
    let raw: RawConfig = serde_yaml_ng::from_str(text).map_err(|e| ConfigError(one_line(&e)))?;
    if raw.mode != "standalone" {
        return Err(ConfigError(format!(
            "mode: {:?} is not supported by this version (only \"standalone\")",
            raw.mode
        )));
    }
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
        dns_upstream,
        api_socket,
        tenants,
    })
}

/// serde_yaml's message, on one line (it can span lines when it quotes the input).
fn one_line(e: &serde_yaml_ng::Error) -> String {
    e.to_string()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn tenant(r: RawTenant) -> Result<Tenant, ConfigError> {
    let t = &r.name;
    let e = |m: String| ConfigError(format!("tenant {t:?}: {m}"));
    let name_ok = !t.is_empty()
        && t.len() <= MAX_TENANT_NAME
        && t.starts_with(|c: char| c.is_ascii_lowercase())
        && t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !name_ok {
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
    let mut allow_ssh = Vec::new();
    for h in &r.allow_ssh {
        let n = normalize_host(h)
            .filter(|n| n == h)
            .ok_or_else(|| e(format!("allow_ssh: {h:?} is not a lower-case host name")))?;
        if !allow.allows_normalized(&n) {
            return Err(e(format!("allow_ssh: {h:?} is not in allow_domains")));
        }
        allow_ssh.push(n);
    }
    Ok(Tenant {
        name: r.name,
        mac,
        address: addr,
        prefix,
        peer_mac,
        peer_address,
        allow_domains: r.allow_domains,
        allow_ssh,
    })
}

fn check_unique(ts: &[Tenant]) -> Result<(), ConfigError> {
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
    allow_ssh: [github.com]
"#;

    fn err(text: &str) -> String {
        parse(text).unwrap_err().0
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
        assert_eq!(t.allow_ssh, ["github.com"]);
        assert!(t.allow_list().allows("api.github.com"));
        // no tenants at all is a valid file (the packaged default)
        assert!(parse("mode: standalone\n").unwrap().tenants.is_empty());
    }

    #[test]
    fn refuses_unknown_keys_at_every_level() {
        assert!(err(&format!("{GOOD}extra: 1\n")).contains("unknown field `extra`"));
        assert!(
            err(&GOOD.replace("  upstream:", "  upsteam:")).contains("unknown field `upsteam`")
        );
        assert!(err(&GOOD.replace("    allow_ssh:", "    allow_shh:")).contains("allow_shh"));
        assert!(
            err(&GOOD.replace("address: 10.100.1.2 }", "address: 10.100.1.2, port: 1 }"))
                .contains("unknown field `port`")
        );
        // a key from another tool's format is not quietly skipped
        assert!(
            err(&GOOD.replace("    allow_ssh:", "    ports: [8080]\n    allow_ssh:"))
                .contains("ports")
        );
    }

    #[test]
    fn refuses_duplicate_keys_and_wrong_types() {
        assert!(err("mode: standalone\nmode: standalone\n").contains("duplicate"));
        assert!(
            err(&GOOD.replace("allow_ssh: [github.com]", "allow_ssh: github.com"))
                .contains("allow_ssh")
        );
        assert!(err("mode: standalone\ntenants: {}\n").contains("tenants"));
        assert!(err("mode: [standalone]\n").contains("mode"));
        assert!(err("").contains("mode") || err("").contains("EOF"));
        assert!(err("- a\n").contains("sequence"));
    }

    #[test]
    fn refuses_bad_values() {
        assert!(err("mode: managed\n").contains("not supported"));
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
            (
                "allow_ssh: [github.com]",
                "allow_ssh: [gitlab.com]",
                "not in allow_domains",
            ),
            (
                "allow_ssh: [github.com]",
                "allow_ssh: [GitHub.com]",
                "lower-case",
            ),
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
}
