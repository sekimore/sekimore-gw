//! The upstream proxy: what names one, and which names are not for it.

use std::fmt;
use std::net::Ipv4Addr;

use crate::normalize_host;

/// `http://host:port`, or `https://host:port` for one that is spoken to over TLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyUrl {
    pub tls: bool,
    pub host: ProxyHost,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyHost {
    Address(Ipv4Addr),
    Name(String),
}

impl fmt::Display for ProxyHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProxyHost::Address(ip) => ip.fmt(f),
            ProxyHost::Name(n) => n.fmt(f),
        }
    }
}

impl fmt::Display for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.tls { "https" } else { "http" };
        write!(f, "{scheme}://{}:{}", self.host, self.port)
    }
}

/// Where no proxy can be, whatever is configured: this machine, its link and what is no host. A
/// private address is fine.
pub fn cannot_be_proxy(ip: Ipv4Addr) -> Option<&'static str> {
    let [a, ..] = ip.octets();
    if ip.is_loopback() {
        return Some(ON_THIS_COMPUTER);
    }
    let odd = a == 0 || a >= 224 || ip.is_link_local();
    odd.then_some("no proxy can be at that address")
}

const ON_THIS_COMPUTER: &str = "a proxy on the computer itself (loopback) is not supported: the gateway does not reach the loopback of the computer it serves";

impl ProxyUrl {
    pub fn parse(s: &str) -> Result<ProxyUrl, &'static str> {
        const FORM: &str = "not http://host:port or https://host:port";
        let (tls, rest) = match (s.strip_prefix("http://"), s.strip_prefix("https://")) {
            (Some(r), _) => (false, r),
            (_, Some(r)) => (true, r),
            _ => return Err(FORM),
        };
        if rest.contains('@') {
            return Err("without a name or a password in it: those have a place of their own");
        }
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (host, port) = rest.rsplit_once(':').ok_or(FORM)?;
        let digits = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
        let port = port.parse::<u16>().ok().filter(|p| digits && *p != 0);
        let port = port.ok_or(FORM)?;
        let host = match host.parse::<Ipv4Addr>() {
            Ok(ip) => match cannot_be_proxy(ip) {
                Some(why) => return Err(why),
                None => ProxyHost::Address(ip),
            },
            Err(_) => ProxyHost::Name(normalize_host(host).ok_or(FORM)?),
        };
        match &host {
            ProxyHost::Name(n) if n == "localhost" || n.ends_with(".localhost") => {
                Err(ON_THIS_COMPUTER)
            }
            _ => Ok(ProxyUrl { tls, host, port }),
        }
    }
}

/// A name that is one only inside of a network: a public resolver has no address for it, so what a
/// proxy makes of it is a host in its own network. `name` is normalized.
pub fn is_inside_name(name: &str) -> bool {
    const INSIDE: [&str; 4] = [".local", ".internal", ".localhost", ".home.arpa"];
    !name.contains('.') || INSIDE.iter().any(|s| name.ends_with(s))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn urls() {
        for (s, shown) in [
            ("http://proxy.example:8080", "http://proxy.example:8080"),
            ("https://Proxy.Example.:443/", "https://proxy.example:443"),
            ("http://10.0.0.5:3128", "http://10.0.0.5:3128"),
            ("http://proxy:3128", "http://proxy:3128"),
        ] {
            assert_eq!(ProxyUrl::parse(s).unwrap().to_string(), shown);
        }
        for (s, why) in [
            ("proxy.example:8080", "http://host:port"),
            ("socks5://proxy.example:1080", "http://host:port"),
            ("http://proxy.example", "http://host:port"),
            ("http://proxy.example:", "http://host:port"),
            ("http://proxy.example:0", "http://host:port"),
            ("http://proxy.example:+80", "http://host:port"),
            ("http://proxy.example:80800", "http://host:port"),
            ("http://proxy.example:80/x", "http://host:port"),
            ("http://[2001:db8::1]:80", "http://host:port"),
            ("http://a b:80", "http://host:port"),
            ("http://u:p@proxy.example:80", "of their own"),
            ("http://127.0.0.1:3128", "loopback"),
            ("http://localhost:3128", "loopback"),
            ("http://169.254.169.254:80", "no proxy can be"),
            ("http://0.0.0.0:80", "no proxy can be"),
            ("http://239.1.1.1:80", "no proxy can be"),
        ] {
            let e = ProxyUrl::parse(s).unwrap_err();
            assert!(e.contains(why), "{s}: {e}");
        }
    }

    #[test]
    fn names_inside_of_a_network() {
        for n in [
            "intranet",
            "db.local",
            "x.internal",
            "a.localhost",
            "nas.home.arpa",
        ] {
            assert!(is_inside_name(n), "{n}");
        }
        for n in [
            "pypi.org",
            "local.example",
            "xinternal.example",
            "home.arpa.example",
        ] {
            assert!(!is_inside_name(n), "{n}");
        }
    }
}
