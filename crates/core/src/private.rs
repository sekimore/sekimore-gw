//! A host at a private address: opened by its name and the range it is in, together. Neither is
//! enough: the name can be pointed anywhere by who answers for it, and the range has other hosts.

use std::fmt;
use std::net::Ipv4Addr;

use crate::addr::{covers, parse_cidr};
use crate::normalize_host;

/// The ranges a host can be opened in. What else is refused is refused for every rule.
pub const RANGES: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
];
/// A host has one address or a few: a wider range only says that nobody looked where it is.
pub const WIDEST: u8 = 16;
const WEB: [u16; 2] = [80, 443];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateHost {
    host: String,
    range: (Ipv4Addr, u8),
    /// In order, each once
    ports: Vec<u16>,
}

impl PrivateHost {
    /// `ports`: those of `allow_domains` when left out.
    pub fn new(host: &str, range: &str, ports: Option<&[u16]>) -> Result<PrivateHost, String> {
        if normalize_host(host).as_deref() != Some(host) {
            return Err(format!(
                "host: {host:?} is not a whole host name in lower case (no wildcard)"
            ));
        }
        let Some(net) = parse_cidr(range) else {
            return Err(format!(
                "range: {range:?} is not an IPv4 network (a.b.c.d/n, its first address)"
            ));
        };
        if !RANGES.iter().any(|r| covers(*r, net)) {
            let all: Vec<String> = RANGES.iter().map(|(a, p)| format!("{a}/{p}")).collect();
            return Err(format!(
                "range: {range} is not in a private range ({})",
                all.join(", ")
            ));
        }
        if net.1 < WIDEST {
            return Err(format!("range: {range} is wider than /{WIDEST}"));
        }
        let mut ports = ports.unwrap_or(&WEB).to_vec();
        let n = ports.len();
        ports.sort_unstable();
        ports.dedup();
        if n == 0 || ports.len() != n || !ports.iter().all(|p| *p == 22 || WEB.contains(p)) {
            return Err("ports: of 22, 80 and 443, each once".into());
        }
        Ok(PrivateHost {
            host: host.into(),
            range: net,
            ports,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn range(&self) -> (Ipv4Addr, u8) {
        self.range
    }

    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    pub(crate) fn drop_port(&mut self, port: u16) {
        self.ports.retain(|p| *p != port);
    }

    pub(crate) fn has(&self, ip: Ipv4Addr) -> bool {
        covers(self.range, (ip, 32))
    }

    pub(crate) fn is_web(&self) -> bool {
        self.ports.iter().any(|p| WEB.contains(p))
    }
}

/// As it is shown to a person and recorded as the rule.
impl fmt::Display for PrivateHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (net, prefix) = self.range;
        write!(f, "{} in {net}/{prefix}", self.host)?;
        if self.ports != WEB {
            let ports: Vec<String> = self.ports.iter().map(u16::to_string).collect();
            let s = if ports.len() > 1 { "s" } else { "" };
            write!(f, " on port{s} {}", ports.join(", "))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_host_and_a_narrow_private_range() {
        for (range, ports, shown) in [
            ("10.20.0.0/16", None, "git.example in 10.20.0.0/16"),
            ("192.168.7.9", None, "git.example in 192.168.7.9/32"),
            (
                "100.64.0.0/16",
                Some(&[443, 80][..]),
                "git.example in 100.64.0.0/16",
            ),
            (
                "172.31.255.0/24",
                Some(&[22]),
                "git.example in 172.31.255.0/24 on port 22",
            ),
            (
                "10.0.0.0/30",
                Some(&[443, 22]),
                "git.example in 10.0.0.0/30 on ports 22, 443",
            ),
        ] {
            let p = PrivateHost::new("git.example", range, ports).unwrap();
            assert_eq!(p.to_string(), shown);
        }
    }

    #[test]
    fn what_is_refused() {
        for (host, range, ports, says) in [
            ("*.example", "10.2.0.0/16", None, "host: "),
            (".git.example", "10.2.0.0/16", None, "host: "),
            ("Git.example", "10.2.0.0/16", None, "host: "),
            ("10.2.0.1", "10.2.0.0/16", None, "host: "),
            ("git.example:22", "10.2.0.0/16", None, "host: "),
            ("git.example", "10.0.0.0/8", None, "wider than /16"),
            ("git.example", "10.2.0.0/15", None, "wider than /16"),
            ("git.example", "10.2.0.1/16", None, "not an IPv4 network"),
            ("git.example", "fd00::/48", None, "not an IPv4 network"),
            ("git.example", "0.0.0.0/0", None, "not in a private range"),
            ("git.example", "127.0.0.1", None, "not in a private range"),
            (
                "git.example",
                "169.254.169.254",
                None,
                "not in a private range",
            ),
            (
                "git.example",
                "224.0.0.0/16",
                None,
                "not in a private range",
            ),
            (
                "git.example",
                "203.0.113.0/24",
                None,
                "not in a private range",
            ),
            (
                "git.example",
                "172.32.0.0/16",
                None,
                "not in a private range",
            ),
            ("git.example", "10.2.0.0/16", Some(&[][..]), "ports: "),
            ("git.example", "10.2.0.0/16", Some(&[443, 443]), "ports: "),
            ("git.example", "10.2.0.0/16", Some(&[8443]), "ports: "),
        ] {
            let e = PrivateHost::new(host, range, ports).unwrap_err();
            assert!(e.contains(says), "{host} {range}: {e}");
        }
    }
}
