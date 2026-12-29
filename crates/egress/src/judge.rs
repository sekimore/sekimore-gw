//! The verdict on one redirected connection.

use std::net::{Ipv4Addr, SocketAddrV4};

use sekimore_gw_core::{AddressFilter, AllowList, normalize_host};

use crate::Peek;

/// How the first bytes are read, by the port the zone connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Tls,
    Http,
    /// TCP to a host named in `allow_tcp` (port 22 only for now): judged by the address the
    /// tenant's DNS answered for that name
    NamedTcp,
}

pub fn kind(port: u16) -> Option<Kind> {
    match port {
        443 => Some(Kind::Tls),
        80 => Some(Kind::Http),
        22 => Some(Kind::NamedTcp),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Connect to `name` on `port` as the gateway resolves it; `prefer` is the zone's address
    /// when it is one of the answers (SSH host keys are per address on some services)
    Connect {
        name: String,
        port: u16,
        prefer: Option<Ipv4Addr>,
    },
    Deny(String),
}

/// What the tenant allows.
pub struct Rules<'a> {
    pub own: Ipv4Addr,
    pub allow: &'a AllowList,
    pub allow_tcp: &'a [(String, u16)],
    pub filter: &'a AddressFilter,
}

/// Before any byte is read: the original destination alone.
pub fn precheck(orig: SocketAddrV4, r: &Rules<'_>) -> Result<Kind, String> {
    if *orig.ip() == r.own {
        return Err("to the gateway itself".into());
    }
    if r.filter.is_denied(*orig.ip()) {
        return Err(format!("to a refused address {}", orig.ip()));
    }
    kind(orig.port()).ok_or_else(|| format!("port {} is not allowed", orig.port()))
}

/// For TLS and HTTP, once the parser has a result other than `NeedMore`.
pub fn by_name(peek: Peek, orig: SocketAddrV4, r: &Rules<'_>) -> Verdict {
    match peek {
        Peek::NeedMore(_) => Verdict::Deny("incomplete".into()),
        Peek::Missing => Verdict::Deny("no server name (direct IP)".into()),
        Peek::Invalid(why) => Verdict::Deny(why.into()),
        Peek::Found(raw) => match normalize_host(&raw) {
            None => Verdict::Deny(format!(
                "not a host name: {:?}",
                raw.escape_debug().to_string()
            )),
            Some(n) if !r.allow.allows_normalized(&n) => {
                Verdict::Deny(format!("{n} is not in allow_domains"))
            }
            Some(n) => Verdict::Connect {
                name: n,
                port: orig.port(),
                prefer: None,
            },
        },
    }
}

/// For `allow_tcp`: `given` are the names the tenant's DNS answered the original address for.
/// A name only in `allow_domains` does not count: TLS and HTTP are judged by name, this by
/// address.
pub fn named_tcp(orig: SocketAddrV4, given: &[String], r: &Rules<'_>) -> Verdict {
    let port = orig.port();
    match given
        .iter()
        .find(|n| r.allow_tcp.iter().any(|(h, p)| h == *n && *p == port))
    {
        Some(n) => Verdict::Connect {
            name: n.clone(),
            port,
            prefer: Some(*orig.ip()),
        },
        None => Verdict::Deny(format!(
            "{orig} was not answered for a name in allow_tcp with that port"
        )),
    }
}

/// Which resolved address to connect to.
pub fn pick(
    resolved: &[Ipv4Addr],
    prefer: Option<Ipv4Addr>,
    filter: &AddressFilter,
) -> Option<Ipv4Addr> {
    let ok: Vec<Ipv4Addr> = resolved
        .iter()
        .copied()
        .filter(|ip| !filter.is_denied(*ip))
        .collect();
    match prefer {
        Some(p) if ok.contains(&p) => Some(p),
        _ => ok.first().copied(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn sa(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    #[test]
    fn verdicts() {
        let allow = AllowList::parse(&["pypi.org", "github.com"]).unwrap();
        let tcp = vec![("git.example".to_string(), 22)];
        let filter = AddressFilter::default();
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let r = Rules {
            own: "10.100.1.1".parse().unwrap(),
            allow: &allow,
            allow_tcp: &tcp,
            filter: &filter,
        };
        assert_eq!(precheck(sa("198.51.100.20:443"), &r), Ok(Kind::Tls));
        assert!(precheck(sa("10.100.1.1:443"), &r).is_err());
        assert!(precheck(sa("169.254.169.254:80"), &r).is_err());
        assert!(precheck(sa("198.51.100.20:8443"), &r).is_err());
        // the zone's address does not matter: the name decides, and it is connected by name
        assert_eq!(
            by_name(Peek::Found("PyPI.org".into()), sa("198.51.100.20:443"), &r),
            Verdict::Connect {
                name: "pypi.org".into(),
                port: 443,
                prefer: None
            }
        );
        assert!(matches!(
            by_name(
                Peek::Found("evil.example".into()),
                sa("198.51.100.20:443"),
                &r
            ),
            Verdict::Deny(_)
        ));
        assert!(matches!(
            by_name(
                Peek::Found("198.51.100.20".into()),
                sa("198.51.100.20:443"),
                &r
            ),
            Verdict::Deny(_)
        ));
        assert!(matches!(
            by_name(Peek::Missing, sa("198.51.100.20:443"), &r),
            Verdict::Deny(_)
        ));
        // allow_tcp: only an address answered for a name listed with that port; a name in
        // allow_domains alone does not open TCP 22
        assert_eq!(
            named_tcp(sa("198.51.100.30:22"), &["git.example".into()], &r),
            Verdict::Connect {
                name: "git.example".into(),
                port: 22,
                prefer: Some(ip("198.51.100.30"))
            }
        );
        for given in [
            &["pypi.org".to_string()][..],
            &[],
            &["xgit.example".to_string()],
        ] {
            assert!(matches!(
                named_tcp(sa("198.51.100.30:22"), given, &r),
                Verdict::Deny(_)
            ));
        }
        assert!(matches!(
            named_tcp(sa("198.51.100.30:2222"), &["git.example".into()], &r),
            Verdict::Deny(_)
        ));
        assert_eq!(
            pick(&[ip("10.0.0.1"), ip("198.51.100.1")], None, &filter),
            Some(ip("198.51.100.1"))
        );
        assert_eq!(
            pick(
                &[ip("198.51.100.1"), ip("198.51.100.2")],
                Some(ip("198.51.100.2")),
                &filter
            ),
            Some(ip("198.51.100.2"))
        );
        assert_eq!(
            pick(&[ip("198.51.100.1")], Some(ip("198.51.100.9")), &filter),
            Some(ip("198.51.100.1"))
        );
        assert_eq!(pick(&[ip("127.0.0.1")], None, &filter), None);
    }
}
