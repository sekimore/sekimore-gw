//! What the tenant's DNS does with a query: the decision before any IO, and the reply once the
//! upstream has answered.

use std::net::Ipv4Addr;

use sekimore_gw_core::{RuleSet, normalize_host};

use crate::wire::{
    self, CLASS_IN, NOERROR, NOTIMP, NXDOMAIN, REFUSED, Request, SERVFAIL, TYPE_A, Upstream,
};

/// Answer TTLs are capped, so a changed upstream reaches the tenant soon.
pub const MAX_TTL: u32 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// Not a DNS query this server reads: no reply at all
    Drop,
    /// Reply now with this rcode and no answers
    Reply(Request, u16, &'static str),
    /// An allowed name, type A: resolve it, then `finish`
    Resolve(Request, String),
}

/// The names answered are those of `allow_domains` and the hosts of `allow_tcp` and
/// `allow_private`.
pub fn plan(query: &[u8], rules: &RuleSet) -> Plan {
    let Ok(req) = wire::parse(query) else {
        return Plan::Drop;
    };
    if wire::opcode(req.flags) != 0 {
        return Plan::Reply(req, NOTIMP, "not a standard query");
    }
    if req.question.qclass != CLASS_IN {
        return Plan::Reply(req, REFUSED, "class is not IN");
    }
    let text = wire::name_text(&req.question.labels);
    let Some(name) = normalize_host(&text).filter(|n| rules.resolves(n)) else {
        return Plan::Reply(req, NXDOMAIN, "not in allow_domains");
    };
    if req.question.qtype != TYPE_A {
        // the name exists, but the gateway hands out IPv4 only: AAAA and the rest are empty
        return Plan::Reply(req, NOERROR, "allowed, not type A");
    }
    Plan::Resolve(req, name)
}

/// The reply once the upstream answered, and the addresses given (to remember which names the
/// tenant was told about). Those `may` says no to (`RuleSet::may_reach`) are dropped first; when
/// none is left the name gets NXDOMAIN.
pub fn finish(
    req: &Request,
    upstream: Option<Upstream>,
    may: impl Fn(Ipv4Addr) -> bool,
) -> (Vec<u8>, Vec<Ipv4Addr>, &'static str) {
    match upstream {
        None | Some(Upstream::Failed(_)) => {
            (wire::reply(req, SERVFAIL, &[]), vec![], "upstream failed")
        }
        Some(Upstream::NxDomain) => (wire::reply(req, NXDOMAIN, &[]), vec![], "upstream NXDOMAIN"),
        Some(Upstream::Addresses(all)) => {
            let had = !all.is_empty();
            let kept: Vec<(Ipv4Addr, u32)> = all
                .into_iter()
                .filter(|(ip, _)| may(*ip))
                .map(|(ip, ttl)| (ip, ttl.clamp(1, MAX_TTL)))
                .collect();
            if kept.is_empty() && had {
                return (
                    wire::reply(req, NXDOMAIN, &[]),
                    vec![],
                    "points at a refused address",
                );
            }
            let ips = kept.iter().map(|(ip, _)| *ip).collect();
            (wire::reply(req, NOERROR, &kept), ips, "allowed")
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use crate::wire::tests::q;
    use sekimore_gw_core::{AddressFilter, AllowList, Layer, PrivateHost};

    fn allow() -> RuleSet {
        let l = AllowList::parse(&["pypi.org", "*.example.com"]).unwrap();
        RuleSet::flat(l, vec![("git.example".into(), 22)])
    }

    fn rcode(b: &[u8]) -> u16 {
        u16::from(b[3] & 0x0F)
    }

    #[test]
    fn allowed_a_resolves_others_get_nxdomain() {
        match plan(&q(&[b"PyPI", b"org"], 1), &allow()) {
            Plan::Resolve(_, n) => assert_eq!(n, "pypi.org"),
            p => panic!("{p:?}"),
        }
        assert!(matches!(
            plan(&q(&[b"a", b"example", b"com"], 1), &allow()),
            Plan::Resolve(..)
        ));
        for labels in [
            &[&b"evil"[..], b"example"][..],
            &[b"example", b"com"],
            &[b"pypi", b"org", b"evil"],
        ] {
            assert!(
                matches!(plan(&q(labels, 1), &allow()), Plan::Reply(_, NXDOMAIN, _)),
                "{labels:?}"
            );
        }
        // a label holding a dot does not turn into an allowed name
        assert!(matches!(
            plan(&q(&[b"pypi.org"], 1), &allow()),
            Plan::Reply(_, NXDOMAIN, _)
        ));
        assert!(matches!(plan(&[1, 2, 3], &allow()), Plan::Drop));
    }

    #[test]
    fn allow_tcp_names_are_answered_exactly() {
        assert!(matches!(
            plan(&q(&[b"git", b"example"], 1), &allow()),
            Plan::Resolve(..)
        ));
        for labels in [
            &[&b"a"[..], b"git", b"example"][..],
            &[b"xgit", b"example"],
            &[b"git", b"example", b"x"],
        ] {
            assert!(
                matches!(plan(&q(labels, 1), &allow()), Plan::Reply(_, NXDOMAIN, _)),
                "{labels:?}"
            );
        }
    }

    #[test]
    fn aaaa_for_an_allowed_name_is_empty_not_nxdomain() {
        assert!(matches!(
            plan(&q(&[b"pypi", b"org"], 28), &allow()),
            Plan::Reply(_, NOERROR, _)
        ));
        assert!(matches!(
            plan(&q(&[b"evil", b"org"], 28), &allow()),
            Plan::Reply(_, NXDOMAIN, _)
        ));
    }

    #[test]
    fn other_opcodes_and_classes() {
        let mut v = q(&[b"pypi", b"org"], 1);
        v[2] |= 0x28; // opcode 5 (UPDATE)
        assert!(matches!(plan(&v, &allow()), Plan::Reply(_, NOTIMP, _)));
        let mut v = q(&[b"pypi", b"org"], 1);
        let n = v.len();
        v[n - 1] = 3; // class CH
        assert!(matches!(plan(&v, &allow()), Plan::Reply(_, REFUSED, _)));
    }

    #[test]
    fn refused_addresses_are_never_answered() {
        let Plan::Resolve(req, _) = plan(&q(&[b"pypi", b"org"], 1), &allow()) else {
            panic!()
        };
        let (f, rules) = (AddressFilter::default(), allow());
        let f = |ip| rules.may_reach(&f, "pypi.org", None, ip);
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let (b, ips, _) = finish(
            &req,
            Some(Upstream::Addresses(vec![
                (ip("10.0.0.5"), 60),
                (ip("198.51.100.10"), 9999),
            ])),
            f,
        );
        assert_eq!(rcode(&b), NOERROR);
        assert_eq!(ips, [ip("198.51.100.10")]);
        // the TTL is capped
        assert_eq!(&b[b.len() - 10..b.len() - 6], &MAX_TTL.to_be_bytes());
        let (b, ips, why) = finish(
            &req,
            Some(Upstream::Addresses(vec![(ip("169.254.169.254"), 60)])),
            f,
        );
        assert_eq!(
            (rcode(&b), ips.len(), why),
            (NXDOMAIN, 0, "points at a refused address")
        );
        let (b, _, _) = finish(&req, Some(Upstream::Addresses(vec![])), f);
        assert_eq!(rcode(&b), NOERROR);
        assert_eq!(
            rcode(&finish(&req, Some(Upstream::NxDomain), f).0),
            NXDOMAIN
        );
        assert_eq!(rcode(&finish(&req, None, f).0), SERVFAIL);
    }

    #[test]
    fn of_a_private_host_only_what_is_in_its_range() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let rules = RuleSet::new(
            vec![Layer {
                add_private: vec![PrivateHost::new("git.example", "10.20.0.0/16", None).unwrap()],
                ..Layer::default()
            }],
            AllowList::default(),
        );
        let Plan::Resolve(req, name) = plan(&q(&[b"git", b"example"], 1), &rules) else {
            panic!()
        };
        let f = AddressFilter::default();
        let ask = |all: &[&str]| {
            let all = all.iter().map(|a| (ip(a), 60)).collect();
            let may = |ip| rules.may_reach(&f, &name, None, ip);
            let (b, ips, _) = finish(&req, Some(Upstream::Addresses(all)), may);
            (rcode(&b), ips)
        };
        assert_eq!(ask(&["10.20.1.1"]), (NOERROR, vec![ip("10.20.1.1")]));
        assert_eq!(
            ask(&["10.21.1.1", "10.20.1.1", "198.51.100.1", "127.0.0.1"]),
            (NOERROR, vec![ip("10.20.1.1")])
        );
        for a in ["10.21.1.1", "198.51.100.1", "127.0.0.1"] {
            assert_eq!(ask(&[a]), (NXDOMAIN, vec![]), "{a}");
        }
        // a name below it is another name
        assert!(matches!(
            plan(&q(&[b"x", b"git", b"example"], 1), &rules),
            Plan::Reply(_, NXDOMAIN, _)
        ));
    }
}
