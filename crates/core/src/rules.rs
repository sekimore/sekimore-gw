//! A tenant's rules in effect: a base, differences on top of it, and the ceiling.
//!
//! Each layer first removes from what the layers below allow, then adds. The ceiling is judged
//! last and wins. All of it is judged per name, not per entry: with `.example.com` allowed and
//! `x.example.com` removed or denied, `x.example.com` is refused and the rest still passes.

use std::net::Ipv4Addr;

use crate::addr::{AddressFilter, Standing, covers};
use crate::domain::AllowList;
use crate::private::PrivateHost;

/// One layer. The base is a layer that only adds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layer {
    /// Names taken away, for TLS and HTTP as well as for TCP to them on any port
    pub remove: AllowList,
    pub remove_tcp: Vec<(String, u16)>,
    pub add: AllowList,
    pub add_tcp: Vec<(String, u16)>,
    pub add_private: Vec<PrivateHost>,
}

/// The rules in effect. The default allows nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSet {
    layers: Vec<Layer>,
    /// The ceiling: names no layer can open, on any port
    deny: AllowList,
    /// `(name, port)` pairs in effect, worked out once
    tcp: Vec<(String, u16)>,
    /// The hosts at private addresses in effect, worked out once
    private: Vec<PrivateHost>,
}

impl RuleSet {
    pub fn new(layers: Vec<Layer>, deny: AllowList) -> RuleSet {
        let mut tcp: Vec<(String, u16)> = Vec::new();
        let mut private: Vec<PrivateHost> = Vec::new();
        for l in &layers {
            for (h, port) in &l.remove_tcp {
                let of_host = private.iter_mut().filter(|e| e.host() == h);
                of_host.for_each(|e| e.drop_port(*port));
            }
            private.retain(|e| !e.ports().is_empty() && !l.remove.allows_normalized(e.host()));
            for e in &l.add_private {
                if !private.contains(e) {
                    private.push(e.clone());
                }
            }
            tcp.retain(|(h, p)| {
                !l.remove.allows_normalized(h) && !l.remove_tcp.contains(&(h.clone(), *p))
            });
            for e in &l.add_tcp {
                if !tcp.contains(e) {
                    tcp.push(e.clone());
                }
            }
        }
        tcp.retain(|(h, _)| !deny.allows_normalized(h));
        private.retain(|e| !deny.allows_normalized(e.host()));
        RuleSet {
            layers,
            deny,
            tcp,
            private,
        }
    }

    /// The same with no host at a private address.
    #[must_use]
    pub fn without_private(mut self) -> RuleSet {
        self.private.clear();
        for l in &mut self.layers {
            l.add_private.clear();
        }
        self
    }

    /// One flat list, as a standalone tenant's section of the configuration file has it.
    pub fn flat(allow: AllowList, allow_tcp: Vec<(String, u16)>) -> RuleSet {
        let base = Layer {
            add: allow,
            add_tcp: allow_tcp,
            ..Layer::default()
        };
        RuleSet::new(vec![base], AllowList::default())
    }

    /// TLS or HTTP to `name`, which must be normalized (`normalize_host`). At which addresses:
    /// `may_reach`.
    pub fn allows_name(&self, name: &str) -> bool {
        self.allows_public_name(name) || self.private_of(name).any(PrivateHost::is_web)
    }

    /// The same, by `allow_domains`: at public addresses.
    pub fn allows_public_name(&self, name: &str) -> bool {
        !self.deny.allows_normalized(name)
            && self.layers.iter().fold(false, |ok, l| {
                (ok && !l.remove.allows_normalized(name)) || l.add.allows_normalized(name)
            })
    }

    /// The entry that allows `name` (normalized), at `port` or, for DNS, at any: the narrowest of
    /// the last layer that adds it, a `host:port`, or the first one for a private range.
    pub fn rule_for(&self, name: &str, port: Option<u16>) -> Option<String> {
        let web = port.is_none_or(|p| matches!(p, 80 | 443));
        if web && self.allows_public_name(name) {
            let of = |l: &Layer| {
                let all = l.add.patterns().iter().filter(|p| p.matches(name));
                all.max_by_key(|p| p.base().len()).map(|p| p.to_string())
            };
            return self.layers.iter().rev().find_map(of);
        }
        let is = |p: &u16| port.is_none_or(|port| port == *p);
        let tcp = self.tcp.iter().find(|(h, p)| h == name && is(p));
        let mut private = self.private_of(name).filter(|e| e.ports().iter().any(is));
        tcp.map(|(h, p)| format!("{h}:{p}"))
            .or_else(|| private.next().map(ToString::to_string))
    }

    /// The `(name, port)` pairs in effect, without those at private addresses.
    pub fn tcp(&self) -> &[(String, u16)] {
        &self.tcp
    }

    pub fn allows_tcp(&self, name: &str, port: u16) -> bool {
        self.allows_public_tcp(name, port)
            || self.private_of(name).any(|e| e.ports().contains(&port))
    }

    /// The same, by `allow_tcp`: at public addresses.
    pub fn allows_public_tcp(&self, name: &str, port: u16) -> bool {
        self.tcp.iter().any(|(h, p)| h == name && *p == port)
    }

    /// Whether anything at `port` of `name` is allowed. At which addresses: `may_reach`.
    pub fn allows(&self, name: &str, port: u16) -> bool {
        self.allows_public(name, port) || self.private_of(name).any(|e| e.ports().contains(&port))
    }

    fn allows_public(&self, name: &str, port: u16) -> bool {
        match port {
            80 | 443 => self.allows_public_name(name),
            _ => self.allows_public_tcp(name, port),
        }
    }

    fn private_of(&self, name: &str) -> impl Iterator<Item = &PrivateHost> {
        self.private.iter().filter(move |e| e.host() == name)
    }

    /// The hosts at private addresses in effect.
    pub fn private(&self) -> &[PrivateHost] {
        &self.private
    }

    /// Whether `name` has an entry for a private range.
    pub fn names_private(&self, name: &str) -> bool {
        self.private_of(name).next().is_some()
    }

    /// Whether all of `range` is open for `name` at `port`, by one entry.
    pub fn opens_range(&self, name: &str, port: u16, range: (Ipv4Addr, u8)) -> bool {
        self.private_of(name)
            .any(|e| e.ports().contains(&port) && covers(e.range(), range))
    }

    /// Whether `ip` is an address `name` may be reached at, or answered with (`port` None). That
    /// the name itself is allowed there is asked before (`allows`, `resolves`), as a handler also
    /// goes to hosts that its own rule names.
    pub fn may_reach(
        &self,
        filter: &AddressFilter,
        name: &str,
        port: Option<u16>,
        ip: Ipv4Addr,
    ) -> bool {
        match filter.standing(ip) {
            Standing::Never => false,
            // a name with a private range alone is not open anywhere else
            Standing::Public => match port {
                Some(p) => self.allows_public(name, p) || !self.names_private(name),
                None => {
                    let tcp = self.tcp.iter().any(|(h, _)| h == name);
                    tcp || self.allows_public_name(name) || !self.names_private(name)
                }
            },
            Standing::Private => self
                .private_of(name)
                .any(|e| e.has(ip) && port.is_none_or(|p| e.ports().contains(&p))),
        }
    }

    /// Before the name is known: whether a zone may connect to `ip` at `port` for any name.
    pub fn any_reaches(&self, filter: &AddressFilter, port: u16, ip: Ipv4Addr) -> bool {
        match filter.standing(ip) {
            Standing::Never => false,
            Standing::Public => true,
            Standing::Private => self
                .private
                .iter()
                .any(|e| e.has(ip) && e.ports().contains(&port)),
        }
    }

    /// Whether the tenant's DNS answers for `name`.
    pub fn resolves(&self, name: &str) -> bool {
        self.allows_name(name) || self.is_tcp_name(name) || self.names_private(name)
    }

    /// Whether `name` is judged by the address the tenant's DNS gave for it.
    pub fn is_tcp_name(&self, name: &str) -> bool {
        self.tcp.iter().any(|(h, _)| h == name)
            || self.private_of(name).any(|e| e.ports().contains(&22))
    }

    /// How many `allow_domains` entries and `(name, port)` pairs there are, for display.
    pub fn counts(&self) -> (usize, usize) {
        (
            self.layers.iter().map(|l| l.add.len()).sum(),
            self.tcp.len(),
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn l(e: &[&str]) -> AllowList {
        AllowList::parse(e).unwrap()
    }

    fn tcp(h: &str) -> Vec<(String, u16)> {
        vec![(h.to_string(), 22)]
    }

    #[test]
    fn the_default_allows_nothing() {
        let r = RuleSet::default();
        assert!(!r.allows_name("a.example") && !r.resolves("a.example"));
        assert!(!r.allows_tcp("a.example", 22));
    }

    fn private(h: &str, range: &str, ports: &[u16]) -> PrivateHost {
        PrivateHost::new(h, range, Some(ports)).unwrap()
    }

    #[test]
    fn a_private_address_needs_its_name_its_range_and_its_port() {
        let base = Layer {
            add: l(&["pypi.org", "both.example"]),
            add_tcp: tcp("ssh.example"),
            add_private: vec![
                private("git.example", "10.20.0.0/16", &[80, 443]),
                private("git.example", "10.30.0.0/24", &[443]),
                private("both.example", "10.20.0.0/16", &[443]),
                private("ssh.example", "10.20.0.0/16", &[22]),
            ],
            ..Layer::default()
        };
        let r = RuleSet::new(vec![base], AllowList::default());
        let f = AddressFilter::with_extra(&[], &[(Ipv4Addr::new(10, 20, 9, 0), 24)]);
        for (name, port, ip, want) in [
            ("git.example", 443, "10.20.1.1", true),
            ("git.example", 80, "10.20.1.1", true),
            ("git.example", 22, "10.20.1.1", false),
            ("git.example", 443, "10.30.0.1", true),
            ("git.example", 80, "10.30.0.1", false),
            ("git.example", 443, "10.21.0.1", false),
            // the name is open nowhere else
            ("git.example", 443, "198.51.100.1", false),
            // an allowed name alone opens no private address
            ("pypi.org", 443, "10.20.1.1", false),
            ("pypi.org", 443, "198.51.100.1", true),
            ("both.example", 443, "10.20.1.1", true),
            ("both.example", 443, "198.51.100.1", true),
            ("both.example", 80, "10.20.1.1", false),
            ("both.example", 80, "198.51.100.1", true),
            ("ssh.example", 22, "10.20.1.1", true),
            ("ssh.example", 22, "198.51.100.1", true),
            ("ssh.example", 443, "10.20.1.1", false),
            // the gateway's own network, inside the range
            ("git.example", 443, "10.20.9.1", false),
            ("git.example", 443, "127.0.0.1", false),
        ] {
            let ip: Ipv4Addr = ip.parse().unwrap();
            let got = r.allows(name, port) && r.may_reach(&f, name, Some(port), ip);
            assert_eq!(got, want, "{name}:{port} at {ip}");
        }
        let any = |port, ip: &str| r.any_reaches(&f, port, ip.parse().unwrap());
        assert!(any(443, "10.20.1.1") && any(22, "10.20.1.1") && any(443, "198.51.100.1"));
        assert!(!any(80, "10.30.0.1") && !any(443, "10.40.0.1") && !any(443, "10.20.9.1"));
        assert_eq!(
            r.rule_for("git.example", None).as_deref(),
            Some("git.example in 10.20.0.0/16")
        );
        assert_eq!(
            r.rule_for("both.example", None).as_deref(),
            Some("both.example")
        );
        assert_eq!(r.rule_for("git.example", Some(8443)), None);
    }

    #[test]
    fn a_private_host_is_removed_and_denied_like_a_name() {
        let base = Layer {
            add_private: vec![private("git.example", "10.20.0.0/16", &[22, 443])],
            ..Layer::default()
        };
        let less = |remove, remove_tcp| Layer {
            remove,
            remove_tcp,
            ..Layer::default()
        };
        let set = |l: Layer, deny| RuleSet::new(vec![base.clone(), l], deny);
        let none = AllowList::default;
        assert!(set(less(none(), vec![]), none()).allows_name("git.example"));
        let r = set(less(l(&[".git.example"]), vec![]), none());
        assert!(!r.resolves("git.example") && r.private().is_empty());
        let r = set(less(none(), tcp("git.example")), none());
        assert!(!r.allows_tcp("git.example", 22) && r.allows("git.example", 443));
        assert!(!set(Layer::default(), l(&["git.example"])).resolves("git.example"));
        let r = set(Layer::default(), none()).without_private();
        assert!(!r.resolves("git.example"));
    }

    #[test]
    fn a_layer_removes_from_below_and_then_adds() {
        let base = Layer {
            add: l(&[".example.com", "pypi.org"]),
            add_tcp: tcp("git.example.com"),
            ..Layer::default()
        };
        let diff = Layer {
            remove: l(&[".example.com"]),
            add: l(&["api.example.com"]),
            ..Layer::default()
        };
        let r = RuleSet::new(vec![base.clone(), diff.clone()], AllowList::default());
        assert!(r.allows_name("pypi.org") && r.allows_name("api.example.com"));
        assert!(!r.allows_name("www.example.com"));
        // a name removed is removed for every port
        assert!(!r.allows_tcp("git.example.com", 22) && !r.resolves("git.example.com"));
        // a later layer can remove what an earlier one added, and add what it removed
        let own = Layer {
            remove: l(&["api.example.com"]),
            add: l(&["www.example.com"]),
            ..Layer::default()
        };
        let r = RuleSet::new(vec![base, diff, own], AllowList::default());
        assert!(!r.allows_name("api.example.com") && r.allows_name("www.example.com"));
    }

    #[test]
    fn the_entry_that_allows_a_name() {
        let base = Layer {
            add: l(&[".example.com", ".b.example.com", "x.example"]),
            add_tcp: tcp("git.example"),
            ..Layer::default()
        };
        let own = Layer {
            add: l(&["*.example.com"]),
            ..Layer::default()
        };
        let r = RuleSet::new(vec![base.clone()], AllowList::default());
        for (name, want) in [
            ("a.b.example.com", Some(".b.example.com")),
            ("a.example.com", Some(".example.com")),
            ("x.example", Some("x.example")),
            ("git.example", Some("git.example:22")),
            ("other.example", None),
        ] {
            assert_eq!(r.rule_for(name, None).as_deref(), want);
        }
        let r = RuleSet::new(vec![base, own], AllowList::default());
        assert_eq!(
            r.rule_for("a.b.example.com", None).as_deref(),
            Some("*.example.com")
        );
        assert_eq!(
            r.rule_for("example.com", None).as_deref(),
            Some(".example.com")
        );
    }

    #[test]
    fn removing_one_port_leaves_the_name() {
        let base = Layer {
            add: l(&["git.example"]),
            add_tcp: tcp("git.example"),
            ..Layer::default()
        };
        let diff = Layer {
            remove_tcp: tcp("git.example"),
            ..Layer::default()
        };
        let r = RuleSet::new(vec![base, diff], AllowList::default());
        assert!(r.allows_name("git.example") && !r.allows_tcp("git.example", 22));
    }

    #[test]
    fn the_ceiling_wins_inside_a_wildcard_and_on_every_port() {
        let base = Layer {
            add: l(&[".example.com"]),
            add_tcp: tcp("gist.example.com"),
            ..Layer::default()
        };
        let own = Layer {
            add: l(&["gist.example.com"]),
            ..Layer::default()
        };
        let r = RuleSet::new(vec![base, own], l(&["gist.example.com"]));
        assert!(r.allows_name("www.example.com") && r.allows_name("example.com"));
        assert!(!r.allows_name("gist.example.com") && !r.resolves("gist.example.com"));
        assert!(!r.allows_tcp("gist.example.com", 22));
        assert_eq!(r.counts(), (2, 0));
    }
}
