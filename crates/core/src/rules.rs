//! A tenant's rules in effect: a base, differences on top of it, and the ceiling.
//!
//! Each layer first removes from what the layers below allow, then adds. The ceiling is judged
//! last and wins. All of it is judged per name, not per entry: with `.example.com` allowed and
//! `x.example.com` removed or denied, `x.example.com` is refused and the rest still passes.

use crate::domain::AllowList;

/// One layer. The base is a layer that only adds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layer {
    /// Names taken away, for TLS and HTTP as well as for TCP to them on any port
    pub remove: AllowList,
    pub remove_tcp: Vec<(String, u16)>,
    pub add: AllowList,
    pub add_tcp: Vec<(String, u16)>,
}

/// The rules in effect. The default allows nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSet {
    layers: Vec<Layer>,
    /// The ceiling: names no layer can open, on any port
    deny: AllowList,
    /// `(name, port)` pairs in effect, worked out once
    tcp: Vec<(String, u16)>,
}

impl RuleSet {
    pub fn new(layers: Vec<Layer>, deny: AllowList) -> RuleSet {
        let mut tcp: Vec<(String, u16)> = Vec::new();
        for l in &layers {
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
        RuleSet { layers, deny, tcp }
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

    /// TLS and HTTP to `name`, which must be normalized (`normalize_host`).
    pub fn allows_name(&self, name: &str) -> bool {
        !self.deny.allows_normalized(name)
            && self.layers.iter().fold(false, |ok, l| {
                (ok && !l.remove.allows_normalized(name)) || l.add.allows_normalized(name)
            })
    }

    /// The entry that allows `name` (normalized) for DNS: the narrowest of the last layer that
    /// adds it, or a `host:port`.
    pub fn rule_for(&self, name: &str) -> Option<String> {
        if self.allows_name(name) {
            let of = |l: &Layer| {
                let all = l.add.patterns().iter().filter(|p| p.matches(name));
                all.max_by_key(|p| p.base().len()).map(|p| p.to_string())
            };
            return self.layers.iter().rev().find_map(of);
        }
        let tcp = self.tcp.iter().find(|(h, _)| h == name);
        tcp.map(|(h, p)| format!("{h}:{p}"))
    }

    /// The `(name, port)` pairs in effect.
    pub fn tcp(&self) -> &[(String, u16)] {
        &self.tcp
    }

    pub fn allows_tcp(&self, name: &str, port: u16) -> bool {
        self.tcp.iter().any(|(h, p)| h == name && *p == port)
    }

    /// Whether the tenant's DNS answers for `name`.
    pub fn resolves(&self, name: &str) -> bool {
        self.allows_name(name) || self.is_tcp_name(name)
    }

    /// Whether `name` is judged by the address the tenant's DNS gave for it.
    pub fn is_tcp_name(&self, name: &str) -> bool {
        self.tcp.iter().any(|(h, _)| h == name)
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
            assert_eq!(r.rule_for(name).as_deref(), want);
        }
        let r = RuleSet::new(vec![base, own], AllowList::default());
        assert_eq!(
            r.rule_for("a.b.example.com").as_deref(),
            Some("*.example.com")
        );
        assert_eq!(r.rule_for("example.com").as_deref(), Some(".example.com"));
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
