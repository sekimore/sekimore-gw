//! Whether an address the gateway resolved may be reached: an allowed name is not an allowed
//! destination. DNS answers and egress connections pointing into these ranges are refused.

use std::net::Ipv4Addr;

use crate::private::RANGES;

/// IPv4 ranges no rule opens, besides the private ones (`private::RANGES`), which a rule for one
/// host can. The gateway is IPv4-only, so IPv6 answers are never used at all.
pub const NEVER: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    // link-local, with the metadata address of most clouds
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    // the metadata address of one that has it in a private range
    (Ipv4Addr::new(100, 100, 100, 200), 32),
    // IETF protocol assignments and benchmarking
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    // multicast, reserved and broadcast
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// What an address is to the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// For every allowed name
    Public,
    /// Only for a name with a rule for a range it is in (`PrivateHost`)
    Private,
    /// For no name
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressFilter {
    never: Vec<(Ipv4Addr, u8)>,
    private: Vec<(Ipv4Addr, u8)>,
    /// Networks the gateway is on itself. What is private in them is never opened: there are the
    /// zones, and what the machine it runs on has for it
    own: Vec<(Ipv4Addr, u8)>,
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.min(32)))
    }
}

/// Whether all of `inner` is in `outer`.
pub fn covers(outer: (Ipv4Addr, u8), inner: (Ipv4Addr, u8)) -> bool {
    let m = mask(outer.1);
    outer.1 <= inner.1 && u32::from(outer.0) & m == u32::from(inner.0) & m
}

impl Default for AddressFilter {
    fn default() -> Self {
        AddressFilter::with_extra(&[], &[])
    }
}

impl AddressFilter {
    /// These alone, for no name.
    pub fn new(never: &[(Ipv4Addr, u8)]) -> AddressFilter {
        AddressFilter {
            never: never.to_vec(),
            private: Vec::new(),
            own: Vec::new(),
        }
    }

    /// The built-in ranges and `never` (the operator's `deny`, the host's own addresses). `own`:
    /// the networks of the gateway and the zones.
    pub fn with_extra(never: &[(Ipv4Addr, u8)], own: &[(Ipv4Addr, u8)]) -> AddressFilter {
        AddressFilter {
            never: NEVER.iter().chain(never).copied().collect(),
            private: RANGES.to_vec(),
            own: own.to_vec(),
        }
    }

    pub fn standing(&self, ip: Ipv4Addr) -> Standing {
        let is_in = |l: &[(Ipv4Addr, u8)]| l.iter().any(|n| covers(*n, (ip, 32)));
        if is_in(&self.never) {
            Standing::Never
        } else if !is_in(&self.private) {
            Standing::Public
        } else if is_in(&self.own) {
            Standing::Never
        } else {
            Standing::Private
        }
    }
}

/// `a.b.c.d/n` (or a bare address, as /32). The address must be the network's first one, so a
/// typo does not quietly cover more or less than meant.
pub fn parse_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (a, p) = match s.split_once('/') {
        Some((a, p)) => (
            a.parse::<Ipv4Addr>().ok()?,
            p.parse::<u8>().ok().filter(|p| *p <= 32)?,
        ),
        None => (s.parse::<Ipv4Addr>().ok()?, 32),
    };
    (u32::from(a) & !mask(p) == 0).then_some((a, p))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(f: &AddressFilter, ip: &str) -> Standing {
        f.standing(ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED))
    }

    #[test]
    fn a_private_address_can_be_opened_and_these_never() {
        let a = |s: &str| parse_cidr(s).unwrap_or((Ipv4Addr::UNSPECIFIED, 0));
        let f = AddressFilter::with_extra(
            &[a("10.9.0.0/16"), a("203.0.113.7")],
            &[
                a("10.100.1.0/24"),
                a("192.168.127.0/24"),
                a("198.51.100.0/24"),
            ],
        );
        for (ip, want) in [
            ("10.20.0.5", Standing::Private),
            ("172.16.0.1", Standing::Private),
            ("192.168.1.1", Standing::Private),
            ("100.64.0.1", Standing::Private),
            // the operator's own
            ("10.9.1.1", Standing::Never),
            ("203.0.113.7", Standing::Never),
            // the zones, and what the machine has for the gateway
            ("10.100.1.2", Standing::Never),
            ("192.168.127.254", Standing::Never),
            // a neighbour at a public address is like any other
            ("198.51.100.9", Standing::Public),
            ("127.0.0.1", Standing::Never),
            ("169.254.169.254", Standing::Never),
            ("100.100.100.200", Standing::Never),
            ("192.0.0.192", Standing::Never),
            ("198.18.0.1", Standing::Never),
            ("224.0.0.1", Standing::Never),
            ("255.255.255.255", Standing::Never),
            ("0.0.0.0", Standing::Never),
        ] {
            assert_eq!(of(&f, ip), want, "{ip}");
        }
    }

    #[test]
    fn refuses_private_loopback_link_local_and_allows_public() {
        let f = AddressFilter::default();
        for ip in [
            "169.254.169.254",
            "127.0.0.1",
            "0.0.0.0",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert_ne!(of(&f, ip), Standing::Public, "{ip}");
        }
        for ip in [
            "93.184.216.34",
            "192.0.2.1",
            "198.51.100.10",
            "203.0.113.5",
            "172.15.255.255",
            "172.32.0.0",
            "100.128.0.0",
            "9.255.255.255",
            "11.0.0.0",
        ] {
            assert_eq!(of(&f, ip), Standing::Public, "{ip}");
        }
    }
}
