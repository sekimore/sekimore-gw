//! Whether an address the gateway resolved may be reached: an allowed name is not an allowed
//! destination. DNS answers and egress connections pointing into these ranges are refused.

use std::net::Ipv4Addr;

/// IPv4 ranges a name may not resolve to. The gateway is IPv4-only, so IPv6 answers are never
/// used at all.
pub const DEFAULT_DENY: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    // multicast, reserved and broadcast
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressFilter {
    deny: Vec<(u32, u32)>,
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.min(32)))
    }
}

impl Default for AddressFilter {
    fn default() -> Self {
        AddressFilter::new(DEFAULT_DENY)
    }
}

impl AddressFilter {
    pub fn new(deny: &[(Ipv4Addr, u8)]) -> AddressFilter {
        AddressFilter {
            deny: deny
                .iter()
                .map(|(a, p)| (u32::from(*a) & mask(*p), mask(*p)))
                .collect(),
        }
    }

    pub fn is_denied(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        self.deny.iter().any(|(net, m)| v & m == *net)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            assert!(
                f.is_denied(ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED)),
                "{ip}"
            );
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
            assert!(
                !f.is_denied(ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED)),
                "{ip}"
            );
        }
    }
}
