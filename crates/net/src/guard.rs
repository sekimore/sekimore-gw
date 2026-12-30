//! The built-in wire guard: nftables tables and sysctls in the tenant's namespace.
//!
//! The wire has exactly one peer. Before `lan0` goes up the guard makes sure the gateway hears
//! that peer only: one source MAC, one source IPv4 address, ARP only for that pair, no DHCP, no
//! IPv6 at all, and nothing addressed to the gateway itself but DNS, redirected egress and requests for signatures. There
//! is no setting that turns it off.

use sekimore_gw_config::Tenant;

pub const TABLE: &str = "sekimore_guard";
/// Where redirected egress TCP arrives, on the tenant's own address.
pub const EGRESS_PORT: u16 = 15001;
pub const DNS_PORT: u16 = 53;
/// Where git in the zone has its commits signed. Closed unless the tenant's rules turn it on.
pub const SIGNING_PORT: u16 = 15002;

/// The counters of the netdev table, in the order the ingress rules use them.
pub const INGRESS_COUNTERS: &[&str] = &[
    "mac_bad",
    "arp_ok",
    "arp_bad",
    "dhcp",
    "ip_src_bad",
    "ip_ok",
    "ipv6",
    "other",
];

/// sysctls written inside the namespace, before the interface goes up. `lan0` must exist.
pub const SYSCTLS: &[(&str, &str)] = &[
    ("ipv6/conf/all/disable_ipv6", "1"),
    ("ipv6/conf/default/disable_ipv6", "1"),
    ("ipv6/conf/lan0/disable_ipv6", "1"),
    ("ipv6/conf/all/accept_ra", "0"),
    ("ipv6/conf/default/accept_ra", "0"),
    ("ipv6/conf/lan0/accept_ra", "0"),
    ("ipv4/ip_forward", "0"),
    ("ipv4/conf/all/rp_filter", "1"),
    ("ipv4/conf/lan0/rp_filter", "1"),
    ("ipv4/conf/all/arp_ignore", "1"),
    ("ipv4/conf/lan0/arp_ignore", "1"),
    ("ipv4/conf/all/arp_announce", "2"),
    ("ipv4/conf/lan0/arp_announce", "2"),
    // a gratuitous ARP when lan0 comes up, so a peer that asked before is answered at once
    ("ipv4/conf/lan0/arp_notify", "1"),
    ("ipv4/conf/lan0/accept_redirects", "0"),
    ("ipv4/conf/lan0/send_redirects", "0"),
];

/// The whole ruleset for one tenant, for one `nft -f` run: both tables are replaced at once
/// (the `table X` + `delete table X` idiom makes the delete succeed on a first load), so there is
/// never a moment with half a guard.
pub fn ruleset(t: &Tenant) -> String {
    let (me, peer, peer_mac) = (t.address, t.peer_address, t.peer_mac);
    format!(
        r#"table netdev {TABLE}
delete table netdev {TABLE}
table netdev {TABLE} {{
  counter mac_bad {{}}
  counter arp_ok {{}}
  counter arp_bad {{}}
  counter dhcp {{}}
  counter ip_src_bad {{}}
  counter ip_ok {{}}
  counter ipv6 {{}}
  counter other {{}}
  chain in {{
    type filter hook ingress device "lan0" priority -500; policy drop;
    ether saddr != {peer_mac} counter name mac_bad drop
    ether type arp arp htype 1 arp ptype ip arp hlen 6 arp plen 4 arp saddr ether {peer_mac} arp saddr ip {peer} counter name arp_ok accept
    ether type arp counter name arp_bad drop
    ether type ip ip protocol udp udp sport {{ 67, 68 }} counter name dhcp drop
    ether type ip ip protocol udp udp dport {{ 67, 68 }} counter name dhcp drop
    ether type ip ip saddr != {peer} counter name ip_src_bad drop
    ether type ip counter name ip_ok accept
    ether type ip6 counter name ipv6 drop
    counter name other drop
  }}
}}
table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
  counter in_drop {{}}
  counter out_drop {{}}
  counter fwd_drop {{}}
  chain pre {{
    type nat hook prerouting priority dstnat; policy accept;
    iifname "lan0" ip daddr != {me} meta l4proto tcp redirect to :{EGRESS_PORT}
  }}
  chain input {{
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    iifname "lan0" ip saddr {peer} ip daddr {me} udp dport {DNS_PORT} accept
    iifname "lan0" ip saddr {peer} ip daddr {me} tcp dport {DNS_PORT} accept
    iifname "lan0" ip saddr {peer} ip daddr {me} tcp dport {EGRESS_PORT} ct status dnat accept
    iifname "lan0" ip saddr {peer} ip daddr {me} tcp dport {SIGNING_PORT} accept
    iifname "lan0" ip saddr {peer} ip daddr {me} icmp type echo-request accept
    counter name in_drop drop
  }}
  chain forward {{
    type filter hook forward priority filter; policy drop;
    counter name fwd_drop drop
  }}
  chain output {{
    type filter hook output priority filter; policy drop;
    oifname "lo" accept
    oifname "lan0" ip saddr {me} ip daddr {peer} accept
    counter name out_drop drop
  }}
}}
"#
    )
}

/// `name packets` for every counter of both tables, from `nft -j list counters` output.
pub fn parse_counters(json: &str) -> Vec<(String, u64)> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let Some(items) = v.get("nftables").and_then(|n| n.as_array()) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|i| i.get("counter"))
        .filter(|c| c.get("table").and_then(|t| t.as_str()) == Some(TABLE))
        .filter_map(|c| {
            Some((
                c.get("name")?.as_str()?.to_string(),
                c.get("packets")?.as_u64()?,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn tenant() -> Tenant {
        sekimore_gw_config::parse(
            r#"
mode: standalone
tenants:
  - name: a
    mac: "02:00:5e:10:01:01"
    address: 10.100.1.1/24
    peer: { mac: "02:00:5e:10:01:02", address: 10.100.1.2 }
"#,
        )
        .unwrap()
        .tenants
        .remove(0)
    }

    #[test]
    fn ruleset_pins_the_peer_and_has_no_api() {
        let r = ruleset(&tenant());
        assert!(r.contains("ether saddr != 02:00:5e:10:01:02 counter name mac_bad drop"));
        assert!(r.contains("arp saddr ether 02:00:5e:10:01:02 arp saddr ip 10.100.1.2"));
        assert!(r.contains("ip saddr != 10.100.1.2 counter name ip_src_bad drop"));
        assert!(r.contains("ether type ip6 counter name ipv6 drop"));
        assert!(r.contains("udp sport { 67, 68 }"));
        assert!(r.contains("ip daddr != 10.100.1.1 meta l4proto tcp redirect to :15001"));
        assert!(r.contains("oifname \"lan0\" ip saddr 10.100.1.1 ip daddr 10.100.1.2 accept"));
        // the input chain accepts DNS, redirected egress, signatures and ping, nothing else
        let input = r
            .split("chain input")
            .nth(1)
            .unwrap()
            .split("chain forward")
            .next()
            .unwrap();
        let accepts: Vec<_> = input.lines().filter(|l| l.ends_with("accept")).collect();
        assert_eq!(accepts.len(), 6, "{accepts:?}");
        assert!(!r.contains("8080"));
        // every counter the rules name is declared
        for c in INGRESS_COUNTERS {
            assert!(r.contains(&format!("counter {c} {{}}")), "{c}");
        }
        // both tables replaced in the same file
        assert_eq!(r.matches("delete table").count(), 2);
    }

    #[test]
    fn counters_from_nft_json() {
        let j = r#"{"nftables":[{"metainfo":{"version":"1.1.3"}},
          {"counter":{"family":"netdev","name":"mac_bad","table":"sekimore_guard","handle":1,"packets":3,"bytes":180}},
          {"counter":{"family":"inet","name":"in_drop","table":"sekimore_guard","handle":2,"packets":0,"bytes":0}},
          {"counter":{"family":"inet","name":"x","table":"other","handle":2,"packets":9,"bytes":0}}]}"#;
        assert_eq!(
            parse_counters(j),
            [("mac_bad".to_string(), 3), ("in_drop".to_string(), 0)]
        );
        assert!(parse_counters("not json").is_empty());
    }
}
