//! A tenant's cache of resolved names, and the addresses it was told about.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub const MAX_ENTRIES: usize = 4096;
/// Names remembered per address (a CDN address serves many names; only `allow_tcp` names are
/// recorded at all).
pub const MAX_NAMES_PER_ADDRESS: usize = 8;

/// When a map is full: drop what expired, and everything if that does not free half. After
/// this the map is at most half full, so the scan runs at most once per MAX_ENTRIES / 2 adds.
fn make_room<V>(m: &mut HashMap<impl std::hash::Hash + Eq, V>, live: impl FnMut(&mut V) -> bool) {
    if m.len() < MAX_ENTRIES {
        return;
    }
    let mut live = live;
    m.retain(|_, v| live(v));
    if m.len() > MAX_ENTRIES / 2 {
        m.clear();
    }
}

#[derive(Debug, Default)]
pub struct Cache {
    names: HashMap<String, (Vec<Ipv4Addr>, Instant)>,
    /// address -> names the tenant was given it for, with when that stops counting
    given: HashMap<Ipv4Addr, Vec<(String, Instant)>>,
    /// The numbers of the stand-ins that belong to one name
    stand_ins: HashMap<String, u8>,
}

/// Addresses that are no host's (TEST-NET-1), for names only an upstream proxy knows the address
/// of. A zone connects to what its DNS says, and the gateway goes by the name.
fn stand_in(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, n)
}

impl Cache {
    /// The address a zone gets for a name whose own is not known. `alone`: no other name gets it,
    /// as the connection is judged by it. None when there are too many of those.
    pub fn stand_in(&mut self, name: &str, alone: bool) -> Option<Ipv4Addr> {
        if !alone {
            return Some(stand_in(1));
        }
        let next = u8::try_from(self.stand_ins.len() + 2).ok()?;
        let n = match self.stand_ins.get(name) {
            Some(n) => *n,
            None if next == u8::MAX => return None,
            None => next,
        };
        self.stand_ins.insert(name.into(), n);
        Some(stand_in(n))
    }

    /// The cached addresses and the seconds left of their TTL (at least 1).
    pub fn get(&mut self, name: &str, now: Instant) -> Option<(Vec<Ipv4Addr>, u32)> {
        match self.names.get(name) {
            Some((ips, exp)) if *exp > now => {
                let left = u32::try_from((*exp - now).as_secs())
                    .unwrap_or(u32::MAX)
                    .max(1);
                Some((ips.clone(), left))
            }
            Some(_) => {
                self.names.remove(name);
                None
            }
            None => None,
        }
    }

    pub fn put(&mut self, name: &str, ips: &[Ipv4Addr], ttl: Duration, now: Instant) {
        make_room(&mut self.names, |(_, e)| *e > now);
        self.names
            .insert(name.to_string(), (ips.to_vec(), now + ttl));
    }

    /// Remembers that the tenant was answered `ips` for `name`. The caller records only names
    /// that are judged by address (`allow_tcp`).
    pub fn record_given(&mut self, name: &str, ips: &[Ipv4Addr], ttl: Duration, now: Instant) {
        make_room(&mut self.given, |v| {
            v.retain(|(_, e)| *e > now);
            !v.is_empty()
        });
        for ip in ips {
            let v = self.given.entry(*ip).or_default();
            v.retain(|(n, e)| n != name && *e > now);
            if v.len() >= MAX_NAMES_PER_ADDRESS {
                v.remove(0);
            }
            v.push((name.to_string(), now + ttl));
        }
    }

    /// The names the tenant was answered `ip` for, still within their TTL.
    pub fn given_for(&self, ip: Ipv4Addr, now: Instant) -> Vec<String> {
        self.given
            .get(&ip)
            .map(|v| {
                v.iter()
                    .filter(|(_, e)| *e > now)
                    .map(|(n, _)| n.clone())
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn entries_expire() {
        let mut c = Cache::default();
        let t0 = Instant::now();
        let ip: Ipv4Addr = "198.51.100.10".parse().unwrap();
        c.put("a.example", &[ip], Duration::from_secs(10), t0);
        assert_eq!(
            c.get("a.example", t0 + Duration::from_secs(4)),
            Some((vec![ip], 6))
        );
        assert_eq!(
            c.get("a.example", t0 + Duration::from_millis(9500)),
            Some((vec![ip], 1))
        );
        assert_eq!(c.get("a.example", t0 + Duration::from_secs(10)), None);
        c.record_given("git.example", &[ip], Duration::from_secs(10), t0);
        assert_eq!(c.given_for(ip, t0), ["git.example"]);
        assert!(c.given_for(ip, t0 + Duration::from_secs(11)).is_empty());
        assert!(c.given_for("198.51.100.20".parse().unwrap(), t0).is_empty());
    }

    #[test]
    fn stand_ins() {
        let mut c = Cache::default();
        assert_eq!(
            c.stand_in("a.example", false),
            c.stand_in("b.example", false)
        );
        let mut seen = std::collections::HashSet::from([c.stand_in("a.example", false).unwrap()]);
        for i in 0..253 {
            assert!(seen.insert(c.stand_in(&format!("n{i}.example"), true).unwrap()));
        }
        assert_eq!(c.stand_in("one-more.example", true), None);
        assert_eq!(
            c.stand_in("n0.example", true),
            Some(Ipv4Addr::new(192, 0, 2, 2))
        );
    }

    #[test]
    fn bounded_per_address_and_in_all() {
        let mut c = Cache::default();
        let t0 = Instant::now();
        let ip: Ipv4Addr = "198.51.100.10".parse().unwrap();
        let ttl = Duration::from_secs(60);
        for i in 0..20 {
            c.record_given(&format!("n{i}.example"), &[ip], ttl, t0);
        }
        let names = c.given_for(ip, t0);
        assert_eq!(names.len(), MAX_NAMES_PER_ADDRESS);
        assert_eq!(names.last().map(String::as_str), Some("n19.example"));
        // the same name again does not take a second slot
        c.record_given("n19.example", &[ip], ttl, t0);
        assert_eq!(c.given_for(ip, t0).len(), MAX_NAMES_PER_ADDRESS);
        // many addresses: the map never exceeds its cap
        for i in 0..(3 * MAX_ENTRIES as u32) {
            c.record_given("x.example", &[Ipv4Addr::from(0xC633_0000 + i)], ttl, t0);
            c.put(&format!("h{i}.example"), &[ip], ttl, t0);
            assert!(c.given.len() <= MAX_ENTRIES && c.names.len() <= MAX_ENTRIES);
        }
    }
}
