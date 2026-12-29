//! A tenant's cache of resolved names, and the addresses it was told about.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub const MAX_ENTRIES: usize = 4096;

#[derive(Debug, Default)]
pub struct Cache {
    names: HashMap<String, (Vec<Ipv4Addr>, Instant)>,
    /// address -> names the tenant was given it for, with when that stops counting
    given: HashMap<Ipv4Addr, Vec<(String, Instant)>>,
}

impl Cache {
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
        if self.names.len() >= MAX_ENTRIES {
            self.names.retain(|_, (_, e)| *e > now);
            if self.names.len() >= MAX_ENTRIES {
                self.names.clear();
            }
        }
        self.names
            .insert(name.to_string(), (ips.to_vec(), now + ttl));
    }

    /// Remembers that the tenant was answered `ips` for `name`.
    pub fn record_given(&mut self, name: &str, ips: &[Ipv4Addr], ttl: Duration, now: Instant) {
        if self.given.len() >= MAX_ENTRIES {
            self.given.retain(|_, v| {
                v.retain(|(_, e)| *e > now);
                !v.is_empty()
            });
            if self.given.len() >= MAX_ENTRIES {
                self.given.clear();
            }
        }
        for ip in ips {
            let v = self.given.entry(*ip).or_default();
            v.retain(|(n, e)| n != name && *e > now);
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
}
