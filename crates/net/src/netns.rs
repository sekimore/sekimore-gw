//! Namespaces and interfaces, through `ip` and `nft`.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Command, Stdio};

use sekimore_gw_config::{Mac, Tenant, is_tenant_name, netns_name};

use crate::guard;

/// The interface's name inside the tenant's namespace.
pub const LAN: &str = "lan0";
/// Where a wire interface goes when its tenant is removed: down, no address, no IPv6, and not
/// in the host's namespace where a network manager could pick it up.
pub const PARKED: &str = "gw-parked";
/// Called by absolute path, not looked up in PATH.
pub const IP: &str = "/usr/sbin/ip";
pub const NFT: &str = "/usr/sbin/nft";

fn err(msg: String) -> io::Error {
    io::Error::other(msg)
}

/// Runs a program; its stderr (first line) is the error.
fn run(prog: &str, args: &[&str], stdin: Option<&str>) -> io::Result<String> {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| err(format!("{prog}: {e}")))?;
    if let (Some(input), Some(mut w)) = (stdin, child.stdin.take()) {
        w.write_all(input.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let e = String::from_utf8_lossy(&out.stderr);
        let line = e
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim();
        return Err(err(format!("{prog} {}: {line}", args.join(" "))));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn ip(args: &[&str]) -> io::Result<String> {
    run(IP, args, None)
}

pub fn netns_path(ns: &str) -> String {
    format!("/run/netns/{ns}")
}

pub fn netns_exists(ns: &str) -> bool {
    Path::new(&netns_path(ns)).exists()
}

/// The tenants there are namespaces of, sorted. One that cannot be a tenant's name is left out.
pub fn tenant_names() -> Vec<String> {
    let Ok(dir) = std::fs::read_dir(netns_path("")) else {
        return Vec::new();
    };
    let mut names: Vec<String> = dir
        .filter_map(|e| {
            let f = e.ok()?.file_name();
            let n = f.to_str()?.strip_prefix(&netns_name(""))?.to_string();
            is_tenant_name(&n).then_some(n)
        })
        .collect();
    names.sort();
    names
}

/// One interface as `ip -j link` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub name: String,
    pub mac: Option<Mac>,
    pub up: bool,
}

pub fn parse_links(json: &str) -> Vec<Link> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str(json) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|l| {
            let name = l.get("ifname")?.as_str()?.to_string();
            let mac = l
                .get("address")
                .and_then(|a| a.as_str())
                .and_then(Mac::parse);
            let up = l
                .get("flags")
                .and_then(|f| f.as_array())
                .is_some_and(|f| f.iter().any(|x| x.as_str() == Some("UP")));
            Some(Link { name, mac, up })
        })
        .collect()
}

fn links(ns: Option<&str>) -> io::Result<Vec<Link>> {
    let out = match ns {
        Some(n) => ip(&["-n", n, "-j", "link", "show"])?,
        None => ip(&["-j", "link", "show"])?,
    };
    Ok(parse_links(&out))
}

/// Runs `f` on a thread that has entered the namespace, so sockets it opens and sysctls it
/// writes belong there. Never call this from an async worker: only that new thread switches.
pub fn in_netns<T: Send + 'static>(
    ns: &str,
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let path = netns_path(ns);
    std::thread::spawn(move || {
        let file = File::open(&path).map_err(|e| err(format!("{path}: {e}")))?;
        // SAFETY: setns on a valid namespace fd; it changes this thread only, which ends here.
        let rc = unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) };
        if rc != 0 {
            return Err(err(format!("setns {path}: {}", io::Error::last_os_error())));
        }
        f()
    })
    .join()
    .map_err(|_| err("namespace thread panicked".into()))?
}

fn write_sysctls() -> io::Result<()> {
    for (k, v) in guard::SYSCTLS {
        let p = format!("/proc/sys/net/{k}");
        std::fs::write(&p, v).map_err(|e| err(format!("{p}: {e}")))?;
    }
    Ok(())
}

/// What `bring_up` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Created,
    /// The namespace was there from before (the service restarted): guard and address put back
    Adopted,
}

/// Puts the tenant's interface into its namespace behind the guard and brings it up.
/// Order: find by MAC (refuse one that is up), namespace, move and rename to `lan0`, sysctls,
/// nftables, peer's neighbour entry, address, up.
pub fn bring_up(t: &Tenant) -> io::Result<Outcome> {
    let ns = t.netns();
    let mut outcome = Outcome::Created;
    if netns_exists(&ns) {
        let inside = links(Some(&ns))?;
        if inside.iter().any(|l| l.name == LAN && l.mac == Some(t.mac)) {
            outcome = Outcome::Adopted;
        } else {
            // a namespace from another configuration: give back what is in it, then start over
            tear_down_ns(&ns)?;
        }
    }
    if outcome == Outcome::Created {
        // in the host's namespace, or parked from an earlier tenant
        let mut from = None;
        let mut found = links(None)?.into_iter().find(|l| l.mac == Some(t.mac));
        if found.is_none() && netns_exists(PARKED) {
            found = links(Some(PARKED))?
                .into_iter()
                .find(|l| l.mac == Some(t.mac));
            from = Some(PARKED);
        }
        let link = found.ok_or_else(|| err(format!("no interface with MAC {}", t.mac)))?;
        if link.up {
            return Err(err(format!(
                "interface {} ({}) is up; a wire interface must be handed over down",
                link.name, t.mac
            )));
        }
        ip(&["netns", "add", &ns])?;
        let r = (|| {
            match from {
                Some(p) => ip(&["-n", p, "link", "set", "dev", &link.name, "netns", &ns])?,
                None => ip(&["link", "set", "dev", &link.name, "netns", &ns])?,
            };
            ip(&["-n", &ns, "link", "set", "dev", &link.name, "name", LAN])?;
            Ok::<_, io::Error>(())
        })();
        if let Err(e) = r {
            let _ = tear_down_ns(&ns);
            return Err(e);
        }
    }
    in_netns(&ns, write_sysctls)?;
    run(
        IP,
        &["netns", "exec", &ns, NFT, "-f", "-"],
        Some(&guard::ruleset(t)),
    )?;
    let peer = t.peer_address.to_string();
    let mac = t.peer_mac.to_string();
    ip(&[
        "-n",
        &ns,
        "neigh",
        "replace",
        &peer,
        "lladdr",
        &mac,
        "dev",
        LAN,
        "nud",
        "permanent",
    ])?;
    let cidr = format!("{}/{}", t.address, t.prefix);
    ip(&["-n", &ns, "-4", "addr", "flush", "dev", LAN])?;
    ip(&["-n", &ns, "addr", "add", &cidr, "dev", LAN])?;
    ip(&["-n", &ns, "link", "set", "dev", "lo", "up"])?;
    ip(&["-n", &ns, "link", "set", "dev", LAN, "up"])?;
    Ok(outcome)
}

/// Takes the tenant's interface down where it is, behind its guard. Fine if it is gone (its
/// other end was deleted).
pub fn set_down(t: &Tenant) -> io::Result<()> {
    let ns = t.netns();
    if !netns_exists(&ns) || !links(Some(&ns))?.iter().any(|l| l.name == LAN) {
        return Ok(());
    }
    ip(&["-n", &ns, "link", "set", "dev", LAN, "down"]).map(drop)
}

/// Parks the interface (down, renamed `gx<mac>`, in `gw-parked`) and deletes the tenant's
/// namespace. The interface does not go back to the host's namespace, where nothing guards it.
pub fn tear_down(t: &Tenant) -> io::Result<()> {
    tear_down_ns(&t.netns())
}

/// `tear_down` by namespace, for one whose tenant is not known any more.
pub fn tear_down_ns(ns: &str) -> io::Result<()> {
    if !netns_exists(ns) {
        return Ok(());
    }
    ensure_parked()?;
    let mut first_err = None;
    for l in links(Some(ns))? {
        // lo and the per-namespace fallback tunnels (no MAC, or an all-zero one) stay and go
        // with the namespace
        let Some(mac) = l.mac.filter(|m| m.0 != [0; 6]) else {
            continue;
        };
        if l.name == "lo" {
            continue;
        }
        let back = format!("gx{}", mac.to_string().replace(':', ""));
        let r = (|| {
            ip(&["-n", ns, "link", "set", "dev", &l.name, "down"])?;
            ip(&["-n", ns, "-4", "addr", "flush", "dev", &l.name])?;
            ip(&["-n", ns, "link", "set", "dev", &l.name, "name", &back])?;
            ip(&["-n", ns, "link", "set", "dev", &back, "netns", PARKED])?;
            Ok::<_, io::Error>(())
        })();
        if let Err(e) = r {
            first_err.get_or_insert(e);
        }
    }
    ip(&["netns", "delete", ns])?;
    first_err.map_or(Ok(()), Err)
}

fn ensure_parked() -> io::Result<()> {
    if netns_exists(PARKED) {
        return Ok(());
    }
    // tenants are torn down in parallel: another may have just made it
    if let Err(e) = ip(&["netns", "add", PARKED]) {
        if !netns_exists(PARKED) {
            return Err(e);
        }
    }
    in_netns(PARKED, || {
        for k in ["all", "default"] {
            let p = format!("/proc/sys/net/ipv6/conf/{k}/disable_ipv6");
            std::fs::write(&p, "1").map_err(|e| err(format!("{p}: {e}")))?;
        }
        Ok(())
    })
}

/// The IPv4 addresses of the namespace the caller runs in (the host's, for the service), each with
/// the prefix length of the network it is in, in order. Asks the kernel and runs no program, so it
/// can be asked for each connection.
pub fn host_addresses() -> io::Result<Vec<(std::net::Ipv4Addr, u8)>> {
    let mut first = std::ptr::null_mut();
    // SAFETY: an out-parameter of ours; freed below, once, when it was given.
    if unsafe { libc::getifaddrs(&mut first) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut at = first;
    while !at.is_null() {
        // SAFETY: an entry of the list, which is there until `freeifaddrs`.
        let a = unsafe { &*at };
        // SAFETY: the address and the mask are null or point to what their family says.
        let ip = |s: *const libc::sockaddr| unsafe {
            (!s.is_null() && i32::from((*s).sa_family) == libc::AF_INET)
                .then(|| u32::from_be((*s.cast::<libc::sockaddr_in>()).sin_addr.s_addr))
        };
        if let Some(own) = ip(a.ifa_addr) {
            let prefix = ip(a.ifa_netmask).map_or(32, |m| m.leading_ones() as u8);
            out.push((own.into(), prefix));
        }
        at = a.ifa_next;
    }
    // SAFETY: what getifaddrs gave, and nothing points into it any more.
    unsafe { libc::freeifaddrs(first) };
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// The guard's counters in the tenant's namespace.
pub fn counters(ns: &str) -> io::Result<Vec<(String, u64)>> {
    let out = run(
        IP,
        &["netns", "exec", ns, NFT, "-j", "list", "counters"],
        None,
    )?;
    Ok(guard::parse_counters(&out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_from_ip_json() {
        let j = r#"[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"address":"00:00:00:00:00:00"},
            {"ifindex":5,"ifname":"eth1","flags":["BROADCAST","MULTICAST"],"address":"02:00:5e:10:01:01"},
            {"ifindex":6,"ifname":"eth2","flags":["BROADCAST","UP"],"address":"02:00:5E:10:02:01"}]"#;
        let l = parse_links(j);
        assert_eq!(l.len(), 3);
        assert_eq!(l[1].mac, Mac::parse("02:00:5e:10:01:01"));
        assert!(!l[1].up);
        assert!(l[2].up);
        assert_eq!(l[2].mac, Mac::parse("02:00:5e:10:02:01"));
        assert!(parse_links("garbage").is_empty());
    }

    #[test]
    fn the_addresses_of_this_machine() {
        let all = host_addresses().unwrap_or_default();
        assert!(all.contains(&(std::net::Ipv4Addr::LOCALHOST, 8)), "{all:?}");
    }
}
