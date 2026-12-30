//! Asking the upstream resolvers, from the service's own namespace.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::wire::{self, Upstream};

pub const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct Resolver {
    servers: Vec<Ipv4Addr>,
}

/// The IPv4 `nameserver` lines of a resolv.conf.
pub fn resolv_conf_servers(text: &str) -> Vec<Ipv4Addr> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("nameserver")).then(|| w.next()?.parse().ok())?
        })
        .collect()
}

fn random_id() -> u16 {
    let mut b = [0u8; 2];
    // unlike /dev/urandom it waits for the kernel's pool, which may not be ready early at boot
    // SAFETY: the pointer and the length are those of `b`.
    let n = unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
    if n != b.len() as isize {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        b = (n as u16 ^ (n >> 16) as u16).to_be_bytes();
    }
    u16::from_be_bytes(b)
}

impl Resolver {
    pub fn new(servers: Vec<Ipv4Addr>) -> Resolver {
        Resolver { servers }
    }

    pub fn servers(&self) -> &[Ipv4Addr] {
        &self.servers
    }

    /// The A records of `name` (normalized), from the first server that answers; `None` when
    /// none does.
    pub async fn resolve(&self, name: &str) -> Option<Upstream> {
        for server in &self.servers {
            let addr = SocketAddrV4::new(*server, 53);
            if let Ok(Ok(u)) = timeout(TIMEOUT, ask_udp(addr, name)).await {
                return Some(u);
            }
        }
        None
    }
}

async fn ask_udp(server: SocketAddrV4, name: &str) -> std::io::Result<Upstream> {
    let id = random_id();
    let q = wire::query(id, name);
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect(server).await?;
    sock.send(&q).await?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = sock.recv(&mut buf).await?;
        // a stray datagram that does not match is skipped
        let Some(d) = buf.get(..n) else { continue };
        match wire::parse_response(d, id, name) {
            Ok((_, true)) => return ask_tcp(server, name).await,
            Ok((u, false)) => return Ok(u),
            Err(_) => continue,
        }
    }
}

async fn ask_tcp(server: SocketAddrV4, name: &str) -> std::io::Result<Upstream> {
    let id = random_id();
    let q = wire::query(id, name);
    let mut s = TcpStream::connect(SocketAddr::V4(server)).await?;
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(&q);
    s.write_all(&msg).await?;
    let len = usize::from(s.read_u16().await?);
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).await?;
    wire::parse_response(&buf, id, name)
        .map(|(u, _)| u)
        .map_err(|e| std::io::Error::other(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ipv4_nameservers() {
        let t = "# c\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch x\nnameserver  198.51.100.53 \n";
        let s = resolv_conf_servers(t);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].to_string(), "192.0.2.53");
    }
}
