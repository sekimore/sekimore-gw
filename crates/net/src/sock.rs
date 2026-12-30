//! Listening sockets in a tenant's namespace, and the original destination of a redirected
//! connection.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket};
use std::os::fd::AsRawFd;

use crate::guard::{DNS_PORT, EGRESS_PORT, SIGNING_PORT};
use crate::netns::in_netns;

/// The tenant's sockets, opened inside its namespace; they stay there whichever thread uses them.
pub struct Listeners {
    pub dns_udp: UdpSocket,
    pub dns_tcp: TcpListener,
    pub egress: TcpListener,
}

pub fn open(ns: &str, addr: Ipv4Addr) -> io::Result<Listeners> {
    in_netns(ns, move || {
        let dns_udp = UdpSocket::bind(SocketAddrV4::new(addr, DNS_PORT))?;
        let dns_tcp = TcpListener::bind(SocketAddrV4::new(addr, DNS_PORT))?;
        let egress = TcpListener::bind(SocketAddrV4::new(addr, EGRESS_PORT))?;
        dns_udp.set_nonblocking(true)?;
        dns_tcp.set_nonblocking(true)?;
        egress.set_nonblocking(true)?;
        Ok(Listeners {
            dns_udp,
            dns_tcp,
            egress,
        })
    })
}

/// Where the tenant's requests for signatures arrive, while its rules allow them.
pub fn open_signing(ns: &str, addr: Ipv4Addr) -> io::Result<TcpListener> {
    in_netns(ns, move || {
        let l = TcpListener::bind(SocketAddrV4::new(addr, SIGNING_PORT))?;
        l.set_nonblocking(true)?;
        Ok(l)
    })
}

const SO_ORIGINAL_DST: libc::c_int = 80;

/// Where the peer meant to connect before the guard's `redirect`.
pub fn original_dst(sock: &impl AsRawFd) -> io::Result<SocketAddrV4> {
    // SAFETY: zeroed sockaddr_in is a valid out-buffer for getsockopt of its own size.
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: the pointers are to sa and len, which outlive the call.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&raw mut sa).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)),
        u16::from_be(sa.sin_port),
    ))
}
