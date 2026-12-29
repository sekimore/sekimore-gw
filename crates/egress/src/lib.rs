//! Egress: a zone's TCP connection, redirected to the gateway, is judged by the name it is for
//! and then connected to that name as the gateway resolves it, never to the address the zone
//! chose. TLS is not terminated: the ClientHello is read, judged and replayed as it came.

pub mod host;
pub mod judge;
pub mod sni;

/// What a parser made of the first bytes of a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Peek {
    /// Read more (the caller stops at its cap or timeout)
    NeedMore,
    Found(String),
    /// Complete, well formed, and names no host
    Missing,
    Invalid(&'static str),
}
