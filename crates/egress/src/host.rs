//! The `Host` of a plain HTTP request, and how much of the connection that request covers.
//!
//! Plain HTTP is judged per request, and the gateway passes one request per connection: the
//! head is forwarded with `Connection: close`, then exactly the body its `Content-Length`
//! announces. Anything the client sends after that (a pipelined or keep-alive request, maybe for
//! another host on the same address) is not forwarded. Chunked request bodies are refused.

use crate::Peek;

/// The request line and headers must arrive within this many bytes.
pub const MAX_HEAD: usize = 8 * 1024;

/// Hop-by-hop headers the gateway drops before adding its own `Connection: close`. What is for a
/// proxy is not the zone's to say.
const DROPPED: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "upgrade",
    "te",
];

/// The end of the head (just past the blank line), searching from `from` (bytes before it were
/// searched already).
pub fn head_end(buf: &[u8], from: usize) -> Option<usize> {
    let start = from.saturating_sub(3);
    buf.get(start..)?
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| start + p + 4)
}

/// A request head checked for what the gateway relies on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub host: String,
    /// Bytes of the head, the blank line included
    pub head_len: usize,
    pub body_len: u64,
    /// The first line, in its parts
    pub method: String,
    pub target: String,
    pub version: String,
    /// The head as forwarded: hop-by-hop headers dropped, `Connection: close` added
    pub forward: Vec<u8>,
}

pub fn parse(buf: &[u8]) -> Peek {
    match request(buf) {
        Ok(r) => Peek::Found(r.host),
        Err(p) => p,
    }
}

fn bad_value(v: &str) -> bool {
    v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

/// The whole check: request line, headers (no bare CR or LF, no control bytes, no folding),
/// exactly one Host, at most one Content-Length, no Transfer-Encoding.
pub fn request(buf: &[u8]) -> Result<Request, Peek> {
    let window = &buf[..buf.len().min(MAX_HEAD)];
    let Some(end) = head_end(window, 0) else {
        return Err(if buf.len() >= MAX_HEAD {
            Peek::Invalid("request head too large")
        } else if !buf.is_empty() && !buf.first().is_some_and(u8::is_ascii_uppercase) {
            Peek::Invalid("not an HTTP request")
        } else {
            Peek::NeedMore(buf.len() + 1)
        });
    };
    let Ok(head) = std::str::from_utf8(&window[..end - 4]) else {
        return Err(Peek::Invalid("request head is not UTF-8"));
    };
    let mut lines = head.split("\r\n");
    let line = lines.next().unwrap_or("");
    if line.contains(['\r', '\n']) || bad_value(line) {
        return Err(Peek::Invalid("bad request line"));
    }
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Peek::Invalid("bad request line"));
    };
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(Peek::Invalid("bad method"));
    }
    if method == "CONNECT" {
        return Err(Peek::Invalid("CONNECT"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(Peek::Invalid("not HTTP/1.x"));
    }
    let mut host = None;
    let mut body_len = None;
    let mut forward = format!("{line}\r\n").into_bytes();
    for l in lines {
        if l.contains(['\r', '\n']) {
            return Err(Peek::Invalid("bare CR or LF in the head"));
        }
        if l.starts_with([' ', '\t']) {
            return Err(Peek::Invalid("folded header line"));
        }
        let Some((name, value)) = l.split_once(':') else {
            return Err(Peek::Invalid("bad header line"));
        };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Peek::Invalid("bad header name"));
        }
        if bad_value(value) {
            return Err(Peek::Invalid("control byte in a header value"));
        }
        let value = value.trim_matches([' ', '\t']);
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "host" => {
                if host.replace(value).is_some() {
                    return Err(Peek::Invalid("two Host headers"));
                }
            }
            "content-length" => {
                let n = value
                    .parse::<u64>()
                    .ok()
                    .filter(|_| value.bytes().all(|b| b.is_ascii_digit()))
                    .ok_or(Peek::Invalid("bad Content-Length"))?;
                if body_len.replace(n).is_some() {
                    return Err(Peek::Invalid("two Content-Length headers"));
                }
            }
            "transfer-encoding" => {
                return Err(Peek::Invalid("Transfer-Encoding (chunked) request"));
            }
            _ => {}
        }
        if !DROPPED.contains(&lower.as_str()) {
            forward.extend_from_slice(l.as_bytes());
            forward.extend_from_slice(b"\r\n");
        }
    }
    forward.extend_from_slice(b"Connection: close\r\n\r\n");
    let Some(raw) = host else {
        return Err(Peek::Missing);
    };
    let Some(h) = strip_port(raw) else {
        return Err(Peek::Invalid("bad Host"));
    };
    // an absolute-form target must name the same host
    if let Some(rest) = target.strip_prefix("http://") {
        let authority = rest.split(['/', '?']).next().unwrap_or("");
        if authority.contains('@')
            || strip_port(authority).map(str::to_ascii_lowercase) != Some(h.to_ascii_lowercase())
        {
            return Err(Peek::Invalid("target and Host differ"));
        }
    } else if !target.starts_with('/') && target != "*" {
        return Err(Peek::Invalid("bad request target"));
    }
    Ok(Request {
        host: h.to_string(),
        head_len: end,
        body_len: body_len.unwrap_or(0),
        method: method.into(),
        target: target.into(),
        version: version.into(),
        forward,
    })
}

fn strip_port(s: &str) -> Option<&str> {
    if s.is_empty() || s.starts_with('[') {
        return None;
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.len() <= 5 => {
            Some(h)
        }
        Some(_) => None,
        None => Some(s),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn finds_host() {
        assert_eq!(
            parse(b"GET / HTTP/1.1\r\nHost: deb.example\r\n\r\n"),
            Peek::Found("deb.example".into())
        );
        assert_eq!(
            parse(b"GET /x HTTP/1.0\r\nhOsT:  Deb.Example:80 \r\nA: b\tc\r\n\r\n"),
            Peek::Found("Deb.Example".into())
        );
        assert_eq!(
            parse(b"GET http://deb.example/x HTTP/1.1\r\nHost: deb.example\r\n\r\n"),
            Peek::Found("deb.example".into())
        );
    }

    #[test]
    fn one_request_is_forwarded_with_connection_close() {
        let two = b"POST /a HTTP/1.1\r\nHost: a.example\r\nConnection: keep-alive\r\nKeep-Alive: 5\r\nUpgrade: websocket\r\nContent-Length: 3\r\n\r\nabcGET / HTTP/1.1\r\nHost: b.example\r\n\r\n";
        let r = request(two).unwrap();
        assert_eq!(r.host, "a.example");
        assert_eq!(r.body_len, 3);
        assert_eq!(&two[r.head_len..r.head_len + 3], b"abc");
        assert_eq!(
            String::from_utf8(r.forward).unwrap(),
            "POST /a HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\nConnection: close\r\n\r\n"
        );
        let r = request(b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n").unwrap();
        assert_eq!(r.body_len, 0);
    }

    #[test]
    fn needs_more_until_the_head_ends() {
        let full = b"GET / HTTP/1.1\r\nHost: deb.example\r\n\r\n";
        for cut in 0..full.len() {
            assert_eq!(parse(&full[..cut]), Peek::NeedMore(cut + 1), "{cut}");
        }
        assert_eq!(head_end(full, 0), Some(full.len()));
        assert_eq!(head_end(full, full.len() - 2), Some(full.len()));
        assert_eq!(head_end(&full[..full.len() - 1], 10), None);
    }

    #[test]
    fn refuses_odd_requests() {
        assert_eq!(parse(b"GET / HTTP/1.1\r\nA: b\r\n\r\n"), Peek::Missing);
        for bad in [
            &b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"[..],
            b"GET http://b.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
            b"GET http://u@a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
            b"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example\r\n\r\n",
            b"GET / HTTP/2\r\nHost: a.example\r\n\r\n",
            b"GET  / HTTP/1.1\r\nHost: a.example\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.example:x\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost : a.example\r\n\r\n",
            // a bare LF smuggles a second Host past a reader that splits on CRLF only
            b"GET / HTTP/1.1\r\nHost: a.example\nHost: b.example\r\n\r\n",
            b"GET / HTTP/1.1\r\nX: y\rHost: b.example\r\nHost: a.example\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.example\x00b.example\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.example\r\nX: \x1b[2J\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.example\r\n folded\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: +3\r\n\r\n",
            b"\x16\x03\x01",
        ] {
            assert!(
                matches!(parse(bad), Peek::Invalid(_)),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let mut big = b"GET / HTTP/1.1\r\nX: ".to_vec();
        big.extend(std::iter::repeat_n(b'a', MAX_HEAD));
        assert_eq!(parse(&big), Peek::Invalid("request head too large"));
    }
}
