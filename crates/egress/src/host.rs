//! The `Host` of a plain HTTP request.

use crate::Peek;

/// The request line and headers must arrive within this many bytes.
pub const MAX_HEAD: usize = 8 * 1024;

pub fn parse(buf: &[u8]) -> Peek {
    let window = &buf[..buf.len().min(MAX_HEAD)];
    let Some(end) = window.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() >= MAX_HEAD {
            Peek::Invalid("request head too large")
        } else if !buf.is_empty() && !buf.first().is_some_and(u8::is_ascii_uppercase) {
            Peek::Invalid("not an HTTP request")
        } else {
            Peek::NeedMore
        };
    };
    let Ok(head) = std::str::from_utf8(&window[..end]) else {
        return Peek::Invalid("request head is not UTF-8");
    };
    let mut lines = head.split("\r\n");
    let line = lines.next().unwrap_or("");
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Peek::Invalid("bad request line");
    };
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Peek::Invalid("bad method");
    }
    if method == "CONNECT" {
        return Peek::Invalid("CONNECT");
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Peek::Invalid("not HTTP/1.x");
    }
    let mut host = None;
    for l in lines {
        let Some((name, value)) = l.split_once(':') else {
            return Peek::Invalid("bad header line");
        };
        if name.is_empty() || name.contains(|c: char| c.is_ascii_whitespace()) {
            return Peek::Invalid("bad header name");
        }
        if name.eq_ignore_ascii_case("host") {
            if host.is_some() {
                return Peek::Invalid("two Host headers");
            }
            host = Some(value.trim());
        }
    }
    let Some(raw) = host else {
        return Peek::Missing;
    };
    let Some(h) = strip_port(raw) else {
        return Peek::Invalid("bad Host");
    };
    // an absolute-form target must name the same host
    if let Some(rest) = target.strip_prefix("http://") {
        let authority = rest.split(['/', '?']).next().unwrap_or("");
        if authority.contains('@')
            || strip_port(authority).map(str::to_ascii_lowercase) != Some(h.to_ascii_lowercase())
        {
            return Peek::Invalid("target and Host differ");
        }
    } else if !target.starts_with('/') && target != "*" {
        return Peek::Invalid("bad request target");
    }
    Peek::Found(h.to_string())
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
    use super::*;

    #[test]
    fn finds_host() {
        assert_eq!(
            parse(b"GET / HTTP/1.1\r\nHost: deb.example\r\n\r\n"),
            Peek::Found("deb.example".into())
        );
        assert_eq!(
            parse(b"GET /x HTTP/1.0\r\nhOsT:  Deb.Example:80 \r\nA: b\r\n\r\n"),
            Peek::Found("Deb.Example".into())
        );
        assert_eq!(
            parse(b"GET http://deb.example/x HTTP/1.1\r\nHost: deb.example\r\n\r\n"),
            Peek::Found("deb.example".into())
        );
    }

    #[test]
    fn needs_more_until_the_head_ends() {
        let full = b"GET / HTTP/1.1\r\nHost: deb.example\r\n\r\n";
        for cut in 0..full.len() {
            assert_eq!(parse(&full[..cut]), Peek::NeedMore, "{cut}");
        }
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
