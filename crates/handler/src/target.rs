//! What every request must be before a handler sees it: for the host its TLS connection is for,
//! and with a path that a proxy, a handler and the server behind it read the same way.

use http::header::{HOST, HeaderValue, TRANSFER_ENCODING};
use http::uri::Authority;
use http::{Method, Request, StatusCode};
use sekimore_gw_core::normalize_host;

use crate::Refusal;

const HTTPS_PORT: u16 = 443;

fn bad(why: &str) -> Refusal {
    Refusal::new(StatusCode::BAD_REQUEST, why)
}

/// `name`: the server name of the TLS connection, normalized. `escaped_slashes`: what
/// `Handler::reads_escaped_slashes` says.
pub fn check<B>(r: &Request<B>, name: &str, escaped_slashes: bool) -> Result<(), Refusal> {
    if [Method::CONNECT, Method::TRACE].contains(r.method()) {
        return Err(bad("this method is not supported"));
    }
    let mut hosts = r.headers().get_all(HOST).iter();
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return Err(bad("not exactly one Host"));
    };
    let for_name = |a: &Authority| {
        !a.as_str().contains('@')
            && a.port_u16().is_none_or(|p| p == HTTPS_PORT)
            && normalize_host(a.host()).as_deref() == Some(name)
    };
    let host = Authority::try_from(host.as_bytes()).map_err(|_| bad("bad Host"))?;
    if !for_name(&host) || !r.uri().authority().is_none_or(for_name) {
        return Err(Refusal::new(
            StatusCode::MISDIRECTED_REQUEST,
            "the Host is not the server name of the connection",
        ));
    }
    // hyper takes the framing apart, and it reads `gzip, chunked` as chunked
    let coded = r.headers().get_all(TRANSFER_ENCODING).iter();
    if coded
        .map(HeaderValue::as_bytes)
        .any(|v| !v.trim_ascii().eq_ignore_ascii_case(b"chunked"))
    {
        return Err(bad("a Transfer-Encoding other than chunked"));
    }
    path(r.uri().path(), escaped_slashes).map_err(bad)
}

/// Refuses what one reader could take for another path than the next: `.` and `..`, empty
/// segments, backslashes, and all of these, `/` and control bytes written with `%`. Some servers
/// drop what follows a `;` in a segment, so what is before it counts as well. Where an encoded `/`
/// may pass, the path is held to the rest also as if it were a plain one.
fn path(p: &str, escaped_slashes: bool) -> Result<(), &'static str> {
    // `OPTIONS *`, which is about the server as a whole
    let Some(rest) = p.strip_prefix('/') else {
        return Err("the path does not begin with /");
    };
    let mut plain = Vec::with_capacity(rest.len());
    let mut b = rest.bytes();
    while let Some(c) = b.next() {
        let c = if c == b'%' {
            let hex = |b: Option<u8>| b.and_then(|b| char::from(b).to_digit(16));
            let (Some(h), Some(l)) = (hex(b.next()), hex(b.next())) else {
                return Err("bad % in the path");
            };
            match (h * 16 + l) as u8 {
                b'/' if escaped_slashes => b'/',
                b'/' | b'\\' | b'%' => return Err("an encoded /, \\ or % in the path"),
                c => c,
            }
        } else {
            c
        };
        if c == b'\\' || c < 0x20 || c == 0x7f {
            return Err("a backslash or control byte in the path");
        }
        plain.push(c);
    }
    let mut segments = plain.split(|c| *c == b'/').peekable();
    while let Some(s) = segments.next() {
        let name = s.split(|c| *c == b';').next().unwrap_or_default();
        // the last one is empty in a path that ends in /
        let last = s.is_empty() && segments.peek().is_none();
        if (name.is_empty() && !last) || name == b"." || name == b".." {
            return Err("an empty segment, . or .. in the path");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn paths() {
        for p in [
            "/",
            "/a/b.git/info/refs",
            "/a/",
            "/a/.github/..b/c...",
            "/a%20b/%E3%81%82",
            "/a;v=1/b;..",
        ] {
            assert_eq!(path(p, false), Ok(()), "{p}");
        }
        for p in [
            "/a/..;/b",
            "/a/%2e%2e;/b",
            "/a/..%3bx/b",
            "/a/.;x",
            "/a/;/b",
            "/a/;x",
            "*",
            "",
            "//",
            "//a",
            "/a//b",
            "/.",
            "/a/..",
            "/a/../b",
            "/a/%2e%2E/b",
            "/a/.%2e",
            "/a%2fb",
            "/a%2Fb",
            "/a%5cb",
            "/a\\b",
            "/a%252e",
            "/a%",
            "/a%2",
            "/a%zz",
            "/a%00",
            "/a%0d%0a",
            "/%7f",
        ] {
            assert!(path(p, false).is_err(), "{p}");
        }
        for p in ["/a%2Fb/c", "/a%2Fb;v=1/c", "/a;v=1%2Fb", "/a%2F.b;.."] {
            assert_eq!(path(p, true), Ok(()), "{p}");
            assert!(path(p, false).is_err(), "{p}");
        }
        for p in [
            // what follows a `;` dropped, before or after an encoded `/` is one
            "/a%2F..;%2Fb",
            "/a%2F..;x/b",
            "/a%2F%2e%2E%3B%2Fb",
            "/a;x%2F..%2Fb",
            "/a%2F.;",
            "/a%2F;x%2Fb",
            "/..;%2Fa",
            "/a%2f..%2Fb",
            "/a/%2e%2e%2fb",
            "/a%2F/b",
            "/%2Fa",
            "/a%5cb",
            "/a%252Fb",
        ] {
            assert!(path(p, true).is_err(), "{p}");
        }
    }

    #[test]
    fn a_coded_body_is_refused_whatever_the_handler_reads() {
        for (v, ok) in [("chunked", true), ("gzip, chunked", false)] {
            for escaped_slashes in [false, true] {
                let r = Request::post("/a").header(HOST, "api.example");
                let r = r.header(TRANSFER_ENCODING, v).body(()).unwrap();
                assert_eq!(check(&r, "api.example", escaped_slashes).is_ok(), ok, "{v}");
            }
        }
    }

    fn status(uri: &str, hosts: &[&str]) -> u16 {
        let mut r = Request::builder().uri(uri);
        for h in hosts {
            r = r.header(HOST, *h);
        }
        check(&r.body(()).unwrap(), "api.example", false)
            .map_or_else(|e| e.response.status().as_u16(), |()| 200)
    }

    #[test]
    fn the_host_is_the_one_of_the_connection() {
        for h in ["api.example", "API.example", "api.example:443"] {
            assert_eq!(status("/x", &[h]), 200, "{h}");
        }
        assert_eq!(status("https://api.example/x", &["api.example"]), 200);
        for h in [
            "other.example",
            "api.example:8443",
            "api.example.other",
            "u@api.example",
        ] {
            assert_eq!(status("/x", &[h]), 421, "{h}");
        }
        assert_eq!(status("https://other.example/x", &["api.example"]), 421);
        assert_eq!(status("https://api.example/x", &["other.example"]), 421);
        assert_eq!(status("/x", &[]), 400);
        assert_eq!(status("/x", &["api.example", "api.example"]), 400);
        assert_eq!(status("/x", &["a b"]), 400);
    }

    #[test]
    fn only_chunked() {
        let coded = |v: &[&str]| {
            let mut r = Request::post("/").header(HOST, "api.example");
            for v in v {
                r = r.header(TRANSFER_ENCODING, *v);
            }
            check(&r.body(()).unwrap(), "api.example", false).is_ok()
        };
        assert!(coded(&[]) && coded(&["chunked"]) && coded(&["Chunked "]));
        for v in [
            &["gzip, chunked"][..],
            &["gzip", "chunked"],
            &["identity"],
            &[""],
        ] {
            assert!(!coded(v), "{v:?}");
        }
    }

    #[test]
    fn methods() {
        for m in ["CONNECT", "TRACE"] {
            let r = Request::builder()
                .method(m)
                .uri("/")
                .header(HOST, "api.example");
            assert!(check(&r.body(()).unwrap(), "api.example", false).is_err());
        }
    }
}
