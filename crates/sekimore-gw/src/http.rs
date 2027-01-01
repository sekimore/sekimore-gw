//! The HTTP/1.1 the API speaks: one request per connection, the body by `Content-Length` only.
//! What is read is wiped when dropped: bodies can carry values of secrets and credentials.

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Duration, timeout};
use zeroize::Zeroizing;

pub const MAX_HEAD: usize = 8 * 1024;
/// Three rule documents at their largest, as base64, with room for the rest.
pub const MAX_BODY: usize = 1536 * 1024;

/// A request of which the body is still to come.
#[derive(Debug, PartialEq, Eq)]
pub struct Head {
    pub method: String,
    pub path: String,
    length: usize,
    /// What came of the body with the head
    body: Zeroizing<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub body: Zeroizing<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The client went away before the request was complete
    Closed,
    Bad(u16, &'static str),
}

/// The request line and the length of the body. `head` ends before the empty line.
fn parse_head(head: &[u8]) -> Result<(String, String, usize), Error> {
    let bad = |why| Error::Bad(400, why);
    let text = std::str::from_utf8(head).map_err(|_| bad("the head is not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(path), Some("HTTP/1.1" | "HTTP/1.0"), None) =
        (first.next(), first.next(), first.next(), first.next())
    else {
        return Err(bad("not an HTTP/1.1 request line"));
    };
    let mut length = None;
    for l in lines {
        if l.contains(['\r', '\n']) {
            return Err(bad("a header line does not end in CR LF"));
        }
        let (k, v) = l.split_once(':').ok_or(bad("a header without a colon"))?;
        if k.eq_ignore_ascii_case("transfer-encoding") {
            return Err(Error::Bad(411, "send the body with Content-Length"));
        }
        if k.eq_ignore_ascii_case("content-length") {
            let v = v.trim();
            if length.is_some() || v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad("bad Content-Length"));
            }
            // digits only, so what does not parse is too large
            length = Some(v.parse().unwrap_or(usize::MAX));
        }
    }
    let length = length.unwrap_or(0);
    if length > MAX_BODY {
        return Err(Error::Bad(413, "the body is too large"));
    }
    if length == 0 && method == "PUT" {
        return Err(Error::Bad(411, "send the body with Content-Length"));
    }
    Ok((method.into(), path.into(), length))
}

pub async fn read_head(s: &mut (impl AsyncRead + Unpin)) -> Result<Head, Error> {
    // as large as it can get, so that it is never moved and left behind
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_HEAD + 4096));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    let end = loop {
        let n = s.read(&mut chunk[..]).await.map_err(|_| Error::Closed)?;
        if n == 0 {
            return Err(Error::Closed);
        }
        let from = buf.len().saturating_sub(3);
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
        let new = buf.get(from..).unwrap_or_default();
        if let Some(i) = new.windows(4).position(|w| w == b"\r\n\r\n") {
            break from + i;
        }
        if buf.len() > MAX_HEAD {
            return Err(Error::Bad(431, "the head is too large"));
        }
    };
    let (method, path, length) = parse_head(buf.get(..end).unwrap_or_default())?;
    let body = Zeroizing::new(buf.get(end + 4..).unwrap_or_default().to_vec());
    if body.len() > length {
        return Err(Error::Bad(400, "more than one request, or a longer body"));
    }
    Ok(Head {
        method,
        path,
        length,
        body,
    })
}

impl Head {
    pub async fn read_body(self, s: &mut (impl AsyncRead + Unpin)) -> Result<Request, Error> {
        let mut body = Zeroizing::new(Vec::with_capacity(self.length));
        body.extend_from_slice(&self.body);
        let have = body.len();
        body.resize(self.length, 0);
        s.read_exact(body.get_mut(have..).unwrap_or_default())
            .await
            .map_err(|_| Error::Closed)?;
        Ok(Request {
            method: self.method,
            path: self.path,
            body,
        })
    }
}

pub async fn respond(
    s: &mut (impl AsyncWrite + Unpin),
    code: u16,
    body: &Value,
) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        422 => "Unprocessable Content",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let b = body.to_string();
    let msg = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
        b.len()
    );
    s.write_all(msg.as_bytes()).await?;
    s.shutdown().await
}

/// After the response, for a moment: closing with bytes unread would take the response away from
/// a client still sending.
pub async fn drain(s: &mut (impl AsyncRead + Unpin)) {
    let mut sink = [0u8; 4096];
    let _ = timeout(Duration::from_secs(1), async {
        while matches!(s.read(&mut sink).await, Ok(n) if n > 0) {}
    })
    .await;
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    async fn r(b: &[u8]) -> Result<Request, Error> {
        let mut b = b;
        read_head(&mut b).await?.read_body(&mut b).await
    }

    async fn code(b: &str) -> u16 {
        match r(b.as_bytes()).await {
            Err(Error::Bad(c, _)) => c,
            other => panic!("{b:?}: {other:?}"),
        }
    }

    #[tokio::test]
    async fn reads_a_request_with_and_without_a_body() {
        let q = r(b"GET /v1/status HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        assert_eq!((q.method.as_str(), q.path.as_str()), ("GET", "/v1/status"));
        assert!(q.body.is_empty());
        let q = r(b"PUT /x HTTP/1.1\r\ncontent-length: 3\r\n\r\nabc")
            .await
            .unwrap();
        assert_eq!(q.body.as_slice(), b"abc");
        // a body larger than the first read
        let big = "z".repeat(MAX_BODY);
        let m = format!("PUT /x HTTP/1.1\r\nContent-Length: {MAX_BODY}\r\n\r\n{big}");
        assert_eq!(r(m.as_bytes()).await.unwrap().body.len(), MAX_BODY);
    }

    #[tokio::test]
    async fn refuses_what_could_be_read_two_ways_or_is_too_large() {
        for (h, want) in [
            ("Content-Length: 1\r\nContent-Length: 1\r\n", 400),
            ("Content-Length: +1\r\n", 400),
            ("Content-Length: \r\n", 400),
            ("Content-Length: 1\r\nTransfer-Encoding: chunked\r\n", 411),
            ("Host: x\r\n", 411),
            ("Content-Length: 1572865\r\n", 413),
            ("Content-Length: 99999999999999999999999\r\n", 413),
            ("Host\r\n", 400),
            ("A: b\nContent-Length: 1\r\n", 400),
        ] {
            assert_eq!(
                code(&format!("PUT /x HTTP/1.1\r\n{h}\r\na")).await,
                want,
                "{h:?}"
            );
        }
        assert_eq!(code("GET /x\r\n\r\n").await, 400);
        assert_eq!(code("GET /a b HTTP/1.1\r\n\r\n").await, 400);
        assert_eq!(
            code("GET / HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\n\r\n").await,
            400
        );
        let long = format!(
            "GET / HTTP/1.1\r\nA: {}\r\n\r\n",
            "a".repeat(MAX_HEAD + 4096)
        );
        assert_eq!(code(&long).await, 431);
        assert_eq!(
            r(b"PUT /x HTTP/1.1\r\nContent-Length: 9\r\n\r\nabc").await,
            Err(Error::Closed)
        );
        assert_eq!(r(b"").await, Err(Error::Closed));
    }
}
