//! The server name of a TLS ClientHello, which may come in several records and TCP segments.

use crate::Peek;

/// A ClientHello larger than this is refused (post-quantum key shares make them a few KiB).
pub const MAX_CLIENT_HELLO: usize = 16 * 1024;

const CONTENT_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const EXT_SERVER_NAME: u16 = 0;
const MAX_RECORD: usize = 16 * 1024 + 256;
/// Clients send a ClientHello in one record, a few with large key shares; more than this is an
/// attempt to make the parse expensive.
pub const MAX_RECORDS: usize = 16;

/// Reads the bytes received so far. Records are joined until the ClientHello is complete.
pub fn parse(buf: &[u8]) -> Peek {
    let mut hs: Vec<u8> = Vec::new();
    let mut at = 0;
    let mut records = 0;
    loop {
        // is the handshake message complete?
        if let [t, a, b, c, ..] = hs[..] {
            if t != HANDSHAKE_CLIENT_HELLO {
                return Peek::Invalid("first handshake message is not a ClientHello");
            }
            let len = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
            if len > MAX_CLIENT_HELLO {
                return Peek::Invalid("ClientHello too large");
            }
            if let Some(body) = hs.get(4..4 + len) {
                return client_hello(body);
            }
        }
        let Some([ctype, major, _minor, hi, lo]) = buf.get(at..at + 5) else {
            return Peek::NeedMore(at + 5);
        };
        if *ctype != CONTENT_HANDSHAKE {
            return Peek::Invalid("not a TLS handshake record");
        }
        if *major != 3 {
            return Peek::Invalid("not TLS");
        }
        let rlen = usize::from(u16::from_be_bytes([*hi, *lo]));
        if rlen == 0 || rlen > MAX_RECORD {
            return Peek::Invalid("bad TLS record length");
        }
        records += 1;
        if records > MAX_RECORDS {
            return Peek::Invalid("ClientHello in too many records");
        }
        let Some(frag) = buf.get(at + 5..at + 5 + rlen) else {
            return Peek::NeedMore(at + 5 + rlen);
        };
        hs.extend_from_slice(frag);
        if hs.len() > MAX_CLIENT_HELLO + 4 {
            return Peek::Invalid("ClientHello too large");
        }
        at += 5 + rlen;
    }
}

struct Reader<'a> {
    d: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.d.get(self.at..self.at + n)?;
        self.at += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).and_then(|s| s.first().copied())
    }
    fn u16(&mut self) -> Option<u16> {
        match self.take(2)? {
            [a, b] => Some(u16::from_be_bytes([*a, *b])),
            _ => None,
        }
    }
    fn done(&self) -> bool {
        self.at == self.d.len()
    }
}

fn client_hello(body: &[u8]) -> Peek {
    let bad = Peek::Invalid("malformed ClientHello");
    let mut r = Reader { d: body, at: 0 };
    let Some(_version) = r.u16() else { return bad };
    if r.take(32).is_none() {
        return bad;
    }
    let Some(sid) = r.u8() else { return bad };
    if sid > 32 || r.take(usize::from(sid)).is_none() {
        return bad;
    }
    let Some(cs) = r.u16() else { return bad };
    if cs == 0 || cs % 2 != 0 || r.take(usize::from(cs)).is_none() {
        return bad;
    }
    let Some(comp) = r.u8() else { return bad };
    if comp == 0 || r.take(usize::from(comp)).is_none() {
        return bad;
    }
    if r.done() {
        return Peek::Missing;
    }
    let Some(ext_len) = r.u16() else { return bad };
    let Some(exts) = r.take(usize::from(ext_len)) else {
        return bad;
    };
    if !r.done() {
        return bad;
    }
    let mut e = Reader { d: exts, at: 0 };
    let mut found = None;
    while !e.done() {
        let (Some(t), Some(l)) = (e.u16(), e.u16()) else {
            return bad;
        };
        let Some(data) = e.take(usize::from(l)) else {
            return bad;
        };
        if t == EXT_SERVER_NAME {
            if found.is_some() {
                return Peek::Invalid("two server_name extensions");
            }
            match server_name(data) {
                Ok(n) => found = Some(n),
                Err(p) => return p,
            }
        }
    }
    match found {
        Some(Some(n)) => Peek::Found(n),
        _ => Peek::Missing,
    }
}

fn server_name(data: &[u8]) -> Result<Option<String>, Peek> {
    let bad = || Peek::Invalid("malformed server_name");
    let mut r = Reader { d: data, at: 0 };
    let list_len = r.u16().ok_or_else(bad)?;
    let list = r.take(usize::from(list_len)).ok_or_else(bad)?;
    if !r.done() {
        return Err(bad());
    }
    let mut l = Reader { d: list, at: 0 };
    let mut host = None;
    while !l.done() {
        let kind = l.u8().ok_or_else(bad)?;
        let len = l.u16().ok_or_else(bad)?;
        let name = l.take(usize::from(len)).ok_or_else(bad)?;
        if kind == 0 {
            if host.is_some() {
                return Err(Peek::Invalid("two host names in server_name"));
            }
            let s = std::str::from_utf8(name).map_err(|_| bad())?;
            if s.is_empty() || !s.is_ascii() {
                return Err(bad());
            }
            host = Some(s.to_string());
        }
    }
    Ok(host)
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    /// A ClientHello body with the given extensions.
    fn hello_body(exts: Option<&[u8]>) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend_from_slice(&[0x11; 32]);
        b.push(32);
        b.extend_from_slice(&[0x22; 32]);
        b.extend_from_slice(&[0, 4, 0x13, 0x01, 0x13, 0x02]);
        b.extend_from_slice(&[1, 0]);
        if let Some(e) = exts {
            b.extend_from_slice(&(e.len() as u16).to_be_bytes());
            b.extend_from_slice(e);
        }
        b
    }

    fn sni_ext(name: &[u8]) -> Vec<u8> {
        let mut entry = vec![0];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name);
        let mut data = (entry.len() as u16).to_be_bytes().to_vec();
        data.extend(entry);
        let mut e = vec![0, 0];
        e.extend_from_slice(&(data.len() as u16).to_be_bytes());
        e.extend(data);
        e
    }

    fn other_ext(t: u16, len: usize) -> Vec<u8> {
        let mut e = t.to_be_bytes().to_vec();
        e.extend_from_slice(&(len as u16).to_be_bytes());
        e.extend(std::iter::repeat_n(0xAB, len));
        e
    }

    fn handshake(body: &[u8]) -> Vec<u8> {
        let mut h = vec![
            1,
            (body.len() >> 16) as u8,
            (body.len() >> 8) as u8,
            body.len() as u8,
        ];
        h.extend_from_slice(body);
        h
    }

    /// The handshake split into records of at most `chunk` bytes.
    pub fn records(hs: &[u8], chunk: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for c in hs.chunks(chunk) {
            out.extend_from_slice(&[22, 3, 1]);
            out.extend_from_slice(&(c.len() as u16).to_be_bytes());
            out.extend_from_slice(c);
        }
        out
    }

    pub fn client_hello_with_sni(name: &str) -> Vec<u8> {
        let mut exts = other_ext(10, 8);
        exts.extend(sni_ext(name.as_bytes()));
        records(&handshake(&hello_body(Some(&exts))), 16 * 1024)
    }

    #[test]
    fn finds_the_server_name() {
        assert_eq!(
            parse(&client_hello_with_sni("pypi.org")),
            Peek::Found("pypi.org".into())
        );
    }

    #[test]
    fn needs_more_until_complete_in_every_split() {
        let full = client_hello_with_sni("files.pythonhosted.org");
        for cut in 0..full.len() {
            let Peek::NeedMore(n) = parse(&full[..cut]) else {
                panic!("cut at {cut}")
            };
            // the hint never asks for more than the whole message, nor for what is there
            assert!(n > cut && n <= full.len(), "cut at {cut}: {n}");
        }
        // bytes after the ClientHello (early data) do not matter
        let mut more = full.clone();
        more.extend_from_slice(&[23, 3, 3, 0, 1, 0]);
        assert_eq!(parse(&more), Peek::Found("files.pythonhosted.org".into()));
    }

    #[test]
    fn a_client_hello_fragmented_across_records() {
        let mut exts = other_ext(21, 3000);
        exts.extend(sni_ext(b"pypi.org"));
        let hs = handshake(&hello_body(Some(&exts)));
        for chunk in [250, 1000, 2000] {
            let r = records(&hs, chunk);
            assert_eq!(
                parse(&r),
                Peek::Found("pypi.org".into()),
                "records of {chunk}"
            );
            assert_eq!(parse(&r[..r.len() - 1]), Peek::NeedMore(r.len()));
        }
    }

    #[test]
    fn a_drip_of_tiny_records_is_refused() {
        let hs = handshake(&hello_body(Some(&sni_ext(b"pypi.org"))));
        assert_eq!(
            parse(&records(&hs, 1)),
            Peek::Invalid("ClientHello in too many records")
        );
        let within = hs.len().div_ceil(MAX_RECORDS);
        assert_eq!(parse(&records(&hs, within)), Peek::Found("pypi.org".into()));
    }

    #[test]
    fn missing_sni() {
        let exts = other_ext(10, 8);
        assert_eq!(
            parse(&records(&handshake(&hello_body(Some(&exts))), 16384)),
            Peek::Missing
        );
        assert_eq!(
            parse(&records(&handshake(&hello_body(None)), 16384)),
            Peek::Missing
        );
        // a server_name extension with no host_name entry
        let mut e = vec![0, 0, 0, 2, 0, 0];
        e.extend(other_ext(10, 2));
        assert_eq!(
            parse(&records(&handshake(&hello_body(Some(&e))), 16384)),
            Peek::Missing
        );
    }

    #[test]
    fn oversize_and_malformed_are_refused() {
        // a handshake length past the cap is refused from its header alone
        let mut big = vec![22, 3, 1, 0, 4, 1, 0x01, 0x00, 0x00];
        assert_eq!(parse(&big), Peek::Invalid("ClientHello too large"));
        big.truncate(5);
        assert_eq!(parse(&big), Peek::NeedMore(5 + 4));
        // a real one just over the cap, in many records
        let exts = other_ext(21, MAX_CLIENT_HELLO);
        let hs = handshake(&hello_body(Some(&exts)));
        assert_eq!(
            parse(&records(&hs, 4000)),
            Peek::Invalid("ClientHello too large")
        );
        assert!(matches!(parse(b"GET / HTTP/1.1\r\n\r\n"), Peek::Invalid(_)));
        assert!(matches!(
            parse(&[22, 2, 0, 0, 5, 1, 0, 0, 1, 0]),
            Peek::Invalid(_)
        ));
        assert!(matches!(parse(&[22, 3, 1, 0, 0]), Peek::Invalid(_)));
        // a ServerHello
        assert!(matches!(
            parse(&records(&[2, 0, 0, 1, 0], 100)),
            Peek::Invalid(_)
        ));
        // lengths that overrun
        let mut body = hello_body(Some(&sni_ext(b"pypi.org")));
        let n = body.len();
        body[n - 9] = 200; // the low byte of the entry's name length
        assert!(matches!(
            parse(&records(&handshake(&body), 16384)),
            Peek::Invalid(_)
        ));
        // two server_name extensions
        let mut two = sni_ext(b"a.example");
        two.extend(sni_ext(b"b.example"));
        assert!(matches!(
            parse(&records(&handshake(&hello_body(Some(&two))), 16384)),
            Peek::Invalid(_)
        ));
        // a name that is not ASCII
        let bad = sni_ext("é.example".as_bytes());
        assert!(matches!(
            parse(&records(&handshake(&hello_body(Some(&bad))), 16384)),
            Peek::Invalid(_)
        ));
    }
}
