//! DNS messages: the query the server accepts, its reply, and the upstream exchange.
//!
//! Derived from the DNS codec of the 0.3 gateway (Apache-2.0): the same reply layout (the
//! query's flags kept, QR/AA/RA set, the question copied, answers pointing at it), with a
//! smaller name reader of its own and the strictness this gateway wants: exactly one question,
//! compression pointers only backwards, a name at most 255 bytes on the wire.

use std::net::Ipv4Addr;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const CLASS_IN: u16 = 1;

pub const NOERROR: u16 = 0;
pub const FORMERR: u16 = 1;
pub const SERVFAIL: u16 = 2;
pub const NXDOMAIN: u16 = 3;
pub const NOTIMP: u16 = 4;
pub const REFUSED: u16 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: u16,
    /// The second header word: QR, opcode, AA, TC, RD, RA, Z, AD, CD, rcode
    pub flags: u16,
    pub question: Question,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The labels as sent (case kept)
    pub labels: Vec<Vec<u8>>,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError(pub &'static str);

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

fn u16_at(d: &[u8], i: usize) -> Result<u16, WireError> {
    match d.get(i..i + 2) {
        Some([a, b]) => Ok(u16::from_be_bytes([*a, *b])),
        _ => Err(WireError("truncated")),
    }
}

fn u32_at(d: &[u8], i: usize) -> Result<u32, WireError> {
    match d.get(i..i + 4) {
        Some([a, b, c, e]) => Ok(u32::from_be_bytes([*a, *b, *c, *e])),
        _ => Err(WireError("truncated")),
    }
}

/// Reads the name at `pos`: its labels and the offset just past it. A compression pointer must
/// point before the label that holds it, so a chain of pointers always ends.
pub fn read_name(d: &[u8], pos: usize) -> Result<(Vec<Vec<u8>>, usize), WireError> {
    let mut labels = Vec::new();
    let mut at = pos;
    let mut end = None;
    let mut wire_len = 1usize;
    loop {
        let len = *d.get(at).ok_or(WireError("truncated name"))?;
        match len & 0xC0 {
            0x00 => {
                if len == 0 {
                    return Ok((labels, end.unwrap_or(at + 1)));
                }
                let l = usize::from(len);
                let label = d
                    .get(at + 1..at + 1 + l)
                    .ok_or(WireError("truncated label"))?;
                wire_len += l + 1;
                if wire_len > 255 {
                    return Err(WireError("name longer than 255 bytes"));
                }
                labels.push(label.to_vec());
                at += 1 + l;
            }
            0xC0 => {
                let target = usize::from(u16_at(d, at)? & 0x3FFF);
                if target >= at {
                    return Err(WireError("compression pointer does not point back"));
                }
                end.get_or_insert(at + 2);
                at = target;
            }
            _ => return Err(WireError("unknown label type")),
        }
    }
}

/// The query, if the server should read it: a header, exactly one question.
pub fn parse(d: &[u8]) -> Result<Request, WireError> {
    let id = u16_at(d, 0)?;
    let flags = u16_at(d, 2)?;
    if flags & 0x8000 != 0 {
        return Err(WireError("a response, not a query"));
    }
    if u16_at(d, 4)? != 1 {
        return Err(WireError("not exactly one question"));
    }
    let (labels, at) = read_name(d, 12)?;
    let qtype = u16_at(d, at)?;
    let qclass = u16_at(d, at + 2)?;
    Ok(Request {
        id,
        flags,
        question: Question {
            labels,
            qtype,
            qclass,
        },
    })
}

pub fn opcode(flags: u16) -> u16 {
    (flags >> 11) & 0x0F
}

/// The labels joined with `.`, each byte outside printable ASCII written `\DDD`, so a name with
/// odd bytes never normalizes into an allowed one.
pub fn name_text(labels: &[Vec<u8>]) -> String {
    let mut s = String::new();
    for (i, label) in labels.iter().enumerate() {
        if i > 0 {
            s.push('.');
        }
        for &b in label {
            if (33..=126).contains(&b) && b != b'.' && b != b'\\' {
                s.push(char::from(b));
            } else {
                s.push_str(&format!("\\{b:03}"));
            }
        }
    }
    s
}

/// The reply to `req`: its header flags kept with QR, AA and RA set and the rcode replaced, the
/// question copied, and each answer an A record whose name points at the question.
pub fn reply(req: &Request, rcode: u16, answers: &[(Ipv4Addr, u32)]) -> Vec<u8> {
    let labels = &req.question.labels;
    let flags = (req.flags | 0x8000 | 0x0400 | 0x0080) & !0x000F | (rcode & 0x000F);
    // at most 255 bytes of name: the answer count fits
    let count = u16::try_from(answers.len()).unwrap_or(0);
    let mut out = Vec::with_capacity(64 + 16 * answers.len());
    for word in [req.id, flags & !0x0200, 1, count, 0, 0] {
        out.extend_from_slice(&word.to_be_bytes());
    }
    for label in labels {
        // read_name keeps labels at most 63 bytes
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    out.extend_from_slice(&req.question.qtype.to_be_bytes());
    out.extend_from_slice(&req.question.qclass.to_be_bytes());
    for (ip, ttl) in answers.iter().take(usize::from(count)) {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    out
}

/// A recursive query for `name` (already normalized), type A.
pub fn query(id: u16, name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + name.len());
    for word in [id, 0x0100, 1, 0, 0, 0] {
        out.extend_from_slice(&word.to_be_bytes());
    }
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len().min(63) as u8);
        out.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    out.push(0);
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

/// What an upstream answered for an A query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstream {
    /// The A records for the name, following CNAMEs from it; maybe none
    Addresses(Vec<(Ipv4Addr, u32)>),
    NxDomain,
    /// Any other rcode
    Failed(u16),
}

type Labels = Vec<Vec<u8>>;

fn lower(labels: &[Vec<u8>]) -> Labels {
    labels.iter().map(|l| l.to_ascii_lowercase()).collect()
}

/// Reads an upstream's response to `query(id, name)`. The id, QR and the question must match.
/// Only A records owned by the name or by a CNAME reached from it count.
pub fn parse_response(d: &[u8], id: u16, name: &str) -> Result<(Upstream, bool), WireError> {
    if u16_at(d, 0)? != id {
        return Err(WireError("id does not match"));
    }
    let flags = u16_at(d, 2)?;
    if flags & 0x8000 == 0 {
        return Err(WireError("not a response"));
    }
    let truncated = flags & 0x0200 != 0;
    let (qd, an) = (u16_at(d, 4)?, u16_at(d, 6)?);
    if qd != 1 {
        return Err(WireError("not exactly one question"));
    }
    let want: Vec<Vec<u8>> = name
        .split('.')
        .filter(|l| !l.is_empty())
        .map(|l| l.as_bytes().to_vec())
        .collect();
    let (qlabels, mut at) = read_name(d, 12)?;
    if lower(&qlabels) != want || u16_at(d, at)? != TYPE_A || u16_at(d, at + 2)? != CLASS_IN {
        return Err(WireError("question does not match"));
    }
    at += 4;
    match flags & 0x000F {
        NOERROR => {}
        NXDOMAIN => return Ok((Upstream::NxDomain, truncated)),
        rc => return Ok((Upstream::Failed(rc), truncated)),
    }
    let mut cnames: Vec<(Labels, Labels)> = Vec::new();
    let mut a: Vec<(Labels, Ipv4Addr, u32)> = Vec::new();
    for _ in 0..an {
        let (owner, p) = read_name(d, at)?;
        let rtype = u16_at(d, p)?;
        let class = u16_at(d, p + 2)?;
        let ttl = u32_at(d, p + 4)?;
        let rdlen = usize::from(u16_at(d, p + 8)?);
        let rdata_at = p + 10;
        let rdata = d
            .get(rdata_at..rdata_at + rdlen)
            .ok_or(WireError("truncated rdata"))?;
        if class == CLASS_IN {
            if rtype == TYPE_A {
                if let [x, y, z, w] = rdata {
                    a.push((lower(&owner), Ipv4Addr::new(*x, *y, *z, *w), ttl));
                }
            } else if rtype == TYPE_CNAME {
                let (target, _) = read_name(d, rdata_at)?;
                cnames.push((lower(&owner), lower(&target)));
            }
        }
        at = rdata_at + rdlen;
    }
    let mut chain = vec![want];
    while chain.len() <= 8 {
        let last = chain.last().cloned().unwrap_or_default();
        match cnames.iter().find(|(o, _)| *o == last) {
            Some((_, t)) if !chain.contains(t) => chain.push(t.clone()),
            _ => break,
        }
    }
    let ips = a
        .into_iter()
        .filter(|(o, _, _)| chain.contains(o))
        .map(|(_, ip, ttl)| (ip, ttl))
        .collect();
    Ok((Upstream::Addresses(ips), truncated))
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    pub fn header(id: u16, flags: u16, counts: [u16; 4]) -> Vec<u8> {
        let mut v = Vec::new();
        for w in [id, flags, counts[0], counts[1], counts[2], counts[3]] {
            v.extend_from_slice(&w.to_be_bytes());
        }
        v
    }

    pub fn name(labels: &[&[u8]]) -> Vec<u8> {
        let mut v = Vec::new();
        for l in labels {
            v.push(l.len() as u8);
            v.extend_from_slice(l);
        }
        v.push(0);
        v
    }

    pub fn q(labels: &[&[u8]], qtype: u16) -> Vec<u8> {
        let mut v = header(0x1234, 0x0100, [1, 0, 0, 0]);
        v.extend(name(labels));
        v.extend_from_slice(&qtype.to_be_bytes());
        v.extend_from_slice(&1u16.to_be_bytes());
        v
    }

    #[test]
    fn reply_layout() {
        let r = parse(&q(&[b"Ex", b"com"], 1)).unwrap();
        assert_eq!(name_text(&r.question.labels), "Ex.com");
        let out = reply(&r, NXDOMAIN, &[]);
        // id, flags 0x8583 (QR AA RD RA, NXDOMAIN), one question, the name as sent
        assert_eq!(
            out,
            [
                &[0x12, 0x34, 0x85, 0x83, 0, 1, 0, 0, 0, 0, 0, 0][..],
                &name(&[b"Ex", b"com"]),
                &[0, 1, 0, 1]
            ]
            .concat()
        );
        let out = reply(&r, NOERROR, &[("192.0.2.1".parse().unwrap(), 300)]);
        assert_eq!(&out[6..8], &[0, 1]);
        assert_eq!(
            &out[out.len() - 16..],
            &[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 192, 0, 2, 1]
        );
    }

    #[test]
    fn refuses_malformed_queries() {
        assert!(parse(&[0; 11]).is_err());
        assert!(parse(&header(1, 0, [1, 0, 0, 0])).is_err());
        let mut two = q(&[b"x"], 1);
        two[5] = 2;
        assert!(parse(&two).is_err());
        let mut none = q(&[b"x"], 1);
        none[5] = 0;
        assert!(parse(&none).is_err());
        let mut resp = q(&[b"x"], 1);
        resp[2] |= 0x80;
        assert!(parse(&resp).is_err());
        // label type 0x40 / 0x80
        let mut v = header(1, 0, [1, 0, 0, 0]);
        v.extend_from_slice(&[0x41, b'a', 0, 0, 1, 0, 1]);
        assert!(parse(&v).is_err());
        // a name over 255 bytes
        let long: Vec<&[u8]> = vec![&[b'a'; 63][..]; 5];
        assert!(parse(&q(&long, 1)).is_err());
        let ok: Vec<&[u8]> = vec![&[b'a'; 63][..]; 3];
        assert!(parse(&q(&ok, 1)).is_ok());
    }

    #[test]
    fn compression_pointers_only_point_back() {
        // pointer to itself: a loop
        let mut v = header(1, 0, [1, 0, 0, 0]);
        v.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
        assert!(parse(&v).is_err());
        // forward pointer
        let mut v = header(1, 0, [1, 0, 0, 0]);
        v.extend_from_slice(&[0xC0, 20, 0, 1, 0, 1, 0, 0, 1, b'a', 0]);
        assert!(parse(&v).is_err());
        // a backward pointer is read
        let mut d = vec![0u8; 12];
        d.extend(name(&[b"example", b"com"]));
        let p = d.len();
        d.extend_from_slice(&[3, b'w', b'w', b'w', 0xC0, 12]);
        let (labels, end) = read_name(&d, p).unwrap();
        assert_eq!(name_text(&labels), "www.example.com");
        assert_eq!(end, d.len());
    }

    #[test]
    fn odd_bytes_are_escaped() {
        assert_eq!(
            name_text(&[b"a.b".to_vec(), b"x y".to_vec()]),
            "a\\046b.x\\032y"
        );
    }

    fn response(id: u16, rcode: u16, qname: &[&[u8]], answers: &[u8], an: u16) -> Vec<u8> {
        let mut v = header(id, 0x8180 | rcode, [1, an, 0, 0]);
        v.extend(name(qname));
        v.extend_from_slice(&[0, 1, 0, 1]);
        v.extend_from_slice(answers);
        v
    }

    fn rr_a(owner: &[u8], ip: [u8; 4], ttl: u32) -> Vec<u8> {
        let mut v = owner.to_vec();
        v.extend_from_slice(&[0, 1, 0, 1]);
        v.extend_from_slice(&ttl.to_be_bytes());
        v.extend_from_slice(&[0, 4]);
        v.extend_from_slice(&ip);
        v
    }

    #[test]
    fn upstream_answers_follow_cnames_from_the_name_only() {
        // pypi.org CNAME cdn.example (via pointer to 12), cdn.example A, other.example A
        let cdn = name(&[b"cdn", b"example"]);
        let mut ans = vec![0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60];
        ans.extend_from_slice(&(cdn.len() as u16).to_be_bytes());
        ans.extend(&cdn);
        ans.extend(rr_a(&cdn, [198, 51, 100, 10], 30));
        ans.extend(rr_a(&name(&[b"other", b"example"]), [198, 51, 100, 99], 30));
        let r = response(7, 0, &[b"PyPI", b"org"], &ans, 3);
        let (u, tc) = parse_response(&r, 7, "pypi.org").unwrap();
        assert!(!tc);
        assert_eq!(
            u,
            Upstream::Addresses(vec![("198.51.100.10".parse().unwrap(), 30)])
        );
        // wrong id, wrong question
        assert!(parse_response(&r, 8, "pypi.org").is_err());
        assert!(parse_response(&r, 7, "evil.example").is_err());
        let nx = response(7, NXDOMAIN, &[b"pypi", b"org"], &[], 0);
        assert_eq!(
            parse_response(&nx, 7, "pypi.org").unwrap().0,
            Upstream::NxDomain
        );
        let sf = response(7, SERVFAIL, &[b"pypi", b"org"], &[], 0);
        assert_eq!(
            parse_response(&sf, 7, "pypi.org").unwrap().0,
            Upstream::Failed(SERVFAIL)
        );
        // truncated answer section
        let short = response(7, 0, &[b"pypi", b"org"], &[0xC0, 12, 0, 1], 1);
        assert!(parse_response(&short, 7, "pypi.org").is_err());
    }

    #[test]
    fn query_round_trips() {
        let qb = query(9, "pypi.org");
        let r = parse(&qb).unwrap();
        assert_eq!(r.id, 9);
        assert_eq!(name_text(&r.question.labels), "pypi.org");
        assert_eq!(r.question.qtype, TYPE_A);
        assert_eq!(opcode(r.flags), 0);
    }
}
