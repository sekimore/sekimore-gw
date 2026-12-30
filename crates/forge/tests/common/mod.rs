//! Builds packs by hand, good and bad, for what real git never sends.
#![allow(dead_code, clippy::unwrap_used)]

use std::io::Write;

use flate2::{Compression, write::ZlibEncoder};
use sekimore_gw_forge::Oid;
use sekimore_gw_forge::pktline;

pub const COMMIT: u8 = 1;
pub const TREE: u8 = 2;
pub const BLOB: u8 = 3;
pub const TAG: u8 = 4;

pub enum Entry {
    Whole(u8, Vec<u8>),
    /// On the entry with this index
    Ofs(usize, Vec<u8>),
    Ref(Oid, Vec<u8>),
    /// As it is, header and all
    Raw(Vec<u8>),
}

pub fn zlib(b: &[u8]) -> Vec<u8> {
    let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

pub fn object_header(kind: u8, size: usize) -> Vec<u8> {
    let (mut out, mut size) = (vec![(kind << 4) | (size & 15) as u8], size >> 4);
    while size > 0 {
        *out.last_mut().unwrap() |= 0x80;
        out.push((size & 0x7f) as u8);
        size >>= 7;
    }
    out
}

fn ofs(mut n: u64) -> Vec<u8> {
    let mut b = vec![(n & 0x7f) as u8];
    n >>= 7;
    while n > 0 {
        n -= 1;
        b.insert(0, (n & 0x7f) as u8 | 0x80);
        n >>= 7;
    }
    b
}

fn oid_bytes(o: &Oid) -> Vec<u8> {
    let h = o.to_string();
    (0..20)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Puts the checksum at the end.
pub fn seal(mut body: Vec<u8>) -> Vec<u8> {
    let sum = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &body);
    body.extend_from_slice(sum.as_ref());
    body
}

pub fn pack(entries: &[Entry]) -> Vec<u8> {
    let mut out = b"PACK\0\0\0\x02".to_vec();
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    let mut at = Vec::new();
    for e in entries {
        at.push(out.len() as u64);
        match e {
            Entry::Whole(k, b) => {
                out.extend(object_header(*k, b.len()));
                out.extend(zlib(b));
            }
            Entry::Ofs(i, d) => {
                let back = out.len() as u64 - at[*i];
                out.extend(object_header(6, d.len()));
                out.extend(ofs(back));
                out.extend(zlib(d));
            }
            Entry::Ref(o, d) => {
                out.extend(object_header(7, d.len()));
                out.extend(oid_bytes(o));
                out.extend(zlib(d));
            }
            Entry::Raw(b) => out.extend_from_slice(b),
        }
    }
    seal(out)
}

fn varint(mut n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        out.push((n & 0x7f) as u8 | if n > 0x7f { 0x80 } else { 0 });
        n >>= 7;
        if n == 0 {
            return out;
        }
    }
}

/// A delta that keeps what both begin with and writes the rest.
pub fn delta(from: &[u8], to: &[u8]) -> Vec<u8> {
    let same = from
        .iter()
        .zip(to)
        .take_while(|(a, b)| a == b)
        .count()
        .min(0xffff);
    let mut d = [varint(from.len()), varint(to.len())].concat();
    if same > 0 {
        d.extend([0x80 | 0x10 | 0x20, (same & 0xff) as u8, (same >> 8) as u8]);
    }
    for part in to[same..].chunks(127) {
        d.push(part.len() as u8);
        d.extend_from_slice(part);
    }
    d
}

pub const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// A commit; "signed" by an OpenPGP block, which counts unread as long as no `signers` are named.
pub fn commit(parents: &[Oid], signed: bool, message: &str) -> Vec<u8> {
    let mut s = format!("tree {EMPTY_TREE}\n");
    parents.iter().for_each(|p| s += &format!("parent {p}\n"));
    s += "author A <a@example.com> 0 +0000\ncommitter A <a@example.com> 0 +0000\n";
    if signed {
        s += "gpgsig -----BEGIN PGP SIGNATURE-----\n \n iQ==\n -----END PGP SIGNATURE-----\n";
    }
    (s + "\n" + message + "\n").into_bytes()
}

pub fn commit_oid(body: &[u8]) -> Oid {
    Oid::of("commit", body)
}

pub fn tag(target: Oid, name: &str, signed: bool) -> Vec<u8> {
    let sig = if signed {
        "-----BEGIN PGP SIGNATURE-----\n\niQ==\n-----END PGP SIGNATURE-----\n"
    } else {
        ""
    };
    format!("object {target}\ntype commit\ntag {name}\ntagger A <a@example.com> 0 +0000\n\n{name}\n{sig}").into_bytes()
}

pub const CAPS: &str = "report-status side-band-64k object-format=sha1 agent=git/2.50";

pub fn commands(list: &[(Oid, Oid, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, (old, new, name)) in list.iter().enumerate() {
        let caps = if i == 0 {
            format!("\0 {CAPS}")
        } else {
            String::new()
        };
        pktline::put(&mut out, format!("{old} {new} {name}{caps}").as_bytes());
    }
    out.extend_from_slice(pktline::FLUSH);
    out
}

pub fn advert(refs: &[(&str, Oid)]) -> sekimore_gw_forge::advert::Advertisement {
    let mut b = Vec::new();
    pktline::put(&mut b, b"# service=git-receive-pack\n");
    b.extend_from_slice(pktline::FLUSH);
    let mut caps = format!("\0{CAPS} delete-refs");
    if refs.is_empty() {
        pktline::put(
            &mut b,
            format!("{} capabilities^{{}}{caps}\n", Oid::ZERO).as_bytes(),
        );
    }
    for (n, o) in refs {
        pktline::put(
            &mut b,
            format!("{o} {n}{}\n", std::mem::take(&mut caps)).as_bytes(),
        );
    }
    b.extend_from_slice(pktline::FLUSH);
    sekimore_gw_forge::advert::Advertisement::read(&b).unwrap()
}

/// The same numbers on every run, so a failure can be run again.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}
