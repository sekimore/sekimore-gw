//! Object names. SHA-1 only: a repository with SHA-256 names is refused, not half read.

use std::fmt;

use ring::digest;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Oid([u8; 20]);

impl Oid {
    pub const LEN: usize = 20;
    /// What git writes for "no object": the old name of a new ref, the new name of a deleted one.
    pub const ZERO: Oid = Oid([0; 20]);

    pub fn from_bytes(b: [u8; 20]) -> Self {
        Oid(b)
    }

    /// Exactly 40 hex digits. Upper case is read too, because git reads it.
    pub fn from_hex(s: &[u8]) -> Option<Self> {
        if s.len() != 40 {
            return None;
        }
        let mut out = [0u8; 20];
        for (o, pair) in out.iter_mut().zip(s.chunks_exact(2)) {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            *o = (hi * 16 + lo) as u8;
        }
        Some(Oid(out))
    }

    pub fn is_zero(&self) -> bool {
        *self == Oid::ZERO
    }

    /// The first characters, for messages.
    pub fn short(&self) -> String {
        self.to_string()[..10].to_string()
    }

    /// The name git gives an object of this kind and content.
    pub fn of(kind: &str, body: &[u8]) -> Self {
        let mut h = Hasher::object(kind, body.len() as u64);
        h.update(body);
        h.finish()
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

pub(crate) struct Hasher(digest::Context);

impl Hasher {
    pub fn new() -> Self {
        Hasher(digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY))
    }
    pub fn object(kind: &str, size: u64) -> Self {
        let mut h = Hasher::new();
        h.update(format!("{kind} {size}\0").as_bytes());
        h
    }
    pub fn update(&mut self, b: &[u8]) {
        self.0.update(b);
    }
    pub fn finish(self) -> Oid {
        let mut out = [0u8; 20];
        out.copy_from_slice(self.0.finish().as_ref());
        Oid(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn names_are_gits() {
        // `git hash-object -t tree /dev/null` and `printf 'hi\n' | git hash-object --stdin`
        assert_eq!(
            Oid::of("tree", b"").to_string(),
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        );
        assert_eq!(
            Oid::of("blob", b"hi\n").to_string(),
            "45b983be36b73c0788dc9cbcb76cbb80fc7bb057"
        );
    }

    #[test]
    fn only_forty_hex_digits_are_a_name() {
        assert!(Oid::from_hex(&[b'a'; 40]).is_some());
        assert_eq!(Oid::from_hex(&[b'A'; 40]), Oid::from_hex(&[b'a'; 40]));
        for bad in [
            &[b'a'; 39][..],
            &[b'a'; 41],
            &[b'a'; 64],
            &[b'g'; 40],
            b"",
            &[0xff; 40],
        ] {
            assert_eq!(Oid::from_hex(bad), None);
        }
    }
}
