//! The few types of the SSH wire format that are needed (RFC 4251, section 5).

/// Takes values off the front; `None` when the bytes run out.
pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }

    pub fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn string(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u32()?).ok()?;
        self.take(n)
    }

    /// A positive number, without the zero byte that keeps its first bit from being a sign. Written
    /// in no other way than the shortest.
    pub fn mpint(&mut self) -> Option<&'a [u8]> {
        match self.string()? {
            [0, rest @ ..] if rest.first().is_some_and(|b| *b >= 0x80) => Some(rest),
            n if n.first().is_some_and(|b| (1..0x80).contains(b)) => Some(n),
            _ => None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Panics above 4 GB, which no message here comes near ([`crate::MAX_REPLY`]).
pub(crate) fn put_string(v: &mut Vec<u8>, s: &[u8]) {
    let n = u32::try_from(s.len()).expect("a string of the protocol under 4 GB");
    v.extend(n.to_be_bytes());
    v.extend(s);
}
