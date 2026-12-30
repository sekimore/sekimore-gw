//! git's pkt-lines, read from a buffer that may not hold all of one yet.

use std::fmt;

/// Largest pkt-line git allows, its four length digits included.
pub const MAX_PKT: usize = 65520;
pub const FLUSH: &[u8] = b"0000";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pkt<'a> {
    Flush,
    Data(&'a [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PktError {
    /// The four digits are not a length, or a length no pkt-line here can have. The special
    /// packets of protocol 2 (`0001`, `0002`) are among them: nothing read here uses them
    BadLength,
    /// The data ends inside a line, or before the flush
    Truncated,
}

impl fmt::Display for PktError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PktError::BadLength => "a pkt-line has an invalid length",
            PktError::Truncated => "the pkt-lines end early",
        })
    }
}

/// The first pkt-line of `buf` and how many bytes it takes; `None` when more bytes are needed.
pub fn first(buf: &[u8]) -> Result<Option<(Pkt<'_>, usize)>, PktError> {
    let Some(head) = buf.get(..4) else {
        return Ok(None);
    };
    let mut n = 0usize;
    for &b in head {
        n = n * 16 + (b as char).to_digit(16).ok_or(PktError::BadLength)? as usize;
    }
    match n {
        0 => Ok(Some((Pkt::Flush, 4))),
        1..=3 => Err(PktError::BadLength),
        n if n > MAX_PKT => Err(PktError::BadLength),
        n => Ok(buf.get(4..n).map(|d| (Pkt::Data(d), n))),
    }
}

/// The lines up to the first flush, and how many bytes they take with it.
pub fn section(buf: &[u8]) -> Result<(Vec<&[u8]>, usize), PktError> {
    let (mut lines, mut at) = (Vec::new(), 0);
    loop {
        match first(&buf[at..])? {
            None => return Err(PktError::Truncated),
            Some((Pkt::Flush, n)) => return Ok((lines, at + n)),
            Some((Pkt::Data(d), n)) => {
                lines.push(d);
                at += n;
            }
        }
    }
}

/// Appends `payload` as one pkt-line. What does not fit in one is cut: callers write lines whose
/// size they have bounded.
pub fn put(out: &mut Vec<u8>, payload: &[u8]) {
    let payload = &payload[..payload.len().min(MAX_PKT - 4)];
    out.extend_from_slice(format!("{:04x}", payload.len() + 4).as_bytes());
    out.extend_from_slice(payload);
}

pub(crate) fn chomp(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\n").unwrap_or(line)
}

/// Splits the capabilities git writes behind a NUL from the rest of a line.
pub(crate) fn split_caps(line: &[u8]) -> (&[u8], Option<&[u8]>) {
    match line.iter().position(|&b| b == 0) {
        Some(i) => (chomp(&line[..i]), Some(chomp(&line[i + 1..]))),
        None => (chomp(line), None),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn lines_are_read_whole_or_asked_for() {
        assert_eq!(first(b"0006a\nrest"), Ok(Some((Pkt::Data(b"a\n"), 6))));
        assert_eq!(first(b"0004"), Ok(Some((Pkt::Data(b""), 4))));
        assert_eq!(first(b"0000"), Ok(Some((Pkt::Flush, 4))));
        for part in [&b""[..], b"000", b"0006a"] {
            assert_eq!(first(part), Ok(None));
        }
        for bad in [
            &b"0001"[..],
            b"0002",
            b"0003",
            b"fff1",
            b"ffff",
            b"-001",
            b"+004",
            b"00 4",
            b"\xff\xff\xff\xff",
        ] {
            assert_eq!(first(bad), Err(PktError::BadLength), "{bad:?}");
        }
    }

    #[test]
    fn a_section_needs_its_flush() {
        assert_eq!(section(b"0006a\n0000x"), Ok((vec![&b"a\n"[..]], 10)));
        assert_eq!(section(b"0006a\n"), Err(PktError::Truncated));
    }

    #[test]
    fn what_is_written_reads_back() {
        for n in [0, 1, 1000, MAX_PKT - 4, MAX_PKT + 10] {
            let mut out = Vec::new();
            put(&mut out, &vec![b'x'; n]);
            let want = n.min(MAX_PKT - 4);
            assert_eq!(
                first(&out),
                Ok(Some((Pkt::Data(&vec![b'x'; want]), want + 4)))
            );
        }
    }
}
