//! The files of one stream.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::MAX_LINE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    /// The number of its first record, whether or not that is written yet
    pub first: u64,
    pub len: u64,
}

pub fn path(dir: &Path, first: u64) -> PathBuf {
    dir.join(format!("{first:012}.jsonl"))
}

fn first_of(name: &str) -> Option<u64> {
    let n = name.strip_suffix(".jsonl")?;
    (n.len() >= 12 && n.bytes().all(|b| b.is_ascii_digit()))
        .then(|| n.parse().ok())
        .flatten()
        .filter(|n| *n > 0)
}

pub fn create_dir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

/// For adding at the end; it has to be a new one if `new`.
pub fn open(dir: &Path, first: u64, new: bool) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create_new(new)
        .mode(0o600)
        .open(path(dir, first))
}

/// The record of a line of `s`, if it is one: an object with a number not below `from`, and not
/// one that is out of reach in a segment of that size.
pub fn record(line: &[u8], s: Segment, from: u64) -> Option<(u64, Value)> {
    let v: Value = serde_json::from_slice(line).ok()?;
    let seq = v.as_object()?.get("seq")?.as_u64()?;
    (seq >= from && seq - s.first < s.len).then_some((seq, v))
}

/// The segments there are, oldest first, and the number of the next record. What a crash left of
/// a last line is cut off, so that the next line does not become a part of it.
pub fn scan(dir: &Path) -> io::Result<(Vec<Segment>, u64)> {
    let entries = match std::fs::read_dir(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((Vec::new(), 1)),
        r => r?,
    };
    let mut segs = Vec::new();
    for e in entries {
        let e = e?;
        if let Some(first) = e.file_name().to_str().and_then(first_of) {
            segs.push(Segment {
                first,
                len: e.metadata()?.len(),
            });
        }
    }
    segs.sort_by_key(|s| s.first);
    let Some(last) = segs.last_mut() else {
        return Ok((segs, 1));
    };
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path(dir, last.first))?;
    let (end, next) = whole_lines(&mut f, *last)?;
    if end != last.len {
        f.set_len(end)?;
        last.len = end;
    }
    Ok((segs, next))
}

/// Where the last record of a segment ends, and the number after it.
fn whole_lines(f: &mut File, s: Segment) -> io::Result<(u64, u64)> {
    // the end is enough, unless there is more broken than one line
    let tail = 4 * MAX_LINE as u64;
    for from in [s.len.saturating_sub(tail), 0] {
        f.seek(SeekFrom::Start(from))?;
        let mut b = Vec::new();
        f.take(s.len - from).read_to_end(&mut b)?;
        let mut end = b.len();
        while let Some(nl) = b
            .get(..end)
            .and_then(|b| b.iter().rposition(|c| *c == b'\n'))
        {
            let start = b
                .get(..nl)
                .and_then(|b| b.iter().rposition(|c| *c == b'\n'))
                .map_or(0, |p| p + 1);
            let line = b.get(start..nl).unwrap_or_default();
            if let Some((seq, _)) = record(line, s, s.first) {
                return Ok((from + nl as u64 + 1, seq + 1));
            }
            end = start;
        }
        if from == 0 {
            break;
        }
    }
    Ok((0, s.first))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn names() {
        assert_eq!(first_of("000000000001.jsonl"), Some(1));
        assert_eq!(first_of("1000000000001.jsonl"), Some(1_000_000_000_001));
        for bad in [
            "1.jsonl",
            "000000000000.jsonl",
            "00000000000a.jsonl",
            "000000000001.json",
            "+00000000001.jsonl",
            "99999999999999999999999.jsonl",
        ] {
            assert_eq!(first_of(bad), None, "{bad}");
        }
    }
}
