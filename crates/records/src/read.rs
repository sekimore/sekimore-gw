//! Reading a stream, page by page.

use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::path::Path;

use serde_json::Value;

use crate::MAX_PAGE;
use crate::segment::{Segment, path, record};

/// Bytes of lines in one page, so that an answer stays small whatever the limit asked for.
const MAX_PAGE_BYTES: usize = 1 << 20;

#[derive(Debug, Default, PartialEq)]
pub struct Page {
    /// In the order they were written
    pub records: Vec<Value>,
    /// To go on after; None if these are the last ones
    pub next: Option<u64>,
    /// Lines among them that are not records: a disk or a crash broke them
    pub damaged: u64,
}

/// The records numbered above `after`, at most `limit`. `segs` as they were a moment ago: one that
/// went since is passed over, and lines added since are not looked at.
pub fn page(dir: &Path, segs: &[Segment], after: u64, limit: usize) -> io::Result<Page> {
    let limit = limit.clamp(1, MAX_PAGE);
    let from = segs
        .partition_point(|s| s.first <= after.saturating_add(1))
        .saturating_sub(1);
    let mut p = Page::default();
    let (mut last, mut bytes) = (after, 0);
    // those after the last record of a page are for the page that follows
    let mut damaged = 0;
    for s in segs.get(from..).unwrap_or_default() {
        let mut b = Vec::new();
        let segment = path(dir, s.first);
        crate::disk::asks(&segment);
        match File::open(segment) {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            f => f?.take(s.len).read_to_end(&mut b)?,
        };
        let mut seen = s.first;
        for line in b.split_inclusive(|c| *c == b'\n') {
            let Some((seq, mut v)) = record(line, *s, seen) else {
                damaged += u64::from(seen > after);
                continue;
            };
            seen = seq + 1;
            if seq <= after {
                continue;
            }
            harmless(&mut v);
            // what it takes in the answer
            let size = v.to_string().len();
            if p.records.len() == limit || bytes + size > MAX_PAGE_BYTES && bytes > 0 {
                p.next = Some(last);
                return Ok(p);
            }
            p.records.push(v);
            last = seq;
            p.damaged += std::mem::take(&mut damaged);
            bytes += size;
        }
    }
    p.damaged += damaged;
    Ok(p)
}

/// What was recorded is printable ASCII already; what is on the disk now need not be.
fn harmless(v: &mut Value) {
    match v {
        Value::String(s) => {
            if let Some(h) = escaped(s) {
                *s = h;
            }
        }
        Value::Array(a) => a.iter_mut().for_each(harmless),
        Value::Object(o) => {
            o.values_mut().for_each(harmless);
            if o.keys().any(|k| escaped(k).is_some()) {
                *o = std::mem::take(o)
                    .into_iter()
                    .map(|(k, v)| (escaped(&k).unwrap_or(k), v))
                    .collect();
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn escaped(s: &str) -> Option<String> {
    let fine = |c: char| (' '..='~').contains(&c);
    (!s.chars().all(fine)).then(|| {
        s.chars()
            .flat_map(|c| {
                let (as_is, other) = if fine(c) {
                    (Some(c), None)
                } else {
                    (None, Some(c.escape_unicode()))
                };
                as_is.into_iter().chain(other.into_iter().flatten())
            })
            .collect()
    })
}
