//! What a repository says it has before a push: the reply to `info/refs` for `git-receive-pack`.
//!
//! The gateway reads its own copy for each push. The one the zone saw is only what the zone was
//! told, and its word for where a branch is counts for nothing.

use std::collections::BTreeMap;

use crate::oid::Oid;
use crate::pktline::{self, FLUSH, Pkt};

/// The capabilities a push through the gateway can use. The rest is taken out of what the zone
/// is told, so git does not ask for it: a push certificate or push options (which some forges
/// obey as commands, merging a request for one) are not judged here.
const PASSED: &[&str] = &[
    "agent",
    "atomic",
    "delete-refs",
    "object-format",
    "ofs-delta",
    "quiet",
    "report-status",
    "report-status-v2",
    "session-id",
    "side-band-64k",
];

pub(crate) fn passes(cap: &str) -> bool {
    let (name, value) = cap
        .split_once('=')
        .map_or((cap, None), |(n, v)| (n, Some(v)));
    PASSED.contains(&name) && (name != "object-format" || value == Some("sha1"))
}

/// The branches and tags of a repository, and what it can do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Advertisement {
    /// `refs/heads/…` and `refs/tags/…` only. A forge also lists refs that are not the
    /// repository's own work: heads of pull requests from anywhere, or `.have` lines for
    /// objects of its forks. Taken for the repository's history they would vouch for commits
    /// nobody let in
    refs: BTreeMap<String, Oid>,
    caps: Vec<String>,
}

impl Advertisement {
    /// Reads the whole body of the reply.
    pub fn read(body: &[u8]) -> Result<Self, String> {
        let bad =
            |e: &dyn std::fmt::Display| format!("the forge's list of refs cannot be read: {e}");
        let (head, n) = pktline::section(body).map_err(|e| bad(&e))?;
        if head.len() != 1 || pktline::chomp(head[0]) != b"# service=git-receive-pack" {
            return Err(bad(&"it is not one for a push"));
        }
        let mut at = n;
        let (mut out, mut first) = (Advertisement::default(), true);
        loop {
            let (line, n) = match pktline::first(&body[at..]).map_err(|e| bad(&e))? {
                Some((Pkt::Data(d), n)) => (d, n),
                Some((Pkt::Flush, n)) if at + n == body.len() => return Ok(out),
                Some((Pkt::Flush, _)) => return Err(bad(&"something follows its end")),
                None => return Err(bad(&"it ends early")),
            };
            at += n;
            let (line, caps) = pktline::split_caps(line);
            if line == b"version 1" || line.starts_with(b"shallow ") {
                continue;
            }
            if std::mem::take(&mut first) {
                let caps = std::str::from_utf8(caps.unwrap_or_default()).map_err(|e| bad(&e))?;
                if caps
                    .split(' ')
                    .any(|c| c.starts_with("object-format=") && c != "object-format=sha1")
                {
                    return Err("the repository does not use SHA-1 object names, the only ones the gateway reads".into());
                }
                out.caps = caps
                    .split(' ')
                    .filter(|c| passes(c))
                    .map(str::to_string)
                    .collect();
            }
            let oid = line
                .get(..40)
                .and_then(Oid::from_hex)
                .filter(|_| line.get(40) == Some(&b' '));
            let oid = oid.ok_or_else(|| bad(&"a line names no object"))?;
            let name = &line[41..];
            if name.starts_with(b"refs/heads/") || name.starts_with(b"refs/tags/") {
                // a name that is not text cannot be pushed either: `parse_commands` refuses it
                if let Ok(name) = std::str::from_utf8(name) {
                    out.refs.insert(name.to_string(), oid);
                }
            }
        }
    }

    pub fn get(&self, name: &str) -> Option<Oid> {
        self.refs.get(name).copied()
    }

    pub fn refs(&self) -> impl Iterator<Item = (&str, Oid)> {
        self.refs.iter().map(|(n, o)| (n.as_str(), *o))
    }

    /// The reply for the zone: these refs and these capabilities, nothing else.
    ///
    /// git leaves out of a pack what it believes the other side has, so being told of fewer refs
    /// makes it send what the judge needs to see.
    pub fn for_zone(&self) -> Vec<u8> {
        // 40 for the object, 4 for the length, a space and the end of the line
        let lines = self.refs.keys().map(|n| n.len() + 46);
        let mut out = Vec::with_capacity(lines.sum::<usize>() + 4096);
        pktline::put(&mut out, b"# service=git-receive-pack\n");
        out.extend_from_slice(FLUSH);
        let mut caps = format!("\0{}", self.caps.join(" "));
        for (name, oid) in &self.refs {
            pktline::put(
                &mut out,
                format!("{oid} {name}{}\n", std::mem::take(&mut caps)).as_bytes(),
            );
        }
        if self.refs.is_empty() {
            pktline::put(
                &mut out,
                format!("{} capabilities^{{}}{caps}\n", Oid::ZERO).as_bytes(),
            );
        }
        out.extend_from_slice(FLUSH);
        out
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn body(lines: &[String]) -> Vec<u8> {
        let mut b = Vec::new();
        pktline::put(&mut b, b"# service=git-receive-pack\n");
        b.extend_from_slice(FLUSH);
        lines
            .iter()
            .for_each(|l| pktline::put(&mut b, l.as_bytes()));
        b.extend_from_slice(FLUSH);
        b
    }

    #[test]
    fn only_branches_tags_and_judged_capabilities_reach_the_zone() {
        let (a, b) = ("a".repeat(40), "b".repeat(40));
        let ad = Advertisement::read(&body(&[
            format!("{b} .have\0report-status side-band-64k push-options push-cert=123 object-format=sha1 agent=git/x\n"),
            format!("{a} refs/heads/main\n"),
            format!("{b} refs/pull/1/head\n"),
            format!("{a} refs/tags/v1"),
        ]))
        .unwrap();
        assert_eq!(
            ad.refs().map(|r| r.0).collect::<Vec<_>>(),
            ["refs/heads/main", "refs/tags/v1"]
        );
        let told = String::from_utf8(ad.for_zone()).unwrap();
        assert!(
            told.contains(&format!(
                "{a} refs/heads/main\0report-status side-band-64k object-format=sha1 agent=git/x\n"
            )),
            "{told}"
        );
        assert!(!told.contains(&b) && !told.contains("push-"));
        assert_eq!(Advertisement::read(&ad.for_zone()), Ok(ad));
    }

    #[test]
    fn an_empty_repository_has_only_capabilities() {
        let ad = Advertisement::read(&body(&[format!(
            "{} capabilities^{{}}\0atomic",
            "0".repeat(40)
        )]))
        .unwrap();
        assert_eq!(ad.refs().count(), 0);
        assert_eq!(Advertisement::read(&ad.for_zone()), Ok(ad));
    }

    #[test]
    fn a_reply_that_is_not_one_is_an_error() {
        let a = "a".repeat(40);
        let good = body(&[format!("{a} refs/heads/main\0atomic\n")]);
        for n in 0..good.len() {
            assert!(Advertisement::read(&good[..n]).is_err(), "cut at {n}");
        }
        let more = [&good[..], b"0000"].concat();
        assert!(Advertisement::read(&more).is_err());
        assert!(Advertisement::read(b"<html>sign in</html>").is_err());
        assert!(Advertisement::read(&body(&[format!("{}  x", "a".repeat(39))])).is_err());
        let sha256 = body(&[format!(
            "{} refs/heads/main\0object-format=sha256\n",
            "a".repeat(64)
        )]);
        assert!(Advertisement::read(&sha256).unwrap_err().contains("SHA-1"));
    }
}
