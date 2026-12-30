//! What a commit or a tag says, read the way git reads it.

use crate::oid::Oid;
use crate::sshsig::{self, Fault, Signers};

/// The first lines of a commit, up to where git stops looking for parents.
pub(crate) struct CommitHead {
    pub parents: Vec<Oid>,
}

/// `None` for something git itself would not take as a commit.
///
/// Parents are the `parent` lines right after `tree` and nowhere else: git ignores one further
/// down, and a reader that did not would follow another history than git does.
pub(crate) fn commit_head(body: &[u8]) -> Option<CommitHead> {
    let (_, mut rest) = named(body, b"tree ")?;
    let mut parents = Vec::new();
    while rest.starts_with(b"parent ") {
        let (oid, r) = named(rest, b"parent ")?;
        parents.push(oid);
        rest = r;
    }
    rest.starts_with(b"author ")
        .then_some(CommitHead { parents })
}

/// `<label><40 hex>\n`, and what follows it.
fn named<'a>(b: &'a [u8], label: &[u8]) -> Option<(Oid, &'a [u8])> {
    let b = b.strip_prefix(label)?;
    let oid = Oid::from_hex(b.get(..40)?)?;
    Some((oid, b[40..].strip_prefix(b"\n")?))
}

/// Where the headers end: the empty line, or the end of an object without a message.
pub(crate) fn header_len(body: &[u8]) -> usize {
    body.windows(2)
        .position(|w| w == b"\n\n")
        .map_or(body.len(), |i| i + 1)
}

/// Whether the signature in a commit's `gpgsig` header counts.
///
/// What was signed is the commit without that header. A second signature, or one for the
/// commit's SHA-256 form, leaves room for two readings of what was signed, so neither counts.
pub(crate) fn commit_signature(body: &[u8], signers: &Signers) -> Result<(), Fault> {
    let end = header_len(body);
    let (mut payload, mut sig, mut inside) =
        (Vec::with_capacity(body.len()), None::<Vec<u8>>, false);
    for line in body[..end].split_inclusive(|&b| b == b'\n') {
        if inside && line.first() == Some(&b' ') {
            if let Some(s) = sig.as_mut() {
                s.extend_from_slice(&line[1..]);
            }
            continue;
        }
        inside = false;
        if let Some(first) = line.strip_prefix(b"gpgsig ") {
            if sig.replace(first.to_vec()).is_some() {
                return Err(Fault::Malformed);
            }
            inside = true;
        } else if line.starts_with(b"gpgsig") {
            return Err(Fault::Malformed);
        } else {
            payload.extend_from_slice(line);
        }
    }
    let sig = sig.ok_or(Fault::Missing)?;
    // git handles a header as a C string in places: a NUL could end it early for one reader
    if body[..end].contains(&0) {
        return Err(Fault::Malformed);
    }
    payload.extend_from_slice(&body[end..]);
    sshsig::check(&payload, &sig, signers)
}

pub(crate) struct TagHead {
    pub target: Oid,
    pub name: Vec<u8>,
}

pub(crate) fn tag_head(body: &[u8]) -> Option<TagHead> {
    let (target, rest) = named(body, b"object ")?;
    let rest = rest.strip_prefix(b"type ")?;
    let nl = rest.iter().position(|&b| b == b'\n')?;
    if !matches!(&rest[..nl], b"commit" | b"tree" | b"blob" | b"tag") {
        return None;
    }
    let rest = rest[nl + 1..].strip_prefix(b"tag ")?;
    let nl = rest.iter().position(|&b| b == b'\n')?;
    // no ref name is longer, and what is remembered of a tag stays small
    (nl <= crate::push::MAX_REF).then(|| TagHead {
        target,
        name: rest[..nl].to_vec(),
    })
}

/// Whether the signature at the end of a tag counts. Like git, the last line that opens one
/// starts it, and all before that line is what was signed.
pub(crate) fn tag_signature(body: &[u8], signers: &Signers) -> Result<(), Fault> {
    const OPENERS: [&[u8]; 4] = [
        b"-----BEGIN SSH SIGNATURE-----",
        b"-----BEGIN PGP SIGNATURE-----",
        b"-----BEGIN PGP MESSAGE-----",
        b"-----BEGIN SIGNED MESSAGE-----",
    ];
    let (mut at, mut start) = (0, None);
    for line in body.split_inclusive(|&b| b == b'\n') {
        if OPENERS.iter().any(|o| line.starts_with(o)) {
            start = Some(at);
        }
        at += line.len();
    }
    let start = start.ok_or(Fault::Missing)?;
    if start < header_len(body) || body[..header_len(body)].contains(&0) {
        return Err(Fault::Malformed);
    }
    sshsig::check(&body[..start], &body[start..], signers)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const PGP: &str = "-----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----\n";

    #[test]
    fn parents_are_read_where_git_reads_them() {
        let c = format!("tree {A}\nparent {B}\nauthor x\nparent {A}\ncommitter x\n\nparent {A}\n");
        assert_eq!(
            commit_head(c.as_bytes()).unwrap().parents,
            [Oid::from_hex(B.as_bytes()).unwrap()]
        );
        for bad in [
            String::new(),
            format!("tree {A}"),
            format!("tree {A}\nparent {}\nauthor x\n", &B[1..]),
            format!("parent {B}\ntree {A}\nauthor x\n"),
            format!("tree {A}\ncommitter x\n"),
            format!("tree {A}\r\nauthor x\n"),
        ] {
            assert!(commit_head(bad.as_bytes()).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_signature_is_a_header_and_there_is_one() {
        let c = |extra: &str, msg: &str| format!("tree {A}\nauthor x\ncommitter x\n{extra}\n{msg}");
        let of = |s: String| commit_signature(s.as_bytes(), &Signers::default());
        let sig = format!("gpgsig {PGP}");
        assert_eq!(of(c(&sig, "m\n")), Ok(()));
        assert_eq!(of(c("", &sig)), Err(Fault::Missing));
        assert_eq!(
            of(c(&format!("mergetag object {B}\n {sig}"), "m\n")),
            Err(Fault::Missing)
        );
        assert_eq!(of(c(&format!("{sig}{sig}"), "m\n")), Err(Fault::Malformed));
        assert_eq!(
            of(c(&format!("{sig}gpgsig-sha256 {PGP}"), "m\n")),
            Err(Fault::Malformed)
        );
        assert_eq!(of(c(&format!("x \0\n{sig}"), "m\n")), Err(Fault::Malformed));
        assert_eq!(of(c("gpgsig yes, really\n", "m\n")), Err(Fault::Malformed));
    }

    #[test]
    fn a_tag_is_signed_at_its_end() {
        let t = |msg: &str| format!("object {A}\ntype commit\ntag v1\ntagger x\n\n{msg}");
        let of = |s: String| tag_signature(s.as_bytes(), &Signers::default());
        assert_eq!(tag_head(t("m\n").as_bytes()).unwrap().name, b"v1");
        assert_eq!(of(t("m\n")), Err(Fault::Missing));
        assert_eq!(
            of(t("m -----BEGIN PGP SIGNATURE-----\n")),
            Err(Fault::Missing)
        );
        assert_eq!(of(t("m\n-----BEGIN PGP SIGNATURE-----\nx\n")), Ok(()));
        assert_eq!(
            of(t("m\n-----BEGIN SSH SIGNATURE-----\nx\n")),
            Err(Fault::Malformed)
        );
        assert!(tag_head(b"object x\n").is_none());
    }
}
