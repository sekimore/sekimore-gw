//! Host names and the allow list they are judged against.
//!
//! An entry is one of:
//! - `example.com`: that name only
//! - `*.example.com`: every name under `example.com`, not `example.com` itself
//! - `.example.com`: `example.com` and every name under it
//!
//! Matching is on label boundaries: `.example.com` does not match `badexample.com`.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;

/// A host name as the gateway compares it: lower case, no trailing dot, LDH labels (`_` allowed,
/// as some services use it), each 1..=63 bytes, at most 253 bytes in all, and not an IP address.
/// `None` for anything else.
pub fn normalize_host(raw: &str) -> Option<String> {
    let s = raw.strip_suffix('.').unwrap_or(raw);
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    if s.parse::<IpAddr>().is_ok() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
    }
    // a name whose last label is all digits reads as an address to many resolvers
    if lower
        .rsplit('.')
        .next()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(lower)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pattern {
    Exact(String),
    /// `*.base`: names under `base` only
    Under(String),
    /// `.base`: `base` and names under it
    BaseAndUnder(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternError {
    pub entry: String,
    pub reason: &'static str,
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.entry, self.reason)
    }
}

impl std::error::Error for PatternError {}

impl Pattern {
    pub fn parse(entry: &str) -> Result<Pattern, PatternError> {
        let err = |reason| PatternError {
            entry: entry.to_string(),
            reason,
        };
        if entry.trim() != entry || entry.is_empty() {
            return Err(err("empty or surrounded by spaces"));
        }
        let (kind, rest): (fn(String) -> Pattern, &str) = if let Some(r) = entry.strip_prefix("*.")
        {
            (Pattern::Under, r)
        } else if let Some(r) = entry.strip_prefix('.') {
            (Pattern::BaseAndUnder, r)
        } else {
            (Pattern::Exact, entry)
        };
        if rest.contains('*') {
            return Err(err(
                "a wildcard is only allowed as the first label (*.example.com)",
            ));
        }
        if rest.parse::<IpAddr>().is_ok() || rest.contains(':') || rest.contains('/') {
            return Err(err("an IP address or URL, not a domain"));
        }
        let base = normalize_host(rest).ok_or_else(|| err("not a valid host name"))?;
        if !matches!(kind(String::new()), Pattern::Exact(_)) && !base.contains('.') {
            return Err(err("a wildcard over a whole top-level domain"));
        }
        Ok(kind(base))
    }

    /// Whether every name `other` matches is matched by this one too.
    pub fn covers(&self, other: &Pattern) -> bool {
        match (self, other) {
            (_, Pattern::Exact(n)) => self.matches(n),
            (Pattern::Exact(_), _) => false,
            (Pattern::Under(b), Pattern::Under(o)) => o == b || self.matches(o),
            (Pattern::Under(_) | Pattern::BaseAndUnder(_), _) => self.matches(other.base()),
        }
    }

    /// Whether some name is matched by both. Of two wildcards one base is at or under the
    /// other, or they have nothing in common.
    pub fn meets(&self, other: &Pattern) -> bool {
        let under = |p: &Pattern, q: &Pattern| {
            !matches!(p, Pattern::Exact(_)) && (p.base() == q.base() || p.matches(q.base()))
        };
        match (self, other) {
            (Pattern::Exact(n), p) | (p, Pattern::Exact(n)) => p.matches(n),
            (a, b) => under(a, b) || under(b, a),
        }
    }

    /// The name an entry ends in.
    pub fn base(&self) -> &str {
        match self {
            Pattern::Exact(b) | Pattern::Under(b) | Pattern::BaseAndUnder(b) => b,
        }
    }

    /// `name` must already be normalized (`normalize_host`).
    pub fn matches(&self, name: &str) -> bool {
        let under = |base: &str| {
            name.len() > base.len()
                && name.ends_with(base)
                && name.as_bytes().get(name.len() - base.len() - 1) == Some(&b'.')
        };
        match self {
            Pattern::Exact(b) => name == b,
            Pattern::Under(b) => under(b),
            Pattern::BaseAndUnder(b) => name == b || under(b),
        }
    }
}

/// As it is written in a list, normalized.
impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Pattern::Exact(b) => f.write_str(b),
            Pattern::Under(b) => write!(f, "*.{b}"),
            Pattern::BaseAndUnder(b) => write!(f, ".{b}"),
        }
    }
}

/// A tenant's allowed names. Empty allows nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowList {
    patterns: Vec<Pattern>,
    /// By base: whether the base itself is matched, and whether names under it are. Every DNS
    /// question asks, also with thousands of entries.
    by_base: HashMap<String, (bool, bool)>,
}

impl AllowList {
    pub fn parse<S: AsRef<str>>(entries: &[S]) -> Result<AllowList, PatternError> {
        let patterns = entries
            .iter()
            .map(|e| Pattern::parse(e.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        let mut by_base: HashMap<String, (bool, bool)> = HashMap::new();
        for p in &patterns {
            let (base, under) = by_base.entry(p.base().to_string()).or_default();
            *base |= !matches!(p, Pattern::Under(_));
            *under |= !matches!(p, Pattern::Exact(_));
        }
        Ok(AllowList { patterns, by_base })
    }

    /// Whether the raw host (from a DNS question, an SNI or a Host header) is allowed. A name
    /// that does not normalize is not.
    pub fn allows(&self, raw: &str) -> bool {
        normalize_host(raw).is_some_and(|n| self.allows_normalized(&n))
    }

    pub fn allows_normalized(&self, name: &str) -> bool {
        self.by_base.get(name).is_some_and(|(base, _)| *base)
            || std::iter::successors(name.split_once('.'), |(_, up)| up.split_once('.'))
                .any(|(_, up)| self.by_base.get(up).is_some_and(|(_, under)| *under))
    }

    pub fn patterns(&self) -> &[Pattern] {
        &self.patterns
    }

    /// Whether an entry is in both lists (the same entry, not merely a common name).
    pub fn overlaps(&self, other: &AllowList) -> bool {
        self.patterns.iter().any(|p| other.patterns.contains(p))
    }

    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn list(e: &[&str]) -> AllowList {
        AllowList::parse(e).unwrap()
    }

    #[test]
    fn exact_matches_only_that_name() {
        let l = list(&["pypi.org"]);
        assert!(l.allows("pypi.org"));
        assert!(l.allows("PyPI.org."));
        assert!(!l.allows("files.pypi.org"));
        assert!(!l.allows("xpypi.org"));
        assert!(!l.allows("pypi.org.evil.example"));
    }

    #[test]
    fn wildcard_matches_names_under_it_on_label_boundaries() {
        let l = list(&["*.example.com"]);
        assert!(l.allows("a.example.com"));
        assert!(l.allows("a.b.example.com"));
        assert!(!l.allows("example.com"));
        assert!(!l.allows("badexample.com"));
        assert!(!l.allows("a.example.com.evil.example"));
        let l = list(&[".example.com"]);
        assert!(l.allows("example.com"));
        assert!(l.allows("a.example.com"));
        assert!(!l.allows("badexample.com"));
    }

    #[test]
    #[rustfmt::skip]
    fn covers_and_meets_say_what_matching_names_would() {
        let entries = [
            "example.com", "*.example.com", ".example.com", "a.example.com", "*.a.example.com",
            ".a.example.com", "b.a.example.com", "badexample.com", ".badexample.com", ".other.org",
        ];
        // every base above, and a name under each
        let names: Vec<String> = entries
            .iter()
            .map(|e| e.trim_start_matches("*.").trim_start_matches('.'))
            .flat_map(|b| [b.to_string(), format!("zz.{b}")])
            .collect();
        for x in entries {
            for y in entries {
                let (p, q) = (Pattern::parse(x).unwrap(), Pattern::parse(y).unwrap());
                let both = names.iter().any(|n| p.matches(n) && q.matches(n));
                assert_eq!(p.meets(&q), both, "{x} meets {y}");
                let all = names.iter().all(|n| !q.matches(n) || p.matches(n));
                assert_eq!(p.covers(&q), all, "{x} covers {y}");
            }
            assert_eq!(Pattern::parse(x).unwrap().to_string(), x);
            let (one, l) = (Pattern::parse(x).unwrap(), list(&[x]));
            for n in &names {
                assert_eq!(l.allows_normalized(n), one.matches(n), "{x} {n}");
            }
        }
    }

    #[test]
    fn empty_list_allows_nothing() {
        assert!(!AllowList::default().allows("example.com"));
    }

    #[test]
    fn refuses_entries_that_widen_too_far_or_are_not_names() {
        for bad in [
            "*",
            "*.com",
            ".com",
            "com.*",
            "a.*.com",
            "**.example.com",
            "192.0.2.1",
            "*.192.0.2.1",
            "2001:db8::1",
            "https://example.com",
            "example.com/path",
            "",
            " example.com",
            "exa mple.com",
            "-a.example.com",
            "example.123",
        ] {
            assert!(Pattern::parse(bad).is_err(), "{bad:?}");
        }
        // a single-label exact name is fine (an internal name the operator wants)
        assert!(Pattern::parse("localhost").is_ok());
    }

    #[test]
    fn normalize_refuses_odd_names() {
        assert_eq!(normalize_host("Example.COM."), Some("example.com".into()));
        assert_eq!(
            normalize_host("_acme.example.com").as_deref(),
            Some("_acme.example.com")
        );
        for bad in [
            "",
            ".",
            "a..b",
            "10.0.0.1",
            "0x7f.1",
            "a.b.1",
            "é.example",
            "a b",
            "a\0b",
            &"a".repeat(64),
            &format!("{}.com", "a.".repeat(130)),
        ] {
            assert_eq!(normalize_host(bad), None, "{bad:?}");
        }
    }
}
