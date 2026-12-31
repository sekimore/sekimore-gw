//! The names of what can be permitted, the same ones the 0.3 gateway uses.

use std::fmt;

use Weight::{Harm, Ordinary};

/// How much a person who approves has to look at something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weight {
    /// It can destroy something, publish or run something, or take a person's judgement away
    Harm,
    Ordinary,
}

/// Every permission there is. A name outside this table is refused when the rules are read, so a
/// typing mistake never becomes a rule that silently does nothing.
///
/// Some of them reach further than their names say, which the person who approves has to know:
///
/// - `ci:dispatch` starts any workflow that takes a dispatch, on any branch, with any inputs. What
///   the workflow does with the repository's secrets, a deployment for one, comes with it.
/// - `pr:review` approves pull requests in the person's name, and `pr:resolve` ends threads that a
///   repository may want resolved before a merge.
/// - A push, a label or a comment starts the workflows that listen for it, with what the pushed
///   code says. Which there are is not in the rules, so it is not in the weights.
/// - Whoever may write a text the forge reads for closing words (`pr:create`, `pr:merge`, a push)
///   can close issues with it, by `Fixes org/other#5` also in other repositories the person may
///   write to: the forge does that with the person's rights, and the gateway does not judge texts.
const ALL: &[(&str, Weight)] = &[
    ("ci:dispatch", Harm),
    ("ci:read", Ordinary),
    ("ci:rerun", Harm),
    ("issue:assign", Ordinary),
    ("issue:check", Ordinary),
    ("issue:close", Ordinary),
    ("issue:comment", Ordinary),
    ("issue:comment_delete", Harm),
    ("issue:comment_update", Ordinary),
    ("issue:create", Ordinary),
    ("issue:label", Ordinary),
    ("issue:milestone", Ordinary),
    ("issue:read", Ordinary),
    ("issue:update", Ordinary),
    ("pr:assign", Ordinary),
    ("pr:check", Ordinary),
    ("pr:close", Ordinary),
    ("pr:comment", Ordinary),
    ("pr:comment_delete", Harm),
    ("pr:comment_update", Ordinary),
    ("pr:create", Ordinary),
    ("pr:label", Ordinary),
    ("pr:merge", Harm),
    ("pr:milestone", Ordinary),
    ("pr:read", Ordinary),
    ("pr:request_review", Ordinary),
    ("pr:resolve", Harm),
    ("pr:review", Harm),
    ("project:add_item", Ordinary),
    ("project:read", Ordinary),
    ("project:update_item", Ordinary),
    ("release:create", Harm),
    ("release:publish", Harm),
    ("release:read", Ordinary),
    ("repo:read", Ordinary),
    ("search:read", Ordinary),
    ("security:dismiss", Harm),
    ("security:read", Ordinary),
];

/// One permission, `resource:action`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Permission(&'static str);

impl Permission {
    pub fn parse(s: &str) -> Result<Self, String> {
        ALL.iter()
            .find(|(k, _)| *k == s)
            .map(|(k, _)| Permission(k))
            .ok_or_else(|| format!("{s:?} is not a permission"))
    }

    pub fn all() -> impl Iterator<Item = Permission> {
        ALL.iter().map(|(k, _)| Permission(k))
    }

    pub fn weight(&self) -> Weight {
        let of = ALL.iter().find(|(k, _)| *k == self.0);
        of.map_or(Harm, |(_, w)| *w)
    }

    pub fn as_str(&self) -> &'static str {
        self.0
    }

    /// Everything that is not a plain read changes something, and a read-only repository has
    /// none of it.
    pub fn is_write(&self) -> bool {
        !self.0.ends_with(":read")
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl fmt::Debug for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn only_names_of_the_table_are_permissions() {
        for p in Permission::all() {
            assert_eq!(Permission::parse(p.as_str()), Ok(p));
        }
        for bad in [
            "",
            "pr",
            "pr:",
            "pr:delete",
            "PR:read",
            " pr:read",
            "pr:read ",
            "*",
            "pr:*",
        ] {
            assert!(Permission::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_reads_are_exactly_these() {
        let reads: Vec<_> = Permission::all()
            .filter(|p| !p.is_write())
            .map(|p| p.as_str())
            .collect();
        assert_eq!(
            reads,
            [
                "ci:read",
                "issue:read",
                "pr:read",
                "project:read",
                "release:read",
                "repo:read",
                "search:read",
                "security:read"
            ]
        );
    }
}
