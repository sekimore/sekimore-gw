//! The names of what can be permitted, the same ones the 0.3 gateway uses.

use std::fmt;

/// Every permission there is. A name outside this table is refused when the rules are read, so a
/// typing mistake never becomes a rule that silently does nothing.
///
/// Two of them reach further than their names say, which the person who approves has to know:
///
/// - `ci:dispatch` starts any workflow that takes a dispatch, on any branch, with any inputs. What
///   the workflow does with the repository's secrets, a deployment for one, comes with it.
/// - Whoever may write a text the forge reads for closing words (`pr:create`, `pr:merge`, a push)
///   can close issues with it, by `Fixes org/other#5` also in other repositories the person may
///   write to: the forge does that with the person's rights, and the gateway does not judge texts.
const ALL: &[&str] = &[
    "ci:dispatch",
    "ci:read",
    "ci:rerun",
    "issue:assign",
    "issue:check",
    "issue:close",
    "issue:comment",
    "issue:comment_delete",
    "issue:comment_update",
    "issue:create",
    "issue:label",
    "issue:milestone",
    "issue:read",
    "issue:update",
    "pr:assign",
    "pr:check",
    "pr:close",
    "pr:comment",
    "pr:comment_delete",
    "pr:comment_update",
    "pr:create",
    "pr:label",
    "pr:merge",
    "pr:milestone",
    "pr:read",
    "pr:request_review",
    "pr:resolve",
    "pr:review",
    "project:add_item",
    "project:read",
    "project:update_item",
    "release:create",
    "release:publish",
    "release:read",
    "repo:read",
    "search:read",
    "security:dismiss",
    "security:read",
];

/// One permission, `resource:action`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Permission(&'static str);

impl Permission {
    pub fn parse(s: &str) -> Result<Self, String> {
        ALL.iter()
            .find(|k| **k == s)
            .map(|k| Permission(k))
            .ok_or_else(|| format!("{s:?} is not a permission"))
    }

    pub fn all() -> impl Iterator<Item = Permission> {
        ALL.iter().map(|k| Permission(k))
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
