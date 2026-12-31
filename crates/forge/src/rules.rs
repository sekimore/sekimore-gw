//! The approved rules of one forge host, and the decisions made from them alone.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use serde::Deserialize;

use crate::permission::Permission;
use crate::sshsig::Signers;

/// Why something was refused. The message goes to the person or the AI at the other end, so it
/// says which rule decided and never quotes a control character.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denied {
    /// A short fixed word for the records
    pub kind: &'static str,
    /// Without control characters and those that change how the rest reads, whoever wrote them
    pub message: String,
}

impl Denied {
    pub(crate) fn new(kind: &'static str, message: impl Into<String>) -> Self {
        let mut out = String::new();
        message.into().chars().for_each(|c| visible(c, &mut out));
        Denied { kind, message: out }
    }
}

impl fmt::Display for Denied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Denied {}

/// The rules of one host as they are written.
///
/// ```yaml
/// permissions: { allow: [pr:read, pr:create, issue:read], deny: [pr:merge] }
/// repos:
///   - name: org/app
///     mode: read-write
///     push: ["feature/*"]
///     signing: required
///   - name: org/docs            # read-only when it does not say
/// boards:
///   - name: orgs/org/projects/3 # as in its URL; users/<name>/projects/<n> too
///     permissions: { allow: [project:read, project:update_item] }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForgeDoc {
    #[serde(default)]
    pub permissions: PermissionsDoc,
    #[serde(default)]
    pub repos: Vec<RepoDoc>,
    #[serde(default)]
    pub boards: Vec<BoardDoc>,
}

/// A project board, which belongs to an organization or a person and not to a repository.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoardDoc {
    pub name: String,
    /// Added to the host's; `project:…` only
    #[serde(default)]
    pub permissions: PermissionsDoc,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionsDoc {
    #[serde(default)]
    pub allow: Vec<String>,
    /// Beats every `allow`, on either level
    #[serde(default)]
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Signing {
    #[default]
    Optional,
    /// Every commit a push brings, reached by one of its refs or not, carries a signature that
    /// counts. An SSH signature counts when it verifies over the commit, and by one of `signers`
    /// if there are any. An OpenPGP or X.509 signature is not read at all: without `signers` its
    /// presence is enough, also of one that is nonsense; with `signers` it never counts. So only
    /// with `signers` does this say who signed
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoDoc {
    pub name: String,
    #[serde(default)]
    pub mode: Mode,
    /// Added to the host's
    #[serde(default)]
    pub permissions: PermissionsDoc,
    /// Branches a push may write, as patterns
    #[serde(default = "default_push")]
    pub push: Vec<String>,
    /// Tags a push may create, as patterns; none by default
    #[serde(default)]
    pub tags: Vec<String>,
    /// Branches a pull request may target, as patterns; any when empty
    #[serde(default)]
    pub bases: Vec<String>,
    /// Delete branches and tags within the patterns, and move a tag, which leaves the same result
    #[serde(default)]
    pub delete: bool,
    #[serde(default)]
    pub force_push: bool,
    /// Merge a pull request whose head is not a branch a push may write, or is in a fork
    #[serde(default)]
    pub merge_any_head: bool,
    /// Delete the branch of a pull request together with merging it
    #[serde(default)]
    pub delete_merged_branch: bool,
    /// A tag goes up as a signed tag object
    #[serde(default = "yes")]
    pub signed_tags: bool,
    #[serde(default)]
    pub signing: Signing,
    /// SSH public keys (`ssh-ed25519 AAAA…`) whose signatures count. When empty, any SSH
    /// signature that holds counts, and an OpenPGP or X.509 one counts unread
    #[serde(default)]
    pub signers: Vec<String>,
}

fn default_push() -> Vec<String> {
    vec!["sekimore/*".to_string()]
}

fn yes() -> bool {
    true
}

/// One repository's rules, checked.
#[derive(Debug, PartialEq, Eq)]
pub struct Repo {
    pub name: String,
    pub mode: Mode,
    pub push: Vec<String>,
    pub tags: Vec<String>,
    pub bases: Vec<String>,
    pub delete: bool,
    pub force_push: bool,
    pub merge_any_head: bool,
    pub delete_merged_branch: bool,
    pub signed_tags: bool,
    pub signing: Signing,
    pub signers: Signers,
    allowed: BTreeSet<Permission>,
}

impl Repo {
    /// What is permitted here, everything counted: both levels, the denials, the mode.
    pub fn allowed(&self) -> impl Iterator<Item = Permission> + '_ {
        self.allowed.iter().copied()
    }
    /// Whose it is: the first part of its name.
    pub fn owner(&self) -> &str {
        self.name.split('/').next().unwrap_or_default()
    }
    pub fn allows_push(&self, branch: &str) -> bool {
        self.push.iter().any(|g| glob(g, branch))
    }
    pub fn allows_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|g| glob(g, tag))
    }
    pub fn allows_base(&self, branch: &str) -> bool {
        self.bases.is_empty() || self.bases.iter().any(|g| glob(g, branch))
    }
    /// Whether the rules name this branch as a base; a list that takes any branch names none.
    pub fn is_named_base(&self, branch: &str) -> bool {
        let named = |g: &&String| !g.bytes().all(|b| b == b'*');
        self.bases.iter().filter(named).any(|g| glob(g, branch))
    }
}

/// One board's rules, checked.
#[derive(Debug, PartialEq, Eq)]
pub struct Board {
    pub name: String,
    /// Whether an organization's or a person's
    pub org: bool,
    pub owner: String,
    pub number: u64,
    allowed: BTreeSet<Permission>,
}

impl Board {
    pub fn allowed(&self) -> impl Iterator<Item = Permission> + '_ {
        self.allowed.iter().copied()
    }

    pub(crate) fn read(name: &str) -> Option<(bool, String, u64)> {
        let p: Vec<&str> = name.split('/').collect();
        let [kind @ ("orgs" | "users"), owner, "projects", n] = p[..] else {
            return None;
        };
        let ok = !owner.is_empty()
            && owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        // GraphQL takes 31 bits
        let n = n
            .parse::<u64>()
            .ok()
            .filter(|v| v.to_string() == n && (1..1 << 31).contains(v))?;
        ok.then(|| (kind == "orgs", owner.to_string(), n))
    }
}

/// `git-upload-pack` reads (clone, fetch), `git-receive-pack` writes (push).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    UploadPack,
    ReceivePack,
}

impl Service {
    pub fn as_str(&self) -> &'static str {
        match self {
            Service::UploadPack => "git-upload-pack",
            Service::ReceivePack => "git-receive-pack",
        }
    }
}

/// The proof that an API operation passed the rules. Only [`Forge::authorize`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorized {
    repo: Arc<Repo>,
    permission: Permission,
}

impl Authorized {
    pub fn repo(&self) -> &Arc<Repo> {
        &self.repo
    }
    pub fn permission(&self) -> Permission {
        self.permission
    }
}

/// The proof that git may talk to this repository. Only [`Forge::authorize_git`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitAuthorized {
    repo: Arc<Repo>,
    service: Service,
}

impl GitAuthorized {
    pub fn repo(&self) -> &Arc<Repo> {
        &self.repo
    }
    pub fn service(&self) -> Service {
        self.service
    }
}

/// The rules of one forge host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Forge {
    repos: Vec<Arc<Repo>>,
    boards: Vec<Arc<Board>>,
}

impl Forge {
    /// All of it or nothing: one entry that does not read refuses the whole document.
    pub fn new(doc: &ForgeDoc) -> Result<Self, String> {
        let perms = |list: &[String]| -> Result<BTreeSet<Permission>, String> {
            list.iter().map(|s| Permission::parse(s)).collect()
        };
        let (allow, deny) = (
            perms(&doc.permissions.allow)?,
            perms(&doc.permissions.deny)?,
        );
        let mut repos: Vec<Arc<Repo>> = Vec::new();
        for r in &doc.repos {
            let at = |e: String| format!("{:?}: {e}", r.name);
            if !valid_full_name(&r.name) {
                return Err(at("not org/repo".into()));
            }
            if repos.iter().any(|o| o.name.eq_ignore_ascii_case(&r.name)) {
                return Err(at("listed twice".into()));
            }
            for g in r.push.iter().chain(&r.tags).chain(&r.bases) {
                check_pattern(g).map_err(at)?;
            }
            let mut allowed = perms(&r.permissions.allow).map_err(at)?;
            allowed.extend(&allow);
            let denied = perms(&r.permissions.deny).map_err(at)?;
            allowed.retain(|p| {
                !deny.contains(p)
                    && !denied.contains(p)
                    && (r.mode == Mode::ReadWrite || !p.is_write())
            });
            repos.push(Arc::new(Repo {
                name: r.name.clone(),
                mode: r.mode,
                push: r.push.clone(),
                tags: r.tags.clone(),
                bases: r.bases.clone(),
                delete: r.delete,
                force_push: r.force_push,
                merge_any_head: r.merge_any_head,
                delete_merged_branch: r.delete_merged_branch,
                signed_tags: r.signed_tags,
                signing: r.signing,
                signers: Signers::parse(&r.signers).map_err(at)?,
                allowed,
            }));
        }
        let mut boards: Vec<Arc<Board>> = Vec::new();
        for b in &doc.boards {
            let at = |e: String| format!("{:?}: {e}", b.name);
            let (org, owner, number) = Board::read(&b.name).ok_or_else(|| {
                at("not orgs/<org>/projects/<n> or users/<name>/projects/<n>".into())
            })?;
            if boards.iter().any(|o| o.name.eq_ignore_ascii_case(&b.name)) {
                return Err(at("listed twice".into()));
            }
            let (more, denied) = (
                perms(&b.permissions.allow).map_err(at)?,
                perms(&b.permissions.deny).map_err(at)?,
            );
            let project = |p: &Permission| p.as_str().starts_with("project:");
            if let Some(p) = more.iter().chain(&denied).find(|p| !project(p)) {
                return Err(at(format!("{p} is nothing a board has")));
            }
            let allowed = allow
                .union(&more)
                .copied()
                .filter(|p| project(p) && !deny.contains(p) && !denied.contains(p));
            boards.push(Arc::new(Board {
                name: b.name.clone(),
                org,
                owner,
                number,
                allowed: allowed.collect(),
            }));
        }
        Ok(Forge { repos, boards })
    }

    pub fn boards(&self) -> &[Arc<Board>] {
        &self.boards
    }

    /// A board may do what is permitted on it; no repository has a say.
    pub(crate) fn authorize_board(
        &self,
        name: &str,
        permission: Permission,
    ) -> Result<Arc<Board>, Denied> {
        let board = self
            .boards
            .iter()
            .find(|b| b.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                Denied::new(
                    "board_not_in_rules",
                    format!("{} is not a board in the approved rules", plain(name)),
                )
            })?;
        if !board.allowed.contains(&permission) {
            return Err(Denied::new(
                "not_permitted",
                format!(
                    "{permission} is not permitted on {} by the approved rules",
                    board.name
                ),
            ));
        }
        Ok(board.clone())
    }

    pub fn repos(&self) -> &[Arc<Repo>] {
        &self.repos
    }

    fn find(&self, name: &str) -> Result<&Arc<Repo>, Denied> {
        self.repos
            .iter()
            .find(|r| r.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                Denied::new(
                    "repo_not_in_rules",
                    format!("{name:?} is not a repository in the approved rules"),
                )
            })
    }

    pub fn authorize_git(&self, repo: &str, service: Service) -> Result<GitAuthorized, Denied> {
        let repo = self.find(repo)?;
        if service == Service::ReceivePack && repo.mode != Mode::ReadWrite {
            return Err(Denied::new(
                "repo_read_only",
                format!("{} is read-only in the approved rules", repo.name),
            ));
        }
        Ok(GitAuthorized {
            repo: repo.clone(),
            service,
        })
    }

    pub fn authorize(&self, repo: &str, permission: Permission) -> Result<Authorized, Denied> {
        let repo = self.find(repo)?;
        if !repo.allowed.contains(&permission) {
            return Err(Denied::new(
                "not_permitted",
                format!(
                    "{permission} is not permitted on {} by the approved rules",
                    repo.name
                ),
            ));
        }
        Ok(Authorized {
            repo: repo.clone(),
            permission,
        })
    }
}

/// A character as it may stand in a message.
fn visible(c: char, out: &mut String) {
    match c {
        ' '..='~' | '…' => out.push(c),
        c if c.is_alphanumeric() => out.push(c),
        c => out.extend(c.escape_unicode()),
    }
}

/// Text from the zone or the forge for a message: no control character, no character that
/// changes how the rest reads, and not much of it.
pub(crate) fn plain(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if out.len() > 600 {
            out.push('…');
            break;
        }
        visible(c, &mut out);
    }
    out
}

/// `org/repo` in the characters forges allow. Neither part can be a path step (`.`, `..`), and
/// `.git` at the end would name another repository than it seems to.
pub(crate) fn valid_full_name(name: &str) -> bool {
    let part = |p: &str| {
        (1..=100).contains(&p.len())
            && !p.starts_with('.')
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    match name.split_once('/') {
        Some((o, r)) => part(o) && part(r) && !r.to_ascii_lowercase().ends_with(".git"),
        None => false,
    }
}

/// The longest pattern of a branch or tag. A forge has the ref as a file, or takes no longer name.
const MAX_PATTERN: usize = 255;

/// A pattern that some name can be of: git has no space, control character or `\` in one.
fn check_pattern(g: &str) -> Result<(), String> {
    if g.len() > MAX_PATTERN {
        let start: String = g.chars().take(20).collect();
        return Err(format!(
            "the pattern {start:?}... is longer than {MAX_PATTERN} bytes"
        ));
    }
    if g.contains('\\') {
        return Err(format!("{g:?}: no name of a branch or tag has a \\ in it"));
    }
    if g.is_empty() || g.starts_with("refs/") || g.chars().any(|c| c == ' ' || c.is_control()) {
        return Err(format!("{g:?} is not a pattern of a branch or tag name"));
    }
    Ok(())
}

/// `*` matches any run of characters, `/` too; `?` matches one byte; all else is literal.
///
/// The name comes from the zone, so the matcher keeps one point to return to and never goes
/// exponential, whatever the pattern.
pub(crate) fn glob(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    let mut back: Option<(usize, usize)> = None;
    while ti < t.len() {
        match p.get(pi) {
            Some(b'*') => {
                pi += 1;
                back = Some((pi, ti));
            }
            Some(&c) if c == b'?' || c == t[ti] => {
                pi += 1;
                ti += 1;
            }
            _ => match back {
                Some((after, from)) => {
                    pi = after;
                    ti = from + 1;
                    back = Some((after, ti));
                }
                None => return false,
            },
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn forge(yaml: &str) -> Result<Forge, String> {
        Forge::new(&serde_yaml_ng::from_str(yaml).map_err(|e| e.to_string())?)
    }

    fn perm(s: &str) -> Permission {
        Permission::parse(s).unwrap()
    }

    const DOC: &str = "
permissions: { allow: [pr:read, pr:create, pr:merge, issue:read], deny: [pr:merge] }
repos:
  - name: org/app
    mode: read-write
    permissions: { allow: [ci:read, pr:merge], deny: [issue:read] }
  - name: org/docs
    permissions: { allow: [issue:create, ci:read] }
";

    #[test]
    fn a_denial_beats_every_allow_and_read_only_only_reads() {
        let f = forge(DOC).unwrap();
        let of = |i: usize| {
            f.repos()[i]
                .allowed()
                .map(|p| p.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(of(0), ["ci:read", "pr:create", "pr:read"]);
        assert_eq!(of(1), ["ci:read", "issue:read", "pr:read"]);
        for (repo, p, kind) in [
            ("org/app", "pr:merge", "not_permitted"),
            ("org/app", "issue:read", "not_permitted"),
            ("org/docs", "issue:create", "not_permitted"),
            ("org/other", "pr:read", "repo_not_in_rules"),
            ("org/app/x", "pr:read", "repo_not_in_rules"),
        ] {
            assert_eq!(
                f.authorize(repo, perm(p)).unwrap_err().kind,
                kind,
                "{repo} {p}"
            );
        }
        // what a rule allows is what `allowed` shows
        for r in f.repos() {
            for p in Permission::all() {
                assert_eq!(f.authorize(&r.name, p).is_ok(), r.allowed().any(|a| a == p));
            }
        }
        assert!(f.authorize("ORG/App", perm("pr:read")).is_ok());
    }

    #[test]
    fn git_reads_what_is_listed_and_writes_what_is_read_write() {
        let f = forge(DOC).unwrap();
        assert!(f.authorize_git("org/docs", Service::UploadPack).is_ok());
        assert!(f.authorize_git("org/app", Service::ReceivePack).is_ok());
        assert_eq!(
            f.authorize_git("org/docs", Service::ReceivePack)
                .unwrap_err()
                .kind,
            "repo_read_only"
        );
        assert_eq!(
            f.authorize_git("org/x", Service::UploadPack)
                .unwrap_err()
                .kind,
            "repo_not_in_rules"
        );
    }

    #[test]
    fn a_document_reads_whole_or_not_at_all() {
        for bad in [
            "repos: [{name: org}]",
            "repos: [{name: org/a.git}]",
            "repos: [{name: org/..}]",
            "repos: [{name: org/a/b}]",
            "repos: [{name: 'org/a b'}]",
            "repos: [{name: org/a}, {name: ORG/A}]",
            "repos: [{name: org/a, mode: write}]",
            "repos: [{name: org/a, colour: red}]",
            "repos: [{name: org/a, push: ['']}]",
            "repos: [{name: org/a, push: ['refs/heads/x']}]",
            "repos: [{name: org/a, signers: ['ssh-ed25519 nonsense']}]",
            "repos: [{name: org/a, permissions: {deny: [pr:mrege]}}]",
            "permissions: {allow: [everything]}",
            "boards: [{name: org/3}]",
            "boards: [{name: orgs/org/projects/03}]",
            "boards: [{name: orgs/o g/projects/3}]",
            "boards: [{name: orgs/org/projects/3, permissions: {allow: [pr:read]}}]",
            "extra: 1",
        ] {
            assert!(forge(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn left_out_keys_take_the_strict_side() {
        let f = forge("repos: [{name: org/a}]").unwrap();
        let r = &f.repos()[0];
        assert_eq!(r.mode, Mode::ReadOnly);
        assert_eq!(r.push, ["sekimore/*"]);
        assert!(r.tags.is_empty() && !r.delete && !r.force_push && r.signed_tags);
        assert_eq!(r.allowed().count(), 0);
    }

    #[test]
    fn patterns() {
        for (p, t, want) in [
            ("feature/*", "feature/a/b", true),
            ("feature/*", "feature", false),
            ("feature/*", "xfeature/a", false),
            ("main", "main", true),
            ("main", "main2", false),
            ("v?.*", "v1.2", true),
            ("v?.*", "v12", false),
            ("*", "", true),
            ("a*b*c", "a1b2b3c", true),
            ("a*b*c", "a1b2b3", false),
            ("", "", true),
            ("[ab]", "a", false),
        ] {
            assert_eq!(glob(p, t), want, "{p} {t}");
        }
        // finishes at once: a matcher that tries every split would not
        assert!(!glob(&"*a".repeat(200), &("a".repeat(5000) + "b")));
    }

    #[test]
    fn a_pattern_is_one_a_name_can_be_of() {
        let of = |key: &str, p: &str| {
            let p = serde_json::to_string(p).unwrap();
            forge(&format!(
                "repos: [{{name: o/r, mode: read-write, {key}: [{p}]}}]"
            ))
        };
        for key in ["push", "tags", "bases"] {
            for ok in ["me/*", &"x".repeat(255), "a\u{202e}b", "\u{e9}"] {
                of(key, ok).unwrap();
            }
            for (bad, why) in [
                ("a\\*", "no name of a branch or tag has a \\ in it"),
                ("a\tb", "is not a pattern"),
                ("a\u{85}b", "is not a pattern"),
                ("a b", "is not a pattern"),
                ("", "is not a pattern"),
                (&"x".repeat(256), "longer than 255 bytes"),
            ] {
                let e = of(key, bad).unwrap_err();
                assert!(e.contains("o/r") && e.contains(why), "{e}");
                assert!(e.len() < 200, "{e}");
            }
        }
    }
}
