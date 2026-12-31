//! The `forges` of a tenant or a project: which forges the gateway judges git and the API of, and
//! what is permitted there. The form of one entry is in `sekimore_gw_forge::relay`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use sekimore_gw_core::RuleSet;
use sekimore_gw_forge::permission::{Permission, Weight};
use sekimore_gw_forge::relay::{Relay, RelayDoc};
use sekimore_gw_forge::rules::{Mode, Repo, Signing};
use serde::Serialize;

use crate::ConfigError;
use crate::request::{Change, Effect, Line};

pub const MAX_FORGES: usize = 10;

fn err<T>(m: String) -> Result<T, ConfigError> {
    Err(ConfigError(format!("forges: {m}")))
}

/// Checks all of them. `allows`: whether the rules open HTTPS to a name: a forge is only ever
/// something more to say about a host that is allowed.
pub fn read(
    docs: &[RelayDoc],
    allows: impl Fn(&str) -> bool,
) -> Result<Vec<Arc<Relay>>, ConfigError> {
    if docs.len() > MAX_FORGES {
        return err(format!("more than {MAX_FORGES}"));
    }
    let mut hosts = BTreeSet::new();
    let mut out = Vec::new();
    for d in docs {
        let r = Relay::new(d).map_err(|e| ConfigError(format!("forges: {e}")))?;
        for h in [&r.host, &r.api] {
            if !hosts.insert(h.clone()) {
                return err(format!("{h} is listed twice"));
            }
            if !allows(h) {
                return err(format!("{h} is not in allow_domains"));
            }
        }
        out.push(Arc::new(r));
    }
    Ok(out)
}

/// Where the credential of a forge may go: git and the API, and never where logs are kept.
pub fn credential_hosts(relays: &[Arc<Relay>]) -> impl Iterator<Item = &str> {
    relays.iter().flat_map(|r| [&r.host[..], &r.api[..]])
}

/// Entries of all lists, for the limit of a document.
pub fn count(docs: &[RelayDoc]) -> usize {
    docs.iter()
        .map(|d| {
            let of = |p: &sekimore_gw_forge::rules::PermissionsDoc| p.allow.len() + p.deny.len();
            let repos = d.repos.iter().map(|r| {
                1 + of(&r.permissions)
                    + r.push.len()
                    + r.tags.len()
                    + r.bases.len()
                    + r.signers.len()
            });
            let boards = d.boards.iter().map(|b| 1 + of(&b.permissions));
            1 + d.log_hosts.len()
                + of(&d.permissions)
                + repos.sum::<usize>()
                + boards.sum::<usize>()
        })
        .sum()
}

/// What a line of `forges` is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct About {
    pub host: String,
    pub subject: Subject,
    /// A permission or a setting
    pub what: &'static str,
    pub weight: Weight,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// The forge as a whole
    Forge,
    Repository(String),
    Board(String),
}

impl About {
    /// The line without the names it begins with: `<host> <repository or board> <rest>`, and for the
    /// forge as a whole `<host> <rest>`.
    fn rest<'a>(&self, entry: &'a str) -> &'a str {
        let name = match &self.subject {
            Subject::Forge => 0,
            Subject::Repository(n) | Subject::Board(n) => n.len() + 1,
        };
        entry.get(self.host.len() + 1 + name..).unwrap_or(entry)
    }
}

/// The lines of `forges`, put together for a screen that says once what is equal and first what
/// can do harm. A document can have some 90,000 lines; this is small for all of them.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Together {
    /// Repositories and boards, each once
    pub names: Vec<String>,
    pub lines: Vec<OfMany>,
}

/// One text, and all it is said of.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct OfMany {
    pub host: String,
    /// `forge`, `repository` or `board`
    pub subject: &'static str,
    /// Places in `names`; none for the forge as a whole
    pub of: Vec<usize>,
    pub text: String,
    pub what: &'static str,
    pub added: bool,
    pub effect: Effect,
    #[serde(serialize_with = "weight")]
    pub weight: Weight,
}

/// Puts together what is said of forges; `(gone, come)`.
pub fn together(gone: &[Change], come: &[Change]) -> Together {
    let mut out = Together::default();
    let (mut places, mut lines) = (HashMap::new(), BTreeMap::new());
    for (added, c) in gone
        .iter()
        .map(|c| (false, c))
        .chain(come.iter().map(|c| (true, c)))
    {
        let Some(a) = &c.forge else { continue };
        let (subject, name) = match &a.subject {
            Subject::Forge => ("forge", None),
            Subject::Repository(n) => ("repository", Some(n)),
            Subject::Board(n) => ("board", Some(n)),
        };
        let place = name.map(|n| {
            *places.entry(n).or_insert_with(|| {
                out.names.push(n.clone());
                out.names.len() - 1
            })
        });
        let text = a.rest(&c.line.entry);
        let differs = (added, c.effect as u8, a.weight as u8);
        let line = lines.entry((&a.host, subject, text, differs));
        let line = line.or_insert_with(|| OfMany {
            host: a.host.clone(),
            subject,
            of: Vec::new(),
            text: text.into(),
            what: a.what,
            added,
            effect: c.effect,
            weight: a.weight,
        });
        line.of.extend(place);
    }
    out.lines = lines.into_values().collect();
    out
}

fn weight<S: serde::Serializer>(w: &Weight, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(match w {
        Weight::Harm => "harm",
        Weight::Ordinary => "ordinary",
    })
}

/// A document as it is in effect in the two zones.
#[derive(Default)]
pub struct Zones {
    pub relays: Vec<Arc<Relay>>,
    /// Of the sandbox and of the trusted zone; and what they would be if no forge had been closed
    /// for one of its hosts, where one was
    pub sets: [(RuleSet, Option<RuleSet>); 2],
}

/// What passes or not, besides what the entries of a forge permit.
enum Beside {
    /// TCP to port 22 of a host
    Ssh(String),
    /// The names below a host
    Below(String),
    /// Any host of a forge in one of the zones
    Zone(usize, [String; 2]),
}

impl Beside {
    fn about(&self, host: &str) -> About {
        let (what, weight) = match self {
            Beside::Ssh(_) => ("ssh", Weight::Harm),
            Beside::Below(_) => ("names_below", Weight::Harm),
            Beside::Zone(..) => ("closed_in", Weight::Ordinary),
        };
        About {
            host: host.into(),
            subject: Subject::Forge,
            what,
            weight,
        }
    }
}

impl Zones {
    fn open(&self, host: &str) -> bool {
        self.sets.iter().any(|(s, _)| s.allows_name(host))
    }

    fn passes(&self, b: &Beside) -> bool {
        match b {
            Beside::Ssh(h) => self.sets.iter().any(|(s, _)| s.allows_tcp(h, 22)),
            // no name in an entry has a `?`: this one stands for all
            Beside::Below(h) => self.open(&format!("?.{h}")),
            Beside::Zone(i, hosts) => {
                let set = self.sets.get(*i);
                let open = |s: &RuleSet, h: &str| s.allows_name(h) || s.allows_tcp(h, 22);
                set.is_some_and(|(s, _)| hosts.iter().any(|h| open(s, h)))
            }
        }
    }

    /// What a person has to know besides the entries: what reaches a host of a forge past the
    /// judge, and where one host has closed the other one.
    fn beside(&self) -> BTreeMap<String, Beside> {
        let mut out = BTreeMap::new();
        for r in &self.relays {
            let name = &r.host;
            for h in [&r.host, &r.api] {
                for (what, b) in [
                    ("SSH at port 22 of", Beside::Ssh(h.clone())),
                    ("names below", Beside::Below(h.clone())),
                ] {
                    if self.passes(&b) {
                        out.insert(
                            format!("{name} {what} {h}: allowed, and nobody judges it"),
                            b,
                        );
                    }
                }
            }
            for (i, (_, uncut)) in self.sets.iter().enumerate() {
                let Some(uncut) = uncut else { continue };
                let hosts = [r.host.clone(), r.api.clone()];
                let cut: Vec<&String> = hosts.iter().filter(|h| !uncut.allows_name(h)).collect();
                if let [cut] = cut[..] {
                    let zone = ["sandbox", "trusted"][i];
                    let line = format!(
                        "{name} closed in the {zone} zone, all of it: {cut} is not allowed there"
                    );
                    out.insert(line, Beside::Zone(i, hosts.clone()));
                }
            }
        }
        out
    }
}

/// What one line of the rules in effect does while it is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Does {
    /// Something passes that would not without it
    Grants,
    /// Something is refused that would pass without it
    Restricts,
    /// It says where something goes: another one is another place to trust
    Names,
}

/// By what is shown.
type Lines = BTreeMap<String, (Does, About)>;

/// What a line says of a repository, a board or the forge.
struct Says {
    text: String,
    does: Does,
    what: &'static str,
    weight: Weight,
}

impl Says {
    fn new(text: &str, does: Does, what: &'static str, weight: Weight) -> Says {
        Says {
            text: text.into(),
            does,
            what,
            weight,
        }
    }

    /// One of a list.
    fn one(what: &'static str, value: &str, weight: Weight) -> Says {
        Says::new(&format!("{what} {value}"), Does::Grants, what, weight)
    }

    fn permission(p: Permission) -> Says {
        Says::new(p.as_str(), Does::Grants, p.as_str(), p.weight())
    }
}

/// The rules in effect as lines that each stand for themselves: allow and deny of both levels are
/// worked out, and what is left out is there with its default.
fn lines(relays: &[Arc<Relay>]) -> Lines {
    let mut out = Lines::new();
    for r in relays {
        let h = &r.host;
        let mut add = |subject: Subject, s: Says| {
            let line = match &subject {
                Subject::Forge => format!("{h} {}", s.text),
                Subject::Repository(n) | Subject::Board(n) => format!("{h} {n} {}", s.text),
            };
            let about = About {
                host: h.clone(),
                subject,
                what: s.what,
                weight: s.weight,
            };
            out.insert(line, (s.does, about));
        };
        let judged = Says::new(JUDGED, Does::Restricts, "judged", Weight::Ordinary);
        add(Subject::Forge, judged);
        let text = format!("api {}: the credential goes to {h} and {}", r.api, r.api);
        add(
            Subject::Forge,
            Says::new(&text, Does::Names, "api", Weight::Harm),
        );
        for p in r.log_hosts.patterns() {
            let host = Says::one("log_hosts", &p.to_string(), Weight::Ordinary);
            add(Subject::Forge, host);
        }
        for b in r.forge.boards() {
            for p in b.allowed() {
                add(Subject::Board(b.name.clone()), Says::permission(p));
            }
        }
        for repo in r.forge.repos() {
            for s in of_repo(repo) {
                add(Subject::Repository(repo.name.clone()), s);
            }
        }
    }
    out
}

const WRITE: &str = "git-push";
/// As a pattern cannot be written, so that none looks like it.
const ANY_BASE: &str = "bases: any";
const ANY_SIGNER: &str = "signers: any key, and a PGP signature is not verified";
const UNSIGNED: &str = "signing: not required";
const UNSIGNED_TAGS: &str = "signed_tags: not required";
/// Without it a host that is allowed passes as any other does.
const JUDGED: &str = "judged by these rules";

/// A pattern as it is shown: nothing that changes how the rest reads, and never the same for two.
fn shown(p: &str) -> String {
    let mut out = String::new();
    for c in p.chars() {
        match (c.is_ascii_graphic() || c.is_alphanumeric()) && c != '\\' {
            true => out.push(c),
            false => out.extend(c.escape_unicode()),
        }
    }
    out
}

/// Folders of branches that begin so are where others build or publish from, by custom.
const SHARED: [&str; 10] = [
    "deploy", "develop", "hotfix", "main", "master", "prod", "release", "stable", "support",
    "trunk",
];

/// Whether some name can be of both patterns. It may say so of two that have none in common.
fn overlap(a: &str, b: &str) -> bool {
    // up to the first wildcard, and whether there is one
    let start = |p: &str| match p.find(['*', '?']) {
        Some(i) => (p[..i].to_string(), true),
        None => (p.to_string(), false),
    };
    match (start(a), start(b)) {
        ((a, true), (b, true)) => a.starts_with(&b) || b.starts_with(&a),
        ((a, true), (b, false)) => b.starts_with(&a),
        ((a, false), (b, true)) => a.starts_with(&b),
        ((a, false), (b, false)) => a == b,
    }
}

/// A list that takes any branch names none.
fn names_some(pattern: &str) -> bool {
    !pattern.bytes().all(|b| b == b'*')
}

/// A push is ordinary to a folder of branches that nothing says others build on, where nothing
/// else in the rules makes more of it. Which branch is the default one, or protected, is not in
/// the rules, so any other name counts as one that is.
fn push_weight(r: &Repo, pattern: &str) -> Weight {
    let own = pattern.split_once('/').is_some_and(|(dir, _)| {
        let dir = dir.to_ascii_lowercase();
        !dir.is_empty() && !dir.contains(['*', '?']) && !SHARED.iter().any(|s| dir.starts_with(s))
    });
    let mut bases = r.bases.iter().filter(|b| names_some(b));
    // these are said of the repository once and hold for each branch that is added later. The
    // patterns also say which pull requests may be merged
    let more = r.force_push || r.delete || r.delete_merged_branch || merges(r);
    match own && !more && !bases.any(|b| overlap(pattern, b)) {
        true => Weight::Ordinary,
        false => Weight::Harm,
    }
}

fn merges(r: &Repo) -> bool {
    r.allowed().any(|p| p.as_str() == "pr:merge")
}

/// A base is where a merge goes, if one may merge, and may be open to a push already.
fn base_weight(r: &Repo, pattern: &str) -> Weight {
    let pushed = names_some(pattern) && r.push.iter().any(|p| overlap(p, pattern));
    match merges(r) || pushed {
        true => Weight::Harm,
        false => Weight::Ordinary,
    }
}

fn of_repo(r: &Repo) -> Vec<Says> {
    use Does::{Grants, Restricts};
    use Weight::{Harm, Ordinary};
    let mut out = vec![Says::new("git-fetch", Grants, "git-fetch", Ordinary)];
    out.extend(r.allowed().map(Says::permission));
    if r.mode == Mode::ReadOnly {
        return out;
    }
    out.push(Says::new(WRITE, Grants, WRITE, Ordinary));
    for p in &r.push {
        out.push(Says::one("push", &shown(p), push_weight(r, p)));
    }
    let tags = r.tags.iter();
    out.extend(tags.map(|p| Says::one("tags", &shown(p), Harm)));
    if r.bases.is_empty() {
        out.push(Says::new(ANY_BASE, Grants, "any_base", base_weight(r, "*")));
    }
    let bases = r.bases.iter();
    out.extend(bases.map(|p| Says::one("bases", &shown(p), base_weight(r, p))));
    let signing = r.signing == Signing::Required;
    for (is, text, does, what, weight) in [
        (r.delete, "delete", Grants, "delete", Harm),
        (r.force_push, "force_push", Grants, "force_push", Harm),
        (
            r.merge_any_head,
            "merge_any_head",
            Grants,
            "merge_any_head",
            Harm,
        ),
        (
            r.delete_merged_branch,
            "delete_merged_branch",
            Grants,
            "delete_merged_branch",
            Harm,
        ),
        (
            r.signed_tags,
            "signed_tags",
            Restricts,
            "signed_tags",
            Ordinary,
        ),
        (!r.signed_tags, UNSIGNED_TAGS, Grants, "unsigned_tags", Harm),
        (signing, "signing required", Restricts, "signing", Ordinary),
        (!signing, UNSIGNED, Grants, "unsigned", Harm),
    ] {
        if is {
            out.push(Says::new(text, does, what, weight));
        }
    }
    // one more key is one more that may sign
    out.extend(
        r.signers
            .names()
            .map(|k| Says::one("signers", &k.to_string(), Harm)),
    );
    if r.signers.is_empty() {
        out.push(Says::new(ANY_SIGNER, Grants, "any_signer", Harm));
    }
    out
}

/// The lines that differ, removed and added.
///
/// An added line of what is permitted counts as opening even where another pattern covers it
/// already: what is shown to a person may be too careful and never too little.
pub fn changes(old: &Zones, new: &Zones) -> (Vec<Change>, Vec<Change>) {
    let (mut gone, mut come) =
        permitted(&old.relays, &new.relays, |h| old.open(h), |h| new.open(h));
    let (was, is) = (old.beside(), new.beside());
    let differ = |from: &BTreeMap<String, Beside>, to: &BTreeMap<String, Beside>| {
        let one = |(entry, b): (&String, &Beside)| {
            let effect = match (old.passes(b), new.passes(b)) {
                (false, true) => Effect::Opens,
                (true, false) => Effect::Closes,
                _ => Effect::None,
            };
            let about = b.about(entry.split(' ').next().unwrap_or_default());
            Change {
                line: Line {
                    key: "forges",
                    entry: entry.clone(),
                },
                effect,
                weight: None,
                forge: Some(Box::new(weighed(about, effect, false))),
            }
        };
        let only = from.iter().filter(|(e, _)| !to.contains_key(*e));
        only.map(one).collect::<Vec<_>>()
    };
    gone.extend(differ(&was, &is));
    come.extend(differ(&is, &was));
    (gone, come)
}

/// What opens by a line that permits nothing itself can do harm: a restriction that ends, another
/// place for the credential.
fn weighed(mut a: About, effect: Effect, grants: bool) -> About {
    if effect == Effect::Opens && !grants {
        a.weight = Weight::Harm;
    }
    a
}

/// `was_open` and `open` say whether any zone reaches a host before and after.
fn permitted(
    old: &[Arc<Relay>],
    new: &[Arc<Relay>],
    was_open: impl Fn(&str) -> bool,
    open: impl Fn(&str) -> bool,
) -> (Vec<Change>, Vec<Change>) {
    let hosts = |h: &str| {
        let api = old.iter().find(|r| r.host == h).map(|r| r.api.clone());
        open(h) || api.is_some_and(|a| open(&a))
    };
    let (old, new) = (lines(old), lines(new));
    let differ = |from: &Lines, to: &Lines, added: bool| {
        let one = |(entry, (does, about)): (&String, &(Does, About))| {
            // `<host> <repository> <rest>`
            let mut parts = entry.splitn(3, ' ');
            let of = format!(
                "{} {}",
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default()
            );
            let rest = parts.next().unwrap_or_default();
            let there = |set: &Lines, what: &str| {
                set.get(&format!("{of} {what}"))
                    .is_some_and(|(d, _)| *d == Does::Grants)
            };
            // one of a list does not open what "any" had open already
            let narrows = match rest.split(' ').next() {
                Some("bases") => there(to, ANY_BASE),
                Some("signers") => there(to, ANY_SIGNER),
                _ => false,
            };
            // a merge deletes no branch that pull requests go into
            let kept = !added && rest.starts_with("bases ") && there(to, "delete_merged_branch");
            let host = entry.split(' ').next().unwrap_or_default();
            let effect = match (does, added) {
                (Does::Restricts, true) if entry.ends_with(JUDGED) => Effect::Closes,
                (Does::Restricts, false) if entry.ends_with(JUDGED) => match hosts(host) {
                    true => Effect::Opens,
                    false => Effect::None,
                },
                (Does::Grants, false) if kept => Effect::Opens,
                // the whole forge goes, and nothing comes in its place
                (Does::Names, false) if !to.keys().any(|e| e.starts_with(&format!("{host} "))) => {
                    Effect::Closes
                }
                (Does::Grants, _) if narrows => Effect::None,
                (Does::Grants, true) | (Does::Names, _) => Effect::Opens,
                (Does::Grants, false) => Effect::Closes,
                // where nothing could be, or can be, written there is nothing to restrict
                (Does::Restricts, _) if !there(to, WRITE) => Effect::None,
                (Does::Restricts, true) => Effect::Closes,
                (Does::Restricts, false) => Effect::Opens,
            };
            // of a forge that is closed as a whole nothing opens, and nothing is left to close
            let effect = match effect {
                Effect::Opens if !entry.ends_with(JUDGED) && !open(host) => Effect::None,
                Effect::Closes if !added && !was_open(host) => Effect::None,
                e => e,
            };
            // a line that is gone and opens something was a limit, whatever it said
            let grants = added && *does == Does::Grants;
            Change {
                line: Line {
                    key: "forges",
                    entry: entry.clone(),
                },
                effect,
                weight: None,
                forge: Some(Box::new(weighed(about.clone(), effect, grants))),
            }
        };
        let only = from.iter().filter(|(e, _)| !to.contains_key(*e));
        only.map(one).collect()
    };
    (differ(&old, &new, false), differ(&new, &old, true))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn docs(y: &str) -> Vec<RelayDoc> {
        serde_yaml_ng::from_str(y).unwrap()
    }

    fn relays(y: &str) -> Vec<Arc<Relay>> {
        read(&docs(y), |_| true).unwrap()
    }

    #[test]
    fn a_forge_is_listed_once_and_its_hosts_are_allowed() {
        let e = |y: &str| {
            let allowed = |h: &str| h.ends_with("github.com") || h.ends_with("example.com");
            read(&docs(y), allowed).unwrap_err().0
        };
        let one = "{host: github.com}";
        assert_eq!(
            e(&format!("[{one}, {one}]")),
            "forges: github.com is listed twice"
        );
        let clash = "{host: git.example.com, api: api.example.com}";
        let first = "{host: x.example.com, api: api.example.com}";
        assert_eq!(
            e(&format!("[{first}, {clash}]")),
            "forges: api.example.com is listed twice"
        );
        assert_eq!(
            e("[{host: x.example.com, api: api.example}]"),
            "forges: api.example is not in allow_domains"
        );
        assert!(e("[{host: github.com, repos: [{name: x}]}]").contains("not org/repo"));
        let many = [one; MAX_FORGES + 1].join(", ");
        assert!(e(&format!("[{many}]")).contains("more than 10"));
        assert_eq!(count(&docs(&format!("[{one}]"))), 1);
        let two = "[{host: github.com, log_hosts: [.logs.example]}, {host: git.example, api: api.git.example}]";
        let hosts = relays(two);
        assert_eq!(
            credential_hosts(&hosts).collect::<Vec<_>>(),
            [
                "github.com",
                "api.github.com",
                "git.example",
                "api.git.example"
            ]
        );
        let long = "[{host: h, permissions: {allow: [pr:read]}, repos: [{name: o/r, push: [a, b], signers: [k]}], boards: [{name: x}]}]";
        assert_eq!(count(&docs(long)), 7);
    }

    /// `+` and `-` with `!` for opening and `.` for closing
    fn diff(old: &str, new: &str) -> Vec<String> {
        let of = |repo: &str| match repo {
            "" => vec![],
            repo => relays(&format!("[{{host: github.com, {repo}}}]")),
        };
        let (removed, added) = permitted(&of(old), &of(new), |_| true, |_| true);
        let show = |sign: &str, c: Change| {
            let effect = match c.effect {
                Effect::Opens => "!",
                Effect::Closes => ".",
                Effect::None => " ",
            };
            format!(
                "{sign}{effect}{}",
                c.line.entry.trim_start_matches("github.com ")
            )
        };
        let mut out: Vec<String> = removed.into_iter().map(|c| show("-", c)).collect();
        out.extend(added.into_iter().map(|c| show("+", c)));
        out
    }

    #[test]
    fn each_change_says_whether_it_opens() {
        let rw =
            |more: &str| format!("repos: [{{name: o/r, mode: read-write, push: [a], {more}}}]");
        let base = rw("bases: [main]");
        assert_eq!(diff(&base, &base), Vec::<String>::new());
        for (new, want) in [
            (
                rw("bases: [main], permissions: {allow: [pr:merge]}"),
                vec!["+!o/r pr:merge"],
            ),
            (
                rw("bases: []"),
                vec!["- o/r bases main", "+!o/r bases: any"],
            ),
            (rw("bases: [main, dev]"), vec!["+!o/r bases dev"]),
            (
                rw("bases: [main], force_push: true"),
                vec!["+!o/r force_push"],
            ),
            (
                rw("bases: [main], signed_tags: false"),
                vec!["-!o/r signed_tags", "+!o/r signed_tags: not required"],
            ),
            (
                rw("bases: [main], signing: required"),
                vec!["-.o/r signing: not required", "+.o/r signing required"],
            ),
            (
                format!("{base}, log_hosts: [.x.example]"),
                vec!["+!log_hosts .x.example"],
            ),
            (
                format!(
                    "{base}, boards: [{{name: users/o/projects/1, permissions: {{allow: [project:read]}}}}]"
                ),
                vec!["+!users/o/projects/1 project:read"],
            ),
            (
                "repos: [{name: o/r}]".into(),
                vec![
                    "-.o/r bases main",
                    "-.o/r git-push",
                    "-.o/r push a",
                    "- o/r signed_tags",
                    "-.o/r signers: any key, and a PGP signature is not verified",
                    "-.o/r signing: not required",
                ],
            ),
        ] {
            assert_eq!(diff(&base, &new), want, "{new}");
        }
        // the other way round
        assert_eq!(
            diff(&rw("bases: []"), &base),
            ["-.o/r bases: any", "+ o/r bases main"]
        );
        assert_eq!(
            diff(&rw("bases: [main], signing: required"), &base),
            ["-!o/r signing required", "+!o/r signing: not required"]
        );
        // a denial on either level takes the permission away
        let all = "permissions: {allow: [pr:read, pr:create]}";
        let deny = "permissions: {allow: [pr:read, pr:create], deny: [pr:create]}";
        assert_eq!(
            diff(&format!("{all}, {base}"), &format!("{deny}, {base}")),
            ["-.o/r pr:create"]
        );
        // a whole forge: all of it opens but what restricts it
        let come = diff("", &base);
        assert!(come.contains(&"+!o/r git-fetch".to_string()), "{come:?}");
        assert!(come.contains(&"+ o/r signed_tags".to_string()), "{come:?}");
        let closing: Vec<_> = come.iter().filter(|l| l.starts_with("+.")).collect();
        assert_eq!(closing, ["+.judged by these rules"]);
        let gone = diff(&base, "");
        assert!(gone.contains(&"-.o/r push a".to_string()), "{gone:?}");
        assert!(
            gone.contains(&"-!judged by these rules".to_string()),
            "{gone:?}"
        );
        // the hosts go with it
        let old = relays("[{host: github.com}]");
        let (gone, _) = permitted(&old, &[], |_| true, |_| false);
        assert!(gone.iter().all(|c| c.effect != Effect::Opens), "{gone:?}");
        let (gone, _) = permitted(&old, &[], |_| true, |h| h == "api.github.com");
        assert!(gone.iter().any(|c| c.effect == Effect::Opens), "{gone:?}");
    }

    #[test]
    fn what_a_list_hides_is_shown() {
        let rw =
            |more: &str| format!("repos: [{{name: o/r, mode: read-write, push: [a], {more}}}]");
        // main can be deleted after a merge now
        let both = |b: &str| rw(&format!("bases: [{b}], delete_merged_branch: true"));
        assert_eq!(diff(&both("main, '*'"), &both("'*'")), ["-!o/r bases main"]);
        // a pattern that looks like no list at all
        assert_eq!(
            diff(&rw("bases: ['(any)']"), &rw("bases: []")),
            ["- o/r bases (any)", "+!o/r bases: any"]
        );
        let c = diff(&rw("bases: [main]"), &rw(r#"bases: [main, "a\u202eb"]"#));
        assert_eq!(c, ["+!o/r bases a\\u{202e}b"]);
        let other = |api: &str| relays(&format!("[{{host: git.example, api: {api}}}]"));
        let (_, come) = permitted(
            &other("api.example"),
            &other("x.example"),
            |_| true,
            |_| true,
        );
        let want = "git.example api x.example: the credential goes to git.example and x.example";
        assert_eq!(
            (come[0].line.entry.as_str(), come[0].effect),
            (want, Effect::Opens)
        );
    }

    fn weights(old: &str, new: &str) -> Vec<(String, Weight)> {
        let of = |y: &str| if y.is_empty() { vec![] } else { relays(y) };
        let (gone, come) = permitted(&of(old), &of(new), |_| true, |_| true);
        let all = gone.into_iter().chain(come);
        all.map(|c| (c.line.entry, c.forge.unwrap().weight))
            .collect()
    }

    #[test]
    fn what_can_do_harm_is_exactly_this() {
        let every: Vec<&str> = Permission::all().map(|p| p.as_str()).collect();
        let every = every.join(", ");
        let all = format!(
            "[{{host: github.com, log_hosts: [.x.example], permissions: {{allow: [{every}]}}, repos: [
              {{name: o/r, mode: read-write, push: [me/*, main], tags: [v*], bases: [main], delete: true,
                force_push: true, merge_any_head: true, delete_merged_branch: true, signing: required, signers: [ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f]}},
              {{name: o/s, mode: read-write, signed_tags: false}}]}}]"
        );
        let of = |w: Weight, repo: &str| -> Vec<String> {
            let start = format!("github.com {repo} ");
            let all = weights("", &all).into_iter().filter(|(_, is)| *is == w);
            all.filter_map(|(e, _)| e.strip_prefix(&start).map(str::to_string))
                .collect()
        };
        let harm = of(Weight::Harm, "o/r");
        assert_eq!(
            harm,
            [
                "bases main",
                "ci:dispatch",
                "ci:rerun",
                "delete",
                "delete_merged_branch",
                "force_push",
                "issue:comment_delete",
                "merge_any_head",
                "pr:comment_delete",
                "pr:merge",
                "pr:resolve",
                "pr:review",
                "push main",
                "push me/*",
                "release:create",
                "release:publish",
                "security:dismiss",
                "signers SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA",
                "tags v*",
            ]
        );
        let ordinary = of(Weight::Ordinary, "o/r");
        for e in ["signing required", "signed_tags", "git-push", "pr:create"] {
            assert!(ordinary.iter().any(|o| o == e), "{e}: {ordinary:?}");
        }
        let missing = of(Weight::Harm, "o/s");
        for e in [ANY_BASE, ANY_SIGNER, UNSIGNED, UNSIGNED_TAGS] {
            assert!(missing.iter().any(|o| o == e), "{e}: {missing:?}");
        }
        assert_eq!(of(Weight::Harm, "api").len(), 1);
    }

    #[test]
    fn a_push_is_ordinary_only_to_a_folder_nobody_builds_on() {
        let base = |b: &str| {
            let y = format!(
                "[{{host: github.com, repos: [{{name: o/r, mode: read-write, bases: [{b}]}}]}}]"
            );
            relays(&y)[0].forge.repos()[0].clone()
        };
        let r = base("main, team/next, 'stage/*', 'x/*-rc', me");
        for p in ["me/*", "sekimore/x", "a/b/*", "team/a", "team/a*"] {
            assert_eq!(push_weight(&r, p), Weight::Ordinary, "{p}");
        }
        for p in [
            "main",
            "*",
            "**",
            "x",
            "x*",
            "*/x",
            "m?/x",
            "/x",
            "release/*",
            "Release-1/1",
            "team/*",
            "team/next",
            "team/n*",
            "stage/1",
            "stage/*",
            "x/a*",
            "stable/*",
            "prod/*",
            "master/*",
        ] {
            assert_eq!(push_weight(&r, p), Weight::Harm, "{p}");
        }
        // any base: no name is one
        for b in ["", "'*'"] {
            assert_eq!(push_weight(&base(b), "me/*"), Weight::Ordinary);
        }
        assert_eq!(push_weight(&base("'*'"), "main"), Weight::Harm);
    }

    #[test]
    fn what_was_approved_before_makes_more_of_a_new_branch() {
        let rw = |push: &str, more: &str| {
            format!(
                "[{{host: github.com, repos: [{{name: o/r, mode: read-write, push: [{push}]{more}}}]}}]"
            )
        };
        for (more, want) in [
            ("", Weight::Ordinary),
            (", force_push: true", Weight::Harm),
            (", delete: true", Weight::Harm),
            (", delete_merged_branch: true", Weight::Harm),
            (", permissions: {allow: [pr:merge]}", Weight::Harm),
        ] {
            let new = weights(&rw("me/*", more), &rw("me/*, them/*", more));
            assert_eq!(new, [("github.com o/r push them/*".into(), want)], "{more}");
        }
        // a base that can be pushed to
        let new = |b: &str| {
            let of = |b: &str| rw("me/*", &format!(", bases: [main{b}]"));
            weights(&of(""), &of(b))
        };
        assert_eq!(
            new(", me/next"),
            [("github.com o/r bases me/next".into(), Weight::Harm)]
        );
        assert_eq!(
            new(", next"),
            [("github.com o/r bases next".into(), Weight::Ordinary)]
        );
    }

    #[test]
    fn no_two_patterns_read_the_same() {
        let rw = |push: &str| {
            format!(
                "[{{host: github.com, repos: [{{name: o/r, mode: read-write, push: [{push}]}}]}}]"
            )
        };
        // the one that would read as the other is refused
        let as_text = docs(&rw(r#""a\\u{202e}/*""#));
        let e = read(&as_text, |_| true).unwrap_err().0;
        assert!(
            e.contains("no name of a branch or tag has a \\ in it"),
            "{e}"
        );
        let new = weights(&rw("b/*"), &rw(r#"b/*, "a\u202e/*""#));
        assert_eq!(
            new,
            [("github.com o/r push a\\u{202e}/*".into(), Weight::Ordinary)]
        );
    }

    #[test]
    fn a_limit_that_goes_can_do_harm() {
        let rw = |more: &str| {
            format!(
                "[{{host: github.com, repos: [{{name: o/r, mode: read-write, push: [me/*], {more}}}]}}]"
            )
        };
        let w = weights(&rw("signing: required"), &rw("signing: optional"));
        let line = |e: &str| (format!("github.com o/r {e}"), Weight::Harm);
        assert_eq!(w, [line("signing required"), line(UNSIGNED)]);
        let gone = weights(&rw("bases: [main]"), "");
        let judged = format!("github.com {JUDGED}");
        assert!(gone.contains(&(judged, Weight::Harm)), "{gone:?}");
    }

    fn both(old: &str, new: &str) -> Together {
        let of = |y: &str| if y.is_empty() { vec![] } else { relays(y) };
        let (gone, come) = permitted(&of(old), &of(new), |_| true, |_| true);
        let all = together(&gone, &come);
        // none is lost: the names, the text and what it does are those of the lines
        let mut one_by_one: Vec<String> = Vec::new();
        for l in &all.lines {
            let start = |n: Option<&usize>| match n {
                Some(n) => format!("{} {}", l.host, all.names[*n]),
                None => l.host.clone(),
            };
            let mut of: Vec<_> = l.of.iter().map(|n| start(Some(n))).collect();
            if l.subject == "forge" {
                assert!(of.is_empty());
                of.push(start(None));
            }
            let does = (l.added, l.effect, l.weight);
            one_by_one.extend(of.iter().map(|o| format!("{o} {} {does:?}", l.text)));
        }
        let lines = |all: &[Change], added: bool| -> Vec<String> {
            let does = |c: &Change| (added, c.effect, c.forge.as_ref().unwrap().weight);
            all.iter()
                .map(|c| format!("{} {:?}", c.line.entry, does(c)))
                .collect()
        };
        let mut want = lines(&gone, false);
        want.extend(lines(&come, true));
        want.sort();
        one_by_one.sort();
        assert_eq!(one_by_one, want);
        all
    }

    #[test]
    fn what_is_equal_is_said_once() {
        let repo = |n: usize, more: &str| {
            format!(
                "{{name: org/r{n}, mode: read-write, push: [me/*], permissions: {{allow: [pr:read{more}]}}}}"
            )
        };
        let doc = |n: usize, last: &str| {
            let mut repos: Vec<String> = (1..n).map(|i| repo(i, "")).collect();
            repos.extend((n > 0).then(|| repo(n, last)));
            format!(
                "[{{host: github.com, repos: [{}], boards: [{{name: users/o/projects/1, permissions: {{allow: [project:read]}}}}]}}]",
                repos.join(", ")
            )
        };
        assert_eq!(both("", ""), Together::default());
        assert_eq!(both(&doc(3, ""), &doc(3, "")), Together::default());
        assert_eq!(both("", &doc(0, "")).names, ["users/o/projects/1"]);
        let (one, twelve) = (both("", &doc(1, "")), both("", &doc(12, "")));
        assert_eq!(one.lines.len(), twelve.lines.len());
        let of = |t: &Together, text: &str| -> Vec<usize> {
            let l = t.lines.iter().filter(|l| l.text == text);
            l.map(|l| l.of.len()).collect()
        };
        assert_eq!(of(&twelve, "pr:read"), [12]);
        assert_eq!(of(&twelve, "project:read"), [1]);
        assert_eq!(twelve.names.len(), 13);
        // one of them differs
        let other = both("", &doc(12, ", pr:merge"));
        assert_eq!(of(&other, "pr:merge"), [1]);
        // its bases weigh more, as it may merge
        assert_eq!(of(&other, ANY_BASE), [1, 11]);
        // and only what is new or gone
        let now = both(&doc(12, ""), &doc(12, ", pr:merge"));
        assert_eq!((now.names.len(), now.lines.len()), (1, 1));
        let json = serde_json::to_value(&now).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"names": ["org/r12"], "lines": [{"host": "github.com", "subject": "repository",
                "of": [0], "text": "pr:merge", "what": "pr:merge", "added": true,
                "effect": "opens", "weight": "harm"}]})
        );
        let gone = both(&doc(12, ", pr:merge"), &doc(12, ""));
        assert_eq!(
            (gone.lines[0].added, gone.lines[0].effect),
            (false, Effect::Closes)
        );
        let push = both("", &doc(1, "").replace("me/*", "'a\u{202e}b/*'"));
        let push = push.lines.iter().find(|l| l.what == "push").unwrap();
        assert_eq!(push.text, "push a\\u{202e}b/*");
    }

    #[test]
    fn the_most_a_document_may_have_is_a_small_answer() {
        let every: Vec<&str> = Permission::all().map(|p| p.as_str()).collect();
        let doc = |n: usize, one: &dyn Fn(usize) -> String| {
            let repo = |i| {
                format!(
                    "{{name: organization/repository-{i}, mode: read-write{}}}",
                    one(i)
                )
            };
            let repos: Vec<String> = (0..n).map(repo).collect();
            format!(
                "[{{host: github.com, permissions: {{allow: [{}]}}, repos: [{}]}}]",
                every.join(", "),
                repos.join(", ")
            )
        };
        let size = |old: &str, y: &str| {
            assert!(y.len() < crate::rules::MAX_RULES_BYTES);
            let n = count(&docs(y));
            assert!(n <= crate::rules::MAX_ENTRIES, "{n}");
            let t = both(old, y);
            let lines: usize = t.lines.iter().map(|l| l.of.len().max(1)).sum();
            (lines, serde_json::to_vec(&t).unwrap().len())
        };
        let (lines, bytes) = size("", &doc(1950, &|_| ", push: []".into()));
        assert!(lines > 80_000 && bytes < 600_000, "{lines} {bytes}");
        // each one another
        let deny = |i: usize| {
            format!(
                ", push: ['x{i}/*'], permissions: {{deny: ['{}']}}",
                every[i % every.len()]
            )
        };
        let (lines, bytes) = size("", &doc(650, &deny));
        assert!(lines > 28_000 && bytes < 600_000, "{lines} {bytes}");
        // every repository exchanged for another: all are gone and all are new. The host takes 1 MiB
        let new = doc(1950, &|_| ", push: []".into());
        let (lines, bytes) = size(&new.replace("repository-", "repositorx-"), &new);
        assert!(lines > 160_000 && bytes < 1_000_000, "{lines} {bytes}");
        // the longest patterns, of what takes the most room
        let long = |i: usize| format!(", push: ['{}{i:04}/*']", "\u{202e}".repeat(83));
        let (_, bytes) = size("", &doc(800, &long));
        assert!(bytes < 1_000_000, "{bytes}");
    }
}
