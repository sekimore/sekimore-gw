//! The `forges` of a tenant or a project: which forges the gateway judges git and the API of, and
//! what is permitted there. The form of one entry is in `sekimore_gw_forge::relay`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use sekimore_gw_core::RuleSet;
use sekimore_gw_forge::permission::{Permission, Weight};
use sekimore_gw_forge::relay::{Relay, RelayDoc};
use sekimore_gw_forge::rules::{Mode, Repo, Signing, glob};
use serde::Serialize;

use crate::ConfigError;
use crate::request::{Change, Effect, Line};

pub const MAX_FORGES: usize = 10;

fn err<T>(m: String) -> Result<T, ConfigError> {
    Err(ConfigError(format!("forges: {m}")))
}

/// Checks all of them. `allows` is what `allow_domains` says of a name: a forge is only ever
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

/// What a line of `forges` is about, for a screen that says once what is equal and first what can
/// do harm. The line itself is `<host> <repository or board> <rest>`, without the second part
/// where the forge as a whole is meant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct About {
    pub host: String,
    pub repository: Option<String>,
    pub board: Option<String>,
    /// A permission or a setting
    pub what: &'static str,
    pub value: Option<String>,
    #[serde(serialize_with = "weight")]
    pub weight: Weight,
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
        let (what, value, weight) = match self {
            Beside::Ssh(h) => ("ssh", h.as_str(), Weight::Harm),
            Beside::Below(h) => ("names_below", h.as_str(), Weight::Harm),
            Beside::Zone(i, _) => ("closed_in", ZONES[*i], Weight::Ordinary),
        };
        About {
            host: host.into(),
            repository: None,
            board: None,
            what,
            value: Some(value.into()),
            weight,
        }
    }
}

const ZONES: [&str; 2] = ["sandbox", "trusted"];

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
                    let zone = ZONES[i];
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
    value: Option<String>,
    weight: Weight,
}

impl Says {
    fn new(text: &str, does: Does, what: &'static str, weight: Weight) -> Says {
        Says {
            text: text.into(),
            does,
            what,
            value: None,
            weight,
        }
    }

    /// One of a list.
    fn one(what: &'static str, value: String, weight: Weight) -> Says {
        Says {
            text: format!("{what} {value}"),
            value: Some(value),
            ..Says::new("", Does::Grants, what, weight)
        }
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
        let mut add = |repository: Option<&String>, board: Option<&String>, s: Says| {
            let of = repository.or(board).map(|n| format!("{n} "));
            let about = About {
                host: h.clone(),
                repository: repository.cloned(),
                board: board.cloned(),
                what: s.what,
                value: s.value,
                weight: s.weight,
            };
            let line = format!("{h} {}{}", of.unwrap_or_default(), s.text);
            out.insert(line, (s.does, about));
        };
        let judged = Says::new(JUDGED, Does::Restricts, "judged", Weight::Ordinary);
        add(None, None, judged);
        let text = format!("api {}: the credential goes to {h} and {}", r.api, r.api);
        let api = Says {
            value: Some(r.api.clone()),
            ..Says::new(&text, Does::Names, "api", Weight::Harm)
        };
        add(None, None, api);
        for p in r.log_hosts.patterns() {
            let host = Says::one("log_hosts", p.to_string(), Weight::Ordinary);
            add(None, None, host);
        }
        for b in r.forge.boards() {
            for p in b.allowed() {
                add(None, Some(&b.name), Says::permission(p));
            }
        }
        for repo in r.forge.repos() {
            for s in of_repo(repo) {
                add(Some(&repo.name), None, s);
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

/// A pattern as it is shown: nothing that changes how the rest reads.
fn shown(p: &str) -> String {
    let mut out = String::new();
    for c in p.chars() {
        match c.is_ascii_graphic() || c.is_alphanumeric() {
            true => out.push(c),
            false => out.extend(c.escape_unicode()),
        }
    }
    out
}

/// Branches of these folders are where releases come from, by custom.
const SHARED: [&str; 5] = ["release", "releases", "hotfix", "hotfixes", "production"];

/// A push is ordinary to a folder of branches that nothing says others build on. Which branch is
/// the default one, or protected, is not in the rules, so any other name counts as one that is.
fn push_weight(r: &Repo, pattern: &str) -> Weight {
    let own = match pattern.split_once('/') {
        Some((dir, _)) => {
            !dir.is_empty()
                && !dir.contains(['*', '?'])
                && !SHARED.contains(&dir.to_ascii_lowercase().as_str())
        }
        None => false,
    };
    let is_base = r.is_named_base(pattern) || r.bases.iter().any(|b| glob(pattern, b));
    match own && !is_base {
        true => Weight::Ordinary,
        false => Weight::Harm,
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
        out.push(Says::one("push", shown(p), push_weight(r, p)));
    }
    let tags = r.tags.iter();
    out.extend(tags.map(|p| Says::one("tags", shown(p), Harm)));
    // where a merge can go, if one may merge
    let merges = r.allowed().any(|p| p.as_str() == "pr:merge");
    let base = if merges { Harm } else { Ordinary };
    if r.bases.is_empty() {
        out.push(Says::new(ANY_BASE, Grants, "any_base", base));
    }
    let bases = r.bases.iter();
    out.extend(bases.map(|p| Says::one("bases", shown(p), base)));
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
            .map(|k| Says::one("signers", k.to_string(), Harm)),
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
                "pr:review",
                "push main",
                "release:create",
                "release:publish",
                "security:dismiss",
                "signers SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA",
                "tags v*",
            ]
        );
        let ordinary = of(Weight::Ordinary, "o/r");
        for e in [
            "push me/*",
            "signing required",
            "signed_tags",
            "git-push",
            "pr:create",
        ] {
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
        let r = base("main, team/next, 'stable/*'");
        for p in ["me/*", "sekimore/x", "a/b/*"] {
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
            "Release/1",
            "team/*",
            "team/next",
            "stable/1",
            "stable/*",
        ] {
            assert_eq!(push_weight(&r, p), Weight::Harm, "{p}");
        }
        // any base: no name is one
        assert_eq!(push_weight(&base("'*'"), "main"), Weight::Harm);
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

    #[test]
    fn a_line_says_what_it_is_about() {
        let (_, come) = permitted(
            &[],
            &relays(
                "[{host: github.com, repos: [{name: o/r, mode: read-write, push: [\"a\\u202eb/*\"]}],
                   boards: [{name: users/o/projects/1, permissions: {allow: [project:read]}}]}]",
            ),
            |_| true,
            |_| true,
        );
        let of = |end: &str| {
            let c = come.iter().find(|c| c.line.entry.ends_with(end));
            serde_json::to_value(c.unwrap()).unwrap()
        };
        let line = |entry: &str,
                    repo: Option<&str>,
                    board: Option<&str>,
                    what: &str,
                    value: Option<&str>,
                    weight: &str| {
            serde_json::json!({"key": "forges", "entry": entry, "effect": "opens", "forge":
                {"host": "github.com", "repository": repo, "board": board, "what": what, "value": value, "weight": weight}})
        };
        let push = "a\\u{202e}b/*";
        let entry = format!("github.com o/r push {push}");
        assert_eq!(
            of("b/*"),
            line(&entry, Some("o/r"), None, "push", Some(push), "ordinary")
        );
        let (board, entry) = (
            "users/o/projects/1",
            "github.com users/o/projects/1 project:read",
        );
        assert_eq!(
            of("project:read"),
            line(entry, None, Some(board), "project:read", None, "ordinary")
        );
        let entry =
            "github.com api api.github.com: the credential goes to github.com and api.github.com";
        assert_eq!(
            of("api.github.com"),
            line(entry, None, None, "api", Some("api.github.com"), "harm")
        );
        // the text is the names and the rest, for whoever puts lines together
        for c in &come {
            let a = c.forge.as_ref().unwrap();
            let of = a.repository.as_ref().or(a.board.as_ref());
            let start = of.map_or(format!("{} ", a.host), |n| format!("{} {n} ", a.host));
            assert!(c.line.entry.starts_with(&start), "{c:?}");
        }
    }
}
