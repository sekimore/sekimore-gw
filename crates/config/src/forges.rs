//! The `forges` of a tenant or a project: which forges the gateway judges git and the API of, and
//! what is permitted there. The form of one entry is in `sekimore_gw_forge::relay`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use sekimore_gw_core::RuleSet;
use sekimore_gw_forge::relay::{Relay, RelayDoc};
use sekimore_gw_forge::rules::{Mode, Repo, Signing};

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

/// Until the service judges them: rules with a forge are refused there, or its hosts would pass
/// unjudged.
pub fn wired(count: usize) -> Result<(), ConfigError> {
    match count {
        0 => Ok(()),
        _ => err("this version of the gateway cannot enforce it yet".into()),
    }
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Does {
    /// Something passes that would not without it
    Grants,
    /// Something is refused that would pass without it
    Restricts,
    /// It says where something goes: another one is another place to trust
    Names,
}

type Lines = BTreeSet<(String, Does)>;

/// The rules in effect as lines that each stand for themselves: allow and deny of both levels are
/// worked out, and what is left out is there with its default.
fn lines(relays: &[Arc<Relay>]) -> Lines {
    let mut out = Lines::new();
    for r in relays {
        let h = &r.host;
        let mut add = |s: String, d: Does| out.insert((format!("{h} {s}"), d));
        add(JUDGED.into(), Does::Restricts);
        add(
            format!("api {}: the credential goes to {h} and {}", r.api, r.api),
            Does::Names,
        );
        for p in r.log_hosts.patterns() {
            add(format!("log_hosts {p}"), Does::Grants);
        }
        for b in r.forge.boards() {
            for p in b.allowed() {
                add(format!("{} {p}", b.name), Does::Grants);
            }
        }
        for repo in r.forge.repos() {
            for (s, d) in of_repo(repo) {
                add(format!("{} {s}", repo.name), d);
            }
        }
    }
    out
}

const WRITE: &str = "git-push";
/// As a pattern cannot be written, so that none looks like it.
const ANY_BASE: &str = "bases: any";
const ANY_SIGNER: &str = "signers: any key, and a PGP signature is not verified";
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

fn of_repo(r: &Repo) -> Vec<(String, Does)> {
    use Does::{Grants, Restricts};
    let mut out = vec![("git-fetch".to_string(), Grants)];
    out.extend(r.allowed().map(|p| (p.to_string(), Grants)));
    if r.mode == Mode::ReadOnly {
        return out;
    }
    out.push((WRITE.into(), Grants));
    let each = |what: &'static str, list: &[String]| -> Vec<(String, Does)> {
        let line = |p: &String| (format!("{what} {}", shown(p)), Grants);
        list.iter().map(line).collect()
    };
    out.extend(each("push", &r.push));
    out.extend(each("tags", &r.tags));
    if r.bases.is_empty() {
        out.push((ANY_BASE.into(), Grants));
    }
    out.extend(each("bases", &r.bases));
    for (is, what, does) in [
        (r.delete, "delete", Grants),
        (r.force_push, "force_push", Grants),
        (r.merge_any_head, "merge_any_head", Grants),
        (r.delete_merged_branch, "delete_merged_branch", Grants),
        (r.signed_tags, "signed_tags", Restricts),
        (
            r.signing == Signing::Required,
            "signing required",
            Restricts,
        ),
    ] {
        if is {
            out.push((what.into(), does));
        }
    }
    out.extend(r.signers.names().map(|k| (format!("signers {k}"), Grants)));
    if r.signers.is_empty() {
        out.push((ANY_SIGNER.into(), Grants));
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
            let (before, after) = (old.passes(b), new.passes(b));
            Change {
                line: Line {
                    key: "forges",
                    entry: entry.clone(),
                },
                effect: match (before, after) {
                    (false, true) => Effect::Opens,
                    (true, false) => Effect::Closes,
                    _ => Effect::None,
                },
            }
        };
        let only = from.iter().filter(|(e, _)| !to.contains_key(*e));
        only.map(one).collect::<Vec<_>>()
    };
    gone.extend(differ(&was, &is));
    come.extend(differ(&is, &was));
    (gone, come)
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
        let one = |(entry, does): &(String, Does)| {
            // `<host> <repository> <rest>`
            let mut parts = entry.splitn(3, ' ');
            let of = format!(
                "{} {}",
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default()
            );
            let rest = parts.next().unwrap_or_default();
            let there =
                |set: &Lines, what: &str| set.contains(&(format!("{of} {what}"), Does::Grants));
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
                (Does::Names, false)
                    if !to.iter().any(|(e, _)| e.starts_with(&format!("{host} "))) =>
                {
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
            Change {
                line: Line {
                    key: "forges",
                    entry: entry.clone(),
                },
                effect,
            }
        };
        from.difference(to).map(one).collect()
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
                vec!["-!o/r signed_tags"],
            ),
            (
                rw("bases: [main], signing: required"),
                vec!["+.o/r signing required"],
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
            ["-!o/r signing required"]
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
}
