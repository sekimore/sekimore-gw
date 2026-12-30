//! The strict reader of the rule format: a project's `config.yml` and a person's gateway
//! settings. A document either reads as a whole or not at all.
//!
//! ```yaml
//! # config.yml: written by anyone who can write to the project, so it takes effect only as the
//! # copy a person approved
//! schema: 1                            # optional; 1 when left out
//! allow_domains: [pypi.org, .pythonhosted.org]
//! allow_tcp: ["git.example:22"]
//! trusted:                             # what differs for the trusted zone
//!   add: ["*.cloud.example", "deploy.example:22"]
//!   remove: [pypi.org]
//! ```
//!
//! ```yaml
//! # gateway settings: one person's own
//! schema: 1
//! ceiling:
//!   deny_domains: [gist.example]       # what no project can open
//! projects:
//!   shop:
//!     trusted: { add: [status.example], remove: [] }
//! ```

use std::collections::{BTreeMap, HashSet};

use sekimore_gw_core::{AllowList, Layer, Pattern, RuleSet};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value;

use crate::{ConfigError, one_line, parse_tcp};

/// The schemas of both documents this version reads.
pub const SCHEMA_MIN: u64 = 1;
pub const SCHEMA_MAX: u64 = 1;
/// Larger than any sensible rule file; a bigger one is refused before it is parsed.
pub const MAX_RULES_BYTES: usize = 256 * 1024;
/// Entries of all lists of one document: every DNS question is held against them.
pub const MAX_ENTRIES: usize = 2000;
pub const MAX_PROJECT_NAME: usize = 64;

const PROJECT_KEYS: &[&str] = &["schema", "allow_domains", "allow_tcp", "trusted"];
/// Keys of the format this version cannot enforce. Skipping one could open more than was meant
/// (or promise what does not happen), so a document with one is refused.
const NOT_YET: &[&str] = &[
    "allow_urls",
    "base_images",
    "plugins",
    "profiles",
    "secrets",
];

/// The difference one side writes for the trusted zone. An entry is a domain as in
/// `allow_domains`, or `host:port` as in `allow_tcp`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diff {
    #[serde(default)]
    pub add: Vec<String>,
    #[serde(default)]
    pub remove: Vec<String>,
}

/// The gateway's part of a project's `config.yml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    #[serde(default)]
    schema: Option<u64>,
    #[serde(default)]
    pub allow_domains: Vec<String>,
    #[serde(default)]
    pub allow_tcp: Vec<String>,
    #[serde(default)]
    pub trusted: Diff,
}

/// A person's gateway settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    schema: Option<u64>,
    #[serde(default)]
    pub ceiling: Ceiling,
    #[serde(default)]
    pub projects: BTreeMap<String, OwnProject>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ceiling {
    #[serde(default)]
    pub deny_domains: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnProject {
    #[serde(default)]
    pub trusted: Diff,
}

fn err<T>(m: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(m.into()))
}

/// The document as plain data. Duplicate keys, more than one document, alias bombs and depth
/// are refused by the YAML reader.
fn document(bytes: &[u8]) -> Result<serde_yaml_ng::Mapping, ConfigError> {
    if bytes.len() > MAX_RULES_BYTES {
        return err(format!("larger than {MAX_RULES_BYTES} bytes"));
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return err("not UTF-8");
    };
    let v: Value = serde_yaml_ng::from_str(text).map_err(|e| ConfigError(one_line(&e)))?;
    let Value::Mapping(m) = v else {
        return err("not a mapping of keys");
    };
    for k in m.keys() {
        key(k)?;
    }
    Ok(m)
}

fn key(k: &Value) -> Result<&str, ConfigError> {
    match k {
        Value::String(s) => Ok(s),
        _ => err("a key is not text"),
    }
}

/// Refuses what could be read more than one way: an empty value, a tag, a key that is not text.
fn plain(v: &Value, at: &str) -> Result<(), ConfigError> {
    match v {
        Value::Null => err(format!("{at}: has no value (write [] for an empty list)")),
        Value::Tagged(_) => err(format!("{at}: YAML tags are not supported")),
        Value::Sequence(s) => s.iter().try_for_each(|v| plain(v, at)),
        Value::Mapping(m) => m.iter().try_for_each(|(k, v)| {
            key(k)?;
            plain(v, at)
        }),
        _ => Ok(()),
    }
}

/// Every field of `T` has a default, so each top-level key also reads on its own: that way the
/// error names the key.
fn typed<T: DeserializeOwned>(m: serde_yaml_ng::Mapping) -> Result<T, ConfigError> {
    for (k, v) in &m {
        let at = key(k)?;
        plain(v, at)?;
        let one = serde_yaml_ng::Mapping::from_iter([(k.clone(), v.clone())]);
        if let Err(e) = serde_yaml_ng::from_value::<T>(Value::Mapping(one)) {
            return err(format!("{at}: {}", one_line(&e)));
        }
    }
    serde_yaml_ng::from_value(Value::Mapping(m)).map_err(|e| ConfigError(one_line(&e)))
}

fn check_schema(n: Option<u64>) -> Result<(), ConfigError> {
    match n {
        Some(n) if !(SCHEMA_MIN..=SCHEMA_MAX).contains(&n) => err(format!(
            "schema: {n} is not one this version reads ({SCHEMA_MIN} to {SCHEMA_MAX})"
        )),
        _ => Ok(()),
    }
}

fn check_count(n: usize) -> Result<(), ConfigError> {
    if n > MAX_ENTRIES {
        return err(format!("more than {MAX_ENTRIES} entries"));
    }
    Ok(())
}

impl Diff {
    fn len(&self) -> usize {
        self.add.len() + self.remove.len()
    }

    fn layer(&self, at: &str) -> Result<Layer, ConfigError> {
        let (add, add_tcp) = split(&self.add, &format!("{at}.add"))?;
        let (remove, remove_tcp) = split(&self.remove, &format!("{at}.remove"))?;
        if add.overlaps(&remove) || add_tcp.iter().any(|e| remove_tcp.contains(e)) {
            return err(format!("{at}: the same entry is in both add and remove"));
        }
        Ok(Layer {
            remove,
            remove_tcp,
            add,
            add_tcp,
        })
    }
}

/// Domains and `host:port` entries of one list.
fn split(entries: &[String], at: &str) -> Result<(AllowList, Vec<(String, u16)>), ConfigError> {
    let (tcp, names): (Vec<&String>, Vec<&String>) = entries.iter().partition(|e| e.contains(':'));
    Ok((list(&names, at)?, parse_tcp(&tcp, at)?))
}

fn list<S: AsRef<str>>(entries: &[S], at: &str) -> Result<AllowList, ConfigError> {
    AllowList::parse(entries).map_err(|e| ConfigError(format!("{at}: {e}")))
}

impl Project {
    /// Reads a `config.yml`. `callers_keys` are the top-level keys the caller says are its own
    /// (the gateway does not read those); any other key the gateway does not know refuses the
    /// document. A key of the gateway's own format cannot be given away like that.
    pub fn read(bytes: &[u8], callers_keys: &[String]) -> Result<Project, ConfigError> {
        if let Some(k) = callers_keys
            .iter()
            .find(|k| PROJECT_KEYS.contains(&k.as_str()) || NOT_YET.contains(&k.as_str()))
        {
            return err(format!("{k}: is a key of the gateway, not the caller's"));
        }
        let mut m = document(bytes)?;
        m.retain(|k, _| {
            !k.as_str()
                .is_some_and(|k| callers_keys.iter().any(|c| c == k))
        });
        for k in m.keys().filter_map(Value::as_str) {
            if NOT_YET.contains(&k) {
                return err(format!("{k}: not supported by this version"));
            }
            if !PROJECT_KEYS.contains(&k) {
                return err(format!("{k:?}: unknown key"));
            }
        }
        let p: Project = typed(m)?;
        check_schema(p.schema)?;
        check_count(p.allow_domains.len() + p.allow_tcp.len() + p.trusted.len())?;
        // every entry is checked, also those the tenant at hand does not use
        p.base()?;
        p.trusted.layer("trusted")?;
        Ok(p)
    }

    fn base(&self) -> Result<Layer, ConfigError> {
        Ok(Layer {
            add: list(&self.allow_domains, "allow_domains")?,
            add_tcp: parse_tcp(&self.allow_tcp, "allow_tcp")?,
            ..Layer::default()
        })
    }
}

impl Settings {
    pub fn read(bytes: &[u8]) -> Result<Settings, ConfigError> {
        let s: Settings = typed(document(bytes)?)?;
        check_schema(s.schema)?;
        let diffs = s.projects.values().map(|p| p.trusted.len());
        check_count(s.ceiling.deny_domains.len() + diffs.sum::<usize>())?;
        s.deny()?;
        for (name, p) in &s.projects {
            check_project_name(name)?;
            p.trusted.layer(&format!("projects.{name}.trusted"))?;
        }
        Ok(s)
    }

    fn deny(&self) -> Result<AllowList, ConfigError> {
        list(&self.ceiling.deny_domains, "ceiling.deny_domains")
    }
}

pub fn check_project_name(n: &str) -> Result<(), ConfigError> {
    let ok = !n.is_empty()
        && n.len() <= MAX_PROJECT_NAME
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !ok {
        return err(format!(
            "project name {n:?}: 1 to {MAX_PROJECT_NAME} of A-Z a-z 0-9 - _ ."
        ));
    }
    Ok(())
}

/// One line of a `config.yml` as a person is shown it: a key and one entry, normalized.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct Line {
    pub key: &'static str,
    pub entry: String,
}

/// What a requested `config.yml` would change against the approved one.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Changes {
    pub removed: Vec<Line>,
    pub added: Vec<Line>,
}

/// An entry the ceiling cuts.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Cut {
    #[serde(flatten)]
    pub line: Line,
    /// Nothing of the entry is left; otherwise some names under its wildcard are cut
    pub whole: bool,
    /// Entries of the ceiling that do it: the first ones, up to `MAX_CUT_BY`
    pub by: Vec<String>,
    pub by_count: usize,
}

pub const MAX_CUT_BY: usize = 20;

impl Project {
    /// Every entry once, in the order of the file.
    fn lines(&self) -> Result<Vec<(Line, Pattern)>, ConfigError> {
        let (base, diff) = (self.base()?, self.trusted.layer("trusted")?);
        let mut out: Vec<(Line, Pattern)> = Vec::new();
        let mut seen = HashSet::new();
        for (key, names, tcp) in [
            ("allow_domains", &base.add, &vec![]),
            ("allow_tcp", &AllowList::default(), &base.add_tcp),
            ("trusted.add", &diff.add, &diff.add_tcp),
            ("trusted.remove", &diff.remove, &diff.remove_tcp),
        ] {
            let names = names.patterns().iter().map(|p| (p.to_string(), p.clone()));
            let tcp = tcp
                .iter()
                .map(|(h, p)| (format!("{h}:{p}"), Pattern::Exact(h.clone())));
            for (entry, pattern) in names.chain(tcp) {
                let line = Line { key, entry };
                if seen.insert(line.clone()) {
                    out.push((line, pattern));
                }
            }
        }
        Ok(out)
    }

    /// The top-level keys of a document that are not the gateway's, as they are written. None
    /// if it does not even read as a mapping.
    pub fn others_keys(bytes: &[u8]) -> Option<Vec<String>> {
        let m = document(bytes).ok()?;
        let own = |k: &&str| !PROJECT_KEYS.contains(k) && !NOT_YET.contains(k);
        Some(
            m.keys()
                .filter_map(Value::as_str)
                .filter(own)
                .map(str::to_string)
                .collect(),
        )
    }
}

/// `approved` is None before the first approval: every line is new then.
pub fn changes(approved: Option<&Project>, requested: &Project) -> Result<Changes, ConfigError> {
    let only = |a: &Project, b: Option<&Project>| -> Result<Vec<Line>, ConfigError> {
        let b: HashSet<Line> = match b {
            Some(b) => b.lines()?.into_iter().map(|(l, _)| l).collect(),
            None => HashSet::new(),
        };
        let a = a.lines()?.into_iter().map(|(l, _)| l);
        Ok(a.filter(|l| !b.contains(l)).collect())
    };
    Ok(Changes {
        removed: match approved {
            Some(a) => only(a, Some(requested))?,
            None => Vec::new(),
        },
        added: only(requested, approved)?,
    })
}

/// The entries of `p` that open something the ceiling denies.
pub fn over_ceiling(p: &Project, s: &Settings) -> Result<Vec<Cut>, ConfigError> {
    let deny = s.deny()?;
    let mut out = Vec::new();
    for (line, pattern) in p.lines()? {
        if line.key == "trusted.remove" {
            continue;
        }
        let whole = deny.patterns().iter().find(|d| d.covers(&pattern));
        let by: Vec<&Pattern> = match whole {
            Some(d) => vec![d],
            None => deny
                .patterns()
                .iter()
                .filter(|d| d.meets(&pattern))
                .collect(),
        };
        if !by.is_empty() {
            out.push(Cut {
                line,
                whole: whole.is_some(),
                by: by.iter().take(MAX_CUT_BY).map(|d| d.to_string()).collect(),
                by_count: by.len(),
            });
        }
    }
    Ok(out)
}

/// The rules in effect for one tenant of `project`: the project's base; for the trusted zone
/// the project's difference, then the person's own; all of it cut by the ceiling.
pub fn effective(
    p: &Project,
    s: &Settings,
    project: &str,
    trusted: bool,
) -> Result<RuleSet, ConfigError> {
    let mut layers = vec![p.base()?];
    if trusted {
        layers.push(p.trusted.layer("trusted")?);
        if let Some(own) = s.projects.get(project) {
            layers.push(own.trusted.layer("trusted")?);
        }
    }
    Ok(RuleSet::new(layers, s.deny()?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const GOOD: &str = r#"
schema: 1
allow_domains: [pypi.org, .example.com]
allow_tcp: ["git.example:22"]
trusted:
  add: ["*.cloud.example", "deploy.example:22"]
  remove: [pypi.org]
"#;
    const SETTINGS: &str = r#"
schema: 1
ceiling: { deny_domains: [gist.example.com] }
projects:
  shop: { trusted: { add: [status.example], remove: ["git.example:22"] } }
"#;

    fn e(text: &str) -> String {
        Project::read(text.as_bytes(), &[]).unwrap_err().0
    }
    fn se(text: &str) -> String {
        Settings::read(text.as_bytes()).unwrap_err().0
    }

    #[test]
    fn effective_rules_per_zone() {
        let p = Project::read(GOOD.as_bytes(), &[]).unwrap();
        let s = Settings::read(SETTINGS.as_bytes()).unwrap();
        let sandbox = effective(&p, &s, "shop", false).unwrap();
        assert!(sandbox.allows_name("pypi.org") && sandbox.allows_name("www.example.com"));
        assert!(sandbox.allows_tcp("git.example", 22));
        for n in ["gist.example.com", "a.cloud.example", "status.example"] {
            assert!(!sandbox.allows_name(n), "{n}");
        }
        assert!(!sandbox.resolves("deploy.example"));
        let trusted = effective(&p, &s, "shop", true).unwrap();
        for n in ["www.example.com", "a.cloud.example", "status.example"] {
            assert!(trusted.allows_name(n), "{n}");
        }
        assert!(!trusted.allows_name("pypi.org") && !trusted.allows_name("gist.example.com"));
        assert!(trusted.allows_tcp("deploy.example", 22) && !trusted.allows_tcp("git.example", 22));
        // another project's own difference is not used
        let other = effective(&p, &s, "blog", true).unwrap();
        assert!(!other.allows_name("status.example") && other.allows_tcp("git.example", 22));
    }

    #[test]
    fn an_empty_document_needs_at_least_braces() {
        let p = Project::read(b"{}", &[]).unwrap();
        let r = effective(&p, &Settings::read(b"{}").unwrap(), "x", true).unwrap();
        assert_eq!(
            r,
            RuleSet::new(vec![Layer::default(); 2], AllowList::default())
        );
        assert!(!r.allows_name("pypi.org"));
        for bad in ["", "# only a comment\n", "- a\n", "text\n", "null\n"] {
            assert!(e(bad).contains("not a mapping"), "{bad:?}: {}", e(bad));
        }
    }

    #[test]
    fn duplicate_keys_are_refused_at_every_depth_and_in_every_spelling() {
        for bad in [
            "allow_domains: [a.example]\nallow_domains: [b.example]\n",
            "allow_domains: [a.example]\n\"allow_domains\": [b.example]\n",
            "allow_domains: [a.example]\n\"allow\\x5fdomains\": [b.example]\n",
            "trusted: {add: [a.example], add: [b.example]}\n",
            "ports: {a: 1, a: 2}\n",
            "ports: [{b: {c: 1, c: 1}}]\n",
        ] {
            let got = Project::read(bad.as_bytes(), &["ports".into()])
                .unwrap_err()
                .0;
            assert!(got.contains("duplicate"), "{bad:?}: {got}");
        }
        assert!(se("ceiling: {deny_domains: []}\nceiling: {}\n").contains("duplicate"));
        assert!(se("projects: {shop: {}, shop: {}}\n").contains("duplicate"));
    }

    #[test]
    fn keys_the_gateway_does_not_enforce_are_refused_not_skipped() {
        for k in NOT_YET {
            let got = e(&format!("allow_domains: [a.example]\n{k}: []\n"));
            assert_eq!(got, format!("{k}: not supported by this version"));
        }
        assert!(e(&format!("{GOOD}allow_ips: []\n")).contains("\"allow_ips\": unknown key"));
        assert!(e("trusted: {allow: []}\n").contains("unknown field"));
        assert!(e("<<: {allow_domains: [a.example]}\n").contains("unknown key"));
        assert!(e("1: a\n").contains("not text"));
        assert!(se("ceilling: {}\n").contains("unknown field"));
        assert!(se("ceiling: {deny_ips: []}\n").contains("unknown field"));
        assert!(se("projects: {shop: {sandbox: {}}}\n").contains("unknown field"));
        assert!(se("profiles: {}\n").contains("unknown field"));
    }

    #[test]
    fn the_caller_names_its_own_keys_and_only_those_are_left_out() {
        let text = format!("{GOOD}ports: {{8080: web}}\n");
        assert!(e(&text).contains("\"ports\": unknown key"));
        let own = ["ports".to_string()];
        let p = Project::read(text.as_bytes(), &own).unwrap();
        assert_eq!(p, Project::read(GOOD.as_bytes(), &[]).unwrap());
        for k in ["allow_domains", "trusted", "schema", "secrets"] {
            let got = Project::read(GOOD.as_bytes(), &[k.into()]).unwrap_err().0;
            assert!(got.contains("a key of the gateway"), "{got}");
        }
    }

    #[test]
    fn wrong_types_and_values_are_refused() {
        for (bad, want) in [
            ("allow_domains: pypi.org\n", "sequence"),
            ("allow_domains: {a: b}\n", "sequence"),
            ("allow_domains: [1]\n", "string"),
            ("allow_domains: [true]\n", "string"),
            ("allow_domains:\n", "no value"),
            ("allow_domains: [~]\n", "no value"),
            ("allow_domains: [[pypi.org]]\n", "string"),
            ("allow_domains: !x [pypi.org]\n", "tags"),
            ("allow_domains: [!x pypi.org]\n", "tags"),
            ("allow_domains: ['*.com']\n", "top-level"),
            ("allow_domains: [192.0.2.1]\n", "IP address"),
            ("allow_domains: ['git.example:22']\n", "allow_domains"),
            ("allow_tcp: [git.example]\n", "host:port"),
            ("allow_tcp: ['git.example:443']\n", "only port 22"),
            ("trusted: []\n", "trusted: invalid type"),
            ("trusted:\n", "no value"),
            ("trusted: {add: ['a.example:80']}\n", "trusted.add"),
            ("trusted: {remove: ['*']}\n", "trusted.remove"),
            ("trusted: {add: [a.example], remove: [a.example]}\n", "both"),
            ("schema: 2\n", "schema: 2"),
            ("schema: 0\n", "schema: 0"),
            ("schema: '1'\n", "schema"),
            ("schema: -1\n", "schema"),
            (
                "allow_domains: []\n---\nallow_domains: []\n",
                "more than one document",
            ),
            ("allow_domains: [\n", "line"),
        ] {
            let got = e(bad);
            assert!(got.contains(want), "{bad:?}: {got}");
            assert!(!got.contains('\n'), "{got}");
        }
        assert!(se("ceiling: {deny_domains: ['*.com']}\n").contains("ceiling.deny_domains"));
        assert!(se("projects: {'a b': {}}\n").contains("project name"));
        assert!(
            se("projects: {a: {trusted: {add: ['x y']}}}\n").contains("projects.a.trusted.add")
        );
    }

    #[test]
    fn size_depth_aliases_and_bytes_are_bounded() {
        assert!(e(&"#".repeat(MAX_RULES_BYTES + 1)).contains("larger than"));
        assert_eq!(e(&"#".repeat(MAX_RULES_BYTES)), "not a mapping of keys");
        let own = ["ports".to_string()];
        let read = |b: &[u8]| Project::read(b, &own).unwrap_err().0;
        assert_eq!(read(b"allow_domains: [\xff]\n"), "not UTF-8");
        assert!(!read(b"allow_domains: [\"a\x00b\"]\n").is_empty());
        let deep = format!("ports: {}{}", "[".repeat(5000), "]".repeat(5000));
        assert!(
            read(deep.as_bytes()).contains("recursion"),
            "{}",
            read(deep.as_bytes())
        );
        let mut bomb = String::from("ports:\n  - &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for i in 1..12 {
            let refs = vec![format!("*a{}", i - 1); 10].join(", ");
            bomb.push_str(&format!("  - &a{i} [{refs}]\n"));
        }
        let t0 = std::time::Instant::now();
        assert!(
            read(bomb.as_bytes()).contains("repetition"),
            "{}",
            read(bomb.as_bytes())
        );
        assert!(t0.elapsed() < std::time::Duration::from_secs(2));
        let entries = |n: usize| {
            let l: Vec<String> = (0..n).map(|i| format!("h{i}.example")).collect();
            format!("allow_domains: [{}]\n", l.join(", "))
        };
        assert!(Project::read(entries(MAX_ENTRIES).as_bytes(), &[]).is_ok());
        assert!(e(&entries(MAX_ENTRIES + 1)).contains("entries"));
    }

    fn p(text: &str) -> Project {
        Project::read(text.as_bytes(), &[]).unwrap()
    }

    fn shown(l: &[Line]) -> Vec<String> {
        l.iter().map(|l| format!("{} {}", l.key, l.entry)).collect()
    }

    #[test]
    fn changes_are_entries_not_layout() {
        let all = changes(None, &p(GOOD)).unwrap();
        assert!(all.removed.is_empty());
        assert_eq!(
            shown(&all.added),
            [
                "allow_domains pypi.org",
                "allow_domains .example.com",
                "allow_tcp git.example:22",
                "trusted.add *.cloud.example",
                "trusted.add deploy.example:22",
                "trusted.remove pypi.org"
            ]
        );
        let same = "# moved\nallow_tcp:\n- git.example:22\ntrusted: {remove: [PyPI.org.], \
                    add: ['deploy.example:22', '*.cloud.example']}\n\
                    allow_domains: [.example.com, pypi.org, pypi.org]\n";
        assert_eq!(
            changes(Some(&p(GOOD)), &p(same)).unwrap(),
            Changes::default()
        );
        // the same entry moved to another list, and a wildcard that became a name
        let c = changes(
            Some(&p("allow_domains: [a.example, .b.example]")),
            &p("allow_domains: [b.example]\ntrusted: {add: [a.example]}"),
        )
        .unwrap();
        assert_eq!(
            shown(&c.removed),
            ["allow_domains a.example", "allow_domains .b.example"]
        );
        assert_eq!(
            shown(&c.added),
            ["allow_domains b.example", "trusted.add a.example"]
        );
    }

    #[test]
    fn the_ceiling_cuts_whole_entries_and_parts_of_wildcards() {
        let s =
            Settings::read(b"ceiling: {deny_domains: [gist.example.com, .bad.example]}").unwrap();
        let r = p(
            "allow_domains: [.example.com, gist.example.com, x.bad.example, ok.example]\n\
                   allow_tcp: ['gist.example.com:22']\n\
                   trusted: {add: ['*.bad.example'], remove: [y.bad.example]}",
        );
        let got: Vec<_> = over_ceiling(&r, &s)
            .unwrap()
            .into_iter()
            .map(|c| {
                (
                    format!("{} {}", c.line.key, c.line.entry),
                    c.whole,
                    c.by.join(","),
                )
            })
            .collect();
        let want = [
            ("allow_domains .example.com", false, "gist.example.com"),
            ("allow_domains gist.example.com", true, "gist.example.com"),
            ("allow_domains x.bad.example", true, ".bad.example"),
            ("allow_tcp gist.example.com:22", true, "gist.example.com"),
            ("trusted.add *.bad.example", true, ".bad.example"),
        ];
        assert_eq!(got, want.map(|(a, b, c)| (a.to_string(), b, c.to_string())));
        let deny: Vec<String> = (0..100).map(|i| format!("h{i}.example.com")).collect();
        let s = format!("ceiling: {{deny_domains: [{}]}}", deny.join(", "));
        let c = over_ceiling(
            &p("allow_domains: [.example.com]"),
            &Settings::read(s.as_bytes()).unwrap(),
        );
        let c = c.unwrap().remove(0);
        assert_eq!((c.by.len(), c.by_count, c.whole), (MAX_CUT_BY, 100, false));
    }

    #[test]
    fn others_keys_are_listed_also_when_the_document_is_refused() {
        let t = "ports: {a: 1}\nallow_domains: 7\nnope: 1\nsecrets: {}\n";
        assert_eq!(
            Project::others_keys(t.as_bytes()).unwrap(),
            ["ports", "nope"]
        );
        assert_eq!(Project::others_keys(b"{}").unwrap(), [""; 0]);
        assert!(Project::others_keys(b"a: [").is_none());
    }

    #[test]
    fn messages_do_not_carry_what_a_terminal_acts_on() {
        for t in [
            "trusted: {\"\\e[2Jx\": []}\n",
            "\"\\e[2Jx\": []\n",
            "trusted: {\"\\u202Ex\": []}\n",
            "allow_domains: [\"\\e[2J.example\"]\n",
            "\"\\u202Ex\\u200B\": []\n",
            "trusted: {add: [\"\\u2066x\"]}\n",
        ] {
            let m = e(t);
            assert!(m.bytes().all(|b| (b' '..=b'~').contains(&b)), "{m:?}");
        }
    }

    #[test]
    fn both_spellings_of_an_entry_are_the_same_entry() {
        assert!(e("trusted: {add: [A.example], remove: [a.example]}\n").contains("both"));
    }
}
