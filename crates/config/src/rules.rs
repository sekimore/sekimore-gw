//! The strict reader of the rule format: a project's `config.yml` and a person's gateway
//! settings. A document either reads as a whole or not at all.
//!
//! ```yaml
//! # config.yml: written by anyone who can write to the project, so it takes effect only as the
//! # copy a person approved
//! schema: 1                            # optional; 1 when left out
//! allow_domains: [pypi.org, .pythonhosted.org]
//! allow_tcp: ["git.example:22"]
//! forges:                              # git and its API, judged; see sekimore_gw_forge::relay
//!   - host: github.com
//!     repos: [{ name: org/app, mode: read-write }]
//! trusted:                             # what differs for the trusted zone
//!   add: ["*.cloud.example", "deploy.example:22"]
//!   remove: [pypi.org]
//! secrets: {}                          # see `secrets`
//! git_signing: true                    # git in the sandbox can have its commits signed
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
//! git_signing: { key: "SHA256:..." }   # with this key of the person's ssh-agent; none: no signatures
//! ```

use std::collections::BTreeMap;
use std::sync::Arc;

use sekimore_gw_core::{AllowList, Layer, RuleSet};
use sekimore_gw_forge::relay::{Relay, RelayDoc};
use sekimore_gw_signing::Fingerprint;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_yaml_ng::Value;

use crate::secrets::{Binding, Secrets};
use crate::yaml::{self, one_line, shown};
use crate::{ConfigError, parse_tcp};

/// The schemas of both documents this version reads.
pub const SCHEMA_MIN: u64 = 1;
pub const SCHEMA_MAX: u64 = 1;
/// Larger than any sensible rule file; a bigger one is refused before it is parsed.
pub const MAX_RULES_BYTES: usize = 256 * 1024;
/// Entries of all lists of one document: every DNS question is held against them.
pub const MAX_ENTRIES: usize = 2000;
/// `[` and `{` in one document (see `yaml`). Lists can also be written with `- `.
pub const MAX_BRACKETS: usize = 250;
pub const MAX_PROJECT_NAME: usize = 64;

pub(crate) const PROJECT_KEYS: &[&str] = &[
    "schema",
    "allow_domains",
    "allow_tcp",
    "forges",
    "secrets",
    "trusted",
    "git_signing",
];
/// Keys of the format this version cannot enforce. Skipping one could open more than was meant
/// (or promise what does not happen), so a document with one is refused.
pub(crate) const NOT_YET: &[&str] = &[
    "allow_urls",
    "base_images",
    "domain_handlers",
    "plugins",
    "profiles",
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
    pub forges: Vec<RelayDoc>,
    #[serde(default)]
    secrets: Secrets,
    #[serde(default)]
    pub trusted: Diff,
    #[serde(default)]
    pub git_signing: bool,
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
    #[serde(default)]
    git_signing: Option<GitSigning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct GitSigning {
    key: String,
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

/// The document as plain data. Duplicate keys and more than one document are refused by the
/// YAML reader; what would cost it more than the size of the document, before it (`yaml`).
pub(crate) fn document(bytes: &[u8]) -> Result<serde_yaml_ng::Mapping, ConfigError> {
    if bytes.len() > MAX_RULES_BYTES {
        return err(format!("larger than {MAX_RULES_BYTES} bytes"));
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return err("not UTF-8");
    };
    let v = yaml::read_value(text, MAX_BRACKETS)?;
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
        plain(v, &shown(at))?;
        let one = serde_yaml_ng::Mapping::from_iter([(k.clone(), v.clone())]);
        if let Err(e) = serde_yaml_ng::from_value::<T>(Value::Mapping(one)) {
            return err(format!("{}: {}", shown(at), one_line(&e)));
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

    pub(crate) fn layer(&self, at: &str) -> Result<Layer, ConfigError> {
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
        Project::from_document(document(bytes)?, callers_keys)
    }

    pub(crate) fn from_document(
        mut m: serde_yaml_ng::Mapping,
        callers_keys: &[String],
    ) -> Result<Project, ConfigError> {
        if let Some(k) = callers_keys
            .iter()
            .find(|k| PROJECT_KEYS.contains(&k.as_str()) || NOT_YET.contains(&k.as_str()))
        {
            return err(format!("{k}: is a key of the gateway, not the caller's"));
        }
        m.retain(|k, _| {
            !k.as_str()
                .is_some_and(|k| callers_keys.iter().any(|c| c == k))
        });
        for k in m.keys().filter_map(Value::as_str) {
            if NOT_YET.contains(&k) {
                return err(format!("{k}: not supported by this version"));
            }
            if !PROJECT_KEYS.contains(&k) {
                return err(format!("\"{}\": unknown key", shown(k)));
            }
        }
        let p: Project = typed(m)?;
        check_schema(p.schema)?;
        let forges = crate::forges::count(&p.forges);
        check_count(p.allow_domains.len() + p.allow_tcp.len() + p.trusted.len() + forges)?;
        // every entry is checked, also those the tenant at hand does not use
        p.base()?;
        p.trusted.layer("trusted")?;
        p.relays()?;
        p.secrets.check()?;
        for trusted in [false, true] {
            p.secrets(trusted)?;
        }
        Ok(p)
    }

    /// The secrets for one zone. That a host gets one does not open it: the rules do.
    pub fn secrets(&self, trusted: bool) -> Result<Vec<Binding>, ConfigError> {
        let (base, diff) = (self.base()?, self.trusted.layer("trusted")?);
        let mut allows = vec![&base.add];
        if trusted {
            allows.push(&diff.add);
        }
        self.secrets.of_zone(trusted, &allows, &self.relays()?)
    }

    /// The forges, whichever zone they are for: `forges_of` has those of one.
    pub fn relays(&self) -> Result<Vec<Arc<Relay>>, ConfigError> {
        let allow = list(&self.allow_domains, "allow_domains")?;
        crate::forges::read(&self.forges, |h| allow.allows_normalized(h))
    }

    pub(crate) fn base(&self) -> Result<Layer, ConfigError> {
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
        s.signing_key()?;
        Ok(s)
    }

    pub(crate) fn signing_key(&self) -> Result<Option<Fingerprint>, ConfigError> {
        let key = self.git_signing.as_ref();
        key.map(|g| Fingerprint::parse(&g.key))
            .transpose()
            .map_err(|e| ConfigError(format!("git_signing.key: {e}")))
    }

    pub(crate) fn deny(&self) -> Result<AllowList, ConfigError> {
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

/// The rules in effect for one tenant of `project`: the project's base; for the trusted zone
/// the project's difference, then the person's own; all of it cut by the ceiling.
///
/// A forge is judged at both of its hosts or at none. Where one of them is cut away the other one
/// is closed too, or it would pass with nobody to judge it.
pub fn effective(
    p: &Project,
    s: &Settings,
    project: &str,
    trusted: bool,
) -> Result<RuleSet, ConfigError> {
    Ok(both_or_none(p, s, project, trusted)?.0)
}

/// The rules in effect, and where a forge had to be closed for one of its hosts, what they would
/// be if it had not.
pub(crate) fn both_or_none(
    p: &Project,
    s: &Settings,
    project: &str,
    trusted: bool,
) -> Result<(RuleSet, Option<RuleSet>), ConfigError> {
    let mut layers = vec![p.base()?];
    if trusted {
        layers.push(p.trusted.layer("trusted")?);
        if let Some(own) = s.projects.get(project) {
            layers.push(own.trusted.layer("trusted")?);
        }
    }
    let deny = s.deny()?;
    let set = RuleSet::new(layers.clone(), deny.clone());
    let alone: Vec<String> = p
        .relays()?
        .iter()
        .filter(|f| set.allows_name(&f.host) != set.allows_name(&f.api))
        .flat_map(|f| [f.host.clone(), f.api.clone()])
        .collect();
    if alone.is_empty() {
        return Ok((set, None));
    }
    let all: Vec<String> = deny.patterns().iter().map(|p| p.to_string()).collect();
    let deny = list(&[all, alone].concat(), "ceiling.deny_domains")?;
    Ok((RuleSet::new(layers, deny), Some(set)))
}

/// The key git in one tenant of `project` can sign with. Not in the trusted zone: that one asks the
/// host for signatures itself, not the gateway.
pub fn git_signing(
    p: &Project,
    s: &Settings,
    trusted: bool,
) -> Result<Option<Fingerprint>, ConfigError> {
    Ok(s.signing_key()?.filter(|_| p.git_signing && !trusted))
}

/// The forges a tenant with these rules reaches: those of which no host is cut away.
pub fn forges_of(p: &Project, set: &RuleSet) -> Result<Vec<Arc<Relay>>, ConfigError> {
    let mut all = p.relays()?;
    all.retain(|f| set.allows_name(&f.host) && set.allows_name(&f.api));
    Ok(all)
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

    const FORGE: &str = r#"
allow_domains: [github.com, api.github.com]
forges:
- host: github.com
  permissions: { allow: [pr:read] }
  repos: [{ name: org/app, mode: read-write, push: ["me/*"] }]
"#;

    #[test]
    fn a_forge_works_where_all_its_hosts_are_allowed() {
        let p = Project::read(FORGE.as_bytes(), &[]).unwrap();
        let hosts = |p: &Project, settings: &str, trusted| {
            let s = Settings::read(settings.as_bytes()).unwrap();
            let set = effective(p, &s, "shop", trusted).unwrap();
            let open = ["github.com", "api.github.com"].map(|h| set.allows_name(h));
            assert_eq!(open[0], open[1], "one of them is judged by nobody");
            forges_of(p, &set).unwrap().len()
        };
        assert_eq!((hosts(&p, "{}", false), hosts(&p, "{}", true)), (1, 1));
        // half of a forge is none
        for h in ["github.com", "api.github.com"] {
            assert_eq!(
                hosts(&p, &format!("ceiling: {{deny_domains: [{h}]}}"), false),
                0,
                "{h}"
            );
        }
        let less = format!("{FORGE}trusted: {{remove: [api.github.com]}}\n");
        let p = Project::read(less.as_bytes(), &[]).unwrap();
        assert_eq!((hosts(&p, "{}", false), hosts(&p, "{}", true)), (1, 0));
    }

    #[test]
    fn a_forge_that_does_not_read_refuses_the_document() {
        for (from, to, says) in [
            (
                "api.github.com]",
                "x.example]",
                "api.github.com is not in allow_domains",
            ),
            ("pr:read", "pr:raed", "is not a permission"),
            ("mode: read-write", "mode: write", "forges: "),
            ("push:", "pushes:", "unknown field"),
            (
                "host: github.com",
                "host: github.com\n  token: x",
                "unknown field",
            ),
        ] {
            let text = FORGE.replace(from, to);
            assert_ne!(text, FORGE);
            assert!(e(&text).contains(says), "{to}: {}", e(&text));
        }
        assert!(e(&format!("{FORGE}forges: []\n")).contains("duplicate"));
        let twice = FORGE.replace("- host: github.com", "- host: github.com\n  host: other");
        assert!(e(&twice).contains("duplicate"), "{}", e(&twice));
        let many: String = (0..MAX_ENTRIES)
            .map(|i| format!("  - {{name: o/r{i}}}\n").replace(['{', '}'], ""))
            .collect();
        let text = format!(
            "allow_domains: [github.com, api.github.com]\nforges:\n- host: github.com\n  repos:\n{many}"
        );
        assert!(e(&text).contains("more than 2000 entries"), "{}", e(&text));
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
        let deep = "- ".repeat(9_000);
        assert!(read(format!("ports:\n {deep}").as_bytes()).contains("recursion"));
        assert!(read(format!("ports: {}", "[".repeat(251)).as_bytes()).contains("250"));
        assert!(read(b"ports: [&a [x], *a]").contains("anchors"));
        assert!(se("ceiling: &a {}").contains("anchors") && se(&"[".repeat(251)).contains("250"));
        let entries = |n: usize| {
            let l: Vec<String> = (0..n).map(|i| format!("h{i}.example")).collect();
            format!("allow_domains: [{}]\n", l.join(", "))
        };
        assert!(Project::read(entries(MAX_ENTRIES).as_bytes(), &[]).is_ok());
        assert!(e(&entries(MAX_ENTRIES + 1)).contains("entries"));
    }

    /// The documents that cost the reader most for their size, among those that pass `yaml`.
    /// Bounds are loose: they tell linear from not, also in a debug build on a slow machine.
    #[test]
    fn the_costliest_documents_are_cheap() {
        for d in costly() {
            let t0 = std::time::Instant::now();
            let e = Project::read(d.as_bytes(), &["p".into()]).err();
            assert!(!e.is_some_and(|e| e.0.contains("divide values")));
            let t = t0.elapsed();
            assert!(t.as_secs() < 5, "{:?}...: {t:?}", d.get(..40));
        }
    }

    fn costly() -> Vec<String> {
        let fill = |head: String, unit: &str| {
            let marks = |t: &str| t.matches([',', '-', '?', ':']).count();
            let by_marks = (yaml::MAX_MARKS - marks(&head)) / marks(unit).max(1);
            let n = (MAX_RULES_BYTES - head.len()) / unit.len();
            head + &unit.repeat(n.min(by_marks))
        };
        vec![
            fill(format!("p: {}", "[".repeat(MAX_BRACKETS)), "a,"),
            fill(format!("p: {}", "[".repeat(100)), "a,"),
            fill("p: [".into(), "a,"),
            fill("p: [".into(), "a: b,"),
            fill("p:\n".into(), "- - a\n"),
            fill("p:\n".into(), "- !t a\n"),
            fill("p:\n ".into(), "- "),
            fill("p:\n ".into(), "? "),
            fill("p: \"".into(), "\\n"),
            fill("p: a".into(), "\n\n b"),
            (0..yaml::MAX_MARKS).map(|i| format!("k{i}: 1\n")).collect(),
            // each level's key is hashed with all that is in it
            "p:\n".to_string()
                + &(0..390)
                    .map(|i| format!(" {}{i}.5\n", "? ".repeat(50)))
                    .collect::<String>(),
        ]
    }

    /// Keys that hash alike cost the square of their number. Against as many whole numbers,
    /// which do not, so that it holds in any build on any machine.
    #[test]
    fn keys_cost_the_same_whatever_they_are() {
        let time = |unit: &dyn Fn(usize) -> String| {
            let d = "p:\n".to_string() + &(0..6_000).map(unit).collect::<String>();
            assert!(d.len() < MAX_RULES_BYTES);
            let t0 = std::time::Instant::now();
            Project::read(d.as_bytes(), &["p".into()]).unwrap();
            t0.elapsed()
        };
        let whole = time(&|i| format!(" {i}1:\n"));
        for (what, unit) in [
            (
                "fractions",
                &(|i| format!(" {i}.5:\n")) as &dyn Fn(usize) -> String,
            ),
            ("exponents", &|i| format!(" {i}e-3:\n")),
            ("in a list", &|i| format!(" ? - {i}.5\n")),
            ("in a mapping", &|i| format!(" ? a: {i}.5\n")),
            ("tagged", &|i| format!(" !t {i}.5:\n")),
        ] {
            let t = time(unit);
            assert!(t < whole * 20, "{what}: {t:?}, whole numbers {whole:?}");
        }
    }

    #[test]
    fn messages_do_not_carry_what_acts_on_a_terminal_or_on_the_text_around() {
        for t in [
            "\"\\u202Ex\": []",
            "\"\\e[2Jx\": []",
            "trusted: {\"\\u202Ex\": []}",
            "ceiling: {\"\\u202Ex\": []}",
            "allow_domains: [\"\\u2066x\"]",
            "projects: {\"\\u202Ex\": {}}",
            "\"\\u202Ex\": ~",
            "\u{202e}: [",
        ] {
            for m in [e(t), se(t)] {
                assert!(m.bytes().all(|b| (b' '..=b'~').contains(&b)), "{t}: {m:?}");
            }
        }
        assert!(e(&format!("{}: 1", "k".repeat(5000))).len() < 300);
        assert!(e(&format!("trusted: {{{}: 1}}", "k".repeat(5000))).len() < 1100);
    }

    #[test]
    fn both_spellings_of_an_entry_are_the_same_entry() {
        assert!(e("trusted: {add: [A.example], remove: [a.example]}\n").contains("both"));
    }

    #[test]
    fn git_signing_takes_the_project_and_the_person() {
        const KEY: &str = "SHA256:eomEJOdcUphRs8qyRec1VM8LWI4HNJSgtt4BzZOoi1k";
        let key = format!("git_signing: {{ key: \"{KEY}\" }}");
        let on = |p: &str, s: &str, trusted| {
            let p = Project::read(p.as_bytes(), &[]).unwrap();
            let s = Settings::read(s.as_bytes()).unwrap();
            git_signing(&p, &s, trusted).unwrap().map(|k| k.to_string())
        };
        assert_eq!(on("git_signing: true", &key, false).as_deref(), Some(KEY));
        assert_eq!(on("git_signing: true", &key, true), None);
        assert_eq!(on("git_signing: true", "{}", false), None);
        assert_eq!(on("git_signing: false", &key, false), None);
        assert_eq!(on("{}", &key, false), None);

        for bad in [
            "git_signing: \"yes\"",
            "git_signing: 1",
            "git_signing: { key: x }",
        ] {
            assert!(Project::read(bad.as_bytes(), &[]).is_err(), "{bad}");
        }
        let callers = ["git_signing".to_string()];
        assert!(Project::read(b"git_signing: true", &callers).is_err());
        for bad in [
            "git_signing: true",
            "git_signing: {}",
            "git_signing: { key: \"SHA256:x\" }",
            "git_signing: { key: \"\" }",
        ] {
            assert!(Settings::read(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
