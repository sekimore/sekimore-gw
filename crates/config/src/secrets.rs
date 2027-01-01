//! `secrets:` in a project's `config.yml`: which secret the gateway adds to the requests to
//! which host. The value is never in the document; whoever answers the gateway has it.
//!
//! A host that gets one has its requests judged: in this version only reads pass
//! (`HandlerKind::ReadOnly`). That still opens everything the secret can read there. A token for a
//! forge can read every private repository of its owner, so it is only for the git and API hosts of
//! a forge in `forges`, whose handler judges which repository is asked for: `as: forge`. The hosts
//! of GitHub are refused without that; another forge that is not in `forges` is not known from its
//! name.
//!
//! ```yaml
//! secrets:
//!   npm_token:
//!     to: [registry.npmjs.org]      # whole names, each also allowed for that zone
//!     as: bearer                    # or basic:USER, or header:NAME
//!     zone: sandbox                 # or trusted, or both
//!   github:
//!     to: [github.com, api.github.com]
//!     as: forge                     # both are in `forges`
//!     zone: both
//! ```

use std::fmt;
use std::sync::Arc;

use sekimore_gw_core::normalize_host;
use sekimore_gw_forge::relay::Relay;
use serde::Deserialize;
use serde::de::{MapAccess, Visitor};

use crate::ConfigError;
use crate::forges::credential_hosts;

/// In one document; the hosts of each as well.
pub const MAX_SECRETS: usize = 32;
pub const MAX_NAME: usize = 64;

/// How the gateway writes the value into a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum As {
    /// `Authorization: Bearer VALUE`
    Bearer,
    /// `Authorization: Basic`, with this user and the value for the password
    Basic(String),
    /// The value alone in the header of this name, in lower case
    Header(String),
    /// As the handler of the forge says, for what `forges` permits
    Forge,
}

impl fmt::Display for As {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            As::Bearer => f.write_str("bearer"),
            As::Basic(user) => write!(f, "basic:{user}"),
            As::Header(name) => write!(f, "header:{name}"),
            As::Forge => f.write_str("forge"),
        }
    }
}

/// Headers that say what a request is or where it goes: a secret in one would change that.
const NOT_FOR_SECRETS: &[&str] = &[
    "accept-encoding",
    "connection",
    "content-encoding",
    "content-length",
    "content-type",
    "expect",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "range",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

impl As {
    pub(crate) fn parse(s: &str) -> Option<As> {
        let printable = |s: &str| !s.is_empty() && s.len() <= 64 && s.bytes().all(is_word);
        match s.split_once(':') {
            None => match s {
                "bearer" => Some(As::Bearer),
                "forge" => Some(As::Forge),
                _ => None,
            },
            Some(("basic", user)) => printable(user).then(|| As::Basic(user.into())),
            Some(("header", name)) => {
                let name = name.to_ascii_lowercase();
                let ok = printable(&name)
                    && !NOT_FOR_SECRETS.contains(&name.as_str())
                    && !name.starts_with("x-http-method")
                    && !name.contains('.');
                ok.then_some(As::Header(name))
            }
            _ => None,
        }
    }
}

/// Where a token of GitHub is worth something, each with the names under it.
const FORGE_HOSTS: &[&str] = &["github.com", "githubusercontent.com", "ghcr.io", "ghe.com"];

fn is_forge(host: &str) -> bool {
    FORGE_HOSTS.iter().any(|f| {
        let sub = host.strip_suffix(f);
        sub.is_some_and(|s| s.is_empty() || s.ends_with('.'))
    })
}

/// Whether a forge has more at that name: its logs, or a name under one of its own.
fn is_near(f: &Relay, host: &str) -> bool {
    let under = |of: &str| host.strip_suffix(of).is_some_and(|s| s.ends_with('.'));
    f.log_hosts.allows_normalized(host) || under(&f.host) || under(&f.api)
}

/// Whether a token for a forge could be worth something there, though it is not one of its git
/// and API hosts.
pub(crate) fn belongs_to_forge(host: &str, forges: &[Arc<Relay>]) -> bool {
    is_forge(host) || forges.iter().any(|f| is_near(f, host))
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Zone {
    Sandbox,
    Trusted,
    Both,
}

impl Zone {
    pub fn has(self, trusted: bool) -> bool {
        self == Zone::Both || (self == Zone::Trusted) == trusted
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecret {
    to: Vec<String>,
    r#as: String,
    zone: Zone,
}

/// The value of the key, as written: in a map the last of two with one name would win.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Secrets(Vec<(String, RawSecret)>);

impl<'de> Deserialize<'de> for Secrets {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Secrets, D::Error> {
        struct Pairs;
        impl<'de> Visitor<'de> for Pairs {
            type Value = Secrets;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a mapping of names to secrets")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Secrets, A::Error> {
                let mut all = Vec::new();
                while let Some(e) = m.next_entry()? {
                    all.push(e);
                }
                Ok(Secrets(all))
            }
        }
        d.deserialize_map(Pairs)
    }
}

/// One secret for one host in one zone: what a person approves, line by line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub name: String,
    pub host: String,
    pub r#as: As,
}

impl Binding {
    pub(crate) fn line(&self, trusted: bool) -> String {
        let zone = if trusted { "trusted" } else { "sandbox" };
        let what = match self.r#as {
            As::Forge => format!(
                "by itself {} reaches every repository and project its owner can reach; the gateway holds the zone to what `forges` permits",
                self.name
            ),
            _ => format!("reads everything that {} can read", self.name),
        };
        format!(
            "{} -> {} as {}, {what} ({zone})",
            self.name, self.host, self.r#as
        )
    }
}

impl Secrets {
    /// What there is for one zone, in the order of the document. `allows`: whether the
    /// document opens HTTPS to a name for that zone.
    pub(crate) fn of_zone(
        &self,
        trusted: bool,
        allows: impl Fn(&str) -> bool,
        forges: &[Arc<Relay>],
    ) -> Result<Vec<Binding>, ConfigError> {
        let mut out: Vec<Binding> = Vec::new();
        for (name, s) in self.0.iter().filter(|(_, s)| s.zone.has(trusted)) {
            let err = |why: String| Err(ConfigError(format!("secrets: {name}: {why}")));
            let Some(r#as) = As::parse(&s.r#as) else {
                return err("as: write bearer, basic:USER, header:NAME or forge".into());
            };
            for host in &s.to {
                if normalize_host(host).as_deref() != Some(host) {
                    return err(format!(
                        "{host:?} is not a whole host name in lower case (no wildcard)"
                    ));
                }
                let is_judged = credential_hosts(forges).any(|h| h == host);
                if (r#as == As::Forge) != is_judged {
                    return err(match is_judged {
                        true => format!("{host} is in `forges`: write as: forge"),
                        false => format!("{host} is no git or API host of an entry in `forges`"),
                    });
                }
                if !is_judged && (is_forge(host) || forges.iter().any(|f| is_near(f, host))) {
                    return err(format!(
                        "{host} belongs to a forge: its secret is for the git and API hosts in `forges` only"
                    ));
                }
                if !allows(host) {
                    return err(format!("{host} is not allowed for that zone"));
                }
                if let Some(b) = out.iter().find(|b| b.host == *host) {
                    return err(format!("{host} already gets {}", b.name));
                }
                out.push(Binding {
                    name: name.clone(),
                    host: host.clone(),
                    r#as: r#as.clone(),
                });
            }
        }
        Ok(out)
    }

    /// What does not depend on the zone.
    pub(crate) fn check(&self) -> Result<(), ConfigError> {
        let err = |why: String| Err(ConfigError(format!("secrets: {why}")));
        if self.0.len() > MAX_SECRETS {
            return err(format!("more than {MAX_SECRETS}"));
        }
        for (i, (name, s)) in self.0.iter().enumerate() {
            let ok = name.len() <= MAX_NAME
                && name.starts_with(|c: char| c.is_ascii_lowercase())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            if !ok {
                return err(format!(
                    "{name:?}: a name is 1 to {MAX_NAME} of a-z 0-9 _, a letter first"
                ));
            }
            if self.0.iter().take(i).any(|(n, _)| n == name) {
                return err(format!("{name} is there twice"));
            }
            if s.to.is_empty() || s.to.len() > MAX_SECRETS {
                return err(format!("{name}: to: 1 to {MAX_SECRETS} host names"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::request;
    use crate::rules::{Project, Settings};

    const RULES: &str = "allow_domains: [api.example, .npm.example, github.com, .github.com, .githubusercontent.com, .ghe.com, notgithub.com]\ntrusted: {add: [deploy.example]}\n";

    fn read(secrets: &str) -> Result<Project, ConfigError> {
        Project::read(format!("{RULES}secrets: {secrets}\n").as_bytes(), &[])
    }

    fn of(p: &Project, trusted: bool) -> Vec<String> {
        let all = p.secrets(trusted).unwrap();
        all.iter().map(|b| b.line(trusted)).collect()
    }

    #[test]
    fn each_zone_gets_its_own() {
        let p = read(
            "{npm: {to: [r.npm.example, api.example], as: bearer, zone: both}, \
              deploy: {to: [deploy.example], as: 'header:X-Key', zone: trusted}}",
        )
        .unwrap();
        assert_eq!(
            of(&p, false),
            [
                "npm -> r.npm.example as bearer, reads everything that npm can read (sandbox)",
                "npm -> api.example as bearer, reads everything that npm can read (sandbox)"
            ]
        );
        assert_eq!(
            of(&p, true),
            [
                "npm -> r.npm.example as bearer, reads everything that npm can read (trusted)",
                "npm -> api.example as bearer, reads everything that npm can read (trusted)",
                "deploy -> deploy.example as header:x-key, reads everything that deploy can read (trusted)"
            ]
        );
        assert!(of(&Project::read(b"{}", &[]).unwrap(), true).is_empty());
    }

    #[test]
    fn a_forge_gets_its_own_with_its_handler_only() {
        let forges = "forges: [{host: github.com, log_hosts: [.logs.example]}, {host: api.example, api: r.npm.example}]\n";
        let read = |secrets: &str| {
            let hosts = RULES.replace(
                "[api.example",
                "[x.logs.example, sub.api.example, api.example",
            );
            let doc = format!("{hosts}{forges}secrets: {secrets}\n");
            Project::read(doc.as_bytes(), &[])
        };
        let p = read("{gh: {to: [github.com, api.github.com], as: forge, zone: sandbox}, ghes: {to: [api.example, r.npm.example], as: forge, zone: sandbox}}").unwrap();
        let lines = of(&p, false);
        assert_eq!(lines.len(), 4);
        assert_eq!(
            lines[1],
            "gh -> api.github.com as forge, by itself gh reaches every repository and project its owner can reach; the gateway holds the zone to what `forges` permits (sandbox)"
        );
        for (host, way, why) in [
            ("github.com", "bearer", "write as: forge"),
            (
                "api.github.com",
                "'basic:x-access-token'",
                "write as: forge",
            ),
            // a forge at a name of its own, which `forges` tells
            ("r.npm.example", "'header:x'", "write as: forge"),
            ("codeload.github.com", "forge", "no git or API host"),
            ("codeload.github.com", "bearer", "belongs to a forge"),
            ("sub.api.example", "bearer", "belongs to a forge"),
            ("x.logs.example", "bearer", "belongs to a forge"),
            ("x.logs.example", "forge", "no git or API host"),
            ("a.npm.example", "forge", "no git or API host"),
        ] {
            let e = read(&format!("{{a: {{to: [{host}], as: {way}, zone: both}}}}"))
                .unwrap_err()
                .0;
            assert!(e.contains(why), "{host} {way}: {e}");
        }
        assert!(read("{a: {to: [a.npm.example], as: bearer, zone: both}}").is_ok());
    }

    #[test]
    fn what_is_not_clear_is_refused() {
        for (s, why) in [
            ("{a: {to: [api.example], as: bearer}}", "zone"),
            ("{a: {to: [api.example], zone: both}}", "as"),
            ("{a: {as: bearer, zone: both}}", "to"),
            ("{a: {to: [], as: bearer, zone: both}}", "to: 1 to"),
            (
                "{a: {to: [api.example], as: bearer, zone: all}}",
                "unknown variant",
            ),
            (
                "{a: {to: [api.example], as: bearer, zone: both, value: x}}",
                "unknown field",
            ),
            (
                "{a: {to: [api.example], as: token, zone: both}}",
                "as: write",
            ),
            (
                "{a: {to: [api.example], as: 'basic:', zone: both}}",
                "as: write",
            ),
            (
                "{a: {to: [api.example], as: 'basic:a:b', zone: both}}",
                "as: write",
            ),
            (
                "{a: {to: [api.example], as: 'header:Host', zone: both}}",
                "as: write",
            ),
            (
                "{a: {to: [api.example], as: 'header:X-HTTP-Method', zone: both}}",
                "as: write",
            ),
            (
                "{a: {to: [api.example], as: 'header:a b', zone: both}}",
                "as: write",
            ),
            (
                "{a: {to: ['*.npm.example'], as: bearer, zone: both}}",
                "not a whole host name",
            ),
            (
                "{a: {to: [API.example], as: bearer, zone: both}}",
                "not a whole host name",
            ),
            (
                "{a: {to: [other.example], as: bearer, zone: both}}",
                "not allowed for that zone",
            ),
            // the trusted zone may, this one may not
            (
                "{a: {to: [deploy.example], as: bearer, zone: both}}",
                "not allowed for that zone",
            ),
            (
                "{A: {to: [api.example], as: bearer, zone: both}}",
                "a name is",
            ),
            (
                "{a: {to: [api.example], as: bearer, zone: both}, a: {to: [r.npm.example], as: bearer, zone: both}}",
                "",
            ),
            (
                "{a: {to: [api.example], as: bearer, zone: both}, b: {to: [api.example], as: 'header:x', zone: trusted}}",
                "already gets a",
            ),
            (
                "{a: {to: [github.com], as: bearer, zone: both}}",
                "belongs to a forge",
            ),
            (
                "{a: {to: [api.github.com], as: bearer, zone: both}}",
                "belongs to a forge",
            ),
            (
                "{a: {to: [codeload.github.com], as: bearer, zone: both}}",
                "belongs to a forge",
            ),
            (
                "{a: {to: [raw.githubusercontent.com], as: bearer, zone: both}}",
                "belongs to a forge",
            ),
            (
                "{a: {to: [me.ghe.com], as: bearer, zone: both}}",
                "belongs to a forge",
            ),
            ("[]", "a mapping of names"),
        ] {
            let e = read(s).unwrap_err().0;
            assert!(e.contains(why), "{s}: {e}");
        }
        assert!(read("{a: {to: [notgithub.com], as: bearer, zone: both}}").is_ok());
        // one for each zone
        let two = "{a: {to: [api.example], as: bearer, zone: sandbox}, b: {to: [api.example], as: bearer, zone: trusted}}";
        assert!(read(two).is_ok());
    }

    #[test]
    fn a_person_sees_each_new_destination() {
        let s = Settings::read(b"{}").unwrap();
        let old = read("{a: {to: [api.example], as: bearer, zone: sandbox}}").unwrap();
        let shown = |old: Option<&Project>, new: &Project| {
            let c = request::changes(old, new, &s, "shop").unwrap();
            let show = |sign: &str, c: &request::Change| {
                format!("{sign}{} {} {:?}", c.line.key, c.line.entry, c.effect)
            };
            let removed = c.removed.iter().map(|c| show("-", c));
            let lines: Vec<String> = removed
                .chain(c.added.iter().map(|c| show("+", c)))
                .filter(|l| l.contains("secrets"))
                .collect();
            (c.opens, lines)
        };
        assert_eq!(shown(Some(&old), &old), (false, vec![]));
        let first =
            "+secrets a -> api.example as bearer, reads everything that a can read (sandbox) Opens"
                .to_string();
        assert_eq!(shown(None, &old), (true, vec![first]));
        // the host was open already: the value at a new place is what opens
        let new = read("{a: {to: [r.npm.example], as: bearer, zone: sandbox}}").unwrap();
        assert_eq!(
            shown(Some(&old), &new),
            (
                true,
                vec![
                    "-secrets a -> api.example as bearer, reads everything that a can read (sandbox) Closes".into(),
                    "+secrets a -> r.npm.example as bearer, reads everything that a can read (sandbox) Opens".into()
                ]
            )
        );
        let none = Project::read(RULES.as_bytes(), &[]).unwrap();
        let (opens, lines) = shown(Some(&old), &none);
        assert!(!opens && lines.len() == 1);
    }
}
