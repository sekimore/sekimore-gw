//! `model_credentials:` in a project's `config.yml`: which credential for a model provider the
//! gateway puts on the requests to which host. The zone has a placeholder in its place; the value
//! comes from the program on the host, over the API, and stays in the gateway's memory.
//!
//! ```yaml
//! model_credentials:
//!   bedrock:
//!     to: [bedrock-runtime.us-east-1.amazonaws.com, bedrock.us-east-1.amazonaws.com]
//!     as: aws-sigv4                 # requests signed with the placeholder are signed again
//!     zone: sandbox                 # the default; or trusted, or both
//!   anthropic:
//!     to: [api.anthropic.com]
//!     as: header:x-api-key          # or bearer: `Authorization: Bearer`
//! ```
//!
//! The hosts of Amazon Bedrock take model calls only (`sekimore_gw_handler::bedrock`), with any
//! kind. An AWS credential is for those hosts and no others: it can do what its role can do, in
//! every service.

use std::fmt;
use std::sync::Arc;

use sekimore_gw_core::{bedrock_region, normalize_host};
use sekimore_gw_forge::relay::Relay;
use serde::Deserialize;
use serde::de::{MapAccess, Visitor};

use crate::ConfigError;
use crate::forges::credential_hosts;
use crate::secrets::{As, Zone, belongs_to_forge};

pub const MAX_CREDENTIALS: usize = 16;
pub const MAX_HOSTS: usize = 8;
pub const MAX_NAME: usize = 64;

/// How the gateway puts the value on a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// The request is signed with AWS Signature Version 4 for this region
    AwsSigV4 { region: String },
    /// `Authorization: Bearer VALUE`
    Bearer,
    /// The value alone in the header of this name, in lower case
    Header(String),
}

impl Kind {
    /// What the API calls it.
    pub fn name(&self) -> &'static str {
        match self {
            Kind::AwsSigV4 { .. } => "aws-sigv4",
            Kind::Bearer => "bearer",
            Kind::Header(_) => "header",
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Kind::AwsSigV4 { .. } => f.write_str("aws-sigv4"),
            Kind::Bearer => f.write_str("bearer"),
            Kind::Header(name) => write!(f, "header:{name}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredential {
    to: Vec<String>,
    r#as: String,
    #[serde(default = "sandbox")]
    zone: Zone,
}

fn sandbox() -> Zone {
    Zone::Sandbox
}

/// The value of the key, as written: in a map the last of two with one name would win.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Models(Vec<(String, RawCredential)>);

impl<'de> Deserialize<'de> for Models {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Models, D::Error> {
        struct Pairs;
        impl<'de> Visitor<'de> for Pairs {
            type Value = Models;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a mapping of names to credentials")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Models, A::Error> {
                let mut all = Vec::new();
                while let Some(e) = m.next_entry()? {
                    all.push(e);
                }
                Ok(Models(all))
            }
        }
        d.deserialize_map(Pairs)
    }
}

/// One credential for one host in one zone: what a person approves, line by line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelBinding {
    pub name: String,
    pub host: String,
    pub kind: Kind,
    /// All the hosts of the credential in that zone, sorted: a value is given for these
    pub to: Vec<String>,
}

impl ModelBinding {
    pub(crate) fn line(&self, trusted: bool) -> String {
        let zone = if trusted { "trusted" } else { "sandbox" };
        let what = match (&self.kind, bedrock_region(&self.host)) {
            (Kind::AwsSigV4 { .. }, _) => {
                "model calls only, signed with the AWS credential the host gives".to_string()
            }
            (_, Some(_)) => "model calls only, with the credential the host gives".to_string(),
            _ => format!(
                "every request with the placeholder of {} gets the credential the host gives",
                self.name
            ),
        };
        format!(
            "{} -> {} as {}, {what} ({zone})",
            self.name, self.host, self.kind
        )
    }
}

impl Models {
    /// What there is for one zone, in the order of the document. `allows`: whether the document
    /// opens HTTPS to a name for that zone. `taken`: whether a secret is for the host in that zone.
    pub(crate) fn of_zone(
        &self,
        trusted: bool,
        allows: impl Fn(&str) -> bool,
        taken: impl Fn(&str) -> bool,
        forges: &[Arc<Relay>],
    ) -> Result<Vec<ModelBinding>, ConfigError> {
        let mut out: Vec<ModelBinding> = Vec::new();
        for (name, c) in self.0.iter().filter(|(_, c)| c.zone.has(trusted)) {
            let err = |why: String| Err(ConfigError(format!("model_credentials: {name}: {why}")));
            let kind = match c.r#as.as_str() {
                "aws-sigv4" => {
                    let mut regions = c.to.iter().map(|h| bedrock_region(h).map(|r| r.0));
                    match regions.next().flatten() {
                        Some(r) if regions.all(|o| o == Some(r)) => Kind::AwsSigV4 {
                            region: r.to_string(),
                        },
                        _ => {
                            return err("aws-sigv4 is for bedrock-runtime.REGION.amazonaws.com and bedrock.REGION.amazonaws.com, of one region".into());
                        }
                    }
                }
                other => match As::parse(other) {
                    Some(As::Bearer) => Kind::Bearer,
                    Some(As::Header(h)) => Kind::Header(h),
                    _ => return err("as: write aws-sigv4, bearer or header:NAME".into()),
                },
            };
            let mut to = c.to.clone();
            to.sort();
            to.dedup();
            for host in &c.to {
                if normalize_host(host).as_deref() != Some(host) {
                    return err(format!(
                        "{host:?} is not a whole host name in lower case (no wildcard)"
                    ));
                }
                if credential_hosts(forges).any(|h| h == host) || belongs_to_forge(host, forges) {
                    return err(format!("{host} belongs to a forge"));
                }
                if is_aws(host) && bedrock_region(host).is_none() {
                    return err(format!(
                        "{host} is a host of AWS but not bedrock-runtime.REGION.amazonaws.com or bedrock.REGION.amazonaws.com: only those are held to model calls"
                    ));
                }
                if !allows(host) {
                    return err(format!("{host} is not allowed for that zone"));
                }
                if taken(host) {
                    return err(format!("{host} gets a secret already"));
                }
                if let Some(b) = out.iter().find(|b| b.host == *host) {
                    return err(format!("{host} already gets {}", b.name));
                }
                out.push(ModelBinding {
                    name: name.clone(),
                    host: host.clone(),
                    kind: kind.clone(),
                    to: to.clone(),
                });
            }
        }
        Ok(out)
    }

    /// What does not depend on the zone.
    pub(crate) fn check(&self) -> Result<(), ConfigError> {
        let err = |why: String| Err(ConfigError(format!("model_credentials: {why}")));
        if self.0.len() > MAX_CREDENTIALS {
            return err(format!("more than {MAX_CREDENTIALS}"));
        }
        for (i, (name, c)) in self.0.iter().enumerate() {
            if !is_name(name) {
                return err(format!(
                    "{name:?}: a name is 1 to {MAX_NAME} of a-z 0-9 _, a letter first"
                ));
            }
            if self.0.iter().take(i).any(|(n, _)| n == name) {
                return err(format!("{name} is there twice"));
            }
            if c.to.is_empty() || c.to.len() > MAX_HOSTS {
                return err(format!("{name}: to: 1 to {MAX_HOSTS} host names"));
            }
        }
        Ok(())
    }

    pub(crate) fn len(&self) -> usize {
        self.0.iter().map(|(_, c)| c.to.len()).sum()
    }
}

/// Where a credential of AWS, or a key for Bedrock, could be worth something.
fn is_aws(host: &str) -> bool {
    ["amazonaws.com", "amazonaws.com.cn", "api.aws"]
        .iter()
        .any(|d| {
            host.strip_suffix(d)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
}

pub fn is_name(name: &str) -> bool {
    name.len() <= MAX_NAME
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::request;
    use crate::rules::{Project, Settings};

    const RULES: &str = "allow_domains: [bedrock-runtime.us-east-1.amazonaws.com, bedrock.us-east-1.amazonaws.com, bedrock-runtime.eu-west-1.amazonaws.com, s3.us-east-1.amazonaws.com, api.anthropic.com, api.openai.com, github.com, api.github.com, registry.npmjs.org]\n\
        trusted: {add: [api.other.example]}\n";
    const BEDROCK: &str =
        "to: [bedrock-runtime.us-east-1.amazonaws.com, bedrock.us-east-1.amazonaws.com]";

    fn read(models: &str) -> Result<Project, ConfigError> {
        Project::read(
            format!("{RULES}model_credentials: {models}\n").as_bytes(),
            &[],
        )
    }

    fn of(p: &Project, trusted: bool) -> Vec<String> {
        let all = p.models(trusted).unwrap();
        all.iter().map(|b| b.line(trusted)).collect()
    }

    #[test]
    fn the_sandbox_is_the_default_zone() {
        let p = read(&format!(
            "{{bedrock: {{{BEDROCK}, as: aws-sigv4}}, \
              anthropic: {{to: [api.anthropic.com], as: 'header:X-Api-Key', zone: both}}, \
              other: {{to: [api.other.example], as: bearer, zone: trusted}}}}"
        ))
        .unwrap();
        assert_eq!(
            of(&p, false),
            [
                "bedrock -> bedrock-runtime.us-east-1.amazonaws.com as aws-sigv4, model calls only, signed with the AWS credential the host gives (sandbox)",
                "bedrock -> bedrock.us-east-1.amazonaws.com as aws-sigv4, model calls only, signed with the AWS credential the host gives (sandbox)",
                "anthropic -> api.anthropic.com as header:x-api-key, every request with the placeholder of anthropic gets the credential the host gives (sandbox)",
            ]
        );
        let trusted = of(&p, true);
        assert_eq!(trusted.len(), 2, "{trusted:?}");
        assert!(trusted[1].starts_with("other -> api.other.example as bearer"));
        let all = p.models(false).unwrap();
        assert_eq!(
            all[0].kind,
            Kind::AwsSigV4 {
                region: "us-east-1".into()
            }
        );
    }

    #[test]
    fn a_bearer_at_bedrock_is_for_model_calls_as_well() {
        let p = read("{k: {to: [bedrock-runtime.us-east-1.amazonaws.com], as: bearer}}").unwrap();
        assert!(of(&p, false)[0].contains("model calls only, with the credential"));
    }

    #[test]
    fn what_is_not_clear_is_refused() {
        for (s, why) in [
            ("{a: {to: [api.anthropic.com]}}", "as"),
            ("{a: {as: bearer}}", "to"),
            ("{a: {to: [], as: bearer}}", "to: 1 to"),
            (
                "{a: {to: [api.anthropic.com], as: bearer, zone: all}}",
                "unknown variant",
            ),
            (
                "{a: {to: [api.anthropic.com], as: bearer, value: x}}",
                "unknown field",
            ),
            ("{a: {to: [api.anthropic.com], as: forge}}", "as: write"),
            (
                "{a: {to: [api.anthropic.com], as: 'basic:me'}}",
                "as: write",
            ),
            (
                "{a: {to: [api.anthropic.com], as: 'header:Host'}}",
                "as: write",
            ),
            (
                "{a: {to: [api.anthropic.com], as: aws-sigv4}}",
                "aws-sigv4 is for",
            ),
            (
                "{a: {to: [s3.us-east-1.amazonaws.com], as: aws-sigv4}}",
                "aws-sigv4 is for",
            ),
            (
                "{a: {to: [bedrock-runtime.us-east-1.amazonaws.com, bedrock-runtime.eu-west-1.amazonaws.com], as: aws-sigv4}}",
                "of one region",
            ),
            (
                "{a: {to: [bedrock-runtime.us-west-2.amazonaws.com], as: aws-sigv4}}",
                "not allowed for that zone",
            ),
            (
                "{a: {to: [API.anthropic.com], as: bearer}}",
                "not a whole host name",
            ),
            (
                "{a: {to: [s3.us-east-1.amazonaws.com], as: bearer}}",
                "a host of AWS",
            ),
            (
                "{a: {to: [bedrock-runtime-fips.us-east-1.amazonaws.com], as: bearer}}",
                "a host of AWS",
            ),
            (
                "{a: {to: [bedrock-agent-runtime.us-east-1.amazonaws.com], as: 'header:x-key'}}",
                "a host of AWS",
            ),
            (
                "{a: {to: [bedrock-runtime.cn-north-1.amazonaws.com.cn], as: bearer}}",
                "a host of AWS",
            ),
            (
                "{a: {to: [bedrock-mantle.us-east-1.api.aws], as: bearer}}",
                "a host of AWS",
            ),
            (
                "{a: {to: [api.other.example], as: bearer}}",
                "not allowed for that zone",
            ),
            (
                "{a: {to: [api.github.com], as: bearer}}",
                "belongs to a forge",
            ),
            ("{A: {to: [api.anthropic.com], as: bearer}}", "a name is"),
            (
                "{a: {to: [api.anthropic.com], as: bearer}, b: {to: [api.anthropic.com], as: bearer, zone: both}}",
                "already gets a",
            ),
            ("[]", "a mapping of names"),
        ] {
            let e = read(s).unwrap_err().0;
            assert!(e.contains(why), "{s}: {e}");
        }
        // one for each zone
        let two = "{a: {to: [api.anthropic.com], as: bearer}, b: {to: [api.anthropic.com], as: bearer, zone: trusted}}";
        assert!(read(two).is_ok());
    }

    #[test]
    fn a_host_gets_a_secret_or_a_model_credential() {
        let doc = format!(
            "{RULES}secrets: {{npm: {{to: [api.openai.com], as: bearer, zone: both}}}}\n\
             model_credentials: {{openai: {{to: [api.openai.com], as: bearer}}}}\n"
        );
        let e = Project::read(doc.as_bytes(), &[]).unwrap_err().0;
        assert!(e.contains("gets a secret already"), "{e}");
    }

    #[test]
    fn a_person_sees_each_new_destination() {
        let s = Settings::read(b"{}").unwrap();
        let shown = |old: Option<&Project>, new: &Project| {
            let c = request::changes(old, new, &s, "shop").unwrap();
            let show =
                |sign: &str, c: &request::Change| format!("{sign}{} {:?}", c.line.key, c.effect);
            let removed = c.removed.iter().map(|c| show("-", c));
            let lines: Vec<String> = removed
                .chain(c.added.iter().map(|c| show("+", c)))
                .filter(|l| l.contains("model_credentials"))
                .collect();
            (c.opens, lines)
        };
        let old = read("{a: {to: [api.anthropic.com], as: bearer}}").unwrap();
        assert_eq!(shown(Some(&old), &old), (false, vec![]));
        assert_eq!(
            shown(None, &old),
            (true, vec!["+model_credentials Opens".to_string()])
        );
        let new = read("{a: {to: [api.anthropic.com], as: 'header:x-api-key'}}").unwrap();
        assert_eq!(
            shown(Some(&old), &new),
            (
                true,
                vec![
                    "-model_credentials Closes".to_string(),
                    "+model_credentials Opens".to_string()
                ]
            )
        );
    }

    #[test]
    fn regions_of_bedrock() {
        assert_eq!(
            bedrock_region("bedrock-runtime.us-east-1.amazonaws.com"),
            Some(("us-east-1", true))
        );
        assert_eq!(
            bedrock_region("bedrock.eu-central-1.amazonaws.com"),
            Some(("eu-central-1", false))
        );
        for no in [
            "bedrock.amazonaws.com",
            "bedrock-agent.us-east-1.amazonaws.com",
            "bedrock-runtime.us-east-1.amazonaws.com.evil.example",
            "x.bedrock-runtime.us-east-1.amazonaws.com",
            "bedrock-runtime.a.b.amazonaws.com",
        ] {
            assert_eq!(bedrock_region(no), None, "{no}");
        }
    }
}
