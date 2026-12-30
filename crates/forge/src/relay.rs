//! One forge as a project's rules name it: its hosts, the credential for it, and what is
//! permitted there.
//!
//! ```yaml
//! forges:
//!   - host: github.com             # git
//!     api: api.github.com          # its API; left out for github.com
//!     secret: github               # the credential's name in `secrets`
//!     # where the API sends a client for the log of a job; as in allow_domains
//!     log_hosts: [.blob.core.windows.net]
//!     permissions: { allow: [pr:read, pr:create] }
//!     repos: [{ name: org/app, mode: read-write, push: ["me/*"], bases: [main] }]
//! ```
//!
//! `permissions`, `repos` and `boards` are as in [`crate::rules`].

use std::sync::Arc;

use sekimore_gw_core::{AllowList, normalize_host};
use serde::Deserialize;

use crate::rules::{BoardDoc, Forge, ForgeDoc, PermissionsDoc, RepoDoc};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayDoc {
    pub host: String,
    #[serde(default)]
    pub api: Option<String>,
    pub secret: String,
    #[serde(default)]
    pub log_hosts: Vec<String>,
    #[serde(default)]
    pub permissions: PermissionsDoc,
    #[serde(default)]
    pub repos: Vec<RepoDoc>,
    #[serde(default)]
    pub boards: Vec<BoardDoc>,
}

/// The same, checked.
#[derive(Debug, PartialEq, Eq)]
pub struct Relay {
    pub host: String,
    pub api: String,
    pub secret: Arc<str>,
    pub log_hosts: AllowList,
    pub forge: Forge,
}

impl Relay {
    pub fn new(doc: &RelayDoc) -> Result<Self, String> {
        let name = |h: &str| match normalize_host(h) {
            Some(n) if n == h => Ok(n),
            _ => Err(format!("{h:?} is not a lower-case host name")),
        };
        let host = name(&doc.host)?;
        let api = match (&doc.api, host.as_str()) {
            (Some(a), _) => name(a)?,
            (None, "github.com") => "api.github.com".into(),
            _ => return Err(format!("{host}: api is missing")),
        };
        if api == host {
            return Err(format!(
                "{host}: an API at the same host as git is not supported in this version"
            ));
        }
        let word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
        if doc.secret.is_empty() || !doc.secret.bytes().all(word) {
            return Err(format!("{host}: secret is a name of A-Z a-z 0-9 - _ ."));
        }
        let log_hosts =
            AllowList::parse(&doc.log_hosts).map_err(|e| format!("{host}: log_hosts: {e}"))?;
        let forge = Forge::new(&ForgeDoc {
            permissions: doc.permissions.clone(),
            repos: doc.repos.clone(),
            boards: doc.boards.clone(),
        })
        .map_err(|e| format!("{host}: {e}"))?;
        Ok(Relay {
            host,
            api,
            secret: doc.secret.as_str().into(),
            log_hosts,
            forge,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn read(y: &str) -> Result<Relay, String> {
        let doc: RelayDoc = serde_yaml_ng::from_str(y).map_err(|e| e.to_string())?;
        Relay::new(&doc)
    }

    #[test]
    fn the_hosts_of_a_forge() {
        let r = read("{host: github.com, secret: gh, log_hosts: [.logs.example]}").unwrap();
        assert_eq!(
            (r.host.as_str(), r.api.as_str()),
            ("github.com", "api.github.com")
        );
        assert!(r.log_hosts.allows_normalized("a.logs.example"));
        assert!(!r.log_hosts.allows_normalized("logs.example.org"));
        assert_eq!(
            read("{host: git.example, api: api.git.example, secret: x}")
                .unwrap()
                .api,
            "api.git.example"
        );
        for bad in [
            "{host: github.com}",
            "{host: GitHub.com, secret: x}",
            "{host: git.example, secret: x}",
            "{host: git.example, api: git.example, secret: x}",
            "{host: github.com, secret: ''}",
            "{host: github.com, secret: 'a b'}",
            "{host: github.com, secret: x, log_hosts: ['https://a']}",
            "{host: github.com, secret: x, token: abc}",
            "{host: github.com, secret: x, permissions: {allow: [all]}}",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }
}
