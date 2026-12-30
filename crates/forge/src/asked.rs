//! What a request asks for, for the record of its refusal.

use serde_json::{Map, Value};

use crate::api;
use crate::rules::{Board, Forge, valid_full_name};

/// As long as a name at GitHub can be: 39 for the owner and 100 for the repository.
const MAX_NAME: usize = 140;

/// Read from the request alone, whatever is wrong with it. Nothing is decided by this.
///
/// The operation is a name of the gateway's own. The repository or board is as the rules have it,
/// or, if they do not, what the zone wrote: only where it has the form of such a name, and cut to
/// the length one can have.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Asked {
    pub operation: Option<&'static str>,
    pub subject: Option<String>,
}

impl Asked {
    /// A request to the git host.
    pub fn git(forge: &Forge, target: &str) -> Asked {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let ways = [
            ("/git-upload-pack", "git-fetch"),
            ("/git-receive-pack", "git-push"),
        ];
        let (repo, operation) = match path.strip_suffix("/info/refs") {
            Some(repo) => {
                let named = |(service, _): &&(&str, _)| {
                    query.strip_prefix("service=") == Some(&service[1..])
                };
                (Some(repo), ways.iter().find(named).map(|w| w.1))
            }
            None => ways
                .iter()
                .find_map(|(end, operation)| Some((path.strip_suffix(end)?, *operation)))
                .map_or((None, None), |(repo, operation)| {
                    (Some(repo), Some(operation))
                }),
        };
        let repo = repo.and_then(|r| r.strip_prefix('/'));
        let repo = repo.map(|r| r.strip_suffix(".git").unwrap_or(r));
        Asked {
            operation,
            subject: repo.and_then(|r| about(forge, &[r])),
        }
    }

    /// A request of the forge's own API.
    pub fn by_path(forge: &Forge, method: &str, target: &str) -> Asked {
        let path = target.split('?').next().unwrap_or_default();
        let mut parts = path
            .strip_prefix("/repos/")
            .unwrap_or_default()
            .splitn(3, '/');
        let (Some(owner), Some(repo)) = (parts.next(), parts.next()) else {
            return Asked::default();
        };
        Asked {
            operation: api::name_of(method, parts.next()),
            subject: about(forge, &[&format!("{owner}/{repo}")]),
        }
    }

    /// An operation by its name.
    pub fn by_name(forge: &Forge, name: &str, fields: &Map<String, Value>) -> Asked {
        let text = |k: &str| fields.get(k).and_then(Value::as_str).unwrap_or_default();
        Asked {
            operation: api::known(name),
            subject: about(forge, &[text("board"), text("repo"), text("child_repo")]),
        }
    }
}

/// Of several the first that the rules do not name: it is why the request is refused.
fn about(forge: &Forge, names: &[&str]) -> Option<String> {
    let mut first = None;
    for name in names {
        let same = |n: &str| n.eq_ignore_ascii_case(name);
        let repo = forge.repos().iter().map(|r| &r.name).find(|n| same(n));
        let board = forge.boards().iter().map(|b| &b.name).find(|n| same(n));
        match repo.or(board) {
            Some(n) => first = first.or(Some(n.clone())),
            None if valid_full_name(name) || Board::read(name).is_some() => {
                // both forms are ASCII
                return Some(name[..name.len().min(MAX_NAME)].to_string());
            }
            None => {}
        }
    }
    first
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use serde_json::json;

    fn is(a: Asked, operation: &str, subject: &str) {
        let got = (a.operation.unwrap_or("-"), a.subject.unwrap_or("-".into()));
        assert_eq!(got, (operation, subject.to_string()));
    }

    #[test]
    fn what_was_asked_is_told_in_names_only() {
        let doc = "repos: [{name: Org/App}]\nboards: [{name: orgs/org/projects/3}]";
        let f = Forge::new(&serde_yaml_ng::from_str(doc).unwrap()).unwrap();
        let long = format!("a/{}", "b".repeat(100));
        let longer = format!("{}/{}", "a".repeat(100), "b".repeat(100));
        for (target, operation, subject) in [
            (
                "/org/app.git/info/refs?service=git-upload-pack",
                "git-fetch",
                "Org/App",
            ),
            (
                "/org/app/info/refs?service=git-receive-pack",
                "git-push",
                "Org/App",
            ),
            ("/x/y.git/git-receive-pack", "git-push", "x/y"),
            ("/x/y.git/info/refs?service=other", "-", "x/y"),
            ("/x/y/issues/1", "-", "-"),
            ("/x/secret%20text/git-upload-pack", "git-fetch", "-"),
            ("/x/../y/git-upload-pack", "git-fetch", "-"),
            ("", "-", "-"),
        ] {
            is(Asked::git(&f, target), operation, subject);
        }
        for (method, target, operation, subject) in [
            ("GET", "/repos/org/app/pulls?q=text", "pr.list", "Org/App"),
            ("PUT", "/repos/x/y/pulls/1/merge", "pr.merge", "x/y"),
            ("PUT", "/repos/x/y/contents/a/text", "-", "x/y"),
            ("DELETE", "/repos/x/y", "-", "x/y"),
            ("GET", "/repos/x/y", "repo.view", "x/y"),
            ("GET", "/repos/x/y/", "-", "x/y"),
            ("GET", "/repos/x", "-", "-"),
            ("GET", "/user/text", "-", "-"),
            ("POST", "/graphql", "-", "-"),
        ] {
            is(Asked::by_path(&f, method, target), operation, subject);
        }
        for (name, fields, operation, subject) in [
            (
                "pr.merge",
                json!({"repo": "ORG/app", "number": 1}),
                "pr.merge",
                "Org/App",
            ),
            ("pr.merge", json!({"repo": long}), "pr.merge", long.as_str()),
            (
                "pr.merge",
                json!({"repo": longer}),
                "pr.merge",
                &longer[..140],
            ),
            (
                "pr.merge",
                json!({"repo": "some text", "title": "text"}),
                "pr.merge",
                "-",
            ),
            ("pr.merge", json!({"repo": 3}), "pr.merge", "-"),
            ("some text", json!({"repo": "x/y"}), "-", "x/y"),
            (
                "project.add_item",
                json!({"board": "orgs/org/projects/3", "repo": "x/y"}),
                "project.add_item",
                "x/y",
            ),
            (
                "project.add_item",
                json!({"board": "users/me/projects/9", "repo": "org/app"}),
                "project.add_item",
                "users/me/projects/9",
            ),
            (
                "project.list",
                json!({"board": "Orgs/org/projects/3"}),
                "project.list",
                "orgs/org/projects/3",
            ),
            (
                "issue.sub_issue_add",
                json!({"repo": "org/app", "child_repo": "x/y"}),
                "issue.sub_issue_add",
                "x/y",
            ),
        ] {
            is(
                Asked::by_name(&f, name, fields.as_object().unwrap()),
                operation,
                subject,
            );
        }
    }
}
