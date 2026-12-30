//! git's smart HTTP protocol: which requests there are, and which repository one is about.
//!
//! What the caller sends upstream for one of these is [`GitRequest::target`] and the headers it
//! writes itself. Of the zone's headers only `Git-Protocol` matters, through
//! [`GitRequest::protocol`]; a push must come without a `Content-Encoding` (git sends none).

use crate::rules::{Denied, Forge, GitAuthorized, Service, valid_full_name};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// `GET …/info/refs`: what the repository has
    Refs,
    /// `POST …/git-upload-pack` or `…/git-receive-pack`
    Exchange,
}

/// A request git makes, and the proof that this repository may be asked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitRequest {
    pub step: Step,
    pub auth: GitAuthorized,
}

impl GitRequest {
    /// `None` when this is no request of git's: then it is for the API or for nobody.
    ///
    /// `target` is the request's path and query as sent. Nothing is decoded: a repository name
    /// needs no escape, so a path that has one names nothing.
    pub fn read(forge: &Forge, method: &str, target: &str) -> Option<Result<Self, Denied>> {
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (target, None),
        };
        let path = path.strip_prefix('/')?;
        let (repo, step, service) = if let Some(repo) = path.strip_suffix("/info/refs") {
            let service = match query {
                Some("service=git-upload-pack") => Service::UploadPack,
                Some("service=git-receive-pack") => Service::ReceivePack,
                _ => {
                    return Some(Err(Denied::new(
                        "git_protocol",
                        "only git's smart HTTP protocol passes the gateway",
                    )));
                }
            };
            (repo, Step::Refs, service)
        } else if let Some(repo) = path.strip_suffix("/git-upload-pack") {
            (repo, Step::Exchange, Service::UploadPack)
        } else if let Some(repo) = path.strip_suffix("/git-receive-pack") {
            (repo, Step::Exchange, Service::ReceivePack)
        } else if path.contains("/info/lfs") {
            return Some(Err(Denied::new(
                "git_lfs",
                "Git LFS does not pass the gateway",
            )));
        } else {
            return None;
        };
        let want = if step == Step::Refs { "GET" } else { "POST" };
        if method != want || (step == Step::Exchange && query.is_some()) {
            return Some(Err(Denied::new("git_protocol", "not a request git makes")));
        }
        let repo = repo.strip_suffix(".git").unwrap_or(repo);
        if !valid_full_name(repo) {
            return Some(Err(Denied::new(
                "repo_name",
                "the path names no repository (org/repo)",
            )));
        }
        Some(
            forge
                .authorize_git(repo, service)
                .map(|auth| GitRequest { step, auth }),
        )
    }

    /// Path and query for upstream, written from the rules' name of the repository.
    pub fn target(&self) -> String {
        let (repo, service) = (&self.auth.repo().name, self.auth.service().as_str());
        match self.step {
            Step::Refs => format!("/{repo}.git/info/refs?service={service}"),
            Step::Exchange => format!("/{repo}.git/{service}"),
        }
    }

    /// The `Git-Protocol` header for upstream, from the zone's. A push has none: it is judged in
    /// the one form it has had since protocol 0.
    pub fn protocol(&self, sent: Option<&str>) -> Option<&'static str> {
        match (self.auth.service(), sent) {
            (Service::UploadPack, Some("version=2")) => Some("version=2"),
            (Service::UploadPack, Some("version=1")) => Some("version=1"),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn forge() -> Forge {
        let doc = "repos: [{name: Org/App, mode: read-write}, {name: org/docs.site}]";
        Forge::new(&serde_yaml_ng::from_str(doc).unwrap()).unwrap()
    }

    #[test]
    fn gits_requests_reach_the_repository_the_rules_name() {
        let f = forge();
        for (method, target, want) in [
            (
                "GET",
                "/org/app.git/info/refs?service=git-upload-pack",
                "/Org/App.git/info/refs?service=git-upload-pack",
            ),
            (
                "GET",
                "/org/app/info/refs?service=git-receive-pack",
                "/Org/App.git/info/refs?service=git-receive-pack",
            ),
            (
                "POST",
                "/Org/App.git/git-upload-pack",
                "/Org/App.git/git-upload-pack",
            ),
            (
                "POST",
                "/Org/App/git-receive-pack",
                "/Org/App.git/git-receive-pack",
            ),
            (
                "POST",
                "/org/docs.site/git-upload-pack",
                "/org/docs.site.git/git-upload-pack",
            ),
        ] {
            assert_eq!(
                GitRequest::read(&f, method, target)
                    .unwrap()
                    .unwrap()
                    .target(),
                want
            );
        }
    }

    #[test]
    fn everything_else_is_refused_or_not_gits() {
        let f = forge();
        for (method, target, kind) in [
            (
                "GET",
                "/org/docs.site/info/refs?service=git-receive-pack",
                "repo_read_only",
            ),
            ("POST", "/org/docs.site/git-receive-pack", "repo_read_only"),
            (
                "GET",
                "/org/other/info/refs?service=git-upload-pack",
                "repo_not_in_rules",
            ),
            ("GET", "/org/app/info/refs", "git_protocol"),
            (
                "GET",
                "/org/app/info/refs?service=git-upload-pack&service=git-receive-pack",
                "git_protocol",
            ),
            (
                "POST",
                "/org/app/info/refs?service=git-upload-pack",
                "git_protocol",
            ),
            ("GET", "/org/app/git-upload-pack", "git_protocol"),
            ("POST", "/org/app/git-receive-pack?x", "git_protocol"),
            ("POST", "/org/other/../app/git-receive-pack", "repo_name"),
            ("POST", "/org/%61pp/git-receive-pack", "repo_name"),
            ("POST", "//org/app/git-receive-pack", "repo_name"),
            ("POST", "/org//git-receive-pack", "repo_name"),
            ("POST", "/org/app.git.git/git-receive-pack", "repo_name"),
            ("POST", "/org/app.git/info/lfs/objects/batch", "git_lfs"),
        ] {
            let got = GitRequest::read(&f, method, target).unwrap();
            assert_eq!(got.unwrap_err().kind, kind, "{method} {target}");
        }
        for other in [
            "/repos/org/app/pulls",
            "/",
            "*",
            "org/app/git-upload-pack",
            "/org/app.git/HEAD",
        ] {
            assert_eq!(GitRequest::read(&f, "GET", other), None, "{other}");
        }
    }

    #[test]
    fn protocol_2_is_for_reading() {
        let f = forge();
        let of = |s: &str| GitRequest::read(&f, "POST", s).unwrap().unwrap();
        assert_eq!(
            of("/org/app/git-upload-pack").protocol(Some("version=2")),
            Some("version=2")
        );
        assert_eq!(
            of("/org/app/git-upload-pack").protocol(Some("version=2:x")),
            None
        );
        assert_eq!(
            of("/org/app/git-receive-pack").protocol(Some("version=2")),
            None
        );
    }
}
