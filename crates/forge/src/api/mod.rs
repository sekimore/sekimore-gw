//! Calls of the forge's API, from the zone's request to the answer it gets.
//!
//! ```text
//! let (mut call, mut step) = Exchange::http(&forge, method, target, body)?;   // or ::named
//! loop {
//!     let reply = match step {
//!         Step::Send(r) => send it to the forge's API with the person's credential,
//!         Step::Fetch(f) => get it with no credential, by the gateway's address filter,
//!         Step::Answer(a) => return a to the zone,
//!     };
//!     step = call.reply(reply, &redactor)?;
//! }
//! ```
//!
//! The caller adds the credential to a [`Step::Send`] and to nothing else, and follows no
//! redirect itself. An operation may need more than one request: what the forge says of a pull
//! request decides whether it may be merged. An `Err` is the refusal for the zone (403, or 400
//! for the kind `bad_request`), and no request comes after it.
//!
//! The paths are those of GitHub's REST API; a caller for a GitHub Enterprise Server puts its
//! prefix before them.

mod call;
mod describe;
mod graphql;
mod ops;
mod own;
mod redact;
mod search;
pub mod size;
mod tasks;

use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::oid::Oid;
use crate::pack::Kind;
use crate::permission::Permission;
use crate::push::Question;
use crate::rules::{Authorized, Board, Denied, Forge, GitAuthorized, Repo, plain};
use call::{Call, escape, unescape};
pub use describe::{Arg, Described, guide, operations};
use graphql::{About, GRAPH_OPS, GraphOp};
use ops::{Extra, Needs, OPS};
use own::{OWN_OPS, Own};
pub use redact::{MASK, Redactor};
use search::Search;

/// A request for the forge's API.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub method: &'static str,
    /// Path and query
    pub target: String,
    pub body: Option<Value>,
    /// The form of the reply that is asked for
    pub accept: &'static str,
    /// Whose repository or board it is about, as the rules have it. A person can have a
    /// credential for each owner
    pub owner: String,
}

/// Something to get over HTTPS from another host, without any credential. The target may be a
/// credential itself (a signed link), so it goes into no record and no message.
#[derive(Clone, PartialEq, Eq)]
pub struct Fetch {
    pub host: String,
    pub target: String,
}

impl std::fmt::Debug for Fetch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Fetch({}/…)", self.host)
    }
}

/// What came back for a [`Step::Send`] or [`Step::Fetch`]. The caller has bounded the body.
#[derive(Debug, Clone, Copy, Default)]
pub struct Reply<'a> {
    pub status: u16,
    pub link: Option<&'a str>,
    pub location: Option<&'a str>,
    /// Seconds until the forge takes more, if it says so
    pub retry_after: Option<u64>,
    pub body: &'a [u8],
}

/// What the zone gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    /// Path and query of the next page, for a `Link` header with `rel="next"`
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Send(Request),
    Fetch(Fetch),
    Answer(Answer),
}

const JSON: &str = "application/vnd.github+json";
/// The commit's name alone. As JSON it has all its files and what changed in them.
const NAME_ONLY: &str = "application/vnd.github.sha";

/// Redirects followed after the forge's own.
const MAX_HOPS: u8 = 3;

/// What the next reply is about.
enum Wait {
    Main,
    Fetched(Fetch, u8),
    /// The issue or pull request behind the number
    Numbered,
    Pull,
    Comment,
    /// The comment to answer
    Answered,
    /// The commit that a branch or tag, named here, is at
    Commit(String),
    /// The person; the comment's author and number
    Viewer(String, u64),
    Release,
    Tag,
    /// The issue to put on a board
    Content(Arc<Board>),
    BoardId(Arc<Board>),
    /// The boards an item and a field are on
    Parts,
    /// The pull request a conversation is on
    Thread,
    /// The branch of a merged pull request; the answer to the merge
    Merged(Answer),
    /// Its deletion
    Deleted(Answer),
}

enum What {
    Rest {
        call: Call,
        repo: Arc<Repo>,
    },
    Graph {
        op: &'static GraphOp,
        repo: Option<Arc<Repo>>,
        /// Of the issue or pull request it is about
        number: u64,
        variables: Map<String, Value>,
        /// Of what is changed or read in the end
        owner: String,
        /// That, by its name in the rules
        subject: String,
    },
    Own(Own),
    Search(Search),
}

/// One operation on its way.
pub struct Exchange {
    forge: Forge,
    what: What,
    wait: Wait,
    /// The branch to delete after the merge; its commit once that is known
    delete: Option<(String, String)>,
    /// The reply at hand is to the change itself
    changed: bool,
}

/// An operation's name, if there is one of that name.
pub(crate) fn known(name: &str) -> Option<&'static str> {
    let all = OPS.iter().map(|o| o.name);
    let all = all.chain(GRAPH_OPS.iter().map(|o| o.name));
    all.chain(OWN_OPS.iter().map(|o| o.name))
        .chain([search::NAME])
        .find(|n| *n == name)
}

/// The name of the operation at this path of a repository, or at the repository itself.
pub(crate) fn name_of(method: &str, rest: Option<&str>) -> Option<&'static str> {
    call::at(method, rest).map(|(op, _)| op.name)
}

fn perm(name: &str) -> Result<Permission, Denied> {
    Permission::parse(name).map_err(|e| Denied::new("not_permitted", e))
}

fn bad(why: impl Into<String>) -> Denied {
    Denied::new("bad_request", why)
}

impl Exchange {
    /// A request of the forge's REST API as the zone sent it.
    pub fn http(
        forge: &Forge,
        method: &str,
        target: &str,
        body: &[u8],
    ) -> Result<(Self, Step), Denied> {
        if target.split('?').next() == Some("/graphql") {
            return Err(Denied::new(
                "no_operation",
                "GraphQL does not pass the gateway: a query is not one operation it can judge. Boards and drafts have operations of their own (project.list, pr.ready, …)",
            ));
        }
        Self::rest(forge, Call::from_http(method, target, body)?)
    }

    /// An operation by its name. `fields` has `repo` or `board`, and what the operation takes.
    pub fn named(
        forge: &Forge,
        name: &str,
        fields: &Map<String, Value>,
    ) -> Result<(Self, Step), Denied> {
        // null is as leaving it out, but for a field that it clears
        let mut fields = fields.clone();
        let clears = |k: &str| {
            let op = OPS.iter().find(|o| o.name == name);
            op.is_some_and(|o| {
                o.body
                    .iter()
                    .any(|(n, kind)| *n == k && *kind == ops::Kind::IntOrNull)
            })
        };
        fields.retain(|k, v| !v.is_null() || clears(k));
        let fields = &fields;
        if name == search::NAME {
            let (search, first) = Search::new(forge, fields)?;
            let exchange = Exchange {
                forge: forge.clone(),
                what: What::Search(search),
                wait: Wait::Main,
                delete: None,
                changed: false,
            };
            return Ok((exchange, Step::Send(first)));
        }
        if let Some(op) = OWN_OPS.iter().find(|o| o.name == name) {
            let (own, first) = Own::new(forge, op, fields)?;
            let exchange = Exchange {
                forge: forge.clone(),
                what: What::Own(own),
                wait: Wait::Main,
                delete: None,
                changed: false,
            };
            return Ok((exchange, Step::Send(first)));
        }
        let mut fields = fields.clone();
        let mut take = |k: &str| match fields.remove(k) {
            Some(Value::String(s)) => Ok(s),
            _ => Err(bad(format!("{} needs {k}, a text", plain(name)))),
        };
        if let Some(op) = OPS.iter().find(|o| o.name == name) {
            let repo = take("repo")?;
            return Self::rest(forge, Call::from_fields(op, &repo, &fields)?);
        }
        let op = GRAPH_OPS.iter().find(|o| o.name == name).ok_or_else(|| {
            Denied::new(
                "no_operation",
                format!("{} is not an operation the gateway knows", plain(name)),
            )
        })?;
        let board = matches!(op.about, About::Board | About::BoardAndIssue)
            .then(|| take("board"))
            .transpose()?;
        let issue = match op.about {
            About::Board => None,
            _ => {
                let repo = take("repo")?;
                let n = fields
                    .remove("number")
                    .and_then(|n| n.as_u64())
                    .ok_or_else(|| bad(format!("{name} needs number")))?;
                Some((repo, n))
            }
        };
        let mut variables = Map::new();
        for (k, v) in &fields {
            let Some((_, var)) = op.fields.iter().find(|(n, _)| n == k) else {
                return Err(bad(format!("{name} has no field {}", plain(k))));
            };
            variables.insert(
                var.to_string(),
                graphql::field(k, v).map_err(|e| bad(format!("{k} is {e}")))?,
            );
        }
        for (k, var) in op.fields {
            if *k == "first" {
                variables.entry(*var).or_insert(json!(50));
            } else if !matches!(*k, "after" | "archived") && !variables.contains_key(*var) {
                return Err(bad(format!("{name} needs {k}")));
            }
        }
        let needs = perm(op.needs)?;
        let number = issue.as_ref().map_or(0, |i| i.1);
        let ex = |subject: &str, owner: &str, repo, wait, variables| Exchange {
            forge: forge.clone(),
            what: What::Graph {
                op,
                repo,
                number,
                variables,
                owner: owner.into(),
                subject: subject.into(),
            },
            wait,
            delete: None,
            changed: false,
        };
        Ok(match (board, issue) {
            (Some(b), None) => {
                let board = forge.authorize_board(&b, needs)?;
                let step = resolve(&board);
                let (name, owner) = (board.name.clone(), board.owner.clone());
                (
                    ex(&name, &owner, None, Wait::BoardId(board), variables),
                    step,
                )
            }
            (Some(b), Some((repo, n))) => {
                let board = forge.authorize_board(&b, needs)?;
                let repo = either(forge, &repo, "read")?.0;
                let step = ask(repo.owner(), format!("/repos/{}/issues/{n}", repo.name));
                let (name, owner) = (board.name.clone(), board.owner.clone());
                (
                    ex(&name, &owner, Some(repo), Wait::Content(board), variables),
                    step,
                )
            }
            (None, issue) => {
                let (repo, n) = issue.unwrap_or_default();
                let repo = forge.authorize(&repo, needs)?.repo().clone();
                let (name, owner) = (repo.name.clone(), repo.owner().to_string());
                match op.about {
                    About::PullByName => {
                        // the forge takes 31 bits here
                        if n >= 1 << 31 {
                            return Err(bad("number is too large"));
                        }
                        let (org, short) = repo.name.split_once('/').unwrap_or_default();
                        let mut variables = variables;
                        for (k, v) in [
                            ("owner", json!(org)),
                            ("name", json!(short)),
                            ("number", json!(n)),
                        ] {
                            variables.insert(k.into(), v);
                        }
                        let step = Step::Send(graph(
                            repo.owner(),
                            op.query,
                            Value::Object(variables.clone()),
                        ));
                        return Ok((ex(&name, &owner, Some(repo), Wait::Main, variables), step));
                    }
                    About::Thread => {
                        let step = Step::Send(graph(
                            repo.owner(),
                            graphql::THREAD_AT,
                            json!({"thread": variables.get("thread")}),
                        ));
                        return Ok((ex(&name, &owner, Some(repo), Wait::Thread, variables), step));
                    }
                    _ => {}
                }
                let step = ask(repo.owner(), format!("/repos/{}/pulls/{n}", repo.name));
                (ex(&name, &owner, Some(repo), Wait::Pull, variables), step)
            }
        })
    }

    fn rest(forge: &Forge, mut call: Call) -> Result<(Self, Step), Denied> {
        let (repo, sure) = permit(forge, &call)?;
        call.repo = repo.name.clone();
        let at = |rest: String| ask(repo.owner(), format!("/repos/{}{rest}", repo.name));
        let mut delete = None;
        if call.body.remove("delete_branch") == Some(Value::Bool(true)) {
            if !repo.delete_merged_branch {
                return Err(Denied::new(
                    "not_permitted",
                    format!(
                        "deleting the branch after a merge is not permitted on {} by the approved rules (delete_merged_branch)",
                        repo.name
                    ),
                ));
            }
            delete = Some(Default::default());
        }
        let first = match call.op.extra {
            // the comment is where it is changed
            Extra::OwnComment => Some((Wait::Comment, ask(repo.owner(), call.target()))),
            Extra::Reply => Some((
                Wait::Answered,
                at(format!("/pulls/comments/{}", call.path_field("id"))),
            )),
            Extra::Runs => match call.take_query("ref") {
                None => None,
                Some(_) if call.has_query("head_sha") || call.has_query("branch") => {
                    return Err(bad("ci.runs takes one of ref, head_sha and branch"));
                }
                Some(name) if Oid::from_hex(name.as_bytes()).is_some() => {
                    call.set_query("head_sha", name);
                    None
                }
                Some(name) => {
                    let name = call::segment("ref", &name)?;
                    let target = format!("/repos/{}/commits/{}", repo.name, escape(&name));
                    let mut q = get(repo.owner(), target);
                    q.accept = NAME_ONLY;
                    Some((Wait::Commit(name), Step::Send(q)))
                }
            },
            Extra::Alert => {
                check_alert(&call)?;
                None
            }
            Extra::Merge => Some((
                Wait::Pull,
                at(format!("/pulls/{}", call.path_field("number"))),
            )),
            Extra::EditRelease => {
                if call.body.contains_key("make_latest") {
                    forge.authorize(&repo.name, perm("release:publish")?)?;
                }
                Some((
                    Wait::Release,
                    at(format!("/releases/{}", call.path_field("id"))),
                ))
            }
            Extra::NewRelease => {
                let tag = call
                    .text("tag_name")
                    .ok_or_else(|| bad("release.create needs tag_name"))?;
                Some((Wait::Tag, tag_request(&repo, tag)?))
            }
            Extra::NewPull => {
                let base = call
                    .text("base")
                    .ok_or_else(|| bad("pr.create needs base"))?;
                check_base(&repo, base)?;
                let head = call
                    .text("head")
                    .ok_or_else(|| bad("pr.create needs head"))?;
                // `owner:branch` can name a fork, also one of the same owner: only the branch goes on
                let own = |o: &str| {
                    repo.name
                        .split('/')
                        .next()
                        .is_some_and(|n| n.eq_ignore_ascii_case(o))
                };
                let branch = match head.split_once(':') {
                    Some((owner, b)) if own(owner) => b,
                    _ => head,
                };
                // no branch has a colon in its name, so this leaves no way to name a fork
                if crate::push::check_ref(&format!("refs/heads/{branch}")).is_err() {
                    return Err(Denied::new(
                        "head_not_allowed",
                        format!(
                            "{}: a pull request comes from a branch of {} itself",
                            plain(head),
                            repo.name
                        ),
                    ));
                }
                if !repo.allows_push(branch) {
                    return Err(Denied::new(
                        "head_not_allowed",
                        format!(
                            "{}: a pull request comes from a branch a push may write ({})",
                            plain(branch),
                            repo.push.join(", ")
                        ),
                    ));
                }
                let branch = Value::from(branch);
                call.body.insert("head".into(), branch);
                None
            }
            _ if !sure => Some((
                Wait::Numbered,
                at(format!("/issues/{}", call.path_field("number"))),
            )),
            _ => None,
        };
        let main = Step::Send(main(&call));
        let (wait, step) = first.unwrap_or((Wait::Main, main));
        Ok((
            Exchange {
                forge: forge.clone(),
                what: What::Rest { call, repo },
                wait,
                delete,
                changed: false,
            },
            step,
        ))
    }

    /// The operation's name, for the record.
    pub fn operation(&self) -> &'static str {
        match &self.what {
            What::Rest { call, .. } => call.op.name,
            What::Graph { op, .. } => op.name,
            What::Own(own) => own.op.name,
            What::Search(_) => search::NAME,
        }
    }

    /// The repository or board it is about, by its name in the rules. For the record.
    pub fn subject(&self) -> &str {
        match &self.what {
            What::Rest { repo, .. } => &repo.name,
            What::Graph { subject, .. } => subject,
            What::Own(own) => &own.repo().name,
            What::Search(search) => search.subject(),
        }
    }

    /// What the forge is known not to give to every kind of credential. The gateway does not know
    /// which kind the person has.
    fn hint(&self, status: u16, body: &[u8]) -> Option<&'static str> {
        match &self.what {
            What::Rest { call, .. } if call.op.name == "ci.checks" => Some(CHECKS_HINT),
            // a 404 is an alert that is not there; a 403 of another kind says so itself (a limit,
            // alerts that are off)
            What::Rest { call, .. }
                if call.op.name.starts_with("security.") && status == 403 && lacks_scope(body) =>
            {
                Some(SECURITY_HINT)
            }
            What::Own(own) if own.is_of_two_owners() => Some(OWNERS_HINT),
            _ => None,
        }
    }

    /// Whether the step on its way changes something at the forge. When no answer to it comes,
    /// nobody knows whether it was done.
    pub fn is_writing(&self) -> bool {
        // the merge before a deletion is made already
        let after = matches!(self.wait, Wait::Merged(_) | Wait::Deleted(_));
        after
            || matches!(self.wait, Wait::Main)
                && match &self.what {
                    What::Own(own) => own.is_writing(),
                    What::Rest { call, .. } => call.op.method != "GET",
                    What::Graph { op, .. } => op.query.starts_with("mutation"),
                    What::Search(_) => false,
                }
    }

    /// Takes the reply to the last step and gives the next one.
    pub fn reply(&mut self, r: Reply<'_>, redactor: &Redactor) -> Result<Step, Denied> {
        self.changed = self.is_writing();
        let wait = std::mem::replace(&mut self.wait, Wait::Main);
        if let Wait::Fetched(from, hops) = wait {
            return self.fetched(r, redactor, &from, hops);
        }
        if let Wait::Merged(answer) = wait {
            return self.merged(r, answer);
        }
        if let Wait::Deleted(answer) = wait {
            return Ok(deleted(
                answer,
                match r.status {
                    200..=299 => Ok(()),
                    s => Err(format!("the forge answers {s}")),
                },
            ));
        }
        if r.status == 401 {
            return Err(Denied::new(
                "upstream_sign_in",
                "the forge does not accept the person's credential any more",
            ));
        }
        if (300..400).contains(&r.status) {
            if let (Wait::Main, What::Rest { call, .. }) = (&wait, &self.what) {
                if call.op.extra == Extra::Log {
                    return self.fetch(r.location, None, 0);
                }
            }
            return Err(Denied::new(
                "moved",
                "the forge has the repository under another name now, and the approved rules name the old one",
            ));
        }
        let ok = (200..300).contains(&r.status);
        if let (Wait::Commit(name), What::Rest { repo, .. }, 404 | 422) =
            (&wait, &self.what, r.status)
        {
            let why = format!(
                "the forge shows no branch, tag or commit {} in {}",
                plain(name),
                repo.name
            );
            return Err(Denied::new("no_ref", why));
        }
        if matches!(r.status, 403 | 404) {
            if let Some(hint) = self.hint(r.status, r.body) {
                let answer = self.answer(r, redactor)?;
                return Ok(Step::Answer(match answer.status {
                    403 | 404 => hinted(answer, hint),
                    _ => answer,
                }));
            }
        }
        if matches!(wait, Wait::Tag) && r.status == 404 {
            return Err(no_tag());
        }
        if let (What::Own(own), true) = (&mut self.what, ok) {
            let writing = own.is_writing();
            let v: Value = match serde_json::from_slice(r.body) {
                Ok(v) => v,
                // the forge says nothing more to some changes
                Err(_) if writing && r.body.is_empty() => Value::Null,
                Err(_) if writing => return Err(maybe_done()),
                Err(_) => {
                    return Err(Denied::new(
                        "upstream_reply",
                        "the forge's reply cannot be read",
                    ));
                }
            };
            return Ok(match own.next(&self.forge, &v, redactor)? {
                own::Next::Send(q) => Step::Send(q),
                own::Next::Answer(mut v) => {
                    redactor.json(&mut v);
                    Step::Answer(own::answer(&v))
                }
                own::Next::Reply => Step::Answer(self.answer(r, redactor)?),
            });
        }
        if let (
            Wait::Main,
            What::Graph {
                repo: Some(repo),
                owner,
                ..
            },
        ) = (&wait, &self.what)
        {
            // GraphQL refuses with a 200, which `answer` turns into a 422
            let answer = self.answer(r, redactor)?;
            let two = !repo.owner().eq_ignore_ascii_case(owner);
            return Ok(Step::Answer(match answer.status {
                422 if two => hinted(answer, OWNERS_HINT),
                _ => answer,
            }));
        }
        if let (Wait::Main, Some((branch, _)), true) = (&wait, &self.delete, ok) {
            let answer = self.answer(r, redactor)?;
            let merged = serde_json::from_slice::<Value>(&answer.body).ok();
            if merged.and_then(|v| v.get("merged")?.as_bool()) != Some(true) {
                return Ok(deleted(
                    answer,
                    Err("the forge does not say that it merged".into()),
                ));
            }
            let What::Rest { repo, .. } = &self.what else {
                return Ok(Step::Answer(answer));
            };
            let step = ask(
                repo.owner(),
                format!("/repos/{}/branches/{}", repo.name, escape(branch)),
            );
            self.wait = Wait::Merged(answer);
            return Ok(step);
        }
        if matches!(wait, Wait::Main) || !ok {
            return Ok(Step::Answer(self.answer(r, redactor)?));
        }
        if let (Wait::Commit(_), What::Rest { call, .. }) = (&wait, &mut self.what) {
            let sha = Oid::from_hex(r.body.trim_ascii()).ok_or_else(|| {
                Denied::new("upstream_reply", "the forge's reply does not name a commit")
            })?;
            call.set_query("head_sha", sha.to_string());
            return Ok(Step::Send(main(call)));
        }
        let v: Value = serde_json::from_slice(r.body)
            .map_err(|_| Denied::new("upstream_reply", "the forge's reply cannot be read"))?;
        // an id of nothing is for the question to judge; a limit or a missing right is not
        let failed = v.get("errors").and_then(Value::as_array).is_some_and(|e| {
            e.iter()
                .any(|e| e.get("type").and_then(Value::as_str) != Some("NOT_FOUND"))
        });
        if failed && matches!(self.what, What::Graph { .. }) {
            let answer = self.answer(r, redactor)?;
            return Ok(Step::Answer(match wait {
                Wait::BoardId(b) if !b.org => hinted(answer, BOARD_HINT),
                _ => answer,
            }));
        }
        self.decide(wait, &v, redactor)
    }

    /// Goes on from a question that was asked before the operation itself.
    fn decide(&mut self, wait: Wait, v: &Value, redactor: &Redactor) -> Result<Step, Denied> {
        let text = |p: &str| v.pointer(p).and_then(Value::as_str).unwrap_or_default();
        // a reply is taken for what it is about only when it says so itself
        let is_number = |n: &str| {
            v.get("number")
                .and_then(Value::as_u64)
                .is_some_and(|v| v.to_string() == n)
        };
        let is_pull = v.get("pull_request").is_some_and(|p| !p.is_null());
        let unread = |what: &str| {
            Denied::new(
                "upstream_reply",
                format!("the forge's reply does not say {what}"),
            )
        };
        match (&mut self.what, wait) {
            (What::Rest { call, .. }, Wait::Numbered) => {
                if !is_number(call.number()) {
                    return Err(unread("which issue it is"));
                }
                all(&self.forge, &call.repo, &numbered_needs(call, is_pull))?;
            }
            (What::Rest { call, repo }, Wait::Pull) => {
                check_merge(repo, v, call.path_field("number"))?;
                let sha = Oid::from_hex(text("/head/sha").as_bytes())
                    .ok_or_else(|| unread("the pull request's commit"))?
                    .to_string();
                if call
                    .text("sha")
                    .is_some_and(|s| !s.eq_ignore_ascii_case(&sha))
                {
                    return Err(Denied::new(
                        "head_moved",
                        "the pull request has another commit now than the one named in sha",
                    ));
                }
                if let Some(delete) = &mut self.delete {
                    let branch = text("/head/ref");
                    let own = text("/head/repo/full_name").eq_ignore_ascii_case(&repo.name);
                    // the same branch as a push may delete, and never the one merged into
                    if !own
                        || !repo.allows_push(branch)
                        || branch == text("/base/ref")
                        || crate::push::check_ref(&format!("refs/heads/{branch}")).is_err()
                    {
                        return Err(Denied::new(
                            "head_not_allowed",
                            format!(
                                "{} is not a branch of {} a push may write, so it is not deleted; nothing was merged",
                                plain(branch),
                                repo.name
                            ),
                        ));
                    }
                    // stricter than the 0.3 gateway: other pull requests may go into these
                    let default = text("/base/repo/default_branch");
                    if default.is_empty() {
                        return Err(unread("which branch is the default one"));
                    }
                    if branch == default || repo.is_named_base(branch) {
                        return Err(Denied::new(
                            "head_not_allowed",
                            format!(
                                "{} is the default branch or one that pull requests go into (bases), so it is not deleted; nothing was merged",
                                plain(branch)
                            ),
                        ));
                    }
                    *delete = (branch.to_string(), sha.clone());
                }
                // so the forge merges what was judged or nothing
                call.body.insert("sha".into(), sha.into());
            }
            (What::Rest { repo, .. }, Wait::Comment) => {
                let on = match text("/issue_url") {
                    "" => text("/pull_request_url"),
                    url => url,
                };
                let number = on
                    .rsplit('/')
                    .next()
                    .and_then(|n| n.parse().ok())
                    .ok_or_else(|| unread("where the comment is"))?;
                let author = text("/user/login").to_string();
                self.wait = Wait::Viewer(author, number);
                return Ok(ask(repo.owner(), "/user".into()));
            }
            (What::Rest { call, repo }, Wait::Viewer(author, number)) => {
                let me = text("/login");
                if me.is_empty() || !me.eq_ignore_ascii_case(&author) {
                    return Err(Denied::new(
                        "not_own_comment",
                        format!(
                            "the comment was written by {}; only comments written through this sign-in can be changed",
                            plain(&author)
                        ),
                    ));
                }
                let (a, b) = (numbered_needs(call, false), numbered_needs(call, true));
                // a line's comment is on a pull request, and was permitted at the start
                let either = matches!(call.op.needs, Needs::Numbered(_));
                if !either {
                } else if all(&self.forge, &call.repo, &a).is_err()
                    || all(&self.forge, &call.repo, &b).is_err()
                {
                    // one of the two is enough only for its own kind
                    let step = ask(
                        repo.owner(),
                        format!("/repos/{}/issues/{number}", repo.name),
                    );
                    call.set_path_number(number);
                    self.wait = Wait::Numbered;
                    return Ok(step);
                }
            }
            (What::Rest { call, repo }, Wait::Answered) => {
                let number = call.path_field("number");
                let on = text("/pull_request_url").rsplit_once("/pulls/");
                if on.map(|u| u.1) != Some(number) {
                    return Err(Denied::new(
                        "not_on_pull",
                        format!(
                            "the comment is not one of a line of #{number} of {} (pr.review_comments lists them)",
                            repo.name
                        ),
                    ));
                }
                if let Some(first) = v.get("in_reply_to_id").and_then(Value::as_u64) {
                    call.set_path_field("id", first.to_string());
                }
            }
            (What::Rest { call, repo }, Wait::Release) => {
                let draft = v
                    .get("draft")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| unread("whether the release is a draft"))?;
                if draft && call.body.get("draft") == Some(&Value::Bool(false)) {
                    self.forge.authorize(&repo.name, perm("release:publish")?)?;
                    let tag = text("/tag_name").to_string();
                    call.body.insert("tag_name".into(), tag.clone().into());
                    self.wait = Wait::Tag;
                    return tag_request(repo, &tag);
                }
            }
            (What::Rest { call, .. }, Wait::Tag) => {
                let tag = call.text("tag_name").unwrap_or_default();
                if text("/ref").strip_prefix("refs/tags/") != Some(tag) {
                    return Err(no_tag());
                }
            }
            (
                What::Graph {
                    repo: Some(repo),
                    number,
                    variables,
                    ..
                },
                Wait::Content(board),
            ) => {
                if !is_number(&number.to_string()) {
                    return Err(unread("which issue it is"));
                }
                let needs = if is_pull { "pr:read" } else { "issue:read" };
                self.forge.authorize(&repo.name, perm(needs)?)?;
                variables.insert(
                    "content".into(),
                    node_id(v).ok_or_else(|| unread("the id of the issue"))?,
                );
                let step = resolve(&board);
                self.wait = Wait::BoardId(board);
                return Ok(step);
            }
            (
                What::Graph {
                    number, variables, ..
                },
                Wait::Pull,
            ) => {
                if !is_number(&number.to_string()) {
                    return Err(unread("which pull request it is"));
                }
                variables.insert(
                    "id".into(),
                    node_id(v).ok_or_else(|| unread("the id of the pull request"))?,
                );
            }
            (
                What::Graph {
                    variables, owner, ..
                },
                Wait::BoardId(board),
            ) => {
                let id = text("/data/owner/projectV2/id");
                if id.is_empty() {
                    let why = redactor.text(text("/errors/0/message"));
                    return Err(Denied::new(
                        "board_not_found",
                        format!(
                            "the forge does not show this board to the person's sign-in: {}{}",
                            plain(&why),
                            if board.org {
                                String::new()
                            } else {
                                format!(". {BOARD_HINT}")
                            }
                        ),
                    ));
                }
                variables.insert("project".into(), id.into());
                if let Some(item) = variables.get("item") {
                    let (query, ids) = match variables.get("field") {
                        Some(field) => (graphql::PARTS, json!({"item": item, "field": field})),
                        None => (graphql::PART, json!({"item": item})),
                    };
                    self.wait = Wait::Parts;
                    return Ok(Step::Send(graph(owner, query, ids)));
                }
            }
            (
                What::Graph {
                    repo: Some(repo),
                    number,
                    ..
                },
                Wait::Thread,
            ) => {
                let on = "/data/node/pullRequest";
                let here = v.pointer(&format!("{on}/number")).and_then(Value::as_u64)
                    == Some(*number)
                    && text(&format!("{on}/repository/nameWithOwner"))
                        .eq_ignore_ascii_case(&repo.name);
                if !here {
                    return Err(Denied::new(
                        "not_on_pull",
                        format!(
                            "the thread is not a conversation on #{number} of {} (pr.threads lists them)",
                            repo.name
                        ),
                    ));
                }
            }
            (What::Graph { variables, .. }, Wait::Parts) => {
                let board = variables.get("project").and_then(Value::as_str);
                for part in ["item", "field"] {
                    let on = text(&format!("/data/{part}/project/id"));
                    if variables.contains_key(part) && (on.is_empty() || Some(on) != board) {
                        return Err(Denied::new(
                            "not_on_board",
                            format!("the {part} is not one of this board"),
                        ));
                    }
                }
            }
            _ => return Err(unread("anything that was asked")),
        }
        Ok(Step::Send(match &self.what {
            What::Rest { call, .. } => main(call),
            What::Graph {
                op,
                variables,
                owner,
                ..
            } => {
                let query = match variables.contains_key("archived") {
                    true => &graphql::archived_items(),
                    false => op.query,
                };
                graph(owner, query, Value::Object(variables.clone()))
            }
            What::Own(_) | What::Search(_) => return Err(unread("anything that was asked")),
        }))
    }

    fn answer(&self, r: Reply<'_>, redactor: &Redactor) -> Result<Answer, Denied> {
        let mut out = Answer {
            status: r.status,
            content_type: "application/json",
            body: Vec::new(),
            next: None,
        };
        let good = (200..300).contains(&r.status);
        let (is_log, reads) = match &self.what {
            What::Rest { call, .. } => (call.op.extra == Extra::Log, call.op.method == "GET"),
            What::Graph { .. } => (false, true),
            What::Own(_) => (false, false),
            What::Search(_) => (false, true),
        };
        // what a deletion answers with; a read has something to say
        if r.body.is_empty() && good && !reads {
            return Ok(out);
        }
        let read = serde_json::from_slice::<Value>(r.body);
        if !good {
            if matches!(self.what, What::Search(_)) && r.status == 422 {
                // what it says may name repositories; the person's own text cannot have named them
                let said = read.as_ref().ok().filter(|v| !search::is_about_places(v));
                if said.is_none() {
                    let v = json!({"message": search::CANNOT});
                    return fault(r, v, false, redactor);
                }
            }
            let v = read.unwrap_or_else(|_| {
                let text = String::from_utf8_lossy(r.body);
                json!({"message": format!("the forge answers {}: {}", r.status, plain(&text))})
            });
            return fault(r, v, self.changed, redactor);
        }
        let Ok(mut v) = read else {
            // as text nothing in it could be judged: whose it is, or whether it is all
            if good && self.is_writing() {
                return Err(maybe_done());
            }
            if good && !is_log {
                return Err(Denied::new(
                    "upstream_reply",
                    "the forge's reply cannot be read",
                ));
            }
            out.content_type = "text/plain; charset=utf-8";
            let body = String::from_utf8_lossy(r.body);
            out.body = if is_log {
                redactor.log(&body)
            } else {
                redactor.text(&body)
            }
            .into_bytes();
            return Ok(out);
        };
        let readable = |i: &Value| {
            let url = i
                .get("repository_url")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let name = url.rsplit_once("/repos/").map_or("", |u| u.1);
            let read = perm("issue:read").and_then(|p| self.forge.authorize(name, p));
            read.is_ok()
        };
        // where an issue's parent is, is a word about that repository too
        let parent = |i: &mut Value| {
            let Some(url) = i.get("parent_issue_url").and_then(Value::as_str) else {
                return;
            };
            let repo = url.rsplit_once("/issues/").map_or("", |u| u.0);
            if !readable(&json!({"repository_url": repo})) {
                if let Some(o) = i.as_object_mut() {
                    o.remove("parent_issue_url");
                    o.insert("parent_hidden".into(), true.into());
                }
            }
        };
        match &mut v {
            Value::Array(list) => list.iter_mut().for_each(parent),
            one => parent(one),
        }
        match &self.what {
            What::Rest { call, repo } if good => {
                if call.op.extra == Extra::IssueList
                    && self.forge.authorize(&repo.name, perm("pr:read")?).is_err()
                {
                    let list = v.as_array_mut().ok_or_else(|| {
                        Denied::new("upstream_reply", "the forge's reply is no list")
                    })?;
                    list.retain(|i| i.get("pull_request").is_none_or(Value::is_null));
                }
                match call.op.extra {
                    Extra::SubIssues => {
                        let list = v.as_array_mut().ok_or_else(|| {
                            Denied::new("upstream_reply", "the forge's reply is no list")
                        })?;
                        // counted and not shown, so that nobody takes the list for all there is
                        list.iter_mut()
                            .filter(|i| !readable(i))
                            .for_each(|i| *i = json!({"hidden": true}));
                    }
                    Extra::Parent if !readable(&v) => {
                        return Err(Denied::new(
                            "repo_not_in_rules",
                            "the parent is an issue of a repository the approved rules do not let this zone read",
                        ));
                    }
                    _ => {}
                }
                // only a list has a next page; what a change says there does not undo it
                if call.op.method == "GET" {
                    out.next = next_page(r.link)?.map(|n| call.target_of_page(&n));
                }
            }
            What::Search(search) if good => {
                search.judge(&mut v)?;
                out.next = next_page(r.link)?.map(|n| search.target_of_page(&n));
            }
            // GraphQL says 200 to everything
            What::Graph { op, number, .. } if r.status == 200 => {
                let failed = match v.get("errors") {
                    None | Some(Value::Null) => false,
                    Some(Value::Array(e)) => !e.is_empty(),
                    Some(_) => true,
                };
                // a change of which nothing came is not made, also where no error says so
                let failed = failed || self.changed && !has_data(&v);
                let pull = v
                    .pointer("/data/repository/pullRequest")
                    .filter(|p| !p.is_null());
                let other =
                    pull.and_then(|p| p.get("number")).and_then(Value::as_u64) != Some(*number);
                if op.about == About::PullByName && other && (pull.is_some() || !failed) {
                    return Err(Denied::new(
                        "upstream_reply",
                        "the forge's reply does not say which pull request it is",
                    ));
                }
                if failed {
                    let unsure = self.changed && !is_refusal(&v);
                    let status = if unsure { 502 } else { 422 };
                    return fault(Reply { status, ..r }, v, unsure, redactor);
                }
            }
            _ => {}
        }
        redactor.json(&mut v);
        out.body = v.to_string().into_bytes();
        Ok(out)
    }

    /// The merge is made. The branch goes only if it still is what was merged.
    fn merged(&mut self, r: Reply<'_>, answer: Answer) -> Result<Step, Denied> {
        let (What::Rest { repo, .. }, Some((branch, sha))) = (&self.what, &self.delete) else {
            return Ok(Step::Answer(answer));
        };
        if r.status == 404 {
            // the forge may be set to delete it itself
            return Ok(deleted(answer, Ok(())));
        }
        let v = serde_json::from_slice::<Value>(r.body).unwrap_or_default();
        let at = v.pointer("/commit/sha").and_then(Value::as_str);
        let named = v.get("name").and_then(Value::as_str) == Some(branch);
        if r.status != 200 || !named || at != Some(sha) {
            let why = "the forge does not say that it still is at the commit that was merged";
            return Ok(deleted(answer, Err(why.into())));
        }
        if v.get("protected").and_then(Value::as_bool) != Some(false) {
            return Ok(deleted(answer, Err("the forge protects it".into())));
        }
        // in one piece, as the 0.3 gateway has always sent it
        let target = format!("/repos/{}/git/refs/heads/{}", repo.name, escape(branch));
        self.wait = Wait::Deleted(answer);
        Ok(Step::Send(Request {
            method: "DELETE",
            target,
            body: None,
            accept: JSON,
            owner: repo.owner().into(),
        }))
    }

    fn fetch(
        &mut self,
        location: Option<&str>,
        from: Option<&Fetch>,
        hops: u8,
    ) -> Result<Step, Denied> {
        let f = elsewhere(location.unwrap_or_default(), from).ok_or_else(|| {
            Denied::new(
                "redirect",
                "the forge sends this request on to an address the gateway does not fetch",
            )
        })?;
        self.wait = Wait::Fetched(f.clone(), hops);
        Ok(Step::Fetch(f))
    }

    fn fetched(
        &mut self,
        r: Reply<'_>,
        redactor: &Redactor,
        from: &Fetch,
        hops: u8,
    ) -> Result<Step, Denied> {
        match r.status {
            300..=399 if hops < MAX_HOPS => self.fetch(r.location, Some(from), hops + 1),
            300..=399 => Err(Denied::new("redirect", "the forge's answer is behind too many redirects")),
            200..=299 => Ok(Step::Answer(Answer {
                status: 200,
                content_type: "text/plain; charset=utf-8",
                body: redactor.log(&String::from_utf8_lossy(r.body)).into_bytes(),
                next: None,
            })),
            s => Ok(Step::Answer(Answer {
                status: if s == 404 || s == 410 { s } else { 502 },
                content_type: "application/json",
                body: json!({"kind": "upstream", "message": format!("the host that keeps the answer ({}) says {s}", from.host)}).to_string().into_bytes(),
                next: None,
            })),
        }
    }
}

/// What the zone is told when only the person can go on: an AI is not to try the same again.
pub const ASK: &str = "Sending this again does not help until then; ask them to";

/// What the zone is told when a change went out and no answer came back.
pub const MAYBE_DONE: &str = "It may have been carried out: look before you send it again";

fn get(owner: &str, target: String) -> Request {
    Request {
        method: "GET",
        target,
        body: None,
        accept: JSON,
        owner: owner.into(),
    }
}

const CHECKS_HINT: &str = "This may not be possible with a fine-grained token. ci.runs with head_sha, and ci.jobs, show what GitHub Actions did";
const SECURITY_HINT: &str =
    "The sign-in may lack the security_events scope: the person has to sign in again with it";
const OWNERS_HINT: &str = "This may not be possible with a fine-grained token, which is for one owner: here two have to permit it";
const BOARD_HINT: &str = "A board of a person may not be reachable with a fine-grained token";

/// The error of a forge as the zone gets it: what it says, with a `kind` like the gateway's own.
/// `changed`: it is the answer to a change. A forge that fails at one can have made it.
fn fault(r: Reply<'_>, v: Value, changed: bool, redactor: &Redactor) -> Result<Answer, Denied> {
    let mut v = if v.is_object() {
        v
    } else {
        json!({"errors": v})
    };
    let says = |t: &str| {
        let text = |p: &str| v.pointer(p).and_then(Value::as_str).unwrap_or_default();
        let has = |s: &str| s.to_ascii_lowercase().contains(t);
        let of = |e: &Value| e.get("message").and_then(Value::as_str).is_some_and(has);
        let all = v.get("errors").and_then(Value::as_array);
        has(text("/message")) || all.is_some_and(|a| a.iter().any(of))
    };
    if says("oauth app access restrictions") {
        return Err(Denied::new("app_not_approved", APP));
    }
    let limited = r.status == 429
        || says("rate limit")
        // every answer counts what is left, also one that refuses for another reason
        || r.status == 403 && r.retry_after.is_some() && !(says("not accessible") || says("must have") || says("saml"))
        || v.pointer("/errors/0/type").and_then(Value::as_str) == Some("RATE_LIMITED");
    let mut status = r.status;
    let mut kind = "upstream";
    if limited && matches!(status, 403 | 422 | 429) {
        (status, kind) = (429, "rate_limited");
        if let Some(s) = r.retry_after {
            v["retry_after"] = s.into();
        }
    }
    if v.get("message").is_none_or(|m| !m.is_string()) {
        let first = v.pointer("/errors/0/message").and_then(Value::as_str);
        let none = match changed && status >= 500 {
            true => "the forge does not say what became of it",
            false => "the forge refuses this",
        };
        v["message"] = first.unwrap_or(none).into();
    }
    if changed && (status >= 500 || status == 408) {
        (status, kind) = (status.max(500), "maybe_done");
        let says = v.get("message").and_then(Value::as_str);
        v["message"] = format!(
            "{} (the forge failed at it. {MAYBE_DONE})",
            says.unwrap_or_default()
        )
        .into();
    }
    v["kind"] = kind.into();
    redactor.json(&mut v);
    Ok(Answer {
        status,
        content_type: "application/json",
        body: v.to_string().into_bytes(),
        next: None,
    })
}

fn has_data(v: &Value) -> bool {
    let data = v.get("data").and_then(Value::as_object);
    data.is_some_and(|d| d.values().any(|v| !v.is_null()))
}

/// Whether GraphQL says that it did not do what it was asked for: nothing came of it, and each
/// error is of a kind that means a refusal. Anything else, such as a timeout, leaves it open.
fn is_refusal(v: &Value) -> bool {
    const KINDS: &[&str] = &[
        "FORBIDDEN",
        "INSUFFICIENT_SCOPES",
        "NOT_FOUND",
        "RATE_LIMITED",
        "UNPROCESSABLE",
    ];
    let refused = |e: &Value| {
        let text = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or_default();
        KINDS.contains(&text("type")) || text("message").to_ascii_lowercase().contains("rate limit")
    };
    let all = v.get("errors").and_then(Value::as_array);
    !has_data(v) && all.is_some_and(|a| !a.is_empty() && a.iter().all(refused))
}

/// What only an owner of the organization can change.
pub const APP: &str = "the organization lets only approved apps reach it, and the one the person signed in with is not approved. Signing in again does not help: an owner of the organization has to approve it (organization settings, Third-party access)";

/// The forge's refusal with a hint at the end of its message.
fn hinted(mut answer: Answer, hint: &str) -> Answer {
    let mut v = serde_json::from_slice::<Value>(&answer.body).unwrap_or_default();
    if !v.is_object() {
        v = json!({});
        answer.content_type = "application/json";
    }
    let says = v
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("the forge refuses this");
    v["message"] = format!("{says} (sekimore-gw: {hint})").into();
    answer.body = v.to_string().into_bytes();
    answer
}

fn maybe_done() -> Denied {
    Denied::new(
        "maybe_done",
        format!("the forge's reply cannot be read. {MAYBE_DONE}"),
    )
}

/// The answer to a merge, with what became of the branch.
fn deleted(mut answer: Answer, done: Result<(), String>) -> Step {
    let mut v = serde_json::from_slice::<Value>(&answer.body).unwrap_or_default();
    if let Some(o) = v.as_object_mut() {
        o.insert("branch_deleted".into(), done.is_ok().into());
        if let Err(why) = done {
            o.insert(
                "branch_message".into(),
                format!("the branch was not deleted: {why}").into(),
            );
        }
        answer.body = v.to_string().into_bytes();
    }
    Step::Answer(answer)
}

/// The name of a branch or tag below a path of the forge that takes its slashes as they are.
fn path_of(name: &str) -> String {
    name.split('/').map(escape).collect::<Vec<_>>().join("/")
}

fn ask(owner: &str, target: String) -> Step {
    Step::Send(get(owner, target))
}

fn graph(owner: &str, query: &str, variables: Value) -> Request {
    Request {
        method: "POST",
        target: "/graphql".into(),
        body: Some(graphql::body(query, variables)),
        accept: JSON,
        owner: owner.into(),
    }
}

fn resolve(b: &Board) -> Step {
    let q = if b.org {
        graphql::RESOLVE_ORG
    } else {
        graphql::RESOLVE_USER
    };
    Step::Send(graph(
        &b.owner,
        q,
        json!({"login": b.owner, "number": b.number}),
    ))
}

fn main(call: &Call) -> Request {
    let mut body = call.body.clone();
    if call.op.extra == Extra::EditRelease {
        // only kept for the check of the tag
        body.remove("tag_name");
    }
    let body = (!call.op.body.is_empty()).then_some(Value::Object(body));
    Request {
        method: call.op.method,
        target: call.target(),
        body,
        accept: JSON,
        owner: call.repo.split('/').next().unwrap_or_default().into(),
    }
}

fn node_id(v: &Value) -> Option<Value> {
    v.get("node_id")
        .filter(|n| n.as_str().is_some_and(|s| !s.is_empty()))
        .cloned()
}

fn no_tag() -> Denied {
    Denied::new(
        "no_tag",
        "the forge does not have this tag, and would make it with the release: push the tag first",
    )
}

fn tag_request(repo: &Repo, tag: &str) -> Result<Step, Denied> {
    crate::push::check_ref(&format!("refs/tags/{tag}"))
        .map_err(|e| bad(format!("{}: {e}", plain(tag))))?;
    Ok(ask(
        repo.owner(),
        format!("/repos/{}/git/ref/tags/{}", repo.name, path_of(tag)),
    ))
}

/// Whether a 403 of the forge says that the credential cannot reach this, as it does for a token
/// without the scope: not a limit, and not alerts that are turned off.
fn lacks_scope(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body).to_ascii_lowercase();
    text.contains("not accessible by") || text.contains("scope")
}

/// A dismissal has one of GitHub's reasons and a comment of up to 280 characters; an alert that
/// is put back has neither. GitHub checks the same, and its message names less.
fn check_alert(call: &Call) -> Result<(), Denied> {
    let text = |k: &str| call.text(k);
    match text("state") {
        Some("dismissed") => {
            if text("dismissed_reason").is_none() {
                return Err(bad(format!(
                    "security.update needs dismissed_reason to dismiss an alert: one of {}",
                    ops::DISMISS_REASONS.join(", ")
                )));
            }
            let long = text("dismissed_comment")
                .is_some_and(|c| c.chars().count() > ops::DISMISS_COMMENT_MAX);
            if long {
                return Err(bad(format!(
                    "dismissed_comment is at most {} characters",
                    ops::DISMISS_COMMENT_MAX
                )));
            }
            Ok(())
        }
        Some("open") => {
            if call.body.len() > 1 {
                return Err(bad(
                    "an alert that is put back takes no dismissed_reason and no dismissed_comment",
                ));
            }
            Ok(())
        }
        _ => Err(bad("security.update needs state: dismissed or open")),
    }
}

fn check_base(repo: &Repo, base: &str) -> Result<(), Denied> {
    if repo.allows_base(base) {
        return Ok(());
    }
    Err(Denied::new(
        "base_not_allowed",
        format!(
            "{}: the approved rules let a pull request go only into {}",
            plain(base),
            repo.bases.join(", ")
        ),
    ))
}

fn check_merge(repo: &Repo, pull: &Value, number: &str) -> Result<(), Denied> {
    let text = |p: &str| pull.pointer(p).and_then(Value::as_str).unwrap_or_default();
    if pull
        .get("number")
        .and_then(Value::as_u64)
        .map(|n| n.to_string())
        .as_deref()
        != Some(number)
        || text("/base/ref").is_empty()
    {
        return Err(Denied::new(
            "upstream_reply",
            "the forge's reply does not say what the pull request is",
        ));
    }
    check_base(repo, text("/base/ref"))?;
    // a deleted fork has no name, and no name is not this repository's
    let own = text("/head/repo/full_name").eq_ignore_ascii_case(&repo.name)
        && repo.allows_push(text("/head/ref"));
    if own || repo.merge_any_head {
        return Ok(());
    }
    Err(Denied::new(
        "head_not_allowed",
        format!(
            "the pull request comes from {}, not from a branch of {} a push may write ({}); the approved rules let nobody merge others (merge_any_head)",
            plain(text("/head/label")),
            repo.name,
            repo.push.join(", ")
        ),
    ))
}

/// All of these on one repository.
fn all(forge: &Forge, repo: &str, needs: &[String]) -> Result<Arc<Repo>, Denied> {
    let mut found: Option<Authorized> = None;
    for n in needs {
        found = Some(forge.authorize(repo, perm(n)?)?);
    }
    found
        .map(|a| a.repo().clone())
        .ok_or_else(|| bad("there is nothing to change"))
}

/// `issue:<action>` and `pr:<action>`: refused when neither is permitted, sure when both are.
fn either(forge: &Forge, repo: &str, action: &str) -> Result<(Arc<Repo>, bool), Denied> {
    both(
        all(forge, repo, &[format!("issue:{action}")]),
        all(forge, repo, &[format!("pr:{action}")]),
    )
}

fn both(
    issue: Result<Arc<Repo>, Denied>,
    pull: Result<Arc<Repo>, Denied>,
) -> Result<(Arc<Repo>, bool), Denied> {
    match (issue, pull) {
        (Ok(r), Ok(_)) => Ok((r, true)),
        (Ok(r), Err(_)) | (Err(_), Ok(r)) => Ok((r, false)),
        (Err(e), Err(_)) => Err(e),
    }
}

/// What a call on an issue path needs once it is known what the number is.
fn numbered_needs(call: &Call, pull: bool) -> Vec<String> {
    let kind = if pull { "pr" } else { "issue" };
    let mut out: Vec<String> = match call.op.needs {
        Needs::Numbered(action) => vec![format!("{kind}:{action}")],
        _ => call
            .body
            .keys()
            .map(|k| {
                format!(
                    "{kind}:{}",
                    match k.as_str() {
                        "state" | "state_reason" => "close",
                        "labels" => "label",
                        "assignees" => "assign",
                        "milestone" => "milestone",
                        // who may open a pull request may word it; an issue's text is somebody's order
                        _ if pull => "create",
                        _ => "update",
                    }
                )
            })
            .collect(),
    };
    out.dedup();
    out
}

/// Whether the rules permit a call, and whether that is certain before asking what a number is.
fn permit(forge: &Forge, call: &Call) -> Result<(Arc<Repo>, bool), Denied> {
    let needs = |list: Vec<&str>| {
        all(
            forge,
            &call.repo,
            &list.into_iter().map(str::to_string).collect::<Vec<_>>(),
        )
    };
    let sure = |r: Arc<Repo>| (r, true);
    match call.op.needs {
        Needs::Any(list) => {
            let mut last = None;
            for n in list {
                match needs(vec![n]) {
                    Ok(r) => return Ok(sure(r)),
                    Err(e) => last = last.or(Some(e)),
                }
            }
            Err(last.unwrap_or_else(|| Denied::new("not_permitted", "nothing permits this")))
        }
        Needs::NewIssue => {
            let more = [
                ("labels", "issue:label"),
                ("assignees", "issue:assign"),
                ("milestone", "issue:milestone"),
            ];
            let more = more
                .iter()
                .filter(|(f, _)| call.body.contains_key(*f))
                .map(|(_, p)| *p);
            needs(std::iter::once("issue:create").chain(more).collect()).map(sure)
        }
        Needs::PrFields => {
            let repo = needs(
                call.body
                    .keys()
                    .map(|k| {
                        if k == "state" {
                            "pr:close"
                        } else {
                            "pr:create"
                        }
                    })
                    .collect(),
            )?;
            if let Some(base) = call.text("base") {
                check_base(&repo, base)?;
            }
            Ok(sure(repo))
        }
        Needs::Numbered(_) | Needs::IssueFields => both(
            all(forge, &call.repo, &numbered_needs(call, false)),
            all(forge, &call.repo, &numbered_needs(call, true)),
        ),
    }
}

/// What asks for the page after this one, from a `Link` header: `page` or `after`.
///
/// Only that is taken: the forge writes its links with other paths than it was asked with.
/// A next page this cannot find its way to is an error, never the end of the list.
fn next_page(link: Option<&str>) -> Result<Option<(&'static str, String)>, Denied> {
    // by the brackets: an address may have commas in it
    let links = link
        .into_iter()
        .flat_map(|l| l.split('<').skip(1))
        .filter_map(|l| l.split_once('>'));
    let Some((url, _)) = links
        .into_iter()
        .find(|(_, rel)| rel.contains("rel=\"next\""))
    else {
        return Ok(None);
    };
    let query = url.split_once('?').map_or("", |q| q.1);
    let value = |name: &str| {
        query
            .split('&')
            .find_map(|p| p.strip_prefix(name)?.strip_prefix('='))
    };
    // a mark says more than a number where there are both
    let after = value("after")
        .and_then(|a| unescape(a, true))
        .filter(|a| !a.is_empty())
        .map(|a| ("after", a));
    let page = value("page")
        .filter(|p| p.parse::<u64>().is_ok())
        .map(|p| ("page", p.to_string()));
    after.or(page).map(Some).ok_or_else(|| {
        Denied::new(
            "upstream_reply",
            "the forge has more of this list, and does not say where in a way the gateway reads",
        )
    })
}

/// Where a redirect goes, if that is an ordinary HTTPS address of a named host.
fn elsewhere(location: &str, from: Option<&Fetch>) -> Option<Fetch> {
    if location.len() > 16 * 1024 || !location.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
        return None;
    }
    let location = location.split('#').next()?;
    if location.starts_with('/') && !location.starts_with("//") {
        return Some(Fetch {
            host: from?.host.clone(),
            target: location.into(),
        });
    }
    let rest = location.strip_prefix("https://")?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (host, target) = rest.split_at(end);
    let host = host
        .strip_suffix(":443")
        .unwrap_or(host)
        .to_ascii_lowercase();
    let label =
        |l: &str| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    // the last label of a name has a letter first; an address has none, however it is written
    let named = host
        .rsplit_once('.')
        .is_some_and(|(_, last)| last.starts_with(|c: char| c.is_ascii_alphabetic()));
    let ok = host.split('.').all(label) && named && host.len() <= 253;
    let target = if target.starts_with('/') {
        target.into()
    } else {
        format!("/{target}")
    };
    ok.then_some(Fetch { host, target })
}

/// The request that answers a push judge's [`Question`].
pub fn ancestor_request(auth: &GitAuthorized, q: &Question) -> Request {
    let target = format!(
        "/repos/{}/compare/{}...{}?per_page=1",
        auth.repo().name,
        q.ancestor,
        q.descendant
    );
    Request {
        method: "GET",
        target,
        body: None,
        accept: JSON,
        owner: auth.repo().owner().into(),
    }
}

/// And its answer. A commit the forge does not know is in no history it has.
pub fn ancestor_answer(r: Reply<'_>) -> Result<bool, String> {
    match r.status {
        200 => {
            let v: Value = serde_json::from_slice(r.body)
                .map_err(|_| "its reply cannot be read".to_string())?;
            match v.get("status").and_then(Value::as_str) {
                Some("ahead" | "identical") => Ok(true),
                Some("behind" | "diverged") => Ok(false),
                _ => Err("its reply has no status".into()),
            }
        }
        404 | 422 => Ok(false),
        s => Err(format!("it answers {s}")),
    }
}

/// The request for the kinds a push judge asks for ([`crate::push::Verdict::AskKinds`]).
pub fn kinds_request(auth: &GitAuthorized, names: &[Oid]) -> Request {
    // names are hex digits, so they are safe in the query
    let each: String = names
        .iter()
        .enumerate()
        .map(|(i, o)| format!(" o{i}: object(oid:\"{o}\"){{ __typename }}"))
        .collect();
    let query = format!(
        "query($owner:String!,$name:String!){{ repository(owner:$owner,name:$name){{{each} }} }}"
    );
    let (owner, name) = auth.repo().name.split_once('/').unwrap_or_default();
    graph(owner, &query, json!({"owner": owner, "name": name}))
}

/// And its answer, for [`crate::push::PushJudge::answer_kinds`]: one for each of the `n` names.
pub fn kinds_answer(r: Reply<'_>, n: usize) -> Result<Vec<Option<Kind>>, String> {
    if r.status != 200 {
        return Err(format!("it answers {}", r.status));
    }
    let v: Value =
        serde_json::from_slice(r.body).map_err(|_| "its reply cannot be read".to_string())?;
    let repo = v
        .pointer("/data/repository")
        .and_then(Value::as_object)
        .ok_or("it does not show the repository")?;
    let kind = |i| match repo.get(&format!("o{i}")) {
        Some(Value::Null) => Ok(None),
        Some(o) => match o.get("__typename").and_then(Value::as_str) {
            Some("Commit") => Ok(Some(Kind::Commit)),
            Some("Tree") => Ok(Some(Kind::Tree)),
            Some("Blob") => Ok(Some(Kind::Blob)),
            Some("Tag") => Ok(Some(Kind::Tag)),
            _ => Err("it names a kind of object there is not".to_string()),
        },
        None => Err("its reply leaves out an object".to_string()),
    };
    (0..n).map(kind).collect()
}
