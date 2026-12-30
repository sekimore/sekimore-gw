//! Operations that are no single request of the forge's REST API: the gateway puts them together
//! so that what is permitted stays as small as what is done.

use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::ops::Kind::{self, *};
use super::tasks::{self, Pick, PickError, Task};
use super::{Answer, Redactor, Request, bad, get, perm};
use crate::rules::{Denied, Forge, Repo, plain};

pub struct OwnOp {
    pub name: &'static str,
    pub permission: &'static str,
    /// The one for a pull request, where the number can be one
    pub or_permission: Option<&'static str>,
    /// And whether it is required
    pub fields: &'static [(&'static str, Kind, bool)],
}

const LINK_FIELDS: &[(&str, Kind, bool)] = &[
    ("repo", Text, true),
    ("number", Int, true),
    ("child", Int, true),
    ("child_repo", Text, false),
];

pub const OWN_OPS: &[OwnOp] = &[
    OwnOp {
        name: "issue.sub_issue_add",
        permission: "issue:update",
        or_permission: None,
        fields: LINK_FIELDS,
    },
    OwnOp {
        name: "issue.sub_issue_remove",
        permission: "issue:update",
        or_permission: None,
        fields: LINK_FIELDS,
    },
    OwnOp {
        name: "issue.tasks",
        permission: "issue:read",
        or_permission: Some("pr:read"),
        fields: &[
            ("repo", Text, true),
            ("number", Int, true),
            ("comment_id", Int, false),
        ],
    },
    OwnOp {
        name: "issue.check",
        permission: "issue:check",
        or_permission: Some("pr:check"),
        fields: &[
            ("repo", Text, true),
            ("number", Int, true),
            ("comment_id", Int, false),
            ("checked", Flag, false),
            ("task_id", Text, false),
            ("match", Text, false),
            ("under", Text, false),
            ("parent", Text, false),
        ],
    },
];

/// What the next reply is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    /// The issue or pull request named by `number`
    Issue,
    Child,
    Comment,
    /// What it was all for
    Change,
}

pub struct Own {
    pub op: &'static OwnOp,
    repo: Arc<Repo>,
    number: u64,
    at: At,
    work: Work,
}

enum Work {
    Link {
        add: bool,
        child: Arc<Repo>,
        child_number: u64,
    },
    Tasks {
        comment: Option<u64>,
        /// Which box, and what it is to be; nothing for a list
        change: Option<Box<(Pick, bool)>>,
        done: Option<Box<Task>>,
    },
}

pub enum Next {
    Send(Request),
    Answer(Value),
    /// The forge's reply is the answer
    Reply,
}

fn issue(repo: &Repo, n: u64) -> Request {
    get(repo.owner(), format!("/repos/{}/issues/{n}", repo.name))
}

impl Own {
    pub fn new(
        forge: &Forge,
        op: &'static OwnOp,
        fields: &Map<String, Value>,
    ) -> Result<(Self, Request), Denied> {
        for (k, v) in fields {
            let Some((n, kind, _)) = op.fields.iter().find(|f| f.0 == k) else {
                let all: Vec<&str> = op.fields.iter().map(|f| f.0).collect();
                return Err(bad(format!(
                    "{} has no field {} (it has: {})",
                    op.name,
                    plain(k),
                    all.join(", ")
                )));
            };
            super::call::check(n, *kind, v)?;
        }
        if let Some((n, ..)) = op.fields.iter().find(|f| f.2 && !fields.contains_key(f.0)) {
            return Err(bad(format!("{} needs {n}", op.name)));
        }
        let text = |k: &str| fields.get(k).and_then(Value::as_str).unwrap_or_default();
        let int = |k: &str| fields.get(k).and_then(Value::as_u64);
        let number = int("number").unwrap_or_default();
        let (repo, work) = match op.name {
            "issue.tasks" => {
                let repo = super::either(forge, text("repo"), "read")?.0;
                let work = Work::Tasks {
                    comment: int("comment_id"),
                    change: None,
                    done: None,
                };
                (repo, work)
            }
            "issue.check" => {
                let pick = Pick {
                    matches: text("match").into(),
                    under: text("under").into(),
                    parent: text("parent").into(),
                    id: text("task_id").into(),
                };
                if pick.matches.trim().is_empty() && pick.id.trim().is_empty() {
                    return Err(bad(
                        "issue.check needs match (a part of the item's text) or task_id (from issue.tasks)",
                    ));
                }
                let repo = super::either(forge, text("repo"), "check")?.0;
                let checked = fields.get("checked") != Some(&Value::Bool(false));
                let work = Work::Tasks {
                    comment: int("comment_id"),
                    change: Some(Box::new((pick, checked))),
                    done: None,
                };
                (repo, work)
            }
            name => {
                let may = |repo: &str| {
                    let a = forge.authorize(repo, perm("issue:update")?)?;
                    Ok::<_, Denied>(a.repo().clone())
                };
                let repo = may(text("repo"))?;
                let child = match text("child_repo") {
                    "" => repo.clone(),
                    other => may(other)?,
                };
                let work = Work::Link {
                    add: name == "issue.sub_issue_add",
                    child,
                    child_number: int("child").unwrap_or_default(),
                };
                (repo, work)
            }
        };
        let first = issue(&repo, number);
        let own = Own {
            op,
            repo,
            number,
            at: At::Issue,
            work,
        };
        Ok((own, first))
    }

    pub fn repo(&self) -> &Repo {
        &self.repo
    }

    /// Whether the change needs what two owners permit.
    pub fn is_of_two_owners(&self) -> bool {
        match &self.work {
            Work::Link { child, .. } => !child.owner().eq_ignore_ascii_case(self.repo.owner()),
            Work::Tasks { .. } => false,
        }
    }

    pub fn is_writing(&self) -> bool {
        self.at == At::Change
    }

    /// Goes on from a good reply.
    pub fn next(&mut self, forge: &Forge, v: &Value, redactor: &Redactor) -> Result<Next, Denied> {
        let unread = |what: &str| {
            let why = format!("the forge's reply does not say {what}");
            Err(Denied::new("upstream_reply", why))
        };
        let is = |n: u64| v.get("number").and_then(Value::as_u64) == Some(n);
        let is_pull = v.get("pull_request").is_some_and(|p| !p.is_null());
        let (repo, number) = (self.repo.clone(), self.number);
        match (&mut self.work, self.at) {
            (Work::Link { .. }, At::Change) => Ok(Next::Reply),
            (
                Work::Link {
                    child,
                    child_number,
                    ..
                },
                At::Issue,
            ) => {
                if !is(number) {
                    return unread("which issue it is");
                }
                if is_pull {
                    return Err(no_pull(number));
                }
                self.at = At::Child;
                Ok(Next::Send(issue(child, *child_number)))
            }
            (
                Work::Link {
                    add, child_number, ..
                },
                At::Child,
            ) => {
                if !is(*child_number) {
                    return unread("which issue it is");
                }
                if is_pull {
                    return Err(no_pull(*child_number));
                }
                let Some(id) = v.get("id").and_then(Value::as_u64) else {
                    return unread("the id of the issue");
                };
                let under = v.get("parent_issue_url").and_then(Value::as_str);
                let here = format!("/repos/{}/issues/{number}", repo.name).to_ascii_lowercase();
                if *add && under.is_some_and(|u| u.to_ascii_lowercase().ends_with(&here)) {
                    return Ok(Next::Answer(json!({"changed": false})));
                }
                self.at = At::Change;
                let (method, path) = match add {
                    true => ("POST", "sub_issues"),
                    false => ("DELETE", "sub_issue"),
                };
                Ok(Next::Send(Request {
                    method,
                    target: format!("/repos/{}/issues/{number}/{path}", repo.name),
                    body: Some(json!({"sub_issue_id": id})),
                    accept: super::JSON,
                    owner: repo.owner().into(),
                }))
            }
            (Work::Tasks { done, .. }, At::Change) => {
                Ok(Next::Answer(json!({"changed": true, "task": done})))
            }
            (
                Work::Tasks {
                    comment, change, ..
                },
                At::Issue,
            ) => {
                if !is(number) {
                    return unread("which issue it is");
                }
                let kind = if is_pull { "pr" } else { "issue" };
                let action = if change.is_some() { "check" } else { "read" };
                forge.authorize(&repo.name, perm(&format!("{kind}:{action}"))?)?;
                match comment {
                    None => self.tasks(v, redactor),
                    Some(id) => {
                        self.at = At::Comment;
                        let target = format!("/repos/{}/issues/comments/{id}", repo.name);
                        Ok(Next::Send(get(repo.owner(), target)))
                    }
                }
            }
            (Work::Tasks { .. }, At::Comment) => {
                let on = v.get("issue_url").and_then(Value::as_str);
                let on = on.and_then(|u| u.rsplit('/').next()?.parse::<u64>().ok());
                match on {
                    Some(n) if n == number => self.tasks(v, redactor),
                    Some(_) => Err(bad(format!("the comment is not on #{number}"))),
                    None => unread("where the comment is"),
                }
            }
            (Work::Link { .. }, At::Comment) | (Work::Tasks { .. }, At::Child) => {
                unread("anything that was asked")
            }
        }
    }

    /// The boxes in the text of `v`, or one of them changed.
    fn tasks(&mut self, v: &Value, redactor: &Redactor) -> Result<Next, Denied> {
        let Work::Tasks {
            comment,
            change,
            done,
        } = &mut self.work
        else {
            return Ok(Next::Reply);
        };
        let text = v.get("body").and_then(Value::as_str).unwrap_or_default();
        let all = tasks::tasks(text, |t| redactor.text(t));
        let Some((pick, checked)) = change.as_deref() else {
            return Ok(Next::Answer(json!({"tasks": all})));
        };
        let task = tasks::pick(&all, pick).map_err(|e| match e {
            PickError::Several(some) => {
                let count = some.len();
                let some: Vec<String> = some
                    .iter()
                    .take(10)
                    .map(|t| format!("{} {}", t.id, plain(&t.text)))
                    .collect();
                bad(format!(
                    "{count} items match. Name one by its id, its heading or the item it is nested in: {}{}",
                    some.join("; "),
                    if count > some.len() { "; …" } else { "" }
                ))
            }
            _ => bad("no item of a task list matches. List the tasks to see them"),
        })?;
        if task.checked == *checked {
            return Ok(Next::Answer(json!({"changed": false, "task": task})));
        }
        let new = tasks::set(text, task, *checked);
        if !tasks::only_a_box_changed(text, &new) {
            return Err(bad("the item cannot be changed by its box alone"));
        }
        let mut now = task.clone();
        now.checked = *checked;
        *done = Some(Box::new(now));
        self.at = At::Change;
        Ok(Next::Send(Request {
            method: "PATCH",
            target: match comment {
                None => format!("/repos/{}/issues/{}", self.repo.name, self.number),
                Some(id) => format!("/repos/{}/issues/comments/{id}", self.repo.name),
            },
            body: Some(json!({"body": new})),
            accept: super::JSON,
            owner: self.repo.owner().into(),
        }))
    }
}

fn no_pull(n: u64) -> Denied {
    bad(format!(
        "#{n} is a pull request, and only issues have sub-issues"
    ))
}

/// The answer of an operation the gateway words itself.
pub fn answer(v: &Value) -> Answer {
    Answer {
        status: 200,
        content_type: "application/json",
        body: v.to_string().into_bytes(),
        next: None,
    }
}
