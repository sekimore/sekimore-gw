//! What a client of the zone is told of the operations: enough to build its commands from.

use super::graphql::{About, GRAPH_OPS, GraphOp};
use super::ops::{Extra, Kind, Needs, OPS, Op};
use super::own::{OWN_OPS, OwnOp};
use super::search;
use super::{MASK, call};
use crate::rules::Forge;

/// One operation. All texts are one line of at most 120 characters without brackets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Described {
    /// Words joined by dots: `pr.create`
    pub name: &'static str,
    pub about: &'static str,
    pub permission: String,
    /// Others that do as well
    pub or_permissions: Vec<String>,
    /// What the names do not say
    pub permission_note: Option<&'static str>,
    /// `json` or `text`
    pub reply: &'static str,
    pub args: Vec<Arg>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arg {
    pub name: &'static str,
    /// `string`, `int`, `bool`, `list` (of strings), `map` (names with a string, number or bool
    /// each) or `json` (its form is in `help`)
    pub kind: &'static str,
    /// The gateway refuses the operation without it. The forge may want others too
    pub required: bool,
    pub help: &'static str,
    /// All that a `string` can be, where that is known
    pub values: &'static [&'static str],
    /// null is a value, and clears it
    pub nullable: bool,
}

fn arg(op: &str, name: &'static str, kind: Kind, required: bool) -> Arg {
    let (word, values): (_, &[&str]) = match kind {
        Kind::Text => ("string", &[]),
        Kind::OneOf(list) => ("string", list),
        Kind::Int | Kind::IntOrNull => ("int", &[]),
        Kind::Flag => ("bool", &[]),
        Kind::Texts => ("list", &[]),
        Kind::Inputs => ("map", &[]),
        Kind::Notes => ("json", &[]),
    };
    Arg {
        name,
        kind: word,
        required,
        help: help(op, name),
        values,
        nullable: kind == Kind::IntOrNull,
    }
}

const BY_NUMBER: &str = "by what the number is";
const BY_FIELD: &str =
    "each field needs its own, for an issue or a pull request by what the number is";

/// The permission, those that do as well, and what is to be said of it.
fn permitted(o: &Op) -> (String, Vec<String>, Option<&'static str>) {
    let all = |list: &[&str]| -> Vec<String> { list.iter().map(|p| p.to_string()).collect() };
    let (mut any, note) = match o.needs {
        Needs::Any(list) if o.extra == Extra::EditRelease => (
            all(list),
            Some("and release:publish to end a draft or for make_latest"),
        ),
        Needs::Any(list) if o.extra == Extra::NewPull => (
            all(list),
            Some("and head has to be a branch that push of the repository permits"),
        ),
        Needs::Any(list) => (all(list), None),
        Needs::Numbered(a) => (
            vec![format!("issue:{a}"), format!("pr:{a}")],
            Some(BY_NUMBER),
        ),
        Needs::IssueFields => (
            all(&[
                "issue:update",
                "issue:close",
                "issue:label",
                "issue:assign",
                "issue:milestone",
                "pr:create",
                "pr:close",
                "pr:label",
                "pr:assign",
                "pr:milestone",
            ]),
            Some(BY_FIELD),
        ),
        Needs::PrFields => (
            all(&["pr:create", "pr:close"]),
            Some("pr:close for the state, pr:create for the rest"),
        ),
        Needs::NewIssue => (
            all(&["issue:create"]),
            Some("and issue:label, issue:assign, issue:milestone for these fields"),
        ),
    };
    let first = any.remove(0);
    (first, any, note)
}

fn rest(o: &'static Op) -> Described {
    let must: &[&str] = match o.extra {
        Extra::NewPull => &["head", "base"],
        Extra::NewRelease => &["tag_name"],
        Extra::Alert => &["state"],
        _ => &[],
    };
    let path = call::names(o.path).map(|n| match call::is_number(n) {
        true => (n, Kind::Int, true),
        false => (n, Kind::Text, true),
    });
    let more = o
        .query
        .iter()
        .chain(o.body)
        .map(|(n, kind)| (*n, *kind, must.contains(n)));
    let (permission, or_permissions, permission_note) = permitted(o);
    Described {
        name: o.name,
        about: about(o.name),
        permission,
        or_permissions,
        permission_note,
        reply: if o.extra == Extra::Log {
            "text"
        } else {
            "json"
        },
        args: std::iter::once(("repo", Kind::Text, true))
            .chain(path)
            .chain(more)
            .map(|(n, k, r)| arg(o.name, n, k, r))
            .collect(),
    }
}

fn graph(o: &'static GraphOp) -> Described {
    let first: &[&'static str] = match o.about {
        About::Pull | About::PullByName | About::Thread => &["repo", "number"],
        About::Board => &["board"],
        About::BoardAndIssue => &["board", "repo", "number"],
    };
    let first = first.iter().map(|n| match *n {
        "number" => arg(o.name, n, Kind::Int, true),
        _ => arg(o.name, n, Kind::Text, true),
    });
    let own = o.fields.iter().map(|(n, _)| match *n {
        "first" => arg(o.name, n, Kind::Int, false),
        "after" => arg(o.name, n, Kind::Text, false),
        "archived" => arg(o.name, n, Kind::OneOf(&["only", "include"]), false),
        "value" => Arg {
            kind: "json",
            ..arg(o.name, n, Kind::Text, true)
        },
        _ => arg(o.name, n, Kind::Text, true),
    });
    Described {
        name: o.name,
        about: about(o.name),
        permission: o.needs.into(),
        or_permissions: vec![],
        permission_note: (o.about == About::BoardAndIssue)
            .then_some("and issue:read or pr:read on the repository, by what the number is"),
        reply: "json",
        args: first.chain(own).collect(),
    }
}

fn own(o: &'static OwnOp) -> Described {
    Described {
        name: o.name,
        about: about(o.name),
        permission: o.permission.into(),
        or_permissions: o.or_permission.iter().map(|p| p.to_string()).collect(),
        permission_note: Some(match o.or_permission {
            Some(_) => BY_NUMBER,
            None => "on both repositories",
        }),
        reply: "json",
        args: o
            .fields
            .iter()
            .map(|(n, k, required)| arg(o.name, n, *k, *required))
            .collect(),
    }
}

/// A search is of the repositories that permit it, not of one.
fn search() -> Described {
    Described {
        name: search::NAME,
        about: about(search::NAME),
        permission: search::PERMISSION.into(),
        or_permissions: vec![],
        permission_note: Some("on the repositories that permit it; the query is limited to them"),
        reply: "json",
        args: search::FIELDS
            .iter()
            .map(|(n, k, required)| arg(search::NAME, n, *k, *required))
            .collect(),
    }
}

/// All operations.
pub fn operations() -> Vec<Described> {
    OPS.iter()
        .map(rest)
        .chain(GRAPH_OPS.iter().map(graph))
        .chain(OWN_OPS.iter().map(own))
        .chain([search()])
        .collect()
}

impl Described {
    /// Why these rules permit it on no repository or board at all; nothing if they do on one.
    /// Which ones, and on what terms, a call is told.
    pub fn refused(&self, forge: &Forge) -> Option<String> {
        let in_repo = |want: &[&str]| {
            let mut all = forge.repos().iter().flat_map(|r| r.allowed());
            all.any(|p| want.contains(&p.as_str()))
        };
        let any: Vec<&str> = std::iter::once(&self.permission)
            .chain(&self.or_permissions)
            .map(String::as_str)
            .collect();
        let no = |what: &str, place: &str| {
            Some(format!("the approved rules permit {what} on no {place}"))
        };
        if !self.permission.starts_with("project:") {
            return match (in_repo(&any), any.len()) {
                (true, _) => None,
                (_, 1..=3) => no(&any.join(" or "), "repository"),
                _ => no("any of this", "repository"),
            };
        }
        let mut boards = forge.boards().iter().flat_map(|b| b.allowed());
        if !boards.any(|p| any.contains(&p.as_str())) {
            return no(&self.permission, "board");
        }
        // what goes on a board is read first
        let read = ["issue:read", "pr:read"];
        if self.args.iter().any(|a| a.name == "repo") && !in_repo(&read) {
            return no(&read.join(" or "), "repository");
        }
        None
    }
}

/// How to use them, for whoever works in the zone.
pub fn guide() -> String {
    format!(
        "\
Repositories and boards are given in full: repo is org/app, board is orgs/org/projects/3 or
users/name/projects/3. `rules` says which ones there are and what is permitted on each.
A refusal has a message that says what to do; sending the same again does not help unless it says so.
One of the kind upstream_sign_in or no_credential needs the person, and so does no_answer if it stays.
After maybe_done, look before you try again.

Lists come in pages: per_page up to 100, then page or after from the Link header. No Link: that was
the last page. For project.list, project.fields and pr.threads: first, then after = endCursor.

CI: read all pages of ci.checks and the statuses of ci.statuses. No conclusion is pending; success,
neutral and skipped are good; all else is a failure. An empty list is no checks yet, also right after
a push. The gateway does not wait: ask again after a minute.

A pull request: push the branch with git, then pr.create. Who may push where is in `rules`.
Credentials in texts and logs are shown as {MASK}.
"
    )
}

fn about(op: &str) -> &'static str {
    let found = ABOUT.iter().find(|(n, _)| *n == op);
    found.map_or("", |(_, text)| text)
}

const ABOUT: &[(&str, &str)] = &[
    ("pr.list", "List pull requests"),
    ("pr.view", "Show a pull request"),
    (
        "pr.files",
        "List the files a pull request changes, with the diffs",
    ),
    ("pr.commits", "List the commits of a pull request"),
    ("pr.reviews", "List the reviews of a pull request"),
    (
        "pr.review_comments",
        "List the comments on lines of a pull request",
    ),
    (
        "pr.create",
        "Open a pull request for a branch that is pushed",
    ),
    (
        "pr.update",
        "Change the title, text or base of a pull request, close or reopen it",
    ),
    (
        "pr.merge",
        "Merge a pull request at the commit that was looked at",
    ),
    (
        "pr.review",
        "Review a pull request: approve, ask for changes or comment",
    ),
    ("pr.request_review", "Ask people or teams for a review"),
    ("pr.reply", "Answer in a conversation on a line"),
    ("pr.comment_edit", "Change an own comment on a line"),
    ("pr.comment_delete", "Delete an own comment on a line"),
    (
        "pr.threads",
        "List the conversations on lines and whether they are resolved",
    ),
    ("pr.resolve", "Mark a conversation as resolved"),
    ("pr.unresolve", "Mark a conversation as not resolved"),
    ("pr.ready", "Mark a draft as ready for review"),
    ("pr.draft", "Turn a pull request into a draft"),
    (
        "issue.list",
        "List issues; pull requests are among them and have pull_request",
    ),
    ("issue.view", "Show an issue or a pull request as an issue"),
    (
        "issue.comments",
        "List the comments of an issue or pull request",
    ),
    ("issue.sub_issues", "List the sub-issues of an issue"),
    ("issue.parent", "Show the issue this one is a sub-issue of"),
    ("issue.create", "Open an issue"),
    (
        "issue.update",
        "Change an issue or pull request, close or reopen it",
    ),
    ("issue.comment", "Comment on an issue or pull request"),
    ("issue.comment_edit", "Change an own comment"),
    ("issue.comment_delete", "Delete an own comment"),
    ("issue.label", "Add labels to an issue or pull request"),
    ("issue.unlabel", "Take a label off an issue or pull request"),
    ("issue.assign", "Assign people to an issue or pull request"),
    ("issue.unassign", "Take people off an issue or pull request"),
    ("issue.milestones", "List milestones"),
    (
        "issue.sub_issue_add",
        "Make an issue a sub-issue of another",
    ),
    ("issue.sub_issue_remove", "Take a sub-issue from its parent"),
    (
        "issue.tasks",
        "List the task boxes in the text of an issue, pull request or comment",
    ),
    (
        "issue.check",
        "Check or uncheck one task box, and change nothing else",
    ),
    ("ci.workflows", "List workflows"),
    ("ci.runs", "List workflow runs"),
    ("ci.run", "Show a workflow run"),
    ("ci.jobs", "List the jobs of a run and how they ended"),
    ("ci.job", "Show a job and its steps"),
    ("ci.log", "Show the log of a job"),
    ("ci.dispatch", "Start a workflow that takes a dispatch"),
    ("ci.rerun", "Run all jobs of a run again"),
    ("ci.rerun_failed", "Run the failed jobs of a run again"),
    ("ci.cancel", "Cancel a run"),
    ("ci.checks", "List the checks of a branch, tag or commit"),
    (
        "ci.statuses",
        "Show the commit statuses of a branch, tag or commit",
    ),
    ("release.list", "List releases, drafts too"),
    ("release.latest", "Show the latest release"),
    ("release.view", "Show a release"),
    (
        "release.by_tag",
        "Show the release of a tag; drafts are not found",
    ),
    ("release.create", "Make a release of a tag that is pushed"),
    ("release.edit", "Change a release, or publish a draft"),
    (
        "security.alerts",
        "List the Dependabot alerts of a repository",
    ),
    ("security.alert", "Show a Dependabot alert"),
    (
        "security.update",
        "Dismiss a Dependabot alert with a reason, or open it again",
    ),
    (
        "search.issues",
        "Search issues and pull requests of the repositories that permit it",
    ),
    ("repo.view", "Show the repository"),
    ("repo.branches", "List branches"),
    ("repo.branch", "Show a branch and whether it is protected"),
    ("repo.commits", "List commits"),
    ("repo.commit", "Show a commit and what it changes"),
    ("repo.labels", "List the labels there are"),
    ("repo.assignees", "List who can be assigned"),
    (
        "project.fields",
        "List the fields of a board with the ids of their options",
    ),
    (
        "project.list",
        "List the items of a board with their values",
    ),
    (
        "project.add_item",
        "Put an issue or pull request on a board",
    ),
    (
        "project.update_item",
        "Set a field of an item, such as its status",
    ),
    ("project.archive", "Archive an item of a board"),
    ("project.unarchive", "Bring an archived item back"),
];

fn help(op: &str, name: &str) -> &'static str {
    let group = op.split('.').next().unwrap_or_default();
    match (group, op, name) {
        (_, _, "repo") => "The repository in full: org/app",
        (_, _, "board") => "The board: orgs/org/projects/3 or users/name/projects/3",
        (_, _, "per_page") => "Entries on a page, up to 100; 30 when left out",
        (_, _, "page") => "The number of the page, from 1",
        (_, _, "first") => "Entries on a page, up to 100; 50 when left out",
        (_, _, "after") => "Where the next page begins, as the page before says",
        (_, _, "direction") => "Ascending or descending",
        (_, _, "sort") => "What the list is ordered by",
        (_, "ci.runs", "status") => "A status or a conclusion, such as in_progress or failure",
        (_, "ci.checks", "status") => "Only checks with this status",
        (_, _, "filter") => "latest: only the last try of each; all: every one",
        ("pr", "pr.list", "head") => "Only of this branch, as owner:branch",
        ("pr", "pr.list", "base") => "Only into this branch",
        ("pr", "pr.create", "head") => "The branch with the changes. It has to be pushed",
        ("pr", _, "base") => "The branch it goes into",
        ("pr", _, "draft") => "Open it as a draft",
        ("pr", _, "sha") => "Merge only if this is still the last commit of the branch",
        ("pr", "pr.review", "comments") => {
            "Comments on lines: a list of path, line, body, and side, start_line, start_side"
        }
        ("pr", "pr.review", "body") => "The text; needed unless it approves or has comments",
        ("pr", _, "commit_id") => "The commit the review is about; the last one when left out",
        ("pr", _, "event") => "What the review says",
        ("pr", _, "merge_method") => "How it is merged",
        ("pr", _, "commit_title") => "First line of the commit of the merge",
        ("pr", _, "commit_message") => "The rest of the message of that commit",
        ("pr", _, "delete_branch") => "Delete the branch after the merge",
        ("pr", _, "reviewers") => "Login names",
        ("pr", _, "team_reviewers") => "Names of teams, without the organization",
        ("pr", _, "thread_id") => "The id of the conversation, from pr.threads",
        ("pr", _, "id") => "The id of the comment, from pr.review_comments",
        ("pr", _, "number") => "The number of the pull request",
        ("issue", "issue.list", "labels") => "Only with all of these labels, by commas",
        ("issue", "issue.list", "assignee") => {
            "Only assigned to this login; none or * for no one or anyone"
        }
        ("issue", "issue.list", "milestone") => "Only of the milestone with this number; none or *",
        ("issue", _, "creator") => "Only opened by this login",
        ("issue", _, "mentioned") => "Only where this login is mentioned",
        (_, "issue.list" | "issue.comments", "since") => {
            "Only what changed at or after this time, as 2026-01-31T00:00:00Z"
        }
        ("issue", "issue.update", "labels") => "All labels it is to have; others are taken off",
        ("issue", "issue.update", "assignees") => {
            "All it is to be assigned to; others are taken off"
        }
        ("issue", "issue.update", "milestone") => "The number of the milestone; null for none",
        ("issue", _, "milestone") => "The number of the milestone",
        ("issue", _, "labels") => "Names of labels",
        ("issue", _, "label") => "The name of the label",
        ("issue", _, "assignees") => "Login names",
        ("issue", _, "state_reason") => "Why it is closed or open again",
        ("issue", _, "child") => "The number of the sub-issue",
        ("issue", _, "child_repo") => "Its repository; the same one when left out",
        ("issue", _, "comment_id") => "Of this comment in the conversation, not of the first text",
        ("issue", _, "checked") => "false takes the check away; true when left out",
        ("issue", _, "task_id") => "The box, by its id from issue.tasks",
        ("issue", _, "match") => "The box, by a part of its text; exactly one has to fit",
        ("issue", _, "under") => "Only boxes under this heading",
        ("issue", _, "parent") => "Only boxes nested in the item with this text",
        ("issue", _, "id") => "The id of the comment, from issue.comments",
        ("issue", _, "number") => "The number of the issue or pull request",
        ("pr" | "issue", _, "title") => "The title",
        ("pr" | "issue", _, "body") => "The text, in Markdown",
        ("pr" | "issue", _, "state") => "Open, closed, or both where a list takes all",
        ("ci", "ci.dispatch", "ref") => "The branch or tag it runs on; the forge wants one",
        ("ci", "ci.runs", "ref") => "The runs of the commit this branch, tag or commit is at now",
        (_, _, "ref") => "A branch, tag or commit",
        ("ci", _, "head_sha") => "Only of this commit, all 40 digits",
        ("ci", _, "branch") => "Only of this branch, whatever the commit",
        ("ci", _, "event") => "Only started by this, such as push",
        ("ci", _, "actor") => "Only started by this login",
        ("ci", _, "created") => "Only of these days, such as >=2026-01-31",
        ("ci", _, "workflow") => "The file name of the workflow, or its id",
        ("ci", _, "inputs") => "The inputs of the workflow",
        ("ci", _, "check_name") => "Only checks with this name",
        ("ci", "ci.job" | "ci.log", "id") => "The id of the job, from ci.jobs",
        ("ci", _, "id") => "The id of the run, from ci.runs",
        ("release", _, "id") => "The id of the release, from release.list",
        ("release", _, "tag" | "tag_name") => "The tag. It has to be pushed",
        ("release", _, "name") => "The title",
        ("release", _, "body") => "The text, in Markdown",
        ("release", "release.edit", "draft") => "false publishes it",
        ("release", _, "draft") => "Nobody else sees it until it is published",
        ("release", _, "prerelease") => "It is not ready for use, and never the latest",
        ("release", _, "generate_release_notes") => "Let the forge write the list of changes",
        ("release", _, "make_latest") => "Whether it becomes the latest; true when left out",
        ("repo", _, "sha") => "Begin at this branch, tag or commit",
        ("repo", _, "path") => "Only commits that change this file or folder",
        ("repo", _, "author") => "Only by this login or address",
        ("repo", _, "since") => "Only after this time, as 2026-01-31T00:00:00Z",
        ("repo", _, "until") => "Only before this time, as 2026-01-31T00:00:00Z",
        ("repo", _, "branch") => "The name of the branch",
        ("search", _, "query") => {
            "In GitHub's search syntax, such as is:open label:bug. The repositories are added to it"
        }
        ("search", _, "owner") => {
            "Of whose repositories; needed when they are of more than one owner"
        }
        ("security", "security.alerts", "state") => {
            "Only alerts in this state; all of them when left out"
        }
        ("security", _, "number") => "The number of the alert, from security.alerts",
        ("security", _, "state") => "dismissed sets the alert aside, open puts it back",
        ("security", _, "dismissed_reason") => {
            "Why: fix_started, inaccurate, no_bandwidth, not_used or tolerable_risk. Needed to dismiss"
        }
        ("security", _, "dismissed_comment") => "Why, in at most 280 characters",
        ("project", _, "archived") => "only: the archived items; include: these too",
        ("project", _, "item_id") => "The id of the item, from project.list",
        ("project", _, "field_id") => "The id of the field, from project.fields",
        ("project", _, "value") => {
            "An object with one of singleSelectOptionId, iterationId, text, date and number"
        }
        ("project", _, "number") => "The number of the issue or pull request",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn word(s: &str) -> bool {
        s.starts_with(|c: char| c.is_ascii_lowercase())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
    }

    #[test]
    fn every_text_is_there_and_is_one_line() {
        let all = operations();
        let line = |s: &str| {
            let plain = |c: char| (' '..='~').contains(&c) && c != '[' && c != ']';
            !s.is_empty() && s.len() <= 120 && s.chars().all(plain)
        };
        for o in &all {
            assert!(line(o.about), "{}: {:?}", o.name, o.about);
            assert!(o.name.split('.').count() == 2 && o.name.split('.').all(word));
            let mut names: Vec<&str> = o.args.iter().map(|a| a.name).collect();
            for a in &o.args {
                assert!(line(a.help), "{} {}: {:?}", o.name, a.name, a.help);
                assert!(word(a.name) && a.name != "help", "{} {}", o.name, a.name);
                assert!(!(a.kind == "bool" && a.required), "{} {}", o.name, a.name);
            }
            names.sort_unstable();
            names.dedup();
            assert_eq!(names.len(), o.args.len(), "{}", o.name);
        }
        for (n, _) in ABOUT {
            assert!(all.iter().any(|o| o.name == *n), "{n} is no operation");
        }
        assert_eq!(ABOUT.len(), all.len());
    }

    #[test]
    fn all_permissions_named_are_ones_there_are() {
        for o in operations() {
            for p in std::iter::once(&o.permission).chain(&o.or_permissions) {
                assert!(crate::permission::Permission::parse(p).is_ok(), "{p}");
            }
        }
    }
}
