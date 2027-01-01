//! The commands of `github` in the form of the 0.3 gateway: names, options, output and exit codes
//! are those of its `sgw-agent github …`, so that whoever is used to them sees no difference.
//! What is not here is made of the gateway's own description.

use std::collections::HashMap;

use serde_json::{Value, json};

use crate::api::{FAILED, Fail, USAGE, fail};
use crate::args::Args;
use crate::go::{Go, List, Part};
use crate::show::{self, at, int, raw};
use crate::{board, release, search, security, text, write};

/// Words, options and what it does.
pub const COMMANDS: [(&str, &str, &str); 14] = [
    (
        "pr view",
        "--number <N> [--json]",
        "Show one pull request: title, body, branches and the counts",
    ),
    (
        "pr list",
        "[--state open|closed|all] [--base <B>] [--labels a,b] [--assignee <LOGIN|none>] [--milestone <TITLE|none>] [--author <LOGIN>] [--review-requested <LOGIN|@TEAM>] [--draft|--no-draft] [--since <DATE>] [--sort updated] [--limit 20] [--after <CURSOR>|--all] [--json]",
        "List pull requests",
    ),
    (
        "pr comments",
        "--number <N> [--limit 30] [--offset <N>|--last <N>] [--json]",
        "Show everything said on a pull request: the conversation, the reviews and the comments on the diff",
    ),
    (
        "pr files",
        "--number <N> [--after <CURSOR>] [--json]",
        "Which files a pull request touches, and how much changed in each",
    ),
    (
        "pr diff",
        "--number <N> [--path <PATH>] [--window 400] [--before <LINE>] [--json]",
        "Read one file of the diff, with the line numbers a line comment is addressed by",
    ),
    (
        "pr status",
        "--number <N> [--json]",
        "Show the state of a pull request and its CI checks",
    ),
    (
        "pr tasks",
        "--number <N> [--comment-id <ID>]",
        "List the task-list boxes in a PR's description or one of its comments, with the id check --id takes",
    ),
    (
        "issue view",
        "--number <N> [--json]",
        "Show one issue: title, body, labels and assignees",
    ),
    (
        "issue list",
        "[--state open|closed|all] [--labels a,b] [--assignee <LOGIN|none>] [--milestone <TITLE|none>] [--author <LOGIN>] [--since <DATE>] [--sort updated] [--limit 20] [--after <CURSOR>|--all] [--json]",
        "List issues (pull requests are left to pr list)",
    ),
    (
        "issue comments",
        "--number <N> [--limit 30] [--offset <N>|--last <N>] [--json]",
        "Show the comments on an issue",
    ),
    (
        "issue tasks",
        "--number <N> [--comment-id <ID>]",
        "List the task-list boxes in an issue's body or one of its comments, with the id check --id takes",
    ),
    (
        "issue sub list",
        "--number <N> [--json]",
        "List every sub-issue of an issue",
    ),
    (
        "ci runs",
        "--ref <TAG|BRANCH|SHA>",
        "List workflow runs for a ref (tag / branch / SHA), e.g. the Docker Publish of a tag push",
    ),
    (
        "ci jobs",
        "--number <N> | --run-id <ID>",
        "List the jobs of a run (which failed, job_id). --number (latest run of the PR) or --run-id (from ci runs)",
    ),
];
pub const CI_LOG: (&str, &str, &str) = (
    "ci log",
    "--number <N> | --run-id <ID> | --job-id <ID> [--window 200] [--before <LINE>] [--json]",
    "Show a job log from the end. --before pages further back",
);
pub fn all() -> impl Iterator<Item = &'static (&'static str, &'static str, &'static str)> {
    COMMANDS
        .iter()
        .chain([&CI_LOG])
        .chain(&write::COMMANDS)
        .chain(&board::COMMANDS)
        .chain(&release::COMMANDS)
        .chain(&search::COMMANDS)
        .chain(&security::COMMANDS)
}

/// The operation that a command of 0.3's form stands or falls with.
pub fn op_of(own: &str) -> &'static str {
    match own {
        "pr view" | "pr tasks" => "pr.view",
        "pr list" => "pr.list",
        "pr files" | "pr diff" => "pr.files",
        "pr status" => "ci.checks",
        "pr create" => "pr.create",
        "pr reply" => "pr.reply",
        "pr review" => "pr.review",
        "pr resolve" => "pr.resolve",
        "pr unresolve" => "pr.unresolve",
        "pr merge" => "pr.merge",
        "pr close" | "pr reopen" | "pr update" => "pr.update",
        "pr draft" => "pr.draft",
        "pr ready" => "pr.ready",
        "pr request-review" => "pr.request_review",
        "pr comments" | "issue comments" => "issue.comments",
        "pr comment" | "issue comment" => "issue.comment",
        "pr comment-edit" | "issue comment-edit" => "issue.comment_edit",
        "pr comment-delete" | "issue comment-delete" => "issue.comment_delete",
        "pr check" | "issue check" => "issue.check",
        "issue view" | "issue tasks" => "issue.view",
        "issue list" => "issue.list",
        "issue create" => "issue.create",
        "issue update" | "issue close" | "issue reopen" | "issue milestone" | "pr milestone" => {
            "issue.update"
        }
        "issue label" => "issue.label",
        "issue unlabel" => "issue.unlabel",
        "issue assign" => "issue.assign",
        "issue unassign" => "issue.unassign",
        "issue sub list" => "issue.sub_issues",
        "issue sub add" => "issue.sub_issue_add",
        "issue sub remove" => "issue.sub_issue_remove",
        "ci runs" => "ci.runs",
        "ci jobs" => "ci.jobs",
        "ci log" => "ci.log",
        "ci dispatch" => "ci.dispatch",
        "ci rerun" => "ci.rerun",
        "ci cancel" => "ci.cancel",
        "milestone list" => "issue.milestones",
        "repo vocabulary" => "repo.labels",
        "project list" | "project summary" => "project.list",
        "project fields" => "project.fields",
        "project add-item" => "project.add_item",
        "project update-item" => "project.update_item",
        "project archive" => "project.archive",
        "project unarchive" => "project.unarchive",
        "release list" => "release.list",
        "release view" => "release.by_tag",
        "release create" => "release.create",
        "release edit" => "release.edit",
        "search" => "search.issues",
        "security alerts" => "security.alerts",
        "security view" => "security.alert",
        "security dismiss" | "security reopen" => "security.update",
        _ => "",
    }
}

/// Whether a command as the service names it is here under the name it had in 0.3.
pub fn has_own(described: &str) -> bool {
    let op = described.replace(' ', ".");
    // these have no command of their own: `pr comments` shows the first, the others are --inline
    let inline = ["pr.review_comments", "pr.comment_edit", "pr.comment_delete"];
    ["issue.tasks", "release.view"].contains(&op.as_str())
        || inline.contains(&op.as_str())
        || all().any(|c| op_of(c.0) == op)
}

/// Whether the 0.3 command says a refusal without "denied: ".
pub fn plain_refusal(words: &str) -> bool {
    let says = [
        "pr view",
        "pr list",
        "pr comments",
        "pr files",
        "pr diff",
        "pr status",
        "issue view",
        "issue list",
        "issue comments",
        "ci log",
        "milestone list",
    ];
    says.contains(&words) || words.starts_with("issue sub ")
}

const COMMENTS_MAX: u64 = 1000;
const RUNS_MAX: usize = 1000;

pub fn needed(args: &mut Args, name: &str) -> Result<u64, Fail> {
    match args.number(name)? {
        Some(n) => Ok(n),
        None => fail(USAGE, format!("--{name} is missing")),
    }
}

pub fn needed_text(args: &mut Args, name: &str) -> Result<String, Fail> {
    match args.text(name)? {
        Some(t) => Ok(t),
        None => fail(USAGE, format!("--{name} is missing")),
    }
}

/// None: no command of this module.
pub async fn run(go: &mut Go<'_, '_>, words: &str, args: &mut Args) -> Option<Result<(), Fail>> {
    Some(match words {
        "pr view" => pr_view(go, args).await,
        "pr list" => pr_list(go, args).await,
        "pr comments" => comments(go, args, true).await,
        "pr files" => pr_files(go, args).await,
        "pr diff" => pr_diff(go, args).await,
        "pr status" => pr_status(go, args).await,
        "issue view" => issue_view(go, args).await,
        "issue list" => issue_list(go, args).await,
        "issue comments" => comments(go, args, false).await,
        "pr tasks" | "issue tasks" => tasks(go, args).await,
        "issue sub list" => sub_list(go, args).await,
        "ci runs" => ci_runs(go, args).await,
        "ci jobs" => ci_jobs(go, args).await,
        "ci log" => ci_log(go, args).await,
        "milestone list" => milestones(go, args).await,
        "repo vocabulary" => vocabulary(go, args).await,
        w if w.starts_with("release ") => return release::run(go, words, args).await,
        w if w.starts_with("project ") => return board::run(go, words, args).await,
        "search" => return search::run(go, words, args).await,
        w if w.starts_with("security ") => return security::run(go, words, args).await,
        _ => return write::run(go, words, args).await,
    })
}

/// The labels, people and milestones there are, so that nobody has to guess.
async fn vocabulary(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    args.end()?;
    let mut lines = Vec::new();
    for (what, op, key) in [
        ("labels:    ", "repo.labels", "/name"),
        ("assignees: ", "repo.assignees", "/login"),
        ("milestones:", "issue.milestones", "/title"),
    ] {
        let said = match go.every(op, json!({})).await {
            // it is not the same as none: a label that exists would be made again
            Err(e) if e.status != 0 => format!("(not read: {})", text::line(&e.why)),
            Err(e) => return Err(e),
            Ok(all) if all.is_empty() => "(none)".into(),
            Ok(all) => all
                .iter()
                .map(|v| at(v, key))
                .collect::<Vec<_>>()
                .join(", "),
        };
        lines.push(format!("{what} {said}"));
    }
    go.out.say(lines.join("\n"))
}

async fn milestones(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let state = state(args)?;
    let part = Part::read(args, Some(30))?;
    args.end()?;
    let brief = |m: &Value| {
        json!({"number": int(m, "/number"), "title": raw(m, "/title"), "state": raw(m, "/state"), "due_on": m["due_on"].as_str(),
            "open_issues": int(m, "/open_issues"), "closed_issues": int(m, "/closed_issues"), "html_url": raw(m, "/html_url")})
    };
    let line = |m: &Value| {
        let due: String = at(m, "/due_on").chars().take(10).collect();
        let due = if due.is_empty() {
            due
        } else {
            format!(" due {due}")
        };
        format!(
            "{} [{}]{due}, {} open / {} closed",
            at(m, "/title"),
            at(m, "/state"),
            int(m, "/open_issues"),
            int(m, "/closed_issues")
        )
    };
    let list = List {
        op: "issue.milestones",
        fields: json!({"state": state}),
        keep: None,
        json: &brief,
        line: &line,
        none: format!("no {} milestones", text::line(&state)),
    };
    go.list(part, list, &|_, _, _| None).await
}

pub async fn pull(go: &Go<'_, '_>, number: u64) -> Result<Value, Fail> {
    let v = go.get("pr.view", json!({"number": number})).await?;
    if int(&v, "/number") != number || raw(&v, "/head/sha").is_empty() {
        return fail(
            FAILED,
            format!("the answer is not about pull request #{number}"),
        );
    }
    Ok(v)
}

fn one(go: &mut Go<'_, '_>, json: bool, v: &Value, text: String) -> Result<(), Fail> {
    if json {
        go.out.json(v)
    } else {
        go.out.say(text)
    }
}

async fn pr_view(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let (number, json) = (needed(args, "number")?, args.flag("json")?);
    args.end()?;
    let v = show::pull_json(&pull(go, number).await?);
    one(go, json, &v, show::pull(&v))
}

async fn issue_view(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let (number, json) = (needed(args, "number")?, args.flag("json")?);
    args.end()?;
    let v = go.get("issue.view", json!({"number": number})).await?;
    let repos = show::list(&go.description.rules, "/repos");
    let known = |r: &str| {
        repos
            .iter()
            .any(|x| raw(x, "/name").eq_ignore_ascii_case(r))
    };
    let v = show::issue_json(&v, known);
    one(go, json, &v, show::issue(&v, &go.repo))
}

/// What both lists are narrowed by.
struct Filter {
    labels: Vec<String>,
    assignee: Option<String>,
    author: Option<String>,
    milestone: Option<String>,
    since: Option<String>,
    sorted: bool,
}

impl Filter {
    fn read(args: &mut Args) -> Result<Filter, Fail> {
        let since = args.text("since")?;
        let bad = "since must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ";
        Ok(Filter {
            labels: args.list("labels")?,
            assignee: args.text("assignee")?,
            author: args.text("author")?,
            milestone: args.text("milestone")?,
            since: since
                .map(|s| show::since(&s).map_or_else(|| fail(FAILED, bad), Ok))
                .transpose()?,
            sorted: match args.text("sort")?.as_deref() {
                None => false,
                Some("updated") => true,
                Some(s) => return fail(USAGE, format!("--sort is updated, not {s:?}")),
            },
        })
    }

    fn shows_updated(&self) -> bool {
        self.sorted || self.since.is_some()
    }
}

/// The number of a milestone by its title.
pub async fn milestone(go: &Go<'_, '_>, title: &str) -> Result<u64, Fail> {
    let all = go
        .every("issue.milestones", json!({"state": "all"}))
        .await?;
    match all.iter().find(|m| raw(m, "/title") == title) {
        Some(m) => Ok(int(m, "/number")),
        None => fail(
            FAILED,
            format!(
                "{} has no milestone titled {title:?}; sekimore github milestone list --state all shows them",
                go.repo
            ),
        ),
    }
}

fn state(args: &mut Args) -> Result<String, Fail> {
    Ok(args.text("state")?.unwrap_or_else(|| "open".into()))
}

async fn pr_list(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let (state, base) = (state(args)?, args.text("base")?);
    let f = Filter::read(args)?;
    let asked = args.text("review-requested")?;
    let draft = match (args.flag("draft")?, args.flag("no-draft")?) {
        (true, true) => return fail(USAGE, "--draft does not go with --no-draft"),
        (true, _) => Some(true),
        (_, true) => Some(false),
        _ => None,
    };
    let part = Part::read(args, Some(20))?;
    args.end()?;
    let mut fields = json!({"state": state});
    if let Some(b) = base {
        fields["base"] = b.into();
    }
    if f.sorted {
        fields["sort"] = "updated".into();
        fields["direction"] = "desc".into();
    }
    // the forge narrows this list by state and base only
    let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    let has = |list: &Value, x: &str| {
        show::list(list, "")
            .iter()
            .filter_map(Value::as_str)
            .any(|l| same(l, x))
    };
    let keep = |v: &Value| {
        let v = show::pull_brief(v);
        f.labels.iter().all(|l| has(&v["labels"], l))
            && f.assignee.as_deref().is_none_or(|a| {
                if a == "none" {
                    v["assignees"] == json!([])
                } else {
                    has(&v["assignees"], a)
                }
            })
            && f.author
                .as_deref()
                .is_none_or(|a| same(raw(&v, "/author"), a))
            && f.milestone.as_deref().is_none_or(|m| {
                if m == "none" {
                    v["milestone"].is_null()
                } else {
                    v["milestone"] == m
                }
            })
            && f.since
                .as_deref()
                .is_none_or(|s| raw(&v, "/updated_at") >= s)
            && asked
                .as_deref()
                .is_none_or(|a| has(&v["requested_reviewers"], a))
            && draft.is_none_or(|d| v["draft"] == d)
    };
    let filtered = !f.labels.is_empty()
        || f.assignee.is_some()
        || f.author.is_some()
        || f.milestone.is_some()
        || f.since.is_some()
        || asked.is_some()
        || draft.is_some();
    let line = |v: &Value| show::pull_line(v, f.shows_updated());
    let list = List {
        op: "pr.list",
        fields,
        keep: if filtered { Some(&keep) } else { None },
        json: &show::pull_brief,
        line: &line,
        none: format!("no {} pull requests", text::line(&state)),
    };
    go.list(part, list, &|_, _, _| None).await
}

async fn issue_list(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let state = state(args)?;
    let f = Filter::read(args)?;
    let part = Part::read(args, Some(20))?;
    args.end()?;
    let mut fields = json!({"state": state});
    if !f.labels.is_empty() {
        fields["labels"] = f.labels.join(",").into();
    }
    for (k, v) in [
        ("assignee", &f.assignee),
        ("creator", &f.author),
        ("since", &f.since),
    ] {
        if let Some(v) = v {
            fields[k] = v.as_str().into();
        }
    }
    match f.milestone.as_deref() {
        None => {}
        Some("none") => fields["milestone"] = "none".into(),
        Some(title) => fields["milestone"] = milestone(go, title).await?.to_string().into(),
    }
    if f.sorted {
        fields["sort"] = "updated".into();
        fields["direction"] = "desc".into();
    }
    let line = |v: &Value| show::issue_line(v, f.shows_updated());
    let list = List {
        op: "issue.list",
        fields,
        keep: Some(&|v: &Value| !v["pull_request"].is_object()),
        json: &show::issue_brief,
        line: &line,
        none: format!("no {} issues", text::line(&state)),
    };
    go.list(part, list, &|_, _, _| None).await
}

/// What is read of each of the lists a discussion is in.
#[derive(Clone, Copy)]
enum Window {
    Oldest { offset: u64, count: u64 },
    Newest(u64),
}

impl Window {
    fn read(args: &mut Args) -> Result<Window, Fail> {
        let (limit, last, offset) = (
            args.number("limit")?,
            args.number("last")?,
            args.number("offset")?,
        );
        match (limit, last, offset) {
            (_, Some(0), _) => fail(USAGE, "--last is a number from 1 on"),
            (None, Some(n), None) => Ok(Window::Newest(n.min(COMMENTS_MAX))),
            (_, Some(_), _) => fail(USAGE, "--last does not go with --limit or --offset"),
            (_, None, offset) => Ok(Window::Oldest {
                offset: offset.unwrap_or(0),
                count: limit.filter(|n| *n > 0).unwrap_or(30).min(COMMENTS_MAX),
            }),
        }
    }

    /// The items of the window, and whether there are more.
    async fn of(self, go: &Go<'_, '_>, op: &str, number: u64) -> Result<(Vec<Value>, bool), Fail> {
        let fields = json!({"number": number});
        match self {
            Window::Oldest { offset, count } => {
                let (offset, count) = (offset as usize, count as usize);
                let all = go
                    .first(op, fields, offset.saturating_add(count + 1))
                    .await?;
                let more = all.len() > offset.saturating_add(count);
                Ok((all.into_iter().skip(offset).take(count).collect(), more))
            }
            Window::Newest(n) => {
                let mut all = go.every(op, fields).await?;
                let older = all.len().saturating_sub(n as usize);
                Ok((all.split_off(older), older > 0))
            }
        }
    }

    fn more(self) -> String {
        const MAX: u64 = COMMENTS_MAX;
        match self {
            Window::Oldest {
                offset: 0,
                count: n,
            } if n < MAX => format!(
                "\n\n(more on GitHub: this is the oldest {n} of each kind; read further with --limit, up to {MAX})\n(the next {n} of each kind: --offset {n})"
            ),
            Window::Oldest {
                offset: 0,
                count: n,
            } => {
                format!(
                    "\n\n(more on GitHub: this is the oldest {n} of each kind; the next {n}: --offset {n})"
                )
            }
            Window::Oldest { offset, count } => format!(
                "\n\n(more on GitHub: these are {count} of each kind after the oldest {offset}; the next {count}: --offset {})",
                offset.saturating_add(count)
            ),
            Window::Newest(n) if n < MAX => {
                format!(
                    "\n\n(more on GitHub: this is the newest {n} of each kind; read further with --last, up to {MAX})"
                )
            }
            Window::Newest(n) => format!(
                "\n\n(more on GitHub: this is the newest {n} of each kind; the older ones, from the oldest on: --limit {n}, then --offset {n} and so on)"
            ),
        }
    }
}

async fn comments(go: &mut Go<'_, '_>, args: &mut Args, pr: bool) -> Result<(), Fail> {
    let (number, window, json) = (
        needed(args, "number")?,
        Window::read(args)?,
        args.flag("json")?,
    );
    args.end()?;
    let kinds = [
        ("issue.comments", "comment"),
        ("pr.reviews", "review"),
        ("pr.review_comments", "inline"),
    ];
    let (mut all, mut more) = (Vec::new(), false);
    for (op, kind) in &kinds[..if pr { 3 } else { 1 }] {
        let (items, m) = window.of(go, op, number).await?;
        more |= m;
        all.extend(items.iter().map(|v| show::comment_json(v, kind)));
    }
    if all.iter().any(|c| c["kind"] == "inline") {
        let mut threads = HashMap::new();
        for t in go.every("pr.threads", json!({"number": number})).await? {
            let of = (raw(&t, "/id").to_string(), t["isResolved"] == true);
            for c in show::list(&t, "/comments/nodes") {
                threads.insert(int(c, "/databaseId"), of.clone());
            }
        }
        show::join_threads(&mut all, &threads);
    }
    all.sort_by(|a, b| raw(a, "/created_at").cmp(raw(b, "/created_at")));
    if json {
        go.out.json(&Value::Array(all))?;
        if more {
            let (end, n) = match window {
                Window::Oldest { count, .. } => ("oldest", count),
                Window::Newest(n) => ("newest", n),
            };
            go.out.note(format!(
                "sekimore: more on GitHub: this is the {end} {n} of each kind"
            ));
        }
        return Ok(());
    }
    let mut text = if all.is_empty() {
        format!(
            "no comments on {} #{number}",
            if pr { "PR" } else { "issue" }
        )
    } else {
        show::comments(&all)
    };
    if more {
        text += &window.more();
    }
    go.out.say(text)
}

async fn pr_files(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let number = needed(args, "number")?;
    let part = Part::read(args, None)?;
    args.end()?;
    let list = List {
        op: "pr.files",
        fields: json!({"number": number}),
        keep: None,
        json: &show::file_json,
        line: &show::file_line,
        none: format!("PR #{number} touches no files"),
    };
    let tail = |files: &[Value], more: bool, _: Option<u64>| {
        let sum = |p| files.iter().map(|f| int(f, p)).sum::<u64>();
        Some(format!(
            "{}{} files, +{} -{}. sekimore github pr diff --number {number} --path <path>",
            files.len(),
            if more { "+" } else { "" },
            sum("/additions"),
            sum("/deletions")
        ))
    };
    go.list(part, list, &tail).await
}

async fn pr_diff(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let (number, path) = (needed(args, "number")?, args.text("path")?);
    let window = args.number("window")?.unwrap_or(400).clamp(1, 2000) as usize;
    let from = args.number("before")?.unwrap_or(0) as usize;
    let json = args.flag("json")?;
    args.end()?;
    let files = go.every("pr.files", json!({"number": number})).await?;
    if files.is_empty() {
        return fail(FAILED, format!("pull request #{number} touches no files"));
    }
    let wanted = |f: &Value| path.as_deref().is_none_or(|p| raw(f, "/filename") == p);
    let Some(i) = files.iter().position(wanted) else {
        let path = path.unwrap_or_default();
        return fail(
            FAILED,
            format!(
                "#{number} does not touch {path}; sekimore github pr files --number {number} lists what it does"
            ),
        );
    };
    let lines = files[i]["patch"]
        .as_str()
        .map(show::patch)
        .unwrap_or_default();
    let start = from.min(lines.len());
    let end = start.saturating_add(window).min(lines.len());
    let mut v = show::file_json(&files[i]);
    v["lines"] = lines[start..end].into();
    v["total_lines"] = lines.len().into();
    v["start"] = start.into();
    v["end"] = end.into();
    v["has_more_after"] = (end < lines.len()).into();
    v["file_index"] = (i + 1).into();
    v["file_count"] = files.len().into();
    let next = files.get(i + 1).map(|f| raw(f, "/filename"));
    if let Some(n) = next {
        v["next_path"] = n.into();
    }
    if json {
        return go.out.json(&v);
    }
    let path = at(&v, "/path");
    go.out.note(format!(
        "== {path}  {}  +{} -{}  (file {}/{})",
        at(&v, "/status"),
        int(&v, "/additions"),
        int(&v, "/deletions"),
        i + 1,
        files.len()
    ));
    if v["no_patch"].is_string() {
        go.out.note(format!("-- {}", at(&v, "/no_patch")));
    }
    for l in &lines[start..end] {
        go.out.say(show::patch_line(l))?;
    }
    let diff = format!("sekimore github pr diff --number {number} --path");
    if end < lines.len() {
        let word = quoted(raw(&v, "/path"));
        go.out.note(format!(
            "-- more of {path}. next: {diff} {word} --before {end}"
        ));
    } else if let Some(n) = next {
        go.out.note(format!("-- next file: {diff} {}", quoted(n)));
    }
    Ok(())
}

async fn pr_status(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let (number, json) = (needed(args, "number")?, args.flag("json")?);
    args.end()?;
    let v = pull(go, number).await?;
    let sha = raw(&v, "/head/sha");
    let mut checks = Vec::new();
    for (op, status) in [("ci.checks", false), ("ci.statuses", true)] {
        let all = go.every(op, json!({"ref": sha})).await?;
        checks.extend(all.iter().map(|c| show::check_json(c, status)));
    }
    let v = json!({
        "number": number, "head_sha": sha, "state": raw(&v, "/state"), "merged": v["merged"] == true,
        "mergeable": v["mergeable"].as_bool(), "rollup": show::rollup(&checks), "checks": checks,
    });
    one(go, json, &v, show::status(&v))
}

async fn tasks(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let (number, comment) = (needed(args, "number")?, args.number("comment-id")?);
    if args.flag("inline")? {
        return fail(
            FAILED,
            "this gateway has no task lists of comments on the diff (--inline)",
        );
    }
    args.end()?;
    let (mut fields, mut place) = (json!({"number": number}), format!("#{number}"));
    if let Some(c) = comment {
        fields["comment_id"] = c.into();
        place = format!("comment {c} on #{number}");
    }
    let v = go.get("issue.tasks", fields).await?;
    let all: Vec<String> = show::list(&v, "/tasks").iter().map(show::task).collect();
    go.out.say(if all.is_empty() {
        format!("no task-list boxes in {place}")
    } else {
        all.join("\n")
    })
}

async fn sub_list(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let (number, json) = (needed(args, "number")?, args.flag("json")?);
    args.end()?;
    let all = go
        .every("issue.sub_issues", json!({"number": number}))
        .await?;
    let (hidden, shown): (Vec<&Value>, Vec<&Value>) = all.iter().partition(|v| v["hidden"] == true);
    let brief = |v: &Value| {
        let repo = show::issue_ref(raw(v, "/repository_url")).map_or(String::new(), |r| r.0);
        json!({"number": int(v, "/number"), "title": raw(v, "/title"), "state": raw(v, "/state"), "repository": repo, "html_url": raw(v, "/html_url")})
    };
    let shown: Vec<Value> = shown.into_iter().map(brief).collect();
    if json {
        return go
            .out
            .json(&json!({"sub_issues": shown, "hidden": hidden.len()}));
    }
    let line = |s: &Value| {
        let name = show::issue_name(&go.repo, raw(s, "/repository"), int(s, "/number"));
        format!("{name} [{}] {}", at(s, "/state"), at(s, "/title"))
    };
    let mut lines: Vec<String> = shown.iter().map(line).collect();
    if !hidden.is_empty() {
        lines.push(format!(
            "{} more in repositories this project cannot read, not shown",
            hidden.len()
        ));
    }
    if lines.is_empty() {
        lines.push(format!("#{number} has no sub-issues"));
    }
    go.out.say(lines.join("\n"))
}

/// Newest first. The forge gives no more than the newest 1000, which is said and is no failure.
async fn runs(go: &mut Go<'_, '_>, fields: Value) -> Result<Vec<Value>, Fail> {
    let (all, total) = go.up_to("ci.runs", fields, RUNS_MAX).await?;
    if let Some(t) = total.filter(|t| *t > all.len() as u64) {
        go.out.note(format!(
            "sekimore: there are {t} runs; these are the newest {}",
            all.len()
        ));
    }
    let mut all: Vec<Value> = all
        .iter()
        .map(|r| {
            show::ci_json(
                r,
                &[
                    "name",
                    "event",
                    "status",
                    "conclusion",
                    "head_sha",
                    "created_at",
                ],
            )
        })
        .collect();
    all.sort_by(|a, b| raw(b, "/created_at").cmp(raw(a, "/created_at")));
    Ok(all)
}

async fn ci_runs(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let Some(r) = args.text("ref")? else {
        return fail(USAGE, "--ref is missing");
    };
    args.end()?;
    let commit = r.len() == 40 && r.bytes().all(|b| b.is_ascii_hexdigit());
    let field = if commit { "head_sha" } else { "ref" };
    if !go.takes("ci.runs", field) {
        return fail(
            FAILED,
            "this gateway finds runs by the whole id of a commit only: --ref $(git rev-parse <ref>^{commit})",
        );
    }
    let mut fields = json!({});
    fields[field] = r.as_str().into();
    let all = runs(go, fields).await?;
    let line = |r: &Value| {
        format!(
            "{} [{}] event={} run_id={} {}",
            at(r, "/name"),
            show::outcome(r),
            at(r, "/event"),
            int(r, "/id"),
            at(r, "/created_at")
        )
    };
    let lines: Vec<String> = all.iter().map(line).collect();
    go.out.say(if lines.is_empty() {
        format!("no workflow runs for ref {}", text::line(&r))
    } else {
        lines.join("\n")
    })
}

/// The jobs of a run, or those of the newest run of each workflow for a pull request's commit.
async fn jobs(
    go: &mut Go<'_, '_>,
    number: Option<u64>,
    run: Option<u64>,
) -> Result<Vec<Value>, Fail> {
    let mut of: Vec<(u64, String)> = Vec::new();
    match (number, run) {
        (_, Some(r)) => of.push((r, String::new())),
        (n, None) => {
            let v = pull(go, n.unwrap_or(0)).await?;
            for r in runs(go, json!({"head_sha": raw(&v, "/head/sha")})).await? {
                let name = raw(&r, "/name");
                if !of.iter().any(|x| x.1 == name) {
                    of.push((int(&r, "/id"), name.into()));
                }
            }
        }
    }
    let mut out = Vec::new();
    for (id, workflow) in of {
        for j in go.every("ci.jobs", json!({"id": id})).await? {
            let mut j = show::ci_json(&j, &["name", "status", "conclusion"]);
            if !workflow.is_empty() {
                j["name"] = format!("{workflow} / {}", raw(&j, "/name")).into();
            }
            out.push(j);
        }
    }
    Ok(out)
}

async fn ci_jobs(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let (number, run) = (args.number("number")?, args.number("run-id")?);
    args.end()?;
    if number.is_none() && run.is_none() {
        return fail(USAGE, "ci jobs needs --number <pr> or --run-id <run>");
    }
    let all = jobs(go, number, run).await?;
    let line = |j: &Value| {
        format!(
            "{} [{}] job_id={}",
            at(j, "/name"),
            show::outcome(j),
            int(j, "/id")
        )
    };
    let lines: Vec<String> = all.iter().map(line).collect();
    go.out.say(if lines.is_empty() {
        "no CI jobs for this PR".into()
    } else {
        lines.join("\n")
    })
}

async fn ci_log(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let (number, run, job) = (
        args.number("number")?,
        args.number("run-id")?,
        args.number("job-id")?,
    );
    let window = args.number("window")?.unwrap_or(200).clamp(1, 2000) as usize;
    let (before, json) = (args.number("before")?, args.flag("json")?);
    args.end()?;
    let job = match (number, run, job) {
        (_, _, Some(id)) => json!({"id": id}),
        (None, None, None) => return fail(FAILED, "number, run_id or job_id is required"),
        _ => {
            let all = jobs(go, number, run).await?;
            let failed = all
                .iter()
                .find(|j| j["conclusion"] == "failure")
                .or(all.last());
            match failed {
                Some(j) => j.clone(),
                None => return fail(FAILED, "no CI jobs for this PR"),
            }
        }
    };
    let id = int(&job, "/id");
    let log = go.body("ci.log", json!({"id": id})).await?;
    let lines: Vec<&str> = log.lines().collect();
    let end = before.map_or(lines.len(), |b| (b as usize).min(lines.len()));
    let start = end.saturating_sub(window);
    if json {
        return go.out.json(&json!({
            "job_id": id, "job_name": raw(&job, "/name"), "conclusion": raw(&job, "/conclusion"), "total_lines": lines.len(),
            "start": start, "end": end, "lines": lines[start..end], "has_more_before": start > 0,
        }));
    }
    let name = match at(&job, "/name") {
        n if n.is_empty() => format!("job {id}"),
        n => format!("{n} [{}]", at(&job, "/conclusion")),
    };
    go.out
        .note(format!("== {name} lines {start}..{end} / {}", lines.len()));
    for l in &lines[start..end] {
        go.out.say(text::block(l))?;
    }
    if start > 0 {
        go.out.note(format!("-- more above. next: sekimore github ci log --job-id {id} --before {start} --window <n>"));
    }
    Ok(())
}

/// A path of somebody else's as one word of a shell: an AI agent copies the line.
fn quoted(s: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_./+@".contains(&b);
    if s.bytes().all(plain) {
        s.into()
    } else {
        format!("'{}'", text::line(s).replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_path_stays_one_word_of_a_shell() {
        assert_eq!(quoted("src/a-b.rs"), "src/a-b.rs");
        assert_eq!(quoted("a; rm x"), "'a; rm x'");
        assert_eq!(quoted("$(x)'`y`\n"), "'$(x)'\\''`y`\\n'");
    }

    #[test]
    fn every_command_of_0_3_has_an_operation_of_the_service() {
        let v: Value = serde_json::from_str(include_str!("../tests/github.json")).unwrap();
        let ops: Vec<String> = v["commands"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| raw(c, "/name").replace(' ', "."))
            .collect();
        for c in all() {
            assert!(ops.iter().any(|o| o == op_of(c.0)), "{}", c.0);
        }
    }
}
