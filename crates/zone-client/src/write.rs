//! The commands of `github` that change something, in the form of the 0.3 gateway.

use serde_json::{Value, json};

use crate::api::{FAILED, Fail, MAYBE_DONE, USAGE, fail};
use crate::args::{Args, commas, pair};
use crate::github::{milestone, needed, needed_text, pull};
use crate::go::{Go, object};
use crate::show::{self, at, int, raw};
use crate::text::line;

const TASK: &str = "--number <N> [--comment-id <ID>] --match <TEXT> [--under <HEADING>] [--parent <ITEM>] | --id <ID> [--uncheck]";
const SUB: &str = "--number <PARENT> --sub <N|ORG/REPO#N>[,…]";
const SET_MILESTONE: &str = "--number <N> --milestone <TITLE> | --clear";

/// Words, options and what it does.
pub const COMMANDS: [(&str, &str, &str); 37] = [
    (
        "pr create",
        "--head <BRANCH> --base <BRANCH> --title <TEXT> [--body <TEXT>] [--draft]",
        "Open a pull request",
    ),
    (
        "pr comment",
        "--number <N> --body <TEXT>",
        "Comment on a pull request",
    ),
    (
        "pr comment-edit",
        "--number <N> --comment-id <ID> --body <TEXT> [--inline]",
        "Rewrite a comment of your own",
    ),
    (
        "pr comment-delete",
        "--number <N> --comment-id <ID> [--inline]",
        "Delete a comment of your own",
    ),
    (
        "pr reply",
        "--number <N> --comment-id <ID> --body <TEXT>",
        "Answer a comment on the diff, in its conversation",
    ),
    (
        "pr review",
        "--number <N> [--event COMMENT|APPROVE|REQUEST_CHANGES] [--body <TEXT>] [--comment <PATH:LINE:BODY>]… [--comments-file <FILE>]",
        "Send a review, with comments on lines of the diff",
    ),
    (
        "pr resolve",
        "--number <N> --thread-id <ID>",
        "Settle a review conversation (pr comments shows the id)",
    ),
    (
        "pr unresolve",
        "--number <N> --thread-id <ID>",
        "Open a settled review conversation again",
    ),
    (
        "pr merge",
        "--number <N> [--method merge|squash|rebase] [--title <TEXT>] [--message <TEXT>] [--delete-branch] [--sha <COMMIT>]",
        "Merge a pull request at the commit --sha names, or without it at its present head",
    ),
    (
        "pr close",
        "--number <N>",
        "Close a pull request without merging it",
    ),
    ("pr reopen", "--number <N>", "Reopen a closed pull request"),
    (
        "pr draft",
        "--number <N>",
        "Turn a pull request into a draft",
    ),
    (
        "pr ready",
        "--number <N>",
        "Mark a draft as ready for review",
    ),
    (
        "pr update",
        "--number <N> [--title <TEXT>] [--body <TEXT>] [--base <BRANCH>]",
        "Change the title, the text or the base of a pull request",
    ),
    (
        "pr request-review",
        "--number <N> [--reviewers a,b] [--teams x,y]",
        "Ask people or teams to review",
    ),
    ("pr check", TASK, "Tick a task-list box (or untick it)"),
    (
        "pr milestone",
        SET_MILESTONE,
        "Put a pull request in a milestone, or take it out",
    ),
    (
        "issue create",
        "--title <TEXT> [--body <TEXT>] [--labels a,b] [--parent <N|ORG/REPO#N>]",
        "Open an issue",
    ),
    (
        "issue comment",
        "--number <N> --body <TEXT>",
        "Comment on an issue",
    ),
    (
        "issue comment-edit",
        "--number <N> --comment-id <ID> --body <TEXT>",
        "Rewrite a comment of your own",
    ),
    (
        "issue comment-delete",
        "--number <N> --comment-id <ID>",
        "Delete a comment of your own",
    ),
    (
        "issue update",
        "--number <N> [--title <TEXT>] [--body <TEXT>]",
        "Change the title or the text of an issue",
    ),
    ("issue close", "--number <N>", "Close an issue"),
    ("issue reopen", "--number <N>", "Reopen an issue"),
    ("issue label", "--number <N> --labels a,b", "Add labels"),
    (
        "issue unlabel",
        "--number <N> --labels a,b",
        "Remove labels",
    ),
    (
        "issue assign",
        "--number <N> --assignees a,b",
        "Assign people",
    ),
    (
        "issue unassign",
        "--number <N> --assignees a,b",
        "Take people off",
    ),
    ("issue check", TASK, "Tick a task-list box (or untick it)"),
    (
        "issue milestone",
        SET_MILESTONE,
        "Put an issue in a milestone, or take it out",
    ),
    ("issue sub add", SUB, "Make issues sub-issues of an issue"),
    (
        "issue sub remove",
        SUB,
        "Take issues out of the sub-issues of an issue",
    ),
    (
        "ci dispatch",
        "--workflow <FILE> --ref <REF> [--input <KEY=VALUE>]…",
        "Start a workflow that has workflow_dispatch. An --input KEY= is sent, empty",
    ),
    (
        "ci rerun",
        "--run-id <ID> [--all]",
        "Run the failed jobs of a run again, or every job",
    ),
    ("ci cancel", "--run-id <ID>", "Cancel a run"),
    (
        "milestone list",
        "[--state open|closed|all] [--limit 30] [--after <CURSOR>|--all] [--json]",
        "List the milestones: title, state, due date, open and closed counts",
    ),
    (
        "repo vocabulary",
        "",
        "The labels and the people that can be assigned",
    ),
];

/// A command that is an operation, and what it says when it is done.
struct Do {
    op: &'static str,
    fields: Value,
    said: String,
}

fn done(op: &'static str, fields: Value, said: impl Into<String>) -> Result<Do, Fail> {
    let said = said.into();
    Ok(Do { op, fields, said })
}

/// None: no command of this module.
pub async fn run(go: &mut Go<'_, '_>, words: &str, args: &mut Args) -> Option<Result<(), Fail>> {
    Some(match words {
        "pr create" => pr_create(go, args).await,
        "pr reply" => pr_reply(go, args).await,
        "pr merge" => pr_merge(go, args).await,
        "pr check" | "issue check" => check(go, args, words).await,
        "issue create" => issue_create(go, args).await,
        "issue unlabel" => unlabel(go, args).await,
        "issue sub add" => sub(go, args, true).await,
        "issue sub remove" => sub(go, args, false).await,
        "pr milestone" | "issue milestone" => set_milestone(go, args).await,
        _ => match simple(words, args) {
            Ok(None) => return None,
            Ok(Some(d)) => change(go, args, d).await,
            Err(e) => Err(e),
        },
    })
}

/// Does it and says so. Nothing is sent when an option is left over.
async fn change(go: &mut Go<'_, '_>, args: &Args, d: Do) -> Result<(), Fail> {
    args.end()?;
    go.send(d.op, d.fields).await?;
    go.out.say(d.said)
}

fn simple(words: &str, args: &mut Args) -> Result<Option<Do>, Fail> {
    let n = if words.starts_with("ci ") {
        0
    } else {
        needed_if_known(words, args)?
    };
    let mut body = || needed_text(args, "body");
    Ok(Some(match words {
        "pr comment" | "issue comment" => {
            done("issue.comment", json!({"number": n, "body": body()?}), "ok")?
        }
        "pr comment-edit" | "issue comment-edit" => {
            let body = body()?;
            let id = needed(args, "comment-id")?;
            if args.flag("inline")? {
                done("pr.comment_edit", json!({"id": id, "body": body}), "ok")?
            } else {
                done("issue.comment_edit", json!({"id": id, "body": body}), "ok")?
            }
        }
        "pr comment-delete" | "issue comment-delete" => {
            let id = needed(args, "comment-id")?;
            if args.flag("inline")? {
                done("pr.comment_delete", json!({"id": id}), "ok")?
            } else {
                done("issue.comment_delete", json!({"id": id}), "ok")?
            }
        }
        "pr review" => {
            let mut fields = json!({"number": n, "event": args.text("event")?.unwrap_or_else(|| "COMMENT".into())});
            if let Some(b) = args.loose("body")?.filter(|b| !b.is_empty()) {
                fields["body"] = b.into();
            }
            let comments = review_comments(args)?;
            let approves = raw(&fields, "/event").eq_ignore_ascii_case("APPROVE");
            if comments.is_empty() && fields["body"].is_null() && !approves {
                return fail(
                    USAGE,
                    "pr review needs --body, --comment or --comments-file",
                );
            }
            if !comments.is_empty() {
                fields["comments"] = comments.into();
            }
            done("pr.review", fields, "ok")?
        }
        "pr resolve" | "pr unresolve" => {
            let id = needed_text(args, "thread-id")?;
            let id = id.trim();
            let (op, what) = if words == "pr resolve" {
                ("pr.resolve", "resolved")
            } else {
                ("pr.unresolve", "unresolved")
            };
            done(
                op,
                json!({"number": n, "thread_id": id}),
                format!("{what} {} on #{n}", line(id)),
            )?
        }
        "pr close" => done("pr.update", json!({"number": n, "state": "closed"}), "ok")?,
        "pr reopen" => done(
            "pr.update",
            json!({"number": n, "state": "open"}),
            format!("reopened #{n}"),
        )?,
        "pr draft" => done(
            "pr.draft",
            json!({"number": n}),
            format!("PR #{n} is now a draft"),
        )?,
        "pr ready" => done(
            "pr.ready",
            json!({"number": n}),
            format!("PR #{n} is now ready for review"),
        )?,
        "pr update" | "issue update" => {
            let keys: &[&str] = if words == "pr update" {
                &["title", "body", "base"]
            } else {
                &["title", "body"]
            };
            let mut fields = json!({"number": n});
            for k in keys {
                if let Some(v) = args.text(k)? {
                    fields[*k] = v.into();
                }
            }
            if fields.as_object().is_none_or(|o| o.len() == 1) {
                let base = if words == "pr update" {
                    "--title, --body or --base"
                } else {
                    "--title or --body"
                };
                return fail(USAGE, format!("{words} needs {base}"));
            }
            done(
                if words == "pr update" {
                    "pr.update"
                } else {
                    "issue.update"
                },
                fields,
                format!("updated #{n}"),
            )?
        }
        "pr request-review" => {
            let people = args.list("reviewers")?;
            let teams = args.list("teams")?;
            if people.is_empty() && teams.is_empty() {
                return fail(USAGE, "pr request-review needs --reviewers or --teams");
            }
            let mut who = people.clone();
            who.extend(teams.iter().map(|t| format!("@{t}")));
            let said = format!("requested review on #{n} from {}", line(&who.join(", ")));
            done(
                "pr.request_review",
                json!({"number": n, "reviewers": people, "team_reviewers": teams}),
                said,
            )?
        }
        "issue close" => done(
            "issue.update",
            json!({"number": n, "state": "closed"}),
            "ok",
        )?,
        "issue reopen" => done(
            "issue.update",
            json!({"number": n, "state": "open"}),
            format!("reopened #{n}"),
        )?,
        "issue label" => done(
            "issue.label",
            json!({"number": n, "labels": some(args, "labels")?}),
            "ok",
        )?,
        "issue assign" => done(
            "issue.assign",
            json!({"number": n, "assignees": some(args, "assignees")?}),
            "ok",
        )?,
        "issue unassign" => {
            let who = some(args, "assignees")?;
            let said = format!("unassigned {} from #{n}", line(&who.join(", ")));
            done(
                "issue.unassign",
                json!({"number": n, "assignees": who}),
                said,
            )?
        }
        "ci dispatch" => {
            let (workflow, r) = (needed_text(args, "workflow")?, needed_text(args, "ref")?);
            let mut fields = json!({"workflow": workflow, "ref": r});
            let all = args.all("input")?;
            if !all.is_empty() {
                fields["inputs"] = all
                    .iter()
                    .map(|t| pair("input", t))
                    .collect::<Result<Value, _>>()?;
            }
            let (workflow, r) = (line(&workflow), line(&r));
            done(
                "ci.dispatch",
                fields,
                format!("dispatched {workflow} on {r}; find the run with `ci runs --ref {r}`"),
            )?
        }
        "ci rerun" => {
            let id = needed(args, "run-id")?;
            let (op, what) = if args.flag("all")? {
                ("ci.rerun", "every job")
            } else {
                ("ci.rerun_failed", "the failed jobs")
            };
            done(
                op,
                json!({"id": id}),
                format!("re-running {what} of run {id}"),
            )?
        }
        "ci cancel" => {
            let id = needed(args, "run-id")?;
            done(
                "ci.cancel",
                json!({"id": id}),
                format!("cancelled run {id}"),
            )?
        }
        _ => return Ok(None),
    }))
}

/// `--number`, for a command of this module only: another one has mistakes of its own.
fn needed_if_known(words: &str, args: &mut Args) -> Result<u64, Fail> {
    let mine = COMMANDS
        .iter()
        .any(|c| c.0 == words && c.1.starts_with("--number"));
    if mine { needed(args, "number") } else { Ok(0) }
}

/// A list with commas that has something in it.
fn some(args: &mut Args, name: &str) -> Result<Vec<String>, Fail> {
    commas(name, &needed_text(args, name)?)
}

/// `path:line:body` or `path:start-end:body`. The body may have colons.
fn review_comment(s: &str) -> Result<Value, String> {
    let form = || format!("expected path:line:body, got {s:?}");
    let (path, rest) = s.split_once(':').ok_or_else(form)?;
    let (lines, body) = rest.split_once(':').ok_or_else(form)?;
    let number = |n: &str| match n.parse::<u64>() {
        Ok(0) => Err(format!("line 0 does not exist, in {s:?}")),
        Ok(n) => Ok(n),
        Err(_) => Err(format!("line {n:?} is not a number, in {s:?}")),
    };
    let (start, end) = lines.split_once('-').unwrap_or((lines, lines));
    let (start, end) = (number(start)?, number(end)?);
    if start > end {
        return Err(format!(
            "line range {lines:?} ends before it starts, in {s:?}"
        ));
    }
    if path.is_empty() {
        return Err(format!("no path in {s:?}"));
    }
    if body.trim().is_empty() {
        return Err(format!("no comment body in {s:?}"));
    }
    let mut v = json!({"path": path, "line": end, "body": body});
    if start < end {
        v["start_line"] = start.into();
    }
    Ok(v)
}

fn review_comments(args: &mut Args) -> Result<Vec<Value>, Fail> {
    let mut all = Vec::new();
    for c in args.all("comment")? {
        if c.trim().is_empty() {
            return fail(USAGE, "--comment is empty: give it a value or leave it out");
        }
        all.push(review_comment(&c).or_else(|e| fail(FAILED, e))?);
    }
    if let Some(path) = args.text("comments-file")? {
        let text = std::fs::read_to_string(&path)
            .or_else(|e| fail(FAILED, format!("reading {path}: {e}")))?;
        // the gateway takes no larger request
        if text.len() > 1 << 20 {
            return fail(FAILED, format!("{path} is larger than 1 MiB"));
        }
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let known = ["path", "line", "body", "start_line"];
        let keys = |c: &Value| {
            c.as_object()
                .into_iter()
                .flat_map(|o| o.keys().cloned())
                .collect::<Vec<_>>()
        };
        let other = v.as_array().into_iter().flatten().flat_map(keys);
        if let Some(k) = other.into_iter().find(|k| !known.contains(&k.as_str())) {
            return fail(
                FAILED,
                format!("{path}: {k} is not known; there is path, line, body and start_line"),
            );
        }
        let fits = |c: &Value| {
            c["path"].is_string()
                && c["line"].is_u64()
                && c["body"].is_string()
                && (c["start_line"].is_null() || c["start_line"].is_u64())
        };
        match v {
            Value::Array(v) if v.iter().all(fits) => all.extend(v),
            _ => {
                return fail(
                    FAILED,
                    format!("{path} is not [{{path, line, body, start_line?}}, …]"),
                );
            }
        }
    }
    Ok(all)
}

async fn pr_create(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let mut fields = json!({"head": needed_text(args, "head")?, "base": needed_text(args, "base")?, "title": needed_text(args, "title")?});
    if let Some(b) = args.loose("body")?.filter(|b| !b.is_empty()) {
        fields["body"] = b.into();
    }
    if args.flag("draft")? {
        fields["draft"] = true.into();
    }
    args.end()?;
    let v = go.created("pr.create", fields).await?;
    go.out
        .say(format!("#{} {}", int(&v, "/number"), at(&v, "/html_url")))
}

async fn pr_reply(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let (number, id) = (needed(args, "number")?, needed(args, "comment-id")?);
    let body = needed_text(args, "body")?;
    args.end()?;
    let v = go
        .send(
            "pr.reply",
            json!({"number": number, "id": id, "body": body}),
        )
        .await?;
    // the answer goes to the comment that opened the conversation
    let root = int(&v, "/in_reply_to_id");
    go.out.say(if root == 0 || root == id {
        "ok".into()
    } else {
        format!("comment {id} is a reply; answered in its conversation, on #{root}")
    })
}

async fn pr_merge(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let number = needed(args, "number")?;
    let method = args.text("method")?.unwrap_or_default();
    let mut fields = json!({"number": number});
    if !method.is_empty() {
        fields["merge_method"] = method.as_str().into();
    }
    for (k, option) in [("commit_title", "title"), ("commit_message", "message")] {
        if let Some(v) = args.text(option)? {
            fields[k] = v.into();
        }
    }
    let delete = args.flag("delete-branch")?;
    let mut head = args.text("sha")?.unwrap_or_default();
    args.end()?;
    let whole = matches!(head.len(), 40 | 64) && head.bytes().all(|b| b.is_ascii_hexdigit());
    if !head.is_empty() && !whole {
        return fail(USAGE, "--sha is a whole commit, not a part of its name");
    }
    let mut branch = String::new();
    if delete || head.is_empty() {
        match pull(go, number).await {
            Ok(p) => {
                branch = at(&p, "/head/ref");
                if head.is_empty() {
                    head = raw(&p, "/head/sha").into();
                }
            }
            // to merge without reading is permitted
            Err(e) if e.refused && !delete => {}
            Err(e) => return Err(e),
        }
    }
    if delete {
        fields["delete_branch"] = true.into();
    }
    // so that the commit named below is the one that was merged, or nothing is
    if !head.is_empty() {
        fields["sha"] = head.as_str().into();
    }
    let v = go.send("pr.merge", fields).await?;
    if v["merged"] != true {
        let said = match at(&v, "/message") {
            m if m.is_empty() => m,
            m => format!(": {m}"),
        };
        return fail(
            FAILED,
            format!("the answer does not say that #{number} is merged{said}{MAYBE_DONE}"),
        );
    }
    let how = if method.is_empty() {
        method
    } else {
        format!(" ({})", line(&method))
    };
    let gone = if delete && v["branch_deleted"] == true {
        format!(", deleted {branch}")
    } else {
        String::new()
    };
    go.out.say(format!("merged #{number}{how}{gone}"))?;
    let made = match at(&v, "/sha") {
        m if m.is_empty() => m,
        m => format!(" as {m}"),
    };
    go.out.note(match line(&head) {
        h if h.is_empty() => {
            format!("sekimore: merged{made}; the head was not looked at (pr:read)")
        }
        h => format!("sekimore: merged at {h}{made}"),
    });
    if delete && gone.is_empty() {
        go.out.note(format!(
            "sekimore: {branch} is not deleted: {}",
            at(&v, "/branch_message")
        ));
    }
    Ok(())
}

async fn check(go: &mut Go<'_, '_>, args: &mut Args, words: &str) -> Result<(), Fail> {
    let number = needed(args, "number")?;
    let mut fields = json!({"number": number});
    if args.flag("inline")? {
        return fail(
            FAILED,
            "this gateway has no task lists of comments on the diff (--inline)",
        );
    }
    let mut place = format!("#{number}");
    if let Some(c) = args.number("comment-id")? {
        fields["comment_id"] = c.into();
        place = format!("comment {c} on #{number}");
    }
    for (k, option) in [
        ("match", "match"),
        ("under", "under"),
        ("parent", "parent"),
        ("task_id", "id"),
    ] {
        if let Some(v) = args.text(option)? {
            fields[k] = v.into();
        }
    }
    let want = !args.flag("uncheck")?;
    args.end()?;
    if fields["match"].is_null() && fields["task_id"].is_null() {
        return fail(
            FAILED,
            format!(
                "--match <text> or --id is required; sekimore github {} --number {number} lists them",
                words.replace("check", "tasks")
            ),
        );
    }
    fields["checked"] = want.into();
    let v = go.send("issue.check", fields).await?;
    if v["task"]["checked"] != want {
        return fail(
            FAILED,
            format!("issue.check: the answer cannot be read{MAYBE_DONE}"),
        );
    }
    let already = if v["changed"] == true { "" } else { "already " };
    let mark = if want { "[x]" } else { "[ ]" };
    go.out.say(format!(
        "{already}{mark} {} in {place}",
        at(&v, "/task/text")
    ))
}

/// `5`, `#5` or `org/lib#5` as the repository and the number.
fn issue_of(go: &Go<'_, '_>, s: &str) -> Result<(String, u64), Fail> {
    let (repo, n) = s.rsplit_once('#').unwrap_or(("", s));
    let repo = if repo.is_empty() { &go.repo } else { repo };
    match n.parse() {
        Ok(n) if n > 0 => Ok((repo.into(), n)),
        _ => fail(FAILED, format!("{s:?} is not N, #N or Org/Repo#N")),
    }
}

async fn issue_create(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let mut fields = json!({"title": needed_text(args, "title")?});
    if let Some(b) = args.loose("body")?.filter(|b| !b.is_empty()) {
        fields["body"] = b.into();
    }
    if let Some(l) = args.loose("labels")?.filter(|l| !l.trim().is_empty()) {
        fields["labels"] = json!(commas("labels", &l)?);
    }
    let parent = args.text("parent")?.map(|p| issue_of(go, &p)).transpose()?;
    args.end()?;
    let Some((repo, n)) = parent else {
        let v = go.created("issue.create", fields).await?;
        return go
            .out
            .say(format!("#{} {}", int(&v, "/number"), at(&v, "/html_url")));
    };
    // a parent that is not there: nothing is opened
    go.get("issue.view", json!({"repo": repo, "number": n}))
        .await?;
    let v = go.created("issue.create", fields).await?;
    let (child, url) = (int(&v, "/number"), at(&v, "/html_url"));
    let parent = show::issue_name(&go.repo, &repo, n);
    let link = json!({"repo": repo, "number": n, "child": child, "child_repo": go.repo});
    if let Err(mut e) = go.send("issue.sub_issue_add", link).await {
        e.why = format!(
            "opened #{child} ({url}) but did not make it a sub-issue of {parent}: {}",
            e.why
        );
        return Err(e);
    }
    go.out.say(format!("#{child} {url}\nsub-issue of {parent}"))
}

async fn unlabel(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let (number, labels) = (needed(args, "number")?, some(args, "labels")?);
    args.end()?;
    for (i, l) in labels.iter().enumerate() {
        if let Err(mut e) = go
            .send("issue.unlabel", json!({"number": number, "label": l}))
            .await
        {
            if i > 0 {
                e.why = format!(
                    "{l}: {}; removed before it: {}",
                    e.why,
                    labels[..i].join(", ")
                );
            }
            return Err(e);
        }
    }
    go.out.say(format!(
        "removed {} from #{number}",
        line(&labels.join(", "))
    ))
}

async fn sub(go: &mut Go<'_, '_>, args: &mut Args, add: bool) -> Result<(), Fail> {
    let number = needed(args, "number")?;
    let names = args
        .all("sub")?
        .iter()
        .map(|s| commas("sub", s))
        .collect::<Result<Vec<_>, _>>()?
        .concat();
    if names.is_empty() {
        return fail(USAGE, "--sub is missing");
    }
    args.end()?;
    let children = names
        .iter()
        .map(|s| issue_of(go, s))
        .collect::<Result<Vec<_>, _>>()?;
    // one that is not there, or a pull request, stops it before anything changes
    for (repo, n) in &children {
        let v = go
            .get("issue.view", json!({"repo": repo, "number": n}))
            .await;
        let name = show::issue_name(&go.repo, repo, *n);
        match v {
            Err(mut e) => {
                e.why = format!("{name}: {}", e.why);
                return Err(e);
            }
            Ok(v) if v["pull_request"].is_object() => {
                return fail(
                    FAILED,
                    format!("{repo}#{n} is a pull request; only an issue can be a sub-issue"),
                );
            }
            Ok(_) => {}
        }
    }
    let mut said: Vec<String> = Vec::new();
    for (repo, n) in &children {
        let name = show::issue_name(&go.repo, repo, *n);
        let op = if add {
            "issue.sub_issue_add"
        } else {
            "issue.sub_issue_remove"
        };
        match go
            .send(
                op,
                json!({"number": number, "child": n, "child_repo": repo}),
            )
            .await
        {
            Ok(v) if add && v["changed"] == false => {
                said.push(format!("{name} is already a sub-issue of #{number}"))
            }
            Ok(_) if add => said.push(format!("added {name} as a sub-issue of #{number}")),
            Ok(_) => said.push(format!("removed {name} from the sub-issues of #{number}")),
            Err(mut e) => {
                said.push(format!("{name}: {}", e.why));
                e.why = said.join("\n");
                return Err(e);
            }
        }
    }
    go.out.say(said.join("\n"))
}

async fn set_milestone(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let number = needed(args, "number")?;
    let (title, clear) = (args.text("milestone")?, args.flag("clear")?);
    args.end()?;
    let (to, said) = match title {
        Some(_) if clear => return fail(USAGE, "--clear does not go with --milestone"),
        Some(t) => (
            milestone(go, &t).await?.into(),
            format!("put #{number} in milestone {}", line(&t)),
        ),
        None if clear => (Value::Null, format!("cleared the milestone of #{number}")),
        None => return fail(USAGE, "--milestone is missing"),
    };
    go.send("issue.update", json!({"number": number, "milestone": to}))
        .await?;
    go.out.say(said)
}

impl Go<'_, '_> {
    /// Changes something. Null when the forge says nothing.
    pub async fn send(&self, op: &str, fields: Value) -> Result<Value, Fail> {
        self.call(op, &object(self.with_repo(op, fields)))
            .await?
            .json()
    }

    /// Makes something that has a number.
    async fn created(&self, op: &str, fields: Value) -> Result<Value, Fail> {
        let v = self.send(op, fields).await?;
        if int(&v, "/number") == 0 || raw(&v, "/html_url").is_empty() {
            return fail(
                FAILED,
                format!("{op}: the answer cannot be read{MAYBE_DONE}"),
            );
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_comment_on_a_line() {
        let c = |s| review_comment(s);
        assert_eq!(
            c("a.rs:4:see: this").unwrap(),
            json!({"path": "a.rs", "line": 4, "body": "see: this"})
        );
        assert_eq!(
            c("a.rs:4-6:x").unwrap(),
            json!({"path": "a.rs", "line": 6, "start_line": 4, "body": "x"})
        );
        assert_eq!(
            c("a.rs:4-4:x").unwrap(),
            json!({"path": "a.rs", "line": 4, "body": "x"})
        );
        for (s, why) in [
            ("a.rs", "expected path:line:body"),
            ("a.rs:4", "expected path:line:body"),
            (":4:x", "no path"),
            ("a.rs:x:y", "is not a number"),
            ("a.rs:0:y", "line 0"),
            ("a.rs:6-4:y", "ends before it starts"),
            ("a.rs:4: ", "no comment body"),
        ] {
            assert!(c(s).unwrap_err().contains(why), "{s}");
        }
    }
}
