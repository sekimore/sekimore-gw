//! What the forge answers, in the shapes and lines of the 0.3 gateway's command: scripts and AI
//! agents read them. `*_json` is what `--json` prints, and the lines are made of that. All text of
//! others goes through [`text`](crate::text) on its way out.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value, json};

use crate::text::{block, code, line};

/// A text at `p`, on one line; empty when it is not there.
pub fn at(v: &Value, p: &str) -> String {
    line(raw(v, p))
}

/// As it was sent: for JSON and for what is compared or sent back.
pub fn raw<'a>(v: &'a Value, p: &str) -> &'a str {
    v.pointer(p).and_then(Value::as_str).unwrap_or_default()
}

pub fn int(v: &Value, p: &str) -> u64 {
    v.pointer(p).and_then(Value::as_u64).unwrap_or(0)
}

pub fn list<'a>(v: &'a Value, p: &str) -> &'a [Value] {
    let all = v.pointer(p).and_then(Value::as_array);
    all.map_or(&[], Vec::as_slice)
}

/// `key` of every item of a list, or the item itself when it is a text.
fn names(v: &Value, p: &str, key: &str) -> Vec<String> {
    let one = |x: &Value| x.as_str().or_else(|| x[key].as_str()).map(str::to_string);
    list(v, p).iter().filter_map(one).collect()
}

/// `, label: a, b`, or nothing.
pub fn part(label: &str, v: &Value) -> String {
    let all: Vec<String> = match v {
        Value::String(s) => vec![line(s)],
        Value::Array(a) => a.iter().filter_map(Value::as_str).map(line).collect(),
        _ => Vec::new(),
    };
    if all.is_empty() {
        String::new()
    } else {
        format!(", {label}: {}", all.join(", "))
    }
}

pub fn updated(v: &Value, show: bool) -> String {
    let day: String = at(v, "/updated_at").chars().take(10).collect();
    if show && !day.is_empty() {
        format!(", updated {day}")
    } else {
        String::new()
    }
}

/// `2026-12-30`, or `…Z`, as the forge writes a time. None: anything else.
pub fn since(s: &str) -> Option<String> {
    let fits = |s: &str, form: &str| {
        s.len() == form.len()
            && s.bytes().zip(form.bytes()).all(|(b, f)| {
                if f == b'0' {
                    b.is_ascii_digit()
                } else {
                    b == f
                }
            })
    };
    if fits(s, "0000-00-00") {
        Some(format!("{s}T00:00:00Z"))
    } else {
        fits(s, "0000-00-00T00:00:00Z").then(|| s.to_string())
    }
}

// ---- pull requests ----

pub fn pull_json(v: &Value) -> Value {
    json!({
        "number": int(v, "/number"), "node_id": raw(v, "/node_id"), "title": raw(v, "/title"), "body": raw(v, "/body"),
        "state": raw(v, "/state"), "draft": v["draft"] == true, "merged": v["merged"] == true,
        "head": raw(v, "/head/ref"), "base": raw(v, "/base/ref"), "author": raw(v, "/user/login"), "html_url": raw(v, "/html_url"),
        "comments": int(v, "/comments"), "review_comments": int(v, "/review_comments"),
        "changed_files": int(v, "/changed_files"), "additions": int(v, "/additions"), "deletions": int(v, "/deletions"),
    })
}

pub fn pull(v: &Value) -> String {
    let state = match (v["merged"] == true, v["draft"] == true) {
        (true, _) => "merged".into(),
        (_, true) => format!("{}, draft", at(v, "/state")),
        _ => at(v, "/state"),
    };
    let text = format!(
        "#{} {} [{state}] {} ← {} by {}\n{} files +{} -{}, {} comments ({} on the diff)\n{}\n\n{}",
        int(v, "/number"),
        at(v, "/title"),
        at(v, "/base"),
        at(v, "/head"),
        at(v, "/author"),
        int(v, "/changed_files"),
        int(v, "/additions"),
        int(v, "/deletions"),
        int(v, "/comments"),
        int(v, "/review_comments"),
        at(v, "/html_url"),
        block(raw(v, "/body"))
    );
    text.trim_end().into()
}

/// One of `pr list`. The forge's REST lists say nothing of `review_decision`.
pub fn pull_brief(v: &Value) -> Value {
    let mut asked = names(v, "/requested_reviewers", "login");
    asked.extend(
        names(v, "/requested_teams", "slug")
            .iter()
            .map(|t| format!("@{t}")),
    );
    json!({
        "number": int(v, "/number"), "title": raw(v, "/title"),
        "state": if raw(v, "/merged_at").is_empty() { raw(v, "/state") } else { "merged" },
        "draft": v["draft"] == true, "author": raw(v, "/user/login"), "head": raw(v, "/head/ref"), "base": raw(v, "/base/ref"),
        "assignees": names(v, "/assignees", "login"), "html_url": raw(v, "/html_url"), "labels": names(v, "/labels", "name"),
        "milestone": v.pointer("/milestone/title"), "requested_reviewers": asked, "review_decision": null,
        "updated_at": raw(v, "/updated_at"),
    })
}

pub fn pull_line(v: &Value, with_updated: bool) -> String {
    format!(
        "#{} [{}{}] {} ({}, {} ← {}{}{}{}{})",
        int(v, "/number"),
        at(v, "/state"),
        if v["draft"] == true { ", draft" } else { "" },
        at(v, "/title"),
        at(v, "/author"),
        at(v, "/base"),
        at(v, "/head"),
        part("assignees", &v["assignees"]),
        part("milestone", &v["milestone"]),
        part("review requested", &v["requested_reviewers"]),
        updated(v, with_updated),
    )
}

pub fn file_json(v: &Value) -> Value {
    let mut out = json!({
        "path": raw(v, "/filename"), "status": raw(v, "/status"),
        "additions": int(v, "/additions"), "deletions": int(v, "/deletions"),
    });
    if !v["patch"].is_string() {
        out["no_patch"] = if v["status"] == "renamed" {
            "renamed with no change to its contents"
        } else {
            "no patch: binary, or too large for GitHub to diff"
        }
        .into();
    }
    out
}

pub fn file_line(v: &Value) -> String {
    let why = at(v, "/no_patch");
    format!(
        "{:<10} +{:<5} -{:<5} {}{}",
        at(v, "/status"),
        int(v, "/additions"),
        int(v, "/deletions"),
        at(v, "/path"),
        if why.is_empty() {
            why
        } else {
            format!("  ({why})")
        }
    )
}

/// The lines of a patch with the numbers they have in the new file: what a line comment is
/// addressed by. A line that is gone has none.
pub fn patch(p: &str) -> Vec<Value> {
    let mut next = 0u64;
    let mut out = Vec::new();
    for l in p.lines() {
        let rest = l.get(1..).unwrap_or_default();
        let (kind, text, counts) = match l.as_bytes().first() {
            _ if l.starts_with("@@") => {
                let digits = l.split('+').nth(1).unwrap_or_default();
                let digits: String = digits.chars().take_while(char::is_ascii_digit).collect();
                next = digits.parse().unwrap_or(next);
                ("hunk", l, false)
            }
            Some(b'+') => ("add", rest, true),
            Some(b'-') => ("del", rest, false),
            Some(b'\\') => ("ctx", l, false),
            _ => ("ctx", rest, true),
        };
        let mut one = json!({"kind": kind, "text": text});
        if counts {
            one["line"] = next.into();
            next += 1;
        }
        out.push(one);
    }
    out
}

pub fn patch_line(v: &Value) -> String {
    let (kind, text) = (raw(v, "/kind"), code(raw(v, "/text")));
    let mark = match kind {
        "hunk" => return text,
        "add" => "+",
        "del" => "-",
        _ => " ",
    };
    let n = v["line"].as_u64().map_or(String::new(), |n| n.to_string());
    format!("{n:>5} {mark} {kind}  {text}")
}

// ---- checks ----

#[derive(Debug, PartialEq)]
enum Kind {
    Good,
    Open,
    Bad,
}

fn kind(state: &str) -> Kind {
    match state {
        "success" | "neutral" | "skipped" => Kind::Good,
        "pending" | "queued" | "in_progress" | "expected" => Kind::Open,
        // also what nobody knows: it is not shown as good
        _ => Kind::Bad,
    }
}

/// A check run, or (`status`) a commit status.
pub fn check_json(v: &Value, status: bool) -> Value {
    let (name, state, source, url) = if status {
        ("/context", "/state", "status", "/target_url")
    } else {
        ("/name", "/conclusion", "check-run", "/html_url")
    };
    let state = match raw(v, state) {
        "" => "pending",
        s => s,
    };
    let mut out = json!({"name": raw(v, name), "state": state, "source": source});
    if !raw(v, url).is_empty() {
        out["url"] = raw(v, url).into();
    }
    out
}

/// All checks in one word.
pub fn rollup(checks: &[Value]) -> &'static str {
    let has = |k: Kind| checks.iter().any(|c| kind(raw(c, "/state")) == k);
    if checks.is_empty() {
        "none"
    } else if has(Kind::Bad) {
        "failure"
    } else if has(Kind::Open) {
        "pending"
    } else {
        "success"
    }
}

pub fn status(v: &Value) -> String {
    let checks = list(v, "/checks");
    let mut out = format!(
        "PR #{} [{}{}] checks: {} ({} total)",
        int(v, "/number"),
        at(v, "/state"),
        if v["merged"] == true { ", merged" } else { "" },
        at(v, "/rollup"),
        checks.len()
    );
    for c in checks {
        let state = at(c, "/state");
        let mark = match kind(&state) {
            Kind::Good => "✓",
            Kind::Open => "…",
            Kind::Bad => "✗",
        };
        out += &format!("\n  {mark} {state:<12} {}", at(c, "/name"));
    }
    out
}

/// A run or a job, with those of `keys` as they are.
pub fn ci_json(v: &Value, keys: &[&str]) -> Value {
    let mut out = Map::new();
    out.insert("id".into(), int(v, "/id").into());
    for k in keys {
        out.insert((*k).into(), v[*k].as_str().unwrap_or_default().into());
    }
    if let Some(u) = v["html_url"].as_str().filter(|_| keys.contains(&"event")) {
        out.insert("url".into(), u.into());
    }
    Value::Object(out)
}

pub fn outcome(v: &Value) -> String {
    let done = at(v, "/conclusion");
    if done.is_empty() {
        at(v, "/status")
    } else {
        done
    }
}

// ---- issues ----

/// `parent_issue_url` or `repository_url` as `org/app` and the number, if there is one.
pub fn issue_ref(url: &str) -> Option<(String, u64)> {
    let path = url.split_once("/repos/")?.1;
    let (repo, n) = path.split_once("/issues/").unwrap_or((path, "0"));
    (repo.split('/').count() == 2).then_some(())?;
    Some((repo.into(), n.parse().ok()?))
}

/// `#5`, or `org/lib#5` for one of another repository.
pub fn issue_name(here: &str, repo: &str, number: u64) -> String {
    if repo.is_empty() || repo.eq_ignore_ascii_case(here) {
        format!("#{number}")
    } else {
        format!("{}#{number}", line(repo))
    }
}

/// `known`: whether a repository is one of this zone's.
pub fn issue_json(v: &Value, known: impl Fn(&str) -> bool) -> Value {
    let mut out = json!({
        "number": int(v, "/number"), "node_id": raw(v, "/node_id"), "title": raw(v, "/title"), "body": raw(v, "/body"),
        "state": raw(v, "/state"), "author": raw(v, "/user/login"), "labels": names(v, "/labels", "name"),
        "assignees": names(v, "/assignees", "login"), "html_url": raw(v, "/html_url"), "comments": int(v, "/comments"),
        "is_pull_request": v["pull_request"].is_object(),
    });
    match issue_ref(raw(v, "/parent_issue_url")) {
        Some((repository, number)) if known(&repository) => {
            out["parent"] = json!({"repository": repository, "number": number});
        }
        None if v["parent_hidden"] != true => {}
        _ => out["parent_outside_project"] = true.into(),
    }
    if int(v, "/sub_issues_summary/total") > 0 {
        out["sub_issues"] = v["sub_issues_summary"].clone();
    }
    out
}

pub fn issue(v: &Value, here: &str) -> String {
    let n = int(v, "/number");
    let mut out = format!(
        "#{n} {} [{}] by {}",
        at(v, "/title"),
        at(v, "/state"),
        at(v, "/author")
    );
    for what in ["labels", "assignees"] {
        let all = part(what, &v[what]);
        if let Some(all) = all.strip_prefix(", ") {
            out += &format!("\n{all}");
        }
    }
    if v["parent"].is_object() {
        out += &format!(
            "\nparent: {}",
            issue_name(here, raw(v, "/parent/repository"), int(v, "/parent/number"))
        );
    } else if v["parent_outside_project"] == true {
        out += "\nparent: an issue in a repository outside this project";
    }
    if v["sub_issues"].is_object() {
        out += &format!(
            "\nsub-issues: {} of {} closed ({}%)",
            int(v, "/sub_issues/completed"),
            int(v, "/sub_issues/total"),
            int(v, "/sub_issues/percent_completed")
        );
    }
    out += &format!("\n{} comments\n{}", int(v, "/comments"), at(v, "/html_url"));
    if v["is_pull_request"] == true {
        out += &format!(
            "\nthis is a pull request, not an issue: sekimore github pr view --number {n}"
        );
    }
    let body = block(raw(v, "/body"));
    if body.is_empty() {
        out
    } else {
        format!("{out}\n\n{body}")
    }
}

pub fn issue_brief(v: &Value) -> Value {
    json!({
        "number": int(v, "/number"), "title": raw(v, "/title"), "state": raw(v, "/state"), "author": raw(v, "/user/login"),
        "labels": names(v, "/labels", "name"), "assignees": names(v, "/assignees", "login"), "comments": int(v, "/comments"),
        "html_url": raw(v, "/html_url"), "milestone": v.pointer("/milestone/title"), "updated_at": raw(v, "/updated_at"),
    })
}

pub fn issue_line(v: &Value, with_updated: bool) -> String {
    format!(
        "#{} [{}] {} ({}, {} comments{}{}{})",
        int(v, "/number"),
        at(v, "/state"),
        at(v, "/title"),
        at(v, "/author"),
        int(v, "/comments"),
        part("assignees", &v["assignees"]),
        part("milestone", &v["milestone"]),
        updated(v, with_updated),
    )
}

/// `dc1883 [ ] the text   (heading › parent)`
pub fn task(v: &Value) -> String {
    let context: Vec<String> = ["/heading", "/parent"]
        .iter()
        .map(|p| at(v, p))
        .filter(|t| !t.is_empty())
        .collect();
    let context = if context.is_empty() {
        String::new()
    } else {
        format!("   ({})", context.join(" › "))
    };
    let mark = if v["checked"] == true { "x" } else { " " };
    format!("{} [{mark}] {}{context}", at(v, "/id"), at(v, "/text"))
}

// ---- comments ----

/// A comment, review or comment on the diff, from the list it is in.
pub fn comment_json(v: &Value, from: &str) -> Value {
    let body = raw(v, "/body");
    let mut out = json!({"kind": from, "author": raw(v, "/user/login"), "created_at": raw(v, "/created_at"), "body": body});
    let mut set = |k: &str, v: Option<Value>| {
        if let Some(v) = v.filter(|v| !v.is_null()) {
            out[k] = v;
        }
    };
    if from == "review" {
        let state = raw(v, "/state");
        set("created_at", Some(raw(v, "/submitted_at").into()));
        set("state", Some(state.into()));
        set("review_id", v.get("id").cloned());
        // it only holds the comments on the diff that were sent with it
        if body.is_empty() && state == "COMMENTED" {
            set("kind", Some("review_envelope".into()));
        }
    } else if from == "inline" {
        // `line` is null for a comment on an older diff
        let old = v.get("original_line").cloned();
        set(
            "line",
            v.get("line").filter(|l| l.is_u64()).cloned().or(old),
        );
        for (k, theirs) in [
            ("path", "path"),
            ("id", "id"),
            ("in_reply_to_id", "in_reply_to_id"),
            ("review_id", "pull_request_review_id"),
        ] {
            set(k, v.get(theirs).cloned());
        }
    }
    out
}

/// Gives the comments on the diff their conversation. `threads`: by the id of a comment in it.
pub fn join_threads(items: &mut [Value], threads: &HashMap<u64, (String, bool)>) {
    let inline = |c: &&Value| c["kind"] == "inline";
    let parents: HashMap<u64, u64> = items
        .iter()
        .filter(inline)
        .filter_map(|c| Some((c["id"].as_u64()?, c["in_reply_to_id"].as_u64()?)))
        .collect();
    for c in items.iter_mut().filter(|c| c["kind"] == "inline") {
        let mut id = c["id"].as_u64();
        // no longer than the chain is, so a circle ends
        for _ in 0..=parents.len() {
            let Some(i) = id else { break };
            if let Some((thread, resolved)) = threads.get(&i) {
                c["thread_id"] = thread.as_str().into();
                c["resolved"] = (*resolved).into();
                break;
            }
            id = parents.get(&i).copied();
        }
    }
}

/// The discussion: a review with the comments on the diff that came with it, the others in the
/// order of time. An id only where `pr reply` takes it; a conversation's id once.
pub fn comments(items: &[Value]) -> String {
    let is_review = |c: &Value| raw(c, "/kind").starts_with("review");
    let reviews: HashSet<u64> = items
        .iter()
        .filter(|c| is_review(c))
        .filter_map(|c| c["review_id"].as_u64())
        .collect();
    let of = |c: &Value| c["review_id"].as_u64().filter(|r| reviews.contains(r));
    let mut seen = HashSet::new();
    let mut place = |c: &Value| {
        let mut s = at(c, "/path");
        if let Some(n) = c["line"].as_u64() {
            s += &format!(":{n}");
        }
        if let Some(id) = c["id"].as_u64() {
            s += &format!("  #{id}");
        }
        let thread = at(c, "/thread_id");
        if !thread.is_empty() && seen.insert(thread.clone()) {
            s += &format!("  thread {thread}");
            if c["resolved"] == true {
                s += " (resolved)";
            }
        }
        s
    };
    let body = |c: &Value, indent: &str| -> String {
        let text = block(raw(c, "/body"));
        text.lines().map(|l| format!("\n{indent}{l}")).collect()
    };
    let mut out: Vec<String> = Vec::new();
    for c in items {
        let day: String = at(c, "/created_at")
            .chars()
            .take_while(|c| *c != 'T')
            .collect();
        let head = |tail: &str| format!("{day} {:<6} {tail}", at(c, "/author"));
        if !is_review(c) {
            if c["kind"] != "inline" {
                out.push(head("[comment]") + &body(c, "  "));
            } else if of(c).is_none() {
                out.push(head(&place(c)) + &body(c, "  "));
            }
            continue;
        }
        let id = c["review_id"].as_u64();
        let mine: Vec<&Value> = items
            .iter()
            .filter(|x| x["kind"] == "inline" && id.is_some() && of(x) == id)
            .collect();
        if mine.is_empty() && c["kind"] == "review_envelope" {
            continue;
        }
        let mut one = head(&format!("review {}", at(c, "/state"))) + &body(c, "  ");
        for x in mine {
            one += &format!("\n    {}{}", place(x), body(x, "      "));
        }
        out.push(one);
    }
    out.join("\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_patch_has_the_line_numbers_of_the_new_file() {
        let p = "@@ -1,3 +13,3 @@ fn x\n \ta\n-b\n+c\u{1b}[8m\n d\n\\ No newline at end of file\n@@ -9 +30 @@\n+e";
        let lines: Vec<String> = patch(p).iter().map(patch_line).collect();
        assert_eq!(
            lines,
            [
                "@@ -1,3 +13,3 @@ fn x",
                "   13   ctx  \ta",
                "      - del  b",
                "   14 + add  c\\u{1b}[8m",
                "   15   ctx  d",
                "        ctx  \\ No newline at end of file",
                "@@ -9 +30 @@",
                "   30 + add  e",
            ]
        );
    }

    #[test]
    fn a_failed_check_wins_over_a_pending_one_and_an_unknown_one_is_not_good() {
        let of = |s: &[&str]| rollup(&s.iter().map(|s| json!({"state": s})).collect::<Vec<_>>());
        assert_eq!(of(&[]), "none");
        assert_eq!(of(&["success", "skipped", "neutral"]), "success");
        assert_eq!(of(&["success", "pending"]), "pending");
        assert_eq!(of(&["pending", "timed_out", "success"]), "failure");
        assert_eq!(of(&["success", "new-word"]), "failure");
        assert_eq!(
            check_json(
                &json!({"name": "a", "status": "queued", "conclusion": null}),
                false
            )["state"],
            "pending"
        );
    }

    #[test]
    fn comments_stand_under_their_review() {
        let user = json!({"login": "ann"});
        let mut all = vec![
            comment_json(
                &json!({"id": 1, "user": user, "created_at": "2026-01-01T00:00:00Z", "body": "hi\nyou\u{1b}[2J"}),
                "comment",
            ),
            comment_json(
                &json!({"id": 7, "user": user, "submitted_at": "2026-01-02T00:00:00Z", "body": "", "state": "COMMENTED"}),
                "review",
            ),
            comment_json(
                &json!({"id": 8, "user": user, "submitted_at": "2026-01-02T00:00:00Z", "body": "", "state": "COMMENTED"}),
                "review",
            ),
            comment_json(
                &json!({"id": 9, "user": user, "submitted_at": "2026-01-03T00:00:00Z", "body": "good", "state": "APPROVED"}),
                "review",
            ),
            comment_json(
                &json!({"id": 20, "pull_request_review_id": 7, "user": user, "created_at": "2026-01-02T00:00:00Z", "body": "why", "path": "a.rs", "line": null, "original_line": 4}),
                "inline",
            ),
            comment_json(
                &json!({"id": 21, "in_reply_to_id": 20, "pull_request_review_id": 99, "user": user, "created_at": "2026-01-04T00:00:00Z", "body": "so", "path": "a.rs", "line": 5}),
                "inline",
            ),
        ];
        join_threads(&mut all, &HashMap::from([(20, ("T1".into(), true))]));
        assert_eq!(all[5]["thread_id"], "T1");
        assert!(all[0].get("id").is_none());
        assert_eq!(
            comments(&all),
            "2026-01-01 ann    [comment]\n  hi\n  you\\u{1b}[2J\n\n\
             2026-01-02 ann    review COMMENTED\n    a.rs:4  #20  thread T1 (resolved)\n      why\n\n\
             2026-01-03 ann    review APPROVED\n  good\n\n\
             2026-01-04 ann    a.rs:5  #21\n  so"
        );
        // a circle of replies ends
        let mut circle = vec![
            json!({"kind": "inline", "id": 1, "in_reply_to_id": 2}),
            json!({"kind": "inline", "id": 2, "in_reply_to_id": 1}),
        ];
        join_threads(&mut circle, &HashMap::new());
    }

    #[test]
    fn a_title_cannot_look_like_another_line() {
        let v = json!({"number": 1, "state": "open", "title": "a\n#2 [open] b\u{202e}", "user": {"login": "x"}, "draft": true,
            "base": {"ref": "main"}, "head": {"ref": "t"}, "assignees": [{"login": "y"}], "requested_teams": [{"slug": "core"}],
            "milestone": {"title": "1.0"}, "updated_at": "2026-12-30T01:02:03Z"});
        assert_eq!(
            pull_line(&pull_brief(&v), true),
            "#1 [open, draft] a\\n#2 [open] b\\u{202e} (x, main ← t, assignees: y, milestone: 1.0, review requested: @core, updated 2026-12-30)"
        );
    }

    #[test]
    fn nothing_of_what_is_expected_is_no_crash() {
        for v in [
            json!({}),
            json!([]),
            json!(null),
            json!("x"),
            json!({"number": "x", "title": 5, "assignees": "y", "user": []}),
        ] {
            pull(&pull_json(&v));
            issue(&issue_json(&v, |_| true), "");
            status(&v);
            comments(&[
                comment_json(&v, "comment"),
                comment_json(&v, "review"),
                comment_json(&v, "inline"),
            ]);
            assert!(!pull_line(&pull_brief(&v), true).contains('\n'));
            assert!(!issue_line(&issue_brief(&v), true).contains('\n'));
            assert!(!file_line(&file_json(&v)).contains('\n'));
        }
    }

    #[test]
    fn times() {
        assert_eq!(since("2026-12-30").as_deref(), Some("2026-12-30T00:00:00Z"));
        assert_eq!(
            since("2026-12-30T01:02:03Z").as_deref(),
            Some("2026-12-30T01:02:03Z")
        );
        for s in [
            "",
            "yesterday",
            "2026-12-30T01:02:03",
            "2026-12-30T01:02:03+09:00",
            "26-12-30",
        ] {
            assert_eq!(since(s), None, "{s}");
        }
    }
}
