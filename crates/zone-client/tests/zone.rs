//! The client against a stand-in for the gateway, over TLS with a tenant's CA: what a user of the
//! command sees. The stand-in refuses arguments that the description does not have, and pages as
//! the service says it does. `github.json` is the service's own description (`service.rs` keeps it so); the
//! answers of the forge are written from memory and have to be compared with the real ones.
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use sekimore_gw_egress::tls::Ca;
use sekimore_gw_zone_client::api::Place;
use sekimore_gw_zone_client::run::{Out, run};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Reply {
    status: u16,
    link: Option<String>,
    body: String,
}

fn ok(v: Value) -> Reply {
    text(200, &v.to_string())
}

fn text(status: u16, body: &str) -> Reply {
    Reply {
        status,
        link: None,
        body: body.into(),
    }
}

/// A page of a REST list, under a name of its own when `key` is not empty.
fn page(args: &Value, key: &str, all: &[Value]) -> Reply {
    let n = |k: &str, or: usize| args[k].as_u64().map_or(or, |n| n as usize);
    let (per, page) = (n("per_page", 30), n("page", 1));
    let items: Vec<Value> = all
        .iter()
        .skip((page - 1) * per)
        .take(per)
        .cloned()
        .collect();
    let mut r = ok(if key.is_empty() {
        json!(items)
    } else {
        json!({"total_count": all.len(), key: items})
    });
    if page * per < all.len() {
        r.link = Some(format!(
            "<https://api.example/x?per_page={per}&page={}>; rel=\"next\"",
            page + 1
        ));
    }
    r
}

type Answers = dyn Fn(&str, &Value) -> Reply + Send + Sync;

struct Zone {
    place: Place,
    asked: Arc<Mutex<Vec<(String, Value)>>>,
}

fn description(service: &str) -> Value {
    match service {
        "github" => serde_json::from_str(include_str!("github.json")).unwrap(),
        _ => {
            json!({"protocol": 1, "name": "notes", "source": "plugin", "about": "Short notes", "guide": "x", "commands": [
            {"name": "note add", "about": "Add a note", "permission": "notes:write", "reply": "message", "args": [
                {"name": "text", "required": true, "help": "The note"}, {"name": "tag", "kind": "list"}, {"name": "pin", "kind": "bool"}]},
            {"name": "note list", "about": "List the notes", "permission": "notes:read", "reply": "message", "target": true, "args": [{"name": "tag"}]},
            {"name": "note show", "about": "Show them", "permission": "notes:read", "reply": "text"},
            {"name": "note draw", "about": "Draw", "permission": "notes:read", "requires": ["canvas"]},
            {"name": "note burn", "about": "Burn", "permission": "notes:burn", "allowed": false, "why": "the rules do not have notes:burn"}]})
        }
    }
}

/// Only what the description has, as the gateway does it.
fn mistake(service: &str, name: &str, body: &Value) -> Option<String> {
    let d = description(service);
    let words = name.replace('.', " ");
    let Some(c) = d["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == words)
    else {
        return Some(format!("no operation {name}"));
    };
    let args = c["args"].as_array().cloned().unwrap_or_default();
    let given = body["args"].as_object()?;
    for (k, v) in given {
        let Some(a) = args.iter().find(|a| a["name"] == *k) else {
            return Some(format!("{name}: unknown {k}"));
        };
        let fits = match a["kind"].as_str().unwrap_or("string") {
            "string" => v.is_string(),
            "int" => v.is_i64() || v.is_null(),
            "bool" => v.is_boolean(),
            "list" => v.is_array(),
            _ => true,
        };
        if !fits {
            return Some(format!("{name}: {k} is of the wrong kind"));
        }
    }
    let missing = args
        .iter()
        .find(|a| a["required"] == true && !given.contains_key(a["name"].as_str().unwrap()));
    missing.map(|a| format!("{name}: {} is missing", a["name"]))
}

async fn zone(
    shown_ca: Option<Ca>,
    answers: impl Fn(&str, &Value) -> Reply + Send + Sync + 'static,
) -> Zone {
    zone_of(shown_ca, |s| ok(description(s)), answers).await
}

/// With what the gateway says when it is asked what a service offers.
async fn zone_of(
    shown_ca: Option<Ca>,
    offer: impl Fn(&str) -> Reply + Send + 'static,
    answers: impl Fn(&str, &Value) -> Reply + Send + Sync + 'static,
) -> Zone {
    let ca = Ca::new("sandbox").unwrap();
    static ZONES: AtomicUsize = AtomicUsize::new(0);
    let n = ZONES.fetch_add(1, Ordering::Relaxed);
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("zone-{n}"));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("ca.crt"), ca.pem()).unwrap();
    let service =
        |n: &str| json!({"name": n, "url": format!("https://api.example/sekimore/v1/{n}")});
    let services = json!({"format": 1, "services": [service("github"), service("notes")]});
    std::fs::write(folder.join("services.json"), services.to_string()).unwrap();
    let tls = shown_ca.unwrap_or(ca).server("api.example").unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(tls);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let place = Place {
        folder,
        resolv_conf: "/nonexistent".into(),
        address: Some(listener.local_addr().unwrap()),
    };
    let asked = Arc::new(Mutex::new(Vec::new()));
    let (log, answers): (_, Arc<Answers>) = (asked.clone(), Arc::new(answers));
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(mut s) = tls.accept(tcp).await else {
                continue;
            };
            let mut got = Vec::new();
            let (path, body) = loop {
                let mut b = [0; 4096];
                let n = s.read(&mut b).await.unwrap_or(0);
                got.extend_from_slice(&b[..n]);
                let t = String::from_utf8_lossy(&got).into_owned();
                let Some((head, body)) = t.split_once("\r\n\r\n") else {
                    assert!(n > 0);
                    continue;
                };
                let head = head.to_lowercase();
                assert!(
                    head.contains("host: api.example") && head.contains("sekimore-protocol: 1"),
                    "{head}"
                );
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "));
                if body.len() >= length.map_or(0, |l| l.parse().unwrap()) {
                    break (
                        head.split(' ').nth(1).unwrap().to_string(),
                        body.to_string(),
                    );
                }
            };
            let path = path.strip_prefix("/sekimore/v1/").unwrap();
            let (service, rest) = path.split_once("/operations").unwrap();
            let r = match rest.strip_prefix('/') {
                None => offer(service),
                Some(name) => {
                    let body: Value = serde_json::from_str(&body).unwrap();
                    log.lock()
                        .unwrap()
                        .push((name.to_string(), body["args"].clone()));
                    match mistake(service, name, &body) {
                        Some(m) => text(
                            400,
                            &json!({"message": m, "kind": "bad_request"}).to_string(),
                        ),
                        None => answers(name, &body["args"]),
                    }
                }
            };
            if r.status == 0 {
                continue;
            }
            let link = r.link.map_or(String::new(), |l| format!("link: {l}\r\n"));
            let head = format!(
                "HTTP/1.1 {} x\r\ncontent-length: {}\r\n{link}connection: close\r\n\r\n",
                r.status,
                r.body.len()
            );
            let _ = s.write_all((head + &r.body).as_bytes()).await;
            let _ = s.shutdown().await;
        }
    });
    Zone { place, asked }
}

impl Zone {
    /// Exit code, stdout, stderr.
    async fn sh(&self, line: &str) -> (i32, String, String) {
        let args: Vec<String> = line
            .split_whitespace()
            .map(|w| w.replace('_', " "))
            .collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let o = Out {
            out: &mut out,
            err: &mut err,
        };
        let code = run(&args, &self.place, o).await;
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    /// The same for words that have an underscore of their own.
    async fn argv(&self, args: &[&str]) -> (i32, String, String) {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let o = Out {
            out: &mut out,
            err: &mut err,
        };
        let code = run(&args, &self.place, o).await;
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    async fn good(&self, line: &str) -> String {
        let (code, out, err) = self.sh(line).await;
        assert_eq!((code, err.as_str()), (0, ""), "{line}: {out}");
        out
    }

    async fn bad(&self, line: &str) -> (i32, String) {
        let (code, out, err) = self.sh(line).await;
        assert_eq!(out, "", "{line}");
        (code, err)
    }
}

fn issue(n: u64, is_pull: bool) -> Value {
    let mut v = json!({"number": n, "title": format!("t{n}"), "state": "open", "user": {"login": "ann"}, "comments": 2, "updated_at": "2026-12-30T00:00:00Z"});
    if is_pull {
        v["pull_request"] = json!({});
    }
    v
}

const R: &str = "--repo org/app";

#[tokio::test]
async fn an_issue_list_is_paged_and_says_when_there_is_more() {
    // 5 issues among 2 pull requests
    let z = zone(None, |op, a| {
        assert_eq!(op, "issue.list");
        let n = if a["state"] == "closed" { 0 } else { 7 };
        page(
            a,
            "",
            &(1..=n)
                .map(|i| issue(i, i == 2 || i == 6))
                .collect::<Vec<_>>(),
        )
    })
    .await;
    let row = |n: u64| format!("#{n} [open] t{n} (ann, 2 comments)\n");
    let more = |c: &str| {
        format!("(more on GitHub: --after {c} for the next page, or --all for every page)\n")
    };
    assert_eq!(
        z.good(&format!("github issue list --state closed {R}"))
            .await,
        "no closed issues\n"
    );
    assert_eq!(
        z.good(&format!("github issue list {R}")).await,
        [1, 3, 4, 5, 7].map(row).concat()
    );
    // exactly one page: nothing about more
    assert_eq!(
        z.good(&format!("github issue list --limit 5 {R}")).await,
        [1, 3, 4, 5, 7].map(row).concat()
    );
    assert_eq!(
        z.good(&format!("github issue list --limit 2 {R}")).await,
        row(1) + &row(3) + &more("1.3.100")
    );
    assert_eq!(
        z.good(&format!("github issue list --limit 2 --after 1.3.100 {R}"))
            .await,
        row(4) + &row(5) + &more("1.6.100")
    );
    assert_eq!(
        z.good(&format!("github issue list --limit 2 --after 1.6.100 {R}"))
            .await,
        row(7)
    );
    // never more than a hundred at once
    z.good(&format!("github issue list --limit 500 {R}")).await;
    assert_eq!(z.asked.lock().unwrap().last().unwrap().1["per_page"], 100);
    // over the forge's pages
    assert_eq!(
        z.good(&format!("github issue list --limit 2 --after 1.0.3 {R}"))
            .await,
        row(1) + &row(3) + &more("2.0.3")
    );
    assert_eq!(
        z.good(&format!("github issue list --limit 9 --after 2.0.3 {R}"))
            .await,
        [4, 5, 7].map(row).concat()
    );
    let (code, out, err) = z
        .sh(&format!("github issue list --json --limit 1 {R}"))
        .await;
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (code, v[0]["number"].as_u64(), v[0]["author"].as_str()),
        (0, Some(1), Some("ann"))
    );
    assert_eq!(
        err,
        "sekimore: (more on GitHub: --after 1.2.100 for the next page)\n"
    );
    let v: Value =
        serde_json::from_str(&z.good(&format!("github issue list --json --all {R}")).await)
            .unwrap();
    assert_eq!(v.as_array().unwrap().len(), 5);
    let (code, err) = z.bad(&format!("github issue list --after 7 {R}")).await;
    assert!(
        code == 1 && err.contains("--after takes the cursor a previous page printed"),
        "{err}"
    );
    assert_eq!(
        z.bad(&format!("github issue list --all --after 2.0.3 {R}"))
            .await
            .0,
        2
    );
}

#[tokio::test]
async fn pull_requests_are_narrowed_here_and_no_page_is_lost() {
    let z = zone(None, |_, a| {
        let one = |n: u64| {
            json!({"number": n, "title": "t", "state": "open", "draft": n % 2 == 0, "user": {"login": if n > 240 { "Bob" } else { "ann" }},
            "base": {"ref": "main"}, "head": {"ref": "b"}, "labels": [{"name": "Bug"}], "updated_at": "2026-12-30T00:00:00Z"})
        };
        page(a, "", &(1..=250).map(one).collect::<Vec<_>>())
    })
    .await;
    let out = z
        .good(&format!(
            "github pr list --author bob --labels bug --no-draft --since 2026-12-01 --limit 4 {R}"
        ))
        .await;
    assert_eq!(
        out,
        "#241 [open] t (Bob, main ← b, updated 2026-12-30)\n#243 [open] t (Bob, main ← b, updated 2026-12-30)\n#245 [open] t (Bob, main ← b, updated 2026-12-30)\n#247 [open] t (Bob, main ← b, updated 2026-12-30)\n(more on GitHub: --after 3.48.100 for the next page, or --all for every page)\n"
    );
    assert_eq!(
        z.good(&format!("github pr list --all {R}"))
            .await
            .lines()
            .count(),
        250
    );
    assert_eq!(
        z.good(&format!("github pr list --author eve {R}")).await,
        "no open pull requests\n"
    );
    assert_eq!(
        z.bad(&format!("github pr list --draft --no-draft {R}"))
            .await
            .0,
        2
    );
}

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn pull(n: u64) -> Value {
    json!({"number": n, "title": "a\u{1b}[2J", "state": "open", "user": {"login": "ann"}, "base": {"ref": "main"}, "head": {"ref": "b", "sha": HEAD},
        "changed_files": 1, "additions": 2, "deletions": 1, "comments": 3, "review_comments": 4, "html_url": "https://git.example/org/app/pull/5",
        "body": "one\r\ntwo\u{202e}", "merged": false, "mergeable": true})
}

#[tokio::test]
async fn a_failed_or_pending_check_is_seen_also_on_the_last_page() {
    let z = zone(None, |op, a| match op {
        "pr.view" => ok(pull(a["number"].as_u64().unwrap())),
        "ci.checks" => {
            assert_eq!(a["ref"], HEAD);
            let check = |n: u64| json!({"name": format!("c{n}"), "status": "completed", "conclusion": if n == 120 { "failure" } else { "success" }});
            page(a, "check_runs", &(1..=120).map(check).collect::<Vec<_>>())
        }
        _ => page(a, "statuses", &[json!({"context": "ext", "state": "pending"})]),
    })
    .await;
    let out = z.good(&format!("github pr status --number 5 {R}")).await;
    assert!(
        out.starts_with("PR #5 [open] checks: failure (121 total)\n  ✓ success      c1\n"),
        "{out}"
    );
    assert!(
        out.ends_with("  ✗ failure      c120\n  … pending      ext\n"),
        "{out}"
    );
    let v: Value = serde_json::from_str(
        &z.good(&format!("github pr status --number 5 --json {R}"))
            .await,
    )
    .unwrap();
    assert_eq!(
        (
            v["rollup"].as_str(),
            v["head_sha"].as_str(),
            v["mergeable"].as_bool()
        ),
        (Some("failure"), Some(HEAD), Some(true))
    );
    assert_eq!(
        z.good(&format!("github pr view --number 5 {R}")).await,
        "#5 a\\u{1b}[2J [open] main ← b by ann\n1 files +2 -1, 3 comments (4 on the diff)\nhttps://git.example/org/app/pull/5\n\none\ntwo\\u{202e}\n"
    );
}

#[tokio::test]
async fn an_answer_that_lies_or_breaks_is_no_result() {
    let z = zone(None, |op, a| match (op, a["number"].as_u64()) {
        // another pull request than asked for
        ("pr.view", Some(1)) => ok(pull(2)),
        ("pr.view", _) => ok(pull(a["number"].as_u64().unwrap())),
        // fewer than there are
        ("ci.checks", _) => {
            ok(json!({"total_count": 2, "check_runs": [{"name": "a", "conclusion": "success"}]}))
        }
        // the next page is this page
        ("issue.list", _) if a["state"] == "all" => Reply {
            link: Some("<https://api.example/x?page=1>; rel=\"next\"".into()),
            ..page(a, "", &[issue(1, false)])
        },
        ("issue.list", _) if a["state"] == "closed" => text(200, "<html>"),
        ("issue.list", _) => ok(json!({"a": [], "b": []})),
        ("pr.files", _) => text(302, &json!({"message": "x"}).to_string()),
        ("pr.threads", _) => ok(json!({"data": {"repository": {"pullRequest": {"reviewThreads": {"nodes": [], "pageInfo": {"hasNextPage": true, "endCursor": null}}}}}})),
        ("pr.review_comments", _) => ok(json!([{"id": 1, "body": "x", "path": "a", "line": 1}])),
        ("issue.comments" | "pr.reviews", _) => ok(json!([])),
        // no answer at all
        ("issue.view", _) => text(0, ""),
        _ => text(502, "\u{1b}]0;x\u{7}"),
    })
    .await;
    for (line, why) in [
        (
            "pr view --number 1",
            "the answer is not about pull request #1",
        ),
        ("pr status --number 3", "the forge gave only 1 of 2"),
        ("issue list --state all", "names the same page again"),
        ("issue list --state closed", "it is not JSON"),
        ("issue list", "it is no list"),
        ("issue view --number 1", "sekimore: "),
        (
            "ci jobs --run-id 4",
            "sekimore: HTTP 502: \\u{1b}]0;x\\u{7}\n",
        ),
        ("pr files --number 5", "sekimore: HTTP 302: x\n"),
        ("pr comments --number 5", "the answer does not say where"),
    ] {
        let (code, err) = z.bad(&format!("github {line} {R}")).await;
        assert!(code == 1 && err.contains(why), "{line}: {err}");
    }
}

#[tokio::test]
async fn a_refusal_is_said_in_the_gateways_words() {
    let z = zone(None, |_, _| text(403, &json!({"message": "sekimore-gw: org/x: not in the rules", "kind": "repo_not_in_rules"}).to_string())).await;
    let (code, err) = z.bad("github pr view --number 1 --repo org/x").await;
    assert_eq!(
        (code, err.as_str()),
        (1, "sekimore: sekimore-gw: org/x: not in the rules\n")
    );
    let (code, err) = z.bad("github ci runs --ref main --repo org/x").await;
    assert_eq!(
        (code, err.as_str()),
        (
            1,
            "sekimore: denied: sekimore-gw: org/x: not in the rules\n"
        )
    );
    // mistakes of the command line, before anything is sent
    z.asked.lock().unwrap().clear();
    for line in [
        "github pr view",
        "github pr view --number x",
        "github pr view --number 1 --jsn",
        "github pr",
        "github nothing",
        "pr view --number 1",
        "jira x",
        "",
    ] {
        assert_eq!(z.bad(&format!("{line} {R}")).await.0, 2, "{line}");
    }
    assert!(z.asked.lock().unwrap().is_empty());
    let (code, err) = z.bad("pr list").await;
    assert!(code == 2 && err.contains("sekimore github pr"), "{err}");
}

#[tokio::test]
async fn a_gateway_with_the_ca_of_another_tenant_gets_nothing() {
    let z = zone(Some(Ca::new("other").unwrap()), |_, _| unreachable!()).await;
    let (code, err) = z.bad(&format!("github pr view --number 1 {R}")).await;
    assert!(
        code == 1
            && err.contains("does not show the certificate of this container's gateway files"),
        "{err}"
    );
}

#[tokio::test]
async fn a_long_log_is_read_from_its_end() {
    let z = zone(None, |op, a| match op {
        "ci.jobs" => page(
            a,
            "jobs",
            &[
                json!({"id": 1, "name": "ok", "conclusion": "success"}),
                json!({"id": 2, "name": "bad", "conclusion": "failure"}),
                json!({"id": 3, "name": "z", "conclusion": "success"}),
            ],
        ),
        _ => text(
            200,
            &(0..1000)
                .map(|n| format!("\u{1b}[31mline {n}\u{1b}[0m\u{7}\n"))
                .collect::<String>(),
        ),
    })
    .await;
    let (code, out, err) = z
        .sh(&format!("github ci log --run-id 9 --window 2 {R}"))
        .await;
    assert_eq!(
        (code, out.as_str()),
        (0, "line 998\\u{7}\nline 999\\u{7}\n")
    );
    assert_eq!(
        err,
        "== bad [failure] lines 998..1000 / 1000\n-- more above. next: sekimore github ci log --job-id 2 --before 998 --window <n>\n"
    );
    let (_, out, err) = z
        .sh(&format!("github ci log --job-id 2 --before 1 {R}"))
        .await;
    assert_eq!(
        (out.as_str(), err.as_str()),
        ("line 0\\u{7}\n", "== job 2 lines 0..1 / 1000\n")
    );
}

#[tokio::test]
async fn comments_are_read_by_a_window_and_have_their_conversation() {
    let z = zone(None, |op, a| {
        let one = |n: u64| json!({"id": n, "user": {"login": "ann"}, "created_at": format!("2026-12-01T00:00:{n:02}Z"), "body": format!("b{n}")});
        match op {
            "issue.comments" => page(a, "", &(1..=3).map(one).collect::<Vec<_>>()),
            "pr.reviews" => page(a, "", &[]),
            "pr.review_comments" => {
                let mut v = one(9);
                v["path"] = "a.rs".into();
                v["line"] = 3.into();
                page(a, "", &[v])
            }
            _ => ok(json!({"data": {"node": {"reviewThreads": {"pageInfo": {"hasNextPage": false, "endCursor": null},
                "nodes": [{"id": "PRRT_1", "isResolved": false, "comments": {"nodes": [{"databaseId": 9}]}}]}}}})),
        }
    })
    .await;
    let out = z
        .good(&format!("github pr comments --number 5 --limit 2 {R}"))
        .await;
    assert_eq!(
        out,
        "2026-12-01 ann    [comment]\n  b1\n\n2026-12-01 ann    [comment]\n  b2\n\n2026-12-01 ann    a.rs:3  #9  thread PRRT_1\n  b9\n\n(more on GitHub: this is the oldest 2 of each kind; read further with --limit, up to 1000)\n(the next 2 of each kind: --offset 2)\n"
    );
    assert_eq!(
        z.good(&format!(
            "github issue comments --number 5 --limit 2 --offset 2 {R}"
        ))
        .await,
        "2026-12-01 ann    [comment]\n  b3\n"
    );
    assert_eq!(
        z.good(&format!("github issue comments --number 5 --limit 3 {R}"))
            .await
            .matches("more on")
            .count(),
        0
    );
    assert!(
        z.good(&format!("github issue comments --number 5 --last 1 {R}"))
            .await
            .starts_with(
                "2026-12-01 ann    [comment]\n  b3\n\n(more on GitHub: this is the newest 1"
            )
    );
    assert_eq!(
        z.bad(&format!(
            "github issue comments --number 5 --last 1 --limit 2 {R}"
        ))
        .await
        .0,
        2
    );
}

#[tokio::test]
async fn files_and_a_diff() {
    let z = zone(None, |_, a| match a["number"].as_u64() {
        Some(1) => page(a, "", &[]),
        _ => page(a, "", &[json!({"filename": "a b.rs", "status": "modified", "additions": 2, "deletions": 0, "patch": "@@ -1 +4,2 @@\n+x\n+y"}), json!({"filename": "c.png", "status": "added", "additions": 0, "deletions": 0})]),
    })
    .await;
    assert_eq!(
        z.good(&format!("github pr files --number 1 {R}")).await,
        "PR #1 touches no files\n"
    );
    assert_eq!(
        z.good(&format!("github pr files --number 2 {R}")).await,
        "modified   +2     -0     a b.rs\nadded      +0     -0     c.png  (no patch: binary, or too large for GitHub to diff)\n2 files, +2 -0. sekimore github pr diff --number 2 --path <path>\n"
    );
    let (code, out, err) = z
        .sh(&format!("github pr diff --number 2 --window 2 {R}"))
        .await;
    assert_eq!((code, out.as_str()), (0, "@@ -1 +4,2 @@\n    4 + add  x\n"));
    assert_eq!(
        err,
        "== a b.rs  modified  +2 -0  (file 1/2)\n-- more of a b.rs. next: sekimore github pr diff --number 2 --path 'a b.rs' --before 2\n"
    );
    let (_, out, err) = z
        .sh(&format!(
            "github pr diff --number 2 --path a_b.rs --before 2 {R}"
        ))
        .await;
    assert_eq!(
        (out.as_str(), err.lines().last()),
        (
            "    5 + add  y\n",
            Some("-- next file: sekimore github pr diff --number 2 --path c.png")
        )
    );
    assert!(
        z.bad(&format!("github pr diff --number 2 --path nope {R}"))
            .await
            .1
            .contains("#2 does not touch nope")
    );
}

#[tokio::test]
async fn sub_issues_tasks_and_runs() {
    let z = zone(None, |op, a| match op {
        "issue.sub_issues" if a["number"] == 1 => page(a, "", &[]),
        "issue.sub_issues" => page(
            a,
            "",
            &[
                json!({"number": 7, "title": "x", "state": "closed", "repository_url": "https://api.example/repos/org/app"}),
                json!({"number": 8, "title": "y", "state": "open", "repository_url": "https://api.example/repos/org/lib"}),
                json!({"hidden": true}),
            ],
        ),
        "issue.tasks" => ok(json!({"tasks": [{"id": "dc1883", "checked": true, "text": "do it", "heading": "Plan", "parent": ""}]})),
        "ci.runs" => {
            assert_eq!(a["ref"], "v1");
            page(a, "workflow_runs", &[json!({"id": 1, "name": "ci", "event": "push", "status": "queued", "conclusion": null, "created_at": "2026-12-30T00:00:00Z"})])
        }
        _ => unreachable!(),
    })
    .await;
    assert_eq!(
        z.good(&format!("github issue sub list --number 1 {R}"))
            .await,
        "#1 has no sub-issues\n"
    );
    assert_eq!(
        z.good(&format!("github issue sub list --number 2 {R}"))
            .await,
        "#7 [closed] x\norg/lib#8 [open] y\n1 more in repositories this project cannot read, not shown\n"
    );
    assert_eq!(
        z.good(&format!("github issue tasks --number 2 {R}")).await,
        "dc1883 [x] do it   (Plan)\n"
    );
    assert_eq!(
        z.good(&format!("github ci runs --ref v1 {R}")).await,
        "ci [queued] event=push run_id=1 2026-12-30T00:00:00Z\n"
    );
}

/// A service nobody knew of when this program was built.
#[tokio::test]
async fn a_new_service_has_its_commands_without_a_new_client() {
    let z = zone(None, |op, a| match op {
        "note.add" if a["text"] == "lost" => text(0, ""),
        "note.add" if a["text"] == "evil" => ok(json!({"message": "a\u{1b}]0;x\u{7}\u{e0100}b"})),
        "note.show" => text(200, "a\u{1b}[2J\r\nb\u{202e}\n"),
        "note.list" if a["tag"] == "no" => text(302, "{}"),
        "note.add" => {
            assert_eq!(*a, json!({"text": "hi", "tag": ["a", "b"], "pin": true}));
            ok(json!({"message": "added note 1", "data": {"id": 1}}))
        }
        _ => ok(json!({"data": [{"id": 1}]})),
    })
    .await;
    assert_eq!(
        z.good("notes note add --text hi --tag a --tag b --pin")
            .await,
        "added note 1\n"
    );
    assert_eq!(
        z.good("notes note list --target ops").await,
        "[\n  {\n    \"id\": 1\n  }\n]\n"
    );
    let help = z.good("notes --help").await;
    assert!(
        help.starts_with("Short notes (plugin)\n")
            && help.contains("  notes note add  Add a note\n"),
        "{help}"
    );
    assert!(!help.contains("draw") && !help.contains("burn"), "{help}");
    let help = z.good("notes --help --show-unavailable").await;
    assert!(
        help.contains("note draw  Draw [not available: needs canvas")
            && help.contains("note burn  Burn [not allowed: the rules do not have notes:burn]"),
        "{help}"
    );
    assert!(
        z.good("notes note add --help")
            .await
            .contains("--text <TEXT>")
    );
    // what others wrote shows and steers nothing
    assert_eq!(
        z.good("notes note add --text evil").await,
        "a\\u{1b}]0;x\\u{7}\\u{e0100}b\n"
    );
    assert_eq!(z.good("notes note show").await, "a\\u{1b}[2J\nb\\u{202e}\n");
    assert_eq!(
        z.bad("notes note list --target ops --tag no").await,
        (1, "sekimore: HTTP 302: {}\n".into())
    );
    // a write whose answer is lost is not said to have failed
    let (code, err) = z.bad("notes note add --text lost").await;
    assert!(
        code == 1 && err.contains("It may have been carried out: look before you send it again"),
        "{err}"
    );
    let (code, err) = z.bad("notes note draw").await;
    assert!(code == 1 && err.contains("needs canvas"), "{err}");
}

#[tokio::test]
async fn a_command_that_0_3_did_not_have_is_made_of_the_description() {
    let z = zone(None, |op, a| {
        assert_eq!((op, a), ("repo.view", &json!({"repo": "org/app"})));
        ok(json!({"full_name": "org/app"}))
    })
    .await;
    assert_eq!(
        z.good(&format!("github repo view {R}")).await,
        "{\n  \"full_name\": \"org/app\"\n}\n"
    );
    let who = z.good("whoami").await;
    assert!(
        who.contains("org/app (read-write)")
            && who.ends_with("notes: Short notes (plugin) (sekimore notes --help)\n"),
        "{who}"
    );
}

#[tokio::test]
async fn without_the_gateways_files_it_says_what_is_missing() {
    let place = Place {
        folder: "/nonexistent".into(),
        ..Place::default()
    };
    let z = Zone {
        place,
        asked: Arc::default(),
    };
    let (code, err) = z.bad("github pr list").await;
    assert!(
        code == 1
            && err.contains("/nonexistent/services.json")
            && err.contains("A person has to look at it"),
        "{err}"
    );
}

/// What is sent for a command, and what it says.
#[tokio::test]
async fn changes_are_sent_as_the_service_takes_them_and_said_as_0_3_did() {
    let z = zone(None, |op, a| match op {
        "pr.create" | "issue.create" => ok(json!({"number": 9, "html_url": "https://git.example/org/app/9"})),
        "pr.view" => ok(pull(a["number"].as_u64().unwrap())),
        "pr.merge" => ok(json!({"merged": true, "branch_deleted": true})),
        "pr.reply" => ok(json!({"id": 50, "in_reply_to_id": 40})),
        "issue.milestones" => page(a, "", &[json!({"number": 3, "title": "1.0", "state": "open", "due_on": "2027-01-02T00:00:00Z", "open_issues": 1, "closed_issues": 2})]),
        "issue.check" => ok(json!({"changed": a["checked"] == true, "task": {"id": "x", "text": "do it", "checked": a["checked"]}})),
        _ => text(204, ""),
    })
    .await;
    for (line, op, sent, said) in [
        (
            "pr create --head b --base main --title t --draft",
            "pr.create",
            json!({"head": "b", "base": "main", "title": "t", "draft": true}),
            "#9 https://git.example/org/app/9",
        ),
        (
            "pr comment --number 5 --body x",
            "issue.comment",
            json!({"number": 5, "body": "x"}),
            "ok",
        ),
        (
            "pr comment-edit --number 5 --comment-id 7 --body x",
            "issue.comment_edit",
            json!({"id": 7, "body": "x"}),
            "ok",
        ),
        (
            "pr comment-edit --number 5 --comment-id 7 --body x --inline",
            "pr.comment_edit",
            json!({"id": 7, "body": "x"}),
            "ok",
        ),
        (
            "pr comment-delete --number 5 --comment-id 7 --inline",
            "pr.comment_delete",
            json!({"id": 7}),
            "ok",
        ),
        (
            "pr reply --number 5 --comment-id 41 --body x",
            "pr.reply",
            json!({"number": 5, "id": 41, "body": "x"}),
            "comment 41 is a reply; answered in its conversation, on #40",
        ),
        (
            "pr reply --number 5 --comment-id 40 --body x",
            "pr.reply",
            json!({"number": 5, "id": 40, "body": "x"}),
            "ok",
        ),
        (
            "pr review --number 5 --comment a.rs:3-4:why:_so",
            "pr.review",
            json!({"number": 5, "event": "COMMENT", "comments": [{"path": "a.rs", "start_line": 3, "line": 4, "body": "why: so"}]}),
            "ok",
        ),
        (
            "pr resolve --number 5 --thread-id T",
            "pr.resolve",
            json!({"number": 5, "thread_id": "T"}),
            "resolved T on #5",
        ),
        (
            "pr merge --number 5 --method squash --delete-branch",
            "pr.merge",
            json!({"number": 5, "merge_method": "squash", "delete_branch": true, "sha": HEAD}),
            "merged #5 (squash), deleted b",
        ),
        (
            "pr merge --number 5 --title T --message M",
            "pr.merge",
            json!({"number": 5, "commit_title": "T", "commit_message": "M", "sha": HEAD}),
            "merged #5",
        ),
        (
            "pr close --number 5",
            "pr.update",
            json!({"number": 5, "state": "closed"}),
            "ok",
        ),
        (
            "pr ready --number 5",
            "pr.ready",
            json!({"number": 5}),
            "PR #5 is now ready for review",
        ),
        (
            "pr update --number 5 --base next",
            "pr.update",
            json!({"number": 5, "base": "next"}),
            "updated #5",
        ),
        (
            "pr request-review --number 5 --reviewers a,b --teams c",
            "pr.request_review",
            json!({"number": 5, "reviewers": ["a", "b"], "team_reviewers": ["c"]}),
            "requested review on #5 from a, b, @c",
        ),
        (
            "pr check --number 5 --match do",
            "issue.check",
            json!({"number": 5, "match": "do", "checked": true}),
            "[x] do it in #5",
        ),
        (
            "issue check --number 5 --id x --comment-id 8 --uncheck",
            "issue.check",
            json!({"number": 5, "task_id": "x", "comment_id": 8, "checked": false}),
            "already [ ] do it in comment 8 on #5",
        ),
        (
            "issue create --title t --body b --labels x,y",
            "issue.create",
            json!({"title": "t", "body": "b", "labels": ["x", "y"]}),
            "#9 https://git.example/org/app/9",
        ),
        (
            "issue close --number 5",
            "issue.update",
            json!({"number": 5, "state": "closed"}),
            "ok",
        ),
        (
            "issue reopen --number 5",
            "issue.update",
            json!({"number": 5, "state": "open"}),
            "reopened #5",
        ),
        (
            "issue label --number 5 --labels x",
            "issue.label",
            json!({"number": 5, "labels": ["x"]}),
            "ok",
        ),
        (
            "issue unassign --number 5 --assignees a",
            "issue.unassign",
            json!({"number": 5, "assignees": ["a"]}),
            "unassigned a from #5",
        ),
        (
            "issue milestone --number 5 --milestone 1.0",
            "issue.update",
            json!({"number": 5, "milestone": 3}),
            "put #5 in milestone 1.0",
        ),
        (
            "pr milestone --number 5 --clear",
            "issue.update",
            json!({"number": 5, "milestone": null}),
            "cleared the milestone of #5",
        ),
        (
            "ci dispatch --workflow a.yml --ref main --input k=v=w",
            "ci.dispatch",
            json!({"workflow": "a.yml", "ref": "main", "inputs": {"k": "v=w"}}),
            "dispatched a.yml on main; find the run with `ci runs --ref main`",
        ),
        (
            "ci rerun --run-id 5",
            "ci.rerun_failed",
            json!({"id": 5}),
            "re-running the failed jobs of run 5",
        ),
        (
            "ci rerun --run-id 5 --all",
            "ci.rerun",
            json!({"id": 5}),
            "re-running every job of run 5",
        ),
        (
            "ci cancel --run-id 5",
            "ci.cancel",
            json!({"id": 5}),
            "cancelled run 5",
        ),
        (
            "milestone list",
            "issue.milestones",
            json!({"state": "open", "per_page": 30}),
            "1.0 [open] due 2027-01-02, 1 open / 2 closed",
        ),
    ] {
        let note = match op {
            "pr.merge" => format!("sekimore: merged at {HEAD}\n"),
            _ => String::new(),
        };
        assert_eq!(
            z.sh(&format!("github {line} {R}")).await,
            (0, format!("{said}\n"), note),
            "{line}"
        );
        let mut sent = sent;
        sent["repo"] = "org/app".into();
        let last = z.asked.lock().unwrap().last().cloned();
        assert_eq!(last, Some((op.to_string(), sent)), "{line}");
        // with an option that nobody knows nothing is sent, not even a question
        let before = z.asked.lock().unwrap().len();
        let (code, err) = z.bad(&format!("github {line} --nobody x {R}")).await;
        assert_eq!(
            (code, err.as_str()),
            (2, "sekimore: unexpected argument \"--nobody\"\n"),
            "{line}"
        );
        assert_eq!(z.asked.lock().unwrap().len(), before, "{line}");
    }
}

/// Every command that changes something, sent once whatever the answer is, and in doubt it says so.
#[tokio::test]
async fn a_change_is_sent_once_and_in_doubt_it_says_so() {
    let changes = [
        "pr create --head b --base main --title t",
        "pr comment --number 5 --body x",
        "pr comment-edit --number 5 --comment-id 4 --body x --inline",
        "pr comment-delete --number 5 --comment-id 4",
        "pr reply --number 5 --comment-id 4 --body x",
        "pr review --number 5 --body x",
        "pr resolve --number 5 --thread-id T",
        "pr merge --number 5",
        "pr merge --number 5 --delete-branch",
        "pr close --number 5",
        "pr draft --number 5",
        "pr update --number 5 --title t",
        "pr request-review --number 5 --reviewers a",
        "issue create --title t",
        "issue create --title t --parent 6",
        "issue close --number 5",
        "issue label --number 5 --labels x",
        "issue unlabel --number 5 --labels a",
        "issue assign --number 5 --assignees a",
        "issue check --number 5 --match x",
        "issue sub add --number 5 --sub 6",
        "issue sub remove --number 5 --sub 6",
        "issue milestone --number 5 --milestone m",
        "ci dispatch --workflow w --ref main",
        "ci rerun --run-id 5",
        "ci cancel --run-id 5",
        "project add-item --number 5",
        "project update-item --item-id I --field-id F --value v",
        "project archive --item-id I",
    ];
    let forge = json!({"message": "Server Error", "kind": "upstream"}).to_string();
    let said = json!({"message": "sekimore-gw: no answer. It may have been carried out: look before you send it again", "kind": "maybe_done"}).to_string();
    for (status, body) in [
        (0, ""),
        (200, "<html>"),
        (201, "{"),
        (502, &forge),
        (500, "oh"),
        (504, &said),
    ] {
        let answer = body.to_string();
        let z = zone(None, move |op, a| match op {
            "pr.view" => ok(pull(5)),
            "issue.view" => ok(issue(a["number"].as_u64().unwrap(), false)),
            "issue.milestones" => page(a, "", &[json!({"number": 3, "title": "m"})]),
            _ => text(status, &answer),
        })
        .await;
        for line in changes {
            z.asked.lock().unwrap().clear();
            let line = if line.starts_with("project") && !line.contains("add-item") {
                format!("github {line}")
            } else {
                format!("github {line} {R}")
            };
            let (code, err) = z.bad(&line).await;
            assert!(
                code == 1 && err.matches("may have been carried out").count() == 1,
                "{status} {body} {line}: {err}"
            );
            let reads = ["pr.view", "issue.view", "issue.milestones"];
            let sent = z
                .asked
                .lock()
                .unwrap()
                .iter()
                .filter(|x| !reads.contains(&x.0.as_str()))
                .count();
            assert_eq!(sent, 1, "{status} {body} {line}");
        }
    }
    // read, and no doubt about it
    let z = zone(None, |_, _| text(502, "oh")).await;
    let (_, err) = z.bad(&format!("github issue view --number 5 {R}")).await;
    assert_eq!(err, "sekimore: HTTP 502: oh\n");
}

#[tokio::test]
async fn a_gateway_of_another_version_needs_a_person() {
    for (status, kind, said) in [
        (403, "no_operation", "sekimore-gw: no such operation"),
        (
            400,
            "protocol",
            "sekimore-gw: this gateway speaks version 2",
        ),
    ] {
        let body = json!({"message": said, "kind": kind}).to_string();
        let z = zone_of(None, move |_| text(status, &body), |_, _| ok(json!({}))).await;
        for line in [
            "whoami".to_string(),
            format!("github pr view --number 5 {R}"),
        ] {
            let (code, err) = z.bad(&line).await;
            let mine = format!(
                "sekimore: github: this program ({}) speaks protocol 1",
                env!("CARGO_PKG_VERSION")
            );
            assert!(
                code == 1
                    && err.starts_with(&mine)
                    && err.contains(said)
                    && err.contains("a person has to start it anew"),
                "{err}"
            );
        }
    }
}

#[tokio::test]
async fn what_the_rules_do_not_permit_is_marked() {
    let z = zone(None, |_, _| ok(json!({}))).await;
    let help = z.good("github --help").await;
    let every = z.good("github --help --show-unavailable").await;
    let of = |t: &str, c: &str| {
        t.lines()
            .find(|l| l.starts_with(&format!("  github {c}  ")))
            .map(str::to_string)
    };
    for c in description("github")["commands"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap().replace('_', "-");
        let Some(line) = of(&every, &name) else {
            continue;
        };
        let no = c["allowed"] == false;
        assert_eq!(line.contains("[not allowed: "), no, "{line}");
        assert_eq!(of(&help, &name).is_none(), no, "{line}");
    }
    // and one whose name is not the service's
    assert_eq!(
        of(&every, "pr diff").unwrap().contains("not allowed"),
        of(&every, "pr files").unwrap().contains("not allowed")
    );
    let label = &description("github")["commands"];
    let label = label
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "issue label")
        .unwrap();
    let why = format!("[not allowed: {}]", label["why"].as_str().unwrap());
    assert!(
        of(&every, "issue label").unwrap().ends_with(&why),
        "{every}"
    );
}

#[tokio::test]
async fn a_merge_names_the_commit_it_was_of() {
    let z = zone(None, |op, a| match op {
        "pr.view" if a["number"] == 8 => text(502, "oh"),
        "pr.view" if a["number"] == 7 => text(
            403,
            &json!({"message": "no", "kind": "not_permitted"}).to_string(),
        ),
        "pr.view" => ok(pull(a["number"].as_u64().unwrap())),
        "pr.merge" if a["number"] == 6 => ok(json!({"message": "queued"})),
        _ => ok(json!({"merged": true, "sha": "c0ffee"})),
    })
    .await;
    let sent = || {
        z.asked
            .lock()
            .unwrap()
            .iter()
            .map(|x| (x.0.clone(), x.1["sha"].clone()))
            .collect::<Vec<_>>()
    };
    let line = |more: &str| format!("github pr merge {R} --number {more}");
    let note = |h: &str| {
        (
            0,
            "merged #5\n".to_string(),
            format!("sekimore: merged at {h} as c0ffee\n"),
        )
    };
    assert_eq!(z.sh(&line("5")).await, note(HEAD));
    // the one that was reviewed: it is not looked up
    let other = "b".repeat(40);
    z.asked.lock().unwrap().clear();
    assert_eq!(z.sh(&line(&format!("5 --sha {other}"))).await, note(&other));
    assert_eq!(sent(), [("pr.merge".to_string(), json!(other))]);
    // also when the branch goes, for which the pull request is looked at
    z.asked.lock().unwrap().clear();
    assert!(
        z.sh(&line(&format!("5 --delete-branch --sha {other}")))
            .await
            .2
            .contains(&other)
    );
    assert_eq!(sent()[1], ("pr.merge".to_string(), json!(other)));
    // not known for another reason than the rules: nothing is merged
    z.asked.lock().unwrap().clear();
    let (code, err) = z.bad(&line("8")).await;
    assert_eq!((code, err.as_str()), (1, "sekimore: HTTP 502: oh\n"));
    assert_eq!(sent(), [("pr.view".to_string(), Value::Null)]);
    // half a name of a commit is never the head: said here, not as "it has moved"
    z.asked.lock().unwrap().clear();
    let (code, err) = z.bad(&line("5 --sha bbbbbbb")).await;
    assert!(
        code == 2 && err.contains("--sha is a whole commit"),
        "{err}"
    );
    assert!(sent().is_empty());
    // merging without reading is permitted
    assert_eq!(
        z.sh(&line("7")).await,
        (
            0,
            "merged #7\n".into(),
            "sekimore: merged as c0ffee; the head was not looked at (pr:read)\n".into()
        )
    );
    let (code, err) = z.bad(&line("6")).await;
    assert_eq!(
        (code, err.as_str()),
        (
            1,
            "sekimore: the answer does not say that #6 is merged: queued. It may have been carried out: look before you send it again\n"
        )
    );
}

#[tokio::test]
async fn a_change_that_is_not_made_or_not_known_is_said() {
    let z = zone(None, |op, a| match op {
        "pr.view" => ok(pull(a["number"].as_u64().unwrap())),
        "pr.merge" if a["number"] == 5 => ok(
            json!({"merged": true, "branch_deleted": false, "branch_message": "it is protected"}),
        ),
        "pr.merge" => text(
            405,
            &json!({"message": "Pull Request is not mergeable"}).to_string(),
        ),
        "issue.comment" => text(0, ""),
        "pr.create" => ok(json!({})),
        "issue.unlabel" if a["label"] == "b" => {
            text(404, &json!({"message": "Label does not exist"}).to_string())
        }
        _ => text(204, ""),
    })
    .await;
    let (code, out, err) = z
        .sh(&format!("github pr merge --number 5 --delete-branch {R}"))
        .await;
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (
            0,
            "merged #5\n",
            format!("sekimore: merged at {HEAD}\nsekimore: b is not deleted: it is protected\n")
                .as_str()
        )
    );
    for (line, code, why) in [
        (
            "pr merge --number 6",
            1,
            "sekimore: HTTP 405: Pull Request is not mergeable\n",
        ),
        (
            "issue comment --number 1 --body x",
            1,
            "It may have been carried out: look before you send it again\n",
        ),
        (
            "pr create --head b --base main --title t",
            1,
            "It may have been carried out: look before you send it again\n",
        ),
        (
            "issue unlabel --number 1 --labels a,b,c",
            1,
            "sekimore: b: HTTP 404: Label does not exist; removed before it: a\n",
        ),
    ] {
        let got = z.bad(&format!("github {line} {R}")).await;
        assert!(got.0 == code && got.1.ends_with(why), "{line}: {got:?}");
    }
    // mistakes: nothing is sent
    z.asked.lock().unwrap().clear();
    for (line, code) in [
        ("pr create --head b --base main", 2),
        ("pr update --number 5", 2),
        ("pr comment --number 5", 2),
        ("pr merge --number 5 --squash", 2),
        ("pr request-review --number 5", 2),
        ("pr review --number 5 --comment a.rs:x:y", 1),
        ("pr check --number 5", 1),
        ("issue label --number 5 --labels ,", 2),
        ("issue sub add --number 5", 2),
        ("issue sub add --number 5 --sub x", 1),
        ("ci dispatch --workflow a --ref b --input k", 2),
        ("issue close --number 0", 2),
        // a variable that was not set
        ("pr merge --number 5 --sha=", 2),
        ("pr create --head h --base b --title=", 2),
        ("issue create --title=", 2),
        ("pr comment --number 5 --body=", 2),
        ("issue comment --number 5 --body=", 2),
        ("pr comment-edit --number 5 --comment-id 4 --body=", 2),
        ("pr request-review --number 5 --reviewers a --teams=", 2),
        ("issue label --number 5 --labels=,", 2),
        // nor does a filter drop out
        ("issue list --labels=", 2),
        ("issue list --labels=,", 2),
        ("issue list --assignee=", 2),
        ("issue list --milestone=", 2),
        ("pr list --author=", 2),
        ("pr list --base=", 2),
        ("pr list --state=", 2),
        ("ci runs --ref=", 2),
        ("project list --status=", 2),
        ("project list --labels=", 2),
        ("project list --field Status=", 2),
        ("project list --field=", 2),
        ("project list --field Status", 1),
        ("pr review --number 5 --body x --comment=", 2),
        // nor does a part of a list
        ("issue label --number 5 --labels bug,", 2),
        ("issue unlabel --number 5 --labels ,bug", 2),
        ("issue create --title t --labels bug,,x", 2),
        ("issue list --labels bug,", 2),
        ("issue sub add --number 5 --sub 6 --sub=", 2),
        ("issue sub add --number 5 --sub 6,", 2),
        ("pr request-review --number 5 --reviewers a,", 2),
        ("project update-item --item-id i --field-id f --value=", 2),
        ("pr merge --number 5 --method=", 2),
        ("pr merge --number 5 --title=", 2),
        ("pr merge --number 5 --message=", 2),
        ("pr update --number 5 --title t --body=", 2),
        ("pr review --number 5 --body x --event=", 2),
        ("pr review --number 5 --body x --comments-file=", 2),
        ("issue check --number 5 --match x --under=", 2),
        ("issue check --number 5 --match x --parent=", 2),
        ("issue check --number 5 --match x --id=", 2),
        ("pr comment-delete --number 5 --comment-id 0", 2),
        ("pr review --number 5", 2),
        ("pr review --number 5 --event request_changes", 2),
    ] {
        assert_eq!(z.bad(&format!("github {line} {R}")).await.0, code, "{line}");
    }
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let big = format!(
        r#"[{{"path":"a","line":1,"body":"{}"}}]"#,
        "x".repeat(1 << 20)
    );
    for (name, content, why) in [
        ("big.json", big.as_str(), "is larger than 1 MiB"),
        (
            "side.json",
            r#"[{"path":"a","line":1,"body":"x","side":"LEFT"}]"#,
            "side is not known",
        ),
        (
            "start.json",
            r#"[{"path":"a","line":3,"body":"x","start_line":"1"}]"#,
            "is not [{path",
        ),
    ] {
        let file = dir.join(name);
        std::fs::write(&file, content).unwrap();
        let (code, err) = z
            .bad(&format!(
                "github pr review --number 5 --comments-file {} {R}",
                file.display()
            ))
            .await;
        assert!(code == 1 && err.contains(why), "{name}: {err}");
    }
    let (code, err) = z.bad("github issue close --number 5 --repo=").await;
    assert_eq!(
        (code, err.as_str()),
        (
            2,
            "sekimore: --repo is empty: give it a value or leave it out\n"
        )
    );
    assert!(z.asked.lock().unwrap().is_empty());
    // approving needs no words
    z.good(&format!("github pr review --number 5 --event APPROVE {R}"))
        .await;
}

#[tokio::test]
async fn what_may_not_be_read_is_not_called_none() {
    let z = zone(None, |op, _| match op {
        "repo.labels" => text(
            403,
            &json!({"message": "not permitted", "kind": "not_permitted"}).to_string(),
        ),
        _ => ok(json!([])),
    })
    .await;
    assert_eq!(
        z.good(&format!("github repo vocabulary {R}")).await,
        "labels:     (not read: not permitted)\nassignees:  (none)\nmilestones: (none)\n"
    );
}

#[tokio::test]
async fn sub_issues_are_looked_at_first_and_linked_one_by_one() {
    let z = zone(None, |op, a| match op {
        "issue.view" if a["number"] == 404 => {
            text(404, &json!({"message": "Not Found"}).to_string())
        }
        "issue.view" => ok(issue(a["number"].as_u64().unwrap(), a["number"] == 8)),
        "issue.create" => ok(json!({"number": 9, "html_url": "u"})),
        "issue.sub_issue_add" if a["child"] == 2 => ok(json!({"changed": false})),
        "issue.sub_issue_add" if a["child"] == 3 || a["number"] == 77 => {
            text(422, &json!({"message": "too deep"}).to_string())
        }
        _ => ok(json!({})),
    })
    .await;
    assert_eq!(
        z.good(&format!(
            "github issue sub add --number 1 --sub 2,org/lib#5 --sub #6 {R}"
        ))
        .await,
        "#2 is already a sub-issue of #1\nadded org/lib#5 as a sub-issue of #1\nadded #6 as a sub-issue of #1\n"
    );
    assert_eq!(
        z.good(&format!("github issue sub remove --number 1 --sub 6 {R}"))
            .await,
        "removed #6 from the sub-issues of #1\n"
    );
    let (_, err) = z
        .bad(&format!("github issue sub add --number 1 --sub 6,3,7 {R}"))
        .await;
    assert_eq!(
        err,
        "sekimore: added #6 as a sub-issue of #1\n#3: HTTP 422: too deep\n"
    );
    let links = || {
        z.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|x| x.0 != "issue.view")
            .count()
    };
    let before = links();
    assert!(
        z.bad(&format!("github issue sub add --number 1 --sub 6,8 {R}"))
            .await
            .1
            .contains("org/app#8 is a pull request")
    );
    assert!(
        z.bad(&format!("github issue sub add --number 1 --sub 6,404 {R}"))
            .await
            .1
            .contains("#404: HTTP 404: Not Found")
    );
    // no parent, no issue
    assert_eq!(
        z.bad(&format!("github issue create --title t --parent 404 {R}"))
            .await
            .0,
        1
    );
    assert_eq!(links(), before);
    assert_eq!(
        z.good(&format!(
            "github issue create --title t --parent org/lib#5 {R}"
        ))
        .await,
        "#9 u\nsub-issue of org/lib#5\n"
    );
    let (_, err) = z
        .bad(&format!("github issue create --title t --parent 77 {R}"))
        .await;
    assert_eq!(
        err,
        "sekimore: opened #9 (u) but did not make it a sub-issue of #77: HTTP 422: too deep\n"
    );
}

/// A page of a board, with cursors that are the number of items before it.
fn board(a: &Value, count: u64) -> Reply {
    let from = a["after"].as_str().map_or(0, |c| c.parse().unwrap());
    let end = count.min(from + a["first"].as_u64().unwrap());
    let one = |n: u64| {
        json!({"id": format!("PVTI_{n}"), "type": "ISSUE", "updatedAt": "2026-12-30T00:00:00Z", "fieldValues": {"nodes": [{"name": if n == 230 { "Done" } else { "Todo" }, "field": {"name": "Status"}}]},
            "content": {"number": n, "title": "t", "repository": {"nameWithOwner": "org/app"}}})
    };
    let nodes: Vec<Value> = (from + 1..=end).map(one).collect();
    ok(
        json!({"data": {"node": {"items": {"totalCount": count, "nodes": nodes, "pageInfo": {"hasNextPage": end < count, "endCursor": end.to_string()}}}}}),
    )
}

#[tokio::test]
async fn a_board_is_read_page_by_page_and_as_a_whole_when_it_is_narrowed() {
    let z = zone(None, |op, a| {
        assert_eq!(a["board"], "orgs/org/projects/3");
        match op {
            "project.list" => board(a, 230),
            "project.fields" => ok(json!({"data": {"node": {"fields": {"nodes": [{"id": "F"}], "pageInfo": {"hasNextPage": false, "endCursor": null}}}}})),
            "project.add_item" => ok(json!({"data": {"addProjectV2ItemById": {"item": {"id": "PVTI_x"}}}})),
            _ => ok(json!({"data": {}})),
        }
    })
    .await;
    let (code, out, err) = z.sh("github project list --board 3 --first 2").await;
    assert_eq!(
        (code, out.as_str()),
        (
            0,
            "org/app#1 PVTI_1  Status: Todo  t\norg/app#2 PVTI_2  Status: Todo  t\n"
        )
    );
    assert_eq!(
        err,
        "2 of 230 items shown; the next page: --after 2 (or --all for every page)\n"
    );
    assert_eq!(
        z.good("github project list --first 100 --after 228")
            .await
            .lines()
            .count(),
        2
    );
    assert_eq!(
        z.good("github project list --all").await.lines().count(),
        230
    );
    assert_eq!(
        z.good("github project list --status done").await,
        "org/app#230 PVTI_230  Status: Done  t\n"
    );
    assert_eq!(z.good("github project list --status none").await, "");
    let v: Value =
        serde_json::from_str(&z.good("github project list --status done --json").await).unwrap();
    assert_eq!(
        (v[0]["fields"]["Status"].as_str(), v[0]["type"].as_str()),
        (Some("Done"), Some("issue"))
    );
    assert_eq!(
        z.good("github project summary").await,
        "230 items\nby Status: Todo 229, Done 1\nby assignee: (nobody) 230\n"
    );
    assert!(
        z.good("github project fields")
            .await
            .contains("\"id\": \"F\"")
    );
    assert_eq!(
        z.sh(&format!("github project add-item --board 3 --number 5 {R}"))
            .await,
        (
            0,
            "item: PVTI_x\n".into(),
            "sekimore: on orgs/org/projects/3\n".into()
        )
    );
    let line = r#"github project update-item --board 3 --item-id I --field-id F --value {"singleSelectOptionId":"o"}"#;
    assert_eq!(z.good(line).await, "ok\n");
    let last = z.asked.lock().unwrap().last().cloned().unwrap().1;
    assert_eq!(
        last,
        json!({"board": "orgs/org/projects/3", "item_id": "I", "field_id": "F", "value": {"singleSelectOptionId": "o"}})
    );
    // as in 0.3, but for a number, which the forge takes only in an object
    for (given, sent) in [
        ("5", json!({"number": 5})),
        ("v", json!({"text": "v"})),
        ("{bad", json!({"text": "{bad"})),
        (r#"{"text":""}"#, json!({"text": ""})),
    ] {
        z.good(&format!(
            "github project update-item --item-id I --field-id F --value {given}"
        ))
        .await;
        assert_eq!(z.asked.lock().unwrap().last().unwrap().1["value"], sent);
    }
    for (words, op) in [
        ("archive", "project.archive"),
        ("unarchive", "project.unarchive"),
    ] {
        assert_eq!(
            z.good(&format!("github project {words} --item-id I")).await,
            format!("{words}d I\n")
        );
        assert_eq!(z.asked.lock().unwrap().last().unwrap().0, op);
    }
    assert_eq!(
        z.bad("github project list --board 4").await,
        (
            2,
            "sekimore: which board? --board one of: orgs/org/projects/3\n".into()
        )
    );
    assert_eq!(z.bad("github project list --all --first 3").await.0, 2);
    for (option, want) in [("archived", "only"), ("include-archived", "include")] {
        z.good(&format!("github project list --{option} --all"))
            .await;
        let last = z.asked.lock().unwrap().last().cloned().unwrap().1;
        assert_eq!(last["archived"], want);
    }
    let both = "github project list --archived --include-archived";
    assert_eq!(z.bad(both).await.0, 2);
}

fn a_run(n: u64, workflow: &str) -> Value {
    json!({"id": n, "name": workflow, "event": "push", "status": "completed", "conclusion": "success", "created_at": format!("2026-12-{:02}T00:00:00Z", 1 + n % 30)})
}

#[tokio::test]
async fn runs_are_newest_first_and_a_pull_request_has_the_newest_of_each_workflow() {
    let z = zone(None, |op, a| match op {
        "pr.view" if a["number"] == 6 => {
            let mut p = pull(6);
            p["head"]["sha"] = "short".into();
            ok(p)
        }
        "pr.view" => ok(pull(5)),
        "ci.runs" if a["ref"] == "none" => page(a, "workflow_runs", &[]),
        "ci.runs" if a["ref"] == "gone" => text(404, &json!({"message": "org/app has no ref gone", "kind": "no_ref"}).to_string()),
        "ci.runs" if a["ref"] == "short" || a["head_sha"] == "short" => {
            ok(json!({"total_count": 40, "workflow_runs": [a_run(1, "ci")]}))
        }
        // the forge counts more than it gives
        "ci.runs" if a["ref"] == "busy" => {
            let all: Vec<Value> = (0..1000).map(|n| a_run(n, "ci")).collect();
            let mut r = page(a, "workflow_runs", &all);
            r.body = r.body.replace("\"total_count\":1000", "\"total_count\":1500");
            r
        }
        "ci.runs" => page(a, "workflow_runs", &[a_run(3, "ci"), a_run(9, "ci"), a_run(4, "docs"), a_run(1, "docs")]),
        "ci.jobs" => page(a, "jobs", &[json!({"id": a["id"].as_u64().unwrap() * 10, "name": "j", "status": "completed", "conclusion": "failure"})]),
        _ => unreachable!(),
    })
    .await;
    let ids = |out: String| -> Vec<String> {
        out.lines()
            .map(|l| {
                l.split("run_id=")
                    .nth(1)
                    .unwrap()
                    .split(' ')
                    .next()
                    .unwrap()
                    .into()
            })
            .collect()
    };
    assert_eq!(
        ids(z.good(&format!("github ci runs --ref main {R}")).await),
        ["9", "4", "3", "1"]
    );
    assert_eq!(
        z.good(&format!("github ci runs --ref none {R}")).await,
        "no workflow runs for ref none\n"
    );
    assert_eq!(
        z.bad(&format!("github ci runs --ref gone {R}")).await,
        (1, "sekimore: org/app has no ref gone\n".into())
    );
    // a run that is missing could be the one that failed
    for line in ["ci runs --ref short", "ci jobs --number 6"] {
        let (code, err) = z.bad(&format!("github {line} {R}")).await;
        assert!(
            code == 1 && err.contains("the forge gave only 1 of 40"),
            "{line}: {err}"
        );
    }
    let (code, out, err) = z.sh(&format!("github ci runs --ref busy {R}")).await;
    assert_eq!(
        (code, out.lines().count(), err.as_str()),
        (
            0,
            1000,
            "sekimore: there are 1500 runs; these are the newest 1000\n"
        )
    );
    assert_eq!(
        z.good(&format!("github ci jobs --number 5 {R}")).await,
        "ci / j [failure] job_id=90\ndocs / j [failure] job_id=40\n"
    );
    let commit = "0123456789012345678901234567890123456789";
    z.good(&format!("github ci runs --ref {commit} {R}")).await;
    assert_eq!(
        z.asked.lock().unwrap().last().unwrap().1["head_sha"],
        commit
    );
}

#[tokio::test]
async fn a_parent_this_zone_may_not_read_is_not_named() {
    let z = zone(None, |_, a| {
        let mut i = issue(a["number"].as_u64().unwrap(), false);
        match a["number"].as_u64() {
            Some(1) => i["parent_hidden"] = true.into(),
            Some(2) => i["parent_issue_url"] = "https://api.example/repos/secret/x/issues/7".into(),
            _ => i["parent_issue_url"] = "https://api.example/repos/org/app/issues/7".into(),
        }
        ok(i)
    })
    .await;
    for n in [1, 2] {
        let v: Value = serde_json::from_str(
            &z.good(&format!("github issue view --number {n} --json {R}"))
                .await,
        )
        .unwrap();
        assert_eq!(
            (&v["parent"], &v["parent_outside_project"]),
            (&Value::Null, &json!(true))
        );
        assert!(
            !z.good(&format!("github issue view --number {n} {R}"))
                .await
                .contains("secret")
        );
    }
    assert!(
        z.good(&format!("github issue view --number 3 {R}"))
            .await
            .contains("#7")
    );
}

/// A Dependabot alert as GitHub sends it (from memory, cut down). Newest first, so the first of
/// `n` is numbered `n`.
fn alert(number: u64, state: &str) -> Value {
    let mut v = json!({
        "number": number, "state": state,
        "dependency": {"package": {"ecosystem": "cargo", "name": format!("crate{number}")}, "manifest_path": "Cargo.lock", "scope": "runtime"},
        "security_advisory": {"ghsa_id": format!("GHSA-{number}"), "cve_id": null, "summary": "Bad thing", "severity": "high"},
        "security_vulnerability": {"first_patched_version": {"identifier": "1.2.3"}},
        "html_url": format!("https://git.example/org/app/security/dependabot/{number}"),
        "dismissed_reason": null,
    });
    if state == "dismissed" {
        v["dismissed_reason"] = "not_used".into();
    }
    v
}

/// Alerts in pages that Dependabot marks by a cursor of its own: no page numbers.
fn alerts(a: &Value, total: u64) -> Reply {
    let per = a["per_page"].as_u64().unwrap_or(30);
    let from: u64 = a["after"]
        .as_str()
        .map_or(0, |c| c.strip_prefix("cursor:").unwrap().parse().unwrap());
    let end = (from + per).min(total);
    let items: Vec<Value> = (from..end).map(|i| alert(total - i, "open")).collect();
    let mut r = ok(json!(items));
    if end < total {
        r.link = Some(format!(
            "<https://api.example/x?per_page={per}&after=cursor%3A{end}>; rel=\"next\""
        ));
    }
    r
}

#[tokio::test]
async fn alerts_are_listed_a_page_at_a_time_by_dependabots_cursor() {
    let total = std::sync::atomic::AtomicU64::new(0);
    let total = Arc::new(total);
    let t = total.clone();
    let z = zone(None, move |op, a| {
        assert_eq!(op, "security.alerts");
        alerts(a, t.load(Ordering::Relaxed))
    })
    .await;
    let row = |n: u64| {
        format!(
            "#{n} [high] cargo/crate{n} Cargo.lock (runtime) GHSA-{n} fixed in 1.2.3 — Bad thing\n"
        )
    };
    // none
    assert_eq!(
        z.good(&format!("github security alerts {R}")).await,
        "no open Dependabot alerts in org/app\n"
    );
    assert_eq!(
        z.good(&format!("github security alerts --state dismissed {R}"))
            .await,
        "no dismissed Dependabot alerts in org/app\n"
    );
    let (code, out, _) = z.sh(&format!("github security alerts --json {R}")).await;
    assert_eq!((code, out.trim()), (0, "[]"));
    // exactly a page: nothing about more
    total.store(100, Ordering::Relaxed);
    let out = z.good(&format!("github security alerts {R}")).await;
    assert_eq!(out.lines().count(), 100);
    assert!(
        out.starts_with(&row(100)) && out.ends_with(&row(1)),
        "{out}"
    );
    {
        let asked = z.asked.lock().unwrap();
        let last = asked.last().unwrap();
        assert_eq!(last.1["per_page"], 100);
        assert_eq!(last.1["state"], "open");
        assert_eq!(last.1["direction"], "desc");
    }
    // more pages: the last line names --after, with the cursor as Dependabot gave it
    total.store(150, Ordering::Relaxed);
    let out = z.good(&format!("github security alerts {R}")).await;
    assert_eq!(out.lines().count(), 101);
    let more =
        "(more on GitHub: --after cursor:100.0.100 for the next page, or --all for every page)\n";
    assert!(out.ends_with(more), "{out}");
    // the last page
    let out = z
        .good(&format!(
            "github security alerts --after cursor:100.0.100 {R}"
        ))
        .await;
    assert_eq!(out.lines().count(), 50);
    assert!(out.starts_with(&row(50)) && out.ends_with(&row(1)), "{out}");
    // a smaller page, and the rest of it by --all
    let out = z
        .good(&format!("github security alerts --limit 2 {R}"))
        .await;
    assert_eq!(
        out,
        row(150)
            + &row(149)
            + "(more on GitHub: --after cursor:2.0.2 for the next page, or --all for every page)\n"
    );
    let (code, out, _) = z
        .sh(&format!("github security alerts --all --json {R}"))
        .await;
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((code, v.as_array().unwrap().len()), (0, 150));
    assert_eq!(v[0]["number"], 150);
    assert_eq!(v[0]["fixed_in"], "1.2.3");
    assert!(v[0].get("cve_id").is_none());
    // `all` asks for no state
    z.good(&format!("github security alerts --state all --limit 1 {R}"))
        .await;
    assert!(
        z.asked
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .1
            .get("state")
            .is_none()
    );
    // a cursor that the command did not print is refused, and nothing is asked
    let before = z.asked.lock().unwrap().len();
    for bad in [
        "after=x&state=all",
        "cursor:100",
        "100.0.0",
        "x.200.100",
        "",
    ] {
        if bad.is_empty() {
            continue;
        }
        let (code, err) = z
            .bad(&format!("github security alerts --after {bad} {R}"))
            .await;
        assert_eq!(code, 1, "{bad}");
        assert!(err.contains("--after takes the cursor"), "{bad}: {err}");
    }
    assert_eq!(z.asked.lock().unwrap().len(), before);
    let (code, err) = z
        .bad(&format!("github security alerts --state merged {R}"))
        .await;
    assert!(code == 2 && err.contains("--state is open"), "{err}");
}

#[tokio::test]
async fn an_alert_is_shown_and_set_aside_with_a_reason() {
    let z = zone(None, |op, a| match op {
        "security.alert" => ok(alert(a["number"].as_u64().unwrap(), "dismissed")),
        "security.update" => {
            let mut v = alert(a["number"].as_u64().unwrap(), "open");
            if a["state"] == "dismissed" {
                v = alert(a["number"].as_u64().unwrap(), "dismissed");
                v["dismissed_reason"] = a["dismissed_reason"].clone();
            }
            ok(v)
        }
        _ => unreachable!("{op}"),
    })
    .await;
    assert_eq!(
        z.good(&format!("github security view --number 7 {R}"))
            .await,
        "#7 [high] cargo/crate7 Cargo.lock (runtime) GHSA-7 fixed in 1.2.3 [dismissed: not_used] — Bad thing\nhttps://git.example/org/app/security/dependabot/7\n"
    );
    let v: Value = serde_json::from_str(
        &z.good(&format!("github security view --number 7 --json {R}"))
            .await,
    )
    .unwrap();
    assert_eq!(
        (
            v["state"].as_str(),
            v["url"].as_str(),
            v["package"].as_str()
        ),
        (
            Some("dismissed"),
            Some("https://git.example/org/app/security/dependabot/7"),
            Some("crate7")
        )
    );
    let (code, out, err) = z
        .argv(&[
            "github",
            "security",
            "dismiss",
            "--number",
            "7",
            "--reason",
            "not_used",
            "--comment",
            "test only",
            R.split(' ').next().unwrap(),
            "org/app",
        ])
        .await;
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (0, "dismissed alert #7 (not_used)\n", "")
    );
    let sent = z.asked.lock().unwrap().last().unwrap().clone();
    assert_eq!(sent.0, "security.update");
    assert_eq!(
        sent.1,
        json!({"repo": "org/app", "number": 7, "state": "dismissed", "dismissed_reason": "not_used", "dismissed_comment": "test only"})
    );
    assert_eq!(
        z.good(&format!("github security reopen --number 7 {R}"))
            .await,
        "reopened alert #7\n"
    );
    let sent = z.asked.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        sent.1,
        json!({"repo": "org/app", "number": 7, "state": "open"})
    );
    // refused before anything is sent
    let before = z.asked.lock().unwrap().len();
    let long = "x".repeat(281);
    for (args, want) in [
        (vec!["--number", "7"], "--reason is missing"),
        (
            vec!["--number", "7", "--reason", "meh"],
            "--reason is one of fix_started",
        ),
        (
            vec!["--number", "7", "--reason", "not_used", "--comment", &long],
            "--comment is at most 280",
        ),
        (vec!["--reason", "not_used"], "--number is missing"),
    ] {
        let mut argv = vec!["github", "security", "dismiss", "--repo", "org/app"];
        argv.extend(args.iter());
        let (code, out, err) = z.argv(&argv).await;
        assert_eq!((code, out.as_str()), (2, ""), "{args:?}");
        assert!(err.contains(want), "{args:?}: {err}");
    }
    assert_eq!(z.asked.lock().unwrap().len(), before);
    // a comment of 280 characters is the most there is, counted in characters
    let comment = "é".repeat(280);
    let (code, _, err) = z
        .argv(&[
            "github",
            "security",
            "dismiss",
            "--number",
            "7",
            "--reason",
            "fix_started",
            "--comment",
            &comment,
            "--repo",
            "org/app",
        ])
        .await;
    assert_eq!((code, err.as_str()), (0, ""));
}

#[tokio::test]
async fn a_403_for_the_scope_is_not_the_rules_refusal() {
    let z = zone(None, |_, a| {
        if a["repo"] == "org/x" {
            text(403, &json!({"message": "sekimore-gw: security:dismiss is not permitted on org/x by the approved rules", "kind": "not_permitted"}).to_string())
        } else {
            text(403, &json!({"message": "Resource not accessible by personal access token (sekimore-gw: A sign-in without the security_events scope gets this, and so does a repository with Dependabot alerts turned off. For the first the person has to sign in again with security_events; for the second nothing here helps)", "kind": "upstream"}).to_string())
        }
    })
    .await;
    let (code, err) = z.bad("github security alerts --repo org/app").await;
    assert_eq!(code, 1);
    assert!(
        err.starts_with("sekimore: HTTP 403: Resource not accessible"),
        "{err}"
    );
    assert!(
        err.contains("security_events") && !err.contains("denied:"),
        "{err}"
    );
    let (code, err) = z
        .bad("github security reopen --number 7 --repo org/x")
        .await;
    assert_eq!(code, 1);
    assert!(
        err.starts_with("sekimore: denied: sekimore-gw: security:dismiss is not permitted"),
        "{err}"
    );
}

/// A hit as the gateway gives it on (GitHub's own, cut down to what a line shows; from memory).
fn hit(n: u64) -> Value {
    let mut v = json!({"number": n, "title": format!("Hit {n}"), "state": "open",
        "repository_url": "https://api.github.com/repos/org/app", "html_url": format!("https://git.example/org/app/issues/{n}"),
        "updated_at": "2026-12-30T10:00:00Z", "user": {"login": "ann"}, "assignees": [], "milestone": null});
    if n % 5 == 0 {
        v["pull_request"] = json!({});
    }
    if n == 1 {
        v["assignees"] = json!([{"login": "bob"}, {"login": "cy"}]);
        v["milestone"] = json!({"title": "1.0"});
    }
    v
}

/// The search of the forge in pages of `per`: GitHub serves the first 1000 and names no page past them.
fn results(a: &Value, total: u64) -> Reply {
    let n = |k: &str, or: u64| a[k].as_u64().unwrap_or(or);
    let (per, page) = (n("per_page", 30), n("page", 1));
    let served = total.min(1000);
    let items: Vec<Value> = (1..=served)
        .skip(((page - 1) * per) as usize)
        .take(per as usize)
        .map(hit)
        .collect();
    let mut r = ok(json!({"total_count": total, "incomplete_results": false, "items": items}));
    if page * per < served {
        r.link = Some(format!(
            "<https://api.example/search/issues?q=x&per_page={per}&page={}>; rel=\"next\"",
            page + 1
        ));
    }
    r
}

#[tokio::test]
async fn a_search_lists_issues_and_pull_requests_a_page_at_a_time() {
    let total = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let t = total.clone();
    let z = zone(None, move |op, a| {
        assert_eq!(op, "search.issues");
        results(a, t.load(Ordering::Relaxed))
    })
    .await;
    let row = |n: u64| {
        let kind = if n % 5 == 0 { "pr" } else { "issue" };
        let more = if n == 1 {
            ", assignees: bob, cy, milestone: 1.0"
        } else {
            ""
        };
        format!("org/app#{n} [open] Hit {n} ({kind}{more})\n")
    };
    let rows = |from: u64, to: u64| (from..=to).map(row).collect::<String>();
    let more = |c: &str| {
        format!("(more on GitHub: --after {c} for the next page, or --all for every page)\n")
    };
    // none
    assert_eq!(
        z.good("github search is:open_nothing").await,
        "no match in this project\n"
    );
    // exactly a page: nothing about more
    total.store(20, Ordering::Relaxed);
    assert_eq!(z.good("github search is:open label:bug").await, rows(1, 20));
    {
        let asked = z.asked.lock().unwrap();
        let last = asked.last().unwrap();
        assert_eq!(last.1["query"], "is:open label:bug");
        assert_eq!(last.1["per_page"], 20);
        assert!(last.1.get("owner").is_none() && last.1.get("repo").is_none());
    }
    // more pages, the last but one, the last
    total.store(45, Ordering::Relaxed);
    assert_eq!(
        z.good("github search is:open").await,
        rows(1, 20) + &more("2.0.20")
    );
    assert_eq!(
        z.good("github search is:open --after 2.0.20").await,
        rows(21, 40) + &more("3.0.20")
    );
    assert_eq!(
        z.good("github search is:open --after 3.0.20").await,
        rows(41, 45)
    );
    // a query, and --limit and --owner after it
    assert_eq!(
        z.good("github search is:open --limit 2 --owner org").await,
        rows(1, 2) + &more("2.0.2")
    );
    assert_eq!(z.asked.lock().unwrap().last().unwrap().1["owner"], "org");
    // --all, and --json
    let (code, out, err) = z.sh("github search is:open --all --json").await;
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (code, err.as_str(), v.as_array().unwrap().len()),
        (0, "", 45)
    );
    assert_eq!(
        v[0],
        json!({"number": 1, "title": "Hit 1", "state": "open", "kind": "issue", "repository": "org/app", "author": "ann",
            "html_url": "https://git.example/org/app/issues/1", "updated_at": "2026-12-30T10:00:00Z",
            "assignees": ["bob", "cy"], "milestone": "1.0"})
    );
    assert_eq!(v[4]["kind"], "pr");
    // the updated day is shown when the query orders by it
    total.store(1, Ordering::Relaxed);
    assert_eq!(
        z.good("github search is:open sort:updated").await,
        "org/app#1 [open] Hit 1 (issue, assignees: bob, cy, milestone: 1.0, updated 2026-12-30)\n"
    );
    // the end of what GitHub serves: 1000 of 1500, and the last page says so
    total.store(1500, Ordering::Relaxed);
    let out = z.good("github search x --limit 100 --after 10.0.100").await;
    assert_eq!(out.lines().count(), 101);
    assert!(out.ends_with(
        "(GitHub's search serves the first 1000 of its 1500 results; narrow the query for the rest)\n"
    ), "{out}");
    let out = z.good("github search x --limit 100 --after 9.0.100").await;
    assert!(out.ends_with(&more("10.0.100")), "{out}");
    // an exact 1000 has nothing to say
    total.store(1000, Ordering::Relaxed);
    let out = z.good("github search x --limit 100 --after 10.0.100").await;
    assert_eq!(out.lines().count(), 100);
    // mistakes of the command line: no request
    let before = z.asked.lock().unwrap().len();
    let (code, err) = z.bad("github search").await;
    assert!(code == 2 && err.contains("the query is missing"), "{err}");
    let (code, err) = z.bad("github search x --after a.b").await;
    assert!(
        code == 1 && err.contains("--after takes the cursor"),
        "{err}"
    );
    let (code, _) = z.bad("github search x --after 2.0.20 --all").await;
    assert_eq!(code, 2);
    assert_eq!(z.asked.lock().unwrap().len(), before);
}

#[tokio::test]
async fn a_search_is_refused_in_the_gateways_words_without_the_permission() {
    let z = zone(None, |_, _| {
        text(403, &json!({"message": "sekimore-gw: search:read is not permitted on any repository by the approved rules", "kind": "not_permitted"}).to_string())
    })
    .await;
    let (code, err) = z.bad("github search is:open").await;
    assert_eq!(
        (code, err.as_str()),
        (
            1,
            "sekimore: denied: sekimore-gw: search:read is not permitted on any repository by the approved rules\n"
        )
    );
}
