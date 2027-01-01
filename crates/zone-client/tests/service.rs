//! The client against the real service: the gateway's handler for a forge, over TLS with a
//! tenant's CA, and behind it the fake forge of the netns stage (`test/netns/forge.py`), which
//! remembers what is made. What the forge answers is written from memory of GitHub's API.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use sekimore_gw_egress::tls::Ca;
use sekimore_gw_forge::relay::{Relay, RelayDoc};
use sekimore_gw_forge_http::{ForgeHandler, Room};
use sekimore_gw_handler::{Auth, Handler, Outgoing, SendError, Sending, Upstream, Verdict, full};
use sekimore_gw_zone_client::api::Place;
use sekimore_gw_zone_client::run::{Out, run};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const RULES: &str = "
host: git.example
api: api.example
log_hosts: [.logs.example]
permissions:
  allow: [pr:read, pr:create, pr:merge, pr:comment, pr:comment_update, pr:comment_delete, pr:review, pr:close,
    issue:read, issue:create, issue:comment, issue:close, issue:update, issue:check, ci:read,
    project:read, project:add_item, project:update_item, repo:read, release:read, release:create, release:publish]
repos:
- { name: org/app, mode: read-write, push: ['me/*', topic, late], bases: [main, late], delete_merged_branch: true, signing: required }
- { name: org/docs }
boards: [{ name: orgs/org/projects/3 }]
";

struct Up(u16);

impl Upstream for Up {
    fn send(&self, r: Outgoing) -> Sending<'_> {
        Box::pin(async move {
            let failed = |e: String| SendError::Failed(e);
            let mut request = r.request;
            request
                .headers_mut()
                .insert("host", r.host.parse().unwrap());
            if r.auth != Auth::None {
                request
                    .headers_mut()
                    .insert("authorization", "Bearer x".parse().unwrap());
            }
            let tcp = TcpStream::connect(("127.0.0.1", self.0))
                .await
                .map_err(|e| failed(e.to_string()))?;
            let (mut to, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| failed(e.to_string()))?;
            tokio::spawn(connection);
            let r = to
                .send_request(request)
                .await
                .map_err(|e| failed(e.to_string()))?;
            Ok(r.map(|b| b.map_err(Into::into).boxed_unsync()))
        })
    }

    fn mask(&self, _: &mut Vec<u8>) {}
}

struct World {
    place: Place,
    dir: PathBuf,
    /// Killed when it is dropped
    _forge: tokio::process::Child,
}

fn git(dir: &Path, args: &[&str]) {
    let mut c = Command::new("git");
    c.current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap());
    c.env("HOME", dir).env("GIT_CONFIG_NOSYSTEM", "1");
    for who in ["AUTHOR", "COMMITTER"] {
        c.env(format!("GIT_{who}_NAME"), "A")
            .env(format!("GIT_{who}_EMAIL"), "a@example.com");
    }
    let o = c
        .args(["-c", "init.defaultBranch=main"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

fn tip(dir: &Path, name: &str) -> String {
    let o = Command::new("git")
        .current_dir(dir.join("seed"))
        .args(["rev-parse", name])
        .output()
        .unwrap();
    String::from_utf8(o.stdout).unwrap().trim().into()
}

fn handler(rules: &str) -> Arc<ForgeHandler> {
    let doc: RelayDoc = serde_yaml_ng::from_str(rules).unwrap();
    let relay = Arc::new(Relay::new(&doc).unwrap());
    Arc::new(ForgeHandler::new(relay, Room::new(256 << 20)))
}

async fn world(name: &str, rules: &str) -> World {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("service-{name}-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("repos/org")).unwrap();
    git(&dir, &["init", "-q", "--bare", "repos/org/app.git"]);
    git(&dir, &["init", "-q", "seed"]);
    let seed = dir.join("seed");
    for (n, branch) in ["main", "topic", "late"].iter().enumerate() {
        std::fs::write(seed.join("a"), format!("{n}\n")).unwrap();
        git(&seed, &["add", "a"]);
        git(&seed, &["commit", "-qm", branch]);
        git(
            &seed,
            &[
                "push",
                "-q",
                "../repos/org/app.git",
                &format!("HEAD:refs/heads/{branch}"),
            ],
        );
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test/netns/forge.py");
    let mut forge = tokio::process::Command::new("python3")
        .arg("-B")
        .arg(script)
        .arg(&dir)
        .args(["git.example", "127.0.0.1:0", "plain"])
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut up = String::new();
    BufReader::new(forge.stdout.take().unwrap())
        .read_line(&mut up)
        .await
        .unwrap();
    let port: u16 = up.trim().strip_prefix("up ").unwrap().parse().unwrap();

    let ca = Ca::new("sandbox").unwrap();
    std::fs::write(dir.join("ca.crt"), ca.pem()).unwrap();
    let services = json!({"format": 1, "services": [{"name": "github", "url": "https://api.example/sekimore/v1/github"}]});
    std::fs::write(dir.join("services.json"), services.to_string()).unwrap();
    let handler = handler(rules);
    let tls = tokio_rustls::TlsAcceptor::from(ca.server("api.example").unwrap());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let place = Place {
        folder: dir.clone(),
        resolv_conf: "/nonexistent".into(),
        address: Some(l.local_addr().unwrap()),
    };
    tokio::spawn(async move {
        loop {
            let s = tls.accept(l.accept().await.unwrap().0).await.unwrap();
            let h = handler.clone();
            let answer = move |r: http::Request<hyper::body::Incoming>| {
                let h = h.clone();
                async move {
                    let r = r.map(|b| b.map_err(Into::into).boxed_unsync());
                    Ok::<_, std::convert::Infallible>(match h.judge(r, Arc::new(Up(port))).await {
                        Verdict::Answer(a) => a.response,
                        Verdict::Refuse(r) => r.response.map(full),
                        Verdict::Forward(_) => panic!("it forwards nothing"),
                    })
                }
            };
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), hyper::service::service_fn(answer)),
            );
        }
    });
    World {
        place,
        dir,
        _forge: forge,
    }
}

impl World {
    /// Exit code, stdout, stderr. `%20` in a word is a space, `%0A` a new line.
    async fn sh(&self, line: &str) -> (i32, String, String) {
        let args: Vec<String> = line
            .split_whitespace()
            .map(|w| w.replace("%20", " ").replace("%0A", "\n"))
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

    fn log(&self) -> Vec<Value> {
        let t = std::fs::read_to_string(self.dir.join("forge.log")).unwrap_or_default();
        t.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

impl World {
    /// What changes something at the forge, with its body: of GraphQL the mutation's name and the variables.
    fn changes(&self) -> Vec<Value> {
        let reads = |l: &Value| {
            let q = l["body"]["query"].as_str().unwrap_or("mutation");
            l["method"] == "GET" || !q.starts_with("mutation")
        };
        let all = self.log().into_iter().filter(|l| !reads(l));
        all.map(|l| {
            let path = l["path"].as_str().unwrap().replace("/repos/org/app", "");
            match l["body"]["query"].as_str() {
                Some(q) => json!([
                    q.split(['{', '(']).nth(2).unwrap().trim(),
                    l["body"]["variables"]
                ]),
                None => json!([
                    format!("{} {path}", l["method"].as_str().unwrap()),
                    l["body"]
                ]),
            }
        })
        .collect()
    }
}

/// Command lines, one after the other in one world: the exit code, and what stdout or stderr says.
/// With `…` at an end only a part of it is given.
async fn check(w: &World, lines: &[(&str, i32, &str)]) {
    for (line, code, want) in lines {
        let (got, out, err) = w.sh(&line.replace(" R", " --repo org/app")).await;
        let said = if *code == 0 { &out } else { &err };
        let fits = match (want.strip_prefix('…'), want.strip_suffix('…')) {
            (Some(end), _) => said.ends_with(&format!("{end}\n")),
            (_, Some(start)) => said.starts_with(start),
            _ if want.is_empty() => said.is_empty(),
            _ => *said == format!("{want}\n"),
        };
        assert!(
            got == *code && fits,
            "{line}\n[{got}]\n{out}\n{err}\nwanted [{code}] {want}"
        );
        assert!(*code == 0 || out.is_empty(), "{line}: {out}");
    }
    let unknown: Vec<Value> = w
        .log()
        .into_iter()
        .filter(|l| l["unknown"] == true)
        .collect();
    assert!(
        unknown.is_empty(),
        "the fake forge does not know: {unknown:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reading() {
    let w = world("reading", RULES).await;
    let issues = "#7 [open] Issue 7 (me, 0 comments)\n#6 [open] Issue 6 (me, 0 comments)";
    let last = "#3 [open] Issue 3 (me, 0 comments)\n#2 [open] Issue 2 (me, 0 comments)";
    let more = "for the next page, or --all for every page)";
    check(
        &w,
        &[
            ("whoami", 0, "permissions (every repo;…"),
            (
                "github pr view --number 1 R",
                0,
                "#1 The first change [open] main ← topic by me\n…",
            ),
            (
                "github pr list R",
                0,
                "#1 [open] The first change (me, main ← topic)",
            ),
            (
                "github pr status --number 1 R",
                0,
                "PR #1 [open] checks: failure (1 total)\n  ✗ failure      test",
            ),
            ("github pr comments --number 1 R", 0, "…  why"),
            (
                "github pr files --number 1 R",
                0,
                "…1 files, +1 -1. sekimore github pr diff --number 1 --path <path>",
            ),
            // none, a page and more, the last page, exactly one page, all
            ("github issue list --state closed R", 0, "no closed issues"),
            (
                "github issue list --limit 2 R",
                0,
                &format!("{issues}\n(more on GitHub: --after 1.2.100 {more}"),
            ),
            (
                "github issue list --limit 2 --after 3.0.2 R",
                0,
                &format!("{last}\n(more on GitHub: --after 4.0.2 {more}"),
            ),
            (
                "github issue list --limit 2 --after 4.0.2 R",
                0,
                "no open issues",
            ),
            ("github issue list --all R", 0, &format!("…\n{last}")),
            (
                "github issue sub list --number 2 R",
                0,
                "#2 has no sub-issues",
            ),
            (
                "github issue tasks --number 2 R",
                0,
                "no task-list boxes in #2",
            ),
            (
                "github ci runs --ref late R",
                0,
                "ci [failure] event=push run_id=9 2026-12-30T00:00:00Z",
            ),
            (
                "github ci runs --ref gone R",
                1,
                "sekimore: sekimore-gw: the forge shows no branch, tag or commit gone in org/app",
            ),
            (
                "github ci jobs --number 1 R",
                0,
                "ci / test [failure] job_id=90",
            ),
            (
                "github ci log --number 1 --window 2 R",
                0,
                "2026-12-30T00:00:00.0000000Z line 499\n2026-12-30T00:00:00.0000000Z line 500",
            ),
            (
                "github milestone list R",
                0,
                "1.0 [open], 1 open / 0 closed",
            ),
            (
                "github repo vocabulary R",
                0,
                "labels:     bug, x\nassignees:  me\nmilestones: 1.0",
            ),
            (
                "github project list --first 2 --after 4",
                0,
                "org/app#6 PVTI_6  Status: Todo  Issue 6",
            ),
            ("github project list --status none", 0, ""),
            (
                "github project summary",
                0,
                "5 items\nby Status: Todo 5\nby assignee: (nobody) 5",
            ),
            // what is not there, not permitted, or no answer
            (
                "github pr view --number 99 R",
                1,
                "sekimore: HTTP 404: Not Found",
            ),
            (
                "github pr view --number 1 --repo org/none",
                1,
                "sekimore: sekimore-gw: \"org/none\" is not a repository in the approved rules",
            ),
            ("github issue view --number 666 R", 1, "sekimore: …"),
            (
                "github issue view --number 429 R",
                1,
                "…. Try again in 61 s",
            ),
        ],
    )
    .await;
    let (code, out, err) = w.sh("github project list --first 2").await;
    assert_eq!(
        (code, out.lines().count(), err.as_str()),
        (
            0,
            2,
            "2 of 5 items shown; the next page: --after 2 (or --all for every page)\n"
        )
    );
    // the credential goes to the forge's API and not to the host of the logs
    for l in w.log() {
        assert_eq!(l["auth"], l["host"] == "api.example", "{l}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn changing() {
    let w = world("changing", RULES).await;
    check(
        &w,
        &[
            ("github pr create --head late --base main --title new%20one --body x R", 0, "#8 https://forge.example/org/app/pull/8"),
            ("github pr view --number 8 R", 0, "#8 new one [open] main ← late by me\n…"),
            ("github pr comment --number 8 --body hello R", 0, "ok"),
            ("github pr comments --number 8 R", 0, "…  hello"),
            ("github pr comment-edit --number 1 --comment-id 40 --body x --inline R", 0, "ok"),
            ("github pr merge --number 1 --delete-branch R", 0, "merged #1, deleted topic"),
            ("github pr view --number 1 R", 0, "#1 The first change [merged]…"),
            ("github pr merge --number 1 R", 1, "sekimore: HTTP 405: Pull Request is not mergeable"),
            ("github issue create --title t --body b R", 0, "#9 https://forge.example/org/app/issues/9"),
            ("github issue comment --number 9 --body hello R", 0, "ok"),
            ("github issue comments --number 9 R", 0, "…  hello"),
            ("github issue close --number 3 R", 0, "ok"),
            ("github issue list --state closed R", 0, "#3 [closed] Issue 3 (me, 0 comments)"),
            ("github project add-item --number 7 R", 0, "item: PVTI_7"),
            ("github project list --first 1 --after 5", 0, "org/app#7 PVTI_7  Status: Todo  Issue 7"),
            (r#"github project update-item --item-id PVTI_2 --field-id F_status --value {"singleSelectOptionId":"O_done"}"#, 0, "ok"),
            ("github project archive --item-id PVTI_2", 0, "archived PVTI_2"),
            ("github project list --archived", 0, "org/app#2 PVTI_2  Status: Todo  Issue 2 (archived)"),
            ("github project summary", 0, "5 items\n…"),
            ("github project summary --include-archived", 0, "6 items\n…"),
            ("github project unarchive --item-id PVTI_2", 0, "unarchived PVTI_2"),
            ("github project list --archived", 0, ""),
            ("github issue create --title t --body -%20[%20]%20do%20a%0A-%20[%20]%20do%20b R", 0, "#10 https://forge.example/org/app/issues/10"),
            ("github issue check --number 10 --match do%20a R", 0, "[x] do a in #10"),
            ("github issue check --number 10 --match do%20a R", 0, "already [x] do a in #10"),
            ("github issue check --number 10 --match do R", 1, "sekimore: sekimore-gw: 2 items match.…"),
            ("github issue tasks --number 10 R", 0, "…[ ] do b"),
            // refused by the rules, before the forge is asked to change anything
            ("github pr create --head late --base other --title t R", 1, "sekimore: denied: sekimore-gw: other: the approved rules let a pull request go only into main, late"),
            ("github issue label --number 3 --labels x R", 1, "sekimore: denied: sekimore-gw: issue:label is not permitted on org/app by the approved rules"),
            ("github issue create --title t --repo org/docs", 1, "sekimore: denied: sekimore-gw: issue:create is not permitted on org/docs by the approved rules"),
            // its branch is a base: nothing is merged
            ("github pr merge --number 8 --delete-branch R", 1, "sekimore: denied: …"),
            ("github pr view --number 8 R", 0, "#8 new one [open]…"),
            // made, and the answer broke
            ("github issue comment --number 2 --body html R", 1, "…It may have been carried out: look before you send it again"),
            ("github issue comment --number 2 --body 502 R", 1, "…It may have been carried out: look before you send it again)"),
            ("github issue comment --number 2 --body break R", 1, "…It may have been carried out: look before you send it again"),
        ],
    )
    .await;
    let shown = json!({"sha": tip(&w.dir, "HEAD~1")});
    let status = json!({"project": "PVT_3", "item": "PVTI_2", "field": "F_status", "value": {"singleSelectOptionId": "O_done"}});
    let item = json!({"project": "PVT_3", "item": "PVTI_2"});
    assert_eq!(
        w.changes(),
        [
            json!(["POST /pulls", {"head": "late", "base": "main", "title": "new one", "body": "x"}]),
            json!(["POST /issues/8/comments", {"body": "hello"}]),
            json!(["PATCH /pulls/comments/40", {"body": "x"}]),
            json!(["PUT /pulls/1/merge", shown]),
            json!(["DELETE /git/refs/heads/topic", {}]),
            json!(["PUT /pulls/1/merge", shown]),
            json!(["POST /issues", {"title": "t", "body": "b"}]),
            json!(["POST /issues/9/comments", {"body": "hello"}]),
            json!(["PATCH /issues/3", {"state": "closed"}]),
            json!(["addProjectV2ItemById", {"project": "PVT_3", "content": "I_7"}]),
            json!(["updateProjectV2ItemFieldValue", status]),
            json!(["archiveProjectV2Item", item]),
            json!(["unarchiveProjectV2Item", item]),
            json!(["POST /issues", {"title": "t", "body": "- [ ] do a\n- [ ] do b"}]),
            json!(["PATCH /issues/10", {"body": "- [x] do a\n- [ ] do b"}]),
            json!(["POST /issues/2/comments", {"body": "html"}]),
            json!(["POST /issues/2/comments", {"body": "502"}]),
            json!(["POST /issues/2/comments", {"body": "break"}]),
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn releases() {
    let w = world("releases", RULES).await;
    let repo = w.dir.join("repos/org/app.git");
    for tag in ["v1", "v2"] {
        git(&repo, &["tag", tag, "main"]);
    }
    let url = "https://forge.example/releases";
    let blank = w.dir.join("blank.md");
    std::fs::write(&blank, " \n\n").unwrap();
    let blank = blank.display();
    check(
        &w,
        &[
            ("github release list R", 0, "no releases"),
            ("github release view --tag v1 R", 0, "no release for tag v1"),
            (
                "github release create --tag v1 --title One R",
                0,
                "created release v1",
            ),
            (
                "github release create --tag v2 --notes x --draft --prerelease R",
                0,
                "created release v2 (draft)",
            ),
            ("github release create --tag v3 R", 1, "sekimore: …"),
            (
                "github release view --tag v2 R",
                0,
                &format!("v2 (draft) {url}/v2"),
            ),
            (
                "github release list R",
                0,
                &format!("v2 [draft] [prerelease] {url}/v2\nv1 {url}/v1"),
            ),
            (
                "github release list --limit 1 R",
                0,
                &format!("v2 [draft] [prerelease] {url}/v2\n(more on GitHub: …"),
            ),
            (
                "github release edit --tag v2 --title Two R",
                0,
                "updated v2 (draft)",
            ),
            (
                "github release edit --tag v2 --draft false --prerelease=false R",
                0,
                "published v2",
            ),
            ("github release view --tag v2 R", 0, &format!("v2 {url}/v2")),
            (
                "github release edit --tag v9 --title x R",
                1,
                "sekimore: no release for tag v9",
            ),
            (
                "github release edit --tag v2 R",
                2,
                "sekimore: release edit needs…",
            ),
            (
                &format!("github release edit --tag v2 --notes-file {blank} R"),
                2,
                "sekimore: the notes are empty",
            ),
            (
                &format!("github release create --tag v2 --notes-file {blank} R"),
                2,
                "sekimore: the notes are empty",
            ),
            ("guide x", 2, "sekimore: unexpected argument \"x\""),
            (
                "github release edit --tag v2 --draft no R",
                2,
                "sekimore: --draft is true or false, not \"no\"",
            ),
            (
                "github release create --tag v2 --notes x --notes-file y R",
                2,
                "sekimore: pass either…",
            ),
        ],
    )
    .await;
    let v: Value =
        serde_json::from_str(&w.sh("github release list --json --repo org/app").await.1).unwrap();
    assert_eq!(
        (&v[0]["name"], &v[1]["name"]),
        (&json!("Two"), &json!("One"))
    );
    // without a title the release has the tag's name
    let made = |c: &Value| c[0] == "POST /releases" && c[1]["tag_name"] == "v2";
    let sent = w.changes().into_iter().find(made).unwrap();
    assert_eq!(sent[1]["name"], "v2");
    // it is read before anything works, so it needs nothing
    let guide = w.sh("guide").await;
    assert!(guide.0 == 0 && guide.1.contains("sekimore github pr create"));
}

/// Two boards have the number 3, and one a number that ends with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_board_is_not_taken_for_another() {
    let two = "boards: [{ name: orgs/org/projects/13 }, { name: users/me/projects/3 }, ";
    let w = world("boards", &RULES.replace("boards: [", two)).await;
    let which = "sekimore: which board? --board one of: orgs/org/projects/13, users/me/projects/3, orgs/org/projects/3";
    check(
        &w,
        &[
            ("github project add-item --number 7 R", 2, which),
            ("github project add-item --number 7 --board 3 R", 2, which),
            (
                "github project add-item --number 7 --board= R",
                2,
                "sekimore: --board is empty…",
            ),
            (
                "github project add-item --number 7 --board users/me/projects/3 R",
                0,
                "item: PVTI_U7",
            ),
            (
                "github project add-item --number 7 --board orgs/org/projects/3 R",
                0,
                "item: PVTI_7",
            ),
        ],
    )
    .await;
    assert_eq!(
        w.changes(),
        [
            json!(["addProjectV2ItemById", {"project": "PVT_U3", "content": "I_7"}]),
            json!(["addProjectV2ItemById", {"project": "PVT_3", "content": "I_7"}]),
        ]
    );
    let one = "boards: [{ name: orgs/org/projects/13 }, ";
    let w = world("board", &RULES.replace("boards: [", one)).await;
    let (code, out, err) = w
        .sh("github project add-item --number 7 --board 3 --repo org/app")
        .await;
    let said = (code, out.as_str(), err.as_str());
    assert_eq!(
        said,
        (0, "item: PVTI_7\n", "sekimore: on orgs/org/projects/3\n")
    );
}

/// Without `delete_merged_branch` in the rules.
#[tokio::test(flavor = "multi_thread")]
async fn a_branch_that_may_not_go_keeps_the_pull_request_open() {
    let w = world("strict", &RULES.replace("delete_merged_branch: true, ", "")).await;
    let why = "sekimore: denied: sekimore-gw: deleting the branch after a merge is not permitted on org/app by the approved rules (delete_merged_branch)";
    check(
        &w,
        &[
            ("github pr merge --number 1 --delete-branch R", 1, why),
            (
                "github pr view --number 1 R",
                0,
                "#1 The first change [open]…",
            ),
            ("github pr merge --number 1 R", 0, "merged #1"),
        ],
    )
    .await;
}

/// `RULES` with the alerts: read on both, and the dismissal only where the repository is read-write.
fn rules_with_alerts() -> String {
    RULES.replace("repo:read,", "repo:read, security:read, security:dismiss,")
}

#[tokio::test(flavor = "multi_thread")]
async fn alerts() {
    let w = world("alerts", &rules_with_alerts()).await;
    let row = |n: u64| match n {
        5 => {
            "#5 [high] cargo/time Cargo.lock (runtime) GHSA-aaaa-bbbb-0005 CVE-2026-00005 no fix yet — Problem in time"
        }
        4 => {
            "#4 [critical] cargo/regex Cargo.lock (runtime) GHSA-aaaa-bbbb-0004 fixed in 1.4.0 [fixed] — Problem in regex"
        }
        3 => {
            "#3 [high] cargo/rustls Cargo.lock (runtime) GHSA-aaaa-bbbb-0003 CVE-2026-00003 fixed in 1.3.0 — Problem in rustls"
        }
        2 => {
            "#2 [medium] cargo/tokio Cargo.lock (runtime) GHSA-aaaa-bbbb-0002 fixed in 1.2.0 [dismissed: not_used] — Problem in tokio"
        }
        _ => {
            "#1 [low] cargo/serde Cargo.lock (runtime) GHSA-aaaa-bbbb-0001 CVE-2026-00001 fixed in 1.1.0 — Problem in serde"
        }
    };
    let more = |c: &str| {
        format!("(more on GitHub: --after {c} for the next page, or --all for every page)")
    };
    let join = |l: &[&str]| l.join("\n");
    check(
        &w,
        &[
            // none; exactly one page (the three open ones); more, the last but one, the last
            ("github security alerts --state auto_dismissed R", 0, "no auto_dismissed Dependabot alerts in org/app"),
            ("github security alerts R", 0, &join(&[row(5), row(3), row(1)])),
            ("github security alerts --limit 3 R", 0, &join(&[row(5), row(3), row(1)])),
            ("github security alerts --state all --limit 5 R", 0, &join(&[row(5), row(4), row(3), row(2), row(1)])),
            ("github security alerts --state all --limit 2 R", 0, &join(&[row(5), row(4), &more("c2.0.2")])),
            ("github security alerts --state all --limit 2 --after c2.0.2 R", 0, &join(&[row(3), row(2), &more("c4.0.2")])),
            ("github security alerts --state all --limit 2 --after c4.0.2 R", 0, row(1)),
            ("github security alerts --state dismissed R", 0, row(2)),
            ("github security view --number 5 R", 0, &format!("{}\nhttps://forge.example/security/dependabot/5", row(5))),
            ("github security view --number 99 R", 1, "sekimore: HTTP 404: Not Found"),
            // a cursor the command did not print is refused before it is sent
            ("github security alerts --after c2 R", 1, "sekimore: --after takes the cursor a previous page printed (for example 2.0.30), unchanged"),
            ("github security alerts --after after=c2&state=all R", 1, "sekimore: --after takes the cursor a previous page printed (for example 2.0.30), unchanged"),
        ],
    )
    .await;
    let (code, out, err) = w
        .sh("github security alerts --all --json --state all --limit 2 --repo org/app")
        .await;
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (code, err.as_str(), v.as_array().unwrap().len()),
        (0, "", 5)
    );
    assert_eq!(v[3]["dismissed_reason"], "not_used");
    assert_eq!(v[0]["fixed_in"], Value::Null);
    // the cursor went to the forge as the forge gave it
    let asked: Vec<String> = w
        .log()
        .iter()
        .filter(|l| {
            l["path"]
                .as_str()
                .is_some_and(|p| p.contains("/dependabot/alerts?"))
        })
        .map(|l| l["path"].as_str().unwrap().to_string())
        .collect();
    assert!(
        asked.iter().any(|p| p.contains("after=c2")
            && p.contains("per_page=2")
            && p.contains("direction=desc")),
        "{asked:?}"
    );

    check(
        &w,
        &[
            ("github security dismiss --number 3 --reason tolerable_risk --comment fine%20here R", 0, "dismissed alert #3 (tolerable_risk)"),
            ("github security view --number 3 R", 0, "…\nhttps://forge.example/security/dependabot/3"),
            ("github security alerts R", 0, &join(&[row(5), row(1)])),
            ("github security reopen --number 3 R", 0, "reopened alert #3"),
            ("github security alerts R", 0, &join(&[row(5), row(3), row(1)])),
            // refused before anything is sent
            ("github security dismiss --number 3 R", 2, "sekimore: --reason is missing: one of fix_started, inaccurate, no_bandwidth, not_used, tolerable_risk"),
            ("github security dismiss --number 3 --reason meh R", 2, "sekimore: --reason is one of fix_started…"),
            // the read-only repository has no dismissal, and what it refuses is the rules
            ("github security dismiss --number 1 --reason not_used --repo org/docs", 1, "sekimore: denied: sekimore-gw: security:dismiss is not permitted on org/docs by the approved rules"),
        ],
    )
    .await;
    assert_eq!(
        w.changes(),
        [
            json!(["PATCH /dependabot/alerts/3", {"state": "dismissed", "dismissed_reason": "tolerable_risk", "dismissed_comment": "fine here"}]),
            json!(["PATCH /dependabot/alerts/3", {"state": "open"}]),
        ]
    );
    // without the scope the forge says 403 for the alerts, which is told from a refusal of the rules
    std::fs::write(w.dir.join("noscope"), "").unwrap();
    for line in [
        "github security alerts R",
        "github security view --number 1 R",
        "github security reopen --number 1 R",
    ] {
        let (code, out, err) = w.sh(&line.replace(" R", " --repo org/app")).await;
        assert_eq!((code, out.as_str()), (1, ""), "{line}");
        assert!(
            err.starts_with("sekimore: HTTP 403: Resource not accessible by personal access token")
                && err.contains("security_events")
                && err.contains("sign in again"),
            "{line}: {err}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn alerts_need_their_own_permission() {
    // `RULES` permits no security at all
    let w = world("no-alerts", RULES).await;
    for (line, permission) in [
        ("github security alerts", "security:read"),
        ("github security view --number 1", "security:read"),
        (
            "github security dismiss --number 1 --reason not_used",
            "security:dismiss",
        ),
        ("github security reopen --number 1", "security:dismiss"),
    ] {
        let (code, out, err) = w.sh(&format!("{line} --repo org/app")).await;
        assert_eq!((code, out.as_str()), (1, ""), "{line}");
        assert_eq!(
            err,
            format!(
                "sekimore: denied: sekimore-gw: {permission} is not permitted on org/app by the approved rules\n"
            ),
            "{line}"
        );
    }
    let sent = w
        .log()
        .into_iter()
        .filter(|l| l["path"].as_str().is_some_and(|p| p.contains("dependabot")));
    assert_eq!(sent.count(), 0, "nothing went to the forge");
}

#[tokio::test(flavor = "multi_thread")]
async fn searching() {
    let w = world(
        "searching",
        &RULES.replace("repo:read,", "repo:read, search:read,"),
    )
    .await;
    let row = |n: u64| match n {
        1 => "org/app#1 [open] The first change (pr)".to_string(),
        n => format!("org/app#{n} [open] Issue {n} (issue)"),
    };
    let join = |l: &[String]| l.join("\n");
    let more = |c: &str| {
        format!("(more on GitHub: --after {c} for the next page, or --all for every page)")
    };
    check(
        &w,
        &[
            // none; exactly one page; more, the last but one, the last
            ("github search is:closed", 0, "no match in this project"),
            ("github search is:open --limit 7", 0, &join(&(1..=7).rev().map(row).collect::<Vec<_>>())),
            ("github search is:open --limit 3", 0, &join(&[row(7), row(6), row(5), more("2.0.3")])),
            ("github search is:open --limit 3 --after 2.0.3", 0, &join(&[row(4), row(3), row(2), more("3.0.3")])),
            ("github search is:open --limit 3 --after 3.0.3", 0, &row(1)),
            ("github search Issue%205", 0, &row(5)),
            ("github search is:open --limit 2 --owner org", 0, &join(&[row(7), row(6), more("2.0.2")])),
            ("github search is:open --owner other", 1, "sekimore: denied: sekimore-gw: search:read is not permitted on any repository of other by the approved rules (it is on those of org)"),
            // the end of what the forge serves: 1000 of 1500
            ("github search many --limit 100 --after 10.0.100", 0, "…\n(GitHub's search serves the first 1000 of its 1500 results; narrow the query for the rest)"),
            ("github search many --limit 100 --after 9.0.100", 0, &format!("…\n{}", more("10.0.100"))),
        ],
    )
    .await;
    // a place of the person's own is refused before anything is sent; the hit of another repository
    // that the forge would give (test/netns/forge.py) is dropped at the gateway (crates/forge/tests/api.rs)
    for q in ["repo:other/thing", "REPO:org/app", "org:other", "(x"] {
        let (code, out, err) = w.sh(&format!("github search {q}")).await;
        assert_eq!((code, out.as_str()), (1, ""), "{q}");
        assert!(err.contains("bad") || err.contains("query"), "{q}: {err}");
    }
    let sent = w
        .log()
        .into_iter()
        .filter(|l| l["path"].as_str().is_some_and(|p| p.contains("other")))
        .count();
    assert_eq!(sent, 0, "nothing of it reached the forge");
    let asked = w.log().into_iter().find_map(|l| {
        let p = l["path"].as_str()?.to_string();
        p.starts_with("/search/issues").then_some(p)
    });
    let asked = asked.unwrap();
    assert!(
        asked.contains("repo%3Aorg%2Fapp%20repo%3Aorg%2Fdocs"),
        "{asked}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_search_reaches_only_the_repositories_that_permit_it() {
    // nothing permits it: refused with the permission named, and nothing reaches the forge
    let w = world("no-search", RULES).await;
    let (code, out, err) = w.sh("github search is:open").await;
    assert_eq!((code, out.as_str()), (1, ""));
    assert_eq!(
        err,
        "sekimore: denied: sekimore-gw: search:read is not permitted on any repository by the approved rules\n"
    );
    assert!(
        w.log()
            .iter()
            .all(|l| !l["path"].as_str().unwrap().contains("search"))
    );
    // the read-only repository alone: it is searched, the other one is not
    let only_docs = RULES.replace(
        "- { name: org/docs }",
        "- { name: org/docs, permissions: { allow: [search:read] } }",
    );
    let w = world("docs-search", &only_docs).await;
    let (code, out, err) = w.sh("github search is:open").await;
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (0, "no match in this project\n", "")
    );
    let asked: Vec<String> = w
        .log()
        .iter()
        .filter_map(|l| l["path"].as_str())
        .filter(|p| p.starts_with("/search/issues"))
        .map(str::to_string)
        .collect();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(
        asked[0].contains("repo%3Aorg%2Fdocs") && !asked[0].contains("org%2Fapp"),
        "{asked:?}"
    );
}

/// The other tests of the client use this file for the service. After a change of the service:
/// `UPDATE_DESCRIPTION=1 cargo test -p sekimore-gw-zone-client --test service`
#[tokio::test]
async fn the_stand_in_describes_what_the_service_does() {
    let r = http::Request::get("/sekimore/v1/github/operations").header("host", "api.example");
    let Verdict::Answer(a) = handler(RULES)
        .judge(r.body(full(Default::default())).unwrap(), Arc::new(Up(1)))
        .await
    else {
        panic!("no description");
    };
    let mut v: Value =
        serde_json::from_slice(&a.response.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    v.as_object_mut().unwrap().remove("version");
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/github.json");
    if std::env::var_os("UPDATE_DESCRIPTION").is_some() {
        std::fs::write(&file, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
    let kept: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert!(
        kept == v,
        "tests/github.json is not the service's description any more: see above"
    );
}
