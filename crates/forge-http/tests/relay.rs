//! Real git against the handler, with a forge made of `git receive-pack`, `git upload-pack` and
//! canned API replies. The replies are written from memory of GitHub's API, not recorded.
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use sekimore_gw_forge::relay::{Relay, RelayDoc};
use sekimore_gw_forge_http::{ForgeHandler, Room};
use sekimore_gw_handler::{
    Auth, Body, Handler, Outgoing, SendError, Sending, Upstream, Verdict, full,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const RULES: &str = "
host: git.example
api: api.example
log_hosts: [.logs.example]
permissions: { allow: [pr:read, pr:create, pr:merge, issue:read, ci:read, project:read, repo:read] }
repos:
- { name: org/app, mode: read-write, push: ['me/*'], bases: [main], signing: required, delete_merged_branch: true }
- { name: org/docs }
boards: [{ name: orgs/org/projects/3 }]
";

type Canned = Box<dyn Fn(&str, &Value) -> (u16, Vec<(&'static str, String)>, String) + Send + Sync>;

/// As a status: the gateway has no credential for the forge.
const NO_SECRET: u32 = 1;
/// As a status: the rules have none for it.
const NO_RULE: u32 = 3;
/// As a status: the host says no, and what to do.
const HINT: u32 = 4;
/// As a status: the host does not answer.
const NO_ANSWER: u32 = 5;
/// As a status: the organization has not approved the app.
const APP: u32 = 2;

struct Forge {
    root: PathBuf,
    api: Canned,
    /// `operation host auth method target`
    log: Mutex<Vec<String>>,
    /// Status of the git host for everything, if not what git says
    git_status: AtomicU32,
    /// The answers to the gateway's questions have the status 500
    fails: AtomicBool,
    /// Pushes go there instead
    wire: Mutex<Option<SocketAddr>>,
}

impl Forge {
    fn log(&self) -> Vec<String> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }

    async fn git(&self, r: Request<Body>) -> Result<Response<Body>, SendError> {
        let s = self.git_status.load(Ordering::Relaxed);
        if s == NO_SECRET {
            return Err(no_secret(None));
        }
        if s == HINT {
            return Err(no_secret(Some("on the host, run x login y")));
        }
        if s == NO_ANSWER {
            return Err(SendError::NoAnswer("nobody listens".into()));
        }
        if s == NO_RULE {
            return Err(SendError::NotInRules("the rules have none".into()));
        }
        if s == APP {
            let says = "The 'org' organization has enabled OAuth App access restrictions";
            let r = Response::builder().status(403);
            return Ok(r.body(full(says.into())).unwrap());
        }
        if s != 0 {
            let r = Response::builder().status(s as u16);
            return Ok(r.body(full(Bytes::from("no"))).unwrap());
        }
        let wire = *self.wire.lock().unwrap();
        if let (Some(at), "POST") = (wire, r.method().as_str()) {
            let failed = |e: hyper::Error| SendError::Failed(e.to_string());
            let s = tokio::net::TcpStream::connect(at).await.unwrap();
            let (mut to, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s))
                .await
                .unwrap();
            tokio::spawn(conn);
            let r = to.send_request(r).await.map_err(failed)?;
            return Ok(r.map(|b| b.map_err(Into::into).boxed_unsync()));
        }
        let (head, mut body) = r.into_parts();
        let target = head.uri.path_and_query().unwrap().as_str().to_string();
        let refs = target.split_once("/info/refs?service=");
        let (repo, service) = refs.unwrap_or_else(|| target.rsplit_once('/').unwrap());
        let mut c = git(&self.root);
        c.arg(service.strip_prefix("git-").unwrap())
            .arg("--stateless-rpc");
        c.args(refs.map(|_| "--advertise-refs"));
        c.arg(self.root.join(&repo[1..]));
        if let Some(p) = head.headers.get("git-protocol") {
            c.env("GIT_PROTOCOL", p.to_str().unwrap());
        }
        let mut c = tokio::process::Command::from(c)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = c.stdin.take().unwrap();
        let gzip = head.headers.contains_key("content-encoding");
        let mut sent = Vec::new();
        while let Some(f) = body.frame().await {
            let f = f.map_err(|e| SendError::Failed(e.to_string()))?;
            sent.extend_from_slice(f.data_ref().unwrap());
            if !gzip {
                let _ = stdin.write_all(&sent).await;
                sent.clear();
            }
        }
        if gzip {
            let mut z = tokio::process::Command::new("gzip")
                .arg("-dc")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            z.stdin.take().unwrap().write_all(&sent).await.unwrap();
            let plain = z.wait_with_output().await.unwrap().stdout;
            let _ = stdin.write_all(&plain).await;
        }
        drop(stdin);
        let mut out = c.wait_with_output().await.unwrap().stdout;
        if refs.is_some() && !head.headers.contains_key("git-protocol") {
            let line = format!("# service={service}\n");
            out = [
                format!("{:04x}{line}0000", line.len() + 4).into_bytes(),
                out,
            ]
            .concat();
        }
        Ok(Response::new(full(out.into())))
    }

    fn known(&self, target: &str, body: &Value) -> Option<Value> {
        let repo = self.root.join("org/app.git");
        if let Some((_, range)) = target.split_once("/compare/") {
            let (a, d) = range.split_once('?').unwrap().0.split_once("...").unwrap();
            let is = git(&repo)
                .args(["merge-base", "--is-ancestor", a, d])
                .output()
                .unwrap();
            return Some(json!({"status": if is.status.success() { "ahead" } else { "diverged" }}));
        }
        let q = body["query"]
            .as_str()
            .filter(|q| q.contains("object(oid:"))?;
        let mut all = serde_json::Map::new();
        for (i, o) in q.split("oid:\"").skip(1).enumerate() {
            let kind = ok(git(&repo)
                .args(["cat-file", "-t", &o[..40]])
                .output()
                .unwrap());
            let name = format!("{}{}", kind[..1].to_uppercase(), kind[1..].trim());
            all.insert(format!("o{i}"), json!({"__typename": name}));
        }
        Some(json!({"data": {"repository": all}}))
    }
}

struct Up(Arc<Forge>);

fn no_secret(hint: Option<&str>) -> SendError {
    SendError::NoCredential {
        why: "secret y: not set".into(),
        hint: hint.map(str::to_string),
    }
}

impl Upstream for Up {
    fn send(&self, r: Outgoing) -> Sending<'_> {
        Box::pin(async move {
            let (m, t) = (r.request.method(), r.request.uri());
            for h in ["authorization", "cookie"] {
                assert!(
                    !r.request.headers().contains_key(h),
                    "the zone's {h} went on"
                );
            }
            let auth = match &r.auth {
                Auth::None => "none".to_string(),
                Auth::Bearer => "bearer".to_string(),
                Auth::Basic { user } => user.to_string(),
            };
            let line = format!("{} {} {auth} {m} {t}", r.operation, r.host);
            self.0.log.lock().unwrap().push(line);
            if r.host == "git.example" {
                return self.0.git(r.request).await;
            }
            let target = r.request.uri().to_string();
            let body = r.request.into_body().collect().await.unwrap().to_bytes();
            let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
            if let Some(v) = self.0.known(&target, &body) {
                let mut r = Response::new(full(v.to_string().into()));
                if self.0.fails.load(Ordering::Relaxed) {
                    *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                }
                return Ok(r);
            }
            let (status, headers, text) = (self.0.api)(&target, &body);
            if text == "NO SECRET" {
                return Err(no_secret(None));
            }
            if text == "HINT" {
                return Err(no_secret(Some("on the host, run x login y")));
            }
            if text == "NO ANSWER" {
                return Err(SendError::NoAnswer("nobody listens".into()));
            }
            if text == "NOT SENT" {
                return Err(SendError::NotSent("no memory for it".into()));
            }
            if text == "NO RULE" {
                return Err(SendError::NotInRules("the rules have none".into()));
            }
            if text == "LOST" {
                return Err(SendError::Failed("the connection broke".into()));
            }
            let mut out = Response::builder().status(status);
            for (k, v) in headers {
                out = out.header(k, v);
            }
            Ok(out.body(full(text.into())).unwrap())
        })
    }

    fn credential(&self, _: &str) -> Option<String> {
        Some("y".into())
    }
    fn mask(&self, _: &mut Vec<u8>) {}
}

fn git(dir: &Path) -> Command {
    let mut c = Command::new("git");
    c.current_dir(dir).env_clear();
    c.env("PATH", std::env::var_os("PATH").unwrap());
    c.env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    for who in ["AUTHOR", "COMMITTER"] {
        c.env(format!("GIT_{who}_NAME"), "A")
            .env(format!("GIT_{who}_EMAIL"), "a@example.com");
    }
    c.args(["-c", "protocol.version=2", "-c", "init.defaultBranch=main"]);
    c
}

fn ok(o: Output) -> String {
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(o.status.success(), "{err}");
    String::from_utf8(o.stdout).unwrap()
}

struct World {
    dir: PathBuf,
    forge: Arc<Forge>,
    handler: Arc<ForgeHandler>,
    /// Of other zones
    url: String,
}

impl World {
    async fn new(
        api: impl Fn(&str, &Value) -> (u16, Vec<(&'static str, String)>, String) + Send + Sync + 'static,
    ) -> World {
        World::with(1 << 30, api).await
    }

    async fn with(
        room: usize,
        api: impl Fn(&str, &Value) -> (u16, Vec<(&'static str, String)>, String) + Send + Sync + 'static,
    ) -> World {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("sekimore-forge-http-{}-{n}", std::process::id()));
        std::fs::create_dir_all(dir.join("up/org")).unwrap();
        let forge = Arc::new(Forge {
            root: dir.join("up"),
            api: Box::new(api),
            log: Mutex::default(),
            git_status: AtomicU32::new(0),
            fails: AtomicBool::new(false),
            wire: Mutex::default(),
        });
        let doc: RelayDoc = serde_yaml_ng::from_str(RULES).unwrap();
        let relay = Arc::new(Relay::new(&doc).unwrap());
        let room = Room::new(room);
        let handler = Arc::new(ForgeHandler::new(relay.clone(), room.clone()));
        // the gateway's part: here without TLS, so git knows the host by another name
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let (h, f) = (handler.clone(), forge.clone());
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let (h, f) = (h.clone(), f.clone());
                tokio::spawn(async move {
                    let answer = |r: Request<hyper::body::Incoming>| {
                        let (h, f) = (h.clone(), f.clone());
                        async move {
                            let mut r = r.map(|b| b.map_err(Into::into).boxed_unsync());
                            let host = "git.example".parse().unwrap();
                            r.headers_mut().insert("host", host);
                            Ok::<_, std::convert::Infallible>(
                                done(h.judge(r, Arc::new(Up(f))).await).0,
                            )
                        }
                    };
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(s), hyper::service::service_fn(answer))
                        .await;
                });
            }
        });
        let w = World {
            dir,
            forge,
            handler,
            url,
        };
        ok(git(&w.forge.root)
            .args(["init", "-q", "--bare", "org/app.git"])
            .output()
            .unwrap());
        ok(git(&w.dir).args(["init", "-q", "seed"]).output().unwrap());
        let text: String = (0..3000).map(|i| format!("line {i}\n")).collect();
        std::fs::write(w.dir.join("seed/big.txt"), text).unwrap();
        w.run("seed", &["add", "."]).await;
        w.run("seed", &["commit", "-qm", "first"]).await;
        w.run("seed", &["push", "-q", "../up/org/app.git", "main"])
            .await;
        w
    }

    /// git in a folder of the world, off the threads that serve it
    async fn git(&self, at: &str, args: &[&str]) -> Output {
        let mut c = git(&self.dir.join(at));
        c.args(args);
        tokio::task::spawn_blocking(move || c.output().unwrap())
            .await
            .unwrap()
    }

    async fn run(&self, at: &str, args: &[&str]) -> String {
        ok(self.git(at, args).await)
    }

    async fn clone(&self) {
        let url = format!("{}/org/app.git", self.url);
        self.run(".", &["clone", "-q", &url, "work"]).await;
        let made = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(self.dir.join("key"))
            .status();
        assert!(made.unwrap().success());
        self.run("work", &["config", "gpg.format", "ssh"]).await;
        self.run("work", &["config", "user.signingkey", "../key.pub"])
            .await;
    }

    async fn commit(&self, sign: &str) {
        let f = self.dir.join("work/big.txt");
        let text = std::fs::read_to_string(&f).unwrap() + "more\n";
        std::fs::write(&f, text).unwrap();
        self.run("work", &["commit", sign, "-qam", "change"]).await;
    }

    /// A commit whose pack has so many bytes
    async fn commit_noise(&self, sign: &str, bytes: u32) {
        let noise: Vec<u8> = (0..bytes)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        std::fs::write(self.dir.join("work/noise"), noise).unwrap();
        self.run("work", &["add", "noise"]).await;
        self.run("work", &["commit", "-q", sign, "-m", "noise"])
            .await;
    }

    async fn call(
        &self,
        host: &str,
        method: &str,
        target: &str,
        body: &str,
    ) -> (Response<Bytes>, Option<String>) {
        let r = Request::builder()
            .method(method)
            .uri(target)
            .header("host", host);
        let r = r
            .header("authorization", "Bearer of-the-zone")
            .header("cookie", "a=b");
        let r = r.body(full(Bytes::from(body.to_string()))).unwrap();
        let (r, why) = done(
            self.handler
                .judge(r, Arc::new(Up(self.forge.clone())))
                .await,
        );
        let (h, b) = r.into_parts();
        (
            Response::from_parts(h, b.collect().await.unwrap().to_bytes()),
            why,
        )
    }
}

fn done(v: Verdict) -> (Response<Body>, Option<String>) {
    match v {
        Verdict::Answer(a) => (a.response, None),
        Verdict::Refuse(r) => (r.response.map(full), Some(r.why.into())),
        Verdict::Forward(_) => panic!("the forge handler forwards nothing"),
    }
}

fn nothing(t: &str, _: &Value) -> (u16, Vec<(&'static str, String)>, String) {
    panic!("not asked for in this test: {t}")
}

#[tokio::test(flavor = "multi_thread")]
async fn clone_push_and_fetch() {
    let w = World::new(nothing).await;
    w.clone().await;
    let auth = "git.example x-access-token";
    assert_eq!(
        w.forge.log(),
        [
            format!("git-fetch {auth} GET /org/app.git/info/refs?service=git-upload-pack"),
            format!("git-fetch {auth} POST /org/app.git/git-upload-pack"),
            format!("git-fetch {auth} POST /org/app.git/git-upload-pack"),
        ]
    );
    w.run("work", &["switch", "-qc", "me/x"]).await;
    w.commit("-S").await;
    w.run("work", &["push", "-q", "origin", "me/x"]).await;
    let there = w.run("up/org/app.git", &["rev-parse", "me/x"]).await;
    assert_eq!(there, w.run("work", &["rev-parse", "HEAD"]).await);
    // the refs for git, the refs for the judge, the push, and the kinds of the thin pack's bases
    let log = w.forge.log();
    assert_eq!(log.len(), 4, "{log:?}");
    assert!(log.contains(&"git-push api.example bearer POST /graphql".to_string()));
    // more than git sends in one piece (http.postBuffer), so it asks first and then streams
    w.commit_noise("-S", 3_000_000).await;
    w.run("work", &["push", "-q", "origin", "me/x"]).await;
    w.run("work", &["fetch", "-q", "--all"]).await;
    let there = w.run("up/org/app.git", &["rev-parse", "me/x"]).await;
    assert_eq!(there, w.run("work", &["rev-parse", "origin/me/x"]).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_push_says_why_and_changes_nothing() {
    let w = World::new(nothing).await;
    w.clone().await;
    w.commit("-S").await;
    w.forge.log();
    let before = w.run("up/org/app.git", &["for-each-ref"]).await;
    let objects = w.run("up/org/app.git", &["count-objects", "-v"]).await;
    let o = w.git("work", &["push", "origin", "HEAD:main"]).await;
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(
        !o.status.success() && err.contains("approved rules") && err.contains("[remote rejected]"),
        "{err}"
    );
    assert!(
        w.forge.log().iter().all(|l| !l.contains("POST")),
        "the forge has seen the push"
    );
    w.commit("--no-gpg-sign").await;
    let o = w.git("work", &["push", "origin", "HEAD:me/y"]).await;
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(
        !o.status.success() && err.contains("carries no signature"),
        "{err}"
    );
    assert_eq!(before, w.run("up/org/app.git", &["for-each-ref"]).await);
    assert_eq!(
        objects,
        w.run("up/org/app.git", &["count-objects", "-v"]).await
    );
    for repo in ["org/docs", "org/other"] {
        let o = w
            .git(
                "work",
                &["push", &format!("{}/{repo}.git", w.url), "HEAD:me/y"],
            )
            .await;
        let err = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(!o.status.success() && err.contains("sekimore-gw"), "{err}");
    }
}

/// git shows the answer only when all it sends was read.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_push_that_is_refused_early_hears_why() {
    let w = World::new(nothing).await;
    w.clone().await;
    w.commit_noise("--no-gpg-sign", 40_000_000).await;
    for i in 0..4 {
        let o = w.git("work", &["push", "origin", "HEAD:main"]).await;
        let err = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(
            !o.status.success() && err.contains("approved rules") && err.contains("rejected"),
            "{i}: {err}"
        );
    }
}

/// What the forge has of a push over a real connection. It answers before the end if `early`.
async fn on_the_wire(w: &World, early: bool, args: &[&str]) -> (Vec<u8>, String) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    *w.forge.wire.lock().unwrap() = Some(l.local_addr().unwrap());
    let forge = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let (mut all, mut answered) = (Vec::new(), false);
        let mut part = vec![0; 65536];
        loop {
            let ended = all.ends_with(b"\r\n0\r\n\r\n");
            if !answered && (ended || early && all.len() > 1000) {
                answered = true;
                let ok = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n0000";
                s.write_all(ok).await.unwrap();
            }
            match s.read(&mut part).await {
                Ok(0) | Err(_) => return all,
                Ok(n) => all.extend_from_slice(&part[..n]),
            }
            if ended {
                return all;
            }
        }
    });
    let o = w.git("work", args).await;
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    let end = tokio::time::timeout(std::time::Duration::from_secs(20), forge);
    (end.await.unwrap().unwrap(), err)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_push_never_ends_at_the_forge_and_its_answer_does_not_count() {
    let w = World::new(nothing).await;
    w.clone().await;
    // the first is signed and large, so that much is on its way before the unsigned one is judged
    w.commit("--no-gpg-sign").await;
    w.commit_noise("-S", 3_000_000).await;
    for early in [false, true] {
        let (sent, err) = on_the_wire(&w, early, &["push", "origin", "HEAD:me/y"]).await;
        let head = String::from_utf8_lossy(&sent[..200]).to_lowercase();
        assert!(
            head.starts_with("post /org/app.git/git-receive-pack") && head.contains("chunked"),
            "{head}"
        );
        assert!(sent.len() > 1000, "{}", sent.len());
        assert!(!sent.ends_with(b"\r\n0\r\n\r\n"), "early {early}");
        assert!(err.contains("carries no signature"), "early {early}: {err}");
    }
    // and one that is allowed does end
    w.run("work", &["reset", "-q", "--hard", "origin/main"])
        .await;
    w.commit_noise("-S", 3_000_000).await;
    let (sent, _) = on_the_wire(&w, false, &["push", "origin", "HEAD:me/z"]).await;
    assert!(sent.ends_with(b"\r\n0\r\n\r\n"));
}

/// What is kept of a pack is counted as it comes, with what all other zones hold.
#[tokio::test(flavor = "multi_thread")]
async fn a_push_for_which_there_is_no_room_is_told_to_come_again() {
    let long = format!("[\"{}\"]", "x".repeat(7 << 20));
    let w = World::with(0, move |_, _| (200, vec![], long.clone())).await;
    w.clone().await;
    for i in 0..12 {
        let text: Vec<u8> = (0..900_000u32)
            .map(|b| (b.wrapping_mul(2654435761 - 1000 * i) >> 13) as u8)
            .collect();
        std::fs::write(w.dir.join(format!("work/f{i}")), text).unwrap();
    }
    w.run("work", &["add", "."]).await;
    w.run("work", &["commit", "-q", "-S", "-m", "many"]).await;
    // 64 MiB for this zone: eight of these leave less than the push comes to
    let mut kept = Vec::new();
    for _ in 0..8 {
        let r = Request::get("/repos/org/app/pulls").header("host", "api.example");
        let r = r.body(full(Bytes::new())).unwrap();
        let up = Arc::new(Up(w.forge.clone()));
        let (r, why) = done(w.handler.judge(r, up).await);
        assert_eq!(why, None);
        kept.push(r);
    }
    let o = w.git("work", &["push", "origin", "HEAD:me/x"]).await;
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(
        !o.status.success() && err.contains("Try it again later"),
        "{err}"
    );
    drop(kept);
    w.run("work", &["push", "-q", "origin", "HEAD:me/x"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_question_that_fails_refuses_the_push() {
    let w = World::new(nothing).await;
    w.clone().await;
    w.commit("-S").await;
    w.forge.fails.store(true, Ordering::Relaxed);
    let o = w.git("work", &["push", "origin", "HEAD:me/x"]).await;
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(!o.status.success() && err.contains("500"), "{err}");
    let there = w.run("up/org/app.git", &["for-each-ref"]).await;
    assert!(!there.contains("me/x"), "{there}");
    w.forge.fails.store(false, Ordering::Relaxed);
    w.run("work", &["push", "-q", "origin", "HEAD:me/x"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_the_forge_refuses_is_told_and_asks_for_no_password() {
    let w = World::new(nothing).await;
    for (status, says) in [
        (NO_SECRET, "the person has to sign in to git.example first"),
        (
            HINT,
            "gives no credential for git.example. Tell the person what it says: on the host, run x login y\n",
        ),
        (
            NO_ANSWER,
            "does not answer when it is asked for the credential for git.example. This does not mean that nobody is signed in",
        ),
        (
            NO_RULE,
            "have no secret for git.example, so nothing was sent, and signing in does not help",
        ),
        (401, "sign in again: on the host, run sekimore-vm login y."),
        (403, "does not let"),
        (APP, "an owner of the organization has to approve it"),
        (404, "does not show"),
        (301, "another name"),
        (500, "answers 500"),
    ] {
        w.forge.git_status.store(status, Ordering::Relaxed);
        let o = w
            .git(".", &["clone", &format!("{}/org/app.git", w.url), "x"])
            .await;
        let err = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(
            !o.status.success() && err.contains(says) && !err.contains("Username"),
            "{status}: {err}"
        );
        assert_eq!(
            err.contains("Sending this again does not help"),
            matches!(status, NO_SECRET | NO_RULE | 401),
            "{err}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_git_on_the_git_host_and_only_operations_on_the_other() {
    let w = World::new(nothing).await;
    for (host, m, t, status) in [
        ("git.example", "GET", "/org/app", 403),
        ("git.example", "GET", "/repos/org/app/pulls", 403),
        ("git.example", "POST", "/login/oauth/access_token", 403),
        (
            "api.example",
            "GET",
            "/org/app.git/info/refs?service=git-upload-pack",
            403,
        ),
        ("api.example", "GET", "/user", 403),
        ("api.example", "POST", "/graphql", 403),
        ("api.example:443", "GET", "/repos/org/other/pulls", 403),
        (
            "api.example",
            "GET",
            "/repos/org/app/pulls?per_page=1000",
            400,
        ),
        (
            "api.example",
            "GET",
            "/sekimore/v1/github/operations/pr.list",
            405,
        ),
        (
            "api.example",
            "POST",
            "/sekimore/v1/github/operations/pr.list",
            400,
        ),
        ("api.example", "POST", "/repos/org/app/issues", 403),
    ] {
        let (r, why) = w.call(host, m, t, "").await;
        assert_eq!(r.status(), status, "{host} {m} {t}");
        // what is recorded has nothing of the request in it
        let why = why.unwrap();
        assert!(!why.contains("org/") && !why.contains("login"), "{why}");
        if host.starts_with("api") {
            let v: Value = serde_json::from_slice(r.body()).unwrap();
            assert!(v["message"].as_str().unwrap().starts_with("sekimore-gw: "));
        }
    }
    assert_eq!(w.forge.log(), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn calls_of_the_api() {
    let w = World::new(|t, b| {
        let own = |h| (200, vec![], String::from(h));
        match t {
            "/repos/org/app/pulls?per_page=2" => {
                let next =
                    "<https://api.example/repositories/1/pulls?per_page=2&page=2>; rel=\"next\"";
                (
                    200,
                    vec![("link", next.into())],
                    "[{\"number\":1},{\"number\":2}]".into(),
                )
            }
            "/repos/org/app/pulls?per_page=2&page=2" => own("[]"),
            "/repos/org/app/actions/jobs/7/logs" => (
                302,
                vec![("location", "https://x.logs.example/7?sig=S".into())],
                String::new(),
            ),
            "/repos/org/app/actions/jobs/8/logs" => (
                302,
                vec![("location", "https://evil.example/7?sig=S".into())],
                String::new(),
            ),
            "/7?sig=S" => own("line 1\nline 2\n"),
            "/graphql" if b["query"].as_str().unwrap().contains("organization(") => {
                own("{\"data\":{\"owner\":{\"projectV2\":{\"id\":\"P\"}}}}")
            }
            "/graphql" => own("{\"data\":{\"node\":{\"title\":\"board\"}}}"),
            t => panic!("{t}"),
        }
    })
    .await;
    let (r, _) = w
        .call("api.example", "GET", "/repos/org/app/pulls?per_page=2", "")
        .await;
    assert_eq!(
        r.headers()["link"],
        "<https://api.example/repos/org/app/pulls?per_page=2&page=2>; rel=\"next\""
    );
    let next = "/repos/org/app/pulls?per_page=2&page=2";
    let (r, _) = w.call("api.example", "GET", next, "").await;
    assert!(r.body() == "[]" && !r.headers().contains_key("link"));
    w.forge.log();
    let (r, _) = w
        .call(
            "api.example",
            "GET",
            "/repos/org/app/actions/jobs/7/logs",
            "",
        )
        .await;
    assert_eq!(
        (r.status(), &r.body()[..]),
        (StatusCode::OK, &b"line 1\nline 2\n"[..])
    );
    assert_eq!(
        w.forge.log(),
        [
            "ci.log api.example bearer GET /repos/org/app/actions/jobs/7/logs",
            "ci.log x.logs.example none GET /7?sig=S",
        ]
    );
    let (r, why) = w
        .call(
            "api.example",
            "GET",
            "/repos/org/app/actions/jobs/8/logs",
            "",
        )
        .await;
    assert_eq!(
        (r.status().as_u16(), why.as_deref()),
        (403, Some("host_not_allowed"))
    );
    let text = String::from_utf8(r.body().to_vec()).unwrap();
    assert!(
        text.contains("evil.example") && !text.contains("sig"),
        "{text}"
    );
    assert_eq!(w.forge.log().len(), 1);
    let own = "/sekimore/v1/github/operations/project.list";
    let (r, _) = w
        .call(
            "api.example",
            "POST",
            own,
            "{\"args\":{\"board\":\"orgs/org/projects/3\"}}",
        )
        .await;
    assert!(r.body().starts_with(b"{\"data\"") && w.forge.log().len() == 2);
    let (r, _) = w
        .call("api.example", "GET", "/sekimore/v1/github/operations", "")
        .await;
    let v: Value = serde_json::from_slice(r.body()).unwrap();
    let rules = &v["rules"];
    assert_eq!(
        (&rules["host"], &rules["api"]),
        (&json!("git.example"), &json!("api.example"))
    );
    assert_eq!(
        rules["repos"][0],
        json!({
            "name": "org/app", "mode": "read-write", "push": ["me/*"], "tags": [], "bases": ["main"],
            "delete": false, "force_push": false, "merge_any_head": false, "delete_merged_branch": true, "signed_tags": true,
            "signing": "required",
            "permissions": ["ci:read", "issue:read", "pr:create", "pr:merge", "pr:read", "project:read", "repo:read"],
        })
    );
    let only_reads = [
        "ci:read",
        "issue:read",
        "pr:read",
        "project:read",
        "repo:read",
    ];
    assert_eq!(rules["repos"][1]["permissions"], json!(only_reads));
    assert_eq!(
        rules["boards"],
        json!([{"name": "orgs/org/projects/3", "permissions": ["project:read"]}])
    );
    assert!(!rules.to_string().contains("secret"));
    let table: String = v["commands"].as_array().unwrap().iter().map(row).collect();
    let doc = include_str!("../API.md");
    assert!(doc.contains(&table), "the table in API.md is not:\n{table}");
}

/// A line of the table in API.md.
fn row(c: &Value) -> String {
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let args: Vec<String> = list(&c["args"])
        .iter()
        .map(|a| {
            let star = if a["required"] == true { "*" } else { "" };
            let or_null = if a["nullable"] == true {
                " or null"
            } else {
                ""
            };
            let values: Vec<String> = list(&a["values"]).iter().map(text).collect();
            let kind = match (text(&a["kind"]).as_str(), &values[..]) {
                ("string", []) => String::new(),
                ("string", v) => format!(" ({})", v.join("/")),
                (k, _) => format!(" ({k}{or_null})"),
            };
            format!("{}{star}{kind}", text(&a["name"]))
        })
        .collect();
    let mut permission = vec![text(&c["permission"])];
    permission.extend(list(&c["or_permissions"]).iter().map(text));
    let mut permission = permission.join(" or ");
    if let Some(note) = c["permission_note"].as_str() {
        permission = format!("{permission}; {note}");
    }
    format!(
        "| `{}` | {} | {permission} | {} |\n",
        text(&c["name"]).replace(' ', "."),
        text(&c["about"]),
        args.join(", ")
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn what_a_client_is_told_of_the_service() {
    let w = World::new(nothing).await;
    let get = async |path: &str| {
        let (r, _) = w.call("api.example", "GET", path, "").await;
        assert_eq!(r.status(), 200, "{path}");
        serde_json::from_slice::<Value>(r.body()).unwrap()
    };
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(
        get("/sekimore/v1/services").await,
        json!({"protocol": 1, "services": [
            {"name": "github", "source": "gateway", "version": version, "state": "ready"}]})
    );
    let v = get("/sekimore/v1/github/operations").await;
    assert_eq!(
        (&v["protocol"], &v["name"], &v["source"], &v["version"]),
        (
            &json!(1),
            &json!("github"),
            &json!("gateway"),
            &json!(version)
        )
    );
    let resources = [
        "ci", "issue", "pr", "project", "release", "repo", "search", "security",
    ];
    assert_eq!(v["resources"], json!(resources));
    assert!(v["guide"].as_str().unwrap().contains("pr.create"));
    let all = v["commands"].as_array().unwrap();
    let of = |name: &str| all.iter().find(|c| c["name"] == name).unwrap();
    let repo = json!({"name": "repo", "kind": "string", "required": true, "aliases": [],
        "help": "The repository in full: org/app"});
    let number = json!({"name": "number", "kind": "int", "required": true, "aliases": [],
        "help": "The number of the pull request"});
    assert_eq!(
        *of("pr ready"),
        json!({"name": "pr ready", "about": "Mark a draft as ready for review",
            "permission": "pr:create", "requires": [], "reply": "json",
            "args": [repo, number], "allowed": true})
    );
    for (name, allowed, requires, reply) in [
        ("ci log", true, json!([]), "text"),
        ("issue view", true, json!([]), "json"),
        ("project list", true, json!([]), "json"),
        ("project update_item", false, json!(["json"]), "json"),
        ("ci dispatch", false, json!(["map"]), "json"),
        ("pr review", false, json!(["json"]), "json"),
        ("issue sub_issue_add", false, json!([]), "json"),
    ] {
        let c = of(name);
        let got = (&c["allowed"], &c["requires"], &c["reply"]);
        assert_eq!(got, (&json!(allowed), &requires, &json!(reply)), "{name}");
        assert_eq!(c["why"].is_string(), !allowed, "{name}");
    }
    let board = "the approved rules permit project:update_item on no board";
    assert_eq!(of("project update_item")["why"], board);
    let arg = |c: &str, a: &str| {
        let args = of(c)["args"].as_array().unwrap();
        args.iter().find(|x| x["name"] == a).unwrap().clone()
    };
    assert_eq!(arg("issue update", "milestone")["nullable"], true);
    assert_eq!(
        arg("pr list", "state")["values"],
        json!(["open", "closed", "all"])
    );
    assert_eq!(arg("issue check", "checked")["required"], false);

    for (body, says) in [
        ("", "it is not a JSON object"),
        ("[]", "it is not a JSON object"),
        ("{}", "it is not a JSON object"),
        (r#"{"args": 1}"#, "it is not a JSON object"),
        (r#"{"repo": "org/app"}"#, "something unknown"),
        (
            r#"{"args": {"repo": "org/app"}, "x": 1}"#,
            "something unknown",
        ),
        (
            r#"{"args": {"repo": "org/app"}, "target": "a"}"#,
            "no targets",
        ),
        (r#"{"args": {}}"#, "needs repo"),
    ] {
        let call = "/sekimore/v1/github/operations/pr.list";
        let (r, _) = w.call("api.example", "POST", call, body).await;
        let v: Value = serde_json::from_slice(r.body()).unwrap();
        assert_eq!(
            (r.status().as_u16(), &v["kind"]),
            (400, &json!("bad_request")),
            "{body}"
        );
        assert!(v["message"].as_str().unwrap().contains(says), "{body}: {v}");
    }
    for (version, status) in [("1", 200), ("3, 1", 200), ("2", 400), ("two", 400)] {
        let r = Request::builder()
            .uri("/sekimore/v1/services")
            .header("host", "api.example")
            .header("sekimore-protocol", version);
        let r = r.body(full(Bytes::new())).unwrap();
        let up = Arc::new(Up(w.forge.clone()));
        let (r, why) = done(w.handler.judge(r, up).await);
        assert_eq!(r.status(), status, "{version}");
        assert_eq!(why.is_some_and(|w| w == "protocol"), status == 400);
        if status == 400 {
            // both versions, and what to do
            let body = r.into_body().collect().await.unwrap().to_bytes();
            let v: Value = serde_json::from_slice(&body).unwrap();
            let says = v["message"].as_str().unwrap();
            let theirs = match version {
                "2" => "this container version 2.",
                _ => "this container another one.",
            };
            for part in ["speaks version 1", theirs, "start the container anew"] {
                assert!(says.contains(part), "{says}");
            }
        }
    }
    assert_eq!(w.forge.log(), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn how_long_to_wait_is_said() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let reset = now.unwrap().as_secs() + 100;
    let limit = "{\"message\":\"API rate limit exceeded\"}";
    for (headers, after) in [
        (vec![("retry-after", "30".to_string())], 30..=30),
        (
            vec![
                ("x-ratelimit-remaining", "0".into()),
                ("x-ratelimit-reset", reset.to_string()),
            ],
            90..=100,
        ),
    ] {
        let w = World::new(move |_, _| (403, headers.clone(), limit.into())).await;
        let (r, _) = w
            .call("api.example", "GET", "/repos/org/app/pulls", "")
            .await;
        let v: Value = serde_json::from_slice(r.body()).unwrap();
        assert_eq!(
            (r.status().as_u16(), &v["kind"]),
            (429, &json!("rate_limited"))
        );
        assert!(after.contains(&v["retry_after"].as_u64().unwrap()), "{v}");
    }
    let some = vec![
        ("x-ratelimit-remaining", "9".to_string()),
        ("x-ratelimit-reset", reset.to_string()),
    ];
    let w = World::new(move |_, _| (403, some.clone(), "{\"message\":\"no\"}".into())).await;
    let (r, _) = w
        .call("api.example", "GET", "/repos/org/app/pulls", "")
        .await;
    let v: Value = serde_json::from_slice(r.body()).unwrap();
    assert_eq!((r.status().as_u16(), &v["kind"]), (403, &json!("upstream")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_whose_answer_is_lost_may_have_been_made() {
    let create = r#"{"title":"t","head":"me/x","base":"main"}"#;
    for reply in ["{\"number\":", "LOST"] {
        let w = World::new(move |_, _| (201, vec![], reply.into())).await;
        for (method, body, kind) in [
            ("POST", create, "maybe_done"),
            (
                "GET",
                "",
                if reply == "LOST" {
                    "failed"
                } else {
                    "upstream_reply"
                },
            ),
        ] {
            let (r, why) = w
                .call("api.example", method, "/repos/org/app/pulls", body)
                .await;
            assert_eq!(
                (r.status().as_u16(), why.as_deref()),
                (502, Some(kind)),
                "{reply} {method}"
            );
            let text = String::from_utf8(r.body().to_vec()).unwrap();
            assert_eq!(
                text.contains("may have been carried out"),
                method == "POST",
                "{text}"
            );
        }
    }
    // without a credential nothing went out, and only the person can go on
    for (status, reply, kind, says) in [
        (
            200,
            "NO SECRET",
            "no_credential",
            "sign in to git.example first, on the host",
        ),
        (
            200,
            "HINT",
            "no_credential",
            "what it says: on the host, run x login y",
        ),
        (200, "NO ANSWER", "no_answer", "does not answer"),
        (
            200,
            "NOT SENT",
            "failed",
            "nothing was sent: no memory for it",
        ),
        (200, "NO RULE", "no_credential", "signing in does not help"),
        (
            401,
            "{}",
            "upstream_sign_in",
            "sign in again: on the host, run sekimore-vm login y.",
        ),
    ] {
        let w = World::new(move |_, _| (status, vec![], reply.into())).await;
        let (r, _) = w
            .call("api.example", "POST", "/repos/org/app/pulls", create)
            .await;
        let v: Value = serde_json::from_slice(r.body()).unwrap();
        let code = match kind {
            "no_answer" => 503,
            "failed" => 502,
            _ => 403,
        };
        assert_eq!((r.status().as_u16(), &v["kind"]), (code, &json!(kind)));
        let text = v["message"].as_str().unwrap();
        assert!(text.contains(says), "{text}");
        // a hint can be to send it again, and without an answer nobody knows
        let never = !matches!(reply, "HINT" | "NO ANSWER" | "NOT SENT");
        assert_eq!(text.contains("again does not help"), never, "{text}");
    }
    // the merge is made, and then there is no credential for what is left to do
    for reply in ["NO ANSWER", "NO SECRET", "HINT", "NOT SENT", "LOST"] {
        let w = World::new(move |what, _| {
            let repo = json!({"full_name": "org/app", "default_branch": "main"});
            let says = match what {
                w if w.contains("/pulls/7/merge") => {
                    json!({"sha": "a", "merged": true}).to_string()
                }
                w if w.contains("/pulls/7") => json!({
                    "number": 7, "state": "open", "user": {"login": "me"},
                    "head": {"ref": "me/x", "sha": "a".repeat(40), "repo": repo},
                    "base": {"ref": "main", "repo": repo},
                })
                .to_string(),
                _ => reply.into(),
            };
            (200, vec![], says)
        })
        .await;
        let merge = "/repos/org/app/pulls/7/merge";
        let (r, why) = w
            .call("api.example", "PUT", merge, r#"{"delete_branch": true}"#)
            .await;
        let text = String::from_utf8_lossy(r.body()).to_string();
        assert_eq!(why.as_deref(), Some("maybe_done"), "{reply}: {text}");
        assert!(!text.contains("nothing was sent"), "{text}");
        assert!(w.forge.log().iter().any(|l| l.contains("PUT")), "{reply}");
    }
    // nothing went out yet that changes anything
    let w = World::new(|_, _| (200, vec![], "LOST".into())).await;
    let (_, why) = w
        .call("api.example", "PUT", "/repos/org/app/pulls/7/merge", "{}")
        .await;
    assert_eq!(why.as_deref(), Some("failed"));
}

/// For the record of a refusal: what was asked for, wherever in the handler it was refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_says_what_was_asked_for() {
    let w = World::new(|_, _| (404, vec![], "{}".into())).await;
    w.clone().await;
    w.commit("-S").await;
    let head = w.run("work", &["rev-parse", "HEAD"]).await;
    let line = format!(
        "{} {} refs/heads/main\0 report-status",
        "0".repeat(40),
        head.trim()
    );
    let push = format!("{:04x}{line}0000", line.len() + 4);
    let named = "/sekimore/v1/github/operations/";
    let merge = format!("{named}pr.merge");
    let (git, api) = ("git.example", "api.example");
    let elsewhere = r#"{"args": {"repo": "org/other", "number": 1}}"#;
    for (host, method, target, body, why, operation, subject) in [
        (
            git,
            "GET",
            "/org/other/info/refs?service=git-upload-pack",
            "",
            "repo_not_in_rules",
            "git-fetch",
            "org/other",
        ),
        (
            git,
            "POST",
            "/org/docs/git-receive-pack",
            "",
            "repo_read_only",
            "git-push",
            "org/docs",
        ),
        // refused in the push itself
        (
            git,
            "POST",
            "/ORG/app/git-receive-pack",
            &push,
            "",
            "git-push",
            "org/app",
        ),
        (
            api,
            "PUT",
            "/repos/org/docs/pulls/1/merge",
            "{}",
            "not_permitted",
            "pr.merge",
            "org/docs",
        ),
        (
            api,
            "GET",
            "/repos/org/app/some/words",
            "",
            "no_operation",
            "-",
            "org/app",
        ),
        (
            api,
            "POST",
            &merge,
            elsewhere,
            "repo_not_in_rules",
            "pr.merge",
            "org/other",
        ),
        // it cannot be read
        (
            api,
            "POST",
            &merge,
            "some words",
            "bad_request",
            "pr.merge",
            "-",
        ),
        (
            api,
            "POST",
            "/sekimore/v1/github/operations/some.words",
            elsewhere,
            "no_operation",
            "-",
            "org/other",
        ),
    ] {
        let r = Request::builder()
            .method(method)
            .uri(target)
            .header("host", host);
        let r = r.body(full(Bytes::from(body.to_string()))).unwrap();
        let up = Arc::new(Up(w.forge.clone()));
        let Verdict::Refuse(r) = w.handler.judge(r, up).await else {
            panic!("{method} {target} is answered");
        };
        if !why.is_empty() {
            assert_eq!(&*r.why, why, "{target}");
        }
        let asked = r.asked.unwrap_or_default();
        let got = (asked.operation.as_deref(), asked.subject.as_deref());
        let got = (got.0.unwrap_or("-"), got.1.unwrap_or("-"));
        assert_eq!(got, (operation, subject), "{method} {target}: {}", r.why);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_that_stalls_keeps_no_other_call_waiting() {
    let w = World::new(|_, _| (200, vec![], "[]".into())).await;
    let target = "/org/app.git/git-receive-pack";
    let push = || {
        // a body that never comes
        let r = Request::post(target).header("host", "git.example");
        let r = r.header("content-type", "application/x-git-receive-pack-request");
        let r = r.body(Never.boxed_unsync()).unwrap();
        let (h, up) = (w.handler.clone(), Arc::new(Up(w.forge.clone())));
        tokio::spawn(async move { done(h.judge(r, up).await).0.status() })
    };
    let begun = |n: usize| {
        let forge = w.forge.clone();
        async move {
            for _ in 0..500 {
                if forge.log.lock().unwrap().len() >= n {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            forge.log().len()
        }
    };
    let (first, second) = (push(), push());
    assert_eq!(begun(2).await, 2);
    let third = push();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    // two are being judged, so the third has not begun
    assert_eq!(w.forge.log().len(), 0);
    let (r, _) = w
        .call("api.example", "GET", "/repos/org/app/pulls", "")
        .await;
    assert_eq!(r.status(), 200);
    w.clone().await;
    // gone with its client, a push leaves its turn to the next
    w.forge.log();
    first.abort();
    assert_eq!(begun(1).await, 1);
    second.abort();
    third.abort();
}

struct Never;

impl http_body::Body for Never {
    type Data = Bytes;
    type Error = sekimore_gw_handler::BoxError;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        std::task::Poll::Pending
    }
}

impl Drop for World {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// The credential opens everything the person has, so nothing unknown may reach the way out.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_not_known_never_gets_as_far_as_the_credential() {
    let w = World::new(nothing).await;
    let api = [
        "/",
        "/user",
        "/user/repos",
        "/user/keys",
        "/gists",
        "/orgs/org/repos",
        "/search/code?q=x",
        "/graphql",
        "/graphql/",
        "/repositories/1",
        "/repos/org/other",
        "/repos/org/other/pulls",
        "/repos/org/app/",
        "/repos/org/app/contents/README",
        "/repos/org/app/keys",
        "/repos/org/app/hooks",
        "/repos/org/app/collaborators/x",
        "/repos/org/app/actions/secrets",
        "/repos/org/app/git/refs",
        "/repos/org/app/git/refs/heads/me/x",
        "/repos/org/app/merges",
        "/repos/org/app/forks",
        "/repos/org/app/transfer",
        "/repos/org/app/branches/main/protection",
        "/repos/org/app/zipball/main",
        "/repos/org/app/releases/1/assets",
        "/repos/org/app/issues/5/sub_issues/priority",
        "/repos/org/app/../other/pulls",
        "/repos/org/app/pulls/%2e%2e/%2e%2e/other/pulls",
        "/sekimore/v1/operations/",
        "/sekimore/v1/operations/repo.delete",
        "/sekimore/v1/operations/pr.list/x",
    ];
    let git = [
        "/",
        "/org/app",
        "/org/app.git",
        "/org/app.git/HEAD",
        "/org/app.git/objects/info/packs",
        "/org/app.git/info/refs",
        "/org/app.git/info/refs?service=git-upload-archive",
        "/org/app.git/info/lfs/objects/batch",
        "/org/app/archive/main.zip",
        "/org/app/raw/main/x",
        "/org/other.git/info/refs?service=git-upload-pack",
        "/org/docs.git/info/refs?service=git-receive-pack",
        "/org/docs.git/git-receive-pack",
        "/org/other.git/git-upload-pack",
        "/login/device/code",
        "/settings/tokens",
        "/org/app.git/git-upload-archive",
        "/org/app.git/../other.git/git-upload-pack",
    ];
    for (host, targets) in [
        ("api.example", &api[..]),
        ("git.example", &git[..]),
        (
            "other.example",
            &[
                "/",
                "/user",
                "/org/app.git/info/refs?service=git-upload-pack",
            ][..],
        ),
    ] {
        for t in targets {
            for m in [
                "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "QUERY",
            ] {
                let (r, why) = w.call(host, m, t, "{}").await;
                assert!(
                    r.status().is_client_error() && why.is_some(),
                    "{host} {m} {t}: {}",
                    r.status()
                );
                assert_eq!(w.forge.log(), Vec::<String>::new(), "{host} {m} {t}");
            }
        }
    }
}
