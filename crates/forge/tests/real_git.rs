//! Real git on both sides, the judge in the middle: a small HTTP server that does what the
//! gateway's handler will do, in front of `git receive-pack` and `git upload-pack`. What is
//! checked is what a person sees (git's exit code and messages) and what the upstream
//! repository holds afterwards.
#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use sekimore_gw_forge::Oid;
use sekimore_gw_forge::advert::Advertisement;
use sekimore_gw_forge::git_http::{GitRequest, Step};
use sekimore_gw_forge::pack::{Kind, Limits};
use sekimore_gw_forge::push::{PushJudge, Verdict};
use sekimore_gw_forge::rules::{Denied, Forge, Service};

const RULES: &str = "mode: read-write, push: ['feature/*'], tags: ['v*'], signing: required";

struct World {
    dir: PathBuf,
    port: u16,
    seen: Arc<Mutex<Seen>>,
}

#[derive(Default)]
struct Seen {
    /// The packs that came in, as sent
    packs: Vec<Vec<u8>>,
    questions: usize,
    /// Objects whose kind was asked for
    kinds: usize,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn git_in(dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new("git");
    c.current_dir(dir).args(args);
    // nothing of the person or the machine that runs the tests
    for (k, _) in std::env::vars().filter(|(k, _)| {
        k.starts_with("GIT_") || k.starts_with("SSH_") || k.to_lowercase().ends_with("_proxy")
    }) {
        c.env_remove(k);
    }
    c.env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C");
    for who in ["AUTHOR", "COMMITTER"] {
        c.env(format!("GIT_{who}_NAME"), "Test")
            .env(format!("GIT_{who}_EMAIL"), "test@example.com");
    }
    c
}

fn ok(o: Output) -> String {
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success(), "{err}");
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

impl World {
    /// An upstream `org/app` with one unsigned commit on `main`, and a clone of it made through
    /// the gateway, which signs with `key`.
    fn new(name: &str, rules: &str, key: &str) -> World {
        let dir =
            std::env::temp_dir().join(format!("sekimore-gw-forge-{}-{name}", std::process::id()));
        std::fs::create_dir_all(dir.join("org")).unwrap();
        let up = dir.join("org/app.git");
        ok(
            git_in(&dir, &["init", "-q", "--bare", "-b", "main", "org/app.git"])
                .output()
                .unwrap(),
        );
        ok(git_in(&up, &["config", "uploadpack.allowFilter", "true"])
            .output()
            .unwrap());
        ok(git_in(&dir, &["init", "-q", "-b", "main", "seed"])
            .output()
            .unwrap());
        let seed = dir.join("seed");
        let text: String = (0..3000)
            .map(|i| format!("line {i} {}\n", i * 7919 % 1009))
            .collect();
        std::fs::write(seed.join("big.txt"), text).unwrap();
        ok(git_in(&seed, &["add", "."]).output().unwrap());
        ok(git_in(&seed, &["commit", "-qm", "seed"]).output().unwrap());
        ok(git_in(&seed, &["push", "-q", "../org/app.git", "main"])
            .output()
            .unwrap());

        for (n, kind) in [("id", key), ("stranger", "ed25519")] {
            let (kind, bits) = kind.split_once('-').unwrap_or((kind, "0"));
            let mut c = Command::new("ssh-keygen");
            c.current_dir(&dir)
                .args(["-q", "-t", kind, "-N", "", "-C", "", "-f", n]);
            if bits != "0" {
                c.args(["-b", bits]);
            }
            ok(c.output().unwrap());
        }
        let public = std::fs::read_to_string(dir.join("id.pub")).unwrap();
        let rules = rules.replace("KEY", public.trim());
        let forge = Forge::new(
            &serde_yaml_ng::from_str(&format!("repos: [{{name: org/app, {rules}}}]")).unwrap(),
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let (root, log) = (dir.clone(), seen.clone());
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                let (forge, root, log) = (forge.clone(), root.clone(), log.clone());
                std::thread::spawn(move || serve(s, &forge, &root, &log));
            }
        });
        let w = World { dir, port, seen };
        ok(git_in(&w.dir, &["clone", "-q", &w.url(), "work"])
            .output()
            .unwrap());
        for (k, v) in [
            ("gpg.format", "ssh"),
            ("user.signingkey", "../id.pub"),
            ("commit.gpgsign", "true"),
            ("tag.gpgsign", "true"),
        ] {
            w.git(&["config", k, v]);
        }
        w
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/org/app.git", self.port)
    }
    fn work(&self) -> PathBuf {
        self.dir.join("work")
    }
    fn git(&self, args: &[&str]) -> String {
        ok(git_in(&self.work(), args).output().unwrap())
    }
    /// Commits `text` as the content of `file`.
    fn commit(&self, file: &str, text: &str, more: &[&str]) {
        std::fs::write(self.work().join(file), text).unwrap();
        self.git(&["add", "."]);
        self.git(&[&["commit", "-qm", &format!("change {file}")], more].concat());
    }
    /// What upstream has under a name.
    fn upstream(&self, name: &str) -> Option<String> {
        let o = git_in(
            &self.dir.join("org/app.git"),
            &["rev-parse", "-q", "--verify", name],
        )
        .output()
        .unwrap();
        o.status
            .success()
            .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
    }
    fn try_push(&self, args: &[&str]) -> Output {
        git_in(&self.work(), &[&["push", "origin"], args].concat())
            .output()
            .unwrap()
    }
    fn push(&self, args: &[&str]) {
        ok(self.try_push(args));
    }
    /// The push fails, git says so for the ref, and its output has `why`.
    fn refused(&self, args: &[&str], why: &str) {
        let o = self.try_push(args);
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert_eq!(o.status.code(), Some(1), "{err}");
        assert!(
            err.contains("[remote rejected]") && err.contains("refused by the gateway"),
            "{err}"
        );
        assert!(
            err.replace("\nremote: ", " ").contains(why),
            "wanted {why:?} in: {err}"
        );
    }
    fn questions(&self) -> usize {
        self.seen.lock().unwrap().questions
    }
    /// What `git verify-pack` says of the last pack, made complete with upstream's objects.
    fn last_pack(&self) -> String {
        let pack = self.seen.lock().unwrap().packs.last().unwrap().clone();
        let mut c = git_in(
            &self.dir.join("org/app.git"),
            &["index-pack", "--stdin", "--fix-thin"],
        );
        let mut p = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        p.stdin.take().unwrap().write_all(&pack).unwrap();
        let name = ok(p.wait_with_output().unwrap())
            .split_whitespace()
            .last()
            .unwrap()
            .to_string();
        let idx = format!("objects/pack/pack-{name}.idx");
        ok(
            git_in(&self.dir.join("org/app.git"), &["verify-pack", "-v", &idx])
                .output()
                .unwrap(),
        )
    }
}

// ---- the gateway's part ----

fn serve(s: TcpStream, forge: &Forge, root: &Path, log: &Mutex<Seen>) {
    let mut r = BufReader::new(s.try_clone().unwrap());
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    let mut words = line.split(' ');
    let (method, target) = (
        words.next().unwrap_or("").to_string(),
        words.next().unwrap_or("").to_string(),
    );
    let (mut length, mut chunked, mut gzip, mut protocol) = (0, false, false, None);
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).unwrap() <= 2 {
            break;
        }
        let (k, v) = h.trim_end().split_once(": ").unwrap();
        match k.to_ascii_lowercase().as_str() {
            "content-length" => length = v.parse().unwrap(),
            "transfer-encoding" => chunked = v == "chunked",
            "content-encoding" => gzip = v == "gzip",
            "git-protocol" => protocol = Some(v.to_string()),
            "expect" => write!(&s, "HTTP/1.1 100 Continue\r\n\r\n").unwrap(),
            _ => {}
        }
    }
    let mut body: Box<dyn Read> = if chunked {
        Box::new(Chunked {
            r,
            left: 0,
            end: false,
        })
    } else {
        Box::new(r.take(length))
    };
    if gzip {
        body = Box::new(flate2::read::GzDecoder::new(body));
    }
    let (status, kind, reply) = answer(
        forge,
        root,
        &method,
        &target,
        protocol.as_deref(),
        &mut body,
        log,
    );
    let _ = std::io::copy(&mut body, &mut std::io::sink());
    let _ = write!(
        &s,
        "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reply.len()
    );
    let _ = (&s).write_all(&reply);
}

fn answer(
    forge: &Forge,
    root: &Path,
    method: &str,
    target: &str,
    protocol: Option<&str>,
    body: &mut dyn Read,
    log: &Mutex<Seen>,
) -> (u16, String, Vec<u8>) {
    let text = |status, d: &Denied| {
        (
            status,
            "text/plain".to_string(),
            format!("{d}\n").into_bytes(),
        )
    };
    let req = match GitRequest::read(forge, method, target) {
        None => return (404, "text/plain".into(), b"no\n".to_vec()),
        Some(Err(d)) => return text(403, &d),
        Some(Ok(r)) => r,
    };
    let repo = root.join(format!("{}.git", req.auth.repo().name));
    let service = req.auth.service().as_str();
    let sub = service.strip_prefix("git-").unwrap();
    let advertise = || {
        let mut c = git_in(
            root,
            &[
                sub,
                "--stateless-rpc",
                "--advertise-refs",
                repo.to_str().unwrap(),
            ],
        );
        if let Some(p) = req.protocol(protocol) {
            c.env("GIT_PROTOCOL", p);
        }
        let refs = c.output().unwrap().stdout;
        let head = format!("# service={service}\n");
        [
            format!("{:04x}{head}0000", head.len() + 4).as_bytes(),
            &refs,
        ]
        .concat()
    };
    if req.step == Step::Refs {
        let refs = match req.auth.service() {
            Service::UploadPack => advertise(),
            Service::ReceivePack => Advertisement::read(&advertise()).unwrap().for_zone(),
        };
        return (200, format!("application/x-{service}-advertisement"), refs);
    }
    let mut c = git_in(root, &[sub, "--stateless-rpc", repo.to_str().unwrap()]);
    if let Some(p) = req.protocol(protocol) {
        c.env("GIT_PROTOCOL", p);
    }
    let mut up = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let result = format!("application/x-{service}-result");
    let mut stdin = up.stdin.take().unwrap();
    if req.auth.service() == Service::UploadPack {
        std::io::copy(body, &mut stdin).unwrap();
        drop(stdin);
        return (200, result, up.wait_with_output().unwrap().stdout);
    }
    let mut judge = PushJudge::new(
        &req.auth,
        Advertisement::read(&advertise()).unwrap(),
        Limits::default(),
    )
    .unwrap();
    let mut whole = Vec::new();
    let mut run = || -> Result<(), Denied> {
        let (mut buf, mut out) = ([0; 5000], Vec::new());
        loop {
            let n = body.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            whole.extend_from_slice(&buf[..n]);
            judge.feed(&buf[..n], &mut out)?;
            stdin.write_all(&out).unwrap();
            out.clear();
        }
        loop {
            let q = match judge.finish(&mut out)? {
                Verdict::Allowed => break,
                Verdict::Ask(q) => q,
                Verdict::AskKinds(names) => {
                    log.lock().unwrap().kinds += names.len();
                    let kind = |o: &Oid| {
                        let o = git_in(&repo, &["cat-file", "-t", &o.to_string()])
                            .output()
                            .unwrap();
                        match &o.stdout[..] {
                            b"commit\n" => Some(Kind::Commit),
                            b"tree\n" => Some(Kind::Tree),
                            b"blob\n" => Some(Kind::Blob),
                            b"tag\n" => Some(Kind::Tag),
                            _ => None,
                        }
                    };
                    judge.answer_kinds(&names, Ok(names.iter().map(kind).collect()));
                    continue;
                }
            };
            log.lock().unwrap().questions += 1;
            let (a, d) = (q.ancestor.to_string(), q.descendant.to_string());
            let o = git_in(&repo, &["merge-base", "--is-ancestor", &a, &d])
                .output()
                .unwrap();
            judge.answer(q, Ok(o.status.success()));
        }
        stdin.write_all(&out).unwrap();
        Ok(())
    };
    let verdict = run();
    if let Some(at) = whole.windows(8).position(|w| w == b"PACK\0\0\0\x02") {
        log.lock().unwrap().packs.push(whole[at..].to_vec());
    }
    drop(stdin);
    let reply = up.wait_with_output().unwrap().stdout;
    match verdict {
        Ok(()) => (200, result, reply),
        Err(d) => match judge.refusal(&d) {
            Some(b) => (200, result, b),
            None => text(400, &d),
        },
    }
}

struct Chunked<R> {
    r: R,
    left: usize,
    end: bool,
}

impl<R: BufRead> Read for Chunked<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 && !self.end {
            let mut l = String::new();
            self.r.read_line(&mut l)?;
            if l.trim().is_empty() {
                l.clear();
                self.r.read_line(&mut l)?;
            }
            self.left = usize::from_str_radix(l.trim(), 16).unwrap();
            self.end = self.left == 0;
        }
        let n = buf.len().min(self.left);
        let n = self.r.read(&mut buf[..n])?;
        self.left -= n;
        Ok(n)
    }
}

// ---- what a person does ----

#[test]
fn a_day_of_work() {
    let w = World::new("day", RULES, "ed25519");
    w.git(&["switch", "-qc", "feature/x"]);
    // many commits that look alike, a changed large file (a thin pack), a new file
    for i in 0..30 {
        w.commit("a.txt", &format!("{i}\n"), &[]);
    }
    let big = std::fs::read_to_string(w.work().join("big.txt")).unwrap();
    w.commit("big.txt", &big.replace("line 1500 ", "LINE 1500 "), &[]);
    w.push(&["-u", "feature/x"]);
    assert_eq!(w.upstream("feature/x"), Some(w.git(&["rev-parse", "HEAD"])));
    let pack = w.last_pack();
    let commit_deltas = pack
        .lines()
        .filter(|l| l.contains(" commit ") && l.split_whitespace().count() == 7)
        .count();
    assert!(
        commit_deltas > 5,
        "the pack has no commits as deltas, so this shows nothing:\n{pack}"
    );
    assert_eq!(w.questions(), 0, "the usual push asks nothing of history");
    let kinds = w.seen.lock().unwrap().kinds;
    assert!((1..10).contains(&kinds), "a thin pack: {kinds} kinds asked");

    // the next commit, then main moved on and is merged in
    w.commit("b.txt", "b\n", &[]);
    w.push(&[]);
    let seed = w.dir.join("seed");
    std::fs::write(seed.join("m.txt"), "m\n").unwrap();
    for args in [
        &["add", "."][..],
        &["commit", "-qm", "unsigned, by somebody else"],
        &["push", "-q", "../org/app.git", "main"],
    ] {
        ok(git_in(&seed, args).output().unwrap());
    }
    w.git(&["fetch", "-q"]);
    w.git(&["merge", "-q", "--no-edit", "origin/main"]);
    w.push(&[]);
    assert_eq!(w.upstream("feature/x"), Some(w.git(&["rev-parse", "HEAD"])));

    // a signed release tag, a second branch at the same commit, everything read back
    w.git(&["tag", "-m", "one", "v1.0"]);
    w.push(&["v1.0", "HEAD:refs/heads/feature/same"]);
    ok(git_in(&w.dir, &["clone", "-q", &w.url(), "again"])
        .output()
        .unwrap());
    let heads = ok(git_in(&w.dir.join("again"), &["ls-remote", "origin"])
        .output()
        .unwrap());
    assert!(
        heads.contains("refs/tags/v1.0^{}") && heads.contains("refs/heads/feature/same"),
        "{heads}"
    );
}

#[test]
fn an_unsigned_commit_stays_here() {
    let w = World::new("unsigned", RULES, "ed25519");
    w.git(&["switch", "-qc", "feature/x"]);
    w.commit("a.txt", "a\n", &[]);
    w.push(&["feature/x"]);
    let before = w.upstream("feature/x");
    // in the middle of signed ones, so git may well send it as a delta on one of them
    w.commit("a.txt", "b\n", &["--no-gpg-sign"]);
    let bad = w.git(&["rev-parse", "--short=10", "HEAD"]);
    w.commit("a.txt", "c\n", &[]);
    w.refused(
        &["feature/x"],
        &format!("commit {bad} carries no signature"),
    );
    w.refused(&["HEAD:refs/heads/feature/y"], "carries no signature");
    assert_eq!(
        (w.upstream("feature/x"), w.upstream("feature/y")),
        (before, None)
    );
    let objects = ok(git_in(
        &w.dir.join("org/app.git"),
        &["cat-file", "--batch-all-objects", "--batch-check"],
    )
    .output()
    .unwrap());
    assert!(
        !objects.contains(&bad),
        "nothing of a refused push is kept upstream"
    );
}

#[test]
fn a_changed_commit_with_its_old_signature_is_refused() {
    let w = World::new("forged", RULES, "ed25519");
    w.git(&["switch", "-qc", "feature/x"]);
    w.commit("a.txt", "a\n", &[]);
    let forged = w
        .git(&["cat-file", "commit", "HEAD"])
        .replace("change a.txt", "something else")
        + "\n";
    std::fs::write(w.dir.join("forged"), forged).unwrap();
    let oid = w.git(&["hash-object", "-t", "commit", "-w", "../forged"]);
    w.refused(
        &[&format!("{oid}:refs/heads/feature/x")],
        "does not match its content",
    );
}

#[test]
fn signatures_of_every_kind_of_key() {
    for (n, key) in ["ed25519", "ecdsa-256", "ecdsa-384", "rsa-2048"]
        .iter()
        .enumerate()
    {
        let w = World::new(
            &format!("key{n}"),
            &format!("{RULES}, signers: ['KEY']"),
            key,
        );
        w.git(&["switch", "-qc", "feature/x"]);
        w.commit("a.txt", "a\n", &[]);
        w.git(&["tag", "-m", "one", "v1"]);
        w.push(&["feature/x", "v1"]);
        // the same work, signed by somebody the rules do not name
        w.git(&["config", "user.signingkey", "../stranger.pub"]);
        w.commit("a.txt", "b\n", &[]);
        w.refused(&["feature/x"], "a key that is not in the rules' signers");
        w.git(&["tag", "-m", "two", "v2", "v1^{}"]);
        w.refused(&["v2"], "a key that is not in the rules' signers");
    }
}

#[test]
fn branches_are_not_rewritten() {
    for (name, more, forced) in [("ff", "", false), ("force", ", force_push: true", true)] {
        let w = World::new(name, &format!("{RULES}{more}"), "ed25519");
        w.git(&["switch", "-qc", "feature/x"]);
        w.commit("a.txt", "a\n", &[]);
        w.push(&["feature/x"]);
        w.git(&["commit", "-q", "--amend", "-m", "again"]);
        if forced {
            w.push(&["--force", "feature/x"]);
            continue;
        }
        let before = w.upstream("feature/x");
        w.refused(
            &["--force", "feature/x"],
            "does not come after the branch's present commit",
        );
        w.refused(&["--force", "main:feature/x"], "does not come after");
        assert_eq!(w.upstream("feature/x"), before);
        // the way out the message names
        w.push(&["HEAD:refs/heads/feature/x-2"]);
    }
}

#[test]
fn names_tags_and_deletes_follow_the_rules() {
    let w = World::new("names", RULES, "ed25519");
    w.commit("a.txt", "a\n", &[]);
    w.refused(&["main"], "write only the branches feature/*");
    w.git(&["tag", "-m", "one", "v1"]);
    w.push(&["v1"]);
    let v1 = w.upstream("v1");
    w.git(&["tag", "-f", "-m", "moved", "v1"]);
    w.refused(&["--force", "v1"], "the tag exists");
    w.refused(&[":v1"], "let nobody delete it");
    w.git(&["tag", "--no-sign", "v2"]);
    w.refused(&["v2"], "lightweight tag");
    w.git(&["tag", "--no-sign", "-m", "x", "v3"]);
    w.refused(&["v3"], "the tag carries no signature");
    w.git(&["tag", "-m", "x", "release"]);
    w.refused(&["release"], "create only the tags v*");
    w.refused(&["HEAD:refs/for/main"], "only branches and tags");
    assert_eq!(w.upstream("v1"), v1);
    assert_eq!(
        (w.upstream("v2"), w.upstream("v3"), w.upstream("release")),
        (None, None, None)
    );

    let w = World::new("delete", &format!("{RULES}, delete: true"), "ed25519");
    w.push(&["main:refs/heads/feature/x"]);
    w.push(&[":feature/x"]);
    assert_eq!(w.upstream("feature/x"), None);
    w.refused(&[":main"], "write only the branches");
}

#[test]
fn a_read_only_or_unlisted_repository_says_so() {
    let w = World::new("read", "mode: read-only", "ed25519");
    w.git(&["fetch", "-q"]);
    let o = w.try_push(&["main:refs/heads/sekimore/x"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success() && err.contains("org/app is read-only in the approved rules"),
        "{err}"
    );
    let o = git_in(&w.dir, &["clone", &w.url().replace("app", "other"), "o"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success() && err.contains("not a repository in the approved rules"),
        "{err}"
    );
}

#[test]
fn packs_of_every_shape_real_git_makes() {
    let w = World::new("shapes", RULES, "ed25519");
    // upstream that takes no offset deltas: git names every base instead
    for (n, ofs) in ["true", "false"].iter().enumerate() {
        ok(git_in(
            &w.dir.join("org/app.git"),
            &["config", "repack.usedeltabaseoffset", ofs],
        )
        .output()
        .unwrap());
        for (m, conf) in [
            &["pack.window=0"][..],
            &["pack.window=250", "pack.depth=250"],
            &["pack.compression=0"],
            &["http.postBuffer=70000"],
        ]
        .iter()
        .enumerate()
        {
            let branch = format!("feature/{n}-{m}");
            w.git(&["switch", "-qc", &branch, "origin/main"]);
            for i in 0..12 {
                w.commit("a.txt", &format!("{n} {m} {i}\n"), &[]);
            }
            // does not compress, and more than the buffer: sent in chunks, after a probe
            let mut x = 88172645463325252u64;
            let noise: Vec<u8> = (0..200_000)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect();
            std::fs::write(w.work().join("noise"), &noise).unwrap();
            w.commit("n.txt", &branch, &[]);
            let conf: Vec<&str> = conf.iter().flat_map(|c| ["-c", c]).collect();
            for thin in ["--thin", "--no-thin"] {
                let to = format!("HEAD:refs/heads/{branch}{thin}");
                ok(git_in(
                    &w.work(),
                    &[&conf[..], &["push", thin, "origin", &to]].concat(),
                )
                .output()
                .unwrap());
                assert_eq!(
                    w.upstream(&format!("{branch}{thin}")),
                    Some(w.git(&["rev-parse", "HEAD"]))
                );
            }
        }
    }
}

#[test]
fn a_branch_from_where_main_was_asks_the_forge_once() {
    let w = World::new("behind", RULES, "ed25519");
    let seed = w.dir.join("seed");
    for i in 0..3 {
        std::fs::write(seed.join("m.txt"), format!("{i}\n")).unwrap();
        ok(git_in(&seed, &["add", "."]).output().unwrap());
        ok(git_in(&seed, &["commit", "-qm", "main moves on"])
            .output()
            .unwrap());
    }
    ok(git_in(&seed, &["push", "-q", "../org/app.git", "main"])
        .output()
        .unwrap());
    // the clone does not know, so git sends main's old commit again or names it as a parent
    w.git(&["switch", "-qc", "feature/x"]);
    w.commit("a.txt", "a\n", &[]);
    w.push(&["feature/x"]);
    assert_eq!(w.questions(), 1);
}

#[test]
fn a_commit_that_is_only_lying_at_the_forge_is_not_its_history() {
    let w = World::new("fork", RULES, "ed25519");
    w.git(&["switch", "-qc", "feature/x"]);
    w.commit("a.txt", "a\n", &["--no-gpg-sign"]);
    // the object store has it, as a forge has the objects of every fork, and no ref names it
    ok(git_in(
        &w.work(),
        &["push", "-q", "../org/app.git", "HEAD:refs/other/x"],
    )
    .output()
    .unwrap());
    w.refused(&["feature/x"], "carries no signature");
}

#[test]
fn a_shallow_clone_can_push() {
    let w = World::new("shallow", RULES, "ed25519");
    w.git(&["switch", "-qc", "feature/x"]);
    w.commit("a.txt", "a\n", &[]);
    w.push(&["feature/x"]);
    let args = [
        "clone",
        "-q",
        "--depth",
        "1",
        "-b",
        "feature/x",
        &w.url(),
        "short",
    ];
    ok(git_in(&w.dir, &args).output().unwrap());
    std::fs::rename(w.work(), w.dir.join("full")).unwrap();
    std::fs::rename(w.dir.join("short"), w.work()).unwrap();
    assert_eq!(w.git(&["rev-list", "--count", "HEAD"]), "1");
    for (k, v) in [
        ("gpg.format", "ssh"),
        ("user.signingkey", "../id.pub"),
        ("commit.gpgsign", "true"),
    ] {
        w.git(&["config", k, v]);
    }
    w.commit("a.txt", "b\n", &[]);
    w.push(&["feature/x", "HEAD:refs/heads/feature/y"]);
    assert_eq!(w.upstream("feature/y"), Some(w.git(&["rev-parse", "HEAD"])));
    w.commit("a.txt", "c\n", &["--no-gpg-sign"]);
    w.refused(&["feature/x"], "carries no signature");
}
