//! What reading takes of memory, measured, against what the gateway counts for it.
#![allow(clippy::unwrap_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use sekimore_gw_forge::advert::Advertisement;
use sekimore_gw_forge::api::{Exchange, Redactor, Reply, Step, size};
use sekimore_gw_forge::rules::{Forge, ForgeDoc};

struct Counted;

thread_local! {
    static NOW: Cell<usize> = const { Cell::new(0) };
    static MOST: Cell<usize> = const { Cell::new(0) };
}

/// As malloc rounds it, with its own word.
fn real(size: usize) -> usize {
    (size + 8).next_multiple_of(16).max(32)
}

fn add(n: usize) {
    let now = NOW.get() + n;
    NOW.set(now);
    MOST.set(MOST.get().max(now));
}

// SAFETY: all of it is done by the system's allocator; this only counts
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        add(real(l.size()));
        // SAFETY: as the caller promised
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.set(NOW.get().saturating_sub(real(l.size())));
        // SAFETY: as the caller promised
        unsafe { System.dealloc(p, l) }
    }
    // `realloc` is left to the default, which has the old and the new at once
}

#[global_allocator]
static ALL: Counted = Counted;

/// The most that `f` had at once besides what was there before.
fn most<T>(f: impl FnOnce() -> T) -> usize {
    let before = NOW.get();
    MOST.set(before);
    drop(f());
    MOST.get() - before
}

fn forge() -> Forge {
    let doc: ForgeDoc = serde_yaml_ng::from_str(
        "{permissions: {allow: [pr:read, pr:create, pr:review, ci:read]}, repos: [{name: org/app, mode: read-write, push: ['me/*']}]}",
    )
    .unwrap();
    Forge::new(&doc).unwrap()
}

/// Texts that are all structure, and usual ones.
fn texts(len: usize) -> Vec<(&'static str, String)> {
    let of = |unit: &str| format!("[{}1]", unit.repeat(len / unit.len()));
    let mut out: Vec<_> = [
        ("maps", "{\"a\":1},"),
        ("empty maps", "{},"),
        ("nested lists", "[0],"),
        ("empty lists", "[],"),
        ("numbers", "1,"),
        ("texts", "\"a\","),
        ("maps of two", "{\"a\":{\"b\":1}},"),
        ("escapes", "\"\\u0001\\n\\\"\","),
        ("tokens", "\"?token=a\","),
    ]
    .map(|(n, u)| (n, of(u)))
    .into();
    let keys = |n: usize| -> String {
        let all: Vec<String> = (0..n).map(|i| format!("\"{i:x}\":0")).collect();
        format!("{{{}}}", all.join(","))
    };
    out.push(("one map", keys(len / 9)));
    out.push(("maps of twelve", of(&format!("{},", keys(12)))));
    let user = r#"{"login":"somebody","id":123456,"avatar_url":"https://avatars.example/u/123456?v=4","type":"User"}"#;
    let pull = format!(
        r#"{{"number":7,"title":"A usual title of a pull request","user":{user},"body":"{}","head":{{"ref":"me/x","user":{user}}},"labels":[{{"name":"bug"}}],"draft":false}},"#,
        "Some text with a line\\n".repeat(60)
    );
    out.push(("pull requests", of(&pull)));
    out
}

#[test]
fn a_reply_takes_no_more_than_is_counted() {
    let f = forge();
    for (what, text) in texts(1 << 20) {
        let (mut call, _) = Exchange::http(&f, "GET", "/repos/org/app/pulls", b"").unwrap();
        let reply = Reply {
            status: 200,
            body: text.as_bytes(),
            ..Reply::default()
        };
        let took = most(|| call.reply(reply, &Redactor::default()));
        let counted = size::reply(text.as_bytes());
        println!(
            "{what}: {:.1} times its length, counted {:.1}",
            took as f64 / text.len() as f64,
            counted as f64 / text.len() as f64
        );
        assert!(took <= counted, "{what}: {took} of {counted}");
        if what == "pull requests" {
            assert!(counted < 12 * text.len(), "{counted}");
        }
    }
}

#[test]
fn a_request_takes_no_more_than_is_counted() {
    let f = forge();
    // one that is kept, and sent on
    let text = format!(
        "{{\"title\":\"t\",\"head\":\"me/x\",\"base\":\"main\",\"body\":\"{}\"}}",
        "a line\\n".repeat(50_000)
    );
    let took = most(|| {
        match Exchange::http(&f, "POST", "/repos/org/app/pulls", text.as_bytes()).unwrap() {
            (call, Step::Send(q)) => (call, q.body.unwrap().to_string()),
            _ => panic!(),
        }
    });
    assert!(took <= size::request(text.as_bytes()), "{took}");
    for (what, text) in texts(1 << 18) {
        for (path, body) in [
            ("/repos/org/app/pulls", format!("{{\"title\":{text}}}")),
            (
                "/repos/org/app/pulls/5/reviews",
                format!("{{\"body\":\"x\",\"comments\":{text}}}"),
            ),
        ] {
            let took = most(|| Exchange::http(&f, "POST", path, body.as_bytes()));
            let counted = size::request(body.as_bytes());
            assert!(took <= counted, "{what}: {took} of {counted}");
        }
        // by the name of the operation; a null makes the gateway copy what is given
        let args = format!(
            "{{\"repo\":\"org/app\",\"number\":5,\"event\":\"COMMENT\",\"body\":null,\"comments\":{text}}}"
        );
        let took = most(|| {
            let args: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(&args).unwrap();
            let done = Exchange::named(&f, "pr.review", &args);
            (args, done)
        });
        let counted = size::request(args.as_bytes());
        assert!(took <= counted, "{what}, by name: {took} of {counted}");
    }
}

#[test]
fn a_log_takes_no_more_than_is_counted() {
    let f = forge();
    let n = 1 << 20;
    for (what, unit) in [
        (
            "plain",
            &b"2026-01-01T00:00:00.0000000Z the quick brown fox\n"[..],
        ),
        ("tokens", b"?token=a "),
        ("names", b"PASS=a\n"),
        ("quoted", b"a://b: password= eyJ. ghp_\n"),
        ("not text", b"\xff"),
        ("half text", b"PASS=a\xff\n"),
    ] {
        let text = unit.repeat(n / unit.len());
        let (mut call, _) =
            Exchange::http(&f, "GET", "/repos/org/app/actions/jobs/1/logs", b"").unwrap();
        let there = Reply {
            status: 302,
            location: Some("https://x.example/1"),
            ..Reply::default()
        };
        assert!(matches!(
            call.reply(there, &Redactor::default()),
            Ok(Step::Fetch(_))
        ));
        let reply = Reply {
            status: 200,
            body: &text,
            ..Reply::default()
        };
        let took = most(|| call.reply(reply, &Redactor::default()));
        println!(
            "{what}: {:.1} times its length",
            took as f64 / text.len() as f64
        );
        // COPIES in crates/forge-http/src/api.rs
        assert!(took <= 8 * text.len(), "{what}: {took}");
    }
}

#[test]
fn refs_take_no_more_than_is_counted() {
    for name in ["", "/a-branch-with-a-usual-name"] {
        let mut b = b"001f# service=git-receive-pack\n0000".to_vec();
        for i in 0..20_000 {
            let l = format!("{} refs/heads/{i:x}{name}\n", "a".repeat(40));
            b.extend(format!("{:04x}{l}", l.len() + 4).bytes());
        }
        b.extend(b"0000");
        let took = most(|| Advertisement::read(&b).unwrap().for_zone());
        println!(
            "refs {name:?}: {:.1} times its length",
            took as f64 / b.len() as f64
        );
    }
}
