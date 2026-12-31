//! What a zone, or a forge that says nothing, can take from the others: time, memory, threads.
#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use http_body::Frame;
use http_body_util::BodyExt;
use sekimore_gw_forge::relay::{Relay, RelayDoc};
use sekimore_gw_forge_http::{ForgeHandler, Room};
use sekimore_gw_handler::{Body, BoxError, Handler, Outgoing, Sending, Upstream, Verdict, full};
use serde_json::json;
use tokio::time::{Instant, sleep};

const RULES: &str = "
host: git.example
api: api.example
log_hosts: [.logs.example]
permissions: { allow: [pr:read, pr:create, ci:read, project:read, issue:read, project:add_item] }
repos: [{ name: org/app, mode: read-write, push: ['me/*'] }]
boards: [{ name: orgs/org/projects/3 }]
";

const REFS: &str = "/org/app.git/info/refs?service=git-receive-pack";
const PUSH: &str = "/org/app.git/git-receive-pack";
const PULLS: &str = "/repos/org/app/pulls";

type Say = Box<dyn Fn(&str) -> Option<Response<Body>> + Send + Sync>;

/// A forge that says what `say` gives, and nothing at all where it gives nothing.
struct Up {
    say: Say,
    /// `operation host subject owner method target`
    log: Mutex<Vec<String>>,
}

impl Up {
    fn new(say: impl Fn(&str) -> Option<Response<Body>> + Send + Sync + 'static) -> Arc<Up> {
        Arc::new(Up {
            say: Box::new(say),
            log: Mutex::default(),
        })
    }
    fn count(&self) -> usize {
        self.log.lock().unwrap().len()
    }
}

impl Upstream for Up {
    fn send(&self, r: Outgoing) -> Sending<'_> {
        let target = r.request.uri().to_string();
        let (subject, owner) = (r.subject.unwrap(), r.owner.unwrap_or_default());
        let m = r.request.method();
        let line = format!("{} {} {subject} {owner} {m} {target}", r.operation, r.host);
        self.log.lock().unwrap().push(line);
        let said = (self.say)(&target);
        Box::pin(async move {
            match said {
                Some(r) => Ok(r),
                None => std::future::pending().await,
            }
        })
    }
    fn mask(&self, _: &mut Vec<u8>) {}
}

fn zone(room: &Arc<Room>) -> Arc<ForgeHandler> {
    let doc: RelayDoc = serde_yaml_ng::from_str(RULES).unwrap();
    let relay = Arc::new(Relay::new(&doc).unwrap());
    Arc::new(ForgeHandler::new(relay, room.clone()))
}

fn says(s: impl Into<Bytes>) -> Option<Response<Body>> {
    Some(Response::new(full(s.into())))
}

fn refs(_: &str) -> Option<Response<Body>> {
    let line = format!("{} refs/heads/main\0report-status\n", "1".repeat(40));
    says(format!(
        "001f# service=git-receive-pack\n0000{:04x}{line}0000",
        line.len() + 4
    ))
}

/// Pieces, and then the end, an error, or nothing.
struct Parts(Vec<&'static str>, Option<Result<(), &'static str>>);

impl http_body::Body for Parts {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if !self.0.is_empty() {
            let next = self.0.remove(0);
            return Poll::Ready(Some(Ok(Frame::data(next.into()))));
        }
        match self.1 {
            None => Poll::Pending,
            Some(Ok(())) => Poll::Ready(None),
            Some(Err(e)) => Poll::Ready(Some(Err(e.into()))),
        }
    }
}

/// Status, the kind or the text of a refusal, and what the zone reads.
async fn call(
    zone: &ForgeHandler,
    up: &Arc<Up>,
    host: &str,
    target: &str,
    body: Option<Body>,
) -> (u16, Option<String>, Result<String, String>) {
    let method = if body.is_some() { "POST" } else { "GET" };
    let r = Request::builder().method(method).uri(target);
    let r = r.header("host", host);
    let r = r.body(body.unwrap_or_else(|| full(Bytes::new()))).unwrap();
    let (r, why) = match zone.judge(r, up.clone()).await {
        Verdict::Answer(a) => (a.response, None),
        Verdict::Refuse(r) => (r.response.map(full), Some(r.why.into())),
        Verdict::Forward(_) => panic!("the forge handler forwards nothing"),
    };
    let (head, body) = r.into_parts();
    let body = body.collect().await.map_err(|e| e.to_string());
    let body = body.map(|b| String::from_utf8(b.to_bytes().to_vec()).unwrap());
    (head.status.as_u16(), why, body)
}

/// Work on a large answer is not done where the connections of all zones are served.
#[tokio::test]
async fn a_large_answer_stops_nobody() {
    let room = Room::new(1 << 30);
    let up = Up::new(|t| {
        if t.starts_with("/repos") {
            let r = Response::builder().status(302);
            let r = r.header("location", "https://x.logs.example/1");
            return Some(r.body(full(Bytes::new())).unwrap());
        }
        // what the search for secrets has most to do with
        says("a://b: password= eyJ. ghp_\n".repeat((4 << 20) / 28))
    });
    let zone = zone(&room);
    let log = async {
        let done = call(
            &zone,
            &up,
            "api.example",
            "/repos/org/app/actions/jobs/1/logs",
            None,
        );
        let (status, _, body) = done.await;
        assert!(
            status == 200 && body.as_ref().is_ok_and(|b| b.len() > 100_000),
            "{status} {:?}",
            body.map(|b| b.len())
        );
    };
    tokio::pin!(log);
    let (began, mut worst, mut last) = (Instant::now(), Duration::ZERO, Instant::now());
    loop {
        tokio::select! {
            biased;
            () = &mut log => break,
            () = sleep(Duration::from_millis(1)) => {}
        }
        worst = worst.max(last.elapsed());
        last = Instant::now();
    }
    let all = began.elapsed();
    // all on this one thread it would be one wait as long as the whole
    assert!(worst < all / 4, "{worst:?} of {all:?}");
}

#[tokio::test(start_paused = true)]
async fn a_silent_forge_gets_its_time_and_no_more() {
    let room = Room::new(1 << 30);
    let up = Up::new(|_| None);
    let z = zone(&room);
    let began = Instant::now();
    let took = |began: Instant| began.elapsed().as_secs();
    for t in [REFS, "/org/app.git/info/refs?service=git-upload-pack"] {
        let began = Instant::now();
        let (status, _, _) = call(&z, &up, "git.example", t, None).await;
        assert_eq!((status, took(began)), (504, 60), "{t}");
    }
    // two pushes to it, and the third gets its turn
    let push = || {
        let body = Parts(vec!["0000"], Some(Ok(()))).boxed_unsync();
        call(&z, &up, "git.example", PUSH, Some(body))
    };
    let three = Instant::now();
    let (a, b, c) = tokio::join!(push(), push(), push());
    assert_eq!((a.0, b.0, c.0, took(three)), (504, 504, 504, 120));
    let began_call = Instant::now();
    let (status, why, _) = call(&z, &up, "api.example", PULLS, None).await;
    assert_eq!(
        (status, why.as_deref(), took(began_call)),
        (504, Some("failed"), 120)
    );
    // of a change nobody knows whether it was made
    let new = r#"{"title":"t","head":"me/x","base":"main"}"#;
    let (status, why, _) = call(&z, &up, "api.example", PULLS, Some(full(new.into()))).await;
    assert_eq!((status, why.as_deref()), (504, Some("maybe_done")));
    assert!(took(began) < 600);
}

#[tokio::test(start_paused = true)]
async fn a_push_or_fetch_that_stops_in_the_middle_ends() {
    let room = Room::new(1 << 30);
    let z = zone(&room);
    let up = Up::new(refs);
    // the zone sends no more
    let began = Instant::now();
    let body = Parts(vec!["00"], None).boxed_unsync();
    let (status, why, _) = call(&z, &up, "git.example", PUSH, Some(body)).await;
    assert_eq!((status, began.elapsed().as_secs()), (400, 300));
    assert!(why.unwrap().contains("nothing comes any more"));
    // the forge sends no more
    let up = Up::new(|_| Some(Response::new(Parts(vec!["0008NAK\n"], None).boxed_unsync())));
    let began = Instant::now();
    let fetch = "/org/app.git/git-upload-pack";
    let (status, _, body) = call(&z, &up, "git.example", fetch, Some(full("0000".into()))).await;
    assert_eq!((status, began.elapsed().as_secs()), (200, 300));
    assert!(body.unwrap_err().contains("nothing any more"));
}

#[tokio::test(start_paused = true)]
async fn eight_calls_of_a_zone_at_once_and_all_of_another() {
    let room = Room::new(1 << 30);
    let up = Up::new(|_| None);
    let (z, other) = (zone(&room), zone(&room));
    let calls: Vec<_> = (0..12)
        .map(|_| {
            let (z, up) = (z.clone(), up.clone());
            tokio::spawn(async move { call(&z, &up, "api.example", PULLS, None).await.0 })
        })
        .collect();
    sleep(Duration::from_secs(1)).await;
    assert_eq!(up.count(), 8);
    let up2 = Up::new(|_| says("[]"));
    let (status, _, body) = call(&other, &up2, "api.example", PULLS, None).await;
    assert_eq!((status, body.as_deref()), (200, Ok("[]")));
    assert_eq!(up.count(), 8);
    // each one that ends lets one more begin
    calls[0].abort();
    sleep(Duration::from_secs(1)).await;
    assert_eq!(up.count(), 9);
}

#[tokio::test(start_paused = true)]
async fn lists_of_refs_for_a_push_are_read_two_at_a_time() {
    let (z, up) = (zone(&Room::new(1 << 30)), Up::new(|_| None));
    let ask = || call(&z, &up, "git.example", REFS, None);
    let two = async {
        sleep(Duration::from_secs(1)).await;
        assert_eq!(up.count(), 2);
    };
    let (_, _, third, ()) = tokio::join!(ask(), ask(), ask(), two);
    // the forge says nothing for longer than one waits
    assert_eq!((third.0, up.count()), (503, 2));
    let said = third.2.unwrap();
    // it is not the gateway that is slow
    let why = "earlier pushes of this zone wait for git.example, which has not answered with its branches. Nothing of this one was sent.";
    assert!(said.contains(why), "{said}");
    // and gets on: the third has its turn within that time
    let first = async {
        tokio::select! { _ = ask() => {}, () = sleep(Duration::from_secs(10)) => {} }
    };
    let _ = tokio::join!(first, ask(), ask());
    assert_eq!(up.count(), 5);
}

#[tokio::test(start_paused = true)]
async fn large_requests_count_too() {
    // 64 MiB for the zone
    let (z, up) = (zone(&Room::new(0)), Up::new(|_| None));
    // each comes to nearly 10 MiB as it is read and kept
    let new = json!({"title": "t", "head": "me/x", "base": "main", "body": "x".repeat(1_000_000)});
    let ask = || {
        let body = Some(full(new.to_string().into()));
        call(&z, &up, "api.example", PULLS, body)
    };
    let four = || async { tokio::join!(ask(), ask(), ask(), ask()) };
    let (a, b) = tokio::join!(four(), four());
    let why = [a.0.1, a.1.1, a.2.1, a.3.1, b.0.1, b.1.1, b.2.1, b.3.1].map(Option::unwrap);
    let count = |k: &str| why.iter().filter(|w| *w == k).count();
    // who finds no room is told at once and sends nothing
    assert_eq!((count("busy"), count("maybe_done")), (2, 6), "{why:?}");
    assert_eq!(up.count(), 6);
    // what no honest request has is not read at all
    let maps = format!("{{\"title\":[{}1]}}", "{\"a\":1},".repeat(100_000));
    let (status, why, body) = call(&z, &up, "api.example", PULLS, Some(full(maps.into()))).await;
    assert_eq!((status, why.as_deref()), (400, Some("bad_request")));
    assert!(body.unwrap().contains("too many parts"));
}

/// What a zone can hold is not what another needs.
#[tokio::test(start_paused = true)]
async fn two_zones_cannot_stop_a_third() {
    let room = Room::new(0);
    let long = format!("[\"{}\"]", "x".repeat(5 << 20));
    let up = Up::new(move |t| match t.contains("/info/refs") {
        true => refs(t),
        false => says(long.clone()),
    });
    let zones: Vec<_> = (0..3).map(|_| zone(&room)).collect();
    let mut kept = Vec::new();
    let mut open = Vec::new();
    for z in &zones[..2] {
        // two pushes that stay open, and answers that nobody takes
        for _ in 0..2 {
            let (z, up) = (z.clone(), up.clone());
            open.push(tokio::spawn(async move {
                let body = Parts(vec!["00"], None).boxed_unsync();
                call(&z, &up, "git.example", PUSH, Some(body)).await.0
            }));
        }
        sleep(Duration::from_secs(1)).await;
        loop {
            let r = Request::get(PULLS).header("host", "api.example");
            let r = r.body(full(Bytes::new())).unwrap();
            match z.judge(r, up.clone()).await {
                Verdict::Answer(a) => kept.push(a),
                Verdict::Refuse(r) => break assert_eq!(&*r.why, "busy"),
                Verdict::Forward(_) => panic!(),
            }
        }
    }
    let began = Instant::now();
    let z = &zones[2];
    assert_eq!(call(z, &up, "git.example", REFS, None).await.0, 200);
    let push = || Parts(vec!["0000"], Some(Ok(()))).boxed_unsync();
    assert_eq!(call(z, &up, "git.example", PUSH, Some(push())).await.0, 200);
    assert_eq!(call(z, &up, "api.example", PULLS, None).await.0, 200);
    assert!(began.elapsed() < Duration::from_secs(1));
    drop(kept);
}

/// A clone has no end of its own as long as it gets on, and one that hardly does ends.
#[tokio::test(start_paused = true)]
async fn a_clone_may_take_long_and_not_for_ever() {
    struct Slow(usize, u32, std::pin::Pin<Box<tokio::time::Sleep>>);
    impl http_body::Body for Slow {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            std::task::ready!(self.2.as_mut().poll(cx));
            if self.1 == 0 {
                return Poll::Ready(None);
            }
            self.1 -= 1;
            self.2
                .as_mut()
                .reset(Instant::now() + Duration::from_secs(60));
            Poll::Ready(Some(Ok(Frame::data(vec![b'x'; self.0].into()))))
        }
    }
    let z = zone(&Room::new(1 << 30));
    // five hours, one piece a minute
    for (piece, whole, hours) in [(2 << 20, true, 5), (1 << 10, false, 1)] {
        let up = Up::new(move |_| {
            let body = Slow(piece, 300, Box::pin(sleep(Duration::ZERO)));
            Some(Response::new(body.boxed_unsync()))
        });
        let began = Instant::now();
        let fetch = "/org/app.git/git-upload-pack";
        let (_, _, body) = call(&z, &up, "git.example", fetch, Some(full("0000".into()))).await;
        assert_eq!(body.is_ok(), whole, "{piece}");
        assert_eq!(began.elapsed().as_secs() / 3600, hours, "{piece}");
    }
}

/// git shows an answer only when all it sends was taken.
#[tokio::test]
async fn a_refused_push_is_read_to_its_end() {
    let (z, up) = (zone(&Room::new(1 << 30)), Up::new(refs));
    let line = format!(
        "{} {} refs/heads/main\0report-status\n",
        "1".repeat(40),
        "2".repeat(40)
    );
    let commands: &str = Box::leak(format!("{:04x}{line}0000PACK", line.len() + 4).into());
    let read = Arc::new(AtomicUsize::new(0));
    let counted = read.clone();
    let parts = Parts([vec![commands], vec!["junk"; 100]].concat(), Some(Ok(())));
    let body = parts.map_frame(move |f| {
        counted.fetch_add(1, Ordering::SeqCst);
        f
    });
    let done = call(&z, &up, "git.example", PUSH, Some(body.boxed_unsync()));
    let (status, _, report) = done.await;
    let report = report.unwrap();
    assert!(
        status == 200 && report.contains("ng refs/heads/main"),
        "{report}"
    );
    assert_eq!((read.load(Ordering::SeqCst), up.count()), (101, 1));
}

/// Answers that a zone does not take from the gateway use up its own part of the memory.
#[tokio::test(start_paused = true)]
async fn a_zone_that_takes_no_answers_leaves_room_for_others() {
    let room = Room::new(0);
    let long = format!("[\"{}\"]", "x".repeat(7 << 20));
    let up = Up::new(move |_| says(long.clone()));
    let (z, other) = (zone(&room), zone(&room));
    let ask = |z: &Arc<ForgeHandler>| {
        let (z, up) = (z.clone(), up.clone());
        async move {
            let r = Request::get(PULLS).header("host", "api.example");
            let r = r.body(full(Bytes::new())).unwrap();
            match z.judge(r, up).await {
                Verdict::Answer(a) => Ok(a.response),
                Verdict::Refuse(r) => Err((r.response.status().as_u16(), String::from(r.why))),
                Verdict::Forward(_) => panic!(),
            }
        }
    };
    let mut kept = Vec::new();
    let refused = loop {
        match ask(&z).await {
            Ok(r) => kept.push(r),
            Err(e) => break e,
        }
        assert!(kept.len() < 20);
    };
    assert_eq!(refused, (503, "busy".into()));
    assert!(ask(&other).await.is_ok());
    // what is taken gives its place back
    kept.pop();
    kept.pop();
    kept.pop();
    assert!(ask(&z).await.is_ok());
}

/// What passes is not counted as memory, but each connection has buffers.
#[tokio::test(start_paused = true)]
async fn so_many_fetches_are_open_at_once_in_a_zone() {
    let room = Room::new(1 << 30);
    // begins and does not end
    let ends = Arc::new(AtomicBool::new(false));
    let whole = ends.clone();
    let up = Up::new(move |t| {
        if t.starts_with("/repos") {
            return says("[]");
        }
        if whole.load(Ordering::Relaxed) {
            return says("all of it");
        }
        let parts = Parts(vec!["some", "more"], None);
        Some(Response::new(parts.boxed_unsync()))
    });
    let (z, other) = (zone(&room), zone(&room));
    let ask = |z: &Arc<ForgeHandler>, target: &str| {
        let r = if target.contains("info/refs") {
            Request::get(target)
        } else {
            Request::post(target)
        };
        let r = r.header("host", "git.example").body(full(Bytes::new()));
        let (z, up) = (z.clone(), up.clone());
        async move {
            match z.judge(r.unwrap(), up).await {
                Verdict::Answer(a) => Ok(a.response),
                Verdict::Refuse(r) => {
                    let text = String::from_utf8(r.response.body().to_vec()).unwrap();
                    Err((r.response.status().as_u16(), String::from(r.why), text))
                }
                Verdict::Forward(_) => panic!(),
            }
        }
    };
    let (list, pack) = (
        "/org/app.git/info/refs?service=git-upload-pack",
        "/org/app.git/git-upload-pack",
    );
    let mut open = Vec::new();
    for i in 0..64 {
        open.push(ask(&z, if i % 2 == 0 { list } else { pack }).await.unwrap());
    }
    for target in [list, pack, REFS] {
        let (status, why, text) = ask(&z, target).await.unwrap_err();
        assert_eq!((status, why.as_str()), (503, "busy"));
        assert!(
            text.contains("64 fetches and pushes of this zone"),
            "{text}"
        );
    }
    // the API of the same zone, and another zone
    assert_eq!(call(&z, &up, "api.example", PULLS, None).await.0, 200);
    assert!(ask(&other, pack).await.is_ok());
    // one that waits gets the place of one that goes
    let waits = tokio::spawn(ask(&z, pack));
    sleep(Duration::from_secs(5)).await;
    assert!(!waits.is_finished());
    open.pop();
    open.push(waits.await.unwrap().unwrap());
    // read to its end, a fetch has its place no longer, even if it is still there
    open.pop();
    ends.store(true, Ordering::Relaxed);
    let mut ended = ask(&z, pack).await.unwrap();
    while ended.body_mut().frame().await.is_some() {}
    assert!(ask(&z, pack).await.is_ok());
}

/// Lists of refs are read two at a time, and those that wait have places.
#[tokio::test(start_paused = true)]
async fn a_forge_that_says_nothing_does_not_keep_the_places_for_long() {
    let (z, up) = (zone(&Room::new(1 << 30)), Up::new(|_| None));
    let all = (0..64).map(|_| {
        let (z, up) = (z.clone(), up.clone());
        tokio::spawn(async move { call(&z, &up, "git.example", REFS, None).await.0 })
    });
    let (all, began) = (all.collect::<Vec<_>>(), tokio::time::Instant::now());
    let mut got = Vec::new();
    for a in all {
        got.push(a.await.unwrap());
    }
    let of = |s| got.iter().filter(|g| **g == s).count();
    assert_eq!((of(504), of(503)), (2, 62), "{got:?}");
    assert!(began.elapsed() < Duration::from_secs(61));
}

#[tokio::test]
async fn an_answer_that_is_too_long_is_refused() {
    let room = Room::new(1 << 30);
    let z = zone(&room);
    let up = Up::new(|t| {
        if t.contains("/info/refs") {
            return says(vec![b'0'; (16 << 20) + 1]);
        }
        says(format!("[\"{}\"]", "x".repeat(8 << 20)))
    });
    let (status, why, body) = call(&z, &up, "api.example", PULLS, None).await;
    assert_eq!((status, why.as_deref()), (502, Some("upstream_reply")));
    let body = body.unwrap();
    assert!(
        body.contains("8 MiB") && body.contains("per_page"),
        "{body}"
    );
    let (status, _, body) = call(&z, &up, "git.example", REFS, None).await;
    assert!(status == 502 && body.unwrap().contains("16 MiB"));
}

#[tokio::test]
async fn another_host_is_neither_the_one_nor_the_other() {
    let room = Room::new(1 << 30);
    let (z, up) = (zone(&room), Up::new(refs));
    for host in [
        "x",
        "other.example",
        "",
        "git.example.evil.example",
        "git.example:80",
    ] {
        for t in [REFS, PULLS, "/"] {
            assert_eq!(call(&z, &up, host, t, None).await.0, 421, "{host} {t}");
        }
    }
    assert_eq!(up.count(), 0);
    for host in ["git.example", "GIT.example:443"] {
        assert_eq!(call(&z, &up, host, REFS, None).await.0, 200, "{host}");
    }
}

#[tokio::test]
async fn a_push_that_is_cut_off_or_encoded_is_none() {
    let room = Room::new(1 << 30);
    let (z, up) = (zone(&room), Up::new(refs));
    // a push of nothing is a question of git's whether it may
    let whole = Parts(vec!["0000"], Some(Ok(()))).boxed_unsync();
    assert_eq!(call(&z, &up, "git.example", PUSH, Some(whole)).await.0, 200);
    assert_eq!(up.count(), 2);
    let cut = Parts(vec!["0000"], Some(Err("connection reset"))).boxed_unsync();
    let (status, why, _) = call(&z, &up, "git.example", PUSH, Some(cut)).await;
    assert!(status == 400 && why.unwrap().contains("ends early"));
    assert_eq!(up.count(), 3, "the refs, and no push");
    let r = Request::post(PUSH)
        .header("host", "git.example")
        .header("content-encoding", "gzip");
    let r = r.body(full("0000".into())).unwrap();
    let Verdict::Refuse(r) = z.judge(r, up.clone()).await else {
        panic!("an encoded push went on");
    };
    assert_eq!((r.response.status().as_u16(), up.count()), (415, 3));
}

/// For the record: what it is about by the rules' name, and whose.
#[tokio::test]
async fn every_request_says_what_it_is_about() {
    let room = Room::new(1 << 30);
    let z = zone(&room);
    let up = Up::new(|t| match t {
        t if t.ends_with("/logs") => {
            let r = Response::builder().status(302);
            let r = r.header("location", "https://x.logs.example/1?sig=S");
            Some(r.body(full(Bytes::new())).unwrap())
        }
        "/graphql" => says("{\"data\":{\"owner\":{\"projectV2\":{\"id\":\"P\"}}}}"),
        "/repos/org/app/issues/5" => says("{\"number\":5,\"node_id\":\"I\"}"),
        t if t.contains("/info/refs") => refs(t),
        _ => says("x"),
    });
    let logs = "/repos/ORG/App/actions/jobs/1/logs";
    let _ = call(&z, &up, "api.example", logs, None).await;
    let _ = call(&z, &up, "git.example", REFS, None).await;
    let item = r#"{"args":{"board":"orgs/Org/projects/3","repo":"org/app","number":5}}"#;
    let add = "/sekimore/v1/github/operations/project.add_item";
    let _ = call(&z, &up, "api.example", add, Some(full(item.into()))).await;
    let board = "project.add_item api.example orgs/org/projects/3 org";
    assert_eq!(
        *up.log.lock().unwrap(),
        [
            "ci.log api.example org/app org GET /repos/org/app/actions/jobs/1/logs".to_string(),
            "ci.log x.logs.example org/app  GET /1?sig=S".into(),
            format!("git-push git.example org/app org GET {REFS}"),
            format!("{board} GET /repos/org/app/issues/5"),
            format!("{board} POST /graphql"),
            format!("{board} POST /graphql"),
        ]
    );
}
