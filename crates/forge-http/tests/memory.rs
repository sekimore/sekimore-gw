//! What a zone can make the gateway take of memory, measured, over real connections.
#![allow(clippy::unwrap_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::BodyExt;
use sekimore_gw_forge::relay::{Relay, RelayDoc};
use sekimore_gw_forge_http::{ForgeHandler, Room};
use sekimore_gw_handler::{Handler, Outgoing, Sending, Upstream, Verdict, full};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct Counted;

static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

// SAFETY: all of it is done by the system's allocator; this only counts
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let now = NOW.fetch_add(l.size() + 16, SeqCst) + l.size() + 16;
        MOST.fetch_max(now, SeqCst);
        // SAFETY: as the caller promised
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(l.size() + 16, SeqCst);
        // SAFETY: as the caller promised
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static ALL: Counted = Counted;

const RULES: &str = "
host: git.example
api: api.example
log_hosts: [.logs.example]
permissions: { allow: [pr:read, pr:create, ci:read] }
repos: [{ name: org/app, mode: read-write, push: ['me/*'] }]
";
const LOG: &str = "/repos/org/app/actions/jobs/1/logs";
const PULLS: &str = "/repos/org/app/pulls";
const MIB: usize = 1 << 20;

/// Says the same to everything, and sends the client on for a log.
struct Up(Bytes);

impl Upstream for Up {
    fn send(&self, r: Outgoing) -> Sending<'_> {
        let r = match r.request.uri().path() {
            LOG => Response::builder()
                .status(302)
                .header("location", "https://x.logs.example/1")
                .body(full(Bytes::new()))
                .unwrap(),
            _ => Response::new(full(self.0.clone())),
        };
        Box::pin(std::future::ready(Ok(r)))
    }
    fn mask(&self, _: &mut Vec<u8>) {}
}

fn zone(room: &Arc<Room>) -> Arc<ForgeHandler> {
    let doc: RelayDoc = serde_yaml_ng::from_str(RULES).unwrap();
    let relay = Arc::new(Relay::new(&doc).unwrap());
    Arc::new(ForgeHandler::new(relay, room.clone()))
}

/// Serves a zone as the gateway does.
async fn serve(z: Arc<ForgeHandler>, says: Bytes) -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (z, up) = (z.clone(), Arc::new(Up(says.clone())));
            tokio::spawn(async move {
                let one = |r: Request<hyper::body::Incoming>| {
                    let (z, up) = (z.clone(), up.clone());
                    async move {
                        let r = r.map(|b| b.map_err(Into::into).boxed_unsync());
                        Ok::<_, Infallible>(match z.judge(r, up).await {
                            Verdict::Answer(a) => a.response,
                            Verdict::Refuse(r) => r.response.map(full),
                            Verdict::Forward(_) => panic!(),
                        })
                    }
                };
                let _ = hyper::server::conn::http1::Builder::new()
                    .max_buf_size(64 << 10)
                    .serve_connection(
                        hyper_util::rt::TokioIo::new(s),
                        hyper::service::service_fn(one),
                    )
                    .await;
            });
        }
    });
    at
}

/// Sends a request and reads the status, and nothing after it.
async fn ask(at: std::net::SocketAddr, method: &str, target: &str, body: &str) -> (TcpStream, u16) {
    let mut s = TcpStream::connect(at).await.unwrap();
    let head = format!(
        "{method} {target} HTTP/1.1\r\nhost: api.example\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body.as_bytes()).await.unwrap();
    let mut b = [0; 12];
    s.read_exact(&mut b).await.unwrap();
    let status = String::from_utf8_lossy(&b[9..]).parse().unwrap();
    (s, status)
}

/// One test, as all of the program is measured.
#[tokio::test]
async fn a_zone_takes_no_more_than_its_part() {
    let before = NOW.load(SeqCst);
    let most = || MOST.swap(NOW.load(SeqCst), SeqCst).saturating_sub(before) / MIB;

    // 128 MiB to hold for one zone and as much to work with
    let room = Room::new(512 * MIB);
    let z = zone(&room);
    let log = Bytes::from("line of a log\n".repeat((15 << 20) / 14));
    let at = serve(z.clone(), log.clone()).await;
    // one after the other until there is no room; how long one takes is up to the machine
    let mut kept = Vec::new();
    while kept.len() < 40 {
        match ask(at, "GET", LOG, "").await {
            (s, 200) => kept.push(s),
            (_, status) => {
                assert_eq!(status, 503);
                break;
            }
        }
    }
    let good = kept.len();
    // and then many at the same time
    let more: Vec<_> = (0..20)
        .map(|_| tokio::spawn(async move { ask(at, "GET", LOG, "").await.1 }))
        .collect();
    for one in more {
        assert_eq!(one.await.unwrap(), 503);
    }
    let took = most();
    println!("{good} logs of 15 MiB not read: {took} MiB");
    assert!((5..=8).contains(&good), "{good}");
    assert!(took < 128 + 128, "{took}");

    // nobody asks for more of them, and still their memory comes back
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(301)).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    tokio::time::resume();
    let left = NOW.load(SeqCst).saturating_sub(before) / MIB;
    println!("after five minutes: {left} MiB");
    assert!(left < 15 + 8, "{left}");
    let (mut s, status) = ask(at, "GET", LOG, "").await;
    assert_eq!(status, 200);
    let mut all = Vec::new();
    let mut part = vec![0; 1 << 16];
    while all.len() < log.len() {
        let n = s.read(&mut part).await.unwrap();
        assert!(n > 0, "the answer ends after {}", all.len());
        all.extend_from_slice(&part[..n]);
    }
    assert!(all.ends_with(b"\n") && all.windows(4).any(|w| w == b"\r\n\r\n"));
    // one that was not read in time has no good end
    let mut rest = Vec::new();
    let _ = kept[0].read_to_end(&mut rest).await;
    assert!(rest.len() < log.len(), "{}", rest.len());
    drop((kept, s, all, part, rest));

    // requests and replies that are all structure
    most();
    let maps = format!("{{\"title\":[{}1]}}", "{\"a\":1},".repeat(125_000));
    let jobs: Vec<_> = (0..8)
        .map(|_| {
            let maps = maps.clone();
            tokio::spawn(async move { ask(at, "POST", PULLS, &maps).await.1 })
        })
        .collect();
    for j in jobs {
        assert_eq!(j.await.unwrap(), 400);
    }
    let took = most();
    println!("8 requests of 1 MB of small maps: {took} MiB");
    assert!(took < 64, "{took}");
    let list = format!("[{}1]", "{\"a\":1},".repeat((7 << 20) / 8));
    let at = serve(z, list.into()).await;
    let (_, status) = ask(at, "GET", PULLS, "").await;
    let took = most();
    println!("a list of 7 MiB of small maps: {took} MiB");
    assert_eq!(status, 413);
    assert!(took < 64, "{took}");
}
