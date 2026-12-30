//! Zones whose handler is reached over real connections, and what the program takes of memory.
#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::BodyExt;
use sekimore_gw_forge::relay::{Relay, RelayDoc};
use sekimore_gw_forge_http::{ForgeHandler, Room};
use sekimore_gw_handler::{Handler, Outgoing, Sending, Upstream, Verdict, full};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct Counted;

pub static NOW: AtomicUsize = AtomicUsize::new(0);
pub static MOST: AtomicUsize = AtomicUsize::new(0);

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
pub const LOG: &str = "/repos/org/app/actions/jobs/1/logs";
pub const PULLS: &str = "/repos/org/app/pulls";
pub const MIB: usize = 1 << 20;

/// Says the same to everything, and sends the client on for a log.
pub struct Up(pub Bytes);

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

pub fn zone(room: &Arc<Room>) -> Arc<ForgeHandler> {
    let doc: RelayDoc = serde_yaml_ng::from_str(RULES).unwrap();
    let relay = Arc::new(Relay::new(&doc).unwrap());
    Arc::new(ForgeHandler::new(relay, room.clone()))
}

/// Serves a zone as the gateway does.
pub async fn serve(z: Arc<ForgeHandler>, says: Bytes) -> std::net::SocketAddr {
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
pub async fn ask(
    at: std::net::SocketAddr,
    method: &str,
    target: &str,
    body: &str,
) -> (TcpStream, u16) {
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
