//! Commits of a zone signed with the key of a person, which stays in the ssh-agent on the host.
//!
//! ```text
//! git in the zone -> port on the wire -> `sekimore_gw_signing` -> stream of the host -> agent
//! ```
//!
//! The port is there only while the tenant's rules name a key (`git_signing`). It speaks the
//! ssh-agent protocol; what is let through is in `sekimore_gw_signing`.
//!
//! The gateway cannot open a way to the host. A program on the host opens it: it connects to the
//! unix socket `signing.sock` next to that of the API, takes the requests that come over it, each
//! after its length, and answers one before the next is sent. That program should have the filter
//! too. The stream that came last is used; while there is none, every request fails at once. One on
//! which an answer was late, did not fit its request or came unasked is closed, and the host opens
//! another: from there on every answer would be that to an earlier request.
//!
//! The zones share the agent, so none may keep it from the others:
//!
//! - of each tenant one request at a time is under way or waits for its turn, and turns are given in
//!   the order of asking. So a tenant waits for at most one request of each other, and for as long as
//!   that takes: no request is refused because another tenant is slow
//! - each tenant has a rate, a number for each day, and a pause that grows when the agent declines or
//!   does not answer: with `ssh-add -c` that is a person before a dialog. The pause is longer than
//!   the one the host makes for all, so that one zone does not use up the patience for the others
//! - all together have a number for each day below that at which the host stops for good
//!
//! The numbers begin again when the service starts; the host's do not. Every signature is in the
//! records of the tenant (stream `conn`), with the hash of what was signed. Records can be left out or
//! be pushed out by newer ones: the strict list is the host's log.
//!
//! The agent's protocol has no words for why something is refused. So a client may ask [`WHY`]
//! afterwards.

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sekimore_gw_net::sock;
use sekimore_gw_records::Kind;
use sekimore_gw_signing::{
    Failed, Filter, Fingerprint, MAX_REPLY, MAX_REQUEST, REFUSAL, Reply, Request, Signing,
    frame_len, framed,
};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{Notify, OwnedMutexGuard, Semaphore};
use tokio::time::{Instant, timeout};

use crate::log::{info, warning};
use crate::tenant::{InForce, Runtime, pause};

/// A program that only repeats would have the person asked again and again.
const ASK: &str = "Perhaps the person said no: ask them before you try again";
const NONE: &str = "the host has opened no stream to the agent";
/// Connections of a tenant to the port that are served at once.
const CONNECTIONS: usize = 16;
/// Until the next request on a connection, and for one to arrive as a whole.
const IDLE: Duration = Duration::from_secs(60);
/// For the host to answer. It gives a person 30 s.
const ANSWER: Duration = Duration::from_secs(40);
/// Requests of a tenant at once, and a second after that; below what the host takes from all (400
/// and 10). A signed commit is three: git asks for the key, and its ssh-keygen lists the keys
/// before it signs.
const BURST: u32 = 200;
const RATE: u32 = 4;
/// Signatures of a tenant in `DAY`, and of all.
const DAY_MAX: u32 = 2000;
/// The host stops at 10,000, until a person starts it again.
const DAY_ALL: u32 = 8000;
const DAY: Duration = Duration::from_secs(24 * 3600);
const PAUSE: Duration = Duration::from_secs(2);
const PAUSE_MAX: Duration = Duration::from_secs(300);
/// Before a refusal, which has no other limit.
const REFUSED: Duration = Duration::from_millis(100);
/// Asks why the request before it on the connection was refused, or the list was empty: the answer is
/// the byte 6 (success) and a string, which is empty if there is no reason. It is an extension in the
/// protocol's sense, and goes no further than here. `crates/zone-sign` sends it.
const WHY: &[u8] = b"\x1b\0\0\0\x0fwhy@sekimore-gw";
/// Until the port is tried again when it could not be opened.
const RETRY: Duration = Duration::from_secs(1);

/// The way to the agent of the person.
pub struct Signer {
    /// Whose request is with the host. Given in the order of asking.
    turn: Arc<tokio::sync::Mutex<Day>>,
    /// Not here while a request is under way
    stream: Mutex<Slot>,
}

impl Default for Signer {
    fn default() -> Signer {
        let day = Day::new(
            DAY_ALL,
            "as many signatures as all tenants may have in a day",
        );
        Signer {
            turn: Arc::new(tokio::sync::Mutex::new(day)),
            stream: Mutex::default(),
        }
    }
}

/// Why there is no answer.
enum Failure {
    /// The host was not asked.
    NotAsked,
    /// The host opened another stream meanwhile, so nobody is at the end of this one.
    Replaced,
    Asked(String),
}

#[derive(Default)]
struct Slot {
    idle: Option<UnixStream>,
    /// Counts the streams, so that an old one is not put back over a new one
    number: u64,
    /// The one of that number answers a request
    busy: bool,
    /// Tells that request that there is a newer stream
    replaced: Arc<Notify>,
}

impl Signer {
    /// Listens for the host next to the socket of the API.
    pub fn start(api: &Path) -> Arc<Signer> {
        let s = Arc::new(Signer::default());
        let path = api.with_file_name("signing.sock");
        match listen(&path) {
            Ok(l) => {
                let s = s.clone();
                tokio::spawn(async move {
                    loop {
                        match l.accept().await {
                            Ok((c, _)) => {
                                info!("signing: the host opened a stream");
                                s.give(c);
                            }
                            Err(_) => pause().await,
                        }
                    }
                });
            }
            Err(e) => warning!("no commits can be signed: {}: {e}", path.display()),
        }
        s
    }

    fn slot(&self) -> std::sync::MutexGuard<'_, Slot> {
        self.stream.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Takes a new stream and closes the one before. The host opens one when its own is gone, and the
    /// end of that may never have come here: some hypervisors pass it on only when something is
    /// written. Only the owner of the service can connect, so no zone can put one in.
    fn give(&self, c: UnixStream) {
        let mut s = self.slot();
        s.replaced.notify_one();
        *s = Slot {
            idle: Some(c),
            number: s.number + 1,
            busy: false,
            replaced: Arc::default(),
        };
    }

    pub fn is_there(&self) -> bool {
        let mut s = self.slot();
        s.drop_stale();
        s.busy || s.idle.is_some()
    }

    /// One request and its answer, as the filter lets it through. Not to be dropped half way.
    async fn exchange(&self, filter: &Filter, r: &Request) -> Result<Reply, Failure> {
        let (mut c, number, replaced) = {
            let mut s = self.slot();
            s.drop_stale();
            let c = s.idle.take().ok_or(Failure::NotAsked)?;
            s.busy = true;
            (c, s.number, s.replaced.clone())
        };
        let ask = async {
            c.write_all(&framed(&r.to_agent())).await?;
            receive(&mut c, MAX_REPLY).await
        };
        let asked = tokio::select! {
            biased;
            a = timeout(ANSWER, ask) => a,
            _ = replaced.notified() => return Err(Failure::Replaced),
        };
        let (fits, answer) = match asked {
            Ok(Ok(m)) => {
                let a = filter.reply(r, &m);
                let fits = matches!(a, Ok(_) | Err(Failed::Declined));
                (fits, a.map_err(|e| e.to_string()))
            }
            Ok(Err(_)) => (false, Err("the stream to the agent broke".into())),
            Err(_) => (false, Err("no answer from the agent in time".into())),
        };
        let mut s = self.slot();
        if s.number == number {
            s.busy = false;
            if fits {
                s.idle = Some(c);
            }
        }
        answer.map_err(Failure::Asked)
    }
}

impl Slot {
    /// Closes a stream the host closed, and one with an answer nobody waits for.
    fn drop_stale(&mut self) {
        self.idle = self.idle.take().filter(quiet);
    }
}

fn listen(path: &Path) -> io::Result<UnixListener> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let l = UnixListener::bind(path)?;
    // who connects is taken for the agent: the owner of the service only
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

/// Open, and nothing came that was not asked for.
fn quiet(c: &UnixStream) -> bool {
    let mut b = 0u8;
    // SAFETY: the pointer is to `b`, one byte, which outlives the call.
    let n = unsafe {
        libc::recv(
            c.as_raw_fd(),
            (&raw mut b).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock
}

async fn receive(r: &mut (impl AsyncRead + Unpin), max: usize) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    r.read_exact(&mut header).await?;
    let mut m = vec![0; frame_len(header, max).ok_or(io::ErrorKind::InvalidData)?];
    r.read_exact(&mut m).await?;
    Ok(m)
}

/// The part of a tenant.
pub struct Zone {
    slots: Arc<Semaphore>,
    /// Held by the request that is under way
    limits: Arc<tokio::sync::Mutex<Limits>>,
}

impl Default for Zone {
    fn default() -> Zone {
        Zone {
            slots: Arc::new(Semaphore::new(CONNECTIONS)),
            limits: Arc::new(tokio::sync::Mutex::new(Limits::new(Instant::now()))),
        }
    }
}

impl Zone {
    pub fn open(&self) -> usize {
        CONNECTIONS - self.slots.available_permits()
    }

    pub async fn drained(&self) {
        let _ = self.slots.acquire_many(CONNECTIONS as u32).await;
    }
}

struct Limits {
    /// When all of the burst is there again
    full: Instant,
    pause: Duration,
    /// The host is asked for nothing before this
    resume: Instant,
    day: Day,
}

/// Signatures in the 24 hours from the first one.
struct Day {
    from: Instant,
    n: u32,
    max: u32,
    /// What is said at `max`
    over: &'static str,
}

impl Day {
    fn new(max: u32, over: &'static str) -> Day {
        Day {
            from: Instant::now(),
            n: 0,
            max,
            over,
        }
    }

    /// Whether there is one left.
    fn left(&mut self, now: Instant) -> Result<(), &'static str> {
        if now.saturating_duration_since(self.from) >= DAY {
            self.n = 0;
        }
        if self.n < self.max {
            Ok(())
        } else {
            Err(self.over)
        }
    }

    fn signed(&mut self, now: Instant) {
        if self.n == 0 {
            self.from = now;
        }
        self.n += 1;
    }
}

impl Limits {
    fn new(now: Instant) -> Limits {
        Limits {
            full: now,
            pause: Duration::ZERO,
            resume: now,
            day: Day::new(DAY_MAX, "as many signatures as a tenant may have in a day"),
        }
    }

    /// How long the next request has to wait.
    fn pace(&mut self, now: Instant) -> Duration {
        let one = Duration::from_secs(1) / RATE;
        self.full = self.full.max(now) + one;
        (self.full - now).saturating_sub(one * BURST)
    }

    fn may_ask(&self, now: Instant) -> Result<(), String> {
        let left = self.resume.saturating_duration_since(now);
        if left.is_zero() {
            return Ok(());
        }
        Err(format!(
            "a pause of {} seconds more after the agent on the host declined or did not answer. {ASK}",
            left.as_millis().div_ceil(1000)
        ))
    }

    fn signed(&mut self, now: Instant) {
        self.day.signed(now);
        self.pause = Duration::ZERO;
    }

    fn failed(&mut self, now: Instant) {
        self.pause = (self.pause * 2).clamp(PAUSE, PAUSE_MAX);
        self.resume = now + self.pause;
    }
}

const REPLACED: &str = "the host started again while it was asked: try again";
const OFF: &str = "signing was turned off";
const MISSING: &str =
    "the ssh-agent on the host does not show the key: it is locked, or ssh-add has not added it";

/// What a client gets.
struct Answer {
    message: Vec<u8>,
    /// Why there is not what it asked for; empty if there is
    why: String,
}

/// Until the client closes. One that sent more than a request is not looked at again.
async fn gone(c: &TcpStream) {
    if let Ok(1..) = c.peek(&mut [0]).await {
        std::future::pending().await
    }
}

fn key_of(r: &InForce) -> Option<Fingerprint> {
    match r {
        InForce::Rules(r) => r.git_signing,
        InForce::Closed | InForce::Stopped => None,
    }
}

impl Runtime {
    /// The port, while the rules name a key.
    pub async fn signing_loop(self: Arc<Self>) {
        let mut rules = self.watch_rules();
        loop {
            let on = rules.wait_for(|r| key_of(r).is_some()).await;
            let Some(key) = on.ok().and_then(|r| key_of(&r)) else {
                return;
            };
            let (ns, address) = (self.cfg.netns(), self.cfg.address);
            let l = tokio::task::spawn_blocking(move || sock::open_signing(&ns, address)).await;
            let l = l.map_err(io::Error::other).and_then(|l| l);
            let l = match l.and_then(TcpListener::from_std) {
                Ok(l) => l,
                Err(e) => {
                    warning!("tenant {}: no port for signatures: {e}", self.cfg.name);
                    tokio::time::sleep(RETRY).await;
                    continue;
                }
            };
            tokio::select! {
                _ = self.clone().accept(l, key) => {}
                _ = rules.wait_for(|r| key_of(r) != Some(key)) => {}
            }
        }
    }

    async fn accept(self: Arc<Self>, l: TcpListener, key: Fingerprint) {
        loop {
            let Ok((c, _)) = l.accept().await else {
                pause().await;
                continue;
            };
            // more than that wait in the port's queue: git with many jobs opens many at once
            let Ok(slot) = self.signing.slots.clone().acquire_owned().await else {
                return;
            };
            let me = self.clone();
            tokio::spawn(async move {
                let _slot = slot;
                let mut rules = me.watch_rules();
                tokio::select! {
                    _ = me.clone().client(c, key) => {}
                    _ = rules.wait_for(|r| key_of(r) != Some(key)) => {}
                }
            });
        }
    }

    /// One connection: a request, its answer, the next request. A client that goes away does not
    /// wait for its turn any longer; it also must not close its half after a request.
    async fn client(self: Arc<Self>, mut c: TcpStream, key: Fingerprint) {
        let filter = Filter::new(key);
        let mut why = String::new();
        while let Ok(Ok(m)) = timeout(IDLE, receive(&mut c, MAX_REQUEST)).await {
            let answer = if m == WHY {
                tokio::time::sleep(REFUSED).await;
                [vec![6], framed(why.as_bytes())].concat()
            } else {
                let r = match filter.request(&m) {
                    Ok(r) => tokio::select! {
                        a = self.clone().ask(filter, r) => a,
                        _ = gone(&c) => return,
                    },
                    Err(e) => Err(e.to_string()),
                };
                let a;
                (a, why) = match r {
                    Ok(a) => (a.message, a.why),
                    Err(e) => {
                        self.refused(&e);
                        tokio::time::sleep(REFUSED).await;
                        (REFUSAL.to_vec(), e)
                    }
                };
                a
            };
            if !matches!(
                timeout(IDLE, c.write_all(&framed(&answer))).await,
                Ok(Ok(_))
            ) {
                return;
            }
        }
    }

    /// Has the agent answer when it is this tenant's turn. An error: no signature was asked for.
    async fn ask(self: Arc<Self>, filter: Filter, r: Request) -> Result<Answer, String> {
        let mut limits = self.signing.limits.clone().lock_owned().await;
        tokio::time::sleep(limits.pace(Instant::now())).await;
        limits.may_ask(Instant::now())?;
        let sign = matches!(r, Request::Sign(_));
        if sign {
            limits.day.left(Instant::now())?;
        }
        let mut all = self.shared().signer.turn.clone().lock_owned().await;
        if sign {
            all.left(Instant::now())?;
        }
        if key_of(&self.in_force()) != Some(filter.key()) {
            return Err(OFF.into());
        }
        // a task of its own: an exchange that is dropped half way costs the others the stream
        let me = self.clone();
        let done = tokio::spawn(async move { me.exchange(filter, &r, limits, all).await });
        done.await.map_err(|e| e.to_string())?
    }

    async fn exchange(
        &self,
        filter: Filter,
        r: &Request,
        mut limits: OwnedMutexGuard<Limits>,
        mut all: OwnedMutexGuard<Day>,
    ) -> Result<Answer, String> {
        let answer = self.shared().signer.exchange(&filter, r).await;
        let now = Instant::now();
        let maybe_person = matches!(answer, Err(Failure::Asked(_)));
        let answer = match answer {
            Err(Failure::NotAsked) => {
                return Err(NONE.into());
            }
            Err(Failure::Replaced) => Err(REPLACED.into()),
            Err(Failure::Asked(why)) => {
                limits.failed(now);
                Err(why)
            }
            Ok(a) => Ok(a),
        };
        let Request::Sign(s) = r else {
            let a = answer?;
            let why = if a.has_key { "" } else { MISSING };
            if !a.has_key {
                // the zone sees an empty list
                self.refused(why);
            }
            return Ok(Answer {
                message: a.message,
                why: why.into(),
            });
        };
        // recorded also if the client is gone or does not get it
        self.signature(s, filter.key(), answer.as_ref().err());
        match answer {
            Ok(a) => {
                limits.signed(now);
                all.signed(now);
                if key_of(&self.in_force()) != Some(filter.key()) {
                    return Err(OFF.into());
                }
                Ok(Answer {
                    message: a.message,
                    why: String::new(),
                })
            }
            Err(why) => Ok(Answer {
                message: REFUSAL.to_vec(),
                why: if maybe_person {
                    format!("{why}. {ASK}")
                } else {
                    why
                },
            }),
        }
    }

    /// Records a signature the host was asked for.
    fn signature(&self, s: &Signing, key: Fingerprint, failed: Option<&String>) {
        let digest: String = s.digest().iter().map(|b| format!("{b:02x}")).collect();
        let hash = s.hash().name();
        info!(
            "sign tenant={} {hash}:{digest} {}",
            self.cfg.name,
            failed.map_or("signed", String::as_str)
        );
        self.records.conn.push(Kind::Done, "signature", || {
            json!({
                "signed": failed.is_none(),
                "hash": hash,
                "digest": digest,
                "key": key.to_string(),
                "reason": failed,
            })
        });
    }

    /// No signature was asked for.
    fn refused(&self, why: &str) {
        self.records.conn.push(
            Kind::Refused,
            "signature",
            || json!({"signed": false, "reason": why}),
        );
    }
}

#[cfg(test)]
mod tests;
