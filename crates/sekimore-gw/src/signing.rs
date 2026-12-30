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
//! too. The stream that came last is used; while there is none, every request fails at once.
//!
//! The zones share the agent, so none may keep it from the others:
//!
//! - of each tenant one request at a time is under way or waits for its turn, and turns are given in
//!   the order of asking. So a tenant waits for at most one request of each other
//! - each tenant has a rate, a number for each day, and a pause that grows when the agent declines or
//!   does not answer: with `ssh-add -c` that is a person before a dialog. The pause is longer than
//!   the one the host makes for all, so that one zone does not use up the patience for the others
//!
//! Every signature is in the records of the tenant (stream `conn`), with the hash of what was signed.

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sekimore_gw_net::sock;
use sekimore_gw_records::Kind;
use sekimore_gw_signing::{
    Filter, Fingerprint, MAX_REPLY, MAX_REQUEST, REFUSAL, Request, Signing, frame_len, framed,
};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{OwnedMutexGuard, Semaphore};
use tokio::time::{Instant, timeout};

use crate::log::{info, warning};
use crate::tenant::{InForce, Runtime, pause};

const NONE: &str = "the host has opened no stream to the agent";
/// Connections of a tenant to the port.
const CONNECTIONS: usize = 16;
/// Until the next request on a connection, and for one to arrive as a whole.
const IDLE: Duration = Duration::from_secs(60);
/// For the host to answer. It gives a person 30 s.
const ANSWER: Duration = Duration::from_secs(40);
/// For the requests before this one, of the same tenant or of others.
const QUEUE: Duration = Duration::from_secs(45);
/// Requests of a tenant at once, and a second after that; below what the host takes from all (400
/// and 10). A signed commit is three: git asks for the key, and its ssh-keygen lists the keys
/// before it signs.
const BURST: u32 = 200;
const RATE: u32 = 4;
/// Signatures of a tenant in `DAY`; the host gives 10,000 to all.
const DAY_MAX: u32 = 2000;
const DAY: Duration = Duration::from_secs(24 * 3600);
const PAUSE: Duration = Duration::from_secs(2);
const PAUSE_MAX: Duration = Duration::from_secs(300);
/// Before a refusal, which has no other limit.
const REFUSED: Duration = Duration::from_millis(100);
/// Until the port is tried again when it could not be opened.
const RETRY: Duration = Duration::from_secs(1);

/// The way to the agent of the person.
#[derive(Default)]
pub struct Signer {
    /// Whose request is with the host. Given in the order of asking.
    turn: tokio::sync::Mutex<()>,
    /// Not here while a request is under way
    stream: Mutex<Slot>,
}

#[derive(Default)]
struct Slot {
    idle: Option<UnixStream>,
    /// Counts the streams, so that an old one is not put back over a new one
    number: u64,
    /// The one of that number answers a request
    busy: bool,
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

    fn give(&self, c: UnixStream) {
        let mut s = self.slot();
        *s = Slot {
            idle: Some(c),
            number: s.number + 1,
            busy: false,
        };
    }

    pub fn is_there(&self) -> bool {
        let s = self.slot();
        s.busy || s.idle.as_ref().is_some_and(quiet)
    }

    /// One request and its answer. A stream on which anything went wrong is not used again: the
    /// late answer would be taken for that to the next request. Not to be dropped half way.
    async fn exchange(&self, message: &[u8]) -> Result<Vec<u8>, &'static str> {
        let (mut c, number) = {
            let mut s = self.slot();
            let c = s.idle.take().ok_or(NONE)?;
            s.busy = true;
            (c, s.number)
        };
        let ask = async {
            c.write_all(&framed(message)).await?;
            receive(&mut c, MAX_REPLY).await
        };
        let r = timeout(ANSWER, ask).await;
        let mut s = self.slot();
        if s.number == number {
            s.busy = false;
            if matches!(r, Ok(Ok(_))) {
                s.idle = Some(c);
            }
        }
        match r {
            Ok(Ok(m)) => Ok(m),
            Ok(Err(_)) => Err("the stream to the agent broke"),
            Err(_) => Err("no answer from the agent in time"),
        }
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
    /// No signature is asked for before this
    resume: Instant,
    /// Signatures since then
    day: (Instant, u32),
}

impl Limits {
    fn new(now: Instant) -> Limits {
        Limits {
            full: now,
            pause: Duration::ZERO,
            resume: now,
            day: (now, 0),
        }
    }

    /// How long the next request has to wait.
    fn pace(&mut self, now: Instant) -> Duration {
        let one = Duration::from_secs(1) / RATE;
        self.full = self.full.max(now) + one;
        (self.full - now).saturating_sub(one * BURST)
    }

    /// Whether a signature may be asked for.
    fn may_sign(&mut self, now: Instant) -> Result<(), &'static str> {
        if now.saturating_duration_since(self.day.0) >= DAY {
            self.day = (now, 0);
        }
        if self.day.1 >= DAY_MAX {
            return Err("as many signatures as a tenant may have in a day");
        }
        if now < self.resume {
            return Err("a pause after the agent declined or did not answer");
        }
        Ok(())
    }

    fn signed(&mut self, now: Instant) {
        if self.day.1 == 0 {
            self.day.0 = now;
        }
        self.day.1 += 1;
        self.pause = Duration::ZERO;
    }

    fn failed(&mut self, now: Instant) {
        self.pause = (self.pause * 2).clamp(PAUSE, PAUSE_MAX);
        self.resume = now + self.pause;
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
            let Ok(slot) = self.signing.slots.clone().try_acquire_owned() else {
                self.refused("too many connections at once");
                continue;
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

    /// One connection: a request, its answer, the next request.
    async fn client(self: Arc<Self>, mut c: TcpStream, key: Fingerprint) {
        let filter = Filter::new(key);
        while let Ok(Ok(m)) = timeout(IDLE, receive(&mut c, MAX_REQUEST)).await {
            let r = match filter.request(&m) {
                Ok(r) => self.clone().ask(filter, r).await,
                Err(why) => Err(why.to_string()),
            };
            let answer = match r {
                Ok(a) => a,
                Err(why) => {
                    self.refused(&why);
                    tokio::time::sleep(REFUSED).await;
                    REFUSAL.to_vec()
                }
            };
            if !matches!(
                timeout(IDLE, c.write_all(&framed(&answer))).await,
                Ok(Ok(_))
            ) {
                return;
            }
        }
    }

    /// Has the agent answer when it is this tenant's turn. What went to the host is recorded here,
    /// also if the client is gone; what did not is an error.
    async fn ask(self: Arc<Self>, filter: Filter, r: Request) -> Result<Vec<u8>, String> {
        const BUSY: &str = "too many requests before this one";
        let limits = timeout(QUEUE, self.signing.limits.clone().lock_owned()).await;
        let mut limits = limits.map_err(|_| BUSY)?;
        tokio::time::sleep(limits.pace(Instant::now())).await;
        if matches!(r, Request::Sign(_)) {
            limits.may_sign(Instant::now())?;
        }
        // a task of its own: an exchange that is dropped half way costs the others the stream
        let me = self.clone();
        let done = tokio::spawn(async move {
            let turn = timeout(QUEUE, me.shared().signer.turn.lock()).await;
            let _turn = turn.map_err(|_| BUSY)?;
            me.exchange(filter, &r, limits).await
        });
        done.await.map_err(|e| e.to_string())?
    }

    async fn exchange(
        &self,
        filter: Filter,
        r: &Request,
        mut limits: OwnedMutexGuard<Limits>,
    ) -> Result<Vec<u8>, String> {
        const OFF: &str = "signing was turned off";
        let on = || key_of(&self.in_force()) == Some(filter.key());
        if !on() {
            return Err(OFF.into());
        }
        let signer = &self.shared().signer;
        if !signer.is_there() {
            return Err(NONE.into());
        }
        let answer = signer.exchange(&r.to_agent()).await;
        let answer = answer
            .map_err(String::from)
            .and_then(|m| filter.reply(r, &m).map_err(|e| e.to_string()));
        let Request::Sign(s) = r else {
            let a = answer?;
            if !a.has_key {
                // the zone sees an empty list and no reason
                self.refused("the agent does not show the key: it is locked, or does not have it");
            }
            return Ok(a.message);
        };
        let now = Instant::now();
        match answer {
            Ok(a) => {
                limits.signed(now);
                // it was made, whether or not the zone gets it
                self.signature(s, filter.key(), None);
                if on() { Ok(a.message) } else { Err(OFF.into()) }
            }
            Err(why) => {
                limits.failed(now);
                self.signature(s, filter.key(), Some(&why));
                Ok(REFUSAL.to_vec())
            }
        }
    }

    /// Records a signature the host was asked for.
    fn signature(&self, s: &Signing, key: Fingerprint, failed: Option<&str>) {
        let digest: String = s.digest().iter().map(|b| format!("{b:02x}")).collect();
        let hash = s.hash().name();
        info!(
            "sign tenant={} {hash}:{digest} {}",
            self.cfg.name,
            failed.unwrap_or("signed")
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
