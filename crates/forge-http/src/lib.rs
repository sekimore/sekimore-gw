//! The forge relay as a handler: what `sekimore_gw_forge` decides, carried out over HTTP.
//!
//! The person's credential opens all of the person's repositories, so what is decided here is the
//! only border around them: what is not known is refused before anything goes out.
//!
//! One [`ForgeHandler`] serves both hosts of a forge. On the git host only git's own requests
//! pass; on the API host only the operations the rules permit. Everything the forge gets is
//! written here from what was understood, and no header of the zone goes on but `Git-Protocol`
//! and the encoding of a fetch.
//!
//! On the API host the gateway has paths of its own, also for operations that are no single
//! request of the forge's REST API:
//!
//! - `GET /sekimore/v1/services`: the services there are
//! - `GET /sekimore/v1/github/operations`: all operations with their fields
//! - `POST /sekimore/v1/github/operations/<name>`: does one
//!
//! `API.md` beside this crate describes both for whoever writes a client.

mod api;
mod describe;
mod git;
mod room;
mod stream;

use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HOST};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use sekimore_gw_forge::Denied;
use sekimore_gw_forge::api::ASK;
use sekimore_gw_forge::relay::Relay;
use sekimore_gw_handler::{
    self as handler, Auth, Body, Handler, Judging, Outgoing, Refusal, SendError, Upstream, Verdict,
};
use tokio::sync::Semaphore;

pub use describe::service;
pub use room::Room;
use room::{Held, ZoneRoom};

/// Pushes judged at once.
const PUSHES: usize = 2;
/// Lists of refs read at once for a push to come. Not among the pushes: those can take long.
const REFS: usize = 2;
/// Requests of git at once, from the first byte to the last that the zone takes. What passes is not
/// kept, but the connections on both sides have buffers, which fill when the zone does not read.
const GIT: usize = 64;
/// Calls of the API at once.
const CALLS: usize = 8;

/// The handler of one forge for one tenant. It keeps nothing: one can be made for each request.
pub struct ForgeHandler {
    relay: Arc<Relay>,
    turns: Arc<Turns>,
}

/// One for each tenant, whatever forges it has and however often its rules change: a tenant that
/// uses up its turns waits for itself and nobody else.
pub struct Turns {
    room: Arc<ZoneRoom>,
    pushes: Semaphore,
    refs: Semaphore,
    calls: Semaphore,
    git: Arc<Semaphore>,
}

impl Turns {
    /// `room` is the same for all tenants. A tenant without a forge needs none of this, and would
    /// take from the part of the others.
    pub fn new(room: Arc<Room>) -> Arc<Self> {
        Arc::new(Turns {
            room: ZoneRoom::new(room),
            refs: Semaphore::new(REFS),
            pushes: Semaphore::new(PUSHES),
            calls: Semaphore::new(CALLS),
            git: Arc::new(Semaphore::new(GIT)),
        })
    }
}

impl ForgeHandler {
    /// For a tenant with this forge only.
    pub fn new(relay: Arc<Relay>, room: Arc<Room>) -> Self {
        Self::of(relay, Turns::new(room))
    }

    pub fn of(relay: Arc<Relay>, turns: Arc<Turns>) -> Self {
        ForgeHandler { relay, turns }
    }
}

impl Handler for ForgeHandler {
    fn judge<'a>(&'a self, request: Request<Body>, up: Arc<dyn Upstream>) -> Judging<'a> {
        // held to the connection's server name before this
        let host = request.headers().get(HOST).and_then(|h| h.to_str().ok());
        let host = host.unwrap_or_default().to_ascii_lowercase();
        let host = host.strip_suffix(":443").unwrap_or(&host);
        let (is_api, is_git) = (host == self.relay.api, host == self.relay.host);
        let ask = Ask {
            relay: self.relay.clone(),
            turns: self.turns.clone(),
            up,
        };
        Box::pin(async move {
            let asked = OnceLock::new();
            let done = if is_api {
                api::judge(&ask, request, &asked).await
            } else if is_git {
                git::judge(&ask, request, &asked).await
            } else {
                let why = "this is no host of the forge in the approved rules";
                Err(Refusal::new(StatusCode::MISDIRECTED_REQUEST, why))
            };
            done.unwrap_or_else(|mut r| {
                r.asked = asked.into_inner().map(|a| {
                    Box::new(handler::Asked {
                        operation: a.operation.map(Into::into),
                        subject: a.subject,
                    })
                });
                Verdict::Refuse(r)
            })
        })
    }

    fn reads_escaped_slashes(&self) -> bool {
        true
    }
}

/// A forge, and the way to it.
#[derive(Clone)]
struct Ask {
    relay: Arc<Relay>,
    turns: Arc<Turns>,
    up: Arc<dyn Upstream>,
}

impl Ask {
    async fn send(
        &self,
        operation: &'static str,
        host: &str,
        auth: Auth,
        (subject, owner): (&str, Option<&str>),
        request: Request<Body>,
    ) -> Result<Response<Body>, SendError> {
        self.up
            .send(Outgoing {
                operation: operation.into(),
                host: host.into(),
                auth,
                subject: Some(subject.into()),
                owner: owner.map(str::to_string),
                request,
            })
            .await
    }
}

/// A request with only these headers.
fn request(
    method: Method,
    target: &str,
    headers: &[(HeaderName, &str)],
    body: Body,
) -> Result<Request<Body>, Refusal> {
    let bad = |_| Refusal::new(StatusCode::BAD_REQUEST, "the request cannot be sent on");
    let mut r = Request::new(body);
    *r.method_mut() = method;
    *r.uri_mut() = target
        .parse()
        .map_err(|_| Refusal::new(StatusCode::BAD_REQUEST, "the path cannot be sent on"))?;
    let agent = (http::header::USER_AGENT, "sekimore-gw");
    for (k, v) in headers.iter().chain([&agent]) {
        r.headers_mut()
            .insert(k, HeaderValue::from_str(v).map_err(bad)?);
    }
    Ok(r)
}

fn response(status: StatusCode, content_type: &str, body: Body) -> Response<Body> {
    let mut r = Response::new(body);
    *r.status_mut() = status;
    // `content_type` is a fixed text everywhere
    if let Ok(v) = HeaderValue::from_str(content_type) {
        r.headers_mut().insert(CONTENT_TYPE, v);
    }
    let no_cache = HeaderValue::from_static("no-cache");
    r.headers_mut()
        .insert(http::header::CACHE_CONTROL, no_cache);
    r
}

/// Why a body was not read to its end.
enum Unread {
    Bad(String),
    /// There is no memory for it
    Room(Denied),
}

/// All of a body, if it is not longer than `max`. `held` has `base` bytes besides, and becomes as
/// much more as is read; also what is there twice while it moves to a larger place.
async fn collect(
    mut body: Body,
    max: usize,
    held: &mut Held,
    base: usize,
) -> Result<Bytes, Unread> {
    let mut all: Vec<u8> = Vec::new();
    while let Some(f) = body.frame().await {
        let f = f.map_err(|e| Unread::Bad(format!("it ends early: {e}")))?;
        let Some(d) = f.data_ref() else { continue };
        let len = all.len() + d.len();
        if len > max {
            let why = format!("it is longer than {} MiB", max >> 20);
            return Err(Unread::Bad(why));
        }
        if len > all.capacity() {
            let larger = len.max(2 * all.capacity()).min(max);
            held.grow(base + all.capacity() + larger)
                .map_err(Unread::Room)?;
            all.reserve_exact(larger - all.len());
            held.shrink(base + larger);
        }
        all.extend_from_slice(d);
    }
    Ok(all.into())
}

/// At least the first `enough` bytes of a body, if there are so many: what was read when it broke.
async fn beginning(mut body: Body, enough: usize) -> Vec<u8> {
    let mut all = Vec::new();
    while let Some(Ok(f)) = body.frame().await {
        all.extend_from_slice(f.data_ref().map_or(&[], |d| d));
        if all.len() >= enough {
            break;
        }
    }
    all
}

/// The status a refusal has for the zone.
fn status(d: &Denied) -> StatusCode {
    match d.kind {
        "bad_request" | "malformed" => StatusCode::BAD_REQUEST,
        "upstream_reply" | "redirect" | "maybe_done" => StatusCode::BAD_GATEWAY,
        "no_ref" => StatusCode::NOT_FOUND,
        "busy" => StatusCode::SERVICE_UNAVAILABLE,
        "too_large" => StatusCode::PAYLOAD_TOO_LARGE,
        "failed" => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::FORBIDDEN,
    }
}

/// Nothing was sent: the kind of the refusal, and what the person can do about it. None: it failed on
/// the way. What the gateway knows of the reason besides is for the record.
fn unsent(relay: &Relay, e: &SendError) -> Option<(&'static str, String)> {
    let host = &relay.host;
    Some(match e {
        SendError::NotInRules(_) => (
            "no_credential",
            format!(
                "the approved rules have no secret for {host}, so nothing was sent, and signing in does not help. The person has to name one in `secrets` of the project's config.yml and approve that (with `mode: standalone` the gateway has no secrets). {ASK}"
            ),
        ),
        SendError::NoCredential { hint: None, .. } => (
            "no_credential",
            format!("the person has to sign in to {host} first, on the host. {ASK}"),
        ),
        // it can be anything the person has to do or to wait for
        SendError::NoCredential { hint: Some(h), .. } => (
            "no_credential",
            format!(
                "nothing was sent, as the person's machine (the host) gives no credential for {host}. Tell the person what it says: {h}"
            ),
        ),
        SendError::NoAnswer(_) => (
            "no_answer",
            format!(
                "nothing was sent, as the person's machine (the host) does not answer when it is asked for the credential for {host}. This does not mean that nobody is signed in. Try it again in a minute. If it stays so, ask the person to look at `sekimore-vm status` on the host"
            ),
        ),
        SendError::NotSent(why) => ("failed", format!("nothing was sent: {why}")),
        SendError::Failed(_) => return None,
    })
}

/// The forge says 401 to the credential.
fn sign_in_again(ask: &Ask, host: &str) -> String {
    let how = match ask.up.credential(host) {
        Some(name) => format!("on the host, run sekimore-vm login {name}"),
        None => "on the host".into(),
    };
    format!(
        "{host} does not accept the person's credential any more. The person has to sign in again: {how}. {ASK}"
    )
}

fn status_of(e: &SendError) -> StatusCode {
    match e {
        SendError::NoCredential { .. } | SendError::NotInRules(_) => StatusCode::FORBIDDEN,
        SendError::NoAnswer(_) => StatusCode::SERVICE_UNAVAILABLE,
        SendError::NotSent(_) | SendError::Failed(_) => StatusCode::BAD_GATEWAY,
    }
}
