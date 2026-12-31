//! The forge's API: each call is an [`Exchange`], whose steps are sent from here.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_ENCODING, CONTENT_TYPE, LINK, LOCATION, RETRY_AFTER};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use sekimore_gw_forge::api::{self as forge, Exchange, Redactor, Reply, Step, size};
use sekimore_gw_forge::{Asked, Denied};
use sekimore_gw_handler::{Answer, Auth, Body, Refusal, SendError, Verdict, full};
use serde_json::{Map, json};

use crate::describe::{self, PROTOCOL, PROTOCOL_HEADER, Path};
use crate::stream::kept;
use crate::{Ask, Unread, collect, request, response, sign_in_again, status, status_of, unsent};

/// What the zone sends in one call.
const MAX_BODY: usize = 1 << 20;
/// A reply of the forge, as in the 0.3 gateway.
const MAX_REPLY: usize = 8 << 20;
/// A log. It is searched for credentials as a whole.
const MAX_LOG: usize = 16 << 20;
/// Times its length: a log and what is made of it while it is searched. See `tests/memory.rs` of
/// the crate `forge`.
const COPIES: usize = 8;
/// What each call begins with: for small texts and the work on them.
const START: usize = 2 << 20;
/// What a request may come to in memory. One of texts, however long, does not.
const MAX_REQUEST: usize = 24 << 20;
/// For all steps of one call.
const MAX_TIME: Duration = Duration::from_secs(120);
const JSON: &str = "application/json";

/// The body tells a program what was wrong as the forge's own errors do.
fn no(status: StatusCode, kind: &str, message: &str) -> Refusal {
    // the message can hold what the zone wrote, which is not for the record
    let mut r = Refusal::new(status, kind);
    let body = json!({"message": format!("sekimore-gw: {message}"), "kind": kind});
    *r.response.body_mut() = body.to_string().into();
    let json = HeaderValue::from_static(JSON);
    r.response.headers_mut().insert(CONTENT_TYPE, json);
    r
}

fn denied(d: Denied) -> Refusal {
    no(status(&d), d.kind, &d.message)
}

fn failed(ask: &Ask, e: &SendError) -> Refusal {
    let (kind, says) = unsent(&ask.relay, e).unwrap_or_else(|| ("failed", e.to_string()));
    no(status_of(e), kind, &says)
}

pub async fn judge(
    ask: &Ask,
    r: Request<Body>,
    asked: &OnceLock<Asked>,
) -> Result<Verdict, Refusal> {
    let writing = AtomicBool::new(false);
    let slow = |_| {
        let s = StatusCode::GATEWAY_TIMEOUT;
        lost(&writing, no(s, "failed", "the forge takes too long"))
    };
    let rules = &ask.relay.forge;
    let first = match Path::read(r.uri().path()) {
        Some(Path::Call(name)) => Asked::by_name(rules, name, &Map::new()),
        Some(_) => Asked::default(),
        None => Asked::by_path(rules, r.method().as_str(), r.uri().path()),
    };
    // a call holds its request and the forge's reply in memory
    let one = async {
        let _turn = ask.turns.calls.acquire().await;
        call(ask, r, &writing, asked).await
    };
    let done = tokio::time::timeout(MAX_TIME, one).await;
    let done = done.map_err(slow).and_then(|done| done);
    // what an operation called by its name is about is only in the body, which may not have been read
    done.inspect_err(|_| drop(asked.set(first)))
}

/// A failure on the way, or that nobody knows what became of a change.
fn lost(writing: &AtomicBool, r: Refusal) -> Refusal {
    if writing.load(Ordering::Relaxed) {
        let why = format!("no answer of the forge came back. {}", forge::MAYBE_DONE);
        return no(r.response.status(), "maybe_done", &why);
    }
    r
}

async fn call(
    ask: &Ask,
    r: Request<Body>,
    writing: &AtomicBool,
    asked: &OnceLock<Asked>,
) -> Result<Verdict, Refusal> {
    if r.headers().contains_key(CONTENT_ENCODING) {
        let s = StatusCode::UNSUPPORTED_MEDIA_TYPE;
        return Err(no(s, "bad_request", "an encoded body is not read"));
    }
    let (head, body) = r.into_parts();
    let bad = |why: String| {
        no(
            StatusCode::BAD_REQUEST,
            "bad_request",
            &format!("the body: {why}"),
        )
    };
    let room = &ask.turns.room;
    let mut held = room.take(START).await.map_err(denied)?;
    let body = collect(body, MAX_BODY, &mut held, START)
        .await
        .map_err(|e| match e {
            Unread::Bad(why) => bad(why),
            Unread::Room(d) => denied(d),
        })?;
    // it is kept to the end of the call
    let cost = size::request(&body);
    if cost > MAX_REQUEST {
        return Err(bad("it has too many parts".into()));
    }
    let base = START + body.len() + cost;
    held.grow(base).map_err(denied)?;
    let (method, path) = (head.method.as_str(), head.uri.path());
    let rules = &ask.relay.forge;
    let own = Path::read(path);
    if own.is_some() {
        let named = head.headers.get_all(PROTOCOL_HEADER).iter().next();
        let named = named.map(|v| v.to_str().unwrap_or_default());
        if !describe::speaks(named) {
            // what the zone wrote is shown only where it is a list of versions
            let is_list = |n: &&str| {
                (1..=40).contains(&n.len())
                    && n.bytes().all(|b| b.is_ascii_digit() || b", ".contains(&b))
            };
            let named = match named.filter(is_list) {
                Some(n) => format!("version {n}"),
                None => "another one".into(),
            };
            let why = format!(
                "the gateway speaks version {PROTOCOL} of its protocol with the zone, and this container {named}. Its files are from another version of the gateway: sending this again does not help. Ask the person to start the container anew, or to update the gateway"
            );
            return Err(no(StatusCode::BAD_REQUEST, "protocol", &why));
        }
        let (want, what) = match own {
            Some(Path::Call(_)) => (Method::POST, "an operation is a POST"),
            _ => (Method::GET, "a list is read with GET"),
        };
        if head.method != want {
            let s = StatusCode::METHOD_NOT_ALLOWED;
            return Err(no(s, "bad_request", what));
        }
    }
    let started = if let Some(own) = own {
        let name = match own {
            Path::Call(name) => name.to_string(),
            Path::Services => {
                let all = describe::services().to_string();
                return Ok(answer("services", StatusCode::OK, JSON, all.into()));
            }
            Path::Operations => {
                let all = describe::operations(&ask.relay).to_string();
                return Ok(answer("operations", StatusCode::OK, JSON, all.into()));
            }
        };
        let rules = rules.clone();
        let read = move || {
            let args = describe::args(&body)?;
            let asked = Asked::by_name(&rules, &name, &args);
            Ok((asked, Exchange::named(&rules, &name, &args)))
        };
        let read = held.work(0, read).await.map_err(denied)?;
        let (what, read) = read.map_err(bad)?;
        asked.get_or_init(|| what);
        read
    } else {
        let target = head.uri.path_and_query().map_or("/", |p| p.as_str());
        let (rules, method, target) = (rules.clone(), method.to_string(), target.to_string());
        held.work(0, move || Exchange::http(&rules, &method, &target, &body))
            .await
            .map_err(denied)?
    };
    let (mut exchange, mut step) = started.map_err(denied)?;
    let operation = exchange.operation();
    let subject = exchange.subject().to_string();
    loop {
        let mut is_log = false;
        // whether a step before this one may have changed something
        let before = writing.load(Ordering::Relaxed);
        let reply = match step {
            Step::Send(q) => {
                writing.store(exchange.is_writing(), Ordering::Relaxed);
                send(ask, operation, &subject, q).await
            }
            Step::Fetch(f) => {
                if !ask.relay.log_hosts.allows_normalized(&f.host) {
                    let why = format!(
                        "the forge keeps this at {}, which is not in log_hosts of the approved rules",
                        f.host
                    );
                    return Err(no(StatusCode::FORBIDDEN, "host_not_allowed", &why));
                }
                let q = request(
                    Method::GET,
                    &f.target,
                    &[(ACCEPT, "*/*")],
                    full(Bytes::new()),
                )?;
                is_log = true;
                ask.send(operation, &f.host, Auth::None, (&subject, None), q)
                    .await
            }
            Step::Answer(mut a) => {
                let status = StatusCode::from_u16(a.status).unwrap_or(StatusCode::BAD_GATEWAY);
                a.body.shrink_to_fit();
                // with what is masked it can be longer than what was read
                let len = a.body.len();
                held.grow(len).map_err(|d| lost(writing, denied(d)))?;
                held.shrink(len);
                let body = kept(a.body.into(), held);
                let mut v = Verdict::Answer(Answer {
                    operation: operation.into(),
                    response: response(status, a.content_type, body),
                });
                if let (Verdict::Answer(v), Some(next)) = (&mut v, a.next) {
                    let link = format!("<https://{}{next}>; rel=\"next\"", ask.relay.api);
                    let link = HeaderValue::from_str(&link).map_err(|_| {
                        no(
                            StatusCode::BAD_GATEWAY,
                            "upstream_reply",
                            "the next page has no address",
                        )
                    })?;
                    v.response.headers_mut().insert(LINK, link);
                }
                return Ok(v);
            }
        };
        let (head, body) = reply
            .map_err(|e| match e {
                // this step was not sent, and there was none before it that counts
                e if !before && !matches!(e, SendError::Failed(_)) => failed(ask, &e),
                e => lost(writing, failed(ask, &e)),
            })?
            .into_parts();
        let most = if is_log { MAX_LOG } else { MAX_REPLY };
        let body = collect(body, most, &mut held, base).await.map_err(|e| {
            let why = match e {
                Unread::Bad(why) => why,
                Unread::Room(d) => return lost(writing, denied(d)),
            };
            let why = format!(
                "the forge's reply cannot be read: {why}. A list can be had in parts (per_page, first)"
            );
            lost(writing, no(StatusCode::BAD_GATEWAY, "upstream_reply", &why))
        })?;
        let cost = match is_log {
            true => COPIES * body.len(),
            false => size::reply(&body),
        };
        let mib = body.len().div_ceil(1 << 20);
        let read = move || {
            let text = |h: HeaderName| head.headers.get(h).and_then(|v| v.to_str().ok());
            let reply = Reply {
                status: head.status.as_u16(),
                link: text(LINK),
                location: text(LOCATION),
                retry_after: retry_after(&text),
                body: &body,
            };
            // the credential itself is masked by `send`
            let step = exchange.reply(reply, &Redactor::default());
            (exchange, step)
        };
        let next = held.work(cost, read).await.map_err(|d| match d.kind {
            "too_large" if is_log => Denied {
                message: format!("this log of {mib} MiB needs more memory than the gateway has for one zone, and it cannot be had in parts: ask the person to look at it at the forge, or to give the gateway more memory (forge_memory_mib)"),
                ..d
            },
            _ => d,
        });
        let (back, next) = next.map_err(|d| lost(writing, denied(d)))?;
        exchange = back;
        step = next.map_err(|mut d| {
            if d.kind == "upstream_sign_in" {
                d.message = sign_in_again(ask, &ask.relay.api);
            }
            denied(d)
        })?;
    }
}

/// Seconds until the forge takes more, as GitHub says it.
fn retry_after<'a>(header: &impl Fn(HeaderName) -> Option<&'a str>) -> Option<u64> {
    let number = |h: HeaderName| header(h)?.parse::<u64>().ok();
    if let Some(s) = number(RETRY_AFTER) {
        return Some(s);
    }
    if number(HeaderName::from_static("x-ratelimit-remaining")) != Some(0) {
        return None;
    }
    let at = number(HeaderName::from_static("x-ratelimit-reset"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    Some(at.saturating_sub(now.as_secs()))
}

fn answer(operation: &'static str, status: StatusCode, kind: &str, body: Bytes) -> Verdict {
    Verdict::Answer(Answer {
        operation: operation.into(),
        response: response(status, kind, full(body)),
    })
}

/// To the API host, with the credential.
pub async fn send(
    ask: &Ask,
    operation: &'static str,
    subject: &str,
    q: forge::Request,
) -> Result<Response<Body>, SendError> {
    let version = HeaderName::from_static("x-github-api-version");
    let mut h = vec![(ACCEPT, q.accept), (version, "2022-11-28")];
    let body = q.body.map(|b| b.to_string());
    h.extend(body.iter().map(|_| (CONTENT_TYPE, JSON)));
    let method = Method::from_bytes(q.method.as_bytes());
    let bad = |why: String| SendError::Failed(why);
    let method = method.map_err(|e| bad(e.to_string()))?;
    let body = full(body.unwrap_or_default().into());
    let r = request(method, &q.target, &h, body)
        .map_err(|_| bad("the request cannot be sent on".into()))?;
    let about = (subject, Some(q.owner.as_str()));
    ask.send(operation, &ask.relay.api, Auth::Bearer, about, r)
        .await
}
