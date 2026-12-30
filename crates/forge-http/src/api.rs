//! The forge's API: each call is an [`Exchange`], whose steps are sent from here.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_ENCODING, CONTENT_TYPE, LINK, LOCATION, RETRY_AFTER};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use sekimore_gw_forge::Denied;
use sekimore_gw_forge::api::{self as forge, Exchange, Redactor, Reply, Step, size};
use sekimore_gw_forge::permission::Permission;
use sekimore_gw_forge::relay::Relay;
use sekimore_gw_forge::rules::{Mode, Signing};
use sekimore_gw_handler::{Answer, Auth, Body, Refusal, SendError, Verdict, full};
use serde_json::{Map, Value, json};

use crate::stream::kept;
use crate::{Ask, Unread, collect, request, response, sign_in, status, status_of};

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
const OWN: &str = "/sekimore/v1/operations";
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
    match e {
        SendError::NoCredential(_) => no(status_of(e), "no_credential", &sign_in(&ask.relay)),
        SendError::Failed(why) => no(status_of(e), "failed", why),
    }
}

pub async fn judge(ask: &Ask, r: Request<Body>) -> Result<Verdict, Refusal> {
    let writing = AtomicBool::new(false);
    let slow = |_| {
        let s = StatusCode::GATEWAY_TIMEOUT;
        lost(&writing, no(s, "failed", "the forge takes too long"))
    };
    // a call holds its request and the forge's reply in memory
    let one = async {
        let _turn = ask.turns.calls.acquire().await;
        call(ask, r, &writing).await
    };
    tokio::time::timeout(MAX_TIME, one).await.map_err(slow)?
}

/// A failure on the way, or that nobody knows what became of a change.
fn lost(writing: &AtomicBool, r: Refusal) -> Refusal {
    if writing.load(Ordering::Relaxed) {
        let why = format!("no answer of the forge came back. {}", forge::MAYBE_DONE);
        return no(r.response.status(), "maybe_done", &why);
    }
    r
}

async fn call(ask: &Ask, r: Request<Body>, writing: &AtomicBool) -> Result<Verdict, Refusal> {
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
    let started = if path == OWN && head.method == Method::GET {
        // the same for everybody, and small
        let all: Vec<Value> = forge::operations().iter().map(describe).collect();
        let body = json!({"operations": all, "rules": rules_of(&ask.relay)}).to_string();
        return Ok(answer("operations", StatusCode::OK, JSON, body.into()));
    } else if let Some(name) = path.strip_prefix(OWN).and_then(|p| p.strip_prefix('/')) {
        if head.method != Method::POST {
            return Err(no(
                StatusCode::METHOD_NOT_ALLOWED,
                "bad_request",
                "an operation is a POST",
            ));
        }
        let (rules, name) = (rules.clone(), name.to_string());
        let read = move || {
            let fields: Map<String, Value> = serde_json::from_slice(&body).ok()?;
            Some(Exchange::named(&rules, &name, &fields))
        };
        let read = room.work(0, read).await.map_err(denied)?;
        read.ok_or_else(|| bad("it is not a JSON object".into()))?
    } else {
        let target = head.uri.path_and_query().map_or("/", |p| p.as_str());
        let (rules, method, target) = (rules.clone(), method.to_string(), target.to_string());
        room.work(0, move || Exchange::http(&rules, &method, &target, &body))
            .await
            .map_err(denied)?
    };
    let (mut exchange, mut step) = started.map_err(denied)?;
    let operation = exchange.operation();
    let subject = exchange.subject().to_string();
    loop {
        let mut is_log = false;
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
                            "forge_reply",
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
                SendError::NoCredential(_) => failed(ask, &e),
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
            lost(writing, no(StatusCode::BAD_GATEWAY, "forge_reply", &why))
        })?;
        let cost = match is_log {
            true => COPIES * body.len(),
            false => size::reply(&body),
        };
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
        let next = room.work(cost, read).await;
        let (back, next) = next.map_err(|d| lost(writing, denied(d)))?;
        exchange = back;
        step = next.map_err(denied)?;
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

/// What the zone may do, as refusals would tell it one by one. No key and no secret's name.
fn rules_of(relay: &Relay) -> Value {
    let names =
        |p: &mut dyn Iterator<Item = Permission>| -> Vec<&str> { p.map(|p| p.as_str()).collect() };
    let repos: Vec<Value> = relay
        .forge
        .repos()
        .iter()
        .map(|r| {
            json!({
                "name": r.name,
                "mode": if r.mode == Mode::ReadWrite { "read-write" } else { "read-only" },
                "push": r.push, "tags": r.tags, "bases": r.bases,
                "delete": r.delete, "force_push": r.force_push, "merge_any_head": r.merge_any_head, "delete_merged_branch": r.delete_merged_branch,
                "signed_tags": r.signed_tags,
                "signing": if r.signing == Signing::Required { "required" } else { "optional" },
                "permissions": names(&mut r.allowed()),
            })
        })
        .collect();
    let boards: Vec<Value> = relay
        .forge
        .boards()
        .iter()
        .map(|b| json!({"name": b.name, "permissions": names(&mut b.allowed())}))
        .collect();
    json!({"host": relay.host, "api": relay.api, "repos": repos, "boards": boards})
}

fn describe(o: &forge::Described) -> Value {
    let field = |f: &forge::Field| {
        let mut v = json!({"name": f.name, "kind": f.kind, "required": f.required});
        if !f.values.is_empty() {
            v["values"] = json!(f.values);
        }
        v
    };
    let fields: Vec<Value> = o.fields.iter().map(field).collect();
    json!({"name": o.name, "permission": o.permission, "fields": fields})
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
