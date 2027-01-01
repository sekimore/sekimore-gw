//! Credentials for model providers (`model_credentials:` in the rules): the program on the host
//! gives their values over the API, the gateway keeps them in memory only and puts them on the
//! requests that leave for the provider. The zone has placeholders in their place.
//!
//! - A value belongs to a tenant as it runs now (its `instance`): a stop, a delete and a restart
//!   of the service drop it. Rules that no longer name it, or name it with another kind, region,
//!   header or set of hosts, drop it as well: the host gives it for those hosts. Other rules keep it.
//! - Only a request with the placeholder gets the value, and only at a host the rules bind the
//!   credential to in that zone. A placeholder in a request for any other host the gateway judges
//!   is refused (`stray`).
//! - Every value has an expiry. Past it, nothing is sent and the zone is told so; the host renews
//!   it with the same call.
//! - At Bedrock only requests signed with the placeholder pass, and they are signed again with the
//!   real credential. The handler has judged the operation before.
//! - No value is logged, recorded, shown by the API or put into an error. Responses are searched
//!   for them, but for streams of events (2xx), which pass as they come.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body as _, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, StatusCode};
use ring::digest;
use sekimore_gw_config::models::{Kind, ModelBinding};
use sekimore_gw_core::bedrock_region;
use sekimore_gw_handler::{Body, BoxError, Refusal, full};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

use crate::log::info;
use crate::manage::{self, Refused};
use crate::secrets::{Known, Secret};
use crate::serve::{State, TenantState, now_unix};
use crate::sigv4;
use crate::tenant::{Runtime, TenantRules};

/// How far ahead an expiry may be. The host renews before it.
pub const MAX_LIFETIME: u64 = 7 * 24 * 3600;
/// The largest body that is held to be hashed for a signature.
pub const MAX_SIGNED_BODY: usize = 32 * 1024 * 1024;
/// What all bodies held at once for one tenant may have.
const HELD_KIB: usize = 64 * 1024;
/// For a held body to arrive, and for room to hold it.
const BODY_TIMEOUT: Duration = Duration::from_secs(120);
const AMZ_DATE: &str = "x-amz-date";
const AMZ_TOKEN: &str = "x-amz-security-token";
const AMZ_SHA256: &str = "x-amz-content-sha256";
const PLACEHOLDER: &str = "sekimore-placeholder-";
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// What the zone has in place of the values. Not secret: the zone has them.
#[derive(Clone, PartialEq, Eq)]
enum Placeholders {
    Aws {
        access_key_id: String,
        secret_access_key: String,
        session_token: String,
    },
    Token(String),
}

impl Placeholders {
    fn new(kind: &Kind) -> Result<Placeholders, String> {
        let r = || manage::random().map_err(|e| format!("no random numbers: {e}"));
        Ok(match kind {
            Kind::AwsSigV4 { .. } => Placeholders::Aws {
                access_key_id: format!("ASIA{}", r()?[..16].to_ascii_uppercase()),
                secret_access_key: format!("sekimore{}", r()?),
                session_token: format!("{PLACEHOLDER}{}", r()?),
            },
            Kind::Bearer | Kind::Header(_) => Placeholders::Token(format!("{PLACEHOLDER}{}", r()?)),
        })
    }

    fn fits(&self, kind: &Kind) -> bool {
        matches!(kind, Kind::AwsSigV4 { .. }) == matches!(self, Placeholders::Aws { .. })
    }

    fn all(&self) -> Vec<&str> {
        match self {
            Placeholders::Aws {
                access_key_id,
                secret_access_key,
                session_token,
            } => vec![access_key_id, secret_access_key, session_token],
            Placeholders::Token(t) => vec![t],
        }
    }

    fn json(&self) -> Value {
        match self {
            Placeholders::Aws {
                access_key_id,
                secret_access_key,
                session_token,
            } => json!({
                "access_key_id": access_key_id,
                "secret_access_key": secret_access_key,
                "session_token": session_token,
            }),
            Placeholders::Token(t) => json!({"token": t}),
        }
    }
}

/// A value the host gave. Each part is searched for in responses.
enum Given {
    Aws {
        access_key_id: Arc<Known>,
        secret_access_key: Arc<Known>,
        session_token: Option<Arc<Known>>,
        region: String,
    },
    /// With the kind it was given for: a bearer is not put into a header of another name
    Token(Arc<Known>, Kind),
}

impl Given {
    fn fits(&self, kind: &Kind) -> bool {
        match (self, kind) {
            (Given::Aws { region, .. }, Kind::AwsSigV4 { region: r }) => region == r,
            (Given::Token(_, k), Kind::Bearer | Kind::Header(_)) => k == kind,
            _ => false,
        }
    }

    fn known(&self) -> Vec<Arc<Known>> {
        match self {
            Given::Aws {
                access_key_id,
                secret_access_key,
                session_token,
                ..
            } => [access_key_id, secret_access_key]
                .into_iter()
                .chain(session_token)
                .cloned()
                .collect(),
            Given::Token(t, _) => vec![t.clone()],
        }
    }
}

struct Stored {
    given: Arc<Given>,
    /// The hosts it was given for: rules that send it elsewhere drop it
    to: Vec<String>,
    expires_unix: u64,
    /// The expiry has been logged
    told: bool,
}

impl Stored {
    /// Whether it was given for this binding: its kind (with region or header) and its hosts.
    fn fits(&self, b: &ModelBinding) -> bool {
        self.given.fits(&b.kind) && self.to == b.to
    }
}

#[derive(Default)]
struct Slot {
    placeholders: Option<Placeholders>,
    value: Option<Stored>,
}

/// The credentials of one tenant while it runs.
pub struct Credentials {
    slots: Mutex<HashMap<String, Slot>>,
    /// KiB of bodies held to be hashed
    held: Arc<Semaphore>,
}

impl Default for Credentials {
    fn default() -> Credentials {
        Credentials {
            slots: Mutex::default(),
            held: Arc::new(Semaphore::new(HELD_KIB)),
        }
    }
}

/// Why a request does not go out with the credential.
pub enum Denied {
    /// Not permitted: 403
    Refused(Refusal),
    /// It needs a value that is not there: nothing was sent
    Missing(String),
    Failed(String),
}

/// What is left to do for a request.
enum Step {
    Done(Request<Body>, Option<Used>),
    /// The body is to be hashed before it is signed
    Hold(hyper::http::request::Parts, Body),
}

/// What a request that went out with a credential needs on the way back.
pub struct Used {
    pub name: String,
    pub known: Vec<Arc<Known>>,
    pub aws: bool,
}

impl Credentials {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Slot>> {
        self.slots.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The placeholders of a credential of the rules, made when first asked for.
    fn placeholders(&self, b: &ModelBinding) -> Result<Placeholders, String> {
        let mut slots = self.lock();
        let slot = slots.entry(b.name.clone()).or_default();
        match &slot.placeholders {
            Some(p) if p.fits(&b.kind) => Ok(p.clone()),
            _ => {
                let p = Placeholders::new(&b.kind)?;
                slot.placeholders = Some(p.clone());
                Ok(p)
            }
        }
    }

    /// Drops what rules no longer have, or have with another kind.
    pub fn keep(&self, models: &[ModelBinding]) {
        self.lock().retain(|name, slot| {
            let Some(b) = models.iter().find(|b| b.name == *name) else {
                return false;
            };
            if slot.placeholders.as_ref().is_some_and(|p| !p.fits(&b.kind)) {
                slot.placeholders = None;
            }
            if slot.value.as_ref().is_some_and(|v| !v.fits(b)) {
                slot.value = None;
            }
            true
        });
    }

    pub fn clear(&self) {
        self.lock().clear();
    }

    /// A placeholder in the head of a request for `host` that is not for it: why it is refused.
    pub fn stray<B>(&self, rules: &TenantRules, host: &str, r: &Request<B>) -> Option<String> {
        let slots = self.lock();
        let uri = r.uri().to_string();
        let values = r.headers().values().map(HeaderValue::as_bytes);
        let head: Vec<&[u8]> = std::iter::once(uri.as_bytes()).chain(values).collect();
        for (name, slot) in slots.iter() {
            let bound = rules
                .models
                .iter()
                .any(|b| b.name == *name && b.host == host);
            let Some(p) = slot.placeholders.as_ref().filter(|_| !bound) else {
                continue;
            };
            if p.all()
                .iter()
                .any(|p| head.iter().any(|h| contains(h, p.as_bytes())))
            {
                return Some(format!(
                    "the request has the placeholder of the credential {name}, which is not for {host}; nothing was sent"
                ));
            }
        }
        None
    }

    /// Whether `head`, a request in plain HTTP, has a placeholder of any credential.
    pub fn in_plain(&self, head: &[u8]) -> Option<String> {
        let slots = self.lock();
        let found = slots.iter().find(|(_, s)| {
            let all = s.placeholders.iter().flat_map(Placeholders::all);
            all.into_iter().any(|p| contains(head, p.as_bytes()))
        });
        found.map(|(name, _)| {
            format!("the request has the placeholder of the credential {name}, which is not for this host")
        })
    }

    /// The value for a request that needs it: there, of that kind, and not expired.
    fn given(&self, b: &ModelBinding, tenant: &str, now: u64) -> Result<Arc<Given>, Denied> {
        let mut slots = self.lock();
        let stored = slots.get_mut(&b.name).and_then(|s| s.value.as_mut());
        let Some(v) = stored.filter(|v| v.fits(b)) else {
            return Err(Denied::Missing(format!(
                "the host has not given the credential {}",
                b.name
            )));
        };
        if now >= v.expires_unix {
            if !std::mem::replace(&mut v.told, true) {
                info!(
                    "credential tenant={tenant} name={} expired at_unix={}: requests that need it are refused until the host renews it",
                    b.name, v.expires_unix
                );
            }
            return Err(Denied::Missing(format!(
                "the credential {} expired at {} (unix time); the host has to renew it",
                b.name, v.expires_unix
            )));
        }
        Ok(v.given.clone())
    }

    /// Puts the credential of `b` on a request for its host, in place of the placeholder. None: the
    /// request has no placeholder and goes as it is (not at Bedrock, where that is refused).
    pub async fn apply(
        &self,
        b: &ModelBinding,
        tenant: &str,
        r: Request<Body>,
        now: u64,
    ) -> Result<(Request<Body>, Option<Used>), Denied> {
        match self.prepare(b, tenant, r, now)? {
            Step::Done(r, used) => Ok((r, used)),
            Step::Hold(parts, body) => {
                let t0 = std::time::Instant::now();
                let (bytes, room) = self.hold(body).await?;
                let hash = sigv4::sha256_hex(&bytes);
                let body = Held {
                    bytes: Some(bytes),
                    _room: room,
                }
                .boxed_unsync();
                // holding took its time: the expiry and the date of the signature are of now
                let now = now + t0.elapsed().as_secs();
                self.sign_aws(b, tenant, parts, body, hash, false, now)
            }
        }
    }

    /// All but holding a body to hash it.
    fn prepare(
        &self,
        b: &ModelBinding,
        tenant: &str,
        r: Request<Body>,
        now: u64,
    ) -> Result<Step, Denied> {
        let placeholders = self.placeholders(b).map_err(Denied::Failed)?;
        let bedrock = bedrock_region(&b.host).is_some();
        let refuse = |why: String| Err(Denied::Refused(Refusal::forbidden(why)));
        if bedrock && presigned(r.uri().query().unwrap_or_default()) {
            return refuse(format!(
                "a signature in the query is not taken at {}: the gateway signs",
                b.host
            ));
        }
        let (mut parts, body) = r.into_parts();
        let h = &mut parts.headers;
        let foreign = || {
            format!(
                "at {} only requests with the placeholder of {} pass",
                b.host, b.name
            )
        };
        match (&b.kind, &placeholders) {
            (
                Kind::AwsSigV4 { region },
                Placeholders::Aws {
                    access_key_id,
                    session_token,
                    ..
                },
            ) => {
                if let Err(why) = zone_signed(h, access_key_id, session_token, region, &b.name) {
                    return refuse(format!("at {}: {why}", b.host));
                }
                self.given(b, tenant, now)?;
                let declared = match one_of(h, AMZ_SHA256) {
                    Err(()) => return refuse(format!("not exactly one {AMZ_SHA256}")),
                    Ok(Some(v)) if is_sha256(v.as_bytes()) => {
                        Some(String::from_utf8_lossy(v.as_bytes()).into_owned())
                    }
                    Ok(Some(_)) => {
                        return refuse(format!(
                            "{AMZ_SHA256}: only the SHA-256 of the whole body is taken"
                        ));
                    }
                    Ok(None) => None,
                };
                match declared {
                    Some(want) if body.is_end_stream() => {
                        if want != EMPTY_SHA256 {
                            return refuse(format!("the body is not what {AMZ_SHA256} says"));
                        }
                        let done =
                            self.sign_aws(b, tenant, parts, full(Bytes::new()), want, true, now)?;
                        Ok(Step::Done(done.0, done.1))
                    }
                    Some(want) => {
                        let body = Checked::new(body, &want).boxed_unsync();
                        let done = self.sign_aws(b, tenant, parts, body, want, true, now)?;
                        Ok(Step::Done(done.0, done.1))
                    }
                    None => Ok(Step::Hold(parts, body)),
                }
            }
            (Kind::Bearer | Kind::Header(_), Placeholders::Token(token)) => {
                let (name, want) = match &b.kind {
                    Kind::Header(n) => (
                        HeaderName::from_bytes(n.as_bytes())
                            .map_err(|_| Denied::Failed("bad header name".into()))?,
                        Zeroizing::new(token.as_bytes().to_vec()),
                    ),
                    _ => (
                        header::AUTHORIZATION,
                        Zeroizing::new([b"Bearer ", token.as_bytes()].concat()),
                    ),
                };
                let all: Vec<&HeaderValue> = h.get_all(&name).iter().collect();
                let has = all.iter().any(|v| contains(v.as_bytes(), token.as_bytes()));
                if !has {
                    if bedrock {
                        return refuse(foreign());
                    }
                    return Ok(Step::Done(Request::from_parts(parts, body), None));
                }
                if all.len() != 1 || all[0].as_bytes() != want.as_slice() {
                    return refuse(format!(
                        "{name}: the placeholder of {} is taken as the whole value only, once",
                        b.name
                    ));
                }
                let given = self.given(b, tenant, now)?;
                let Given::Token(value, _) = &*given else {
                    return Err(Denied::Failed("the credential is of another kind".into()));
                };
                let text = match &b.kind {
                    Kind::Header(_) => Zeroizing::new(value.value().to_vec()),
                    _ => Zeroizing::new([b"Bearer ", value.value()].concat()),
                };
                if bedrock {
                    // what is left of a signature the zone made
                    for n in [AMZ_DATE, AMZ_TOKEN, AMZ_SHA256] {
                        h.remove(n);
                    }
                }
                h.insert(name, sensitive(&text)?);
                finish(h);
                Ok(Step::Done(
                    Request::from_parts(parts, body),
                    Some(used(b, &given)),
                ))
            }
            _ => Err(Denied::Failed(
                "the placeholders are of another kind".into(),
            )),
        }
    }

    /// Signs a request the zone signed with the placeholders, with the value in their place.
    /// `keep_hash`: the hash is the one the zone sent, and is signed in its header.
    #[allow(clippy::too_many_arguments)]
    fn sign_aws(
        &self,
        b: &ModelBinding,
        tenant: &str,
        mut parts: hyper::http::request::Parts,
        body: Body,
        hash: String,
        keep_hash: bool,
        now: u64,
    ) -> Result<(Request<Body>, Option<Used>), Denied> {
        let Kind::AwsSigV4 { region } = &b.kind else {
            return Err(Denied::Failed("not an AWS credential".into()));
        };
        let given = self.given(b, tenant, now)?;
        let Given::Aws {
            access_key_id,
            secret_access_key,
            session_token,
            ..
        } = &*given
        else {
            return Err(Denied::Failed("the credential is of another kind".into()));
        };
        let h = &mut parts.headers;
        h.remove(header::AUTHORIZATION);
        // AWS reads every x-amz-* header as a parameter; unsigned, the zone could add one that
        // changes what is done. Only those of the signature go, made here.
        let zones: Vec<HeaderName> = h
            .keys()
            .filter(|n| n.as_str().starts_with("x-amz-"))
            .filter(|n| !(keep_hash && n.as_str() == AMZ_SHA256))
            .cloned()
            .collect();
        for n in zones {
            h.remove(n);
        }
        let extra: Vec<(&str, &str)> = match keep_hash {
            true => vec![(AMZ_SHA256, &hash)],
            false => vec![],
        };
        let signed = sigv4::sign(
            &sigv4::Request {
                method: parts.method.as_str(),
                host: &b.host,
                path: parts.uri.path(),
                query: parts.uri.query().unwrap_or_default(),
                region,
                service: "bedrock",
                payload_hash: &hash,
                headers: &extra,
            },
            &sigv4::Keys {
                access_key_id: access_key_id.value(),
                secret_access_key: secret_access_key.value(),
                session_token: session_token.as_deref().map(Known::value),
            },
            now,
        );
        let date = HeaderValue::from_str(&signed.amz_date);
        h.insert(
            AMZ_DATE,
            date.map_err(|_| Denied::Failed("bad date".into()))?,
        );
        if let Some(t) = session_token {
            h.insert(AMZ_TOKEN, sensitive(t.value())?);
        }
        h.insert(
            header::AUTHORIZATION,
            sensitive(signed.authorization.as_bytes())?,
        );
        framing(h, &body);
        finish(h);
        Ok((Request::from_parts(parts, body), Some(used(b, &given))))
    }

    /// The whole body, for its hash. Bodies held at once for the tenant have a limit together.
    async fn hold(&self, body: Body) -> Result<(Bytes, OwnedSemaphorePermit), Denied> {
        let exact = body.size_hint().exact();
        if exact.is_some_and(|n| n > MAX_SIGNED_BODY as u64) {
            return Err(Denied::Refused(Refusal::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("a body to be signed has at most {MAX_SIGNED_BODY} bytes"),
            )));
        }
        let want = exact.map_or(MAX_SIGNED_BODY, |n| n as usize);
        let kib = u32::try_from(want.div_ceil(1024).max(1)).unwrap_or(u32::MAX);
        let room = tokio::time::timeout(BODY_TIMEOUT, self.held.clone().acquire_many_owned(kib));
        let Ok(Ok(room)) = room.await else {
            return Err(Denied::Failed(
                "too many large requests to be signed at once".into(),
            ));
        };
        let too_large = || {
            Denied::Refused(Refusal::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("a body to be signed has at most {MAX_SIGNED_BODY} bytes"),
            ))
        };
        let read = async move {
            let mut body = body;
            let mut all = Vec::new();
            while let Some(f) = body.frame().await {
                let f = f.map_err(|e| Denied::Failed(format!("the body did not arrive: {e}")))?;
                if let Ok(d) = f.into_data() {
                    if all.len() + d.len() > want {
                        return Err(too_large());
                    }
                    all.extend_from_slice(&d);
                }
            }
            Ok(Bytes::from(all))
        };
        match tokio::time::timeout(BODY_TIMEOUT, read).await {
            Ok(r) => r.map(|b| (b, room)),
            Err(_) => Err(Denied::Failed("the body did not arrive in time".into())),
        }
    }
}

/// A body held to be hashed, with its room among those of the tenant until it is sent.
struct Held {
    bytes: Option<Bytes>,
    _room: OwnedSemaphorePermit,
}

impl http_body::Body for Held {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let b = self.bytes.take().filter(|b| !b.is_empty());
        Poll::Ready(b.map(|b| Ok(Frame::data(b))))
    }

    fn is_end_stream(&self) -> bool {
        self.bytes.as_ref().is_none_or(Bytes::is_empty)
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.bytes.as_ref().map_or(0, |b| b.len() as u64))
    }
}

fn used(b: &ModelBinding, given: &Given) -> Used {
    Used {
        name: b.name.clone(),
        known: given.known(),
        aws: matches!(given, Given::Aws { .. }),
    }
}

/// Whether the zone signed with the placeholders, for the right service and region.
fn zone_signed(
    h: &HeaderMap,
    access_key_id: &str,
    session_token: &str,
    region: &str,
    name: &str,
) -> Result<(), String> {
    let said = one(h, &header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    let said = said.and_then(sigv4::parse);
    let Some(said) = said.filter(|s| s.access_key_id == access_key_id) else {
        return Err(format!(
            "only requests signed with the placeholder of {name} pass"
        ));
    };
    if said.service != "bedrock" || said.region != region {
        return Err(format!(
            "signed for another service or region; {name} is for bedrock in {region}"
        ));
    }
    let mut tokens = h.get_all(AMZ_TOKEN).iter();
    let ok = match (tokens.next(), tokens.next()) {
        (None, _) => true,
        (Some(t), None) => t.as_bytes() == session_token.as_bytes(),
        _ => false,
    };
    match ok {
        true => Ok(()),
        false => Err(format!(
            "x-amz-security-token: only the placeholder of {name} is taken"
        )),
    }
}

/// What every request with a credential has: a response that can be searched.
fn finish(h: &mut HeaderMap) {
    h.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
}

/// `Content-Length` from a body of known length, chunks for one that is checked as it passes.
fn framing(h: &mut HeaderMap, body: &Body) {
    h.remove(header::CONTENT_LENGTH);
    h.remove(header::TRANSFER_ENCODING);
    if !body.is_end_stream() && body.size_hint().exact().is_none() {
        h.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
}

fn sensitive(v: &[u8]) -> Result<HeaderValue, Denied> {
    let mut v =
        HeaderValue::from_bytes(v).map_err(|_| Denied::Failed("bad header value".into()))?;
    v.set_sensitive(true);
    Ok(v)
}

fn one<'a>(h: &'a HeaderMap, name: &HeaderName) -> Option<&'a HeaderValue> {
    let mut all = h.get_all(name).iter();
    match (all.next(), all.next()) {
        (Some(v), None) => Some(v),
        _ => None,
    }
}

/// Err: more than one.
fn one_of<'a>(h: &'a HeaderMap, name: &str) -> Result<Option<&'a HeaderValue>, ()> {
    let mut all = h.get_all(name).iter();
    match (all.next(), all.next()) {
        (v, None) => Ok(v),
        _ => Err(()),
    }
}

fn is_sha256(v: &[u8]) -> bool {
    v.len() == 64
        && v.iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// Whether a parameter of the query is one of a signature, however it is written.
fn presigned(query: &str) -> bool {
    query.split('&').any(|p| {
        let name = p.split('=').next().unwrap_or_default();
        sigv4::decode(name)
            .to_ascii_lowercase()
            .starts_with(b"x-amz-")
    })
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// A body whose hash was signed as the zone said it is. Its last piece is held back until the
/// hash is checked: if the body is another, that piece never goes, so the server never has a
/// whole request. Its length stays what it was, so that it goes with `Content-Length` as before.
struct Checked {
    body: Body,
    hash: Option<digest::Context>,
    want: String,
    held: Option<Bytes>,
    size: SizeHint,
}

impl Checked {
    fn new(body: Body, want: &str) -> Checked {
        Checked {
            size: body.size_hint(),
            body,
            hash: Some(digest::Context::new(&digest::SHA256)),
            want: want.into(),
            held: None,
        }
    }
}

impl http_body::Body for Checked {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let me = &mut *self;
        loop {
            let Some(hash) = me.hash.as_mut() else {
                // checked: what was held back, then the end
                return Poll::Ready(me.held.take().map(|d| Ok(Frame::data(d))));
            };
            match ready!(Pin::new(&mut me.body).poll_frame(cx)) {
                Some(Ok(f)) => match f.into_data() {
                    Ok(d) if d.is_empty() => continue,
                    Ok(d) => {
                        hash.update(&d);
                        if let Some(before) = me.held.replace(d) {
                            return Poll::Ready(Some(Ok(Frame::data(before))));
                        }
                    }
                    // trailers are not signed
                    Err(_) => continue,
                },
                Some(Err(e)) => return Poll::Ready(Some(Err(e))),
                None => {
                    let got = me.hash.take().map(|h| sigv4::hex(h.finish().as_ref()));
                    if got.as_deref() != Some(me.want.as_str()) {
                        // the zone's doing: its request fails, and that is logged with a limit
                        me.held = None;
                        let why = format!("the body is not what {AMZ_SHA256} says");
                        return Poll::Ready(Some(Err(why.into())));
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.hash.is_none() && self.held.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        self.size
    }
}

// --- the API

/// `PUT /v1/tenants/{t}/credentials/{name}`. Errors never quote the request: serde would quote
/// a value of the wrong type.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Put {
    instance: String,
    kind: String,
    /// The hosts the caller means the value for: all those of the rules, no other
    hosts: Vec<String>,
    expires_unix: u64,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    access_key_id: Option<Zeroizing<String>>,
    #[serde(default)]
    secret_access_key: Option<Zeroizing<String>>,
    #[serde(default)]
    session_token: Option<Zeroizing<String>>,
    #[serde(default)]
    token: Option<Zeroizing<String>>,
    #[serde(default)]
    header: Option<String>,
    #[serde(default)]
    value: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Clear {
    instance: String,
}

fn refuse<T>(code: u16, why: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(code, why.into()))
}

fn read<'a, T: Deserialize<'a>>(b: &'a [u8]) -> Result<T, Refused> {
    serde_json::from_slice(b).or_else(|e| {
        refuse(
            400,
            format!(
                "body: not as documented, or a field of the wrong type (line {}, column {})",
                e.line(),
                e.column()
            ),
        )
    })
}

fn secret(what: &str, v: Option<Zeroizing<String>>) -> Result<Arc<Known>, Refused> {
    let Some(v) = v else {
        return refuse(400, format!("{what}: missing"));
    };
    let s = Secret::new(v.as_bytes().to_vec()).or_else(|e| refuse(400, format!("{what}: {e}")))?;
    Ok(Arc::new(Known::new(s, &[])))
}

/// The running tenant of that instance, in its turn.
async fn running(
    state: &Arc<State>,
    tenant: &str,
    instance: &str,
) -> Result<Arc<Runtime>, Refused> {
    manage::may_write(state, tenant)?;
    let st = manage::find(state, tenant, Some(instance))?;
    match st {
        TenantState::Up(rt) => Ok(rt),
        _ => refuse(409, format!("tenant {tenant} is not running")),
    }
}

fn binding(rt: &Runtime, name: &str) -> Result<ModelBinding, Refused> {
    let rules = rt.rules();
    let b = rules.models.iter().find(|b| b.name == name);
    match b {
        Some(b) => Ok(b.clone()),
        None => refuse(
            404,
            format!(
                "the rules in force for tenant {} have no model credential {name}",
                rt.cfg.name
            ),
        ),
    }
}

fn row(rt: &Runtime, name: &str) -> Result<Value, Refused> {
    let rules = rt.rules();
    let hosts: Vec<&str> = rules
        .models
        .iter()
        .filter(|b| b.name == name)
        .map(|b| b.host.as_str())
        .collect();
    let b = binding(rt, name)?;
    let placeholders = rt
        .credentials
        .placeholders(&b)
        .or_else(|e| refuse(500, e))?;
    let slots = rt.credentials.lock();
    let value = slots
        .get(name)
        .and_then(|s| s.value.as_ref())
        .filter(|v| v.fits(&b));
    let now = now_unix();
    let state = match value {
        None => "missing",
        Some(v) if now >= v.expires_unix => "expired",
        Some(_) => "set",
    };
    let mut row = json!({
        "name": name,
        "kind": b.kind.name(),
        "hosts": hosts,
        "state": state,
        "expires_unix": value.map(|v| v.expires_unix),
        "placeholders": placeholders.json(),
    });
    match &b.kind {
        Kind::AwsSigV4 { region } => row["region"] = region.as_str().into(),
        Kind::Header(h) => row["header"] = h.as_str().into(),
        Kind::Bearer => {}
    }
    Ok(row)
}

/// `GET /v1/tenants/{t}/credentials`: the credentials of the rules in force, with their
/// placeholders, never their values.
pub fn list(state: &State, tenant: &str) -> Result<Value, Refused> {
    let Some(TenantState::Up(rt)) = state.lock_tenants().get(tenant).cloned() else {
        return refuse(404, format!("no running tenant {tenant}"));
    };
    let rules = rt.rules();
    let mut names: Vec<&str> = rules.models.iter().map(|b| b.name.as_str()).collect();
    names.dedup();
    let rows: Result<Vec<Value>, Refused> = names.iter().map(|n| row(&rt, n)).collect();
    Ok(json!({"tenant": tenant, "instance": rt.instance.as_deref(), "credentials": rows?}))
}

/// `PUT /v1/tenants/{t}/credentials/{name}`: sets the value, or renews it. The placeholders stay.
pub async fn put(
    state: &Arc<State>,
    tenant: &str,
    name: &str,
    body: &[u8],
) -> Result<Value, Refused> {
    if !sekimore_gw_config::models::is_name(name) {
        return refuse(400, "not a name of a model credential");
    }
    let p: Put = read(body)?;
    let memory = state.shared.memory.ready();
    memory.or_else(|e| refuse(503, format!("this gateway cannot keep secrets: {e}")))?;
    let _turn = state.manage.turn(tenant).await;
    let rt = running(state, tenant, &p.instance).await?;
    let b = binding(&rt, name)?;
    if p.kind != b.kind.name() {
        return refuse(
            422,
            format!("kind: {name} is of the kind {} in the rules", b.kind.name()),
        );
    }
    let mut hosts = p.hosts.clone();
    hosts.sort();
    hosts.dedup();
    if hosts != b.to {
        return refuse(
            422,
            format!(
                "hosts: the rules in force send {name} to {}, not the hosts given",
                b.to.join(", ")
            ),
        );
    }
    let now = now_unix();
    if p.expires_unix <= now || p.expires_unix > now + MAX_LIFETIME {
        return refuse(
            422,
            format!("expires_unix: after now and at most {MAX_LIFETIME} seconds ahead"),
        );
    }
    let unused = |fields: &[(&str, bool)]| match fields.iter().find(|(_, there)| *there) {
        Some((f, _)) => refuse(400, format!("{f}: not for the kind {}", b.kind.name())),
        None => Ok(()),
    };
    let given = match &b.kind {
        Kind::AwsSigV4 { region } => {
            unused(&[
                ("token", p.token.is_some()),
                ("header", p.header.is_some()),
                ("value", p.value.is_some()),
            ])?;
            if p.region.as_deref() != Some(region) {
                return refuse(422, format!("region: the rules have {region} for {name}"));
            }
            Given::Aws {
                access_key_id: secret("access_key_id", p.access_key_id)?,
                secret_access_key: secret("secret_access_key", p.secret_access_key)?,
                session_token: match p.session_token {
                    None => None,
                    t => Some(secret("session_token", t)?),
                },
                region: region.clone(),
            }
        }
        Kind::Bearer => {
            unused(&[
                ("region", p.region.is_some()),
                ("access_key_id", p.access_key_id.is_some()),
                ("secret_access_key", p.secret_access_key.is_some()),
                ("session_token", p.session_token.is_some()),
                ("header", p.header.is_some()),
                ("value", p.value.is_some()),
            ])?;
            Given::Token(secret("token", p.token)?, b.kind.clone())
        }
        Kind::Header(h) => {
            unused(&[
                ("region", p.region.is_some()),
                ("access_key_id", p.access_key_id.is_some()),
                ("secret_access_key", p.secret_access_key.is_some()),
                ("session_token", p.session_token.is_some()),
                ("token", p.token.is_some()),
            ])?;
            if p.header
                .as_deref()
                .is_some_and(|n| !n.eq_ignore_ascii_case(h))
            {
                return refuse(422, format!("header: the rules have {h} for {name}"));
            }
            Given::Token(secret("value", p.value)?, b.kind.clone())
        }
    };
    rt.credentials
        .placeholders(&b)
        .or_else(|e| refuse(500, e))?;
    let renewed = {
        let mut slots = rt.credentials.lock();
        let slot = slots.entry(name.to_string()).or_default();
        let had = slot.value.replace(Stored {
            given: Arc::new(given),
            to: b.to.clone(),
            expires_unix: p.expires_unix,
            told: false,
        });
        had.is_some()
    };
    info!(
        "credential tenant={tenant} name={name} kind={} {} expires_unix={}",
        b.kind.name(),
        if renewed { "renewed" } else { "set" },
        p.expires_unix
    );
    row(&rt, name)
}

/// `DELETE /v1/tenants/{t}/credentials/{name}`: drops the value. Requests that need it are
/// refused until there is another.
pub async fn clear(
    state: &Arc<State>,
    tenant: &str,
    name: &str,
    body: &[u8],
) -> Result<Value, Refused> {
    if !sekimore_gw_config::models::is_name(name) {
        return refuse(400, "not a name of a model credential");
    }
    let c: Clear = read(body)?;
    let _turn = state.manage.turn(tenant).await;
    let rt = running(state, tenant, &c.instance).await?;
    binding(&rt, name)?;
    let had = {
        let mut slots = rt.credentials.lock();
        slots.get_mut(name).and_then(|s| s.value.take()).is_some()
    };
    info!("credential tenant={tenant} name={name} cleared had={had}");
    row(&rt, name)
}

#[cfg(test)]
mod tests;
