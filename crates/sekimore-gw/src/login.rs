//! The sign-in to a forge: OAuth's device flow (RFC 8628), for the token a secret of the rules is.
//!
//! A person starts it on the host (`POST /v1/logins`), and the answer goes on that connection, one
//! JSON object per line: `device` with the page to open and the code to type there, and then
//! `value` and `who`, or `failed`; `alive` in between. So only who started it sees the code and
//! gets the token. Nothing a zone sends starts one or shows in one. When the connection ends the flow does, and the token, if
//! there was one already, is gone. The gateway keeps none: it asks for it by name like for any
//! other secret (`events`).
//!
//! Which app signs in and what it asks for comes with the request, from the settings of the person
//! on the host. It is not in the rules of a project.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Uri};
use sekimore_gw_core::{Standing, normalize_host};
use sekimore_gw_dns::wire::Upstream;
use sekimore_gw_egress::judge;
use sekimore_gw_handler::full;
use sekimore_gw_records::{Kind, Records};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use zeroize::Zeroizing;

use crate::log::info;
use crate::manage::Refused;
use crate::secrets::Secret;
use crate::tenant::{CONNECT_TIMEOUT, Shared, read};
use crate::terminate::exchange;

pub const PATH: &str = "/v1/logins";
/// The longest a person has, whatever the forge says.
const LONGEST: Duration = Duration::from_secs(15 * 60);
/// Between two questions to the forge, at least. `slow_down` adds as much.
const INTERVAL: Duration = Duration::from_secs(5);
/// One question to the forge.
const ANSWER: Duration = Duration::from_secs(30);
/// Questions in a row that got no answer. The person may have typed the code already.
const TRIES: u32 = 5;
const MAX_ANSWER: usize = 1 << 20;
/// Sign-ins under way at once. They are not among the clients the API counts.
const MAX_LOGINS: usize = 8;
const WRITE_TIME: Duration = Duration::from_secs(10);
/// A client that went away unnoticed is noticed when something is written.
const ALIVE: Duration = Duration::from_secs(15);

/// The body of the request.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    /// Of the secret
    name: String,
    /// Of the forge, not of its API
    host: String,
    client_id: String,
    scopes: Vec<String>,
}

/// The names being signed in for. What is sent there ends that sign-in; it is also what tells it
/// from the next one of its name.
#[derive(Default)]
pub struct Logins(Mutex<BTreeMap<String, oneshot::Sender<()>>>);

/// One at a time for each name.
pub struct Turn {
    all: Arc<Logins>,
    login: Login,
    /// Another one for the name was started
    replaced: oneshot::Receiver<()>,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut g = self.all.0.lock().unwrap_or_else(|p| p.into_inner());
        // closed: its receiver is another turn's, or gone
        self.replaced.close();
        if g.get(&self.login.name).is_some_and(|t| t.is_closed()) {
            g.remove(&self.login.name);
        }
    }
}

fn is(s: &str, max: usize, more: &[u8]) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || more.contains(&b))
}

impl Logins {
    pub fn begin(self: &Arc<Self>, body: &[u8]) -> Result<Turn, Refused> {
        let refuse = |code, why: String| Err(Refused(code, why));
        let l: Login = match serde_json::from_slice(body) {
            Ok(l) => l,
            Err(e) => return refuse(400, format!("body: {e}")),
        };
        if !is(&l.name, 64, b"_") {
            return refuse(422, "name: not the name of a secret".into());
        }
        if normalize_host(&l.host).as_deref() != Some(&*l.host) || l.host.ends_with(".github.com") {
            return refuse(422, "host: the forge's own name, in lower case".into());
        }
        if l.client_id.is_empty() {
            return refuse(
                422,
                format!(
                    "no client ID for {}: an administrator of that server registers an OAuth app there, with the device flow on, and gives you its client ID",
                    l.host
                ),
            );
        }
        if !is(&l.client_id, 64, b"-_.") {
            return refuse(422, "client_id: not the ID of an OAuth app".into());
        }
        let scopes = (1..=16).contains(&l.scopes.len());
        if !scopes || !l.scopes.iter().all(|s| is(s, 64, b"_:-")) {
            return refuse(422, "scopes: 1 to 16 names of scopes".into());
        }
        let mut g = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if !g.contains_key(&l.name) && g.len() >= MAX_LOGINS {
            return refuse(429, format!("{MAX_LOGINS} sign-ins are under way"));
        }
        let (tell, replaced) = oneshot::channel();
        // the person started again: the client of the old one may be gone without a sign
        if let Some(old) = g.insert(l.name.clone(), tell) {
            let _ = old.send(());
        }
        drop(g);
        Ok(Turn {
            all: self.clone(),
            login: l,
            replaced,
        })
    }
}

struct Reply {
    status: u16,
    headers: HeaderMap,
    body: Zeroizing<Vec<u8>>,
}

type Replying<'a> = Pin<Box<dyn Future<Output = Result<Reply, String>> + Send + 'a>>;

/// The way to the forge.
trait Forge: Sync {
    /// `form` as a POST; `token` with a GET.
    fn ask<'a>(&'a self, host: &'a str, path: &'a str, with: With<'a>) -> Replying<'a>;
}

enum With<'a> {
    Form(String),
    Token(&'a Secret),
}

impl Forge for Shared {
    fn ask<'a>(&'a self, host: &'a str, path: &'a str, with: With<'a>) -> Replying<'a> {
        let all = async move {
            let bad = |_| "a request that cannot be sent".to_string();
            let mut r = Request::new(full(Bytes::new()));
            *r.uri_mut() = path.parse::<Uri>().map_err(|e| e.to_string())?;
            let h = r.headers_mut();
            h.insert(header::HOST, HeaderValue::from_str(host).map_err(bad)?);
            h.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
            h.insert(header::USER_AGENT, HeaderValue::from_static("sekimore-gw"));
            match with {
                With::Form(f) => {
                    let form = HeaderValue::from_static("application/x-www-form-urlencoded");
                    h.insert(header::CONTENT_TYPE, form);
                    *r.method_mut() = Method::POST;
                    *r.body_mut() = full(f.into());
                }
                With::Token(t) => {
                    let text = Zeroizing::new([b"Bearer ", t.bytes()].concat());
                    let mut v = HeaderValue::from_bytes(&text).map_err(bad)?;
                    v.set_sensitive(true);
                    h.insert(header::AUTHORIZATION, v);
                }
            }
            let addrs: Vec<Ipv4Addr> = match read(&self.resolver).resolve(host).await {
                Some(Upstream::Addresses(a)) => a.into_iter().map(|(ip, _)| ip).collect(),
                _ => Vec::new(),
            };
            let filter = self.filter.borrow().clone();
            // of no zone, so no rule of one opens a private address for it
            let may = |ip| filter.standing(ip) == Standing::Public;
            let Some(ip) = judge::pick(&addrs, None, may) else {
                return Err(format!(
                    "{host} does not resolve to an address that may be reached"
                ));
            };
            let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect((ip, 443))).await;
            let tcp = tcp
                .map_err(|_| format!("connect {ip}: timed out"))?
                .map_err(|e| format!("connect {ip}: {e}"))?;
            let tls = read(&self.upstream_tls);
            let (parts, (mut body, _conn)) = exchange(host, &tls, tcp, r).await?.into_parts();
            let mut all = Zeroizing::new(Vec::new());
            while let Some(f) = body.frame().await {
                let f = f.map_err(|e| format!("{host}: {e}"))?;
                all.extend_from_slice(f.data_ref().map_or(&[][..], |b| b));
                if all.len() > MAX_ANSWER {
                    return Err(format!("{host}: the answer is too long"));
                }
            }
            Ok(Reply {
                status: parts.status.as_u16(),
                headers: parts.headers,
                body: all,
            })
        };
        Box::pin(async move {
            let done = timeout(ANSWER, all).await;
            done.unwrap_or_else(|_| Err(format!("{host} did not answer in time")))
        })
    }
}

/// What the forge says to both kinds of questions; each has its own fields.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Said {
    device_code: Zeroizing<String>,
    user_code: String,
    verification_uri: String,
    /// Of the code; with a token, of that
    expires_in: u64,
    interval: u64,
    access_token: Option<Zeroizing<String>>,
    scope: String,
    error: String,
}

fn escape(s: &str) -> String {
    let one = |b: u8| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
            char::from(b).to_string()
        }
        _ => format!("%{b:02X}"),
    };
    s.bytes().map(one).collect()
}

/// Where the API of a forge is: its host and what its paths begin with.
fn api_of(host: &str) -> (String, &'static str) {
    if host == "github.com" || host.ends_with(".ghe.com") {
        (format!("api.{host}"), "")
    } else {
        (host.to_string(), "/api/v3")
    }
}

/// The page to open: on the forge itself, and nothing that a terminal or a browser reads otherwise.
fn check_page(l: &Login, said: &Said) -> Result<(), String> {
    let rest = said
        .verification_uri
        .strip_prefix("https://")
        .and_then(|r| r.strip_prefix(l.host.as_str()));
    let ok = rest.is_some_and(|r| r.starts_with('/') && is(r, 200, b"/-_"));
    if !ok {
        return Err(format!(
            "{} gave a page to open that is not its own",
            l.host
        ));
    }
    if said.user_code.len() < 4 || !is(&said.user_code, 32, b"-") {
        return Err(format!("{} gave no code that can be typed", l.host));
    }
    Ok(())
}

/// What of `these` is not in `those`. A forge leaves out a scope that is a part of another one.
fn not_in(these: &[String], those: &[String]) -> Vec<String> {
    let has = |s: &String| {
        let whole = match s.as_str() {
            "repo:status" | "repo_deployment" | "public_repo" | "repo:invite"
            | "security_events" => "repo",
            "read:project" => "project",
            _ => s,
        };
        those.iter().any(|t| t == s || t == whole)
    };
    these.iter().filter(|s| !has(s)).cloned().collect()
}

fn refused(l: &Login, status: u16, error: &str) -> String {
    let (host, id) = (&l.host, &l.client_id);
    match (error, status) {
        ("device_flow_disabled", _) => format!(
            "the OAuth app {id} on {host} has the device flow switched off: an administrator switches it on in the settings of the app"
        ),
        ("incorrect_client_credentials" | "unauthorized_client" | "invalid_client", _)
        | ("", 404) => format!(
            "{host} has no OAuth app with the client ID {id}: check the ID in your settings, or ask an administrator of {host} for it"
        ),
        ("access_denied", _) => "you refused it on the page, or the server did".into(),
        ("expired_token", _) => "the code was not typed in time: sign in again".into(),
        // also when the answer with the token was lost on its way
        ("incorrect_device_code", _) => format!(
            "{host} does not know this code any more: sign in again. An unused token may be left: see the applications in your settings on {host}"
        ),
        ("", _) => format!("{host} answered {status}, and nothing that belongs to a sign-in"),
        (e, _) if is(e, 64, b"_") => format!("{host} said {e}"),
        _ => format!("{host} answered with an error"),
    }
}

/// Asks the forge something of the flow. `Err(Some)`: it says no; `Err(None)`: what went wrong can
/// pass.
async fn ask(
    forge: &dyn Forge,
    l: &Login,
    path: &str,
    form: String,
) -> Result<Said, Result<String, String>> {
    let r = forge
        .ask(&l.host, path, With::Form(form))
        .await
        .map_err(Err)?;
    if r.status >= 500 || r.status == 429 {
        return Err(Err(format!("{} answered {}", l.host, r.status)));
    }
    let said: Said = serde_json::from_slice(&r.body).unwrap_or_default();
    let of_flow =
        !said.error.is_empty() || said.access_token.is_some() || !said.device_code.is_empty();
    if !of_flow || r.status >= 400 && said.error.is_empty() {
        return Err(Ok(refused(l, r.status, "")));
    }
    Ok(said)
}

/// Runs the flow. `show` gets the line with the page and the code, `at` how far it came.
async fn sign_in(
    forge: &dyn Forge,
    l: &Login,
    at: &AtomicU8,
    show: impl AsyncFnOnce(Value) -> Result<(), String>,
) -> Result<(Secret, Vec<String>), String> {
    let id = escape(&l.client_id);
    let form = format!("client_id={id}&scope={}", escape(&l.scopes.join(" ")));
    let started = Instant::now();
    let said = match ask(forge, l, "/login/device/code", form).await {
        Ok(s) => s,
        Err(Ok(why) | Err(why)) => return Err(why),
    };
    if !said.error.is_empty() {
        return Err(refused(l, 200, &said.error));
    }
    check_page(l, &said)?;
    let left = Duration::from_secs(said.expires_in.max(1)).min(LONGEST);
    let until = started + left;
    show(json!({
        "event": "device",
        "name": l.name,
        "host": l.host,
        "client_id": l.client_id,
        "scopes": l.scopes,
        "url": said.verification_uri,
        "code": said.user_code,
        "expires_secs": left.as_secs(),
    }))
    .await?;
    let form = Zeroizing::new(format!(
        "client_id={id}&device_code={}&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code",
        escape(&said.device_code)
    ));
    let mut interval = Duration::from_secs(said.interval).clamp(INTERVAL, LONGEST);
    let mut failed = 0;
    let late = || refused(l, 200, "expired_token");
    loop {
        if timeout_at(until, sleep(interval)).await.is_err() {
            return Err(late());
        }
        at.store(ASKED, Ordering::Relaxed);
        let asked = ask(forge, l, "/login/oauth/access_token", form.to_string());
        let said = match timeout_at(until, asked).await {
            Err(_) => return Err(late()),
            Ok(Err(Ok(why))) => {
                at.store(NO_TOKEN, Ordering::Relaxed);
                return Err(why);
            }
            Ok(Err(Err(why))) => {
                failed += 1;
                if failed == TRIES {
                    return Err(why);
                }
                continue;
            }
            Ok(Ok(s)) => s,
        };
        failed = 0;
        let token = said.error.is_empty() && said.access_token.is_some();
        at.store(if token { TOKEN } else { NO_TOKEN }, Ordering::Relaxed);
        match (said.error.as_str(), said.access_token) {
            ("", Some(_)) if said.expires_in > 0 => {
                return Err(format!(
                    "the client ID {} on {} is one of a GitHub App, whose tokens end after some hours: use that of an OAuth app",
                    l.client_id, l.host
                ));
            }
            ("", Some(mut t)) => {
                let value = Secret::new(std::mem::take(&mut *t).into_bytes());
                let value =
                    value.map_err(|_| format!("{} gave a token of no known form", l.host))?;
                let scopes = said.scope.split([',', ' ']).map(str::trim);
                let scopes = scopes.filter(|s| is(s, 64, b"_:-")).map(String::from);
                return Ok((value, scopes.collect()));
            }
            ("authorization_pending", _) => {}
            ("slow_down", _) => {
                let asked = Duration::from_secs(said.interval);
                interval = (interval + INTERVAL).max(asked).min(LONGEST);
            }
            (e, _) => return Err(refused(l, 200, e)),
        }
    }
}

/// Whose token it is, and that the API takes it.
async fn who(forge: &dyn Forge, l: &Login, value: &Secret) -> Result<String, String> {
    #[derive(Deserialize)]
    struct User {
        login: String,
    }
    let (host, base) = api_of(&l.host);
    let r = forge
        .ask(&host, &format!("{base}/user"), With::Token(value))
        .await?;
    let user = serde_json::from_slice::<User>(&r.body).ok();
    match user.filter(|u| r.status == 200 && is(&u.login, 100, b"-_")) {
        Some(u) => Ok(u.login),
        // some of these say more in a header, which is the forge's own text and stays here
        None if r.headers.contains_key("x-github-sso") => Err(format!(
            "{host} wants the token authorized for single sign-on"
        )),
        None => Err(format!(
            "{host} answered {} to the question whose token it is",
            r.status
        )),
    }
}

/// How far a sign-in came.
const NO_TOKEN: u8 = 0;
/// The forge was asked for the token, and nothing is known of its answer.
const ASKED: u8 = 1;
const TOKEN: u8 = 2;
const HANDED_OVER: u8 = 3;

/// Signs in and tells the client, until that is done or the client is gone.
pub async fn run(
    mut turn: Turn,
    shared: &Shared,
    records: &Records,
    s: impl AsyncRead + AsyncWrite,
) {
    let done = tell(&mut turn, shared, s).await;
    let l = &turn.login;
    let (what, detail) = match &done {
        // to the connection: whether the client read it is not known here
        Ok(login) => ("handed over", login.clone().unwrap_or_default()),
        Err(why) => ("no sign-in", why.clone()),
    };
    info!("login name={} host={}: {what} {detail}", l.name, l.host);
    let kind = if done.is_ok() {
        Kind::Done
    } else {
        Kind::Refused
    };
    records.manage().push(kind, "login", || {
        json!({"name": l.name, "host": l.host, "client_id": l.client_id, "scopes": l.scopes, "result": what, "detail": detail})
    });
}

/// Whose token the client got, if that is known; or why it got none.
async fn tell(
    turn: &mut Turn,
    forge: &dyn Forge,
    s: impl AsyncRead + AsyncWrite,
) -> Result<Option<String>, String> {
    let (mut r, w) = tokio::io::split(s);
    let l = &turn.login;
    let w = tokio::sync::Mutex::new(w);
    let say = async |text: Zeroizing<String>| -> Result<(), String> {
        let mut w = w.lock().await;
        match timeout(WRITE_TIME, w.write_all(text.as_bytes())).await {
            Ok(Ok(())) => Ok(()),
            _ => Err("who asked is gone".into()),
        }
    };
    let line = async |v: Value| say(Zeroizing::new(format!("{v}\n"))).await;
    let at = AtomicU8::new(NO_TOKEN);
    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
    let flow = async {
        say(Zeroizing::new(head.into())).await?;
        let show = async |v: Value| say(Zeroizing::new(format!("{v}\n"))).await;
        let (value, granted) = sign_in(forge, l, &at, show).await?;
        let rest = json!({
            "name": l.name,
            "host": l.host,
            "scopes": granted,
            "missing_scopes": not_in(&l.scopes, &granted),
            "extra_scopes": not_in(&granted, &l.scopes),
        });
        // the value is not in a `Value`, whose parts are nobody's to overwrite
        let encoded = Zeroizing::new(STANDARD.encode(value.bytes()));
        let rest = rest.to_string();
        let text = format!(
            "{{\"event\":\"value\",\"value_base64\":\"{}\",{}\n",
            encoded.as_str(),
            rest.get(1..).unwrap_or_default()
        );
        // before anything else is asked: nobody else has it
        say(Zeroizing::new(text)).await?;
        at.store(HANDED_OVER, Ordering::Relaxed);
        let (login, note) = match who(forge, l, &value).await {
            Ok(l) => (Some(l), None),
            Err(why) => (None, Some(why)),
        };
        let _ = line(json!({"event": "who", "login": login, "note": note})).await;
        Ok(login)
    };
    let gone = async {
        let mut sink = [0u8; 256];
        while matches!(r.read(&mut sink).await, Ok(n) if n > 0) {}
    };
    let alive = async {
        loop {
            sleep(ALIVE).await;
            if let Err(gone) = line(json!({"event": "alive"})).await {
                return gone;
            }
        }
    };
    let done = tokio::select! {
        d = flow => d,
        () = gone => Err("who asked is gone".into()),
        why = alive => Err(why),
        _ = &mut turn.replaced => {
            let why = format!("another sign-in for {} was started", l.name);
            Err(why)
        }
    };
    let done = match (done, at.into_inner()) {
        // only whose it is was not said any more
        (Err(_), HANDED_OVER) => Ok(None),
        (Err(why), TOKEN) => Err(format!(
            "{why}; {} had issued a token, which could not be handed over: revoke it there",
            l.host
        )),
        (Err(why), ASKED) => Err(format!(
            "{why}. An unused token may be left: see the applications in your settings on {}",
            l.host
        )),
        (d, _) => d,
    };
    if let Err(why) = &done {
        // to nobody, if the client is gone
        let _ = line(json!({"event": "failed", "why": why})).await;
    }
    let _ = w.into_inner().shutdown().await;
    done
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::collections::VecDeque;
    use tokio::io::{AsyncBufReadExt, BufReader};

    /// Answers in order; keeps when it was asked what.
    struct Fake {
        answers: Mutex<VecDeque<Result<(u16, Value), String>>>,
        asked: Mutex<Vec<(u64, String)>>,
        t0: Instant,
    }

    impl Fake {
        fn new(answers: Vec<Result<(u16, Value), String>>) -> Fake {
            Fake {
                answers: Mutex::new(answers.into()),
                asked: Mutex::default(),
                t0: Instant::now(),
            }
        }

        fn at(&self) -> Vec<u64> {
            self.asked.lock().unwrap().iter().map(|a| a.0).collect()
        }
    }

    impl Forge for Fake {
        fn ask<'a>(&'a self, host: &'a str, path: &'a str, with: With<'a>) -> Replying<'a> {
            let form = match with {
                With::Form(f) => f,
                With::Token(_) => "token".into(),
            };
            let at = self.t0.elapsed().as_secs();
            self.asked
                .lock()
                .unwrap()
                .push((at, format!("{host}{path} {form}")));
            let Some(next) = self.answers.lock().unwrap().pop_front() else {
                return Box::pin(std::future::pending());
            };
            Box::pin(std::future::ready(next.map(|(status, v)| Reply {
                status,
                headers: HeaderMap::new(),
                body: Zeroizing::new(v.to_string().into_bytes()),
            })))
        }
    }

    fn login() -> Login {
        serde_json::from_value(json!({"name": "github", "host": "forge.example", "client_id": "test-id", "scopes": ["repo", "project", "security_events"]})).unwrap()
    }

    fn device() -> Value {
        json!({"device_code": "dc/1", "user_code": "ABCD-EFGH", "verification_uri": "https://forge.example/login/device", "expires_in": 900, "interval": 5})
    }

    fn err(e: &str) -> Result<(u16, Value), String> {
        Ok((200, json!({"error": e})))
    }

    async fn run_with(f: &Fake) -> (Result<(Secret, Vec<String>), String>, Vec<Value>) {
        let shown = Mutex::new(Vec::new());
        let r = sign_in(f, &login(), &AtomicU8::new(NO_TOKEN), async |v| {
            shown.lock().unwrap().push(v);
            Ok(())
        })
        .await;
        (r, shown.into_inner().unwrap())
    }

    #[tokio::test(start_paused = true)]
    async fn waits_as_long_as_it_is_told_to() {
        let f = Fake::new(vec![
            Ok((200, device())),
            err("authorization_pending"),
            err("slow_down"),
            Err("connect: timed out".into()),
            Ok((502, json!("bad gateway"))),
            Ok((200, json!({"error": "slow_down", "interval": 30}))),
            Ok((
                200,
                json!({"access_token": "gho_0123456789", "scope": "repo,project"}),
            )),
        ]);
        let (r, shown) = run_with(&f).await;
        let (value, scopes) = r.unwrap();
        assert_eq!(value.bytes(), b"gho_0123456789");
        assert_eq!(scopes, ["repo", "project"]);
        assert_eq!(f.at(), [0, 5, 10, 20, 30, 40, 70]);
        assert_eq!(shown.len(), 1);
        assert_eq!(
            (&shown[0]["code"], &shown[0]["scopes"]),
            (
                &json!("ABCD-EFGH"),
                &json!(["repo", "project", "security_events"])
            )
        );
        assert!(!shown[0].to_string().contains("dc/1"));
        let asked = f.asked.lock().unwrap();
        assert_eq!(
            asked[0].1,
            "forge.example/login/device/code client_id=test-id&scope=repo%20project%20security_events"
        );
        assert_eq!(
            asked[1].1,
            "forge.example/login/oauth/access_token client_id=test-id&device_code=dc%2F1&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ends_with_a_reason() {
        for (answers, why, shown) in [
            (
                vec![Ok((404, json!("Not Found")))],
                "no OAuth app with the client ID test-id",
                0,
            ),
            (
                vec![err("device_flow_disabled")],
                "device flow switched off",
                0,
            ),
            (
                vec![Ok((200, device())), err("access_denied")],
                "you refused it",
                1,
            ),
            (
                vec![Ok((200, device())), err("expired_token")],
                "not typed in time",
                1,
            ),
            (
                vec![Ok((200, device())), err("bad\u{1b}[31m")],
                "answered with an error",
                1,
            ),
            (
                vec![
                    Ok((200, device())),
                    Ok((200, json!({"access_token": "a b"}))),
                ],
                "no known form",
                1,
            ),
            (
                vec![Ok((200, json!("<html>")))],
                "nothing that belongs to a sign-in",
                0,
            ),
            (vec![Err("connect: refused".into())], "connect: refused", 0),
            (
                vec![Ok((200, device())), err("incorrect_device_code")],
                "An unused token may be left",
                1,
            ),
            (
                vec![
                    Ok((200, device())),
                    Ok((
                        200,
                        json!({"access_token": "ghu_0123456789", "expires_in": 28800}),
                    )),
                ],
                "one of a GitHub App",
                1,
            ),
        ] {
            let (r, s) = run_with(&Fake::new(answers)).await;
            let e = r.unwrap_err();
            assert!(e.contains(why) && !e.contains('\u{1b}'), "{why}: {e}");
            assert_eq!(s.len(), shown, "{why}");
        }
        // without end, but not beyond the time there is
        let mut answers = vec![Ok((200, device()))];
        answers.extend((0..300).map(|_| err("authorization_pending")));
        let f = Fake::new(answers);
        assert!(run_with(&f).await.0.unwrap_err().contains("in time"));
        assert_eq!(*f.at().last().unwrap(), 900);
        let mut answers = vec![Ok((200, device()))];
        answers.extend((0..9).map(|_| Err("connect: timed out".into())));
        let f = Fake::new(answers);
        assert_eq!(run_with(&f).await.0.unwrap_err(), "connect: timed out");
        assert_eq!(f.at().len(), 6);
    }

    #[tokio::test]
    async fn the_page_is_the_forges_own() {
        for (k, v) in [
            ("verification_uri", "http://forge.example/login/device"),
            (
                "verification_uri",
                "https://forge.example.evil.example/login",
            ),
            ("verification_uri", "https://forge.example@evil.example/"),
            ("verification_uri", "https://forge.example"),
            ("verification_uri", "https://forge.example:8443/login"),
            ("verification_uri", "https://forge.example/\u{1b}]8;;x"),
            (
                "verification_uri",
                "https://forge.example/login?next=https://evil.example",
            ),
            ("user_code", "AB\nCD"),
            ("user_code", "\u{202e}ABCD"),
            ("user_code", ""),
        ] {
            let mut d = device();
            d[k] = v.into();
            let (r, shown) = run_with(&Fake::new(vec![Ok((200, d))])).await;
            assert!(r.is_err() && shown.is_empty(), "{k} {v:?}");
        }
    }

    #[tokio::test]
    async fn says_whose_it_is() {
        let value = Secret::new(b"gho_0123456789".to_vec()).unwrap();
        for (host, asked) in [
            ("github.com", "api.github.com/user token"),
            ("x.ghe.com", "api.x.ghe.com/user token"),
            ("ghes.example", "ghes.example/api/v3/user token"),
        ] {
            let l = Login {
                host: host.into(),
                ..login()
            };
            let f = Fake::new(vec![Ok((200, json!({"login": "me-1"})))]);
            assert_eq!(who(&f, &l, &value).await.unwrap(), "me-1");
            assert_eq!(f.asked.lock().unwrap()[0].1, asked);
        }
        for a in [(401, json!({})), (200, json!({"login": "\u{1b}x"}))] {
            assert!(
                who(&Fake::new(vec![Ok(a)]), &login(), &value)
                    .await
                    .is_err()
            );
        }
    }

    #[test]
    fn one_at_a_time_for_a_name() {
        let all = Arc::new(Logins::default());
        let body = |k: &str, v: Value| {
            let mut b = json!({"name": "github", "host": "github.com", "client_id": "test-id", "scopes": ["repo"]});
            b[k] = v;
            b.to_string().into_bytes()
        };
        let code = |b: &[u8]| all.begin(b).map_or_else(|e| e.0, |_| 200);
        for (k, v, want) in [
            ("name", json!("github"), 200),
            ("name", json!("git hub"), 422),
            ("host", json!("GitHub.com"), 422),
            ("host", json!("api.github.com"), 422),
            ("host", json!("github.com/x"), 422),
            ("client_id", json!("a&b"), 422),
            ("client_id", json!(""), 422),
            ("scopes", json!([]), 422),
            ("scopes", json!(["repo project"]), 422),
            ("token", json!("x"), 400),
        ] {
            assert_eq!(code(&body(k, v.clone())), want, "{k} {v}");
        }
        let begin = |name: &str| {
            let t = all.begin(&body("name", json!(name)));
            t.unwrap_or_else(|_| panic!())
        };
        let mut first = begin("github");
        assert!(first.replaced.try_recv().is_err());
        let mut second = begin("github");
        assert!(first.replaced.try_recv().is_ok());
        // the end of the old one is not that of the new one
        drop(first);
        assert!(second.replaced.try_recv().is_err());
        assert_eq!(all.0.lock().unwrap().len(), 1);
        let others: Vec<_> = (1..MAX_LOGINS).map(|i| begin(&format!("n{i}"))).collect();
        assert_eq!(code(&body("name", json!("other"))), 429);
        drop(begin("github"));
        drop(second);
        assert_eq!(code(&body("name", json!("other"))), 200);
        drop(others);
        assert!(all.0.lock().unwrap().is_empty());
    }

    /// Lines until the end; the client goes away after `leave` of them.
    async fn told(f: &Fake, leave: usize) -> (Result<Option<String>, String>, Vec<Value>) {
        told_until(f, leave, LONGEST * 2).await
    }

    /// The same; another sign-in for the name comes after a while.
    async fn told_until(
        f: &Fake,
        leave: usize,
        other: Duration,
    ) -> (Result<Option<String>, String>, Vec<Value>) {
        let body = json!({"name": "github", "host": "forge.example", "client_id": "test-id", "scopes": ["repo"]});
        let body = body.to_string();
        let all = Arc::new(Logins::default());
        let begin = || {
            let t = all.begin(body.as_bytes());
            t.unwrap_or_else(|_| panic!())
        };
        let mut turn = begin();
        let (mine, theirs) = tokio::io::duplex(1 << 16);
        let client = async {
            let mut lines = BufReader::new(mine).lines();
            let mut got = Vec::new();
            while got.len() < leave {
                let Ok(Some(l)) = lines.next_line().await else {
                    break;
                };
                got.extend(serde_json::from_str::<Value>(&l).ok());
            }
            got
        };
        let both = async { tokio::join!(tell(&mut turn, f, theirs), client) };
        let another = async {
            sleep(other).await;
            let _it = begin();
            std::future::pending::<()>().await;
        };
        tokio::select! {
            r = both => r,
            () = another => unreachable!(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn what_may_be_left_of_one_that_was_cut_is_said() {
        let left =
            "An unused token may be left: see the applications in your settings on forge.example";
        let other = "another sign-in for github was started";
        let secs = Duration::from_secs;
        let pending = || vec![Ok((200, device())), err("authorization_pending")];
        // between two questions nothing can be left; the question at 10 s has no answer yet
        for (at, want) in [(7, other.to_string()), (12, format!("{other}. {left}"))] {
            let (done, lines) = told_until(&Fake::new(pending()), 99, secs(at)).await;
            assert_eq!(done.unwrap_err(), want);
            let last = lines.last().unwrap();
            assert_eq!(
                (&last["event"], &last["why"]),
                (&json!("failed"), &json!(want))
            );
        }
        // the client goes at the first `alive`, at 15 s, while the forge is asked
        let (done, _) = told(&Fake::new(pending()), 2).await;
        assert_eq!(done.unwrap_err(), format!("who asked is gone. {left}"));
        // an answer that was lost, and then no other
        let mut a = pending();
        a.extend((0..TRIES).map(|_| Err("connect: timed out".into())));
        let (done, lines) = told(&Fake::new(a), 99).await;
        assert_eq!(done.unwrap_err(), format!("connect: timed out. {left}"));
        assert_eq!(lines.last().unwrap()["event"], "failed");
        // a no is a no
        let mut a = pending();
        a.push(err("access_denied"));
        assert_eq!(
            told(&Fake::new(a), 99).await.0.unwrap_err(),
            refused(&login(), 200, "access_denied")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_that_was_not_handed_over_is_said() {
        /// Takes the page, and nothing after it.
        struct Full(usize);
        impl AsyncRead for Full {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Pending
            }
        }
        impl AsyncWrite for Full {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                b: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                if self.0 == 0 {
                    return std::task::Poll::Pending;
                }
                self.0 -= 1;
                std::task::Poll::Ready(Ok(b.len()))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }
        let token = json!({"access_token": "gho_0123456789", "scope": "repo"});
        let f = Fake::new(vec![Ok((200, device())), Ok((200, token))]);
        let all = Arc::new(Logins::default());
        let body = json!({"name": "github", "host": "forge.example", "client_id": "test-id", "scopes": ["repo"]});
        let mut turn = all
            .begin(body.to_string().as_bytes())
            .unwrap_or_else(|_| panic!());
        // the head and the page
        let done = tell(&mut turn, &f, Full(2)).await;
        assert_eq!(
            done.unwrap_err(),
            "who asked is gone; forge.example had issued a token, which could not be handed over: revoke it there"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_token_comes_before_whose_it_is() {
        let token = json!({"access_token": "gho_0123456789", "scope": "repo,gist"});
        let flow = || {
            let mut a = vec![Ok((200, device()))];
            a.extend((0..3).map(|_| err("authorization_pending")));
            a.push(Ok((200, token.clone())));
            a
        };
        let mut a = flow();
        a.push(Err("api: timed out".into()));
        let (done, lines) = told(&Fake::new(a), 99).await;
        assert_eq!(done, Ok(None));
        let events: Vec<_> = lines.iter().map(|l| l["event"].as_str().unwrap()).collect();
        assert_eq!(events, ["device", "alive", "value", "who"]);
        assert_eq!(lines[2]["extra_scopes"], json!(["gist"]));
        assert_eq!(lines[3]["note"], "api: timed out");
        // gone while the person looks at the page
        let (done, _) = told(&Fake::new(flow()), 1).await;
        assert_eq!(done.unwrap_err(), "who asked is gone");
    }

    #[test]
    fn scopes_that_are_a_part_of_others() {
        let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let asked = s(&["repo", "project", "security_events", "repo_deployment"]);
        assert!(not_in(&asked, &s(&["repo", "project"])).is_empty());
        assert_eq!(
            not_in(&asked, &s(&["project"])),
            ["repo", "security_events", "repo_deployment"]
        );
        assert_eq!(not_in(&s(&["repo", "gist"]), &asked), ["gist"]);
    }
}
