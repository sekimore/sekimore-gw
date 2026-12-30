//! The sign-in to a forge: OAuth's device flow (RFC 8628), for the token a secret of the rules is.
//!
//! A person starts it on the host (`POST /v1/logins`), and the answer goes on that connection, one
//! JSON object per line: `device` with the page to open and the code to type there, and then
//! `value` or `failed`. So only who started it sees the code and gets the token. Nothing a zone
//! sends starts one or shows in one. When the connection ends the flow does, and the token, if
//! there was one already, is gone. The gateway keeps none: it asks for it by name like for any
//! other secret (`events`).
//!
//! Which app signs in and what it asks for comes with the request, from the settings of the person
//! on the host. It is not in the rules of a project.

use std::collections::BTreeSet;
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Uri};
use sekimore_gw_core::normalize_host;
use sekimore_gw_dns::wire::Upstream;
use sekimore_gw_egress::judge;
use sekimore_gw_handler::full;
use sekimore_gw_records::{Kind, Records};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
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

/// The names being signed in for.
#[derive(Default)]
pub struct Logins(Mutex<BTreeSet<String>>);

/// One at a time for each name.
pub struct Turn {
    all: Arc<Logins>,
    pub login: Login,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut g = self.all.0.lock().unwrap_or_else(|p| p.into_inner());
        g.remove(&self.login.name);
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
        if g.contains(&l.name) {
            return refuse(409, format!("a sign-in for {} is under way", l.name));
        }
        if g.len() >= MAX_LOGINS {
            return refuse(429, format!("{MAX_LOGINS} sign-ins are under way"));
        }
        g.insert(l.name.clone());
        drop(g);
        Ok(Turn {
            all: self.clone(),
            login: l,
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
            let Some(ip) = judge::pick(&addrs, None, &filter) else {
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

/// The scopes asked for that the token does not have. The forge leaves out what another one has in
/// it.
fn missing(asked: &[String], granted: &[String]) -> Vec<String> {
    let has = |s: &String| {
        granted.contains(s)
            || (s == "security_events" || s.starts_with("repo:") || s == "public_repo")
                && granted.iter().any(|g| g == "repo")
    };
    asked.iter().filter(|s| !has(s)).cloned().collect()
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

/// Runs the flow. `show` gets the line with the page and the code.
async fn sign_in(
    forge: &dyn Forge,
    l: &Login,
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
        let asked = ask(forge, l, "/login/oauth/access_token", form.to_string());
        let said = match timeout_at(until, asked).await {
            Err(_) => return Err(late()),
            Ok(Err(Ok(why))) => return Err(why),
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
        match (said.error.as_str(), said.access_token) {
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

/// Signs in and tells the client, until that is done or the client is gone.
pub async fn run(turn: Turn, shared: &Shared, records: &Records, s: impl AsyncRead + AsyncWrite) {
    let (mut r, w) = tokio::io::split(s);
    let l = &turn.login;
    let w = tokio::sync::Mutex::new(w);
    let say = async |text: Zeroizing<String>| -> Result<(), String> {
        let mut w = w.lock().await;
        let gone = "who asked is gone".to_string();
        match timeout(WRITE_TIME, w.write_all(text.as_bytes())).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(gone),
        }
    };
    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
    let flow = async {
        say(Zeroizing::new(head.into())).await?;
        let show = async |v: Value| say(Zeroizing::new(format!("{v}\n"))).await;
        let (value, granted) = match sign_in(shared, l, show).await {
            Ok(v) => v,
            Err(why) => {
                say(Zeroizing::new(format!(
                    "{}\n",
                    json!({"event": "failed", "why": why})
                )))
                .await?;
                return Err(why);
            }
        };
        let (login, note) = match who(shared, l, &value).await {
            Ok(l) => (Some(l), None),
            Err(why) => (None, Some(why)),
        };
        // the value is not in a `Value`, whose parts are nobody's to overwrite
        let rest = json!({
            "name": l.name,
            "host": l.host,
            "login": login,
            "note": note,
            "scopes": granted,
            "missing_scopes": missing(&l.scopes, &granted),
        });
        let encoded = Zeroizing::new(STANDARD.encode(value.bytes()));
        let rest = rest.to_string();
        let line = format!(
            "{{\"event\":\"value\",\"value_base64\":\"{}\",{}\n",
            encoded.as_str(),
            rest.get(1..).unwrap_or_default()
        );
        say(Zeroizing::new(line)).await?;
        Ok(login)
    };
    let gone = async {
        let mut sink = [0u8; 256];
        while matches!(r.read(&mut sink).await, Ok(n) if n > 0) {}
    };
    let done = tokio::select! {
        d = flow => d,
        () = gone => Err("who asked is gone".into()),
    };
    let (what, detail) = match &done {
        Ok(login) => ("signed in", login.clone()),
        Err(why) => ("not signed in", Some(why.clone())),
    };
    let detail = detail.unwrap_or_default();
    info!("login name={} host={}: {what} {detail}", l.name, l.host);
    let kind = if done.is_ok() {
        Kind::Done
    } else {
        Kind::Refused
    };
    records.manage().push(kind, "login", || {
        json!({"name": l.name, "host": l.host, "client_id": l.client_id, "scopes": l.scopes, "result": what, "detail": detail})
    });
    let _ = w.into_inner().shutdown().await;
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::collections::VecDeque;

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
            let next = self.answers.lock().unwrap().pop_front().unwrap();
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
        let r = sign_in(f, &login(), async |v| {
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
        let first = all
            .begin(&body("name", json!("github")))
            .unwrap_or_else(|_| panic!());
        assert_eq!(code(&body("name", json!("github"))), 409);
        assert_eq!(code(&body("name", json!("other"))), 200);
        drop(first);
        assert_eq!(code(&body("name", json!("github"))), 200);
    }

    #[test]
    fn missing_scopes_are_those_nothing_has() {
        let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let asked = s(&["repo", "project", "security_events"]);
        assert!(missing(&asked, &s(&["repo", "project"])).is_empty());
        assert_eq!(
            missing(&asked, &s(&["project"])),
            ["repo", "security_events"]
        );
    }
}
