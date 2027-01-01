//! The API, and the relay's exit: a zone's TLS client, the gateway's `terminate`, and a provider
//! made of a TLS server that says what it got.
//!
//! The requests and answers of the providers are shaped from memory of their documentation and
//! SDKs, not recorded: the SigV4 headers a Python SDK (no `x-amz-content-sha256`) and a JavaScript
//! SDK (with it) send to Bedrock, the AWS event stream of InvokeModelWithResponseStream,
//! Anthropic's `x-api-key` and server-sent events, and OpenAI's `Authorization: Bearer` and its
//! error for a wrong key.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::RwLock;
use std::sync::atomic::AtomicU32;

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Method, Response};
use hyper_util::rt::TokioIo;
use sekimore_gw_config::rules::{self, Project, Settings};
use sekimore_gw_core::{AddressFilter, HandlerKind};
use sekimore_gw_dns::upstream::Resolver;
use sekimore_gw_egress::tls::{self, Ca};
use sekimore_gw_records::Records;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;

use super::*;
use crate::events::Events;
use crate::record::Conn;
use crate::secrets::{Memory, Secrets};
use crate::tenant;
use crate::terminate::To;

const AKID: &str = "AKIDREALEXAMPLE00001";
const SECRET: &str = "realSecret/EXAMPLE+0123456789abcdefghijkl";
const TOKEN: &str = "realSessionToken/EXAMPLE+0123456789abcdefghijkl==";
const ANTHROPIC: &str = "sk-ant-api03-REALVALUE-0123456789abcdef";
const OPENAI: &str = "sk-proj-REALVALUE-0123456789abcdef";
const RUNTIME: &str = "bedrock-runtime.us-east-1.amazonaws.com";
const CONTROL: &str = "bedrock.us-east-1.amazonaws.com";
const ARN: &str = "arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Ainference-profile%2Fus.anthropic.claude-sonnet-4-5-20250929-v1%3A0";
const RULES: &str = "allow_domains: [bedrock-runtime.us-east-1.amazonaws.com, bedrock.us-east-1.amazonaws.com, api.anthropic.com, api.openai.com, other.example]\n\
    model_credentials:\n  \
      bedrock: {to: [bedrock-runtime.us-east-1.amazonaws.com, bedrock.us-east-1.amazonaws.com], as: aws-sigv4}\n  \
      anthropic: {to: [api.anthropic.com], as: 'header:x-api-key'}\n  \
      openai: {to: [api.openai.com], as: bearer}\n";
const VALUES: [&str; 5] = [AKID, SECRET, TOKEN, ANTHROPIC, OPENAI];

fn rules(config: &str) -> TenantRules {
    let p = Project::read(config.as_bytes(), &[]).unwrap();
    let set = rules::effective(&p, &Settings::read(b"{}").unwrap(), "shop", false).unwrap();
    let models = p.models(false).unwrap();
    let mut handlers: BTreeMap<String, HandlerKind> = models
        .iter()
        .map(|b| (b.host.clone(), HandlerKind::Model))
        .collect();
    // a name the gateway judges that no credential is for
    handlers.insert("other.example".into(), HandlerKind::Forward);
    TenantRules {
        set,
        handlers,
        secrets: Secrets::default(),
        models,
        forges: vec![],
        git_signing: None,
        applied: None,
    }
}

/// What the provider got.
#[derive(Debug, Clone)]
struct Seen {
    host: String,
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// The whole body came
    whole: bool,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        let mut all = self.headers.iter().filter(|(k, _)| k == name);
        let one = all.next().map(|(_, v)| v.as_str());
        assert!(all.next().is_none(), "{name} twice");
        one
    }

    fn text(&self) -> String {
        format!("{:?} {}", self.headers, String::from_utf8_lossy(&self.body))
    }
}

struct Stage {
    state: Arc<State>,
    rt: Arc<Runtime>,
    port: u16,
    saw: Arc<Mutex<Vec<Seen>>>,
    /// Lets the provider send the second part of a stream
    go: Arc<Notify>,
    zone_tls: Arc<tokio_rustls::rustls::ClientConfig>,
    records: Records,
    dir: PathBuf,
    conns: std::sync::atomic::AtomicU64,
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

type Reply = Response<BoxBody<Bytes, Infallible>>;

fn reply(status: u16, headers: &[(&str, String)], body: impl Into<Bytes>) -> Reply {
    let mut r = Response::new(Full::new(body.into()).boxed());
    *r.status_mut() = StatusCode::from_u16(status).unwrap();
    for (k, v) in headers {
        r.headers_mut().append(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    r
}

/// SigV4 as the provider checks it: from the bytes it got and the real secret. Written apart
/// from `sigv4::sign`.
fn verified(s: &Seen) -> bool {
    let Some(auth) = s.header("authorization") else {
        return false;
    };
    let Some(said) = sigv4::parse(auth) else {
        return false;
    };
    let signed_headers = auth.split("SignedHeaders=").nth(1).unwrap();
    let signed_headers = signed_headers.split(',').next().unwrap();
    let mut canonical_headers = String::new();
    for n in signed_headers.split(';') {
        let v = match n {
            "host" => s.host.clone(),
            _ => s.header(n).unwrap_or_default().trim().to_string(),
        };
        canonical_headers += &format!("{n}:{v}\n");
    }
    let (path, query) = s.path.split_once('?').unwrap_or((&s.path, ""));
    let path: Vec<String> = path
        .split('/')
        .map(|seg| {
            seg.bytes()
                .map(|b| match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                        char::from(b).to_string()
                    }
                    _ => format!("%{b:02X}"),
                })
                .collect()
        })
        .collect();
    let body_hash = sigv4::hex(digest::digest(&digest::SHA256, &s.body).as_ref());
    let canonical = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{body_hash}",
        s.method,
        path.join("/"),
        sigv4::canonical_query(query),
    );
    let date = s.header("x-amz-date").unwrap_or_default();
    let scope = format!(
        "{}/{}/{}/aws4_request",
        said.date, said.region, said.service
    );
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
        sigv4::hex(digest::digest(&digest::SHA256, canonical.as_bytes()).as_ref())
    );
    let k = |key: &[u8], data: &str| {
        ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key),
            data.as_bytes(),
        )
    };
    let k1 = k(format!("AWS4{SECRET}").as_bytes(), said.date);
    let k2 = k(k1.as_ref(), said.region);
    let k3 = k(k2.as_ref(), said.service);
    let k4 = k(k3.as_ref(), "aws4_request");
    let sig = sigv4::hex(k(k4.as_ref(), &to_sign).as_ref());
    said.access_key_id == AKID && auth.ends_with(&format!("Signature={sig}"))
}

/// One frame of an AWS event stream, with made-up checksums: the gateway does not read them.
fn event_frame(payload: &str) -> Vec<u8> {
    let headers = b"\x0b:event-type\x07\x00\x05chunk";
    let total = 12 + headers.len() + payload.len() + 4;
    let mut f = Vec::new();
    f.extend_from_slice(&(total as u32).to_be_bytes());
    f.extend_from_slice(&(headers.len() as u32).to_be_bytes());
    f.extend_from_slice(&[0, 0, 0, 0]);
    f.extend_from_slice(headers);
    f.extend_from_slice(payload.as_bytes());
    f.extend_from_slice(&[0, 0, 0, 0]);
    f
}

async fn answer(
    host: String,
    r: Request<Incoming>,
    saw: Arc<Mutex<Vec<Seen>>>,
    go: Arc<Notify>,
) -> Result<Reply, Infallible> {
    let (parts, body) = r.into_parts();
    let got = body.collect().await;
    let whole = got.is_ok();
    let body = got.map(|c| c.to_bytes().to_vec()).unwrap_or_default();
    let seen = Seen {
        host,
        method: parts.method.to_string(),
        path: parts.uri.to_string(),
        headers: parts
            .headers
            .iter()
            .map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).into()))
            .collect(),
        body,
        whole,
    };
    saw.lock().unwrap().push(seen.clone());
    let path = seen.path.as_str();
    let streamed = |content_type: &str, first: Vec<u8>, second: Vec<u8>| {
        let (mut tx, rx) = http_body_util::channel::Channel::<Bytes, Infallible>::new(4);
        let go = go.clone();
        tokio::spawn(async move {
            let _ = tx.send_data(first.into()).await;
            go.notified().await;
            let _ = tx.send_data(second.into()).await;
        });
        let mut r = Response::new(rx.boxed());
        r.headers_mut()
            .insert("content-type", HeaderValue::from_str(content_type).unwrap());
        Ok(r)
    };
    if path.ends_with("/invoke-with-response-stream") {
        let (a, b) = (
            event_frame("{\"bytes\":\"AAAA\"}"),
            event_frame("{\"bytes\":\"BBBB\"}"),
        );
        return streamed("application/vnd.amazon.eventstream", a, b);
    }
    if path == "/v1/messages" && String::from_utf8_lossy(&seen.body).contains("\"stream\":true") {
        let a = "event: message_start\ndata: {\"type\":\"message_start\"}\n\n";
        let b = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        return streamed("text/event-stream", a.into(), b.into());
    }
    if path == "/v1/echo" || path == "/v1/echo?ok" {
        let said = seen.header("authorization").or(seen.header("x-api-key"));
        let said = said.unwrap_or_default().to_string();
        let body = format!(
            "{{\"error\":{{\"message\":\"Incorrect API key provided: {said}\",\"type\":\"invalid_request_error\",\"code\":\"invalid_api_key\"}}}}"
        );
        let status = if path.ends_with("?ok") { 200 } else { 401 };
        return Ok(reply(
            status,
            &[
                ("content-type", "application/json".into()),
                ("x-echo", said),
            ],
            body,
        ));
    }
    if seen.host.starts_with("bedrock") {
        let ok = verified(&seen);
        let status = if ok { 200 } else { 403 };
        return Ok(reply(status, &[("x-verified", ok.to_string())], "{}"));
    }
    Ok(reply(
        200,
        &[("content-type", "application/json".into())],
        "{}",
    ))
}

async fn provider(l: TcpListener, ca: Ca, saw: Arc<Mutex<Vec<Seen>>>, go: Arc<Notify>) {
    loop {
        let (s, _) = l.accept().await.unwrap();
        let tls = tokio_rustls::LazyConfigAcceptor::new(Default::default(), s);
        let Ok(hello) = tls.await else { continue };
        let name = hello.client_hello().server_name().unwrap().to_string();
        let Ok(s) = hello.into_stream(ca.server(&name).unwrap()).await else {
            continue;
        };
        let (saw, go) = (saw.clone(), go.clone());
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |r| {
                answer(name.clone(), r, saw.clone(), go.clone())
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(s), service)
                .await;
        });
    }
}

async fn stage(name: &str) -> Stage {
    let dir = std::env::temp_dir().join(format!("sekimore-gw-cred-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca = Ca::new("provider").unwrap();
    std::fs::write(dir.join("roots"), ca.pem()).unwrap();
    let records = crate::record::open(&sekimore_gw_config::Records {
        dir: dir.join("records"),
        stream_mib: 8,
        total_mib: 512,
    })
    .unwrap();
    let shared = Arc::new(tenant::Shared {
        room: sekimore_gw_forge_http::Room::new(0),
        way: watch::Sender::default(),
        resolver: RwLock::new(Arc::new(Resolver::new(vec![]))),
        // only here: the provider of the test is at a loopback address
        filter: watch::Sender::new(Arc::new(AddressFilter::new(&[]))),
        upstream_tls: RwLock::new(Arc::new(tls::client(&dir.join("roots")))),
        events: Arc::new(Events::default()),
        memory: Memory::for_test(),
        signer: Arc::default(),
        logins: Arc::default(),
    });
    let config = sekimore_gw_config::parse("mode: managed\n").unwrap();
    let state = State::for_test(config, shared.clone(), records.clone());
    let c = "mode: standalone\ntenants: [{name: a, mac: '02:00:5e:10:01:01', \
             address: 10.100.1.1/24, peer: {mac: '02:00:5e:10:01:02', address: 10.100.1.2}}]";
    let t = sekimore_gw_config::parse(c).unwrap().tenants.remove(0);
    let rt = Runtime::new(t, Some("i-1".into()), None, shared, records.tenant("a"));
    for h in [
        RUNTIME,
        CONTROL,
        "api.anthropic.com",
        "api.openai.com",
        "other.example",
    ] {
        rt.known_for_test(h, Ipv4Addr::LOCALHOST);
    }
    assert!(rt.set_rules(rules(RULES)));
    state
        .lock_tenants()
        .insert("a".into(), TenantState::Up(rt.clone()));
    let zone_roots = dir.join("zone-roots");
    std::fs::write(&zone_roots, rt.ca().unwrap().pem()).unwrap();
    let zone_tls = tls::client(&zone_roots).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (saw, go) = (Arc::default(), Arc::new(Notify::new()));
    tokio::spawn(provider(l, ca, Arc::clone(&saw), Arc::clone(&go)));
    Stage {
        state,
        rt,
        port,
        saw,
        go,
        zone_tls,
        records,
        dir,
        conns: 1.into(),
    }
}

impl Stage {
    async fn api(&self, method: &str, path: &str, body: Value) -> Result<Value, Refused> {
        let p: Vec<&str> = path.split('/').collect();
        let body = body.to_string().into_bytes();
        match (method, p.as_slice()) {
            ("GET", [t]) => list(&self.state, t),
            ("PUT", [t, n]) => put(&self.state, t, n, &body).await,
            ("DELETE", [t, n]) => clear(&self.state, t, n, &body).await,
            _ => panic!("{method} {path}"),
        }
    }

    async fn placeholders(&self, name: &str) -> Value {
        let all = self.api("GET", "a", json!({})).await.unwrap();
        let all = all["credentials"].as_array().unwrap().clone();
        let row = all.into_iter().find(|r| r["name"] == name).unwrap();
        row["placeholders"].clone()
    }

    async fn set_all(&self) {
        let soon = now_unix() + 3600;
        let sets = [
            (
                "bedrock",
                json!({"kind": "aws-sigv4", "region": "us-east-1", "access_key_id": AKID,
                       "secret_access_key": SECRET, "session_token": TOKEN}),
            ),
            ("anthropic", json!({"kind": "header", "value": ANTHROPIC})),
            ("openai", json!({"kind": "bearer", "token": OPENAI})),
        ];
        for (name, mut body) in sets {
            body["instance"] = "i-1".into();
            body["hosts"] = hosts_of(name);
            body["expires_unix"] = soon.into();
            let row = self.api("PUT", &format!("a/{name}"), body).await.unwrap();
            assert_eq!(row["state"], "set", "{row}");
        }
    }

    /// A request from the zone, over TLS to the gateway, which terminates it.
    async fn send(&self, host: &str, r: Request<Full<Bytes>>) -> Response<Incoming> {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let zone = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (gw, _) = l.accept().await.unwrap();
        let (rt, name, port) = (self.rt.clone(), host.to_string(), self.port);
        let n = self
            .conns
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tokio::spawn(async move {
            let rules = rt.rules();
            let reached = AtomicU32::new(0);
            let handler = rules.judged_by(&name).unwrap().unwrap();
            let to = To {
                name: &name,
                port,
                rule: None,
                handler,
                rules: &rules,
                reached: &reached,
            };
            let rec = Conn::new(rt.records.clone(), n);
            let closed = std::future::pending::<&'static str>();
            rt.terminate(gw, vec![], to, rec, |_| false, closed).await;
        });
        let tls = TlsConnector::from(self.zone_tls.clone());
        let server = ServerName::try_from(host.to_string()).unwrap();
        let tls = tls.connect(server, zone).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(conn);
        sender.send_request(r).await.unwrap()
    }

    fn seen(&self) -> Vec<Seen> {
        std::mem::take(&mut *self.saw.lock().unwrap())
    }

    /// The records of requests, which never have a value.
    fn recorded(&self) -> String {
        assert!(self.records.finish(Duration::from_secs(10)));
        let source = self.records.source_of("a").unwrap();
        let all = self
            .records
            .read(&source, "conn", 0, 1000)
            .unwrap()
            .unwrap();
        let text = serde_json::to_string(&all.records).unwrap();
        for v in VALUES {
            assert!(!text.contains(v), "{text}");
        }
        text
    }
}

/// The hosts the program on the host means each value for.
fn hosts_of(name: &str) -> Value {
    match name {
        "bedrock" => json!([RUNTIME, CONTROL]),
        "anthropic" => json!(["api.anthropic.com"]),
        _ => json!(["api.openai.com"]),
    }
}

fn request(method: Method, host: &str, path: &str) -> hyper::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(path)
        .header("host", host)
}

async fn text(r: Response<Incoming>) -> (u16, String) {
    let status = r.status().as_u16();
    let body = r.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// What the AWS SDK in the zone does with the placeholders: signs, as the Python SDK does (no
/// `x-amz-content-sha256`) or as the JavaScript SDK does (with it).
fn zone_signed(ph: &Value, path: &str, body: &[u8], with_hash: bool) -> Request<Full<Bytes>> {
    let s = |k: &str| ph[k].as_str().unwrap().to_string();
    let hash = sigv4::sha256_hex(body);
    let extra: Vec<(&str, &str)> = match with_hash {
        true => vec![("content-type", "application/json"), (AMZ_SHA256, &hash)],
        false => vec![("content-type", "application/json")],
    };
    let (akid, secret, token) = (
        s("access_key_id"),
        s("secret_access_key"),
        s("session_token"),
    );
    let signed = sigv4::sign(
        &sigv4::Request {
            method: "POST",
            host: RUNTIME,
            path,
            query: "",
            region: "us-east-1",
            service: "bedrock",
            payload_hash: &hash,
            headers: &extra,
        },
        &sigv4::Keys {
            access_key_id: akid.as_bytes(),
            secret_access_key: secret.as_bytes(),
            session_token: Some(token.as_bytes()),
        },
        now_unix(),
    );
    let mut r = request(Method::POST, RUNTIME, path)
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .header("x-amz-date", signed.amz_date)
        .header("x-amz-security-token", token)
        .header("authorization", signed.authorization.as_str());
    if with_hash {
        r = r.header(AMZ_SHA256, hash);
    }
    r.body(Full::new(Bytes::copy_from_slice(body))).unwrap()
}

const INVOKE_BODY: &[u8] = br#"{"anthropic_version":"bedrock-2023-05-31","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}"#;

#[tokio::test]
async fn bedrock_is_signed_again_with_the_real_credential() {
    let st = stage("sigv4").await;
    st.set_all().await;
    let ph = st.placeholders("bedrock").await;
    for with_hash in [false, true] {
        let path = format!("/model/{ARN}/invoke");
        let mut r = zone_signed(&ph, &path, INVOKE_BODY, with_hash);
        // not signed by the zone: AWS would read it as a parameter
        r.headers_mut()
            .insert("x-amz-client-context", HeaderValue::from_static("e30="));
        let r = st.send(RUNTIME, r).await;
        let verified = r.headers().get("x-verified").cloned();
        let (status, _) = text(r).await;
        assert_eq!(
            (status, verified.unwrap().to_str().unwrap()),
            (200, "true"),
            "hash={with_hash}"
        );
        let seen = st.seen().remove(0);
        assert_eq!(seen.path, path, "the path goes as the zone wrote it");
        assert_eq!(seen.body, INVOKE_BODY);
        assert_eq!(seen.header("x-amz-security-token"), Some(TOKEN));
        assert_eq!(seen.header(AMZ_SHA256).is_some(), with_hash);
        assert_eq!(seen.header("x-amz-client-context"), None);
        // framed as the zone framed it
        let len = INVOKE_BODY.len().to_string();
        assert_eq!(seen.header("content-length"), Some(len.as_str()));
        assert_eq!(seen.header("transfer-encoding"), None);
        assert!(seen.header("authorization").unwrap().contains(AKID));
        let all = seen.text();
        for p in ["access_key_id", "secret_access_key", "session_token"] {
            assert!(!all.contains(ph[p].as_str().unwrap()), "{p} in {all}");
        }
    }
    // the control plane: reading the lists, signed as the JavaScript SDK does, with the hash
    let empty = sigv4::sha256_hex(b"");
    let r = request(
        Method::GET,
        CONTROL,
        "/foundation-models?byProvider=anthropic",
    );
    let s = |k: &str| ph[k].as_str().unwrap().to_string();
    let signed = sigv4::sign(
        &sigv4::Request {
            method: "GET",
            host: CONTROL,
            path: "/foundation-models",
            query: "byProvider=anthropic",
            region: "us-east-1",
            service: "bedrock",
            payload_hash: &empty,
            headers: &[(AMZ_SHA256, &empty)],
        },
        &sigv4::Keys {
            access_key_id: s("access_key_id").as_bytes(),
            secret_access_key: s("secret_access_key").as_bytes(),
            session_token: Some(s("session_token").as_bytes()),
        },
        now_unix(),
    );
    let r = r
        .header("x-amz-date", signed.amz_date)
        .header("x-amz-security-token", s("session_token"))
        .header(AMZ_SHA256, &empty)
        .header("authorization", signed.authorization.as_str())
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, _) = text(st.send(CONTROL, r).await).await;
    assert_eq!(status, 200);
    let seen = st.seen().remove(0);
    assert_eq!(seen.method, "GET");
    assert_eq!(seen.header("transfer-encoding"), None);
    assert_eq!(seen.header(AMZ_SHA256), Some(empty.as_str()));
    st.recorded();
}

#[tokio::test]
async fn a_body_that_is_not_what_its_hash_says_never_arrives_whole() {
    let st = stage("hash").await;
    st.set_all().await;
    let ph = st.placeholders("bedrock").await;
    let mut r = zone_signed(&ph, "/model/x/invoke", INVOKE_BODY, true);
    *r.body_mut() = Full::new(Bytes::from_static(b"{\"other\":1}"));
    r.headers_mut().remove("content-length");
    let (status, why) = text(st.send(RUNTIME, r).await).await;
    assert_eq!(status, 502, "{why}");
    let seen = st.seen();
    assert!(seen.iter().all(|s| !s.whole), "{seen:?}");
}

#[tokio::test]
async fn at_bedrock_only_model_calls_signed_with_the_placeholder_pass() {
    let st = stage("bedrock-refusals").await;
    st.set_all().await;
    let ph = st.placeholders("bedrock").await;
    // not model calls, however they are written
    for (path, status) in [
        ("/async-invoke", 403),
        ("/guardrail/g1/version/1/apply", 403),
        ("/model/x/invoke/../../guardrail/g1/version/1/apply", 400),
        ("/model/x%2F..%2F..%2Fasync-invoke/invoke", 400),
        ("/model/x/Invoke", 403),
        ("/openai/v1/chat/completions", 403),
    ] {
        let r = zone_signed(&ph, path, b"{}", false);
        let (got, why) = text(st.send(RUNTIME, r).await).await;
        assert_eq!(got, status, "{path}: {why}");
    }
    // another credential, a presigned URL, another region, another session token
    let mut other = ph.clone();
    other["access_key_id"] = "AKIDOTHERACCOUNT0001".into();
    let r = zone_signed(&other, "/model/x/invoke", b"{}", false);
    let (status, why) = text(st.send(RUNTIME, r).await).await;
    assert_eq!(status, 403);
    assert!(
        why.contains("signed with the placeholder of bedrock"),
        "{why}"
    );
    let mut r = zone_signed(&ph, "/model/x/invoke", b"{}", false);
    *r.uri_mut() = "/model/x/invoke?X-Amz-%53ignature=1".parse().unwrap();
    let (status, why) = text(st.send(RUNTIME, r).await).await;
    assert_eq!(status, 403, "{why}");
    let mut r = zone_signed(&ph, "/model/x/invoke", b"{}", false);
    r.headers_mut().insert(
        "x-amz-security-token",
        HeaderValue::from_static("zones-own-token-123"),
    );
    let (status, _) = text(st.send(RUNTIME, r).await).await;
    assert_eq!(status, 403);
    let r = request(Method::POST, RUNTIME, "/model/x/invoke")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, _) = text(st.send(RUNTIME, r).await).await;
    assert_eq!(status, 403);
    assert!(st.seen().is_empty(), "nothing went out");
    // the operations, on the wire: the judge refuses POST at the control plane
    let r = request(Method::POST, CONTROL, "/guardrails")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, _) = text(st.send(CONTROL, r).await).await;
    assert_eq!(status, 403);
    st.recorded();
}

#[tokio::test]
async fn a_stream_of_events_passes_as_it_comes() {
    let st = stage("stream").await;
    st.set_all().await;
    let ph = st.placeholders("bedrock").await;
    let r = zone_signed(
        &ph,
        "/model/x/invoke-with-response-stream",
        INVOKE_BODY,
        false,
    );
    let r = st.send(RUNTIME, r).await;
    assert_eq!(r.status(), 200);
    let mut body = r.into_body();
    let first = tokio::time::timeout(Duration::from_secs(5), body.frame()).await;
    let first = first
        .expect("the first event before the stream ends")
        .unwrap()
        .unwrap();
    assert_eq!(
        first.into_data().unwrap(),
        event_frame("{\"bytes\":\"AAAA\"}")
    );
    st.go.notify_one();
    let rest = body.collect().await.unwrap().to_bytes();
    assert_eq!(rest, event_frame("{\"bytes\":\"BBBB\"}"));
    // server-sent events of Anthropic
    let p = st.placeholders("anthropic").await;
    let r = request(Method::POST, "api.anthropic.com", "/v1/messages")
        .header("x-api-key", p["token"].as_str().unwrap())
        .header("anthropic-version", "2023-06-01")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from_static(
            br#"{"model":"claude-sonnet-4-5","max_tokens":64,"stream":true,"messages":[]}"#,
        )))
        .unwrap();
    let mut body = st.send("api.anthropic.com", r).await.into_body();
    let first = tokio::time::timeout(Duration::from_secs(5), body.frame()).await;
    let first = first
        .expect("the first event before the stream ends")
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(first.data_ref().unwrap()).starts_with("event: message_start"));
    st.go.notify_one();
    body.collect().await.unwrap();
}

#[tokio::test]
async fn a_header_or_a_bearer_placeholder_is_replaced_at_its_host_only() {
    let st = stage("tokens").await;
    st.set_all().await;
    let anthropic = st.placeholders("anthropic").await["token"]
        .as_str()
        .unwrap()
        .to_string();
    let openai = st.placeholders("openai").await["token"]
        .as_str()
        .unwrap()
        .to_string();
    let r = request(Method::POST, "api.anthropic.com", "/v1/messages")
        .header("x-api-key", &anthropic)
        .header("anthropic-version", "2023-06-01")
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    assert_eq!(text(st.send("api.anthropic.com", r).await).await.0, 200);
    let seen = st.seen().remove(0);
    assert_eq!(seen.header("x-api-key"), Some(ANTHROPIC));
    assert_eq!(seen.header("accept-encoding"), Some("identity"));
    let r = request(Method::POST, "api.openai.com", "/v1/responses")
        .header("authorization", format!("Bearer {openai}"))
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    assert_eq!(text(st.send("api.openai.com", r).await).await.0, 200);
    let seen = st.seen().remove(0);
    assert_eq!(
        seen.header("authorization"),
        Some(&*format!("Bearer {OPENAI}"))
    );
    // the zone's own credential goes as it is: a sign-in in the container
    let r = request(Method::POST, "api.anthropic.com", "/v1/messages")
        .header("authorization", "Bearer sk-ant-oat01-zones-own")
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    assert_eq!(text(st.send("api.anthropic.com", r).await).await.0, 200);
    let seen = st.seen().remove(0);
    assert_eq!(
        seen.header("authorization"),
        Some("Bearer sk-ant-oat01-zones-own")
    );
    assert_eq!(seen.header("x-api-key"), None);
    // a placeholder with more around it, or twice
    for v in [format!("x{anthropic}"), format!("{anthropic} ")] {
        let r = request(Method::POST, "api.anthropic.com", "/v1/messages")
            .header("x-api-key", v.trim_end_matches(' '))
            .header("x-api-key", &anthropic)
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(text(st.send("api.anthropic.com", r).await).await.0, 403);
    }
    // the wrong host: another provider, and a host no credential is for
    for (host, header, value) in [
        ("api.openai.com", "x-api-key", anthropic.clone()),
        ("other.example", "authorization", format!("Bearer {openai}")),
        ("api.anthropic.com", "x-other", openai.clone()),
    ] {
        let r = request(Method::POST, host, "/v1/messages")
            .header(header, &value)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, why) = text(st.send(host, r).await).await;
        assert_eq!(status, 403, "{host}: {why}");
        assert!(why.contains("placeholder of the credential"), "{why}");
        assert!(!why.contains(&value));
    }
    let r = request(Method::GET, "other.example", &format!("/?key={anthropic}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(text(st.send("other.example", r).await).await.0, 403);
    assert!(st.seen().is_empty(), "nothing went out");
    let recorded = st.recorded();
    assert!(
        recorded.contains("placeholder of the credential"),
        "{recorded}"
    );
}

#[tokio::test]
async fn the_value_does_not_come_back_in_an_answer() {
    let st = stage("echo").await;
    st.set_all().await;
    let openai = st.placeholders("openai").await["token"]
        .as_str()
        .unwrap()
        .to_string();
    // an error, and a successful answer that is not a stream of events
    for (path, want) in [("/v1/echo", 401), ("/v1/echo?ok", 200)] {
        let r = request(Method::POST, "api.openai.com", path)
            .header("authorization", format!("Bearer {openai}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let r = st.send("api.openai.com", r).await;
        let echo = r
            .headers()
            .get("x-echo")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let (status, body) = text(r).await;
        assert_eq!(status, want);
        assert!(
            !body.contains(OPENAI) && !echo.contains(OPENAI),
            "{echo} {body}"
        );
        assert!(body.contains("[redacted by the gateway]"), "{body}");
    }
}

#[tokio::test]
async fn past_its_expiry_nothing_is_sent() {
    let st = stage("expiry").await;
    st.set_all().await;
    let anthropic = st.placeholders("anthropic").await["token"]
        .as_str()
        .unwrap()
        .to_string();
    let ph = st.placeholders("bedrock").await;
    for slot in st.rt.credentials.lock().values_mut() {
        if let Some(v) = slot.value.as_mut() {
            v.expires_unix = now_unix() - 1;
        }
    }
    let r = request(Method::POST, "api.anthropic.com", "/v1/messages")
        .header("x-api-key", &anthropic)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, why) = text(st.send("api.anthropic.com", r).await).await;
    assert_eq!(status, 403);
    assert!(why.contains("the credential anthropic expired at"), "{why}");
    assert!(why.contains("Nothing was sent"), "{why}");
    let r = zone_signed(&ph, "/model/x/invoke", b"{}", false);
    let (status, why) = text(st.send(RUNTIME, r).await).await;
    assert_eq!(status, 403);
    assert!(why.contains("the credential bedrock expired"), "{why}");
    assert!(st.seen().is_empty());
    let all = st.api("GET", "a", json!({})).await.unwrap();
    assert!(
        all["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["state"] == "expired")
    );
    // renewed with the same call; the placeholders stay
    st.set_all().await;
    assert_eq!(
        st.placeholders("anthropic").await["token"],
        anthropic.as_str()
    );
    let r = request(Method::POST, "api.anthropic.com", "/v1/messages")
        .header("x-api-key", &anthropic)
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(text(st.send("api.anthropic.com", r).await).await.0, 200);
}

#[tokio::test]
async fn the_api_sets_renews_and_clears_and_shows_no_value() {
    let st = stage("api").await;
    let soon = now_unix() + 60;
    let all = st.api("GET", "a", json!({})).await.unwrap();
    let rows = all["credentials"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r["state"] == "missing"), "{all}");
    assert_eq!(rows[0]["hosts"], json!([RUNTIME, CONTROL]));
    assert_eq!(rows[0]["region"], "us-east-1");
    assert_eq!(rows[1]["header"], "x-api-key");
    let ph = rows[0]["placeholders"].clone();
    assert!(ph["access_key_id"].as_str().unwrap().starts_with("ASIA"));
    let token =
        |v: Value| json!({"instance": "i-1", "kind": "header", "expires_unix": soon, "value": v});
    // refusals, none of which says the value
    for (path, body, code, why) in [
        (
            "a/anthropic",
            json!({"instance": "i-0", "kind": "header", "expires_unix": soon, "value": ANTHROPIC}),
            409,
            "another instance",
        ),
        ("b/anthropic", token(ANTHROPIC.into()), 404, "no tenant b"),
        (
            "a/nothing",
            token(ANTHROPIC.into()),
            404,
            "no model credential nothing",
        ),
        ("a/Bad", token(ANTHROPIC.into()), 400, "not a name"),
        (
            "a/anthropic",
            json!({"instance": "i-1", "kind": "bearer", "expires_unix": soon, "token": ANTHROPIC}),
            422,
            "of the kind header",
        ),
        (
            "a/anthropic",
            json!({"instance": "i-1", "kind": "header", "expires_unix": now_unix() - 1, "value": ANTHROPIC}),
            422,
            "expires_unix",
        ),
        (
            "a/anthropic",
            json!({"instance": "i-1", "kind": "header", "expires_unix": soon + MAX_LIFETIME, "value": ANTHROPIC}),
            422,
            "expires_unix",
        ),
        (
            "a/anthropic",
            json!({"instance": "i-1", "kind": "header", "expires_unix": soon, "value": ANTHROPIC, "header": "authorization"}),
            422,
            "header: the rules have x-api-key",
        ),
        (
            "a/anthropic",
            json!({"instance": "i-1", "kind": "header", "expires_unix": soon, "value": ANTHROPIC, "token": ANTHROPIC}),
            400,
            "token: not for the kind header",
        ),
        (
            "a/anthropic",
            token(format!("{ANTHROPIC}\"%").into()),
            400,
            "value: a secret is",
        ),
        (
            "a/anthropic",
            token(json!({"v": ANTHROPIC})),
            400,
            "body: not as documented",
        ),
        (
            "a/anthropic",
            token(json!(1234567890123456u64)),
            400,
            "body: not as documented",
        ),
        (
            "a/anthropic",
            json!({"instance": "i-1", "kind": "header", "expires_unix": soon, "value": ANTHROPIC, "extra": ANTHROPIC}),
            400,
            "body: not as documented",
        ),
        (
            "a/bedrock",
            json!({"instance": "i-1", "kind": "aws-sigv4", "expires_unix": soon, "region": "eu-west-1", "access_key_id": AKID, "secret_access_key": SECRET}),
            422,
            "region: the rules have us-east-1",
        ),
        (
            "a/bedrock",
            json!({"instance": "i-1", "kind": "aws-sigv4", "expires_unix": soon, "region": "us-east-1", "access_key_id": AKID}),
            400,
            "secret_access_key: missing",
        ),
        // the hosts the value is meant for: those of the rules, all and no other
        (
            "a/anthropic",
            json!({"instance": "i-1", "kind": "header", "expires_unix": soon, "value": ANTHROPIC, "hosts": ["api.anthropic.com", "api.openai.com"]}),
            422,
            "hosts: the rules in force send anthropic to api.anthropic.com,",
        ),
        (
            "a/anthropic",
            json!({"instance": "i-1", "kind": "header", "expires_unix": soon, "value": ANTHROPIC, "hosts": ["api.anthropic.com.example"]}),
            422,
            "hosts:",
        ),
        (
            "a/bedrock",
            json!({"instance": "i-1", "kind": "aws-sigv4", "expires_unix": soon, "region": "us-east-1", "access_key_id": AKID, "secret_access_key": SECRET, "hosts": [RUNTIME]}),
            422,
            "hosts:",
        ),
        (
            "a/anthropic",
            json!({"instance": "i-1", "kind": "header", "expires_unix": soon, "value": ANTHROPIC, "hosts": []}),
            422,
            "hosts:",
        ),
        (
            "a/anthropic",
            json!({"instance": "i-1", "kind": "header", "expires_unix": soon, "value": ANTHROPIC, "hosts": null}),
            400,
            "body: not as documented",
        ),
    ] {
        // the right hosts where the row is not about them; null: none at all
        let mut body = body;
        let name = path.split('/').nth(1).unwrap_or_default();
        match body.get("hosts") {
            None => body["hosts"] = hosts_of(name),
            Some(Value::Null) => {
                body.as_object_mut().unwrap().remove("hosts");
            }
            Some(_) => {}
        }
        let Err(Refused(got, said)) = st.api("PUT", path, body.clone()).await else {
            panic!("{path} {body}: taken");
        };
        assert_eq!(got, code, "{path} {body}: {said}");
        assert!(said.contains(why), "{path} {body}: {said}");
        for v in VALUES {
            assert!(!said.contains(v), "{said}");
        }
        assert!(!said.contains("1234567890123456"), "{said}");
    }
    st.set_all().await;
    let shown = st.api("GET", "a", json!({})).await.unwrap().to_string();
    for v in VALUES {
        assert!(!shown.contains(v), "{shown}");
    }
    assert_eq!(
        st.placeholders("bedrock").await,
        ph,
        "the placeholders stay"
    );
    // a session token is not needed
    let body = json!({"instance": "i-1", "kind": "aws-sigv4", "expires_unix": soon, "region": "us-east-1",
                      "access_key_id": AKID, "secret_access_key": SECRET, "hosts": [CONTROL, RUNTIME]});
    assert_eq!(
        st.api("PUT", "a/bedrock", body).await.unwrap()["state"],
        "set"
    );
    let cleared = st
        .api("DELETE", "a/anthropic", json!({"instance": "i-1"}))
        .await
        .unwrap();
    assert_eq!(cleared["state"], "missing");
    let Err(Refused(409, _)) = st
        .api("DELETE", "a/anthropic", json!({"instance": "i-0"}))
        .await
    else {
        panic!("cleared for another instance");
    };
    let anthropic = st.placeholders("anthropic").await["token"]
        .as_str()
        .unwrap()
        .to_string();
    let r = request(Method::POST, "api.anthropic.com", "/v1/messages")
        .header("x-api-key", &anthropic)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, why) = text(st.send("api.anthropic.com", r).await).await;
    assert_eq!(status, 403);
    assert!(
        why.contains("has not given the credential anthropic"),
        "{why}"
    );
    assert!(st.seen().is_empty());
}

#[tokio::test]
async fn values_go_with_the_tenant_and_with_rules_that_do_not_have_them() {
    let st = stage("lifetime").await;
    st.set_all().await;
    let had = st.placeholders("anthropic").await;
    // other rules, the same credentials: kept
    assert!(st.rt.set_rules(rules(RULES)));
    let all = st.api("GET", "a", json!({})).await.unwrap();
    assert!(
        all["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["state"] == "set")
    );
    assert_eq!(st.placeholders("anthropic").await, had);
    // anthropic gone, openai of another kind
    let fewer = RULES
        .replace(
            "  anthropic: {to: [api.anthropic.com], as: 'header:x-api-key'}\n",
            "",
        )
        .replace("as: bearer", "as: 'header:x-key'");
    assert!(st.rt.set_rules(rules(&fewer)));
    let all = st.api("GET", "a", json!({})).await.unwrap();
    let rows = all["credentials"].as_array().unwrap();
    let states: Vec<(&str, &str)> = rows
        .iter()
        .map(|r| (r["name"].as_str().unwrap(), r["state"].as_str().unwrap()))
        .collect();
    assert_eq!(states, [("bedrock", "set"), ("openai", "missing")]);
    assert!(!st.rt.credentials.lock().contains_key("anthropic"));
    st.rt.stop();
    assert!(st.rt.credentials.lock().is_empty());
}

/// Rules approved later must not send a value to a host it was not given for: the key of one
/// provider to another, or to a host of anyone's.
#[tokio::test]
async fn rules_that_send_a_credential_elsewhere_drop_its_value() {
    let st = stage("moved").await;
    st.set_all().await;
    let anthropic = st.placeholders("anthropic").await["token"]
        .as_str()
        .unwrap()
        .to_string();
    let moved = RULES
        .replace(
            "anthropic: {to: [api.anthropic.com]",
            "anthropic: {to: [api.openai.com]",
        )
        .replace("  openai: {to: [api.openai.com], as: bearer}\n", "");
    let added = RULES.replace(
        "anthropic: {to: [api.anthropic.com]",
        "anthropic: {to: [api.anthropic.com, other.example]",
    );
    for (rules_now, host) in [(&moved, "api.openai.com"), (&added, "other.example")] {
        assert!(st.rt.set_rules(rules(RULES)));
        st.set_all().await;
        let mut r = rules(rules_now);
        r.handlers.insert(host.into(), HandlerKind::Model);
        assert!(st.rt.set_rules(r));
        let all = st.api("GET", "a", json!({})).await.unwrap();
        let row = all["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "anthropic")
            .unwrap()
            .clone();
        assert_eq!(row["state"], "missing", "{row}");
        let r = request(Method::POST, host, "/v1/messages")
            .header("x-api-key", &anthropic)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, why) = text(st.send(host, r).await).await;
        assert_eq!(status, 403, "{host}: {why}");
        assert!(
            why.contains("has not given the credential anthropic"),
            "{why}"
        );
        assert!(st.seen().is_empty(), "{host}: something went out");
        // given again for the new hosts: the host means it for them
        let mut body = json!({"instance": "i-1", "kind": "header", "value": ANTHROPIC,
                              "expires_unix": now_unix() + 60, "hosts": ["api.anthropic.com"]});
        let Err(Refused(422, why)) = st.api("PUT", "a/anthropic", body.clone()).await else {
            panic!("taken for hosts the rules do not have");
        };
        assert!(why.contains("hosts:"), "{why}");
        body["hosts"] = row["hosts"].clone();
        assert_eq!(
            st.api("PUT", "a/anthropic", body).await.unwrap()["state"],
            "set"
        );
    }
    st.recorded();
}

#[test]
fn a_placeholder_in_plain_http_is_refused() {
    let c = Credentials::default();
    let b = ModelBinding {
        name: "anthropic".into(),
        host: "api.anthropic.com".into(),
        kind: Kind::Header("x-api-key".into()),
        to: vec!["api.anthropic.com".into()],
    };
    let Placeholders::Token(p) = c.placeholders(&b).unwrap() else {
        panic!()
    };
    let head = format!("POST /v1/messages HTTP/1.1\r\nHost: x.example\r\nx-api-key: {p}\r\n\r\n");
    let why = c.in_plain(head.as_bytes()).unwrap();
    assert!(why.contains("anthropic") && !why.contains(&p), "{why}");
    assert!(
        c.in_plain(b"GET / HTTP/1.1\r\nHost: x.example\r\n\r\n")
            .is_none()
    );
}

#[test]
fn presigned_queries_however_written() {
    for q in [
        "X-Amz-Signature=1",
        "a=1&x-amz-credential=2",
        "X-Amz-%53ignature=1",
        "%58-amz-date=1",
    ] {
        assert!(presigned(q), "{q}");
    }
    for q in ["", "maxResults=10", "byProvider=anthropic&x=1"] {
        assert!(!presigned(q), "{q}");
    }
}
