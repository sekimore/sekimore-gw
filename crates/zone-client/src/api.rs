//! One request to the gateway. The client knows no rule and no secret: the gateway judges every
//! request by the wire it comes in on.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HOST, LINK};
use http::{Method, Request};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::crypto::ring;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use sekimore_gw_dns::upstream::{Resolver, resolv_conf_servers};
use sekimore_gw_dns::wire::Upstream;
use serde_json::{Map, Value, json};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// The gateway itself reads no more.
const MAX_ANSWER: usize = 65 << 20;
/// A little more than the gateway gives the forge.
const MAX_TIME: Duration = Duration::from_secs(130);
/// And with a command that says that it takes longer. A service does not decide how long an AI waits.
const LONGEST: Duration = Duration::from_secs(15 * 60);
const CONNECT_TIME: Duration = Duration::from_secs(20);

/// Exit codes, as those of the 0.3 gateway's command.
pub const FAILED: i32 = 1;
pub const USAGE: i32 = 2;

/// Why a command ends early.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Fail {
    pub code: i32,
    pub why: String,
    /// The gateway or the service said it, with this status. 0: it is the client's own
    pub status: u16,
    /// A rule or a check of the gateway refused it
    pub refused: bool,
    /// The forge failed at it: a change can have been made all the same
    pub unsure: bool,
    /// The two are of different versions
    pub other_version: bool,
}

pub fn fail<T>(code: i32, why: impl Into<String>) -> Result<T, Fail> {
    Err(Fail {
        code,
        why: why.into(),
        ..Fail::default()
    })
}

/// Where things are. In a zone always [`Place::default`]: nothing of it comes from the
/// environment or the command line.
pub struct Place {
    /// The files the gateway gave the container
    pub folder: PathBuf,
    pub resolv_conf: PathBuf,
    /// For tests: no name is looked up
    pub address: Option<SocketAddr>,
}

impl Default for Place {
    fn default() -> Self {
        Place {
            folder: "/opt/sekimore/gateway".into(),
            resolv_conf: "/etc/resolv.conf".into(),
            address: None,
        }
    }
}

/// A service of the gateway, the first word of a command line.
#[derive(Debug, Clone)]
pub struct Service {
    pub name: String,
    host: String,
    /// Path of its base address, without a slash at the end
    path: String,
}

/// The services the approved rules have for this zone, from the gateway's files.
pub fn services(place: &Place) -> Result<Vec<Service>, Fail> {
    let file = place.folder.join("services.json");
    let bad = |why: &str| {
        let why = format!(
            "{}: {why}. The gateway's files are not in this container, or the approved rules have no service for it. A person has to look at it",
            file.display()
        );
        fail(FAILED, why)
    };
    let text = match std::fs::read(&file) {
        Ok(t) => t,
        Err(e) => return bad(&e.to_string()),
    };
    let v: Value = serde_json::from_slice(&text).unwrap_or(Value::Null);
    let all: Option<Vec<Service>> = v["services"].as_array().and_then(|a| {
        let one = |s: &Value| {
            let (host, path) = s["url"]
                .as_str()?
                .strip_prefix("https://")?
                .split_once('/')?;
            Some(Service {
                name: s["name"].as_str()?.into(),
                host: host.into(),
                path: format!("/{}", path.trim_end_matches('/')),
            })
        };
        a.iter().map(one).collect()
    });
    match all {
        Some(a) if v["format"] == 1 && !a.is_empty() => Ok(a),
        Some(_) if v["format"] == 1 => bad("no service in it"),
        _ => bad("it cannot be read"),
    }
}

#[derive(Debug)]
pub struct Answer {
    pub body: Bytes,
    /// `page` or `after` and its value: what asks for the next page
    pub next: Option<(String, String)>,
    /// Of a change: when it cannot be read, nobody knows whether it was made
    writes: bool,
}

impl Answer {
    pub fn json(&self) -> Result<Value, Fail> {
        if self.body.is_empty() {
            return Ok(Value::Null);
        }
        let doubt = if self.writes { MAYBE_DONE } else { "" };
        serde_json::from_slice(&self.body).or_else(|_| {
            let why = format!("the answer cannot be read: it is not JSON{doubt}");
            fail(FAILED, why)
        })
    }
}

/// How far a request got when it failed.
enum Broken {
    NotSent(String),
    Sent(String),
}

pub async fn describe(place: &Place, service: &Service) -> Result<Value, Fail> {
    match send(place, service, Method::GET, "/operations", None, MAX_TIME).await {
        Ok((status, body, _)) => judge(status, body, None)?.json(),
        Err(Broken::NotSent(e) | Broken::Sent(e)) => fail(FAILED, e),
    }
}

pub const MAYBE_DONE: &str = ". It may have been carried out: look before you send it again";

/// How a command is called.
#[derive(Clone, Copy)]
pub struct Way {
    /// It changes something, so an answer that is lost is no "failed"
    pub writes: bool,
    /// Seconds it can take, as the service says
    pub takes: Option<u64>,
}

fn patience(takes: Option<u64>) -> Duration {
    let takes = Duration::from_secs(takes.unwrap_or(0).saturating_add(10));
    takes.clamp(MAX_TIME, LONGEST)
}

/// Does an operation. `writes`: it changes something, so an answer that is lost is no "failed".
pub async fn call(
    place: &Place,
    service: &Service,
    operation: &str,
    way: Way,
    args: &Map<String, Value>,
    target: Option<&str>,
) -> Result<Answer, Fail> {
    let mut body = json!({"args": args});
    if let Some(t) = target {
        body["target"] = t.into();
    }
    let path = format!("/operations/{operation}");
    let writes = way.writes;
    let body = Some(body.to_string());
    match send(
        place,
        service,
        Method::POST,
        &path,
        body,
        patience(way.takes),
    )
    .await
    {
        Ok((status, body, next)) => match judge(status, body, next) {
            Ok(a) => Ok(Answer { writes, ..a }),
            Err(mut e) => {
                if writes && e.unsure && !e.why.contains("may have been carried out") {
                    e.why += MAYBE_DONE;
                }
                Err(e)
            }
        },
        Err(Broken::Sent(e)) if writes => fail(FAILED, format!("{e}{MAYBE_DONE}")),
        Err(Broken::NotSent(e) | Broken::Sent(e)) => fail(FAILED, e),
    }
}

/// Kinds of a 403 that say that the rules, or a check of the gateway, do not permit it.
const REFUSALS: [&str; 14] = [
    "not_permitted",
    "repo_not_in_rules",
    "repo_read_only",
    "board_not_in_rules",
    "base_not_allowed",
    "head_not_allowed",
    "not_own_comment",
    "not_on_board",
    "not_on_pull",
    "no_tag",
    "head_moved",
    "host_not_allowed",
    "not_in_target",
    "masked_value",
];

/// The kinds of what the forge itself said. A gateway of before the rename says `forge`.
const UPSTREAM: [&str; 2] = ["upstream", "forge"];

fn judge(status: u16, body: Bytes, next: Option<(String, String)>) -> Result<Answer, Fail> {
    if (200..300).contains(&status) {
        return Ok(Answer {
            body,
            next,
            writes: false,
        });
    }
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let message = v["message"].as_str().or(v["errors"][0]["message"].as_str());
    // what the forge said has the kind `upstream`, or none from an older service
    let kind = v["kind"].as_str();
    let mut why = match (message, kind.filter(|k| !UPSTREAM.contains(k))) {
        (Some(m), Some(_)) => m.to_string(),
        (Some(m), None) => {
            let mut why = format!("HTTP {status}: {m}");
            for e in v["errors"].as_array().into_iter().flatten() {
                let said = e["message"].as_str().filter(|x| *x != m);
                match (said, e["field"].as_str(), e["code"].as_str()) {
                    (Some(m), ..) => why += &format!("; {m}"),
                    (None, Some(f), Some(c)) => why += &format!("; {f}: {c}"),
                    _ => {}
                }
            }
            why
        }
        // the gateway's refusals before any operation are plain text
        (None, _) => {
            let text = String::from_utf8_lossy(&body);
            let text: String = text.trim().chars().take(500).collect();
            format!("HTTP {status}: {text}")
        }
    };
    if let Some(s) = v["retry_after"].as_u64() {
        why += &format!(". Try again in {s} s");
    }
    Err(Fail {
        code: FAILED,
        why,
        status,
        refused: status == 403 && kind.is_some_and(|k| REFUSALS.contains(&k)),
        unsure: status >= 500 && kind.is_none_or(|k| UPSTREAM.contains(&k)),
        other_version: matches!(kind, Some("no_operation" | "protocol")),
    })
}

async fn send(
    place: &Place,
    service: &Service,
    method: Method,
    path: &str,
    body: Option<String>,
    time: Duration,
) -> Result<(u16, Bytes, Option<(String, String)>), Broken> {
    let late = |_| Broken::Sent(format!("no answer within {} s", time.as_secs()));
    let stream = tokio::time::timeout(CONNECT_TIME, connect(place, &service.host))
        .await
        .unwrap_or_else(|_| Err(format!("{}: no connection in time", service.host)))
        .map_err(Broken::NotSent)?;
    let exchange = async {
        let lost = |e: String| Broken::Sent(format!("the connection to the gateway broke: {e}"));
        let (mut to, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| Broken::NotSent(e.to_string()))?;
        tokio::spawn(connection);
        let r = Request::builder()
            .method(method)
            .uri(format!("{}{path}", service.path))
            .header(HOST, &service.host)
            .header("sekimore-protocol", "1")
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|e| Broken::NotSent(e.to_string()))?;
        let r = to.send_request(r).await.map_err(|e| lost(e.to_string()))?;
        let (head, body) = r.into_parts();
        let links = head.headers.get(LINK).and_then(|l| l.to_str().ok());
        let next = links.and_then(next_page);
        let body = Limited::new(body, MAX_ANSWER).collect().await;
        let body = body.map_err(|e| lost(e.to_string()))?.to_bytes();
        Ok((head.status.as_u16(), body, next))
    };
    tokio::time::timeout(time, exchange).await.map_err(late)?
}

async fn connect(
    place: &Place,
    api: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let ca = place.folder.join("ca.crt");
    let no_ca = |e: String| {
        format!(
            "{}: {e}. The gateway's files are not in this container",
            ca.display()
        )
    };
    let pem = std::fs::read(&ca).map_err(|e| no_ca(e.to_string()))?;
    // this CA and no other: whoever else answers for the name gets nothing
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(CertificateDer::pem_slice_iter(&pem).filter_map(Result::ok));
    if roots.is_empty() {
        return Err(no_ca("no certificate in it".into()));
    }
    let address = match place.address {
        Some(a) => a,
        None => look_up(place, api).await?,
    };
    let tcp = TcpStream::connect(address)
        .await
        .map_err(|e| format!("{api}: {e}"))?;
    // see `sekimore_gw_egress::tls`
    #[allow(deprecated)]
    let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(api.to_string()).map_err(|e| e.to_string())?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await;
    tls.map_err(|e| {
        let is_certificate = e.get_ref().is_some_and(|e| {
            matches!(e.downcast_ref(), Some(rustls::Error::InvalidCertificate(_)))
        });
        if is_certificate {
            format!(
                "{api} does not show the certificate of this container's gateway files ({e}). Either the gateway was started anew and this container still has the old files, or the approved rules have no service at {api}. A person has to look at it"
            )
        } else {
            format!("{api}: the gateway closed the connection ({e}). The approved rules may not allow it")
        }
    })
}

/// Asks the container's nameservers directly: the C library's lookup would load modules of the
/// container's own C library into this static program.
async fn look_up(place: &Place, api: &str) -> Result<SocketAddr, String> {
    let conf = place.resolv_conf.display();
    let text = std::fs::read_to_string(&place.resolv_conf).map_err(|e| format!("{conf}: {e}"))?;
    let servers = resolv_conf_servers(&text);
    if servers.is_empty() {
        return Err(format!("{conf}: no IPv4 nameserver in it"));
    }
    let found = Resolver::new(servers).resolve(api).await;
    let found = found.ok_or_else(|| format!("{api}: no nameserver of {conf} answers"))?;
    match found {
        Upstream::Addresses(a) if !a.is_empty() => Ok((a[0].0, 443).into()),
        Upstream::Failed(code) => Err(format!("{api}: the nameserver answers with error {code}")),
        _ => Err(format!(
            "{api}: there is no such name for this zone. The approved rules have no service there"
        )),
    }
}

/// The `page` or `after` of the link to the next page.
fn next_page(links: &str) -> Option<(String, String)> {
    let next = links
        .split('<')
        .filter_map(|l| l.split_once('>'))
        .find(|(_, rel)| rel.contains("rel=\"next\""))?;
    let query: Vec<_> = next.0.split_once('?')?.1.split('&').collect();
    ["after", "page"].iter().find_map(|k| {
        let v = query
            .iter()
            .find_map(|q| q.strip_prefix(k)?.strip_prefix('='))?;
        Some((k.to_string(), unescape(v)?))
    })
}

fn unescape(s: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut b = s.bytes();
    while let Some(c) = b.next() {
        out.push(match c {
            b'%' => {
                let hex = [b.next()?, b.next()?];
                u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?
            }
            b'+' => b' ',
            c => c,
        });
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_next_page_is_read_from_the_link() {
        let next = |l| next_page(l).map(|(k, v)| format!("{k} {v}"));
        let a = "<https://api.example/repos/o/r/pulls?per_page=1&page=2>; rel=\"next\", <https://api.example/x?page=9>; rel=\"last\"";
        assert_eq!(next(a).as_deref(), Some("page 2"));
        let b = "<https://api.example/x?page=1>; rel=\"prev\", <https://api.example/x?per_page=1&after=Y3%3D%3D>; rel=\"next\"";
        assert_eq!(next(b).as_deref(), Some("after Y3=="));
        assert_eq!(next("<https://api.example/x?page=9>; rel=\"last\""), None);
    }

    #[test]
    fn who_refused_and_what_is_said() {
        let j = |status, body: &str| {
            let e = judge(status, Bytes::from(body.to_string()), None).expect_err("a failure");
            assert_eq!((e.code, e.status), (FAILED, status));
            e.why
        };
        assert_eq!(
            j(
                403,
                r#"{"message": "sekimore-gw: x", "kind": "not_permitted"}"#
            ),
            "sekimore-gw: x"
        );
        assert_eq!(
            j(403, r#"{"message": "rate limit"}"#),
            "HTTP 403: rate limit"
        );
        assert_eq!(
            j(
                422,
                r#"{"message": "Validation Failed", "errors": [{"field": "head", "code": "invalid"}, {"message": "exists"}]}"#
            ),
            "HTTP 422: Validation Failed; head: invalid; exists"
        );
        assert_eq!(
            j(
                422,
                r#"{"data": null, "errors": [{"message": "no such field"}]}"#
            ),
            "HTTP 422: no such field"
        );
        assert_eq!(
            j(403, "only reading is permitted here\n"),
            "HTTP 403: only reading is permitted here"
        );
        assert_eq!(j(502, ""), "HTTP 502: ");
        assert_eq!(
            j(302, r#"{"message": "x", "kind": "upstream"}"#),
            "HTTP 302: x"
        );
        assert_eq!(
            j(
                429,
                r#"{"message": "too many", "kind": "rate_limited", "retry_after": 61}"#
            ),
            "too many. Try again in 61 s"
        );
    }

    #[test]
    fn how_long_an_answer_may_take() {
        for (takes, want) in [
            (None, 130),
            (Some(5), 130),
            (Some(300), 310),
            (Some(u64::MAX), 900),
        ] {
            assert_eq!(patience(takes).as_secs(), want, "{takes:?}");
        }
    }

    #[test]
    fn only_a_rule_refuses() {
        for (status, kind, want) in [
            (403, "not_permitted", true),
            (403, "not_own_comment", true),
            (403, "", false),
            (403, "upstream", false),
            (403, "forge", false),
            (403, "no_credential", false),
            (403, "of_a_newer_gateway", false),
            (404, "no_ref", false),
            (429, "rate_limited", false),
            (502, "failed", false),
        ] {
            let mut v = json!({"message": "x"});
            if !kind.is_empty() {
                v["kind"] = kind.into();
            }
            let e = judge(status, Bytes::from(v.to_string()), None).expect_err("a failure");
            assert_eq!(e.refused, want, "{status} {kind}");
        }
    }
}
