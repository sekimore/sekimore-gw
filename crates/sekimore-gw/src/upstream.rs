//! The requests a handler makes itself while it judges one (`Verdict::Answer`): to the hosts of
//! the forge it is for, with that forge's credential added last and taken out of the response.
//!
//! The handler says how a credential is written and never sees one. Each request is recorded: to
//! which host, for which operation and about what of the rules, before its first packet, and how
//! it ended. Never a path, a query, a header or a part of a body.

use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use http_body::{Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::{Method, Response, StatusCode, header};
use sekimore_gw_config::secrets::{As, Binding};
use sekimore_gw_core::HandlerKind;
use sekimore_gw_forge::relay::Relay;
use sekimore_gw_handler::{Auth, Body, BoxError, Outgoing, SendError, Sending, Upstream};
use tokio::task::JoinSet;

use crate::events::{By, No};
use crate::record::{Requests, Sending as Record};
use crate::secrets::Known;
use crate::tenant::{Runtime, TenantRules, read};
use crate::terminate::{Cleaned, Shared, end_to_end, exchange, is_readable, upstream_request};

/// For one request of the zone.
pub struct Own {
    rt: Arc<Runtime>,
    /// The name and the handler of the connection it came on
    name: String,
    handler: HandlerKind,
    port: u16,
    /// Of the rules it is judged under
    relay: Option<Arc<Relay>>,
    rec: Requests,
    /// The values its requests had
    used: Mutex<Vec<Arc<Known>>>,
}

/// Which rules a request was sent under.
struct Under {
    rt: Arc<Runtime>,
    name: String,
    handler: HandlerKind,
    host: String,
    port: u16,
    relay: Arc<Relay>,
    secret: Option<Binding>,
}

impl Under {
    fn holds(&self, r: &TenantRules) -> bool {
        r.set.allows_name(&self.name)
            && r.handler(&self.name) == Some(self.handler)
            && r.forge(&self.name) == Some(&self.relay)
            && self
                .secret
                .as_ref()
                .is_none_or(|b| r.secrets.for_host(&self.host) == Some(b))
    }

    fn still(&self, ip: Option<Ipv4Addr>) -> bool {
        let may = |ip| self.rt.may_reach(&self.host, self.port, ip);
        self.rt.under(|r| self.holds(r)) && ip.is_none_or(may)
    }
}

/// One request on its way. What became of it is recorded when nobody has a part of it any more.
struct Sent {
    under: Under,
    rec: Record,
    /// 0 while there is none
    ip: AtomicU32,
    up: AtomicU64,
    down: AtomicU64,
    status: AtomicU16,
    /// The body of the response came to its end
    whole: AtomicBool,
    failed: Mutex<Option<String>>,
}

impl Sent {
    fn still(&self) -> bool {
        let ip = Some(self.ip.load(Ordering::Relaxed)).filter(|ip| *ip != 0);
        self.under.still(ip.map(Ipv4Addr::from))
    }

    fn fail(&self, why: String) {
        let mut f = self.failed.lock().unwrap_or_else(|p| p.into_inner());
        f.get_or_insert(why);
    }
}

impl Drop for Sent {
    fn drop(&mut self) {
        let failed = self.failed.get_mut().unwrap_or_else(|p| p.into_inner());
        let why = match failed.take() {
            Some(why) => Some(why),
            None if *self.whole.get_mut() => None,
            None => Some("cut off before its end".into()),
        };
        let status = Some(*self.status.get_mut()).filter(|s| *s != 0);
        let (up, down) = (*self.up.get_mut(), *self.down.get_mut());
        self.rec.end(status, up, down, why.as_deref());
        let (host, name) = (&self.under.host, &self.under.name);
        let line = format!(
            "send tenant={} name={name} to={host} operation={} status={} up={up} down={down}{}",
            self.under.rt.cfg.name,
            self.rec.operation(),
            status.unwrap_or_default(),
            why.map_or_else(String::new, |w| format!(" reason={w:?}")),
        );
        self.under.rt.request_log(false, format_args!("{line}"));
    }
}

/// Why there is no response: for the handler, which may show it to the zone, and in full.
struct Not {
    error: SendError,
    full: String,
}

fn failed(why: String) -> Not {
    Not {
        full: why.clone(),
        error: SendError::Failed(why),
    }
}

fn no_value(name: &str, no: No) -> Not {
    let why = format!("secret {name}: {}", no.why);
    Not {
        full: why.clone(),
        error: match no.by {
            By::Host(hint) => SendError::NoCredential { why, hint },
            By::Silence => SendError::NoAnswer(why),
            By::Gateway => SendError::NotSent(why),
        },
    }
}

impl Own {
    pub fn new(
        rt: Arc<Runtime>,
        rules: &TenantRules,
        name: &str,
        port: u16,
        handler: HandlerKind,
        rec: Requests,
    ) -> Own {
        Own {
            relay: rules.forge(name).cloned(),
            name: name.into(),
            rt,
            port,
            handler,
            rec,
            used: Mutex::default(),
        }
    }

    /// Where a handler may send something: to its own forge. A credential goes to git and the API
    /// only; the forge also keeps things elsewhere.
    fn may_go(relay: &Relay, host: &str, auth: Auth) -> bool {
        let own = host == relay.host || host == relay.api;
        own || auth == Auth::None && relay.log_hosts.allows_normalized(host)
    }

    async fn go(&self, o: Outgoing) -> Result<Response<Body>, SendError> {
        let mut rec = self
            .rec
            .sending(&o.operation, &o.host, o.subject.as_deref());
        let relay = match &self.relay {
            Some(r) if Self::may_go(r, &o.host, o.auth) => r.clone(),
            _ => {
                let why = format!("{} is no host of the forge in the rules", o.host);
                rec.end(None, 0, 0, Some(&why));
                return Err(match o.auth {
                    Auth::None => SendError::Failed(why),
                    _ => SendError::NotInRules(why),
                });
            }
        };
        let rules = self.rt.rules();
        let secret = match o.auth {
            Auth::None => None,
            _ => rules.secrets.for_host(&o.host),
        };
        rec.secret(secret.map(|b| b.name.as_str()));
        let sent = Arc::new(Sent {
            under: Under {
                rt: self.rt.clone(),
                name: self.name.clone(),
                handler: self.handler,
                host: o.host.clone(),
                port: self.port,
                relay,
                secret: secret.cloned(),
            },
            rec,
            ip: AtomicU32::new(0),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            status: AtomicU16::new(0),
            whole: Default::default(),
            failed: Mutex::default(),
        });
        let done = self.exchange(o, &rules, &sent).await;
        done.map_err(|n| {
            sent.fail(n.full);
            n.error
        })
    }

    async fn exchange(
        &self,
        o: Outgoing,
        rules: &Arc<TenantRules>,
        sent: &Arc<Sent>,
    ) -> Result<Response<Body>, Not> {
        let gone = || failed("the approved rules changed meanwhile".into());
        if !sent.under.holds(rules) {
            return Err(gone());
        }
        let host = o.host.as_str();
        // why the handler ended the body, if it did
        let body = Arc::new(Shared::default());
        let mut request = upstream_request(host, o.request, &body).map_err(failed)?;
        request.headers_mut().remove(header::AUTHORIZATION);
        let secret = match (o.auth, &sent.under.secret) {
            (Auth::None, _) => None,
            (_, None) => {
                let why = format!("the approved rules have no secret for {host}");
                return Err(Not {
                    full: why.clone(),
                    error: SendError::NotInRules(why),
                });
            }
            (auth, Some(b)) => {
                let value = self.rt.secret(rules, &b.name).await;
                let value = value.map_err(|no| no_value(&b.name, no))?;
                let how = match auth {
                    Auth::Basic { user } => As::Basic(user.into()),
                    _ => As::Bearer,
                };
                let mut used = self.used.lock().unwrap_or_else(|p| p.into_inner());
                if !used.iter().any(|k| Arc::ptr_eq(k, &value)) {
                    used.push(value.clone());
                }
                drop(used);
                let added = value.add(&how, request.headers_mut());
                added.map_err(|e| failed(format!("secret {}: {e}", b.name)))?;
                Some((b, value))
            }
        };
        let head = *request.method() == Method::HEAD;
        let request = request.map(|b| Watched::over(b, sent, Way::Up, None));
        let rule = rules.set.rule_for(host, Some(self.port));
        let rule = rule.unwrap_or_else(|| format!("log_hosts of {}", sent.under.relay.host));
        let reached = self.rt.reach(
            host,
            self.port,
            None,
            Some(rule.clone()),
            |ip| !sent.under.still(Some(ip)),
            |to| {
                sent.ip.store(to.at().into(), Ordering::Relaxed);
                sent.rec.connecting(to, &rule);
            },
        );
        let (tcp, _) = reached.await.map_err(|e| Not {
            error: SendError::Failed(e.told),
            full: e.full,
        })?;
        let tls = read(&self.rt.shared().upstream_tls);
        let response = exchange(host, &tls, tcp, request).await;
        let mut response = response.map_err(|e| match body.refusal() {
            Some(r) => failed(r.why.into()),
            None => Not {
                error: SendError::Failed(e.told),
                full: e.full,
            },
        })?;
        let status = response.status();
        sent.status.store(status.as_u16(), Ordering::Relaxed);
        if status == StatusCode::SWITCHING_PROTOCOLS {
            return Err(failed(format!("{host} changed the protocol")));
        }
        let secret = match secret {
            None => None,
            Some((b, value)) => {
                if status == StatusCode::UNAUTHORIZED {
                    rules.secrets.rejected(&b.name, &value);
                }
                if !is_readable(response.headers()) {
                    return Err(failed(format!(
                        "{host} sent a compressed response though asked not to: it cannot be searched for the secret"
                    )));
                }
                value.clean_headers(response.headers_mut());
                // the text after the status, for one
                response.extensions_mut().clear();
                Some(value)
            }
        };
        end_to_end(response.headers_mut());
        // with a secret it would tell how long one is that the server says back
        if !head || secret.is_some() {
            response.headers_mut().remove(header::CONTENT_LENGTH);
        }
        Ok(response.map(|(b, conn)| {
            let b = b.map_err(Into::into).boxed_unsync();
            let b = Watched::over(b, sent, Way::Down, Some(conn));
            match secret {
                None => b,
                Some(value) => Cleaned::new(b, value).boxed_unsync(),
            }
        }))
    }
}

impl Upstream for Own {
    fn send(&self, o: Outgoing) -> Sending<'_> {
        Box::pin(self.go(o))
    }

    fn credential(&self, host: &str) -> Option<String> {
        let rules = self.rt.rules();
        rules.secrets.for_host(host).map(|b| b.name.clone())
    }

    fn mask(&self, text: &mut Vec<u8>) {
        let used = self.used.lock().unwrap_or_else(|p| p.into_inner());
        for k in used.iter() {
            *text = k.clean(text, true);
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Way {
    Up,
    Down,
}

/// A body on its way: counted, and ended when the rules no longer have what it was sent under.
struct Watched {
    body: Body,
    sent: Arc<Sent>,
    way: Way,
    _conn: Option<JoinSet<()>>,
}

impl Watched {
    fn over(body: Body, sent: &Arc<Sent>, way: Way, conn: Option<JoinSet<()>>) -> Body {
        if way == Way::Down && http_body::Body::is_end_stream(&body) {
            sent.whole.store(true, Ordering::Relaxed);
        }
        let sent = sent.clone();
        let w = Watched {
            body,
            sent,
            way,
            _conn: conn,
        };
        w.boxed_unsync()
    }
}

impl http_body::Body for Watched {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let r = ready!(Pin::new(&mut self.body).poll_frame(cx));
        if !self.sent.still() {
            let why = "no longer allowed";
            self.sent.fail(why.into());
            return Poll::Ready(Some(Err(why.into())));
        }
        match &r {
            Some(Ok(f)) => {
                let n = f.data_ref().map_or(0, |d| d.len() as u64);
                let of = match self.way {
                    Way::Up => &self.sent.up,
                    Way::Down => &self.sent.down,
                };
                of.fetch_add(n, Ordering::Relaxed);
            }
            Some(Err(e)) => self.sent.fail(e.to_string()),
            None => {}
        }
        if self.way == Way::Down && (r.is_none() || self.body.is_end_stream()) {
            self.sent.whole.store(true, Ordering::Relaxed);
        }
        Poll::Ready(r)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// What the zone gets of an answer the handler wrote.
pub struct Answered {
    pub body: Body,
    pub rec: Requests,
    pub operation: String,
    pub status: StatusCode,
    pub down: u64,
}

impl http_body::Body for Answered {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let r = ready!(Pin::new(&mut self.body).poll_frame(cx));
        if let Some(Ok(f)) = &r {
            self.down += f.data_ref().map_or(0, |d| d.len() as u64);
        }
        Poll::Ready(r)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Answered {
    fn drop(&mut self) {
        self.rec
            .answered(&self.operation, self.status.as_u16(), self.down);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::RwLock;
    use std::time::Duration;

    use http_body_util::channel::Channel;
    use sekimore_gw_config::rules::Project;
    use sekimore_gw_core::AddressFilter;
    use sekimore_gw_dns::upstream::Resolver;
    use sekimore_gw_egress::tls::{self, Ca};
    use sekimore_gw_forge_http::ForgeHandler;
    use sekimore_gw_handler::{Handler, Verdict, full};
    use sekimore_gw_records::Records;
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    use crate::events::Events;
    use crate::record::Conn;
    use crate::secrets::{Memory, Secrets};
    use crate::tenant;

    const TOKEN: &str = "gho_Test0123456789";
    const RULES: &str = "allow_domains: [git.example, api.git.example, other.example]\n\
        forges: [{host: git.example, api: api.git.example, log_hosts: [.logs.example]}]\n\
        secrets: {forge: {to: [git.example, api.git.example], as: forge, zone: both}}\n";

    struct Stage {
        rt: Arc<Runtime>,
        port: u16,
        /// The requests as the forge got them
        saw: Arc<Mutex<Vec<String>>>,
        records: Records,
        dir: std::path::PathBuf,
    }

    fn rules(config: &str) -> TenantRules {
        let p = Project::read(config.as_bytes(), &[]).unwrap();
        let set = sekimore_gw_config::rules::effective(
            &p,
            &sekimore_gw_config::rules::Settings::read(b"{}").unwrap(),
            "shop",
            false,
        )
        .unwrap();
        TenantRules {
            forges: sekimore_gw_config::rules::forges_of(&p, &set).unwrap(),
            set,
            handlers: BTreeMap::new(),
            secrets: Secrets::new(p.secrets(false).unwrap()),
            models: p.models(false).unwrap(),
            git_signing: None,
            applied: None,
        }
    }

    const PULL: &str = "/repos/org/app/pulls/1";
    const CLONE: &str = "/org/app.git/git-upload-pack";
    /// What a zone has written into the forge before, at the end of a piece of these two.
    static GUESS: Mutex<String> = Mutex::new(String::new());

    /// A forge that writes the token back wherever it can, in two pieces.
    fn reply(path: &str, auth: &str) -> [String; 2] {
        let (status, more) = match path {
            "/401" => ("401 No", String::new()),
            "/packed" => ("200 OK", "Content-Encoding: gzip\r\n".into()),
            "/moved" => (
                "302 Found",
                format!("Location: https://x.logs.example/?t={auth}\r\n"),
            ),
            "/101" => ("101 Switching", String::new()),
            "/named" => (
                "200 gho_Test0123456789",
                "X-Gho_Test0123456789: 1\r\nX-Other: 1\r\n".into(),
            ),
            _ => ("200 OK", String::new()),
        };
        let (body, cut) = match path.strip_prefix("/say/") {
            // what the zone wrote is at the end of a piece
            Some(said) => (
                format!("not found: {said}{}", "x".repeat(3000)),
                11 + said.len(),
            ),
            None if path == PULL => {
                let said = GUESS.lock().unwrap();
                let body = json!({"number": 1, "title": *said, "body": "x".repeat(3000)});
                let body = body.to_string();
                let cut = body.find(&**said).unwrap() + said.len();
                (body, cut)
            }
            None if path == CLONE => {
                let said = GUESS.lock().unwrap();
                (format!("pack {said}{}", "x".repeat(3000)), 5 + said.len())
            }
            None => {
                let body = format!("you sent {auth}.");
                let cut = body.len() - 6;
                (body, cut)
            }
        };
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{more}\r\n",
            body.len()
        );
        [head + &body[..cut], body[cut..].to_string()]
    }

    async fn forge(l: TcpListener, ca: Ca, saw: Arc<Mutex<Vec<String>>>) {
        loop {
            let (s, _) = l.accept().await.unwrap();
            // the certificate is good for one name; `bad.logs.example` gets another's
            let tls = tokio_rustls::LazyConfigAcceptor::new(Default::default(), s);
            let Ok(hello) = tls.await else { continue };
            let name = hello.client_hello().server_name().unwrap().to_string();
            let cert = if name.starts_with("bad.") {
                "x.example"
            } else {
                &name
            };
            let Ok(mut s) = hello.into_stream(ca.server(cert).unwrap()).await else {
                continue;
            };
            let saw = saw.clone();
            tokio::spawn(async move {
                let (mut got, at) = (String::new(), saw.lock().unwrap().len());
                saw.lock().unwrap().push(String::new());
                let mut b = [0u8; 4096];
                loop {
                    let n = s.read(&mut b).await.unwrap_or(0);
                    got += std::str::from_utf8(&b[..n]).unwrap();
                    saw.lock().unwrap()[at] = got.clone();
                    let whole = match got.contains("transfer-encoding") {
                        true => got.ends_with("0\r\n\r\n"),
                        false => got.contains("\r\n\r\n"),
                    };
                    if n == 0 || whole {
                        break;
                    }
                }
                let path = got.split(' ').nth(1).unwrap_or_default();
                let auth = got.lines().find_map(|l| l.strip_prefix("authorization: "));
                for p in reply(path, auth.unwrap_or("nothing")) {
                    let _ = s.write_all(p.as_bytes()).await;
                    let _ = s.flush().await;
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
                if path == "/hangs" {
                    std::future::pending::<()>().await;
                }
                let _ = s.shutdown().await;
            });
        }
    }

    /// `answers`: what the host says to each question for the secret.
    async fn stage(name: &str, config: &str, answers: &'static [Option<&'static str>]) -> Stage {
        let dir =
            std::env::temp_dir().join(format!("sekimore-gw-up-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = Ca::new("forge").unwrap();
        std::fs::write(dir.join("roots"), ca.pem()).unwrap();
        let events = Arc::new(Events::default());
        let c = "mode: standalone\ntenants: [{name: a, mac: '02:00:5e:10:01:01', \
                 address: 10.100.1.1/24, peer: {mac: '02:00:5e:10:01:02', address: 10.100.1.2}}]";
        let t = sekimore_gw_config::parse(c).unwrap().tenants.remove(0);
        let records = crate::record::open(&sekimore_gw_config::Records {
            dir: dir.join("records"),
            stream_mib: 8,
            total_mib: 512,
        })
        .unwrap();
        let shared = tenant::Shared {
            room: sekimore_gw_forge_http::Room::new(0),
            way: watch::Sender::default(),
            resolver: RwLock::new(Arc::new(Resolver::new(vec![]))),
            // only here: the forge of the test is at a loopback address
            filter: watch::Sender::new(Arc::new(AddressFilter::new(&[]))),
            upstream_tls: RwLock::new(Arc::new(tls::client(&dir.join("roots")))),
            events: events.clone(),
            memory: Memory::for_test(),
            signer: Arc::default(),
            logins: Arc::default(),
        };
        let rt = Runtime::new(t, None, None, Arc::new(shared), records.tenant("a"));
        let hosts = [
            "git.example",
            "api.git.example",
            "x.logs.example",
            "bad.logs.example",
        ];
        for h in hosts {
            rt.known_for_test(h, Ipv4Addr::LOCALHOST);
        }
        assert!(rt.set_rules(rules(config)));
        let (host, gw) = tokio::io::duplex(1 << 16);
        let ev = events.clone();
        tokio::spawn(async move { ev.stream(gw).await });
        let (r, w) = tokio::io::split(host);
        let mut lines = BufReader::new(r).lines();
        lines.next_line().await.unwrap();
        tokio::spawn(async move {
            let _open = w;
            let mut answers = answers.iter();
            while let Ok(Some(l)) = lines.next_line().await {
                // the head of the response is not JSON
                let Ok(v) = serde_json::from_str::<Value>(&l) else {
                    continue;
                };
                if v["event"] == "secret" {
                    use base64::Engine;
                    let b64 = |v: &str| base64::engine::general_purpose::STANDARD.encode(v);
                    let mut a = json!({"tenant": "a", "name": "forge"});
                    match answers.next().unwrap() {
                        Some("HINT") => {
                            a["missing"] = true.into();
                            a["hint"] = "run\u{1b}[1m\r\nx \u{202e}now".into();
                        }
                        // no answer that can be used
                        Some("BAD") => {}
                        Some(v) => a["value_base64"] = b64(v).into(),
                        None => a["missing"] = true.into(),
                    }
                    let _ = events.answer(v["id"].as_str().unwrap(), a.to_string().as_bytes());
                }
            }
        });
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (port, saw) = (l.local_addr().unwrap().port(), Arc::default());
        tokio::spawn(forge(l, ca, Arc::clone(&saw)));
        Stage {
            rt,
            port,
            saw,
            records,
            dir,
        }
    }

    impl Stage {
        fn own(&self) -> Own {
            let mut c = Conn::new(self.records.tenant("a"), 1);
            c.allowed("git.example", None);
            let (rules, rec) = (self.rt.rules(), c.requests());
            let kind = HandlerKind::Forge;
            Own::new(self.rt.clone(), &rules, "git.example", self.port, kind, rec)
        }

        /// The `send` and `sent` records.
        fn recorded(&self) -> Vec<Value> {
            assert!(self.records.finish(Duration::from_secs(10)));
            let source = self.records.source_of("a").unwrap();
            let all = self
                .records
                .read(&source, "conn", 0, 1000)
                .unwrap()
                .unwrap();
            let text = serde_json::to_string(&all.records).unwrap();
            assert!(
                !text.contains("gho_") && !text.contains("/secret-path"),
                "{text}"
            );
            let of = |r: &Value| matches!(r["event"].as_str(), Some("send" | "sent"));
            all.records.into_iter().filter(of).collect()
        }
    }

    impl Drop for Stage {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn out(host: &str, auth: Auth, path: &str, body: Body) -> Outgoing {
        let mut request = hyper::Request::post(path).body(body).unwrap();
        // whatever a handler lets slip through
        let h = request.headers_mut();
        h.insert("authorization", "Bearer zone".parse().unwrap());
        Outgoing {
            operation: "pr:read".into(),
            host: host.into(),
            auth,
            subject: Some("org/app".into()),
            owner: Some("org".into()),
            request,
        }
    }

    fn empty() -> Body {
        full(Bytes::new())
    }

    const GIT: Auth = Auth::Basic {
        user: "x-access-token",
    };

    async fn text(r: Response<Body>) -> String {
        let b = r.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(b.to_vec()).unwrap()
    }

    /// Whoever makes the rules, and whatever is missing in them, no request to a forge passes by
    /// its handler and no token goes elsewhere.
    #[tokio::test]
    async fn a_forge_has_its_handler_or_nothing_passes() {
        let s = stage("handler", RULES, &[Some(TOKEN)]).await;
        let hosts = ["git.example", "api.git.example"];
        for other in [
            None,
            Some(HandlerKind::Forward),
            Some(HandlerKind::ReadOnly),
        ] {
            let mut r = rules(RULES);
            r.handlers.clear();
            r.handlers
                .extend(other.map(|k| ("git.example".to_string(), k)));
            for h in hosts {
                assert_eq!(
                    r.judged_by(h),
                    Ok(Some(HandlerKind::Forge)),
                    "{h} {other:?}"
                );
            }
            // without the forge its token stays here
            r.forges.clear();
            assert!(r.judged_by("git.example").is_err(), "{other:?}");
            assert!(r.judged_by("api.git.example").is_err(), "{other:?}");
            // and a request on a connection from before is not sent
            let own = s.own();
            assert!(s.rt.set_rules(r));
            for (host, auth) in [("git.example", GIT), ("api.git.example", Auth::Bearer)] {
                assert!(own.send(out(host, auth, "/x", empty())).await.is_err());
            }
            assert!(s.rt.set_rules(rules(RULES)));
        }
        assert_eq!(*s.saw.lock().unwrap(), Vec::<String>::new());
        // the control: with the handler it goes out
        let own = s.own();
        let r = own.send(out("api.git.example", Auth::Bearer, "/x", empty()));
        assert_eq!(r.await.unwrap().status(), 200);
    }

    #[tokio::test]
    async fn it_goes_out_with_the_credential_and_comes_back_without() {
        let s = stage("with", RULES, &[Some(TOKEN)]).await;
        let own = s.own();
        let mask = "[redacted by the gateway]";
        let r = own.send(out("git.example", GIT, "/secret-path", empty()));
        assert_eq!(
            text(r.await.unwrap()).await,
            format!("you sent Basic {mask}.")
        );
        let r = own.send(out("api.git.example", Auth::Bearer, "/moved", empty()));
        let r = r.await.unwrap();
        // not followed
        assert_eq!(r.status(), 302);
        let to = r.headers()["location"].to_str().unwrap().to_string();
        assert_eq!(to, format!("https://x.logs.example/?t=Bearer {mask}"));
        assert_eq!(text(r).await, format!("you sent Bearer {mask}."));
        let r = own.send(out("x.logs.example", Auth::None, "/log", empty()));
        assert_eq!(text(r.await.unwrap()).await, "you sent nothing.");
        let mut said = format!("the forge said {TOKEN}").into_bytes();
        own.mask(&mut said);
        assert_eq!(said, format!("the forge said {mask}").into_bytes());
        drop(own);
        let saw = s.saw.lock().unwrap().clone();
        assert_eq!(saw.len(), 3);
        assert!(saw[0].contains("host: git.example\r\n"), "{}", saw[0]);
        assert!(saw[1].contains(&format!("authorization: Bearer {TOKEN}\r\n")));
        assert!(!saw[2].contains("authorization"), "{}", saw[2]);
        let r = s.recorded();
        let of = |r: &Value| {
            let f = |k: &str| r[k].to_string();
            [
                f("event"),
                f("host"),
                f("secret"),
                f("status"),
                f("subject"),
                f("reason"),
            ]
            .join(" ")
        };
        let of: Vec<_> = r.iter().map(of).collect();
        assert_eq!(
            of,
            [
                r#""send" "git.example" "forge" null "org/app" null"#,
                r#""sent" "git.example" "forge" 200 "org/app" null"#,
                r#""send" "api.git.example" "forge" null "org/app" null"#,
                r#""sent" "api.git.example" "forge" 302 "org/app" null"#,
                r#""send" "x.logs.example" null null "org/app" null"#,
                r#""sent" "x.logs.example" null 200 "org/app" null"#,
            ]
        );
        assert!(r[1]["down"].as_u64().unwrap() > 20 && r[1]["operation"] == "pr:read");
    }

    #[tokio::test]
    async fn a_guess_at_the_token_tells_nothing() {
        let s = stage("guess", RULES, &[Some(TOKEN)]).await;
        let own = s.own();
        let mut seen = Vec::new();
        // of the same length, and right to the 10th, the 14th and no letter
        for guess in ["gho_Test01____", "gho_Test012345", "______________"] {
            let path = format!("/say/{guess}");
            let r = own.send(out("git.example", GIT, &path, empty())).await;
            let mut body = r.unwrap().into_body();
            let (mut lens, mut all) = (Vec::new(), String::new());
            while let Some(f) = body.frame().await {
                let b = f.unwrap().into_data().unwrap();
                lens.push(b.len());
                all += std::str::from_utf8(&b).unwrap();
            }
            assert!(all.contains(guess));
            seen.push(lens);
        }
        assert_eq!(seen[0], seen[1]);
        assert_eq!(seen[0], seen[2]);
    }

    /// What the zone gets of a clone or an answer of the API: the lengths of the pieces, and when
    /// the first and the end were there.
    async fn as_the_zone_sees(s: &Stage, path: &str, guess: &str) -> (Vec<usize>, [Duration; 2]) {
        *GUESS.lock().unwrap() = guess.into();
        let rules = s.rt.rules();
        let relay = rules.forge("git.example").unwrap().clone();
        let forge = ForgeHandler::of(relay, s.rt.turns());
        let r = match path {
            CLONE => hyper::Request::post(path).header("host", "git.example"),
            _ => hyper::Request::get(path).header("host", "api.git.example"),
        };
        let started = std::time::Instant::now();
        let v = forge.judge(r.body(empty()).unwrap(), Arc::new(s.own()));
        let Verdict::Answer(a) = v.await else {
            panic!("{path} is refused")
        };
        assert_eq!(a.response.status(), 200, "{path}");
        let mut body = a.response.into_body();
        let (mut lens, mut all, mut first) = (Vec::new(), Vec::new(), None);
        while let Some(f) = body.frame().await {
            first.get_or_insert(started.elapsed());
            let b = f.unwrap().into_data().unwrap();
            lens.push(b.len());
            all.extend_from_slice(&b);
        }
        let end = started.elapsed();
        assert!(String::from_utf8(all).unwrap().contains(guess));
        (lens, [first.unwrap(), end])
    }

    const FORGE: &str = "allow_domains: [git.example, api.git.example]\n\
        forges: [{host: git.example, api: api.git.example, permissions: {allow: [pr:read]}, repos: [{name: org/app}]}]\n\
        secrets: {forge: {to: [git.example, api.git.example], as: forge, zone: both}}\n";
    /// Of the same length, and right to the 14th, the 10th and no letter
    const GUESSES: [&str; 3] = ["gho_Test012345", "gho_Test01____", "______________"];

    #[tokio::test]
    async fn a_guess_tells_nothing_in_a_clone_or_an_answer_of_the_api() {
        let s = stage("relayed", FORGE, &[Some(TOKEN)]).await;
        for path in [CLONE, PULL] {
            let mut seen = Vec::new();
            for guess in GUESSES {
                // on a busy machine two pieces of the forge can come as one: the usual one counts
                let mut all = std::collections::HashMap::<_, u32>::new();
                for _ in 0..5 {
                    *all.entry(as_the_zone_sees(&s, path, guess).await.0)
                        .or_default() += 1;
                }
                seen.push(all.into_iter().max_by_key(|(_, n)| *n).unwrap().0);
            }
            assert_eq!(seen[0], seen[1], "{path}");
            assert_eq!(seen[0], seen[2], "{path}");
            // in parts, or this would say nothing
            assert!(path == PULL || seen[0].len() > 1, "{seen:?}");
        }
    }

    /// Says how long the three take, in turn, so that the load of the machine is the same for all:
    /// `cargo test --release -p sekimore-gw how_long_a_guess -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "a measurement"]
    async fn how_long_a_guess_takes() {
        let s = stage("timed", FORGE, &[Some(TOKEN)]).await;
        for path in [CLONE, PULL] {
            let mut all = [const { [const { Vec::new() }; 2] }; 3];
            for round in 0..300 {
                for i in (0..3).map(|i| (i + round) % 3) {
                    let (_, times) = as_the_zone_sees(&s, path, GUESSES[i]).await;
                    for (of, t) in all[i].iter_mut().zip(times) {
                        of.push(t.as_micros());
                    }
                }
            }
            for (guess, times) in GUESSES.iter().zip(all) {
                let quarters = times.map(|mut t| {
                    t.sort_unstable();
                    [t[75], t[150], t[225]]
                });
                println!("{path} {guess}: first and end, quartiles in us: {quarters:?}");
            }
        }
    }

    #[tokio::test]
    async fn no_token_in_the_status_the_names_of_headers_or_a_length() {
        let s = stage("named", RULES, &[Some(TOKEN)]).await;
        let own = s.own();
        let mut o = out("git.example", GIT, "/named", empty());
        *o.request.method_mut() = Method::HEAD;
        let r = own.send(o).await.unwrap();
        assert_eq!((r.status().as_u16(), r.extensions().len()), (200, 0));
        let names: Vec<_> = r.headers().keys().map(|n| n.as_str()).collect();
        assert_eq!(names, ["x-other"]);
        let r = own.send(out("git.example", GIT, "/101", empty())).await;
        let SendError::Failed(why) = r.unwrap_err() else {
            panic!("another error");
        };
        assert!(why.contains("changed the protocol"), "{why}");
    }

    #[tokio::test]
    async fn a_credential_goes_nowhere_else() {
        let s = stage("else", RULES, &[Some(TOKEN)]).await;
        let own = s.own();
        for (host, auth) in [
            ("other.example", Auth::Bearer),
            ("x.logs.example", Auth::Bearer),
            ("x.logs.example", GIT),
            ("sub.git.example", GIT),
        ] {
            let e = own.send(out(host, auth, "/", empty())).await.unwrap_err();
            let no = SendError::NotInRules(format!("{host} is no host of the forge in the rules"));
            assert_eq!(e, no);
        }
        let e = own
            .send(out("other.example", Auth::None, "/", empty()))
            .await;
        assert!(e.unwrap_err().to_string().contains("no host of the forge"));
        // without a forge in the rules a handler has nowhere to go
        s.rt.set_rules(rules("allow_domains: [git.example]"));
        let e = s.own().send(out("git.example", GIT, "/", empty())).await;
        assert!(matches!(e, Err(SendError::NotInRules(_))));
        // and what was judged under the rules before is not sent
        let e = own.send(out("git.example", GIT, "/", empty())).await;
        assert!(e.unwrap_err().to_string().contains("rules changed"));
        assert!(s.saw.lock().unwrap().is_empty());
        let r = s.recorded();
        assert_eq!(r.len(), 7);
        assert!(
            r.iter()
                .all(|r| r["event"] == "sent" && !r["reason"].is_null())
        );
    }

    #[tokio::test]
    async fn without_a_value_nothing_is_sent() {
        let s = stage("none", RULES, &[None]).await;
        let e = s.own().send(out("git.example", GIT, "/", empty())).await;
        let SendError::NoCredential { why, hint: None } = e.unwrap_err() else {
            panic!()
        };
        assert_eq!(why, "secret forge: not set on the host");
        // told apart by the kind of answer
        let s = stage("hint", RULES, &[Some("HINT"), Some("BAD")]).await;
        assert_eq!(s.own().credential("git.example").as_deref(), Some("forge"));
        let e = s.own().send(out("git.example", GIT, "/", empty())).await;
        let SendError::NoCredential { hint: Some(h), .. } = e.unwrap_err() else {
            panic!()
        };
        assert_eq!(h, "run [1m x now");
        s.rt.rules().secrets.forget("forge");
        let e = s.own().send(out("git.example", GIT, "/", empty())).await;
        assert!(matches!(e, Err(SendError::NoAnswer(_))));
        let no_secret = RULES.lines().take(2).collect::<Vec<_>>().join("\n");
        s.rt.set_rules(rules(&no_secret));
        let e = s.own().send(out("git.example", GIT, "/", empty())).await;
        let SendError::NotInRules(why) = e.unwrap_err() else {
            panic!()
        };
        assert_eq!(why, "the approved rules have no secret for git.example");
        assert!(s.saw.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn what_the_zone_reads_of_a_failure_has_no_address() {
        let mut s = stage("fails", RULES, &[Some(TOKEN)]).await;
        let own = s.own();
        let e = own.send(out("bad.logs.example", Auth::None, "/", empty()));
        let e = e.await.unwrap_err().to_string();
        assert!(
            e.starts_with("TLS with bad.logs.example: invalid peer"),
            "{e}"
        );
        // refused at the moment of connecting, whatever the cache says
        s.rt.shared()
            .set_filter(AddressFilter::new(&[(Ipv4Addr::LOCALHOST, 32)]));
        let own = s.own();
        let e = own.send(out("x.logs.example", Auth::None, "/", empty()));
        let e = e.await.unwrap_err().to_string();
        assert!(
            e.contains("does not resolve to an address that may be reached"),
            "{e}"
        );
        s.rt.shared().set_filter(AddressFilter::new(&[]));
        s.port = 1;
        let own = s.own();
        let e = own.send(out("git.example", GIT, "/", empty()));
        let e = e.await.unwrap_err().to_string();
        assert_eq!(e, "git.example cannot be reached: connection refused");
        assert!(s.saw.lock().unwrap().is_empty());
        let r = s.recorded();
        assert!(
            r.last().unwrap()["reason"]
                .as_str()
                .unwrap()
                .contains("127.0.0.1:1")
        );
    }

    #[tokio::test]
    async fn a_request_to_a_private_forge_goes_on_only_in_the_range() {
        let private = "allow_private: [{ host: git.example, range: 10.20.0.0/16 }, \
                       { host: api.git.example, range: 10.30.0.0/16 }]\n\
                       forges: [{ host: git.example, api: api.git.example }]\n";
        let s = stage("private", private, &[]).await;
        s.rt.shared().set_filter(AddressFilter::default());
        let relay = s.rt.rules().forge("git.example").unwrap().clone();
        let still = |host: &str, port, ip: &str| {
            let under = Under {
                rt: s.rt.clone(),
                name: "git.example".into(),
                handler: HandlerKind::Forge,
                host: host.into(),
                port,
                relay: relay.clone(),
                secret: None,
            };
            under.still(Some(ip.parse().unwrap()))
        };
        assert!(still("git.example", 443, "10.20.1.1"));
        assert!(still("api.git.example", 443, "10.30.1.1"));
        for (host, port, ip) in [
            ("api.git.example", 443, "10.20.1.1"),
            ("api.git.example", 443, "198.51.100.1"),
            ("git.example", 443, "10.30.1.1"),
            ("git.example", 22, "10.20.1.1"),
        ] {
            assert!(!still(host, port, ip), "{host}:{port} at {ip}");
        }
        // the machine comes into that network
        let near = Some(vec![(Ipv4Addr::new(10, 20, 9, 9), 16)]);
        s.rt.shared()
            .set_filter(AddressFilter::default().with_host(near));
        assert!(!still("git.example", 443, "10.20.1.1"));
    }

    #[tokio::test]
    async fn a_push_is_streamed_and_ends_with_the_rules() {
        let s = stage("push", RULES, &[Some(TOKEN), Some(TOKEN)]).await;
        let wait = async |n: usize, what: &str| {
            for _ in 0..500 {
                if s.saw
                    .lock()
                    .unwrap()
                    .get(n)
                    .is_some_and(|g| g.contains(what))
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("not there: {what}");
        };
        let push = || {
            let (tx, body) = Channel::<Bytes, BoxError>::new(1);
            let (own, body) = (s.own(), body.boxed_unsync());
            let send = async move { own.send(out("git.example", GIT, "/push", body)).await };
            (tx, tokio::spawn(send))
        };
        let (mut tx, done) = push();
        tx.send_data("first".into()).await.unwrap();
        // the forge has it before there is more
        wait(0, "5\r\nfirst\r\n").await;
        assert!(!s.saw.lock().unwrap()[0].contains("content-length"));
        tx.send_data("second".into()).await.unwrap();
        drop(tx);
        assert_eq!(done.await.unwrap().unwrap().status(), 200);
        // in the middle of the next one the forge goes from the rules
        let (mut tx, done) = push();
        tx.send_data("third".into()).await.unwrap();
        wait(1, "third").await;
        s.rt.set_rules(rules("allow_domains: [git.example]"));
        let _ = tx.send_data("fourth".into()).await;
        drop(tx);
        let done = tokio::time::timeout(Duration::from_secs(5), done).await;
        assert!(done.unwrap().unwrap().is_err());
        assert!(!s.saw.lock().unwrap()[1].contains("fourth"));
        let r = s.recorded();
        assert_eq!(
            (r[1]["up"].as_u64(), r[1]["status"].as_u64()),
            (Some(11), Some(200))
        );
        assert_eq!(r[3]["reason"], "no longer allowed");
    }

    #[tokio::test]
    async fn after_a_401_the_next_request_asks_again() {
        const NEW: &str = "gho_New9876543210";
        let s = stage("401", RULES, &[Some(TOKEN), Some(NEW)]).await;
        let own = s.own();
        let r = own.send(out("git.example", GIT, "/401", empty())).await;
        assert_eq!(r.unwrap().status(), 401);
        let r = own.send(out("api.git.example", Auth::Bearer, "/", empty()));
        assert!(!text(r.await.unwrap()).await.contains("gho_"));
        assert!(s.saw.lock().unwrap()[1].contains(NEW));
        let e = own.send(out("api.git.example", Auth::Bearer, "/packed", empty()));
        assert!(e.await.unwrap_err().to_string().contains("compressed"));
        // both values it had are masked
        let mut said = format!("{TOKEN} {NEW}").into_bytes();
        own.mask(&mut said);
        assert!(!String::from_utf8(said).unwrap().contains("gho_"));
    }

    #[tokio::test]
    async fn a_body_nobody_reads_to_its_end_is_recorded_as_that() {
        let s = stage("cut", RULES, &[Some(TOKEN)]).await;
        let r = s.own().send(out("git.example", GIT, "/", empty())).await;
        drop(r.unwrap());
        tokio::time::sleep(Duration::from_millis(100)).await;
        let r = s.recorded();
        assert_eq!(r[1]["status"], 200);
        assert_eq!(r[1]["reason"], "cut off before its end");
    }
}
