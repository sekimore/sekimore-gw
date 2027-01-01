//! A connection to a name with a handler: TLS ends here, with a certificate of the tenant's CA,
//! and each request in it is judged and then sent on over a TLS connection of its own to the
//! real server, whose certificate is checked. Bodies are streamed both ways.

use std::convert::Infallible;
use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body::{Body as _, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri, Version, client, server};
use hyper_util::rt::{TokioIo, TokioTimer};
use sekimore_gw_core::HandlerKind;
use sekimore_gw_forge_http::ForgeHandler;
use sekimore_gw_handler::{
    self as handler, Body, BoxError, Forward, Handler, Refusal, Verdict, full,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::credentials::Denied;
use crate::events::By;
use crate::log::info;
use crate::record::{Conn, Requests};
use crate::secrets::Known;
use crate::serve::now_unix;
use crate::tenant::{
    CONNECT_TIMEOUT, IDLE_TIMEOUT, NoWay, PEEK_TIMEOUT, Runtime, TenantRules, UpstreamTls, read,
};
use crate::upstream::{Answered, Own};
use crate::way::{Dest, Up};

/// From one request to the end of the head of the next: `git push` packs in between.
const NEXT_REQUEST: Duration = Duration::from_secs(120);
/// For the head of a request or a response; also how much of a body is read at once.
const MAX_BUF: usize = 64 * 1024;
/// How much TLS keeps for a zone that does not read. The HTTP side has as much as `MAX_BUF` besides.
const ZONE_BUF: usize = 16 * 1024;
/// How long the rest of a refused request is read and dropped, so that its client gets to read
/// the refusal.
const DRAIN_REFUSED: Duration = Duration::from_secs(30);

/// Headers about one connection, not about the request (RFC 9110, 7.6.1), and those the gateway
/// answers itself; also what changes the meaning of a request. `Content-Length` is written anew from what the body is.
const NOT_FORWARDED: [HeaderName; 15] = [
    header::CONNECTION,
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
    header::EXPECT,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    // some servers take the method or the path from these: not what was judged
    HeaderName::from_static("x-http-method"),
    HeaderName::from_static("x-http-method-override"),
    HeaderName::from_static("x-method-override"),
    HeaderName::from_static("x-original-url"),
    HeaderName::from_static("x-rewrite-url"),
];

/// What the connection is, as judged.
pub struct To<'a> {
    pub name: &'a str,
    pub port: u16,
    pub rule: Option<String>,
    pub handler: HandlerKind,
    /// It was judged under these
    pub rules: &'a TenantRules,
    /// The address of the real server is put here once a request is sent there
    pub reached: &'a AtomicU32,
}

struct Session<'a, F> {
    rt: &'a Arc<Runtime>,
    to: &'a To<'a>,
    rec: Requests,
    no_longer: F,
}

/// Why there is no response of the real server.
enum Stop {
    Refused(Refusal),
    /// Permitted, but the secret it needs is not there. Nothing was sent.
    NoSecret(String, By),
    /// Permitted, and nothing came of it
    Failed(NoWay),
}

fn failed(why: String) -> Stop {
    Stop::Failed(NoWay::plain(why))
}

impl Runtime {
    /// `first`: what was read of the connection to judge it. `closed` is done when it is no
    /// longer allowed, and says why.
    pub(crate) async fn terminate(
        self: &Arc<Self>,
        s: TcpStream,
        first: Vec<u8>,
        to: To<'_>,
        mut rec: Conn,
        no_longer: impl Fn(Option<Ipv4Addr>) -> bool,
        closed: impl Future<Output = &'static str>,
    ) {
        let name = to.name;
        rec.handled(to.handler);
        rec.allowed(name, to.rule.clone());
        let log = |what: &str| {
            info!(
                "conn tenant={} name={name} handler={} {what}",
                self.cfg.name, to.handler
            )
        };
        let mut fail = |why: String| {
            log(&format!("fail reason={why:?}"));
            rec.fail(&why)
        };
        let tls = match self.ca().and_then(|ca| ca.server(name)) {
            Ok(c) => TlsAcceptor::from(c),
            Err(e) => return fail(format!("no certificate for {name}: {e}")),
        };
        let meter = Arc::new(Meter::new());
        let io = Metered {
            s,
            first: first.into(),
            meter: meter.clone(),
        };
        let mut zone = match timeout(PEEK_TIMEOUT, tls.accept(io)).await {
            Ok(Ok(z)) => z,
            // what a client says that does not trust the tenant's CA
            Ok(Err(e)) => return fail(format!("TLS with the client: {e}")),
            Err(_) => return fail("TLS with the client: timed out".into()),
        };
        // what the zone does not read stays here
        zone.get_mut().1.set_buffer_limit(Some(ZONE_BUF));
        rec.passes();
        log("allow");
        let _end = OnEnd;
        let session = Session {
            rt: self,
            to: &to,
            rec: rec.requests(),
            no_longer,
        };
        let conn = server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(NEXT_REQUEST)
            .max_buf_size(MAX_BUF)
            .serve_connection(
                TokioIo::new(zone),
                hyper::service::service_fn(|r| session.answer(r)),
            );
        let end = tokio::select! {
            biased;
            why = closed => why,
            () = meter.idle(IDLE_TIMEOUT) => "idle",
            _ = conn => "closed",
        };
        let (up, down) = meter.bytes();
        rec.end(Some((up, down)), end);
        log(&format!("done up={up} down={down} end={end}"));
    }
}

/// Dropped after all that a connection had.
struct OnEnd;

impl Drop for OnEnd {
    fn drop(&mut self) {
        crate::wipe::give_back();
    }
}

impl<F: Fn(Option<Ipv4Addr>) -> bool> Session<'_, F> {
    async fn answer(&self, r: Request<Incoming>) -> Result<Response<Body>, Infallible> {
        let shared = Arc::new(Shared::default());
        let stop = match self.send(r, &shared).await {
            Ok(response) => return Ok(response),
            // the handler refused in the middle of the body: that is why sending failed
            Err(s) => shared.refusal().map_or(s, Stop::Refused),
        };
        let refusal = match stop {
            Stop::Refused(r) => {
                let mut what = format!("refuse reason={:?}", r.why);
                let asked = r.asked.iter().flat_map(|a| a.fields());
                what.extend(asked.map(|(k, v)| format!(" {k}={v}")));
                self.log(true, &what);
                self.rec.refuse(&r);
                r
            }
            Stop::NoSecret(why, by) => {
                self.log(false, &format!("fail reason={why:?}"));
                self.rec.fail(&why);
                let end = match by {
                    By::Host(_) => {
                        ", and sending it again does not help until that is changed on the host"
                    }
                    By::Silence => {
                        ". Try it again in a minute. If it stays so, the person has to look at the host"
                    }
                    By::Gateway => "",
                };
                Refusal::forbidden(format!("{why}. Nothing was sent{end}"))
            }
            Stop::Failed(NoWay { told, full }) => {
                self.log(false, &format!("fail reason={full:?}"));
                self.rec.fail(&full);
                Refusal::new(StatusCode::BAD_GATEWAY, told)
            }
        };
        if let Some(mut rest) = shared.unread() {
            // ends with the connection at the latest
            tokio::spawn(timeout(DRAIN_REFUSED, async move {
                while let Some(Ok(_)) = rest.frame().await {}
            }));
        }
        Ok(refusal.response.map(full))
    }

    fn log(&self, refused: bool, what: &str) {
        self.rt.request_log(
            refused,
            format_args!(
                "request tenant={} name={} handler={} {what}",
                self.rt.cfg.name, self.to.name, self.to.handler
            ),
        );
    }

    async fn send(
        &self,
        mut r: Request<Incoming>,
        shared: &Arc<Shared>,
    ) -> Result<Response<Body>, Stop> {
        let name = self.to.name;
        // by the rules it was judged under; without its rules a forge has a handler that refuses
        let forge = match (self.to.handler, self.to.rules.forge(name)) {
            (HandlerKind::Forge, Some(f)) => Some(ForgeHandler::of(f.clone(), self.rt.turns())),
            _ => None,
        };
        let handler: &dyn Handler = match &forge {
            Some(f) => f,
            None => handler::of(self.to.handler),
        };
        let checked = handler::target::check(&r, name, handler.reads_escaped_slashes());
        end_to_end(r.headers_mut());
        let r = r.map(|body| {
            let shared = shared.clone();
            FromZone {
                body: Some(body),
                shared,
            }
            .boxed_unsync()
        });
        checked.map_err(Stop::Refused)?;
        if let Some(why) = self.rt.credentials.stray(self.to.rules, name, &r) {
            return Err(Stop::Refused(Refusal::forbidden(why)));
        }
        let own = Own::new(
            self.rt.clone(),
            self.to.rules,
            name,
            self.to.port,
            self.to.handler,
            self.rec.clone(),
        );
        let judged = handler.judge(r, Arc::new(own)).await;
        let Forward { operation, request } = match judged {
            Verdict::Refuse(why) => return Err(Stop::Refused(why)),
            Verdict::Forward(f) => f,
            Verdict::Answer(a) => {
                let mut response = a.response;
                let status = response.status();
                self.log(
                    false,
                    &format!(
                        "answer operation={} status={}",
                        a.operation,
                        status.as_u16()
                    ),
                );
                end_to_end(response.headers_mut());
                return Ok(response.map(|body| {
                    Answered {
                        body,
                        rec: self.rec.clone(),
                        operation: a.operation.into_owned(),
                        status,
                        down: 0,
                    }
                    .boxed_unsync()
                }));
            }
        };
        let mut request = upstream_request(name, request, shared).map_err(failed)?;
        let rules = self.rt.rules();
        // a secret only for what the handler these rules have for the name let through, and that of a
        // forge by the same rules of the forge
        if rules.handler(name) != Some(self.to.handler)
            || rules.forge(name) != self.to.rules.forge(name)
            || rules.model(name) != self.to.rules.model(name)
        {
            return Err(failed(format!("{name} is no longer allowed")));
        }
        let secret = match rules.secrets.for_host(name) {
            None => None,
            Some(b) => {
                let value = self.rt.secret(&rules, &b.name).await;
                Some((
                    b,
                    value.map_err(|no| {
                        Stop::NoSecret(format!("secret {}: {}", b.name, no.why), no.by)
                    })?,
                ))
            }
        };
        if let Some((b, value)) = &secret {
            let added = value.add(&b.r#as, request.headers_mut());
            added.map_err(|why| failed(format!("secret {}: {why}", b.name)))?;
        }
        let model = match (self.to.handler, rules.model(name)) {
            (HandlerKind::Model, Some(b)) => {
                let rt = self.rt.clone();
                let applied = async move {
                    let tenant = rt.cfg.name.clone();
                    rt.credentials.apply(b, &tenant, request, now_unix()).await
                };
                let (r, used) = applied.await.map_err(|d| match d {
                    Denied::Refused(r) => Stop::Refused(r),
                    Denied::Missing(why) => Stop::NoSecret(why, By::Gateway),
                    Denied::Failed(why) => failed(format!("credential {}: {why}", b.name)),
                })?;
                request = r;
                used
            }
            (HandlerKind::Model, None) => {
                return Err(failed(format!("{name} has no model credential any more")));
            }
            _ => None,
        };
        let head = *request.method() == Method::HEAD;
        let mut to = None;
        let sent = async {
            let connecting = |addr: &Dest| {
                to = Some(addr.to_string());
                let used = secret.as_ref().map(|(b, _)| b.name.as_str());
                let used = used.or(model.as_ref().map(|u| u.name.as_str()));
                self.rec.connecting(addr, &operation, used);
            };
            let (tcp, at) = self
                .rt
                .reach(
                    name,
                    self.to.port,
                    None,
                    self.to.rule.clone(),
                    |ip| (self.no_longer)(Some(ip)),
                    connecting,
                )
                .await?;
            self.to.reached.store(at.at().into(), Ordering::Relaxed);
            let tls = read(&self.rt.shared().upstream_tls);
            exchange(name, &tls, tcp, request).await
        };
        let mut response = sent.await.map_err(Stop::Failed)?;
        self.log(
            false,
            &format!(
                "allow operation={operation} to={} status={}",
                to.unwrap_or_default(),
                response.status().as_u16()
            ),
        );
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            return Err(failed(format!("{name} changed the protocol")));
        }
        let secret = match secret {
            None => None,
            Some((b, value)) => {
                if response.status() == StatusCode::UNAUTHORIZED {
                    rules.secrets.rejected(&b.name, &value);
                }
                if !is_readable(response.headers()) {
                    return Err(failed(format!(
                        "{name} sent a compressed response though asked not to: it cannot be searched for the secret"
                    )));
                }
                value.clean_headers(response.headers_mut());
                // the text after the status, for one
                response.extensions_mut().clear();
                Some(value)
            }
        };
        // a credential of a model provider: its responses are searched, but for streams of events,
        // which pass as they come: searching holds back the end of each piece until more comes
        let mut scanned = None;
        if let Some(u) = model {
            if u.aws && expired_token(response.headers()) {
                let what = format!("credential={} expired, says {name}", u.name);
                self.log(false, &what);
            }
            for k in &u.known {
                k.clean_headers(response.headers_mut());
            }
            response.extensions_mut().clear();
            if !(response.status().is_success() && is_event_stream(response.headers())) {
                if !is_readable(response.headers()) {
                    return Err(failed(format!(
                        "{name} sent a compressed response though asked not to: it cannot be searched for the credential"
                    )));
                }
                scanned = Some(u.known);
            }
        }
        end_to_end(response.headers_mut());
        // with a secret it would tell how long one is that the server says back
        if !head || secret.is_some() || scanned.is_some() {
            response.headers_mut().remove(header::CONTENT_LENGTH);
        }
        Ok(response.map(|(body, conn)| {
            let body = FromServer {
                body,
                _conn: conn,
                shared: shared.clone(),
                rec: self.rec.clone(),
            };
            let body = match secret {
                None => body.boxed_unsync(),
                Some(value) => Cleaned::new(body.boxed_unsync(), value).boxed_unsync(),
            };
            let all = scanned.into_iter().flatten();
            all.fold(body, |body, k| Cleaned::new(body, k).boxed_unsync())
        }))
    }
}

/// What AWS answers to a credential past its expiry.
/// AWS's event stream or server-sent events.
fn is_event_stream(h: &HeaderMap) -> bool {
    let ct = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok());
    let ct = ct.unwrap_or_default().split(';').next().unwrap_or_default();
    let ct = ct.trim().to_ascii_lowercase();
    ct == "application/vnd.amazon.eventstream" || ct == "text/event-stream"
}

fn expired_token(h: &HeaderMap) -> bool {
    let t = h.get("x-amzn-errortype").map(HeaderValue::as_bytes);
    t.is_some_and(|t| t.starts_with(b"ExpiredToken"))
}

/// Whether the body is what it says, not something that has to be unpacked first.
pub(crate) fn is_readable(h: &HeaderMap) -> bool {
    let only = |name: HeaderName, plain: &str| {
        h.get_all(name)
            .iter()
            .all(|v| v.as_bytes().eq_ignore_ascii_case(plain.as_bytes()))
    };
    only(header::CONTENT_ENCODING, "identity") && only(header::TRANSFER_ENCODING, "chunked")
}

/// The request as it goes on: to `name`, whatever the handler made of it.
pub(crate) fn upstream_request(
    name: &str,
    r: Request<Body>,
    shared: &Arc<Shared>,
) -> Result<Request<Body>, String> {
    let bad = "the handler made a request that cannot be sent";
    let (mut p, body) = r.into_parts();
    let mut path = p
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    // `https://api.example?x=1`
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    p.uri = path.parse::<Uri>().map_err(|_| bad)?;
    p.version = Version::HTTP_11;
    end_to_end(&mut p.headers);
    p.headers.remove(header::CONTENT_LENGTH);
    let host = HeaderValue::from_str(name).map_err(|_| bad)?;
    p.headers.insert(header::HOST, host);
    // for some methods hyper leaves out a body of unknown length unless this says there is one
    if !body.is_end_stream() && body.size_hint().exact().is_none() {
        let chunked = HeaderValue::from_static("chunked");
        p.headers.insert(header::TRANSFER_ENCODING, chunked);
    }
    let shared = shared.clone();
    Ok(Request::from_parts(
        p,
        Judged { body, shared }.boxed_unsync(),
    ))
}

/// A proxy that opens TLS shows a certificate of its own for every name.
fn opened(proxied: bool, e: &std::io::Error) -> &'static str {
    use tokio_rustls::rustls;
    use tokio_rustls::rustls::{CertificateError::UnknownIssuer, Error::InvalidCertificate};
    let inner = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
    match inner {
        Some(InvalidCertificate(UnknownIssuer)) if proxied => {
            ". A proxy on the way that opens TLS itself is not supported"
        }
        _ => "",
    }
}

/// Sends the request on a connection of its own, which ends when its set is dropped.
pub(crate) async fn exchange(
    name: &str,
    tls: &UpstreamTls,
    up: Up,
    r: Request<Body>,
) -> Result<Response<(Incoming, JoinSet<()>)>, NoWay> {
    let proxied = up.is_proxied();
    let tls = match tls {
        Ok(c) => TlsConnector::from(c.clone()),
        Err(e) => {
            let why = format!("no server's certificate can be checked: {e}");
            return Err(NoWay::plain(why));
        }
    };
    let server = ServerName::try_from(name.to_string());
    let server = server.map_err(|e| NoWay::plain(e.to_string()))?;
    let tls = timeout(CONNECT_TIMEOUT, tls.connect(server, up))
        .await
        .map_err(|_| NoWay::plain(format!("TLS with {name}: timed out")))?
        .map_err(|e| {
            let told = format!("TLS with {name}: {e}");
            // a zone is not told of a proxy
            let full = format!("{told}{}", opened(proxied, &e));
            NoWay { told, full }
        })?;
    let (mut sender, conn) = client::conn::http1::Builder::new()
        .max_buf_size(MAX_BUF)
        .handshake(TokioIo::new(tls))
        .await
        .map_err(|e| NoWay::plain(format!("{name}: {e}")))?;
    let mut task = JoinSet::new();
    task.spawn(async move {
        let _ = conn.await;
    });
    let response = sender
        .send_request(r)
        .await
        .map_err(|e| NoWay::plain(format!("no response from {name}: {e}")))?;
    Ok(response.map(|body| (body, task)))
}

/// Leaves only the headers that are for the other end.
pub(crate) fn end_to_end(h: &mut HeaderMap) {
    let named: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| n.trim().parse().ok())
        .collect();
    // CGI and what came after it read `X_Original_URL` as the same header
    let spelled = |n: &&HeaderName| {
        n.as_str().contains('_')
            && NOT_FORWARDED
                .iter()
                .any(|f| f.as_str() == n.as_str().replace('_', "-"))
    };
    let named = named.into_iter().chain(h.keys().filter(spelled).cloned());
    for n in named.collect::<Vec<_>>().iter().chain(&NOT_FORWARDED) {
        h.remove(n);
    }
}

/// Of one request: between the bodies, which the handler and the connection upstream own, and
/// the session.
#[derive(Default)]
pub(crate) struct Shared {
    /// Why the handler ended the body
    refusal: Mutex<Option<Refusal>>,
    /// The body, once nobody reads it any more
    rest: Mutex<Option<Incoming>>,
}

fn put<T>(m: &Mutex<Option<T>>, v: T) {
    *m.lock().unwrap_or_else(|p| p.into_inner()) = Some(v);
}

fn take<T>(m: &Mutex<Option<T>>) -> Option<T> {
    m.lock().unwrap_or_else(|p| p.into_inner()).take()
}

impl Shared {
    pub(crate) fn refusal(&self) -> Option<Refusal> {
        take(&self.refusal)
    }

    fn unread(&self) -> Option<Incoming> {
        take(&self.rest).filter(|b| !b.is_end_stream())
    }
}

/// The client's body as the handler gets it. Trailers are dropped: nobody judges them.
struct FromZone {
    body: Option<Incoming>,
    shared: Arc<Shared>,
}

impl http_body::Body for FromZone {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let Some(b) = self.body.as_mut() else {
            return Poll::Ready(None);
        };
        loop {
            match ready!(Pin::new(&mut *b).poll_frame(cx)) {
                Some(Ok(f)) if !f.is_data() => continue,
                other => return Poll::Ready(other.map(|r| r.map_err(Into::into))),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.as_ref().is_none_or(|b| b.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        self.body
            .as_ref()
            .map(|b| b.size_hint())
            .unwrap_or_default()
    }
}

impl Drop for FromZone {
    fn drop(&mut self) {
        if let Some(b) = self.body.take() {
            put(&self.shared.rest, b);
        }
    }
}

/// The body as the handler returned it, which may refuse on the way.
struct Judged {
    body: Body,
    shared: Arc<Shared>,
}

impl http_body::Body for Judged {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let r = ready!(Pin::new(&mut self.body).poll_frame(cx));
        Poll::Ready(match r {
            Some(Err(e)) => Some(Err(match e.downcast::<Refusal>() {
                Ok(r) => {
                    let why = r.why.clone();
                    put(&self.shared.refusal, *r);
                    String::from(why).into()
                }
                Err(e) => e,
            })),
            other => other,
        })
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// The server's body, and the connection it comes on.
struct FromServer {
    body: Incoming,
    _conn: JoinSet<()>,
    shared: Arc<Shared>,
    rec: Requests,
}

impl Drop for FromServer {
    fn drop(&mut self) {
        // the server answered before it had the whole body, and then the handler refused it: the
        // client sees the connection end
        if let Some(r) = self.shared.refusal() {
            self.rec.refuse(&r);
        }
    }
}

impl http_body::Body for FromServer {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Pin::new(&mut self.body)
            .poll_frame(cx)
            .map(|o| o.map(|r| r.map_err(Into::into)))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// A response to a request with a secret, without the secret. Trailers are dropped.
pub(crate) struct Cleaned {
    body: Body,
    value: Arc<Known>,
    /// What came and may be the beginning of it
    held: Vec<u8>,
    done: bool,
}

impl Cleaned {
    pub(crate) fn new(body: Body, value: Arc<Known>) -> Cleaned {
        Cleaned {
            body,
            value,
            held: Vec::new(),
            done: false,
        }
    }
}

impl http_body::Body for Cleaned {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let me = &mut *self;
        while !me.done {
            match ready!(Pin::new(&mut me.body).poll_frame(cx)) {
                Some(Ok(f)) => match f.into_data() {
                    Ok(b) => me.held.extend_from_slice(&b),
                    Err(_) => continue,
                },
                Some(Err(e)) => {
                    me.done = true;
                    me.held.clear();
                    return Poll::Ready(Some(Err(e)));
                }
                None => me.done = true,
            }
            let out = me.value.clean(&mut me.held, me.done);
            if !out.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(out.into()))));
            }
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.held.is_empty() && (self.done || self.body.is_end_stream())
    }
}

/// Bytes of the client's connection, and when the last one moved.
struct Meter {
    t0: Instant,
    up: AtomicU64,
    down: AtomicU64,
    last_ms: AtomicU64,
}

impl Meter {
    fn new() -> Meter {
        Meter {
            t0: Instant::now(),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            last_ms: AtomicU64::new(0),
        }
    }

    fn moved(&self, way: &AtomicU64, n: usize) {
        if n > 0 {
            way.fetch_add(n as u64, Ordering::Relaxed);
            let ms = u64::try_from(self.t0.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.last_ms.store(ms, Ordering::Relaxed);
        }
    }

    fn bytes(&self) -> (u64, u64) {
        (
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
        )
    }

    /// Done once no byte has moved for `idle`.
    async fn idle(&self, idle: Duration) {
        loop {
            let last = self.t0 + Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
            if last.elapsed() >= idle {
                return;
            }
            tokio::time::sleep_until((last + idle).into()).await;
        }
    }
}

/// The client's connection, with what was read of it already in front.
struct Metered {
    s: TcpStream,
    first: Bytes,
    meter: Arc<Meter>,
}

impl AsyncRead for Metered {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        if self.first.is_empty() {
            ready!(Pin::new(&mut self.s).poll_read(cx, buf))?;
        } else {
            let n = self.first.len().min(buf.remaining());
            buf.put_slice(&self.first.split_to(n));
        }
        self.meter
            .moved(&self.meter.up, buf.filled().len() - before);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Metered {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.s).poll_write(cx, buf))?;
        self.meter.moved(&self.meter.down, n);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.s).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.s).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use sekimore_gw_egress::tls::{self, Ca};
    use std::collections::VecDeque;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A body that comes in pieces, as a handler's wrapper returns it.
    struct Pieces(VecDeque<Result<&'static str, Refusal>>);

    impl http_body::Body for Pieces {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            Poll::Ready(self.0.pop_front().map(|p| match p {
                Ok(b) => Ok(Frame::data(Bytes::from(b))),
                Err(r) => Err(r.into()),
            }))
        }
    }

    /// What a server that trusts nobody but answers everybody read, and what became of it.
    async fn send(
        pieces: Vec<Result<&'static str, Refusal>>,
        trusts_it: bool,
    ) -> (String, Result<StatusCode, String>, Option<Refusal>) {
        let ca = Ca::new("server").unwrap();
        let roots = std::env::temp_dir().join(format!(
            "sekimore-gw-roots-{}-{trusts_it}-{}",
            std::process::id(),
            pieces.len()
        ));
        let other = Ca::new("other").unwrap();
        std::fs::write(&roots, if trusts_it { ca.pem() } else { other.pem() }).unwrap();
        let upstream_tls = tls::client(&roots);
        std::fs::remove_file(&roots).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let acceptor = TlsAcceptor::from(ca.server("api.example").unwrap());
        let server = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut got = Vec::new();
            if let Ok(mut s) = acceptor.accept(s).await {
                let mut b = [0u8; 4096];
                while !got.ends_with(b"0\r\n\r\n") {
                    match s.read(&mut b).await {
                        Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
                        _ => break,
                    }
                }
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
            String::from_utf8(got).unwrap()
        });
        let shared = Arc::new(Shared::default());
        let r = Request::post("https://wrong.example/a?b=1")
            .header("host", "wrong.example")
            .header("connection", "x-hop")
            .header("x-hop", "1")
            .header("content-length", "3")
            .body(Pieces(pieces.into()).boxed_unsync())
            .unwrap();
        let r = upstream_request("api.example", r, &shared).unwrap();
        let out = exchange("api.example", &upstream_tls, tcp.into(), r).await;
        let out = out.map(|r| r.status()).map_err(|no| no.full);
        (server.await.unwrap(), out, shared.refusal())
    }

    #[tokio::test]
    async fn a_request_goes_to_the_name_of_the_rules_whatever_the_handler_returns() {
        let (got, out, refused) = send(vec![Ok("one"), Ok("two")], true).await;
        assert_eq!(out, Ok(StatusCode::OK));
        assert!(refused.is_none());
        assert!(got.starts_with("POST /a?b=1 HTTP/1.1\r\n"), "{got}");
        assert!(got.contains("host: api.example\r\n"), "{got}");
        assert!(!got.contains("wrong.example") && !got.contains("x-hop"));
        assert!(!got.contains("content-length"), "{got}");
        assert!(got.ends_with("3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n"), "{got}");
    }

    #[tokio::test]
    async fn a_path_that_is_only_a_query_gets_its_slash() {
        let shared = Arc::new(Shared::default());
        let r = Request::get("https://api.example?x=1").body(full(Bytes::new()));
        let r = upstream_request("api.example", r.unwrap(), &shared).unwrap();
        assert_eq!(r.uri(), "/?x=1");
        assert!(!r.headers().contains_key("transfer-encoding"));
    }

    #[tokio::test]
    async fn a_refusal_in_the_middle_leaves_the_request_without_its_end() {
        let no = Refusal::forbidden("not this branch");
        let (got, out, refused) = send(vec![Ok("one"), Err(no), Ok("two")], true).await;
        assert!(out.is_err());
        assert_eq!(&*refused.unwrap().why, "not this branch");
        assert!(!got.contains("two") && !got.ends_with("0\r\n\r\n"), "{got}");
    }

    #[tokio::test]
    async fn nothing_is_sent_to_a_server_whose_certificate_is_not_good() {
        let (got, out, _) = send(vec![Ok("secret")], false).await;
        assert!(out.unwrap_err().contains("certificate"));
        assert_eq!(got, "");
    }

    #[test]
    fn headers_about_the_connection_stay_behind() {
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("connection", "close, X-Mine"),
            ("x-mine", "1"),
            ("proxy-connection", "keep-alive"),
            ("transfer-encoding", "chunked"),
            ("expect", "100-continue"),
            ("upgrade", "h2c"),
            ("X_HTTP_Method-Override", "DELETE"),
            ("x_original_url", "/b"),
            ("accept", "*/*"),
        ] {
            h.append(k.parse::<HeaderName>().unwrap(), v.parse().unwrap());
        }
        end_to_end(&mut h);
        assert_eq!(h.keys().map(|k| k.as_str()).collect::<Vec<_>>(), ["accept"]);
    }

    #[tokio::test]
    async fn the_secret_does_not_come_back_in_a_body_that_comes_in_pieces() {
        let secret = crate::secrets::Secret::new(b"tok-12345678".to_vec()).unwrap();
        let got = Cleaned {
            body: Pieces(["a tok-1", "2345", "678 b", " tok-1"].map(Ok).into()).boxed_unsync(),
            value: Arc::new(Known::new(secret, &[])),
            held: Vec::new(),
            done: false,
        };
        let got = got.collect().await.unwrap().to_bytes();
        assert_eq!(got, "a [redacted by the gateway] b tok-1");
    }

    #[tokio::test]
    async fn trailers_of_a_response_with_a_secret_are_dropped() {
        let secret = crate::secrets::Secret::new(b"tok-12345678".to_vec()).unwrap();
        let trailers = HeaderMap::from_iter([("x-t".parse().unwrap(), "1".parse().unwrap())]);
        let body = full(Bytes::from("a")).with_trailers(std::future::ready(Some(Ok(trailers))));
        let got = Cleaned {
            body: body.boxed_unsync(),
            value: Arc::new(Known::new(secret, &[])),
            held: Vec::new(),
            done: false,
        };
        let got = got.collect().await.unwrap();
        assert!(got.trailers().is_none());
        assert_eq!(got.to_bytes(), "a");
    }

    #[test]
    fn a_packed_response_cannot_be_searched() {
        for (k, v, ok) in [
            ("content-type", "gzip", true),
            ("content-encoding", "identity", true),
            ("content-encoding", "gzip", false),
            ("content-encoding", "identity, br", false),
            ("transfer-encoding", "chunked", true),
            ("transfer-encoding", "gzip, chunked", false),
        ] {
            let h = HeaderMap::from_iter([(k.parse().unwrap(), v.parse().unwrap())]);
            assert_eq!(is_readable(&h), ok, "{k}: {v}");
        }
    }

    #[tokio::test]
    async fn idle_counts_from_the_last_byte() {
        let (m, t0) = (Meter::new(), Instant::now());
        tokio::time::sleep(Duration::from_millis(60)).await;
        m.moved(&m.up, 3);
        m.idle(Duration::from_millis(100)).await;
        assert!(t0.elapsed() >= Duration::from_millis(159));
        assert_eq!(m.bytes(), (3, 0));
    }
}
