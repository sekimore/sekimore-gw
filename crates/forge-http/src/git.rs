//! git's smart HTTP protocol. A fetch is streamed both ways; a push goes through the judge.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_ENCODING, CONTENT_TYPE};
use http::{HeaderName, Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use sekimore_gw_forge::Denied;
use sekimore_gw_forge::advert::Advertisement;
use sekimore_gw_forge::api::{self, Reply};
use sekimore_gw_forge::git_http::{GitRequest, Step};
use sekimore_gw_forge::pack::Limits;
use sekimore_gw_forge::push::{PushJudge, Verdict as Judged};
use sekimore_gw_forge::rules::Service;
use sekimore_gw_handler::{Answer, Auth, Body, BoxError, Refusal, SendError, Verdict, full};
use tokio::sync::mpsc;

use crate::{Ask, collect, request, response, sign_in, status, status_of};

const GIT_PROTOCOL: HeaderName = HeaderName::from_static("git-protocol");
/// All refs of a repository, as the forge lists them.
const MAX_REFS: usize = 64 << 20;
/// The forge's answer to a question.
const MAX_ANSWER: usize = 4 << 20;

fn refuse(d: &Denied) -> Refusal {
    let mut r = Refusal::new(status(d), d.message.clone());
    // the message can name a ref or a file, which is not for the record
    r.why = d.kind.into();
    r
}

fn failed(ask: &Ask, e: &SendError) -> Refusal {
    match e {
        SendError::NoCredential(why) => {
            let mut r = Refusal::new(status_of(e), sign_in(&ask.relay));
            r.why.clone_from(why);
            r
        }
        SendError::Failed(why) => Refusal::new(status_of(e), why.as_str()),
    }
}

pub async fn judge(ask: &Ask, r: Request<Body>) -> Result<Verdict, Refusal> {
    let (r, body) = r.into_parts();
    let target = r.uri.path_and_query().map_or("/", |p| p.as_str());
    let git = match GitRequest::read(&ask.relay.forge, r.method.as_str(), target) {
        None => {
            let why = format!(
                "only git reaches {}; the forge's API is at {}",
                ask.relay.host, ask.relay.api
            );
            return Err(Refusal::forbidden(why));
        }
        Some(git) => git.map_err(|d| refuse(&d))?,
    };
    let sent = |h: &HeaderName| r.headers.get(h).and_then(|v| v.to_str().ok());
    let protocol = git.protocol(sent(&GIT_PROTOCOL));
    let encoding = sent(&CONTENT_ENCODING).map(str::to_string);
    if r.headers.contains_key(CONTENT_ENCODING) {
        let fetch = git.step == Step::Exchange && git.auth.service() == Service::UploadPack;
        if !fetch || !matches!(encoding.as_deref(), Some("gzip" | "x-gzip")) {
            return Err(Refusal::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "git does not send this encoded",
            ));
        }
    }
    let (operation, response) = match (git.step, git.auth.service()) {
        (Step::Refs, Service::UploadPack) => {
            let r = refs(ask, &git, "git-fetch", protocol).await?;
            ("git-fetch", stream(&git, "advertisement", r))
        }
        (Step::Refs, Service::ReceivePack) => {
            let a = advertisement(ask, &git).await?;
            let body = full(a.for_zone().into());
            (
                "git-push",
                stream(&git, "advertisement", Response::new(body)),
            )
        }
        (Step::Exchange, Service::UploadPack) => {
            let kind = "application/x-git-upload-pack-request";
            let accept = "application/x-git-upload-pack-result";
            let mut h = vec![(CONTENT_TYPE, kind), (ACCEPT, accept)];
            h.extend(protocol.map(|p| (GIT_PROTOCOL, p)));
            h.extend(encoding.as_deref().map(|e| (CONTENT_ENCODING, e)));
            let q = request(Method::POST, &git.target(), &h, body)?;
            let r = send(ask, "git-fetch", q).await?;
            ("git-fetch", stream(&git, "result", r))
        }
        (Step::Exchange, Service::ReceivePack) => ("git-push", push(ask, &git, body).await?),
    };
    Ok(Verdict::Answer(Answer {
        operation: operation.into(),
        response,
    }))
}

fn stream(git: &GitRequest, what: &str, r: Response<Body>) -> Response<Body> {
    let kind = format!("application/x-{}-{what}", git.auth.service().as_str());
    response(StatusCode::OK, &kind, r.into_body())
}

/// To the git host, with the credential. Only a 200 comes back.
async fn send(
    ask: &Ask,
    operation: &'static str,
    q: Request<Body>,
) -> Result<Response<Body>, Refusal> {
    // the user name GitHub documents for tokens; it takes any
    let auth = Auth::Basic {
        user: "x-access-token",
        secret: ask.relay.secret.clone(),
    };
    let r = ask.send(operation, &ask.relay.host, auth, q).await;
    good(ask, r.map_err(|e| failed(ask, &e))?)
}

fn good(ask: &Ask, r: Response<Body>) -> Result<Response<Body>, Refusal> {
    let host = &ask.relay.host;
    let (status, why) = match r.status().as_u16() {
        200 => return Ok(r),
        // not 401: git would ask the zone for a password
        401 => (
            StatusCode::FORBIDDEN,
            format!(
                "{host} does not accept the person's credential any more: the person has to sign in again. {}",
                api::ASK
            ),
        ),
        403 => (
            StatusCode::FORBIDDEN,
            format!("{host} does not let the person do this"),
        ),
        404 => (
            StatusCode::NOT_FOUND,
            format!("{host} does not show this repository to the person's sign-in"),
        ),
        300..=399 => (
            StatusCode::FORBIDDEN,
            format!(
                "{host} has the repository under another name now, and the approved rules name the old one"
            ),
        ),
        s => (StatusCode::BAD_GATEWAY, format!("{host} answers {s}")),
    };
    Err(Refusal::new(status, why))
}

async fn refs(
    ask: &Ask,
    git: &GitRequest,
    operation: &'static str,
    protocol: Option<&str>,
) -> Result<Response<Body>, Refusal> {
    let service = git.auth.service().as_str();
    let target = format!("/{}.git/info/refs?service={service}", git.auth.repo().name);
    let mut h = vec![(ACCEPT, "*/*")];
    h.extend(protocol.map(|p| (GIT_PROTOCOL, p)));
    let q = request(Method::GET, &target, &h, full(Bytes::new()))?;
    send(ask, operation, q).await
}

/// Where the forge's refs are, as the gateway itself reads them for this push.
async fn advertisement(ask: &Ask, git: &GitRequest) -> Result<Advertisement, Refusal> {
    let bad = |why: String| {
        let why = format!("the refs of the repository cannot be read: {why}");
        Refusal::new(StatusCode::BAD_GATEWAY, why)
    };
    let r = refs(ask, git, "git-push", None).await?;
    let body = collect(r.into_body(), MAX_REFS).await.map_err(bad)?;
    Advertisement::read(&body).map_err(bad)
}

/// What became of feeding the judge.
enum Fed {
    Allowed,
    Denied(Refusal),
    /// The forge takes no more of the push
    Stopped,
}

async fn push(ask: &Ask, git: &GitRequest, body: Body) -> Result<Response<Body>, Refusal> {
    // judging one takes up to the limits of the judge in memory
    let _turn = ask.turns.pushes.acquire().await;
    let refs = advertisement(ask, git).await?;
    let judge = PushJudge::new(&git.auth, refs, Limits::default()).map_err(|d| refuse(&d))?;
    let (tx, mut rx) = mpsc::channel(1);
    let feed = feed(ask, git, judge, body, tx);
    let upload = async {
        // no request before the judge lets something go: a push it refuses by the names of its
        // refs is never seen upstream
        let Some(first) = rx.recv().await else {
            return std::future::pending().await;
        };
        let body = Pieces {
            first: Some(first),
            rx,
            ended: false,
        };
        let kind = "application/x-git-receive-pack-request";
        let accept = "application/x-git-receive-pack-result";
        let h = [(CONTENT_TYPE, kind), (ACCEPT, accept)];
        let q = request(Method::POST, &git.target(), &h, body.boxed_unsync())?;
        send(ask, "git-push", q).await
    };
    tokio::pin!(feed, upload);
    let (fed, early) = tokio::select! {
        biased;
        fed = &mut feed => (fed, None),
        // an answer before the end: when it is a good one, the push still has to be judged
        r = &mut upload => (feed.await, Some(r)),
    };
    match (fed, early) {
        // returning drops what is still being sent, which has no end yet
        (Fed::Denied(r), _) => Err(r),
        (_, Some(r)) => Ok(stream(git, "result", r?)),
        (Fed::Allowed | Fed::Stopped, None) => Ok(stream(git, "result", upload.await?)),
    }
}

/// Reads the push, judges it, and hands on what may go. The bytes that complete it go last, and
/// only when it is allowed.
async fn feed(
    ask: &Ask,
    git: &GitRequest,
    mut judge: PushJudge,
    mut body: Body,
    tx: mpsc::Sender<Piece>,
) -> Fed {
    let denied = |judge: &PushJudge, d: &Denied| match judge.refusal(d) {
        // to git a push that was answered with a report of what was refused
        Some(report) => Fed::Denied(Refusal {
            why: d.kind.into(),
            response: stream(git, "result", Response::new(full(Bytes::new())))
                .map(|_| report.into()),
        }),
        None => Fed::Denied(refuse(d)),
    };
    let broken = || {
        let why = "the gateway could not judge the push";
        Fed::Denied(Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, why))
    };
    loop {
        let data = match body.frame().await {
            None => break,
            Some(Err(e)) => {
                let why = format!("the push ends early: {e}");
                return Fed::Denied(Refusal::new(StatusCode::BAD_REQUEST, why));
            }
            Some(Ok(f)) => match f.into_data() {
                Ok(d) => d,
                Err(_) => continue,
            },
        };
        // inflating and hashing are work for the processor
        let fed = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let r = judge.feed(&data, &mut out);
            (judge, out, r)
        });
        let Ok((back, out, r)) = fed.await else {
            return broken();
        };
        judge = back;
        if let Err(d) = r {
            return denied(&judge, &d);
        }
        if !out.is_empty() && tx.send(Piece::Data(out.into())).await.is_err() {
            return Fed::Stopped;
        }
    }
    let mut out = Vec::new();
    loop {
        let finished = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let r = judge.finish(&mut out);
            (judge, out, r)
        });
        let Ok((back, more, r)) = finished.await else {
            return broken();
        };
        judge = back;
        out.extend(more);
        match r {
            Err(d) => return denied(&judge, &d),
            Ok(Judged::Allowed) => break,
            Ok(Judged::Ask(q)) => {
                let a = question(ask, api::ancestor_request(&git.auth, &q), |r| {
                    api::ancestor_answer(r)
                });
                judge.answer(q, a.await);
            }
            Ok(Judged::AskKinds(names)) => {
                let a = question(ask, api::kinds_request(&git.auth, &names), |r| {
                    api::kinds_answer(r, names.len())
                });
                judge.answer_kinds(&names, a.await);
            }
        }
    }
    let sent = async {
        if !out.is_empty() {
            tx.send(Piece::Data(out.into())).await?;
        }
        tx.send(Piece::End).await
    };
    match sent.await {
        Ok(()) => Fed::Allowed,
        Err(_) => Fed::Stopped,
    }
}

/// Asks the forge's API something the judge has to know.
async fn question<T>(
    ask: &Ask,
    q: api::Request,
    read: impl FnOnce(Reply<'_>) -> Result<T, String>,
) -> Result<T, String> {
    let r = crate::api::send(ask, "git-push", q)
        .await
        .map_err(|e| e.to_string())?;
    let status = r.status().as_u16();
    let body = collect(r.into_body(), MAX_ANSWER).await?;
    read(Reply {
        status,
        body: &body,
        ..Reply::default()
    })
}

enum Piece {
    Data(Bytes),
    /// Without this the body has no end
    End,
}

/// The push as it goes upstream.
struct Pieces {
    first: Option<Piece>,
    rx: mpsc::Receiver<Piece>,
    ended: bool,
}

impl http_body::Body for Pieces {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        let next = match self.first.take() {
            Some(p) => Some(p),
            None => std::task::ready!(self.rx.poll_recv(cx)),
        };
        Poll::Ready(match next {
            Some(Piece::Data(b)) => Some(Ok(Frame::data(b))),
            Some(Piece::End) => {
                self.ended = true;
                None
            }
            None => Some(Err("the push was refused".into())),
        })
    }
}
