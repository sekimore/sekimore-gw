//! git's smart HTTP protocol. A fetch is streamed both ways; a push goes through the judge.

use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_ENCODING, CONTENT_TYPE};
use http::{HeaderName, Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use sekimore_gw_forge::advert::Advertisement;
use sekimore_gw_forge::api::{self, Reply, size};
use sekimore_gw_forge::git_http::{GitRequest, Step};
use sekimore_gw_forge::pack::Limits;
use sekimore_gw_forge::push::{PushJudge, Verdict as Judged};
use sekimore_gw_forge::rules::Service;
use sekimore_gw_forge::{Asked, Denied};
use sekimore_gw_handler::{Answer, Auth, Body, BoxError, Refusal, SendError, Verdict, full};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::room::Held;
use crate::stream::{IDLE, Push, kept, placed, timed};
use crate::{
    Ask, GIT, Unread, beginning, collect, request, response, sign_in_again, status, status_of,
    unsent,
};

const GIT_PROTOCOL: HeaderName = HeaderName::from_static("git-protocol");
/// All refs of a repository, as the forge lists them. As in the 0.3 gateway.
const MAX_REFS: usize = 16 << 20;
/// Times its length: the list and what is made of it.
const COPIES: usize = 4;
/// The forge's answer to a question.
const MAX_ANSWER: usize = 4 << 20;
/// What a push or a list of refs begins with, for small work.
const START: usize = 2 << 20;
/// How much of a push is judged at a time: inflated it is a thousand times as much at most.
const PIECE: usize = 1 << 10;
/// How long a request waits for others to end: for its place, and for its turn at a list of refs.
const PLACE: Duration = Duration::from_secs(20);
/// For the refs, or for the answer to a question.
const SOON: Duration = Duration::from_secs(60);

fn refuse(d: &Denied) -> Refusal {
    let mut r = Refusal::new(status(d), d.message.clone());
    // the message can name a ref or a file, which is not for the record
    r.why = d.kind.into();
    r
}

fn failed(ask: &Ask, e: &SendError) -> Refusal {
    let why = e.to_string();
    let says = unsent(&ask.relay, e).map_or_else(|| why.clone(), |(_, says)| says);
    let mut r = Refusal::new(status_of(e), says);
    r.why = why.into();
    r
}

pub async fn judge(
    ask: &Ask,
    r: Request<Body>,
    asked: &OnceLock<Asked>,
) -> Result<Verdict, Refusal> {
    let (r, body) = r.into_parts();
    let target = r.uri.path_and_query().map_or("/", |p| p.as_str());
    asked.get_or_init(|| Asked::git(&ask.relay.forge, target));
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
    let place = timeout(PLACE, ask.turns.git.clone().acquire_owned()).await;
    let Ok(Ok(place)) = place else {
        return Err(refuse(&Denied {
            kind: "busy",
            message: format!(
                "{GIT} fetches and pushes of this zone are open already. Try it again when one has ended"
            ),
        }));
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
            let r = soon(refs(ask, &git, "git-fetch", protocol)).await?;
            ("git-fetch", stream(&git, "advertisement", r))
        }
        (Step::Refs, Service::ReceivePack) => {
            // while a forge says nothing, those that wait keep places a fetch could have
            let turn = timeout(PLACE, ask.turns.refs.acquire()).await;
            let _turn = turn.map_err(|_| {
                waits(format!(
                    "earlier pushes of this zone wait for {}, which has not answered with its branches",
                    ask.relay.host
                ))
            })?;
            let room = &ask.turns.room;
            let mut held = room.take(START).await.map_err(|d| refuse(&d))?;
            let (a, _) = advertisement(ask, &git, &mut held).await?;
            let list = held.work(0, move || a.for_zone()).await;
            let mut list = list.map_err(|d| refuse(&d))?;
            list.shrink_to_fit();
            held.shrink(list.len());
            let kind = "application/x-git-receive-pack-advertisement";
            let body = kept(list.into(), held);
            ("git-push", response(StatusCode::OK, kind, body))
        }
        (Step::Exchange, Service::UploadPack) => {
            let kind = "application/x-git-upload-pack-request";
            let accept = "application/x-git-upload-pack-result";
            let mut h = vec![(CONTENT_TYPE, kind), (ACCEPT, accept)];
            h.extend(protocol.map(|p| (GIT_PROTOCOL, p)));
            h.extend(encoding.as_deref().map(|e| (CONTENT_ENCODING, e)));
            let q = request(Method::POST, &git.target(), &h, body)?;
            let r = send(ask, &git, "git-fetch", q);
            let late = |_| too_late("the forge does not answer");
            let r = timeout(IDLE, r).await.map_err(late)??;
            ("git-fetch", stream(&git, "result", r))
        }
        (Step::Exchange, Service::ReceivePack) => ("git-push", push(ask, &git, body).await?),
    };
    Ok(Verdict::Answer(Answer {
        operation: operation.into(),
        response: response.map(|b| placed(b, place)),
    }))
}

fn stream(git: &GitRequest, what: &str, r: Response<Body>) -> Response<Body> {
    let kind = format!("application/x-{}-{what}", git.auth.service().as_str());
    response(StatusCode::OK, &kind, timed(r.into_body()))
}

fn too_late(why: &str) -> Refusal {
    Refusal::new(StatusCode::GATEWAY_TIMEOUT, why)
}

async fn soon<T>(f: impl Future<Output = Result<T, Refusal>>) -> Result<T, Refusal> {
    let late = |_| too_late("the forge does not say in time what refs the repository has");
    timeout(SOON, f).await.map_err(late)?
}

/// To the git host, with the credential. Only a 200 comes back.
async fn send(
    ask: &Ask,
    git: &GitRequest,
    operation: &'static str,
    q: Request<Body>,
) -> Result<Response<Body>, Refusal> {
    // the user name GitHub documents for tokens; it takes any
    let auth = Auth::Basic {
        user: "x-access-token",
    };
    let repo = git.auth.repo();
    let about = (repo.name.as_str(), Some(repo.owner()));
    let r = ask.send(operation, &ask.relay.host, auth, about, q).await;
    let r = r.map_err(|e| failed(ask, &e))?;
    if r.status() == StatusCode::FORBIDDEN {
        let (head, body) = r.into_parts();
        // so little that it is not counted
        let says = beginning(body, 64 << 10).await;
        let says = String::from_utf8_lossy(&says).to_ascii_lowercase();
        if says.contains("oauth app access restrictions") {
            return Err(Refusal::forbidden(api::APP));
        }
        return good(ask, Response::from_parts(head, full(Bytes::new())));
    }
    good(ask, r)
}

fn good(ask: &Ask, r: Response<Body>) -> Result<Response<Body>, Refusal> {
    let host = &ask.relay.host;
    let (status, why) = match r.status().as_u16() {
        200 => return Ok(r),
        // not 401: git would ask the zone for a password
        401 => (StatusCode::FORBIDDEN, sign_in_again(ask, host)),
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
    send(ask, git, operation, q).await
}

/// Where the forge's refs are, as the gateway itself reads them for this push, and what `held` has
/// then become for them.
async fn advertisement(
    ask: &Ask,
    git: &GitRequest,
    held: &mut Held,
) -> Result<(Advertisement, usize), Refusal> {
    let bad = |why: String| {
        let why = format!("the refs of the repository cannot be read: {why}");
        Refusal::new(StatusCode::BAD_GATEWAY, why)
    };
    let body = soon(async {
        let r = refs(ask, git, "git-push", None).await?;
        let body = collect(r.into_body(), MAX_REFS, held, START).await;
        body.map_err(|e| match e {
            Unread::Bad(why) => bad(why),
            Unread::Room(d) => refuse(&d),
        })
    })
    .await?;
    let all = START + COPIES * body.len();
    held.grow(all).map_err(|d| refuse(&d))?;
    let read = held.work(0, move || Advertisement::read(&body));
    let refs = read.await.map_err(|d| refuse(&d))?.map_err(bad)?;
    Ok((refs, all))
}

/// What became of feeding the judge.
enum Fed {
    Allowed,
    Denied(Refusal),
    /// The forge takes no more of the push
    Stopped,
}

async fn push(ask: &Ask, git: &GitRequest, body: Body) -> Result<Response<Body>, Refusal> {
    let mut body = Push::new(body);
    let one = async {
        let done = judged(ask, git, &mut body).await;
        // an answer before the end of the push: refused, or the forge took no more
        body.read_out(Limits::default().pack).await;
        done
    };
    one.await
}

/// It is not the gateway that has too much to do: this zone's own requests are before it.
fn waits(why: String) -> Refusal {
    refuse(&Denied {
        kind: "busy",
        message: format!("{why}. Nothing of this one was sent. Try it again later"),
    })
}

async fn judged(ask: &Ask, git: &GitRequest, body: &mut Push) -> Result<Response<Body>, Refusal> {
    // those before it can take as long as they get on
    let turn = timeout(IDLE, ask.turns.pushes.acquire()).await;
    let _turn =
        turn.map_err(|_| waits("other pushes of this zone are under way and take long".into()))?;
    let room = &ask.turns.room;
    let mut held = room.take(START).await.map_err(|d| refuse(&d))?;
    let (refs, base) = advertisement(ask, git, &mut held).await?;
    let all = Limits::default();
    let limits = Limits {
        // for the verdict it needs half as much again
        memory: all.memory.min(room.share().saturating_sub(base) / 3 * 2),
        ..all
    };
    let judge = PushJudge::new(&git.auth, refs, limits).map_err(|d| refuse(&d))?;
    let (tx, mut rx) = mpsc::channel(1);
    let feed = feed(ask, git, (held, base), judge, body, tx);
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
        send(ask, git, "git-push", q).await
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
        (Fed::Allowed | Fed::Stopped, None) => {
            let late = |_| {
                too_late(
                    "the forge has the push and does not answer. Look at the forge before pushing again",
                )
            };
            let r = timeout(IDLE, upload).await.map_err(late)??;
            Ok(stream(git, "result", r))
        }
    }
}

/// What a push needs with what is kept of it, and half as much again for the verdict.
fn needs_of(base: usize, judge: &PushJudge) -> usize {
    base + judge.memory() / 2 * 3
}

/// Reads the push, judges it, and hands on what may go. The bytes that complete it go last, and
/// only when it is allowed.
async fn feed(
    ask: &Ask,
    git: &GitRequest,
    // dropped after the judge, whose memory it counts
    (mut held, base): (Held, usize),
    mut judge: PushJudge,
    body: &mut Push,
    tx: mpsc::Sender<Piece>,
) -> Fed {
    let denied = |judge: &PushJudge, d: &Denied| match judge.refusal(d) {
        // to git a push that was answered with a report of what was refused
        Some(report) => Fed::Denied(Refusal {
            response: stream(git, "result", Response::new(full(Bytes::new())))
                .map(|_| report.into()),
            ..refuse(d)
        }),
        None => Fed::Denied(refuse(d)),
    };
    let broken = || {
        let why = "the gateway could not judge the push";
        Fed::Denied(Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, why))
    };
    let stuck = || Fed::Denied(too_late("the forge takes nothing more of the push"));
    let mut needs = base;
    while let Some(data) = body.next().await {
        let data = match data {
            Ok(d) => d,
            Err(e) => {
                let why = format!("the push ends early: {e}");
                return Fed::Denied(Refusal::new(StatusCode::BAD_REQUEST, why));
            }
        };
        // inflating and hashing are work for the processor
        let mut more = held.clone();
        let fed = held.work(0, move || {
            let mut out = Vec::new();
            // a few bytes can become a thousand times as many: what one piece adds is less than
            // what each push has to begin with, and is counted before the next
            let r = data.chunks(PIECE).try_for_each(|piece| {
                judge.feed(piece, &mut out)?;
                more.grow(needs_of(base, &judge))
            });
            (judge, out, r)
        });
        let Ok((back, out, r)) = fed.await else {
            return broken();
        };
        judge = back;
        if let Err(d) = r {
            return denied(&judge, &d);
        }
        needs = needs_of(base, &judge);
        if !out.is_empty() {
            match timeout(IDLE, tx.send(Piece::Data(out.into()))).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Fed::Stopped,
                Err(_) => return stuck(),
            }
        }
    }
    let mut out = Vec::new();
    loop {
        let finished = held.work(0, move || {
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
                let a = question(
                    ask,
                    git,
                    (&mut held, needs),
                    api::ancestor_request(&git.auth, &q),
                    api::ancestor_answer,
                );
                judge.answer(q, a.await);
            }
            Ok(Judged::AskKinds(names)) => {
                let n = names.len();
                let q = api::kinds_request(&git.auth, &names);
                let a = question(ask, git, (&mut held, needs), q, move |r| {
                    api::kinds_answer(r, n)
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
    match timeout(IDLE, sent).await {
        Ok(Ok(())) => Fed::Allowed,
        Ok(Err(_)) => Fed::Stopped,
        Err(_) => stuck(),
    }
}

/// Asks the forge's API something the judge has to know.
async fn question<T: Send + 'static>(
    ask: &Ask,
    git: &GitRequest,
    // and what the push has of it besides
    (held, base): (&mut Held, usize),
    q: api::Request,
    read: impl FnOnce(Reply<'_>) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let answer = async {
        let r = crate::api::send(ask, "git-push", &git.auth.repo().name, q);
        let r = r.await.map_err(|e| e.to_string())?;
        let status = r.status().as_u16();
        let body = collect(r.into_body(), MAX_ANSWER, held, base).await;
        let body = body.map_err(|e| match e {
            Unread::Bad(why) => why,
            Unread::Room(d) => d.message,
        })?;
        Ok::<_, String>((status, body))
    };
    let late = |_| "it does not answer in time".to_string();
    let (status, body) = timeout(SOON, answer).await.map_err(late)??;
    let cost = size::reply(&body);
    let read = move || {
        read(Reply {
            status,
            body: &body,
            ..Reply::default()
        })
    };
    let done = held.work(cost, read).await;
    done.map_err(|d| d.message)?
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
