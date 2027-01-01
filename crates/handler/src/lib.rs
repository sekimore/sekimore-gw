//! What judges the requests the gateway sees where it terminates TLS.
//!
//! A `Handler` gets one request and answers with a `Verdict`: refuse it, or the request to send
//! upstream. The gateway does the rest: TLS on both sides, the checks in `target` before the
//! handler is asked, the connection to the name the rules allow, the framing, and the record.
//!
//! - The body is a stream and is never collected by the gateway. A handler that has to look into
//!   it reads the part it needs and puts it back in front (`prefixed`), or wraps the body so that
//!   it looks at each piece as it passes. Such a wrapper refuses in the middle of a body by
//!   returning a `Refusal` as the error: what was sent upstream then ends without its end, so the
//!   upstream has an incomplete request, and the client gets the refusal. A handler must
//!   therefore hold back the last piece until it has seen everything it judges.
//! - The host is not the handler's to choose: the request goes to the name the client connected
//!   to, whatever URI and `Host` the handler returns.
//! - A handler that has to know more, or has to do more than one request, sends its own through
//!   `Upstream` and may write the answer itself. It never sees a credential on its way: it says
//!   that a request is to have one, and the gateway adds it if the rules tie it to that host.
//! - `operation` and `why` are recorded. They name what was asked for in the words of the
//!   rules (`git-fetch`), never a path, a query, a header or a part of a body. A refusal also has
//!   the repository or board that was asked for.

pub mod bedrock;
mod builtin;
pub mod target;

use std::borrow::Cow;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body::{Frame, SizeHint};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};

pub use builtin::of;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
/// A streamed body.
pub type Body = UnsyncBoxBody<Bytes, BoxError>;
pub type Judging<'a> = Pin<Box<dyn Future<Output = Verdict> + Send + 'a>>;

pub trait Handler: Send + Sync {
    /// Judges one request. It has passed `target::check`. Dropped when the client goes away or
    /// the rules change.
    fn judge<'a>(&'a self, request: Request<Body>, up: Arc<dyn Upstream>) -> Judging<'a>;

    /// Whether it takes a path apart before it undoes the escapes. `target::check` then lets an
    /// encoded `/` pass, as APIs have it for a `/` in a name.
    fn reads_escaped_slashes(&self) -> bool {
        false
    }
}

/// Requests of the gateway's own, made in the course of judging one. Several can be open at once.
pub trait Upstream: Send + Sync {
    /// Sends and gives the response, whose body comes as a stream. A redirect is a response like
    /// any other. If the body of the request ends with an error, or this is dropped, the request
    /// stays without its end.
    fn send(&self, r: Outgoing) -> Sending<'_>;

    /// What the credential for this host is called in the rules, for a text that says how to sign in.
    fn credential(&self, _host: &str) -> Option<String> {
        None
    }

    /// Masks the credentials in a text the handler wrote. A response of `send` is masked already.
    fn mask(&self, text: &mut Vec<u8>);
}

pub type Sending<'a> = Pin<Box<dyn Future<Output = Result<Response<Body>, SendError>> + Send + 'a>>;

pub struct Outgoing {
    /// For the record, as in `Forward`
    pub operation: Cow<'static, str>,
    /// A name in the tenant's rules: in `allow_domains`, or named by the rule the handler is for.
    /// With a credential, one the rules tie that credential to.
    pub host: String,
    pub auth: Auth,
    /// For the record: what of the rules it is about, a repository or a board by its name there
    pub subject: Option<String>,
    /// Whose that is. A person can have a credential for each owner
    pub owner: Option<String>,
    /// Of its URI only the path and query count
    pub request: Request<Body>,
}

/// How the gateway writes the credential into `Authorization`.
/// Which one it is follows from the host and the owner; a handler never has its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    None,
    Bearer,
    Basic { user: &'static str },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendError {
    /// Nothing was sent: the person's host gives no credential. `hint` is what it says the person
    /// can do, one line of plain text
    NoCredential {
        why: String,
        hint: Option<String>,
    },
    /// Nothing was sent: the person's host does not answer now, whether there is one or not
    NoAnswer(String),
    /// Nothing was sent: something is wrong in the gateway itself
    NotSent(String),
    /// Nothing was sent: the rules have no credential for this host, whoever signs in
    NotInRules(String),
    Failed(String),
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (SendError::NoCredential { why, .. }
        | SendError::NoAnswer(why)
        | SendError::NotSent(why)
        | SendError::NotInRules(why)
        | SendError::Failed(why)) = self;
        f.write_str(why)
    }
}

impl std::error::Error for SendError {}

pub enum Verdict {
    Refuse(Refusal),
    Forward(Forward),
    Answer(Answer),
}

/// The handler has done what was asked for, and this is what the client gets.
pub struct Answer {
    /// For the record, as in `Forward`
    pub operation: Cow<'static, str>,
    pub response: Response<Body>,
}

/// What goes upstream.
pub struct Forward {
    /// For the record: which permitted operation this is
    pub operation: Cow<'static, str>,
    pub request: Request<Body>,
}

/// What a refused request asked for.
#[derive(Debug, Default)]
pub struct Asked {
    /// By its name in the rules, if it is one the handler knows
    pub operation: Option<Cow<'static, str>>,
    /// A repository or a board. One the rules do not name is the zone's own word: a handler gives
    /// it only where it has the form of such a name, and not long
    pub subject: Option<String>,
}

impl Asked {
    /// The names and values for a record.
    pub fn fields(&self) -> impl Iterator<Item = (&'static str, &str)> {
        let all = [
            ("operation", self.operation.as_deref()),
            ("subject", self.subject.as_deref()),
        ];
        all.into_iter().filter_map(|(k, v)| Some((k, v?)))
    }
}

/// Why a request does not go upstream, and what its client is told.
#[derive(Debug)]
pub struct Refusal {
    /// For the record
    pub why: Box<str>,
    /// For the record
    pub asked: Option<Box<Asked>>,
    pub response: Response<Bytes>,
}

impl Refusal {
    /// `why` as plain text to the client as well.
    pub fn new(status: StatusCode, why: impl Into<String>) -> Refusal {
        let why = why.into();
        let mut response = Response::new(Bytes::from(format!("sekimore-gw: {why}\n")));
        *response.status_mut() = status;
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        Refusal {
            why: why.into(),
            asked: None,
            response,
        }
    }

    /// 403: understood, and not permitted.
    pub fn forbidden(why: impl Into<String>) -> Refusal {
        Refusal::new(StatusCode::FORBIDDEN, why)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for Refusal {}

pub fn full(b: Bytes) -> Body {
    Full::new(b).map_err(|e| match e {}).boxed_unsync()
}

/// `first`, then the rest of `body`: puts back what a handler read of it.
pub fn prefixed(first: Bytes, body: Body) -> Body {
    Prefixed {
        first: Some(first).filter(|b| !b.is_empty()),
        body,
    }
    .boxed_unsync()
}

struct Prefixed {
    first: Option<Bytes>,
    body: Body,
}

impl http_body::Body for Prefixed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match self.first.take() {
            Some(b) => Poll::Ready(Some(Ok(Frame::data(b)))),
            None => Pin::new(&mut self.body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.first.is_none() && self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let n = self.first.as_ref().map_or(0, |b| b.len() as u64);
        let rest = self.body.size_hint();
        let mut h = SizeHint::new();
        // the lower one first: it must not be above the upper one
        h.set_lower(rest.lower().saturating_add(n));
        if let Some(u) = rest.upper() {
            h.set_upper(u.saturating_add(n));
        }
        h
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use http_body::Body as _;

    #[tokio::test]
    async fn what_was_read_goes_back_in_front() {
        let b = prefixed(Bytes::from("0011"), full(Bytes::from("rest")));
        assert_eq!(b.size_hint().exact(), Some(8));
        assert!(!b.is_end_stream());
        assert_eq!(b.collect().await.unwrap().to_bytes(), "0011rest");
        assert!(prefixed(Bytes::new(), full(Bytes::new())).is_end_stream());
    }
}
