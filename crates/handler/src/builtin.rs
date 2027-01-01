//! The handlers that need nothing but the head of the request.

use std::sync::Arc;

use http::Method;
use http::header::HOST;
use sekimore_gw_core::{HandlerKind, bedrock_region, normalize_host};

use crate::{Body, Forward, Handler, Judging, Refusal, Request, Upstream, Verdict};

/// The handler for a kind.
pub fn of(kind: HandlerKind) -> &'static dyn Handler {
    match kind {
        HandlerKind::ReadOnly => &ReadOnly,
        HandlerKind::Forward => &All,
        HandlerKind::Forge => &NoForge,
        HandlerKind::Model => &Model,
    }
}

/// Every request to a model provider; at Amazon Bedrock model calls only (`bedrock`). The
/// gateway puts the credential on what passes.
struct Model;

impl Handler for Model {
    fn judge<'a>(&'a self, request: Request<Body>, _: Arc<dyn Upstream>) -> Judging<'a> {
        // `target::check` has made sure that it is the name of the connection
        let host = request.headers().get(HOST).and_then(|h| h.to_str().ok());
        let host = host.and_then(|h| normalize_host(h.split(':').next().unwrap_or(h)));
        let v = match host.as_deref().and_then(bedrock_region) {
            None => Ok("model"),
            Some((_, runtime)) => {
                crate::bedrock::operation(runtime, request.method(), request.uri().path())
            }
        };
        let v = match v {
            Ok(operation) => Verdict::Forward(Forward {
                operation: operation.into(),
                request,
            }),
            Err(why) => Verdict::Refuse(Refusal::forbidden(why)),
        };
        Box::pin(std::future::ready(v))
    }

    /// The id of a model at Bedrock can be an ARN, with its `/` encoded.
    fn reads_escaped_slashes(&self) -> bool {
        true
    }
}

struct ReadOnly;

impl Handler for ReadOnly {
    fn judge<'a>(&'a self, request: Request<Body>, _: Arc<dyn Upstream>) -> Judging<'a> {
        let v = match read_only(
            request.method(),
            request.uri().path(),
            request.uri().query(),
        ) {
            Ok(operation) => Verdict::Forward(Forward {
                operation: operation.into(),
                request,
            }),
            Err(why) => Verdict::Refuse(Refusal::forbidden(why)),
        };
        Box::pin(std::future::ready(v))
    }
}

fn read_only(m: &Method, path: &str, query: Option<&str>) -> Result<&'static str, &'static str> {
    const PUSH: &str = "git push is not permitted here (read-only)";
    if path.ends_with("/git-receive-pack") {
        return Err(PUSH);
    }
    if path.ends_with("/info/refs") {
        // what the client is about to do; any service but the one for fetching is refused,
        // however it is written
        let q = query.unwrap_or_default();
        return match q {
            "" | "service=git-upload-pack" if [Method::GET, Method::HEAD].contains(m) => {
                Ok("git-fetch")
            }
            _ => Err(PUSH),
        };
    }
    match *m {
        Method::GET | Method::HEAD | Method::OPTIONS => Ok("read"),
        Method::POST if path.ends_with("/git-upload-pack") => Ok("git-fetch"),
        _ => Err("only reading is permitted here (read-only)"),
    }
}

/// The handler of a forge is made from its rules. This is what there is without them.
struct NoForge;

impl Handler for NoForge {
    fn judge<'a>(&'a self, _: Request<Body>, _: Arc<dyn Upstream>) -> Judging<'a> {
        let why = "the approved rules have no forge at this name";
        Box::pin(std::future::ready(Verdict::Refuse(Refusal::forbidden(why))))
    }
}

struct All;

impl Handler for All {
    fn judge<'a>(&'a self, request: Request<Body>, _: Arc<dyn Upstream>) -> Judging<'a> {
        Box::pin(std::future::ready(Verdict::Forward(Forward {
            operation: "forward".into(),
            request,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_reads() {
        let j = |m: Method, p: &str, q: Option<&str>| read_only(&m, p, q).ok();
        assert_eq!(j(Method::GET, "/a", None), Some("read"));
        let up = Some("service=git-upload-pack");
        assert_eq!(j(Method::GET, "/o/r.git/info/refs", up), Some("git-fetch"));
        assert_eq!(
            j(Method::GET, "/o/r.git/info/refs", None),
            Some("git-fetch")
        );
        assert_eq!(
            j(Method::POST, "/o/r.git/git-upload-pack", None),
            Some("git-fetch")
        );
        for q in [
            "service=git-receive-pack",
            "service=git%2dreceive-pack",
            "x=1&service=git-receive-pack",
            "service=git-upload-pack&service=git-receive-pack",
        ] {
            assert_eq!(j(Method::GET, "/o/r.git/info/refs", Some(q)), None, "{q}");
        }
        for m in [Method::POST, Method::GET] {
            assert_eq!(j(m, "/o/r.git/git-receive-pack", None), None);
        }
        assert_eq!(j(Method::POST, "/o/r.git/info/refs", up), None);
        for m in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert_eq!(j(m, "/repos/o/r", None), None);
        }
    }
}
