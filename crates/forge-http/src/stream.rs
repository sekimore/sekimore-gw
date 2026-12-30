//! Bodies that do not go on for ever.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Frame, SizeHint};
use http_body_util::BodyExt;
use sekimore_gw_handler::{Body, BoxError};
use tokio::time::{Instant, Sleep, sleep, timeout};

use crate::room::Held;

/// Neither side of a clone or push is silent for longer.
pub const IDLE: Duration = Duration::from_secs(300);
/// The longest clone or push.
pub const ALL: Duration = Duration::from_secs(3600);

/// A body from the forge on its way to the zone.
pub struct Timed {
    body: Body,
    idle: Pin<Box<Sleep>>,
    /// Whether `idle` counts
    waits: bool,
    end: Pin<Box<Sleep>>,
    /// What it takes of the gateway's memory while it is sent
    _held: Option<Held>,
}

pub fn timed(body: Body, held: Option<Held>) -> Body {
    Timed {
        body,
        idle: Box::pin(sleep(IDLE)),
        waits: false,
        end: Box::pin(sleep(ALL)),
        _held: held,
    }
    .boxed_unsync()
}

impl http_body::Body for Timed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.end.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err("the forge takes too long".into())));
        }
        if let Poll::Ready(f) = Pin::new(&mut self.body).poll_frame(cx) {
            self.waits = false;
            return Poll::Ready(f);
        }
        if !self.waits {
            self.waits = true;
            self.idle.as_mut().reset(Instant::now() + IDLE);
        }
        std::task::ready!(self.idle.as_mut().poll(cx));
        Poll::Ready(Some(Err("the forge sends nothing any more".into())))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// What the zone sends of a push.
pub struct Push {
    body: Body,
    ended: bool,
}

impl Push {
    pub fn new(body: Body) -> Push {
        Push { body, ended: false }
    }

    /// The next piece, or `None` at the end. An error is no end.
    pub async fn next(&mut self) -> Option<Result<Bytes, String>> {
        while !self.ended {
            let f = match timeout(IDLE, self.body.frame()).await {
                Err(_) => Some(Err("nothing comes any more".to_string())),
                Ok(f) => f.map(|f| f.map_err(|e| e.to_string())),
            };
            self.ended = !matches!(f, Some(Ok(_)));
            match f {
                Some(Ok(f)) => {
                    if let Ok(d) = f.into_data() {
                        return Some(Ok(d));
                    }
                }
                Some(Err(e)) => return Some(Err(e)),
                None => {}
            }
        }
        None
    }

    /// git reads the answer only when all it sends was taken; without this it says that the
    /// connection broke, and not why the push was refused.
    pub async fn read_out(&mut self, most: u64) {
        let mut n = 0;
        while let Some(Ok(d)) = self.next().await {
            n += d.len() as u64;
            if n > most {
                return;
            }
        }
    }
}
