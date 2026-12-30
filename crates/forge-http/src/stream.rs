//! Bodies that do not go on for ever.

use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Frame, SizeHint};
use http_body_util::BodyExt;
use sekimore_gw_handler::{Body, BoxError};
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::AbortHandle;
use tokio::time::{Instant, Sleep, sleep, sleep_until, timeout};

use crate::room::Held;

/// Neither side of a clone or push is silent for longer.
pub const IDLE: Duration = Duration::from_secs(300);
/// Answers are in memory: a zone has so long to read one.
const ALL: Duration = Duration::from_secs(3600);
/// A clone or push goes on as long as it gets on: so much in each hour.
const HOUR: Duration = Duration::from_secs(3600);
const EACH_HOUR: u64 = 64 << 20;
/// An answer goes out in pieces of this size.
const PIECE: usize = 16 << 10;

/// Whether something long gets on.
struct Pace {
    since: Instant,
    bytes: u64,
}

impl Pace {
    fn new() -> Pace {
        Pace {
            since: Instant::now(),
            bytes: 0,
        }
    }

    /// `n` more bytes have come. False when an hour brought too little.
    fn goes_on(&mut self, n: usize) -> bool {
        let (late, few) = (self.since.elapsed() >= HOUR, self.bytes < EACH_HOUR);
        self.bytes += n as u64;
        if late && !few {
            *self = Pace::new();
        }
        !(late && few)
    }
}

/// A body from the forge on its way to the zone. Nothing of it is kept here.
struct Timed {
    body: Body,
    idle: Pin<Box<Sleep>>,
    /// Whether `idle` counts
    waits: bool,
    pace: Pace,
}

pub fn timed(body: Body) -> Body {
    Timed {
        body,
        idle: Box::pin(sleep(IDLE)),
        waits: false,
        pace: Pace::new(),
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
        if let Poll::Ready(f) = Pin::new(&mut self.body).poll_frame(cx) {
            self.waits = false;
            if let Some(Ok(frame)) = &f {
                let n = frame.data_ref().map_or(0, Bytes::len);
                if !self.pace.goes_on(n) {
                    return Poll::Ready(Some(Err("this gets on too slowly".into())));
                }
            }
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

/// A body that has a place until it has ended or is dropped, which its connection does.
struct Placed {
    body: Body,
    place: Option<OwnedSemaphorePermit>,
}

pub fn placed(body: Body, place: OwnedSemaphorePermit) -> Body {
    let place = Some(place);
    Placed { body, place }.boxed_unsync()
}

impl http_body::Body for Placed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let f = std::task::ready!(Pin::new(&mut self.body).poll_frame(cx));
        if !matches!(f, Some(Ok(_))) {
            self.place = None;
        }
        Poll::Ready(f)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// An answer in memory and what it takes there.
struct Rest {
    bytes: Bytes,
    _held: Held,
    /// When the zone last took a piece
    last: Instant,
}

/// Goes out piece by piece, each a copy: who sends it takes what it is given at once and keeps it
/// as long as the zone does not read. The memory is given back with the last piece, or by a clock
/// of its own, as nobody asks for more while the zone does not read.
struct Kept {
    rest: Arc<Mutex<Option<Rest>>>,
    left: usize,
    clock: AbortHandle,
}

pub fn kept(bytes: Bytes, held: Held) -> Body {
    let left = bytes.len();
    let rest = Rest {
        bytes,
        _held: held,
        last: Instant::now(),
    };
    let rest = Arc::new(Mutex::new(Some(rest)));
    let of_clock = rest.clone();
    let clock = tokio::spawn(async move {
        let end = Instant::now() + ALL;
        loop {
            let last = lock(&of_clock).as_ref().map(|r| r.last);
            let Some(last) = last else { return };
            let until = end.min(last + IDLE);
            if until <= Instant::now() {
                lock(&of_clock).take();
                return;
            }
            sleep_until(until).await;
        }
    });
    Kept {
        rest,
        left,
        clock: clock.abort_handle(),
    }
    .boxed_unsync()
}

fn lock(rest: &Mutex<Option<Rest>>) -> MutexGuard<'_, Option<Rest>> {
    rest.lock().unwrap_or_else(|p| p.into_inner())
}

impl http_body::Body for Kept {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        let piece = {
            let mut rest = lock(&self.rest);
            let Some(r) = rest.as_mut() else {
                return Poll::Ready(Some(Err("nobody read the answer in time".into())));
            };
            let next = r.bytes.split_to(PIECE.min(r.bytes.len()));
            let piece = Bytes::copy_from_slice(&next);
            r.last = Instant::now();
            if r.bytes.is_empty() {
                rest.take();
            }
            piece
        };
        self.left -= piece.len();
        Poll::Ready(Some(Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left as u64)
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        self.clock.abort();
        lock(&self.rest).take();
    }
}

/// What the zone sends of a push.
pub struct Push {
    body: Body,
    ended: bool,
    pace: Pace,
}

impl Push {
    pub fn new(body: Body) -> Push {
        Push {
            body,
            ended: false,
            pace: Pace::new(),
        }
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
                        if !self.pace.goes_on(d.len()) {
                            self.ended = true;
                            return Some(Err("it gets on too slowly".into()));
                        }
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
