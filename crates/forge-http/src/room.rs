//! What the forge relays of all zones may use of the gateway at once, so that no zone can stop
//! the others.
//!
//! Memory is taken before it is filled, by what it can come to at most. Two rules keep takers
//! from waiting for each other: who has something and needs more does not wait for it, and work
//! that has begun waits for nothing.

use std::sync::Arc;
use std::time::Duration;

use sekimore_gw_forge::Denied;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

/// For work on what is held: a tree of JSON is many times its text.
const WORK: usize = 192 << 20;
/// Work under this is not counted. Each zone has only a few such at a time.
const SMALL: usize = 4 << 20;
/// How long a zone waits for others to give something back.
const PATIENCE: Duration = Duration::from_secs(30);

/// One for the whole gateway.
pub struct Room {
    all: Arc<Semaphore>,
    /// The most that one zone may hold of it
    share: usize,
    work: Arc<Semaphore>,
}

fn units(bytes: usize) -> usize {
    bytes.div_ceil(1024)
}

impl Room {
    /// `bytes` for everything the relays hold and work on. Half of what is held can be one zone's.
    pub fn new(bytes: usize) -> Arc<Room> {
        let all = units(bytes.saturating_sub(WORK).max(WORK));
        Arc::new(Room {
            all: Arc::new(Semaphore::new(all)),
            share: all / 2,
            work: Arc::new(Semaphore::new(units(WORK))),
        })
    }
}

/// A zone's part of the room.
pub struct ZoneRoom {
    room: Arc<Room>,
    own: Arc<Semaphore>,
    /// Large work of one zone goes one after the other
    large: Arc<Semaphore>,
}

/// Memory in use. Given back when dropped.
pub struct Held {
    own: OwnedSemaphorePermit,
    all: OwnedSemaphorePermit,
}

pub fn busy() -> Denied {
    Denied {
        kind: "busy",
        message: "the gateway has too much to do at the moment. Try it again later".into(),
    }
}

impl ZoneRoom {
    pub fn new(room: Arc<Room>) -> ZoneRoom {
        ZoneRoom {
            own: Arc::new(Semaphore::new(room.share)),
            large: Arc::new(Semaphore::new(1)),
            room,
        }
    }

    /// The most that can be held at once.
    pub fn share(&self) -> usize {
        self.room.share * 1024
    }

    /// Waits until there is room. Only for who holds nothing yet.
    pub async fn take(&self, bytes: usize) -> Result<Held, Denied> {
        let n = u32::try_from(units(bytes)).map_err(|_| busy())?;
        let both = async {
            // the zone's own first: what waits then for others is within its share
            let own = self.own.clone().acquire_many_owned(n).await.ok()?;
            let all = self.room.all.clone().acquire_many_owned(n).await.ok()?;
            Some(Held { own, all })
        };
        timeout(PATIENCE, both)
            .await
            .ok()
            .flatten()
            .ok_or_else(busy)
    }

    /// Makes `held` as much as `bytes`, or says that there is no room.
    pub fn grow(&self, held: &mut Held, bytes: usize) -> Result<(), Denied> {
        let more = units(bytes).saturating_sub(held.own.num_permits());
        let more = u32::try_from(more).map_err(|_| busy())?;
        let own = self.own.clone().try_acquire_many_owned(more);
        let all = self.room.all.clone().try_acquire_many_owned(more);
        let (Ok(own), Ok(all)) = (own, all) else {
            return Err(busy());
        };
        held.own.merge(own);
        held.all.merge(all);
        Ok(())
    }

    /// Does `f` off the threads that serve connections. `cost` is what it needs of memory besides
    /// what is held.
    pub async fn work<T: Send + 'static>(
        &self,
        cost: usize,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Denied> {
        let turn = if cost > SMALL {
            let n = u32::try_from(units(cost.min(WORK))).map_err(|_| busy())?;
            let one = self.large.clone().acquire_owned().await;
            let room = self.room.work.clone().acquire_many_owned(n).await;
            Some((one, room))
        } else {
            None
        };
        // the turn goes with the work, which goes on when nobody waits for it any more
        let done = tokio::task::spawn_blocking(move || {
            let done = f();
            drop(turn);
            done
        });
        done.await.map_err(|_| Denied {
            kind: "failed",
            message: "the gateway failed at this".into(),
        })
    }
}

impl Held {
    /// Gives back what is over `bytes`.
    pub fn shrink(&mut self, bytes: usize) {
        for p in [&mut self.own, &mut self.all] {
            let over = p.num_permits().saturating_sub(units(bytes));
            drop(p.split(over));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const MIB: usize = 1 << 20;

    #[tokio::test(start_paused = true)]
    async fn a_zone_has_its_share_and_all_have_the_whole() {
        // 192 MiB can be held, 96 by one zone
        let room = Room::new(0);
        let zones: Vec<ZoneRoom> = (0..3).map(|_| ZoneRoom::new(room.clone())).collect();
        assert_eq!(zones[0].share(), 96 * MIB);
        let mut a = zones[0].take(90 * MIB).await.unwrap();
        // no more for the same zone, and enough for another
        assert_eq!(zones[0].take(10 * MIB).await.err(), Some(busy()));
        let b = zones[1].take(96 * MIB).await.unwrap();
        assert!(zones[0].grow(&mut a, 97 * MIB).is_err());
        zones[0].grow(&mut a, 96 * MIB).unwrap();
        // the whole is used up; a third zone waits until something is given back
        assert!(zones[2].take(1).await.is_err());
        let third = zones[2].take(50 * MIB);
        let give = async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            a.shrink(46 * MIB);
        };
        let (mut third, ()) = tokio::join!(third, give);
        assert!(zones[2].grow(third.as_mut().unwrap(), 51 * MIB).is_err());
        // what failed to grow has taken nothing
        drop(b);
        let third = third.as_mut().unwrap();
        zones[2].grow(third, 96 * MIB).unwrap();
        // nobody gets more than a share, also when nothing else is held
        assert!(zones[1].take(97 * MIB).await.is_err());
    }

    #[tokio::test]
    async fn large_work_goes_one_by_one_and_small_work_past_it() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let room = Room::new(0);
        let zones = [
            ZoneRoom::new(room.clone()),
            ZoneRoom::new(room.clone()),
            ZoneRoom::new(room),
        ];
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let job = || {
            let (now, most) = (now.clone(), most.clone());
            move || {
                most.fetch_max(now.fetch_add(1, SeqCst) + 1, SeqCst);
                std::thread::sleep(Duration::from_millis(20));
                now.fetch_sub(1, SeqCst);
            }
        };
        // one zone alone does one at a time, also when there is room for more
        let own = (0..4).map(|_| zones[0].work(64 * MIB, job()));
        futures_all(own).await;
        assert_eq!(most.swap(0, SeqCst), 1);
        let all = (0..9).map(|i| zones[i % 3].work(90 * MIB, job()));
        futures_all(all).await;
        assert_eq!(most.swap(0, SeqCst), 2);
        // small work does not wait for large
        let (gone, wait) = std::sync::mpsc::channel::<()>();
        let large = zones[0].work(WORK, move || {
            let _ = wait.recv_timeout(Duration::from_secs(20));
        });
        let small = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            zones[0].work(SMALL, || ()).await.unwrap();
            zones[1].work(SMALL, || ()).await.unwrap();
            let started = std::time::Instant::now();
            gone.send(()).unwrap();
            started
        };
        let (_, sent) = tokio::join!(large, small);
        assert!(sent.elapsed().as_secs() < 10);
        // what fails there fails alone
        let e = zones[0].work(WORK, || panic!("on purpose")).await;
        let e: Result<(), Denied> = e;
        assert_eq!(e.unwrap_err().kind, "failed");
        zones[0].work(WORK, || ()).await.unwrap();
    }

    async fn futures_all<F: Future<Output = Result<(), Denied>>>(all: impl Iterator<Item = F>) {
        let mut all: Vec<_> = all.map(Box::pin).collect();
        std::future::poll_fn(|cx| {
            all.retain_mut(|f| f.as_mut().poll(cx).is_pending());
            match all.is_empty() {
                true => std::task::Poll::Ready(()),
                false => std::task::Poll::Pending,
            }
        })
        .await;
    }
}
