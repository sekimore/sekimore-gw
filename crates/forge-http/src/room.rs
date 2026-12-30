//! What the forge relays of all zones may use of the gateway at once, so that no zone can stop
//! the others.
//!
//! Memory is taken before it is filled. Two rules keep takers from waiting for each other: who
//! has something and needs more does not wait for it, and work that has begun waits for nothing.
//!
//! Half of the bound is for what is held (requests, replies, what is kept of a push, and answers
//! that the zone has not read), half for the work on it (a tree of JSON is many times its text).
//! One zone gets no more than half of either. Of what is held a part is kept for each zone that
//! the others cannot take.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use sekimore_gw_forge::Denied;
use tokio::sync::{Notify, Semaphore};
use tokio::time::timeout;

const MIB: usize = 1 << 20;
/// The bound is never less, and never more.
const LEAST: usize = 256 * MIB;
const MOST: usize = 1024 * MIB;
/// Work under this is not counted: what each call and push begins with has room for it.
const SMALL: usize = MIB;
/// Who held more than this gives it back to the system when it ends.
const LARGE: usize = 8 * MIB;
/// How long a zone waits for others to give something back.
const PATIENCE: Duration = Duration::from_secs(30);

/// One for the whole gateway.
pub struct Room {
    /// For what is held
    all: usize,
    book: Mutex<Book>,
    changed: Notify,
    work: Arc<Semaphore>,
}

/// What each zone holds, by its number.
#[derive(Default)]
struct Book {
    zones: BTreeMap<u64, usize>,
    next: u64,
}

fn units(bytes: usize) -> usize {
    bytes.div_ceil(1024)
}

impl Room {
    /// `bytes` is the bound for everything the relays hold and work on, not less than 256 MiB and
    /// not more than 1 GiB.
    pub fn new(bytes: usize) -> Arc<Room> {
        let all = bytes.clamp(LEAST, MOST) / 2;
        Arc::new(Room {
            all,
            book: Mutex::default(),
            changed: Notify::new(),
            work: Arc::new(Semaphore::new(units(all))),
        })
    }

    /// For a machine with so much memory: 35 % of it.
    pub fn of_machine(bytes: u64) -> Arc<Room> {
        Room::new(usize::try_from(bytes / 100 * 35).unwrap_or(MOST))
    }

    fn book(&self) -> MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn try_take(&self, zone: u64, bytes: usize) -> bool {
        let mut book = self.book();
        // one zone can still have its half: what is kept for all is the other half
        let kept = self.all / 2 / book.zones.len().max(1);
        let own = book.zones.get(&zone).copied().unwrap_or_default() + bytes;
        let others = || book.zones.iter().filter(|(z, _)| **z != zone);
        // what is kept for this zone is not there yet if zones came after the others took theirs
        let taken: usize = match own <= kept {
            true => others().map(|(_, held)| *held).sum(),
            false => others().map(|(_, held)| *held.max(&kept)).sum(),
        };
        let ok = own <= self.all / 2 && taken + own <= self.all;
        if ok {
            book.zones.insert(zone, own);
        }
        ok
    }

    fn give(&self, zone: u64, bytes: usize) {
        if let Some(held) = self.book().zones.get_mut(&zone) {
            *held = held.saturating_sub(bytes);
        }
        self.changed.notify_waiters();
    }
}

/// A zone's part of the room.
pub struct ZoneRoom {
    room: Arc<Room>,
    zone: u64,
    /// Large work of one zone goes one after the other
    large: Arc<Semaphore>,
}

/// Memory in use. Given back when it is dropped and no work with it goes on. A clone is the same
/// memory, for work that finds out on its way how much it needs.
#[derive(Clone)]
pub struct Held(Arc<Part>);

struct Part {
    zone: Arc<ZoneRoom>,
    bytes: AtomicUsize,
    /// It once was more than what is worth giving back to the system
    large: AtomicBool,
}

pub fn busy() -> Denied {
    Denied {
        kind: "busy",
        message: "the gateway has too much to do at the moment. Try it again later".into(),
    }
}

/// It would not fit either if nothing else were there.
fn never() -> Denied {
    Denied {
        kind: "too_large",
        message: "this needs more memory than the gateway has for one zone. Do it in smaller parts, or give the gateway more memory (forge_memory_mib)".into(),
    }
}

impl ZoneRoom {
    pub fn new(room: Arc<Room>) -> Arc<ZoneRoom> {
        let mut book = room.book();
        let zone = book.next;
        book.next += 1;
        book.zones.insert(zone, 0);
        drop(book);
        Arc::new(ZoneRoom {
            large: Arc::new(Semaphore::new(1)),
            room,
            zone,
        })
    }

    /// The most that can be held at once, and the most that one piece of work can take.
    pub fn share(&self) -> usize {
        self.room.all / 2
    }

    /// Waits until there is room. Only for who holds nothing yet.
    pub async fn take(self: &Arc<Self>, bytes: usize) -> Result<Held, Denied> {
        let one = async {
            loop {
                let changed = self.room.changed.notified();
                tokio::pin!(changed);
                // before the look, so that nothing given back in between is missed
                changed.as_mut().enable();
                if self.room.try_take(self.zone, bytes) {
                    return;
                }
                changed.await;
            }
        };
        timeout(PATIENCE, one).await.map_err(|_| busy())?;
        Ok(Held(Arc::new(Part {
            zone: self.clone(),
            bytes: AtomicUsize::new(bytes),
            large: AtomicBool::new(bytes > LARGE),
        })))
    }
}

impl Drop for ZoneRoom {
    fn drop(&mut self) {
        self.room.book().zones.remove(&self.zone);
        self.room.changed.notify_waiters();
    }
}

impl Held {
    /// Makes it as much as `bytes`, or says that there is no room.
    pub fn grow(&mut self, bytes: usize) -> Result<(), Denied> {
        let zone = &self.0.zone;
        let more = bytes.saturating_sub(self.0.bytes.load(Relaxed));
        if bytes > zone.share() {
            return Err(never());
        }
        if more > 0 && !zone.room.try_take(zone.zone, more) {
            return Err(busy());
        }
        self.0.bytes.fetch_add(more, Relaxed);
        self.0.large.fetch_or(bytes > LARGE, Relaxed);
        Ok(())
    }

    /// Gives back what is over `bytes`.
    pub fn shrink(&mut self, bytes: usize) {
        let over = self.0.bytes.load(Relaxed).saturating_sub(bytes);
        self.0.bytes.fetch_sub(over, Relaxed);
        self.0.zone.room.give(self.0.zone.zone, over);
    }

    /// Does `f` off the threads that serve connections. `cost` is what it needs of memory besides
    /// what is held.
    ///
    /// The work goes on when nobody waits for it any more, and what it has stays counted until
    /// it ends.
    pub async fn work<T: Send + 'static>(
        &self,
        cost: usize,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Denied> {
        let zone = &self.0.zone;
        if cost > zone.share() {
            return Err(never());
        }
        let turn = if cost > SMALL {
            let n = u32::try_from(units(cost)).map_err(|_| never())?;
            let one = zone.large.clone().acquire_owned().await;
            let room = zone.room.work.clone().acquire_many_owned(n).await;
            Some((one, room))
        } else {
            None
        };
        let part = self.0.clone();
        let done = tokio::task::spawn_blocking(move || {
            let done = f();
            if turn.is_some() {
                trim();
            }
            drop(turn);
            // in this order they are dropped, too, when nobody takes them
            (done, part)
        });
        done.await.map(|(done, _)| done).map_err(|_| Denied {
            kind: "failed",
            message: "the gateway failed at this".into(),
        })
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        let bytes = self.bytes.load(Relaxed);
        self.zone.room.give(self.zone.zone, bytes);
        if !self.large.load(Relaxed) {
            return;
        }
        // who held it dropped before this what it was for
        if let Ok(here) = tokio::runtime::Handle::try_current() {
            drop(here.spawn_blocking(trim));
        }
    }
}

/// Gives what was freed back to the system. glibc would keep it for each thread that ever worked,
/// and nothing would count that.
fn trim() {
    #[cfg(target_env = "gnu")]
    // SAFETY: gives free memory back; may be called at any time from any thread.
    unsafe {
        libc::malloc_trim(0);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_bound_comes_from_the_machine() {
        for (gib, mib) in [(0, 256), (1, 358), (2, 716), (4, 1024), (64, 1024)] {
            let room = Room::of_machine(gib << 30);
            assert_eq!(room.all * 2 / MIB, mib, "{gib}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_zone_has_its_share_and_all_have_the_whole() {
        // 128 MiB can be held, 64 by one zone; 21 are kept for each of three
        let room = Room::new(0);
        let zones: Vec<_> = (0..3).map(|_| ZoneRoom::new(room.clone())).collect();
        assert_eq!(zones[0].share(), 64 * MIB);
        let mut a = zones[0].take(60 * MIB).await.unwrap();
        assert_eq!(a.grow(65 * MIB).unwrap_err().kind, "too_large");
        // no more for the same zone, and enough for another
        assert_eq!(zones[0].take(5 * MIB).await.err(), Some(busy()));
        a.grow(64 * MIB).unwrap();
        // the second cannot have what is kept for the third
        assert_eq!(zones[1].take(43 * MIB).await.err(), Some(busy()));
        let b = zones[1].take(42 * MIB).await.unwrap();
        let mut c = zones[2].take(21 * MIB).await.unwrap();
        // the third waits for more until something is given back
        assert_eq!(c.grow(23 * MIB).err(), Some(busy()));
        let more = zones[2].take(3 * MIB);
        let give = async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            a.shrink(50 * MIB);
        };
        let (more, ()) = tokio::join!(more, give);
        more.unwrap();
        drop((a, b));
        c.grow(64 * MIB).unwrap();
        drop(c);
        // a zone that is gone keeps nothing from the others
        drop(zones);
        let zones: Vec<_> = (0..2).map(|_| ZoneRoom::new(room.clone())).collect();
        let all = [zones[0].take(64 * MIB).await, zones[1].take(64 * MIB).await];
        assert!(all.iter().all(Result::is_ok));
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
        let mut held = Vec::new();
        for z in &zones {
            held.push(z.take(1).await.unwrap());
        }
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
        let own = (0..4).map(|_| held[0].work(50 * MIB, job()));
        futures_all(own).await;
        assert_eq!(most.swap(0, SeqCst), 1);
        let all = (0..9).map(|i| held[i % 3].work(60 * MIB, job()));
        futures_all(all).await;
        assert_eq!(most.swap(0, SeqCst), 2);
        // small work does not wait for large
        let (gone, wait) = std::sync::mpsc::channel::<()>();
        let large = held[0].work(64 * MIB, move || {
            let _ = wait.recv_timeout(Duration::from_secs(20));
        });
        let small = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            held[0].work(SMALL, || ()).await.unwrap();
            held[1].work(SMALL, || ()).await.unwrap();
            let started = std::time::Instant::now();
            gone.send(()).unwrap();
            started
        };
        let (_, sent) = tokio::join!(large, small);
        assert!(sent.elapsed().as_secs() < 10);
        let e = held[0].work(65 * MIB, || ()).await.unwrap_err();
        assert_eq!(e.kind, "too_large");
        // what fails there fails alone
        let e = held[0].work(64 * MIB, || panic!("on purpose")).await;
        let e: Result<(), Denied> = e;
        assert_eq!(e.unwrap_err().kind, "failed");
        held[0].work(64 * MIB, || ()).await.unwrap();
    }

    #[tokio::test]
    async fn work_that_nobody_waits_for_is_still_counted() {
        let zone = ZoneRoom::new(Room::new(0));
        let held = zone.take(60 * MIB).await.unwrap();
        let (gone, wait) = std::sync::mpsc::channel::<()>();
        let cut = async move {
            let _ = held.work(0, move || wait.recv()).await;
        };
        assert!(timeout(Duration::from_millis(50), cut).await.is_err());
        let more = zone.take(5 * MIB);
        assert!(timeout(Duration::from_millis(50), more).await.is_err());
        gone.send(()).unwrap();
        zone.take(64 * MIB).await.unwrap();
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[tokio::test]
    async fn what_a_push_kept_goes_back_to_the_system() {
        let resident = || {
            let all = std::fs::read_to_string("/proc/self/status").unwrap();
            let line = all.lines().find(|l| l.starts_with("VmRSS:")).unwrap();
            let kib = line.split_whitespace().nth(1).unwrap();
            kib.parse::<usize>().unwrap() / 1024
        };
        let zone = ZoneRoom::new(Room::new(0));
        let held = zone.take(60 * MIB).await.unwrap();
        let before = resident();
        // small pieces, and the last one stays, so that the heap cannot just get shorter
        let fill = || (0..50_000).map(|_| vec![1u8; 1000]).collect::<Vec<_>>();
        let mut all = held.work(0, fill).await.unwrap();
        assert!(resident() > before + 40);
        let last = all.pop();
        drop((all, held));
        let mut tries = 0;
        while resident() >= before + 15 {
            tries += 1;
            assert!(tries < 200, "{} MiB, before {before}", resident());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        drop(last);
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
