//! What waits to be written, and the count of what found no room.

use std::collections::VecDeque;
use std::time::Instant;

/// What refusals are kept to is less than what the rest has: a flood of refused attempts does not
/// take the place of the record of one that passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Something passed, or was done
    Done,
    Refused,
}

const MAX_BYTES: usize = 512 * 1024;
const MAX_BYTES_REFUSED: usize = MAX_BYTES / 2;

/// So many at once, then so many a second. This bounds what a tenant makes the disk do, and how
/// soon a flood reaches the oldest records of its own stream: at some 250 bytes a record, 8 MiB
/// take refusals alone half an hour, and the rest five minutes.
const DONE: (f64, f64) = (2000.0, 100.0);
const REFUSED: (f64, f64) = (1000.0, 20.0);

#[derive(Debug)]
struct Rate {
    burst: f64,
    per_sec: f64,
    tokens: f64,
    at: Instant,
}

impl Rate {
    fn new((burst, per_sec): (f64, f64), now: Instant) -> Rate {
        Rate {
            burst,
            per_sec,
            tokens: burst,
            at: now,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.at = now;
        self.tokens = (self.tokens + dt * self.per_sec).min(self.burst);
        let ok = self.tokens >= 1.0;
        if ok {
            self.tokens -= 1.0;
        }
        ok
    }
}

/// Records that were not written, by kind, and from when to when.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Lost {
    pub done: u64,
    pub refused: u64,
    pub first_ms: u64,
    pub last_ms: u64,
}

impl Lost {
    pub fn count(&self) -> u64 {
        self.done + self.refused
    }

    /// `self`, and then `later`.
    pub fn and(self, later: Lost) -> Lost {
        if self.count() == 0 {
            return later;
        }
        if later.count() == 0 {
            return self;
        }
        Lost {
            done: self.done + later.done,
            refused: self.refused + later.refused,
            first_ms: self.first_ms,
            last_ms: later.last_ms,
        }
    }
}

#[derive(Debug)]
pub struct Queue {
    /// Each a JSON object without its opening brace: its number comes when it is written
    lines: VecDeque<Vec<u8>>,
    /// Of these lines, and of those that are being written
    pub bytes: usize,
    taken: usize,
    done: Rate,
    refused: Rate,
    lost: Lost,
    pub lost_in_all: u64,
}

impl Queue {
    pub fn new(now: Instant) -> Queue {
        Queue {
            lines: VecDeque::new(),
            bytes: 0,
            taken: 0,
            done: Rate::new(DONE, now),
            refused: Rate::new(REFUSED, now),
            lost: Lost::default(),
            lost_in_all: 0,
        }
    }

    /// `line` is made only if there is room for it. True if the queue was empty before.
    pub fn push(
        &mut self,
        kind: Kind,
        now: Instant,
        at_ms: u64,
        line: impl FnOnce() -> Vec<u8>,
    ) -> bool {
        let (rate, max) = match kind {
            Kind::Done => (&mut self.done, MAX_BYTES),
            Kind::Refused => (&mut self.refused, MAX_BYTES_REFUSED),
        };
        if self.bytes < max && rate.take(now) {
            let l = line();
            self.bytes += l.len();
            self.lines.push_back(l);
            return self.lines.len() == 1;
        }
        self.lost_in_all += 1;
        let one = u64::from(kind == Kind::Done);
        self.lost = self.lost.and(Lost {
            done: one,
            refused: 1 - one,
            first_ms: at_ms,
            last_ms: at_ms,
        });
        false
    }

    /// To be written. They keep their room until `settle`.
    pub fn take(&mut self) -> VecDeque<Vec<u8>> {
        self.taken = self.bytes;
        std::mem::take(&mut self.lines)
    }

    /// What of the lines taken is `left` stays, before what came since.
    pub fn settle(&mut self, mut left: VecDeque<Vec<u8>>) {
        self.bytes -= std::mem::take(&mut self.taken);
        self.bytes += left.iter().map(Vec::len).sum::<usize>();
        left.append(&mut self.lines);
        self.lines = left;
    }

    pub fn take_lost(&mut self) -> Lost {
        std::mem::take(&mut self.lost)
    }

    pub fn put_back_lost(&mut self, l: Lost) {
        self.lost = l.and(self.lost);
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty() && self.lost.count() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn refusals_leave_room_for_what_passed() {
        let t0 = Instant::now();
        let mut q = Queue::new(t0);
        for _ in 0..5000 {
            q.push(Kind::Refused, t0, 5, || vec![b'x'; 100]);
        }
        assert_eq!(q.lines.len(), 1000);
        // over the rate and full are two ways to have no room
        let mut full = Queue::new(t0);
        for _ in 0..1000 {
            full.push(Kind::Refused, t0, 5, || vec![b'x'; 4000]);
        }
        for q in [&mut q, &mut full] {
            let n = q.lines.len();
            for _ in 0..50 {
                q.push(Kind::Done, t0, 6, || vec![b'y'; 100]);
            }
            assert_eq!(q.lines.len(), n + 50);
        }
        assert!(full.bytes < MAX_BYTES_REFUSED + 4000 + 50 * 100);
        let l = q.take_lost();
        assert_eq!((l.done, l.refused, l.first_ms, l.last_ms), (0, 4000, 5, 5));
        // a second later there is room again
        q.push(Kind::Refused, t0 + Duration::from_secs(1), 7, Vec::new);
        assert_eq!((q.take_lost().count(), q.lost_in_all), (0, 4000));
    }

    #[test]
    fn a_record_that_finds_no_room_is_not_made() {
        let t0 = Instant::now();
        let mut q = Queue::new(t0);
        let mut made = 0;
        for _ in 0..3000 {
            q.push(Kind::Done, t0, 0, || {
                made += 1;
                Vec::new()
            });
        }
        assert_eq!((made, q.take_lost().done), (2000, 1000));
    }

    #[test]
    fn what_is_left_goes_first_and_keeps_its_room() {
        let t0 = Instant::now();
        let mut q = Queue::new(t0);
        assert!(q.push(Kind::Done, t0, 0, || b"a".to_vec()));
        assert!(!q.push(Kind::Done, t0, 0, || b"b".to_vec()));
        let mut taken = q.take();
        assert!(q.push(Kind::Done, t0, 0, || b"c".to_vec()));
        assert_eq!(q.bytes, 3);
        taken.pop_front();
        q.settle(taken);
        assert_eq!(q.bytes, 2);
        assert_eq!(q.take(), [b"b", b"c"].map(|x| x.to_vec()));

        // a disk that takes nothing for long does not make it grow
        let mut q = Queue::new(t0);
        for i in 0..200 {
            let taken = q.take();
            let now = t0 + Duration::from_secs(i);
            for _ in 0..300 {
                q.push(Kind::Done, now, 0, || vec![b'x'; 4000]);
            }
            q.settle(taken);
            assert!(q.bytes < MAX_BYTES + 4000);
        }
    }
}
