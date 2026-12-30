//! Records of what each tenant did, on the state disk, where no tenant reaches.
//!
//! ```text
//! <dir>/gateway/manage/000000000001.jsonl      what was done to the tenants
//! <dir>/tenant/<name>.<id>/{dns,conn,guard}/   what the tenant did
//! <dir>/tenant/<name>.<id>/first/              where it went and tried to go, each once
//! <dir>/tenant/<name>.<id>/deleted             since when it is deleted
//! ```
//!
//! The id is made up when a tenant of that name comes and there is none, or the last one was
//! deleted. So a tenant that takes over a name does not push out the records of the one before,
//! and a number is used once for each stream.
//!
//! A stream is a row of segments of JSON lines, each named after the number (`seq`) of its first
//! record. Lines are only ever added at the end; what goes, goes as a whole segment, the oldest
//! first. Numbers go on across restarts and do not depend on the clock.
//!
//! What a tenant does fills only its own streams, each of which has its own limit, queue and
//! rate, so it pushes out nobody else's records (`Limits`). Recording never holds up what is
//! recorded: a record that finds no room, or no disk, is counted, and the count is itself a
//! record (`lost`) as soon as one can be written.

mod disk;
mod first;
mod queue;
mod read;
mod segment;
mod store;

pub use first::{Caps, First, Target, Verdict};
pub use queue::Kind;
pub use read::Page;
pub use store::{Health, Listed, Records, Stream, Tenant};

use std::sync::Arc;

/// Longest line. What the callers record is bounded well below it.
pub const MAX_LINE: usize = 4 * 1024;
/// Records in one page at most.
pub const MAX_PAGE: usize = 1000;
/// The streams of a tenant that drop their oldest records.
pub const TENANT_STREAMS: [&str; 3] = ["dns", "conn", "guard"];

/// Milliseconds since 1970, for `at_unix_ms`. Nothing is decided by it.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Bytes on disk.
///
/// `total` is shared out by who is there, never by who writes. Each tenant there may be
/// (`tenants`) has a fair share that nothing takes away: up to 4 MiB of it for `first`, the rest
/// for the other streams. Above it, up to `stream`, a stream gets what the records of deleted
/// tenants leave; those go, the longest deleted first, only when a new tenant's fair share needs
/// the room, and of them `first` last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub segment: u64,
    pub stream: u64,
    pub total: u64,
    /// Tenants there can be at once
    pub tenants: u64,
    /// Deleted tenants of which records are kept
    pub deleted: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            segment: 1 << 20,
            stream: 64 << 20,
            total: 512 << 20,
            tenants: 64,
            deleted: 192,
        }
    }
}

impl Limits {
    /// Of the stream of what was done to the tenants.
    fn manage(&self) -> u64 {
        self.stream.min(self.total / 8)
    }

    fn for_tenants(&self) -> u64 {
        self.total - self.manage()
    }

    fn first_lines(&self) -> u64 {
        let each = self.for_tenants() / self.tenants.max(1);
        (each * 5 / 8 / first::MAX_LINE).min(8192)
    }

    fn caps(&self) -> Caps {
        Caps::of(self.first_lines() as usize)
    }

    /// Of the stream `first`; it never has more.
    fn first(&self) -> u64 {
        self.first_lines() * first::MAX_LINE
    }

    /// What each other stream of a tenant always has.
    fn fair(&self) -> u64 {
        let each = self.for_tenants() / self.tenants.max(1) - self.first();
        (each / TENANT_STREAMS.len() as u64).min(self.stream)
    }

    /// What a tenant always has.
    fn tenant(&self) -> u64 {
        self.first() + self.fair() * TENANT_STREAMS.len() as u64
    }

    /// Of each stream with `n` tenants, whatever there is of deleted ones.
    fn sure(&self, n: u64) -> u64 {
        let each = (self.for_tenants() / 2 / n.max(1)).saturating_sub(self.first());
        (each / TENANT_STREAMS.len() as u64).clamp(self.fair(), self.stream)
    }

    /// Of each stream of `live` tenants when deleted ones have `deleted` bytes.
    fn share(&self, live: u64, deleted: u64) -> u64 {
        let streams = live.max(1) * TENANT_STREAMS.len() as u64;
        let used = deleted + live * self.first();
        (self.for_tenants().saturating_sub(used) / streams).clamp(self.fair(), self.stream)
    }

    /// Small enough that dropping one leaves most of the stream.
    fn segment_of(&self, stream: u64) -> u64 {
        self.segment.min(stream / 4).max(MAX_LINE as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_fit_in_the_total() {
        for total in [64 << 20, 512 << 20, 1 << 40] {
            let l = Limits {
                total,
                stream: (total / 8).min(64 << 20),
                ..Limits::default()
            };
            for live in [1, 2, 20, 64] {
                let sure = live * (l.first() + 3 * l.sure(live));
                for deleted in [0, l.for_tenants() - sure] {
                    let share = l.share(live, deleted);
                    assert!(share >= l.sure(live), "{total} {live}");
                    let used = live * (l.first() + 3 * share);
                    assert!(l.manage() + used + deleted <= total, "{total} {live}");
                }
            }
            assert!(l.fair() >= 100 << 10);
        }
        let l = Limits::default();
        assert_eq!(
            l.caps(),
            Caps {
                allowed: 2048,
                refused: 1024,
                rules: 646,
                doubled: 646
            }
        );
        assert_eq!(l.first(), 4 << 20);
        // what the README says
        let mib = |b: u64| b >> 20;
        let of = [1, 2, 4, 8, 64].map(|n| (n, mib(l.share(n, 0)), mib(l.sure(n))));
        assert_eq!(
            of,
            [
                (1, 64, 64),
                (2, 64, 36),
                (4, 36, 17),
                (8, 17, 8),
                (64, 1, 1)
            ]
        );
    }
}
