//! Records of what each tenant did, on the state disk, where no tenant reaches.
//!
//! ```text
//! <dir>/gateway/manage/000000000001.jsonl      what was done to the tenants
//! <dir>/tenant/<name>/{dns,conn,guard}/...     what the tenant did
//! ```
//!
//! A stream is a row of segments of JSON lines, each named after the number (`seq`) of its first
//! record. Lines are only ever added at the end; what goes, goes as a whole segment, the oldest
//! first. Numbers go on across restarts and do not depend on the clock.
//!
//! What a tenant does fills only its own streams, each of which has its own limit, queue and
//! rate, so it pushes out nobody else's records (`Limits`). Recording never holds up what is
//! recorded: a record that finds no room, or no disk, is counted, and the count is itself a
//! record (`lost`) as soon as one can be written.

mod queue;
mod read;
mod segment;
mod store;

pub use queue::Kind;
pub use read::Page;
pub use store::{Health, Listed, Records, Stream};

use std::sync::Arc;

/// Longest line. What the callers record is bounded well below it.
pub const MAX_LINE: usize = 4 * 1024;
/// Records in one page at most.
pub const MAX_PAGE: usize = 1000;
/// The streams of a tenant.
pub const TENANT_STREAMS: [&str; 3] = ["dns", "conn", "guard"];

/// Milliseconds since 1970, for `at_unix_ms`. Nothing is decided by it.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Bytes on disk.
///
/// `total` is shared out by who is there, never by who writes. Each tenant there may be
/// (`tenants`) has a fair share that nothing takes away. Above it, up to `stream`, a stream gets
/// what the records of deleted tenants leave; those go, the longest deleted first, only when a
/// new tenant's fair share needs the room.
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
            stream: 8 << 20,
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

    /// What a tenant's stream always has.
    fn fair(&self) -> u64 {
        let streams = self.tenants.max(1) * TENANT_STREAMS.len() as u64;
        (self.for_tenants() / streams).min(self.stream)
    }

    /// Of each stream of `live` tenants when deleted ones have `deleted` bytes.
    fn share(&self, live: u64, deleted: u64) -> u64 {
        let streams = live.max(1) * TENANT_STREAMS.len() as u64;
        (self.for_tenants().saturating_sub(deleted) / streams).clamp(self.fair(), self.stream)
    }

    /// Small enough that dropping one leaves most of the stream.
    fn segment_of(&self, stream: u64) -> u64 {
        self.segment.min(stream / 4).max(MAX_LINE as u64)
    }
}
