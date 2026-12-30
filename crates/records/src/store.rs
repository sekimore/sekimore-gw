//! The streams there are, and the one thread that writes them.

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::disk;
use crate::first::First;
use crate::queue::{Kind, Lost, Queue};
use crate::read::{self, Page};
use crate::segment::{self, Segment};
use crate::{Clock, Limits, MAX_LINE, MAX_PAGE, TENANT_STREAMS};

/// What comes within this is written at once.
const BATCH: Duration = Duration::from_millis(50);
/// Between two looks when nothing comes; also between two tries at a disk that refused, and
/// between two `lost` records of one stream.
const TICK: Duration = Duration::from_secs(1);
/// The writer has not moved for so long: the disk does not answer.
const STUCK: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 5 });

/// Held for a moment only, never during file work: see `disk`.
#[cfg(not(test))]
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    guard(m)
}

#[cfg(test)]
fn lock<T>(m: &Mutex<T>) -> crate::disk::tests::Held<'_, T> {
    crate::disk::tests::Held::new(guard(m))
}

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

const GATEWAY: &str = "gateway";
const FIRST: &str = "first";
/// In the directory of a deleted tenant: since when, in ms.
const DELETED: &str = "deleted";
/// In the directory of a tenant: what `First::save` gives.
const SUMS: &str = "sums";

/// `gateway` or `tenant/<name>.<id>`.
type Source = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Gone {
    /// Deleted at (ms, for the order only)
    Deleted(u64),
    /// From an earlier run that wrote last at (ms), and may be created again
    Waiting(u64),
}

struct SourceState {
    /// The tenant's name; None for the gateway's own
    tenant: Option<String>,
    streams: Vec<(&'static str, Arc<Stream>)>,
    first: Option<Arc<First>>,
    /// None while the tenant is there
    gone: Option<Gone>,
    /// The file that says it is deleted is written
    marked: bool,
    /// Why it is not known whether there is one. Until it is, no tenant goes on in its streams
    unread: Option<String>,
    /// Nothing is left to do for it when it is deleted
    closed: bool,
    /// It is being removed from the disk
    doomed: bool,
}

impl SourceState {
    /// The disk was not looked at yet for it, or it is empty: it has nothing there.
    fn is_new(&self) -> bool {
        let unknown = |s: &Stream| lock(&s.index).next == 0 && lock(&s.index).error.is_none();
        self.is_empty() || self.streams.iter().any(|(_, s)| unknown(s))
    }

    /// It has no record, and none waits.
    fn is_empty(&self) -> bool {
        self.first.as_ref().is_none_or(|f| f.waiting() == 0)
            && self.streams.iter().all(|(_, s)| {
                lock(&s.index).next == 1
                    && lock(&s.index).segs.is_empty()
                    && lock(&s.queue).waiting() == 0
            })
    }
}

/// The streams of one tenant.
#[derive(Clone)]
pub struct Tenant {
    pub dns: Arc<Stream>,
    pub conn: Arc<Stream>,
    pub guard: Arc<Stream>,
    pub first: Arc<First>,
}

/// One stream. What is recorded through it goes to that stream and no other.
pub struct Stream {
    name: String,
    dir: PathBuf,
    clock: Clock,
    wake: Arc<Wake>,
    queue: Mutex<Queue>,
    /// Bytes on disk it may have; above it the oldest go, except of `first`, which does not get
    /// there
    limit: AtomicU64,
    drops: bool,
    /// Whether each write goes to the disk itself at once. Only for a stream that no tenant fills.
    sync: bool,
    /// Changed by the writer only
    index: Mutex<Index>,
}

struct Index {
    segs: VecDeque<Segment>,
    /// The number of the next record; 0 until the disk was looked at
    next: u64,
    error: Option<String>,
}

/// What only the writer knows of a stream.
#[derive(Default)]
struct Writing {
    file: Option<File>,
    /// The last segment ends in what could not be cut off
    torn: bool,
    retry_at: Option<Instant>,
    lost_at: Option<Instant>,
}

#[derive(Default)]
struct WakeState {
    work: bool,
    stop: bool,
    stopped: bool,
    beat: Option<Instant>,
}

#[derive(Default)]
struct Wake {
    state: Mutex<WakeState>,
    changed: Condvar,
}

impl Wake {
    fn work(&self) {
        let mut s = lock(&self.state);
        if !s.work {
            s.work = true;
            self.changed.notify_all();
        }
    }
}

struct Inner {
    dir: PathBuf,
    limits: Limits,
    clock: Clock,
    wake: Arc<Wake>,
    sources: Mutex<BTreeMap<Source, SourceState>>,
    /// The tenants changed: share the room out again
    share: AtomicBool,
    /// Why it is not known which tenants have records on the disk
    unlisted: Mutex<Option<String>>,
    /// Why old records are not removed
    kept: Mutex<Option<String>>,
    /// Records lost by sources that are removed
    lost_before: AtomicU64,
    /// Rules with sums that are neither in a record nor in the file for them; from `saving` on
    unsaved: AtomicU64,
    saving: AtomicBool,
    /// For the log of the service
    notes: Mutex<Vec<String>>,
    /// Deleted while it was not known which tenants have records
    deleted_unlisted: Mutex<BTreeMap<String, u64>>,
}

/// The records of the gateway. Clones are the same one.
#[derive(Clone)]
pub struct Records {
    inner: Arc<Inner>,
}

/// One line of the list of streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub source: String,
    pub tenant: Option<String>,
    pub stream: &'static str,
    /// Whether its tenant is there
    pub live: bool,
    /// And will not be again
    pub deleted: bool,
    /// Numbers of the first and last record on the disk; `oldest` is above `newest` when there is
    /// none
    pub oldest: u64,
    pub newest: u64,
    pub bytes: u64,
    pub limit: u64,
    /// Not written since the service started
    pub lost: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    /// Why records are not written now
    pub error: Option<String>,
    /// Since the service started, of all streams
    pub lost: u64,
    pub bytes: u64,
}

impl Stream {
    fn new(inner: &Inner, source: &str, stream: &str, index: Index) -> Arc<Stream> {
        let name = format!("{source}/{stream}");
        Arc::new(Stream {
            dir: inner.dir.join(&name),
            name,
            clock: inner.clock.clone(),
            wake: inner.wake.clone(),
            queue: Mutex::new(Queue::new(Instant::now())),
            limit: AtomicU64::new(match (source, stream) {
                (GATEWAY, _) => inner.limits.manage(),
                (_, FIRST) => inner.limits.first(),
                _ => inner.limits.fair(),
            }),
            drops: stream != FIRST,
            // no tenant makes many of these
            sync: source == GATEWAY || stream == FIRST,
            index: Mutex::new(index),
        })
    }

    /// Records `event` with the fields of the object `fields` makes. Returns at once and never
    /// fails: what has no room is counted. `fields` runs only if there is room.
    pub fn push(&self, kind: Kind, event: &str, fields: impl FnOnce() -> Value) {
        let at = (self.clock)();
        let first = lock(&self.queue).push(kind, Instant::now(), at, || line(at, event, &fields()));
        if first {
            self.wake.work();
        }
    }

    pub(crate) fn line(&self, event: &str, fields: &Value) -> Vec<u8> {
        line((self.clock)(), event, fields)
    }

    pub(crate) fn push_sure(&self, line: Vec<u8>) {
        if lock(&self.queue).push_sure(line) {
            self.wake.work();
        }
    }

    pub(crate) fn count_lost(&self, n: u64) {
        lock(&self.queue).lost_in_all += n;
    }

    /// All of it.
    fn whole(&self) -> io::Result<Vec<Value>> {
        let segs: Vec<Segment> = lock(&self.index).segs.iter().copied().collect();
        let (mut all, mut after) = (Vec::new(), Some(0));
        while let Some(a) = after {
            let p = read::page(&self.dir, &segs, a, MAX_PAGE)?;
            all.extend(p.records);
            after = p.next;
        }
        Ok(all)
    }

    fn bytes(&self) -> u64 {
        lock(&self.index).segs.iter().map(|s| s.len).sum()
    }

    /// Drops the oldest segment, if there is one.
    fn drop_oldest(&self, w: &mut Writing) -> io::Result<bool> {
        let Some(s) = lock(&self.index).segs.front().copied() else {
            return Ok(false);
        };
        disk::remove(&segment::path(&self.dir, s.first))?;
        let mut i = lock(&self.index);
        i.segs.pop_front();
        if i.segs.is_empty() {
            w.file = None;
            w.torn = false;
        }
        Ok(true)
    }

    /// Makes room so that `more` bytes still fit in the limit.
    fn make_room(&self, w: &mut Writing, more: u64) -> io::Result<()> {
        let limit = self.limit.load(Ordering::Relaxed);
        while self.drops && self.bytes() + more > limit && self.drop_oldest(w)? {}
        Ok(())
    }

    /// Writes what waits. `now` is None at the end: then nothing is put off.
    fn flush(&self, limits: &Limits, w: &mut Writing, now: Option<Instant>) {
        if let (Some(now), Some(at)) = (now, w.retry_at) {
            if now < at {
                return;
            }
        }
        let (mut lines, mut lost) = {
            let mut q = lock(&self.queue);
            let due = match (now, w.lost_at) {
                (Some(now), Some(at)) => now >= at + TICK,
                _ => true,
            };
            let lost = if due { q.take_lost() } else { Lost::default() };
            (q.take(), lost)
        };
        let marked = lost.count() > 0;
        if marked {
            let l = json!({
                "at_unix_ms": (self.clock)(),
                "event": "lost",
                "passed": lost.done,
                "stayed": lost.refused,
                "first_unix_ms": lost.first_ms,
                "last_unix_ms": lost.last_ms,
            });
            lines.push_back(l.to_string().into_bytes().split_off(1));
        }
        let r = self
            .make_room(w, 0)
            .and_then(|()| self.write(limits, w, &mut lines));
        if marked && lines.is_empty() {
            w.lost_at = now;
            lost = Lost::default();
        }
        w.retry_at = None;
        if r.is_err() {
            w.retry_at = now.map(|n| n + TICK);
            if marked {
                lines.pop_back();
            }
        }
        {
            let mut q = lock(&self.queue);
            q.settle(lines);
            q.put_back_lost(lost);
        }
        let error = r.err().map(|e| format!("{}: {e}", self.dir.display()));
        lock(&self.index).error = error;
    }

    /// Takes from `lines` what is written.
    fn write(
        &self,
        limits: &Limits,
        w: &mut Writing,
        lines: &mut VecDeque<Vec<u8>>,
    ) -> io::Result<()> {
        let size = limits.segment_of(self.limit.load(Ordering::Relaxed));
        while !lines.is_empty() {
            let (next, last) = {
                let i = lock(&self.index);
                (i.next, i.segs.back().copied())
            };
            let first_line = lines.front().map_or(0, Vec::len) as u64 + 32;
            let seg = match last {
                // an empty one has the name a new one would get
                Some(s) if s.first == next || (!w.torn && s.len + first_line <= size) => s,
                _ => {
                    self.new_segment(w, next, size)?;
                    Segment {
                        first: next,
                        len: 0,
                    }
                }
            };
            let file = match &mut w.file {
                Some(f) => f,
                None => {
                    let f = segment::open(&self.dir, seg.first, false)?;
                    if w.torn {
                        f.set_len(seg.len)?;
                        w.torn = false;
                    }
                    w.file.insert(f)
                }
            };
            let mut buf = Vec::new();
            let mut n = 0u64;
            for l in lines.iter() {
                let head = format!("{{\"seq\":{},", next + n);
                let len = head.len() + l.len() + 1;
                if n > 0 && seg.len + (buf.len() + len) as u64 > size {
                    break;
                }
                buf.extend_from_slice(head.as_bytes());
                buf.extend_from_slice(l);
                buf.push(b'\n');
                n += 1;
            }
            if let Err(e) = segment::append(file, &buf, self.sync) {
                // a part of it may be there: the next line must not go on where it stops
                w.torn = file.set_len(seg.len).is_err();
                w.file = None;
                return Err(e);
            }
            lines.drain(..n as usize);
            let mut i = lock(&self.index);
            i.next += n;
            if let Some(s) = i.segs.back_mut() {
                s.len += buf.len() as u64;
            }
        }
        Ok(())
    }

    fn new_segment(&self, w: &mut Writing, first: u64, size: u64) -> io::Result<()> {
        if let Some(f) = w.file.take() {
            f.sync_data()?;
        }
        self.make_room(w, size)?;
        segment::create_dir(&self.dir)?;
        w.file = Some(segment::open(&self.dir, first, true)?);
        w.torn = false;
        lock(&self.index).segs.push_back(Segment { first, len: 0 });
        Ok(())
    }
}

/// The time a stream was last written, for the order deleted tenants go in.
fn written_ms(dir: &Path, last: Option<Segment>) -> u64 {
    let Some(s) = last else {
        return 0;
    };
    let p = segment::path(dir, s.first);
    disk::asks(&p);
    let at = std::fs::metadata(p).and_then(|m| m.modified()).ok();
    at.and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Since when the tenant of a directory is deleted; None if it is not. An error, as text, is
/// neither.
fn mark_of(dir: &Path) -> Result<Option<u64>, String> {
    let p = dir.join(DELETED);
    match disk::read(&p) {
        Ok(at) => {
            let at = String::from_utf8_lossy(&at).trim().parse::<u64>();
            Ok(Some(at.unwrap_or(0).min(u64::MAX / 2)))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

fn line(at: u64, event: &str, fields: &Value) -> Vec<u8> {
    let head = format!("\"at_unix_ms\":{at},\"event\":{}", Value::from(event));
    let rest = fields.to_string();
    // `{"a":1}` without its opening brace, or just the closing one
    let line = match rest.strip_prefix('{').unwrap_or("}") {
        "}" => format!("{head}}}"),
        r if head.len() + r.len() < MAX_LINE - 64 => format!("{head},{r}"),
        _ => format!("{head},\"cut\":true}}"),
    };
    line.into_bytes()
}

/// Of several of one name that are not deleted (it could not be written, or a tenant came while
/// the disk was not readable) the newest one counts.
fn settle_names(sources: &mut BTreeMap<Source, SourceState>) {
    let mut newest: BTreeMap<String, (bool, u64, Source)> = BTreeMap::new();
    for (n, s) in sources.iter().filter(|(_, s)| s.unread.is_none()) {
        let at = match s.gone {
            None => (true, 0),
            Some(Gone::Waiting(at)) => (false, at),
            Some(Gone::Deleted(_)) => continue,
        };
        if let Some(t) = &s.tenant {
            let this = (at.0, at.1, n.clone());
            let e = newest.entry(t.clone()).or_insert_with(|| this.clone());
            *e = this.max(e.clone());
        }
    }
    for (n, s) in sources.iter_mut().filter(|(_, s)| s.unread.is_none()) {
        if let (Some(Gone::Waiting(at)), Some(t)) = (s.gone, &s.tenant) {
            if newest.get(t).is_some_and(|(_, _, newest)| newest != n) {
                s.gone = Some(Gone::Deleted(at));
            }
        }
    }
}

/// The tenant of a directory `<name>.<id>`.
fn tenant_of(dir: &str) -> Option<&str> {
    let (name, id) = dir.split_once('.')?;
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    (ok(name) && ok(id)).then_some(name)
}

/// Different each time; nobody has to be unable to guess it.
fn new_id() -> String {
    let n = std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), 0);
    format!("{:08x}", n >> 32)
}

impl Inner {
    /// The streams of a source, as they are on the disk if `look`.
    fn make(&self, source: &str, tenant: Option<&str>, look: bool) -> SourceState {
        let stream = |n: &'static str| {
            let s = Stream::new(self, source, n, Index::unknown());
            if look {
                self.look(&s);
            }
            (n, s)
        };
        let (names, first): (&[&'static str], _) = match tenant {
            None => (&["manage"], None),
            Some(_) => (&TENANT_STREAMS, Some(stream(FIRST).1)),
        };
        let mut streams: Vec<_> = names.iter().map(|n| stream(n)).collect();
        streams.extend(first.iter().map(|s| (FIRST, s.clone())));
        SourceState {
            tenant: tenant.map(str::to_string),
            streams,
            first: first.map(|s| First::new(s, self.limits.caps())),
            gone: None,
            marked: false,
            unread: None,
            closed: false,
            doomed: false,
        }
    }

    /// The tenants of earlier runs. One whose streams cannot be read is among them, with the
    /// error at the stream.
    fn found(&self) -> io::Result<Vec<(Source, SourceState)>> {
        let dir = self.dir.join("tenant");
        let entries = match disk::list(&dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            r => r?,
        };
        let mut out = Vec::new();
        for e in entries {
            let e = e?;
            let name = e.file_name();
            let Some((dir_name, tenant)) = name.to_str().and_then(|n| Some((n, tenant_of(n)?)))
            else {
                continue;
            };
            let source = format!("tenant/{dir_name}");
            let mut s = self.make(&source, Some(tenant), true);
            s.closed = matches!(disk::exists(&e.path().join(SUMS)), Ok(false));
            let mark = mark_of(&e.path());
            s.marked = matches!(mark, Ok(Some(_)));
            s.gone = Some(match mark {
                Ok(Some(at)) => Gone::Deleted(at),
                other => {
                    s.unread = other.err();
                    let last = s.streams.iter().map(|(_, s)| {
                        let last = lock(&s.index).segs.back().copied();
                        written_ms(&s.dir, last)
                    });
                    Gone::Waiting(last.max().unwrap_or(0))
                }
            });
            out.push((source, s));
        }
        Ok(out)
    }

    /// Takes in what `found` finds.
    fn list_disk(&self) {
        let found = match self.found() {
            Ok(f) => f,
            Err(e) => {
                let dir = self.dir.join("tenant");
                *lock(&self.unlisted) = Some(format!("{}: {e}", dir.display()));
                return;
            }
        };
        let mut sources = lock(&self.sources);
        let deleted = std::mem::take(&mut *lock(&self.deleted_unlisted));
        for (source, mut s) in found {
            let at = s.tenant.as_ref().and_then(|t| deleted.get(t));
            if let (Some(at), Some(Gone::Waiting(_))) = (at, s.gone) {
                s.gone = Some(Gone::Deleted(*at));
                s.unread = None;
            }
            // one that came in the meantime is there with what it has
            sources.entry(source).or_insert(s);
        }
        settle_names(&mut sources);
        *lock(&self.unlisted) = None;
        self.share.store(true, Ordering::Relaxed);
    }

    fn all(&self) -> Vec<Arc<Stream>> {
        lock(&self.sources)
            .values()
            .filter(|s| !s.doomed)
            .flat_map(|s| s.streams.iter().map(|(_, s)| s.clone()))
            .collect()
    }

    /// Shares the room out among the tenants that are there: see `Limits`.
    fn share_out(&self, writing: &mut BTreeMap<String, Writing>) -> io::Result<()> {
        loop {
            let mut sources = lock(&self.sources);
            // one that never got a record is not one of the deleted ones there may be
            let empty: Vec<Source> = sources
                .iter()
                .filter(|(_, s)| s.gone.is_some() && s.is_empty())
                .map(|(n, _)| n.clone())
                .collect();
            if let Some(name) = empty.first() {
                if let Some(s) = sources.get_mut(name) {
                    s.doomed = true;
                }
                drop(sources);
                self.remove(name, writing)?;
                continue;
            }
            let live = sources
                .values()
                .filter(|s| s.gone.is_none() && s.tenant.is_some())
                .count() as u64;
            // the longest deleted first, and those that may come back last
            let mut gone: Vec<(Gone, Source, u64, u64)> = sources
                .iter()
                .filter(|(_, s)| !s.is_new())
                .filter_map(|(n, s)| {
                    let of = |first: bool| {
                        let some = s.streams.iter().filter(|(n, _)| (*n == FIRST) == first);
                        some.map(|(_, s)| s.bytes()).sum::<u64>()
                    };
                    Some((s.gone?, n.clone(), of(false), of(true)))
                })
                .collect();
            gone.sort();
            let deleted: u64 = gone.iter().map(|g| g.2 + g.3).sum();
            let too_many = gone.len() > self.limits.deleted;
            let over = deleted + live * self.limits.tenant() > self.limits.for_tenants();
            // where a tenant went is kept longer than the rest of what it did
            let rest = gone.iter().find(|g| g.2 > 0).map(|g| (g, false));
            let whole = gone.first().map(|g| (g, true));
            let waiting = gone.iter().filter(|g| matches!(g.0, Gone::Waiting(_)));
            // after a restart they come one by one: as if all were there
            let sure = self.limits.sure(live + waiting.count() as u64);
            let sure = live * (self.limits.first() + sure * TENANT_STREAMS.len() as u64);
            let victim = if too_many {
                whole
            } else if over {
                rest.or(whole)
            } else if deleted + sure > self.limits.for_tenants() {
                rest
            } else {
                None
            };
            let Some(((_, name, ..), whole)) = victim else {
                // one that came and went since the disk was looked at can turn out to be empty
                let unknown = |s: &SourceState| {
                    s.gone.is_some() && s.streams.iter().any(|(_, s)| lock(&s.index).next == 0)
                };
                if sources.values().any(unknown) {
                    self.share.store(true, Ordering::Relaxed);
                }
                let share = self.limits.share(live, deleted);
                for (n, s) in sources.values().flat_map(|s| {
                    let is_tenant = s.tenant.is_some();
                    s.streams.iter().filter(move |_| is_tenant)
                }) {
                    if *n != FIRST {
                        s.limit.store(share, Ordering::Relaxed);
                    }
                }
                return Ok(());
            };
            let Some(s) = sources.get_mut(name) else {
                return Ok(());
            };
            // from here on a tenant of that name gets streams of its own
            if whole && !s.doomed {
                let lost = s.streams.iter().map(|(_, s)| lock(&s.queue).lost_in_all);
                self.lost_before.fetch_add(lost.sum(), Ordering::Relaxed);
                s.doomed = true;
            }
            let streams = s.streams.clone();
            drop(sources);
            if whole {
                self.remove(name, writing)?;
                continue;
            }
            for (_, s) in streams.iter().filter(|(n, _)| *n != FIRST) {
                s.drop_oldest(writing.entry(s.name.clone()).or_default())?;
            }
        }
    }

    /// Removes a source that is doomed.
    fn remove(&self, name: &str, writing: &mut BTreeMap<String, Writing>) -> io::Result<()> {
        writing.retain(|stream, _| !stream.starts_with(&format!("{name}/")));
        disk::remove_all(&self.dir.join(name))?;
        lock(&self.sources).remove(name);
        Ok(())
    }

    /// Writes down which tenants are deleted, for the next run.
    fn mark_deleted(&self) {
        let new: Vec<_> = lock(&self.sources)
            .iter()
            .filter_map(|(n, s)| match s.gone {
                Some(Gone::Deleted(at)) if !s.marked && !s.doomed && !s.is_new() => {
                    Some((n.clone(), at))
                }
                _ => None,
            })
            .collect();
        for (n, at) in new {
            let dir = self.dir.join(&n);
            let r = segment::create_dir(&dir).and_then(|()| {
                let f = dir.join(DELETED);
                disk::write(&f, at.to_string().as_bytes())
            });
            // else at the next look
            if r.is_ok() {
                if let Some(s) = lock(&self.sources).get_mut(&n) {
                    s.marked = true;
                }
            }
        }
    }

    /// Looks again whether there is a mark where that could not be read.
    fn read_marks(&self) {
        let which = |s: &SourceState| s.unread.is_some() && !s.doomed;
        let again: Vec<Source> = lock(&self.sources)
            .iter()
            .filter(|(_, s)| which(s))
            .map(|(n, _)| n.clone())
            .collect();
        for n in again {
            let mark = mark_of(&self.dir.join(&n));
            let mut sources = lock(&self.sources);
            // it can have been deleted meanwhile
            let Some(s) = sources.get_mut(&n).filter(|s| which(s)) else {
                continue;
            };
            match mark {
                Err(e) => s.unread = Some(e),
                Ok(at) => {
                    s.unread = None;
                    if let Some(at) = at {
                        (s.gone, s.marked) = (Some(Gone::Deleted(at)), true);
                    }
                    settle_names(&mut sources);
                    self.share.store(true, Ordering::Relaxed);
                }
            }
        }
    }

    /// Reads back what `first` of the tenants that are there holds, and of those just deleted,
    /// for their last sums.
    fn load_first(&self) {
        let new: Vec<_> = lock(&self.sources)
            .values()
            .filter(|s| match s.gone {
                None => true,
                Some(Gone::Deleted(_)) => !s.closed && !s.doomed,
                Some(Gone::Waiting(_)) => false,
            })
            .filter_map(|s| {
                let of = s.streams.iter().find(|(n, _)| *n == FIRST)?;
                if s.gone.is_some() {
                    s.first.as_ref()?.close();
                }
                Some((s.first.clone()?, of.1.clone()))
            })
            .filter(|(f, _)| !f.is_loaded())
            .collect();
        for (f, s) in new {
            if lock(&s.index).next == 0 && !self.look(&s) {
                continue;
            }
            let file = s.dir.with_file_name(SUMS);
            let sums = match disk::read(&file) {
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                r => r.map(Some),
            };
            match s.whole().and_then(|v| Ok((v, sums?))) {
                Ok((v, sums)) => {
                    if !f.load(v, sums.as_deref()) {
                        lock(&self.notes).push(format!(
                            "{} does not read: the sums go on from their last records",
                            file.display()
                        ));
                    }
                }
                Err(e) => f.unread(format!("{}: {e}", s.dir.display())),
            }
        }
    }

    /// What no record says of the sums is in a file until the next run.
    fn save_sums(&self) {
        let all: Vec<_> = lock(&self.sources)
            .iter()
            .filter(|(_, s)| !s.doomed)
            .filter_map(|(n, s)| Some((n.clone(), s.first.as_ref()?.save())))
            .collect();
        let count = all.iter().map(|(_, (_, count))| count).sum();
        self.unsaved.store(count, Ordering::Relaxed);
        self.saving.store(true, Ordering::Release);
        for (n, (sums, count)) in all {
            // none: the earlier ones could not be read
            let Some(sums) = sums else {
                continue;
            };
            let dir = self.dir.join(&n);
            let new = dir.join("sums.new");
            let r = segment::create_dir(&dir)
                .and_then(|()| disk::write(&new, &sums))
                .and_then(|()| disk::rename(&new, &dir.join(SUMS)));
            if r.is_ok() {
                self.unsaved.fetch_sub(count, Ordering::Relaxed);
            }
        }
    }

    /// The last sums of a deleted tenant are records by now.
    fn drop_sums(&self) {
        let written = |s: &SourceState| {
            let first = s.streams.iter().filter(|(n, _)| *n == FIRST);
            s.first.as_ref().is_none_or(|f| f.is_done())
                && first.into_iter().all(|(_, s)| lock(&s.queue).is_empty())
        };
        let done: Vec<Source> = lock(&self.sources)
            .iter()
            .filter(|(_, s)| matches!(s.gone, Some(Gone::Deleted(_))))
            .filter(|(_, s)| !s.closed && !s.doomed && written(s))
            .map(|(n, _)| n.clone())
            .collect();
        for n in done {
            // else at the next look
            if disk::remove(&self.dir.join(&n).join(SUMS)).is_ok() {
                if let Some(s) = lock(&self.sources).get_mut(&n) {
                    s.closed = true;
                }
            }
        }
    }

    fn write_all(&self, writing: &mut BTreeMap<String, Writing>, now: Option<Instant>) {
        for s in self.all() {
            if lock(&s.index).next == 0 {
                self.look(&s);
            }
        }
        if self.share.swap(false, Ordering::Relaxed) {
            let r = self.share_out(writing);
            // what cannot be removed now is tried again; the streams keep their limits
            self.share.fetch_or(r.is_err(), Ordering::Relaxed);
            *lock(&self.kept) = r
                .err()
                .map(|e| format!("{}: removing: {e}", self.dir.display()));
        }
        if lock(&self.unlisted).is_some() {
            self.list_disk();
        }
        self.read_marks();
        self.load_first();
        if now.is_none() {
            let sources = lock(&self.sources);
            let first = sources.values().filter_map(|s| s.first.as_ref());
            first.for_each(|f| f.stopping());
        }
        for s in self.all() {
            lock(&self.wake.state).beat = Some(Instant::now());
            let w = writing.entry(s.name.clone()).or_default();
            if lock(&s.index).next == 0 && !self.look(&s) {
                continue;
            }
            let over = s.bytes() > s.limit.load(Ordering::Relaxed);
            if !lock(&s.queue).is_empty() || over || lock(&s.index).error.is_some() {
                s.flush(&self.limits, w, now);
            }
        }
        self.mark_deleted();
        self.drop_sums();
        if now.is_none() {
            self.save_sums();
        }
    }

    /// What there is of a stream. Until this worked nothing is written to it: its numbers would
    /// start again.
    fn look(&self, s: &Stream) -> bool {
        match segment::scan(&s.dir) {
            Ok((segs, next)) => {
                let mut i = lock(&s.index);
                i.segs = segs.into();
                i.next = next;
                true
            }
            Err(e) => {
                lock(&s.index).error = Some(format!("{}: {e}", s.dir.display()));
                false
            }
        }
    }

    fn run(&self) {
        let mut writing = BTreeMap::new();
        loop {
            let stop = {
                let s = guard(&self.wake.state);
                let (mut s, _) = self
                    .wake
                    .changed
                    .wait_timeout_while(s, TICK, |s| !s.work && !s.stop)
                    .unwrap_or_else(|p| p.into_inner());
                s.work = false;
                s.beat = Some(Instant::now());
                s.stop
            };
            self.write_all(&mut writing, (!stop).then(Instant::now));
            if stop {
                for w in writing.values_mut() {
                    if let Some(f) = w.file.take() {
                        let _ = f.sync_data();
                    }
                }
                lock(&self.wake.state).stopped = true;
                self.wake.changed.notify_all();
                return;
            }
            std::thread::sleep(BATCH);
        }
    }
}

impl Records {
    /// Looks at what is there and starts to write. A directory that cannot be used is reported by
    /// `health`, and tried again.
    pub fn open(dir: PathBuf, limits: Limits, clock: Clock) -> io::Result<Records> {
        let inner = Arc::new(Inner {
            dir,
            limits,
            clock,
            wake: Arc::default(),
            sources: Mutex::default(),
            share: true.into(),
            unlisted: Mutex::default(),
            kept: Mutex::default(),
            lost_before: AtomicU64::new(0),
            unsaved: AtomicU64::new(0),
            saving: false.into(),
            notes: Mutex::default(),
            deleted_unlisted: Mutex::default(),
        });
        let gateway = inner.make(GATEWAY, None, true);
        lock(&inner.sources).insert(GATEWAY.into(), gateway);
        inner.list_disk();
        let i = inner.clone();
        std::thread::Builder::new()
            .name("records".into())
            .spawn(move || i.run())?;
        Ok(Records { inner })
    }

    /// The stream of what is done to the tenants.
    pub fn manage(&self) -> Arc<Stream> {
        let sources = lock(&self.inner.sources);
        let of = sources.get(GATEWAY).and_then(|s| s.streams.first());
        // there from the start
        of.map(|(_, s)| s.clone())
            .unwrap_or_else(|| Stream::new(&self.inner, GATEWAY, "manage", Index::unknown()))
    }

    /// The streams of a tenant that is there now. They go on where those of the tenant of that
    /// name stopped, unless it was deleted.
    pub fn tenant(&self, name: &str) -> Tenant {
        let mut sources = lock(&self.inner.sources);
        let known = sources
            .iter()
            .filter(|(_, s)| s.tenant.as_deref() == Some(name) && !s.doomed)
            .filter(|(_, s)| s.unread.is_none())
            .find(|(_, s)| !matches!(s.gone, Some(Gone::Deleted(_))))
            .map(|(n, _)| n.clone());
        let source = known.unwrap_or_else(|| format!("tenant/{name}.{}", new_id()));
        let s = sources
            .entry(source.clone())
            .or_insert_with(|| self.inner.make(&source, Some(name), false));
        s.gone = None;
        let of = |n: &str| {
            let s = s.streams.iter().find(|(x, _)| *x == n);
            s.map(|(_, s)| s.clone())
                .unwrap_or_else(|| Stream::new(&self.inner, &source, n, Index::unknown()))
        };
        let t = Tenant {
            dns: of("dns"),
            conn: of("conn"),
            guard: of("guard"),
            first: s
                .first
                .clone()
                .unwrap_or_else(|| First::new(of(FIRST), self.inner.limits.caps())),
        };
        drop(sources);
        self.inner.share.store(true, Ordering::Relaxed);
        self.inner.wake.work();
        t
    }

    /// The tenant is deleted. Its records stay; one that comes later under its name has its own.
    pub fn deleted(&self, name: &str) {
        let mut sources = lock(&self.inner.sources);
        // the last one has the highest, also after the clock was set back
        let before = sources.values().filter_map(|s| match s.gone {
            Some(Gone::Deleted(at)) if s.tenant.as_deref() == Some(name) => Some(at + 1),
            _ => None,
        });
        let at = before.max().unwrap_or(0).max((self.inner.clock)());
        if lock(&self.inner.unlisted).is_some() {
            lock(&self.inner.deleted_unlisted).insert(name.to_string(), at);
        }
        for s in sources.values_mut() {
            let this = s.tenant.as_deref() == Some(name);
            if this && !matches!(s.gone, Some(Gone::Deleted(_))) {
                s.gone = Some(Gone::Deleted(at));
                s.unread = None;
                if let Some(f) = &s.first {
                    f.close();
                }
            }
        }
        drop(sources);
        self.inner.share.store(true, Ordering::Relaxed);
        self.inner.wake.work();
    }

    /// The tenant did not come up after all. The next one of that name goes on in its streams.
    pub fn not_there(&self, name: &str) {
        let at = (self.inner.clock)();
        for s in lock(&self.inner.sources).values_mut() {
            if s.gone.is_none() && s.tenant.as_deref() == Some(name) {
                s.gone = Some(Gone::Waiting(at));
            }
        }
    }

    /// The source of a tenant of that name: the one that is there, or else the last one.
    pub fn source_of(&self, name: &str) -> Option<String> {
        lock(&self.inner.sources)
            .iter()
            .filter(|(_, s)| s.tenant.as_deref() == Some(name) && !s.doomed)
            .max_by_key(|(_, s)| match s.gone {
                None => (2, 0),
                Some(Gone::Waiting(at)) => (1, at),
                Some(Gone::Deleted(at)) => (0, at),
            })
            .map(|(n, _)| n.clone())
    }

    pub fn list(&self) -> Vec<Listed> {
        let sources = lock(&self.inner.sources);
        let mut out = Vec::new();
        for (source, st) in sources.iter().filter(|(_, s)| !s.doomed) {
            for (stream, s) in &st.streams {
                let lost = lock(&s.queue).lost_in_all;
                let unread = st.first.as_ref().filter(|_| *stream == FIRST);
                let unread = unread.and_then(|f| f.why_unread().or_else(|| st.unread.clone()));
                let i = lock(&s.index);
                out.push(Listed {
                    source: source.clone(),
                    tenant: st.tenant.clone(),
                    stream,
                    live: st.gone.is_none(),
                    deleted: matches!(st.gone, Some(Gone::Deleted(_))),
                    oldest: i.segs.front().map_or(i.next.max(1), |s| s.first),
                    newest: i.next.saturating_sub(1),
                    bytes: i.segs.iter().map(|s| s.len).sum(),
                    limit: s.limit.load(Ordering::Relaxed),
                    lost,
                    error: i.error.clone().or(unread),
                });
            }
        }
        out
    }

    pub fn health(&self) -> Health {
        let mut h = Health {
            error: lock(&self.inner.unlisted).clone(),
            lost: self.inner.lost_before.load(Ordering::Relaxed),
            bytes: 0,
        };
        for l in self.list() {
            h.lost += l.lost;
            h.bytes += l.bytes;
            h.error = h.error.or(l.error);
        }
        h.error = h.error.or_else(|| lock(&self.inner.kept).clone());
        let s = lock(&self.inner.wake.state);
        if s.beat.is_some_and(|b| b.elapsed() > STUCK) {
            h.error = Some("the disk does not answer".into());
        }
        h
    }

    /// The records of a stream after number `after`; None if there is no such stream.
    pub fn read(
        &self,
        source: &str,
        stream: &str,
        after: u64,
        limit: usize,
    ) -> Option<io::Result<Page>> {
        let s = lock(&self.inner.sources)
            .get(source)
            .filter(|s| !s.doomed)?
            .streams
            .iter()
            .find(|(n, _)| *n == stream)?
            .1
            .clone();
        let segs: Vec<Segment> = lock(&s.index).segs.iter().copied().collect();
        Some(read::page(&s.dir, &segs, after, limit))
    }

    /// What the service is to say in its log. Each is given once.
    pub fn notes(&self) -> Vec<String> {
        std::mem::take(&mut *lock(&self.inner.notes))
    }

    /// Rules of which the sums would be lost if the service ended now.
    pub fn unsaved_sums(&self) -> u64 {
        if self.inner.saving.load(Ordering::Acquire) {
            return self.inner.unsaved.load(Ordering::Relaxed);
        }
        let sources = lock(&self.inner.sources);
        let first = sources.values().filter_map(|s| s.first.as_ref());
        first.map(|f| f.changed()).sum()
    }

    /// Records that are not on the disk yet, and lost ones of which nothing on it says so.
    pub fn waiting(&self) -> u64 {
        let sources = lock(&self.inner.sources);
        let first = sources.values().filter_map(|s| s.first.as_ref());
        let queued = sources.values().flat_map(|s| &s.streams);
        first.map(|f| f.waiting()).sum::<u64>()
            + queued.map(|(_, s)| lock(&s.queue).waiting()).sum::<u64>()
    }

    /// Writes what waits and stops writing; waits at most `max` for that. True if it was done.
    pub fn finish(&self, max: Duration) -> bool {
        let mut s = guard(&self.inner.wake.state);
        s.stop = true;
        self.inner.wake.changed.notify_all();
        let (s, _) = self
            .inner
            .wake
            .changed
            .wait_timeout_while(s, max, |s| !s.stopped)
            .unwrap_or_else(|p| p.into_inner());
        s.stopped
    }
}

impl Index {
    fn unknown() -> Index {
        Index {
            segs: VecDeque::new(),
            next: 0,
            error: None,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::disk::tests::HANGS;
    use crate::{Target, Verdict};
    use std::io::Read;
    use std::sync::atomic::AtomicU32;

    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Dir {
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let d =
                std::env::temp_dir().join(format!("sekimore-records-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            Dir(d)
        }

        /// The directories of the tenants of that name.
        fn tenants(&self, name: &str) -> Vec<PathBuf> {
            let all = std::fs::read_dir(self.0.join("tenant"));
            let of = |p: &PathBuf| tenant_of(p.file_name()?.to_str()?).map(|n| n == name);
            all.map(|d| d.map(|e| e.unwrap().path()).filter(|p| of(p) == Some(true)))
                .map(Iterator::collect)
                .unwrap_or_default()
        }

        /// The segments of the gateway or of the only tenant of that name.
        fn of(&self, name: &str, stream: &str) -> Vec<PathBuf> {
            let dir = match name {
                "gateway" => self.0.join(name),
                _ => match self.tenants(name).as_slice() {
                    [] => return Vec::new(),
                    [one] => one.clone(),
                    more => panic!("{more:?}"),
                },
            };
            let mut v: Vec<_> = std::fs::read_dir(dir.join(stream))
                .map(|d| d.map(|e| e.unwrap().path()).collect())
                .unwrap_or_default();
            v.sort();
            v
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn open_with(d: &Dir, limits: Limits, clock: Clock) -> Records {
        Records::open(d.0.clone(), limits, clock).unwrap()
    }

    fn open(d: &Dir) -> Records {
        open_with(d, Limits::default(), Arc::new(|| 1000))
    }

    fn until(what: &str, f: impl Fn() -> bool) {
        let t0 = Instant::now();
        while !f() {
            assert!(t0.elapsed() < Duration::from_secs(20), "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn say(s: &Stream, n: u64) {
        s.push(Kind::Done, "x", || json!({"n": n}));
    }

    /// `tenant/a` is the last one of that name.
    fn source(r: &Records, src: &str) -> String {
        match src.strip_prefix("tenant/") {
            Some(n) => r.source_of(n).unwrap_or(src.into()),
            None => src.into(),
        }
    }

    fn page(r: &Records, src: &str, stream: &str, after: u64, limit: usize) -> Page {
        r.read(&source(r, src), stream, after, limit)
            .unwrap()
            .unwrap()
    }

    fn three(r: &Records, name: &str) -> [Arc<Stream>; 3] {
        let t = r.tenant(name);
        [t.dns, t.conn, t.guard]
    }

    fn seqs(p: &Page) -> Vec<u64> {
        p.records
            .iter()
            .map(|r| r["seq"].as_u64().unwrap())
            .collect()
    }

    fn listed(r: &Records, src: &str, stream: &str) -> Listed {
        let source = source(r, src);
        r.list()
            .into_iter()
            .find(|l| l.source == source && l.stream == stream)
            .unwrap()
    }

    #[test]
    fn pages_none_exactly_one_more_and_the_last() {
        let d = Dir::new();
        let r = open(&d);
        let [dns, conn, _] = three(&r, "a");
        assert_eq!(page(&r, "tenant/a", "dns", 0, 10), Page::default());
        assert!(r.read("tenant/b", "dns", 0, 10).is_none());
        assert!(r.read("tenant/a", "manage", 0, 10).is_none());
        assert!(r.read("tenant/a", "../../gateway/manage", 0, 10).is_none());

        (1..=25).for_each(|n| say(&dns, n));
        (1..=10).for_each(|n| say(&conn, n));
        assert!(r.finish(Duration::from_secs(10)));
        let p = page(&r, "tenant/a", "conn", 0, 10);
        assert_eq!((seqs(&p), p.next), ((1..=10).collect(), None));
        assert_eq!(
            p.records[9],
            json!({"seq": 10, "at_unix_ms": 1000, "event": "x", "n": 10})
        );
        assert_eq!(page(&r, "tenant/a", "conn", 10, 10), Page::default());

        let mut got = Vec::new();
        let mut after = Some(0);
        let mut pages = 0;
        while let Some(a) = after {
            let p = page(&r, "tenant/a", "dns", a, 10);
            pages += 1;
            assert_eq!(p.next.is_some(), pages < 3);
            got.extend(seqs(&p));
            after = p.next;
        }
        assert_eq!((got, pages), ((1..=25).collect(), 3));
    }

    #[test]
    fn a_page_is_bounded_in_bytes_and_goes_across_segments() {
        let d = Dir::new();
        let limits = Limits {
            segment: 64 << 10,
            ..Limits::default()
        };
        let r = open_with(&d, limits, Arc::new(|| 0));
        let s = r.manage();
        lock(&s.queue).unlimited();
        for n in 0..1100u64 {
            s.push(Kind::Done, "x", || json!({"t": "y".repeat(3000), "n": n}));
            if n % 100 == 99 {
                until("written", || r.list()[0].newest == n + 1);
            }
        }
        assert!(d.of("gateway", "manage").len() > 40);
        let mut got = Vec::new();
        let mut after = Some(0);
        while let Some(a) = after {
            let p = page(&r, "gateway", "manage", a, MAX_LINE);
            let bytes: usize = p.records.iter().map(|v| v.to_string().len()).sum();
            assert!(bytes <= 1 << 20 && p.damaged == 0);
            got.extend(seqs(&p));
            after = p.next;
        }
        assert_eq!(got, (1..=1100).collect::<Vec<_>>());
    }

    #[test]
    fn numbers_go_on_after_a_restart_a_deletion_and_a_step_of_the_clock() {
        let d = Dir::new();
        let now = Arc::new(AtomicU64::new(5_000_000));
        let clock: Clock = {
            let n = now.clone();
            Arc::new(move || n.load(Ordering::Relaxed))
        };
        for (round, at) in [5_000_000, 9_000_000_000, 7].into_iter().enumerate() {
            now.store(at, Ordering::Relaxed);
            let r = open_with(&d, Limits::default(), clock.clone());
            assert!(listed(&r, "gateway", "manage").live);
            if round > 0 {
                let l = listed(&r, "tenant/a", "dns");
                assert_eq!((l.live, l.oldest, l.newest), (false, 1, 10 * round as u64));
            }
            let [dns, ..] = three(&r, "a");
            (0..5).for_each(|n| say(&dns, n));
            // back within one run, too
            now.store(at / 2, Ordering::Relaxed);
            (0..5).for_each(|n| say(&dns, n));
            assert!(r.finish(Duration::from_secs(10)));
            let p = page(&r, "tenant/a", "dns", 0, 100);
            assert_eq!(seqs(&p), (1..=10 * (round as u64 + 1)).collect::<Vec<_>>());
            assert_eq!(p.records.last().unwrap()["at_unix_ms"], at / 2);
        }
        assert_eq!(d.tenants("a").len(), 1);
    }

    #[test]
    fn a_tenant_that_takes_over_a_name_has_records_of_its_own() {
        let d = Dir::new();
        let r = open(&d);
        let t = r.tenant("a");
        (1..=5).for_each(|n| say(&t.dns, n));
        t.first.see(name("x.example"), Some("x.example"));
        // stopped and started: the same
        assert!(Arc::ptr_eq(&r.tenant("a").dns, &t.dns));
        r.deleted("a");
        t.first.see(name("late.example"), None);
        let old = source(&r, "tenant/a");
        let new = r.tenant("a");
        say(&new.dns, 1);
        new.first.see(name("x.example"), Some("x.example"));
        let source2 = source(&r, "tenant/a");
        assert_ne!(old, source2);
        assert!(r.finish(Duration::from_secs(10)));
        assert_eq!(seqs(&page(&r, &old, "dns", 0, 10)), [1, 2, 3, 4, 5]);
        assert_eq!(seqs(&page(&r, &source2, "dns", 0, 10)), [1]);
        for src in [&old, &source2] {
            assert_eq!(names(&page(&r, src, "first", 0, 10)), ["x.example"]);
        }
        // which is which holds after a restart, and which one goes on
        let r = open(&d);
        assert_eq!(source(&r, "tenant/a"), source2);
        r.tenant("a");
        assert_eq!(source(&r, "tenant/a"), source2);
        r.deleted("a");
        assert!(r.finish(Duration::from_secs(10)));
        // deleted later is the last one, whatever the clock said
        let r = open_with(&d, Limits::default(), Arc::new(|| 5));
        assert_eq!(source(&r, "tenant/a"), source2);
        r.tenant("a");
        assert!(![&old, &source2].contains(&&source(&r, "tenant/a")));
        r.deleted("a");
        assert!(![&old, &source2].contains(&&source(&r, "tenant/a")));
        assert!(![old, source2].contains(&source(&r, "tenant/a")));
    }

    fn name(n: &str) -> Target<'_> {
        Target {
            verdict: Verdict::Allowed,
            kind: Some("dns"),
            name: Some(n),
            address: None,
            port: None,
        }
    }

    fn refused(n: &str) -> Target<'_> {
        Target {
            verdict: Verdict::Refused,
            ..name(n)
        }
    }

    fn names(p: &Page) -> Vec<String> {
        let of = |v: &Value| v["name"].as_str().map(str::to_string);
        p.records.iter().filter_map(of).collect()
    }

    #[test]
    fn where_a_tenant_went_is_kept_once_whatever_it_does() {
        let d = Dir::new();
        // room for 1120 lines: of questions 280 allowed and 140 refused, of connections as many
        let limits = Limits {
            stream: 8 << 20,
            total: 64 << 20,
            ..Limits::default()
        };
        assert_eq!(limits.caps().allowed, 280);
        let r = open_with(&d, limits, Arc::new(|| 0));
        let t = r.tenant("a");
        until("loaded", || t.first.is_loaded());
        t.first.see(name("early.example"), Some("early.example"));
        for i in 0..3000 {
            t.first
                .see(refused(&format!("{i}.{}", "\"".repeat(300))), None);
        }
        // refusals have not used what is for the rest
        for i in 0..279 {
            t.first
                .see(name(&format!("{i}.w.example")), Some(".w.example"));
        }
        for _ in 0..50 {
            t.first.see(name("early.example"), None);
            t.first.see(
                Target {
                    port: Some(443),
                    kind: Some("tls"),
                    ..refused("0.\"")
                },
                None,
            );
        }
        let l = |r: &Records| listed(r, "tenant/a", "first");
        assert_eq!(l(&r).lost, 3000 - 140);
        // over it now: which rule, and about how many
        for i in 0..5000 {
            let n = format!("{i}.over.w.example");
            t.first.see(name(&n), Some(".w.example"));
            t.first.add(".w.example", 1, 0, n.len() as u64, 0);
        }
        assert_eq!(l(&r).lost, 3000 - 140 + 5000);
        // questions have not used what is for connections
        for i in 0..280 {
            let n = format!("{i}.tls.w.example");
            t.first.see(
                Target {
                    kind: Some("tls"),
                    port: Some(443),
                    ..name(&n)
                },
                Some(".w.example"),
            );
        }
        assert_eq!(l(&r).lost, 3000 - 140 + 5000);
        for _ in 0..40 {
            (0..50).for_each(|_| {
                t.dns
                    .push(Kind::Done, "x", || json!({"t": "y".repeat(3000)}))
            });
            until("written", || {
                lock(&t.dns.queue).bytes == 0 || !lock(&t.dns.queue).is_empty()
            });
        }
        assert!(r.finish(Duration::from_secs(10)));

        let all = |r: &Records| {
            let (mut all, mut after) = (Vec::new(), Some(0));
            while let Some(a) = after {
                let p = page(r, "tenant/a", "first", a, 1000);
                all.extend(p.records);
                after = p.next;
            }
            all
        };
        let v = all(&r);
        let n = |f: &dyn Fn(&Value) -> bool| v.iter().filter(|v| f(v)).count();
        assert_eq!(v[0]["name"], "early.example");
        assert_eq!(
            n(&|v| v["verdict"] == "allowed" && v["event"] == "first"),
            280 + 280
        );
        assert_eq!(
            n(&|v| v["verdict"] == "refused" && v["event"] == "first"),
            140 + 1
        );
        assert_eq!(n(&|v| v["cut"] == true), 140);
        assert_eq!(n(&|v| v["kind"] == "tls" && v["verdict"] == "allowed"), 280);
        let last = v.iter().rfind(|v| v["event"] == "rule").unwrap();
        assert_eq!(last["rule"], ".w.example");
        let about = |k: &str| last[k].as_u64().unwrap();
        assert!((1250..=8000).contains(&about("unlisted_names")), "{last}");
        assert!(about("sent") >= 40_000, "{last}");
        assert!(n(&|v| v["event"] == "rule") < 20);
        let of = |v: &Value| (v["of"].clone(), v["count"].as_u64().unwrap());
        let over: Vec<_> = v.iter().filter(|v| v["event"] == "over").map(of).collect();
        assert!(
            over.contains(&("refused dns".into(), 512))
                && over.contains(&("allowed dns".into(), 4096))
        );
        assert!(over.len() < 20);
        assert!(l(&r).bytes <= limits.first(), "{:?}", l(&r));
        assert!(v.iter().all(|v| v.to_string().len() < 512));

        // the next run knows them, at once and later
        let r = open_with(&d, limits, Arc::new(|| 0));
        let t = r.tenant("a");
        t.first.see(name("early.example"), Some("early.example"));
        t.first.see(refused("new.example"), None);
        until("loaded", || t.first.is_loaded());
        t.first.see(name("5.w.example"), Some(".w.example"));
        t.first.see(name("new.example"), Some("new.example"));
        t.first.add(".w.example", 0, 1, 1 << 30, 7);
        assert!(r.finish(Duration::from_secs(10)));
        let v2 = all(&r);
        let added: Vec<_> = v2[v.len()..].iter().map(|v| v["event"].clone()).collect();
        assert_eq!(added, ["rule", "rule"], "{:?}", &v2[v.len()..]);
        let w = v2.last().unwrap();
        assert_eq!(
            (&w["rule"], &w["received"]),
            (&json!(".w.example"), &json!(7))
        );
        assert!(w["sent"].as_u64().unwrap() >= (1 << 30) + about("sent"));
        assert_eq!(l(&r).lost, 2);
    }

    fn rules_of(r: &Records, src: &str, rule: &str) -> Vec<Value> {
        let (mut all, mut after) = (Vec::new(), Some(0));
        while let Some(a) = after {
            let p = page(r, src, "first", a, 1000);
            all.extend(p.records.into_iter().filter(|v| v["rule"] == rule));
            after = p.next;
        }
        all
    }

    #[test]
    fn sums_go_on_over_restarts() {
        let d = Dir::new();
        for _ in 0..5 {
            let r = open(&d);
            r.tenant("a").first.add("*.w", 1, 1, 63_000, 2);
            assert!(r.finish(Duration::from_secs(10)));
            assert_eq!(r.waiting(), 0);
        }
        let r = open(&d);
        let last = rules_of(&r, "tenant/a", "*.w").pop().unwrap();
        assert!(last["sent"].as_u64().unwrap() >= 5 * 63_000 / 2, "{last}");
        // deleted without having been there in this run
        let src = source(&r, "tenant/a");
        r.deleted("a");
        assert!(r.finish(Duration::from_secs(10)));
        let last = rules_of(&r, &src, "*.w").pop().unwrap();
        let of =
            ["questions", "connections", "sent", "received"].map(|k| last[k].as_u64().unwrap());
        assert_eq!(of, [5, 5, 5 * 63_000, 10]);
        let dir = d.0.join(&src);
        assert!(dir.join(DELETED).exists() && !dir.join(SUMS).exists());
        assert_ne!(source(&open(&d), "tenant/a"), "tenant/a");
    }

    #[test]
    fn a_rule_has_a_line_left_for_a_stop_and_for_its_deletion() {
        let d = Dir::new();
        let limits = Limits {
            stream: 8 << 20,
            total: 64 << 20,
            ..Limits::default()
        };
        let caps = limits.caps();
        let r = open_with(&d, limits, Arc::new(|| 0));
        let t = r.tenant("a");
        until("loaded", || t.first.is_loaded());
        for i in 0..caps.rules - 2 {
            for k in 0..4 {
                t.first.add(&format!("h{i}.example"), 0, 1, 65_536 << k, 0);
            }
        }
        t.first.add("exfil.example", 0, 1, 50 << 30, 0);
        // no more rules than there is room for
        t.first.add("other.example", 0, 1, 1 << 40, 0);
        assert!(r.finish(Duration::from_secs(10)));
        let sent = |r: &Records, n: &str| -> Vec<u64> {
            let all = rules_of(r, "tenant/a", n);
            all.iter().map(|v| v["sent"].as_u64().unwrap()).collect()
        };
        assert_eq!(sent(&r, "exfil.example"), [50 << 30]);
        assert_eq!(sent(&r, "(others)"), [1 << 40]);

        // the one for a stop is used once; what comes after is not lost
        for _ in 0..2 {
            let r = open_with(&d, limits, Arc::new(|| 0));
            r.tenant("a").first.add("exfil.example", 0, 1, 50 << 30, 0);
            assert!(r.finish(Duration::from_secs(10)));
            assert_eq!(sent(&r, "exfil.example"), [50 << 30]);
        }
        let r = open_with(&d, limits, Arc::new(|| 0));
        r.tenant("a");
        r.deleted("a");
        assert!(r.finish(Duration::from_secs(10)));
        assert_eq!(sent(&r, "exfil.example"), [50 << 30, 150 << 30]);
        let l = listed(&r, "tenant/a", "first");
        assert!(
            l.newest <= limits.first() / 512 && l.bytes <= limits.first(),
            "{l:?}"
        );
    }

    #[test]
    fn sources_without_a_record_do_not_count_among_the_deleted() {
        let d = Dir::new();
        for i in 0..200 {
            let dir = d.0.join(format!("tenant/zz.{i}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(DELETED), "9").unwrap();
        }
        let r = open(&d);
        say(&r.tenant("a").dns, 1);
        r.deleted("a");
        for _ in 0..200 {
            r.tenant("b");
            r.deleted("b");
        }
        until("removed", || r.list().len() == 5);
        assert!(r.finish(Duration::from_secs(10)));
        assert_eq!(seqs(&page(&r, "tenant/a", "dns", 0, 10)), [1]);
        assert_eq!(std::fs::read_dir(d.0.join("tenant")).unwrap().count(), 1);
    }

    #[test]
    fn a_tenant_that_did_not_come_up_leaves_the_name_as_it_was() {
        let d = Dir::new();
        let r = open(&d);
        say(&r.tenant("a").dns, 1);
        let src = source(&r, "tenant/a");
        r.not_there("a");
        assert!(!listed(&r, "tenant/a", "dns").live && !listed(&r, "tenant/a", "dns").deleted);
        r.tenant("a");
        assert_eq!(source(&r, "tenant/a"), src);
    }

    #[test]
    fn a_deletion_holds_while_the_tenants_cannot_be_listed() {
        let d = Dir::new();
        let r = open(&d);
        say(&r.tenant("a").conn, 1);
        assert!(r.finish(Duration::from_secs(10)));
        let old = source(&r, "tenant/a");
        let (dir, aside) = (d.0.join("tenant"), d.0.join("aside"));
        std::fs::rename(&dir, &aside).unwrap();
        std::os::unix::fs::symlink("tenant", &dir).unwrap();
        let r = open(&d);
        r.deleted("a");
        std::os::unix::fs::symlink("aside", d.0.join("link")).unwrap();
        std::fs::rename(d.0.join("link"), &dir).unwrap();
        until("found", || r.health().error.is_none());
        assert!(listed(&r, "tenant/a", "conn").deleted);
        r.tenant("a");
        assert_ne!(source(&r, "tenant/a"), old);
    }

    fn hang(p: &Path, yes: bool) {
        let mut h = guard(&HANGS);
        h.retain(|h| h != p);
        if yes {
            h.push(p.into());
        }
    }

    /// Asks for the state on another thread, which a lock that is not given back would hold up.
    fn answers(r: &Records) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        let r = r.clone();
        std::thread::spawn(move || {
            r.health();
            r.waiting();
            r.deleted("nobody");
            let _ = tx.send(r.unsaved_sums());
        });
        rx.recv_timeout(Duration::from_secs(1)).is_ok()
    }

    #[test]
    fn a_file_that_does_not_go_away_holds_up_nobody() {
        let d = Dir::new();
        let r = open(&d);
        r.tenant("a").first.add("*.w", 1, 1, 5, 5);
        say(&r.tenant("b").conn, 1);
        until("written", || listed(&r, "tenant/b", "conn").newest == 1);
        for (n, file) in [("a", SUMS), ("b", DELETED)] {
            let p = d.0.join(source(&r, &format!("tenant/{n}"))).join(file);
            hang(&p, true);
            r.deleted(n);
            until("hangs", || r.health().error.is_some());
            assert!(answers(&r), "{file}");
            hang(&p, false);
            until("goes on", || r.health().error.is_none());
        }
        assert!(r.finish(Duration::from_secs(10)));
    }

    #[test]
    fn sums_that_are_not_saved_in_time_are_counted() {
        let d = Dir::new();
        let r = open(&d);
        let t = r.tenant("a");
        t.first.add("*.w", 1, 1, 5, 5);
        t.first.add("x.example", 1, 1, 5, 5);
        r.tenant("b").first.add("*.w", 1, 1, 5, 5);
        let new = d.0.join(source(&r, "tenant/a")).join("sums.new");
        hang(&new, true);
        assert!(!r.finish(Duration::from_secs(1)));
        assert!((2..=3).contains(&r.unsaved_sums()), "{}", r.unsaved_sums());
        hang(&new, false);
        until("saved", || r.unsaved_sums() == 0);
        assert!(r.finish(Duration::from_secs(10)));
    }

    #[test]
    fn sums_that_do_not_read_are_said_once() {
        let d = Dir::new();
        let r = open(&d);
        r.tenant("a").first.add("*.w", 1, 1, 70_000, 5);
        assert!(r.finish(Duration::from_secs(10)));
        assert!(r.notes().is_empty());
        let f = d.tenants("a").remove(0).join(SUMS);
        for bad in ["", "[[\"*.w\",1", "{}"] {
            std::fs::write(&f, bad).unwrap();
            let r = open(&d);
            let t = r.tenant("a");
            until("loaded", || t.first.is_loaded());
            // the note is there a moment after
            until("said", || !guard(&r.inner.notes).is_empty());
            let notes = r.notes();
            assert!(
                notes.len() == 1 && notes[0].contains("/sums does not read"),
                "{notes:?}"
            );
            t.first.add("*.w", 1, 1, 5, 5);
            assert!(r.finish(Duration::from_secs(10)));
            assert!(r.notes().is_empty());
        }
        let r = open(&d);
        r.tenant("a");
        r.deleted("a");
        assert!(r.finish(Duration::from_secs(10)));
        let last = rules_of(&r, "tenant/a", "*.w").pop().unwrap();
        // the last record, and what came in the last of the three runs
        assert_eq!(last["sent"], 70_005);
    }

    #[test]
    fn a_mark_that_cannot_be_read_is_not_taken_for_none() {
        for deleted in [true, false] {
            let d = Dir::new();
            let r = open(&d);
            say(&r.tenant("a").conn, 1);
            if deleted {
                r.deleted("a");
            }
            assert!(r.finish(Duration::from_secs(10)));
            let old = source(&r, "tenant/a");
            // a directory cannot be read, not even by root
            let (mark, aside) = (d.0.join(&old).join(DELETED), d.0.join("aside"));
            if deleted {
                std::fs::rename(&mark, &aside).unwrap();
            }
            std::fs::create_dir(&mark).unwrap();
            let r = open(&d);
            assert!(r.health().error.is_some_and(|e| e.contains("/deleted: ")));
            say(&r.tenant("a").conn, 1);
            let new = source(&r, "tenant/a");
            assert_ne!(new, old);
            std::fs::remove_dir(&mark).unwrap();
            if deleted {
                std::fs::rename(&aside, &mark).unwrap();
            }
            until("read", || r.health().error.is_none());
            // one of the name is there: the earlier one is over either way
            assert!(
                r.list()
                    .iter()
                    .filter(|l| l.source == old)
                    .all(|l| l.deleted)
            );
            assert_eq!(source(&r, "tenant/a"), new);
            assert!(r.finish(Duration::from_secs(10)));
            assert!(d.0.join(&old).join(DELETED).is_file());
        }
    }

    #[test]
    fn the_last_sums_are_written_when_a_tenant_is_deleted() {
        let d = Dir::new();
        let r = open(&d);
        let t = r.tenant("a");
        t.first.see(name("x.example"), Some("x.example"));
        t.first.add("x.example", 1, 2, 300, 4000);
        r.deleted("a");
        assert!(r.finish(Duration::from_secs(10)));
        let p = page(&r, "tenant/a", "first", 0, 10);
        assert_eq!(names(&p), ["x.example"]);
        assert_eq!(
            (&p.records[1]["sent"], &p.records[1]["received"]),
            (&json!(300), &json!(4000))
        );
    }

    #[test]
    fn tenants_that_cannot_be_listed_at_the_start_are_reported_and_found_later() {
        let d = Dir::new();
        let r = open(&d);
        (1..=5).for_each(|n| say(&r.tenant("a").conn, n));
        (1..=5).for_each(|n| say(&r.tenant("b").conn, n));
        assert!(r.finish(Duration::from_secs(10)));
        let old = source(&r, "tenant/a");
        let (dir, aside) = (d.0.join("tenant"), d.0.join("aside"));
        std::fs::rename(&dir, &aside).unwrap();
        std::os::unix::fs::symlink("tenant", &dir).unwrap();

        let r = open(&d);
        let e = r.health().error.unwrap();
        assert!(e.contains("/tenant: "), "{e}");
        say(&r.tenant("a").conn, 6);
        until("still", || {
            r.health().error.is_some_and(|e| e.contains("/tenant: "))
        });
        // at once, as a disk that comes back
        std::os::unix::fs::symlink("aside", d.0.join("link")).unwrap();
        std::fs::rename(d.0.join("link"), &dir).unwrap();
        until("found", || r.health().error.is_none());
        // the one that came meanwhile has a source of its own; nothing is numbered twice
        until("written", || listed(&r, "tenant/a", "conn").newest == 1);
        assert_ne!(source(&r, "tenant/a"), old);
        assert_eq!(seqs(&page(&r, &old, "conn", 0, 10)), [1, 2, 3, 4, 5]);
        say(&r.tenant("b").conn, 6);
        assert!(r.finish(Duration::from_secs(10)));
        assert_eq!(listed(&r, "tenant/b", "conn").newest, 6);
    }

    #[test]
    fn where_a_tenant_went_is_not_written_twice_when_it_cannot_be_read_back() {
        let d = Dir::new();
        let r = open(&d);
        r.tenant("a").first.see(name("x.example"), None);
        assert!(r.finish(Duration::from_secs(10)));
        let f = d.of("a", "first").remove(0);
        let aside = d.0.join("aside");
        let r = open(&d);
        // a directory in its place cannot be read, not even by root
        std::fs::rename(&f, &aside).unwrap();
        std::fs::create_dir(&f).unwrap();
        let t = r.tenant("a");
        t.first.see(name("x.example"), None);
        t.first.see(name("y.example"), None);
        until("reported", || r.health().error.is_some());
        std::thread::sleep(TICK + BATCH * 4);
        assert!(r.health().error.is_some());
        std::fs::remove_dir(&f).unwrap();
        std::fs::rename(&aside, &f).unwrap();
        until("read", || r.health().error.is_none());
        assert!(r.finish(Duration::from_secs(10)));
        let p = page(&r, "tenant/a", "first", 0, 10);
        assert_eq!(names(&p), ["x.example", "y.example"]);
    }

    #[test]
    fn what_earlier_ones_left_does_not_shorten_what_is_kept_of_one_that_is_there() {
        let d = Dir::new();
        let limits = Limits {
            stream: 128 << 10,
            total: 1408 << 10,
            tenants: 4,
            ..Limits::default()
        };
        assert_eq!((limits.fair(), limits.sure(1)), (40 << 10, 128 << 10));
        let r = open_with(&d, limits, Arc::new(|| 0));
        let mut sources = Vec::new();
        for _ in 0..5 {
            let t = r.tenant("a");
            sources.push(source(&r, "tenant/a"));
            t.first.see(name("x.example"), None);
            for s in [t.dns, t.conn, t.guard] {
                for _ in 0..5 {
                    (0..60).for_each(|_| s.push(Kind::Done, "x", || json!({"t": "y".repeat(400)})));
                    until("written", || lock(&s.queue).bytes == 0);
                }
            }
            assert_eq!(listed(&r, "tenant/a", "dns").limit, 128 << 10);
            r.deleted("a");
        }
        r.tenant("a");
        until("shared out", || {
            listed(&r, "tenant/a", "dns").limit == 128 << 10
                && r.list().iter().map(|l| l.bytes).sum::<u64>() <= limits.total - (584 << 10)
        });
        let bytes = |i: usize| page(&r, &sources[i], "dns", 0, 1).records.len();
        assert_eq!((bytes(0), bytes(4)), (0, 1));
        for s in &sources {
            assert_eq!(names(&page(&r, s, "first", 0, 10)), ["x.example"]);
        }
    }

    #[test]
    fn where_deleted_ones_went_gives_way_when_a_fair_share_needs_it() {
        let d = Dir::new();
        let limits = Limits {
            stream: 32 << 10,
            total: 256 << 10,
            tenants: 2,
            ..Limits::default()
        };
        let r = open_with(&d, limits, Arc::new(|| 0));
        let mut sources = Vec::new();
        for _ in 0..12 {
            let t = r.tenant("a");
            sources.push(source(&r, "tenant/a"));
            for i in 0..limits.caps().allowed {
                t.first
                    .see(name(&format!("{i:03}{}", "x".repeat(250))), None);
                t.first
                    .see(refused(&format!("{i:03}{}", "x".repeat(250))), None);
            }
            until("written", || {
                lock(&t.dns.queue).is_empty() && r.waiting() == 0
            });
            r.deleted("a");
        }
        r.tenant("a");
        let left = || limits.for_tenants() - limits.tenant();
        let deleted = || {
            r.list()
                .iter()
                .filter(|l| l.deleted)
                .map(|l| l.bytes)
                .sum::<u64>()
        };
        until("room", || deleted() <= left());
        let there = |s: &String| r.read(s, FIRST, 0, 1).is_some();
        assert!(!there(&sources[0]) && there(&sources[11]));
    }

    #[test]
    fn a_name_that_is_escaped_or_cut_is_known_after_a_restart() {
        let d = Dir::new();
        let long = "\"\\".repeat(200);
        let odd = ["a\"b", "ab\\c", "a\\u{5c}\\u{202e}", &long, "x' <&>"];
        for round in 0..3 {
            let r = open(&d);
            let t = r.tenant("a");
            if round == 2 {
                until("loaded", || t.first.is_loaded());
            }
            for n in odd {
                t.first.see(refused(n), None);
                let address = Some(std::net::Ipv4Addr::LOCALHOST);
                let port = Some(n.len() as u16);
                t.first.see(
                    Target {
                        name: None,
                        kind: None,
                        address,
                        port,
                        ..refused(n)
                    },
                    None,
                );
            }
            assert!(r.finish(Duration::from_secs(10)));
            assert_eq!(listed(&r, "tenant/a", "first").newest, 10, "{round}");
        }
    }

    #[test]
    fn a_tenant_does_not_get_streams_that_are_being_removed() {
        let d = Dir::new();
        let r = open(&d);
        say(&r.tenant("a").dns, 1);
        assert!(r.finish(Duration::from_secs(10)));
        let r = open(&d);
        let old = source(&r, "tenant/a");
        lock(&r.inner.sources).get_mut(&old).unwrap().doomed = true;
        r.tenant("a");
        assert!(r.source_of("a").is_some_and(|s| s != old));
        assert!(r.read(&old, "dns", 0, 1).is_none());
    }

    #[test]
    fn a_stream_that_cannot_be_read_at_the_start_does_not_begin_again() {
        let d = Dir::new();
        let r = open(&d);
        (1..=5).for_each(|n| say(&r.tenant("a").conn, n));
        assert!(r.finish(Duration::from_secs(10)));
        let conn = d.tenants("a").remove(0).join("conn");
        let aside = d.0.join("aside");
        std::fs::rename(&conn, &aside).unwrap();
        std::os::unix::fs::symlink("conn", &conn).unwrap();
        let r = open(&d);
        assert!(r.health().error.is_some_and(|e| e.contains("/conn: ")));
        say(&r.tenant("a").conn, 6);
        std::thread::sleep(BATCH * 4);
        std::os::unix::fs::symlink("../../aside", d.0.join("link")).unwrap();
        std::fs::rename(d.0.join("link"), &conn).unwrap();
        until("again", || r.health().error.is_none());
        assert!(r.finish(Duration::from_secs(10)));
        let p = page(&r, "tenant/a", "conn", 0, 10);
        assert_eq!(seqs(&p), [1, 2, 3, 4, 5, 6]);
    }

    fn full(p: &Path, takes: Option<usize>) {
        use std::os::unix::fs::MetadataExt;
        let ino = std::fs::metadata(p).unwrap().ino();
        let mut m = lock(&segment::faults::FULL);
        let m = m.get_or_insert_default();
        match takes {
            Some(n) => m.insert(ino, n),
            None => m.remove(&ino),
        };
    }

    #[test]
    fn half_a_line_on_a_full_disk_is_taken_back() {
        let d = Dir::new();
        let r = open(&d);
        let s = r.tenant("a").conn;
        say(&s, 1);
        until("written", || listed(&r, "tenant/a", "conn").newest == 1);
        let f = d.of("a", "conn").remove(0);
        let before = std::fs::read(&f).unwrap();
        full(&f, Some(20));
        (0..3000).for_each(|n| say(&s, n));
        until("reported", || r.health().error.is_some());
        // tried again and again
        std::thread::sleep(TICK * 2 + BATCH * 4);
        assert_eq!(std::fs::read(&f).unwrap(), before);
        // what was lost meanwhile is still known
        let lost = listed(&r, "tenant/a", "conn").lost;
        assert!(lost > 400 && r.waiting() > lost);
        full(&f, None);
        until("again", || r.health().error.is_none());
        assert!(r.finish(Duration::from_secs(10)));
        assert_eq!(r.waiting(), 0);
        let end = listed(&r, "tenant/a", "conn").newest;
        let p = page(&r, "tenant/a", "conn", 0, 1000);
        assert_eq!((seqs(&p), p.damaged), ((1..=1000).collect(), 0));
        let p = page(&r, "tenant/a", "conn", end - 1, 10);
        assert_eq!(
            (&p.records[0]["event"], &p.records[0]["passed"]),
            (&json!("lost"), &json!(lost))
        );
    }

    #[test]
    fn what_no_tenant_floods_is_synced_at_each_write() {
        let d = Dir::new();
        let r = open(&d);
        let t = r.tenant("a");
        for n in 1..=3 {
            say(&r.manage(), n);
            say(&t.dns, n);
            t.first.see(name(&format!("{n}.example")), None);
            until("written", || {
                [
                    ("gateway", "manage"),
                    ("tenant/a", "dns"),
                    ("tenant/a", "first"),
                ]
                .iter()
                .all(|(a, b)| listed(&r, a, b).newest == n)
            });
        }
        let times = |a: &str, b: &str| segment::faults::times_synced(&d.of(a, b)[0]);
        assert_eq!(
            [
                times("gateway", "manage"),
                times("a", "first"),
                times("a", "dns")
            ],
            [3, 3, 0]
        );
    }

    #[test]
    fn a_torn_end_is_cut_off_and_broken_lines_are_passed_over() {
        for tail in [
            &b"{\"seq\":4,\"at_unix"[..],
            b"\0\0\0\0\0\0",
            b"{\"seq\":4,\"event\":\"x\"}",
            b"garbage\nmore\n{\"seq\":",
            b"{\"seq\":99999999999}\n",
            &[b'z'; 100_000],
            b"",
        ] {
            let d = Dir::new();
            let r = open(&d);
            (1..=3).for_each(|n| say(&r.manage(), n));
            assert!(r.finish(Duration::from_secs(10)));
            let f = d.of("gateway", "manage").remove(0);
            let whole = std::fs::read(&f).unwrap();
            std::fs::write(&f, [&whole, tail].concat()).unwrap();

            let r = open(&d);
            let shown = String::from_utf8_lossy(tail)
                .chars()
                .take(30)
                .collect::<String>();
            // a whole object that only lacks its end of line may stay or go
            let n = listed(&r, "gateway", "manage").newest;
            assert_eq!(n, 3, "{shown}");
            say(&r.manage(), 4);
            assert!(r.finish(Duration::from_secs(10)));
            let p = page(&r, "gateway", "manage", 0, 10);
            assert_eq!((seqs(&p), p.damaged), (vec![1, 2, 3, 4], 0), "{shown}");
        }

        let d = Dir::new();
        let r = open(&d);
        (1..=3).for_each(|n| say(&r.manage(), n));
        assert!(r.finish(Duration::from_secs(10)));
        let f = d.of("gateway", "manage").remove(0);
        let t = std::fs::read_to_string(&f).unwrap();
        // the middle is broken; one line claims an older number, one a number far ahead
        let t = t.replacen("{\"seq\":2,", "{\"seq\":18446744073709551615}\n{\"seq\"", 1)
            + "{\"seq\":1,\"event\":\"again\"}\n{\"seq\":4,\"event\":\"\\u001b[2J\\u202e\"}\n";
        std::fs::write(&f, t).unwrap();
        let r = open(&d);
        let p = page(&r, "gateway", "manage", 0, 10);
        assert_eq!((seqs(&p), p.damaged), (vec![1, 3, 4], 3));
        assert_eq!(p.records[2]["event"], "\\u{1b}[2J\\u{202e}");
        // page by page each is counted once
        let one = |after| page(&r, "gateway", "manage", after, 1).damaged;
        assert_eq!([one(0), one(1), one(3), one(4)], [0, 2, 1, 0]);
    }

    #[test]
    fn a_flood_drops_the_old_lines_of_its_own_stream_only() {
        let d = Dir::new();
        let limits = Limits {
            stream: 64 << 10,
            total: 1088 << 10,
            tenants: 2,
            ..Limits::default()
        };
        let r = open_with(&d, limits, Arc::new(|| 0));
        let [dns, conn, guard] = three(&r, "a");
        let [b_dns, ..] = three(&r, "b");
        for s in [&conn, &guard, &b_dns, &r.manage()] {
            (1..=5).for_each(|n| say(s, n));
        }
        let mut most = 0;
        lock(&dns.queue).unlimited();
        for i in 0..40u64 {
            for _ in 0..50 {
                dns.push(Kind::Done, "x", || json!({"t": "y".repeat(400)}));
            }
            until("written", || {
                lock(&dns.queue).is_empty() && lock(&dns.queue).bytes == 0
            });
            let on_disk: u64 = d
                .of("a", "dns")
                .iter()
                .filter_map(|p| p.metadata().ok())
                .map(|m| m.len())
                .sum();
            assert!(on_disk <= 64 << 10, "{i}: {on_disk}");
            most = most.max(on_disk);
        }
        assert!(most > 40 << 10, "{most}");
        let l = listed(&r, "tenant/a", "dns");
        assert!(l.oldest > 1000 && l.newest == 2000 && l.lost == 0, "{l:?}");
        for (src, stream) in [
            ("tenant/a", "conn"),
            ("tenant/a", "guard"),
            ("tenant/b", "dns"),
            ("gateway", "manage"),
        ] {
            let p = page(&r, src, stream, 0, 100);
            assert_eq!(
                (seqs(&p), p.next),
                ((1..=5).collect(), None),
                "{src} {stream}"
            );
            assert_eq!(listed(&r, src, stream).lost, 0);
        }
        *lock(&dns.queue) = Queue::new(Instant::now());
        // more at once than there is room for: said in the stream itself, and counted
        (0..3000).for_each(|n| dns.push(Kind::Refused, "x", || json!({"n": n})));
        let lost = listed(&r, "tenant/a", "dns").lost;
        assert!(lost > 1000, "{lost}");
        assert_eq!(r.health().lost, lost);
        assert!(r.finish(Duration::from_secs(10)));
        let end = listed(&r, "tenant/a", "dns").newest;
        let p = page(&r, "tenant/a", "dns", end - 1, 10);
        assert_eq!(p.records[0]["event"], "lost");
        let mut said = 0;
        let mut after = Some(l.newest);
        while let Some(a) = after {
            let p = page(&r, "tenant/a", "dns", a, 1000);
            said += p
                .records
                .iter()
                .filter_map(|v| v["stayed"].as_u64())
                .sum::<u64>();
            after = p.next;
        }
        assert_eq!(said, lost);
    }

    #[test]
    fn deleted_tenants_give_way_to_new_ones_and_to_nobody_else() {
        let d = Dir::new();
        let limits = Limits {
            stream: 64 << 10,
            // two tenants take 1184 KiB of it, `manage` 64: 96 are left for deleted ones
            total: 1344 << 10,
            tenants: 2,
            deleted: 3,
            ..Limits::default()
        };
        let clock = Arc::new(AtomicU64::new(1));
        let c = clock.clone();
        let r = open_with(
            &d,
            limits,
            Arc::new(move || c.fetch_add(1, Ordering::Relaxed)),
        );
        let fill = |name: &str| {
            for s in three(&r, name) {
                for _ in 0..4 {
                    (0..60).for_each(|_| s.push(Kind::Done, "x", || json!({"t": "y".repeat(400)})));
                    until("written", || lock(&s.queue).bytes == 0);
                }
            }
        };
        let total = || r.list().iter().map(|l| l.bytes).sum::<u64>();
        fill("old");
        r.deleted("old");
        fill("mid");
        assert!(listed(&r, "tenant/old", "dns").bytes > 0);
        r.deleted("mid");
        // two there: what the deleted ones have is needed
        fill("c");
        fill("e");
        let n = |s: &str| {
            r.list()
                .iter()
                .filter(|l| l.source == source(&r, s))
                .map(|l| l.bytes)
                .sum::<u64>()
        };
        until("shared out", || {
            n("tenant/old") == 0 && (1..=96 << 10).contains(&n("tenant/mid"))
        });
        assert!(total() <= limits.total);
        for t in ["tenant/c", "tenant/e"] {
            for s in TENANT_STREAMS {
                let l = listed(&r, t, s);
                assert!(
                    l.limit >= limits.fair() && l.bytes > limits.fair() / 2,
                    "{l:?}"
                );
            }
        }
        // and there are not more of them than may be
        for i in 0..6 {
            let name = format!("t{i}");
            let t = r.tenant(&name);
            say(&t.dns, 1);
            t.dns.count_lost(1);
            r.deleted(&name);
        }
        until("few", || r.list().iter().filter(|l| !l.live).count() <= 12);
        assert!(r.source_of("t0").is_none() && r.source_of("t5").is_some());
        assert_eq!(r.health().lost, 6);
        assert!(d.tenants("old").is_empty());
    }

    #[test]
    fn a_disk_that_refuses_is_reported_counted_and_tried_again() {
        let d = Dir::new();
        std::fs::create_dir_all(d.0.join("tenant/a.x1")).unwrap();
        // a file where the directory of the stream should be
        std::fs::write(d.0.join("tenant/a.x1/conn"), "").unwrap();
        let r = open(&d);
        let [dns, conn, _] = three(&r, "a");
        let t0 = Instant::now();
        (0..3000).for_each(|n| say(&conn, n));
        assert!(t0.elapsed() < Duration::from_secs(5));
        say(&dns, 1);
        until("reported", || {
            r.health().error.is_some_and(|e| e.contains("conn"))
        });
        // the other streams are written
        until("dns", || listed(&r, "tenant/a", "dns").newest == 1);
        let lost = listed(&r, "tenant/a", "conn").lost;
        // 2000 at once, and 100 for each second this took
        assert!((400..=1000).contains(&lost), "{lost}");
        assert!(d.0.join("tenant/a.x1/conn").is_file());

        std::fs::remove_file(d.0.join("tenant/a.x1/conn")).unwrap();
        until("again", || r.health().error.is_none());
        assert!(r.finish(Duration::from_secs(10)));
        let end = listed(&r, "tenant/a", "conn").newest;
        assert_eq!(end, 3000 - lost + 1);
        let p = page(&r, "tenant/a", "conn", end - 1, 10);
        assert_eq!(p.records[0]["passed"], lost);
    }

    #[test]
    fn a_disk_that_does_not_answer_holds_up_nobody() {
        let d = Dir::new();
        let r = open(&d);
        say(&r.tenant("a").conn, 1);
        assert!(r.finish(Duration::from_secs(10)));
        let r = open(&d);
        // opening a FIFO to write waits until someone reads it
        let f = d.of("a", "conn").remove(0);
        std::fs::remove_file(&f).unwrap();
        let made = std::process::Command::new("mkfifo").arg(&f).status();
        assert!(made.unwrap().success());
        let [dns, conn, _] = three(&r, "a");
        say(&conn, 2);
        until("waits", || lock(&conn.queue).is_empty());

        let t0 = Instant::now();
        (0..5000).for_each(|n| say(&conn, n));
        (0..5000).for_each(|n| say(&dns, n));
        r.tenant("b");
        r.deleted("a");
        assert_eq!(page(&r, "gateway", "manage", 0, 10), Page::default());
        assert!(listed(&r, "tenant/a", "dns").lost > 0);
        assert!(!r.finish(Duration::from_millis(50)));
        assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", t0.elapsed());
        until("said", || {
            r.health().error.as_deref() == Some("the disk does not answer")
        });
        std::thread::spawn(move || std::io::copy(&mut File::open(&f)?, &mut io::sink()));
        assert!(r.finish(Duration::from_secs(10)));
    }

    #[test]
    fn a_line_is_a_line_whatever_is_in_it() {
        let d = Dir::new();
        let r = open(&d);
        let s = r.manage();
        s.push(
            Kind::Done,
            "x",
            || json!({"t": "a\n{\"seq\":9}\n\u{1b}[31m\u{202e}"}),
        );
        s.push(Kind::Done, "x", || json!({"t": "y".repeat(10 * MAX_LINE)}));
        s.push(Kind::Done, "x", || json!({}));
        assert!(r.finish(Duration::from_secs(10)));
        let p = page(&r, "gateway", "manage", 0, 10);
        assert_eq!((seqs(&p), p.damaged), (vec![1, 2, 3], 0));
        assert_eq!(
            p.records[0]["t"],
            "a\\u{a}{\"seq\":9}\\u{a}\\u{1b}[31m\\u{202e}"
        );
        assert_eq!(p.records[1]["cut"], true);
        let mut t = String::new();
        File::open(d.of("gateway", "manage").remove(0))
            .unwrap()
            .read_to_string(&mut t)
            .unwrap();
        assert!(t.lines().count() == 3 && t.lines().all(|l| l.len() <= MAX_LINE));
    }
}
