//! The streams there are, and the one thread that writes them.

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::queue::{Kind, Lost, Queue};
use crate::read::{self, Page};
use crate::segment::{self, Segment};
use crate::{Clock, Limits, MAX_LINE, TENANT_STREAMS};

/// What comes within this is written at once.
const BATCH: Duration = Duration::from_millis(50);
/// Between two looks when nothing comes; also between two tries at a disk that refused, and
/// between two `lost` records of one stream.
const TICK: Duration = Duration::from_secs(1);
/// The writer has not moved for so long: the disk does not answer.
const STUCK: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 5 });

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// `gateway` or `tenant/<name>`.
type Source = String;

struct SourceState {
    streams: Vec<(&'static str, Arc<Stream>)>,
    /// None while the tenant is there; else since when it is not (ms, for the order only)
    gone: Option<u64>,
}

/// One stream. What is recorded through it goes to that stream and no other.
pub struct Stream {
    name: String,
    dir: PathBuf,
    clock: Clock,
    wake: Arc<Wake>,
    queue: Mutex<Queue>,
    /// Bytes on disk it may have
    limit: AtomicU64,
    /// Whether each write goes to the disk itself at once. Only for a stream that no tenant fills.
    sync: bool,
    /// Changed by the writer only
    index: Mutex<Index>,
}

struct Index {
    segs: VecDeque<Segment>,
    /// The number of the next record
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
    share: std::sync::atomic::AtomicBool,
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
    pub stream: &'static str,
    /// Whether its tenant is there
    pub live: bool,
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
            limit: AtomicU64::new(inner.limits.fair()),
            sync: source == "gateway",
            index: Mutex::new(index),
        })
    }

    /// Records `event` with the fields of the object `fields` makes. Returns at once and never
    /// fails: what has no room is counted. `fields` runs only if there is room.
    pub fn push(&self, kind: Kind, event: &str, fields: impl FnOnce() -> Value) {
        let at = (self.clock)();
        let first = lock(&self.queue).push(kind, Instant::now(), at, || {
            let head = format!("\"at_unix_ms\":{at},\"event\":{}", Value::from(event));
            let rest = fields().to_string();
            // `{"a":1}` without its opening brace, or just the closing one
            let rest = rest.strip_prefix('{').unwrap_or("}");
            let line = match rest {
                "}" => format!("{head}}}"),
                r if head.len() + r.len() < MAX_LINE - 64 => format!("{head},{r}"),
                _ => format!("{head},\"cut\":true}}"),
            };
            line.into_bytes()
        });
        if first {
            self.wake.work();
        }
    }

    fn bytes(&self) -> u64 {
        lock(&self.index).segs.iter().map(|s| s.len).sum()
    }

    /// Drops the oldest segment, if there is one.
    fn drop_oldest(&self, w: &mut Writing) -> io::Result<bool> {
        let Some(s) = lock(&self.index).segs.front().copied() else {
            return Ok(false);
        };
        match std::fs::remove_file(segment::path(&self.dir, s.first)) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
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
        while self.bytes() + more > limit && self.drop_oldest(w)? {}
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
                "passed_or_done": lost.done,
                "refused": lost.refused,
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
            let written = file
                .write_all(&buf)
                .and_then(|()| if self.sync { file.sync_data() } else { Ok(()) });
            if let Err(e) = written {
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
fn written_ms(dir: &Path, i: &Index) -> u64 {
    i.segs
        .back()
        .and_then(|s| std::fs::metadata(segment::path(dir, s.first)).ok())
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn is_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Inner {
    /// A source with what is on the disk of it. What cannot be read is an error of that stream,
    /// and a reason not to write to it: the numbers would start again.
    fn found(&self, source: &str, names: &[&'static str]) -> (SourceState, u64) {
        let mut last = 0;
        let streams = names
            .iter()
            .map(|n| {
                let dir = self.dir.join(source).join(n);
                let index = match segment::scan(&dir) {
                    Ok((segs, next)) => Index {
                        segs: segs.into(),
                        next,
                        error: None,
                    },
                    Err(e) => Index {
                        segs: VecDeque::new(),
                        next: 0,
                        error: Some(format!("{}: {e}", dir.display())),
                    },
                };
                last = last.max(written_ms(&dir, &index));
                (*n, Stream::new(self, source, n, index))
            })
            .collect();
        let state = SourceState {
            streams,
            gone: Some(last),
        };
        (state, last)
    }

    fn all(&self) -> Vec<Arc<Stream>> {
        lock(&self.sources)
            .values()
            .flat_map(|s| s.streams.iter().map(|(_, s)| s.clone()))
            .collect()
    }

    /// Shares the room out among the tenants that are there: see `Limits`.
    fn share_out(&self, writing: &mut BTreeMap<String, Writing>) -> io::Result<()> {
        loop {
            let sources = lock(&self.sources);
            let live = sources
                .iter()
                .filter(|(n, s)| s.gone.is_none() && n.starts_with("tenant/"))
                .count() as u64;
            let mut gone: Vec<(u64, &Source, u64)> = sources
                .iter()
                .filter_map(|(n, s)| {
                    let bytes = s.streams.iter().map(|(_, s)| s.bytes()).sum();
                    Some((s.gone?, n, bytes))
                })
                .collect();
            gone.sort();
            let deleted: u64 = gone.iter().map(|g| g.2).sum();
            let need = self.limits.fair() * live * TENANT_STREAMS.len() as u64;
            let over = deleted + need > self.limits.for_tenants();
            if !over && gone.len() <= self.limits.deleted {
                let share = self.limits.share(live, deleted);
                for (n, s) in sources.iter() {
                    let limit = if n == "gateway" {
                        self.limits.manage()
                    } else {
                        share
                    };
                    for (_, s) in &s.streams {
                        s.limit.store(limit, Ordering::Relaxed);
                    }
                }
                return Ok(());
            }
            let Some((_, name, _)) = gone.first() else {
                return Ok(());
            };
            let name = name.to_string();
            let streams: Vec<_> = sources
                .get(&name)
                .map(|s| s.streams.iter().map(|(_, s)| s.clone()).collect())
                .unwrap_or_default();
            drop(sources);
            let mut dropped = false;
            for s in &streams {
                let w = writing.entry(s.name.clone()).or_default();
                dropped |= s.drop_oldest(w)?;
            }
            if !dropped {
                let mut sources = lock(&self.sources);
                // it may have come back in the meantime
                if sources.get(&name).is_some_and(|s| s.gone.is_some()) {
                    sources.remove(&name);
                    for s in &streams {
                        writing.remove(&s.name);
                        let _ = std::fs::remove_dir(&s.dir);
                    }
                    let _ = std::fs::remove_dir(self.dir.join(&name));
                }
            }
        }
    }

    fn write_all(&self, writing: &mut BTreeMap<String, Writing>, now: Option<Instant>) {
        if self.share.swap(false, Ordering::Relaxed) && self.share_out(writing).is_err() {
            // what cannot be deleted now is tried again; the streams keep their limits
            self.share.store(true, Ordering::Relaxed);
        }
        for s in self.all() {
            lock(&self.wake.state).beat = Some(Instant::now());
            let w = writing.entry(s.name.clone()).or_default();
            if lock(&s.index).next == 0 && !self.look_again(&s) {
                continue;
            }
            let over = s.bytes() > s.limit.load(Ordering::Relaxed);
            if !lock(&s.queue).is_empty() || over || lock(&s.index).error.is_some() {
                s.flush(&self.limits, w, now);
            }
        }
    }

    /// For a stream that could not be read at first.
    fn look_again(&self, s: &Stream) -> bool {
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
                let s = lock(&self.wake.state);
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
        });
        let mut sources = BTreeMap::new();
        let (mut gateway, _) = inner.found("gateway", &["manage"]);
        gateway.gone = None;
        sources.insert("gateway".to_string(), gateway);
        if let Ok(dir) = std::fs::read_dir(inner.dir.join("tenant")) {
            for e in dir.flatten() {
                if let Some(n) = e.file_name().to_str().filter(|n| is_name(n)) {
                    let source = format!("tenant/{n}");
                    let (s, _) = inner.found(&source, &TENANT_STREAMS);
                    sources.insert(source, s);
                }
            }
        }
        *lock(&inner.sources) = sources;
        let i = inner.clone();
        std::thread::Builder::new()
            .name("records".into())
            .spawn(move || i.run())?;
        Ok(Records { inner })
    }

    /// The stream of what is done to the tenants.
    pub fn manage(&self) -> Arc<Stream> {
        self.stream("gateway", "manage")
    }

    fn stream(&self, source: &str, stream: &str) -> Arc<Stream> {
        let found = lock(&self.inner.sources).get(source).and_then(|s| {
            let of = s.streams.iter().find(|(n, _)| *n == stream);
            of.map(|(_, s)| s.clone())
        });
        // there from the start, or made just before
        found.unwrap_or_else(|| Stream::new(&self.inner, source, stream, Index::empty()))
    }

    /// The streams of a tenant that is there now: `dns`, `conn` and `guard`. They go on where
    /// those of an earlier tenant of that name stopped.
    pub fn tenant(&self, name: &str) -> [Arc<Stream>; 3] {
        let source = format!("tenant/{name}");
        {
            let mut sources = lock(&self.inner.sources);
            let s = sources.entry(source.clone()).or_insert_with(|| {
                let of = |n| Stream::new(&self.inner, &source, n, Index::empty());
                SourceState {
                    streams: TENANT_STREAMS.map(|n| (n, of(n))).into(),
                    gone: None,
                }
            });
            s.gone = None;
        }
        self.inner.share.store(true, Ordering::Relaxed);
        self.inner.wake.work();
        TENANT_STREAMS.map(|n| self.stream(&source, n))
    }

    /// The tenant is deleted. Its records stay.
    pub fn deleted(&self, name: &str) {
        let at = (self.inner.clock)();
        if let Some(s) = lock(&self.inner.sources).get_mut(&format!("tenant/{name}")) {
            s.gone.get_or_insert(at);
        }
        self.inner.share.store(true, Ordering::Relaxed);
        self.inner.wake.work();
    }

    pub fn list(&self) -> Vec<Listed> {
        let sources = lock(&self.inner.sources);
        let mut out = Vec::new();
        for (source, st) in sources.iter() {
            for (stream, s) in &st.streams {
                let lost = lock(&s.queue).lost_in_all;
                let i = lock(&s.index);
                out.push(Listed {
                    source: source.clone(),
                    stream,
                    live: st.gone.is_none(),
                    oldest: i.segs.front().map_or(i.next.max(1), |s| s.first),
                    newest: i.next.saturating_sub(1),
                    bytes: i.segs.iter().map(|s| s.len).sum(),
                    limit: s.limit.load(Ordering::Relaxed),
                    lost,
                    error: i.error.clone(),
                });
            }
        }
        out
    }

    pub fn health(&self) -> Health {
        let mut h = Health {
            error: None,
            lost: 0,
            bytes: 0,
        };
        for l in self.list() {
            h.lost += l.lost;
            h.bytes += l.bytes;
            h.error = h.error.or(l.error);
        }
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
            .get(source)?
            .streams
            .iter()
            .find(|(n, _)| *n == stream)?
            .1
            .clone();
        let segs: Vec<Segment> = lock(&s.index).segs.iter().copied().collect();
        Some(read::page(&s.dir, &segs, after, limit))
    }

    /// Writes what waits and stops writing; waits at most `max` for that. True if it was done.
    pub fn finish(&self, max: Duration) -> bool {
        let mut s = lock(&self.inner.wake.state);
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
    fn empty() -> Index {
        Index {
            segs: VecDeque::new(),
            next: 1,
            error: None,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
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

        fn of(&self, stream: &str) -> Vec<PathBuf> {
            let mut v: Vec<_> = std::fs::read_dir(self.0.join(stream))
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

    fn page(r: &Records, src: &str, stream: &str, after: u64, limit: usize) -> Page {
        r.read(src, stream, after, limit).unwrap().unwrap()
    }

    fn seqs(p: &Page) -> Vec<u64> {
        p.records
            .iter()
            .map(|r| r["seq"].as_u64().unwrap())
            .collect()
    }

    fn listed(r: &Records, source: &str, stream: &str) -> Listed {
        r.list()
            .into_iter()
            .find(|l| l.source == source && l.stream == stream)
            .unwrap()
    }

    #[test]
    fn pages_none_exactly_one_more_and_the_last() {
        let d = Dir::new();
        let r = open(&d);
        let [dns, conn, _] = r.tenant("a");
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
        for n in 0..1100u64 {
            s.push(Kind::Done, "x", || json!({"t": "y".repeat(3000), "n": n}));
            if n % 100 == 99 {
                until("written", || r.list()[0].newest == n + 1);
            }
        }
        assert!(d.of("gateway/manage").len() > 40);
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
            let [dns, ..] = r.tenant("a");
            (0..5).for_each(|n| say(&dns, n));
            // back within one run, too
            now.store(at / 2, Ordering::Relaxed);
            (0..5).for_each(|n| say(&dns, n));
            r.deleted("a");
            assert!(r.finish(Duration::from_secs(10)));
            let p = page(&r, "tenant/a", "dns", 0, 100);
            assert_eq!(seqs(&p), (1..=10 * (round as u64 + 1)).collect::<Vec<_>>());
            assert_eq!(p.records.last().unwrap()["at_unix_ms"], at / 2);
            assert!(!listed(&r, "tenant/a", "dns").live);
        }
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
            let f = d.of("gateway/manage").remove(0);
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
        let f = d.of("gateway/manage").remove(0);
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
            total: 640 << 10,
            tenants: 2,
            ..Limits::default()
        };
        let r = open_with(&d, limits, Arc::new(|| 0));
        let [dns, conn, guard] = r.tenant("a");
        let [b_dns, ..] = r.tenant("b");
        for s in [&conn, &guard, &b_dns, &r.manage()] {
            (1..=5).for_each(|n| say(s, n));
        }
        let mut most = 0;
        for i in 0..40u64 {
            for _ in 0..50 {
                dns.push(Kind::Done, "x", || json!({"t": "y".repeat(400)}));
            }
            until("written", || {
                lock(&dns.queue).is_empty() && lock(&dns.queue).bytes == 0
            });
            let on_disk: u64 = d
                .of("tenant/a/dns")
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
                .filter_map(|v| v["refused"].as_u64())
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
            total: 256 << 10,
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
            for s in r.tenant(name) {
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
        until("shared out", || total() <= limits.total);
        let n = |s: &str| {
            r.list()
                .iter()
                .filter(|l| l.source == s)
                .map(|l| l.bytes)
                .sum::<u64>()
        };
        assert!(n("tenant/old") < n("tenant/mid") || n("tenant/old") == 0);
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
            say(&r.tenant(&name)[0], 1);
            r.deleted(&name);
        }
        until("few", || r.list().iter().filter(|l| !l.live).count() <= 9);
        assert!(r.read("tenant/t5", "dns", 0, 1).is_some());
        assert!(!d.0.join("tenant/old").exists());
    }

    #[test]
    fn a_disk_that_refuses_is_reported_counted_and_tried_again() {
        let d = Dir::new();
        std::fs::create_dir_all(d.0.join("tenant/a")).unwrap();
        // a file where the directory of the stream should be
        std::fs::write(d.0.join("tenant/a/conn"), "").unwrap();
        let r = open(&d);
        let [dns, conn, _] = r.tenant("a");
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
        assert!(d.0.join("tenant/a/conn").is_file());

        std::fs::remove_file(d.0.join("tenant/a/conn")).unwrap();
        until("again", || r.health().error.is_none());
        assert!(r.finish(Duration::from_secs(10)));
        let end = listed(&r, "tenant/a", "conn").newest;
        assert_eq!(end, 3000 - lost + 1);
        let p = page(&r, "tenant/a", "conn", end - 1, 10);
        assert_eq!(p.records[0]["passed_or_done"], lost);
    }

    #[test]
    fn a_disk_that_does_not_answer_holds_up_nobody() {
        let d = Dir::new();
        let r = open(&d);
        say(&r.tenant("a")[1], 1);
        assert!(r.finish(Duration::from_secs(10)));
        let r = open(&d);
        // opening a FIFO to write waits until someone reads it
        let f = d.of("tenant/a/conn").remove(0);
        std::fs::remove_file(&f).unwrap();
        let made = std::process::Command::new("mkfifo").arg(&f).status();
        assert!(made.unwrap().success());
        let [dns, conn, _] = r.tenant("a");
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
        File::open(d.of("gateway/manage").remove(0))
            .unwrap()
            .read_to_string(&mut t)
            .unwrap();
        assert!(t.lines().count() == 3 && t.lines().all(|l| l.len() <= MAX_LINE));
    }
}
