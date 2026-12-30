//! Reads a pack as it streams past: which commits and tags it brings, what they name, and
//! whether their signatures count.
//!
//! Every object is inflated, because a pack does not say how long an object's compressed form is
//! and the next one can only be found that way. Trees and blobs are then dropped, or kept for a
//! while: a client that names its bases (libgit2) may name one that is a delta itself, and only
//! applying that one tells its name. Commits and
//! tags are read, and kept for a while: git sends one commit as a difference to another whenever
//! they look alike (any `pack.window` but 0), and such a delta is applied here to learn what it
//! really is. A delta may come before its base; it waits.
//!
//! What cannot be read is never guessed. A delta on an object outside the pack (a thin pack) has
//! no name here, so a ref or a parent line that names it finds nothing, and the judge refuses
//! what it cannot find. git makes such deltas for trees and blobs only, but a sender may make one
//! for a commit: [`Contents::outside`] has the bases, whose kind is the kind of what they make.
//!
//! Everything a sender chooses is bounded: see [`Limits`].

use std::collections::HashMap;
use std::fmt;

use flate2::{Decompress, FlushDecompress, Status};

use crate::object;
use crate::oid::{Hasher, Oid};
use crate::sshsig::{Fault, Signers};

/// A pack ends with a checksum of this size over all before it.
pub const TRAILER: usize = Oid::LEN;

/// What one push may cost the gateway. A pack beyond one of these is refused, except where a
/// field says otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Bytes of the pack as sent
    pub pack: u64,
    /// Bytes of all objects inflated: a small pack can inflate a thousandfold
    pub inflated: u64,
    pub objects: u32,
    /// Bytes of one commit or tag that is read whole. A larger commit is read for its parents
    /// and its signature does not count; a larger tag is unread
    pub object: usize,
    /// Bytes of commits and tags kept as possible bases, with what keeping each costs. Past it a
    /// delta on one that was not kept is unread
    pub kept: usize,
    /// Bytes of trees and blobs kept to learn the names of what deltas by name make of them.
    /// Only for a check of the commits; past it such a delta makes something without a name here
    pub plain: usize,
    /// Bytes of deltas waiting for a base, with what keeping each costs. Past it only the delta's
    /// place is kept: what it makes is known by its kind, and unread
    pub waiting: usize,
    /// Bytes that applying deltas may write: a delta of a few bytes can ask for a megabyte
    pub delta_output: u64,
    /// Parents of all commits together
    pub parents: usize,
    /// Bytes of all that is remembered of the pack, `kept` and `waiting` among them. A table that
    /// grows needs up to half as much again for a moment
    pub memory: usize,
    /// Commits and parents looked at to see whether branches were rewritten, over all branches
    /// of one push: with the default about a second's work. An honest push of many branches brings
    /// little that is new with each
    pub steps: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            pack: 2 << 30,
            inflated: 16 << 30,
            objects: 1_000_000,
            object: 1 << 20,
            kept: 96 << 20,
            plain: 64 << 20,
            waiting: 64 << 20,
            delta_output: 512 << 20,
            parents: 4_000_000,
            memory: 384 << 20,
            steps: 10_000_000,
        }
    }
}

/// Which signatures to verify, and by whose keys. The rest is [`Fault::Unchecked`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Check {
    pub commits: bool,
    pub tags: bool,
    pub signers: Signers,
}

/// What a body or a delta costs besides its bytes: its entry in a table with room to spare, and
/// the allocator's share.
const EACH: usize = 128;

/// How much of a commit too large to keep is read for its parents.
const HEAD: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackError {
    Malformed(&'static str),
    /// Over one of the [`Limits`], named
    TooMuch(&'static str),
    Truncated,
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PackError::Malformed(why) => write!(f, "the pack is malformed: {why}"),
            PackError::TooMuch(what) => write!(
                f,
                "the pack has more {what} than the gateway reads in one push"
            ),
            PackError::Truncated => f.write_str("the pack ends early"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Commit,
    Tree,
    Blob,
    Tag,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Commit => "commit",
            Kind::Tree => "tree",
            Kind::Blob => "blob",
            Kind::Tag => "tag",
        }
    }
    fn is_read(&self) -> bool {
        matches!(self, Kind::Commit | Kind::Tag)
    }
}

/// An object the pack brings, by its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Object<'a> {
    Commit {
        signature: Result<(), Fault>,
        parents: &'a [Oid],
    },
    Tag {
        signature: Result<(), Fault>,
        target: Oid,
        name: &'a [u8],
    },
    /// A tree or a blob, or a tag too large to read
    Other(Kind),
}

#[derive(Debug)]
struct Commit {
    signature: Result<(), Fault>,
    /// Where its parents are in `Contents::parents`
    parents: (u32, u32),
}

#[derive(Debug)]
struct Tag {
    signature: Result<(), Fault>,
    target: Oid,
    /// Where its name is in `Contents::tag_names`
    name: (usize, usize),
}

#[derive(Debug, Clone, Copy)]
enum Found {
    Commit(u32),
    Tag(u32),
    Other(Kind),
}

/// All that a complete pack turned out to bring.
#[derive(Debug, Default)]
pub struct Contents {
    names: HashMap<Oid, Found>,
    commits: Vec<Commit>,
    tags: Vec<Tag>,
    parents: Vec<Oid>,
    tag_names: Vec<u8>,
    /// Deltas whose result is a commit or a tag for certain, and unread
    pub unread_commits: usize,
    /// Deltas whose result is unknown: on a base outside the pack, or on a tree or blob that is
    /// itself a delta (those are not named here)
    pub unknown: usize,
    /// The bases all of `unknown` stand on in the end, in order. A delta makes what its base is,
    /// so they are trees and blobs exactly if these are
    pub outside: Vec<Oid>,
}

impl Contents {
    pub fn get(&self, oid: &Oid) -> Option<Object<'_>> {
        Some(match *self.names.get(oid)? {
            Found::Commit(i) => {
                let c = &self.commits[i as usize];
                Object::Commit {
                    signature: c.signature,
                    parents: &self.parents[c.parents.0 as usize..c.parents.1 as usize],
                }
            }
            Found::Tag(i) => {
                let t = &self.tags[i as usize];
                Object::Tag {
                    signature: t.signature,
                    target: t.target,
                    name: &self.tag_names[t.name.0..t.name.1],
                }
            }
            Found::Other(k) => Object::Other(k),
        })
    }

    /// The names of the commits whose signature does not count.
    pub fn unsigned_commits(&self) -> impl Iterator<Item = &Oid> {
        self.names.iter().filter_map(|(oid, f)| match f {
            Found::Commit(i) if self.commits[*i as usize].signature.is_err() => Some(oid),
            _ => None,
        })
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base {
    /// An object earlier in this pack, by where it starts
    At(u64),
    Named(Oid),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    Whole(Kind),
    Delta(Base),
}

/// What is known of the object that starts at some offset.
#[derive(Debug, Clone, Copy)]
enum Slot {
    /// A tree or a blob: so is every delta on it
    Plain,
    /// A commit or tag with this name
    Named(Oid),
    /// A commit or tag nobody could read
    Unread,
    /// A delta whose base is not known yet
    Waiting,
}

/// No slot.
const END: u32 = u32::MAX;

struct Entry {
    /// Where the object starts
    at: u64,
    slot: Slot,
    /// The deltas that wait for this one are a list: its first, and the next one of the list this
    /// is in itself
    first: u32,
    next: u32,
}

/// The object being inflated.
struct Current {
    header: Header,
    size: u64,
    done: u64,
    hasher: Option<Hasher>,
    /// How much of the content is worth holding
    want: usize,
    body: Vec<u8>,
}

// one per reader, and it changes with every object: boxing would cost an allocation each time
#[allow(clippy::large_enum_variant)]
enum State {
    /// Collecting a header into `head`
    PackHeader,
    ObjectHeader,
    Inflating(Current),
    Trailer,
    Done,
}

/// Feed it a pack in pieces of any size, then ask for the [`Contents`].
pub struct PackReader {
    limits: Limits,
    check: Check,
    state: State,
    head: Vec<u8>,
    /// Bytes read, which is where the next object starts
    at: u64,
    left: u32,
    inflated: u64,
    delta_output: u64,
    checksum: Option<Hasher>,
    z: Decompress,
    scratch: Box<[u8]>,
    /// By offset, in the order of the pack
    slots: Vec<Entry>,
    bodies: HashMap<Oid, Vec<u8>>,
    kept: usize,
    /// Trees and blobs
    plain: HashMap<Oid, Vec<u8>>,
    plain_kept: usize,
    plain_output: u64,
    waiting: usize,
    /// The first of the deltas that wait for a name
    wait_name: HashMap<Oid, u32>,
    /// By slot; a waiting delta that is not here was dropped for room
    deltas: HashMap<u32, Vec<u8>>,
    out: Contents,
}

impl PackReader {
    pub fn new(limits: Limits, check: Check) -> Self {
        PackReader {
            limits,
            check,
            state: State::PackHeader,
            head: Vec::new(),
            at: 0,
            left: 0,
            inflated: 0,
            delta_output: 0,
            checksum: Some(Hasher::new()),
            z: Decompress::new(true),
            scratch: vec![0; 32 * 1024].into_boxed_slice(),
            slots: Vec::new(),
            bodies: HashMap::new(),
            kept: 0,
            plain: HashMap::new(),
            plain_kept: 0,
            plain_output: 0,
            waiting: 0,
            wait_name: HashMap::new(),
            deltas: HashMap::new(),
            out: Contents::default(),
        }
    }

    /// The next bytes. After an error the reader is of no more use.
    pub fn feed(&mut self, mut data: &[u8]) -> Result<(), PackError> {
        loop {
            match &mut self.state {
                State::PackHeader => {
                    let Some(h) = self.collect(&mut data, 12) else {
                        return Ok(());
                    };
                    if &h[..4] != b"PACK" {
                        return Err(PackError::Malformed("no PACK at its start"));
                    }
                    if !matches!(h[4..8], [0, 0, 0, 2 | 3]) {
                        return Err(PackError::Malformed("a version other than 2 and 3"));
                    }
                    self.left = u32::from_be_bytes([h[8], h[9], h[10], h[11]]);
                    if self.left > self.limits.objects {
                        return Err(PackError::TooMuch("objects"));
                    }
                    self.next_object();
                }
                State::ObjectHeader => {
                    let Some((&b, rest)) = data.split_first() else {
                        return Ok(());
                    };
                    data = rest;
                    self.head.push(b);
                    if let Some((header, size)) = object_header(&self.head, self.at)? {
                        let n = self.head.len();
                        let head = std::mem::take(&mut self.head);
                        // the offset of the object is where its header began
                        let start = self.at;
                        self.count(&head, n)?;
                        self.begin(start, header, size)?;
                    }
                }
                State::Inflating(_) => {
                    if !self.inflate(&mut data)? {
                        return Ok(());
                    }
                }
                State::Trailer => {
                    let Some(t) = self.collect_uncounted(&mut data, TRAILER) else {
                        return Ok(());
                    };
                    let sum = self.checksum.take().map(Hasher::finish);
                    if sum != t.try_into().ok().map(Oid::from_bytes) {
                        return Err(PackError::Malformed("its checksum does not match"));
                    }
                    self.state = State::Done;
                }
                State::Done => {
                    return if data.is_empty() {
                        Ok(())
                    } else {
                        Err(PackError::Malformed("bytes after its end"))
                    };
                }
            }
        }
    }

    pub fn is_complete(&self) -> bool {
        matches!(self.state, State::Done)
    }

    pub fn finish(mut self) -> Result<Contents, PackError> {
        if !self.is_complete() {
            return Err(PackError::Truncated);
        }
        self.out.unknown = self
            .slots
            .iter()
            .filter(|e| matches!(e.slot, Slot::Waiting))
            .count();
        self.out.outside = self.wait_name.into_keys().collect();
        self.out.outside.sort_unstable();
        Ok(self.out)
    }

    /// Takes `n` bytes that are part of what the checksum covers.
    fn count(&mut self, bytes: &[u8], n: usize) -> Result<(), PackError> {
        self.at += n as u64;
        if self.at > self.limits.pack {
            return Err(PackError::TooMuch("bytes"));
        }
        if let Some(c) = self.checksum.as_mut() {
            c.update(&bytes[..n]);
        }
        Ok(())
    }

    fn collect_uncounted(&mut self, data: &mut &[u8], n: usize) -> Option<Vec<u8>> {
        let take = (n - self.head.len()).min(data.len());
        self.head.extend_from_slice(&data[..take]);
        *data = &data[take..];
        (self.head.len() == n).then(|| std::mem::take(&mut self.head))
    }

    fn collect(&mut self, data: &mut &[u8], n: usize) -> Option<Vec<u8>> {
        let h = self.collect_uncounted(data, n)?;
        self.at += n as u64;
        if let Some(c) = self.checksum.as_mut() {
            c.update(&h);
        }
        Some(h)
    }

    fn next_object(&mut self) {
        self.state = if self.left == 0 {
            State::Trailer
        } else {
            State::ObjectHeader
        };
    }

    fn slot_at(&self, offset: u64) -> Option<usize> {
        self.slots.binary_search_by_key(&offset, |s| s.at).ok()
    }

    /// The slot kind of a delta's base, `None` when it is a name the pack has not brought.
    fn base_slot(&self, base: Base) -> Result<Option<(Slot, Option<usize>)>, PackError> {
        match base {
            Base::At(offset) => {
                let i = self.slot_at(offset).ok_or(PackError::Malformed(
                    "a delta on something that is no object",
                ))?;
                Ok(Some((self.slots[i].slot, Some(i))))
            }
            Base::Named(oid) => Ok(self.out.names.get(&oid).map(|f| {
                (
                    match f {
                        Found::Other(k) if k.is_read() => Slot::Unread,
                        Found::Other(_) => Slot::Plain,
                        _ => Slot::Named(oid),
                    },
                    None,
                )
            })),
        }
    }

    fn begin(&mut self, start: u64, header: Header, size: u64) -> Result<(), PackError> {
        let whole = usize::try_from(size)
            .ok()
            .filter(|s| *s <= self.limits.object);
        let want = match header {
            Header::Whole(Kind::Commit) => whole.unwrap_or(HEAD.min(self.limits.object)),
            Header::Whole(Kind::Tag) => whole.unwrap_or(0),
            Header::Whole(_) => whole.filter(|s| self.has_plain_room(*s)).unwrap_or(0),
            // a delta on a tree or a blob makes another one, whatever it says
            Header::Delta(base) => match self.base_slot(base)? {
                Some((Slot::Plain, _)) if self.plain_base(base).is_some() => whole.unwrap_or(0),
                Some((Slot::Plain | Slot::Unread, _)) => 0,
                _ => whole.unwrap_or(0),
            },
        };
        let hasher = match header {
            Header::Whole(k) => Some(Hasher::object(k.as_str(), size)),
            Header::Delta(_) => None,
        };
        self.slots.push(Entry {
            at: start,
            slot: Slot::Waiting,
            first: END,
            next: END,
        });
        self.z.reset(true);
        self.state = State::Inflating(Current {
            header,
            size,
            done: 0,
            hasher,
            want,
            body: Vec::new(),
        });
        Ok(())
    }

    /// Inflates from `data`. True when the object is complete, false when more bytes are needed.
    fn inflate(&mut self, data: &mut &[u8]) -> Result<bool, PackError> {
        let State::Inflating(cur) = &mut self.state else {
            return Ok(true);
        };
        let (mut in0, mut out0) = (self.z.total_in(), self.z.total_out());
        loop {
            let status = self
                .z
                .decompress(data, &mut self.scratch, FlushDecompress::None)
                .map_err(|_| PackError::Malformed("an object does not inflate"))?;
            let used = (self.z.total_in() - in0) as usize;
            let made = (self.z.total_out() - out0) as usize;
            (in0, out0) = (self.z.total_in(), self.z.total_out());
            self.at += used as u64;
            if self.at > self.limits.pack {
                return Err(PackError::TooMuch("bytes"));
            }
            if let Some(c) = self.checksum.as_mut() {
                c.update(&data[..used]);
            }
            *data = &data[used..];
            cur.done += made as u64;
            self.inflated += made as u64;
            if cur.done > cur.size {
                return Err(PackError::Malformed("an object is longer than it says"));
            }
            if self.inflated > self.limits.inflated {
                return Err(PackError::TooMuch("bytes when inflated"));
            }
            let made = &self.scratch[..made];
            if let Some(h) = cur.hasher.as_mut() {
                h.update(made);
            }
            let room = cur.want - cur.body.len();
            cur.body.extend_from_slice(&made[..made.len().min(room)]);
            if status == Status::StreamEnd {
                break;
            }
            if made.is_empty() && used == 0 {
                return match data.is_empty() {
                    true => Ok(false),
                    false => Err(PackError::Malformed("an object does not inflate")),
                };
            }
        }
        if cur.done != cur.size {
            return Err(PackError::Malformed("an object is shorter than it says"));
        }
        let State::Inflating(cur) = std::mem::replace(&mut self.state, State::Done) else {
            return Ok(true);
        };
        self.left -= 1;
        self.next_object();
        self.end(cur)?;
        if self.memory() > self.limits.memory {
            // these are a help and no more
            self.plain = HashMap::new();
            self.plain_kept = self.limits.plain;
        }
        if self.memory() > self.limits.memory {
            return Err(PackError::TooMuch("commits, tags and other objects"));
        }
        Ok(true)
    }

    /// Bytes of everything that is kept until the pack is complete, or that grows with it.
    pub fn memory(&self) -> usize {
        fn list<T>(v: &Vec<T>) -> usize {
            v.capacity() * size_of::<T>()
        }
        // a table is at most seven eighths full, and has a byte more for each place
        fn table<K, V>(m: &HashMap<K, V>) -> usize {
            m.capacity() / 7 * 8 * (size_of::<(K, V)>() + 1)
        }
        list(&self.slots)
            + table(&self.wait_name)
            + table(&self.out.names)
            + list(&self.out.commits)
            + list(&self.out.tags)
            + list(&self.out.parents)
            + list(&self.out.tag_names)
            + self.kept
            + self.plain.values().next().map_or(0, |_| self.plain_kept)
            + self.waiting
            + match &self.state {
                State::Inflating(cur) => cur.body.capacity(),
                _ => 0,
            }
    }

    fn end(&mut self, cur: Current) -> Result<(), PackError> {
        let slot = self.slots.len() - 1;
        let whole = cur.body.len() as u64 == cur.size;
        match (cur.header, cur.hasher) {
            (Header::Whole(kind), Some(h)) => {
                let oid = h.finish();
                let state = self.record(oid, kind, cur.body, whole)?;
                self.settle(slot, state, Some(oid))
            }
            (Header::Delta(base), _) => {
                if let Some(oid) = self.apply_plain(base, whole.then_some(&cur.body))? {
                    return self.settle(slot, Slot::Plain, Some(oid));
                }
                let (state, oid) = match self.base_slot(base)? {
                    Some((Slot::Waiting, i)) => return self.wait(slot, base, i, cur.body, whole),
                    None => return self.wait(slot, base, None, cur.body, whole),
                    Some((known, _)) => self.made(known, whole.then_some(&cur.body))?,
                };
                self.settle(slot, state, oid)
            }
            (Header::Whole(_), None) => Ok(()),
        }
    }

    /// Puts a delta on the list of its base: the slot `on`, or a name nothing had so far.
    fn wait(
        &mut self,
        slot: usize,
        base: Base,
        on: Option<usize>,
        mut delta: Vec<u8>,
        whole: bool,
    ) -> Result<(), PackError> {
        let this = slot as u32;
        self.slots[slot].next = match (on, base) {
            (Some(i), _) => std::mem::replace(&mut self.slots[i].first, this),
            (None, Base::Named(oid)) => self.wait_name.insert(oid, this).unwrap_or(END),
            (None, Base::At(_)) => return Err(PackError::Malformed("a delta without a base")),
        };
        let cost = delta.len() + EACH;
        if whole && self.waiting + cost <= self.limits.waiting {
            self.waiting += cost;
            delta.shrink_to_fit();
            self.deltas.insert(this, delta);
        }
        Ok(())
    }

    /// What a delta on something known makes, and its name if it has one here.
    fn made(
        &mut self,
        base: Slot,
        delta: Option<&Vec<u8>>,
    ) -> Result<(Slot, Option<Oid>), PackError> {
        match base {
            Slot::Named(b) => self.apply(b, delta),
            Slot::Unread => {
                self.out.unread_commits += 1;
                Ok((Slot::Unread, None))
            }
            s => Ok((s, None)),
        }
    }

    /// Notes what the object in `slot` is, and does the same for every delta that waited for it.
    fn settle(&mut self, slot: usize, state: Slot, oid: Option<Oid>) -> Result<(), PackError> {
        let mut todo = Vec::new();
        self.known(slot, state, oid, &mut todo);
        while let Some((i, base)) = todo.pop() {
            let delta = self.deltas.remove(&i);
            if let Some(d) = &delta {
                self.waiting -= d.len() + EACH;
            }
            let (state, oid) = self.made(base, delta.as_ref())?;
            self.known(i as usize, state, oid, &mut todo);
        }
        Ok(())
    }

    fn known(&mut self, slot: usize, state: Slot, oid: Option<Oid>, todo: &mut Vec<(u32, Slot)>) {
        self.slots[slot].slot = state;
        let by_place = std::mem::replace(&mut self.slots[slot].first, END);
        let by_name = oid.and_then(|o| self.wait_name.remove(&o)).unwrap_or(END);
        for mut i in [by_place, by_name] {
            while i != END {
                todo.push((i, state));
                i = std::mem::replace(&mut self.slots[i as usize].next, END);
            }
        }
    }

    /// Applies a delta to the commit or tag named `base`.
    fn apply(
        &mut self,
        base: Oid,
        delta: Option<&Vec<u8>>,
    ) -> Result<(Slot, Option<Oid>), PackError> {
        let kind = match self.out.names.get(&base) {
            Some(Found::Tag(_)) => Kind::Tag,
            _ => Kind::Commit,
        };
        let made = match (self.bodies.get(&base), delta) {
            (Some(b), Some(d)) => patch(b, d, self.limits.object)?,
            _ => None,
        };
        let Some(body) = made else {
            self.out.unread_commits += 1;
            return Ok((Slot::Unread, None));
        };
        self.delta_output += body.len() as u64;
        if self.delta_output > self.limits.delta_output {
            return Err(PackError::TooMuch("bytes behind deltas"));
        }
        let oid = Oid::of(kind.as_str(), &body);
        Ok((self.record(oid, kind, body, true)?, Some(oid)))
    }

    fn has_plain_room(&self, size: usize) -> bool {
        self.check.commits && self.plain_kept + size + EACH <= self.limits.plain
    }

    fn plain_base(&self, base: Base) -> Option<&Vec<u8>> {
        match base {
            Base::Named(oid) => self.plain.get(&oid),
            Base::At(_) => None,
        }
    }

    fn keep_plain(&mut self, oid: Oid, mut body: Vec<u8>) {
        if self.has_plain_room(body.len()) && !self.plain.contains_key(&oid) {
            self.plain_kept += body.len() + EACH;
            body.shrink_to_fit();
            self.plain.insert(oid, body);
        }
    }

    /// The name of what a delta makes of a tree or blob that it names, if that one was kept.
    fn apply_plain(
        &mut self,
        base: Base,
        delta: Option<&Vec<u8>>,
    ) -> Result<Option<Oid>, PackError> {
        let (Base::Named(name), Some(body), Some(delta)) = (base, self.plain_base(base), delta)
        else {
            return Ok(None);
        };
        let Some(Found::Other(kind)) = self.out.names.get(&name).copied() else {
            return Ok(None);
        };
        // over this the rest stays without a name, as everything did before
        if self.plain_output > self.limits.delta_output {
            return Ok(None);
        }
        let Some(made) = patch(body, delta, self.limits.object)? else {
            return Ok(None);
        };
        self.plain_output += made.len() as u64;
        let oid = Oid::of(kind.as_str(), &made);
        self.out.names.entry(oid).or_insert(Found::Other(kind));
        self.keep_plain(oid, made);
        Ok(Some(oid))
    }

    /// Reads one object and remembers what it says. `body` is all of it when `whole`.
    fn record(
        &mut self,
        oid: Oid,
        kind: Kind,
        mut body: Vec<u8>,
        whole: bool,
    ) -> Result<Slot, PackError> {
        if let Some(f) = self.out.names.get(&oid) {
            return Ok(match f {
                Found::Other(k) if k.is_read() => Slot::Unread,
                Found::Other(_) => Slot::Plain,
                _ => Slot::Named(oid),
            });
        }
        let asked = match kind {
            Kind::Commit => self.check.commits,
            _ => self.check.tags,
        };
        let check = |f: fn(&[u8], &Signers) -> Result<(), Fault>| match asked {
            false => Err(Fault::Unchecked),
            true if !whole => Err(Fault::TooLarge),
            true => f(&body, &self.check.signers),
        };
        let found = match kind {
            Kind::Commit => {
                let head = object::commit_head(&body).ok_or(PackError::Malformed(
                    "a commit that is not one, or whose parents are too many to read",
                ))?;
                let from = self.out.parents.len();
                self.out.parents.extend(head.parents);
                if self.out.parents.len() > self.limits.parents {
                    return Err(PackError::TooMuch("parents of commits"));
                }
                let c = Commit {
                    signature: check(object::commit_signature),
                    parents: (from as u32, self.out.parents.len() as u32),
                };
                self.out.commits.push(c);
                Found::Commit(self.out.commits.len() as u32 - 1)
            }
            Kind::Tag if whole => {
                let head =
                    object::tag_head(&body).ok_or(PackError::Malformed("a tag that is not one"))?;
                let from = self.out.tag_names.len();
                self.out.tag_names.extend_from_slice(&head.name);
                let t = Tag {
                    signature: check(object::tag_signature),
                    target: head.target,
                    name: (from, self.out.tag_names.len()),
                };
                self.out.tags.push(t);
                Found::Tag(self.out.tags.len() as u32 - 1)
            }
            other => Found::Other(other),
        };
        self.out.names.insert(oid, found);
        Ok(match found {
            Found::Other(k) if k.is_read() => Slot::Unread,
            Found::Other(_) => {
                if whole {
                    self.keep_plain(oid, body);
                }
                Slot::Plain
            }
            _ => {
                let cost = body.len() + EACH;
                if whole && self.kept + cost <= self.limits.kept {
                    self.kept += cost;
                    body.shrink_to_fit();
                    self.bodies.insert(oid, body);
                }
                Slot::Named(oid)
            }
        })
    }
}

/// What `head` says once it is complete. `at` is where the object starts.
fn object_header(head: &[u8], at: u64) -> Result<Option<(Header, u64)>, PackError> {
    const LONG: PackError = PackError::Malformed("a number in an object's header is too long");
    let mut bytes = head.iter();
    let Some(&first) = bytes.next() else {
        return Ok(None);
    };
    let (mut size, mut shift, mut more) = (u64::from(first & 0x0f), 4, first & 0x80 != 0);
    while more {
        let Some(&b) = bytes.next() else {
            return Ok(None);
        };
        // seven bits at 53 still fit in 60; no object comes near that
        if shift > 53 {
            return Err(LONG);
        }
        size |= u64::from(b & 0x7f) << shift;
        shift += 7;
        more = b & 0x80 != 0;
    }
    let kind = match (first >> 4) & 7 {
        1 => Kind::Commit,
        2 => Kind::Tree,
        3 => Kind::Blob,
        4 => Kind::Tag,
        6 => {
            let mut back = 0u64;
            for (i, &b) in bytes.enumerate() {
                if i > 7 {
                    return Err(LONG);
                }
                // git adds one for each continued byte, so that no number has two spellings
                back = if i == 0 { 0 } else { (back + 1) << 7 } | u64::from(b & 0x7f);
                if b & 0x80 == 0 {
                    return match at.checked_sub(back) {
                        Some(base) if back > 0 => Ok(Some((Header::Delta(Base::At(base)), size))),
                        _ => Err(PackError::Malformed(
                            "a delta on something that is no object",
                        )),
                    };
                }
            }
            return Ok(None);
        }
        7 => {
            return Ok(<[u8; Oid::LEN]>::try_from(bytes.as_slice())
                .ok()
                .map(|b| (Header::Delta(Base::Named(Oid::from_bytes(b))), size)));
        }
        _ => return Err(PackError::Malformed("an object of an unknown type")),
    };
    Ok(Some((Header::Whole(kind), size)))
}

/// Applies a delta. `None` when the result would be larger than `max`.
fn patch(base: &[u8], delta: &[u8], max: usize) -> Result<Option<Vec<u8>>, PackError> {
    const BAD: PackError = PackError::Malformed("a delta that does not fit its base");
    let mut d = delta.iter();
    let mut size = || -> Result<u64, PackError> {
        let mut v = 0u64;
        for shift in (0..56).step_by(7) {
            let b = *d.next().ok_or(BAD)?;
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(BAD)
    };
    let (from, to) = (size()?, size()?);
    if from != base.len() as u64 {
        return Err(BAD);
    }
    let Some(to) = usize::try_from(to).ok().filter(|t| *t <= max) else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(to);
    while let Some(&op) = d.next() {
        let part = if op & 0x80 != 0 {
            let mut n = [0u8; 7];
            for (bit, b) in n.iter_mut().enumerate() {
                if op & (1 << bit) != 0 {
                    *b = *d.next().ok_or(BAD)?;
                }
            }
            let off = u32::from_le_bytes([n[0], n[1], n[2], n[3]]) as usize;
            let len = match u32::from_le_bytes([n[4], n[5], n[6], 0]) as usize {
                0 => 0x10000,
                n => n,
            };
            base.get(off..off.checked_add(len).ok_or(BAD)?).ok_or(BAD)?
        } else {
            let (part, rest) = d
                .as_slice()
                .split_at_checked(op as usize)
                .filter(|_| op != 0)
                .ok_or(BAD)?;
            d = rest.iter();
            part
        };
        if out.len() + part.len() > to {
            return Err(BAD);
        }
        out.extend_from_slice(part);
    }
    if out.len() == to {
        Ok(Some(out))
    } else {
        Err(BAD)
    }
}
