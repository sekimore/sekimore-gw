//! The stream `first` of a tenant: where it went and tried to go, each once.
//!
//! What a tenant does pushes out its older records in the other streams, sooner or later. Nothing
//! it does pushes out these: there is a number of lines for what was allowed, one for what was
//! refused and one for sums per rule, and what is over that is counted. `Caps` says how many.
//!
//! With a wildcard a client can make up as many allowed names as it likes. So the sums per rule
//! (`rule`) say how much went out under each and about how many names are not listed. One is
//! written when they have doubled, so there are few and the last one is right within a factor of
//! two. When the lines for that are used up, each rule still has one for when the service stops
//! and one for when the tenant is deleted. What no line says when the service stops is in a file
//! of its own (`save`), from which the next run goes on.
//!
//! Which names were seen is remembered in memory, 8 bytes each, and read back from the disk by
//! the writer when the service starts. Until then what is new goes to `pending`.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashSet};
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{Value, json};

use crate::store::Stream;

/// Longest line: a name of 253 characters, and the rest.
pub const MAX_LINE: u64 = 512;
/// Longest name as JSON; what is longer is cut and compared by what is left.
const MAX_NAME: usize = 256;
/// A rule has a line of its own from so many bytes sent, or from its first name that is not listed.
const SENT_FROM: u64 = 64 * 1024;
/// Rules beyond the number there is room for are summed up under this.
const OTHER_RULES: &str = "(others)";

/// Lines a tenant can fill. Those of names take less than 400 bytes, which leaves room for the
/// file of the sums (`save`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    /// Of questions, and as many of connections
    pub allowed: usize,
    pub refused: usize,
    /// Rules with sums of their own; each has two more lines, `Sums::late` and the last one
    pub rules: usize,
    /// Of sums that have doubled
    pub doubled: usize,
}

/// For the counts of what is over the caps: each is written when it is eight times the last one,
/// up to 2^64.
const COUNTS: usize = CLASSES.len() * 22;

impl Caps {
    /// Half of the lines for what was allowed, a quarter each for the others.
    pub fn of(lines: usize) -> Caps {
        let sums = (lines / 4).saturating_sub(COUNTS);
        Caps {
            allowed: lines / 4,
            refused: lines / 8,
            rules: sums / 3,
            doubled: sums - sums / 3 * 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Refused,
}

/// Something a tenant reached for.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    pub verdict: Verdict,
    /// `dns`, `tls`, ...
    pub kind: Option<&'a str>,
    /// Printable ASCII
    pub name: Option<&'a str>,
    /// If there is no name
    pub address: Option<std::net::Ipv4Addr>,
    pub port: Option<u16>,
}

/// About how many different names there were: 64 registers, so within some 25 %.
#[derive(Debug, Clone)]
struct Names([u8; 64]);

impl Names {
    fn add(&mut self, hash: u64) {
        let zeros = (hash >> 6).trailing_zeros().min(58) as u8 + 1;
        if let Some(r) = self.0.get_mut((hash & 63) as usize) {
            *r = (*r).max(zeros);
        }
    }

    fn count(&self) -> u64 {
        let m = 64.0;
        let sum: f64 = self.0.iter().map(|r| 0.5f64.powi(i32::from(*r))).sum();
        let e = 0.709 * m * m / sum;
        let empty = self.0.iter().filter(|r| **r == 0).count();
        let e = if e <= 2.5 * m && empty > 0 {
            m * (m / empty as f64).ln()
        } else {
            e
        };
        e.round() as u64
    }
}

#[derive(Debug, Clone)]
struct Sums {
    /// Something is in no line
    changed: bool,
    /// They doubled, and there was no line left to say so
    unsaid: bool,
    /// The line for when the service stops is used
    late: bool,
    questions: u64,
    connections: u64,
    sent: u64,
    received: u64,
    names: Names,
    /// Counted by earlier runs
    names_before: u64,
    said_sent: u64,
    said_names: u64,
}

impl Default for Sums {
    fn default() -> Self {
        Sums {
            changed: false,
            unsaid: false,
            late: false,
            questions: 0,
            connections: 0,
            sent: 0,
            received: 0,
            names: Names([0; 64]),
            names_before: 0,
            said_sent: 0,
            said_names: 0,
        }
    }
}

impl Sums {
    fn unlisted(&self) -> u64 {
        self.names_before + self.names.count()
    }

    fn due(&self) -> bool {
        self.sent >= SENT_FROM.max(self.said_sent.saturating_mul(2))
            || self.unlisted() >= self.said_names.saturating_mul(2).max(1)
    }
}

const RULES: usize = 4;
/// The first word is the verdict. Questions have limits of their own: they cost a client next to
/// nothing, and must not take the room of connections.
const CLASSES: [&str; 5] = [
    "allowed dns",
    "allowed connections",
    "refused dns",
    "refused connections",
    "rules",
];

fn class_of(verdict: Verdict, kind: Option<&str>) -> usize {
    let of_verdict = match verdict {
        Verdict::Allowed => 0,
        Verdict::Refused => 2,
    };
    of_verdict + usize::from(kind != Some("dns"))
}

#[derive(Default)]
struct State {
    /// What earlier runs wrote is known
    loaded: bool,
    /// Why not yet, if that was tried
    unread: Option<String>,
    /// The tenant is deleted: nothing more comes
    closed: bool,
    /// And its last sums are written
    done: bool,
    seen: HashSet<u64>,
    lines: [usize; CLASSES.len()],
    over: [u64; CLASSES.len()],
    said_over: [u64; CLASSES.len()],
    pending: Vec<(usize, u64, Vec<u8>)>,
    rules: BTreeMap<String, Sums>,
}

pub struct First {
    stream: Arc<Stream>,
    caps: Caps,
    hash: RandomState,
    state: Mutex<State>,
}

/// `s` so that it takes at most `MAX_NAME` bytes as JSON, and whether it was cut.
fn cut(s: &str) -> (&str, bool) {
    let mut len = 0;
    for (i, c) in s.char_indices() {
        len += if c == '"' || c == '\\' {
            2
        } else {
            c.len_utf8()
        };
        if len > MAX_NAME {
            return (s.get(..i).unwrap_or_default(), true);
        }
    }
    (s, false)
}

impl First {
    pub(crate) fn new(stream: Arc<Stream>, caps: Caps) -> Arc<First> {
        Arc::new(First {
            stream,
            caps,
            hash: RandomState::new(),
            state: Mutex::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn cap(&self, class: usize) -> usize {
        match class {
            0 | 1 => self.caps.allowed,
            2 | 3 => self.caps.refused,
            _ => self.caps.doubled,
        }
    }

    fn key(&self, class: usize, v: &Value) -> u64 {
        // the fields as they are recorded, so that it is the same when read back
        let of = |k: &str| v.get(k).unwrap_or(&Value::Null).to_string();
        self.hash
            .hash_one((class, of("kind"), of("name"), of("address"), of("port")))
    }

    /// Records it if it is the first of its kind. `rule` is the one that allows it.
    pub fn see(&self, t: Target<'_>, rule: Option<&str>) {
        let class = class_of(t.verdict, t.kind);
        let (name, short) = t.name.map(cut).map_or((None, false), |(n, c)| (Some(n), c));
        let mut v = json!({
            "verdict": match t.verdict {
                Verdict::Allowed => "allowed",
                Verdict::Refused => "refused",
            },
            "kind": t.kind,
            "name": name,
            "port": t.port,
        });
        if let (Some(a), Some(m)) = (t.address, v.as_object_mut()) {
            m.insert("address".into(), a.to_string().into());
        }
        if let (true, Some(m)) = (short, v.as_object_mut()) {
            m.insert("cut".into(), true.into());
        }
        let key = self.key(class, &v);
        let mut s = self.lock();
        if s.closed || s.seen.contains(&key) {
            return;
        }
        if s.lines[class] < self.cap(class) {
            s.lines[class] += 1;
            s.seen.insert(key);
            let line = self.stream.line("first", &v);
            self.write(&mut s, class, key, line);
            return;
        }
        self.over(&mut s, class);
        if let Some(rule) = rule {
            let r = self.sums(&mut s, rule);
            r.names.add(key);
            r.changed = true;
            self.say_rule(&mut s, rule);
        }
    }

    /// Adds to what went out under a rule: questions, connections, bytes sent and received.
    pub fn add(&self, rule: &str, questions: u64, connections: u64, sent: u64, received: u64) {
        let mut s = self.lock();
        if s.closed {
            return;
        }
        let r = self.sums(&mut s, rule);
        r.changed = true;
        r.questions += questions;
        r.connections += connections;
        r.sent = r.sent.saturating_add(sent);
        r.received = r.received.saturating_add(received);
        self.say_rule(&mut s, rule);
    }

    fn sums<'a>(&self, s: &'a mut State, rule: &str) -> &'a mut Sums {
        let known = s.rules.contains_key(rule) || s.rules.len() + 1 < self.caps.rules;
        let rule = if known { rule } else { OTHER_RULES };
        s.rules.entry(rule.to_string()).or_default()
    }

    fn say_rule(&self, s: &mut State, rule: &str) {
        if !s.loaded {
            // the sums of earlier runs are missing yet
            return;
        }
        let rule = if s.rules.contains_key(rule) {
            rule
        } else {
            OTHER_RULES
        };
        let Some(r) = s.rules.get_mut(rule).filter(|r| r.due()) else {
            return;
        };
        (r.said_sent, r.said_names) = (r.sent, r.unlisted());
        if s.lines[RULES] < self.caps.doubled {
            s.lines[RULES] += 1;
            self.write_rule(s, rule, false);
        } else {
            r.unsaid = true;
            self.over(s, RULES);
        }
    }

    /// `late`: marks the line as the one for when the service stops.
    fn write_rule(&self, s: &mut State, rule: &str, late: bool) {
        let Some(r) = s.rules.get_mut(rule) else {
            return;
        };
        let mut v = json!({
            "rule": rule,
            "questions": r.questions,
            "connections": r.connections,
            "sent": r.sent,
            "received": r.received,
            "unlisted_names": r.unlisted(),
        });
        if let (true, Some(m)) = (late, v.as_object_mut()) {
            m.insert("late".into(), true.into());
        }
        (r.changed, r.unsaid) = (false, false);
        self.stream.push_sure(self.stream.line("rule", &v));
    }

    /// The rules of which `which`.
    fn rules_that(s: &State, which: impl Fn(&Sums) -> bool) -> Vec<String> {
        let all = s.rules.iter().filter(|(_, r)| which(r));
        all.map(|(n, _)| n.clone()).collect()
    }

    /// The service stops: what doubled and is in no line gets the line kept for that.
    pub(crate) fn stopping(&self) {
        let mut s = self.lock();
        if !s.loaded || s.closed {
            return;
        }
        for r in Self::rules_that(&s, |r| r.unsaid && !r.late) {
            self.write_rule(&mut s, &r, true);
            if let Some(r) = s.rules.get_mut(&r) {
                r.late = true;
            }
        }
    }

    /// The sums that changed since their last line, for `load`, and how many they are. Without the
    /// first if the earlier ones could not be read: they are not to be replaced.
    pub(crate) fn save(&self) -> (Option<Vec<u8>>, u64) {
        let s = self.lock();
        let of = |(n, r): (&String, &Sums)| {
            json!([
                n,
                r.questions,
                r.connections,
                r.sent,
                r.received,
                r.unlisted()
            ])
        };
        let all: Vec<_> = s.rules.iter().filter(|(_, r)| r.changed).map(of).collect();
        let n = all.len() as u64;
        let text = || Value::from(all).to_string().into_bytes();
        ((n > 0 && s.loaded).then(text), n)
    }

    fn over(&self, s: &mut State, class: usize) {
        s.over[class] += 1;
        self.stream.count_lost(1);
        self.say_over(s, class);
    }

    fn say_over(&self, s: &mut State, class: usize) {
        if s.loaded && s.over[class] >= s.said_over[class].saturating_mul(8).max(1) {
            s.said_over[class] = s.over[class];
            let v = json!({"of": CLASSES[class], "count": s.over[class]});
            self.stream.push_sure(self.stream.line("over", &v));
        }
    }

    fn write(&self, s: &mut State, class: usize, key: u64, line: Vec<u8>) {
        if s.loaded {
            self.stream.push_sure(line);
        } else {
            s.pending.push((class, key, line));
        }
    }

    /// Rules of which no record says the sums as they are.
    pub(crate) fn changed(&self) -> u64 {
        self.lock().rules.values().filter(|r| r.changed).count() as u64
    }

    pub(crate) fn unread(&self, why: String) {
        self.lock().unread = Some(why);
    }

    pub(crate) fn why_unread(&self) -> Option<String> {
        self.lock().unread.clone()
    }

    pub(crate) fn is_loaded(&self) -> bool {
        self.lock().loaded
    }

    pub(crate) fn waiting(&self) -> u64 {
        self.lock().pending.len() as u64
    }

    /// Takes in what earlier runs wrote, in the stream and by `save`, and writes what is new to
    /// that.
    /// False if what was saved does not read; the sums go on from their last records then.
    pub(crate) fn load(&self, records: Vec<Value>, saved: Option<&[u8]>) -> bool {
        let mut old = State::default();
        for v in &records {
            let n = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
            let text = |k: &str| v.get(k).and_then(Value::as_str);
            match v.get("event").and_then(Value::as_str) {
                Some("first") => {
                    let verdict = match text("verdict") {
                        Some("allowed") => Verdict::Allowed,
                        _ => Verdict::Refused,
                    };
                    let c = class_of(verdict, text("kind"));
                    old.lines[c] += 1;
                    old.seen.insert(self.key(c, v));
                }
                Some("over") => {
                    if let Some(c) = CLASSES.iter().position(|c| text("of") == Some(c)) {
                        (old.over[c], old.said_over[c]) = (n("count"), n("count"));
                    }
                }
                Some("rule") => {
                    let rule = text("rule").unwrap_or(OTHER_RULES);
                    let late = v.get("late").is_some();
                    old.lines[RULES] += usize::from(!late);
                    let sums = Sums {
                        late: late || old.rules.get(rule).is_some_and(|r| r.late),
                        questions: n("questions"),
                        connections: n("connections"),
                        sent: n("sent"),
                        received: n("received"),
                        names_before: n("unlisted_names"),
                        said_sent: n("sent"),
                        said_names: n("unlisted_names"),
                        ..Sums::default()
                    };
                    old.rules.insert(rule.to_string(), sums);
                }
                _ => {}
            }
        }
        // a file from before the last line, if the service was killed since, has less than that
        type Saved = Vec<(String, u64, u64, u64, u64, u64)>;
        let saved = saved.map(serde_json::from_slice::<Saved>);
        let reads = !matches!(saved, Some(Err(_)));
        let saved = saved.and_then(Result::ok).unwrap_or_default();
        for (rule, questions, connections, sent, received, names) in saved {
            let r = self.sums(&mut old, &rule);
            let more = |now: &mut u64, saved: u64| {
                let more = saved > *now;
                *now = saved.max(*now);
                more
            };
            r.changed = [
                more(&mut r.questions, questions),
                more(&mut r.connections, connections),
                more(&mut r.sent, sent),
                more(&mut r.received, received),
                more(&mut r.names_before, names),
            ]
            .contains(&true);
            r.unsaid = r.due();
            if r.unsaid {
                (r.said_sent, r.said_names) = (r.sent, r.unlisted());
            }
        }
        let mut s = self.lock();
        if s.loaded {
            return reads;
        }
        old.closed = s.closed;
        let new = std::mem::replace(&mut *s, old);
        s.loaded = true;
        for (class, key, line) in new.pending {
            if s.seen.contains(&key) {
                continue;
            }
            if s.lines[class] < self.cap(class) {
                s.lines[class] += 1;
                s.seen.insert(key);
                self.stream.push_sure(line);
            } else {
                self.over(&mut s, class);
            }
        }
        for c in 0..CLASSES.len() {
            s.over[c] += new.over[c];
            self.say_over(&mut s, c);
        }
        for (rule, n) in new.rules {
            let r = self.sums(&mut s, &rule);
            r.questions += n.questions;
            r.connections += n.connections;
            r.sent += n.sent;
            r.received += n.received;
            r.names = n.names;
            r.changed = true;
            self.say_rule(&mut s, &rule);
        }
        if s.closed {
            self.finish(&mut s);
        }
        reads
    }

    /// The tenant is deleted. Its last sums are written now, or once the earlier ones are read.
    pub(crate) fn close(&self) {
        let mut s = self.lock();
        s.closed = true;
        if s.loaded {
            self.finish(&mut s);
        }
    }

    fn finish(&self, s: &mut State) {
        for r in Self::rules_that(s, |r| r.changed) {
            self.write_rule(s, &r, false);
        }
        *s = State {
            closed: true,
            loaded: true,
            done: true,
            ..State::default()
        };
    }

    pub(crate) fn is_done(&self) -> bool {
        self.lock().done
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_counted_roughly() {
        let h = RandomState::new();
        for n in [0u64, 1, 10, 100, 5000, 1_000_000] {
            let mut c = Names([0; 64]);
            (0..n).for_each(|i| (0..2).for_each(|_| c.add(h.hash_one(i))));
            let got = c.count() as f64;
            assert!((got - n as f64).abs() <= n as f64 * 0.6, "{n}: {got}");
        }
    }

    #[test]
    fn a_name_is_cut_by_its_length_as_json() {
        assert_eq!(cut("a.example"), ("a.example", false));
        assert_eq!(cut(&"a".repeat(256)), ("a".repeat(256).as_str(), false));
        assert_eq!(cut(&"a".repeat(257)), ("a".repeat(256).as_str(), true));
        assert_eq!(cut(&"\"".repeat(500)).0.len(), 128);
    }
}
