//! What goes into the records (`sekimore_gw_records`) and how the API shows them.
//!
//! Text that comes from a tenant or from a document is cut to a length and to printable ASCII
//! before it is recorded, and what could be more than a name is left out: no path, no query
//! string, no header, no body.

use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sekimore_gw_config::is_tenant_name;
use sekimore_gw_config::yaml::one_line;
use sekimore_gw_core::normalize_host;
use sekimore_gw_egress::judge::Kind as Way;
use sekimore_gw_net::netns;
use sekimore_gw_records::{Kind, Limits, Records, Stream};
use serde_json::{Map, Value, json};

use crate::log::warning;
use crate::manage::Refused;
use crate::serve::{State, TenantState};

/// Characters of a name or a reason; a DNS name in text has up to 1012 (`\DDD` for each byte).
const MAX_TEXT: usize = 512;
/// Between two looks at the guards' counters.
const GUARD_EVERY: Duration = Duration::from_secs(10);
/// Pages read at once.
pub const PLACES: usize = 4;
pub const PATH: &str = "/v1/records";

pub fn open(c: &sekimore_gw_config::Records) -> std::io::Result<Records> {
    let clock = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    };
    let limits = Limits {
        stream: c.stream_mib << 20,
        total: c.total_mib << 20,
        tenants: sekimore_gw_config::MAX_TENANTS as u64,
        ..Limits::default()
    };
    Records::open(c.dir.clone(), limits, Arc::new(clock))
}

/// One line of printable ASCII, not longer than `MAX_TEXT`.
pub fn text(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let n = if (' '..='~').contains(&c) {
            c.to_string()
        } else {
            c.escape_unicode().to_string()
        };
        if out.len() + n.len() > MAX_TEXT - 3 {
            out.push_str("...");
            break;
        }
        out.push_str(&n);
    }
    out
}

/// The name a client asked for. Where a name belongs a client can write anything; what has a
/// character that begins a path, a query or a password is not shown.
fn asked(raw: &str) -> Value {
    let more = |c: char| c.is_whitespace() || "/?#@&=;".contains(c);
    if raw.contains(more) {
        return Value::Null;
    }
    // so that an escape the client wrote does not look like one of ours
    Value::from(text(&raw.replace('\\', "\\u{5c}")))
}

/// The streams of one tenant.
#[derive(Clone)]
pub struct Streams {
    pub dns: Arc<Stream>,
    pub conn: Arc<Stream>,
    pub guard: Arc<Stream>,
}

impl Streams {
    pub fn of(r: &Records, tenant: &str) -> Streams {
        let [dns, conn, guard] = r.tenant(tenant);
        Streams { dns, conn, guard }
    }

    /// The first record of each stream for this making of the tenant.
    pub fn start(&self, instance: Option<&str>) {
        for s in [&self.dns, &self.conn, &self.guard] {
            s.push(Kind::Done, "start", || json!({"instance": instance}));
        }
    }
}

/// One connection of a tenant. It is recorded whatever becomes of it: one that is dropped before
/// a verdict, or in the middle, is recorded as that.
pub struct Conn {
    stream: Arc<Stream>,
    number: u64,
    t0: Instant,
    orig: Option<SocketAddrV4>,
    way: Option<Way>,
    /// As the client wrote it
    name: Value,
    state: ConnState,
}

enum ConnState {
    Open,
    Passing,
    Done,
}

impl Conn {
    pub fn new(stream: Arc<Stream>, number: u64) -> Conn {
        Conn {
            stream,
            number,
            t0: Instant::now(),
            orig: None,
            way: None,
            name: Value::Null,
            state: ConnState::Open,
        }
    }

    pub fn to(&mut self, orig: SocketAddrV4) {
        self.orig = Some(orig);
    }

    pub fn way(&mut self, w: Way) {
        self.way = Some(w);
    }

    /// Returns whether it is a host name at all.
    pub fn asked(&mut self, raw: &str) -> bool {
        self.name = asked(raw);
        normalize_host(raw).is_some()
    }

    fn fields(&self) -> Map<String, Value> {
        let way = self.way.map(|w| match w {
            Way::Tls => "tls",
            Way::Http => "http",
            Way::NamedTcp => "tcp",
        });
        let mut m = Map::new();
        m.insert("conn".into(), self.number.into());
        m.insert("orig".into(), self.orig.map(|o| o.to_string()).into());
        m.insert("kind".into(), way.into());
        m
    }

    pub fn deny(&mut self, why: &str) {
        self.state = ConnState::Done;
        self.stream.push(Kind::Refused, "deny", || {
            let mut m = self.fields();
            m.insert("name".into(), self.name.clone());
            m.insert("reason".into(), text(why).into());
            m.into()
        });
    }

    /// Before the first byte goes on.
    pub fn allow(&mut self, name: &str, to: SocketAddrV4) {
        self.state = ConnState::Passing;
        self.stream.push(Kind::Done, "allow", || {
            let mut m = self.fields();
            m.insert("name".into(), text(name).into());
            m.insert("to".into(), to.to_string().into());
            m.into()
        });
    }

    pub fn end(&mut self, up: Option<u64>, down: Option<u64>, why: &str) {
        self.state = ConnState::Done;
        self.stream.push(Kind::Done, "end", || {
            let ms = u64::try_from(self.t0.elapsed().as_millis()).unwrap_or(u64::MAX);
            json!({"conn": self.number, "up": up, "down": down, "ms": ms, "reason": why})
        });
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        match self.state {
            ConnState::Open => self.deny("cut off before a verdict: the tenant was stopped"),
            ConnState::Passing => self.end(None, None, "cut off: the tenant was stopped"),
            ConnState::Done => {}
        }
    }
}

/// The counters of the guard that count what it drops.
fn drops(all: Vec<(String, u64)>) -> Map<String, Value> {
    all.into_iter()
        .filter(|(n, v)| *v > 0 && n != "arp_ok" && n != "ip_ok")
        .map(|(n, v)| (n, v.into()))
        .collect()
}

/// Records what the guard dropped since the last look. `seen`: what the counters were then.
pub fn guard_drops(s: &Stream, seen: &mut Map<String, Value>, now: Vec<(String, u64)>) {
    let now = drops(now);
    let new: Map<String, Value> = now
        .iter()
        .filter_map(|(n, v)| {
            let (v, before) = (
                v.as_u64()?,
                seen.get(n).and_then(Value::as_u64).unwrap_or(0),
            );
            // lower than before: they were set up again
            let d = v.checked_sub(before).unwrap_or(v);
            (d > 0).then(|| (n.clone(), d.into()))
        })
        .collect();
    *seen = now;
    if !new.is_empty() {
        s.push(Kind::Refused, "drops", || json!({"packets": new}));
    }
}

/// What an earlier run of the service left in the counters. It may have recorded a part.
pub fn guard_left(s: &Stream, counters: Vec<(String, u64)>) {
    let left = drops(counters);
    if !left.is_empty() {
        s.push(Kind::Refused, "left", || json!({"packets": left}));
    }
}

/// Looks at the guards' counters now and then. Runs until the service ends.
pub async fn watch_guards(state: Arc<State>) {
    loop {
        tokio::time::sleep(GUARD_EVERY).await;
        let up: Vec<_> = state
            .lock_tenants()
            .values()
            .filter_map(|t| match t {
                TenantState::Up(rt) => Some(rt.clone()),
                _ => None,
            })
            .collect();
        for rt in up {
            rt.look_at_guard().await;
        }
    }
}

pub async fn counters(ns: String) -> Option<Vec<(String, u64)>> {
    tokio::task::spawn_blocking(move || netns::netns_exists(&ns).then(|| netns::counters(&ns)))
        .await
        .ok()??
        .ok()
}

/// Something done to a tenant, or refused. `error` is not recorded when it can quote what was
/// sent: of 400 and 422 only what it is about.
pub fn done(r: &Records, by: &str, op: &str, tenant: &str, answer: &Result<(u16, Value), Refused>) {
    let kind = if answer.is_ok() {
        Kind::Done
    } else {
        Kind::Refused
    };
    r.manage().push(kind, op, || {
        let mut m = Map::new();
        m.insert("by".into(), by.into());
        let name = is_tenant_name(tenant).then_some(tenant);
        m.insert("tenant".into(), name.into());
        match answer {
            Ok((code, v)) => {
                m.insert("ok".into(), true.into());
                m.insert("code".into(), (*code).into());
                for k in ["instance", "revision", "project", "trusted"] {
                    if let Some(v) = v.get(k).filter(|v| !v.is_null()) {
                        m.insert(k.into(), v.clone());
                    }
                }
            }
            Err(Refused(code, why)) => {
                m.insert("ok".into(), false.into());
                m.insert("code".into(), (*code).into());
                m.insert("error".into(), reason(*code, why).into());
            }
        }
        m.into()
    });
}

fn reason(code: u16, why: &str) -> String {
    if code != 400 && code != 422 {
        return text(&one_line(&why));
    }
    let about = why.split(':').next().unwrap_or_default();
    match about {
        "config" | "settings" | "body" | "config_base64" | "settings_base64" => {
            format!("{about} refused")
        }
        _ => "refused".into(),
    }
}

/// `records` of the status.
pub fn status(r: &Records, c: &sekimore_gw_config::Records) -> Value {
    let h = r.health();
    json!({
        "state": if h.error.is_none() { "ok" } else { "failing" },
        "error": h.error.map(|e| one_line(&e)),
        "lost": h.lost,
        "bytes": h.bytes,
        "limit": c.total_mib << 20,
    })
}

fn row(l: &sekimore_gw_records::Listed) -> Map<String, Value> {
    let some = l.oldest <= l.newest;
    let v = json!({
        "source": l.source,
        "stream": l.stream,
        "live": l.live,
        "oldest": some.then_some(l.oldest),
        "newest": some.then_some(l.newest),
        "bytes": l.bytes,
        "limit": l.limit,
        "lost": l.lost,
        "error": l.error.as_deref().map(|e| one_line(&e)),
    });
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// `GET /v1/records...`. `rest` is what follows, with the query.
pub async fn get(r: &Records, rest: &str) -> Result<Value, Refused> {
    let refuse = |code: u16, why: &str| Err(Refused(code, why.to_string()));
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    let all = r.list();
    if path.is_empty() {
        if query.is_some() {
            return refuse(400, "the list of streams has no parameters");
        }
        let rows: Vec<_> = all.iter().map(row).collect();
        return Ok(json!({"streams": rows}));
    }
    let named = path.strip_prefix('/').and_then(|p| p.rsplit_once('/'));
    let Some(l) = named.and_then(|(source, stream)| {
        all.iter()
            .find(|l| l.source == source && l.stream == stream)
    }) else {
        return refuse(404, "no such stream");
    };
    let (mut after, mut limit) = (None, None);
    for p in query.into_iter().flat_map(|q| q.split('&')) {
        let slot = match p.split_once('=') {
            Some(("after", v)) if after.is_none() => (&mut after, v),
            Some(("limit", v)) if limit.is_none() => (&mut limit, v),
            _ => return refuse(400, "the parameters are after and limit, once each"),
        };
        let digits = slot.1.bytes().all(|b| b.is_ascii_digit());
        *slot.0 = slot.1.parse::<u64>().ok().filter(|_| digits);
        if slot.0.is_none() {
            return refuse(400, "after and limit are whole numbers");
        }
    }
    let limit = limit.unwrap_or(100);
    if !(1..=sekimore_gw_records::MAX_PAGE as u64).contains(&limit) {
        return Err(Refused(
            400,
            format!("limit is 1 to {}", sekimore_gw_records::MAX_PAGE),
        ));
    }
    let (r, source, stream) = (r.clone(), l.source.clone(), l.stream);
    let page = tokio::task::spawn_blocking(move || {
        r.read(&source, stream, after.unwrap_or(0), limit as usize)
    })
    .await
    .map_err(|e| Refused(500, format!("reading: {e}")))?;
    match page {
        None => refuse(404, "no such stream"),
        Some(Err(e)) => {
            warning!("records {}/{stream}: {e}", l.source);
            Err(Refused(500, format!("reading: {e}")))
        }
        Some(Ok(p)) => {
            let mut m = row(l);
            m.insert("records".into(), p.records.into());
            m.insert("next".into(), p.next.into());
            m.insert("damaged".into(), p.damaged.into());
            Ok(m.into())
        }
    }
}

#[cfg(test)]
pub fn test_streams() -> Streams {
    static R: std::sync::OnceLock<Records> = std::sync::OnceLock::new();
    #[allow(clippy::unwrap_used)]
    let r = R.get_or_init(|| {
        // no disk: nothing is written
        let dir = "/dev/null/records".into();
        open(&sekimore_gw_config::Records {
            dir,
            stream_mib: 8,
            total_mib: 512,
        })
        .unwrap()
    });
    Streams::of(r, "a")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn only_a_name_is_shown_as_one() {
        assert_eq!(asked("PyPI.org"), "PyPI.org");
        assert_eq!(asked("a\u{1b}[2J\u{202e}\n"), Value::Null);
        assert_eq!(asked("a\u{1b}[2J\u{202e}"), "a\\u{1b}[2J\\u{202e}");
        assert_eq!(asked("a\\u{202e}"), "a\\u{5c}u{202e}");
        for no in ["a/b", "a?token=x", "user:pw@a", "a b", "a#b", "token=1"] {
            assert_eq!(asked(no), Value::Null, "{no}");
        }
        let long = asked(&"\u{202e}".repeat(9000));
        assert!(
            long.as_str().unwrap().len() <= MAX_TEXT && long.as_str().unwrap().ends_with("...")
        );
    }

    #[test]
    fn a_refused_document_is_not_quoted() {
        for (code, why, want) in [
            (
                422,
                "config: unknown key \"hunter2\"; nothing applied",
                "config refused",
            ),
            (422, "settings: hunter2", "settings refused"),
            (400, "body: unknown field `hunter2`", "body refused"),
            (400, "hunter2: x", "refused"),
            (
                409,
                "tenant a has revision 2 in force",
                "tenant a has revision 2 in force",
            ),
        ] {
            assert_eq!(reason(code, why), want);
        }
    }

    #[test]
    fn guard_records_are_what_is_new() {
        let s = test_streams();
        let c = |bad: u64| {
            vec![
                ("ip_ok".to_string(), 9),
                ("mac_bad".to_string(), bad),
                ("other".to_string(), 0),
            ]
        };
        let mut seen = Map::new();
        guard_drops(&s.guard, &mut seen, c(3));
        assert_eq!(seen, *json!({"mac_bad": 3}).as_object().unwrap());
        guard_drops(&s.guard, &mut seen, c(3));
        guard_drops(&s.guard, &mut seen, c(5));
        // set up again
        guard_drops(&s.guard, &mut seen, c(1));
        assert_eq!(seen["mac_bad"], 1);
    }
}
