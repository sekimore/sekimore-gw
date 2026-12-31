//! What goes into the records (`sekimore_gw_records`) and how the API shows them.
//!
//! Text that comes from a tenant or from a document is cut to a length and to printable ASCII
//! before it is recorded, and what could be more than a name is left out: no path, no query
//! string, no header, no body.

use std::net::SocketAddrV4;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sekimore_gw_config::is_tenant_name;
use sekimore_gw_config::yaml::one_line;
use sekimore_gw_core::{HandlerKind, normalize_host};
use sekimore_gw_egress::judge::Kind as Way;
use sekimore_gw_handler::Refusal;
use sekimore_gw_net::netns;
use sekimore_gw_records::{Kind, Limits, Records, Stream, Target, Tenant, Verdict};
use serde_json::{Map, Value, json};

use crate::log::{info, warning};
use crate::manage::Refused;
use crate::serve::{State, TenantState};
use crate::way::Dest;

/// Characters of a name or a reason; a DNS name in text has up to 1012 (`\DDD` for each byte).
const MAX_TEXT: usize = 512;
/// Between two looks at the guards' counters.
const GUARD_EVERY: Duration = Duration::from_secs(10);
/// Between two looks at whether records are written.
const DISK_EVERY: Duration = Duration::from_millis(500);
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

/// The first record of each stream for this making of the tenant.
pub fn start(t: &Tenant, instance: Option<&str>) {
    for s in [&t.dns, &t.conn, &t.guard] {
        s.push(Kind::Done, "start", || json!({"instance": instance}));
    }
}

fn dns_target(verdict: Verdict, name: &str) -> Target<'_> {
    Target {
        verdict,
        kind: Some("dns"),
        name: Some(name),
        address: None,
        port: None,
    }
}

/// A question for an allowed name. If the gateway asks an upstream, it is recorded whatever
/// becomes of it: the name has left.
pub struct Question {
    streams: Tenant,
    name: String,
    rule: String,
    asked: bool,
    done: bool,
}

impl Question {
    pub fn new(streams: Tenant, name: &str, rule: Option<String>) -> Question {
        Question {
            streams,
            name: text(name),
            rule: rule.unwrap_or_default(),
            asked: false,
            done: false,
        }
    }

    /// Before it goes to an upstream.
    pub fn asking(&mut self) {
        self.asked = true;
        let first = &self.streams.first;
        first.see(dns_target(Verdict::Allowed, &self.name), Some(&self.rule));
        first.add(&self.rule, 1, 0, self.name.len() as u64, 0);
    }

    /// `private`: one of the answers is opened by an entry of `allow_private`.
    pub fn answered(mut self, rcode: u16, answers: &[String], private: bool, why: &str) {
        self.done = true;
        self.push(Some(rcode), answers, private, why);
    }

    /// It was for a connection, whose record says what became of it.
    pub fn of_connection(mut self) {
        self.done = true;
    }

    fn push(&self, rcode: Option<u16>, answers: &[String], private: bool, why: &str) {
        let kind = if self.asked {
            Kind::Done
        } else {
            Kind::Refused
        };
        // allowed names are asked for by address only
        let fields = || {
            let mut v = query(&self.name, 1, rcode, self.asked, answers, why);
            if private {
                v["private"] = true.into();
            }
            v
        };
        self.streams.dns.push(kind, "query", fields);
    }
}

impl Drop for Question {
    fn drop(&mut self) {
        if self.asked && !self.done {
            self.push(None, &[], false, CUT_OFF);
        }
    }
}

fn query(
    name: &str,
    qtype: u16,
    rcode: Option<u16>,
    forwarded: bool,
    answers: &[String],
    why: &str,
) -> Value {
    json!({
        "name": name,
        "type": qtype,
        "rcode": rcode,
        "forwarded": forwarded,
        // some names have hundreds
        "answers": answers.iter().take(16).collect::<Vec<_>>(),
        "answer_count": answers.len(),
        "reason": why,
    })
}

/// A question the gateway answers by itself. `refused`: because the name is not allowed.
pub fn not_forwarded(t: &Tenant, name: &str, qtype: u16, rcode: u16, refused: bool, why: &str) {
    let name = text(name);
    t.dns.push(Kind::Refused, "query", || {
        query(&name, qtype, Some(rcode), false, &[], why)
    });
    if refused {
        t.first.see(dns_target(Verdict::Refused, &name), None);
    }
}

const CUT_OFF: &str = "cut off: the tenant was stopped";

/// One connection of a tenant. It is recorded whatever becomes of it: one that is dropped before
/// a verdict, or in the middle, is recorded as that.
pub struct Conn {
    streams: Tenant,
    number: u64,
    t0: Instant,
    orig: Option<SocketAddrV4>,
    way: Option<Way>,
    /// What judges its requests
    handler: Option<HandlerKind>,
    /// As the client wrote it, until it is allowed
    name: Value,
    /// The one that allows it
    rule: String,
    to: Option<Dest>,
    state: ConnState,
}

enum ConnState {
    Open,
    /// The name is allowed: from here on something of it may have left
    Allowed,
    Passing,
    Done,
}

impl Conn {
    pub fn new(streams: Tenant, number: u64) -> Conn {
        Conn {
            streams,
            number,
            t0: Instant::now(),
            orig: None,
            way: None,
            handler: None,
            name: Value::Null,
            rule: String::new(),
            to: None,
            state: ConnState::Open,
        }
    }

    pub fn to(&mut self, orig: SocketAddrV4) {
        self.orig = Some(orig);
    }

    pub fn way(&mut self, w: Way) {
        self.way = Some(w);
    }

    pub fn handled(&mut self, by: HandlerKind) {
        self.handler = Some(by);
    }

    /// For the records of the requests in it. After `allowed`.
    pub fn requests(&self) -> Requests {
        let mut fields = self.fields();
        fields.remove("orig");
        fields.remove("kind");
        Requests {
            streams: self.streams.clone(),
            rule: self.rule.clone(),
            fields,
        }
    }

    /// Returns whether it is a host name at all.
    pub fn asked(&mut self, raw: &str) -> bool {
        self.name = asked(raw);
        normalize_host(raw).is_some()
    }

    fn kind(&self) -> Option<&'static str> {
        self.way.map(|w| match w {
            Way::Tls => "tls",
            Way::Http => "http",
            Way::NamedTcp => "tcp",
        })
    }

    fn see(&self, verdict: Verdict, rule: Option<&str>) {
        let name = self.name.as_str();
        let target = Target {
            verdict,
            kind: self.kind(),
            name,
            address: self.orig.filter(|_| name.is_none()).map(|o| *o.ip()),
            port: self.orig.map(|o| o.port()),
        };
        self.streams.first.see(target, rule);
    }

    fn fields(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("conn".into(), self.number.into());
        m.insert("orig".into(), self.orig.map(|o| o.to_string()).into());
        m.insert("kind".into(), self.kind().into());
        m.insert("name".into(), self.name.clone());
        if let Some(h) = self.handler {
            m.insert("handler".into(), h.name().into());
        }
        if let Some(to) = &self.to {
            put_dest(&mut m, to);
        }
        m
    }

    fn push(&self, kind: Kind, event: &str, why: &str) {
        self.streams.conn.push(kind, event, || {
            let mut m = self.fields();
            m.insert("reason".into(), text(why).into());
            m.into()
        });
    }

    /// Nothing of it left the gateway.
    pub fn deny(&mut self, why: &str) {
        self.state = ConnState::Done;
        self.see(Verdict::Refused, None);
        self.push(Kind::Refused, "deny", why);
    }

    /// More connections than a tenant may have. It is not looked at, so it is not among what the
    /// tenant was refused by name.
    pub fn no_room(&mut self) {
        self.state = ConnState::Done;
        self.push(Kind::Refused, "deny", "too many connections");
    }

    /// The name is allowed, by `rule`. Before it is resolved.
    pub fn allowed(&mut self, name: &str, rule: Option<String>) {
        self.state = ConnState::Allowed;
        self.name = text(name).into();
        self.rule = rule.unwrap_or_default();
        self.see(Verdict::Allowed, Some(&self.rule));
    }

    /// Before the first packet to the destination.
    pub fn connecting(&mut self, to: &Dest) {
        self.to = Some(to.clone());
        self.streams.first.add(&self.rule, 0, 1, 0, 0);
    }

    /// Allowed, and nothing came of it. Its name, or packets to its address, may have left.
    pub fn fail(&mut self, why: &str) {
        self.state = ConnState::Done;
        self.push(Kind::Done, "fail", why);
    }

    /// Before the first byte goes on.
    pub fn passes(&mut self) {
        self.state = ConnState::Passing;
        self.streams
            .conn
            .push(Kind::Done, "allow", || self.fields().into());
    }

    /// `bytes`: up and down.
    pub fn end(&mut self, bytes: Option<(u64, u64)>, why: &str) {
        self.state = ConnState::Done;
        if let Some((up, down)) = bytes {
            self.streams.first.add(&self.rule, 0, 0, up, down);
        }
        self.streams.conn.push(Kind::Done, "end", || {
            let ms = u64::try_from(self.t0.elapsed().as_millis()).unwrap_or(u64::MAX);
            let mut m = self.fields();
            m.insert("up".into(), bytes.map(|b| b.0).into());
            m.insert("down".into(), bytes.map(|b| b.1).into());
            m.insert("ms".into(), ms.into());
            m.insert("reason".into(), why.into());
            m.into()
        });
    }
}

/// The requests of a connection whose TLS is terminated: which operation, or why not. Never a
/// path, a query, a header or a body.
#[derive(Clone)]
pub struct Requests {
    streams: Tenant,
    rule: String,
    /// What says which connection it is
    fields: Map<String, Value>,
}

impl Requests {
    fn push(&self, kind: Kind, event: &str, key: &str, what: &str) {
        self.streams.conn.push(kind, event, || {
            let mut m = self.fields.clone();
            m.insert(key.into(), text(what).into());
            m.into()
        });
    }

    /// Permitted. Before the first packet to the destination.
    pub fn connecting(&self, to: &Dest, operation: &str, secret: Option<&str>) {
        self.streams.first.add(&self.rule, 0, 1, 0, 0);
        self.streams.conn.push(Kind::Done, "request", || {
            let mut m = self.fields.clone();
            m.insert("operation".into(), text(operation).into());
            put_dest(&mut m, to);
            if let Some(name) = secret {
                m.insert("secret".into(), name.into());
            }
            m.into()
        });
    }

    /// A request of the handler's own, for one of the zone's.
    pub fn sending(&self, operation: &str, host: &str, subject: Option<&str>) -> Sending {
        let mut fields = self.fields.clone();
        fields.insert("operation".into(), text(operation).into());
        fields.insert("host".into(), text(host).into());
        fields.insert("subject".into(), subject.map(text).into());
        Sending {
            streams: self.streams.clone(),
            fields,
            operation: text(operation),
            t0: Instant::now(),
            left: AtomicBool::new(false),
        }
    }

    /// The handler wrote the answer to the zone itself.
    pub fn answered(&self, operation: &str, status: u16, down: u64) {
        self.streams.conn.push(Kind::Done, "request answered", || {
            let mut m = self.fields.clone();
            m.insert("operation".into(), text(operation).into());
            m.insert("status".into(), status.into());
            m.insert("down".into(), down.into());
            m.into()
        });
    }

    /// Not permitted. If the handler said so in the middle of the body, a part of it has left:
    /// then a `request` is before this.
    pub fn refuse(&self, r: &Refusal) {
        self.streams
            .conn
            .push(Kind::Refused, "request refused", || {
                let mut m = self.fields.clone();
                m.insert("reason".into(), text(&r.why).into());
                let asked = r.asked.iter().flat_map(|a| a.fields());
                m.extend(asked.map(|(k, v)| (k.into(), text(v).into())));
                m.into()
            });
    }

    /// Permitted, and there is no response.
    pub fn fail(&self, why: &str) {
        self.push(Kind::Done, "request failed", "reason", why);
    }
}

/// Where a connection goes; through an upstream proxy it is a name.
fn put_dest(m: &mut Map<String, Value>, to: &Dest) {
    m.insert("to".into(), to.to_string().into());
    if to.private {
        m.insert("private".into(), true.into());
    }
    if to.proxied {
        m.insert("via".into(), "upstream proxy".into());
        // where it goes to is for the proxy to look up, whatever the gateway's DNS said
        let known = match to.ip {
            Some(_) => "looked up again by the proxy",
            None => "not checked",
        };
        m.insert("address".into(), known.into());
    }
}

/// A request of a handler's own. Never its path, a header or a part of a body.
pub struct Sending {
    streams: Tenant,
    fields: Map<String, Value>,
    operation: String,
    t0: Instant,
    /// Whether something of it may have left
    left: AtomicBool,
}

impl Sending {
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// The name of the secret it gets.
    pub fn secret(&mut self, name: Option<&str>) {
        if let Some(name) = name {
            self.fields.insert("secret".into(), name.into());
        }
    }

    /// Before the first packet.
    pub fn connecting(&self, to: &Dest, rule: &str) {
        self.left.store(true, Ordering::Relaxed);
        self.streams.first.add(rule, 0, 1, 0, 0);
        self.streams.conn.push(Kind::Done, "send", || {
            let mut m = self.fields.clone();
            put_dest(&mut m, to);
            m.into()
        });
    }

    /// `why` it did not come to its end, if so.
    pub fn end(&self, status: Option<u16>, up: u64, down: u64, why: Option<&str>) {
        let kind = match self.left.load(Ordering::Relaxed) {
            true => Kind::Done,
            false => Kind::Refused,
        };
        self.streams.conn.push(kind, "sent", || {
            let ms = u64::try_from(self.t0.elapsed().as_millis()).unwrap_or(u64::MAX);
            let mut m = self.fields.clone();
            m.insert("status".into(), status.into());
            m.insert("up".into(), up.into());
            m.insert("down".into(), down.into());
            m.insert("ms".into(), ms.into());
            m.insert("reason".into(), why.map(text).into());
            m.into()
        });
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        match self.state {
            ConnState::Open => self.deny("cut off before a verdict: the tenant was stopped"),
            ConnState::Allowed => self.fail(CUT_OFF),
            ConnState::Passing => self.end(None, CUT_OFF),
            ConnState::Done => {}
        }
    }
}

pub fn say_notes(r: &Records) {
    for n in r.notes() {
        warning!("records: {}", one_line(&n));
    }
}

/// Says in the log when records begin not to be written, and when they are again: what is lost
/// meanwhile is known in memory only.
pub async fn watch_disk(state: Arc<State>) {
    let mut failing = None;
    loop {
        say_notes(&state.records);
        let h = state.records.health();
        match (&h.error, failing) {
            (Some(e), None) => {
                warning!("records failing: {}", one_line(e));
                failing = Some(h.lost);
            }
            (None, Some(before)) => {
                info!(
                    "records work again; lost meanwhile: {}",
                    h.lost.saturating_sub(before)
                );
                failing = None;
            }
            _ => {}
        }
        tokio::time::sleep(DISK_EVERY).await;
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
                for k in [
                    "instance",
                    "revision",
                    "project",
                    "trusted",
                    "approval_id",
                    "key",
                ] {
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
        "tenant": l.tenant,
        "stream": l.stream,
        "live": l.live,
        "deleted": l.deleted,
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
        // by the tenant's name: the last one of that name
        let last = source.strip_prefix("tenant/").and_then(|n| r.source_of(n));
        let source = last.as_deref().unwrap_or(source);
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
    let after = after.unwrap_or(0);
    if after > l.newest {
        return Err(match &l.error {
            Some(e) => Refused(503, format!("not readable now: {e}")),
            None => Refused(
                409,
                format!(
                    "after is beyond the newest record, {}: what was read before is not of this stream",
                    l.newest
                ),
            ),
        });
    }
    let (r, source, stream) = (r.clone(), l.source.clone(), l.stream);
    let page = tokio::task::spawn_blocking(move || r.read(&source, stream, after, limit as usize))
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
pub fn test_streams() -> Tenant {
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
    r.tenant("a")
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
                "tenant a: the token is not its present one",
                "tenant a: the token is not its present one",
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
