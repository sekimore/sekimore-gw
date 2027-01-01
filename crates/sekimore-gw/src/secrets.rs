//! The secrets of a tenant's rules: asked for by name when a request needs one (`events`), kept
//! in memory only, written into the request as the last step, and taken out of the response.
//!
//! The values belong to the rules they were asked for under. When other rules replace those, or
//! the tenant stops, they go with them and are overwritten.
//!
//! No copy gets to a swap device or into a core dump (`Memory`), and memory is overwritten when it
//! is freed (`wipe`), so none stays in the buffers of TLS and HTTP.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use sekimore_gw_config::secrets::{As, Binding};
use zeroize::Zeroizing;

use crate::events::{By, Events, No, Question};
use crate::log::info;
use crate::scan::Scan;

/// After no answer: this long the same is said again without asking.
const ASK_PAUSE: Duration = Duration::from_secs(2);
/// After the host said that there is none. `forget` ends it.
const NONE_PAUSE: Duration = Duration::from_secs(30);
/// How often one request asks again because it was told to forget meanwhile.
const ASKS: usize = 3;
/// A server can say 401 to any value: this long after the last time, it is not a reason to ask.
const REJECT_PAUSE: Duration = Duration::from_secs(30);
/// Shorter than that, it would be found in texts that have nothing to do with it.
const MIN_LEN: usize = crate::scan::MIN_FORM;
const MAX_LEN: usize = 8192;
/// What the handler of a forge has for the user of git.
const FORGE_USER: &str = "x-access-token";
const MASK: &[u8] = b"[redacted by the gateway]";

/// Overwritten when dropped; never shown.
pub struct Secret(Zeroizing<Vec<u8>>);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret")
    }
}

impl Secret {
    pub fn new(v: Vec<u8>) -> Result<Secret, &'static str> {
        let v = Zeroizing::new(v);
        Secret::check(&v)?;
        Ok(Secret(v))
    }

    pub fn check(v: &[u8]) -> Result<(), &'static str> {
        // these are how other bytes are written in URLs, JSON and HTML (see `scan`)
        let ok = |b: &u8| b.is_ascii_graphic() && !matches!(b, b'%' | b'\\' | b'"' | b'&');
        if !(MIN_LEN..=MAX_LEN).contains(&v.len()) || !v.iter().all(ok) {
            return Err("a secret is 12 to 8192 visible ASCII characters without % \\ \" &");
        }
        Ok(())
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A value, and what must not come back of it.
pub struct Known {
    secret: Secret,
    scan: Scan,
}

impl fmt::Debug for Known {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.secret.fmt(f)
    }
}

impl Known {
    pub fn new(secret: Secret, how: &[&As]) -> Known {
        let v = secret.bytes();
        let mut forms = vec![Zeroizing::new(v.to_vec())];
        let mut add = |s: &str| forms.push(Zeroizing::new(s.as_bytes().to_vec()));
        for h in how {
            match h {
                As::Basic(user) => add(&basic(user, v)),
                As::Forge => add(&basic(FORGE_USER, v)),
                As::Bearer | As::Header(_) => {}
            }
        }
        add(&Zeroizing::new(
            v.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        ));
        for before in 0..3 {
            // what stands before shifts the letters; the first and the last ones depend on what
            // is around it, and the rest is the same wherever it is
            let bytes = Zeroizing::new([&[0, 0][..before], v].concat());
            let (from, to) = ((before * 8).div_ceil(6), bytes.len() * 8 / 6);
            for e in [
                STANDARD_NO_PAD.encode(&*bytes),
                URL_SAFE_NO_PAD.encode(&*bytes),
            ] {
                let e = Zeroizing::new(e);
                add(e.get(from..to).unwrap_or_default());
            }
        }
        Known {
            scan: Scan::new(forms),
            secret,
        }
    }

    /// The value itself, to be written into a request.
    pub fn value(&self) -> &[u8] {
        self.secret.bytes()
    }

    /// Moves `text` to the result, masked. Until the `end`, as much as the longest form can take
    /// stays, whatever it says: see `scan`.
    pub fn clean(&self, text: &mut Vec<u8>, end: bool) -> Vec<u8> {
        self.scan.clean(text, end, MASK)
    }

    /// Masks it in the headers of a response, also in the names.
    pub fn clean_headers(&self, h: &mut HeaderMap) {
        let all = std::mem::take(h);
        let mut name = None;
        for (n, v) in all {
            // None: one more of the last name
            name = n.or(name);
            let Some(n) = &name else { continue };
            let (mut text, mut as_text) = (v.as_bytes().to_vec(), n.as_str().as_bytes().to_vec());
            // header names are in lower case here, and a value is found as it is
            if self.clean(&mut as_text, true) != n.as_str().as_bytes() {
                continue;
            }
            if let Ok(v) = HeaderValue::from_bytes(&self.clean(&mut text, true)) {
                h.append(n.clone(), v);
            }
        }
    }

    /// Writes it into a request that is about to be sent, in place of what the zone wrote there.
    pub fn add(&self, how: &As, h: &mut HeaderMap) -> Result<(), &'static str> {
        h.remove(header::AUTHORIZATION);
        let v = self.secret.bytes();
        let (name, text) = match how {
            As::Bearer => (
                header::AUTHORIZATION,
                Zeroizing::new([b"Bearer ", v].concat()),
            ),
            As::Basic(user) => (
                header::AUTHORIZATION,
                Zeroizing::new([b"Basic ", basic(user, v).as_bytes()].concat()),
            ),
            // that handler says itself how, for each request it sends
            As::Forge => return Err("only the handler of a forge may send this"),
            As::Header(name) => (
                name.parse::<HeaderName>().map_err(|_| "bad header name")?,
                Zeroizing::new(v.to_vec()),
            ),
        };
        let mut value = HeaderValue::from_bytes(&text).map_err(|_| "bad header value")?;
        value.set_sensitive(true);
        h.insert(name, value);
        // the response has to be readable here, and not in pieces the zone chose
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        h.remove(header::RANGE);
        h.remove(header::IF_RANGE);
        Ok(())
    }
}

fn basic(user: &str, v: &[u8]) -> Zeroizing<String> {
    let both = Zeroizing::new([user.as_bytes(), b":", v].concat());
    Zeroizing::new(STANDARD.encode(&*both))
}

#[derive(Default)]
struct Slot {
    state: Mutex<SlotState>,
    /// Held while the host is asked: the others wait for the same answer
    asking: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct SlotState {
    kept: Option<Arc<Known>>,
    /// Until when not to ask again, and why there is none
    failed: Option<(Instant, No)>,
    /// The last time a 401 made the gateway let go of a value
    rejected: Option<Instant>,
    /// Whether the next question is because of that
    say_rejected: bool,
    /// How often it was told to forget the value
    forgotten: u64,
}

impl Slot {
    fn lock(&self) -> MutexGuard<'_, SlotState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn known(&self) -> Option<Result<Arc<Known>, No>> {
        let s = self.lock();
        if let Some(k) = &s.kept {
            return Some(Ok(k.clone()));
        }
        let (until, why) = s.failed.as_ref()?;
        (Instant::now() < *until).then(|| Err(why.clone()))
    }
}

/// The secrets of one set of rules.
#[derive(Default)]
pub struct Secrets {
    bindings: Vec<Binding>,
    slots: HashMap<String, Arc<Slot>>,
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.bindings.fmt(f)
    }
}

impl Secrets {
    pub fn new(bindings: Vec<Binding>) -> Secrets {
        let slots = bindings.iter().map(|b| (b.name.clone(), Arc::default()));
        Secrets {
            slots: slots.collect(),
            bindings,
        }
    }

    pub fn bindings(&self) -> &[Binding] {
        &self.bindings
    }

    pub fn for_host(&self, host: &str) -> Option<&Binding> {
        self.bindings.iter().find(|b| b.host == host)
    }

    pub fn is_kept(&self, name: &str) -> bool {
        self.slots
            .get(name)
            .is_some_and(|s| s.lock().kept.is_some())
    }

    /// The value of a secret these rules have. Many that want it at once ask once, and the
    /// question goes on when the one that began it is gone. `withdrawn` is done when these rules
    /// are no longer in force.
    pub async fn get(
        &self,
        q: Question,
        events: Arc<Events>,
        withdrawn: impl Future<Output = ()> + Send + 'static,
    ) -> Result<Arc<Known>, No> {
        let Some(slot) = self.slots.get(&q.name).cloned() else {
            return Err("not in the rules".to_string().into());
        };
        if let Some(k) = slot.known() {
            return k;
        }
        let how: Vec<As> = self
            .bindings
            .iter()
            .filter(|b| b.name == q.name)
            .map(|b| b.r#as.clone())
            .collect();
        let asking = async move {
            let _turn = slot.asking.lock().await;
            if let Some(k) = slot.known() {
                return k;
            }
            tokio::pin!(withdrawn);
            for _ in 0..ASKS {
                let (forgotten, rejected) = {
                    let s = slot.lock();
                    (s.forgotten, s.say_rejected)
                };
                let q = Question {
                    rejected,
                    ..q.clone()
                };
                let got = tokio::select! {
                    biased;
                    () = &mut withdrawn => Err(No::from("the rules changed meanwhile".to_string())),
                    v = events.ask(&q) => v,
                };
                let what = got
                    .as_ref()
                    .map_or_else(|no| no.why.as_str(), |_| "answered");
                info!("secret tenant={} name={}: {what}", q.tenant, q.name);
                let mut s = slot.lock();
                // told to forget it in between: this may be the old one
                if s.forgotten != forgotten {
                    continue;
                }
                return match got {
                    Ok(v) => {
                        let k = Arc::new(Known::new(v, &how.iter().collect::<Vec<_>>()));
                        s.kept = Some(k.clone());
                        s.failed = None;
                        s.say_rejected = false;
                        Ok(k)
                    }
                    Err(no) => {
                        let pause = match no.by {
                            By::Host(_) => NONE_PAUSE,
                            _ => ASK_PAUSE,
                        };
                        s.failed = Some((Instant::now() + pause, no.clone()));
                        Err(no)
                    }
                };
            }
            Err("it changes on the host all the time".to_string().into())
        };
        let done = tokio::spawn(asking).await;
        done.unwrap_or_else(|_| Err("asking the host failed".to_string().into()))
    }

    /// The server said 401 to this value: the next request asks for it again, but not each time.
    pub fn rejected(&self, name: &str, value: &Arc<Known>) {
        let Some(slot) = self.slots.get(name) else {
            return;
        };
        let mut s = slot.lock();
        let same = s.kept.as_ref().is_some_and(|k| Arc::ptr_eq(k, value));
        if same && s.rejected.is_none_or(|at| at.elapsed() >= REJECT_PAUSE) {
            s.kept = None;
            s.rejected = Some(Instant::now());
            s.say_rejected = true;
        }
    }

    /// There is another value now: the next request asks. Whether these rules have the name.
    pub fn forget(&self, name: &str) -> bool {
        let Some(slot) = self.slots.get(name) else {
            return false;
        };
        let mut s = slot.lock();
        let forgotten = s.forgotten + 1;
        *s = SlotState {
            forgotten,
            ..SlotState::default()
        };
        true
    }
}

/// Whether values can be in the memory of this process: it must not get into a core dump or a swap
/// device.
pub struct Memory {
    core: Result<(), String>,
    locked: Mutex<Result<bool, String>>,
}

impl Memory {
    /// Switches core dumps off, and looks whether memory could be locked now if it has to be. To
    /// be called before there are values.
    pub fn new() -> Memory {
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: a valid struct for the time of the call; the other one takes no pointers.
        let off = unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &none) == 0
                && libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
        };
        Memory {
            core: match off {
                true => Ok(()),
                false => Err(failed("core dumps cannot be switched off")),
            },
            locked: Mutex::new(match has_swap() {
                true => may_lock().map(|()| false),
                false => Ok(false),
            }),
        }
    }

    /// For values that are no secrets: who runs the tests may not be allowed to lock memory.
    #[cfg(test)]
    pub fn for_test() -> Memory {
        Memory {
            core: Ok(()),
            locked: Mutex::new(Ok(true)),
        }
    }

    /// To be asked before each use of a value. If there is a swap device by now, all memory is
    /// locked from here on. Not before: the kernel takes no pages back from locked memory, so the
    /// service then keeps what it once needed.
    pub fn ready(&self) -> Result<(), String> {
        self.core.clone()?;
        let mut locked = self.locked.lock().unwrap_or_else(|p| p.into_inner());
        if *locked == Ok(true) {
            return Ok(());
        }
        *locked = match has_swap() {
            true => may_lock().and_then(|()| lock_all()).map(|()| true),
            false => Ok(false),
        };
        locked.clone().map(|_| ())
    }

    /// Why there can be none, as far as it is known.
    pub fn error(&self) -> Option<String> {
        let locked = self.locked.lock().unwrap_or_else(|p| p.into_inner());
        self.core.clone().err().or(locked.clone().err())
    }
}

/// What cannot be read counts as swap.
fn has_swap() -> bool {
    let all = std::fs::read_to_string("/proc/swaps");
    !all.is_ok_and(|s| s.lines().count() == 1)
}

const NO_LOCK: &str = "there is a swap device, and memory cannot be locked: turn swap off, or start the service by its systemd unit (LimitMEMLOCK=infinity)";

fn failed(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

/// With a limit, locking all of it would later make memory run out.
fn may_lock() -> Result<(), String> {
    let all = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let mut now = all;
    // SAFETY: valid structs for the time of the calls.
    let unlimited = unsafe {
        libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut now) == 0
            && (now.rlim_cur == libc::RLIM_INFINITY
                || libc::setrlimit(libc::RLIMIT_MEMLOCK, &all) == 0)
    };
    match unlimited {
        true => Ok(()),
        false => Err(NO_LOCK.into()),
    }
}

/// Also what is allocated later.
fn lock_all() -> Result<(), String> {
    // ONFAULT: only pages that are used count, not all that is mapped
    let how = libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT;
    // SAFETY: takes no pointers.
    match unsafe { libc::mlockall(how) } {
        0 => Ok(()),
        _ => Err(failed(NO_LOCK)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const V: &str = "tok_A/b+c-9~z?>x";

    fn known(how: &As) -> Known {
        Known::new(Secret::new(V.into()).unwrap(), &[how])
    }

    fn cleaned(k: &Known, text: &str) -> String {
        String::from_utf8(k.clean(&mut text.as_bytes().to_vec(), true)).unwrap()
    }

    #[test]
    fn it_does_not_come_back_in_any_of_its_forms() {
        let k = known(&As::Basic("me".into()));
        let mask = std::str::from_utf8(MASK).unwrap();
        let all: String = V.bytes().map(|b| format!("%{b:02x}")).collect();
        let json: String = V.bytes().map(|b| format!("\\u{b:04X}")).collect();
        for echo in [
            V.to_string(),
            V.replace('/', "%2F").replace('+', "%2B"),
            V.replace('/', "%2f").replace('_', "%5F"),
            V.replace('/', "\\/").replace('>', "\\u003e"),
            all,
            json,
            basic("me", V.as_bytes()).to_string(),
            basic("me", V.as_bytes()).replace('=', "%3D"),
        ] {
            assert_eq!(
                cleaned(&k, &format!("<{echo}>")),
                format!("<{mask}>"),
                "{echo}"
            );
        }
        for before in ["", "a", "ab", "abc", "x-access-token:"] {
            for (e, enc) in [
                ("std", &STANDARD),
                ("url", &base64::engine::general_purpose::URL_SAFE),
            ] {
                let text = enc.encode(format!("{before}{V} and more"));
                let out = cleaned(&k, &text);
                assert!(out.contains(mask), "{e} {before:?}: {text} -> {out}");
                // what is left of it are at most the letters it shares with its neighbours
                assert!(out.len() <= text.len() - (V.len() * 4 / 3 - 2) + mask.len());
            }
        }
        for other in [
            "tok_A/b+c-9~z?>",
            "tok_A/b+c-9~y?>x",
            "%",
            "\\u00",
            "100% of \\d+",
        ] {
            assert_eq!(cleaned(&k, other), other);
        }
    }

    #[test]
    fn it_is_found_in_what_a_reader_would_undo() {
        let k = known(&As::Bearer);
        let mask = std::str::from_utf8(MASK).unwrap();
        let b64 = STANDARD.encode(V);
        let (b1, b2) = b64.split_at(9);
        let hex: String = V.bytes().map(|b| format!("{b:02X}")).collect();
        let each = |f: &dyn Fn(u8) -> String| V.bytes().map(f).collect::<String>();
        for echo in [
            V.to_uppercase(),
            hex,
            each(&|b| format!("%25{b:02X}")),
            each(&|b| format!("\\\\u{b:04x}")),
            V.replace('/', "\\\\/"),
            V.replace('/', "\\x2f"),
            V.replace('/', "&#x2F;").replace('>', "&gt;"),
            each(&|b| format!("&#{b};")),
            V.replace('>', "&amp;gt;"),
            each(&|b| format!("{}\0", char::from(b))),
            // an escape cut off right before it takes some of it in
            format!("%4{V}"),
            format!("\\u00{V}"),
        ] {
            let out = cleaned(&k, &format!("<{echo}>"));
            assert!(
                out.contains(mask) && out.len() <= mask.len() + 6,
                "{echo}: {out}"
            );
        }
        for broken in [format!("{b1}\r\n{b2}"), format!("{b1}\\n{b2}")] {
            let out = cleaned(&k, &broken);
            assert!(out.contains(mask) && out.len() < mask.len() + 6, "{out}");
        }
        assert_eq!(cleaned(&k, &format!("a  {V} b")), format!("a  {mask} b"));
    }

    /// What a zone can see of a text that has something it wrote itself: the lengths of the pieces.
    #[test]
    fn a_guess_tells_nothing_until_it_is_all_of_it() {
        let k = known(&As::Basic("me".into()));
        let pieces = |text: &[&str]| -> Vec<usize> {
            let (mut held, mut out) = (Vec::new(), Vec::new());
            for t in text {
                held.extend_from_slice(t.as_bytes());
                out.push(k.clean(&mut held, false).len());
            }
            out.push(k.clean(&mut held, true).len());
            out
        };
        let escaped = |f: &str| f.bytes().map(|b| format!("%{b:02x}")).collect::<String>();
        let filler = "x".repeat(3000);
        let forms = [
            V.to_string(),
            STANDARD.encode(V),
            STANDARD.encode(format!("a{V}")),
            STANDARD.encode(format!("ab{V}")),
            basic("me", V.as_bytes()).to_string(),
            V.bytes().map(|b| format!("{b:02x}")).collect(),
            escaped(V),
        ];
        for form in forms {
            for n in 1..form.len() {
                let right = &form[..n];
                // whatever is left of the last escape is as long
                let wrong = format!(
                    "{}{}",
                    &form[..n - 1],
                    if right.ends_with('0') { '1' } else { '0' }
                );
                if cleaned(&k, right).contains("redacted") {
                    // all that is known of this form, but for its padding
                    break;
                }
                for before in ["", "not found: ", filler.as_str()] {
                    let (r, w) = ([before, right], [before, wrong.as_str()]);
                    assert_eq!(pieces(&r), pieces(&w), "{right}");
                    let (r, w) = (
                        [r[0], r[1], ".", filler.as_str(), "."],
                        [w[0], w[1], ".", filler.as_str(), "."],
                    );
                    assert_eq!(pieces(&r), pieces(&w), "{right}");
                }
            }
        }
        // and so whatever stands there
        assert_eq!(
            pieces(&[&filler, "abc", "d"]),
            pieces(&[&filler, "tok", "_"])
        );
    }

    #[test]
    fn the_held_back_part_does_not_tell_the_length() {
        let held = |n: usize| {
            let k = Known::new(Secret::new(vec![b'a'; n]).unwrap(), &[&As::Bearer]);
            let mut t = vec![b'x'; 10_000];
            10_000 - k.clean(&mut t, false).len()
        };
        assert_eq!((held(12), held(40)), (1024, 1024));
    }

    #[test]
    fn no_core_dump() {
        let m = Memory::new();
        // SAFETY: takes no pointers.
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
        assert!(m.core.is_ok());
    }

    #[test]
    fn it_is_found_however_the_body_is_cut() {
        let k = known(&As::Bearer);
        let text = format!("a{V}b{}c%7", V.replace('/', "%2F"));
        let want = cleaned(&k, &text);
        assert_eq!(want.matches("redacted").count(), 2);
        for cut in 0..=text.len() {
            let (a, b) = text.split_at(cut);
            let mut held = a.as_bytes().to_vec();
            let mut out = k.clean(&mut held, false);
            assert!(!String::from_utf8_lossy(&out).contains("tok_"), "{cut}");
            held.extend_from_slice(b.as_bytes());
            out.extend(k.clean(&mut held, true));
            assert_eq!(String::from_utf8(out).unwrap(), want, "{cut}");
        }
        let (mut held, mut out) = (Vec::new(), Vec::new());
        for b in text.bytes() {
            held.push(b);
            out.extend(k.clean(&mut held, false));
        }
        out.extend(k.clean(&mut held, true));
        assert_eq!(String::from_utf8(out).unwrap(), want);
    }

    #[test]
    fn it_replaces_what_the_zone_wrote() {
        for (how, name, want) in [
            (As::Bearer, "authorization", format!("Bearer {V}")),
            (
                As::Basic("me".into()),
                "authorization",
                format!("Basic {}", STANDARD.encode(format!("me:{V}"))),
            ),
            (As::Header("x-key".into()), "x-key", V.to_string()),
        ] {
            let mut h = HeaderMap::new();
            for (k, v) in [
                ("authorization", "Bearer zone"),
                ("authorization", "Bearer zone2"),
                ("x-key", "zone"),
                ("accept-encoding", "gzip"),
                ("range", "bytes=0-3"),
            ] {
                h.append(k, v.parse().unwrap());
            }
            known(&how).add(&how, &mut h).unwrap();
            let all: Vec<_> = h.get_all(name).iter().collect();
            assert_eq!(all, [want.as_str()]);
            assert_eq!(h.contains_key("authorization"), name == "authorization");
            assert_eq!(h.get("accept-encoding").unwrap(), "identity");
            assert!(!h.contains_key("range"));
            assert!(!format!("{h:?}").contains("tok_"));
        }
    }

    #[test]
    fn response_headers_are_cleaned() {
        let mut h = HeaderMap::new();
        for (k, v) in [
            (
                "location",
                format!("https://x.example/?t={}", V.replace('/', "%2F")),
            ),
            ("set-cookie", format!("a={V}")),
            ("set-cookie", "b=1".to_string()),
        ] {
            h.append(k, v.parse().unwrap());
        }
        known(&As::Bearer).clean_headers(&mut h);
        assert_eq!(
            h.get("location").unwrap(),
            "https://x.example/?t=[redacted by the gateway]"
        );
        let c: Vec<_> = h.get_all("set-cookie").iter().collect();
        assert_eq!(c, ["a=[redacted by the gateway]", "b=1"]);
    }

    #[test]
    fn a_header_named_like_it_is_dropped() {
        let k = Known::new(Secret::new(b"Tok-1234567890".to_vec()).unwrap(), &[]);
        let mut h = HeaderMap::new();
        h.insert("x-tok-1234567890", "1".parse().unwrap());
        h.insert("x-tok-1234567891", "1".parse().unwrap());
        k.clean_headers(&mut h);
        let names: Vec<_> = h.keys().map(|n| n.as_str()).collect();
        assert_eq!(names, ["x-tok-1234567891"]);
    }

    #[test]
    fn what_cannot_be_a_secret() {
        for v in [
            "",
            "elevenchars",
            "with space 1",
            "line\r\nend-1234",
            "per%cent-1234",
            "back\\slash-1",
            "amper&sand-1",
            "ünicode-12345",
        ] {
            assert!(Secret::new(v.into()).is_err(), "{v}");
        }
        assert!(Secret::new(vec![b'a'; MAX_LEN + 1]).is_err());
        let s = Secret::new(V.into()).unwrap();
        assert!(!format!("{s:?} {:?}", known(&As::Bearer)).contains("tok"));
    }
}
