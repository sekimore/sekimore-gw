//! Finds a secret in a text that comes in pieces, without telling how much of it a text has.
//!
//! A zone can often make a server say something back, next to nothing being wrong with that. If
//! what it gets, or when, depended on how many letters of a guess are right, it would have the
//! secret after some hundred guesses. So only a whole form of the secret makes a difference:
//!
//! - until the end of the text the same number of bytes is held back, whatever they are: enough for
//!   the longest form, rounded up so that it does not tell the length either. So the pieces that go
//!   on have the lengths of those that came;
//! - the work for a byte does not depend on the secret. A window of `window` characters goes over
//!   the text, and its hash is compared as a whole. Where one is right, which is at least 8
//!   characters in a row, the rest of the form is looked at, and that as a whole again: no letter is
//!   ever compared by itself, and what is done there is the same until all of the form is right. It
//!   is the same for a long secret as for a short one: the text is not read again for what follows
//!   the window, there is one hash to compare where the form would end.
//!
//! What is equal has equal hashes, so no form is missed. A text with the hash of a form by chance is
//! masked without need; the hashes have a random key, so nobody can have such a text ready.
//!
//! What remains: a text full of right windows takes several times as long, and a zone can measure
//! that. The window is at one place of a form, after its first characters, so there is no way there
//! letter by letter. For a token of 40 characters it is the last 32. For a secret of 12 to 16 it is
//! the last 8, and of a longer one all but the first 8: a value whose end can be guessed, as a
//! person may make one up, should be longer than that.
//!
//! What is compared is the text as a reader would undo it: `%2F`, `\/`, `/`, `\x2f`,
//! `&#47;` and `&#x2F;`, each also twice (`%252F`), without line ends, blanks and the zeros of
//! UTF-16, and with capitals and small letters alike. The secret has no character that begins such
//! an escape, so it reads as itself.

use std::collections::VecDeque;
use std::hash::{BuildHasher, RandomState};
use std::sync::OnceLock;
use zeroize::{Zeroize, Zeroizing};

/// The shortest form there may be.
pub const MIN_FORM: usize = 12;
const MAX_WINDOW: usize = 32;
/// More are not looked for: `Known` makes 9 at most.
const MAX_FORMS: usize = 16;
/// The first characters of a form are not in its window: an escape cut off right before it can
/// take them in when the text is read from the left (`%4` and then `a...`).
const MARGIN: usize = 8;
/// Bytes one character may take. More is not looked for.
const SPREAD: usize = 8;
/// What is held back is a multiple of it.
const STEP: usize = 1024;
/// The longest escape, read once.
const ESCAPE: usize = 8;

/// A form in three parts, by their hashes: its first characters, the window (see `Scan`), and what
/// follows.
struct Form {
    first: (usize, u64),
    after: (usize, u64),
    /// `base` to the power of the length of `after`
    power: u64,
}

/// The window of a form was there. The rest of it is right if the hash of all characters up to
/// number `due` is `hash`.
#[derive(Clone, Copy)]
struct Due {
    due: usize,
    hash: u64,
    /// Where the window begins
    window: usize,
    starts: Starts,
}

/// Where a form can begin so that its first characters are right: the lowest bit is for the byte
/// before the window. It can be more than one place: of `3%33`, with `%33` for a `3`, both are.
type Starts = u64;

const _: () = assert!(MARGIN * SPREAD <= Starts::BITS as usize);

/// A form that is there
struct Whole {
    window: usize,
    starts: Starts,
    form: usize,
    end: usize,
}

impl Whole {
    /// From the first place on that is not before `done`
    fn after(&self, done: usize) -> Option<Found> {
        let room = u32::try_from(self.window.checked_sub(done)?).unwrap_or(u32::MAX);
        let all = 1u64.checked_shl(room).map_or(u64::MAX, |b| b - 1);
        let first = (self.starts & all).checked_ilog2()?;
        Some((self.window - 1 - first as usize, self.end))
    }
}

/// In the order in which they are due: not more than a form has characters. The hashes are of what
/// a text says, so nothing is left of them in the memory.
#[derive(Default)]
struct Waiting(VecDeque<Due>);

impl Waiting {
    fn push(&mut self, d: Due) {
        if self.0.len() == self.0.capacity() {
            let mut more = VecDeque::with_capacity(8.max(2 * self.0.len()));
            more.extend(self.0.iter().copied());
            // the old one is wiped
            *self = Waiting(more);
        }
        self.0.push_back(d);
    }

    fn next(&self) -> Option<usize> {
        self.0.front().map(|d| d.due)
    }

    /// The first one, if it is due, and if what follows its window is right.
    fn take(&mut self, n: usize, hash: u64) -> Option<(usize, Starts)> {
        let d = self.0.front_mut().filter(|d| d.due == n)?;
        let found = (d.hash == hash).then_some((d.window, d.starts));
        d.hash.zeroize();
        self.0.pop_front();
        found
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|d| d.hash.zeroize());
    }
}

/// The part of a text that is one form: from this byte to that one.
type Found = (usize, usize);

pub struct Scan {
    forms: Vec<Form>,
    /// Whether a form has so many first characters
    margins: [bool; MARGIN + 1],
    /// Of `base`
    powers: [u64; MARGIN],
    window: usize,
    /// Of the window of each form, side by side: they are looked at for each character
    windows: Vec<u64>,
    /// The key of all hashes
    base: u64,
    /// `base` to the power of `window`
    last: u64,
    hold: usize,
}

fn is_blank(b: u8) -> bool {
    matches!(b, 0 | b' ' | b'\t' | b'\r' | b'\n')
}

fn number(digits: &[u8], base: u32) -> Option<u8> {
    let mut n = 0u32;
    for d in digits {
        n = n * base + char::from(*d).to_digit(base)?;
    }
    u8::try_from(n).ok()
}

/// The first character of `t`, which is not empty, and how many bytes it takes.
fn once(t: &[u8]) -> (u8, usize) {
    let some = |b: Option<u8>, len| b.map(|b| (b, len));
    let read = match t {
        [b'%', a, b, ..] => some(number(&[*a, *b], 16), 3),
        [b'\\', b'u', a, b, c, d, ..] => some(number(&[*a, *b, *c, *d], 16), 6),
        [b'\\', b'x', a, b, ..] => some(number(&[*a, *b], 16), 4),
        [b'\\', b @ (b'/' | b'\\' | b'"' | b'\''), ..] => Some((*b, 2)),
        [b'\\', b'n' | b'r' | b't', ..] => Some((b'\n', 2)),
        [b'&', ..] => entity(t),
        _ => None,
    };
    read.unwrap_or((t.first().copied().unwrap_or_default(), 1))
}

fn entity(t: &[u8]) -> Option<(u8, usize)> {
    let end = t.iter().take(ESCAPE).position(|b| *b == b';')?;
    let b = match t.get(1..end)? {
        [b'#', b'x' | b'X', n @ ..] if !n.is_empty() => number(n, 16)?,
        [b'#', n @ ..] if !n.is_empty() => number(n, 10)?,
        b"amp" => b'&',
        b"lt" => b'<',
        b"gt" => b'>',
        b"quot" => b'"',
        b"apos" => b'\'',
        _ => return None,
    };
    Some((b, end + 1))
}

/// The same for a text in which escapes can be escaped.
fn twice(t: &[u8]) -> (u8, usize) {
    #[cfg(test)]
    tests::READ.with(|r| r.set(r.get() + 1));
    let (b, len) = once(t);
    if !matches!(b, b'%' | b'\\' | b'&') {
        return (b, len);
    }
    let (mut inner, mut lens) = ([0u8; ESCAPE], [0usize; ESCAPE]);
    let (mut at, mut n) = (0, 0);
    for (i, l) in inner.iter_mut().zip(&mut lens) {
        let Some(rest) = t.get(at..).filter(|r| !r.is_empty()) else {
            break;
        };
        (*i, *l) = once(rest);
        at += *l;
        n += 1;
    }
    let (b, took) = once(inner.get(..n).unwrap_or_default());
    (b, lens.iter().take(took).sum())
}

fn roll(base: u64, h: u64, b: u8) -> u64 {
    h.wrapping_mul(base).wrapping_add(u64::from(b) + 1)
}

/// `base` to the power of `n`
fn power(base: u64, n: usize) -> u64 {
    (0..n).fold(1, |p: u64, _| p.wrapping_mul(base))
}

/// The key of this run of the program. An even one would forget what is far back.
fn key() -> u64 {
    static KEY: OnceLock<u64> = OnceLock::new();
    *KEY.get_or_init(|| RandomState::new().hash_one(0) | 1)
}

impl Scan {
    /// Forms shorter than `MIN_FORM` are left out.
    pub fn new(mut forms: Vec<Zeroizing<Vec<u8>>>) -> Scan {
        forms.retain(|f| f.len() >= MIN_FORM);
        for f in &mut forms {
            f.make_ascii_lowercase();
        }
        forms.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        forms.dedup();
        let margin = |f: &[u8]| MARGIN.min(f.len() - 8);
        let lens = forms.iter().map(|f| f.len() - margin(f));
        let window = lens.min().unwrap_or(MIN_FORM).min(MAX_WINDOW);
        let longest = forms.first().map_or(0, |f| f.len());
        let base = key();
        let hash = |part: &[u8]| part.iter().fold(0, |h, b| roll(base, h, *b));
        let parts = |f: &[u8]| {
            let (first, rest) = f.split_at(margin(f));
            let (_, after) = rest.split_at(window);
            Form {
                first: (first.len(), hash(first)),
                after: (after.len(), hash(after)),
                power: power(base, after.len()),
            }
        };
        let windows = forms.iter().map(|f| hash(&f[margin(f)..][..window]));
        Scan {
            windows: windows.collect(),
            base,
            last: power(base, window),
            window,
            hold: (longest * SPREAD + 2 * ESCAPE * ESCAPE).next_multiple_of(STEP),
            margins: std::array::from_fn(|n| forms.iter().any(|f| margin(f) == n)),
            powers: std::array::from_fn(|n| power(base, n)),
            forms: forms.iter().map(|f| parts(f)).collect(),
        }
    }

    /// Every form in `t` that no other one before it reaches into.
    fn find(&self, t: &[u8]) -> Vec<Found> {
        let mut whole: Vec<Whole> = Vec::new();
        // for each form what is to be compared, and when the first of all is
        let mut waiting: [Waiting; MAX_FORMS] = Default::default();
        let mut next = usize::MAX;
        // the characters in the window and where they are
        let mut ring = Zeroizing::new([(0u8, 0usize); MAX_WINDOW]);
        // the hashes of the window and of all characters so far
        let (mut h, mut all) = (0u64, 0u64);
        let (mut n, mut at) = (0usize, 0);
        while let Some(rest) = t.get(at..).filter(|r| !r.is_empty()) {
            let (b, len) = twice(rest);
            let here = at;
            at += len;
            if is_blank(b) {
                continue;
            }
            let b = b.to_ascii_lowercase();
            let Some(oldest) = ring.get_mut(n % self.window) else {
                break;
            };
            let gone = std::mem::replace(oldest, (b, here)).0;
            h = roll(self.base, h, b);
            all = roll(self.base, all, b);
            n += 1;
            if n > self.window {
                h = h.wrapping_sub(self.last.wrapping_mul(u64::from(gone) + 1));
            }
            let right = n >= self.window && self.windows.contains(&h);
            if right {
                let window = ring.get(n % self.window).map_or(0, |r| r.1);
                let starts = self.starts(t, window);
                let forms = self.forms.iter().zip(&self.windows);
                for (((f, w), starts), waiting) in forms.zip(starts).zip(&mut waiting) {
                    if *w == h {
                        waiting.push(Due {
                            due: n + f.after.0,
                            hash: all.wrapping_mul(f.power).wrapping_add(f.after.1),
                            window,
                            starts,
                        });
                        next = next.min(n + f.after.0);
                    }
                }
            }
            if n < next {
                continue;
            }
            for (form, waiting) in waiting.iter_mut().enumerate() {
                if let Some((window, starts)) = waiting.take(n, all) {
                    whole.push(Whole {
                        window,
                        starts,
                        form,
                        end: at,
                    });
                }
            }
            next = waiting
                .iter()
                .filter_map(Waiting::next)
                .min()
                .unwrap_or(usize::MAX);
        }
        // from the left, and none that begins inside of one before it. Of those with one window the
        // first to begin, and there the longest
        whole.sort_by_key(|w| (w.window, w.form));
        let mut out: Vec<Found> = Vec::new();
        for same in whole.chunk_by(|a, b| a.window == b.window) {
            let done = out.last().map_or(0, |f| f.1);
            let there = same.iter().filter_map(|w| w.after(done));
            out.extend(there.min_by_key(|f| f.0));
        }
        out
    }

    /// Where each form can begin whose window is at `window`.
    ///
    /// As much is read whatever the letters are, and for each right window. So the work tells of a
    /// text that has the window only whether it has all.
    fn starts(&self, t: &[u8], window: usize) -> [Starts; MAX_FORMS] {
        let mut found = [0; MAX_FORMS];
        // from each byte before the window to it: how many characters, and their hash. The text can
        // be read from any of them, as an escape that was cut off may have taken in the first ones
        let begin = window.saturating_sub(MARGIN * SPREAD);
        let mut before = [(usize::MAX, 0u64); MARGIN * SPREAD + 1];
        if let Some(b) = before.get_mut(window - begin) {
            *b = (0, 0);
        }
        for at in (begin..window).rev() {
            let (b, len) = twice(t.get(at..).unwrap_or_default());
            let next = before.get(at - begin + len).copied();
            let (mut n, mut h) = next.unwrap_or((usize::MAX, 0));
            let blank = is_blank(b);
            if !blank {
                let Some(power) = self.powers.get(n) else {
                    continue;
                };
                let one = u64::from(b.to_ascii_lowercase()) + 1;
                h = h.wrapping_add(one.wrapping_mul(*power));
                n += 1;
            }
            if let Some(b) = before.get_mut(at - begin) {
                *b = (n, h);
            }
            // none begins with a blank
            if blank || !self.margins.get(n).copied().unwrap_or(false) {
                continue;
            }
            for (f, found) in self.forms.iter().zip(&mut found) {
                *found |= Starts::from(f.first == (n, h)) << (window - 1 - at);
            }
        }
        found
    }

    /// Moves `text` to the result with `mask` for each form, but for the `hold` bytes at its end,
    /// unless this is the `end`.
    pub fn clean(&self, text: &mut Vec<u8>, end: bool, mask: &[u8]) -> Vec<u8> {
        let until = match end {
            true => text.len(),
            false => text.len().saturating_sub(self.hold),
        };
        if until == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(until);
        let mut at = 0;
        for (from, to) in self.find(text) {
            if from >= until {
                break;
            }
            out.extend_from_slice(text.get(at..from).unwrap_or_default());
            out.extend_from_slice(mask);
            at = to;
        }
        out.extend_from_slice(text.get(at..until).unwrap_or_default());
        text.drain(..at.max(until));
        out
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::secrets::{Known, Secret};
    use sekimore_gw_config::secrets::As;
    use std::cell::Cell;

    thread_local! {
        /// How many characters were read: what the search costs.
        pub static READ: Cell<usize> = const { Cell::new(0) };
    }

    const MASK: &str = "[redacted by the gateway]";

    fn value(n: usize) -> String {
        let all = "gHo_aB1dEf2hIj3lMn4pQr5tUv6xYz7bCd8fGh9jKl0nPq";
        // the long ones do not say the same again and again
        let more = (0..n).map(|i| format!("{:x}", i * 7919 + 77));
        let all: String = std::iter::once(all.into()).chain(more).collect();
        all[..n].into()
    }

    fn scan(v: &str) -> Known {
        Known::new(Secret::new(v.as_bytes().to_vec()).unwrap(), &[&As::Forge])
    }

    fn cleaned(k: &Known, text: &str) -> (String, usize) {
        READ.with(|r| r.set(0));
        let out = k.clean(&mut text.as_bytes().to_vec(), true);
        (String::from_utf8(out).unwrap(), READ.with(Cell::get))
    }

    /// The forms as they are found, of every length: which part is the first and which the window
    /// differs.
    #[test]
    fn every_form_of_every_length_is_found_wherever_it_is() {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;
        for n in 12..=46 {
            let v = value(n);
            let k = scan(&v);
            let hex: String = v.bytes().map(|b| format!("{b:02x}")).collect();
            for form in [
                v.clone(),
                hex,
                STANDARD.encode(format!("x-access-token:{v}")),
            ] {
                for before in [
                    "",
                    "a",
                    "%4",
                    "\\u00",
                    " \r\n ",
                    "%41%42%",
                    "0123456789abcdef",
                ] {
                    for after in ["", " ", "z", "%41"] {
                        let text = format!("{before}{form}{after}{form}");
                        let (out, _) = cleaned(&k, &text);
                        assert_eq!(out.matches(MASK).count(), 2, "{n} {text}: {out}");
                        assert!(out.len() <= text.len() - 2 * form.len() + 2 * MASK.len());
                    }
                }
            }
            // and nothing else is
            for less in [&v[1..], &v[..n - 1]] {
                assert_eq!(cleaned(&k, less).0, less);
            }
        }
    }

    /// The last `3` of the form before, `%33` read as a `3`, and what follows are the first characters
    /// too. That place is taken, but the form also begins later.
    #[test]
    fn a_form_that_could_begin_in_the_one_before_is_found_where_it_does() {
        for v in ["3f9c1e7a-5b2d-4c80-9a6e-17d0b48f2ec3", "3aB4cD5eF6gH7iJ3"] {
            let k = scan(v);
            let hex: String = v.bytes().map(|b| format!("{b:02x}")).collect();
            for first in [v, &hex] {
                for between in ["%", "\\x", "\\u00", "%25", ""] {
                    let (out, _) = cleaned(&k, &format!("{first}{between}{hex}, {first}"));
                    assert_eq!(out, format!("{MASK}{between}{MASK}, {MASK}"));
                }
            }
        }
    }

    /// Whatever is right of it, as long as it is not all.
    #[test]
    fn the_work_does_not_tell_how_many_letters_are_right() {
        for n in 12..=46 {
            let v = value(n);
            let k = scan(&v);
            let first = MARGIN.min(n - 8);
            let window = first..n.min(first + (n - first).min(MAX_WINDOW));
            // the window is right, and any others but one
            let mut reads = std::collections::BTreeSet::new();
            for wrong in (0..first).chain(window.end..n) {
                for right in 0..=wrong {
                    let mut t = v.clone().into_bytes();
                    t[wrong] = b'!';
                    for b in &mut t[right..wrong.min(first).max(right)] {
                        *b = b'!';
                    }
                    let text = format!("said: {}, and more", String::from_utf8(t).unwrap());
                    let (out, read) = cleaned(&k, &text);
                    assert_eq!(out, text);
                    reads.insert(read);
                }
            }
            assert_eq!(reads.len(), 1, "{n}: {reads:?}");
        }
    }

    #[test]
    fn the_work_is_bounded_whatever_the_text_is() {
        for n in [12, 16, 40, 1000, 8192] {
            let v = value(n);
            let k = scan(&v);
            let first = MARGIN.min(n - 8);
            let hex: String = v.bytes().map(|b| format!("{b:02x}")).collect();
            let right_windows = format!("{}{}", "!".repeat(first), &v[first..]);
            // and those of long forms, one after the other
            let window = &v[first..n.min(first + MAX_WINDOW)];
            let of_hex = &hex[MARGIN..MARGIN + (n - first).min(MAX_WINDOW)];
            for part in [
                &right_windows,
                window,
                of_hex,
                &v,
                "\\",
                "%25",
                "&#x25;",
                "<p>a b</p>",
            ] {
                let text = part.repeat(20_000_usize.div_ceil(part.len()));
                let (_, read) = cleaned(&k, &text);
                assert!(read < 14 * text.len(), "{n} {part}: {read}");
            }
        }
    }

    /// Nearly every character takes as many bytes as are looked for, also of the longest form, and the
    /// text comes in pieces.
    #[test]
    fn a_form_as_wide_as_it_may_be_is_found_in_pieces() {
        for n in [12, 40, 1000] {
            let v = value(n);
            let k = scan(&v);
            for wide in [
                |b: u8| format!("&#x{b:03x};"),
                |b: u8| format!("%25{b:02x}   "),
                |b: u8| format!("\\u{b:04x}"),
            ] {
                let hex: String = v.bytes().map(|b| format!("{b:02x}")).collect();
                let form = |of: &str| of.bytes().map(wide).collect::<String>();
                for (form, piece) in [
                    (form(&v), 700),
                    (form(&hex), 700),
                    (form(&hex), 1024),
                    (form(&hex), 5000),
                ] {
                    let text = format!("said: {form}, and more").into_bytes();
                    let (mut held, mut out) = (Vec::new(), Vec::new());
                    for p in text.chunks(piece) {
                        held.extend_from_slice(p);
                        out.extend(k.clean(&mut held, false));
                    }
                    out.extend(k.clean(&mut held, true));
                    let out = String::from_utf8(out).unwrap();
                    let out = out.replace(' ', "");
                    let mask = MASK.replace(' ', "");
                    assert_eq!(out, format!("said:{mask},andmore"), "{n} {piece}");
                }
            }
        }
    }
}
