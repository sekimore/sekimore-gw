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
//!   the text, and its hash is compared as a whole. Letters are compared only where all of a window
//!   is right, which is at least 8 characters in a row.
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

use zeroize::Zeroizing;

/// The shortest form there may be.
pub const MIN_FORM: usize = 12;
const MAX_WINDOW: usize = 32;
/// The first characters of a form are not in its window: an escape cut off right before it can
/// take them in when the text is read from the left (`%4` and then `a...`).
const MARGIN: usize = 8;
/// Bytes one character may take. More is not looked for.
const SPREAD: usize = 8;
/// What is held back is a multiple of it.
const STEP: usize = 1024;
/// The longest escape, read once.
const ESCAPE: usize = 8;
const BASE: u64 = 0x9e37_79b9_7f4a_7c15;

pub struct Scan {
    /// In small letters, the longest first
    forms: Vec<Zeroizing<Vec<u8>>>,
    window: usize,
    /// Of one window of each form
    hashes: Vec<u64>,
    /// `BASE` to the power of `window`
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

fn roll(h: u64, b: u8) -> u64 {
    h.wrapping_mul(BASE).wrapping_add(u64::from(b) + 1)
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
        let hashes = forms.iter().map(|f| {
            let w = f.iter().skip(margin(f)).take(window);
            w.fold(0, |h, b| roll(h, *b))
        });
        let longest = forms.first().map_or(0, |f| f.len());
        Scan {
            hashes: hashes.collect(),
            last: (0..window).fold(1, |p: u64, _| p.wrapping_mul(BASE)),
            window,
            hold: (longest * SPREAD + 2 * ESCAPE * ESCAPE).next_multiple_of(STEP),
            forms,
        }
    }

    /// Where a form may begin: the parts of `t` just before a window that is right.
    fn near(&self, t: &[u8]) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        // the characters in the window and where they are
        let mut ring = [(0u8, 0usize); MAX_WINDOW];
        let (mut h, mut n, mut at) = (0u64, 0usize, 0);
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
            h = roll(h, b);
            n += 1;
            if n > self.window {
                h = h.wrapping_sub(self.last.wrapping_mul(u64::from(gone) + 1));
            }
            if n >= self.window && self.hashes.contains(&h) {
                let from = ring.get(n % self.window).map_or(0, |r| r.1);
                out.push((from.saturating_sub(MARGIN * SPREAD), from));
            }
        }
        out
    }

    /// How many bytes of `t` are one form, from the first on.
    fn form_at(&self, t: &[u8]) -> Option<usize> {
        let t = t.get(..t.len().min(self.hold))?;
        self.forms.iter().find_map(|f| {
            let mut at = 0;
            for want in f.iter() {
                loop {
                    let rest = t.get(at..).filter(|r| !r.is_empty())?;
                    let (b, len) = twice(rest);
                    // the blanks before it are not a part of it
                    let skip = is_blank(b) && at > 0;
                    at += len;
                    if skip {
                        continue;
                    }
                    if b.to_ascii_lowercase() != *want {
                        return None;
                    }
                    break;
                }
            }
            Some(at)
        })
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
        for (from, to) in self.near(text) {
            let from = from.max(at);
            out.extend_from_slice(text.get(at..from.min(until)).unwrap_or_default());
            at = at.max(from.min(until));
            while at < until && at <= to {
                let rest = text.get(at..).unwrap_or_default();
                match self.form_at(rest) {
                    Some(n) => {
                        out.extend_from_slice(mask);
                        at += n;
                    }
                    None => {
                        out.extend(rest.first());
                        at += 1;
                    }
                }
            }
        }
        out.extend_from_slice(text.get(at..until).unwrap_or_default());
        text.drain(..at.max(until));
        out
    }
}
