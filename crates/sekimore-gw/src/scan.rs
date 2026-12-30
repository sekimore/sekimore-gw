//! Finds a secret in a text that comes in pieces, without telling how much of it a text has.
//!
//! A zone can often make a server say something back, next to nothing being wrong with that. If
//! what it gets, or when, depended on how many letters of a guess are right, it would have the
//! secret after some hundred guesses. So only a whole form of the secret makes a difference:
//!
//! - until the end of the text the same number of bytes is held back, whatever they are: enough for
//!   the longest form, rounded up so that it does not tell the length either. So the pieces that go
//!   on have the lengths of those that came;
//! - the work for a byte does not depend on the secret. What is compared is the hash of as many
//!   characters as a form has, at every place of the text. Letters are compared only where that is
//!   right. The hash has a key, made anew for each process.
//!
//! What is compared is the text as a reader would undo it: `%2F`, `\/`, `/`, `\x2f`,
//! `&#47;` and `&#x2F;`, each also twice (`%252F`), without line ends, blanks and the zeros of
//! UTF-16, and with capitals and small letters alike. The secret has no character that begins such
//! an escape, so it reads as itself.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::LazyLock;

use zeroize::Zeroizing;

/// The shortest form there may be.
pub const MIN_FORM: usize = 12;
/// An escape cut off right before a form takes its first characters in when the text is read from
/// the left (`%4` and then `a...`): that many at most.
const MARGIN: usize = 8;
/// Bytes one character may take. More is not looked for.
const SPREAD: usize = 8;
/// What is held back is a multiple of it.
const STEP: usize = 1024;
/// The longest escape, read once.
const ESCAPE: usize = 8;
/// Not the beginning of a character.
const INSIDE: usize = usize::MAX;

/// The key of the hashes. Odd, so that no character is lost; the 5 makes its powers repeat latest.
static KEY: LazyLock<u64> = LazyLock::new(|| RandomState::new().hash_one(0u8) & !7 | 5);

pub struct Scan {
    /// In small letters, the longest first
    forms: Vec<Zeroizing<Vec<u8>>>,
    /// The hash of each, and how long it is
    hashes: Vec<(u64, usize)>,
    /// `KEY` to the power of 0, 1, ... up to the length of the longest
    powers: Vec<u64>,
    hold: usize,
}

/// A text read once, from the left.
struct Text {
    /// Where its characters are, without the blanks
    starts: Vec<usize>,
    /// The hash of the characters before each, and of all
    sums: Vec<u64>,
    /// For each byte: how many characters are before it, or `INSIDE`
    index: Vec<usize>,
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
    h.wrapping_mul(*KEY).wrapping_add(u64::from(b) + 1)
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
        let hash = |f: &[u8]| f.iter().fold(0, |h, b| roll(h, *b));
        let longest = forms.first().map_or(0, |f| f.len());
        let mut powers = vec![1u64];
        for _ in 0..longest {
            powers.push(powers.last().map_or(1, |p| p.wrapping_mul(*KEY)));
        }
        Scan {
            hashes: forms.iter().map(|f| (hash(f), f.len())).collect(),
            powers,
            hold: (longest * SPREAD + 2 * ESCAPE * ESCAPE).next_multiple_of(STEP),
            forms,
        }
    }

    fn read(t: &[u8]) -> Text {
        let mut r = Text {
            starts: Vec::with_capacity(t.len()),
            sums: Vec::with_capacity(t.len() + 1),
            index: vec![INSIDE; t.len() + 1],
        };
        let (mut h, mut at) = (0, 0);
        r.sums.push(h);
        while let Some(rest) = t.get(at..) {
            if let Some(i) = r.index.get_mut(at) {
                *i = r.starts.len();
            }
            if rest.is_empty() {
                break;
            }
            let (b, len) = twice(rest);
            if !is_blank(b) {
                h = roll(h, b.to_ascii_lowercase());
                r.starts.push(at);
                r.sums.push(h);
            }
            at += len;
        }
        r
    }

    /// `h` and then the `n` characters from the `i`th on.
    fn join(&self, r: &Text, h: u64, i: usize, n: usize) -> Option<u64> {
        let (from, to) = (r.sums.get(i)?, r.sums.get(i.checked_add(n)?)?);
        let p = self.powers.get(n)?;
        Some(to.wrapping_add(h.wrapping_sub(*from).wrapping_mul(*p)))
    }

    /// Where in `t` a whole form begins. The time it takes depends on `t` alone unless there is one.
    fn hits(&self, t: &[u8]) -> Vec<usize> {
        let r = Scan::read(t);
        let mut out = Vec::new();
        for (hash, len) in &self.hashes {
            let p = self.powers.get(*len).copied().unwrap_or_default();
            let ends = r.sums.get(*len..).unwrap_or_default();
            for ((from, to), at) in r.sums.iter().zip(ends).zip(&r.starts) {
                if to.wrapping_sub(from.wrapping_mul(p)) == *hash {
                    out.push(*at);
                }
            }
        }
        // from inside an escape: a few characters read from there, until both ways of reading meet
        for (from, _) in r.index.iter().enumerate().filter(|(_, i)| **i == INSIDE) {
            let (mut h, mut n, mut at) = (0, 0, from);
            for _ in 0..MARGIN {
                let Some(rest) = t.get(at..).filter(|r| !r.is_empty()) else {
                    break;
                };
                let (b, len) = twice(rest);
                at += len;
                if !is_blank(b) {
                    h = roll(h, b.to_ascii_lowercase());
                    n += 1;
                }
                let Some(i) = r.index.get(at).filter(|i| **i != INSIDE) else {
                    continue;
                };
                let whole = |(hash, len): &(u64, usize)| {
                    self.join(&r, h, *i, len.saturating_sub(n)) == Some(*hash)
                };
                // each of them, whatever the first ones say
                if self.hashes.iter().filter(|f| whole(f)).count() > 0 {
                    out.push(from);
                }
                break;
            }
        }
        out.sort_unstable();
        out.dedup();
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
        for from in self.hits(text) {
            // not in the one before
            if from < at || from >= until {
                continue;
            }
            let Some(n) = self.form_at(text.get(from..).unwrap_or_default()) else {
                continue;
            };
            out.extend_from_slice(text.get(at..from).unwrap_or_default());
            out.extend_from_slice(mask);
            at = from + n;
        }
        out.extend_from_slice(text.get(at..until).unwrap_or_default());
        text.drain(..at.max(until));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(forms: &[&str]) -> Scan {
        let f = |f: &&str| Zeroizing::new(f.as_bytes().to_vec());
        Scan::new(forms.iter().map(f).collect())
    }

    #[test]
    fn nothing_but_a_whole_form_is_a_hit() {
        for v in ["abcdefghijkl", "gho_16C7e42F292c6912E7710c838347Ae178B4a"] {
            let s = scan(&[v]);
            assert_eq!(s.hits(format!("..{v}..").as_bytes()), [2]);
            let all_but_one = (0..v.len()).map(|i| format!("{}-{}", &v[..i], &v[i + 1..]));
            let parts = [v[1..].to_string(), v[..v.len() - 1].to_string()];
            for p in all_but_one.chain(parts) {
                // each on its own and many times
                assert_eq!(s.hits(p.as_bytes()), [0usize; 0], "{p}");
                assert_eq!(s.hits(format!("{p}.").repeat(50).as_bytes()), [0usize; 0]);
            }
        }
    }

    #[test]
    fn an_escape_cut_off_before_it_hides_nothing() {
        for v in ["abcd1234;xyz", "n25;/bcdefgh", "u0041;ABCDEF"] {
            let s = scan(&[v]);
            let percent: String = v.bytes().map(|b| format!("%{b:02X}")).collect();
            let some = v.replacen('b', "%62", 1).replacen('/', "\\/", 1);
            for text in [v.to_string(), percent, some] {
                for cut in [
                    "%", "%4", "%2", "%25", "%25%", "%25%3", "\\", "\\\\", "\\\\\\", "\\u", "\\u0",
                    "\\u00", "\\u004", "\\x", "\\x4", "%5c", "%5cu", "%5cu0", "%5cx", "&", "&#",
                    "&#x", "&#6", "&amp", "&amp;", "&amp;#", "%26#", "%26%23", "\\u0026#",
                ] {
                    let mut t = format!("{cut}{text}-").into_bytes();
                    let out = s.clean(&mut t, true, b"*");
                    assert_eq!(out, format!("{cut}*-").into_bytes(), "{cut} {text}");
                }
            }
        }
    }
}
