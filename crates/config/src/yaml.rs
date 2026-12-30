//! What stands between a document and the YAML reader, and between a document and a message.
//!
//! The reader (`serde_yaml_ng`, libyaml inside) keeps its cost in proportion to the document
//! except for three things: an alias stands for a copy of what its anchor names (35 KB can
//! become gigabytes; its own limit counts jumps, not what they copy), each token inside `n`
//! open flow brackets costs `n` steps, and so does each directive after `n` others. All three
//! are refused here, on the bare text, before the reader runs. Quotes and comments are not
//! understood on purpose: what this takes for harmless is harmless wherever it stands, and the
//! price is that a comment can have too many brackets.
//!
//! In proportion is still much: the reader keeps every token, and after that every value, with 50 to
//! 250 times the bytes it had in the document. So their number is bounded too (`MAX_MARKS`).
//!
//! A further one is in how it keeps a mapping: all numbers with a fraction have the same hash, so `n`
//! of them as keys cost `n * n` steps. `read_value` keeps such a key as text instead.

use std::fmt;

use serde::de::{
    DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, Error, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};
use serde_yaml_ng::mapping::Entry;
use serde_yaml_ng::value::{Tag, TaggedValue};
use serde_yaml_ng::{Mapping, Value};

use crate::ConfigError;

/// Longest key and longest message shown; the rest is cut.
const MAX_SHOWN: usize = 200;
const MAX_MESSAGE: usize = 1000;
/// Most signs that can start or end a value: a comma anywhere, and `-`, `?` and `:` before a space
/// or the end of a line, also in a text or a comment. Ten times the entries that rules may have.
/// Each stands for at most a few tokens, and a value without one of them is the only one there is,
/// or is in brackets, which have a bound of their own.
pub(crate) const MAX_MARKS: usize = 20_000;

/// Reads `text`, in which at most `max_brackets` `[` and `{` may occur, quoted or not.
pub fn read<T: DeserializeOwned>(text: &str, max_brackets: usize) -> Result<T, ConfigError> {
    check(text, max_brackets)?;
    serde_yaml_ng::from_str(text).map_err(|e| ConfigError(one_line(&e)))
}

/// The same as plain data, whatever its keys are. A number with a fraction that is a key, or in
/// one, comes out as a `Tagged` text: no reader of it takes that for a text or for a number.
pub fn read_value(text: &str, max_brackets: usize) -> Result<Value, ConfigError> {
    check(text, max_brackets)?;
    Data { in_key: false }
        .deserialize(serde_yaml_ng::Deserializer::from_str(text))
        .map_err(|e| ConfigError(one_line(&e)))
}

#[derive(Clone, Copy)]
struct Data {
    in_key: bool,
}

/// Not a tag that a document can have: it holds a space.
const FLOAT_KEY: &str = "number key";

/// Equal numbers, however they are written, give the same key.
fn float_key(f: f64) -> Value {
    // -0.0 == 0.0
    let f = if f == 0.0 { 0.0 } else { f };
    Value::Tagged(Box::new(TaggedValue {
        tag: Tag::new(FLOAT_KEY),
        value: Value::String(format!("{f:e}")),
    }))
}

impl<'de> DeserializeSeed<'de> for Data {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Data {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any YAML value")
    }

    fn visit_bool<E: Error>(self, b: bool) -> Result<Value, E> {
        Ok(Value::Bool(b))
    }

    fn visit_i64<E: Error>(self, i: i64) -> Result<Value, E> {
        Ok(Value::Number(i.into()))
    }

    fn visit_u64<E: Error>(self, u: u64) -> Result<Value, E> {
        Ok(Value::Number(u.into()))
    }

    fn visit_f64<E: Error>(self, f: f64) -> Result<Value, E> {
        Ok(if self.in_key {
            float_key(f)
        } else {
            Value::Number(f.into())
        })
    }

    fn visit_str<E: Error>(self, s: &str) -> Result<Value, E> {
        Ok(Value::String(s.to_owned()))
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        self.deserialize(d)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = a.next_element_seed(self)? {
            out.push(v);
        }
        Ok(Value::Sequence(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Mapping::new();
        while let Some(k) = a.next_key_seed(Data { in_key: true })? {
            match out.entry(k) {
                Entry::Vacant(e) => {
                    e.insert(a.next_value_seed(self)?);
                }
                Entry::Occupied(e) => {
                    return Err(A::Error::custom(match e.key() {
                        Value::String(s) => format!("duplicate key \"{}\"", shown(s)),
                        _ => "duplicate key".to_string(),
                    }));
                }
            }
        }
        Ok(Value::Mapping(out))
    }

    fn visit_enum<A: EnumAccess<'de>>(self, a: A) -> Result<Value, A::Error> {
        let (tag, contents) = a.variant::<String>()?;
        if tag.is_empty() {
            return Err(A::Error::custom("empty YAML tag"));
        }
        Ok(Value::Tagged(Box::new(TaggedValue {
            tag: Tag::new(tag),
            value: contents.newtype_variant_seed(self)?,
        })))
    }
}

fn check(text: &str, max_brackets: usize) -> Result<(), ConfigError> {
    let err = |m: String| Err(ConfigError(m));
    if text.bytes().filter(|b| matches!(b, b'[' | b'{')).count() > max_brackets {
        return err(format!("more than {max_brackets} of [ and {{"));
    }
    let mut before = None;
    let mut marks = 0;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let ends = chars
            .peek()
            .is_none_or(|n| n.is_whitespace() || matches!(n, ',' | '[' | ']' | '{' | '}'));
        // in brackets a `:` right after a quoted key needs no space behind it
        let after_quote = matches!(before, Some('"' | '\''));
        if c == ',' || (matches!(c, '-' | '?' | ':') && ends) || (c == ':' && after_quote) {
            marks += 1;
            if marks > MAX_MARKS {
                return err(format!(
                    "too many values: more than {MAX_MARKS} commas, dashes, question marks and colons that can divide values, those in comments included"
                ));
            }
        }
        // An anchor starts a token and has a name. No token starts right after a letter or a
        // digit: that is the middle of a word (`R&D`, `?a=1&b=2`).
        let named = |c: &char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
        if c == '&'
            && !before.is_some_and(|b: char| b.is_ascii_alphanumeric())
            && chars.peek().is_some_and(named)
        {
            return err("anchors and aliases (&name, *name) are not supported".into());
        }
        let line_start = matches!(
            before,
            None | Some('\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}' | '\u{feff}')
        );
        if c == '%' && line_start {
            return err("YAML directives (a line that starts with %) are not supported".into());
        }
        before = Some(c);
    }
    Ok(())
}

/// A message on one line and safe to show, also when it quotes what was read.
pub fn one_line(e: &impl std::fmt::Display) -> String {
    let m = e.to_string();
    plain_ascii(
        &m.split_whitespace().collect::<Vec<_>>().join(" "),
        MAX_MESSAGE,
        false,
    )
}

/// Text of a document for people to read: printable ASCII as it is, everything else and the
/// backslash escaped, so that different texts look different and nothing acts on a terminal or
/// changes the order of what is around it.
pub fn shown(text: &str) -> String {
    plain_ascii(text, MAX_SHOWN, true)
}

fn plain_ascii(text: &str, max: usize, backslash: bool) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if out.len() >= max {
            out.push_str("...");
            break;
        }
        match c {
            '\\' if backslash => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            _ => out.extend(c.escape_unicode()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn e(text: &str) -> String {
        read::<Value>(text, 10).unwrap_err().0
    }

    #[test]
    fn anchors_are_refused_wherever_one_can_start() {
        for t in [
            "a: &x [b]",
            "a: &x b\nc: *x",
            "&x a: b",
            "- &x b",
            "[&x b]",
            "[a,&x b]",
            "{\"a\":&x b}",
            "{&x a: b}",
            "a: !t &x b",
            "a: &1 b",
            "a: &-x b",
            "a: &_ b",
            "\u{feff}&x a: b",
            "a:\t&x b",
            "a: # '\n  &x b",
            "a: \"'\"\nb: &x c",
            // not one, but told apart only by reading the quotes
            "a: '&x'",
        ] {
            assert!(e(t).contains("anchors"), "{t:?}: {}", e(t));
        }
        // no anchor, so an alias has nothing to stand for
        assert!(e("a: *x").contains("unknown anchor"), "{}", e("a: *x"));
        for t in [
            "a: R&D",
            "a: b & c",
            "a: 'https://h.example/?a=1&b=2' # x && y",
            "a: ['*.example.com', \"50%\"]",
        ] {
            read::<Value>(t, 10).unwrap();
        }
    }

    #[test]
    fn what_can_divide_values_is_counted() {
        for unit in ["a,", "- a\n", "a: b\n", "? a\n", "\"a\":b ", "a:]", "-\n"] {
            let marks = |n| check(&unit.repeat(n), usize::MAX);
            marks(MAX_MARKS).unwrap();
            let e = marks(MAX_MARKS + 1).unwrap_err().0;
            assert!(e.contains("more than 20000 commas"), "{unit:?}: {e}");
        }
        // inside a word they divide nothing
        for unit in ["a-b", "https://h?x=y:443/ ", "--x ", "::a"] {
            check(&unit.repeat(MAX_MARKS + 1), 0).unwrap();
        }
    }

    /// The claim `check` rests on: after a letter or a digit the reader never starts an anchor.
    #[test]
    fn after_a_letter_or_digit_there_is_no_anchor() {
        let bits = [
            "a", "1", "&x", " ", "\n", ":", ": ", "- ", "-", "\"", "'", "!", "!t", "|", ">", "[",
            "]", "{", "}", ",", "?", "*x", "#", "é",
        ];
        let mut n = 0;
        // every text of up to 4 of them, with an alias that only works if `x` was named
        for i in 0..bits.len().pow(4) {
            let mut i = i;
            let mut t = String::new();
            for _ in 0..4 {
                t.push_str(bits[i % bits.len()]);
                i /= bits.len();
            }
            if !t.contains("&x") || check(&t, 10).is_err() {
                continue;
            }
            n += 1;
            for tail in ["\n- *x\n", ", *x]", "\nz: *x\n"] {
                for head in ["", "- ", "["] {
                    let with = format!("{head}{t}{tail}");
                    // reads: then `*x` was text. An alias would have been replaced
                    if let Ok(v) = serde_yaml_ng::from_str::<Value>(&with) {
                        let v = format!("{v:?}");
                        assert!(v.contains("*x") || with.contains('#'), "{with:?}: {v}");
                    }
                }
            }
        }
        assert!(n > 1000, "{n}");
    }

    #[test]
    fn directives_are_refused_at_the_start_of_any_line() {
        for t in [
            "%YAML 1.1\n---\na: b",
            "a: b\r%x",
            "\u{feff}%x",
            "a: b\n...\n%TAG ! x\n",
        ] {
            assert!(e(t).contains("directives"), "{t:?}");
        }
    }

    /// Reads the same as the reader does by itself, but for the keys with a fraction.
    #[test]
    fn plain_data_is_what_the_reader_makes_of_it() {
        for t in [
            "a: [1, -1, 1.5, true, ~, x, '1', 1e3, .inf, {b: c, 8080: d, ~: e, true: f}]",
            "a: !t [!u {x: !v 1}]\n? [1, x]\n: 2\n? {a: 1}\n: 3\n",
            "'': |\n  text\n<<: {a: b}\n",
            "",
            "- a",
        ] {
            assert_eq!(
                read_value(t, 10).unwrap(),
                read::<Value>(t, 10).unwrap(),
                "{t:?}"
            );
        }
        for t in [
            "a: 1\n---\nb: 1",
            "a: [",
            "a: *x",
            "a: \"\\q\"",
            &"- ".repeat(500),
        ] {
            let (a, b) = (read_value(t, 10), read::<Value>(t, 10));
            assert_eq!(a.unwrap_err(), b.unwrap_err(), "{t:?}");
        }
    }

    #[test]
    fn a_number_with_a_fraction_is_a_key_once() {
        let v = read_value("{3.11: a, '3.11': b, 3.12: c, 3: d}", 10).unwrap();
        assert_eq!(v.as_mapping().unwrap().len(), 4);
        for t in [
            "0.5: a\n0.50: b",
            "0.0: a\n-0.0: b",
            ".nan: a\n.NaN: b",
            "? [0.5]\n: a\n? [5e-1]\n: b",
            "x: {a: 1, \"\\x61\": 2}",
            "1: a\n0x1: b",
            "{~: a, null: b}",
        ] {
            let e = read_value(t, 10).unwrap_err().0;
            assert!(e.contains("duplicate key"), "{t:?}: {e}");
        }
        let e = read_value("\"\\u202E\": 1\n\"\\u202E\": 2", 10)
            .unwrap_err()
            .0;
        assert!(e.starts_with("duplicate key \"\\u{202e}\""), "{e}");
    }

    #[test]
    fn brackets_count_wherever_they_stand() {
        read::<Value>("a: [[[[[[[[[[]]]]]]]]]]", 10).unwrap();
        for t in [
            "[".repeat(11),
            // closing ones that are not brackets to the reader do not make room
            "[ \"]\", ".repeat(11),
            "[ #]\n".repeat(11),
            "{a: ".repeat(11),
            format!("a: '{}'", "[".repeat(11)),
        ] {
            assert!(e(&t).contains("more than 10 of"), "{t:?}");
        }
    }

    #[test]
    fn shown_is_ascii_bounded_and_tells_texts_apart() {
        assert_eq!(shown("ports"), "ports");
        assert_eq!(
            shown("a\u{202e}b\n\u{1b}[2J"),
            "a\\u{202e}b\\u{a}\\u{1b}[2J"
        );
        assert_ne!(shown("\u{202e}"), shown("\\u{202e}"));
        assert!(shown(&"x".repeat(100_000)).len() < MAX_SHOWN + 20);
    }
}
