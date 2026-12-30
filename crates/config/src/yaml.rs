//! What stands between a document and the YAML reader, and between a document and a message.
//!
//! The reader (`serde_yaml_ng`, libyaml inside) keeps its cost in proportion to the document
//! except for three things: an alias stands for a copy of what its anchor names (35 KB can
//! become gigabytes; its own limit counts jumps, not what they copy), each token inside `n`
//! open flow brackets costs `n` steps, and so does each directive after `n` others. All three
//! are refused here, on the bare text, before the reader runs. Quotes and comments are not
//! understood on purpose: what this takes for harmless is harmless wherever it stands, and the
//! price is that a comment can have too many brackets.

use serde::de::DeserializeOwned;

use crate::ConfigError;

/// Longest key and longest message shown; the rest is cut.
const MAX_SHOWN: usize = 200;
const MAX_MESSAGE: usize = 1000;

/// Reads `text`, in which at most `max_brackets` `[` and `{` may occur, quoted or not.
pub fn read<T: DeserializeOwned>(text: &str, max_brackets: usize) -> Result<T, ConfigError> {
    check(text, max_brackets)?;
    serde_yaml_ng::from_str(text).map_err(|e| ConfigError(one_line(&e)))
}

fn check(text: &str, max_brackets: usize) -> Result<(), ConfigError> {
    let err = |m: String| Err(ConfigError(m));
    if text.bytes().filter(|b| matches!(b, b'[' | b'{')).count() > max_brackets {
        return err(format!("more than {max_brackets} of [ and {{"));
    }
    let mut before = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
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
    use serde_yaml_ng::Value;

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
