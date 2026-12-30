//! What others wrote, made safe to show. An answer of the forge holds text of anybody: titles,
//! comments, logs. None of it may steer the terminal or hide what it says.

use serde_json::Value;

fn is_hidden(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// Text of several lines. Colours are dropped; every other control character, and those that
/// turn or hide text, are written as `\u{..}`.
pub fn block(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s.chars().peekable();
    while let Some(c) = rest.next() {
        match c {
            '\n' | '\t' => out.push(c),
            '\r' if rest.peek() == Some(&'\n') => {}
            '\u{1b}' if rest.peek() == Some(&'[') => {
                let mut ahead = rest.clone();
                ahead.next();
                while ahead
                    .next_if(|c| matches!(c, '0'..='9' | ';' | ':'))
                    .is_some()
                {}
                if ahead.next_if_eq(&'m').is_some() {
                    rest = ahead;
                } else {
                    out.push_str("\\u{1b}");
                }
            }
            c if c.is_control() || is_hidden(c) => out.extend(c.escape_unicode()),
            c => out.push(c),
        }
    }
    out
}

/// A line of code: a colour in it is a part of it, and shows.
pub fn code(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c != '\t' && (c.is_control() || is_hidden(c)) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Text that has to stay on one line, so that it does not look like a line of ours.
pub fn line(s: &str) -> String {
    block(s).replace('\n', "\\n").replace('\t', " ")
}

/// JSON in which every such character is escaped as JSON does it, so a program reads the same.
pub fn json(v: &Value, pretty: bool) -> String {
    let text = if pretty {
        serde_json::to_string_pretty(v).unwrap_or_default()
    } else {
        v.to_string()
    };
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        // a line feed is only between values here: within a text it is escaped already
        if c != '\n' && (c.is_control() || is_hidden(c)) {
            for u in c.encode_utf16(&mut [0; 2]) {
                out += &format!("\\u{u:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    #[test]
    fn nothing_steers_the_terminal() {
        assert_eq!(block("a\u{1b}[31;1mred\u{1b}[0m\r\nb\tc"), "ared\nb\tc");
        for (bad, want) in [
            ("\u{1b}]52;c;eA==\u{7}", "\\u{1b}]52;c;eA==\\u{7}"),
            ("\u{1b}[2J", "\\u{1b}[2J"),
            ("\u{1b}[31", "\\u{1b}[31"),
            ("\u{9b}2J", "\\u{9b}2J"),
            ("ok\rno", "ok\\u{d}no"),
            ("a\u{202e}b", "a\\u{202e}b"),
            ("a\u{e0041}b\u{200b}", "a\\u{e0041}b\\u{200b}"),
            ("\u{8}\u{7f}\0", "\\u{8}\\u{7f}\\u{0}"),
        ] {
            assert_eq!(block(bad), want);
        }
        assert_eq!(code("a\tb\u{1b}[8mc\r"), "a\tb\\u{1b}[8mc\\u{d}");
        assert_eq!(line("a\n#1 [open] b"), "a\\n#1 [open] b");
        assert_eq!(block("日本語 🙂 👨\u{200d}👩"), "日本語 🙂 👨\u{200d}👩");
    }

    #[test]
    fn json_stays_the_same_value() {
        let v = json!({"a": "x\u{9b}2J\u{202e}\u{e0041}\n\u{1b}é"});
        for pretty in [false, true] {
            let t = json(&v, pretty);
            assert!(
                t.chars()
                    .all(|c| c == '\n' || !(c.is_control() || is_hidden(c)))
            );
            assert_eq!(serde_json::from_str::<Value>(&t).unwrap(), v);
        }
    }
}
