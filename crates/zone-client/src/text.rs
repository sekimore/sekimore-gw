//! What others wrote, made safe to show. An answer of the forge holds text of anybody: titles,
//! comments, logs. None of it may steer the terminal or hide what it says.

use serde_json::Value;

/// Characters without a look of their own, or that turn the text around them. `before` and `after`
/// are its neighbours: a joiner or an emoji sign is kept where a script or an emoji has it, and
/// nowhere else, since a row of them can carry a message only a program sees.
fn is_hidden(before: Option<char>, c: char, after: Option<char>) -> bool {
    let script = |c: Option<char>| {
        c.is_some_and(|c| {
            matches!(c, '\u{600}'..='\u{1cff}' | '\u{a840}'..='\u{abff}') && !is_blank(c)
        })
    };
    let sign = |c: Option<char>| {
        c.is_some_and(|c| {
            matches!(c, '\u{203c}'..='\u{27ff}' | '\u{2900}'..='\u{2bff}' | '\u{3030}' | '\u{303d}' | '\u{3297}' | '\u{3299}' | '\u{1f000}'..='\u{1faff}')
                && !is_blank(c)
        })
    };
    match c {
        '\u{200c}' => !(script(before) && script(after)),
        '\u{200d}' => {
            let emoji = (sign(before) || before == Some('\u{fe0f}')) && sign(after);
            !(emoji || (script(before) && script(after)))
        }
        '\u{fe0e}' | '\u{fe0f}' => {
            !(sign(before) || matches!(before, Some('0'..='9' | '#' | '*' | '\u{a9}' | '\u{ae}')))
        }
        c => is_blank(c),
    }
}

/// Never kept.
fn is_blank(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0d}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

/// Text of several lines. Colours are dropped; every other control character, and those that
/// turn or hide text, are written as `\u{..}`.
pub fn block(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s.chars().peekable();
    let mut before = None;
    while let Some(c) = rest.next() {
        let last = before.replace(c);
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
            c if c.is_control() || is_hidden(last, c, rest.peek().copied()) => {
                out.extend(c.escape_unicode())
            }
            c => out.push(c),
        }
    }
    out
}

/// A line of code: a colour in it is a part of it, and shows.
pub fn code(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let (mut rest, mut before) = (s.chars().peekable(), None);
    while let Some(c) = rest.next() {
        let last = before.replace(c);
        if c != '\t' && (c.is_control() || is_hidden(last, c, rest.peek().copied())) {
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
    let (mut rest, mut before) = (text.chars().peekable(), None);
    while let Some(c) = rest.next() {
        let last = before.replace(c);
        // a line feed is only between values here: within a text it is escaped already
        if c != '\n' && (c.is_control() || is_hidden(last, c, rest.peek().copied())) {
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
    }

    #[test]
    fn hidden_characters_show_and_real_text_stays() {
        for good in [
            "日本語 🙂 👨\u{200d}👩\u{200d}👧",
            "❤\u{fe0f}\u{200d}🔥 1\u{fe0f}\u{20e3} ©\u{fe0f}",
            "می\u{200c}خواهم",
            "क्\u{200d}ष",
        ] {
            assert_eq!((block(good), code(good)), (good.into(), good.into()));
            assert_eq!(json(&json!(good), false), json!(good).to_string());
        }
        for c in "\u{e0100}\u{e01ef}\u{e0041}\u{34f}\u{115f}\u{1160}\u{17b5}\u{180b}\u{2800}\u{3164}\u{ffa0}\u{fe00}\u{1d173}".chars() {
            let (bad, shown) = (format!("🙂{c}🙂"), format!("🙂{}🙂", c.escape_unicode()));
            assert_eq!((block(&bad), code(&bad)), (shown.clone(), shown));
            assert!(!json(&json!(bad), true).contains(c));
        }
        // where no text has them, and more than one in a row
        assert_eq!(
            block("a\u{fe0f}b\u{200c}c\u{200d}"),
            "a\\u{fe0f}b\\u{200c}c\\u{200d}"
        );
        assert_eq!(block("か\u{fe0f}🙂\u{200c}🙂"), "か\\u{fe0f}🙂\\u{200c}🙂");
        assert_eq!(
            block("🙂\u{fe0f}\u{fe0f}\u{200d}\u{200d}🙂"),
            "🙂\u{fe0f}\\u{fe0f}\\u{200d}\\u{200d}🙂"
        );
    }

    #[test]
    fn json_stays_the_same_value() {
        let v = json!({"a": "x\u{9b}2J\u{202e}\u{e0041}\n\u{1b}é"});
        for pretty in [false, true] {
            let t = json(&v, pretty);
            assert!(
                t.chars()
                    .all(|c| c == '\n' || !(c.is_control() || is_blank(c)))
            );
            assert_eq!(serde_json::from_str::<Value>(&t).unwrap(), v);
        }
    }
}
