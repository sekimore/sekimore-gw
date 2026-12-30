//! Takes credentials out of what the forge answered.
//!
//! The one the gateway sent must never come back to the zone, whatever echoes it. Others turn up
//! where people left them, in logs and texts, or where the forge puts them itself (a private
//! repository's `temp_clone_token`).

use serde_json::Value;

pub const MASK: &str = "[redacted by the gateway]";

/// JSON fields whose value is a credential, whatever it looks like.
const FIELDS: &[&str] = &[
    "temp_clone_token",
    "token",
    "access_token",
    "refresh_token",
    "client_secret",
    "password",
];

/// What tokens begin with, and how many characters of a token follow at least.
const PREFIXES: &[(&str, usize)] = &[
    ("ghp_", 30),
    ("gho_", 30),
    ("ghu_", 30),
    ("ghs_", 30),
    ("ghr_", 30),
    ("github_pat_", 30),
    ("glpat-", 16),
    ("xoxb-", 16),
    ("xoxp-", 16),
    ("xoxa-", 16),
    ("xoxs-", 16),
    ("xoxr-", 16),
    ("xapp-", 16),
    ("AKIA", 16),
    ("ASIA", 16),
    ("AIza", 30),
    ("sk-ant-", 20),
    ("eyJ", 30),
];

/// The credentials the gateway itself uses for the forge, to be found in any answer.
#[derive(Default)]
pub struct Redactor<'a>(Vec<&'a str>);

impl<'a> Redactor<'a> {
    pub fn new(own: impl IntoIterator<Item = &'a str>) -> Self {
        Redactor(own.into_iter().filter(|s| !s.is_empty()).collect())
    }

    pub fn text(&self, s: &str) -> String {
        let mut out = s.to_string();
        for own in &self.0 {
            out = out.replace(own, MASK);
        }
        patterns(&out)
    }

    pub fn json(&self, v: &mut Value) {
        match v {
            Value::String(s) => *s = self.text(s),
            Value::Array(a) => a.iter_mut().for_each(|v| self.json(v)),
            Value::Object(o) => {
                // a name can be anybody's text too
                for (k, mut v) in std::mem::take(o) {
                    if FIELDS.contains(&k.as_str()) && v.as_str().is_some_and(|s| !s.is_empty()) {
                        v = MASK.into();
                    } else {
                        self.json(&mut v);
                    }
                    o.insert(self.text(&k), v);
                }
            }
            _ => {}
        }
    }
}

/// Runs over the text once; every byte is looked at a bounded number of times.
fn patterns(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let (mut rest, mut before) = (s, None::<char>);
    while let Some(c) = rest.chars().next() {
        let n = secret_len(rest, before);
        if n > 0 {
            out.push_str(MASK);
            before = rest[..n].chars().last();
            rest = &rest[n..];
        } else {
            out.push(c);
            before = Some(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

/// How long the credential at the start of `s` is; 0 when there is none.
fn secret_len(s: &str, before: Option<char>) -> usize {
    if s.starts_with("-----BEGIN ") {
        let near = s.char_indices().nth(100).map_or(s, |(i, _)| &s[..i]);
        let line = near.lines().next().unwrap_or("");
        // in JSON inside a text the line ends are written out
        let line = line.split("\\n").next().unwrap_or(line);
        if line.trim_end().ends_with("PRIVATE KEY-----") {
            let end = s[line.len()..].find("-----END ").map(|i| i + line.len());
            return end.map_or(s.len(), |e| {
                s[e + 9..].find("-----").map_or(s.len(), |i| e + 9 + i + 5)
            });
        }
        return 0;
    }
    // `https://user:password@host`
    if let Some(after) = s.strip_prefix("://") {
        let end = after
            .find(|c: char| c == '/' || c.is_whitespace() || "\"'<>`".contains(c))
            .unwrap_or(after.len().min(512));
        let Some(userinfo) = after.get(..end).and_then(|a| a.rfind('@').map(|i| &a[..i])) else {
            return 0;
        };
        return if userinfo.contains(':') {
            3 + userinfo.len()
        } else {
            0
        };
    }
    if before.is_some_and(|c| c.is_ascii_alphanumeric()) {
        return 0;
    }
    for (p, min) in PREFIXES {
        if let Some(after) = s.strip_prefix(p) {
            let b = after.as_bytes();
            let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
            let jwt = *p == "eyJ";
            // where a word goes on, an earlier look at it has already said no
            if jwt && before.is_some_and(|c| c == '-' || c == '_') {
                continue;
            }
            let (mut n, mut dots) = (0, 0);
            while n < b.len()
                && dots < 3
                && (word(b[n]) || (b[n] == b'.' && b.get(n + 1).is_some_and(|c| word(*c))))
            {
                dots += usize::from(jwt && b[n] == b'.');
                n += 1;
            }
            // a JWT has two dots; other base64 begins with eyJ too
            if n >= *min && (!jwt || dots == 2) {
                return p.len() + n;
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use serde_json::json;

    fn t(s: &str) -> String {
        Redactor::new(["s3cret-of-the-person"]).text(s)
    }

    #[test]
    fn credentials_go_and_the_rest_stays() {
        let a36 = "a1B2".repeat(9);
        for (s, want) in [
            (format!("x ghp_{a36}."), format!("x {MASK}.")),
            (
                format!("GH=github_pat_{a36}_{a36}\n"),
                format!("GH={MASK}\n"),
            ),
            (format!("ghs_{a36}.{a36}.x-y_z end"), format!("{MASK} end")),
            ("AKIAIOSFODNN7EXAMPLE".into(), MASK.into()),
            (
                format!("Bearer eyJ{a36}.{a36}.{a36}"),
                format!("Bearer {MASK}"),
            ),
            ("echo s3cret-of-the-person!".into(), format!("echo {MASK}!")),
            (
                "https://me:pa@ss@h.example/x".into(),
                format!("https{MASK}@h.example/x"),
            ),
            (
                format!(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\n{a36}\n-----END OPENSSH PRIVATE KEY-----\nok"
                ),
                format!("{MASK}\nok"),
            ),
            (
                format!("-----BEGIN RSA PRIVATE KEY-----\n{a36}"),
                MASK.into(),
            ),
        ] {
            assert_eq!(t(&s), want);
        }
        for s in [
            "ghp_short",
            "a_ghp",
            "https://example.com/a:b@c",
            "https://git@example.com/x",
            "日本語 eyJ eyJhbGciOi",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
            "-----BEGIN SSH SIGNATURE-----",
            "::://",
            "",
        ] {
            assert_eq!(t(s), s);
        }
    }

    #[test]
    fn json_is_searched_in_every_place() {
        let tok = format!("ghp_{}", "a".repeat(36));
        let mut v = json!({"temp_clone_token": "ABC", "a": [{"b": format!("x {tok}")}], "n": 1, tok.clone(): null, "token": null});
        Redactor::default().json(&mut v);
        let s = v.to_string();
        assert!(!s.contains("ABC") && !s.contains(&tok), "{s}");
        assert_eq!((&v["n"], &v["token"]), (&json!(1), &Value::Null));
    }

    #[test]
    fn long_text_takes_no_long_time() {
        let started = std::time::Instant::now();
        for unit in ["://", "ghp_", "eyJ.", "-----BEGIN ", "://a:"] {
            t(&unit.repeat(1_000_000 / unit.len()));
        }
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }
}
