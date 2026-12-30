//! Takes credentials out of what the forge answered.
//!
//! The one the gateway sent must never come back to the zone, whatever echoes it. Others turn up
//! where people left them, in logs and texts, or where the forge puts them itself (a private
//! repository's `temp_clone_token`).

use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use regex::Regex;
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

/// What is masked by its form: the rules of the 0.3 gateway that look at the form of a value, and
/// some more tokens. A field's name alone decides nothing here, because sources and logs are full
/// of such names.
struct Rule {
    re: Regex,
    /// What of the match is masked; 0 is all of it
    group: usize,
    /// No letter or digit may stand right before or after it
    bounded: bool,
    check: fn(&str) -> bool,
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    type Row = (&'static str, usize, bool, fn(&str) -> bool);
    let all: [Row; 14] = [
        // to its END line, or to the end of the text when that is in another part
        (
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----|\z)",
            0,
            false,
            any,
        ),
        // the rest of one whose BEGIN is in an earlier part; a log has the time before each line
        (
            r"(?m)(?:^(?:[0-9TZ:.-]{20,40} )?[A-Za-z0-9+/=]{8,}\r?\n)+(?:[0-9TZ:.-]{20,40} )?-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----",
            0,
            false,
            any,
        ),
        (r"(?:AKIA|ASIA)[A-Z0-9]{16}", 0, true, any),
        (
            r#"(?i)aws_secret_access_key["']?\s*[:=]\s*["']?([A-Za-z0-9/+]{40})"#,
            1,
            false,
            any,
        ),
        // an installation's token (ghs_) may have the form of a JWT behind its prefix
        (
            r"(?:gh[pousr]_[A-Za-z0-9_-]{30,}(?:\.[A-Za-z0-9_-]+)*|github_pat_[A-Za-z0-9_]{22,})",
            0,
            true,
            any,
        ),
        (r"(?:xox[abeoprs]|xapp)-[A-Za-z0-9-]{10,}", 0, true, any),
        (
            r"(?:glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{36,}|pypi-[A-Za-z0-9_-]{50,}|AIza[0-9A-Za-z_-]{35})",
            0,
            true,
            any,
        ),
        // with a digit: `sk-` can begin a word of many parts too
        (r"sk-[A-Za-z0-9_-]{20,}", 0, true, |v| {
            v.contains(|c: char| c.is_ascii_digit())
        }),
        (
            r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            0,
            true,
            any,
        ),
        // scheme://user:password@host, and a token in place of both
        (
            r#"[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s:/@?#<>"'\[\]]{0,128}:([^\s/?#<>"'\[\]]{1,256})@"#,
            1,
            false,
            is_value,
        ),
        (
            r#"[A-Za-z][A-Za-z0-9+.-]{1,20}://([^\s:/@?#<>"'\[\]]{16,256})@"#,
            1,
            false,
            like_token,
        ),
        (
            r#"(?i)(?:authorization["']?\s*[:=]\s*["']?(?:(?:bearer|basic|token|digest|negotiate)\s+)?|\b(?:bearer|basic)\s+)([A-Za-z0-9._~+/=-]{8,})"#,
            1,
            false,
            like_token,
        ),
        (
            r#"(?i)(?:^|[;\s"'{,])(?:password|passwd|pwd)\s*=\s*("[^"]*"|'[^']*'|[^;\s"'&<>]+)"#,
            1,
            false,
            |v| {
                let v = v.trim_matches(['"', '\'']);
                is_value(v) && !is_code(v)
            },
        ),
        (
            r#"(?i)[?&](?:[A-Za-z0-9_.-]*?(?:token|password|passwd|pwd|secret|api[_-]?key|signature|credential)|sig)=([^&#\s"'<>]+)"#,
            1,
            false,
            is_value,
        ),
    ];
    let rule = |(re, group, bounded, check): Row| {
        // the test below reads this list, so a pattern that is none cannot get past it
        #[allow(clippy::unwrap_used)]
        let re = Regex::new(re).unwrap();
        Rule {
            re,
            group,
            bounded,
            check,
        }
    };
    all.into_iter().map(rule).collect()
});

fn any(_: &str) -> bool {
    true
}

/// Not something that stands for a value: `<password>`, `${TOKEN}`, `$TOKEN`, `****`.
fn is_value(v: &str) -> bool {
    let first = v.chars().next().unwrap_or('*');
    let wrapped = [("<", ">"), ("{", "}"), ("%", "%"), ("$(", ")"), ("${", "}")]
        .iter()
        .any(|(a, b)| v.len() > 1 && v.starts_with(a) && v.ends_with(b));
    let variable = v.strip_prefix('$').is_some_and(|n| {
        n.starts_with(|c: char| c.is_ascii_uppercase() || c == '_')
            && n.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    });
    let same = "*xX.•●-_#?".contains(first) && v.chars().all(|c| c == first);
    !(wrapped || same || variable || v.starts_with("[redacted"))
}

/// What a build prints of its settings, by the name: `DB_PASSWORD=…`, `x-api-key: …`. The names are
/// those of the 0.3 gateway. `pass` alone is how a test ends (`PASS: TestLogin2`), so it counts only
/// before a `=` or as the end of a longer name.
#[allow(clippy::unwrap_used)]
static IN_LOG: LazyLock<Rule> = LazyLock::new(|| {
    Rule {
    re: Regex::new(
        r#"(?i)(?:(?:passwords?|passwd|pwd|passphrase|secrets?|token|credentials?|(?:api|access|private|secret)[_ -]?keys?(?:_base)?|[a-z0-9][_.-]pass|(?-i:[a-z0-9]Pass)|\b(?:db|pg|sql|mysql|redis|mongo|ldap|smtp|imap|mail|ftp|ssh|git|user|usr|root|admin|login|auth|proxy|key|cert|store|web|app|my)pass|(?:\b|_)pw|認証情報|認証キー|パスワード|シークレット|トークン|アクセスキー|秘密鍵|ログイン情報|接続情報)["']?\s*(?:[(（][^)）\n]{0,40}[)）]\s*)?[:：=]|\bpass["']?\s*=)\s*("[^"\n]*"|'[^'\n]*'|[^\s"',;]+)"#,
    )
    .unwrap(),
    group: 1,
    bounded: false,
    check: |v| {
        let v = v.trim_matches(['"', '\'']);
        let has = |f: fn(char) -> bool| v.contains(f);
        // letters with digits or signs among them, or long; no path and no number
        v.len() >= 8
            && has(|c| c.is_ascii_alphabetic())
            && (has(|c| c.is_ascii_digit() || "!#$%^&*+=~?@".contains(c)) || v.len() >= 24)
            && !v.starts_with(['/', '.'])
            && !v.contains("://")
            && is_value(v)
            && !is_code(v)
    },
}
});

/// `pin: 482913`. Shorter numbers than any other secret, so the name has to be a word of its own.
#[allow(clippy::unwrap_used)]
static PIN: LazyLock<Rule> = LazyLock::new(|| {
    Rule {
    re: Regex::new(r#"(?i)(?:(?:(?:\b|_)pin|(?-i:[a-z0-9](?:Pin|PIN)))(?:[_ -]?code)?|暗証番号)["']?\s*[:：=]\s*["']?([0-9]{4,12})\b"#)
        .unwrap(),
    group: 1,
    bounded: false,
    check: |_| true,
}
});

/// Not a word of a sentence.
fn like_token(v: &str) -> bool {
    is_value(v) && (v.contains(|c: char| c.is_ascii_digit()) || v.len() >= 24)
}

/// `getToken()`, `config.password`, `os.environ['X']`: how a program gets at one.
fn is_code(v: &str) -> bool {
    let name = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    let v = v.trim_end_matches(';');
    let head = v.find(['(', '[']).map_or(v, |i| &v[..i]);
    let called = head.len() < v.len() && v.ends_with([')', ']']);
    head.split('.').all(name) && (called || head.contains('.'))
}

/// The credentials the gateway itself uses for the forge, to be found in any answer, and
/// everything that looks like somebody's.
#[derive(Default)]
pub struct Redactor {
    own: Vec<String>,
}

impl Redactor {
    /// Finds each also as it stands in a URL and inside anything written in base64.
    pub fn new<'a>(own: impl IntoIterator<Item = &'a str>) -> Self {
        let mut out = Vec::new();
        for s in own.into_iter().filter(|s| !s.is_empty()) {
            out.extend([s.to_string(), super::call::escape(s), s.replace('_', "%5F")]);
            for before in 0..3 {
                // what stands before shifts the letters; the first and last ones depend on what
                // is around it, and the rest is the same wherever it is
                let bytes = [&vec![0; before], s.as_bytes()].concat();
                let from = (before * 8).div_ceil(6);
                let to = bytes.len() * 8 / 6;
                for e in [
                    STANDARD_NO_PAD.encode(&bytes),
                    URL_SAFE_NO_PAD.encode(&bytes),
                ] {
                    // too short a piece would be found in anything
                    if to >= from + 12 {
                        out.push(e[from..to].to_string());
                    }
                }
            }
        }
        // the longest first, so that no piece of it is left
        out.sort_by_key(|s| std::cmp::Reverse(s.len()));
        out.dedup();
        Redactor { own: out }
    }

    pub fn text(&self, s: &str) -> String {
        let mut out = s.to_string();
        for own in &self.own {
            if out.contains(own.as_str()) {
                out = out.replace(own.as_str(), MASK);
            }
        }
        for r in RULES.iter() {
            out = r.mask(out);
        }
        out
    }

    /// A log, where the name before a value counts too. In the texts and sources of a forge such
    /// names are everywhere.
    pub fn log(&self, s: &str) -> String {
        PIN.mask(IN_LOG.mask(self.text(s)))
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

impl Rule {
    fn mask(&self, s: String) -> String {
        let mut out = String::new();
        let mut done = 0;
        for c in self.re.captures_iter(&s) {
            let Some(m) = c.get(self.group) else { continue };
            let word = |c: char| c.is_ascii_alphanumeric();
            let runs_on = s[..m.start()].ends_with(word) || s[m.end()..].starts_with(word);
            if (self.bounded && runs_on) || !(self.check)(m.as_str()) {
                continue;
            }
            out += &s[done..m.start()];
            out += MASK;
            done = m.end();
        }
        if done == 0 {
            return s;
        }
        out + &s[done..]
    }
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
        let jwt = format!("eyJ{a36}.eyJ{a36}.{a36}");
        for (s, want) in [
            (format!("x ghp_{a36}."), format!("x {MASK}.")),
            (
                format!("GH=github_pat_{a36}_{a36}\n"),
                format!("GH={MASK}\n"),
            ),
            (format!("ghs_{a36}.{a36}.x-y_z end"), format!("{MASK} end")),
            (
                format!("https://ghp_{a36}@h.example/"),
                format!("https://{MASK}@h.example/"),
            ),
            (format!("鍵ghp_{a36}です"), format!("鍵{MASK}です")),
            ("AKIAIOSFODNN7EXAMPLE".into(), MASK.into()),
            (
                format!("AWS_SECRET_ACCESS_KEY={}", "a1/+".repeat(10)),
                format!("AWS_SECRET_ACCESS_KEY={MASK}"),
            ),
            (format!("t={jwt}"), format!("t={MASK}")),
            (
                format!("xoxe-{a36}, xoxo-{a36} npm_{a36}"),
                format!("{MASK}, {MASK} {MASK}"),
            ),
            (
                "https://me:pa@ss@h.example/x".into(),
                format!("https://me:{MASK}@h.example/x"),
            ),
            (
                "https://token0nly1234567@h.example/x".into(),
                format!("https://{MASK}@h.example/x"),
            ),
            (
                "Authorization: Bearer abcDEF123456".into(),
                format!("Authorization: Bearer {MASK}"),
            ),
            (
                "> authorization: basic bWU6cHdkMQ==".into(),
                format!("> authorization: basic {MASK}"),
            ),
            (
                "/x?sig=abc%3D&a=b&access_token=q1".into(),
                format!("/x?sig={MASK}&a=b&access_token={MASK}"),
            ),
            (
                "https://me:$ecret123@h.example/".into(),
                format!("https://me:{MASK}@h.example/"),
            ),
            (
                format!("sk-proj-{a36} pypi-{a36}{a36}"),
                format!("{MASK} {MASK}"),
            ),
            (
                "Server=db;Password=Hunter22x;".into(),
                format!("Server=db;Password={MASK};"),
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
            (
                format!("log\n{a36}\n{a36}==\n-----END RSA PRIVATE KEY-----\nok"),
                format!("log\n{MASK}\nok"),
            ),
            (
                format!(
                    "2026-01-01T00:00:00.0000000Z {a36}\n2026-01-01T00:00:00.0000000Z -----END PRIVATE KEY-----"
                ),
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
            "Authorization: Bearer $TOKEN",
            "https://me:$PASSWORD@h.example/",
            "https://me:${password}@h.example/",
            "https://me:$(pass show it)@h.example/",
            "sk-toggleable-content-label-of-a-form",
            "DB_PASSWORD=Hunter22x!",
            "dbPass: Hunter22x!",
            "admin_pw=Hunter22x!",
            "管理者パスワード（仮）：Hunter22x!",
            "PIN: 482913",
            "the bearer authentication scheme",
            "/x?token=<token>&sig=***",
            "password = config.password",
            "password = getpass()",
            "commit 6dcb09b5b57875f334f61aebed695e2e4193db5e",
        ] {
            assert_eq!(t(s), s);
        }
    }

    #[test]
    fn a_log_is_searched_by_names_too() {
        let log = |s: &str| Redactor::default().log(s);
        for (s, want) in [
            ("DB_PASSWORD=Hunter22x!", format!("DB_PASSWORD={MASK}")),
            (
                "2026-01-01T00:00:00Z   apiKey: 'a1b2c3d4e5'",
                format!("2026-01-01T00:00:00Z   apiKey: {MASK}"),
            ),
            (
                "{\"client_secret\": \"a1b2c3d4\", \"x\": 1}",
                format!("{{\"client_secret\": {MASK}, \"x\": 1}}"),
            ),
            (
                "X_TOKEN = correct-horse-battery-staple",
                format!("X_TOKEN = {MASK}"),
            ),
            ("API_KEY=abcd1234 NEXT=1", format!("API_KEY={MASK} NEXT=1")),
        ] {
            assert_eq!(log(s), want);
        }
        for name in [
            "x-api-key: ",
            "PRIVATE_KEY=",
            "SECRET_KEY_BASE=",
            "DB_PASS=",
            "db.pass: ",
            "PASS=",
            "Passphrase: ",
            "credentials: ",
            "AccessKey=",
            "dbPass: ",
            "DBPASS=",
            "DBPASS: ",
            "dbpass=",
            "MYSQLPASS=",
            "admin_pw=",
            "pw: ",
            "管理者パスワード（仮）：",
            "認証キー (本番) = ",
        ] {
            assert_eq!(log(&format!("{name}a1b2c3d4 x")), format!("{name}{MASK} x"));
        }
        for name in [
            "PIN: ",
            "pin_code=",
            "user_pin: ",
            "userPin=",
            "userPIN=",
            "暗証番号：",
        ] {
            assert_eq!(log(&format!("{name}4829 x")), format!("{name}{MASK} x"));
        }
        for s in [
            "pin: 13",
            "spin: 4829",
            "pinned: 4829",
            "bypass: a1b2c3d4",
            "gpw=a1b2c3d4",
            "MAX_TOKEN=4096",
            "--- PASS: TestLogin2 (0.00s)",
            "PASS: tests/login_2.sh",
            "bypass=a1b2c3d4",
            "BYPASS=a1b2c3d4",
            "COMPASS=a1b2c3d4",
            "ENCOMPASS: a1b2c3d4",
            "public_key: a1b2c3d4",
            "cache-key: linux-x64-a1b2c3d4",
            "DB_PASS=$DB_PASS",
            "credentials: required",
            "tokens: 123456789",
            "TOKEN=${TOKEN}",
            "TOKEN: ***",
            "PASSWORD=$DB_PASSWORD",
            "secret: inherit",
            "TOKEN_FILE=/run/a1b2c3d4",
            "token=os.environ['X1234']",
            "SECRET=/run/secrets/a1",
            "token: https://example.com/a1b2c3d4",
            "error: unexpected token: identifier",
            "PASSWORD=",
        ] {
            assert_eq!(log(s), s);
        }
    }

    #[test]
    fn the_gateways_own_credential_in_other_spellings() {
        use base64::engine::general_purpose::STANDARD;
        let own = "gho_The/Persons+Own=Credential?~99";
        let r = Redactor::new([own]);
        for before in ["", "a", "ab", "x-access-token:"] {
            let whole = format!("{before}{own}");
            for coded in [
                STANDARD.encode(&whole),
                URL_SAFE_NO_PAD.encode(format!("{whole} and more")),
            ] {
                let out = r.text(&format!("<{coded}>"));
                assert!(out.contains(MASK), "{before}: {out}");
                // what is left of it says nothing of more than its first and last letters
                assert!(out.len() < MASK.len() + 40, "{out}");
            }
        }
        assert_eq!(r.text(&format!("a{own}b")), format!("a{MASK}b"));
        let in_url = "gho_The%2FPersons%2BOwn%3DCredential%3F~99";
        assert_eq!(r.text(in_url), MASK);
        assert_eq!(Redactor::new(["gho_abc_123"]).text("gho%5Fabc%5F123"), MASK);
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
        for unit in [
            "://",
            "ghp_",
            "eyJ.",
            "eyJa-",
            "-----BEGIN ",
            "-----BEGIN PRIVATE KEY-----\n-----END ",
            "://a:",
            "a://b:",
            "AAAAAAAA\n",
            "password=",
            "?token",
        ] {
            t(&unit.repeat(1_000_000 / unit.len()));
        }
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }
}
