//! From what the zone sent to an operation with its fields. Upstream gets a request written from
//! those fields and nothing that was only passed along.

use serde_json::{Map, Value};

use super::ops::{Kind, OPS, Op};
use crate::rules::{Denied, plain, valid_full_name};

/// Bytes of a request body that is read at all.
pub const MAX_BODY: usize = 1 << 20;

/// An operation, the repository it is for, and its fields, all checked for their form.
#[derive(Clone)]
pub struct Call {
    pub op: &'static Op,
    pub repo: String,
    /// In the order of the path
    path: Vec<(&'static str, String)>,
    query: Vec<(&'static str, String)>,
    pub body: Map<String, Value>,
    /// See [`Call::set_path_number`]
    on: Option<String>,
}

fn bad(why: impl Into<String>) -> Denied {
    Denied::new("bad_request", why)
}

pub(super) fn names(path: &'static str) -> impl Iterator<Item = &'static str> {
    path.split('/')
        .filter_map(|s| s.strip_prefix('{')?.strip_suffix('}'))
}

pub(super) fn is_number(name: &str) -> bool {
    matches!(name, "number" | "id")
}

/// What the forge serves below a commit or a branch.
const BELOW: &[&str] = &[
    "branches-where-head",
    "check-runs",
    "check-suites",
    "comments",
    "protection",
    "pulls",
    "rename",
    "status",
    "statuses",
];

/// A text that becomes one segment of a path. A forge may undo the escapes before it takes the
/// path apart, so nothing in it may be a step to somewhere else even then.
pub(super) fn segment(name: &str, s: &str) -> Result<String, Denied> {
    if is_number(name) {
        let ok = (1..=19).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
        return if ok {
            Ok(s.to_string())
        } else {
            Err(bad(format!("{name} is a number")))
        };
    }
    // `main%2Fprotection` would be the protection of main to a forge that undoes the escape first
    let below = matches!(name, "ref" | "branch")
        && s.split(['/', '\\'])
            .skip(1)
            .any(|p| BELOW.iter().any(|b| b.eq_ignore_ascii_case(p)));
    if below {
        return Err(bad(format!(
            "{name}: {} could be read as something below a {name}, not as its name. Name the commit by its SHA instead",
            plain(s)
        )));
    }
    let steps = s
        .split(['/', '\\'])
        .any(|p| p.is_empty() || p == "." || p == "..");
    if steps || s.len() > 1024 || s.chars().any(char::is_control) || s.contains('%') {
        return Err(bad(format!(
            "{name}: {} cannot be used in a path",
            plain(s)
        )));
    }
    Ok(s.to_string())
}

pub(super) fn escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out += &format!("%{b:02X}"),
        }
    }
    out
}

pub(super) fn unescape(s: &str, plus: bool) -> Option<String> {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
                out.push((hex(b.get(i + 1))? * 16 + hex(b.get(i + 2))?) as u8);
                i += 2;
            }
            b'+' if plus => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// The notes of a review as the forge takes them: `line` is a number of the new file (`side` LEFT:
/// of the old one), and `start_line` the first of several. The forge wants that left out, not
/// null, and refuses it when it is the same line.
fn notes(v: &Value) -> Result<Value, Denied> {
    let form = || {
        bad(
            "comments is a list of up to 100, each with path, line and body, and if need be side, start_line and start_side",
        )
    };
    let list = v.as_array().filter(|a| a.len() <= 100).ok_or_else(form)?;
    let note = |n: &Value| {
        let mut n = n.as_object()?.clone();
        n.retain(|_, v| !v.is_null());
        let fits = |(k, v): (&String, &Value)| match k.as_str() {
            "path" | "body" => v.is_string(),
            "line" | "start_line" => v.as_u64().is_some_and(|l| l > 0),
            "side" | "start_side" => matches!(v.as_str(), Some("LEFT" | "RIGHT")),
            _ => false,
        };
        let whole = ["path", "line", "body"].iter().all(|k| n.contains_key(*k));
        if !whole || !n.iter().all(fits) {
            return None;
        }
        // the new file when left out, and one line when there is only one side
        let side = |k: &str| n.get(k).and_then(Value::as_str);
        let last = side("side").unwrap_or("RIGHT");
        if n.get("start_line") == n.get("line") && side("start_side").unwrap_or(last) == last {
            n.remove("start_line");
            n.remove("start_side");
        }
        Some(Value::Object(n))
    };
    let all: Option<Vec<Value>> = list.iter().map(note).collect();
    Ok(all.ok_or_else(form)?.into())
}

/// Checks a field and gives it back as it goes into a body.
pub(super) fn check(name: &str, kind: Kind, v: &Value) -> Result<Value, Denied> {
    let ok = match kind {
        Kind::Notes => return notes(v),
        Kind::Text => v.is_string(),
        Kind::Int => v.is_u64(),
        Kind::IntOrNull => v.is_u64() || v.is_null(),
        Kind::Flag => v.is_boolean(),
        Kind::OneOf(list) => {
            if !v.as_str().is_some_and(|s| list.contains(&s)) {
                return Err(bad(format!("{name} is one of {}", list.join(", "))));
            }
            true
        }
        Kind::Texts => v
            .as_array()
            .is_some_and(|a| a.len() <= 100 && a.iter().all(Value::is_string)),
        Kind::Inputs => v.as_object().is_some_and(|o| {
            o.values()
                .all(|v| v.is_string() || v.is_number() || v.is_boolean())
        }),
    };
    let want = match kind {
        Kind::Text => "a text",
        Kind::Int => "a number",
        Kind::IntOrNull => "a number or null",
        Kind::Flag => "true or false",
        Kind::Texts => "a list of texts",
        _ => "names, each with a text, number or true/false",
    };
    let range = match name {
        "per_page" => Some(100),
        "page" => Some(1_000_000),
        _ => None,
    };
    if let (Some(max), Some(n)) = (range, v.as_u64()) {
        if !(1..=max).contains(&n) {
            return Err(bad(format!("{name} is a number from 1 to {max}")));
        }
    }
    if ok {
        Ok(v.clone())
    } else {
        Err(bad(format!("{name} is {want}")))
    }
}

fn query_text(v: Value) -> String {
    match v {
        Value::String(s) => s,
        v => v.to_string(),
    }
}

impl Call {
    /// Recognises a request of the forge's own REST API. `target` is path and query as sent.
    pub fn from_http(method: &str, target: &str, body: &[u8]) -> Result<Self, Denied> {
        let unknown = || {
            Denied::new(
                "no_operation",
                format!(
                    "{} {} is not an operation the gateway knows",
                    plain(method),
                    plain(target.split('?').next().unwrap_or(""))
                ),
            )
        };
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut parts = path
            .strip_prefix("/repos/")
            .ok_or_else(unknown)?
            .splitn(3, '/');
        let repo = format!(
            "{}/{}",
            parts.next().unwrap_or(""),
            parts.next().unwrap_or("")
        );
        if !valid_full_name(&repo) {
            return Err(unknown());
        }
        let (op, path) = at(method, parts.next()).ok_or_else(unknown)?;
        let path = path.into_iter().map(|(n, s)| {
            let s = unescape(s, false).ok_or_else(|| bad(format!("{n}: not a valid escape")))?;
            Ok((n, segment(n, &s)?))
        });
        let mut call = Call {
            op,
            repo,
            path: path.collect::<Result<_, Denied>>()?,
            query: Vec::new(),
            body: Map::new(),
            on: None,
        };
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let v = unescape(v, true).ok_or_else(|| bad("the query has an invalid escape"))?;
            let number = op
                .query
                .iter()
                .any(|(n, kind)| *n == k && *kind == Kind::Int);
            let v = match v.parse::<u64>() {
                Ok(n) if number => Value::from(n),
                _ => Value::from(v),
            };
            call.add_query(k, &v)?;
        }
        if body.len() > MAX_BODY {
            return Err(bad(format!("the body is larger than {MAX_BODY} bytes")));
        }
        if !body.iter().all(u8::is_ascii_whitespace) {
            let Ok(Value::Object(o)) = serde_json::from_slice(body) else {
                return Err(bad("the body is not a JSON object"));
            };
            for (k, v) in &o {
                call.add_body(k, v)?;
            }
        }
        Ok(call)
    }

    /// The same by the operation's name, with all fields in one object.
    pub fn from_fields(
        op: &'static Op,
        repo: &str,
        fields: &Map<String, Value>,
    ) -> Result<Self, Denied> {
        if !valid_full_name(repo) {
            return Err(bad("repo is org/repo"));
        }
        let mut path = Vec::new();
        for n in names(op.path) {
            let v = fields
                .get(n)
                .ok_or_else(|| bad(format!("{} needs {n}", op.name)))?;
            let v = match v {
                Value::String(s) => s.clone(),
                Value::Number(i) => i.to_string(),
                _ => return Err(bad(format!("{n} is a text or a number"))),
            };
            path.push((n, segment(n, &v)?));
        }
        let mut call = Call {
            op,
            repo: repo.to_string(),
            path,
            query: Vec::new(),
            body: Map::new(),
            on: None,
        };
        for (k, v) in fields
            .iter()
            .filter(|(k, _)| !names(op.path).any(|n| n == k.as_str()))
        {
            if op.query.iter().any(|(n, _)| n == k) {
                call.add_query(k, v)?;
            } else {
                call.add_body(k, v)?;
            }
        }
        Ok(call)
    }

    fn no_field(&self, k: &str) -> Denied {
        let all: Vec<&str> = names(self.op.path)
            .chain(self.op.query.iter().chain(self.op.body).map(|f| f.0))
            .collect();
        let all = if all.is_empty() {
            "none".into()
        } else {
            all.join(", ")
        };
        bad(format!(
            "{} has no field {} (it has: {all})",
            self.op.name,
            plain(k)
        ))
    }

    fn add_query(&mut self, k: &str, v: &Value) -> Result<(), Denied> {
        let Some((n, kind)) = self.op.query.iter().find(|(n, _)| *n == k) else {
            return Err(self.no_field(k));
        };
        if self.query.iter().any(|q| q.0 == *n) {
            return Err(bad(format!("{n} is given twice")));
        }
        self.query.push((n, query_text(check(n, *kind, v)?)));
        Ok(())
    }

    fn add_body(&mut self, k: &str, v: &Value) -> Result<(), Denied> {
        let Some((n, kind)) = self.op.body.iter().find(|(n, _)| *n == k) else {
            return Err(self.no_field(k));
        };
        // clients send null for what they leave out
        if v.is_null() && *kind != Kind::IntOrNull {
            return Ok(());
        }
        let v = check(n, *kind, v)?;
        // to the forge an empty list of notes is not the same as none
        if *kind == Kind::Notes && v.as_array().is_some_and(Vec::is_empty) {
            return Ok(());
        }
        self.body.insert(n.to_string(), v);
        Ok(())
    }

    pub fn path_field(&self, name: &str) -> &str {
        self.path
            .iter()
            .find(|p| p.0 == name)
            .map_or("", |p| p.1.as_str())
    }

    pub fn set_path_field(&mut self, name: &str, v: String) {
        self.path
            .iter_mut()
            .filter(|p| p.0 == name)
            .for_each(|p| p.1 = v.clone());
    }

    pub fn has_query(&self, name: &str) -> bool {
        self.query.iter().any(|q| q.0 == name)
    }

    /// Takes a field out of the query.
    pub fn take_query(&mut self, name: &str) -> Option<String> {
        let i = self.query.iter().position(|q| q.0 == name)?;
        Some(self.query.remove(i).1)
    }

    pub fn set_query(&mut self, name: &'static str, v: String) {
        self.query.retain(|q| q.0 != name);
        self.query.push((name, v));
    }

    /// The issue a comment is on, for a call that names only the comment.
    pub fn set_path_number(&mut self, n: u64) {
        self.on = Some(n.to_string());
    }

    /// The issue or pull request the call is about.
    pub fn number(&self) -> &str {
        self.on
            .as_deref()
            .unwrap_or_else(|| self.path_field("number"))
    }

    pub fn text(&self, name: &str) -> Option<&str> {
        self.body.get(name)?.as_str()
    }

    /// Path and query for upstream.
    pub fn target(&self) -> String {
        self.with_query(self.query.iter())
    }

    /// The same for the page that `next` names in place of the one asked for.
    pub fn target_of_page(&self, next: &(&'static str, String)) -> String {
        let kept = self
            .query
            .iter()
            .filter(|q| q.0 != "page" && q.0 != "after");
        self.with_query(kept.chain([next]))
    }

    fn with_query<'a>(&self, query: impl Iterator<Item = &'a (&'static str, String)>) -> String {
        let mut t = format!("/repos/{}", self.repo);
        for s in self.op.path.split('/').filter(|s| !s.is_empty()) {
            t.push('/');
            match s.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                Some(n) => t += &escape(self.path_field(n)),
                None => t += s,
            }
        }
        for (i, (k, v)) in query.enumerate() {
            t += &format!("{}{k}={}", if i == 0 { '?' } else { '&' }, escape(v));
        }
        t
    }
}

/// The operation at this path of a repository, and what stands for the names in it.
pub(super) fn at<'a>(
    method: &str,
    rest: Option<&'a str>,
) -> Option<(&'static Op, Vec<(&'static str, &'a str)>)> {
    let segments: Vec<&str> = rest.map_or(vec![], |r| r.split('/').collect());
    let mut ops = OPS.iter().filter(|o| o.method == method);
    ops.find_map(|o| Some((o, take_path(o.path, &segments)?)))
}

/// Whether the segments are this path, and what stands for its names.
fn take_path<'a>(path: &'static str, segments: &[&'a str]) -> Option<Vec<(&'static str, &'a str)>> {
    let mut want = path.split('/').skip(1);
    let mut out = Vec::new();
    for s in segments {
        let w = want.next()?;
        match w.strip_prefix('{').and_then(|w| w.strip_suffix('}')) {
            Some(n) if is_number(n) && (s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit())) => {
                return None;
            }
            Some(n) => out.push((n, *s)),
            None if w == *s => {}
            None => return None,
        }
    }
    want.next().is_none().then_some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use serde_json::json;

    #[test]
    fn every_operation_is_found_by_its_own_request() {
        for op in OPS {
            let fill = |s: &str| {
                if is_number(s) {
                    "7".to_string()
                } else {
                    "a b/c".to_string()
                }
            };
            let fields: Map<String, Value> = names(op.path)
                .map(|n| (n.to_string(), json!(fill(n))))
                .collect();
            let named = Call::from_fields(op, "org/app", &fields).unwrap();
            let target = named.target();
            let read = Call::from_http(op.method, &target, b"").unwrap();
            assert_eq!(read.op.name, op.name, "{target}");
            assert_eq!(read.target(), target);
        }
    }

    #[test]
    fn requests_are_written_anew() {
        let c = Call::from_http(
            "GET",
            "/repos/org/app/pulls?state=open&head=org%3Afeature%2Fx+y&per_page=5&page=2",
            b"",
        )
        .unwrap();
        assert_eq!(
            c.target(),
            "/repos/org/app/pulls?state=open&head=org%3Afeature%2Fx%20y&per_page=5&page=2"
        );
        assert_eq!(
            c.target_of_page(&("page", "3".into())),
            "/repos/org/app/pulls?state=open&head=org%3Afeature%2Fx%20y&per_page=5&page=3"
        );
        let c = Call::from_http(
            "POST",
            "/repos/org/app/pulls",
            br#"{"title":"a","title":"b","draft":null,"head":"x"}"#,
        )
        .unwrap();
        assert_eq!(Value::Object(c.body), json!({"title": "b", "head": "x"}));
    }

    #[test]
    fn what_is_not_an_operation_is_refused() {
        for (m, t) in [
            ("GET", "/user"),
            ("GET", "/"),
            ("GET", "/repos/org"),
            ("GET", "/repos/org/app/"),
            ("GET", "/repos/org/app/keys"),
            ("POST", "/repos/org/app/git/refs"),
            ("PUT", "/repos/org/app/contents/x"),
            ("DELETE", "/repos/org/app"),
            ("GET", "/repos/org/../app/pulls"),
            ("GET", "/repos/org/%61pp/pulls"),
            ("GET", "//repos/org/app/pulls"),
            ("GET", "/repos/org/app//pulls"),
            ("GET", "/repos/org/app/pulls/"),
            ("GET", "/repos/org/app/pulls/7x"),
            ("GET", "/repos/org/app/pulls/7/../../issues"),
            ("get", "/repos/org/app/pulls"),
            ("POST", "/graphql"),
        ] {
            assert_eq!(
                Call::from_http(m, t, b"").err().unwrap().kind,
                "no_operation",
                "{m} {t}"
            );
        }
    }

    #[test]
    fn fields_have_a_form() {
        for (m, t, b) in [
            ("GET", "/repos/org/app/pulls?per_page=101", ""),
            ("GET", "/repos/org/app/pulls?page=0", ""),
            ("GET", "/repos/org/app/pulls?page=-1", ""),
            ("GET", "/repos/org/app/pulls?state=merged", ""),
            ("GET", "/repos/org/app/pulls?state=open&state=all", ""),
            ("GET", "/repos/org/app/pulls?token=x", ""),
            ("GET", "/repos/org/app/pulls?head=%zz", ""),
            ("GET", "/repos/org/app/pulls/99999999999999999999", ""),
            ("GET", "/repos/org/app/releases/tags/..", ""),
            ("GET", "/repos/org/app/releases/tags/%2e%2e", ""),
            ("GET", "/repos/org/app/releases/tags/a%2F..%2F..%2Fx", ""),
            ("GET", "/repos/org/app/releases/tags/a%252F..", ""),
            ("GET", "/repos/org/app/releases/tags/a%0Ab", ""),
            ("GET", "/repos/org/app/commits/main%2Fcheck-runs", ""),
            ("GET", "/repos/org/app/commits/me%2Fmain%2Fpulls", ""),
            ("GET", "/repos/org/app/commits/main%2FCheck-Runs", ""),
            ("GET", "/repos/org/app/commits/main%5Cstatus", ""),
            ("GET", "/repos/org/app/branches/main%2Fprotection", ""),
            ("GET", "/repos/org/app/branches/main%2Fprotection%2Fx", ""),
            ("POST", "/repos/org/app/issues", "[]"),
            ("POST", "/repos/org/app/issues", "title=x"),
            ("POST", "/repos/org/app/issues", r#"{"title": 1}"#),
            ("POST", "/repos/org/app/issues", r#"{"labels": ["a", 1]}"#),
            ("POST", "/repos/org/app/issues", r#"{"typ": "x"}"#),
            (
                "POST",
                "/repos/org/app/pulls",
                r#"{"head_repo": "other/app"}"#,
            ),
            (
                "POST",
                "/repos/org/app/releases",
                r#"{"target_commitish": "main"}"#,
            ),
            (
                "PUT",
                "/repos/org/app/pulls/7/merge",
                r#"{"merge_method": "force"}"#,
            ),
            ("GET", "/repos/org/app/issues/7", r#"{"a": 1}"#),
        ] {
            assert_eq!(
                Call::from_http(m, t, b.as_bytes()).err().unwrap().kind,
                "bad_request",
                "{m} {t} {b}"
            );
        }
        // a slash in a name is no harm by itself
        for t in [
            "commits/me%2Fmain",
            "branches/pulls%2Fx",
            "releases/tags/v1%2Fstatus",
        ] {
            assert!(
                Call::from_http("GET", &format!("/repos/org/app/{t}"), b"").is_ok(),
                "{t}"
            );
        }
        let c = Call::from_http(
            "PATCH",
            "/repos/org/app/issues/7",
            br#"{"milestone": null}"#,
        )
        .unwrap();
        assert_eq!(c.body["milestone"], Value::Null);
    }
}
