//! `search.issues`: issues and pull requests across the repositories that permit `search:read`.
//!
//! A search is no operation on one repository, so it has no row in the table of operations. Two
//! layers keep it to the repositories of the rules. The first is a request: they are added to the
//! query as `repo:` qualifiers. The second is a fact: the person may still write a `repo:` of their
//! own, and the forge honours it, so every result is looked at again and one from outside is
//! dropped, not reported.
//!
//! The credential is one owner's ([`Request::owner`]), so the repositories of one owner are
//! searched at a time. Where the rules have several owners that permit the search, the caller names
//! one: a list that silently leaves the others out would be taken for the whole.
//!
//! Only what a list of hits shows is given on: the text of the issue is `issue:read`, which
//! `search:read` is not.

use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::ops::Kind::{self, Int, Text};
use super::{Request, bad, escape, get, perm};
use crate::rules::{Denied, Forge, Repo, plain};

pub const NAME: &str = "search.issues";
pub const PERMISSION: &str = "search:read";
/// As much of the forge's own query as a person writes. The repositories come on top of it.
const QUERY_MAX: usize = 256;

/// The fields, and whether each is required.
pub const FIELDS: &[(&str, Kind, bool)] = &[
    ("query", Text, true),
    ("owner", Text, false),
    ("per_page", Int, false),
    ("page", Int, false),
];

pub struct Search {
    subject: String,
    repos: Vec<Arc<Repo>>,
    per_page: Option<u64>,
    /// The whole query as it goes to the forge, escaped
    q: String,
}

/// Qualifiers that name where to search. They would add to the repositories of the rules, not
/// narrow them, and what the forge says of one that is not there would tell of repositories
/// that the rules do not name.
const PLACES: &[&str] = &["repo", "org", "user", "owner"];

/// What a query is made of: the printable characters of ASCII except the backslash, whose meaning
/// in a quote is the forge's, and the letters and digits of other scripts. A sign outside ASCII
/// (a colon or bracket of full width, a joiner, a mark that cannot be seen) is refused: the forge
/// may read it as what it looks like, and the gateway cannot.
fn is_plain(c: char) -> bool {
    match c {
        ' '..='~' => c != '\\',
        // full-width letters and signs: how the forge reads `ｒｅｐｏ:` is not known here
        '\u{ff00}'..='\u{ffef}' => false,
        c => c.is_alphanumeric(),
    }
}

/// Whether the text has a qualifier of [`PLACES`], in any way it can be written: after a minus or
/// a bracket, in capitals, with quotes.
fn names_a_place(query: &str) -> bool {
    let plain: String = query
        .chars()
        .filter(|c| !matches!(c, '"' | '\'' | '`'))
        .flat_map(char::to_lowercase)
        .collect();
    PLACES.iter().any(|p| {
        let key = format!("{p}:");
        plain.match_indices(&key).any(|(i, _)| {
            let before = plain[..i].chars().next_back();
            !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
    })
}

/// Whether the brackets of the text close, ignoring what is in double quotes: a text that closes
/// the bracket put around it could leave it.
fn brackets_close(query: &str) -> bool {
    let (mut depth, mut quoted) = (0u32, false);
    for c in query.chars() {
        match c {
            '"' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => match depth.checked_sub(1) {
                Some(d) => depth = d,
                None => return false,
            },
            _ => {}
        }
    }
    depth == 0 && !quoted
}

impl Search {
    pub fn new(forge: &Forge, fields: &Map<String, Value>) -> Result<(Self, Request), Denied> {
        for (k, v) in fields {
            let Some((n, kind, _)) = FIELDS.iter().find(|f| f.0 == k) else {
                let all: Vec<&str> = FIELDS.iter().map(|f| f.0).collect();
                return Err(bad(format!(
                    "{NAME} has no field {} (it has: {})",
                    plain(k),
                    all.join(", ")
                )));
            };
            super::call::check(n, *kind, v)?;
        }
        let text = |k: &str| fields.get(k).and_then(Value::as_str);
        let query = text("query")
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .ok_or_else(|| bad(format!("{NAME} needs query")))?;
        if query.len() > QUERY_MAX || !query.chars().all(is_plain) {
            return Err(bad(format!(
                "query is a text of one line and at most {QUERY_MAX} bytes, of letters, digits and the printable signs of ASCII: no backslash, and nothing that only looks like a colon or a bracket or cannot be seen"
            )));
        }
        if names_a_place(query) {
            return Err(bad(
                "query has no repo:, org:, user: or owner: of its own: the search is of the repositories the approved rules permit (owner names whose)",
            ));
        }
        if !brackets_close(query) {
            return Err(bad("the brackets and quotes of query do not close"));
        }
        let permitted = perm(PERMISSION)?;
        let all: Vec<&Arc<Repo>> = forge
            .repos()
            .iter()
            .filter(|r| r.allowed().any(|p| p == permitted))
            .collect();
        let mut owners: Vec<&str> = all.iter().map(|r| r.owner()).collect();
        owners.sort_by_key(|o| o.to_ascii_lowercase());
        owners.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        let owner = match (text("owner"), owners.as_slice()) {
            (_, []) => {
                return Err(Denied::new(
                    "not_permitted",
                    format!("{PERMISSION} is not permitted on any repository by the approved rules"),
                ));
            }
            (Some(o), list) => list
                .iter()
                .find(|l| l.eq_ignore_ascii_case(o))
                .ok_or_else(|| {
                    Denied::new(
                        "not_permitted",
                        format!(
                            "{PERMISSION} is not permitted on any repository of {} by the approved rules (it is on those of {})",
                            plain(o),
                            list.join(", ")
                        ),
                    )
                })?,
            (None, [one]) => one,
            (None, list) => {
                return Err(bad(format!(
                    "{PERMISSION} is permitted on repositories of more than one owner ({}); name one with owner, as the forge is searched with one owner's sign-in",
                    list.join(", ")
                )));
            }
        };
        let repos: Vec<Arc<Repo>> = all
            .into_iter()
            .filter(|r| r.owner().eq_ignore_ascii_case(owner))
            .cloned()
            .collect();
        let scope: Vec<String> = repos.iter().map(|r| format!("repo:{}", r.name)).collect();
        // the person's text is one group: what is in it cannot reach the repositories
        let q = escape(&format!("({query}) {}", scope.join(" ")));
        let mut target = format!("/search/issues?q={q}");
        let per_page = fields.get("per_page").and_then(Value::as_u64);
        for (k, v) in [
            ("per_page", per_page),
            ("page", fields.get("page").and_then(Value::as_u64)),
        ] {
            if let Some(v) = v {
                target += &format!("&{k}={v}");
            }
        }
        let first = get(owner, target);
        // the repository, or the owner's where there are several
        let subject = match repos.as_slice() {
            [one] => one.name.clone(),
            _ => format!("{owner}/*"),
        };
        Ok((
            Search {
                subject,
                repos,
                per_page,
                q,
            },
            first,
        ))
    }

    /// What the record says it is about.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The path and query that ask for the page `next` names.
    pub fn target_of_page(&self, next: &(&'static str, String)) -> String {
        let per = self
            .per_page
            .map_or(String::new(), |p| format!("per_page={p}&"));
        format!(
            "/search/issues?q={}&{per}{}={}",
            self.q,
            next.0,
            escape(&next.1)
        )
    }

    /// The reply of the forge, as it is shown to the zone: the hits in the repositories that were
    /// searched, each with what a line of a list has, and nothing else.
    pub fn judge(&self, v: &mut Value) -> Result<(), Denied> {
        let unread = || Denied::new("upstream_reply", "the forge's reply is no list of hits");
        let items = v
            .get_mut("items")
            .and_then(Value::as_array_mut)
            .ok_or_else(unread)?;
        let before = items.len();
        let mut kept = Vec::new();
        for item in items.iter() {
            let url = item
                .get("repository_url")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let name = url.rsplit_once("/repos/").map_or("", |u| u.1);
            if !self.repos.iter().any(|r| r.name.eq_ignore_ascii_case(name)) {
                continue;
            }
            kept.push(hit(item));
        }
        let dropped = kept.len() != before;
        *items = kept;
        // the forge's count is of all it found: where one was dropped it says how many there are
        // elsewhere, so it is not given on. Else it says where the forge's 1000 end
        let total = v.get("total_count").and_then(Value::as_u64);
        let total = total.ok_or_else(unread)?;
        let incomplete = v.get("incomplete_results").and_then(Value::as_bool);
        let items = v["items"].take();
        *v = json!({"incomplete_results": incomplete.unwrap_or(false), "items": items});
        if !dropped {
            v["total_count"] = total.into();
        }
        Ok(())
    }
}

/// What the zone is told when the forge cannot search a repository of the rules: it says which
/// ones, with its reasons, and which it does not see is not for the zone to learn.
pub const CANNOT: &str = "the forge cannot search one of the repositories of the approved rules (it may not exist, or the sign-in may not see it), or does not take the query";

/// Whether a 422 is about the repositories and not about the query.
pub fn is_about_places(v: &Value) -> bool {
    let text = v.to_string().to_ascii_lowercase();
    text.contains("cannot be searched")
        || text.contains("do not exist")
        || text.contains("repositor")
}

/// One hit, as the forge has it, with the fields of a line.
fn hit(i: &Value) -> Value {
    let get = |k: &str| i.get(k).cloned().unwrap_or(Value::Null);
    let logins = |k: &str| -> Vec<Value> {
        let all = i.get(k).and_then(Value::as_array);
        let login = |a: &Value| a.get("login").cloned().map(|l| json!({"login": l}));
        all.map_or(vec![], |a| a.iter().filter_map(login).collect())
    };
    let mut out = json!({
        "number": get("number"), "title": get("title"), "state": get("state"),
        "repository_url": get("repository_url"), "html_url": get("html_url"), "updated_at": get("updated_at"),
        "user": {"login": i.pointer("/user/login")},
        "assignees": logins("assignees"),
        "milestone": i.pointer("/milestone/title").map(|t| json!({"title": t})),
    });
    if i.get("pull_request").is_some_and(|p| !p.is_null()) {
        out["pull_request"] = json!({});
    }
    out
}
