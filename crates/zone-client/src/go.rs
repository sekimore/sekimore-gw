//! Operations of one service, and their lists page by page. A part is never given for the whole.

use std::collections::HashSet;
use std::io::Write;

use serde_json::{Map, Value, json};

use crate::api::{self, Answer, FAILED, Fail, Place, Service, USAGE, fail};
use crate::args::Args;
use crate::describe::{Command, Description};
use crate::{show, text};

/// Pages of one list. The forge has no list this long that anybody reads.
const MAX_PAGES: usize = 200;
/// Pages read for one page of a list that is filtered here.
const SCAN_PAGES: usize = 20;
/// The reader of the output is gone.
const NO_READER: i32 = 141;
const BAD_CURSOR: &str =
    "--after takes the cursor a previous page printed (for example 2.0.30), unchanged";

pub struct Out<'a> {
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
}

impl Out<'_> {
    pub fn say(&mut self, l: impl AsRef<str>) -> Result<(), Fail> {
        writeln!(self.out, "{}", l.as_ref()).or_else(|_| fail(NO_READER, ""))
    }

    pub fn note(&mut self, l: impl AsRef<str>) {
        let _ = writeln!(self.err, "{}", l.as_ref());
    }

    pub fn json(&mut self, v: &Value) -> Result<(), Fail> {
        self.say(text::json(v, true))
    }
}

pub struct Go<'a, 'b> {
    pub place: &'a Place,
    pub service: &'a Service,
    pub description: &'a Description,
    pub out: &'a mut Out<'b>,
    pub repo: String,
}

/// A line under a page: of its items, whether there are more, and how many the forge says there are.
pub type Tail<'a> = dyn Fn(&[Value], bool, Option<u64>) -> Option<String> + 'a;

/// Where a list goes on: `page` or `after`, and its value.
type Next = (String, String);

struct Page {
    items: Vec<Value>,
    next: Option<Next>,
    total: Option<u64>,
}

/// Which part of a list is asked for.
pub struct Part {
    pub limit: usize,
    after: Option<String>,
    all: bool,
    json: bool,
}

impl Part {
    pub fn read(args: &mut Args, limit: Option<u64>) -> Result<Part, Fail> {
        // a list without `--limit` is that of the files
        let limit = match limit {
            Some(n) => args
                .number("limit")?
                .filter(|n| *n > 0)
                .unwrap_or(n)
                .min(100),
            None => 300,
        };
        let part = Part {
            limit: limit as usize,
            // a loop begins with an empty one
            after: args.loose("after")?.filter(|a| !a.is_empty()),
            all: args.flag("all")?,
            json: args.flag("json")?,
        };
        if part.all && part.after.is_some() {
            return fail(
                USAGE,
                "--all reads every page from the first on: it does not go with --after",
            );
        }
        Ok(part)
    }
}

/// A list as it is asked for, filtered and shown.
pub struct List<'a> {
    pub op: &'a str,
    pub fields: Value,
    /// Something is filtered here
    pub keep: Option<&'a dyn Fn(&Value) -> bool>,
    pub json: &'a dyn Fn(&Value) -> Value,
    /// Of what `json` gave
    pub line: &'a dyn Fn(&Value) -> String,
    /// Said when there is nothing at all
    pub none: String,
}

pub fn object(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// `2.10.30`: page 2 of 30 a page, without its first 10. A forge's own cursor stands for the page.
fn cursor(next: &Next, skip: usize, per: usize) -> String {
    format!("{}.{skip}.{per}", next.1)
}

fn read_cursor(s: &str) -> Option<(Next, usize, usize)> {
    let mut parts = s.trim().rsplitn(3, '.');
    let per: usize = parts.next()?.parse().ok()?;
    let skip: usize = parts.next()?.parse().ok()?;
    let at = parts.next()?;
    let is_page = at.len() <= 7 && at.bytes().all(|b| b.is_ascii_digit());
    let fits = (1..=100).contains(&per)
        && skip < per
        && !at.is_empty()
        && at.bytes().all(|b| b.is_ascii_graphic());
    fits.then(|| {
        (
            (if is_page { "page" } else { "after" }.into(), at.into()),
            skip,
            per,
        )
    })
}

impl Go<'_, '_> {
    pub fn op(&self, name: &str) -> Result<&Command, Fail> {
        match self.description.op(name) {
            Some(c) => match &c.hidden {
                Some(why) => fail(
                    FAILED,
                    format!(
                        "{name} needs {why}, which this program does not know. It is older than the gateway"
                    ),
                ),
                None => Ok(c),
            },
            None => fail(
                FAILED,
                format!("this gateway has no {name}: it cannot do that here"),
            ),
        }
    }

    /// Whether an operation takes this argument.
    pub fn takes(&self, name: &str, arg: &str) -> bool {
        self.description.op(name).is_some_and(|c| c.has(arg))
    }

    pub async fn call(&self, name: &str, fields: &Map<String, Value>) -> Result<Answer, Fail> {
        let way = self.op(name)?.way();
        api::call(self.place, self.service, name, way, fields, None).await
    }

    /// With the repository of the command line, where the operation takes one and none is named.
    pub fn with_repo(&self, name: &str, mut fields: Value) -> Value {
        if fields["repo"].is_null() && self.takes(name, "repo") {
            fields["repo"] = json!(self.repo);
        }
        fields
    }

    fn fields(&self, name: &str, more: Value) -> Map<String, Value> {
        object(self.with_repo(name, more))
    }

    /// One object of the repository.
    pub async fn get(&self, name: &str, more: Value) -> Result<Value, Fail> {
        let v = self.call(name, &self.fields(name, more)).await?.json()?;
        if v.is_object() {
            Ok(v)
        } else {
            fail(FAILED, format!("{name}: the answer cannot be read"))
        }
    }

    pub async fn body(&self, name: &str, more: Value) -> Result<String, Fail> {
        let a = self.call(name, &self.fields(name, more)).await?;
        Ok(String::from_utf8_lossy(&a.body).into_owned())
    }

    async fn page(
        &self,
        name: &str,
        fields: &Map<String, Value>,
        size: usize,
        at: Option<&Next>,
    ) -> Result<Page, Fail> {
        let mut fields = fields.clone();
        let first = self.op(name)?.has("first");
        fields.insert(if first { "first" } else { "per_page" }.into(), json!(size));
        if let Some((k, v)) = at {
            let page = v.parse::<u64>().ok().filter(|_| k == "page");
            fields.insert(k.clone(), page.map_or(json!(v), |n| json!(n)));
        }
        let answer = self.call(name, &fields).await?;
        let whole = answer.json()?;
        let unread = || Fail {
            code: FAILED,
            why: format!("{name}: the answer cannot be read: it is no list"),
            ..Fail::default()
        };
        if first {
            let c = connection(&whole).ok_or_else(unread)?;
            let more = c
                .pointer("/pageInfo/hasNextPage")
                .and_then(Value::as_bool)
                .ok_or_else(unread)?;
            let end = c.pointer("/pageInfo/endCursor").and_then(Value::as_str);
            if more && end.is_none() {
                return fail(
                    FAILED,
                    format!("{name}: there is more, and the answer does not say where"),
                );
            }
            return Ok(Page {
                items: c["nodes"].as_array().ok_or_else(unread)?.clone(),
                next: end.filter(|_| more).map(|e| ("after".into(), e.into())),
                total: c["totalCount"].as_u64(),
            });
        }
        let total = whole["total_count"].as_u64();
        let items = match whole {
            Value::Array(a) => a,
            Value::Object(o) => {
                let list = |(_, v)| {
                    if let Value::Array(a) = v {
                        Some(a)
                    } else {
                        None
                    }
                };
                // of an object that has its list under a name of its own, such as `jobs`
                let mut lists = o.into_iter().filter_map(list);
                match (lists.next(), lists.next()) {
                    (Some(a), None) => a,
                    _ => return Err(unread()),
                }
            }
            _ => return Err(unread()),
        };
        Ok(Page {
            items,
            next: answer.next,
            total,
        })
    }

    /// The items of one GraphQL answer, and how many there are in all.
    pub fn nodes(&self, name: &str, v: &Value) -> Result<(Vec<Value>, Option<u64>), Fail> {
        match connection(v) {
            Some(c) if c["nodes"].is_array() => {
                Ok((show::list(c, "/nodes").to_vec(), c["totalCount"].as_u64()))
            }
            _ => fail(
                FAILED,
                format!("{name}: the answer cannot be read: it is no list"),
            ),
        }
    }

    /// Where a GraphQL answer goes on, and how many items it has.
    pub fn more(&self, v: &Value) -> Option<(String, usize)> {
        let c = connection(v)?;
        let end = c.pointer("/pageInfo/endCursor").and_then(Value::as_str)?;
        (c.pointer("/pageInfo/hasNextPage")? == true)
            .then(|| (end.into(), show::list(c, "/nodes").len()))
    }

    /// The first `enough` items and whatever came with them on their page, or an error.
    pub async fn first(&self, name: &str, more: Value, enough: usize) -> Result<Vec<Value>, Fail> {
        Ok(self.up_to(name, more, enough).await?.0)
    }

    /// The same, and how many the forge says there are. Fewer than that and than `enough` is an
    /// error: what is missing could be what matters.
    pub async fn up_to(
        &self,
        name: &str,
        more: Value,
        enough: usize,
    ) -> Result<(Vec<Value>, Option<u64>), Fail> {
        let fields = self.fields(name, more);
        let (mut all, mut at, mut seen) = (Vec::new(), None, HashSet::new());
        for _ in 0..MAX_PAGES {
            let p = self.page(name, &fields, 100, at.as_ref()).await?;
            all.extend(p.items);
            at = p.next;
            if all.len() >= enough {
                return Ok((all, p.total));
            }
            match &at {
                None => {
                    let n = all.len();
                    return match p.total {
                        Some(t) if t > n as u64 => fail(
                            FAILED,
                            format!(
                                "{name}: the forge gave only {n} of {t}: nothing can be said from it"
                            ),
                        ),
                        t => Ok((all, t)),
                    };
                }
                Some(a) if !seen.insert(a.clone()) => break,
                _ => {}
            }
        }
        let n = all.len();
        fail(
            FAILED,
            format!("{name}: the list does not come to an end ({n} items read)"),
        )
    }

    pub async fn every(&self, name: &str, more: Value) -> Result<Vec<Value>, Fail> {
        self.first(name, more, usize::MAX).await
    }

    /// Up to `limit` items from `after` on, and where the next ones are.
    async fn window(
        &self,
        l: &List<'_>,
        limit: usize,
        after: Option<&str>,
    ) -> Result<(Vec<Value>, Option<String>, Option<u64>), Fail> {
        let fields = self.fields(l.op, l.fields.clone());
        let size = if l.keep.is_some() {
            100
        } else {
            limit.min(100)
        };
        let (mut at, mut skip, per) = match after {
            Some(a) => read_cursor(a).map_or_else(|| fail(FAILED, BAD_CURSOR), Ok)?,
            None => (("page".into(), "1".into()), 0, size),
        };
        let (mut out, mut total) = (Vec::new(), None);
        for _ in 0..SCAN_PAGES {
            let first = at.1 == "1" && at.0 == "page";
            let page = self
                .page(l.op, &fields, per, (!first).then_some(&at))
                .await?;
            total = page.total;
            for (i, v) in page.items.into_iter().enumerate().skip(skip) {
                if l.keep.is_some_and(|keep| !keep(&v)) {
                    continue;
                }
                if out.len() == limit {
                    return Ok((out, Some(cursor(&at, i, per)), total));
                }
                out.push(v);
            }
            match page.next {
                None => return Ok((out, None, total)),
                Some(n) if n == at => {
                    return fail(
                        FAILED,
                        format!(
                            "{}: the forge names the same page again as the next one",
                            l.op
                        ),
                    );
                }
                Some(n) => (at, skip) = (n, 0),
            }
            if out.len() == limit {
                break;
            }
        }
        Ok((out, Some(cursor(&at, 0, per)), total))
    }

    /// Shows a list as the 0.3 gateway's command does: the page asked for and how to get the next
    /// one, or with `--all` every page. `tail` is a line under a page: of its items, whether
    /// there are more, and how many the forge says there are in all.
    pub async fn list(&mut self, part: Part, l: List<'_>, tail: &Tail<'_>) -> Result<(), Fail> {
        let (mut after, mut joined, mut printed, mut seen) =
            (part.after, Vec::new(), false, HashSet::new());
        loop {
            let limit = if part.all { 100 } else { part.limit };
            let (items, next, total) = self.window(&l, limit, after.as_deref()).await?;
            let items: Vec<Value> = items.iter().map(l.json).collect();
            if part.json {
                joined.extend(items);
            } else {
                for i in &items {
                    self.out.say((l.line)(i))?;
                }
                printed |= !items.is_empty();
                if printed || next.is_some() {
                    if let Some(t) = tail(&items, next.is_some(), total) {
                        self.out.say(t)?;
                    }
                } else {
                    self.out.say(&l.none)?;
                }
            }
            let Some(next) = next.map(|n| text::line(&n)) else {
                break;
            };
            if part.all {
                if !seen.insert(next.clone()) || seen.len() > MAX_PAGES {
                    return fail(
                        FAILED,
                        format!("{}: the list does not come to an end", l.op),
                    );
                }
                after = Some(next);
                continue;
            }
            let more = format!("(more on GitHub: --after {next} for the next page");
            if part.json {
                self.out.note(format!("sekimore: {more})"));
            } else {
                self.out.say(format!("{more}, or --all for every page)"))?;
            }
            break;
        }
        if part.json {
            self.out.json(&Value::Array(joined))?;
        }
        Ok(())
    }
}

/// The part of a GraphQL answer that has the pages.
fn connection(v: &Value) -> Option<&Value> {
    let o = v.as_object()?;
    if o.contains_key("pageInfo") && o.contains_key("nodes") {
        return Some(v);
    }
    o.values().find_map(connection)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_is_read_as_it_was_written() {
        for (next, skip, per) in [
            (("page", "4"), 10, 30),
            (("after", "Y3Vyc29yOnYyOpHO=="), 0, 100),
            (("after", "a.b"), 1, 2),
        ] {
            let next: Next = (next.0.into(), next.1.into());
            assert_eq!(
                read_cursor(&cursor(&next, skip, per)),
                Some((next, skip, per))
            );
        }
        for s in [
            "", "2", "2.0", "2.0.0", "2.0.101", "2.30.30", "2.x.30", ".0.30", "a b.0.30", "2.-1.30",
        ] {
            assert_eq!(read_cursor(s), None, "{s}");
        }
    }
}
