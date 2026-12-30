//! `github project …`: a board, in the form of the 0.3 gateway. The forge narrows nothing here: a
//! filter or an order reads the whole board, since of one page it would say something false.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use crate::api::{FAILED, Fail, MAYBE_DONE, USAGE, fail};
use crate::args::Args;
use crate::github::{needed, needed_text};
use crate::go::Go;
use crate::show::{self, at, int, list, raw};
use crate::text::line;

const FILTERS: &str = "[--status <VALUE>] [--field <NAME=VALUE>]… [--iteration current|next|previous] [--assignee <LOGIN|none>] [--milestone <TITLE|none>] [--labels a,b] [--repository <ORG/REPO>] [--state open|closed|all] [--type issue|pr|draft] [--since <DATE>] [--archived|--include-archived]";

/// Words, options and what it does.
pub const COMMANDS: [(&str, &str, &str); 7] = [
    (
        "project list",
        "[--board <N>] [--first 20] [--after <CURSOR>|--all] [--sort updated] [--json] and what narrows it, as for project summary",
        "List project items",
    ),
    (
        "project summary",
        FILTERS,
        "Count the items of a board by a field (--by, Status when left out) and by assignee",
    ),
    (
        "project fields",
        "[--board <N>] [--first 50]",
        "List the board's fields and the option ids of every single-select (needed by update-item)",
    ),
    (
        "project add-item",
        "--number <N> [--board <N>]",
        "Put an issue or a pull request of --repo on a board",
    ),
    (
        "project update-item",
        "--item-id <ID> --field-id <ID> --value '{\"singleSelectOptionId\": \"…\"}' [--board <N>]",
        "Set a field of an item; {\"text\": \"\"} empties a text",
    ),
    (
        "project archive",
        "--item-id <ID> [--board <N>]",
        "Archive an item",
    ),
    (
        "project unarchive",
        "--item-id <ID> [--board <N>]",
        "Bring an archived item back",
    ),
];

/// None: no command of this module.
pub async fn run(go: &mut Go<'_, '_>, words: &str, args: &mut Args) -> Option<Result<(), Fail>> {
    Some(match words {
        "project list" => list_items(go, args).await,
        "project summary" => summary(go, args).await,
        "project fields" => fields(go, args).await,
        "project add-item" => add(go, args).await,
        "project update-item" => update(go, args).await,
        "project archive" => archive(go, args, "project.archive", "archived").await,
        "project unarchive" => archive(go, args, "project.unarchive", "unarchived").await,
        _ => return None,
    })
}

/// The board's own items, or with `--archived` those put away, or with `--include-archived` both.
fn items_of(board: String, args: &mut Args) -> Result<Value, Fail> {
    let mut fields = json!({"board": board});
    match (args.flag("archived")?, args.flag("include-archived")?) {
        (true, true) => return fail(USAGE, "--archived does not go with --include-archived"),
        (true, _) => fields["archived"] = "only".into(),
        (_, true) => fields["archived"] = "include".into(),
        _ => {}
    }
    Ok(fields)
}

/// `--board`: a number or a whole name; without it the only one there is.
fn board(rules: &Value, args: &mut Args) -> Result<String, Fail> {
    if args.has("project-id") {
        return fail(
            USAGE,
            "this gateway names a board by --board <number>, not by --project-id",
        );
    }
    let all: Vec<&str> = list(rules, "/boards")
        .iter()
        .map(|b| raw(b, "/name"))
        .collect();
    let asked = args.text("board")?;
    let fits = |b: &&&str| {
        asked
            .as_deref()
            .is_none_or(|a| **b == a || b.ends_with(&format!("/projects/{a}")))
    };
    match all.iter().filter(fits).collect::<Vec<_>>().as_slice() {
        [one] => Ok(one.to_string()),
        _ if all.is_empty() => fail(FAILED, "the approved rules have no board for this zone"),
        _ => fail(
            USAGE,
            format!("which board? --board one of: {}", line(&all.join(", "))),
        ),
    }
}

async fn update(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let board = board(&go.description.rules, args)?;
    let (item, field) = (
        needed_text(args, "item-id")?,
        needed_text(args, "field-id")?,
    );
    let value = needed_text(args, "value")?;
    args.end()?;
    let value = match serde_json::from_str(&value) {
        // the forge takes an object and no bare number
        Ok(Value::Number(n)) => json!({"number": n}),
        Ok(v) => v,
        // what is no JSON is a text, as in 0.3
        Err(_) => json!({"text": value}),
    };
    go.send(
        "project.update_item",
        json!({"board": board, "item_id": item, "field_id": field, "value": value}),
    )
    .await?;
    go.out.say("ok")
}

async fn archive(go: &mut Go<'_, '_>, args: &mut Args, op: &str, said: &str) -> Result<(), Fail> {
    let (board, item) = (
        board(&go.description.rules, args)?,
        needed_text(args, "item-id")?,
    );
    args.end()?;
    go.send(op, json!({"board": board, "item_id": item}))
        .await?;
    go.out.say(format!("{said} {}", line(&item)))
}

async fn add(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    if args.has("content-id") {
        return fail(
            USAGE,
            "this gateway takes the issue or pull request by its number, not by --content-id: --number <N> [--repo org/app]",
        );
    }
    let (board, number) = (board(&go.description.rules, args)?, needed(args, "number")?);
    args.end()?;
    let v = go
        .send(
            "project.add_item",
            json!({"board": &board, "number": number}),
        )
        .await?;
    match find_id(&v) {
        Some(id) => {
            // somebody else's board can have the number that was meant
            go.out.note(format!("sekimore: on {}", line(&board)));
            go.out.say(format!("item: {id}"))
        }
        None => fail(
            FAILED,
            format!("project.add_item: the answer cannot be read{MAYBE_DONE}"),
        ),
    }
}

/// The item's id is the only one in these answers.
fn find_id(v: &Value) -> Option<String> {
    let o = v.as_object()?;
    match o.get("id").and_then(Value::as_str) {
        Some(id) => Some(line(id)),
        None => o.values().find_map(find_id),
    }
}

async fn fields(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let (board, first) = (board(&go.description.rules, args)?, args.number("first")?);
    args.end()?;
    let first = first.filter(|n| *n > 0).unwrap_or(50).min(100);
    let v = go
        .send("project.fields", json!({"board": board, "first": first}))
        .await?;
    go.out.json(&v)?;
    if let Some((_, n)) = go.more(&v) {
        go.out.note(format!(
            "sekimore: the board has more fields than these {n}: --first, up to 100"
        ));
    }
    Ok(())
}

// ---- items ----

/// An item by name, as `--json` prints it.
fn item(n: &Value) -> Value {
    let c = &n["content"];
    let mut fields = Map::new();
    for f in list(n, "/fieldValues/nodes") {
        let name = raw(f, "/field/name");
        let value = ["title", "name", "text", "date", "number"]
            .iter()
            .map(|k| &f[*k])
            .find(|v| !v.is_null());
        if let (false, Some(v)) = (name.is_empty() || name == "Title", value) {
            fields.insert(name.into(), v.clone());
        }
    }
    let either = |a: &str, b: &str| {
        [raw(n, a), raw(n, b)]
            .into_iter()
            .find(|s| !s.is_empty())
            .map(str::to_string)
    };
    let names = |p: &str, k: &str| -> Vec<String> {
        list(c, p).iter().map(|x| raw(x, k).to_string()).collect()
    };
    json!({
        "id": raw(n, "/id"),
        "type": match raw(n, "/type") { "ISSUE" => "issue", "PULL_REQUEST" => "pr", "DRAFT_ISSUE" => "draft", _ => "other" },
        "repository": c.pointer("/repository/nameWithOwner"), "number": c["number"].as_u64(),
        "title": either("/content/title", "/content/draftTitle").unwrap_or_default(),
        "state": either("/content/issueState", "/content/prState").map(|s| s.to_ascii_lowercase()),
        "labels": names("/labels/nodes", "/name"), "assignees": names("/assignees/nodes", "/login"),
        "milestone": c.pointer("/milestone/title"),
        "updated_at": either("/content/updatedAt", "/updatedAt").unwrap_or_default(),
        "archived": n["isArchived"] == true, "fields": fields,
    })
}

/// `org/app#5     PVTI_…  Status: Todo  the title (assignees: a)`
fn lines(rows: &[(Value, Value)], with_updated: bool) -> Vec<String> {
    let head = |n: &Value, i: &Value| match i["number"].as_u64() {
        Some(k) => format!("{}#{k}", at(i, "/repository")),
        None if raw(n, "/type").is_empty() => "ITEM".into(),
        None => at(n, "/type"),
    };
    let heads: Vec<String> = rows.iter().map(|(n, i)| head(n, i)).collect();
    let width = heads.iter().map(String::len).max().unwrap_or(0);
    let one = |((n, i), head): (&(Value, Value), &String)| {
        // in the board's order; a sprint is not on the line
        let field = |f: &Value| {
            let name = at(f, "/field/name");
            let v = ["name", "text", "date", "number"]
                .iter()
                .map(|k| &f[*k])
                .find(|v| !v.is_null())?;
            (!name.is_empty() && name != "Title")
                .then(|| format!("  {name}: {}", line(&text_of(v))))
        };
        let fields: String = list(n, "/fieldValues/nodes")
            .iter()
            .filter_map(field)
            .collect();
        let mut tail = Vec::new();
        if i["archived"] == true {
            tail.push("archived".into());
        }
        let who: Vec<String> = list(i, "/assignees").iter().map(|a| at(a, "")).collect();
        if !who.is_empty() {
            tail.push(format!("assignees: {}", who.join(", ")));
        }
        if i["milestone"].is_string() {
            tail.push(format!("milestone: {}", at(i, "/milestone")));
        }
        let day: String = at(i, "/updated_at").chars().take(10).collect();
        if with_updated && !day.is_empty() {
            tail.push(format!("updated {day}"));
        }
        let tail = if tail.is_empty() {
            String::new()
        } else {
            format!(" ({})", tail.join(", "))
        };
        format!(
            "{head:<width$} {}{fields}  {}{tail}",
            at(n, "/id"),
            at(n, "/content/title")
        )
    };
    rows.iter().zip(&heads).map(one).collect()
}

fn text_of(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), str::to_string)
}

async fn list_items(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let of = items_of(board(&go.description.rules, args)?, args)?;
    let f = Filter::read(args)?;
    let first = args.number("first")?;
    let (after, all, json) = (
        args.loose("after")?.filter(|a| !a.is_empty()),
        args.flag("all")?,
        args.flag("json")?,
    );
    let sorted = match args.text("sort")?.as_deref() {
        None => false,
        Some("updated") => true,
        Some(s) => return fail(USAGE, format!("--sort is updated, not {s:?}")),
    };
    args.end()?;
    if all && first.is_some() {
        return fail(USAGE, "--all does not go with --first");
    }
    let mut more = None;
    let nodes = if all || sorted || !f.0.is_empty() {
        go.every("project.list", of).await?
    } else {
        let mut fields = of;
        fields["first"] = json!(first.filter(|n| *n > 0).unwrap_or(20).min(100));
        if let Some(a) = after {
            fields["after"] = a.into();
        }
        let v = go.send("project.list", fields).await?;
        let (nodes, total) = go.nodes("project.list", &v)?;
        if let Some((cursor, n)) = go.more(&v) {
            let of = total.map_or(String::new(), |t| format!(" of {t}"));
            more = Some(format!(
                "{n}{of} items shown; the next page: --after {} (or --all for every page)",
                line(&cursor)
            ));
        }
        nodes
    };
    let mut rows = f.pick(nodes, &today());
    if sorted {
        rows.sort_by(|a, b| raw(&b.1, "/updated_at").cmp(raw(&a.1, "/updated_at")));
    }
    if json {
        go.out.json(&rows.into_iter().map(|r| r.1).collect())?;
    } else {
        for l in lines(&rows, sorted || f.0.iter().any(|x| x.0 == "since")) {
            go.out.say(l)?;
        }
    }
    if let Some(m) = more {
        go.out.note(m);
    }
    Ok(())
}

async fn summary(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let of = items_of(board(&go.description.rules, args)?, args)?;
    let by = args.text("by")?.unwrap_or_else(|| "Status".into());
    let f = Filter::read(args)?;
    args.end()?;
    let rows = f.pick(go.every("project.list", of).await?, &today());
    go.out.say(summary_of(&rows, &by))
}

fn summary_of(rows: &[(Value, Value)], by: &str) -> String {
    let count = |keys: Vec<String>| -> String {
        let mut all: Vec<(String, usize)> = Vec::new();
        for k in keys {
            match all.iter_mut().find(|(x, _)| *x == k) {
                Some((_, n)) => *n += 1,
                None => all.push((k, 1)),
            }
        }
        let all: Vec<String> = all
            .iter()
            .map(|(k, n)| format!("{} {n}", line(k)))
            .collect();
        all.join(", ")
    };
    let of_field = rows
        .iter()
        .map(|(_, i)| field(i, by).map_or("(none)".into(), text_of))
        .collect();
    let who = rows.iter().flat_map(|(_, i)| match list(i, "/assignees") {
        [] => vec!["(nobody)".to_string()],
        a => a.iter().map(text_of).collect(),
    });
    format!(
        "{} items\nby {}: {}\nby assignee: {}",
        rows.len(),
        line(by),
        count(of_field),
        count(who.collect())
    )
}

fn field<'a>(i: &'a Value, name: &str) -> Option<&'a Value> {
    i["fields"]
        .as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|x| x.1)
}

/// What a board is narrowed by: the option and its value.
struct Filter(Vec<(&'static str, String)>);

impl Filter {
    fn read(args: &mut Args) -> Result<Filter, Fail> {
        let mut all = Vec::new();
        for f in args.all("field")? {
            match f.split_once('=') {
                Some((k, v)) if !k.trim().is_empty() && !v.trim().is_empty() => {}
                Some(_) => {
                    return fail(
                        USAGE,
                        format!("--field {f:?}: the name or the value is empty"),
                    );
                }
                None if f.trim().is_empty() => {
                    return fail(USAGE, "--field is empty: give it a value or leave it out");
                }
                None => return fail(FAILED, format!("--field {f:?}: write Name=value")),
            }
            all.push(("field", f));
        }
        for (k, values) in [
            ("status", &[][..]),
            ("iteration", &["current", "next", "previous"]),
            ("assignee", &[]),
            ("milestone", &[]),
            ("repository", &[]),
            ("state", &["open", "closed", "all"]),
            ("type", &["issue", "pr", "draft"]),
        ] {
            let Some(v) = args.text(k)? else { continue };
            if !values.is_empty() && !values.contains(&v.as_str()) {
                return fail(FAILED, format!("--{k} takes {}", values.join(", ")));
            }
            all.push((k, v));
        }
        for l in args.list("labels")? {
            all.push(("label", l));
        }
        if let Some(s) = args.text("since")? {
            let s = show::since(&s).map_or_else(
                || fail(FAILED, "since must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ"),
                Ok,
            )?;
            all.push(("since", s));
        }
        Ok(Filter(all))
    }

    /// The nodes that pass, each with its item, in the order of the board.
    fn pick(&self, nodes: Vec<Value>, today: &str) -> Vec<(Value, Value)> {
        let which = self.0.iter().find(|f| f.0 == "iteration");
        let sprints = which.map(|w| iterations(&nodes, &w.1, today));
        let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
        let field_is = |i: &Value, name: &str, want: &str| {
            field(i, name).map_or(same(want, "none"), |v| same(&text_of(v), want))
        };
        let has =
            |i: &Value, key: &str, want: &str| list(i, key).iter().any(|x| same(raw(x, ""), want));
        let passes = |i: &Value, (k, want): &(&str, String)| match *k {
            "status" => field_is(i, "Status", want),
            "field" => want
                .split_once('=')
                .is_some_and(|(n, v)| field_is(i, n.trim(), v.trim())),
            "iteration" => sprints
                .as_ref()
                .is_some_and(|s| !s.is_empty() && s.iter().all(|(n, t)| field_is(i, n, t))),
            "assignee" if same(want, "none") => list(i, "/assignees").is_empty(),
            "assignee" => has(i, "/assignees", want),
            "milestone" if want == "none" => i["milestone"].is_null(),
            "milestone" => i["milestone"] == *want,
            "label" => has(i, "/labels", want),
            "repository" => same(raw(i, "/repository"), want),
            "state" => match want.as_str() {
                "open" => i["state"] == "open",
                "closed" => i["state"] == "closed" || i["state"] == "merged",
                _ => true,
            },
            "type" => i["type"] == *want,
            _ => raw(i, "/updated_at") >= want.as_str(),
        };
        let rows = nodes.into_iter().map(|n| {
            let i = item(&n);
            (n, i)
        });
        rows.filter(|(_, i)| self.0.iter().all(|f| passes(i, f)))
            .collect()
    }
}

/// For each field of iterations the title of the one that runs today, starts next or ended last.
fn iterations(nodes: &[Value], which: &str, today: &str) -> Vec<(String, String)> {
    let mut best: Vec<(String, String, String)> = Vec::new();
    for f in nodes.iter().flat_map(|n| list(n, "/fieldValues/nodes")) {
        let (name, title, start) = (
            raw(f, "/field/name"),
            raw(f, "/title"),
            raw(f, "/startDate"),
        );
        let Some(end) = days(start).map(|d| date(d + int(f, "/duration") as i64)) else {
            continue;
        };
        let (fits, later) = match which {
            "current" => (start <= today && today < end.as_str(), false),
            "next" => (start > today, false),
            _ => (end.as_str() <= today, true),
        };
        if !fits {
            continue;
        }
        match best.iter_mut().find(|b| b.0 == name) {
            Some(b) if (later && start > b.2.as_str()) || (!later && start < b.2.as_str()) => {
                *b = (name.into(), title.into(), start.into())
            }
            Some(_) => {}
            None => best.push((name.into(), title.into(), start.into())),
        }
    }
    best.into_iter().map(|b| (b.0, b.1)).collect()
}

/// `2026-12-30` as days since 1970, by counting from the first of March of the year 0.
fn days(s: &str) -> Option<i64> {
    show::since(s).filter(|_| s.len() == 10)?;
    let n = |r: std::ops::Range<usize>| s[r].parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let of_year = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    Some(365 * y + y / 4 - y / 100 + y / 400 + of_year - 719_468)
}

fn date(days: i64) -> String {
    let z = days + 719_468;
    let (era, of_era) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let m = (5 * of_year + 2) / 153;
    let (d, m) = (
        of_year - (153 * m + 2) / 5 + 1,
        if m < 10 { m + 3 } else { m - 9 },
    );
    let y = year + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn today() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    date((now.as_secs() / 86_400) as i64)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_board_is_meant_by_its_whole_number() {
        let rules = json!({"boards": [{"name": "orgs/o/projects/13"}, {"name": "orgs/o/projects/3"}, {"name": "users/u/projects/4"}, {"name": "orgs/o/projects/4"}]});
        let of = |a: &str| {
            let argv = ["x".to_string(), format!("--board={a}")];
            super::board(&rules, &mut Args::read(&argv).unwrap().1).map_err(|e| e.code)
        };
        assert_eq!(of("3").unwrap(), "orgs/o/projects/3");
        assert_eq!(of("orgs/o/projects/4").unwrap(), "orgs/o/projects/4");
        for not_one in ["4", "1", "33", "projects/3", ""] {
            assert_eq!(of(not_one), Err(USAGE), "{not_one}");
        }
    }

    #[test]
    fn dates() {
        for (n, s) in [
            (0, "1970-01-01"),
            (-1, "1969-12-31"),
            (11_016, "2000-02-29"),
            (11_017, "2000-03-01"),
            (20_817, "2026-12-30"),
            (20_819, "2027-01-01"),
        ] {
            assert_eq!((date(n).as_str(), days(s)), (s, Some(n)));
        }
        assert_eq!(
            (days("2026-13-01"), days(""), days("2026-1-01")),
            (None, None, None)
        );
    }

    fn node(n: u64, status: &str, sprint: Option<(&str, &str)>, who: &[&str]) -> Value {
        let mut values = vec![
            json!({"text": "t", "field": {"name": "Title"}}),
            json!({"name": status, "field": {"name": "Status"}}),
            json!({"__typename": "other"}),
        ];
        if let Some((title, start)) = sprint {
            values.push(json!({"title": title, "startDate": start, "duration": 14, "field": {"name": "Sprint"}}));
        }
        let who: Vec<Value> = who.iter().map(|w| json!({"login": w})).collect();
        json!({"id": format!("PVTI_{n}"), "type": "ISSUE", "fieldValues": {"nodes": values}, "updatedAt": "2026-12-01T00:00:00Z",
            "content": {"number": n, "title": format!("item {n}"), "issueState": if status == "Done" { "CLOSED" } else { "OPEN" },
                "repository": {"nameWithOwner": if n > 9 { "org/longer" } else { "org/app" }}, "assignees": {"nodes": who}, "labels": {"nodes": [{"name": "bug"}]}, "milestone": {"title": "1.0"}}})
    }

    fn board() -> Vec<Value> {
        vec![
            node(1, "Todo", Some(("Sprint 1", "2026-11-17")), &["ann"]),
            node(2, "Todo", Some(("Sprint 2", "2026-12-01")), &["Bob", "ann"]),
            node(30, "Done", Some(("Sprint 3", "2026-12-15")), &[]),
            json!({"id": "PVTI_4", "type": "DRAFT_ISSUE", "content": {"draftTitle": "idea"}, "fieldValues": {"nodes": []}}),
        ]
    }

    #[test]
    fn a_board_is_narrowed() {
        let ids = |f: &[(&'static str, &str)]| -> Vec<String> {
            let f = Filter(f.iter().map(|(k, v)| (*k, v.to_string())).collect());
            f.pick(board(), "2026-12-05")
                .iter()
                .map(|r| r.1["id"].as_str().unwrap().replace("PVTI_", ""))
                .collect()
        };
        for (f, want) in [
            (&[][..], &["1", "2", "30", "4"][..]),
            (&[("status", "todo")], &["1", "2"]),
            (&[("status", "none")], &["4"]),
            (&[("field", "Sprint = Sprint 3")], &["30"]),
            (&[("iteration", "current")], &["2"]),
            (&[("iteration", "next")], &["30"]),
            (&[("iteration", "previous")], &["1"]),
            (&[("assignee", "bob")], &["2"]),
            (&[("assignee", "none")], &["30", "4"]),
            (&[("milestone", "none")], &["4"]),
            (&[("label", "bug"), ("state", "closed")], &["30"]),
            (&[("type", "draft")], &["4"]),
            (
                &[("repository", "Org/App"), ("since", "2026-12-01T00:00:00Z")],
                &["1", "2"],
            ),
        ] {
            assert_eq!(ids(f), want, "{f:?}");
        }
    }

    #[test]
    fn a_line_and_a_summary_are_those_of_0_3() {
        let rows = Filter(Vec::new()).pick(board(), "2026-12-05");
        assert_eq!(
            lines(&rows, false),
            [
                "org/app#1     PVTI_1  Status: Todo  item 1 (assignees: ann, milestone: 1.0)",
                "org/app#2     PVTI_2  Status: Todo  item 2 (assignees: Bob, ann, milestone: 1.0)",
                "org/longer#30 PVTI_30  Status: Done  item 30 (milestone: 1.0)",
                "DRAFT_ISSUE   PVTI_4  ",
            ]
        );
        assert_eq!(
            summary_of(&rows, "status"),
            "4 items\nby status: Todo 2, Done 1, (none) 1\nby assignee: ann 2, Bob 1, (nobody) 2"
        );
        assert_eq!(rows[1].1["fields"]["Sprint"], "Sprint 2");
        assert_eq!(rows[3].1["title"], "idea");
    }
}
