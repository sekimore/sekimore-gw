//! `github search`, in the form of the 0.3 gateway: issues and pull requests across the
//! repositories of the zone that permit it.

use serde_json::{Value, json};

use crate::api::{Fail, USAGE, fail};
use crate::args::Args;
use crate::go::{Go, List, Part};
use crate::show::{at, int, part, raw, updated};

/// Words, options and what it does.
pub const COMMANDS: [(&str, &str, &str); 1] = [(
    "search",
    "<QUERY> [--owner <OWNER>] [--limit 20] [--after <CURSOR>|--all] [--json]",
    "Search issues and pull requests across the project's repositories, in GitHub's search syntax (for example \"is:open label:bug\"). The repositories are added to the query",
)];

/// GitHub's search serves this many results and no more, whatever the page.
const SERVES: u64 = 1000;

/// None: no command of this module.
pub async fn run(go: &mut Go<'_, '_>, words: &str, args: &mut Args) -> Option<Result<(), Fail>> {
    match words {
        "search" => Some(search(go, args).await),
        _ => None,
    }
}

/// One hit as `--json` has it.
fn brief(i: &Value) -> Value {
    let repo = raw(i, "/repository_url")
        .rsplit_once("/repos/")
        .map_or("", |u| u.1);
    let logins: Vec<&str> = crate::show::list(i, "/assignees")
        .iter()
        .filter_map(|a| a["login"].as_str())
        .collect();
    json!({
        "number": int(i, "/number"), "title": raw(i, "/title"), "state": raw(i, "/state"),
        "kind": if i["pull_request"].is_null() { "issue" } else { "pr" },
        "repository": repo, "author": raw(i, "/user/login"), "html_url": raw(i, "/html_url"),
        "updated_at": raw(i, "/updated_at"), "assignees": logins,
        "milestone": i.pointer("/milestone/title"),
    })
}

async fn search(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let Some(query) = args.text("query")? else {
        return fail(
            USAGE,
            "the query is missing: sekimore github search \"<QUERY>\" (GitHub's search syntax, for example \"is:open label:bug\")",
        );
    };
    let owner = args.text("owner")?;
    let part_of = Part::read(args, Some(20))?;
    args.end()?;
    let mut fields = json!({"query": query});
    if let Some(o) = owner {
        fields["owner"] = o.into();
    }
    // the updated day is shown where the query orders by it
    let shows_updated = query.contains("sort:updated");
    let line = |h: &Value| {
        format!(
            "{}#{} [{}] {} ({}{}{}{})",
            at(h, "/repository"),
            int(h, "/number"),
            at(h, "/state"),
            at(h, "/title"),
            at(h, "/kind"),
            part("assignees", &h["assignees"]),
            part("milestone", &h["milestone"]),
            updated(h, shows_updated),
        )
    };
    let l = List {
        op: "search.issues",
        fields,
        keep: None,
        json: &brief,
        line: &line,
        none: "no match in this project".into(),
    };
    // the end of what GitHub serves is not the end of what matches
    let tail = |_: &[Value], more: bool, total: Option<u64>| {
        total.filter(|t| !more && *t > SERVES).map(|t| {
            format!("(GitHub's search serves the first {SERVES} of its {t} results; narrow the query for the rest)")
        })
    };
    go.list(part_of, l, &tail).await
}
