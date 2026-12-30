//! `github release …`, in the form of the 0.3 gateway: a release is named by its tag.

use serde_json::{Value, json};

use crate::api::{FAILED, Fail, USAGE, fail};
use crate::args::Args;
use crate::github::needed_text;
use crate::go::{Go, List, Part};
use crate::show::{at, int, raw};
use crate::text::line;

/// Words, options and what it does.
pub const COMMANDS: [(&str, &str, &str); 4] = [
    (
        "release create",
        "--tag <TAG> [--title <TEXT>] [--notes <TEXT>|--notes-file <FILE>] [--generate-notes] [--draft] [--prerelease]",
        "Make a release of a tag that is pushed. Without notes the forge writes them",
    ),
    (
        "release edit",
        "--tag <TAG> [--title <TEXT>] [--notes <TEXT>|--notes-file <FILE>] [--draft true|false] [--prerelease true|false]",
        "Change a release; --draft false publishes a draft",
    ),
    ("release view", "--tag <TAG>", "Show the release of a tag"),
    (
        "release list",
        "[--limit 20] [--after <CURSOR>|--all] [--json]",
        "List the releases, drafts too",
    ),
];

/// None: no command of this module.
pub async fn run(go: &mut Go<'_, '_>, words: &str, args: &mut Args) -> Option<Result<(), Fail>> {
    Some(match words {
        "release create" => create(go, args).await,
        "release edit" => edit(go, args).await,
        "release view" => view(go, args).await,
        "release list" => list(go, args).await,
        _ => return None,
    })
}

fn notes(args: &mut Args) -> Result<Option<String>, Fail> {
    match (args.text("notes")?, args.text("notes-file")?) {
        (Some(_), Some(_)) => fail(USAGE, "pass either --notes or --notes-file, not both"),
        (n, None) => Ok(n),
        (None, Some(f)) => std::fs::read_to_string(&f)
            .map(Some)
            .or_else(|e| fail(FAILED, format!("reading {f}: {e}"))),
    }
}

fn truth(args: &mut Args, name: &str) -> Result<Option<bool>, Fail> {
    match args.text(name)?.as_deref() {
        None => Ok(None),
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        Some(v) => fail(USAGE, format!("--{name} is true or false, not {v:?}")),
    }
}

fn named(v: &Value) -> String {
    let draft = if v["draft"] == true { " (draft)" } else { "" };
    format!("{}{draft}", at(v, "/tag_name"))
}

async fn create(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let mut fields = json!({"tag_name": needed_text(args, "tag")?});
    if let Some(t) = args.text("title")?.filter(|t| !t.is_empty()) {
        fields["name"] = t.into();
    }
    let notes = notes(args)?.filter(|n| !n.is_empty());
    // a release without a word on what is in it helps nobody
    if args.flag("generate-notes")? || notes.is_none() {
        fields["generate_release_notes"] = true.into();
    }
    if let Some(n) = notes {
        fields["body"] = n.into();
    }
    for k in ["draft", "prerelease"] {
        if args.flag(k)? {
            fields[k] = true.into();
        }
    }
    args.end()?;
    let v = go.send("release.create", fields).await?;
    if raw(&v, "/tag_name").is_empty() {
        return fail(
            FAILED,
            "release.create: the answer cannot be read. It may have been carried out: look before you send it again",
        );
    }
    go.out.say(format!("created release {}", named(&v)))
}

/// The release of a tag. The forge does not find a draft by its tag, only in the list.
async fn find(go: &Go<'_, '_>, tag: &str) -> Result<Option<Value>, Fail> {
    match go.get("release.by_tag", json!({"tag": tag})).await {
        Err(e) if e.status == 404 => {}
        r => return r.map(Some),
    }
    let all = go.every("release.list", json!({})).await?;
    Ok(all.into_iter().find(|r| raw(r, "/tag_name") == tag))
}

async fn view(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let tag = needed_text(args, "tag")?;
    args.end()?;
    let said = match find(go, &tag).await? {
        Some(v) => format!("{} {}", named(&v), at(&v, "/html_url")),
        None => format!("no release for tag {}", line(&tag)),
    };
    go.out.say(said)
}

async fn edit(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let tag = needed_text(args, "tag")?;
    let mut fields = json!({});
    if let Some(t) = args.text("title")? {
        fields["name"] = t.into();
    }
    if let Some(n) = notes(args)? {
        fields["body"] = n.into();
    }
    for k in ["draft", "prerelease"] {
        if let Some(v) = truth(args, k)? {
            fields[k] = v.into();
        }
    }
    args.end()?;
    if fields == json!({}) {
        return fail(
            USAGE,
            "release edit needs --title, --notes, --notes-file, --draft or --prerelease",
        );
    }
    let Some(old) = find(go, &tag).await? else {
        return fail(FAILED, format!("no release for tag {tag}"));
    };
    let publishes = old["draft"] == true && fields["draft"] == false;
    fields["id"] = int(&old, "/id").into();
    let v = go.send("release.edit", fields).await?;
    let what = if publishes { "published" } else { "updated" };
    go.out.say(format!("{what} {}", named(&v)))
}

async fn list(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let part = Part::read(args, Some(20))?;
    args.end()?;
    let brief = |r: &Value| {
        json!({"id": int(r, "/id"), "tag_name": raw(r, "/tag_name"), "name": r["name"].as_str(), "draft": r["draft"] == true,
            "prerelease": r["prerelease"] == true, "html_url": raw(r, "/html_url")})
    };
    let line = |r: &Value| {
        let mark = |k: &str| {
            if r[k] == true {
                format!(" [{k}]")
            } else {
                String::new()
            }
        };
        format!(
            "{}{}{} {}",
            at(r, "/tag_name"),
            mark("draft"),
            mark("prerelease"),
            at(r, "/html_url")
        )
    };
    let l = List {
        op: "release.list",
        fields: json!({}),
        keep: None,
        json: &brief,
        line: &line,
        none: "no releases".into(),
    };
    go.list(part, l, &|_, _| None).await
}
