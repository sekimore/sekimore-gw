//! A command line: which service, which command, and what is common to all of them.

use serde_json::{Map, Value};

use crate::api::{self, FAILED, Fail, Place, Service, USAGE, fail};
use crate::args::Args;
use crate::describe::{Command, Description};
use crate::github;
use crate::go::Go;
pub use crate::go::Out;
use crate::show::{at, list, raw};
use crate::text;

const USAGE_TEXT: &str = "Usage: sekimore <COMMAND>

Commands:
  guide                   how to work with git and GitHub here; read it first
  whoami                  the repositories and boards of this zone and what is permitted on them
  <SERVICE> --help        the commands of a service, such as github
  <SERVICE> <COMMAND> --help";

/// Runs a command line and gives the exit code: 0, 1 for a refusal or failure, 2 for a mistake in
/// the command line, as the 0.3 gateway's command.
pub async fn run(args: &[String], place: &Place, mut out: Out<'_>) -> i32 {
    match command(args, place, &mut out).await {
        Ok(()) => 0,
        Err(e) => {
            if !e.why.is_empty() {
                out.note(format!("sekimore: {}", text::block(&e.why)));
            }
            e.code
        }
    }
}

async fn command(argv: &[String], place: &Place, out: &mut Out<'_>) -> Result<(), Fail> {
    if argv.first().is_some_and(|a| a == "--version" || a == "-V") {
        return out.say(format!(
            "sekimore {} (evaluation)",
            env!("CARGO_PKG_VERSION")
        ));
    }
    let (words, mut args) = Args::read(argv)?;
    let (help, unavailable) = (args.flag("help")?, args.flag("show-unavailable")?);
    let Some((first, words)) = words.split_first() else {
        return if help {
            out.say(USAGE_TEXT)
        } else {
            fail(USAGE, USAGE_TEXT)
        };
    };
    if first == "help" {
        return out.say(USAGE_TEXT);
    }
    if first == "guide" {
        if let Some(w) = words.first() {
            return fail(USAGE, format!("unexpected argument {w:?}"));
        }
        args.end()?;
        return out.say(include_str!("guide.md").trim_end());
    }
    let services = api::services(place)?;
    if first == "whoami" {
        let json = args.flag("json")?;
        args.end()?;
        return whoami(place, &services, json, out).await;
    }
    let Some(service) = services.iter().find(|s| s.name == *first) else {
        let had = [
            "pr",
            "issue",
            "ci",
            "project",
            "release",
            "repo",
            "security",
            "search",
            "milestone",
        ];
        if had.contains(&first.as_str()) {
            return fail(
                USAGE,
                format!("the commands for GitHub are `sekimore github {first} …`"),
            );
        }
        let all: Vec<String> = services.iter().map(|s| text::line(&s.name)).collect();
        return fail(
            USAGE,
            format!("no service {first:?} here; there is: {}", all.join(", ")),
        );
    };
    let words = words.join(" ");
    let is_github = service.name == "github";
    // what follows `search` is the query, not more words of the command
    let (words, query) = match words.strip_prefix("search ") {
        Some(q) if is_github => ("search".to_string(), Some(q.to_string())),
        _ => (words, None),
    };
    if let Some(q) = query {
        args.set("query", q);
    }
    if is_github && github::GONE.contains(&words.split(' ').next().unwrap_or_default()) {
        return fail(FAILED, format!("this gateway has no `github {words}`"));
    }
    let d = Description::of(place, service).await?;
    let own = github::all().find(|c| is_github && c.0 == words);
    let found = d.find(&words);
    if own.is_none() && found.is_none() {
        return no_such_command(service, &d, &words, (help, unavailable), out);
    }
    if help {
        return out.say(match (own, found) {
            (Some((name, options, about)), _) => {
                let not = d
                    .op(github::op_of(name))
                    .map_or(String::new(), Command::not_allowed);
                format!(
                    "{about}{not}\n\nUsage: sekimore github {name} {options} [--repo <ORG/REPO>]"
                )
            }
            (_, Some(c)) => c.help(&service.name),
            _ => String::new(),
        });
    }
    let mut repo = String::new();
    let of_board = words.starts_with("project ") && words != "project add-item";
    if is_github && (of_board || words == "search") {
        // 0.3 took it here as well; a board has none, and a search is of all the repositories
        args.text("repo")?;
    } else if is_github && (own.is_some() || found.is_some_and(|c| c.has("repo"))) {
        repo = the_repo(
            &d.rules,
            args.text("repo")?,
            std::env::var("SEKIMORE_REPO").ok(),
            origin,
        )?;
    }
    let mut go = Go {
        place,
        service,
        description: &d,
        out,
        repo,
    };
    if own.is_some() {
        if let Some(done) = github::run(&mut go, &words, &mut args).await {
            return done.map_err(|e| denied(e, !github::plain_refusal(&words)));
        }
    }
    match found {
        Some(c) => described(&mut go, c, &mut args)
            .await
            .map_err(|e| denied(e, true)),
        None => fail(FAILED, format!("this gateway has no `github {words}`")),
    }
}

fn denied(mut e: Fail, say_so: bool) -> Fail {
    if say_so && e.refused {
        e.why = format!("denied: {}", e.why);
    }
    e
}

/// The commands that begin with these words, or that there are none.
fn no_such_command(
    service: &Service,
    d: &Description,
    words: &str,
    (help, unavailable): (bool, bool),
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    let name = &service.name;
    let begins = |c: &str| words.is_empty() || c.starts_with(&format!("{words} "));
    // what 0.3 had is shown in its own words; what cannot be done here only when asked for
    let own = |c: &str| name == "github" && github::has_own(c);
    let shown = |c: &&Command| {
        begins(&c.name)
            && !own(&c.name)
            && (unavailable || (c.hidden.is_none() && c.refused.is_none()))
    };
    let mut all: Vec<String> = d
        .commands
        .iter()
        .filter(shown)
        .map(|c| c.listed(name))
        .collect();
    if name == "github" {
        all.extend(
            github::all()
                .filter(|o| begins(o.0))
                .map(|o| {
                    (
                        o,
                        d.op(github::op_of(o.0))
                            .map_or(String::new(), Command::not_allowed),
                    )
                })
                .filter(|(_, not)| unavailable || not.is_empty())
                .map(|((n, _, about), not)| format!("  github {n}  {about}{not}")),
        );
    }
    all.sort();
    if all.is_empty() {
        return fail(
            USAGE,
            format!("unrecognized command `{name} {words}`; see: sekimore {name} --help"),
        );
    }
    let text = format!(
        "{}\n\nUsage: sekimore {name} <COMMAND> [OPTIONS]; <COMMAND> --help has the options\n\nCommands:\n{}",
        d.about,
        all.join("\n")
    );
    if help {
        out.say(text)
    } else {
        fail(USAGE, text)
    }
}

/// A command as the service describes it.
async fn described(go: &mut Go<'_, '_>, c: &Command, args: &mut Args) -> Result<(), Fail> {
    if let Some(why) = &c.hidden {
        return fail(
            FAILED,
            format!(
                "`{}` needs {why}, which this program does not know. It is older than the gateway",
                c.name
            ),
        );
    }
    let json = !c.has("json") && args.flag("json")?;
    if !go.repo.is_empty() {
        args.set("repo", go.repo.clone());
    }
    let (fields, target): (Map<String, Value>, _) = c.args(args)?;
    args.end()?;
    let answer = api::call(
        go.place,
        go.service,
        &c.op(),
        c.way(),
        &fields,
        target.as_deref(),
    )
    .await?;
    if c.reply == "text" {
        go.out.say(text::block(
            String::from_utf8_lossy(&answer.body).trim_end(),
        ))?;
    } else {
        let v = answer.json()?;
        match v["message"].as_str() {
            Some(m) if c.reply == "message" && !json => go.out.say(text::block(m))?,
            _ if c.reply == "message" && !json && !v["data"].is_null() => {
                go.out.json(&v["data"])?
            }
            _ if v.is_null() || (c.reply == "message" && !json) => go.out.say("ok")?,
            _ => go.out.json(&v)?,
        }
    }
    if let Some((k, v)) = answer.next {
        go.out.note(format!(
            "sekimore: (there is more: --{k} {} for the next page)",
            text::line(&v)
        ));
    }
    Ok(())
}

/// `--repo`, SEKIMORE_REPO, the repository of the folder's `origin`, or the only one there is.
fn the_repo(
    rules: &Value,
    asked: Option<String>,
    env: Option<String>,
    origin: impl FnOnce() -> String,
) -> Result<String, Fail> {
    let host = raw(rules, "/host");
    if let Some(r) = asked.or(env).filter(|r| !r.is_empty()) {
        // it may have its host in front
        return Ok(match r.split_once('/') {
            Some((h, rest)) if h == host && rest.contains('/') => rest.into(),
            _ => r,
        });
    }
    if let Some(r) = repo_of(&origin(), host) {
        return Ok(r);
    }
    match list(rules, "/repos") {
        [one] => Ok(raw(one, "/name").into()),
        _ => fail(
            USAGE,
            "which repository? --repo org/app (sekimore whoami lists them)",
        ),
    }
}

fn origin() -> String {
    let git = std::process::Command::new("git")
        .args(["config", "--get", "remote.origin.url"])
        .output();
    git.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn repo_of(url: &str, host: &str) -> Option<String> {
    let rest = [
        format!("https://{host}/"),
        format!("ssh://git@{host}/"),
        format!("git@{host}:"),
    ]
    .iter()
    .find_map(|p| url.strip_prefix(p.as_str()))?;
    let name = rest.trim_end_matches('/');
    let name = name.strip_suffix(".git").unwrap_or(name);
    (name.split('/').filter(|p| !p.is_empty()).count() == 2).then(|| name.to_string())
}

async fn whoami(
    place: &Place,
    services: &[Service],
    json: bool,
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    let mut all = Map::new();
    for s in services {
        let d = Description::of(place, s).await?;
        if json {
            all.insert(s.name.clone(), d.rules);
        } else if s.name == "github" {
            out.say(rules_text(&d.rules))?;
        } else {
            out.say(format!(
                "{}: {} (sekimore {} --help)",
                text::line(&s.name),
                d.about,
                text::line(&s.name)
            ))?;
        }
    }
    if json {
        out.json(&Value::Object(all))
    } else {
        Ok(())
    }
}

/// The rules in the form the 0.3 gateway says them: what is permitted everywhere, and for each
/// repository and board what differs.
fn rules_text(rules: &Value) -> String {
    let words = |v: &Value| -> Vec<String> { list(v, "").iter().map(|x| at(x, "")).collect() };
    let (repos, boards) = (list(rules, "/repos"), list(rules, "/boards"));
    let mut every: Vec<String> = repos
        .iter()
        .chain(boards)
        .flat_map(|r| words(&r["permissions"]))
        .collect();
    every.sort();
    every.dedup();
    let without = |of: &Value, mine: &dyn Fn(&str) -> bool| -> String {
        let has = words(&of["permissions"]);
        every
            .iter()
            .filter(|p| mine(p) && !has.contains(p))
            .map(|p| format!(" -{p}"))
            .collect()
    };
    let or = |v: Vec<String>, none: &str| {
        if v.is_empty() {
            none.to_string()
        } else {
            v.join(" ")
        }
    };
    let mut out = format!(
        "permissions (every repo; a repo line's - removes; a read-only repo has none of the writes): {}\nrepos:",
        or(every.clone(), "(none)")
    );
    for r in repos {
        let writes = r["mode"] == "read-write";
        let mine = |p: &str| !p.starts_with("project:") && (writes || p.ends_with(":read"));
        out += &format!(
            "\n  {} ({}){}",
            at(r, "/name"),
            at(r, "/mode"),
            without(r, &mine)
        );
        if !writes {
            continue;
        }
        out += &format!(
            "\n    push   {}\n    bases  {}",
            or(words(&r["push"]), "(none)"),
            or(words(&r["bases"]), "any")
        );
        let tags = words(&r["tags"]);
        if !tags.is_empty() {
            let signed = if r["signed_tags"] == true {
                " (annotated and signed)"
            } else {
                ""
            };
            out += &format!("\n    tags   {}{signed}", tags.join(" "));
        }
        for (key, line) in [
            ("delete_merged_branch", "merge  --delete-branch allowed"),
            (
                "merge_any_head",
                "merge  pull requests from any head, forks included (merge_any_head)",
            ),
            (
                "delete",
                "delete branches and tags may be deleted, and an existing tag moved",
            ),
            ("force_push", "force  a push may rewrite a branch's history"),
        ] {
            if r[key] == true {
                out += &format!("\n    {line}");
            }
        }
        out += &format!("\n    signing {}", at(r, "/signing"));
    }
    if !boards.is_empty() {
        out += "\nboards (--board <number>, or the whole name; a line's - removes):";
    }
    for b in boards {
        out += &format!(
            "\n  {}{}",
            at(b, "/name"),
            without(b, &|p| p.starts_with("project:"))
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_repository_of_a_remote() {
        let r = |u| repo_of(u, "git.example");
        for u in [
            "git@git.example:o/r.git",
            "ssh://git@git.example/o/r",
            "https://git.example/o/r.git/",
        ] {
            assert_eq!(r(u).as_deref(), Some("o/r"), "{u}");
        }
        for u in [
            "",
            "git@other.example:o/r.git",
            "https://git.example/o",
            "https://git.example/o/r/x",
        ] {
            assert_eq!(r(u), None, "{u}");
        }
    }

    #[test]
    fn which_repository() {
        let one = json!({"host": "git.example", "repos": [{"name": "o/one"}]});
        let two = json!({"host": "git.example", "repos": [{"name": "o/one"}, {"name": "o/two"}]});
        let r = |rules: &Value, asked: &str, env: &str, origin: &str| {
            let some = |s: &str| Some(s.to_string()).filter(|s| !s.is_empty());
            the_repo(rules, some(asked), some(env), || origin.into()).map_err(|e| e.code)
        };
        let here = "git@git.example:o/here.git";
        for (rules, asked, env, origin, want) in [
            (&two, "git.example/a/b", "o/env", here, Ok("a/b")),
            (&two, "a/b", "", here, Ok("a/b")),
            (&two, "", "o/env", here, Ok("o/env")),
            (&two, "", "", here, Ok("o/here")),
            (&one, "", "", "", Ok("o/one")),
            // never one of several, and nothing from another host
            (&two, "", "", "", Err(USAGE)),
            (&two, "", "", "git@other.example:o/two.git", Err(USAGE)),
        ] {
            assert_eq!(r(rules, asked, env, origin), want.map(String::from));
        }
    }

    #[test]
    fn whoami_says_what_differs() {
        let rules = json!({"repos": [
            {"name": "o/app", "mode": "read-write", "push": ["me/*"], "bases": ["main"], "tags": ["v*"], "signed_tags": true, "signing": "required", "permissions": ["pr:merge", "pr:read"], "delete": true},
            {"name": "o/lib", "mode": "read-write", "push": [], "bases": [], "signing": "off", "permissions": ["pr:read"]},
            {"name": "o/doc", "mode": "read-only", "permissions": ["pr:read"]}],
            "boards": [{"name": "orgs/o/projects/3", "permissions": ["project:read"]}, {"name": "orgs/o/projects/4", "permissions": []}]});
        assert_eq!(
            rules_text(&rules),
            "permissions (every repo; a repo line's - removes; a read-only repo has none of the writes): pr:merge pr:read project:read\nrepos:\
             \n  o/app (read-write)\n    push   me/*\n    bases  main\n    tags   v* (annotated and signed)\n    delete branches and tags may be deleted, and an existing tag moved\n    signing required\
             \n  o/lib (read-write) -pr:merge\n    push   (none)\n    bases  any\n    signing off\
             \n  o/doc (read-only)\nboards (--board <number>, or the whole name; a line's - removes):\n  orgs/o/projects/3\n  orgs/o/projects/4 -project:read"
        );
        rules_text(&json!(null));
    }
}
