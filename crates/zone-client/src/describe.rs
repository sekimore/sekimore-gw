//! What a service offers, as it says itself (`GET …/operations`), and the commands made of it: a
//! service nobody knew of when this program was built has its commands all the same.

use serde_json::{Map, Value, json};

use crate::api::{self, FAILED, Fail, Place, Service, USAGE, Way, fail};
use crate::args::{Args, number, pair};
use crate::show::at;
use crate::text::line;

const PROTOCOL: u64 = 1;
/// What a description or a command may require of a client, and this one can do.
const KNOWN: [&str; 2] = ["map", "json"];

pub struct Arg {
    pub name: String,
    pub kind: String,
    pub required: bool,
    values: Vec<String>,
    nullable: bool,
    aliases: Vec<String>,
    help: String,
}

pub struct Command {
    /// `note add`
    pub name: String,
    about: String,
    permission: String,
    /// It only reads
    pub reads: bool,
    pub args: Vec<Arg>,
    target: bool,
    /// `json`, `text` or `message`
    pub reply: String,
    /// Seconds, when it can take long
    takes: Option<u64>,
    /// Why this client cannot do it
    pub hidden: Option<String>,
    /// Why this zone may not, as the gateway says
    pub refused: Option<String>,
}

pub struct Description {
    pub about: String,
    pub commands: Vec<Command>,
    pub rules: Value,
}

fn texts(v: &Value) -> Vec<String> {
    let all = v.as_array().into_iter().flatten();
    all.filter_map(Value::as_str).map(line).collect()
}

fn is_word(s: &str) -> bool {
    let rest = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-';
    s.starts_with(|c: char| c.is_ascii_lowercase()) && s.bytes().all(rest)
}

/// What of a `requires` this client does not know.
fn unknown(v: &Value) -> Option<String> {
    texts(&v["requires"])
        .into_iter()
        .find(|r| !KNOWN.contains(&r.as_str()))
}

/// `theirs`: what the gateway speaks.
pub fn other_version(service: &str, theirs: &str) -> String {
    format!(
        "{service}: this program ({}) speaks protocol {PROTOCOL} and {theirs}. The container has the files of another version of the gateway: a person has to start it anew",
        env!("CARGO_PKG_VERSION")
    )
}

impl Description {
    /// Asks the service what it offers.
    pub async fn of(place: &Place, service: &Service) -> Result<Description, Fail> {
        match api::describe(place, service).await {
            Ok(v) => Description::read(&service.name, &v),
            Err(mut e) if e.other_version => {
                e.why = other_version(
                    &service.name,
                    &format!("the gateway another one ({})", e.why),
                );
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    pub fn read(service: &str, v: &Value) -> Result<Description, Fail> {
        if v["protocol"] != PROTOCOL {
            let theirs = v["protocol"].as_u64();
            let theirs = theirs.map_or("no protocol this program knows".into(), |p| {
                format!("protocol {p}")
            });
            let version = v["version"]
                .as_str()
                .map_or(String::new(), |v| format!(" ({})", line(v)));
            return fail(
                FAILED,
                other_version(service, &format!("the gateway{version} {theirs}")),
            );
        }
        let Some(all) = v["commands"].as_array() else {
            return fail(
                FAILED,
                format!("{service}: the gateway's list of commands cannot be read"),
            );
        };
        let whole = unknown(v);
        Ok(Description {
            about: if v["source"] == "plugin" {
                format!("{} (plugin)", at(v, "/about"))
            } else {
                at(v, "/about")
            },
            commands: all.iter().filter_map(|c| command(c, &whole)).collect(),
            rules: v["rules"].clone(),
        })
    }

    pub fn find(&self, name: &str) -> Option<&Command> {
        self.commands.iter().find(|c| c.name == name)
    }

    /// By the name of the operation: `issue.sub_issues`.
    pub fn op(&self, op: &str) -> Option<&Command> {
        self.commands.iter().find(|c| c.op() == op)
    }
}

/// None: a name that cannot be one on a command line.
fn command(c: &Value, whole: &Option<String>) -> Option<Command> {
    let name = c["name"].as_str()?;
    if !name.split(' ').all(is_word) {
        return None;
    }
    let mut hidden = whole.clone().or_else(|| unknown(c));
    let mut args = Vec::new();
    for a in c["args"].as_array().into_iter().flatten() {
        let kind = a["kind"].as_str().unwrap_or("string");
        if !["string", "int", "bool", "list", "map", "json"].contains(&kind) {
            hidden.get_or_insert_with(|| line(kind));
        }
        args.push(Arg {
            name: a["name"].as_str().filter(|n| is_word(n))?.into(),
            kind: kind.into(),
            required: a["required"] == true,
            values: texts(&a["values"]),
            nullable: a["nullable"] == true,
            aliases: texts(&a["aliases"]),
            help: at(a, "/help"),
        });
    }
    let mut permissions = texts(&c["or_permissions"]);
    permissions.insert(0, at(c, "/permission"));
    let reply = c["reply"].as_str().unwrap_or("json");
    if !["json", "text", "message"].contains(&reply) {
        hidden.get_or_insert_with(|| line(reply));
    }
    let note = at(c, "/permission_note");
    Some(Command {
        name: name.into(),
        about: at(c, "/about"),
        reads: permissions
            .iter()
            .all(|p| p == "read" || p.ends_with(":read")),
        permission: [permissions.join(" or "), note].join(" ").trim().into(),
        args,
        target: c["target"] == true,
        reply: reply.into(),
        takes: c["timeout_s"].as_u64(),
        hidden,
        refused: (c["allowed"] == false).then(|| at(c, "/why")),
    })
}

impl Command {
    /// The name in the path of its request.
    pub fn op(&self) -> String {
        self.name.replace(' ', ".")
    }

    pub fn way(&self) -> Way {
        Way {
            writes: !self.reads,
            takes: self.takes,
        }
    }

    pub fn has(&self, arg: &str) -> bool {
        self.args.iter().any(|a| a.name == arg)
    }

    /// ` [not allowed: …]`, or nothing.
    pub fn not_allowed(&self) -> String {
        let why = self.refused.as_ref();
        why.map_or(String::new(), |w| format!(" [not allowed: {w}]"))
    }

    /// The line of a list of commands.
    pub fn listed(&self, service: &str) -> String {
        let why = match (&self.hidden, &self.refused) {
            (Some(w), _) => {
                format!(" [not available: needs {w}, which this program does not know]")
            }
            _ => self.not_allowed(),
        };
        format!("  {service} {}  {}{why}", self.name, self.about)
    }

    pub fn help(&self, service: &str) -> String {
        let mut usage = format!("Usage: sekimore {service} {}", self.name);
        let mut options = String::new();
        if self.target {
            usage += " --target <TARGET>";
        }
        for a in &self.args {
            let value = match a.kind.as_str() {
                "bool" => String::new(),
                "map" => " <KEY=VALUE>".into(),
                "json" => " <JSON>".into(),
                "int" => " <NUMBER>".into(),
                _ if !a.values.is_empty() => format!(" <{}>", a.values.join("|")),
                _ => " <TEXT>".into(),
            };
            let flag = format!("--{}{value}", a.name.replace('_', "-"));
            if a.required {
                usage += &format!(" {flag}");
            }
            // null has no other way to a command line
            let mut help = a.help.replace("null for none", "none clears it");
            if matches!(a.kind.as_str(), "map" | "list") {
                help += " (repeat for more)";
            }
            if a.nullable && !help.contains("none clears it") {
                help += " (none clears it)";
            }
            options += &format!("\n      {flag:<28} {help}");
        }
        format!(
            "{}{}\n\n{usage} [OPTIONS]\n\nOptions:{options}\n      --json{:<23} Print the answer as JSON\n\nPermission: {}",
            self.about,
            self.not_allowed(),
            "",
            self.permission
        )
    }

    /// The arguments from the command line, and the target.
    pub fn args(&self, given: &mut Args) -> Result<(Map<String, Value>, Option<String>), Fail> {
        let target = if self.target {
            given.text("target")?
        } else {
            None
        };
        if self.target && target.is_none() {
            return fail(
                USAGE,
                "--target is missing: the name of what the command acts on",
            );
        }
        let mut out = Map::new();
        for a in &self.args {
            let names: Vec<String> = std::iter::once(&a.name)
                .chain(&a.aliases)
                .flat_map(|n| [n.clone(), n.replace('_', "-")])
                .collect();
            let name = names.iter().find(|n| given.has(n)).unwrap_or(&names[1]);
            if let Some(v) = value(a, name, given)? {
                out.insert(a.name.clone(), v);
            } else if a.required {
                return fail(USAGE, format!("--{name} is missing"));
            }
        }
        Ok((out, target))
    }
}

fn value(a: &Arg, name: &str, given: &mut Args) -> Result<Option<Value>, Fail> {
    match a.kind.as_str() {
        "bool" => {
            return Ok(if given.has(name) {
                Some(given.flag(name)?.into())
            } else {
                None
            });
        }
        "list" => {
            let all = given.all(name)?;
            if all.iter().any(|t| t.trim().is_empty()) {
                return fail(
                    USAGE,
                    format!("--{name} is empty: give it a value or leave it out"),
                );
            }
            return Ok((!all.is_empty()).then(|| json!(all)));
        }
        "map" => {
            let all = given.all(name)?;
            let map = all
                .iter()
                .map(|t| pair(name, t))
                .collect::<Result<Map<_, _>, _>>()?;
            return Ok((!map.is_empty()).then_some(Value::Object(map)));
        }
        _ => {}
    }
    let Some(t) = given.text(name)? else {
        return Ok(None);
    };
    if a.nullable && t == "none" {
        return Ok(Some(Value::Null));
    }
    Ok(Some(match a.kind.as_str() {
        "int" => match t.parse::<i64>() {
            Ok(n) => n.into(),
            Err(_) => number(name, &t)?.into(),
        },
        "json" => {
            serde_json::from_str(&t).or_else(|e| fail(USAGE, format!("--{name} is JSON: {e}")))?
        }
        _ if !a.values.is_empty() && !a.values.contains(&t) => {
            return fail(
                USAGE,
                format!("--{name} is one of {}, not {t:?}", a.values.join(", ")),
            );
        }
        _ => t.into(),
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn notes() -> Description {
        let v = json!({"protocol": 1, "name": "notes", "about": "Notes\u{1b}[2J", "new-field": {}, "commands": [
            {"name": "note add", "about": "Add a note", "permission": "notes:write", "args": [
                {"name": "text", "required": true, "help": "The note"}, {"name": "tag", "kind": "list"}, {"name": "pin", "kind": "bool"},
                {"name": "due_day", "kind": "int", "nullable": true}, {"name": "color", "values": ["red", "blue"]},
                {"name": "more", "kind": "map"}, {"name": "place", "kind": "json", "aliases": ["at"]}]},
            {"name": "note list", "permission": "notes:read", "target": true, "reply": "message"},
            {"name": "note draw", "permission": "notes:read", "requires": ["canvas"]},
            {"name": "note film", "permission": "notes:read", "args": [{"name": "x", "kind": "video"}]},
            {"name": "Bad\u{1b}", "permission": "notes:read"}]});
        Description::read("notes", &v).unwrap()
    }

    fn given(line: &[&str]) -> Result<Value, Fail> {
        let argv: Vec<String> = line.iter().map(|s| s.to_string()).collect();
        let (words, mut args) = Args::read(&argv)?;
        let (v, target) = notes().find(&words.join(" ")).unwrap().args(&mut args)?;
        args.end()?;
        Ok(json!([v, target]))
    }

    #[test]
    fn options_become_arguments() {
        assert_eq!(
            given(&[
                "note",
                "add",
                "--text=--x",
                "--tag",
                "a,b",
                "--tag",
                "c",
                "--pin",
                "--due-day",
                "-3",
                "--color",
                "red",
                "--more",
                "a=b=c",
                "--more",
                "d=",
                "--at",
                "[1]"
            ])
            .unwrap(),
            json!([{"text": "--x", "tag": ["a,b", "c"], "pin": true, "due_day": -3, "color": "red", "more": {"a": "b=c", "d": ""}, "place": [1]}, null])
        );
        assert_eq!(
            given(&["note", "add", "--text", "x", "--due-day", "none"]).unwrap()[0]["due_day"],
            Value::Null
        );
        assert_eq!(
            given(&["note", "list", "--target", "ops"]).unwrap(),
            json!([{}, "ops"])
        );
    }

    #[test]
    fn mistakes_are_said_before_anything_is_sent() {
        for (line, why) in [
            (&["note", "add"][..], "--text is missing"),
            (&["note", "add", "--text"], "--text needs a value"),
            (&["note", "add", "--text="], "--text is empty"),
            (
                &["note", "add", "--text=a", "--due-day="],
                "--due-day is empty",
            ),
            (
                &["note", "add", "--text=a", "--text=b"],
                "--text is given twice",
            ),
            (
                &["note", "add", "--text=a", "--tpg=b"],
                "unexpected argument \"--tpg\"",
            ),
            (
                &["note", "add", "--text=a", "b"],
                "unexpected argument \"b\"",
            ),
            (
                &["note", "add", "--text=a", "--due-day=x"],
                "--due-day is a number, not \"x\"",
            ),
            (
                &["note", "add", "--text=a", "--color=green"],
                "--color is one of red, blue, not \"green\"",
            ),
            (
                &["note", "add", "--text=a", "--pin=maybe"],
                "--pin is true or false",
            ),
            (
                &["note", "add", "--text=a", "--more", "x"],
                "--more: expected key=value",
            ),
            (&["note", "add", "--text=a", "--at", "{"], "--at is JSON"),
            (&["note", "list"], "--target is missing"),
        ] {
            let e = given(line).expect_err("a mistake");
            assert!(
                e.code == USAGE && e.why.starts_with(why),
                "{line:?}: {}",
                e.why
            );
        }
    }

    #[test]
    fn what_this_program_does_not_know_is_hidden_with_the_reason() {
        let d = notes();
        let hidden = |n: &str| d.find(n).unwrap().hidden.clone();
        assert_eq!(
            (hidden("note add"), hidden("note draw"), hidden("note film")),
            (None, Some("canvas".into()), Some("video".into()))
        );
        assert_eq!(d.commands.len(), 4);
        let slow = json!({"protocol": 1, "commands": [{"name": "a", "permission": "x:read", "timeout_s": 300}]});
        let slow = Description::read("x", &slow).unwrap().commands[0].way();
        assert_eq!((slow.takes, slow.writes), (Some(300), false));
        assert_eq!(d.about, "Notes\\u{1b}[2J");
        assert_eq!(
            d.commands.iter().map(|c| c.reads).collect::<Vec<_>>(),
            [false, true, true, true]
        );
        let read = |v: Value| Description::read("x", &v).err().map(|e| e.why);
        assert!(
            read(json!({"protocol": 2, "commands": []}))
                .unwrap()
                .contains("and the gateway protocol 2")
        );
        assert!(
            read(json!({"operations": []}))
                .unwrap()
                .contains("and the gateway no protocol this program knows")
        );
        assert!(read(json!({"protocol": 1})).is_some());
        let all = json!({"protocol": 1, "requires": ["new"], "commands": [{"name": "a", "permission": "x:read"}]});
        assert_eq!(
            Description::read("x", &all).unwrap().commands[0]
                .hidden
                .as_deref(),
            Some("new")
        );
    }
}
