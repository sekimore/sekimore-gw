//! The gateway's own paths on the API host: what services there are, what one of them can do and
//! what is approved of it, and the body of a call. The form is the same for every service, and
//! `API.md` has it; this is the forge's.

use sekimore_gw_forge::api::{self as forge, Arg, Described};
use sekimore_gw_forge::permission::Permission;
use sekimore_gw_forge::relay::Relay;
use sekimore_gw_forge::rules::{Mode, Signing};
use serde_json::{Map, Value, json};

/// The only version there is.
pub const PROTOCOL: u64 = 1;
/// The header a client may name its versions in.
pub const PROTOCOL_HEADER: &str = "sekimore-protocol";
const NAME: &str = "github";
const OWN: &str = "/sekimore/v1/";

/// What a path of the gateway's own is for.
#[derive(Debug, PartialEq, Eq)]
pub enum Path<'a> {
    Services,
    Operations,
    /// By its name
    Call(&'a str),
}

impl Path<'_> {
    pub fn read(path: &str) -> Option<Path<'_>> {
        let rest = path.strip_prefix(OWN)?;
        if rest == "services" {
            return Some(Path::Services);
        }
        match rest.strip_prefix(NAME)?.strip_prefix("/operations")? {
            "" => Some(Path::Operations),
            call => call.strip_prefix('/').map(Path::Call),
        }
    }
}

/// Whether one of the versions the client names is spoken here. One that names none takes what
/// there is.
pub fn speaks(header: Option<&str>) -> bool {
    header.is_none_or(|h| h.split(',').any(|v| v.trim().parse() == Ok(PROTOCOL)))
}

/// The fields of a call from its body, `{"args": {…}}`.
pub fn args(body: &[u8]) -> Result<Map<String, Value>, String> {
    let form = || "it is not a JSON object {\"args\": {…}}".to_string();
    let all: Map<String, Value> = serde_json::from_slice(body).map_err(|_| form())?;
    let mut args = None;
    for (k, v) in all {
        match (k.as_str(), v) {
            ("args", Value::Object(a)) => args = Some(a),
            ("args", _) => return Err(form()),
            ("target", _) => return Err(format!("{NAME} has no targets")),
            _ => return Err("beside args it has something unknown".into()),
        }
    }
    args.ok_or_else(form)
}

/// What the zone's command is told of the service of a forge: its name and its address.
pub fn service(relay: &Relay) -> (&'static str, String) {
    (NAME, format!("https://{}{OWN}{NAME}", relay.api))
}

pub fn services() -> Value {
    json!({
        "protocol": PROTOCOL,
        "services": [{
            "name": NAME,
            "source": "gateway",
            "version": env!("CARGO_PKG_VERSION"),
            "state": "ready",
        }],
    })
}

pub fn operations(relay: &Relay) -> Value {
    let all = forge::operations();
    let mut resources: Vec<&str> = all
        .iter()
        .filter_map(|o| o.name.split('.').next())
        .collect();
    resources.sort_unstable();
    resources.dedup();
    let commands: Vec<Value> = all.iter().map(|o| command(o, relay)).collect();
    json!({
        "protocol": PROTOCOL,
        "name": NAME,
        "version": env!("CARGO_PKG_VERSION"),
        "source": "gateway",
        "features": [],
        "requires": [],
        "resources": resources,
        "about": format!("Pull requests, issues, CI, releases and boards at {}", relay.host),
        "guide": forge::guide(),
        "commands": commands,
        "rules": rules_of(relay),
    })
}

fn command(o: &Described, relay: &Relay) -> Value {
    // a client that does not know these kinds cannot offer the command
    let mut requires: Vec<&str> = o.args.iter().map(|a| a.kind).collect();
    requires.retain(|k| matches!(*k, "map" | "json"));
    let args: Vec<Value> = o.args.iter().map(arg).collect();
    let mut v = json!({
        "name": o.name.replace('.', " "),
        "about": o.about,
        "permission": o.permission,
        "requires": requires,
        "reply": o.reply,
        "args": args,
        "allowed": true,
    });
    if !o.or_permissions.is_empty() {
        v["or_permissions"] = json!(o.or_permissions);
    }
    if let Some(note) = o.permission_note {
        v["permission_note"] = note.into();
    }
    if let Some(why) = o.refused(&relay.forge) {
        v["allowed"] = false.into();
        v["why"] = why.into();
    }
    v
}

fn arg(a: &Arg) -> Value {
    let mut v = json!({
        "name": a.name, "kind": a.kind, "required": a.required, "help": a.help, "aliases": [],
    });
    if !a.values.is_empty() {
        v["values"] = json!(a.values);
    }
    if a.nullable {
        v["nullable"] = true.into();
    }
    v
}

/// What the zone may do, as refusals would tell it one by one. No key and no secret's name.
fn rules_of(relay: &Relay) -> Value {
    let names =
        |p: &mut dyn Iterator<Item = Permission>| -> Vec<&str> { p.map(|p| p.as_str()).collect() };
    let repos: Vec<Value> = relay
        .forge
        .repos()
        .iter()
        .map(|r| {
            json!({
                "name": r.name,
                "mode": if r.mode == Mode::ReadWrite { "read-write" } else { "read-only" },
                "push": r.push, "tags": r.tags, "bases": r.bases,
                "delete": r.delete, "force_push": r.force_push, "merge_any_head": r.merge_any_head, "delete_merged_branch": r.delete_merged_branch,
                "signed_tags": r.signed_tags,
                "signing": if r.signing == Signing::Required { "required" } else { "optional" },
                "permissions": names(&mut r.allowed()),
            })
        })
        .collect();
    let boards: Vec<Value> = relay
        .forge
        .boards()
        .iter()
        .map(|b| json!({"name": b.name, "permissions": names(&mut b.allowed())}))
        .collect();
    json!({"host": relay.host, "api": relay.api, "repos": repos, "boards": boards})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_versions() {
        for (p, want) in [
            ("/sekimore/v1/services", Some(Path::Services)),
            ("/sekimore/v1/github/operations", Some(Path::Operations)),
            (
                "/sekimore/v1/github/operations/pr.list",
                Some(Path::Call("pr.list")),
            ),
            ("/sekimore/v1/operations", None),
            ("/sekimore/v1/services/", None),
            ("/sekimore/v1/githubs/operations", None),
            ("/sekimore/v1/github/operationsx", None),
            ("/sekimore/v2/services", None),
            ("/x/sekimore/v1/services", None),
        ] {
            assert_eq!(Path::read(p), want, "{p}");
        }
        for (h, ok) in [
            (None, true),
            (Some("1"), true),
            (Some("2, 1"), true),
            (Some("2"), false),
            (Some(""), false),
            (Some("1.0"), false),
        ] {
            assert_eq!(speaks(h), ok, "{h:?}");
        }
    }
}
