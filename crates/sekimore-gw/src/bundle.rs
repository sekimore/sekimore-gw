//! What a tenant's container is given so that its programs trust and use the gateway: files for
//! one fixed folder, and environment variables. Whoever starts the container puts them there
//! without reading them.
//!
//! There is no private key and no secret in it, and nothing that is run by itself: the one program
//! is run by whoever works in the container. It is of one making of the tenant and of the rules in
//! force then.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};
use std::sync::Arc;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use sekimore_gw_core::{HandlerKind, RuleSet};
use sekimore_gw_forge::relay::Relay;
use sekimore_gw_forge_http::service;
use serde_json::{Value, json};

/// Where the files are in the container. Programs are told absolute paths.
pub const FOLDER: &str = "/opt/sekimore/gateway";
const FORMAT: u64 = 1;
const CA: &str = "ca.crt";
const PROGRAM: &str = "sekimore";

/// The command for the zone, which the package has next to this program.
pub fn program() -> Result<Vec<u8>, String> {
    let exe = std::env::current_exe().and_then(|p| p.canonicalize());
    let mut path = exe.map_err(|e| e.to_string())?;
    path.set_file_name("zone");
    path.push(PROGRAM);
    std::fs::read(&path).map_err(|e| {
        let path = path.display();
        format!("{path}: {e}. The package has it: packaging/deb/build.sh")
    })
}

pub fn of(
    name: &str,
    instance: Option<&str>,
    ca_pem: &str,
    program: &[u8],
    rules: &RuleSet,
    handlers: &BTreeMap<String, HandlerKind>,
    forges: &[Arc<Relay>],
) -> Value {
    let file = |path: &str, mode: &str, content: &[u8]| json!({"path": path, "mode": mode, "content_base64": BASE64_STANDARD.encode(content)});
    json!({
        "format": FORMAT,
        "name": name,
        "instance": instance,
        "folder": FOLDER,
        "files": [
            file(CA, "0444", ca_pem.as_bytes()),
            file("gitconfig", "0444", gitconfig(rules, handlers).as_bytes()),
            file(PROGRAM, "0555", program),
            file("services.json", "0444", services(forges).to_string().as_bytes()),
        ],
        // only what the approved rules name, and they have no key for that yet
        "env": [],
    })
}

/// The services the zone's command can call. With several forges it is the first one: they would all
/// have the same name.
fn services(forges: &[Arc<Relay>]) -> Value {
    let all: Vec<Value> = forges
        .iter()
        .take(1)
        .map(|f| service(f))
        .map(|(name, url)| json!({"name": name, "url": url}))
        .collect();
    json!({"format": 1, "services": all})
}

/// All settings git gets from the gateway, for `include.path` in the container's own file.
///
/// Only names with a handler are in it: every other name shows its real certificate, and a
/// remote there stays what it is.
fn gitconfig(rules: &RuleSet, handlers: &BTreeMap<String, HandlerKind>) -> String {
    let mut out = String::from("# From the gateway: replaced as a whole, do not edit.\n");
    for host in handlers.keys() {
        out += &format!("[http \"https://{host}/\"]\n\tsslCAInfo = {FOLDER}/{CA}\n");
        // where the rules open SSH to the host, that is the way the person chose
        if !rules.allows_tcp(host, 22) {
            out += &format!(
                "[url \"https://{host}/\"]\n\tinsteadOf = git@{host}:\n\tinsteadOf = ssh://git@{host}/\n\tinsteadOf = ssh://git@{host}:22/\n"
            );
        }
    }
    out
}

/// Writes the files of a bundle into `dir`, which is made or is empty: a file of an earlier
/// bundle never stays among them. The modes do not depend on the umask: every user of the
/// container reads them.
pub fn write(bundle: &Value, dir: &Path) -> Result<(), String> {
    let at = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
    let set = |p: &Path, mode| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).map_err(|e| at(p, e))
    };
    let bad = || "the service's bundle cannot be read".to_string();
    std::fs::create_dir_all(dir).map_err(|e| at(dir, e))?;
    let mut old = std::fs::read_dir(dir).map_err(|e| at(dir, e))?;
    if old.next().is_some() {
        return Err(format!("{}: not empty", dir.display()));
    }
    set(dir, 0o755)?;
    for f in bundle["files"].as_array().ok_or_else(bad)? {
        let path = Path::new(f["path"].as_str().ok_or_else(bad)?);
        if !path.components().all(|c| matches!(c, Component::Normal(_))) {
            return Err(bad());
        }
        let mode = f["mode"].as_str().ok_or_else(bad)?;
        let mode = u32::from_str_radix(mode, 8).map_err(|_| bad())? & 0o555;
        let content = f["content_base64"].as_str().ok_or_else(bad)?;
        let content = BASE64_STANDARD.decode(content).map_err(|_| bad())?;
        let to = dir.join(path);
        let mut folder = dir.to_path_buf();
        for part in path.parent().iter().flat_map(|p| p.components()) {
            folder.push(part);
            std::fs::create_dir_all(&folder).map_err(|e| at(&folder, e))?;
            set(&folder, 0o755)?;
        }
        let new = std::fs::File::create_new(&to);
        let written = new.and_then(|mut f| f.write_all(&content));
        written.map_err(|e| at(&to, e))?;
        set(&to, mode)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use sekimore_gw_core::AllowList;

    fn made(handlers: &[&str], tcp: &[(&str, u16)]) -> Value {
        let tcp = tcp.iter().map(|(h, p)| (h.to_string(), *p)).collect();
        let rules = RuleSet::flat(AllowList::parse(handlers).unwrap(), tcp);
        let handlers = handlers
            .iter()
            .map(|h| (h.to_string(), HandlerKind::ReadOnly));
        of(
            "a",
            Some("5f"),
            "PEM\n",
            b"\x7fELF\0\xff",
            &rules,
            &handlers.collect(),
            &[],
        )
    }

    fn text(b: &Value, path: &str) -> String {
        let files = b["files"].as_array().unwrap();
        let f = files.iter().find(|f| f["path"] == path).unwrap();
        let c = f["content_base64"].as_str().unwrap();
        String::from_utf8(BASE64_STANDARD.decode(c).unwrap()).unwrap()
    }

    #[test]
    fn git_settings_are_for_names_with_a_handler() {
        let b = made(
            &["git.example", "ssh.example"],
            &[("ssh.example", 22), ("git.example", 2222)],
        );
        assert_eq!(
            text(&b, "gitconfig"),
            "# From the gateway: replaced as a whole, do not edit.\n\
             [http \"https://git.example/\"]\n\tsslCAInfo = /opt/sekimore/gateway/ca.crt\n\
             [url \"https://git.example/\"]\n\tinsteadOf = git@git.example:\n\tinsteadOf = ssh://git@git.example/\n\tinsteadOf = ssh://git@git.example:22/\n\
             [http \"https://ssh.example/\"]\n\tsslCAInfo = /opt/sekimore/gateway/ca.crt\n"
        );
        assert_eq!(text(&made(&[], &[]), "gitconfig").lines().count(), 1);
    }

    #[test]
    fn the_command_is_told_where_the_forge_is() {
        assert_eq!(services(&[]), json!({"format": 1, "services": []}));
        let relay = |y: &str| Arc::new(Relay::new(&serde_yaml_ng::from_str(y).unwrap()).unwrap());
        let two = [
            relay("{host: github.com}"),
            relay("{host: git.example, api: api.git.example}"),
        ];
        let one = json!({"name": "github", "url": "https://api.github.com/sekimore/v1/github"});
        assert_eq!(services(&two), json!({"format": 1, "services": [one]}));
    }

    #[test]
    fn files_go_into_an_empty_folder_only() {
        let dir = std::env::temp_dir().join(format!("gw-bundle-{}", std::process::id()));
        let b = made(&["git.example"], &[]);
        write(&b, &dir).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("ca.crt")).unwrap(),
            "PEM\n"
        );
        let program = dir.join("sekimore");
        assert_eq!(std::fs::read(&program).unwrap(), b"\x7fELF\0\xff");
        let mode = program.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o555);
        assert!(write(&b, &dir).unwrap_err().ends_with("not empty"));
        for path in ["../x", "/x", "a/../../x"] {
            let to = dir.join("sub");
            let b = json!({"files": [{"path": path, "mode": "0444", "content_base64": ""}]});
            assert!(write(&b, &to).is_err(), "{path}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
