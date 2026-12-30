//! What a tenant's container is given so that its programs trust and use the gateway: files for
//! one fixed folder, and environment variables. Whoever starts the container puts them there
//! without reading them.
//!
//! There is no private key and no secret in it, and nothing that is run by itself: the one program
//! is run by whoever works in the container. It is of one making of the tenant and of the rules in
//! force then.

use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};
use std::sync::Arc;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use sekimore_gw_forge::relay::Relay;
use sekimore_gw_forge_http::service;
use serde_json::{Value, json};

use crate::tenant::TenantRules;

/// Where the files are in the container. Programs are told absolute paths.
pub const FOLDER: &str = "/opt/sekimore/gateway";
const FORMAT: u64 = 1;
const CA: &str = "ca.crt";
/// The command of the zone, in the folder. Git signs with it, too.
const PROGRAM: &str = "sekimore";
/// The settings of signing that a person's own ones must not replace.
const SIGNING: &str = "gitconfig-signing";
const SIGNERS: &str = "allowed_signers";

const LICENSES: &str = "sekimore.licenses.txt";

/// The command for the zone and its licences.
pub struct Program {
    pub code: Vec<u8>,
    pub licenses: Vec<u8>,
}

/// As the package has them, next to this program.
pub fn program() -> Result<Program, String> {
    let exe = std::env::current_exe().and_then(|p| p.canonicalize());
    let mut path = exe.map_err(|e| e.to_string())?;
    path.set_file_name("zone");
    let read = |name: &str| {
        let path = path.join(name);
        std::fs::read(&path).map_err(|e| {
            let path = path.display();
            format!("{path}: {e}. The package has it: packaging/deb/build.sh")
        })
    };
    Ok(Program {
        code: read(PROGRAM)?,
        licenses: read(LICENSES)?,
    })
}

/// The processor a program is for, by its own header, in Debian's words.
fn arch(elf: &[u8]) -> Option<&'static str> {
    if !elf.starts_with(b"\x7fELF") {
        return None;
    }
    match elf.get(18..20)? {
        [62, 0] => Some("amd64"),
        [183, 0] => Some("arm64"),
        _ => None,
    }
}

pub fn of(
    name: &str,
    instance: Option<&str>,
    ca_pem: &str,
    program: &Program,
    gateway: Ipv4Addr,
    rules: &TenantRules,
) -> Value {
    let file = |path: &str, mode: &str, content: &[u8]| json!({"path": path, "mode": mode, "content_base64": BASE64_STANDARD.encode(content)});
    let services = services(gateway, &rules.forges);
    json!({
        "format": FORMAT,
        "name": name,
        "instance": instance,
        "folder": FOLDER,
        "files": [
            file(CA, "0444", ca_pem.as_bytes()),
            file("gitconfig", "0444", gitconfig(rules).as_bytes()),
            file(SIGNING, "0444", signing(rules).as_bytes()),
            file(SIGNERS, "0444", NO_SIGNERS.as_bytes()),
            // for the program
            file("services.json", "0444", services.to_string().as_bytes()),
            file(PROGRAM, "0555", &program.code),
            file(LICENSES, "0444", &program.licenses),
        ],
        // for who puts it into a container: with another processor it does not run there
        "program": {"path": PROGRAM, "arch": arch(&program.code), "version": crate::VERSION},
        // The same for all rules, as the environment of a container stays what it was at its start.
        // Git reads this file after all others; one that is not there or empty changes nothing. It is
        // the variable of `git -c`, in its oldest form, which every git reads. GIT_CONFIG_COUNT takes
        // three, one with KEY in its name: tools that drop such variables leave a git that only fails
        "env": [{"name": "GIT_CONFIG_PARAMETERS", "value": format!("'include.path={FOLDER}/{SIGNING}'")}],
    })
}

/// The services the zone's command can call. With several forges it is the first one: they would all
/// have the same name.
fn services(gateway: Ipv4Addr, forges: &[Arc<Relay>]) -> Value {
    let all: Vec<Value> = forges
        .iter()
        .take(1)
        .map(|f| service(f))
        .map(|(name, url)| json!({"name": name, "url": url}))
        .collect();
    json!({"format": FORMAT, "gateway": gateway, "services": all})
}

/// With no file git verifies nothing. With this one it says whose key it is and that it does not
/// know the person: the gateway does not either.
const NO_SIGNERS: &str =
    "# From the gateway: nobody. For your own list set gpg.ssh.allowedSignersFile.\n";

fn signing(rules: &TenantRules) -> String {
    let mut out = String::from("# From the gateway: replaced as a whole, do not edit.\n");
    if rules.git_signing.is_some() {
        out += &format!(
            "[gpg]\n\tformat = ssh\n[gpg \"ssh\"]\n\tprogram = {FOLDER}/{PROGRAM}\n\tdefaultKeyCommand = {FOLDER}/{PROGRAM} -Y key\n"
        );
    }
    out
}

/// All settings git gets from the gateway, for `include.path` in the container's own file.
///
/// Only names with a handler are in it: every other name shows its real certificate, and a
/// remote there stays what it is.
fn gitconfig(rules: &TenantRules) -> String {
    let mut out = String::from("# From the gateway: replaced as a whole, do not edit.\n");
    for host in rules.handlers.keys() {
        out += &format!("[http \"https://{host}/\"]\n\tsslCAInfo = {FOLDER}/{CA}\n");
        // where the rules open SSH to the host, that is the way the person chose
        if !rules.set.allows_tcp(host, 22) {
            out += &format!(
                "[url \"https://{host}/\"]\n\tinsteadOf = git@{host}:\n\tinsteadOf = ssh://git@{host}/\n\tinsteadOf = ssh://git@{host}:22/\n"
            );
        }
    }
    if rules.git_signing.is_some() {
        // Once more what is in the other file, for a program that did not get the variables. Not
        // tag.gpgSign: with it a plain `git tag x` wants a message
        out += &format!(
            "[include]\n\tpath = {FOLDER}/{SIGNING}\n[gpg \"ssh\"]\n\tallowedSignersFile = {FOLDER}/{SIGNERS}\n\
             [commit]\n\tgpgSign = true\n[tag]\n\tforceSignAnnotated = true\n"
        );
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
    use sekimore_gw_core::{AllowList, HandlerKind, RuleSet};
    use sekimore_gw_signing::Fingerprint;

    fn made(handlers: &[&str], tcp: &[(&str, u16)]) -> Value {
        made_with(handlers, tcp, None)
    }

    fn made_with(handlers: &[&str], tcp: &[(&str, u16)], key: Option<Fingerprint>) -> Value {
        let tcp = tcp.iter().map(|(h, p)| (h.to_string(), *p)).collect();
        let set = RuleSet::flat(AllowList::parse(handlers).unwrap(), tcp);
        let handlers = handlers
            .iter()
            .map(|h| (h.to_string(), HandlerKind::ReadOnly));
        let rules = TenantRules {
            set,
            handlers: handlers.collect(),
            git_signing: key,
            ..TenantRules::default()
        };
        of(
            "a",
            Some("5f"),
            "PEM\n",
            &Program {
                code: b"\x7fELF\0\xff".to_vec(),
                licenses: b"L\n".to_vec(),
            },
            [10, 0, 0, 1].into(),
            &rules,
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
    fn git_signs_only_where_the_rules_name_a_key() {
        let b = made_with(&[], &[], Some(Fingerprint::of(b"k")));
        let (g, f) = (text(&b, "gitconfig"), text(&b, "gitconfig-signing"));
        assert!(
            f.contains("\tprogram = /opt/sekimore/gateway/sekimore\n"),
            "{f}"
        );
        // what a person may turn off is not where nothing can
        assert!(!f.contains("gpgSign"), "{f}");
        assert!(g.contains("[commit]\n\tgpgSign = true\n"), "{g}");
        assert!(g.contains("\tpath = /opt/sekimore/gateway/gitconfig-signing\n"));
        let off = made(&["git.example"], &[]);
        assert!(!text(&off, "gitconfig").contains("gpg"));
        assert_eq!(text(&off, "gitconfig-signing").lines().count(), 1);
        assert_eq!(off["env"], b["env"], "a container keeps its environment");
        let s: Value = serde_json::from_str(&text(&b, "services.json")).unwrap();
        assert_eq!(
            s,
            json!({"format": 1, "gateway": "10.0.0.1", "services": []})
        );
    }

    #[test]
    fn the_processor_is_the_programs_own() {
        let elf = |machine: u8| [b"\x7fELF\x02\x01".as_slice(), &[0; 12], &[machine, 0]].concat();
        assert_eq!(arch(&elf(62)), Some("amd64"));
        assert_eq!(arch(&elf(183)), Some("arm64"));
        assert_eq!(
            (
                arch(&elf(8)),
                arch(b"\x7fELF"),
                arch(b"#!/bin/sh and more text")
            ),
            (None, None, None)
        );
    }

    #[test]
    fn the_command_is_told_where_the_forge_is() {
        let relay = |y: &str| Arc::new(Relay::new(&serde_yaml_ng::from_str(y).unwrap()).unwrap());
        let two = [
            relay("{host: github.com}"),
            relay("{host: git.example, api: api.git.example}"),
        ];
        let one = json!({"name": "github", "url": "https://api.github.com/sekimore/v1/github"});
        assert_eq!(
            services([10, 0, 0, 1].into(), &two),
            json!({"format": 1, "gateway": "10.0.0.1", "services": [one]})
        );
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
