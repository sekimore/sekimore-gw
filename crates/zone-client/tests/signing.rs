//! The program as git runs it: real git and ssh-keygen, a real ssh-agent with a throwaway key, and in
//! place of the gateway a port that passes the bytes on. Needs git, ssh-agent, ssh-add and
//! ssh-keygen; no agent or key of whoever runs the test is used.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::prelude::BASE64_STANDARD as STANDARD;

struct Zone {
    dir: PathBuf,
    agent: Child,
    /// Connections the gateway took.
    taken: Arc<AtomicUsize>,
}

impl Drop for Zone {
    fn drop(&mut self) {
        let _ = self.agent.kill();
        let _ = self.agent.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn out(c: &mut Command) -> Output {
    c.output().unwrap_or_else(|e| panic!("{c:?}: {e}"))
}

fn ok(c: &mut Command) -> String {
    let o = out(c);
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{c:?}: {e}");
    String::from_utf8(o.stdout).unwrap()
}

/// Fails; what it said.
fn fails(c: &mut Command) -> String {
    let o = out(c);
    assert!(!o.status.success(), "{c:?}");
    String::from_utf8(o.stderr).unwrap()
}

/// An address of the loopback's for this process alone, as the port is always the same: another run
/// of these tests may be under way on this machine. `n` is another for each zone, 1 to 30.
fn address(n: u32) -> String {
    let host = (std::process::id() % (1 << 19)) << 5 | n;
    std::net::Ipv4Addr::from(127 << 24 | host).to_string()
}

impl Zone {
    /// `ip` is an [`address`].
    fn new(ip: &str, kind: &str) -> Zone {
        let dir = std::env::temp_dir().join(format!("zone-sign-{ip}-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::create_dir(dir.join("tmp")).unwrap();
        let program = env!("CARGO_BIN_EXE_sekimore");
        fs::copy(program, dir.join("sekimore")).unwrap();
        let services = format!(r#"{{"format": 1, "gateway": "{ip}", "services": []}}"#);
        fs::write(dir.join("services.json"), services).unwrap();
        let agent = Command::new("ssh-agent")
            .arg("-D")
            .arg("-a")
            .arg(dir.join("agent"))
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let z = Zone {
            dir,
            agent,
            taken: Arc::default(),
        };
        for _ in 0..500 {
            if z.dir.join("agent").exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        ok(z.cmd("ssh-keygen")
            .args(["-q", "-N", "", "-t", kind, "-f", "key"]));
        ok(z.host("ssh-add").args(["-q", "key"]));
        // from here on only the agent has it
        fs::remove_file(z.dir.join("key")).unwrap();
        let public = fs::read_to_string(z.dir.join("key.pub")).unwrap();
        fs::write(z.dir.join("signers"), format!("me@example {public}")).unwrap();
        let program = z.dir.join("sekimore").display().to_string();
        let settings = format!(
            "[user]\nname = Me\nemail = me@example\n[gpg]\nformat = ssh\n[gpg \"ssh\"]\nprogram = {program}\n\
             defaultKeyCommand = {program} -Y key\nallowedSignersFile = {}\n[commit]\ngpgSign = true\n[tag]\nforceSignAnnotated = true\n",
            z.dir.join("signers").display()
        );
        fs::write(z.dir.join(".gitconfig"), settings).unwrap();
        ok(z.cmd("git").args(["init", "-q", "work"]));
        z
    }

    fn gateway(&self, ip: &str) {
        let l = TcpListener::bind((ip, 15002)).unwrap();
        let (agent, taken) = (self.dir.join("agent"), self.taken.clone());
        std::thread::spawn(move || {
            for c in l.incoming() {
                taken.fetch_add(1, Ordering::SeqCst);
                let (mut c, mut a) = (c.unwrap(), UnixStream::connect(&agent).unwrap());
                let (mut c2, mut a2) = (c.try_clone().unwrap(), a.try_clone().unwrap());
                std::thread::spawn(move || {
                    let _ = io::copy(&mut c, &mut a);
                    let _ = a.shutdown(std::net::Shutdown::Both);
                });
                std::thread::spawn(move || io::copy(&mut a2, &mut c2));
            }
        });
    }

    /// In the zone: no agent, and nothing of the environment's git.
    fn cmd(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &self.dir)
            .env("TMPDIR", self.dir.join("tmp"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::null())
            .current_dir(&self.dir);
        c
    }

    fn host(&self, program: &str) -> Command {
        let mut c = self.cmd(program);
        c.env("SSH_AUTH_SOCK", self.dir.join("agent"));
        c
    }

    fn git(&self, args: &[&str]) -> Command {
        let mut c = self.cmd("git");
        c.args(["-C", "work"]).args(args);
        c
    }

    fn commit(&self) -> Command {
        self.git(&["commit", "-q", "--allow-empty", "-m", "x"])
    }

    /// Git 2.47 leaves files of its own there.
    fn nothing_left(&self) {
        let all = fs::read_dir(self.dir.join("tmp")).unwrap();
        let names = all.map(|f| f.unwrap().file_name().into_string().unwrap());
        let ours: Vec<_> = names.filter(|n| n.starts_with("sekimore")).collect();
        assert!(ours.is_empty(), "{ours:?}");
    }
}

#[test]
fn commits_and_tags_with_a_message_are_signed_without_a_setting_of_the_person() {
    for (ip, kind) in [
        (address(2), "ed25519"),
        (address(7), "rsa"),
        (address(3), "ecdsa"),
    ] {
        // the first git with SSH signatures takes only a key whose text begins with `ssh-`
        if kind == "ecdsa"
            && ok(Command::new("git").arg("--version")).starts_with("git version 2.34.")
        {
            continue;
        }
        let z = Zone::new(&ip, kind);
        z.gateway(&ip);
        ok(&mut z.commit());
        ok(&mut z.git(&["verify-commit", "HEAD"]));
        ok(&mut z.git(&["tag", "-m", "x", "v1"]));
        ok(&mut z.git(&["verify-tag", "v1"]));
        // a plain one stays plain, and asks for no message
        ok(&mut z.git(&["tag", "plain"]));
        assert_eq!(ok(&mut z.git(&["cat-file", "-t", "plain"])), "commit\n");
        z.nothing_left();
    }
}

/// A `.gitconfig` that came from the host names what only the host has.
#[test]
fn a_persons_own_settings_are_no_obstacle() {
    let ip = &address(8);
    let z = Zone::new(ip, "ed25519");
    z.gateway(ip);
    ok(z.cmd("ssh-keygen")
        .args(["-q", "-N", "", "-t", "ed25519", "-f", "other"]));
    fs::remove_file(z.dir.join("other")).unwrap();
    let other = fs::read_to_string(z.dir.join("other.pub")).unwrap();
    let at = |f: &str| z.dir.join(f).display().to_string();
    let program = at("sekimore");
    let last = format!(
        "[gpg]\nformat = ssh\n[gpg \"ssh\"]\nprogram = {program}\ndefaultKeyCommand = {program} -Y key\n"
    );
    fs::write(z.dir.join("last"), last).unwrap();
    // as the bundle's variable does
    let last_one = |mut c: Command| {
        let include = format!("'include.path={}'", at("last"));
        c.env("GIT_CONFIG_PARAMETERS", include);
        c
    };
    for own in [
        format!("user.signingKey={}", at("key.pub")),
        format!("user.signingKey={}", at("other.pub")),
        format!("user.signingKey={}", at("other")),
        "user.signingKey=~/.ssh/not_here.pub".into(),
        "user.signingKey=0123456789ABCDEF".into(),
        format!("user.signingKey={}", other.trim()),
        format!("user.signingKey=key::{}", other.trim()),
        "gpg.format=openpgp".into(),
        "gpg.ssh.program=/opt/1Password/op-ssh-sign".into(),
        "gpg.ssh.defaultKeyCommand=false".into(),
    ] {
        let (name, value) = own.split_once('=').unwrap();
        let old = fs::read(z.dir.join(".gitconfig")).unwrap();
        ok(z.cmd("git").args(["config", "--global", name, value]));
        ok(&mut last_one(z.commit()));
        let v = out(&mut last_one(z.git(&["verify-commit", "HEAD"])));
        assert!(v.status.success(), "{own}: {v:?}");
        fs::write(z.dir.join(".gitconfig"), old).unwrap();
    }
}

/// An agent that the person brought into the container has a key: it is used if git names it.
#[test]
fn a_key_of_an_agent_in_the_container_is_the_persons_choice() {
    let ip = &address(9);
    let z = Zone::new(ip, "ed25519");
    z.gateway(ip);
    let own = Zone::new(&address(10), "ed25519");
    let key = own.dir.join("key.pub").display().to_string();
    ok(&mut z.git(&["config", "user.signingkey", &key]));
    ok(z.commit().env("SSH_AUTH_SOCK", own.dir.join("agent")));
    let signers = own.dir.join("signers").display().to_string();
    let v = format!("gpg.ssh.allowedSignersFile={signers}");
    ok(&mut z.git(&["-c", &v, "verify-commit", "HEAD"]));
}

/// Such an agent does not hold a commit up. That another key signs is said, but git keeps to itself
/// what the program says when it succeeds: the README has that.
#[test]
fn an_agent_in_the_container_that_is_silent_is_named() {
    let ip = &address(11);
    let z = Zone::new(ip, "ed25519");
    z.gateway(ip);
    ok(z.cmd("ssh-keygen")
        .args(["-q", "-N", "", "-t", "ed25519", "-f", "other"]));
    fs::remove_file(z.dir.join("other")).unwrap();
    let silent = z.dir.join("silent");
    let _l = std::os::unix::net::UnixListener::bind(&silent).unwrap();
    let key = z.dir.join("other.pub").display().to_string();
    ok(&mut z.git(&["config", "user.signingkey", &key]));
    let o = out(z.commit().env("SSH_AUTH_SOCK", &silent));
    assert!(o.status.success(), "{o:?}");
    let said = |o: &Output| String::from_utf8_lossy(&o.stderr).contains("does not answer");
    assert!(
        !said(&o),
        "git shows it now, so the README is to be changed"
    );
    ok(&mut z.git(&["verify-commit", "HEAD"]));
    fs::write(z.dir.join("text"), "tree 0").unwrap();
    let o = out(z
        .cmd(&z.dir.join("sekimore").display().to_string())
        .args(["-Y", "sign", "-n", "git", "-f", &key, "text"])
        .env("SSH_AUTH_SOCK", &silent));
    assert!(said(&o), "{o:?}");
}

#[test]
fn a_key_of_the_zones_own_does_not_go_to_the_gateway() {
    let z = Zone::new(&address(4), "ed25519");
    z.gateway(&address(4));
    ok(z.cmd("ssh-keygen")
        .args(["-q", "-N", "", "-t", "ed25519", "-f", "own"]));
    let own = z.dir.join("own").display().to_string();
    ok(&mut z.git(&["config", "user.signingkey", &own]));
    ok(&mut z.commit());
    assert_eq!(z.taken.load(Ordering::SeqCst), 0);
    let public = fs::read_to_string(z.dir.join("own.pub")).unwrap();
    fs::write(z.dir.join("signers"), format!("me@example {public}")).unwrap();
    ok(&mut z.git(&["verify-commit", "HEAD"]));
}

/// A gateway that shows a key, signs nothing and says why; without a key it says that.
#[test]
fn what_the_gateway_says_reaches_the_person() {
    let ip = &address(6);
    let z = Zone::new(ip, "ed25519");
    let public = fs::read_to_string(z.dir.join("key.pub")).unwrap();
    let l = TcpListener::bind((ip.as_str(), 15002)).unwrap();
    let blob = STANDARD.decode(public.split(' ').nth(1).unwrap()).unwrap();
    let framed = |b: &[u8]| [&(b.len() as u32).to_be_bytes(), b].concat();
    let shown = [vec![12, 0, 0, 0, 1], framed(&blob), framed(b"")].concat();
    let empty = Arc::new(AtomicBool::new(false));
    let none = empty.clone();
    let folders = Arc::new(AtomicUsize::new(0));
    let (kept, tmp) = (folders.clone(), z.dir.join("tmp"));
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut n = [0; 4];
            while c.read_exact(&mut n).is_ok() {
                let mut m = vec![0; u32::from_be_bytes(n) as usize];
                c.read_exact(&mut m).unwrap();
                let a = match m[0] {
                    11 if none.load(Ordering::SeqCst) => vec![12, 0, 0, 0, 0],
                    11 => shown.clone(),
                    27 => [vec![6], framed(b"because\x1b of this")].concat(),
                    _ => {
                        // ssh-keygen has the socket and the key: an interrupted one leaves nothing
                        let left = fs::read_dir(&tmp).unwrap().map(|f| f.unwrap().file_name());
                        let left = left.filter(|n| n.to_string_lossy().starts_with("sekimore"));
                        kept.fetch_add(left.count(), Ordering::SeqCst);
                        vec![5]
                    }
                };
                c.write_all(&framed(&a)).unwrap();
            }
        }
    });
    let e = fails(&mut z.commit());
    assert!(
        e.contains("sekimore: not signed: because  of this\n"),
        "{e}"
    );
    assert_eq!(folders.load(Ordering::SeqCst), 0, "a folder while it signs");
    empty.store(true, Ordering::SeqCst);
    let e = fails(&mut z.commit());
    assert!(e.contains("sekimore: because  of this\n"), "{e}");
}

#[test]
fn a_commit_that_is_not_signed_fails_and_says_why() {
    let z = Zone::new(&address(5), "ed25519");
    let e = fails(&mut z.commit());
    assert!(e.contains("does not run now"), "{e}");
    assert!(
        e.contains("user.signingKey is missing: do not set it"),
        "{e}"
    );

    z.gateway(&address(5));
    let again = z.dir.join("again").display().to_string();
    ok(z.cmd("ssh-keygen")
        .args(["-q", "-N", "", "-t", "ed25519", "-f", &again]));
    ok(z.host("ssh-add").args(["-q", "-D"]));
    // the person's agent stands in for the gateway here, and does not know the question of why
    let e = fails(&mut z.commit());
    assert!(
        e.contains("the gateway refused, and its answer of why is not one"),
        "{e}"
    );
    ok(z.host("ssh-add").args(["-q", &again]));

    // the key goes between the list and the signature
    let key = fs::read_to_string(z.dir.join("again.pub")).unwrap();
    ok(&mut z.git(&["config", "user.signingkey", key.trim()]));
    ok(&mut z.commit());
    ok(z.host("ssh-add").arg("-q").arg("-D"));
    let e = fails(&mut z.commit());
    assert!(e.contains("its answer of why is not one"), "{e}");
    z.nothing_left();

    fs::remove_file(z.dir.join("services.json")).unwrap();
    let e = fails(&mut z.commit());
    assert!(e.contains("services.json"), "{e}");
}
