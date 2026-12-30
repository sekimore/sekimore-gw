//! The filter between real git and a real ssh-agent that holds throwaway keys. Needs git,
//! ssh-agent, ssh-add and ssh-keygen; no agent or key of whoever runs the test is used.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sekimore_gw_signing::{
    Filter, Fingerprint, MAX_REPLY, MAX_REQUEST, REFUSAL, Request, Signing, frame_len, framed,
};

struct Agent {
    dir: PathBuf,
    process: Child,
    /// What was signed, and why the rest was not.
    signed: Arc<Mutex<Vec<Signing>>>,
    refused: Arc<Mutex<Vec<String>>>,
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn receive(s: &mut UnixStream, max: usize) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    s.read_exact(&mut header)?;
    let mut m = vec![0; frame_len(header, max).ok_or(io::ErrorKind::InvalidData)?];
    s.read_exact(&mut m)?;
    Ok(m)
}

impl Agent {
    /// An agent with two keys (`permitted` of type `kind`, and `other`), and before it the filter
    /// for the first, on the socket `filtered`.
    fn start(name: &str, kind: &[&str]) -> Agent {
        Agent::start_with(name, kind, &[])
    }

    /// `add` goes to the ssh-add of the permitted key.
    fn start_with(name: &str, kind: &[&str], add: &[&str]) -> Agent {
        let dir = std::env::temp_dir().join(format!("sgw-sign-{name}-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let process = Command::new("ssh-agent")
            .args(["-D", "-a"])
            .arg(dir.join("agent"))
            .current_dir(&dir)
            // the agent asks for a confirmation with it
            .env("SSH_ASKPASS", dir.join("askpass"))
            .env("SSH_ASKPASS_REQUIRE", "force")
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("ssh-agent");
        let a = Agent {
            dir,
            process,
            signed: Arc::default(),
            refused: Arc::default(),
        };
        for _ in 0..200 {
            if a.dir.join("agent").exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        for (file, kind, add) in [
            ("permitted", kind, add),
            ("other", &["-t", "ed25519"][..], &[][..]),
        ] {
            let path = a.dir.join(file);
            let mut keygen = a.command("ssh-keygen", "agent");
            keygen.args(["-q", "-N", "", "-C", "person@laptop", "-f"]);
            ok(keygen.arg(&path).args(kind));
            ok(a.command("ssh-add", "agent").arg("-q").args(add).arg(&path));
            // from here on only the agent has it
            fs::remove_file(&path).unwrap();
        }
        let line = ok(a
            .command("ssh-keygen", "agent")
            .arg("-lf")
            .arg(a.dir.join("permitted.pub")));
        let key = Fingerprint::parse(line.split(' ').nth(1).unwrap()).unwrap();
        a.serve(Filter::new(key));
        a
    }

    fn serve(&self, filter: Filter) {
        let listener = UnixListener::bind(self.dir.join("filtered")).unwrap();
        let agent = self.dir.join("agent");
        let (signed, refused) = (self.signed.clone(), self.refused.clone());
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let mut client = client.unwrap();
                let mut agent = UnixStream::connect(&agent).unwrap();
                while let Ok(m) = receive(&mut client, MAX_REQUEST) {
                    let answer = match filter.request(&m) {
                        Err(why) => {
                            refused.lock().unwrap().push(why.to_string());
                            REFUSAL.to_vec()
                        }
                        Ok(request) => {
                            agent.write_all(&framed(&request.to_agent())).unwrap();
                            let m = receive(&mut agent, MAX_REPLY).unwrap();
                            let reply = match filter.reply(&request, &m) {
                                Ok(r) => r,
                                Err(why) => {
                                    refused.lock().unwrap().push(why.to_string());
                                    client.write_all(&framed(REFUSAL)).unwrap();
                                    continue;
                                }
                            };
                            if let Request::Sign(s) = request {
                                signed.lock().unwrap().push(s);
                            }
                            reply.message
                        }
                    };
                    client.write_all(&framed(&answer)).unwrap();
                }
            }
        });
    }

    /// `program` with the socket `socket` as its agent and nothing of the environment's git or ssh.
    fn command(&self, program: &str, socket: &str) -> Command {
        let mut c = Command::new(program);
        c.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &self.dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("SSH_AUTH_SOCK", self.dir.join(socket))
            .current_dir(&self.dir);
        c
    }

    fn git(&self, args: &[&str]) -> Command {
        let mut c = self.command("git", "filtered");
        c.arg("-C").arg(self.dir.join("work"));
        c.args(args);
        c
    }

    /// A repository set up as a zone would have it, with the public key only.
    fn repository(&self) {
        let public = fs::read_to_string(self.dir.join("permitted.pub")).unwrap();
        fs::write(self.dir.join("signers"), format!("p@example {public}")).unwrap();
        ok(self
            .command("git", "filtered")
            .args(["init", "-q", "-b", "main", "work"]));
        let (key, signers) = (self.dir.join("permitted.pub"), self.dir.join("signers"));
        for (k, v) in [
            ("user.name", Path::new("P")),
            ("user.email", Path::new("p@example")),
            ("gpg.format", Path::new("ssh")),
            ("user.signingkey", &key),
            ("gpg.ssh.allowedSignersFile", &signers),
            ("commit.gpgsign", Path::new("true")),
        ] {
            ok(self.git(&["config", k]).arg(v));
        }
    }
}

fn run(c: &mut Command) -> Output {
    c.output()
        .unwrap_or_else(|e| panic!("{:?}: {e}", c.get_program()))
}

fn ok(c: &mut Command) -> String {
    let o = run(c);
    let error = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{c:?}: {error}");
    String::from_utf8(o.stdout).unwrap()
}

/// The hash of a commit or a tag without its signature, as the records can be held against.
fn digest(object: &str) -> Vec<u8> {
    let mut plain = String::new();
    let mut inside = false;
    for line in object.split_inclusive('\n') {
        if line.starts_with("-----BEGIN SSH SIGNATURE-----") {
            break; // a tag has its signature at the end
        }
        inside = line.starts_with("gpgsig ") || (inside && line.starts_with(' '));
        if !inside {
            plain.push_str(line);
        }
    }
    ring::digest::digest(&ring::digest::SHA512, plain.as_bytes())
        .as_ref()
        .to_vec()
}

fn git_signs(name: &str, kind: &[&str]) {
    let a = Agent::start(name, kind);
    a.repository();
    ok(&mut a.git(&["commit", "-q", "--allow-empty", "-m", "one"]));
    ok(&mut a.git(&["tag", "-s", "v1", "-m", "a tag"]));
    ok(&mut a.git(&["verify-commit", "HEAD"]));
    ok(&mut a.git(&["verify-tag", "v1"]));

    let commit = digest(&ok(&mut a.git(&["cat-file", "commit", "HEAD"])));
    let tag = digest(&ok(&mut a.git(&["cat-file", "tag", "v1"])));
    let signed: Vec<_> = a
        .signed
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.digest().to_vec())
        .collect();
    assert_eq!(signed, [commit, tag], "the records find both objects again");
}

#[test]
fn git_signs_with_ed25519() {
    git_signs("ed25519", &["-t", "ed25519"]);
}

#[test]
fn git_signs_with_rsa() {
    git_signs("rsa", &["-t", "rsa", "-b", "3072"]);
}

#[test]
fn git_signs_with_ecdsa() {
    git_signs("ecdsa", &["-t", "ecdsa", "-b", "384"]);
}

#[test]
fn nothing_else_gets_through() {
    let a = Agent::start("refusals", &["-t", "ed25519"]);
    let direct = ok(a.command("ssh-add", "agent").arg("-l"));
    assert_eq!(direct.matches("person@laptop").count(), 2, "{direct}");
    let filtered = ok(a.command("ssh-add", "filtered").arg("-l"));
    assert_eq!(filtered.lines().count(), 1, "{filtered}");
    assert!(filtered.contains(" signing ("), "{filtered}");

    fs::write(a.dir.join("text"), "x").unwrap();
    let sign = |key: &str, namespace: &str| {
        let mut c = a.command("ssh-keygen", "filtered");
        c.args(["-Y", "sign", "-n", namespace, "-f"])
            .arg(a.dir.join(key));
        let _ = fs::remove_file(a.dir.join("text.sig"));
        run(c.arg(a.dir.join("text"))).status.success()
    };
    assert!(sign("permitted.pub", "git"), "control");
    assert!(!sign("permitted.pub", "file"));
    assert!(!sign("other.pub", "git"));

    // a certificate is signed by the agent (-U) too, over data in another format
    let certify = |socket: &str| {
        let mut c = a.command("ssh-keygen", socket);
        c.args(["-q", "-U", "-I", "id", "-n", "root", "-s"]);
        c.arg(a.dir.join("permitted.pub"))
            .arg(a.dir.join("other.pub"));
        run(&mut c).status.success()
    };
    assert!(certify("agent"), "control");
    assert!(!certify("filtered"));

    assert!(
        !run(a.command("ssh-add", "filtered").arg("-D"))
            .status
            .success()
    );
    ok(a.command("ssh-keygen", "agent")
        .args(["-q", "-t", "ed25519", "-N", "", "-f", "third"]));
    assert!(
        !run(a.command("ssh-add", "filtered").arg("third"))
            .status
            .success()
    );
    assert_eq!(ok(a.command("ssh-add", "agent").arg("-l")), direct);

    assert_eq!(a.signed.lock().unwrap().len(), 1, "the control only");
    let refused = a.refused.lock().unwrap().join("\n");
    for why in [
        "namespace",
        "SSH signature format",
        "remove all keys",
        "add a key",
    ] {
        assert!(refused.contains(why), "{why}: {refused}");
    }
}

/// Whether git can sign through the filter.
fn commits(a: &Agent) -> bool {
    run(&mut a.git(&["commit", "-q", "--allow-empty", "-m", "x"]))
        .status
        .success()
}

/// A program that answers a question of ssh-add or the agent: `body` of a shell script.
fn askpass(a: &Agent, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let p = a.dir.join(name);
    fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn a_locked_agent_signs_nothing_until_it_is_unlocked() {
    let a = Agent::start("locked", &["-t", "ed25519"]);
    a.repository();
    assert!(commits(&a), "control");
    askpass(&a, "password", "echo secret");
    let lock = |flag: &str| {
        let mut c = a.command("ssh-add", "agent");
        c.env("SSH_ASKPASS", a.dir.join("password"))
            .env("SSH_ASKPASS_REQUIRE", "force");
        ok(c.arg(flag));
    };
    lock("-x");
    let l = run(a.command("ssh-add", "filtered").arg("-l"));
    assert!(!l.status.success(), "{l:?}");
    assert!(!commits(&a));
    assert_eq!(a.signed.lock().unwrap().len(), 1);
    lock("-X");
    assert!(commits(&a));
    assert_eq!(a.signed.lock().unwrap().len(), 2);
}

#[test]
fn a_key_that_needs_a_confirmation_signs_when_the_person_agrees() {
    let a = Agent::start_with("confirm", &["-t", "ed25519"], &["-c"]);
    a.repository();
    askpass(&a, "askpass", "echo asked >> asked; test -e yes");
    let asked = || {
        fs::read_to_string(a.dir.join("asked"))
            .unwrap_or_default()
            .lines()
            .count()
    };
    assert!(!commits(&a), "the person says no");
    assert_eq!((asked(), a.signed.lock().unwrap().len()), (1, 0));
    assert!(
        a.refused.lock().unwrap().join("\n").contains("declined"),
        "the refusal is the agent's"
    );
    fs::write(a.dir.join("yes"), "").unwrap();
    assert!(commits(&a), "the person says yes");
    assert_eq!((asked(), a.signed.lock().unwrap().len()), (2, 1));
    ok(&mut a.git(&["verify-commit", "HEAD"]));
}
