//! Git's `gpg.ssh.program` in a zone's container. The key is in an ssh-agent on the host; the
//! gateway speaks the agent's protocol on a TCP port, and OpenSSH takes only a unix socket. So this
//! starts the container's `ssh-keygen` with a socket of its own and passes the bytes on.
//!
//! ```text
//! -Y sign ... -U ...     a signature with the gateway's key
//! -Y key                 that key, for gpg.ssh.defaultKeyCommand
//! anything else          ssh-keygen as it was called: verifying, or a key of the zone's own
//! ```
//!
//! No names are looked up, so it can be linked statically.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;

/// `SIGNING_PORT` of the gateway.
const PORT: u16 = 15002;
const CONNECT: Duration = Duration::from_secs(5);
/// For the list of keys: other requests of the zone may be before it.
const LIST: Duration = Duration::from_secs(100);
/// The longest list the gateway sends has one key.
const MAX_LIST: usize = 64 << 10;

/// Does what git asks, with the arguments after the program's name; the exit code.
pub fn run(args: &[String]) -> i32 {
    let r = match args.get(1).map(String::as_str) {
        Some("key") => gateway().and_then(connect).and_then(key).map(|k| {
            println!("{k}");
            0
        }),
        Some("sign") if with_agent(args) => gateway().and_then(connect).and_then(|g| sign(args, g)),
        _ => Err(format!(
            "ssh-keygen: {}",
            Command::new("ssh-keygen").args(args).exec()
        )),
    };
    r.unwrap_or_else(|e| {
        eprintln!("sekimore: {e}");
        1
    })
}

/// Whether git wants the signature of a key it has as text, not as a file: then only an agent has
/// it. Git before 2.37 does not say so with `-U`, but names the file it wrote the key to like this.
fn with_agent(args: &[String]) -> bool {
    let literal = |a: &String| {
        let name = Path::new(a).file_name().and_then(|n| n.to_str());
        name.is_some_and(|n| n.starts_with(".git_signing_key_tmp"))
    };
    args.iter().any(|a| a == "-U") || args.iter().any(literal)
}

/// The gateway's address, from the bundle this program is in.
fn gateway() -> Result<SocketAddrV4, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let file = me.with_file_name("services.json");
    let bad = |e: String| format!("{}: {e}", file.display());
    let text = std::fs::read(&file).map_err(|e| bad(e.to_string()))?;
    let v: serde_json::Value = serde_json::from_slice(&text).map_err(|e| bad(e.to_string()))?;
    let ip = v["gateway"].as_str().and_then(|s| s.parse().ok());
    let ip: Ipv4Addr = ip.ok_or_else(|| bad("no address of the gateway".into()))?;
    Ok(SocketAddrV4::new(ip, PORT))
}

fn connect(to: SocketAddrV4) -> Result<TcpStream, String> {
    TcpStream::connect_timeout(&to.into(), CONNECT).map_err(|e| match e.kind() {
        io::ErrorKind::ConnectionRefused => {
            "commits are not signed in this zone: git_signing is not in its approved rules, or your settings name no key".into()
        }
        _ => format!("the gateway at {to}: {e}"),
    })
}

/// The one key the gateway shows, as git takes it.
fn key(mut g: TcpStream) -> Result<String, String> {
    let lost = |e: io::Error| format!("the gateway did not list the key: {e}");
    let list = (|| {
        g.set_read_timeout(Some(LIST))?;
        g.write_all(&[0, 0, 0, 1, 11])?;
        let mut n = [0; 4];
        g.read_exact(&mut n)?;
        let n = u32::from_be_bytes(n) as usize;
        if n > MAX_LIST {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut m = vec![0; n];
        g.read_exact(&mut m)?;
        Ok(m)
    })()
    .map_err(lost)?;
    if list.first() != Some(&12) {
        return Err(
            "the gateway cannot reach the ssh-agent on the host now: see sekimore-vm status there"
                .into(),
        );
    }
    let blob = list.get(5..).and_then(string);
    let blob = blob.ok_or("the ssh-agent on the host does not show the key: it is locked, or ssh-add has not added it")?;
    let kind = string(blob).and_then(|k| std::str::from_utf8(k).ok());
    let kind = kind.ok_or("the gateway sent no key")?;
    // the oldest git with ssh signatures knows no `key::`, and needs none for these
    let prefix = if kind.starts_with("ssh-") {
        ""
    } else {
        "key::"
    };
    Ok(format!("{prefix}{kind} {}", BASE64_STANDARD.encode(blob)))
}

/// The first string of `m`: its length in 4 bytes, and the bytes.
fn string(m: &[u8]) -> Option<&[u8]> {
    let (n, rest) = m.split_first_chunk::<4>()?;
    rest.get(..u32::from_be_bytes(*n) as usize)
}

/// A folder for the socket that no other user can open. It is gone once ssh-keygen is connected, so
/// that an interrupted one leaves nothing.
struct Dir(PathBuf);

impl Dir {
    fn new() -> io::Result<Dir> {
        let id = std::process::id();
        let mut last = io::Error::from(io::ErrorKind::NotFound);
        // a socket's path has to be short, so a long TMPDIR is of no use
        for base in [std::env::temp_dir(), "/tmp".into()] {
            for n in 0..100 {
                let d = base.join(format!("sekimore-sign-{id}-{n}"));
                if d.as_os_str().len() > 90 {
                    break;
                }
                // fails if it is there, whosever it is
                match std::fs::DirBuilder::new().mode(0o700).create(&d) {
                    Ok(()) => return Ok(Dir(d)),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = e,
                    Err(e) => {
                        last = e;
                        break;
                    }
                }
            }
        }
        Err(last)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sign(args: &[String], g: TcpStream) -> Result<i32, String> {
    let dir = Dir::new().map_err(|e| format!("no folder for a socket: {e}"))?;
    let path = dir.0.join("agent");
    let l = UnixListener::bind(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let left = Dir(dir.0.clone());
    // ssh-keygen connects once. If it never does, this thread ends with the process
    std::thread::spawn(move || {
        if let Ok((c, _)) = l.accept() {
            drop(dir);
            join(c, g);
        }
    });
    let mut c = Command::new("ssh-keygen");
    let s = c.args(args).env("SSH_AUTH_SOCK", &path).status();
    drop(left);
    let s = s.map_err(|e| format!("ssh-keygen: {e} (package openssh-client)"))?;
    if !s.success() {
        eprintln!(
            "sekimore: not signed: the person or the ssh-agent on the host declined, or a limit is reached. The gateway's records say which"
        );
    }
    Ok(s.code().unwrap_or(1))
}

fn join(c: UnixStream, g: TcpStream) {
    let (Ok(mut c2), Ok(mut g2)) = (c.try_clone(), g.try_clone()) else {
        return;
    };
    let (mut c, mut g) = (c, g);
    let up = std::thread::spawn(move || {
        let _ = io::copy(&mut c2, &mut g2);
        let _ = g2.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut g, &mut c);
    let _ = c.shutdown(Shutdown::Both);
    let _ = up.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_key_git_has_as_text_is_the_gateways() {
        let gw = |l: &str| with_agent(&l.split(' ').map(String::from).collect::<Vec<_>>());
        assert!(gw("-Y sign -n git -f /tmp/.git_signing_key_tmpX -U /tmp/b"));
        assert!(gw("-Y sign -n git -f /tmp/.git_signing_key_tmpX /tmp/b"));
        assert!(!gw("-Y sign -n git -f /home/u/.ssh/id_ed25519 /tmp/b"));
        assert!(!gw("-Y sign -n git -f /home/u/git_signing_key_tmp /tmp/b"));
    }

    #[test]
    fn a_string_that_says_it_is_longer_than_it_is() {
        assert_eq!(string(&[0, 0, 0, 1, 7, 8]), Some(&[7][..]));
        assert_eq!(string(&[0, 0, 0, 3, 7, 8]), None);
        assert_eq!(string(&[255, 255, 255, 255, 7]), None);
        assert_eq!(string(&[0, 0]), None);
    }
}
