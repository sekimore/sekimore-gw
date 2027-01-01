//! Git's `gpg.ssh.program` in a zone's container. The key is in an ssh-agent on the host; the
//! gateway speaks the agent's protocol on a TCP port, and OpenSSH takes only a unix socket. So this
//! starts the container's `ssh-keygen` with a socket of its own and passes the bytes on.
//!
//! ```text
//! -Y sign ...            a signature with the gateway's key, or with one the container has
//! -Y key                 that key, for gpg.ssh.defaultKeyCommand
//! anything else          ssh-keygen as it was called: verifying
//! ```
//!
//! A person's own git settings may name a key that is on the host only, as a file or as the id of a
//! GPG key. Such a key cannot sign here, so the gateway's does.
//!
//! No names are looked up, so it can be linked statically.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::channel;
use std::time::Duration;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;

/// `SIGNING_PORT` of the gateway.
const PORT: u16 = 15002;
const CONNECT: Duration = Duration::from_secs(5);
/// For the list of keys: other requests of the zone may be before it.
const LIST: Duration = Duration::from_secs(100);
/// For a signature: those of other zones may be before it, 40 seconds each at most, or a person at a
/// dialog. Without a limit a gateway that hangs would hold git for good.
const SIGN: Duration = Duration::from_secs(300);
/// For an agent in the container to list its keys.
const OWN_AGENT: Duration = Duration::from_secs(3);
/// To learn whether the gateway is there at all.
const DNS: u16 = 53;
const LAYER: &str = "/opt/sekimore/libexec";
/// The longest message of either side has one key.
const MAX: usize = 64 << 10;
/// Asks the gateway why the last request was refused or the list was empty.
const WHY: &[u8] = b"\x1b\0\0\0\x0fwhy@sekimore-gw";

/// Does what git asks, with the arguments after the program's name; the exit code.
pub fn run(args: &[String]) -> i32 {
    let r = match args.get(1).map(String::as_str) {
        Some("key") => print_key().map_err(|e| {
            format!("{e}\n(git may say that user.signingKey is missing: do not set it, this is the reason)")
        }),
        Some("sign") => sign(args),
        _ => Err(ssh_keygen(args)),
    };
    r.unwrap_or_else(|e| {
        eprintln!("sekimore: {e}");
        1
    })
}

fn print_key() -> Result<i32, String> {
    let key = Key::shown_by(&mut connect(gateway()?)?, LIST)?;
    // the oldest git with ssh signatures knows no `key::`, and needs none for these
    let text = key.text()?;
    let prefix = if text.starts_with("ssh-") {
        ""
    } else {
        "key::"
    };
    println!("{prefix}{text}");
    Ok(0)
}

/// The program that sekimore-vm brings along, where it is there: the container cannot change it, and
/// an image without OpenSSH has no other. Else the container's own.
fn openssh(name: &str) -> PathBuf {
    find(name, Path::new(LAYER))
}

fn find(name: &str, layer: &Path) -> PathBuf {
    let brought = layer.join(name);
    match std::fs::metadata(&brought) {
        Ok(m) if m.is_file() && m.mode() & 0o111 != 0 => brought,
        _ => name.into(),
    }
}

/// Becomes the container's own; returns only if that fails.
fn ssh_keygen(args: &[String]) -> String {
    missing(Command::new(openssh("ssh-keygen")).args(args).exec())
}

fn missing(e: io::Error) -> String {
    match e.kind() {
        io::ErrorKind::NotFound => {
            "ssh-keygen is not in this container: install it (package openssh-client)".into()
        }
        _ => format!("ssh-keygen: {e}"),
    }
}

fn sign(args: &[String]) -> Result<i32, String> {
    let at = args.iter().position(|a| a == "-f").map(|i| i + 1);
    let at = at
        .filter(|i| *i < args.len())
        .ok_or("no key to sign with")?;
    let file = Path::new(&args[at]);
    if has_private(file) {
        return Err(ssh_keygen(args));
    }
    let named = public(file);
    let gateway = gateway().and_then(connect).and_then(|mut g| {
        let key = Key::shown_by(&mut g, LIST)?;
        Ok((g, key))
    });
    let is_gateways = |k: &Vec<u8>| gateway.as_ref().is_ok_and(|(_, key)| key.blob == *k);
    if named.is_some_and(|k| !is_gateways(&k) && in_own_agent(&k)) {
        return Err(ssh_keygen(args));
    }
    let (g, key) = gateway?;
    sign_there(args, at, g, key)
}

/// Whether `file` or, for `x.pub`, the file `x` next to it is a private key.
fn has_private(file: &Path) -> bool {
    let is = |p: &Path| std::fs::read(p).is_ok_and(|b| b.windows(12).any(|w| w == b"PRIVATE KEY-"));
    is(file) || file.extension().is_some_and(|e| e == "pub") && is(&file.with_extension(""))
}

/// The public key in `file` or in `file.pub`.
fn public(file: &Path) -> Option<Vec<u8>> {
    let mut beside = file.as_os_str().to_owned();
    beside.push(".pub");
    let text = std::fs::read_to_string(file).or_else(|_| std::fs::read_to_string(beside));
    of_line(&text.ok()?)
}

/// The key of `type base64 comment`.
fn of_line(line: &str) -> Option<Vec<u8>> {
    BASE64_STANDARD.decode(line.split_whitespace().nth(1)?).ok()
}

/// Whether an agent that the person brought into the container has the key.
fn in_own_agent(key: &[u8]) -> bool {
    if std::env::var_os("SSH_AUTH_SOCK").is_none() {
        return false;
    }
    let mut c = Command::new(openssh("ssh-add"));
    c.arg("-L").stdin(Stdio::null()).stderr(Stdio::null());
    match output(&mut c, OWN_AGENT) {
        Ok(o) => String::from_utf8_lossy(&o)
            .lines()
            .any(|l| of_line(l).is_some_and(|k| k == key)),
        Err(e) => {
            if e.kind() == io::ErrorKind::TimedOut {
                eprintln!(
                    "sekimore: the ssh-agent at SSH_AUTH_SOCK in this container does not answer. If it has the key that git names, that key does not sign now: the gateway's does"
                );
            }
            false
        }
    }
}

/// What `c` prints, if it ends within `limit`: a socket may be there and nobody behind it.
fn output(c: &mut Command, limit: Duration) -> io::Result<Vec<u8>> {
    let mut p = c.stdout(Stdio::piped()).spawn()?;
    let mut out = p.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let (all, read) = channel();
    std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = all.send(out.read_to_end(&mut b).map(|_| b));
    });
    let b = read.recv_timeout(limit);
    let _ = p.kill();
    let _ = p.wait();
    b.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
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
    TcpStream::connect_timeout(&to.into(), CONNECT).map_err(|e| {
        let there = SocketAddrV4::new(*to.ip(), DNS);
        if e.kind() != io::ErrorKind::ConnectionRefused {
            format!("the gateway at {} does not answer: {e}", to.ip())
        } else if TcpStream::connect_timeout(&there.into(), CONNECT).is_ok() {
            "commits are not signed in this zone (any more): git_signing is not in its approved rules, or the person's gateway settings name no key. If that is meant, get the zone's bundle again; until then `git -c commit.gpgSign=false commit`".into()
        } else {
            format!("the gateway at {} does not run now: try again when it does", to.ip())
        }
    })
}

/// The one key the gateway shows.
struct Key {
    blob: Vec<u8>,
    /// The gateway's message with it, for ssh-keygen
    list: Vec<u8>,
}

impl Key {
    fn shown_by(g: &mut TcpStream, limit: Duration) -> Result<Key, String> {
        let list = g
            .set_read_timeout(Some(limit))
            .and_then(|_| exchange(g, &[11]))
            .map_err(|e| no_answer(e, limit))?;
        let blob = match list.first() {
            Some(12) => list.get(5..).and_then(string).map(<[u8]>::to_vec),
            _ => None,
        };
        match blob {
            Some(blob) => Ok(Key { blob, list }),
            None => {
                Err(why(g).unwrap_or_else(|| "the gateway does not show a key to sign with".into()))
            }
        }
    }

    /// As in a file of a public key.
    fn text(&self) -> Result<String, String> {
        let kind = string(&self.blob).and_then(|k| std::str::from_utf8(k).ok());
        let kind = kind.ok_or("the gateway sent no key")?;
        Ok(format!("{kind} {}", BASE64_STANDARD.encode(&self.blob)))
    }
}

fn no_answer(e: io::Error, limit: Duration) -> String {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => format!(
            "no answer from the gateway in {} seconds: many requests are before this one, or it hangs",
            limit.as_secs()
        ),
        _ => format!(
            "the gateway ended the connection ({e}): commits are not signed in this zone (any more), or it stopped. If the zone's files were taken from another zone, get this zone's bundle again"
        ),
    }
}

/// One message and its answer, each after its length.
fn exchange(g: &mut TcpStream, m: &[u8]) -> io::Result<Vec<u8>> {
    send(g, m)?;
    receive(g)
}

fn send(w: &mut impl Write, m: &[u8]) -> io::Result<()> {
    w.write_all(&[&(m.len() as u32).to_be_bytes(), m].concat())
}

fn receive(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut n = [0; 4];
    r.read_exact(&mut n)?;
    let n = u32::from_be_bytes(n) as usize;
    if n > MAX {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut m = vec![0; n];
    r.read_exact(&mut m)?;
    Ok(m)
}

/// `None` if the gateway has no reason. One that does not answer the question is said to.
fn why(g: &mut TcpStream) -> Option<String> {
    let a = match exchange(g, WHY) {
        Ok(a) => a,
        Err(e) => return Some(format!("the gateway refused, and did not say why: {e}")),
    };
    let Some(text) = a.strip_prefix(&[6]).and_then(string) else {
        return Some("the gateway refused, and its answer of why is not one".into());
    };
    let text = String::from_utf8_lossy(text).replace(char::is_control, " ");
    (!text.is_empty()).then_some(text)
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

fn sign_there(args: &[String], at: usize, g: TcpStream, key: Key) -> Result<i32, String> {
    let dir = Dir::new().map_err(|e| format!("no folder for a socket: {e}"))?;
    let (path, public) = (dir.0.join("agent"), dir.0.join("key.pub"));
    let failed = |p: &Path, e: io::Error| format!("{}: {e}", p.display());
    std::fs::write(&public, key.text()? + "\n").map_err(|e| failed(&public, e))?;
    let l = UnixListener::bind(&path).map_err(|e| failed(&path, e))?;
    g.set_read_timeout(Some(SIGN)).map_err(|e| e.to_string())?;
    let mut args = args.to_vec();
    args[at] = public.display().to_string();
    let left = Dir(dir.0.clone());
    let (reason, said) = channel();
    // ssh-keygen connects once, after it read the key. If it never does, this thread ends with the
    // process
    std::thread::spawn(move || {
        if let Ok((c, _)) = l.accept() {
            drop(dir);
            let _ = reason.send(pass_on(c, g, &key.list, SIGN));
        }
    });
    let mut c = Command::new(openssh("ssh-keygen"));
    let s = c.args(args).env("SSH_AUTH_SOCK", &path).status();
    drop(left);
    let s = s.map_err(missing)?;
    if !s.success() {
        let why = said.recv_timeout(CONNECT).ok().flatten();
        let why = why.unwrap_or_else(|| "the gateway's records may say why".into());
        eprintln!("sekimore: not signed: {why}");
    }
    Ok(s.code().unwrap_or(1))
}

/// Requests to the gateway and answers to ssh-keygen, until that is done. The list of keys is here
/// already, and would count as one more request. Why the last one was refused.
fn pass_on(mut c: UnixStream, mut g: TcpStream, list: &[u8], limit: Duration) -> Option<String> {
    let mut refused = false;
    while let Ok(m) = receive(&mut c) {
        let a = if m == [11] {
            list.to_vec()
        } else {
            match exchange(&mut g, &m) {
                Ok(a) => a,
                Err(e) => return Some(no_answer(e, limit)),
            }
        };
        refused = a == [5];
        if send(&mut c, &a).is_err() {
            break;
        }
    }
    if refused { why(&mut g) } else { None }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    use super::*;

    const SHORT: Duration = Duration::from_millis(200);

    /// A gateway that takes connections and says nothing.
    fn silent() -> (TcpListener, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let g = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (l, g)
    }

    #[test]
    fn a_gateway_that_hangs_is_given_up() {
        let (_l, mut g) = silent();
        let e = Key::shown_by(&mut g, SHORT).err().unwrap();
        assert!(e.starts_with("no answer from the gateway in"), "{e}");

        let (_l, g) = silent();
        g.set_read_timeout(Some(SHORT)).unwrap();
        let (mut keygen, c) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || pass_on(c, g, b"\x0clist", SHORT));
        send(&mut keygen, &[11]).unwrap();
        assert_eq!(receive(&mut keygen).unwrap(), b"\x0clist");
        send(&mut keygen, &[13]).unwrap();
        assert!(receive(&mut keygen).is_err());
        let e = t.join().unwrap().unwrap();
        assert!(e.starts_with("no answer from the gateway in"), "{e}");
    }

    #[test]
    fn a_gateway_that_hangs_up_is_told_from_one_that_hangs() {
        let (l, mut g) = silent();
        drop(l.accept().unwrap());
        let e = Key::shown_by(&mut g, SHORT).err().unwrap();
        assert!(e.starts_with("the gateway ended the connection"), "{e}");
    }

    /// A gateway that answers each message with the next of `answers`.
    fn answering(answers: Vec<Vec<u8>>) -> TcpStream {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let g = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            for a in answers {
                if receive(&mut c).is_err() {
                    return;
                }
                send(&mut c, &a).unwrap();
            }
        });
        g
    }

    #[test]
    fn a_refusal_says_the_gateways_reason_or_that_it_gave_none() {
        let e = |why: Vec<u8>| Key::shown_by(&mut answering(vec![vec![5], why]), SHORT).err();
        let said = [vec![6], framed(b"no key\n")].concat();
        assert_eq!(e(said).unwrap(), "no key ");
        let none = [vec![6], framed(b"")].concat();
        assert_eq!(
            e(none).unwrap(),
            "the gateway does not show a key to sign with"
        );
        assert_eq!(
            e(vec![5]).unwrap(),
            "the gateway refused, and its answer of why is not one"
        );
        let mut g = answering(vec![vec![5]]);
        let e = Key::shown_by(&mut g, SHORT).err().unwrap();
        assert!(
            e.starts_with("the gateway refused, and did not say why: "),
            "{e}"
        );
    }

    fn framed(b: &[u8]) -> Vec<u8> {
        [&(b.len() as u32).to_be_bytes()[..], b].concat()
    }

    #[test]
    fn no_other_user_can_open_the_folder_of_the_socket() {
        let d = Dir::new().unwrap();
        let mode = d.0.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let path = d.0.clone();
        drop(d);
        assert!(!path.exists());
    }

    #[test]
    fn a_string_that_says_it_is_longer_than_it_is() {
        assert_eq!(string(&[0, 0, 0, 1, 7, 8]), Some(&[7][..]));
        assert_eq!(string(&[0, 0, 0, 3, 7, 8]), None);
        assert_eq!(string(&[255, 255, 255, 255, 7]), None);
        assert_eq!(string(&[0, 0]), None);
    }

    #[test]
    fn the_openssh_brought_along_comes_before_the_containers() {
        let d = Dir::new().unwrap();
        let f = d.0.join("ssh-keygen");
        let found = || find("ssh-keygen", &d.0);
        assert_eq!(found(), Path::new("ssh-keygen"));
        std::fs::write(&f, "").unwrap();
        let mode = |m| std::fs::set_permissions(&f, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o644);
        assert_eq!(found(), Path::new("ssh-keygen"), "not a program");
        mode(0o755);
        assert_eq!(found(), f);
    }

    #[test]
    fn an_agent_in_the_container_that_says_nothing_is_given_up() {
        let sh = |s: &str, limit| output(Command::new("sh").args(["-c", s]), limit);
        let long = Duration::from_secs(20);
        assert_eq!(sh("echo key", long).unwrap(), b"key\n");
        let t = Instant::now();
        let e = sh("echo key; exec sleep 20", SHORT).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(10));
    }
}
