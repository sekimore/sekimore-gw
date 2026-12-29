//! The command line. Output is the result only; `--json` prints one JSON document.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;

use crate::VERSION;

const USAGE: &str = "usage: sekimore-gw <command>
  serve [--config PATH]          run the service (systemd runs this)
  status [--json]                the service's state
  tenants [--json]               one line per tenant
  version [--json]               the service's version
  config check [PATH]            read a configuration file as the service would
  --version                      this program's version
common: --socket PATH (default /run/sekimore-gw/api.sock)";

struct Opts {
    json: bool,
    socket: PathBuf,
    config: Option<PathBuf>,
    rest: Vec<String>,
}

fn opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        json: false,
        socket: PathBuf::from(sekimore_gw_config::DEFAULT_API_SOCKET),
        config: None,
        rest: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => o.json = true,
            "--socket" => o.socket = it.next().ok_or("--socket needs a path")?.into(),
            "--config" => o.config = Some(it.next().ok_or("--config needs a path")?.into()),
            s if s.starts_with("--") => return Err(format!("unknown option {s}")),
            s => o.rest.push(s.to_string()),
        }
    }
    Ok(o)
}

pub fn main(args: &[String]) -> i32 {
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return 2;
    };
    if cmd == "--version" {
        println!("sekimore-gw {VERSION}");
        return 0;
    }
    if cmd == "help" || cmd == "--help" || cmd == "-h" {
        println!("{USAGE}");
        return 0;
    }
    let o = match opts(rest) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("sekimore-gw: {e}");
            return 2;
        }
    };
    let r = match (cmd.as_str(), o.rest.as_slice()) {
        ("serve", []) => {
            let path = o
                .config
                .unwrap_or_else(|| sekimore_gw_config::DEFAULT_PATH.into());
            return crate::serve::run(path);
        }
        ("config", [sub, more @ ..]) if sub == "check" && more.len() <= 1 => {
            let path = more
                .first()
                .map(PathBuf::from)
                .or(o.config)
                .unwrap_or_else(|| sekimore_gw_config::DEFAULT_PATH.into());
            return match sekimore_gw_config::load(&path) {
                Ok(c) => {
                    println!("ok tenants={}", c.tenants.len());
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            };
        }
        ("status", []) => get(&o, "/v1/status").map(|v| status_line(&v)),
        ("tenants", []) => get(&o, "/v1/tenants").map(|v| tenant_lines(&v)),
        ("version", []) => {
            get(&o, "/v1/version").map(|v| format!("{} {}", s(&v["name"]), s(&v["version"])))
        }
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    match r {
        Ok(text) => {
            if !text.is_empty() {
                println!("{text}");
            }
            0
        }
        Err(e) => {
            eprintln!("sekimore-gw: {e}");
            1
        }
    }
}

fn s(v: &Value) -> String {
    match v {
        Value::String(x) => x.clone(),
        Value::Null => "-".into(),
        other => other.to_string(),
    }
}

fn status_line(v: &Value) -> String {
    format!(
        "{} {} tenants {}/{} up",
        s(&v["state"]),
        s(&v["version"]),
        s(&v["tenants"]["up"]),
        s(&v["tenants"]["total"])
    )
}

fn tenant_lines(v: &Value) -> String {
    let rows = v["tenants"].as_array().cloned().unwrap_or_default();
    rows.iter()
        .map(|t| {
            let mut l = format!(
                "{} {} {} {} peer {} {}",
                s(&t["name"]),
                s(&t["state"]),
                s(&t["address"]),
                s(&t["mac"]),
                s(&t["peer"]["address"]),
                s(&t["peer"]["mac"])
            );
            if let Some(d) = t["detail"].as_str() {
                l.push_str(&format!(" ({d})"));
            }
            l
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// GETs a path from the API; with --json the body is printed as it came, else `fmt` of it.
fn get(o: &Opts, path: &str) -> Result<Value, String> {
    let v = request(&o.socket, path)?;
    if o.json {
        println!("{v}");
        std::process::exit(0);
    }
    Ok(v)
}

fn request(socket: &PathBuf, path: &str) -> Result<Value, String> {
    let mut s = UnixStream::connect(socket).map_err(|e| format!("{}: {e}", socket.display()))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    s.take(4 << 20)
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or("bad response from the service")?;
    let code = head.split(' ').nth(1).unwrap_or("");
    let v: Value =
        serde_json::from_str(body).map_err(|_| "bad response from the service".to_string())?;
    if code != "200" {
        return Err(format!("{code}: {}", s_err(&v)));
    }
    Ok(v)
}

fn s_err(v: &Value) -> String {
    v["error"].as_str().unwrap_or("error").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lines_are_terse() {
        let v =
            json!({"state": "running", "version": "0.5.0-dev", "tenants": {"up": 2, "total": 2}});
        assert_eq!(status_line(&v), "running 0.5.0-dev tenants 2/2 up");
        let t = json!({"tenants": [
            {"name": "a", "state": "up", "address": "10.100.1.1/24", "mac": "02:00:5e:10:01:01",
             "peer": {"address": "10.100.1.2", "mac": "02:00:5e:10:01:02"}, "detail": null},
            {"name": "b", "state": "failed", "address": "10.100.2.1/24", "mac": "02:00:5e:10:02:01",
             "peer": {"address": "10.100.2.2", "mac": "02:00:5e:10:02:02"}, "detail": "no interface"}]});
        assert_eq!(
            tenant_lines(&t),
            "a up 10.100.1.1/24 02:00:5e:10:01:01 peer 10.100.1.2 02:00:5e:10:01:02\n\
             b failed 10.100.2.1/24 02:00:5e:10:02:01 peer 10.100.2.2 02:00:5e:10:02:02 (no interface)"
        );
        assert_eq!(tenant_lines(&json!({"tenants": []})), "");
    }
}
