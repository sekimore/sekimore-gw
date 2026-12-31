//! The command line. Output is the result only; `--json` prints one JSON document.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use sekimore_gw_config::Mode;
use sekimore_gw_config::yaml::one_line;
use serde_json::Value;

use crate::VERSION;

const USAGE: &str = "usage: sekimore-gw <command>
  serve [--config PATH]          run the service (systemd runs this)
  status [--json]                the service's state
  tenants [--json]               one line per tenant
  ca TENANT [--json]             the certificate TENANT has to trust for names with a handler
  bundle TENANT DIR              write the files for TENANT's container into DIR (new or empty)
  bundle TENANT --json           the same as one JSON document
  version [--json]               the service's version
  records [--json]               the streams of records, one line each
  records STREAM [--last N] [--json]
                                 the records of one, such as tenant/sandbox/conn
  config check [PATH]            read a configuration file as the service would
  --version                      this program's version
common: --socket PATH (default /run/sekimore-gw/api.sock)";

struct Opts {
    json: bool,
    socket: PathBuf,
    config: Option<PathBuf>,
    last: Option<u64>,
    rest: Vec<String>,
}

fn opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        json: false,
        socket: PathBuf::from(sekimore_gw_config::DEFAULT_API_SOCKET),
        config: None,
        last: None,
        rest: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => o.json = true,
            "--socket" => o.socket = it.next().ok_or("--socket needs a path")?.into(),
            "--config" => o.config = Some(it.next().ok_or("--config needs a path")?.into()),
            "--last" => {
                let n = it.next().and_then(|n| n.parse().ok()).filter(|n| *n > 0);
                o.last = Some(n.ok_or("--last needs a number")?);
            }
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
                    match c.mode {
                        Mode::Standalone => println!("ok tenants={}", c.tenants.len()),
                        // with none it reads, but no rules will be applied
                        Mode::Managed => println!("ok approval_keys={}", c.approval_keys.len()),
                    }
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
        ("ca", [t]) if sekimore_gw_config::is_tenant_name(t) => {
            get(&o, &format!("/v1/tenants/{t}/ca")).map(|v| s(&v["certificate"]).trim_end().into())
        }
        ("bundle", [t, dir @ ..])
            if sekimore_gw_config::is_tenant_name(t) && dir.len() == usize::from(!o.json) =>
        {
            get(&o, &format!("/v1/tenants/{t}/bundle")).and_then(|v| {
                let dir = dir.first().map(PathBuf::from).unwrap_or_default();
                crate::bundle::write(&v, &dir).map(|()| String::new())
            })
        }
        ("records", []) if o.last.is_none() => get(&o, "/v1/records").map(|v| stream_lines(&v)),
        ("records", [stream]) => return records(&o, stream),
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
    let mut l = format!(
        "{} {} tenants {}/{} up",
        s(&v["state"]),
        s(&v["version"]),
        s(&v["tenants"]["up"]),
        s(&v["tenants"]["total"])
    );
    if v["approval_keys"].as_array().is_some_and(Vec::is_empty) {
        l.push_str(", no approval key: rules are refused");
    }
    if v["mode"] == "managed" {
        if let Some(e) = v["secrets"]["error"].as_str() {
            l.push_str(&format!(", no secrets ({})", one_line(&e)));
        }
    }
    let proxy = &v["upstream_proxy"];
    if let Some(url) = proxy["url"].as_str() {
        l.push_str(&format!(", through the proxy {}", one_line(&url)));
    }
    if let Some(e) = proxy["error"]["why"].as_str() {
        l.push_str(&format!(", no way out ({})", one_line(&e)));
    }
    if let Some(e) = v["last_reload"]["error"].as_str() {
        l.push_str(&format!(", last reload failed ({})", one_line(&e)));
    }
    let r = &v["records"];
    if let Some(e) = r["error"].as_str() {
        l.push_str(&format!(", records failing ({e})"));
    }
    if r["lost"].as_u64().is_some_and(|n| n > 0) {
        l.push_str(&format!(", {} records lost", r["lost"]));
    }
    l
}

fn stream_lines(v: &Value) -> String {
    let rows = v["streams"].as_array().cloned().unwrap_or_default();
    rows.iter()
        .map(|r| {
            let mut l = format!("{}/{}", s(&r["source"]), s(&r["stream"]));
            match r["oldest"].as_u64() {
                Some(o) => l.push_str(&format!(" {o}-{} {} bytes", r["newest"], r["bytes"])),
                None => l.push_str(" empty"),
            }
            if r["live"] == false {
                l.push_str(match r["deleted"] == true {
                    true => ", tenant deleted",
                    // after a restart, until it is created again
                    false => ", no tenant",
                });
            }
            if r["lost"].as_u64().is_some_and(|n| n > 0) {
                l.push_str(&format!(", {} lost", r["lost"]));
            }
            if let Some(e) = r["error"].as_str() {
                l.push_str(&format!(", failing ({e})"));
            }
            l
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Prints a stream page by page, from the oldest record or from the last but `--last`.
fn records(o: &Opts, stream: &str) -> i32 {
    let fail = |e: String| {
        eprintln!("sekimore-gw: {e}");
        1
    };
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"/-_.".contains(&b);
    if !stream.bytes().all(ok) {
        return fail("not the name of a stream".into());
    }
    let page = |stream: &str, after: u64, limit: u64| {
        let path = format!("/v1/records/{stream}?after={after}&limit={limit}");
        request(&o.socket, &path)
    };
    // `tenant/a` can become another one between two pages
    let mut stream = stream.to_string();
    let mut after = 0;
    if let Some(n) = o.last {
        match page(&stream, 0, 1) {
            Ok(v) => {
                after = v["newest"].as_u64().unwrap_or(0).saturating_sub(n);
                stream = format!("{}/{}", s(&v["source"]), s(&v["stream"]));
            }
            Err(e) => return fail(e),
        }
    }
    let mut all = Vec::new();
    let mut out = std::io::stdout().lock();
    let (mut read_to, mut damaged) = (None, 0);
    let last = loop {
        let mut v = match page(&stream, after, 1000) {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
        stream = format!("{}/{}", s(&v["source"]), s(&v["stream"]));
        let rows = match v["records"].take() {
            Value::Array(a) => a,
            _ => Vec::new(),
        };
        let first = rows.first().and_then(|r| r["seq"].as_u64());
        if let (Some(to), Some(first)) = (read_to, first) {
            if first > to + 1 {
                eprintln!("sekimore-gw: records {} to {} are gone", to + 1, first - 1);
            }
        }
        damaged += v["damaged"].as_u64().unwrap_or(0);
        if o.json {
            all.extend(rows);
        } else {
            for r in &rows {
                // whoever reads it may stop
                if writeln!(out, "{}", record_line(r)).is_err() {
                    return 0;
                }
            }
        }
        match v["next"].as_u64() {
            Some(n) if n > after => (after, read_to) = (n, Some(n)),
            _ => break v,
        }
    };
    if o.json {
        let mut v = last;
        v["records"] = Value::Array(all);
        v["damaged"] = damaged.into();
        let _ = writeln!(out, "{v}");
    } else if damaged > 0 {
        eprintln!("sekimore-gw: {damaged} damaged lines passed over");
    }
    0
}

/// `<number> <time> <event> key=value ...`. A value that is not one plain word is in quotes, so
/// none looks like the next field.
fn record_line(r: &Value) -> String {
    let mut l = format!(
        "{} {} {}",
        s(&r["seq"]),
        r["at_unix_ms"].as_u64().map_or("-".into(), utc),
        word(&r["event"])
    );
    for (k, v) in r.as_object().into_iter().flatten() {
        if !matches!(k.as_str(), "seq" | "at_unix_ms" | "event") && !v.is_null() {
            l.push_str(&format!(" {}={}", word(&Value::from(k.as_str())), word(v)));
        }
    }
    l
}

fn word(v: &Value) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.:/[]".contains(&b);
    match v {
        Value::String(x) if !x.is_empty() && x.bytes().all(plain) => x.clone(),
        other => other.to_string(),
    }
}

/// 2026-01-02T03:04:05.678Z
fn utc(ms: u64) -> String {
    let (secs, ms) = (ms / 1000, ms % 1000);
    let (days, t) = (secs / 86400, secs % 86400);
    // from civil days, with years that begin in March
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        t / 3600,
        t / 60 % 60,
        t % 60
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

/// A bundle has a whole program in it.
const MAX_ANSWER: u64 = 64 << 20;

fn request(socket: &PathBuf, path: &str) -> Result<Value, String> {
    let mut s = UnixStream::connect(socket).map_err(|e| format!("{}: {e}", socket.display()))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    s.take(MAX_ANSWER + 1)
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    if out.len() as u64 > MAX_ANSWER {
        return Err("the service's answer is too long".into());
    }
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
    fn a_record_is_one_line_with_nothing_forged() {
        let r = json!({"seq": 7, "at_unix_ms": 1_798_675_322_005u64, "event": "deny",
            "name": "x seq=8 event=allow \\u{1b}[2J", "orig": "198.51.100.10:443", "kind": null,
            "answers": ["198.51.100.10"], "up": 5});
        assert_eq!(
            record_line(&r),
            "7 2026-12-31T00:02:02.005Z deny answers=[\"198.51.100.10\"] \
             name=\"x seq=8 event=allow \\\\u{1b}[2J\" orig=198.51.100.10:443 up=5"
        );
        for (ms, want) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (951_782_399_999, "2000-02-28T23:59:59.999Z"),
            (951_782_400_000, "2000-02-29T00:00:00.000Z"),
            (4_107_542_400_000, "2100-03-01T00:00:00.000Z"),
        ] {
            assert_eq!(utc(ms), want);
        }
    }

    #[test]
    fn streams_in_a_list() {
        let v = json!({"streams": [
            {"source": "gateway", "stream": "manage", "live": true, "oldest": 3, "newest": 9, "bytes": 77, "lost": 0},
            {"source": "tenant/a.1f", "stream": "conn", "live": false, "deleted": false, "oldest": 1, "newest": 2, "bytes": 9, "lost": 0},
            {"source": "tenant/a.1e", "stream": "dns", "live": false, "deleted": true, "oldest": null, "newest": null, "bytes": 0,
             "lost": 4, "error": "full"}]});
        assert_eq!(
            stream_lines(&v),
            "gateway/manage 3-9 77 bytes\ntenant/a.1f/conn 1-2 9 bytes, no tenant\ntenant/a.1e/dns empty, tenant deleted, 4 lost, failing (full)"
        );
    }

    #[test]
    fn lines_are_terse() {
        let v =
            json!({"state": "running", "version": "0.5.0-dev", "tenants": {"up": 2, "total": 2}});
        assert_eq!(status_line(&v), "running 0.5.0-dev tenants 2/2 up");
        let mut v = v;
        v["approval_keys"] = json!(["ed25519:x"]);
        assert_eq!(status_line(&v), "running 0.5.0-dev tenants 2/2 up");
        v["approval_keys"] = json!([]);
        assert_eq!(
            status_line(&v),
            "running 0.5.0-dev tenants 2/2 up, no approval key: rules are refused"
        );
        v["approval_keys"] = Value::Null;
        v["last_reload"] = json!({"ok": true, "error": null});
        assert_eq!(status_line(&v), "running 0.5.0-dev tenants 2/2 up");
        v["last_reload"] = json!({"ok": false, "error": "gateway.yml: \u{1b}x"});
        assert_eq!(
            status_line(&v),
            "running 0.5.0-dev tenants 2/2 up, last reload failed (gateway.yml: \\u{1b}x)"
        );
        v["last_reload"] = Value::Null;
        v["records"] = json!({"error": "disk full", "lost": 3});
        assert_eq!(
            status_line(&v),
            "running 0.5.0-dev tenants 2/2 up, records failing (disk full), 3 records lost"
        );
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
