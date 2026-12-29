//! The API: HTTP/1.1 and JSON on a unix socket, never on an IP interface. This version answers
//! the reads only: `/v1/version`, `/v1/status`, `/v1/tenants`.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;

use crate::serve::{State, TenantState};
use crate::{API_MAX, API_MIN, VERSION};

pub const ADMIN_GROUP: &str = "sekimore-gw-admin";
const MAX_REQUEST: usize = 8 * 1024;

pub fn listen(path: &Path) -> std::io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    if let Some(gid) = group_id(ADMIN_GROUP) {
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(std::io::Error::other)?;
        // SAFETY: a valid C string; uid -1 leaves the owner as it is.
        if unsafe { libc::chown(c.as_ptr(), u32::MAX, gid) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(l)
}

fn group_id(name: &str) -> Option<u32> {
    let text = std::fs::read_to_string("/etc/group").ok()?;
    text.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == name).then_some(())?;
        f.nth(1)?.parse().ok()
    })
}

pub async fn serve(l: UnixListener, state: Arc<State>) {
    loop {
        let Ok((s, _)) = l.accept().await else {
            crate::tenant::pause().await;
            continue;
        };
        let st = state.clone();
        tokio::spawn(async move {
            let _ = timeout(Duration::from_secs(10), handle(s, st)).await;
        });
    }
}

async fn handle(mut s: UnixStream, state: Arc<State>) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        if buf.len() > MAX_REQUEST {
            return respond(&mut s, 431, &json!({"error": "request too large"})).await;
        }
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    let head = String::from_utf8_lossy(&buf);
    let line = head.lines().next().unwrap_or("");
    let mut parts = line.split(' ');
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if method != "GET" {
        return respond(&mut s, 405, &json!({"error": "only GET in this version"})).await;
    }
    let body = match path {
        "/v1/version" => version(),
        "/v1/status" | "/v1/health" => status(&state),
        "/v1/tenants" => tenants(&state).await,
        _ => return respond(&mut s, 404, &json!({"error": "not found"})).await,
    };
    respond(&mut s, 200, &body).await
}

async fn respond(s: &mut UnixStream, code: u16, body: &Value) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Request Header Fields Too Large",
    };
    let b = body.to_string();
    let msg = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
        b.len()
    );
    s.write_all(msg.as_bytes()).await?;
    s.shutdown().await
}

pub fn version() -> Value {
    json!({"name": "sekimore-gw", "version": VERSION, "api": {"min": API_MIN, "max": API_MAX}})
}

fn status(state: &State) -> Value {
    let ts = state.lock_tenants();
    let up = ts
        .values()
        .filter(|t| matches!(t, TenantState::Up(_)))
        .count();
    let reload = state
        .last_reload
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    json!({
        "state": if up == ts.len() { "running" } else { "degraded" },
        "version": VERSION,
        "mode": "standalone",
        "config": state.config_path.display().to_string(),
        "started_unix": state.started_unix,
        "uptime_secs": state.started.elapsed().as_secs(),
        "tenants": {"total": ts.len(), "up": up, "failed": ts.len() - up},
        "last_reload": reload.map(|(at, r)| json!({"at_unix": at, "ok": r.is_ok(), "error": r.err()})),
    })
}

async fn tenants(state: &State) -> Value {
    let ts: Vec<TenantState> = state.lock_tenants().values().cloned().collect();
    let mut rows = Vec::new();
    for t in ts {
        let (cfg, st, detail) = match &t {
            TenantState::Up(rt) => (rt.cfg.clone(), "up", None),
            TenantState::Failed(c, e) => (c.clone(), "failed", Some(e.clone())),
        };
        let ns = cfg.netns();
        let guard = tokio::task::spawn_blocking(move || sekimore_gw_net::netns::counters(&ns))
            .await
            .ok()
            .and_then(Result::ok)
            .map(|c| {
                c.into_iter()
                    .map(|(k, v)| (k, json!(v)))
                    .collect::<serde_json::Map<_, _>>()
            });
        let (allow, ssh) = match &t {
            TenantState::Up(rt) => {
                let r = rt.rules();
                (r.allow.len(), r.allow_ssh.len())
            }
            TenantState::Failed(c, _) => (c.allow_domains.len(), c.allow_ssh.len()),
        };
        rows.push(json!({
            "name": cfg.name,
            "state": st,
            "detail": detail,
            "netns": cfg.netns(),
            "interface": sekimore_gw_net::netns::LAN,
            "mac": cfg.mac.to_string(),
            "address": format!("{}/{}", cfg.address, cfg.prefix),
            "peer": {"mac": cfg.peer_mac.to_string(), "address": cfg.peer_address.to_string()},
            "allow_domains": allow,
            "allow_ssh": ssh,
            "guard": guard,
        }));
    }
    json!({"tenants": rows})
}
