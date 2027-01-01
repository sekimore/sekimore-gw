//! The API: HTTP/1.1 and JSON on a unix socket, never on an IP interface. Who may connect is
//! who may write to the socket: its owner and the admin group.
//!
//! | | |
//! |---|---|
//! | `GET /v1/version` | version, mode, the ranges of API and rule format versions |
//! | `GET /v1/status`, `GET /v1/health` | the service as a whole |
//! | `GET /v1/tenants` | one row per tenant |
//! | `GET /v1/tenants/{t}/ca` | the certificate its zone has to trust |
//! | `GET /v1/tenants/{t}/bundle` | that and the settings for its container, as files |
//! | `PUT /v1/tenants/{t}` | create it, or start it again once stopped; closed until it has rules |
//! | `POST /v1/tenants/{t}/stop` | close it, keep its namespace |
//! | `DELETE /v1/tenants/{t}` | close it, delete its namespace |
//! | `PUT /v1/tenants/{t}/rules` | put approved rules in force |
//! | `POST /v1/requests:check` | what a requested `config.yml` would change; changes nothing |
//! | `GET /v1/events` | a stream of what the gateway asks (`events`): one at a time, the last one opened |
//! | `POST /v1/events/{id}/answer` | the answer to one |
//! | `POST /v1/secrets/{name}/forget` | drops the value in memory: the next request asks for it |
//! | `GET /v1/tenants/{t}/credentials` | the model credentials of its rules: placeholders, expiry, never values |
//! | `PUT /v1/tenants/{t}/credentials/{name}` | sets or renews the value of one (`credentials`) |
//! | `DELETE /v1/tenants/{t}/credentials/{name}` | drops it |
//! | `GET /v1/upstream-proxy` | the way out: straight, or the proxy and what is wrong with it |
//! | `PUT /v1/upstream-proxy` | which it is, where the configuration leaves it to the API (`way`) |
//! | `POST /v1/upstream-proxy/forget` | drops its password: the next connection asks for it |
//! | `POST /v1/upstream-proxy/check` | connects to it now |
//! | `POST /v1/logins` | a sign-in to a forge (`login`), told on this connection until it is done |
//! | `GET /v1/records` | the streams of records there are |
//! | `GET /v1/records/{source}/{stream}?after=N&limit=N` | a page of one |
//!
//! Rules need the signature of an approval key as well (`sekimore_gw_approval`).
//!
//! The writes are for `mode: managed` only. A refusal is `{"error": "<one line>"}`.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sekimore_gw_config::rules::{SCHEMA_MAX, SCHEMA_MIN};
use sekimore_gw_config::yaml::one_line;
use sekimore_gw_config::{Mode, netns_name};
use serde_json::{Value, json};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::bundle;
use crate::credentials;
use crate::events;
use crate::http::{self, Request};
use crate::login;
use crate::manage::{self, Refused};
use crate::record;
use crate::serve::{State, TenantState};
use crate::tenant::{InForce, Runtime};
use crate::way::{self, Way};
use crate::{API_MAX, API_MIN, VERSION};

pub const ADMIN_GROUP: &str = "sekimore-gw-admin";
/// Requests read or answered at once; more wait to be accepted.
const MAX_CLIENTS: usize = 32;
/// Answered clients that may still be sending, on top of those. Beyond that they are cut off.
const MAX_DRAINS: usize = 64;
/// For a whole request to arrive, and for the response to be taken. The work in between is not
/// timed: a change runs to its end.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
const CHECK_PATH: &str = "/v1/requests:check";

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
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    let drains = Arc::new(Semaphore::new(MAX_DRAINS));
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return;
        };
        let Ok((mut s, _)) = l.accept().await else {
            crate::tenant::pause().await;
            continue;
        };
        let (st, drains) = (state.clone(), drains.clone());
        // a task of its own: what it starts is not dropped when the client goes away
        tokio::spawn(async move {
            let then = handle(&mut s, st.clone()).await;
            // the next client does not wait for this one to hang up
            drop(slot);
            match then {
                Then::Done => {}
                Then::Listen => return st.shared.events.stream(s).await,
                Then::Login(turn) => return login::run(turn, &st.shared, &st.records, s).await,
            }
            if let Ok(_drain) = drains.try_acquire() {
                http::drain(&mut s).await;
            }
        });
    }
}

/// What is left to do once a request is read. What goes on until the client hangs up has no place
/// among the others.
enum Then {
    /// It is answered
    Done,
    Listen,
    Login(login::Turn),
}

async fn handle(s: &mut UnixStream, state: Arc<State>) -> Then {
    // held until the answer is taken, so that they never have all of MAX_CLIENTS
    let mut place = None;
    let is_records = |p: &str| {
        p.strip_prefix(record::PATH)
            .is_some_and(|r| r.is_empty() || r.starts_with(['/', '?']))
    };
    let request = async {
        let head = http::read_head(s).await?;
        if (head.method.as_str(), head.path.as_str()) == ("POST", CHECK_PATH) {
            place = Some(
                state
                    .manage
                    .check_place()
                    .ok_or(http::Error::Bad(503, "too many checks at once"))?,
            );
        } else if is_records(&head.path) {
            let free = state.record_places.clone().try_acquire_owned();
            place = Some(
                free.map_err(|_| http::Error::Bad(503, "too many readers of records at once"))?,
            );
        }
        head.read_body(s).await
    };
    let (code, body) = match timeout(CLIENT_TIMEOUT, request).await {
        Err(_) => (408, json!({"error": "the request did not arrive in time"})),
        Ok(Err(http::Error::Closed)) => return Then::Done,
        Ok(Ok(r)) if (r.method.as_str(), r.path.as_str()) == ("GET", events::PATH) => {
            return Then::Listen;
        }
        Ok(Ok(r)) if (r.method.as_str(), r.path.as_str()) == ("POST", login::PATH) => {
            match login(&state, &r.body) {
                Ok(turn) => return Then::Login(turn),
                Err(Refused(code, why)) => (code, json!({"error": one_line(&why)})),
            }
        }
        Ok(Err(http::Error::Bad(code, why))) => (code, json!({"error": why})),
        Ok(Ok(r)) => {
            let answer = route(&state, &r).await;
            if let Some((op, tenant)) = changes(&r) {
                record::done(&state.records, "api", op, tenant, &answer);
            }
            match answer {
                Ok((code, v)) => (code, v),
                Err(Refused(code, why)) => (code, json!({"error": one_line(&why)})),
            }
        }
    };
    let _ = timeout(CLIENT_TIMEOUT, http::respond(s, code, &body)).await;
    Then::Done
}

fn login(state: &State, body: &[u8]) -> Result<login::Turn, Refused> {
    if state.mode != Mode::Managed {
        return Err(Refused(409, "mode: standalone has no secrets".into()));
    }
    let memory = state.shared.memory.ready();
    memory.map_err(|e| Refused(503, format!("this gateway cannot keep secrets: {e}")))?;
    state.shared.logins.begin(body)
}

/// What a request does to which tenant, if it is one that changes something.
fn changes(r: &Request) -> Option<(&'static str, &str)> {
    let path: Vec<&str> = r.path.split('/').skip(1).collect();
    match (r.method.as_str(), path.as_slice()) {
        ("PUT", ["v1", "tenants", t]) => Some(("create", t)),
        ("DELETE", ["v1", "tenants", t]) => Some(("delete", t)),
        ("POST", ["v1", "tenants", t, "stop"]) => Some(("stop", t)),
        ("PUT", ["v1", "tenants", t, "rules"]) => Some(("rules", t)),
        ("PUT", ["v1", "upstream-proxy"]) => Some(("upstream proxy", "")),
        ("PUT", ["v1", "tenants", t, "credentials", _]) => Some(("credential", t)),
        ("DELETE", ["v1", "tenants", t, "credentials", _]) => Some(("credential cleared", t)),
        _ => None,
    }
}

async fn route(state: &Arc<State>, r: &Request) -> Result<(u16, Value), Refused> {
    let refuse = |code: u16, why: &str| Err(Refused(code, why.to_string()));
    if let Some(rest) = r.path.strip_prefix(record::PATH) {
        if rest.is_empty() || rest.starts_with(['/', '?']) {
            if r.method != "GET" {
                return refuse(405, "method not allowed");
            }
            return Ok((200, record::get(&state.records, rest).await?));
        }
    }
    let path: Vec<&str> = r.path.split('/').skip(1).collect();
    match (r.method.as_str(), path.as_slice()) {
        ("GET", ["v1", "version"]) => Ok((200, version(state))),
        ("GET", ["v1", "status" | "health"]) => Ok((200, status(state))),
        ("GET", ["v1", "tenants"]) => Ok((200, tenants(state).await)),
        ("GET", ["v1", "tenants", t, "ca"]) => Ok((200, ca(state, t)?)),
        ("GET", ["v1", "tenants", t, "bundle"]) => Ok((200, bundle(state, t)?)),
        ("GET", ["v1", "tenants", t, "credentials"]) => Ok((200, credentials::list(state, t)?)),
        ("PUT", ["v1", "tenants", t, "credentials", n]) => {
            Ok((200, credentials::put(state, t, n, &r.body).await?))
        }
        ("DELETE", ["v1", "tenants", t, "credentials", n]) => {
            Ok((200, credentials::clear(state, t, n, &r.body).await?))
        }
        ("PUT", ["v1", "tenants", t]) => {
            let created = manage::create(state, t, &r.body).await?;
            Ok((if created { 201 } else { 200 }, one(state, t).await))
        }
        ("DELETE", ["v1", "tenants", t]) => {
            manage::delete(state, t, &r.body).await?;
            Ok((200, json!({"name": t, "deleted": true})))
        }
        ("POST", ["v1", "tenants", t, "stop"]) => {
            manage::stop(state, t, &r.body).await?;
            Ok((200, one(state, t).await))
        }
        ("PUT", ["v1", "tenants", t, "rules"]) => {
            let o = manage::apply(state, t, &r.body).await?;
            Ok((
                200,
                json!({
                    "name": t,
                    "instance": o.instance,
                    "revision": o.applied.revision,
                    "project": o.applied.project,
                    "trusted": o.applied.trusted,
                    "own_section": o.own_section,
                    "approval_id": o.applied.approval_id,
                    "key": o.applied.key,
                    "token": &*o.applied.token,
                }),
            ))
        }
        ("POST", ["v1", "events", id, "answer"]) => {
            Ok((200, state.shared.events.answer(id, &r.body)?))
        }
        ("POST", ["v1", "secrets", name, "forget"]) => {
            let ts: Vec<TenantState> = state.lock_tenants().values().cloned().collect();
            let has = |t: &&TenantState| match t {
                TenantState::Up(rt) => rt.rules().secrets.forget(name),
                _ => false,
            };
            let n = ts.iter().filter(has).count();
            Ok((200, json!({"name": one_line(name), "tenants": n})))
        }
        ("GET", ["v1", "upstream-proxy"]) => Ok((200, state.shared.way().status())),
        ("PUT", ["v1", "upstream-proxy"]) => {
            let told = serde_json::from_slice::<way::Told>(&r.body);
            // not its text: people write passwords in a URL
            let told = told.map_err(|e| {
                Refused(
                    400,
                    format!("body: not {{\"proxy\": …}} (line {})", e.line()),
                )
            })?;
            let new = told.way().map_err(|e| Refused(422, e))?;
            let changed = state.set_way(new)?;
            let mut v = state.shared.way().status();
            v["changed"] = changed.into();
            Ok((200, v))
        }
        ("POST", ["v1", "upstream-proxy", "forget"]) => {
            if let Way::Proxy(p) = state.shared.way() {
                p.forget();
            }
            Ok((200, state.shared.way().status()))
        }
        ("POST", ["v1", "upstream-proxy", "check"]) => {
            let error = match state.shared.way() {
                Way::Proxy(p) => p.check(&state.shared).await.err(),
                w => w.closed().map(|no| no.full),
            };
            Ok((200, json!({"ok": error.is_none(), "error": error})))
        }
        ("POST", ["v1", "requests:check"]) => Ok((200, manage::check(state, &r.body).await?)),
        (
            _,
            [
                "v1",
                "version" | "status" | "health" | "tenants" | "requests:check" | "events"
                | "logins" | "upstream-proxy",
            ]
            | ["v1", "upstream-proxy", "forget" | "check"]
            | ["v1", "tenants", _]
            | ["v1", "tenants", _, "stop" | "rules" | "ca" | "bundle"]
            | ["v1", "events", _, "answer"]
            | ["v1", "secrets", _, "forget"],
        ) => refuse(405, "method not allowed"),
        _ => refuse(404, "not found"),
    }
}

/// A tenant that is running, and the certificate of its CA. The key stays here.
fn with_ca(state: &State, name: &str) -> Result<(Arc<Runtime>, String), Refused> {
    match state.lock_tenants().get(name) {
        None => Err(Refused(404, format!("no tenant {name}"))),
        Some(TenantState::Up(rt)) => match rt.ca() {
            Ok(ca) => Ok((rt.clone(), ca.pem())),
            Err(e) => Err(Refused(500, format!("no CA: {e}"))),
        },
        Some(_) => Err(Refused(409, format!("tenant {name} is not running"))),
    }
}

/// The certificate a zone has to trust for the names with a handler.
fn ca(state: &State, name: &str) -> Result<Value, Refused> {
    let (_, pem) = with_ca(state, name)?;
    Ok(json!({"name": name, "certificate": pem}))
}

fn bundle(state: &State, name: &str) -> Result<Value, Refused> {
    let (rt, pem) = with_ca(state, name)?;
    let program = bundle::program().map_err(|e| Refused(500, e))?;
    let r = rt.rules();
    Ok(bundle::of(
        name,
        rt.instance.as_deref(),
        &pem,
        &program,
        rt.cfg.address,
        &r,
    ))
}

fn version(state: &State) -> Value {
    json!({
        "name": "sekimore-gw",
        "version": VERSION,
        "mode": state.mode.to_string(),
        "api": {"min": API_MIN, "max": API_MAX},
        "approval_schema": {"min": sekimore_gw_approval::SCHEMA_MIN, "max": sekimore_gw_approval::SCHEMA_MAX},
        "rules_schema": {"min": SCHEMA_MIN, "max": SCHEMA_MAX},
    })
}

fn status(state: &State) -> Value {
    let records = record::status(&state.records, &state.records_config);
    // null where rules do not come through the API
    let keys = (state.mode == Mode::Managed).then(|| {
        let keys = state.approval_keys();
        keys.iter().map(|k| k.to_string()).collect::<Vec<_>>()
    });
    let no_key = keys.as_ref().is_some_and(Vec::is_empty);
    let ts = state.lock_tenants();
    let count = |f: fn(&TenantState) -> bool| ts.values().filter(|t| f(t)).count();
    let up = count(|t| matches!(t, TenantState::Up(_)));
    let stopped = count(|t| matches!(t, TenantState::Stopped(..)));
    let failed = count(|t| matches!(t, TenantState::Failed(..)));
    let reload = state
        .last_reload
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    // what is in the file is not what is in force
    let refused = reload.as_ref().is_some_and(|(_, r)| r.is_err());
    json!({
        "state": if failed == 0 && records["error"].is_null() && !no_key && !refused { "running" } else { "degraded" },
        "version": VERSION,
        "mode": state.mode.to_string(),
        "config": state.config_path.display().to_string(),
        "started_unix": state.started_unix,
        "uptime_secs": state.started.elapsed().as_secs(),
        "tenants": {"total": ts.len(), "up": up, "stopped": stopped, "failed": failed},
        "approval_keys": keys,
        "records": records,
        "secrets": {
            "listener": state.shared.events.has_listener(),
            "error": state.shared.memory.error(),
        },
        "upstream_proxy": state.shared.way().status(),
        // whether the host has given a way to the agent of the person
        "signing": {"agent": state.shared.signer.is_there()},
        "last_reload": reload.map(|(at, r)| json!({"at_unix": at, "ok": r.is_ok(), "error": r.err()})),
    })
}

async fn tenants(state: &State) -> Value {
    let left = leftovers(state);
    let ts: Vec<TenantState> = state.lock_tenants().values().cloned().collect();
    let mut rows = Vec::new();
    for t in &ts {
        rows.push(row(t).await);
    }
    json!({"tenants": rows, "leftovers": left})
}

/// Namespaces an earlier run of the service left: a tenant can be created again under that name,
/// or the namespace deleted. Until then its interface is in there.
fn leftovers(state: &State) -> Vec<Value> {
    if state.mode != Mode::Managed {
        // the names in the file are all there is
        return Vec::new();
    }
    // listed before the tenants are looked at: a new one is known before it has a namespace
    let names = sekimore_gw_net::netns::tenant_names();
    let ts = state.lock_tenants();
    names
        .into_iter()
        .filter(|n| !ts.contains_key(n))
        .map(|n| json!({"name": n, "netns": netns_name(&n)}))
        .collect()
}

async fn one(state: &State, name: &str) -> Value {
    let t = state.lock_tenants().get(name).cloned();
    match t {
        Some(t) => row(&t).await,
        // deleted by someone else in the meantime
        None => json!({"name": name, "state": "deleted"}),
    }
}

async fn row(t: &TenantState) -> Value {
    let cfg = t.cfg();
    let (st, detail) = match t {
        TenantState::Starting(..) => ("starting", None),
        TenantState::Up(rt) => (
            "up",
            matches!(rt.in_force(), InForce::Closed).then(|| "no rules yet".to_string()),
        ),
        TenantState::Stopped(..) => ("stopped", None),
        TenantState::Failed(_, _, e) => ("failed", Some(e.clone())),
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
    // null for a tenant of the file and one that is not running
    let mut token = None;
    let in_force = match t {
        TenantState::Up(rt) => {
            let now = rt.in_force();
            token = rt.token_of(&now);
            match now {
                InForce::Rules(r) => Some(r),
                _ => None,
            }
        }
        _ => None,
    };
    let (names, tcp) = match t {
        // of a tenant in the file that did not come up: what it would have
        TenantState::Failed(c, _, _) => (c.allow_domains.len(), c.allow_tcp.len()),
        _ => in_force.as_ref().map_or((0, 0), |r| r.set.counts()),
    };
    let private: Vec<String> = match t {
        TenantState::Failed(c, _, _) => c.allow_private.iter().map(ToString::to_string).collect(),
        _ => in_force.as_ref().map_or_else(Vec::new, |r| {
            r.set.private().iter().map(ToString::to_string).collect()
        }),
    };
    // those that open nothing, as the gateway or a zone is in all of the range itself
    let closed: Vec<String> = match (t, in_force.as_ref()) {
        (TenantState::Up(rt), Some(r)) => {
            let filter = rt.filter();
            let closed = r.set.private().iter().filter(|e| filter.closes(e.range()));
            closed.map(ToString::to_string).collect()
        }
        _ => Vec::new(),
    };
    let handlers = match t {
        TenantState::Failed(c, _, _) => Some(&c.domain_handlers),
        _ => in_force.as_ref().map(|r| &r.handlers),
    };
    let git_signing = match t {
        TenantState::Failed(c, _, _) => c.git_signing,
        _ => in_force.as_ref().and_then(|r| r.git_signing),
    };
    let handlers: serde_json::Map<_, _> = handlers
        .into_iter()
        .flatten()
        .map(|(n, h)| (n.clone(), json!(h.name())))
        .collect();
    // never a value, only whether there is one
    let secrets: Vec<Value> = in_force
        .iter()
        .flat_map(|r| r.secrets.bindings().iter().map(|b| (b, r.secrets.is_kept(&b.name))))
        .map(|(b, kept)| json!({"name": b.name, "to": b.host, "as": b.r#as.to_string(), "kept": kept}))
        .collect();
    let applied = in_force.as_ref().and_then(|r| r.applied.as_ref()).map(|a| {
        json!({
            "revision": a.revision,
            "at_unix": a.at_unix,
            "project": a.project,
            "trusted": a.trusted,
            "approval_id": a.approval_id,
            "key": a.key,
        })
    });
    json!({
        "name": cfg.name,
        "label": cfg.label,
        "instance": t.instance().as_deref(),
        // of the rules that are in this row
        "token": token.as_deref(),
        "state": st,
        "detail": detail,
        "netns": cfg.netns(),
        "interface": sekimore_gw_net::netns::LAN,
        "mac": cfg.mac.to_string(),
        "address": format!("{}/{}", cfg.address, cfg.prefix),
        "peer": {"mac": cfg.peer_mac.to_string(), "address": cfg.peer_address.to_string()},
        "rules": in_force.is_some(),
        "applied": applied,
        "allow_domains": names,
        "allow_tcp": tcp,
        "allow_private": private,
        "allow_private_closed": closed,
        "domain_handlers": handlers,
        "secrets": secrets,
        "git_signing": git_signing.map(|k| k.to_string()),
        "guard": guard,
    })
}
