//! `github security …`, in the form of the 0.3 gateway: the Dependabot alerts of the repository.

use serde_json::{Value, json};

use crate::api::{FAILED, Fail, MAYBE_DONE, USAGE, fail};
use crate::args::Args;
use crate::github::needed;
use crate::go::{Go, List, Part};
use crate::show::{at, int, raw};

/// Words, options and what it does.
pub const COMMANDS: [(&str, &str, &str); 4] = [
    (
        "security alerts",
        "[--state open|dismissed|fixed|auto_dismissed|all] [--limit 100] [--after <CURSOR>|--all] [--json]",
        "List the repository's Dependabot alerts, one line each (severity, package, manifest, advisory, first fixed version)",
    ),
    (
        "security view",
        "--number <N> [--json]",
        "One alert, with its link",
    ),
    (
        "security dismiss",
        "--number <N> --reason fix_started|inaccurate|no_bandwidth|not_used|tolerable_risk [--comment <TEXT, at most 280 characters>]",
        "Set an alert aside with a reason. It needs security:dismiss, not security:read: it makes a vulnerability stop being shown",
    ),
    (
        "security reopen",
        "--number <N>",
        "Put a dismissed alert back to open (the same permission as dismiss)",
    ),
];

/// GitHub's five, and what the gateway takes.
const REASONS: [&str; 5] = [
    "fix_started",
    "inaccurate",
    "no_bandwidth",
    "not_used",
    "tolerable_risk",
];
const COMMENT_MAX: usize = 280;
const STATES: [&str; 5] = ["open", "dismissed", "fixed", "auto_dismissed", "all"];

/// None: no command of this module.
pub async fn run(go: &mut Go<'_, '_>, words: &str, args: &mut Args) -> Option<Result<(), Fail>> {
    Some(match words {
        "security alerts" => alerts(go, args).await,
        "security view" => view(go, args).await,
        "security dismiss" => dismiss(go, args).await,
        "security reopen" => reopen(go, args).await,
        _ => return None,
    })
}

/// What `--json` prints of an alert.
fn brief(a: &Value) -> Value {
    let mut v = json!({
        "number": int(a, "/number"), "state": raw(a, "/state"),
        "severity": raw(a, "/security_advisory/severity"),
        "ecosystem": raw(a, "/dependency/package/ecosystem"), "package": raw(a, "/dependency/package/name"),
        "manifest_path": raw(a, "/dependency/manifest_path"), "scope": raw(a, "/dependency/scope"),
        "ghsa_id": raw(a, "/security_advisory/ghsa_id"), "summary": raw(a, "/security_advisory/summary"),
    });
    // left out when GitHub has none
    for (key, at) in [
        ("cve_id", "/security_advisory/cve_id"),
        (
            "fixed_in",
            "/security_vulnerability/first_patched_version/identifier",
        ),
        ("dismissed_reason", "/dismissed_reason"),
        ("url", "/html_url"),
    ] {
        if let Some(t) = a.pointer(at).and_then(Value::as_str) {
            v[key] = t.into();
        }
    }
    v
}

/// `#7 [high] cargo/rustls Cargo.lock (runtime) GHSA-… CVE-… fixed in 0.23.5 — summary`
fn line(a: &Value) -> String {
    let mut l = format!(
        "#{} [{}] {}/{} {}",
        int(a, "/number"),
        at(a, "/severity"),
        at(a, "/ecosystem"),
        at(a, "/package"),
        at(a, "/manifest_path")
    );
    if !raw(a, "/scope").is_empty() {
        l += &format!(" ({})", at(a, "/scope"));
    }
    l += &format!(" {}", at(a, "/ghsa_id"));
    if !raw(a, "/cve_id").is_empty() {
        l += &format!(" {}", at(a, "/cve_id"));
    }
    match raw(a, "/fixed_in") {
        "" => l += " no fix yet",
        _ => l += &format!(" fixed in {}", at(a, "/fixed_in")),
    }
    if raw(a, "/state") != "open" {
        l += &format!(" [{}", at(a, "/state"));
        if !raw(a, "/dismissed_reason").is_empty() {
            l += &format!(": {}", at(a, "/dismissed_reason"));
        }
        l += "]";
    }
    format!("{l} — {}", at(a, "/summary"))
}

async fn alerts(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let state = args.text("state")?.unwrap_or_else(|| "open".into());
    if !STATES.contains(&state.as_str()) {
        return fail(
            USAGE,
            format!(
                "--state is open, dismissed, fixed, auto_dismissed or all, not {:?}",
                state
            ),
        );
    }
    let part = Part::read(args, Some(100))?;
    args.end()?;
    // newest first, as the alerts are numbered
    let mut fields = json!({"sort": "created", "direction": "desc"});
    if state != "all" {
        fields["state"] = state.clone().into();
    }
    let json = |a: &Value| brief(a);
    let l = List {
        op: "security.alerts",
        fields,
        keep: None,
        json: &json,
        line: &line,
        none: format!("no {state} Dependabot alerts in {}", go.repo),
    };
    go.list(part, l, &|_, _, _| None).await
}

async fn view(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let (number, json) = (needed(args, "number")?, args.flag("json")?);
    args.end()?;
    let a = go.get("security.alert", json!({"number": number})).await?;
    if int(&a, "/number") != number {
        return fail(FAILED, format!("the answer is not about alert #{number}"));
    }
    let v = brief(&a);
    if json {
        return go.out.json(&v);
    }
    let url = raw(&v, "/url");
    let text = match url {
        "" => line(&v),
        u => format!("{}\n{}", line(&v), crate::text::line(u)),
    };
    go.out.say(text)
}

async fn dismiss(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let number = needed(args, "number")?;
    let Some(reason) = args.text("reason")? else {
        return fail(
            USAGE,
            format!("--reason is missing: one of {}", REASONS.join(", ")),
        );
    };
    if !REASONS.contains(&reason.as_str()) {
        return fail(
            USAGE,
            format!("--reason is one of {}, not {reason:?}", REASONS.join(", ")),
        );
    }
    let comment = args.text("comment")?;
    if comment
        .as_ref()
        .is_some_and(|c| c.chars().count() > COMMENT_MAX)
    {
        return fail(
            USAGE,
            format!("--comment is at most {COMMENT_MAX} characters"),
        );
    }
    args.end()?;
    let mut fields = json!({"number": number, "state": "dismissed", "dismissed_reason": reason});
    if let Some(c) = comment {
        fields["dismissed_comment"] = c.into();
    }
    changed(go, number, "dismissed", fields).await?;
    go.out.say(format!("dismissed alert #{number} ({reason})"))
}

async fn reopen(go: &mut Go<'_, '_>, args: &mut Args) -> Result<(), Fail> {
    let number = needed(args, "number")?;
    args.end()?;
    let fields = json!({"number": number, "state": "open"});
    changed(go, number, "open", fields).await?;
    go.out.say(format!("reopened alert #{number}"))
}

/// The change, and GitHub's word that the alert is as it was asked to be.
async fn changed(go: &Go<'_, '_>, number: u64, state: &str, fields: Value) -> Result<(), Fail> {
    let a = go.send("security.update", fields).await?;
    if int(&a, "/number") != number || raw(&a, "/state") != state {
        return fail(
            FAILED,
            format!(
                "security.update: the answer does not say that alert #{number} is {state}{MAYBE_DONE}"
            ),
        );
    }
    Ok(())
}
