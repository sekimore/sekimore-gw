//! Calls of the forge's API against a forge made of canned replies.
//!
//! The replies have the fields GitHub's REST and GraphQL APIs send, cut down to what matters.
//! They are from the fakes of the 0.3 gateway where it has one, and else from memory. Seen at the
//! real forge, through 0.3, are: the body of a 404, the 422 for a name of no commit, a commit's
//! name as plain text for a branch with `%2F` in the path, and `parent_issue_url`.
#![allow(clippy::unwrap_used)]

use sekimore_gw_forge::api::{self, Answer, Exchange, Fetch, Redactor, Reply, Request, Step};
use sekimore_gw_forge::pack::Kind;
use sekimore_gw_forge::rules::Service;
use sekimore_gw_forge::rules::{Forge, ForgeDoc};
use sekimore_gw_forge::{Denied, Oid};
use serde_json::{Map, Value, json};

const CREDENTIAL: &str = "gho_ThePersonsOwnCredential0123456789abcd";
const SHA: &str = "6dcb09b5b57875f334f61aebed695e2e4193db5e";

fn forge(allow: &str, more: &str) -> Forge {
    let y = format!(
        "permissions: {{allow: [{allow}]}}\nrepos:\n- {{name: org/app, mode: read-write, push: ['me/*'], bases: [main, 'release/*']{more}}}\n- {{name: org/docs}}\n\
         boards:\n- {{name: orgs/org/projects/3}}\n- {{name: users/me/projects/4, permissions: {{deny: [project:update_item]}}}}\n"
    );
    Forge::new(&serde_yaml_ng::from_str::<ForgeDoc>(&y).unwrap()).unwrap()
}

/// What the faked forge says: status, `Link` or `Location` or `retry <seconds>`, body.
#[derive(Default)]
struct Canned(u16, Option<String>, String);

fn ok(v: Value) -> Canned {
    Canned(200, None, v.to_string())
}

/// What went out, and how it ended.
struct Ran {
    sent: Vec<Request>,
    fetched: Vec<Fetch>,
    /// Of each request, whether a lost answer to it leaves open what was done
    writing: Vec<bool>,
    end: Result<Answer, Denied>,
}

impl Ran {
    /// Method and target of each request
    fn asked(&self) -> Vec<String> {
        self.sent
            .iter()
            .map(|r| format!("{} {}", r.method, r.target))
            .collect()
    }
    fn kind(&self) -> &str {
        self.end.as_ref().err().map_or("answered", |e| e.kind)
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.end.as_ref().unwrap().body).unwrap()
    }
}

fn run(
    started: Result<(Exchange, Step), Denied>,
    mut say: impl FnMut(&str, Option<&Value>) -> Canned,
) -> Ran {
    let mut ran = Ran {
        sent: vec![],
        fetched: vec![],
        writing: vec![],
        end: Err(Denied {
            kind: "endless",
            message: String::new(),
        }),
    };
    let redactor = Redactor::new([CREDENTIAL]);
    let mut next = started.map(|(ex, step)| (Some(ex), step));
    for _ in 0..12 {
        let (mut ex, step) = match next {
            Ok((ex, step)) => (ex.unwrap(), step),
            Err(e) => {
                ran.end = Err(e);
                return ran;
            }
        };
        let canned = match step {
            Step::Send(r) => {
                // whose credential goes with it
                assert!(!r.owner.is_empty(), "{r:?}");
                if let Some(rest) = r.target.strip_prefix("/repos/") {
                    assert_eq!(rest.split('/').next(), Some(r.owner.as_str()));
                }
                let c = say(&format!("{} {}", r.method, r.target), r.body.as_ref());
                ran.sent.push(r);
                ran.writing.push(ex.is_writing());
                c
            }
            Step::Fetch(f) => {
                let c = say(&format!("FETCH {}{}", f.host, f.target), None);
                ran.fetched.push(f);
                c
            }
            Step::Answer(a) => {
                ran.end = Ok(a);
                return ran;
            }
        };
        let extra = canned.1.as_deref();
        let r = Reply {
            status: canned.0,
            link: extra,
            location: extra,
            retry_after: extra.and_then(|e| e.strip_prefix("retry ")?.parse().ok()),
            body: canned.2.as_bytes(),
        };
        next = ex.reply(r, &redactor).map(|s| (Some(ex), s));
    }
    ran
}

fn http(
    f: &Forge,
    method: &str,
    target: &str,
    body: Value,
    say: impl FnMut(&str, Option<&Value>) -> Canned,
) -> Ran {
    let body = if body.is_null() {
        String::new()
    } else {
        body.to_string()
    };
    run(Exchange::http(f, method, target, body.as_bytes()), say)
}

fn named(
    f: &Forge,
    op: &str,
    fields: Value,
    say: impl FnMut(&str, Option<&Value>) -> Canned,
) -> Ran {
    let fields: Map<String, Value> = fields.as_object().unwrap().clone();
    run(Exchange::named(f, op, &fields), say)
}

fn unasked(what: &str, _: Option<&Value>) -> Canned {
    panic!("nothing may be sent: {what}")
}

fn pull(head: &str, head_repo: Value, base: &str) -> Value {
    json!({
        "url": "https://api.github.com/repos/org/app/pulls/7", "id": 1, "node_id": "PR_kwDOAAABc84AAAAB", "number": 7,
        "state": "open", "title": "t", "draft": false, "merged": false, "mergeable": true, "user": {"login": "me"},
        "head": {"label": format!("org:{head}"), "ref": head, "sha": SHA, "repo": head_repo},
        "base": {"label": format!("org:{base}"), "ref": base, "sha": "0".repeat(40), "repo": {"full_name": "org/app", "default_branch": "main"}},
    })
}

fn issue(number: u64, is_pull: bool) -> Value {
    let mut v = json!({"number": number, "node_id": "I_kwDO", "title": "t", "state": "open", "user": {"login": "me"}, "labels": []});
    if is_pull {
        v["pull_request"] =
            json!({"url": format!("https://api.github.com/repos/org/app/pulls/{number}")});
    }
    v
}

#[test]
fn without_the_permission_nothing_is_sent() {
    let f = forge("repo:read", "");
    for (m, t, b) in [
        ("GET", "/repos/org/app/pulls", Value::Null),
        ("GET", "/repos/org/app/issues/7", Value::Null),
        ("GET", "/repos/org/app/actions/jobs/1/logs", Value::Null),
        ("GET", "/repos/org/app/commits/main/status", Value::Null),
        ("POST", "/repos/org/app/issues", json!({"title": "x"})),
        ("POST", "/repos/org/app/releases", json!({"tag_name": "v1"})),
        ("PUT", "/repos/org/app/pulls/7/merge", json!({})),
        ("PATCH", "/repos/org/app/issues/7", json!({"title": "x"})),
        ("DELETE", "/repos/org/app/issues/comments/5", Value::Null),
    ] {
        assert_eq!(
            http(&f, m, t, b, unasked).kind(),
            "not_permitted",
            "{m} {t}"
        );
    }
    assert_eq!(
        http(&f, "GET", "/repos/org/other", Value::Null, unasked).kind(),
        "repo_not_in_rules"
    );
    assert_eq!(
        http(
            &f,
            "POST",
            "/graphql",
            json!({"query": "{viewer{login}}"}),
            unasked
        )
        .kind(),
        "no_operation"
    );
    assert_eq!(
        named(&f, "repo.delete", json!({"repo": "org/app"}), unasked).kind(),
        "no_operation"
    );
    assert_eq!(
        named(
            &f,
            "project.list",
            json!({"board": "orgs/org/projects/3"}),
            unasked
        )
        .kind(),
        "not_permitted"
    );
    // a repository that is read-only takes no write, whatever is permitted
    let f = forge("issue:create, issue:read", "");
    assert_ne!(
        http(
            &f,
            "POST",
            "/repos/org/docs/issues",
            json!({"title": "x"}),
            unasked
        )
        .kind(),
        "answered"
    );
}

#[test]
fn a_request_and_a_named_operation_are_the_same() {
    let f = forge("issue:create, issue:label", "");
    let made = |_: &str, _: Option<&Value>| Canned(201, None, issue(8, false).to_string());
    let a = http(
        &f,
        "POST",
        "/repos/Org/App/issues",
        json!({"title": "x", "labels": ["bug"]}),
        made,
    );
    let b = named(
        &f,
        "issue.create",
        json!({"repo": "org/app", "title": "x", "labels": ["bug"]}),
        made,
    );
    assert_eq!(a.sent, b.sent);
    assert_eq!(a.asked(), ["POST /repos/org/app/issues"]);
    assert_eq!(a.end.unwrap().status, 201);
    // each field has a permission of its own
    let c = http(
        &f,
        "POST",
        "/repos/org/app/issues",
        json!({"title": "x", "assignees": ["me"]}),
        unasked,
    );
    assert_eq!(c.kind(), "not_permitted");
}

/// Three pages' worth, asked for `per` at a time.
fn pages(total: usize, per: usize) -> impl FnMut(&str, Option<&Value>) -> Canned {
    move |what, _| {
        let page: usize = what
            .split("&page=")
            .nth(1)
            .map_or(1, |p| p.parse().unwrap());
        let items: Vec<Value> = (0..total)
            .skip((page - 1) * per)
            .take(per)
            .map(|i| json!({"number": i}))
            .collect();
        let url = |n: usize| {
            format!("<https://api.github.com/repositories/1300192/pulls?per_page={per}&page={n}>")
        };
        let mut link = vec![];
        if page > 1 {
            link.push(format!("{}; rel=\"prev\"", url(page - 1)));
        }
        if page * per < total {
            link.push(format!("{}; rel=\"next\"", url(page + 1)));
            link.push(format!("{}; rel=\"last\"", url(total.div_ceil(per))));
        }
        Canned(
            200,
            (!link.is_empty()).then(|| link.join(", ")),
            Value::from(items).to_string(),
        )
    }
}

#[test]
fn a_list_goes_on_until_it_ends() {
    let f = forge("pr:read", "");
    for (total, want) in [
        (0, vec![0]),
        (2, vec![2]),
        (3, vec![2, 1]),
        (4, vec![2, 2]),
        (5, vec![2, 2, 1]),
    ] {
        let mut target = Some("/repos/org/app/pulls?state=all&per_page=2".to_string());
        let mut got = vec![];
        while let Some(t) = target {
            let r = http(&f, "GET", &t, Value::Null, pages(total, 2));
            got.push(r.json().as_array().unwrap().len());
            target = r.end.unwrap().next;
            assert!(
                target.as_ref().is_none_or(
                    |t| t.starts_with("/repos/org/app/pulls?state=all&per_page=2&page=")
                )
            );
        }
        assert_eq!(got, want, "{total} items");
    }
}

#[test]
fn other_forms_of_a_next_page() {
    let f = forge("pr:read", "");
    let list = |link: &str| {
        let link = link.to_string();
        http(
            &f,
            "GET",
            "/repos/org/app/pulls?page=2",
            Value::Null,
            move |_, _| Canned(200, Some(link.clone()), "[]".into()),
        )
    };
    let r =
        list("<https://api.github.com/x?a=1,2&after=Y3Vyc29yOnYyOpHO%3D%3D&page=3>; rel=\"next\"");
    assert_eq!(
        r.end.unwrap().next.unwrap(),
        "/repos/org/app/pulls?after=Y3Vyc29yOnYyOpHO%3D%3D"
    );
    // what it asks for next is a request the gateway takes
    let again = http(
        &f,
        "GET",
        "/repos/org/app/pulls?after=Y3Vyc29yOnYyOpHO%3D%3D",
        Value::Null,
        |_, _| ok(json!([])),
    );
    assert_eq!(again.kind(), "answered");
    // more of the list, and no way to it: not the end of the list
    assert_eq!(
        list("<https://api.github.com/x?cursor=9>; rel=\"next\"").kind(),
        "upstream_reply"
    );
    assert_eq!(
        list("<https://api.github.com/x?page=1>; rel=\"prev\"")
            .end
            .unwrap()
            .next,
        None
    );
}

#[test]
fn issues_without_the_pull_requests_among_them() {
    let both =
        |_: &str, _: Option<&Value>| ok(json!([issue(1, false), issue(2, true), issue(3, false)]));
    let numbers = |f: &Forge| -> Vec<u64> {
        let r = http(f, "GET", "/repos/org/app/issues", Value::Null, both);
        r.json()
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["number"].as_u64().unwrap())
            .collect()
    };
    assert_eq!(numbers(&forge("issue:read", "")), [1, 3]);
    assert_eq!(numbers(&forge("issue:read, pr:read", "")), [1, 2, 3]);
}

#[test]
fn a_number_is_looked_up_when_the_kind_matters() {
    let say = |is_pull: bool| {
        move |what: &str, _: Option<&Value>| match what {
            "GET /repos/org/app/issues/7" => ok(issue(7, is_pull)),
            _ => Canned(201, None, json!({"id": 5}).to_string()),
        }
    };
    let comment = |f: &Forge, is_pull| {
        http(
            f,
            "POST",
            "/repos/org/app/issues/7/comments",
            json!({"body": "x"}),
            say(is_pull),
        )
    };
    let look = "GET /repos/org/app/issues/7";
    let send = "POST /repos/org/app/issues/7/comments";
    let f = forge("issue:comment", "");
    assert_eq!(comment(&f, false).asked(), [look, send]);
    let refused = comment(&f, true);
    assert_eq!(
        (refused.asked(), refused.kind()),
        (vec![look.to_string()], "not_permitted")
    );
    assert_eq!(
        comment(&forge("pr:comment", ""), true).asked(),
        [look, send]
    );
    assert_eq!(
        comment(&forge("pr:comment", ""), false).kind(),
        "not_permitted"
    );
    assert_eq!(
        comment(&forge("pr:comment, issue:comment", ""), true).asked(),
        [send]
    );
    // the look itself fails: its status is the answer
    let gone = http(
        &f,
        "POST",
        "/repos/org/app/issues/7/comments",
        json!({"body": "x"}),
        |_, _| Canned(404, None, r#"{"message":"Not Found"}"#.into()),
    );
    assert_eq!((gone.sent.len(), gone.end.unwrap().status), (1, 404));
    // a reply about something else decides nothing
    let other = http(
        &f,
        "POST",
        "/repos/org/app/issues/7/comments",
        json!({"body": "x"}),
        |_, _| ok(issue(8, false)),
    );
    assert_eq!((other.sent.len(), other.kind()), (1, "upstream_reply"));
}

#[test]
fn changing_an_issue_needs_what_each_field_needs() {
    let f = forge("issue:update, issue:close, pr:close", "");
    let say = |is_pull| move |_: &str, _: Option<&Value>| ok(issue(7, is_pull));
    let patch = |b: Value, is_pull| {
        http(&f, "PATCH", "/repos/org/app/issues/7", b, say(is_pull))
            .kind()
            .to_string()
    };
    assert_eq!(
        patch(
            json!({"state": "closed", "state_reason": "completed"}),
            true
        ),
        "answered"
    );
    assert_eq!(
        patch(json!({"title": "x", "state": "closed"}), false),
        "answered"
    );
    assert_eq!(patch(json!({"title": "x"}), true), "not_permitted");
    assert_eq!(
        patch(json!({"title": "x", "labels": []}), false),
        "not_permitted"
    );
    assert_eq!(patch(json!({"milestone": null}), false), "not_permitted");
    assert_eq!(patch(json!({}), false), "bad_request");
}

#[test]
fn a_pull_request_comes_from_and_goes_to_where_the_rules_say() {
    let f = forge("pr:create", "");
    let create = |head: &str, base: &str| {
        let r = http(
            &f,
            "POST",
            "/repos/org/app/pulls",
            json!({"title": "t", "head": head, "base": base, "body": null}),
            |_, _| Canned(201, None, "{}".into()),
        );
        (
            r.kind().to_string(),
            r.sent
                .first()
                .map(|s| s.body.clone().unwrap()["head"].clone()),
        )
    };
    assert_eq!(
        create("me/x", "main"),
        ("answered".into(), Some(json!("me/x")))
    );
    assert_eq!(
        create("org:me/x", "release/1"),
        ("answered".into(), Some(json!("me/x")))
    );
    assert_eq!(create("me/x", "secret").0, "base_not_allowed");
    assert_eq!(create("other/x", "main").0, "head_not_allowed");
    assert_eq!(create("fork:me/x", "main").0, "head_not_allowed");
    let update = |b: Value| {
        http(&f, "PATCH", "/repos/org/app/pulls/7", b, |_, _| {
            ok(json!({}))
        })
        .kind()
        .to_string()
    };
    assert_eq!(update(json!({"title": "x", "base": "main"})), "answered");
    assert_eq!(update(json!({"base": "secret"})), "base_not_allowed");
    assert_eq!(update(json!({"state": "closed"})), "not_permitted");
}

#[test]
fn a_merge_is_judged_by_what_the_forge_says_and_pinned_to_it() {
    let own = json!({"full_name": "org/app"});
    let merge = |f: &Forge, p: Value, body: Value| {
        http(
            f,
            "PUT",
            "/repos/org/app/pulls/7/merge",
            body,
            move |what, _| match what {
                "GET /repos/org/app/pulls/7" => ok(p.clone()),
                _ => ok(
                    json!({"sha": SHA, "merged": true, "message": "Pull Request successfully merged"}),
                ),
            },
        )
    };
    let f = forge("pr:merge", "");
    let r = merge(
        &f,
        pull("me/x", own.clone(), "main"),
        json!({"merge_method": "squash"}),
    );
    assert_eq!(
        r.asked(),
        [
            "GET /repos/org/app/pulls/7",
            "PUT /repos/org/app/pulls/7/merge"
        ]
    );
    assert_eq!(
        r.sent[1].body,
        Some(json!({"merge_method": "squash", "sha": SHA}))
    );
    for (p, body, why) in [
        (
            pull("me/x", own.clone(), "secret"),
            json!({}),
            "base_not_allowed",
        ),
        (
            pull("other", own.clone(), "main"),
            json!({}),
            "head_not_allowed",
        ),
        (
            pull("me/x", json!({"full_name": "fork/app"}), "main"),
            json!({}),
            "head_not_allowed",
        ),
        (
            pull("me/x", Value::Null, "main"),
            json!({}),
            "head_not_allowed",
        ),
        (
            pull("me/x", own.clone(), "main"),
            json!({"sha": "1".repeat(40)}),
            "head_moved",
        ),
        (json!({"number": 7}), json!({}), "upstream_reply"),
        (json!([]), json!({}), "upstream_reply"),
    ] {
        let r = merge(&f, p, body);
        assert_eq!((r.sent.len(), r.kind()), (1, why));
    }
    let any = forge("pr:merge", ", merge_any_head: true");
    assert_eq!(
        merge(&any, pull("me/x", Value::Null, "main"), json!({})).kind(),
        "answered"
    );
    assert_eq!(
        merge(&any, pull("me/x", Value::Null, "secret"), json!({})).kind(),
        "base_not_allowed"
    );
}

#[test]
fn only_the_persons_own_comments_change() {
    let run = |f: &Forge, author: &str, is_pull: bool| {
        let author = author.to_string();
        http(
            f,
            "PATCH",
            "/repos/org/app/issues/comments/5",
            json!({"body": "x"}),
            move |what, _| match what {
                "GET /repos/org/app/issues/comments/5" => ok(
                    json!({"id": 5, "user": {"login": author}, "issue_url": "https://api.github.com/repos/org/app/issues/7"}),
                ),
                "GET /user" => ok(json!({"login": "me"})),
                "GET /repos/org/app/issues/7" => ok(issue(7, is_pull)),
                "PATCH /repos/org/app/issues/comments/5" => ok(json!({"id": 5})),
                w => panic!("{w}"),
            },
        )
    };
    let both = forge("issue:comment_update, pr:comment_update", "");
    assert_eq!(
        (
            run(&both, "me", false).sent.len(),
            run(&both, "you", false).kind()
        ),
        (3, "not_own_comment")
    );
    let issues = forge("issue:comment_update", "");
    assert_eq!(
        (
            run(&issues, "me", false).sent.len(),
            run(&issues, "me", true).kind()
        ),
        (4, "not_permitted")
    );
    assert_eq!(run(&issues, "", false).kind(), "not_own_comment");
}

#[test]
fn a_release_makes_no_tag_and_leaves_draft_only_with_publish() {
    let say = |draft: bool, tag: bool| {
        move |what: &str, _: Option<&Value>| match what {
            "GET /repos/org/app/git/ref/tags/v1" if tag => {
                ok(json!({"ref": "refs/tags/v1", "object": {"type": "tag", "sha": SHA}}))
            }
            "GET /repos/org/app/git/ref/tags/v1" => {
                Canned(404, None, r#"{"message":"Not Found"}"#.into())
            }
            "GET /repos/org/app/releases/9" => {
                ok(json!({"id": 9, "draft": draft, "tag_name": "v1"}))
            }
            _ => ok(json!({"id": 9})),
        }
    };
    let f = forge("release:create", "");
    let create = |tag| {
        http(
            &f,
            "POST",
            "/repos/org/app/releases",
            json!({"tag_name": "v1", "draft": true}),
            say(true, tag),
        )
    };
    assert_eq!(
        create(true).asked(),
        [
            "GET /repos/org/app/git/ref/tags/v1",
            "POST /repos/org/app/releases"
        ]
    );
    assert_eq!(
        (create(false).sent.len(), create(false).kind()),
        (1, "no_tag")
    );
    let bad = http(
        &f,
        "POST",
        "/repos/org/app/releases",
        json!({"tag_name": "../../../other"}),
        unasked,
    );
    assert_eq!(bad.kind(), "bad_request");
    let edit = |f: &Forge, body: Value, draft, tag| {
        http(
            f,
            "PATCH",
            "/repos/org/app/releases/9",
            body,
            say(draft, tag),
        )
    };
    assert_eq!(
        edit(&f, json!({"draft": false}), true, true).kind(),
        "not_permitted"
    );
    assert_eq!(
        edit(&f, json!({"draft": false}), false, true).kind(),
        "answered"
    );
    assert_eq!(
        edit(&f, json!({"body": "x"}), true, true).kind(),
        "answered"
    );
    let p = forge("release:create, release:publish", "");
    let r = edit(&p, json!({"draft": false}), true, true);
    assert_eq!(
        (r.kind(), r.sent.len(), r.sent[2].body.clone()),
        ("answered", 3, Some(json!({"draft": false})))
    );
    assert_eq!(
        edit(&p, json!({"draft": false}), true, false).kind(),
        "no_tag"
    );
}

#[test]
fn a_log_is_fetched_from_its_host_without_the_credential() {
    let f = forge("ci:read", "");
    let log = |locations: &[&str], text: &str| {
        let mut l = locations
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .into_iter();
        let text = text.to_string();
        http(
            &f,
            "GET",
            "/repos/org/app/actions/jobs/42/logs",
            Value::Null,
            move |_, _| match l.next() {
                Some(l) => Canned(302, Some(l), String::new()),
                None => Canned(200, None, text.clone()),
            },
        )
    };
    let storage = "https://productionresults.blob.core.windows.net/logs/1.txt?sig=SIGNATURE&se=1";
    let r = log(
        &[storage],
        &format!("\u{feff}2026-01-01T00:00:00Z token {CREDENTIAL} end\n"),
    );
    assert_eq!(
        r.fetched,
        [Fetch {
            host: "productionresults.blob.core.windows.net".into(),
            target: "/logs/1.txt?sig=SIGNATURE&se=1".into()
        }]
    );
    assert!(!format!("{:?}", r.fetched).contains("SIGNATURE"));
    let body = String::from_utf8(r.end.unwrap().body).unwrap();
    assert!(
        body.contains("token [redacted by the gateway] end") && !body.contains(CREDENTIAL),
        "{body}"
    );
    // in a log the name before a value counts, whichever way the log came
    let line = "x-api-key: a1b2c3d4e5\n";
    for r in [log(&[storage], line), log(&[], line)] {
        let body = String::from_utf8(r.end.unwrap().body).unwrap();
        assert_eq!(body, "x-api-key: [redacted by the gateway]\n");
    }
    let r = log(&[storage, "/logs/2.txt?sig=B"], "x");
    assert_eq!(r.fetched[1].host, r.fetched[0].host);
    assert_eq!(log(&[storage; 5], "x").kind(), "redirect");
    for bad in [
        "http://logs.example.com/x",
        "https://user:pw@logs.example.com/x",
        "https://logs.example.com:8443/x",
        "https://127.0.0.1/x",
        "https://[::1]/x",
        "https://localhost/x",
        "https://0x7f.0x1/x",
        "https://2130706433/x",
        "//logs.example.com/x",
        "/x",
        "ftp://a.b/x",
        "https://a.example/x y",
        "",
        "https://logs.example.com\\@evil.example/x",
    ] {
        let r = log(&[bad], "x");
        assert_eq!((r.fetched.len(), r.kind()), (0, "redirect"), "{bad}");
        assert!(!r.end.unwrap_err().message.contains("pw"));
    }
    // the storage says no: its words may hold the signed link
    let gone = http(
        &f,
        "GET",
        "/repos/org/app/actions/jobs/42/logs",
        Value::Null,
        |what, _| {
            if what.starts_with("FETCH") {
                Canned(403, None, format!("<Error>{storage}</Error>"))
            } else {
                Canned(302, Some(storage.into()), String::new())
            }
        },
    );
    let a = gone.end.unwrap();
    assert_eq!(a.status, 502);
    assert!(!String::from_utf8(a.body).unwrap().contains("SIGNATURE"));
}

#[test]
fn other_redirects_are_not_followed() {
    let f = forge("pr:read", "");
    let r = http(&f, "GET", "/repos/org/app/pulls/7", Value::Null, |_, _| {
        Canned(
            301,
            Some("https://api.github.com/repositories/1/pulls/7".into()),
            String::new(),
        )
    });
    assert_eq!((r.sent.len(), r.fetched.len(), r.kind()), (1, 0, "moved"));
}

#[test]
fn what_the_forge_says_comes_without_credentials() {
    let f = forge("repo:read", "");
    for status in [200, 403, 422, 500] {
        let r = http(&f, "GET", "/repos/org/app", Value::Null, |_, _| {
            Canned(status, None, json!({"full_name": "org/app", "temp_clone_token": "AAAB", "message": format!("Bearer {CREDENTIAL}")}).to_string())
        });
        let a = r.end.unwrap();
        let text = String::from_utf8(a.body).unwrap();
        assert_eq!(a.status, status);
        assert!(
            !text.contains(CREDENTIAL) && !text.contains("AAAB") && text.contains("org/app"),
            "{text}"
        );
    }
    let r = http(&f, "GET", "/repos/org/app", Value::Null, |_, _| {
        Canned(502, None, format!("<html>{CREDENTIAL}</html>"))
    });
    let v = r.json();
    assert_eq!(
        v["message"],
        "the forge answers 502: <html>[redacted by the gateway]</html>"
    );
    let r = http(&f, "GET", "/repos/org/app", Value::Null, |_, _| {
        Canned(401, None, r#"{"message":"Bad credentials"}"#.into())
    });
    assert_eq!(r.kind(), "upstream_sign_in");
}

#[test]
fn boards_by_name_with_the_gateways_own_queries() {
    let f = forge(
        "project:read, project:update_item, project:add_item, issue:read",
        "",
    );
    let say = |what: &str, body: Option<&Value>| {
        if what == "GET /repos/org/app/issues/7" {
            return ok(issue(7, false));
        }
        assert_eq!(what, "POST /graphql");
        let b = body.unwrap();
        if b["query"]
            .as_str()
            .unwrap()
            .contains("item: node(id:$item)")
        {
            let on = |v: &Value| {
                v.as_str().map(|v| json!({"project": {"id": if v.contains("OTHER") { "PVT_2" } else { "PVT_1" }}}))
            };
            let v = &b["variables"];
            return ok(json!({"data": {"item": on(&v["item"]), "field": on(&v["field"])}}));
        }
        if b["query"]
            .as_str()
            .unwrap()
            .contains("projectV2(number:$number)")
        {
            return ok(json!({"data": {"owner": {"projectV2": {"id": "PVT_1"}}}}));
        }
        ok(
            json!({"data": {"node": {"items": {"totalCount": 0, "pageInfo": {"hasNextPage": false, "endCursor": null}, "nodes": []}}}}),
        )
    };
    let r = named(
        &f,
        "project.list",
        json!({"board": "orgs/org/projects/3", "first": 10, "after": "abc"}),
        say,
    );
    assert_eq!(r.kind(), "answered");
    assert_eq!(
        r.sent[0].body.as_ref().unwrap()["variables"],
        json!({"login": "org", "number": 3})
    );
    assert_eq!(
        r.sent[1].body.as_ref().unwrap()["variables"],
        json!({"project": "PVT_1", "first": 10, "after": "abc"})
    );

    let set = json!({"board": "orgs/org/projects/3", "item_id": "PVTI_1", "field_id": "F", "value": {"singleSelectOptionId": "o"}});
    let r = named(&f, "project.update_item", set.clone(), say);
    assert_eq!(r.sent.len(), 3);
    assert_eq!(
        r.sent[2].body.as_ref().unwrap()["variables"],
        json!({"project": "PVT_1", "item": "PVTI_1", "field": "F", "value": {"singleSelectOptionId": "o"}})
    );
    let r = named(
        &f,
        "project.add_item",
        json!({"board": "orgs/org/projects/3", "repo": "org/app", "number": 7}),
        say,
    );
    assert_eq!(
        r.sent[2].body.as_ref().unwrap()["variables"],
        json!({"project": "PVT_1", "content": "I_kwDO"})
    );

    for (change, why) in [
        (json!({"board": "users/me/projects/4"}), "not_permitted"),
        (
            json!({"board": "orgs/org/projects/5"}),
            "board_not_in_rules",
        ),
        (json!({"value": {"text": "a", "number": 1}}), "bad_request"),
        (json!({"value": {"text": {"x": 1}}}), "bad_request"),
        (json!({"item_id": 5}), "bad_request"),
        (json!({"query": "{viewer{login}}"}), "bad_request"),
        (json!({"field_id": null}), "bad_request"),
    ] {
        let mut b = set.clone();
        b.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        assert_eq!(
            named(&f, "project.update_item", b, unasked).kind(),
            why,
            "{change}"
        );
    }
    let r = named(
        &f,
        "project.list",
        json!({"board": "orgs/org/projects/3"}),
        |_, _| {
            ok(
                json!({"data": {"owner": null}, "errors": [{"type": "NOT_FOUND", "message": "Could not resolve to an Organization"}]}),
            )
        },
    );
    assert_eq!((r.sent.len(), r.kind()), (1, "board_not_found"));
}

#[test]
fn a_graphql_error_is_not_a_success() {
    let f = forge("pr:create", "");
    let r = named(
        &f,
        "pr.ready",
        json!({"repo": "org/app", "number": 7}),
        |what, body| {
            if what == "GET /repos/org/app/pulls/7" {
                return ok(pull("me/x", Value::Null, "main"));
            }
            assert_eq!(
                body.unwrap()["variables"],
                json!({"id": "PR_kwDOAAABc84AAAAB"})
            );
            ok(json!({"data": null, "errors": [{"type": "FORBIDDEN", "message": "no"}]}))
        },
    );
    assert_eq!((r.sent.len(), r.end.unwrap().status), (2, 422));
}

#[test]
fn the_question_of_a_push() {
    let say = |status, body: &str| {
        api::ancestor_answer(Reply {
            status,
            body: body.as_bytes(),
            ..Reply::default()
        })
    };
    for (s, want) in [
        ("ahead", true),
        ("identical", true),
        ("behind", false),
        ("diverged", false),
    ] {
        assert_eq!(
            say(200, &json!({"status": s, "ahead_by": 1}).to_string()),
            Ok(want)
        );
    }
    assert_eq!((say(404, ""), say(422, "")), (Ok(false), Ok(false)));
    assert!(
        say(200, "{}").is_err()
            && say(200, "x").is_err()
            && say(500, "").is_err()
            && say(403, "").is_err()
    );
}

#[test]
fn the_kinds_of_objects_a_push_builds_on() {
    let auth = forge("", "")
        .authorize_git("org/app", Service::ReceivePack)
        .unwrap();
    let names = [Oid::of("blob", b"a"), Oid::of("tree", b"")];
    let r = api::kinds_request(&auth, &names);
    assert_eq!((r.method, r.target.as_str()), ("POST", "/graphql"));
    let b = r.body.unwrap();
    assert_eq!(b["variables"], json!({"owner": "org", "name": "app"}));
    let q = b["query"].as_str().unwrap();
    assert!(
        q.contains(&format!("o1: object(oid:\"{}\"){{ __typename }}", names[1])),
        "{q}"
    );
    let say = |status, v: Value| {
        api::kinds_answer(
            Reply {
                status,
                body: v.to_string().as_bytes(),
                ..Reply::default()
            },
            2,
        )
    };
    let data = |o: Value| json!({"data": {"repository": o}});
    let two = |a: Value, b: Value| data(json!({"o0": a, "o1": b}));
    let t = |k: &str| json!({"__typename": k});
    assert_eq!(
        say(200, two(t("Blob"), t("Tree"))),
        Ok(vec![Some(Kind::Blob), Some(Kind::Tree)])
    );
    assert_eq!(
        say(200, two(t("Commit"), Value::Null)),
        Ok(vec![Some(Kind::Commit), None])
    );
    for (status, v) in [
        (200, data(json!({"o0": t("Blob")}))),
        (200, two(t("Blob"), t("Other"))),
        (200, data(Value::Null)),
        (200, json!({"errors": [{"message": "x"}]})),
        (502, json!({})),
    ] {
        assert!(say(status, v.clone()).is_err(), "{v}");
    }
}

#[test]
fn an_item_or_field_of_another_board_is_not_touched() {
    let f = forge("project:update_item", "");
    let run = |op: &str, item: &str, field: Option<&str>, parts: Value| {
        let mut fields = json!({"board": "orgs/org/projects/3", "item_id": item});
        if let Some(field) = field {
            fields["field_id"] = json!(field);
            fields["value"] = json!({"text": "x"});
        }
        let r = named(&f, op, fields, move |_, b| {
            let q = b.unwrap()["query"].as_str().unwrap();
            if q.contains("projectV2(number") {
                return ok(json!({"data": {"owner": {"projectV2": {"id": "PVT_1"}}}}));
            }
            if q.starts_with("mutation") {
                ok(json!({"data": {}}))
            } else {
                ok(json!({"data": parts}))
            }
        });
        (r.sent.len(), r.kind().to_string())
    };
    let on = |b: &str| json!({"project": {"id": b}});
    let refused = (2, "not_on_board".to_string());
    let done = (3, "answered".to_string());
    let update = |parts| run("project.update_item", "I", Some("F"), parts);
    assert_eq!(
        update(json!({"item": on("PVT_1"), "field": on("PVT_1")})),
        done
    );
    assert_eq!(
        update(json!({"item": on("PVT_2"), "field": on("PVT_1")})),
        refused
    );
    assert_eq!(
        update(json!({"item": on("PVT_1"), "field": on("PVT_2")})),
        refused
    );
    // an id of something else, or of nothing
    assert_eq!(update(json!({"item": {}, "field": on("PVT_1")})), refused);
    assert_eq!(update(json!({"item": on("PVT_1"), "field": null})), refused);
    assert_eq!(update(Value::Null), refused);
    for op in ["project.archive", "project.unarchive"] {
        assert_eq!(run(op, "I", None, json!({"item": on("PVT_1")})), done);
        assert_eq!(run(op, "I", None, json!({"item": on("PVT_2")})), refused);
    }
}

#[test]
fn a_head_never_names_a_fork() {
    let y = "permissions: {allow: [pr:create]}\nrepos: [{name: org/app, mode: read-write, push: ['*'], bases: [main]}]";
    let f = Forge::new(&serde_yaml_ng::from_str::<ForgeDoc>(y).unwrap()).unwrap();
    let head = |h: &str| {
        let r = http(
            &f,
            "POST",
            "/repos/org/app/pulls",
            json!({"title": "t", "head": h, "base": "main"}),
            |_, _| Canned(201, None, "{}".into()),
        );
        let sent = r.sent.first().map(|s| {
            s.body.clone().unwrap()["head"]
                .as_str()
                .unwrap()
                .to_string()
        });
        (r.kind().to_string(), sent)
    };
    for (h, sent) in [("x", "x"), ("org:x", "x"), ("ORG:me/x", "me/x")] {
        assert_eq!(head(h), ("answered".into(), Some(sent.into())), "{h}");
    }
    for h in [
        "evil:x",
        "org:evil:x",
        "org:evil:app:x",
        "org:org:x",
        ":x",
        "org:",
        "",
        "me/../main",
        "x\ny",
        "a b",
        "org:x:",
    ] {
        assert_eq!(head(h), ("head_not_allowed".into(), None), "{h:?}");
    }
}

#[test]
fn a_reply_that_cannot_be_read_is_no_answer() {
    let f = forge(
        "issue:read, repo:read, ci:read, issue:comment, project:read",
        "",
    );
    let list = json!([issue(1, false), issue(2, true)]).to_string();
    let deep = format!(
        "[{{\"pull_request\":{{}},\"x\":{}{}}}]",
        "[".repeat(200),
        "]".repeat(200)
    );
    for body in [
        &list[..list.len() - 1],
        &deep,
        "",
        "<html>",
        "{\"temp_clone_token\":\"AAAB\"",
    ] {
        for t in ["/repos/org/app/issues", "/repos/org/app"] {
            let r = http(&f, "GET", t, Value::Null, |_, _| {
                Canned(200, None, body.into())
            });
            assert_eq!(r.kind(), "upstream_reply", "{t} {body}");
        }
    }
    let r = named(
        &f,
        "project.list",
        json!({"board": "orgs/org/projects/3"}),
        |_, _| Canned(200, None, "{\"data\":".into()),
    );
    assert_eq!(r.kind(), "upstream_reply");
    // what has nothing to say may be empty, and a log is a text
    let f = forge("ci:rerun, ci:read", "");
    let r = http(
        &f,
        "POST",
        "/repos/org/app/actions/runs/1/cancel",
        Value::Null,
        |_, _| Canned(202, None, String::new()),
    );
    assert_eq!(r.end.unwrap().status, 202);
    let r = http(
        &f,
        "GET",
        "/repos/org/app/actions/jobs/1/logs",
        Value::Null,
        |_, _| Canned(200, None, "{ not json".into()),
    );
    assert_eq!(r.end.unwrap().body, b"{ not json");
}

#[test]
fn a_reply_about_something_else_decides_nothing() {
    let own = json!({"full_name": "org/app"});
    let mut other = pull("me/x", own, "main");
    other["number"] = json!(8);
    let f = forge(
        "pr:merge, pr:create, project:add_item, issue:read, pr:read, release:create",
        "",
    );
    let say = |v: Value| move |_: &str, _: Option<&Value>| ok(v.clone());
    let r = http(
        &f,
        "PUT",
        "/repos/org/app/pulls/7/merge",
        json!({}),
        say(other.clone()),
    );
    assert_eq!((r.sent.len(), r.kind()), (1, "upstream_reply"));
    for op in ["pr.ready", "pr.draft"] {
        let r = named(
            &f,
            op,
            json!({"repo": "org/app", "number": 7}),
            say(other.clone()),
        );
        assert_eq!((r.sent.len(), r.kind()), (1, "upstream_reply"), "{op}");
    }
    let add = json!({"board": "orgs/org/projects/3", "repo": "org/app", "number": 7});
    let r = named(&f, "project.add_item", add, say(issue(9, false)));
    assert_eq!((r.sent.len(), r.kind()), (1, "upstream_reply"));
    for tag in ["refs/tags/v1.1", "refs/heads/v1", ""] {
        let r = http(
            &f,
            "POST",
            "/repos/org/app/releases",
            json!({"tag_name": "v1"}),
            say(json!({"ref": tag})),
        );
        assert_eq!((r.sent.len(), r.kind()), (1, "no_tag"), "{tag}");
    }
}

#[test]
fn only_what_may_be_read_goes_on_a_board() {
    let add = |allow: &str, is_pull| {
        let f = forge(&format!("project:add_item, {allow}"), "");
        let r = named(
            &f,
            "project.add_item",
            json!({"board": "orgs/org/projects/3", "repo": "org/app", "number": 7}),
            move |what, _| {
                if what.starts_with("GET") {
                    ok(issue(7, is_pull))
                } else {
                    ok(json!({"data": {"owner": {"projectV2": {"id": "P"}}}}))
                }
            },
        );
        (r.sent.len(), r.kind().to_string())
    };
    let (done, refused) = (
        (3, "answered".to_string()),
        (1, "not_permitted".to_string()),
    );
    assert_eq!(
        (add("issue:read", false), add("issue:read", true)),
        (done.clone(), refused.clone())
    );
    assert_eq!(
        (add("pr:read", false), add("pr:read", true)),
        (refused, done)
    );
    assert_eq!(add("repo:read", false), (0, "not_permitted".into()));
}

#[test]
fn a_comment_of_nobody_is_not_the_persons() {
    let f = forge("issue:comment_update, pr:comment_update", "");
    for (author, me) in [("", ""), ("me", ""), ("", "me")] {
        let r = http(
            &f,
            "PATCH",
            "/repos/org/app/issues/comments/5",
            json!({"body": "x"}),
            move |what, _| match what {
                "GET /user" => ok(json!({"login": me})),
                _ => ok(
                    json!({"user": {"login": author}, "issue_url": "https://api.github.com/repos/org/app/issues/7"}),
                ),
            },
        );
        assert_eq!(
            (r.sent.len(), r.kind()),
            (2, "not_own_comment"),
            "{author:?} {me:?}"
        );
    }
}

#[test]
fn latest_moves_only_with_publish() {
    let edit = |allow: &str| {
        let f = forge(allow, "");
        let r = http(
            &f,
            "PATCH",
            "/repos/org/app/releases/9",
            json!({"make_latest": "true"}),
            |_, _| ok(json!({"id": 9, "draft": false, "tag_name": "v1"})),
        );
        (r.sent.len(), r.kind().to_string())
    };
    assert_eq!(edit("release:create"), (0, "not_permitted".into()));
    assert_eq!(
        edit("release:create, release:publish"),
        (2, "answered".into())
    );
}

fn sub(repo: &str, number: u64) -> Value {
    json!({"number": number, "id": number * 1000, "title": "t", "repository_url": format!("https://api.github.com/repos/{repo}")})
}

#[test]
fn sub_issues_of_other_repositories_are_counted_and_not_shown() {
    let f = forge("issue:read", "");
    let list = |v: Value, next: Option<&str>| {
        let next = next.map(str::to_string);
        http(
            &f,
            "GET",
            "/repos/org/app/issues/5/sub_issues",
            Value::Null,
            move |_, _| Canned(200, next.clone(), v.to_string()),
        )
    };
    assert_eq!(list(json!([]), None).json(), json!([]));
    let next = "<https://api.github.com/repositories/1/issues/5/sub_issues?page=2>; rel=\"next\"";
    let r = list(
        json!([sub("org/app", 6), sub("other/secret", 7), {"number": 8}, sub("ORG/docs", 9)]),
        Some(next),
    );
    let v = r.json();
    assert_eq!(
        (&v[0]["number"], &v[1], &v[2], &v[3]["number"]),
        (
            &json!(6),
            &json!({"hidden": true}),
            &json!({"hidden": true}),
            &json!(9)
        )
    );
    assert_eq!(
        r.end.unwrap().next.unwrap(),
        "/repos/org/app/issues/5/sub_issues?page=2"
    );
    let parent = |v: Value| {
        http(
            &f,
            "GET",
            "/repos/org/app/issues/5/parent",
            Value::Null,
            move |_, _| ok(v.clone()),
        )
        .kind()
        .to_string()
    };
    assert_eq!(parent(sub("org/docs", 1)), "answered");
    assert_eq!(parent(sub("other/secret", 1)), "repo_not_in_rules");
    assert_eq!(parent(json!({"number": 1})), "repo_not_in_rules");
    assert_eq!(
        http(
            &forge("pr:read", ""),
            "GET",
            "/repos/org/app/issues/5/sub_issues",
            Value::Null,
            |_, _| ok(json!([]))
        )
        .kind(),
        "not_permitted"
    );
}

#[test]
fn a_sub_issue_is_linked_by_its_number_and_both_repositories_permit_it() {
    let f = forge("issue:update", "");
    let say = |what: &str, b: Option<&Value>| match what {
        "GET /repos/org/app/issues/5" => ok(issue(5, false)),
        "GET /repos/org/app/issues/6" => ok(json!({"number": 6, "id": 6000})),
        "GET /repos/org/app/issues/7" => ok(json!({"number": 7, "id": 7000, "pull_request": {}})),
        "GET /repos/org/app/issues/8" => ok(json!({"number": 9, "id": 9000})),
        w @ ("POST /repos/org/app/issues/5/sub_issues"
        | "DELETE /repos/org/app/issues/5/sub_issue") => {
            assert_eq!(b.unwrap(), &json!({"sub_issue_id": 6000}), "{w}");
            ok(issue(5, false))
        }
        w => panic!("{w}"),
    };
    for (op, last) in [
        (
            "issue.sub_issue_add",
            "POST /repos/org/app/issues/5/sub_issues",
        ),
        (
            "issue.sub_issue_remove",
            "DELETE /repos/org/app/issues/5/sub_issue",
        ),
    ] {
        let run = |fields| named(&f, op, fields, say);
        let r = run(json!({"repo": "org/app", "number": 5, "child": 6}));
        assert_eq!(
            (r.kind(), r.asked().last().unwrap().as_str()),
            ("answered", last)
        );
        for (fields, sent, kind) in [
            (
                json!({"repo": "org/app", "number": 5, "child": 7}),
                2,
                "bad_request",
            ),
            (
                json!({"repo": "org/app", "number": 7, "child": 6}),
                1,
                "bad_request",
            ),
            (
                json!({"repo": "org/app", "number": 5, "child": 8}),
                2,
                "upstream_reply",
            ),
            // read-only, and not in the rules
            (
                json!({"repo": "org/app", "number": 5, "child": 6, "child_repo": "org/docs"}),
                0,
                "not_permitted",
            ),
            (
                json!({"repo": "org/app", "number": 5, "child": 6, "child_repo": "other/x"}),
                0,
                "repo_not_in_rules",
            ),
            (json!({"repo": "org/app", "number": 5}), 0, "bad_request"),
            (
                json!({"repo": "org/app", "number": 5, "child": 6, "sub_issue_id": 1}),
                0,
                "bad_request",
            ),
        ] {
            let r = run(fields.clone());
            assert_eq!((r.sent.len(), r.kind()), (sent, kind), "{fields}");
        }
    }
    // the forge's own way names the issue by an id that nothing tells the repository of
    let r = http(
        &f,
        "POST",
        "/repos/org/app/issues/5/sub_issues",
        json!({"sub_issue_id": 1}),
        |_, _| panic!(),
    );
    assert_eq!(r.kind(), "no_operation");
}

#[test]
fn a_link_that_is_there_already_is_no_change() {
    let f = forge("issue:update", "");
    let add = |parent: Value| {
        let r = named(
            &f,
            "issue.sub_issue_add",
            json!({"repo": "org/app", "number": 5, "child": 6}),
            move |what, _| {
                match what {
                "GET /repos/org/app/issues/5" => ok(issue(5, false)),
                "GET /repos/org/app/issues/6" => {
                    ok(json!({"number": 6, "id": 6000, "parent_issue_url": parent}))
                }
                _ => Canned(
                    422,
                    None,
                    json!({"message": "Validation Failed", "errors": [{"resource": "Issue", "code": "custom", "field": "sub_issue_id", "message": "Sub issue may only have one parent"}], "status": "422"}).to_string(),
                ),
            }
            },
        );
        (r.sent.len(), r.json())
    };
    let at = |repo: &str, n: u64| json!(format!("https://api.github.com/repos/{repo}/issues/{n}"));
    assert_eq!(add(at("Org/App", 5)), (2, json!({"changed": false})));
    for other in [Value::Null, at("org/app", 15), at("my-org/app", 5)] {
        let (sent, says) = add(other);
        assert_eq!((sent, &says["message"]), (3, &json!("Validation Failed")));
    }
}

#[test]
fn a_review_says_things_of_lines() {
    let f = forge("pr:review", "");
    let review = |comments: Value| {
        named(
            &f,
            "pr.review",
            json!({"repo": "org/app", "number": 7, "event": "COMMENT", "body": "b", "comments": comments}),
            |what, _| {
                assert_eq!(what, "POST /repos/org/app/pulls/7/reviews");
                ok(json!({"id": 80}))
            },
        )
    };
    let sent = |comments: Value| {
        let r = review(comments);
        assert_eq!(r.kind(), "answered");
        r.sent[0].body.as_ref().unwrap().get("comments").cloned()
    };
    let one = json!({"path": "src/a.rs", "line": 40, "body": "x"});
    let more =
        json!({"path": "src/a.rs", "start_line": 38, "line": 40, "side": "RIGHT", "body": "x"});
    assert_eq!(sent(json!([one, more])), Some(json!([one, more])));
    // the forge takes neither an empty list, nor null, nor a range of one line
    assert_eq!(sent(json!([])), None);
    for start in [Value::Null, json!(40)] {
        let mut n = one.clone();
        n["start_line"] = start;
        assert_eq!(sent(json!([n])), Some(json!([one])));
    }
    for bad in [
        json!({"path": "a", "line": 1}),
        json!({"path": "a", "line": 0, "body": "x"}),
        json!({"path": "a", "line": "1", "body": "x"}),
        json!({"path": "a", "line": 1, "body": "x", "side": "left"}),
        json!({"path": "a", "line": 1, "body": "x", "in_reply_to": 5}),
        json!("a:1:x"),
    ] {
        let r = review(json!([one, bad]));
        assert_eq!((r.sent.len(), r.kind()), (0, "bad_request"), "{bad}");
    }
    let many = Value::from(vec![one; 101]);
    assert_eq!(review(many).kind(), "bad_request");
}

#[test]
fn an_answer_goes_to_the_start_of_its_conversation() {
    let f = forge("pr:comment", "");
    let reply = |comment: Value| {
        named(
            &f,
            "pr.reply",
            json!({"repo": "org/app", "number": 7, "id": 2452, "body": "done"}),
            move |what, _| match what {
                "GET /repos/org/app/pulls/comments/2452" => ok(comment.clone()),
                _ => ok(json!({"id": 9})),
            },
        )
    };
    let on = |n: u64, more: Value| json!({"id": 2452, "pull_request_url": format!("https://api.github.com/repos/org/app/pulls/{n}"), "in_reply_to_id": more});
    for (first, goes_to) in [(Value::Null, 2452), (json!(2451), 2451)] {
        let r = reply(on(7, first));
        let want = format!("POST /repos/org/app/pulls/7/comments/{goes_to}/replies");
        assert_eq!((r.kind(), &r.asked()[1]), ("answered", &want));
    }
    for elsewhere in [on(17, Value::Null), on(8, json!(2451)), json!({"id": 2452})] {
        let r = reply(elsewhere);
        assert_eq!((r.sent.len(), r.kind()), (1, "not_on_pull"));
    }
}

#[test]
fn only_the_persons_own_comments_of_lines_change() {
    let f = forge("pr:comment_update, pr:comment_delete", "");
    let path = "/repos/org/app/pulls/comments/5";
    for (method, body) in [("PATCH", json!({"body": "x"})), ("DELETE", Value::Null)] {
        for (author, kind, sent) in [("me", "answered", 3), ("you", "not_own_comment", 2)] {
            let r = http(&f, method, path, body.clone(), |what, _| match what {
                "GET /repos/org/app/pulls/comments/5" => ok(
                    json!({"id": 5, "user": {"login": author}, "pull_request_url": "https://api.github.com/repos/org/app/pulls/7"}),
                ),
                "GET /user" => ok(json!({"login": "me"})),
                _ => ok(json!({"id": 5})),
            });
            assert_eq!((r.kind(), r.sent.len()), (kind, sent), "{method} {author}");
        }
        let issues = forge("issue:comment_update, issue:comment_delete", "");
        let r = http(&issues, method, path, body, unasked);
        assert_eq!(r.kind(), "not_permitted");
    }
}

#[test]
fn runs_are_found_by_the_name_of_a_branch_or_tag() {
    let f = forge("ci:read", "");
    let runs = |fields: Value, commit: Canned| {
        let commit = std::cell::RefCell::new(Some(commit));
        named(&f, "ci.runs", fields, |what, _| {
            if what.contains("/commits/") {
                return commit.borrow_mut().take().unwrap();
            }
            ok(json!({"total_count": 0, "workflow_runs": []}))
        })
    };
    let r = runs(
        json!({"repo": "org/app", "ref": "me/x", "per_page": 5}),
        Canned(200, None, SHA.into()),
    );
    assert_eq!(
        r.asked(),
        [
            "GET /repos/org/app/commits/me%2Fx".to_string(),
            format!("GET /repos/org/app/actions/runs?per_page=5&head_sha={SHA}")
        ]
    );
    // the whole commit can be larger than any reply that is read
    assert_eq!(r.sent[0].accept, "application/vnd.github.sha");
    assert_eq!(r.sent[1].accept, "application/vnd.github+json");
    // a commit needs no question
    let r = runs(json!({"repo": "org/app", "ref": SHA}), Canned::default());
    assert_eq!(
        r.asked(),
        [format!("GET /repos/org/app/actions/runs?head_sha={SHA}")]
    );
    let none = json!({"message": "No commit found for SHA: v9", "status": "422"}).to_string();
    let r = runs(
        json!({"repo": "org/app", "ref": "v9"}),
        Canned(422, None, none),
    );
    assert_eq!((r.sent.len(), r.kind()), (1, "no_ref"));
    assert!(r.end.unwrap_err().message.contains("v9 in org/app"));
    let r = runs(
        json!({"repo": "org/app", "ref": "v9"}),
        Canned(200, None, "{}".into()),
    );
    assert_eq!((r.sent.len(), r.kind()), (1, "upstream_reply"));
    for bad in [
        json!({"repo": "org/app", "ref": "main/status"}),
        json!({"repo": "org/app", "ref": "../x"}),
        json!({"repo": "org/app", "ref": "me/x", "head_sha": SHA}),
        json!({"repo": "org/app", "ref": "me/x", "branch": "me/x"}),
    ] {
        let r = runs(bad, Canned::default());
        assert_eq!((r.sent.len(), r.kind()), (0, "bad_request"));
    }
}

#[test]
fn archived_items_come_only_when_asked_for() {
    let f = forge("project:read", "");
    let list = |archived: Option<&str>| {
        let mut fields = json!({"board": "orgs/org/projects/3"});
        if let Some(a) = archived {
            fields["archived"] = a.into();
        }
        named(&f, "project.list", fields, |_, _| {
            ok(json!({"data": {"owner": {"projectV2": {"id": "PVT_1"}}, "node": {}}}))
        })
    };
    let query = |r: &Ran| r.sent[1].body.as_ref().unwrap()["query"].to_string();
    let live = list(None);
    assert!(!query(&live).to_lowercase().contains("archived"));
    for (mode, states) in [
        ("only", json!(["ARCHIVED"])),
        ("include", json!(["ARCHIVED", "NOT_ARCHIVED"])),
    ] {
        let r = list(Some(mode));
        let q = query(&r);
        for part in [
            "$archived:[ProjectV2ItemArchivedState!])",
            "archivedStates:$archived)",
            "isArchived",
        ] {
            assert!(q.contains(part), "{part} {q}");
        }
        assert_eq!(
            r.sent[1].body.as_ref().unwrap()["variables"]["archived"],
            states
        );
    }
    assert_eq!(list(Some("yes")).kind(), "bad_request");
}

const TODO: &str = "Intro\n\n## One\n- [ ] build it\n- [x] test it\n\n## Two\n- [ ] build it\n";

#[test]
fn a_box_is_ticked_and_nothing_else_changes() {
    let run = |allow: &str, is_pull: bool, fields: Value| {
        let mut all = json!({"repo": "org/app", "number": 5});
        all.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let op = if fields.get("checked").or(fields.get("task_id")).is_some() {
            "issue.check"
        } else {
            "issue.tasks"
        };
        named(&forge(allow, ""), op, all, move |what, _| match what {
            "GET /repos/org/app/issues/5" => {
                let mut v = issue(5, is_pull);
                v["body"] = TODO.into();
                ok(v)
            }
            "GET /repos/org/app/issues/comments/1" => ok(
                json!({"issue_url": "https://api.github.com/repos/org/app/issues/5", "body": TODO}),
            ),
            "GET /repos/org/app/issues/comments/2" => ok(
                json!({"issue_url": "https://api.github.com/repos/org/app/issues/6", "body": TODO}),
            ),
            w if w.starts_with("PATCH ") => {
                ok(json!({"number": 5, "body": "the whole text again"}))
            }
            w => panic!("{w}"),
        })
    };
    let r = run("issue:read", false, json!({}));
    let tasks = r.json()["tasks"].clone();
    assert_eq!(tasks.as_array().unwrap().len(), 3);
    assert_eq!(
        (
            &tasks[1]["text"],
            &tasks[1]["checked"],
            &tasks[2]["heading"]
        ),
        (&json!("test it"), &json!(true), &json!("Two"))
    );
    let third = tasks[2]["id"].clone();

    let r = run("issue:check", false, json!({"task_id": third}));
    assert_eq!(
        r.sent[1].body.as_ref().unwrap(),
        &json!({"body": TODO.replace("Two\n- [ ]", "Two\n- [x]")})
    );
    assert_eq!(
        (&r.json()["changed"], &r.json()["task"]["checked"]),
        (&json!(true), &json!(true))
    );
    let r = run(
        "issue:check",
        false,
        json!({"checked": true, "match": "build", "under": "one", "comment_id": 1}),
    );
    assert_eq!(r.asked()[2], "PATCH /repos/org/app/issues/comments/1");
    assert_eq!(
        r.sent[2].body.as_ref().unwrap(),
        &json!({"body": TODO.replace("One\n- [ ]", "One\n- [x]")})
    );
    // as it is already: nothing is written
    let r = run(
        "issue:check",
        false,
        json!({"checked": true, "match": "test"}),
    );
    assert_eq!((r.sent.len(), &r.json()["changed"]), (1, &json!(false)));
    let r = run(
        "issue:check",
        false,
        json!({"checked": true, "match": "build"}),
    );
    let why = r.end.as_ref().unwrap_err().message.clone();
    assert!(
        r.kind() == "bad_request"
            && why.contains("2 items")
            && why.contains(third.as_str().unwrap()),
        "{why}"
    );
    for (allow, is_pull, fields, sent, kind) in [
        (
            "issue:check",
            false,
            json!({"checked": true, "match": "deploy"}),
            1,
            "bad_request",
        ),
        (
            "issue:check",
            false,
            json!({"checked": true}),
            0,
            "bad_request",
        ),
        (
            "issue:check",
            false,
            json!({"checked": true, "match": "test", "comment_id": 2}),
            2,
            "bad_request",
        ),
        (
            "issue:check",
            true,
            json!({"checked": false, "match": "test"}),
            1,
            "not_permitted",
        ),
        (
            "pr:check",
            true,
            json!({"checked": false, "match": "test"}),
            2,
            "answered",
        ),
        (
            "pr:check",
            false,
            json!({"checked": false, "match": "test"}),
            1,
            "not_permitted",
        ),
        (
            "issue:read, issue:update",
            false,
            json!({"checked": false, "match": "test"}),
            0,
            "not_permitted",
        ),
        ("issue:read", true, json!({}), 1, "not_permitted"),
        ("issue:check", false, json!({}), 0, "not_permitted"),
    ] {
        let r = run(allow, is_pull, fields.clone());
        assert_eq!(
            (r.sent.len(), r.kind()),
            (sent, kind),
            "{allow} {is_pull} {fields}"
        );
    }
}

#[test]
fn a_conversation_is_settled_only_on_the_pull_request_that_was_named() {
    let f = forge("pr:read, pr:resolve", "");
    let r = named(
        &f,
        "pr.threads",
        json!({"repo": "org/app", "number": 5, "after": "c"}),
        |_, _| ok(json!({"data": {"repository": {"pullRequest": {"number": 5}}}})),
    );
    let sent = r.sent[0].body.as_ref().unwrap();
    assert_eq!(
        sent["variables"],
        json!({"owner": "org", "name": "app", "number": 5, "first": 50, "after": "c"})
    );
    assert!(sent["query"].to_string().contains("followRenames:false"));
    assert_eq!((r.sent.len(), r.kind()), (1, "answered"));
    let gone = json!({"data": {"repository": null}, "errors": [{"type": "NOT_FOUND", "message": "Could not resolve to a Repository"}]});
    let other = json!({"data": {"repository": {"pullRequest": {"number": 6}}}});
    let mut both = other.clone();
    both["errors"] = gone["errors"].clone();
    for (says, kind) in [
        (gone, "answered"),
        (other, "upstream_reply"),
        (both, "upstream_reply"),
        (json!({"data": {}}), "upstream_reply"),
    ] {
        let fields = json!({"repo": "org/app", "number": 5});
        let r = named(&f, "pr.threads", fields, |_, _| ok(says.clone()));
        assert_eq!(r.kind(), kind, "{says}");
        assert!(kind != "answered" || r.end.unwrap().status == 422);
    }
    let run = |op: &str, at: Value| {
        let r = named(
            &f,
            op,
            json!({"repo": "org/app", "number": 5, "thread_id": "T"}),
            move |_, b| {
                let b = b.unwrap();
                assert_eq!(b["variables"], json!({"thread": "T"}));
                ok(
                    json!({"data": {"node": if b["query"].as_str().unwrap().starts_with("mutation") { Value::Null } else { at.clone() }}}),
                )
            },
        );
        (
            r.sent.len(),
            r.kind().to_string(),
            r.sent.last().unwrap().body.as_ref().unwrap()["query"].to_string(),
        )
    };
    let on = |repo: &str, n: u64| json!({"pullRequest": {"number": n, "repository": {"nameWithOwner": repo}}});
    for (op, says) in [
        ("pr.resolve", "{ resolveReviewThread"),
        ("pr.unresolve", "{ unresolveReviewThread"),
    ] {
        let (n, kind, query) = run(op, on("Org/App", 5));
        assert!(
            n == 2 && kind == "answered" && query.contains(says),
            "{query}"
        );
        for at in [on("org/app", 6), on("org/docs", 5), json!({}), Value::Null] {
            assert_eq!(
                (run(op, at.clone()).0, run(op, at.clone()).1.as_str()),
                (1, "not_on_pull"),
                "{at}"
            );
        }
    }
    let r = named(
        &forge("pr:read", ""),
        "pr.resolve",
        json!({"repo": "org/app", "number": 5, "thread_id": "T"}),
        |_, _| panic!(),
    );
    assert_eq!(r.kind(), "not_permitted");
}

/// A merge with `delete_branch`; `edit` changes the usual replies, by what is asked.
fn merge_and_delete(rules: &str, edit: impl Fn(&str, &mut Canned)) -> (usize, String, Value) {
    let y = format!(
        "permissions: {{allow: [pr:merge]}}\nrepos: [{{name: org/app, mode: read-write, {rules}}}]"
    );
    let f = Forge::new(&serde_yaml_ng::from_str::<ForgeDoc>(&y).unwrap()).unwrap();
    let r = http(
        &f,
        "PUT",
        "/repos/org/app/pulls/7/merge",
        json!({"delete_branch": true}),
        |what, b| {
            let (kind, mut c) = match what {
                "GET /repos/org/app/pulls/7" => {
                    let own = json!({"full_name": "org/app"});
                    ("pull", ok(pull("me/x", own, "main")))
                }
                "PUT /repos/org/app/pulls/7/merge" => {
                    assert_eq!(b.unwrap(), &json!({"sha": SHA}));
                    (
                        "merge",
                        ok(
                            json!({"sha": SHA, "merged": true, "message": "Pull Request successfully merged"}),
                        ),
                    )
                }
                w if w.starts_with("GET /repos/org/app/branches/") => (
                    "branch",
                    ok(json!({"name": "me/x", "commit": {"sha": SHA}, "protected": false})),
                ),
                "DELETE /repos/org/app/git/refs/heads/me%2Fx" => {
                    ("delete", Canned(204, None, String::new()))
                }
                w => panic!("{w}"),
            };
            edit(kind, &mut c);
            c
        },
    );
    // from the merge on nobody may be told that nothing was done
    let after: Vec<bool> = (0..r.sent.len()).map(|i| i > 0).collect();
    assert_eq!(r.writing, after);
    if r.sent.len() > 2 {
        assert_eq!(r.asked()[2], "GET /repos/org/app/branches/me%2Fx");
    }
    let deleted = match &r.end {
        Ok(_) => r.json()["branch_deleted"].clone(),
        Err(_) => Value::Null,
    };
    (r.sent.len(), r.kind().to_string(), deleted)
}

fn set(c: &mut Canned, at: &str, to: Value) {
    let mut v: Value = serde_json::from_str(&c.2).unwrap();
    *v.pointer_mut(at).unwrap() = to;
    c.2 = v.to_string();
}

#[test]
fn a_merge_deletes_the_branch_it_merged_and_only_that() {
    let may = "push: ['me/*'], bases: [main], delete_merged_branch: true";
    let done = |n, d: bool| (n, "answered".to_string(), json!(d));
    let edited = |which: &'static str, change: &dyn Fn(&mut Canned)| {
        merge_and_delete(may, |kind, c| {
            if kind == which {
                change(c);
            }
        })
    };
    assert_eq!(edited("", &|_| ()), done(4, true));
    // the merge stays made whatever becomes of the branch
    assert_eq!(edited("delete", &|c| c.0 = 403), done(4, false));
    let gone = |c: &mut Canned| *c = Canned(404, None, "{}".into());
    assert_eq!(edited("branch", &gone), done(3, true));
    // all of it has to be said: another commit, another branch, a failure, a protected one
    let other = json!("1".repeat(40));
    assert_eq!(
        edited("branch", &|c| set(c, "/commit/sha", other.clone())),
        done(3, false)
    );
    for name in ["me/y", "x", "main"] {
        assert_eq!(
            edited("branch", &|c| set(c, "/name", name.into())),
            done(3, false)
        );
    }
    for protected in [json!(true), Value::Null] {
        assert_eq!(
            edited("branch", &|c| set(c, "/protected", protected.clone())),
            done(3, false)
        );
    }
    for status in [203, 301, 500] {
        assert_eq!(edited("branch", &|c| c.0 = status), done(3, false));
    }
    // without a merge nothing is deleted
    for merged in [json!(false), Value::Null, json!("true")] {
        assert_eq!(
            edited("merge", &|c| set(c, "/merged", merged.clone())),
            done(2, false)
        );
    }
    let no = |n, k: &str| (n, k.to_string(), Value::Null);
    assert_eq!(
        merge_and_delete("push: ['me/*']", |_, _| ()),
        no(0, "not_permitted")
    );
}

/// Nothing is merged when the branch has to stay.
#[test]
fn a_branch_others_build_on_is_not_deleted_with_a_merge() {
    let refused = (1, "head_not_allowed".to_string(), Value::Null);
    let run = |rules: &str, head: &str, base: &str, more: &[(&str, Value)]| {
        let rules = format!("{rules}, delete_merged_branch: true, merge_any_head: true");
        merge_and_delete(&rules, |kind, c| {
            if kind == "pull" {
                set(c, "/head/ref", head.into());
                set(c, "/base/ref", base.into());
                more.iter().for_each(|(at, to)| set(c, at, to.clone()));
            }
        })
    };
    let any = "push: ['*']";
    let named = "push: ['*'], bases: [main, develop, 'release/*']";
    for (rules, head, base) in [
        (named, "develop", "main"),
        (named, "release/2", "main"),
        // the default branch, into another one
        (any, "main", "me/x"),
        // the one merged into
        (any, "me/x", "me/x"),
        // no name of a branch
        (any, "me/a..b", "main"),
        ("push: ['you/*']", "me/x", "main"),
    ] {
        assert_eq!(run(rules, head, base, &[]), refused, "{rules} {head}");
    }
    let fork = [("/head/repo/full_name", json!("evil/app"))];
    assert_eq!(run(any, "me/x", "main", &fork), refused);
    let unsaid = [("/base/repo/default_branch", Value::Null)];
    assert_eq!(run(any, "me/x", "main", &unsaid).1, "upstream_reply");
    // a list that takes any branch names none
    for rules in [any, "push: ['*'], bases: ['*']", named] {
        assert_eq!(run(rules, "me/x", "main", &[]).0, 4, "{rules}");
    }
}

#[test]
fn each_request_names_the_owner_it_is_about() {
    let y = "permissions: {allow: [project:add_item, project:update_item, issue:read, issue:update, issue:comment_update, pr:comment_update, pr:create, ci:read]}\nrepos: [{name: org/app, mode: read-write}, {name: me/tool, mode: read-write}]\nboards: [{name: orgs/org/projects/3}, {name: users/me/projects/4}]";
    let f = Forge::new(&serde_yaml_ng::from_str::<ForgeDoc>(y).unwrap()).unwrap();
    let owners = |r: &Ran| r.sent.iter().map(|s| s.owner.clone()).collect::<Vec<_>>();
    let board = |what: &str, b: Option<&Value>| {
        let q = b.map_or("", |b| b["query"].as_str().unwrap());
        let on = json!({"project": {"id": "P"}});
        if what.starts_with("GET") {
            ok(json!({"number": 5, "id": 5, "node_id": "I"}))
        } else if q.contains("projectV2(number") {
            ok(json!({"data": {"owner": {"projectV2": {"id": "P"}}}}))
        } else if q.starts_with("mutation") {
            ok(json!({"errors": [{"type": "NOT_FOUND", "message": "no"}]}))
        } else {
            ok(json!({"data": {"item": on, "field": on}}))
        }
    };
    let says = |r: &Ran| r.json()["message"].as_str().unwrap_or_default().to_string();
    // an issue of one owner on the board of another: the change goes with the board's
    let add = |repo: &str| {
        named(
            &f,
            "project.add_item",
            json!({"board": "users/me/projects/4", "repo": repo, "number": 5}),
            board,
        )
    };
    let r = add("org/app");
    assert_eq!(owners(&r), ["org", "me", "me"]);
    assert!(says(&r).contains("fine-grained token"), "{}", says(&r));
    let r = add("me/tool");
    assert_eq!((owners(&r), says(&r)), (vec!["me".into(); 3], "no".into()));
    let r = named(
        &f,
        "project.archive",
        json!({"board": "orgs/org/projects/3", "item_id": "I"}),
        board,
    );
    assert_eq!(owners(&r), ["org"; 3]);
    // who the credential for this repository is
    let r = http(
        &f,
        "PATCH",
        "/repos/me/tool/issues/comments/5",
        json!({"body": "x"}),
        |what, _| match what {
            "GET /user" => ok(json!({"login": "me"})),
            _ => ok(
                json!({"user": {"login": "me"}, "issue_url": "https://api.github.com/repos/me/tool/issues/7"}),
            ),
        },
    );
    assert_eq!(owners(&r), ["me"; 3]);
    let link = |child: &str| {
        named(
            &f,
            "issue.sub_issue_add",
            json!({"repo": "org/app", "number": 5, "child": 5, "child_repo": child}),
            |what, _| match what {
                w if w.starts_with("GET") => ok(json!({"number": 5, "id": 5})),
                _ => Canned(404, None, "{\"message\": \"Not Found\"}".into()),
            },
        )
    };
    let r = link("me/tool");
    assert_eq!(owners(&r), ["org", "me", "org"]);
    assert!(
        says(&r).starts_with("Not Found (sekimore-gw: ") && says(&r).contains("one owner"),
        "{}",
        says(&r)
    );
    assert_eq!(says(&link("org/app")), "Not Found");
}

#[test]
fn what_a_fine_grained_token_may_not_do_is_said_with_the_refusal() {
    let f = forge("ci:read, repo:read, project:read", "");
    let ask = |t: &str, status, body: &'static str| {
        let r = http(&f, "GET", t, Value::Null, move |_, _| {
            Canned(status, None, body.into())
        });
        let a = r.end.as_ref().unwrap();
        (a.status, String::from_utf8(a.body.clone()).unwrap())
    };
    let checks = "/repos/org/app/commits/main/check-runs";
    for (status, body) in [
        (403, "{\"message\":\"Resource not accessible\"}"),
        (404, "{}"),
        (403, ""),
    ] {
        let (s, text) = ask(checks, status, body);
        assert!(
            s == status && text.contains("fine-grained token") && text.contains("ci.runs"),
            "{text}"
        );
    }
    assert!(!ask(checks, 500, "{}").1.contains("fine-grained"));
    assert!(
        !ask("/repos/org/app/branches", 403, "{}")
            .1
            .contains("fine-grained")
    );
    for (board, hinted) in [
        ("users/me/projects/4", true),
        ("orgs/org/projects/3", false),
    ] {
        let r = named(&f, "project.list", json!({"board": board}), |_, _| {
            ok(json!({"data": {"owner": null}}))
        });
        assert_eq!(r.kind(), "board_not_found");
        assert_eq!(
            r.end.unwrap_err().message.contains("fine-grained token"),
            hinted,
            "{board}"
        );
    }
}

#[test]
fn the_parent_of_an_issue_is_named_only_where_it_may_be_read() {
    let f = forge("issue:read, issue:update, pr:read", "");
    let with = |repo: &str| {
        let mut v = issue(5, false);
        v["id"] = 50.into();
        v["parent_issue_url"] = format!("https://api.github.com/repos/{repo}/issues/1").into();
        v
    };
    let add = json!({"repo": "org/app", "number": 5, "child": 5});
    for (op, fields) in [
        ("issue.view", json!({"repo": "org/app", "number": 5})),
        (
            "issue.update",
            json!({"repo": "org/app", "number": 5, "title": "x"}),
        ),
        // it answers with the issue the other one was put under
        ("issue.sub_issue_add", add),
    ] {
        let view = |v: Value| named(&f, op, fields.clone(), move |_, _| ok(v.clone())).json();
        let seen = view(with("Org/Docs"));
        assert!(seen["parent_issue_url"].is_string() && seen.get("parent_hidden").is_none());
        for hidden in ["other/secret", "org/secret"] {
            let v = view(with(hidden));
            assert!(
                !v.to_string().contains("secret") && v["parent_hidden"] == true,
                "{op} {v}"
            );
        }
    }
    for op in ["issue.list", "issue.sub_issues"] {
        let mut fields = json!({"repo": "org/app"});
        if op == "issue.sub_issues" {
            fields["number"] = 5.into();
        }
        let v = named(&f, op, fields, |_, _| {
            let mut all = json!([with("other/secret"), with("org/app")]);
            for i in all.as_array_mut().unwrap() {
                i["repository_url"] = "https://api.github.com/repos/org/app".into();
            }
            ok(all)
        })
        .json();
        assert!(
            !v.to_string().contains("secret") && v[1]["parent_issue_url"].is_string(),
            "{op} {v}"
        );
    }
}

#[test]
fn a_secret_in_a_task_is_neither_shown_nor_guessed() {
    let token = "ghp_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2";
    let body = format!(
        "## In {token}\n- [ ] rotate {token}\n- [ ] rotate it\n- {CREDENTIAL}\n  - [ ] nested\n"
    );
    let run = |op: &str, more: Value| {
        let mut fields = json!({"repo": "org/app", "number": 5});
        let o = fields.as_object_mut().unwrap();
        o.extend(more.as_object().unwrap().clone());
        let r = named(&forge("issue:read, issue:check", ""), op, fields, |_, _| {
            let mut v = issue(5, false);
            v["body"] = body.clone().into();
            ok(v)
        });
        let says = match &r.end {
            Ok(a) => String::from_utf8(a.body.clone()).unwrap(),
            Err(e) => e.message.clone(),
        };
        assert!(!says.contains("a1B2") && !says.contains("gho_"), "{says}");
        (r, says)
    };
    let check = |m: &str| run("issue.check", json!({"checked": true, "match": m}));
    let (r, says) = check("rotate");
    assert!(
        r.sent.len() == 1 && says.contains("2 items") && says.contains("rotate it"),
        "{says}"
    );
    for guess in [token, "ghp_a", "rotate ghp_", "gho_The"] {
        let (r, says) = check(guess);
        assert!(
            r.sent.len() == 1 && says.contains("no item"),
            "{guess}: {says}"
        );
        for by in ["under", "parent"] {
            let (r, _) = run(
                "issue.check",
                json!({"checked": true, "match": "nested", by: guess}),
            );
            assert_eq!(r.sent.len(), 1, "{by} {guess}");
        }
    }
    // the secret itself stays in the text as it was
    let (r, says) = check("rotate [redacted");
    assert_eq!(
        r.sent[1].body.as_ref().unwrap()["body"],
        body.replacen("- [ ]", "- [x]", 1)
    );
    assert!(says.contains("rotate [redacted"), "{says}");
    let (_, says) = run("issue.tasks", json!({}));
    assert_eq!(says.matches("[redacted").count(), 5, "{says}");
}

/// What the gateway puts together looks at who answers, and says when a change may have been made.
#[test]
fn an_operation_of_several_steps_keeps_to_what_was_asked() {
    let f = forge("issue:read, issue:check, issue:update", "");
    let tasks = json!({"repo": "org/app", "number": 5});
    let check = json!({"repo": "org/app", "number": 5, "checked": true, "match": "build"});
    let link = json!({"repo": "org/app", "number": 5, "child": 6});
    let run = |op: &str, fields: &Value, numbers: [u64; 2], last: &str| {
        named(&f, op, fields.clone(), |what, _| match what {
            "GET /repos/org/app/issues/5" => {
                let mut v = issue(numbers[0], false);
                v["body"] = "- [ ] build".into();
                ok(v)
            }
            "GET /repos/org/app/issues/6" => ok(json!({"number": numbers[1], "id": 60})),
            _ => Canned(200, None, last.into()),
        })
    };
    for (op, fields, numbers, sent) in [
        ("issue.tasks", &tasks, [7, 6], 1),
        ("issue.check", &check, [7, 6], 1),
        ("issue.sub_issue_add", &link, [7, 6], 1),
        ("issue.sub_issue_add", &link, [5, 7], 2),
    ] {
        let r = run(op, fields, numbers, "{}");
        assert_eq!((r.sent.len(), r.kind()), (sent, "upstream_reply"), "{op}");
        assert!(!r.writing.contains(&true));
    }
    for (op, fields, writing) in [
        ("issue.check", &check, vec![false, true]),
        ("issue.sub_issue_add", &link, vec![false, false, true]),
    ] {
        let r = run(op, fields, [5, 6], "<html>");
        assert_eq!((r.kind(), &r.writing), ("maybe_done", &writing), "{op}");
        assert_eq!(run(op, fields, [5, 6], "{}").kind(), "answered");
    }
}

/// A program tells a rule's refusal, the forge's and a limit apart by `kind` alone.
/// A forge that fails at a change can have made it, and a client that sends it again does it twice.
#[test]
fn a_change_the_forge_fails_at_may_have_been_made() {
    let f = forge(
        "pr:read, pr:create, pr:merge, issue:read, issue:comment, issue:check, project:read, project:update_item, issue:update",
        "",
    );
    let end = |r: Ran| {
        let v = r.json();
        let message = v["message"].as_str().unwrap().to_string();
        let kind = v["kind"].as_str().unwrap().to_string();
        (r.end.unwrap().status, kind, message)
    };
    for status in [500, 502, 504] {
        let (new, t) = (json!({"body": "x"}), "/repos/org/app/issues/5/comments");
        let r = http(&f, "POST", t, new.clone(), |what, _| match what {
            "GET /repos/org/app/issues/5" => ok(issue(5, false)),
            _ => Canned(status, None, "<html>Bad Gateway</html>".into()),
        });
        let (s, kind, message) = end(r);
        assert_eq!((s, &kind[..]), (status, "maybe_done"), "{message}");
        assert!(
            message.contains("look before you send it again"),
            "{message}"
        );
        // the question before it changed nothing, nor does a list
        let r = http(&f, "POST", t, new, |_, _| {
            Canned(status, None, String::new())
        });
        assert_eq!(end(r).1, "upstream");
        let r = http(&f, "GET", "/repos/org/app/pulls", Value::Null, |_, _| {
            Canned(status, None, String::new())
        });
        assert_eq!(end(r).1, "upstream");
        let r = named(
            &f,
            "issue.check",
            json!({"repo": "org/app", "number": 5, "checked": true, "match": "build"}),
            |what, _| match what {
                "GET /repos/org/app/issues/5" => {
                    let mut v = issue(5, false);
                    v["body"] = "- [ ] build it".into();
                    ok(v)
                }
                _ => Canned(status, None, String::new()),
            },
        );
        assert_eq!(end(r).1, "maybe_done");
        let r = named(
            &f,
            "pr.ready",
            json!({"repo": "org/app", "number": 7}),
            |what, _| match what {
                "GET /repos/org/app/pulls/7" => ok(json!({"number": 7, "node_id": "N"})),
                _ => Canned(status, None, String::new()),
            },
        );
        assert_eq!(end(r).1, "maybe_done");
    }
    let (new, t) = (
        json!({"title": "t", "head": "me/x", "base": "main"}),
        "/repos/org/app/pulls",
    );
    let r = http(&f, "POST", t, new.clone(), |_, _| {
        Canned(408, None, String::new())
    });
    let (s, kind, _) = end(r);
    assert_eq!((s, &kind[..]), (500, "maybe_done"));
    // it is made, whatever else the answer says
    let r = http(&f, "POST", t, new, |_, _| {
        Canned(
            201,
            Some("<x>; rel=\"next\"".into()),
            "{\"number\": 8}".into(),
        )
    });
    assert_eq!(r.end.unwrap().status, 201);
    // a refusal is one
    let r = http(
        &f,
        "POST",
        "/repos/org/app/pulls",
        json!({"title": "t", "head": "me/x", "base": "main"}),
        |_, _| Canned(422, None, "{\"message\":\"Validation Failed\"}".into()),
    );
    assert_eq!(end(r).1, "upstream");
}

/// GraphQL answers 200 to all of it.
#[test]
fn a_graphql_change_is_refused_only_where_it_says_so() {
    let f = forge("pr:read, pr:create, project:read", "");
    let ready = |said: Value| {
        let args = json!({"repo": "org/app", "number": 7});
        let r = named(&f, "pr.ready", args, move |what, _| match what {
            "GET /repos/org/app/pulls/7" => ok(json!({"number": 7, "node_id": "N"})),
            _ => ok(said.clone()),
        });
        let v = r.json();
        (
            r.end.unwrap().status,
            v["kind"].as_str().unwrap().to_string(),
        )
    };
    let error = |kind: &str, m: &str| json!({"type": kind, "message": m});
    let nothing = json!({"markPullRequestReadyForReview": null});
    for kind in [
        "FORBIDDEN",
        "NOT_FOUND",
        "UNPROCESSABLE",
        "INSUFFICIENT_SCOPES",
    ] {
        let said = json!({"data": nothing, "errors": [error(kind, "no")]});
        assert_eq!(ready(said), (422, "upstream".into()), "{kind}");
    }
    for e in [
        error("RATE_LIMITED", "x"),
        json!({"message": "You have exceeded a secondary rate limit"}),
    ] {
        assert_eq!(ready(json!({"errors": [e]})), (429, "rate_limited".into()));
    }
    let timeout = json!({"message": "Something went wrong while executing your query. This may be the result of a timeout"});
    let made = json!({"markPullRequestReadyForReview": {"pullRequest": {"isDraft": false}}});
    for said in [
        json!({"data": null, "errors": [timeout]}),
        json!({"errors": [error("INTERNAL", "x")]}),
        json!({"errors": "no", "data": made}),
        json!({"errors": {"message": "no"}}),
        json!({"data": null}),
        json!({"data": nothing}),
        json!({"data": nothing, "errors": []}),
        json!({}),
        json!({"errors": [error("FORBIDDEN", "x"), timeout]}),
        json!({"data": made, "errors": [error("FORBIDDEN", "a field of the answer")]}),
    ] {
        assert_eq!(ready(said.clone()), (502, "maybe_done".into()), "{said}");
    }
    // a list changes nothing
    let r = named(
        &f,
        "project.list",
        json!({"board": "orgs/org/projects/3"}),
        |_, _| ok(json!({"errors": [timeout]})),
    );
    assert_eq!(
        (r.json()["kind"].clone(), r.end.unwrap().status),
        (json!("upstream"), 422)
    );
}

#[test]
fn how_many_items_match_is_said_in_full() {
    let f = forge("issue:check", "");
    for (count, more) in [(2, false), (10, false), (30, true)] {
        let body = "- [ ] build it\n".repeat(count);
        let r = named(
            &f,
            "issue.check",
            json!({"repo": "org/app", "number": 5, "checked": true, "match": "build"}),
            move |_, _| {
                let mut v = issue(5, false);
                v["body"] = body.clone().into();
                ok(v)
            },
        );
        let why = r.end.unwrap_err().message;
        assert!(why.starts_with(&format!("{count} items match")), "{why}");
        assert_eq!(why.ends_with('…'), more, "{why}");
    }
}

#[test]
fn every_error_has_a_kind() {
    let f = forge("pr:read, ci:read, project:read", "");
    let docs = "https://docs.github.com/rest";
    let ask = |t: &str, status: u16, more: Option<&str>, body: String| {
        let r = http(&f, "GET", t, Value::Null, |_, _| {
            Canned(status, more.map(str::to_string), body.clone())
        });
        let v = r.json();
        assert!(v["message"].is_string(), "{v}");
        let status = r.end.unwrap().status;
        (status, v["kind"].as_str().unwrap().to_string(), v)
    };
    let pulls = "/repos/org/app/pulls";
    let checks = "/repos/org/app/commits/main/check-runs";
    let text = |m: &str| json!({"message": m, "documentation_url": docs}).to_string();
    for (status, body) in [
        (404, text("Not Found")),
        (403, text("Resource not accessible by integration")),
        (403, text("Must have admin rights to Repository.")),
        (
            403,
            text("Resource protected by organization SAML enforcement."),
        ),
        (422, text("Validation Failed")),
        (500, String::new()),
        (502, "<html>Bad Gateway</html>".into()),
        (503, "[1]".into()),
    ] {
        // also when it was the last answer for this hour
        for left in [None, Some("retry 9")]
            .into_iter()
            .take(1 + usize::from(status == 403))
        {
            let (s, kind, v) = ask(pulls, status, left, body.clone());
            assert_eq!((s, &kind[..]), (status, "upstream"), "{v}");
            assert!(v.get("retry_after").is_none());
        }
    }
    let limit = "API rate limit exceeded for user ID 1.";
    let second = "You have exceeded a secondary rate limit.";
    for (t, status, more, body, after) in [
        (pulls, 403, Some("retry 1800"), text(limit), json!(1800)),
        (pulls, 403, None, text(second), Value::Null),
        (pulls, 429, Some("retry 60"), String::new(), json!(60)),
        (pulls, 403, Some("retry 5"), text("Slow down"), json!(5)),
        // not what a kind of token cannot do
        (checks, 403, Some("retry 60"), text(second), json!(60)),
    ] {
        let (s, kind, v) = ask(t, status, more, body);
        assert_eq!(
            (s, &kind[..], &v["retry_after"]),
            (429, "rate_limited", &after),
            "{v}"
        );
        assert!(!v.to_string().contains("fine-grained"));
    }
    let r = named(
        &f,
        "project.list",
        json!({"board": "orgs/org/projects/3"}),
        |_, _| {
            let e = json!({"errors": [{"type": "RATE_LIMITED", "message": limit}]});
            Canned(200, Some("retry 9".into()), e.to_string())
        },
    );
    let v = r.json();
    assert_eq!(
        (&v["kind"], &v["message"]),
        (&json!("rate_limited"), &json!(limit))
    );
    assert_eq!((r.end.unwrap().status, &v["retry_after"]), (429, &json!(9)));
    // signing in again would not help here
    let app = "Although you appear to have the correct authorization credentials, the `org` organization has enabled OAuth App access restrictions, meaning that data access to third-parties is limited.";
    for (status, body) in [
        (403, text(app)),
        (
            200,
            json!({"errors": [{"type": "FORBIDDEN", "message": app}]}).to_string(),
        ),
    ] {
        let board = json!({"board": "orgs/org/projects/3"});
        let r = named(&f, "project.list", board, |_, _| {
            Canned(status, None, body.clone())
        });
        assert_eq!(r.kind(), "app_not_approved");
        assert!(
            r.end
                .unwrap_err()
                .message
                .contains("an owner of the organization")
        );
    }
}

/// Of a limit nobody is to read that an item is on another board.
#[test]
fn an_error_of_the_forge_is_not_taken_for_its_answer() {
    let limited = json!({"data": null, "errors": [{"type": "RATE_LIMITED", "message": "API rate limit exceeded for installation ID 1."}]});
    let unknown = json!({"data": {"node": null, "item": null}, "errors": [{"type": "NOT_FOUND", "path": ["node"], "message": "Could not resolve to a node with the global id of 'T'"}]});
    let f = forge("pr:resolve, project:update_item, project:read", "");
    let thread = json!({"repo": "org/app", "number": 5, "thread_id": "T"});
    let item = json!({"board": "orgs/org/projects/3", "item_id": "T"});
    for (op, fields, kind) in [
        ("pr.resolve", thread, "not_on_pull"),
        ("project.archive", item, "not_on_board"),
    ] {
        for (says, want) in [(&limited, "answered"), (&unknown, kind)] {
            let r = named(&f, op, fields.clone(), |_, b| {
                match b.unwrap()["query"].as_str().unwrap().contains("projectV2(") {
                    true => ok(json!({"data": {"owner": {"projectV2": {"id": "PVT_1"}}}})),
                    false => ok(says.clone()),
                }
            });
            assert_eq!((r.kind(), r.writing.contains(&true)), (want, false), "{op}");
            if want == "answered" {
                assert!(r.json().to_string().contains("rate limit exceeded"));
                assert_eq!(r.end.unwrap().status, 429);
            }
        }
    }
    let board = json!({"board": "orgs/org/projects/3"});
    let r = named(&f, "project.list", board, |_, _| ok(limited.clone()));
    assert_eq!((r.sent.len(), r.end.unwrap().status), (1, 429));
}

/// What a client is told is permitted nowhere, and why: by each of the permissions that do.
#[test]
fn what_is_permitted_nowhere_says_what_is_missing() {
    let why = |allow: &str, op: &str| {
        let all = api::operations();
        let o = all.iter().find(|o| o.name == op.replace(' ', ".")).unwrap();
        o.refused(&forge(allow, ""))
    };
    let update = [
        "issue:update",
        "issue:close",
        "issue:label",
        "issue:assign",
        "issue:milestone",
        "pr:create",
        "pr:close",
        "pr:label",
        "pr:assign",
        "pr:milestone",
    ];
    for one in update {
        assert_eq!(why(one, "issue update"), None, "{one}");
    }
    assert_eq!(
        why("ci:read", "issue update").unwrap(),
        "the approved rules permit any of this on no repository"
    );
    for (op, all) in [
        ("issue view", ["issue:read", "pr:read"]),
        ("pr update", ["pr:create", "pr:close"]),
        ("ci checks", ["ci:read", "pr:read"]),
    ] {
        for one in all {
            assert_eq!(why(one, op), None, "{op} {one}");
        }
        assert_eq!(
            why("repo:read", op).unwrap(),
            format!(
                "the approved rules permit {} on no repository",
                all.join(" or ")
            )
        );
    }
    let add = "project add_item";
    for read in ["issue:read", "pr:read"] {
        assert_eq!(why(&format!("project:add_item, {read}"), add), None);
        assert_eq!(
            why(read, add).unwrap(),
            "the approved rules permit project:add_item on no board"
        );
    }
    assert_eq!(
        why("project:add_item, ci:read", add).unwrap(),
        "the approved rules permit issue:read or pr:read on no repository"
    );
    // one that takes no repository needs none
    assert_eq!(why("project:read", "project list"), None);
}

#[test]
fn null_is_as_leaving_it_out() {
    let f = forge("pr:read, issue:update, issue:milestone, project:read", "");
    let list = json!({"repo": "org/app", "state": null, "page": null});
    let r = named(&f, "pr.list", list, |_, _| ok(json!([])));
    assert_eq!(
        r.sent[0].target.split('?').next(),
        Some("/repos/org/app/pulls")
    );
    assert!(!r.sent[0].target.contains("state"), "{}", r.sent[0].target);
    assert_eq!(r.end.unwrap().status, 200);
    let r = named(&f, "pr.list", json!({"repo": null}), |_, _| ok(json!([])));
    assert_eq!(r.kind(), "bad_request");
    // but where it clears
    let change = json!({"repo": "org/app", "number": 5, "title": null, "milestone": null});
    let r = named(&f, "issue.update", change, |_, _| ok(issue(5, false)));
    let sent = r.sent.last().unwrap();
    let body = sent.body.as_ref().unwrap();
    assert_eq!((sent.method, body), ("PATCH", &json!({"milestone": null})));
}

/// The forge refuses a note over several lines that begins where it ends.
#[test]
fn a_note_on_one_line_has_no_beginning_of_its_own() {
    let f = forge("pr:read, pr:review", "");
    for (more, kept) in [
        (json!({}), false),
        (json!({"side": "RIGHT"}), false),
        (json!({"start_side": "RIGHT"}), false),
        (json!({"side": "LEFT"}), false),
        (json!({"side": "LEFT", "start_side": "LEFT"}), false),
        // from the old line to the new one
        (json!({"start_side": "LEFT"}), true),
        (json!({"side": "RIGHT", "start_side": "LEFT"}), true),
    ] {
        let mut note = json!({"path": "a", "line": 3, "start_line": 3, "body": "x"});
        for (k, v) in more.as_object().unwrap() {
            note[k] = v.clone();
        }
        let args = json!({"repo": "org/app", "number": 7, "event": "COMMENT", "comments": [note]});
        let r = named(&f, "pr.review", args, |_, _| ok(json!({"id": 1})));
        let sent = r.sent.last().unwrap().body.as_ref().unwrap();
        assert_eq!(
            sent["comments"][0].get("start_line").is_some(),
            kept,
            "{more}"
        );
    }
}

/// A Dependabot alert as GitHub sends it (from memory: cut down, and the field names are those
/// of the documentation of "List Dependabot alerts for a repository").
fn alert(number: u64) -> Value {
    json!({
        "number": number, "state": "open",
        "dependency": {"package": {"ecosystem": "cargo", "name": "rustls"}, "manifest_path": "Cargo.lock", "scope": "runtime", "relationship": "transitive"},
        "security_advisory": {"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2024-00001", "summary": "Infinite loop in a handshake", "severity": "high", "cvss": {"score": 7.5}},
        "security_vulnerability": {"package": {"ecosystem": "cargo", "name": "rustls"}, "severity": "high", "vulnerable_version_range": "< 0.23.5", "first_patched_version": {"identifier": "0.23.5"}},
        "url": format!("https://api.github.com/repos/org/app/dependabot/alerts/{number}"),
        "html_url": format!("https://github.com/org/app/security/dependabot/{number}"),
        "created_at": "2026-12-01T10:00:00Z", "dismissed_at": null, "dismissed_by": null, "dismissed_reason": null, "dismissed_comment": null, "fixed_at": null,
    })
}

#[test]
fn alerts_are_read_with_security_read_and_changed_only_with_security_dismiss() {
    let f = forge("security:read", "");
    let r = http(
        &f,
        "GET",
        "/repos/org/app/dependabot/alerts?state=open",
        Value::Null,
        |_, _| ok(json!([alert(2)])),
    );
    assert_eq!(
        r.asked(),
        ["GET /repos/org/app/dependabot/alerts?state=open"]
    );
    assert_eq!(r.json()[0]["number"], 2);
    let r = named(
        &f,
        "security.alert",
        json!({"repo": "org/docs", "number": 2}),
        |_, _| ok(alert(2)),
    );
    assert_eq!(r.asked(), ["GET /repos/org/docs/dependabot/alerts/2"]);
    // reading is not enough to hide one, and nothing is sent
    for target in [
        "/repos/org/app/dependabot/alerts/2",
        "/repos/org/docs/dependabot/alerts/2",
    ] {
        let body = json!({"state": "dismissed", "dismissed_reason": "not_used"});
        assert_eq!(
            http(&f, "PATCH", target, body, unasked).kind(),
            "not_permitted",
            "{target}"
        );
        let body = json!({"state": "open"});
        assert_eq!(
            http(&f, "PATCH", target, body, unasked).kind(),
            "not_permitted"
        );
    }
    let by_name = json!({"repo": "org/app", "number": 2, "state": "open"});
    assert_eq!(
        named(&f, "security.update", by_name, unasked).kind(),
        "not_permitted"
    );
    // and the other way round: dismissing lets nobody read
    let f = forge("security:dismiss", "");
    assert_eq!(
        http(
            &f,
            "GET",
            "/repos/org/app/dependabot/alerts",
            Value::Null,
            unasked
        )
        .kind(),
        "not_permitted"
    );
    // a read-only repository (org/docs) has no dismiss, though it is permitted for all: the rules
    // take a write from it, so the refusal is of the permission (the REST operations have no
    // repo_read_only; that is of git) and names the repository
    let body = json!({"state": "open"});
    let target = "/repos/org/docs/dependabot/alerts/2";
    let r = http(&f, "PATCH", target, body, unasked);
    assert_eq!(r.kind(), "not_permitted");
    let why = r.end.unwrap_err().message;
    assert!(
        why.contains("security:dismiss") && why.contains("org/docs"),
        "{why}"
    );
    let target = "/repos/org/app/dependabot/alerts/2";
    let body = json!({"state": "dismissed", "dismissed_reason": "not_used", "dismissed_comment": "test only"});
    let r = http(&f, "PATCH", target, body.clone(), |_, _| ok(alert(2)));
    assert_eq!(r.asked(), [format!("PATCH {target}")]);
    assert_eq!(r.sent[0].body.as_ref(), Some(&body));
    assert!(r.writing[0]);
    // reopening is the same authority, and sends the state alone
    let r = named(
        &f,
        "security.update",
        json!({"repo": "org/app", "number": 2, "state": "open"}),
        |_, _| ok(alert(2)),
    );
    assert_eq!(r.sent[0].body, Some(json!({"state": "open"})));
    assert_eq!(r.sent[0].owner, "org");
}

#[test]
fn a_dismissal_has_a_reason_and_a_short_comment_before_anything_is_sent() {
    let f = forge("security:dismiss", "");
    let target = "/repos/org/app/dependabot/alerts/2";
    let many = "é".repeat(281);
    for body in [
        json!({}),
        json!({"dismissed_reason": "not_used"}),
        json!({"state": "dismissed"}),
        json!({"state": "dismissed", "dismissed_comment": "why"}),
        json!({"state": "dismissed", "dismissed_reason": "meh"}),
        json!({"state": "dismissed", "dismissed_reason": "not_used", "dismissed_comment": many}),
        json!({"state": "fixed"}),
        json!({"state": "open", "dismissed_reason": "not_used"}),
        json!({"state": "open", "dismissed_comment": "x"}),
    ] {
        let r = http(&f, "PATCH", target, body.clone(), unasked);
        assert_eq!(r.kind(), "bad_request", "{body}");
        let fields = json!({"repo": "org/app", "number": 2});
        let mut fields = fields.as_object().unwrap().clone();
        fields.extend(body.as_object().unwrap().clone());
        let r = named(&f, "security.update", Value::Object(fields), unasked);
        assert_eq!(r.kind(), "bad_request", "{body}");
    }
    // 280 characters are the limit, of which each of these is two bytes
    let comment = "é".repeat(280);
    let body = json!({"state": "dismissed", "dismissed_reason": "tolerable_risk", "dismissed_comment": comment});
    assert_eq!(
        http(&f, "PATCH", target, body, |_, _| ok(alert(2))).kind(),
        "answered"
    );
    for reason in [
        "fix_started",
        "inaccurate",
        "no_bandwidth",
        "not_used",
        "tolerable_risk",
    ] {
        let body = json!({"state": "dismissed", "dismissed_reason": reason});
        assert_eq!(
            http(&f, "PATCH", target, body, |_, _| ok(alert(2))).kind(),
            "answered"
        );
    }
}

/// Alerts in pages that Dependabot marks by a cursor of its own.
fn alert_pages(total: usize, per: usize) -> impl FnMut(&str, Option<&Value>) -> Canned {
    move |what, _| {
        let at: usize = what
            .split("&after=")
            .nth(1)
            .map_or(0, |c| c.strip_prefix("cursor%3A").unwrap().parse().unwrap());
        let items: Vec<Value> = (at..total).take(per).map(|i| alert(i as u64 + 1)).collect();
        let end = at + items.len();
        let link = (end < total).then(|| {
            format!("<https://api.github.com/repositories/1300192/dependabot/alerts?per_page={per}&after=cursor%3A{end}>; rel=\"next\"")
        });
        Canned(200, link, Value::from(items).to_string())
    }
}

#[test]
fn alerts_page_by_dependabots_cursor() {
    let f = forge("security:read", "");
    for (total, want) in [(0, vec![0]), (2, vec![2]), (3, vec![2, 1]), (4, vec![2, 2])] {
        let mut target = Some("/repos/org/app/dependabot/alerts?state=open&per_page=2".to_string());
        let mut got = vec![];
        while let Some(t) = target {
            let r = http(&f, "GET", &t, Value::Null, alert_pages(total, 2));
            got.push(r.json().as_array().unwrap().len());
            target = r.end.unwrap().next;
            // the cursor is handed on as it was given, and the rest of the query is the request's own
            assert!(
                target.as_ref().is_none_or(|t| t.starts_with(
                    "/repos/org/app/dependabot/alerts?state=open&per_page=2&after=cursor%3A"
                )),
                "{target:?}"
            );
        }
        assert_eq!(got, want, "{total} alerts");
    }
    // a cursor cannot carry another parameter with it
    let r = http(
        &f,
        "GET",
        "/repos/org/app/dependabot/alerts?after=x%26state%3Dall",
        Value::Null,
        |what, _| {
            assert!(what.ends_with("?after=x%26state%3Dall"), "{what}");
            ok(json!([]))
        },
    );
    assert_eq!(r.kind(), "answered");
    assert_eq!(
        http(
            &f,
            "GET",
            "/repos/org/app/dependabot/alerts?after=a&after=b",
            Value::Null,
            unasked
        )
        .kind(),
        "bad_request"
    );
    assert_eq!(
        http(
            &f,
            "GET",
            "/repos/org/app/dependabot/alerts?state=all",
            Value::Null,
            unasked
        )
        .kind(),
        "bad_request"
    );
    assert_eq!(
        http(
            &f,
            "GET",
            "/repos/org/app/dependabot/alerts?page=2",
            Value::Null,
            unasked
        )
        .kind(),
        "bad_request"
    );
}

#[test]
fn a_403_of_the_forge_for_the_scope_is_told_from_one_for_the_rules() {
    let f = forge("security:read", "");
    let target = "/repos/org/app/dependabot/alerts";
    let says = |status: u16, body: &str, link: Option<&str>| {
        let (body, link) = (body.to_string(), link.map(str::to_string));
        http(&f, "GET", target, Value::Null, move |_, _| {
            Canned(status, link.clone(), body.clone())
        })
    };
    // the gateway's own refusal has a kind of its own, and the forge is not asked
    let g = forge("repo:read", "");
    assert_eq!(
        http(&g, "GET", target, Value::Null, unasked).kind(),
        "not_permitted"
    );
    let forge_403 = r#"{"message":"Resource not accessible by personal access token","documentation_url":"https://docs.github.com/rest/dependabot/alerts"}"#;
    let r = says(403, forge_403, None);
    let a = r.end.unwrap();
    assert_eq!(a.status, 403);
    let v: Value = serde_json::from_slice(&a.body).unwrap();
    assert_eq!(v["kind"], "upstream");
    let message = v["message"].as_str().unwrap();
    assert!(message.starts_with("Resource not accessible"), "{message}");
    assert!(
        message.contains("security_events") && message.contains("sign in again"),
        "{message}"
    );
    // a 403 that says something else has no hint: alerts that are off say so themselves
    let off = says(
        403,
        r#"{"message":"Dependabot alerts are disabled for this repository."}"#,
        None,
    );
    let v: Value = serde_json::from_slice(&off.end.unwrap().body).unwrap();
    assert_eq!(
        v["message"],
        "Dependabot alerts are disabled for this repository."
    );
    // a limit says so and is not taken for a missing scope
    let r = says(
        403,
        r#"{"message":"API rate limit exceeded"}"#,
        Some("retry 30"),
    );
    let a = r.end.unwrap();
    let v: Value = serde_json::from_slice(&a.body).unwrap();
    assert_eq!((a.status, v["kind"].as_str()), (429, Some("rate_limited")));
    assert!(!v["message"].as_str().unwrap().contains("security_events"));
    // an alert that is not there is not a scope
    let r = http(&f, "GET", &format!("{target}/9"), Value::Null, |_, _| {
        Canned(404, None, r#"{"message":"Not Found"}"#.into())
    });
    let a = r.end.unwrap();
    let v: Value = serde_json::from_slice(&a.body).unwrap();
    assert_eq!((a.status, v["message"].as_str()), (404, Some("Not Found")));
}

/// A hit of `GET /search/issues` as GitHub sends it (from memory: cut down, and with the text of
/// the issue, which is what the gateway does not pass on).
fn hit(number: u64, repo: &str, is_pull: bool) -> Value {
    let mut v = json!({
        "url": format!("https://api.github.com/repos/{repo}/issues/{number}"),
        "repository_url": format!("https://api.github.com/repos/{repo}"),
        "html_url": format!("https://github.com/{repo}/issues/{number}"),
        "id": 1000 + number, "node_id": "I_kwDO", "number": number, "title": format!("Hit {number}"),
        "user": {"login": "ann", "id": 5, "type": "User"},
        "labels": [{"name": "bug", "color": "d73a4a"}], "state": "open", "locked": false,
        "assignees": [{"login": "bob", "id": 6}], "assignee": {"login": "bob", "id": 6},
        "milestone": {"title": "1.0", "number": 1, "state": "open"},
        "comments": 2, "created_at": "2026-12-01T10:00:00Z", "updated_at": "2026-12-30T10:00:00Z",
        "body": "the text of the issue, which only issue:read shows", "score": 1.0,
        "reactions": {"total_count": 0}, "author_association": "MEMBER",
    });
    if is_pull {
        v["pull_request"] = json!({"url": format!("https://api.github.com/repos/{repo}/pulls/{number}"), "merged_at": null});
    }
    v
}

fn found(items: Vec<Value>, total: usize) -> Canned {
    ok(json!({"total_count": total, "incomplete_results": false, "items": items}))
}

#[test]
fn a_search_is_scoped_to_the_repositories_and_judged_again() {
    let f = forge("search:read", "");
    let r = named(
        &f,
        "search.issues",
        json!({"query": "is:open label:bug"}),
        |_, _| {
            found(
                vec![
                    hit(1, "org/app", false),
                    hit(9, "other/thing", false),
                    hit(2, "ORG/Docs", true),
                    hit(3, "org/app-other", false),
                ],
                4,
            )
        },
    );
    // the query has the repositories of the rules, and nothing else reaches the forge
    assert_eq!(
        r.asked(),
        [
            "GET /search/issues?q=%28is%3Aopen%20label%3Abug%29%20repo%3Aorg%2Fapp%20repo%3Aorg%2Fdocs"
        ]
    );
    assert_eq!(r.sent[0].owner, "org");
    // the results outside them are dropped, not reported
    let v = r.json();
    let numbers: Vec<u64> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["number"].as_u64().unwrap())
        .collect();
    assert_eq!(numbers, [1, 2]);
    assert!(!v.to_string().contains("other/thing"));
    // and no text of an issue goes to somebody who may only search
    let first = &v["items"][0];
    assert_eq!(
        *first,
        json!({"number": 1, "title": "Hit 1", "state": "open", "repository_url": "https://api.github.com/repos/org/app",
            "html_url": "https://github.com/org/app/issues/1", "updated_at": "2026-12-30T10:00:00Z", "user": {"login": "ann"},
            "assignees": [{"login": "bob"}], "milestone": {"title": "1.0"}})
    );
    assert!(v["items"][1].get("pull_request").is_some() && first.get("pull_request").is_none());
    assert!(!v.to_string().contains("only issue:read"));
    // the forge's count is of what it found outside as well: not given on where a hit was dropped
    assert!(v.get("total_count").is_none(), "{v}");
    // where nothing was dropped the count is the forge's
    let r = named(&f, "search.issues", json!({"query": "x"}), |_, _| {
        found(vec![hit(1, "org/app", false)], 1500)
    });
    assert_eq!(r.json()["total_count"], 1500);
    // the next page is of the same query
    let r = named(
        &f,
        "search.issues",
        json!({"query": "x", "per_page": 1}),
        searched(3, 1),
    );
    let next = r.end.unwrap().next.unwrap();
    assert_eq!(
        next,
        "/search/issues?q=%28x%29%20repo%3Aorg%2Fapp%20repo%3Aorg%2Fdocs&per_page=1&page=2"
    );
}

#[test]
fn only_the_repositories_that_permit_the_search_are_searched() {
    // the read-only repository is searched
    let f = forge("repo:read", "");
    assert_eq!(
        named(&f, "search.issues", json!({"query": "x"}), unasked).kind(),
        "not_permitted"
    );
    let only_docs = Forge::new(
        &serde_yaml_ng::from_str::<ForgeDoc>(
            "repos:\n- {name: org/app, mode: read-write}\n- {name: org/docs, permissions: {allow: [search:read]}}\n",
        )
        .unwrap(),
    )
    .unwrap();
    let r = named(
        &only_docs,
        "search.issues",
        json!({"query": "x"}),
        |_, _| found(vec![hit(1, "org/app", false), hit(2, "org/docs", false)], 2),
    );
    assert_eq!(
        r.asked(),
        ["GET /search/issues?q=%28x%29%20repo%3Aorg%2Fdocs"]
    );
    let v = r.json();
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert_eq!(v["items"][0]["number"], 2);
}

#[test]
fn a_search_is_made_with_the_sign_in_of_one_owner() {
    let doc = "permissions: {allow: [search:read]}\nrepos:\n- {name: Org/App}\n- {name: org/docs}\n- {name: other/thing}\n- {name: third/x, permissions: {deny: [search:read]}}\n";
    let f = Forge::new(&serde_yaml_ng::from_str::<ForgeDoc>(doc).unwrap()).unwrap();
    let said = named(&f, "search.issues", json!({"query": "x"}), unasked);
    assert_eq!(said.kind(), "bad_request");
    let why = said.end.unwrap_err().message;
    assert!(
        why.contains("Org, other") && why.contains("owner") && !why.contains("third"),
        "{why}"
    );
    let r = named(
        &f,
        "search.issues",
        json!({"query": "x", "owner": "OTHER"}),
        |_, _| {
            found(
                vec![hit(1, "other/thing", false), hit(2, "org/app", false)],
                2,
            )
        },
    );
    assert_eq!(
        r.asked(),
        ["GET /search/issues?q=%28x%29%20repo%3Aother%2Fthing"]
    );
    assert_eq!(r.sent[0].owner, "other");
    assert_eq!(r.json()["items"].as_array().unwrap().len(), 1);
    // an owner that the rules do not let search is not one
    for owner in ["third", "nobody"] {
        let r = named(
            &f,
            "search.issues",
            json!({"query": "x", "owner": owner}),
            unasked,
        );
        assert_eq!(r.kind(), "not_permitted", "{owner}");
    }
}

#[test]
fn a_search_has_a_form() {
    let f = forge("search:read", "");
    let long = "x".repeat(257);
    for fields in [
        json!({}),
        json!({"query": ""}),
        json!({"query": "   "}),
        json!({"query": 5}),
        json!({"query": "a\nb"}),
        json!({"query": long}),
        // where to search is the rules' to say, in every way it can be written
        json!({"query": "repo:other/thing"}),
        json!({"query": "x -repo:org/app"}),
        json!({"query": "x (repo:other/thing OR y)"}),
        json!({"query": "REPO:other/thing"}),
        json!({"query": "x Repo:\"other/thing\""}),
        json!({"query": "\"repo\":other/thing"}),
        json!({"query": "org:other"}),
        json!({"query": "user:me"}),
        json!({"query": "-user:me x"}),
        json!({"query": "owner:me"}),
        json!({"query": "x)  repo:org/app (y"}),
        json!({"query": "x) OR (y"}),
        json!({"query": "(x"}),
        json!({"query": "\"x"}),
        // a backslash may keep a quote from closing, and what is not plain cannot be judged
        json!({"query": "\\\"x) repo:other/thing (\\\""}),
        json!({"query": "a\\b"}),
        json!({"query": "repo\u{ff1a}other/thing"}),
        json!({"query": "x\u{200b}y"}),
        json!({"query": "x\u{2060}"}),
        json!({"query": "r\u{200d}epo:other/thing"}),
        json!({"query": "\u{ff08}x\u{ff09}"}),
        json!({"query": "x\u{a0}y"}),
        json!({"query": "\u{ff52}\u{ff45}\u{ff50}\u{ff4f}:other/thing"}),
        json!({"query": "x\u{ff21}"}),
        json!({"query": "x\u{ff10}"}),
        json!({"query": "x\u{ff5e}"}),
        json!({"query": "\u{ff9d}"}),
        json!({"query": "x", "per_page": 101}),
        json!({"query": "x", "per_page": 0}),
        json!({"query": "x", "page": 0}),
        json!({"query": "x", "after": "a"}),
        json!({"query": "x", "repo": "org/app"}),
    ] {
        assert_eq!(
            named(&f, "search.issues", fields.clone(), unasked).kind(),
            "bad_request",
            "{fields}"
        );
    }
    // a word that only ends in one is a word
    for q in [
        "myrepo:x",
        "is:open in:title",
        "label:\"a (b\"",
        "(a OR b) c",
    ] {
        let r = named(&f, "search.issues", json!({"query": q}), |_, _| {
            found(vec![], 0)
        });
        assert_eq!(r.kind(), "answered", "{q}");
    }
    // a request of the forge's own API is no way to it
    assert_eq!(
        http(&f, "GET", "/search/issues?q=x", Value::Null, unasked).kind(),
        "no_operation"
    );
}

/// Results of a search, `per` at a time; GitHub serves the first 1000 and names no page past them.
fn searched(total: usize, per: usize) -> impl FnMut(&str, Option<&Value>) -> Canned {
    move |what, _| {
        let page: usize = what
            .split("&page=")
            .nth(1)
            .map_or(1, |p| p.parse().unwrap());
        assert!(what.contains("per_page="), "{what}");
        let served = total.min(1000);
        let items: Vec<Value> = (0..served)
            .skip((page - 1) * per)
            .take(per)
            .map(|i| hit(i as u64 + 1, "org/app", false))
            .collect();
        let url = |n: usize| {
            format!("<https://api.github.com/search/issues?q=x&per_page={per}&page={n}>")
        };
        let mut link = vec![];
        if page > 1 {
            link.push(format!("{}; rel=\"prev\"", url(page - 1)));
        }
        if page * per < served {
            link.push(format!("{}; rel=\"next\"", url(page + 1)));
            link.push(format!("{}; rel=\"last\"", url(served.div_ceil(per))));
        }
        Canned(
            200,
            (!link.is_empty()).then(|| link.join(", ")),
            json!({"total_count": total, "incomplete_results": false, "items": items}).to_string(),
        )
    }
}

/// The brackets put around the text may mean nothing to the forge (its older syntax). What keeps the
/// search to the rules does not lean on them: no place in the text, and a hit from elsewhere is
/// dropped, without a count of what is there.
#[test]
fn the_scope_does_not_lean_on_the_brackets() {
    let f = forge("search:read", "");
    // a forge that reads no group and gives hits of everywhere for any query
    let r = named(
        &f,
        "search.issues",
        json!({"query": "is:open bug"}),
        |_, _| {
            found(
                vec![hit(1, "org/app", false), hit(2, "secret/private", false)],
                2,
            )
        },
    );
    let v = r.json();
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert!(v.get("total_count").is_none());
    assert!(!v.to_string().contains("secret/private"));
    // and every way to name a place is refused before it is sent
    for q in [
        "repo:secret/private",
        "Repo:secret/private",
        "-repo:org/app",
        "(repo:secret/private)",
        "org:secret",
        "user:x",
        "owner:x",
    ] {
        assert_eq!(
            named(&f, "search.issues", json!({"query": q}), unasked).kind(),
            "bad_request",
            "{q}"
        );
    }
}

#[test]
fn a_search_goes_on_until_it_ends() {
    let f = forge("search:read", "");
    for (total, want) in [
        (0, vec![0]),
        (2, vec![2]),
        (3, vec![2, 1]),
        (4, vec![2, 2]),
        (5, vec![2, 2, 1]),
    ] {
        let mut page = None;
        let mut got = vec![];
        loop {
            let mut fields = json!({"query": "x", "per_page": 2});
            if let Some(p) = page {
                fields["page"] = json!(p);
            }
            let r = named(&f, "search.issues", fields, searched(total, 2));
            got.push(r.json()["items"].as_array().unwrap().len());
            let Some(next) = r.end.unwrap().next else {
                break;
            };
            // what it asks for next is a page of the same search
            assert!(next.starts_with("/search/issues?q=%28x%29%20repo%3Aorg%2Fapp%20repo%3Aorg%2Fdocs&per_page=2&page="), "{next}");
            let p: u64 = next.rsplit('=').next().unwrap().parse().unwrap();
            page = Some(p);
        }
        assert_eq!(got, want, "{total} results");
    }
    // the end of what the forge serves: 1000 of 1500, and no next page named
    let mut page = 1;
    let mut seen = 0;
    loop {
        let r = named(
            &f,
            "search.issues",
            json!({"query": "x", "per_page": 100, "page": page}),
            searched(1500, 100),
        );
        seen += r.json()["items"].as_array().unwrap().len();
        assert_eq!(r.json()["total_count"], 1500);
        let next = r.end.unwrap().next;
        match next {
            Some(n) => page = n.rsplit('=').next().unwrap().parse().unwrap(),
            None => break,
        }
    }
    assert_eq!((page, seen), (10, 1000));
}

#[test]
fn what_the_forge_says_of_a_search_is_told_as_it_is() {
    let f = forge("search:read", "");
    let says = |status: u16, body: &str, extra: Option<&str>| {
        let (body, extra) = (body.to_string(), extra.map(str::to_string));
        named(&f, "search.issues", json!({"query": "x"}), move |_, _| {
            Canned(status, extra.clone(), body.clone())
        })
    };
    let a = says(422, r#"{"message":"Validation Failed","errors":[{"message":"The search contains an operator that is not valid.","resource":"Search","field":"q","code":"invalid"}],"documentation_url":"https://docs.github.com/v3/search/"}"#, None).end.unwrap();
    let v: Value = serde_json::from_slice(&a.body).unwrap();
    assert_eq!((a.status, v["kind"].as_str()), (422, Some("upstream")));
    assert_eq!(v["errors"][0]["field"], "q");
    let a = says(
        403,
        r#"{"message":"API rate limit exceeded for user ID 1."}"#,
        Some("retry 30"),
    )
    .end
    .unwrap();
    assert_eq!(a.status, 429);
    // a reply that is no list is no answer
    assert_eq!(
        says(200, r#"{"message":"x"}"#, None).kind(),
        "upstream_reply"
    );
    assert_eq!(says(200, "[]", None).kind(), "upstream_reply");
    // a credential in a title does not get through
    let r = named(&f, "search.issues", json!({"query": "x"}), |_, _| {
        let mut h = hit(1, "org/app", false);
        h["title"] = format!("token {CREDENTIAL}").into();
        found(vec![h], 1)
    });
    assert!(!r.json().to_string().contains(CREDENTIAL));
}
