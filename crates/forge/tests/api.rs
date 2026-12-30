//! Calls of the forge's API against a forge made of canned replies.
//!
//! The replies have the fields GitHub's REST and GraphQL APIs send, cut down to what matters.
//! They are written from memory and from the fakes of the 0.3 gateway, not recorded: what the
//! real forge answers is still to be checked against it.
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

/// What the faked forge says: status, `Link` or `Location`, body.
#[derive(Default)]
struct Canned(u16, Option<String>, String);

fn ok(v: Value) -> Canned {
    Canned(200, None, v.to_string())
}

/// What went out, and how it ended.
struct Ran {
    sent: Vec<Request>,
    fetched: Vec<Fetch>,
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
                let c = say(&format!("{} {}", r.method, r.target), r.body.as_ref());
                ran.sent.push(r);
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
        "base": {"label": format!("org:{base}"), "ref": base, "sha": "0".repeat(40), "repo": {"full_name": "org/app"}},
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
        "forge_reply"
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
    assert_eq!((other.sent.len(), other.kind()), (1, "forge_reply"));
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
        (json!({"number": 7}), json!({}), "forge_reply"),
        (json!([]), json!({}), "forge_reply"),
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
    assert_eq!(
        r.end.unwrap().body,
        b"<html>[redacted by the gateway]</html>"
    );
    let r = http(&f, "GET", "/repos/org/app", Value::Null, |_, _| {
        Canned(401, None, r#"{"message":"Bad credentials"}"#.into())
    });
    assert_eq!(r.kind(), "forge_sign_in");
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
            ok(json!({"data": null, "errors": [{"message": "no"}]}))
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
            assert_eq!(r.kind(), "forge_reply", "{t} {body}");
        }
    }
    let r = named(
        &f,
        "project.list",
        json!({"board": "orgs/org/projects/3"}),
        |_, _| Canned(200, None, "{\"data\":".into()),
    );
    assert_eq!(r.kind(), "forge_reply");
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
    assert_eq!((r.sent.len(), r.kind()), (1, "forge_reply"));
    for op in ["pr.ready", "pr.draft"] {
        let r = named(
            &f,
            op,
            json!({"repo": "org/app", "number": 7}),
            say(other.clone()),
        );
        assert_eq!((r.sent.len(), r.kind()), (1, "forge_reply"), "{op}");
    }
    let add = json!({"board": "orgs/org/projects/3", "repo": "org/app", "number": 7});
    let r = named(&f, "project.add_item", add, say(issue(9, false)));
    assert_eq!((r.sent.len(), r.kind()), (1, "forge_reply"));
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
