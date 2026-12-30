//! The push judge against requests made by hand: what no honest git sends.
#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use sekimore_gw_forge::Oid;
use sekimore_gw_forge::pack::{Kind, Limits};
use sekimore_gw_forge::pktline;
use sekimore_gw_forge::push::{PushJudge, Question, Verdict};
use sekimore_gw_forge::rules::{Forge, Service};

const STRICT: &str = "mode: read-write, push: ['feature/*'], tags: ['v*'], signing: required";

fn judge(rules: &str, refs: &[(&str, Oid)]) -> PushJudge {
    judge_with(rules, refs, Limits::default())
}

fn judge_with(rules: &str, refs: &[(&str, Oid)], limits: Limits) -> PushJudge {
    let doc = format!("repos: [{{name: org/app, {rules}}}]");
    let forge = Forge::new(&serde_yaml_ng::from_str(&doc).unwrap()).unwrap();
    let auth = forge
        .authorize_git("org/app", Service::ReceivePack)
        .unwrap();
    PushJudge::new(&auth, advert(refs), limits).unwrap()
}

type Outcome = Result<Vec<Question>, (&'static str, String)>;

/// Runs a whole push. The answers are the pairs of (ancestor, descendant) that are true. Gives
/// back what went upstream, and the questions or the kind of the refusal.
fn run(j: &mut PushJudge, body: &[u8], step: usize, yes: &[(Oid, Oid)]) -> (Vec<u8>, Outcome) {
    run_with_kinds(j, body, step, yes, |_| Some(Kind::Blob))
}

fn run_with_kinds(
    j: &mut PushJudge,
    body: &[u8],
    step: usize,
    yes: &[(Oid, Oid)],
    mut kind_of: impl FnMut(Oid) -> Option<Kind>,
) -> (Vec<u8>, Outcome) {
    let (mut out, mut asked) = (Vec::new(), Vec::new());
    for part in body.chunks(step) {
        if let Err(d) = j.feed(part, &mut out) {
            return (out, Err((d.kind, d.message)));
        }
    }
    loop {
        match j.finish(&mut out) {
            Ok(Verdict::Allowed) => return (out, Ok(asked)),
            Ok(Verdict::Ask(q)) => {
                asked.push(q);
                j.answer(q, Ok(yes.contains(&(q.ancestor, q.descendant))));
            }
            Ok(Verdict::AskKinds(names)) => {
                assert!((1..=100).contains(&names.len()));
                let kinds = names.iter().copied().map(&mut kind_of).collect();
                j.answer_kinds(&names, Ok(kinds));
            }
            Err(d) => return (out, Err((d.kind, d.message))),
        }
    }
}

fn kind(j: &mut PushJudge, body: &[u8], yes: &[(Oid, Oid)]) -> &'static str {
    match run(j, body, 1000, yes) {
        (_, Ok(_)) => "ok",
        (out, Err((k, _))) => {
            assert!(!complete(&out), "{k}: a refused push went upstream whole");
            k
        }
    }
}

/// Whether what went upstream is something git would act on.
fn complete(out: &[u8]) -> bool {
    let Ok((lines, n)) = pktline::section(out) else {
        return false;
    };
    let deletes_only = !lines.is_empty()
        && lines
            .iter()
            .all(|l| l[41..81] == *Oid::ZERO.to_string().as_bytes());
    deletes_only || (out.len() > n + 32 && seal(out[n..out.len() - 20].to_vec()) == out[n..])
}

const X: &str = "refs/heads/feature/x";

#[test]
fn an_allowed_push_goes_up_as_it_was_in_every_cut() {
    let a = commit(&[], true, "one");
    let body = [
        commands(&[(Oid::ZERO, commit_oid(&a), X)]),
        pack(&[Entry::Whole(1, a)]),
    ]
    .concat();
    let mut whole = None;
    for step in [1, 3, 19, 20, 21, 64, body.len()] {
        let (out, r) = run(&mut judge(STRICT, &[]), &body, step, &[]);
        assert_eq!(r, Ok(vec![]));
        assert!(complete(&out));
        assert_eq!(*whole.get_or_insert(out.clone()), out);
    }
}

#[test]
fn the_end_of_the_pack_stays_back_until_the_verdict() {
    let a = commit(&[], false, "one");
    let cmd = commands(&[(Oid::ZERO, commit_oid(&a), X)]);
    let p = pack(&[Entry::Whole(1, a)]);
    let (out, r) = run(&mut judge(STRICT, &[]), &[&cmd[..], &p].concat(), 7, &[]);
    assert_eq!(r.unwrap_err().0, "commit_not_signed");
    assert!(out.ends_with(&p[..p.len() - 20]), "all but the checksum");
}

#[test]
fn commands_are_judged_before_a_byte_goes_up() {
    let (a, b) = (Oid::of("commit", b"a"), Oid::of("commit", b"b"));
    let now = [(X, a), ("refs/tags/v1", a), ("refs/heads/main", a)];
    let all = "mode: read-write, push: ['*'], tags: ['*'], delete: true";
    let z = Oid::ZERO;
    for (rules, list, want) in [
        (
            STRICT,
            vec![(a, b, "refs/heads/main")],
            "branch_not_allowed",
        ),
        (
            STRICT,
            vec![(z, b, "refs/heads/feature")],
            "branch_not_allowed",
        ),
        (STRICT, vec![(z, b, "refs/tags/w1")], "tag_not_allowed"),
        (STRICT, vec![(a, b, "refs/tags/v1")], "tag_exists"),
        (STRICT, vec![(z, b, "refs/tags/v1")], "tag_exists"),
        (STRICT, vec![(a, z, "refs/tags/v1")], "delete_not_allowed"),
        (STRICT, vec![(a, z, X)], "delete_not_allowed"),
        (STRICT, vec![(z, b, X)], "ref_moved"),
        (STRICT, vec![(b, a, X)], "ref_moved"),
        (STRICT, vec![(b, a, "refs/heads/feature/y")], "ref_moved"),
        (all, vec![(z, z, "refs/heads/y")], "ref_missing"),
        (all, vec![(a, b, X), (a, b, X)], "ref_twice"),
        (all, vec![(z, b, "refs/for/main")], "ref_not_allowed"),
        (all, vec![(z, b, "refs/pull/1/head")], "ref_not_allowed"),
        (all, vec![(z, b, "HEAD")], "ref_not_allowed"),
        (all, vec![(z, b, "refs/heads/../tags/x")], "ref_name"),
        (all, vec![(z, b, "refs/heads/a b")], "ref_name"),
        (all, vec![(z, b, "refs/heads/a\x1b[2J")], "ref_name"),
        (all, vec![(z, b, "refs/heads/")], "ref_name"),
        (all, vec![(z, b, "refs/heads/x.lock")], "ref_name"),
        // one bad ref among good ones refuses them all
        (
            STRICT,
            vec![(z, b, "refs/heads/feature/new"), (a, b, "refs/heads/main")],
            "branch_not_allowed",
        ),
    ] {
        let mut j = judge(rules, &now);
        let (out, r) = run(&mut j, &commands(&list), 10, &[]);
        let (k, message) = r.unwrap_err();
        assert_eq!(k, want, "{list:?}: {message}");
        assert!(out.is_empty(), "{list:?}");
        assert!(message.chars().all(|c| !c.is_control()), "{message:?}");
        // refused stays refused
        assert_eq!(j.feed(b"0000", &mut Vec::new()).unwrap_err().kind, want);
        assert_eq!(j.finish(&mut Vec::new()).unwrap_err().kind, want);
    }
}

#[test]
fn what_is_no_push_is_refused() {
    let a = "a".repeat(40);
    let z = "0".repeat(40);
    let line = |l: String| {
        let mut o = Vec::new();
        pktline::put(&mut o, l.as_bytes());
        o.extend_from_slice(pktline::FLUSH);
        o
    };
    let endless: Vec<u8> = (0..20_000)
        .flat_map(|i| {
            let mut o = Vec::new();
            pktline::put(&mut o, format!("{z} {a} refs/heads/feature/{i}").as_bytes());
            o
        })
        .collect();
    for (body, want) in [
        (b"GET / HTTP/1.1".to_vec(), "malformed"),
        (b"00".to_vec(), "malformed"),
        (Vec::new(), "malformed"),
        (endless, "malformed"),
        (line(format!("{z} {a}")), "malformed"),
        (line(format!("{z}  {a} {X}")), "malformed"),
        (line(format!("{0} {0} {X}", "a".repeat(64))), "malformed"),
        (line(format!("push-cert\0{CAPS}")), "malformed"),
        (line(format!("shallow {a}")), "malformed"),
        (
            line(format!("{z} {a} {X}\0report-status push-options")),
            "capability",
        ),
        (
            line(format!("{z} {a} {X}\0report-status push-cert=1")),
            "capability",
        ),
        (
            line(format!("{z} {a} {X}\0object-format=sha256")),
            "capability",
        ),
        // a new branch without a pack
        (line(format!("{z} {a} {X}\0{CAPS}")), "pack"),
    ] {
        assert_eq!(
            kind(&mut judge(STRICT, &[]), &body, &[]),
            want,
            "{:?}",
            String::from_utf8_lossy(&body[..body.len().min(200)])
        );
    }
}

#[test]
fn gits_probe_and_deletes_come_without_a_pack() {
    let (out, r) = run(&mut judge(STRICT, &[]), b"0000", 4, &[]);
    assert_eq!((out.as_slice(), r), (&b"0000"[..], Ok(vec![])));
    assert_eq!(kind(&mut judge(STRICT, &[]), b"0000PACK", &[]), "malformed");
    let a = Oid::of("commit", b"a");
    let rules = "mode: read-write, push: ['feature/*'], delete: true";
    let body = commands(&[(a, Oid::ZERO, X)]);
    assert!(run(&mut judge(rules, &[(X, a)]), &body, 9, &[]).1.is_ok());
    let more = [&body[..], &pack(&[])].concat();
    assert_eq!(kind(&mut judge(rules, &[(X, a)]), &more, &[]), "malformed");
}

#[test]
fn a_commit_cannot_hide() {
    let main = Oid::of("commit", b"main");
    let other = Oid::of("commit", b"on another fork");
    let good = commit(&[main], true, "good");
    let bad = commit(&[main], false, "bad");
    let top = commit(&[commit_oid(&bad)], true, "top");
    let refs = [("refs/heads/main", main)];
    let push =
        |new: Oid, entries: &[Entry]| [commands(&[(Oid::ZERO, new, X)]), pack(entries)].concat();
    for (what, body, want) in [
        (
            "signed",
            push(commit_oid(&good), &[Entry::Whole(1, good.clone())]),
            "ok",
        ),
        (
            "unsigned",
            push(commit_oid(&bad), &[Entry::Whole(1, bad.clone())]),
            "commit_not_signed",
        ),
        (
            "unsigned under a signed one",
            push(
                commit_oid(&top),
                &[Entry::Whole(1, top.clone()), Entry::Whole(1, bad.clone())],
            ),
            "commit_not_signed",
        ),
        (
            "behind a delta in the pack",
            push(
                commit_oid(&bad),
                &[
                    Entry::Whole(1, good.clone()),
                    Entry::Ofs(0, delta(&good, &bad)),
                ],
            ),
            "commit_not_signed",
        ),
        (
            "behind a delta on something not here",
            push(commit_oid(&bad), &[Entry::Ref(main, delta(b"main", &bad))]),
            "commit_not_signed",
        ),
        (
            "not sent at all",
            push(commit_oid(&top), &[Entry::Whole(1, top.clone())]),
            "commit_not_signed",
        ),
        // the forge holds it for a fork, so it takes the push; the rules did not let it in here
        (
            "already at the forge, under no branch",
            push(other, &[]),
            "commit_not_signed",
        ),
        (
            "beside the pushed ones",
            push(
                commit_oid(&good),
                &[Entry::Whole(1, good.clone()), Entry::Whole(1, bad.clone())],
            ),
            "commit_not_signed",
        ),
        ("a branch at an existing tip", push(main, &[]), "ok"),
    ] {
        assert_eq!(kind(&mut judge(STRICT, &refs), &body, &[]), want, "{what}");
    }
    // a tag brings its commits too
    let t = tag(commit_oid(&bad), "v1", true);
    let body = [
        commands(&[(Oid::ZERO, Oid::of("tag", &t), "refs/tags/v1")]),
        pack(&[Entry::Whole(TAG, t), Entry::Whole(1, bad)]),
    ]
    .concat();
    assert_eq!(
        kind(&mut judge(STRICT, &refs), &body, &[]),
        "commit_not_signed"
    );
}

#[test]
fn history_of_the_forge_need_not_be_signed() {
    // main moved on since the branch began, and git sent two old unsigned commits again
    let main = Oid::of("commit", b"main");
    let old = commit(&[], false, "old");
    let old2 = commit(&[commit_oid(&old)], false, "old 2");
    let new = commit(&[commit_oid(&old2)], true, "new");
    let body = [
        commands(&[(Oid::ZERO, commit_oid(&new), X)]),
        pack(&[
            Entry::Whole(1, new),
            Entry::Whole(1, old2.clone()),
            Entry::Whole(1, old),
        ]),
    ]
    .concat();
    let q = Question {
        ancestor: commit_oid(&old2),
        descendant: main,
    };
    let refs = [("refs/heads/main", main)];
    let (_, r) = run(
        &mut judge(STRICT, &refs),
        &body,
        100,
        &[(q.ancestor, q.descendant)],
    );
    assert_eq!(r, Ok(vec![q]), "one question settles all below it");
    assert_eq!(
        kind(&mut judge(STRICT, &refs), &body, &[]),
        "commit_not_signed"
    );
    // no answer is no yes
    let mut j = judge(STRICT, &refs);
    j.feed(&body, &mut Vec::new()).unwrap();
    assert_eq!(j.finish(&mut Vec::new()), Ok(Verdict::Ask(q)));
    j.answer(q, Err("503 \x1b[31m".into()));
    let d = j.finish(&mut Vec::new()).unwrap_err();
    assert_eq!(d.kind, "upstream_reply");
    assert!(!d.message.contains('\x1b'));
}

#[test]
fn a_branch_only_moves_forward() {
    let tip = Oid::of("commit", b"tip");
    let main = Oid::of("commit", b"main");
    let on_tip = commit(&[tip], true, "on the tip");
    let merge = commit(&[main, commit_oid(&on_tip)], true, "merge");
    let beside = commit(&[main], true, "beside");
    let refs = [(X, tip), ("refs/heads/main", main)];
    let push = |new: Oid, entries: &[Entry]| [commands(&[(tip, new, X)]), pack(entries)].concat();
    let forward = push(
        commit_oid(&merge),
        &[Entry::Whole(1, merge), Entry::Whole(1, on_tip)],
    );
    let rewrite = push(commit_oid(&beside), &[Entry::Whole(1, beside)]);
    let to_main = push(main, &[]);
    assert_eq!(kind(&mut judge(STRICT, &refs), &forward, &[]), "ok");
    assert_eq!(kind(&mut judge(STRICT, &refs), &rewrite, &[]), "force_push");
    assert_eq!(kind(&mut judge(STRICT, &refs), &to_main, &[]), "force_push");
    // main has merged the branch since
    for body in [&rewrite, &to_main] {
        assert_eq!(kind(&mut judge(STRICT, &refs), body, &[(tip, main)]), "ok");
    }
    let free = format!("{STRICT}, force_push: true");
    assert_eq!(kind(&mut judge(&free, &refs), &rewrite, &[]), "ok");
}

#[test]
fn tags_are_signed_objects_with_their_own_name() {
    let main = Oid::of("commit", b"main");
    let (good, plain) = (tag(main, "v1", true), tag(main, "v1", false));
    let one = |new: Oid, name: &str, e: Vec<Entry>| {
        [commands(&[(Oid::ZERO, new, name)]), pack(&e)].concat()
    };
    let of = |b: &[u8]| Oid::of("tag", b);
    let refs = [("refs/heads/main", main)];
    for (what, body, want) in [
        (
            "signed",
            one(
                of(&good),
                "refs/tags/v1",
                vec![Entry::Whole(TAG, good.clone())],
            ),
            "ok",
        ),
        (
            "unsigned",
            one(
                of(&plain),
                "refs/tags/v1",
                vec![Entry::Whole(TAG, plain.clone())],
            ),
            "tag_not_signed",
        ),
        (
            "unsigned behind a delta",
            one(
                of(&plain),
                "refs/tags/v1",
                vec![
                    Entry::Whole(TAG, good.clone()),
                    Entry::Ofs(0, delta(&good, &plain)),
                ],
            ),
            "tag_not_signed",
        ),
        (
            "under another name",
            one(
                of(&good),
                "refs/tags/v2",
                vec![Entry::Whole(TAG, good.clone())],
            ),
            "tag_not_signed",
        ),
        (
            "lightweight",
            one(main, "refs/tags/v1", vec![]),
            "tag_not_signed",
        ),
        (
            "a branch at a tag",
            one(of(&good), X, vec![Entry::Whole(TAG, good.clone())]),
            "not_a_commit",
        ),
        (
            "a branch at a blob",
            one(
                Oid::of("blob", b"x"),
                X,
                vec![Entry::Whole(BLOB, b"x".to_vec())],
            ),
            "not_a_commit",
        ),
    ] {
        assert_eq!(kind(&mut judge(STRICT, &refs), &body, &[]), want, "{what}");
    }
    let any = "mode: read-write, tags: ['v*'], signed_tags: false";
    let body = one(main, "refs/tags/v1", vec![]);
    assert_eq!(kind(&mut judge(any, &refs), &body, &[]), "ok");
}

#[test]
fn a_push_cannot_ask_without_end() {
    let heads: Vec<(String, Oid)> = (0..20)
        .map(|i| (format!("refs/heads/b{i}"), Oid::of("commit", &[i])))
        .collect();
    let refs: Vec<(&str, Oid)> = heads.iter().map(|(n, o)| (n.as_str(), *o)).collect();
    let parents: Vec<Oid> = (0..200u8).map(|i| Oid::of("commit", &[i, 1])).collect();
    // every parent is under the last branch asked about, so each costs all the questions
    let last = refs
        .iter()
        .map(|r| (r.0, r.1))
        .collect::<std::collections::BTreeMap<_, _>>()
        .values()
        .nth(7)
        .copied()
        .unwrap();
    let yes: Vec<(Oid, Oid)> = parents.iter().map(|p| (*p, last)).collect();
    let c = commit(&parents, true, "octopus");
    let body = [
        commands(&[(Oid::ZERO, commit_oid(&c), X)]),
        pack(&[Entry::Whole(1, c)]),
    ]
    .concat();
    assert_eq!(
        kind(&mut judge(STRICT, &refs), &body, &yes),
        "too_many_questions"
    );
}

/// A push that is refused in its unchanged form, damaged at random: it never panics, and
/// nothing git would act on goes up unless the judge said yes.
#[test]
fn damage_lets_nothing_through() {
    let main = Oid::of("commit", b"main");
    let good = commit(&[main], true, "good");
    let bad = commit(&[commit_oid(&good)], false, "bad");
    let body = [
        commands(&[(Oid::ZERO, commit_oid(&bad), X)]),
        pack(&[
            Entry::Whole(1, good.clone()),
            Entry::Ofs(0, delta(&good, &bad)),
        ]),
    ]
    .concat();
    let mut rng = Rng(42);
    for _ in 0..30_000 {
        let mut m = body.clone();
        for _ in 0..1 + rng.below(4) {
            let at = rng.below(m.len());
            match rng.below(3) {
                0 => m[at] = rng.next() as u8,
                1 => drop(m.remove(at)),
                _ => m.insert(at, rng.next() as u8),
            }
        }
        if rng.below(2) == 0 {
            // a right checksum lets the damage reach deeper
            if let Ok((_, n)) = pktline::section(&m) {
                if m.len() > n + 20 {
                    let sealed = seal(m[n..m.len() - 20].to_vec());
                    m.truncate(n);
                    m.extend(sealed);
                }
            }
        }
        let (out, r) = run(
            &mut judge(STRICT, &[("refs/heads/main", main)]),
            &m,
            1 + rng.below(100),
            &[],
        );
        match r {
            Err(_) => assert!(!complete(&out)),
            Ok(_) => assert!(out == b"0000", "an unsigned commit went up"),
        }
    }
}

#[test]
fn commands_sent_byte_by_byte_are_read_once() {
    // 200 000 empty lines: read again for each byte this would take hours
    let body = b"0004".repeat(200_000);
    let started = std::time::Instant::now();
    let (_, r) = run(&mut judge(STRICT, &[]), &body, 1, &[]);
    assert_eq!(r.unwrap_err().0, "malformed");
    assert!(started.elapsed().as_secs() < 10);
}

const REQUIRED: &str = "mode: read-write, push: ['feature/*'], signing: required";

#[test]
fn an_unsigned_commit_cannot_hide_behind_a_difference() {
    let base = commit(&[], false, "main");
    let main = commit_oid(&base);
    let good = commit(&[main], true, "good");
    let evil = commit(&[main], false, "unsigned, and no ref names it");
    let push = |e: Vec<Entry>| {
        let mut all = vec![Entry::Whole(COMMIT, good.clone())];
        all.extend(e);
        [
            commands(&[(Oid::ZERO, commit_oid(&good), "refs/heads/feature/x")]),
            pack(&all),
        ]
        .concat()
    };
    let judged = |rules: &str, body: &[u8], kind: Option<Kind>| {
        let mut names = Vec::new();
        let (out, r) = run_with_kinds(
            &mut judge(rules, &[("refs/heads/main", main)]),
            body,
            1000,
            &[],
            |o| {
                names.push(o);
                kind
            },
        );
        assert_eq!(complete(&out), r.is_ok());
        (r.map_or_else(|e| e.0, |_| "ok"), names.len())
    };
    let whole = push(vec![Entry::Whole(COMMIT, evil.clone())]);
    assert_eq!(judged(REQUIRED, &whole, None), ("commit_not_signed", 0));
    let thin = push(vec![Entry::Ref(main, delta(&base, &evil))]);
    for (kind, want) in [
        (Some(Kind::Commit), "commit_unread"),
        (Some(Kind::Tag), "commit_unread"),
        (None, "commit_unread"),
        (Some(Kind::Tree), "ok"),
        (Some(Kind::Blob), "ok"),
    ] {
        assert_eq!(judged(REQUIRED, &thin, kind), (want, 1), "{kind:?}");
    }
    // a difference to the difference: the base outside is what counts, and it is one question
    let chain = push(vec![
        Entry::Ref(main, delta(&base, &good)),
        Entry::Ofs(1, delta(&good, &evil)),
    ]);
    assert_eq!(
        judged(REQUIRED, &chain, Some(Kind::Commit)),
        ("commit_unread", 1)
    );
    // where no signature is asked for, neither is this
    let optional = "mode: read-write, push: ['feature/*']";
    assert_eq!(judged(optional, &thin, None), ("ok", 0));
    // many bases: a hundred at a time, and an end to it
    let many = |n: u32| {
        push(
            (0..n)
                .map(|i| Entry::Ref(Oid::of("blob", &i.to_be_bytes()), delta(b"a", b"b")))
                .collect(),
        )
    };
    for (n, want) in [
        (100, ("ok", 100)),
        (101, ("ok", 101)),
        (2000, ("ok", 2000)),
        (2001, ("commit_unread", 0)),
    ] {
        assert_eq!(judged(REQUIRED, &many(n), Some(Kind::Tree)), want);
    }
    // no answer, or one for fewer, is a refusal
    for a in [Err("timeout".to_string()), Ok(vec![])] {
        let mut j = judge(REQUIRED, &[("refs/heads/main", main)]);
        let mut out = Vec::new();
        j.feed(&thin, &mut out).unwrap();
        assert_eq!(j.finish(&mut out), Ok(Verdict::AskKinds(vec![main])));
        j.answer_kinds(&[main], a);
        assert_eq!(j.finish(&mut out).unwrap_err().kind, "upstream_reply");
        assert!(!complete(&out));
    }
}

/// `n` commits in one line on `root`, and the last of them.
fn line(root: Oid, n: usize) -> (Vec<Entry>, Vec<Oid>) {
    let mut names = vec![root];
    let entries = (0..n).map(|i| {
        let c = commit(&names[names.len() - 1..], false, &i.to_string());
        names.push(commit_oid(&c));
        Entry::Whole(COMMIT, c)
    });
    let entries = entries.collect();
    (entries, names)
}

#[test]
fn history_is_walked_once_and_not_without_end() {
    let root = Oid::of("commit", b"root");
    let (entries, names) = line(root, 2000);
    let p = pack(&entries);
    let refs: Vec<String> = (0..500)
        .map(|i| format!("refs/heads/feature/{i}"))
        .collect();
    let steps = |to: &dyn Fn(usize) -> Oid, limit: usize| {
        let at: Vec<(&str, Oid)> = refs.iter().map(|r| (r.as_str(), root)).collect();
        let cmds: Vec<(Oid, Oid, &str)> = refs
            .iter()
            .enumerate()
            .map(|(i, r)| (root, to(i), r.as_str()))
            .collect();
        let limits = Limits {
            steps: limit,
            ..Limits::default()
        };
        let mut j = judge_with("mode: read-write, push: ['feature/*']", &at, limits);
        kind(&mut j, &[commands(&cmds), p.clone()].concat(), &[])
    };
    // all to one commit: one walk of 2000 commits with a parent each, however many branches
    let last = names[2000];
    assert_eq!(steps(&|_| last, 4000), "ok");
    assert_eq!(steps(&|_| last, 3999), "too_much_history");
    // each to its own
    let own = |i: usize| names[2000 - i];
    assert_eq!(steps(&own, 100_000), "too_much_history");
    assert_eq!(steps(&own, 2_000_000), "ok");
}

#[test]
fn the_walk_for_signatures_goes_on_after_a_question() {
    // twenty lines, each on a commit of its own that only the forge knows
    let outs: Vec<Oid> = (0..20u8).map(|i| Oid::of("commit", &[i])).collect();
    let mut entries = Vec::new();
    let mut tips = Vec::new();
    for o in &outs {
        let c = commit(&[*o], true, "m");
        tips.push(commit_oid(&c));
        entries.push(Entry::Whole(COMMIT, c));
    }
    let top = commit(&tips, true, "all");
    entries.push(Entry::Whole(COMMIT, top.clone()));
    let main = Oid::of("commit", b"main");
    let body = [
        commands(&[(Oid::ZERO, commit_oid(&top), "refs/heads/feature/x")]),
        pack(&entries),
    ]
    .concat();
    let yes: Vec<(Oid, Oid)> = outs.iter().map(|o| (*o, main)).collect();
    let refs = [("refs/heads/main", main)];
    let (_, r) = run(&mut judge(REQUIRED, &refs), &body, 1000, &yes);
    assert_eq!(r.unwrap().len(), 20);
    assert_eq!(
        kind(&mut judge(REQUIRED, &refs), &body, &yes[..19]),
        "commit_not_signed"
    );
}

#[test]
fn a_message_changes_nothing_on_a_terminal() {
    let blob = b"x".to_vec();
    let name = "refs/heads/feature/\u{9b}2J\u{202e}x\u{200b}\u{85}";
    let body = [
        commands(&[(Oid::ZERO, Oid::of("blob", &blob), name)]),
        pack(&[Entry::Whole(BLOB, blob)]),
    ]
    .concat();
    let mut j = judge("mode: read-write, push: ['feature/*']", &[]);
    let (kind, message) = run(&mut j, &body, 1000, &[]).1.unwrap_err();
    assert_eq!(kind, "not_a_commit");
    assert!(
        message.contains(r"\u{9b}2J\u{202e}x\u{200b}\u{85}"),
        "{message}"
    );
    assert!(message.chars().all(|c| matches!(c, ' '..='~')), "{message}");
}

/// libgit2 names the bases of its deltas, git too where it is not told of `ofs-delta`. A base may
/// then be a delta of the same pack, whose name only applying it tells.
#[test]
fn deltas_that_name_deltas_of_the_same_pack() {
    let dir = std::env::temp_dir().join(format!("sekimore-gw-names-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let git = |args: &[&str], input: &str| {
        use std::io::Write;
        let mut p = std::process::Command::new("git")
            .current_dir(&dir)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", &dir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        p.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let o = p.wait_with_output().unwrap();
        assert!(o.status.success());
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    };
    git(&["init", "-q", "."], "");
    let mut names = String::new();
    for i in 0..30 {
        let text: String = (0..200)
            .map(|k| format!("line {k} {}\n", if k < i * 3 { i } else { 0 }))
            .collect();
        names += &git(&["hash-object", "-w", "--stdin"], &text);
        names += "\n";
    }
    let main = Oid::of("commit", b"main");
    let commands = commands(&[(main, main, "refs/heads/feature/x")]);
    let refs = [("refs/heads/main", main), ("refs/heads/feature/x", main)];
    for by_place in [true, false] {
        let mut args = vec!["pack-objects", "-q", "--window=50", "--depth=50", "p"];
        if by_place {
            args.push("--delta-base-offset");
        }
        let made = git(&args, &names);
        let p = std::fs::read(dir.join(format!("p-{made}.pack"))).unwrap();
        let depth = git(&["verify-pack", "-v", &format!("p-{made}.idx")], "");
        assert!(depth.contains("chain length = 5"), "no chain to test with");
        let body = [commands.clone(), p].concat();
        let (_, r) = run_with_kinds(&mut judge(REQUIRED, &refs), &body, 1000, &[], |o| {
            panic!("asked for {o}")
        });
        assert_eq!(r, Ok(vec![]), "by place: {by_place}");
        // without room for it, what was not named is asked for, and nobody knows it
        let limits = Limits {
            plain: 0,
            ..Limits::default()
        };
        let mut asked = 0;
        let (_, r) = run_with_kinds(
            &mut judge_with(REQUIRED, &refs, limits),
            &body,
            1000,
            &[],
            |_| {
                asked += 1;
                None
            },
        );
        assert_eq!((asked == 0, r.is_ok()), (by_place, by_place));
        if let Err((kind, why)) = r {
            assert!(
                kind == "commit_unread" && why.contains("push --no-thin"),
                "{why}"
            );
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_answer_to_another_question_is_not_taken() {
    let main = Oid::of("commit", b"main");
    let good = commit(&[main], true, "good");
    let mut all = vec![Entry::Whole(COMMIT, good.clone())];
    all.extend(
        (0..150u32).map(|i| Entry::Ref(Oid::of("blob", &i.to_be_bytes()), delta(b"a", b"b"))),
    );
    let body = [
        commands(&[(Oid::ZERO, commit_oid(&good), "refs/heads/feature/x")]),
        pack(&all),
    ]
    .concat();
    let mut j = judge(REQUIRED, &[("refs/heads/main", main)]);
    let mut out = Vec::new();
    j.feed(&body, &mut out).unwrap();
    let mut ask = |j: &mut PushJudge| match j.finish(&mut out) {
        Ok(Verdict::AskKinds(n)) => n,
        other => panic!("{other:?}"),
    };
    let first = ask(&mut j);
    let blobs = |n: usize| Ok(vec![Some(Kind::Blob); n]);
    j.answer_kinds(&first, blobs(100));
    // the first answer again, and a part of it as long as what is left
    j.answer_kinds(&first, blobs(100));
    j.answer_kinds(&first[..50], blobs(50));
    let second = ask(&mut j);
    assert_eq!(second.len(), 50);
    assert!(second.iter().all(|o| !first.contains(o)));
    j.answer_kinds(&second, blobs(50));
    // and one that nobody asked for
    j.answer_kinds(&[], Err("late".into()));
    assert_eq!(j.finish(&mut out), Ok(Verdict::Allowed));
}
