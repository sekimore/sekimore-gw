//! The pack reader against packs made by hand: deltas in every order, and hostile ones.
#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use sekimore_gw_forge::Oid;
use sekimore_gw_forge::pack::{Check, Contents, Kind, Limits, Object, PackError, PackReader};
use sekimore_gw_forge::sshsig::{Fault, Signers};

fn read_with(bytes: &[u8], step: usize, limits: Limits) -> Result<Contents, PackError> {
    let mut r = PackReader::new(
        limits,
        Check {
            commits: true,
            tags: true,
            signers: Signers::default(),
        },
    );
    for part in bytes.chunks(step) {
        r.feed(part)?;
    }
    r.finish()
}

fn read(bytes: &[u8]) -> Result<Contents, PackError> {
    read_with(bytes, 4096, Limits::default())
}

fn signed(c: &Contents, oid: Oid) -> Option<bool> {
    match c.get(&oid)? {
        Object::Commit { signature, .. } => Some(signature.is_ok()),
        _ => None,
    }
}

#[test]
fn every_way_of_cutting_the_stream_reads_the_same() {
    let a = commit(&[], true, "one");
    let b = commit(&[commit_oid(&a)], false, "two");
    let t = tag(commit_oid(&b), "v1", true);
    let p = pack(&[
        Entry::Whole(COMMIT, a.clone()),
        Entry::Ofs(0, delta(&a, &b)),
        Entry::Whole(TREE, vec![]),
        Entry::Whole(BLOB, vec![b'x'; 100_000]),
        Entry::Whole(TAG, t.clone()),
    ]);
    for step in [1, 2, 3, 7, 19, 20, 21, 1000, p.len()] {
        let c = read_with(&p, step, Limits::default()).unwrap();
        assert_eq!(c.len(), 5);
        assert_eq!(
            (signed(&c, commit_oid(&a)), signed(&c, commit_oid(&b))),
            (Some(true), Some(false))
        );
        assert_eq!(
            c.get(&Oid::of("tree", b"")),
            Some(Object::Other(Kind::Tree))
        );
        let Some(Object::Tag {
            signature: Ok(()),
            target,
            name: b"v1",
        }) = c.get(&Oid::of("tag", &t))
        else {
            panic!("the tag");
        };
        assert_eq!(target, commit_oid(&b));
    }
}

#[test]
fn deltas_are_read_in_any_order_and_through_chains() {
    let bodies: Vec<Vec<u8>> = (0..6)
        .map(|i| commit(&[], i % 2 == 0, &format!("message {i}")))
        .collect();
    let names: Vec<Oid> = bodies.iter().map(|b| commit_oid(b)).collect();
    let d = |i: usize, j: usize| delta(&bodies[i], &bodies[j]);
    let packs = [
        // each on the one before, by offset, by name, and mixed
        vec![
            Entry::Whole(1, bodies[0].clone()),
            Entry::Ofs(0, d(0, 1)),
            Entry::Ofs(1, d(1, 2)),
            Entry::Ofs(2, d(2, 3)),
            Entry::Ofs(3, d(3, 4)),
            Entry::Ofs(4, d(4, 5)),
        ],
        vec![
            Entry::Whole(1, bodies[0].clone()),
            Entry::Ref(names[0], d(0, 1)),
            Entry::Ref(names[1], d(1, 2)),
            Entry::Ofs(2, d(2, 3)),
            Entry::Ref(names[3], d(3, 4)),
            Entry::Ofs(4, d(4, 5)),
        ],
        // the base last: everything waits for it, some of it for something that waits
        vec![
            Entry::Ref(names[4], d(4, 5)),
            Entry::Ref(names[3], d(3, 4)),
            Entry::Ref(names[2], d(2, 3)),
            Entry::Ref(names[0], d(0, 1)),
            Entry::Ofs(3, d(1, 2)),
            Entry::Whole(1, bodies[0].clone()),
        ],
    ];
    for (n, entries) in packs.iter().enumerate() {
        let c = read(&pack(entries)).unwrap();
        for (i, o) in names.iter().enumerate() {
            assert_eq!(signed(&c, *o), Some(i % 2 == 0), "pack {n}, commit {i}");
        }
        assert_eq!((c.unread_commits, c.unknown), (0, 0));
    }
}

#[test]
fn a_deep_chain_that_waits_for_its_base_needs_no_stack() {
    let n = 20_000;
    let bodies: Vec<Vec<u8>> = (0..n).map(|i| commit(&[], true, &i.to_string())).collect();
    let mut entries: Vec<Entry> = (1..n)
        .rev()
        .map(|i| {
            Entry::Ref(
                commit_oid(&bodies[i - 1]),
                delta(&bodies[i - 1], &bodies[i]),
            )
        })
        .collect();
    entries.push(Entry::Whole(1, bodies[0].clone()));
    assert_eq!(read(&pack(&entries)).unwrap().len(), n);
}

#[test]
fn what_has_no_base_here_is_counted_not_guessed() {
    let a = commit(&[], true, "elsewhere");
    let b = commit(&[], false, "hidden");
    let c = read(&pack(&[
        Entry::Ref(commit_oid(&a), delta(&a, &b)),
        Entry::Ofs(0, delta(&b, &a)),
    ]))
    .unwrap();
    assert_eq!((c.len(), c.unknown), (0, 2));
    // two that wait for each other
    let c = read(&pack(&[
        Entry::Ref(commit_oid(&b), delta(&b, &a)),
        Entry::Ref(commit_oid(&a), delta(&a, &b)),
    ]))
    .unwrap();
    assert_eq!((c.len(), c.unknown), (0, 2));
}

#[test]
fn a_delta_on_a_tree_or_blob_is_dropped_wherever_its_base_is() {
    let blob = vec![b'x'; 500];
    let d = delta(&blob, b"y");
    let oid = Oid::of("blob", &blob);
    let c = read(&pack(&[
        Entry::Ref(oid, d.clone()),
        Entry::Whole(BLOB, blob),
        Entry::Ofs(1, d.clone()),
        Entry::Ofs(0, d),
    ]))
    .unwrap();
    assert_eq!((c.len(), c.unknown, c.unread_commits), (1, 0, 0));
}

#[test]
fn past_a_limit_commits_are_unread_not_unseen() {
    let big = commit(&[Oid::of("commit", b"p")], true, &"m".repeat(5000));
    let small = commit(&[], true, "small");
    let p = pack(&[
        Entry::Whole(1, big.clone()),
        Entry::Ofs(0, delta(&big, &small)),
    ]);
    // too large to keep: its parents are read, its signature does not count, a delta on it is unread
    let c = read_with(
        &p,
        4096,
        Limits {
            object: 1000,
            ..Limits::default()
        },
    )
    .unwrap();
    let Some(Object::Commit {
        signature: Err(Fault::TooLarge),
        parents: [_],
    }) = c.get(&commit_oid(&big))
    else {
        panic!("{:?}", c.get(&commit_oid(&big)));
    };
    assert_eq!(c.unread_commits, 1);
    // no room to keep it: the same for the delta, but the signature was read as it passed
    let c = read_with(
        &p,
        4096,
        Limits {
            kept: 10,
            ..Limits::default()
        },
    )
    .unwrap();
    assert_eq!(
        (signed(&c, commit_oid(&big)), c.unread_commits),
        (Some(true), 1)
    );
    // no room to wait
    let p = pack(&[
        Entry::Ref(commit_oid(&big), delta(&big, &small)),
        Entry::Whole(1, big),
    ]);
    let c = read_with(
        &p,
        4096,
        Limits {
            waiting: 10,
            ..Limits::default()
        },
    )
    .unwrap();
    // what it makes is a commit for certain, and unread
    assert_eq!((c.len(), c.unknown, c.unread_commits), (1, 0, 1));
}

#[test]
fn everything_that_is_kept_counts() {
    let small = Limits {
        memory: 4 << 20,
        ..Limits::default()
    };
    let refused = |entries: &[Entry]| {
        let p = pack(entries);
        assert!(read_with(&p, 65536, Limits::default()).is_ok());
        matches!(
            read_with(&p, 65536, small.clone()),
            Err(PackError::TooMuch("commits, tags and other objects"))
        )
    };
    let n = |i: u32| format!("{i:07}");
    let long = "n".repeat(1000);
    let tags = |k: u32, long: &str| -> Vec<Entry> {
        (0..k)
            .map(|i| Entry::Whole(TAG, tag(Oid::ZERO, &(n(i) + long), false)))
            .collect()
    };
    // names of tags alone, with no room taken by their bodies
    let unkept = Limits {
        kept: 0,
        ..small.clone()
    };
    assert!(read_with(&pack(&tags(5000, &long)), 65536, unkept.clone()).is_err());
    assert!(read_with(&pack(&tags(5000, "")), 65536, unkept).is_ok());
    assert!(refused(&tags(5000, &long)));
    // names of objects, deltas that wait, and bodies
    let blobs: Vec<Entry> = (0..60_000)
        .map(|i| Entry::Whole(BLOB, n(i).into_bytes()))
        .collect();
    assert!(refused(&blobs));
    let thin: Vec<Entry> = (0..30_000)
        .map(|i| Entry::Ref(Oid::of("blob", n(i).as_bytes()), delta(b"a", b"b")))
        .collect();
    assert!(refused(&thin));
    let commits: Vec<Entry> = (0..2000)
        .map(|i| Entry::Whole(COMMIT, commit(&[], true, &(n(i) + &long.repeat(3)))))
        .collect();
    assert!(refused(&commits));
}

#[test]
fn what_a_sender_can_make_large_is_bounded() {
    let too_much = |p: &[u8], l: Limits| match read_with(p, 65536, l) {
        Err(PackError::TooMuch(what)) => what,
        other => panic!("{other:?}"),
    };
    // 64 MiB in about 64 KiB
    let bomb = pack(&[Entry::Whole(BLOB, vec![0; 64 << 20])]);
    assert!(bomb.len() < 100_000);
    assert_eq!(
        too_much(
            &bomb,
            Limits {
                inflated: 1 << 20,
                ..Limits::default()
            }
        ),
        "bytes when inflated"
    );
    assert_eq!(
        too_much(
            &bomb,
            Limits {
                pack: 10_000,
                ..Limits::default()
            }
        ),
        "bytes"
    );
    let many = [&b"PACK\0\0\0\x02\xff\xff\xff\xff"[..], &[0; 20]].concat();
    assert_eq!(too_much(&many, Limits::default()), "objects");
    // each delta of a few bytes writes the whole commit again
    let base = commit(&[], true, &"m".repeat(60_000));
    let mut entries = vec![Entry::Whole(1, base.clone())];
    entries.extend((0..100).map(|i| {
        Entry::Ofs(
            0,
            delta(&base, &[&base[..], i.to_string().as_bytes()].concat()),
        )
    }));
    assert_eq!(
        too_much(
            &pack(&entries),
            Limits {
                delta_output: 1 << 20,
                ..Limits::default()
            }
        ),
        "bytes behind deltas"
    );
    let parents = vec![Oid::of("commit", b"p"); 1000];
    let p = pack(&[Entry::Whole(1, commit(&parents, true, "m"))]);
    assert_eq!(
        too_much(
            &p,
            Limits {
                parents: 999,
                ..Limits::default()
            }
        ),
        "parents of commits"
    );
    assert!(
        read_with(
            &p,
            4096,
            Limits {
                parents: 1000,
                ..Limits::default()
            }
        )
        .is_ok()
    );
}

/// Trees and blobs are kept as a help to learn names: a limit ends the help, not the reading.
#[test]
fn what_is_kept_of_trees_and_blobs_has_limits_of_its_own() {
    let blob = |i: u32| [format!("{i:07}").as_bytes(), &[b'x'; 20_000]].concat();
    // a hundred of them, a hundred more as deltas on the first, and a chain on the last of these
    let all: Vec<Vec<u8>> = (0..200).map(blob).collect();
    let named = |base: &[u8], to: &[u8]| Entry::Ref(Oid::of("blob", base), delta(base, to));
    let mut entries: Vec<Entry> = (0..100)
        .map(|i| Entry::Whole(BLOB, all[i].clone()))
        .collect();
    entries.extend((100..200).map(|i| named(&all[0], &all[i])));
    entries.push(named(&all[199], b"near"));
    entries.push(named(b"near", b"end"));
    let p = pack(&entries);
    let unknown = |l: Limits| read_with(&p, 65536, l).unwrap().unknown;
    assert_eq!(unknown(Limits::default()), 0);
    let memory = Limits {
        memory: 1 << 20,
        ..Limits::default()
    };
    let plain = Limits {
        plain: 1 << 20,
        ..Limits::default()
    };
    let delta_output = Limits {
        delta_output: 1 << 20,
        ..Limits::default()
    };
    for l in [memory, plain, delta_output] {
        assert!(unknown(l.clone()) > 0, "{l:?}");
    }
}

#[test]
fn malformed_packs_are_errors() {
    let a = commit(&[], true, "one");
    let good = pack(&[Entry::Whole(1, a.clone())]);
    for n in 0..good.len() {
        assert_eq!(
            read(&good[..n]).err(),
            Some(PackError::Truncated),
            "cut at {n}"
        );
    }
    let raw = |h: Vec<u8>, b: &[u8]| pack(&[Entry::Raw([h, b.to_vec()].concat())]);
    let long = |kind: u8| [vec![kind << 4 | 0x80], vec![0xff; 12], vec![0]].concat();
    let mut sum = good.clone();
    *sum.last_mut().unwrap() ^= 1;
    let mut version = good.clone();
    version[7] = 4;
    for (what, p) in [
        ("a wrong checksum", sum),
        ("a version", version),
        ("bytes after the end", [&good[..], b"x"].concat()),
        ("not a pack", b"HTTP/1.1 200 OK".to_vec()),
        ("type 0", raw(object_header(0, 1), &zlib(b"x"))),
        ("type 5", raw(object_header(5, 1), &zlib(b"x"))),
        ("a size too long", raw(long(3), b"")),
        (
            "an offset too long",
            raw([object_header(6, 1), vec![0xff; 12]].concat(), b""),
        ),
        (
            "an offset of 0",
            raw([object_header(6, 1), vec![0]].concat(), &zlib(b"x")),
        ),
        (
            "an offset before the pack",
            raw([object_header(6, 1), vec![0x7f]].concat(), &zlib(b"x")),
        ),
        (
            "an offset at no object",
            raw([object_header(6, 1), vec![5]].concat(), &zlib(b"x")),
        ),
        (
            "longer than it says",
            raw(object_header(BLOB, 1), &zlib(b"xy")),
        ),
        (
            "shorter than it says",
            raw(object_header(BLOB, 3), &zlib(b"xy")),
        ),
        ("not zlib", raw(object_header(BLOB, 3), &[0xff; 40])),
        ("no commit", pack(&[Entry::Whole(1, b"hello".to_vec())])),
        ("no tag", pack(&[Entry::Whole(TAG, b"hello".to_vec())])),
        (
            "a tag with an endless name",
            pack(&[Entry::Whole(
                TAG,
                tag(commit_oid(&a), &"v".repeat(2000), true),
            )]),
        ),
        (
            "a delta for another base",
            pack(&[
                Entry::Whole(1, a.clone()),
                Entry::Ofs(0, delta(b"other", b"x")),
            ]),
        ),
        (
            "an empty delta",
            pack(&[Entry::Whole(1, a.clone()), Entry::Ofs(0, vec![])]),
        ),
        (
            "a delta with op 0",
            pack(&[
                Entry::Whole(1, a.clone()),
                Entry::Ofs(0, [delta(&a, &a), vec![0]].concat()),
            ]),
        ),
        (
            "a delta that writes too much",
            pack(&[
                Entry::Whole(1, a.clone()),
                Entry::Ofs(0, [delta(&a, &a), vec![1, b'x']].concat()),
            ]),
        ),
        (
            "a delta cut short",
            pack(&[
                Entry::Whole(1, a.clone()),
                Entry::Ofs(0, {
                    let mut d = delta(&a, &commit(&[], false, "z"));
                    d.pop();
                    d
                }),
            ]),
        ),
        (
            "a delta that copies past the base",
            pack(&[
                Entry::Whole(1, a.clone()),
                Entry::Ofs(0, [&delta(&a, b"")[..], &[0xff; 8]].concat()),
            ]),
        ),
    ] {
        assert!(
            matches!(
                read(&p),
                Err(PackError::Malformed(_) | PackError::Truncated)
            ),
            "{what}: {:?}",
            read(&p)
        );
    }
}

/// A pack with one of everything, changed at random and given a right checksum again. The
/// reader has to come back, and whatever it takes it has to have read to its end.
#[test]
fn random_damage_never_panics() {
    let a = commit(&[], true, "one");
    let b = commit(&[commit_oid(&a)], true, "two");
    let c = commit(&[commit_oid(&b), commit_oid(&a)], false, "three");
    let good = pack(&[
        Entry::Ref(commit_oid(&b), delta(&b, &c)),
        Entry::Whole(1, a.clone()),
        Entry::Ofs(1, delta(&a, &b)),
        Entry::Whole(TAG, tag(commit_oid(&c), "v1", true)),
        Entry::Whole(BLOB, b"some text".to_vec()),
        Entry::Ref(Oid::of("blob", b"not here"), delta(b"not here", b"x")),
    ]);
    let body = &good[..good.len() - 20];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let limits = Limits {
        inflated: 8 << 20,
        objects: 1000,
        delta_output: 4 << 20,
        ..Limits::default()
    };
    let (mut taken, rounds) = (0, 30_000);
    for _ in 0..rounds {
        let mut m = body.to_vec();
        for _ in 0..1 + rng.below(3) {
            let at = rng.below(m.len());
            match rng.below(5) {
                0 => m[at] = rng.next() as u8,
                1 => m[at] ^= 1 << rng.below(8),
                2 => drop(m.remove(at)),
                3 => m.insert(at, rng.next() as u8),
                _ => {
                    let to = (at + rng.below(30)).min(m.len());
                    let part = m[at..to].to_vec();
                    let into = rng.below(m.len());
                    m.splice(into..into, part);
                }
            }
        }
        let step = 1 + rng.below(200);
        taken += usize::from(read_with(&seal(m), step, limits.clone()).is_ok());
    }
    assert!(
        taken > 0 && taken < rounds,
        "{taken} of {rounds} were taken: the damage tests nothing"
    );
}

/// Random packs, each read by `git index-pack` too: whatever git finds in one, this reader has
/// under the same name, with the same parents.
#[test]
fn git_reads_the_same_in_the_same_pack() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let dir = std::env::temp_dir().join(format!("sekimore-gw-forge-{}-packs", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let git = |args: &[&str], stdin: &[u8]| {
        let mut c = Command::new("git");
        c.current_dir(&dir)
            .args(args)
            .env("HOME", &dir)
            .env("GIT_CONFIG_NOSYSTEM", "1");
        c.env_remove("GIT_DIR")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut p = c.spawn().unwrap();
        let _ = p.stdin.take().unwrap().write_all(stdin);
        let o = p.wait_with_output().unwrap();
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
        )
    };
    let mut rng = Rng(7);
    let (mut commits, mut deltas) = (0, 0);
    for round in 0..150 {
        // objects first, then an order and a form for each
        let mut bodies: Vec<(u8, Vec<u8>)> = Vec::new();
        for i in 0..2 + rng.below(30) {
            let known: Vec<Oid> = bodies
                .iter()
                .filter(|b| b.0 == COMMIT)
                .map(|b| commit_oid(&b.1))
                .collect();
            let text = format!("{round} {i} {}", "z".repeat(rng.below(300)));
            bodies.push(match rng.below(6) {
                0 => (BLOB, text.into_bytes()),
                1 if !known.is_empty() => (
                    TAG,
                    tag(
                        known[rng.below(known.len())],
                        &format!("v{i}"),
                        rng.below(2) == 0,
                    ),
                ),
                _ => {
                    let parents: Vec<Oid> = (0..rng.below(3))
                        .filter_map(|_| known.get(rng.below(known.len().max(1))).copied())
                        .collect();
                    (COMMIT, commit(&parents, rng.below(2) == 0, &text))
                }
            });
        }
        for i in (1..bodies.len()).rev() {
            bodies.swap(i, rng.below(i + 1));
        }
        // a delta stands on any object of its kind; an earlier rank keeps them free of circles
        let rank: Vec<u64> = bodies.iter().map(|_| rng.next()).collect();
        let entries: Vec<Entry> = (0..bodies.len())
            .map(|i| {
                let base = (0..bodies.len())
                    .filter(|&j| bodies[j].0 == bodies[i].0 && rank[j] < rank[i])
                    .max_by_key(|&j| rank[j]);
                let kind = ["blob", "commit", "tag"][[BLOB, COMMIT, TAG]
                    .iter()
                    .position(|k| *k == bodies[i].0)
                    .unwrap()];
                match base {
                    Some(j) if rng.below(4) > 0 => {
                        deltas += 1;
                        let d = delta(&bodies[j].1, &bodies[i].1);
                        if j < i && rng.below(2) == 0 {
                            Entry::Ofs(j, d)
                        } else {
                            Entry::Ref(Oid::of(kind, &bodies[j].1), d)
                        }
                    }
                    _ => Entry::Whole(bodies[i].0, bodies[i].1.clone()),
                }
            })
            .collect();
        let p = pack(&entries);
        let repo = format!("r{round}");
        assert!(git(&["init", "-q", "--bare", &repo], b"").0);
        let gd = format!("--git-dir={repo}");
        assert!(
            git(&[&gd, "index-pack", "--stdin"], &p).0,
            "round {round}: git does not take the pack"
        );
        let c = read_with(&p, 1 + rng.below(500), Limits::default()).unwrap();
        // `unknown` may count blobs: one that is itself a delta has no name here
        assert_eq!(c.unread_commits, 0);
        let (_, list) = git(
            &[&gd, "cat-file", "--batch-all-objects", "--batch-check"],
            b"",
        );
        let mut wanted = String::new();
        for l in list.lines().filter(|l| !l.contains(" blob ")) {
            let oid = l.split(' ').next().unwrap();
            let got = c.get(&Oid::from_hex(oid.as_bytes()).unwrap());
            match got {
                Some(Object::Commit { parents, .. }) if l.contains(" commit ") => {
                    commits += 1;
                    let body = bodies
                        .iter()
                        .find(|b| b.0 == COMMIT && commit_oid(&b.1).to_string() == oid)
                        .unwrap();
                    let said = String::from_utf8_lossy(&body.1).into_owned();
                    let theirs: Vec<&str> = said
                        .lines()
                        .filter_map(|l| l.strip_prefix("parent "))
                        .collect();
                    assert_eq!(
                        parents.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
                        theirs
                    );
                }
                Some(Object::Tag { .. }) if l.contains(" tag ") => {}
                other => panic!("round {round}: git has {l}, the reader {other:?}"),
            }
            wanted += oid;
        }
        assert!(!wanted.is_empty());
    }
    assert!(
        commits > 1000 && deltas > 1000,
        "{commits} commits, {deltas} deltas"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Whoever gives the memory asks in the middle of an object too.
#[test]
fn an_object_counts_while_it_is_unpacked() {
    let c = commit(&[], false, &"x".repeat(900_000));
    let p = pack(&[Entry::Whole(COMMIT, c)]);
    let mut r = PackReader::new(Limits::default(), Check::default());
    // some of its data is still missing
    let (most, rest) = p.split_at(p.len() - 100);
    assert!(most.len() < 10_000);
    r.feed(most).unwrap();
    assert!(r.memory() > 500_000, "{}", r.memory());
    r.feed(rest).unwrap();
    r.finish().unwrap();
}
