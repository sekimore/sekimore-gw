#![allow(clippy::unwrap_used)]
use super::*;

fn s(b: &[u8]) -> Vec<u8> {
    framed(b)
}

fn key(name: &str) -> Vec<u8> {
    [s(name.as_bytes()), s(&[7; 32])].concat()
}

fn filter(key: &[u8]) -> Filter {
    Filter::new(Fingerprint::of(key))
}

fn blob(namespace: &[u8], reserved: &[u8], hash: &[u8], digest: &[u8]) -> Vec<u8> {
    [
        b"SSHSIG".to_vec(),
        s(namespace),
        s(reserved),
        s(hash),
        s(digest),
    ]
    .concat()
}

fn good() -> Vec<u8> {
    blob(b"git", b"", b"sha512", &[9; 64])
}

fn ask(key: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    [vec![13], s(key), s(data), flags.to_be_bytes().to_vec()].concat()
}

fn list(keys: &[(&[u8], &str)]) -> Vec<u8> {
    let mut v = vec![12];
    v.extend((keys.len() as u32).to_be_bytes());
    for (k, c) in keys {
        v.extend([s(k), s(c.as_bytes())].concat());
    }
    v
}

#[test]
fn a_git_signature_goes_on_as_it_was_asked_for() {
    for (name, flags) in [
        ("ssh-ed25519", 0),
        ("sk-ssh-ed25519@openssh.com", 0),
        ("ecdsa-sha2-nistp256", 0),
        ("ecdsa-sha2-nistp521", 0),
        ("ssh-rsa", 2),
        ("ssh-rsa", 4),
    ] {
        let k = key(name);
        for data in [good(), blob(b"git", b"", b"sha256", &[9; 32])] {
            let m = ask(&k, &data, flags);
            let r = filter(&k).request(&m).unwrap();
            assert_eq!(r.to_agent(), m, "{name}");
        }
    }
    let k = key("ssh-ed25519");
    let Ok(Request::Sign(got)) = filter(&k).request(&ask(&k, &good(), 0)) else {
        panic!("not a signature");
    };
    assert_eq!((got.hash, got.digest), (Hash::Sha512, vec![9; 64]));
}

#[test]
fn only_sshsig_of_git_is_signed() {
    let k = key("ssh-ed25519");
    // what a client signs to log in: session id, 50, user, service, method, true, algorithm, key
    let login = [
        s(&[1; 32]),
        vec![50],
        s(b"git"),
        s(b"ssh-connection"),
        s(b"publickey"),
        vec![1],
        s(b"ssh-ed25519"),
        s(&k),
    ]
    .concat();
    let mut long = good();
    long.push(0);
    let mut short = good();
    short.pop();
    let cases = [
        (login, Refused::NotSshsig),
        (vec![], Refused::NotSshsig),
        (b"SSHSI".to_vec(), Refused::NotSshsig),
        (b"sshsig".to_vec(), Refused::NotSshsig),
        (b"SSHSIG".to_vec(), Refused::SshsigFields),
        (long, Refused::SshsigFields),
        (short, Refused::SshsigFields),
        (blob(b"file", b"", b"sha512", &[9; 64]), Refused::Namespace),
        (blob(b"", b"", b"sha512", &[9; 64]), Refused::Namespace),
        (blob(b"git\0", b"", b"sha512", &[9; 64]), Refused::Namespace),
        (blob(b"GIT", b"", b"sha512", &[9; 64]), Refused::Namespace),
        (
            blob(b"git", b"x", b"sha512", &[9; 64]),
            Refused::SshsigFields,
        ),
        (blob(b"git", b"", b"sha1", &[9; 20]), Refused::SshsigFields),
        (
            blob(b"git", b"", b"sha256", &[9; 64]),
            Refused::SshsigFields,
        ),
        (
            blob(b"git", b"", b"sha512", &[9; 32]),
            Refused::SshsigFields,
        ),
        (blob(b"git", b"", b"sha512", b""), Refused::SshsigFields),
    ];
    for (data, why) in cases {
        assert_eq!(
            filter(&k).request(&ask(&k, &data, 0)),
            Err(why),
            "{data:02x?}"
        );
    }
}

#[test]
fn only_the_permitted_key_with_fitting_flags() {
    let (mine, other) = (key("ssh-ed25519"), key("ecdsa-sha2-nistp256"));
    let f = filter(&mine);
    assert_eq!(f.request(&ask(&other, &good(), 0)), Err(Refused::OtherKey));
    assert_eq!(f.request(&ask(b"", &good(), 0)), Err(Refused::OtherKey));
    for (name, flags, why) in [
        // 0 would be ssh-rsa with SHA-1
        ("ssh-rsa", 0, Refused::Flags(0)),
        ("ssh-rsa", 1, Refused::Flags(1)),
        ("ssh-rsa", 6, Refused::Flags(6)),
        ("ssh-ed25519", 2, Refused::Flags(2)),
        ("ssh-ed25519", 1 << 31, Refused::Flags(1 << 31)),
        ("ssh-dss", 0, Refused::KeyType),
        ("ssh-ed25519-cert-v01@openssh.com", 0, Refused::KeyType),
    ] {
        let k = key(name);
        assert_eq!(
            filter(&k).request(&ask(&k, &good(), flags)),
            Err(why),
            "{name} {flags}"
        );
    }
}

#[test]
fn every_other_message_is_refused() {
    let k = key("ssh-ed25519");
    let f = filter(&k);
    for n in (0..=255).filter(|n| ![11, 13].contains(n)) {
        let mut m = ask(&k, &good(), 0);
        m[0] = n;
        assert_eq!(f.request(&m), Err(Refused::NotAllowed(n)));
        assert_eq!(f.request(&[n]), Err(Refused::NotAllowed(n)));
    }
    assert_eq!(f.request(&[]), Err(Refused::Malformed));
    assert_eq!(f.request(&[11, 0]), Err(Refused::Malformed));
    let m = ask(&k, &good(), 0);
    for n in 1..m.len() {
        assert_eq!(f.request(&m[..n]), Err(Refused::Malformed), "{n} bytes");
    }
    assert_eq!(
        f.request(&[m, vec![0]].concat()),
        Err(Refused::Malformed),
        "a byte more"
    );
    // a length that points far past the end
    assert_eq!(
        f.request(&[13, 255, 255, 255, 255, 0]),
        Err(Refused::Malformed)
    );
}

#[test]
fn the_list_has_the_permitted_key_only_and_not_its_comment() {
    let (mine, other) = (key("ssh-ed25519"), key("ssh-rsa"));
    let f = filter(&mine);
    let expect = |keys: &[(&[u8], &str)], has_key| Reply {
        message: list(keys),
        has_key,
    };
    let r = f.reply(
        &Request::List,
        &list(&[(&other, "work"), (&mine, "taro@laptop"), (&other, "x")]),
    );
    assert_eq!(r, Ok(expect(&[(&mine, "signing")], true)));
    for without in [list(&[(&other, "work")]), list(&[])] {
        assert_eq!(
            f.reply(&Request::List, &without),
            Ok(expect(&[], false)),
            "locked or not there"
        );
    }
    // the permitted key is one that could not sign: not shown either
    let dsa = key("ssh-dss");
    let r = filter(&dsa).reply(&Request::List, &list(&[(&dsa, "old")]));
    assert_eq!(r, Ok(expect(&[], false)));
}

#[test]
fn an_answer_that_does_not_fit_is_not_handed_on() {
    let k = key("ssh-rsa");
    let f = filter(&k);
    let sign = f.request(&ask(&k, &good(), 4)).unwrap();
    let signature = |alg: &str| [s(alg.as_bytes()), s(&[3; 256])].concat();
    let answer = |sig: &[u8]| [vec![14], s(sig)].concat();

    let right = answer(&signature("rsa-sha2-512"));
    assert_eq!(f.reply(&sign, &right).unwrap().message, right);
    let l = list(&[(&k, "c")]);
    for (request, message) in [
        // an old agent that ignores the flags signs with SHA-1
        (&sign, answer(&signature("ssh-rsa"))),
        (&sign, answer(&signature("rsa-sha2-256"))),
        (&sign, answer(b"")),
        (&sign, [right.clone(), vec![0]].concat()),
        (&sign, right[..right.len() - 1].to_vec()),
        (&sign, l.clone()),
        (&sign, vec![]),
        (&Request::List, right),
        (&Request::List, l[..l.len() - 1].to_vec()),
        (&Request::List, [l.clone(), vec![0]].concat()),
        // a count with nothing behind it
        (&Request::List, vec![12, 255, 255, 255, 255]),
    ] {
        assert_eq!(f.reply(request, &message), Err(Failed::Unexpected));
    }
    for request in [&sign, &Request::List] {
        assert_eq!(f.reply(request, &[5]), Err(Failed::Declined));
    }
}

#[test]
fn a_fingerprint_is_read_as_it_is_printed() {
    let text = "SHA256:eomEJOdcUphRs8qyRec1VM8LWI4HNJSgtt4BzZOoi1k";
    assert_eq!(Fingerprint::parse(text).unwrap().to_string(), text);
    for no in [
        "",
        "SHA256:",
        "eomEJOdcUphRs8qyRec1VM8LWI4HNJSgtt4BzZOoi1k",
        "sha256:eomEJOdcUphRs8qyRec1VM8LWI4HNJSgtt4BzZOoi1k",
        "SHA256:eomEJOdcUphRs8qyRec1VM8LWI4HNJSgtt4BzZOoi1k=",
        "SHA256:eomEJOdcUphRs8qyRec1VM8LWI4HNJSgtt4BzZOoi1",
        "SHA256:eomEJOdcUphRs8qyRec1VM8LWI4HNJSgtt4BzZOoi1k ",
        "MD5:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff",
    ] {
        assert!(Fingerprint::parse(no).is_err(), "{no:?}");
    }
}

#[test]
fn a_length_that_is_none_or_too_large_ends_the_stream() {
    assert_eq!(frame_len([0, 0, 0, 1], MAX_REQUEST), Some(1));
    assert_eq!(frame_len([0, 0, 16, 0], MAX_REQUEST), Some(MAX_REQUEST));
    for no in [[0, 0, 0, 0], [0, 0, 16, 1], [255; 4]] {
        assert_eq!(frame_len(no, MAX_REQUEST), None);
    }
}
