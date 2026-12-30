#![allow(clippy::unwrap_used)]
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
    EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair,
};

use super::*;

mod rsa;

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
        ("ecdsa-sha2-nistp384", 0),
        ("ecdsa-sha2-nistp521", 0),
        ("sk-ecdsa-sha2-nistp256@openssh.com", 0),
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
    assert_eq!((got.hash(), got.digest()), (Hash::Sha512, &[9; 64][..]));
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

type Sign = dyn Fn(&[u8]) -> Vec<u8>;

/// A key that signs, in place of the agent: the public key, the algorithm and the flags to ask
/// with, and what the agent answers to a request over `data`.
struct Signer {
    key: Vec<u8>,
    algorithm: &'static str,
    flags: u32,
    sign: Box<Sign>,
}

fn base64(s: &str) -> Vec<u8> {
    base64::prelude::BASE64_STANDARD.decode(s).unwrap()
}

fn mpint(n: &[u8]) -> Vec<u8> {
    let first = n.iter().position(|b| *b != 0).unwrap();
    let sign: &[u8] = if n[first] >= 0x80 { &[0] } else { &[] };
    s(&[sign, &n[first..]].concat())
}

fn ed25519() -> Signer {
    let pair = Ed25519KeyPair::from_seed_unchecked(&[5; 32]).unwrap();
    Signer {
        key: [s(b"ssh-ed25519"), s(pair.public_key().as_ref())].concat(),
        algorithm: "ssh-ed25519",
        flags: 0,
        sign: Box::new(move |d| [s(b"ssh-ed25519"), s(pair.sign(d).as_ref())].concat()),
    }
}

/// The public key and what signs with it. `curve` is its name in the key.
fn ecdsa(
    name: &'static str,
    curve: &str,
    how: &'static EcdsaSigningAlgorithm,
) -> (Vec<u8>, impl Fn(&[u8]) -> Vec<u8> + use<>) {
    let random = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(how, &random).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(how, pkcs8.as_ref(), &random).unwrap();
    let key = [
        s(name.as_bytes()),
        s(curve.as_bytes()),
        s(pair.public_key().as_ref()),
    ]
    .concat();
    let sign = move |d: &[u8]| {
        let v = pair.sign(&random, d).unwrap();
        let (a, b) = v.as_ref().split_at(v.as_ref().len() / 2);
        [s(name.as_bytes()), s(&[mpint(a), mpint(b)].concat())].concat()
    };
    (key, sign)
}

/// What a security key puts its signature over, and what follows it: touched, the 7th time.
fn touched(application: &[u8], data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let hash = |b: &[u8]| ring::digest::digest(&ring::digest::SHA256, b);
    let after = vec![1, 0, 0, 0, 7];
    let over = [hash(application).as_ref(), &after, hash(data).as_ref()].concat();
    (over, after)
}

fn verified() -> Vec<Signer> {
    let mut all = vec![ed25519()];
    let (key, sign) = ecdsa(
        "ecdsa-sha2-nistp256",
        "nistp256",
        &ECDSA_P256_SHA256_FIXED_SIGNING,
    );
    all.push(Signer {
        key,
        algorithm: "ecdsa-sha2-nistp256",
        flags: 0,
        sign: Box::new(sign),
    });
    let (key, sign) = ecdsa(
        "ecdsa-sha2-nistp384",
        "nistp384",
        &ECDSA_P384_SHA384_FIXED_SIGNING,
    );
    all.push(Signer {
        key,
        algorithm: "ecdsa-sha2-nistp384",
        flags: 0,
        sign: Box::new(sign),
    });
    let name = "sk-ecdsa-sha2-nistp256@openssh.com";
    let (key, sign) = ecdsa(name, "nistp256", &ECDSA_P256_SHA256_FIXED_SIGNING);
    all.push(Signer {
        key: [key, s(b"ssh:")].concat(),
        algorithm: name,
        flags: 0,
        sign: Box::new(move |d| {
            let (over, after) = touched(b"ssh:", d);
            [sign(&over), after].concat()
        }),
    });
    let name = "sk-ssh-ed25519@openssh.com";
    let pair = Ed25519KeyPair::from_seed_unchecked(&[6; 32]).unwrap();
    all.push(Signer {
        key: [
            s(name.as_bytes()),
            s(pair.public_key().as_ref()),
            s(b"ssh:git"),
        ]
        .concat(),
        algorithm: name,
        flags: 0,
        sign: Box::new(move |d| {
            let (over, after) = touched(b"ssh:git", d);
            [s(name.as_bytes()), s(pair.sign(&over).as_ref()), after].concat()
        }),
    });
    for (algorithm, flags, signature) in [
        ("rsa-sha2-256", 2, rsa::SHA256),
        ("rsa-sha2-512", 4, rsa::SHA512),
    ] {
        all.push(Signer {
            key: base64(rsa::KEY),
            algorithm,
            flags,
            sign: Box::new(move |_| [s(algorithm.as_bytes()), s(&base64(signature))].concat()),
        });
    }
    all
}

fn answer(signature: &[u8]) -> Vec<u8> {
    [vec![14], s(signature)].concat()
}

#[test]
fn a_signature_goes_back_only_if_it_is_of_the_key_over_the_request() {
    for k in verified() {
        let name = k.algorithm;
        let f = filter(&k.key);
        let request = f.request(&ask(&k.key, &good(), k.flags)).unwrap();
        let right = (k.sign)(&good());
        let r = f.reply(&request, &answer(&right)).expect(name);
        assert_eq!(r.message, answer(&right), "{name}");

        // the late answer to another request
        let other = blob(b"git", b"", b"sha512", &[8; 64]);
        let later = f.request(&ask(&k.key, &other, k.flags)).unwrap();
        assert_eq!(
            f.reply(&later, &answer(&right)),
            Err(Failed::Signature),
            "{name}"
        );

        let junk = [right.clone(), vec![0; 200_000]].concat();
        let only_name = s(name.as_bytes());
        let random = [s(name.as_bytes()), s(&[0x5a; 64])].concat();
        for wrong in [junk, only_name, random] {
            assert_eq!(
                f.reply(&request, &answer(&wrong)),
                Err(Failed::Signature),
                "{name}"
            );
        }
        for i in 0..right.len() {
            let mut wrong = right.clone();
            wrong[i] ^= 1;
            assert_eq!(
                f.reply(&request, &answer(&wrong)),
                Err(Failed::Signature),
                "{name}, byte {i}"
            );
            assert_eq!(
                f.reply(&request, &answer(&right[..i])),
                Err(Failed::Signature),
                "{name}, {i} bytes"
            );
        }
    }
}

#[test]
fn the_form_is_checked_of_what_cannot_be_verified() {
    let p521 = [
        s(b"ecdsa-sha2-nistp521"),
        s(b"nistp521"),
        s(&[&[4][..], &[7; 132]].concat()),
    ]
    .concat();
    let short_rsa = [s(b"ssh-rsa"), mpint(&[1, 0, 1]), mpint(&[0xc1; 128])].concat();
    let n = |len: usize| mpint(&vec![1; len]);
    let ec = |a: Vec<u8>, b: Vec<u8>| [s(b"ecdsa-sha2-nistp521"), s(&[a, b].concat())].concat();
    let rsa = |len: usize| [s(b"rsa-sha2-512"), s(&vec![3; len])].concat();
    for (key, flags, good_form, bad_form) in [
        (
            p521,
            0,
            vec![ec(n(66), n(66)), ec(n(66), n(64))],
            vec![
                ec(n(67), n(66)),
                ec(n(66), vec![]),
                ec(n(66), [n(66), vec![0]].concat()),
                ec(s(&[0, 1]), n(66)),
                ec(s(&[0x80]), n(66)),
                ec(s(b""), n(66)),
                [ec(n(66), n(66)), vec![0]].concat(),
            ],
        ),
        (
            short_rsa,
            4,
            vec![rsa(128)],
            vec![rsa(127), rsa(129), rsa(0), [rsa(128), vec![0]].concat()],
        ),
    ] {
        let f = filter(&key);
        let request = f.request(&ask(&key, &good(), flags)).unwrap();
        for g in good_form {
            assert_eq!(f.reply(&request, &answer(&g)).unwrap().message, answer(&g));
        }
        for b in bad_form {
            assert_eq!(
                f.reply(&request, &answer(&b)),
                Err(Failed::Signature),
                "{b:02x?}"
            );
        }
    }
}

#[test]
fn an_answer_that_does_not_fit_is_not_handed_on() {
    let k = verified().pop().unwrap();
    let f = filter(&k.key);
    let sign = f.request(&ask(&k.key, &good(), 4)).unwrap();
    let right = answer(&(k.sign)(&good()));
    let l = list(&[(&k.key, "c")]);
    // an old agent that ignores the flags signs with SHA-1
    for other in ["ssh-rsa", "rsa-sha2-256"] {
        let m = answer(&[s(other.as_bytes()), s(&base64(rsa::SHA256))].concat());
        assert_eq!(f.reply(&sign, &m), Err(Failed::Signature), "{other}");
    }
    for (request, message) in [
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
