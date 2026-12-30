#![allow(clippy::unwrap_used)]
use ring::signature::{Ed25519KeyPair, KeyPair};

use super::*;
use crate::tenant::{Shared, TenantRules, tests::runtime_with};

fn pair() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[5; 32]).unwrap()
}

fn key() -> Vec<u8> {
    [framed(b"ssh-ed25519"), framed(pair().public_key().as_ref())].concat()
}

/// A request to sign a git object whose hash is `n` over and over.
fn sign(n: u8) -> Vec<u8> {
    let data = [
        b"SSHSIG".to_vec(),
        framed(b"git"),
        framed(b""),
        framed(b"sha512"),
        framed(&[n; 64]),
    ]
    .concat();
    [vec![13], framed(&key()), framed(&data), vec![0; 4]].concat()
}

fn signature(request: &[u8]) -> Vec<u8> {
    let data = &request[1 + 4 + key().len() + 4..request.len() - 4];
    let s = [framed(b"ssh-ed25519"), framed(pair().sign(data).as_ref())].concat();
    [vec![14], framed(&s)].concat()
}

/// Which object a request is for.
fn object(request: &[u8]) -> u8 {
    request[request.len() - 5]
}

/// A tenant whose rules name the key.
fn tenant(shared: &Arc<Shared>) -> Arc<Runtime> {
    let rt = runtime_with(shared.clone());
    assert!(rt.set_rules(rules()));
    rt
}

fn rules() -> TenantRules {
    TenantRules {
        git_signing: Some(Fingerprint::of(&key())),
        ..TenantRules::default()
    }
}

async fn ask(rt: &Arc<Runtime>, m: &[u8]) -> Result<Vec<u8>, String> {
    let f = Filter::new(Fingerprint::of(&key()));
    rt.clone().ask(f, f.request(m).unwrap()).await
}

/// The host's end of a new stream.
fn host(s: &Shared) -> UnixStream {
    let (a, b) = UnixStream::pair().unwrap();
    s.signer.give(a);
    b
}

async fn answers(mut h: UnixStream) {
    while let Ok(m) = receive(&mut h, MAX_REQUEST).await {
        h.write_all(&framed(&signature(&m))).await.unwrap();
    }
}

#[tokio::test]
async fn a_signature_comes_back_only_while_the_rules_name_the_key() {
    let shared = Shared::for_tests();
    let rt = tenant(&shared);
    let e = ask(&rt, &sign(1)).await.unwrap_err();
    assert!(e.contains("no stream"), "{e}");
    tokio::spawn(answers(host(&shared)));
    assert_eq!(ask(&rt, &sign(1)).await.unwrap(), signature(&sign(1)));
    assert!(rt.set_rules(TenantRules::default()));
    let e = ask(&rt, &sign(1)).await.unwrap_err();
    assert!(e.contains("turned off"), "{e}");
}

/// The rules change while the person sits before the dialog.
#[tokio::test]
async fn a_signature_that_comes_after_the_rules_changed_is_not_handed_out() {
    let shared = Shared::for_tests();
    let rt = tenant(&shared);
    let mut h = host(&shared);
    let me = rt.clone();
    let asked = tokio::spawn(async move { ask(&me, &sign(1)).await });
    let m = receive(&mut h, MAX_REQUEST).await.unwrap();
    rt.set_rules(TenantRules::default());
    h.write_all(&framed(&signature(&m))).await.unwrap();
    assert!(asked.await.unwrap().unwrap_err().contains("turned off"));
}

/// One tenant asks for as much as it can; the other waits for one request of it at most.
#[tokio::test]
async fn a_tenant_does_not_keep_another_from_the_agent() {
    let shared = Shared::for_tests();
    let (loud, quiet) = (tenant(&shared), tenant(&shared));
    let mut h = host(&shared);
    for _ in 0..CONNECTIONS {
        let loud = loud.clone();
        tokio::spawn(async move { ask(&loud, &sign(1)).await });
    }
    let first = receive(&mut h, MAX_REQUEST).await.unwrap();
    let q = tokio::spawn(async move { ask(&quiet, &sign(2)).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut order = vec![object(&first)];
    h.write_all(&framed(&signature(&first))).await.unwrap();
    for _ in 0..3 {
        let m = receive(&mut h, MAX_REQUEST).await.unwrap();
        order.push(object(&m));
        h.write_all(&framed(&signature(&m))).await.unwrap();
    }
    assert_eq!(order.iter().filter(|o| **o == 2).count(), 1, "{order:?}");
    assert!(order[..=2].contains(&2), "{order:?}");
    assert!(q.await.unwrap().is_ok());
}

/// The zone hangs up in the middle: the stream stays in step for the next one.
#[tokio::test]
async fn a_client_that_goes_away_does_not_cost_the_others_the_stream() {
    let shared = Shared::for_tests();
    let (a, b) = (tenant(&shared), tenant(&shared));
    let mut h = host(&shared);
    let gone = tokio::spawn(async move { ask(&a, &sign(1)).await });
    let m = receive(&mut h, MAX_REQUEST).await.unwrap();
    gone.abort();
    let next = tokio::spawn(async move { ask(&b, &sign(2)).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    h.write_all(&framed(&signature(&m))).await.unwrap();
    tokio::spawn(answers(h));
    assert_eq!(next.await.unwrap().unwrap(), signature(&sign(2)));
}

#[tokio::test(start_paused = true)]
async fn after_an_answer_that_is_late_or_wrong_the_stream_is_closed() {
    let shared = Shared::for_tests();
    let rt = tenant(&shared);
    let mut h = host(&shared);
    let t0 = Instant::now();
    assert_eq!(ask(&rt, &sign(1)).await.unwrap(), REFUSAL);
    assert!(t0.elapsed() >= ANSWER && t0.elapsed() < ANSWER * 2);
    assert!(!shared.signer.is_there());
    let _ = receive(&mut h, MAX_REQUEST).await.unwrap();
    assert!(receive(&mut h, MAX_REQUEST).await.is_err(), "closed");

    // a new stream, and more on it than was asked for
    tokio::time::sleep(PAUSE_MAX).await;
    let mut h = host(&shared);
    h.write_all(&framed(&signature(&sign(1)))).await.unwrap();
    assert!(!shared.signer.is_there());
    assert!(ask(&rt, &sign(1)).await.is_err());

    tokio::spawn(answers(host(&shared)));
    assert_eq!(ask(&rt, &sign(1)).await.unwrap(), signature(&sign(1)));
}

/// Of the two streams the later one is used, also when the earlier one is just answering.
#[tokio::test]
async fn the_last_stream_wins() {
    let shared = Shared::for_tests();
    let rt = tenant(&shared);
    let mut old = host(&shared);
    let me = rt.clone();
    let asked = tokio::spawn(async move { ask(&me, &sign(1)).await });
    let m = receive(&mut old, MAX_REQUEST).await.unwrap();
    let new = host(&shared);
    old.write_all(&framed(&signature(&m))).await.unwrap();
    assert!(asked.await.unwrap().is_ok());
    assert!(receive(&mut old, MAX_REQUEST).await.is_err(), "closed");
    tokio::spawn(answers(new));
    assert_eq!(ask(&rt, &sign(2)).await.unwrap(), signature(&sign(2)));
}

/// A person who declines is not asked again at once, and other tenants are not held up by it.
#[tokio::test(start_paused = true)]
async fn a_pause_after_no_is_the_tenants_own() {
    let shared = Shared::for_tests();
    let (a, b) = (tenant(&shared), tenant(&shared));
    let mut h = host(&shared);
    tokio::spawn(async move {
        while let Ok(m) = receive(&mut h, MAX_REQUEST).await {
            let a = match object(&m) {
                1 => vec![5],
                _ => signature(&m),
            };
            h.write_all(&framed(&a)).await.unwrap();
        }
    });
    assert_eq!(ask(&a, &sign(1)).await.unwrap(), REFUSAL);
    let e = ask(&a, &sign(3)).await.unwrap_err();
    assert!(e.contains("pause"), "{e}");
    assert!(ask(&b, &sign(2)).await.is_ok());
    tokio::time::sleep(PAUSE).await;
    assert_eq!(ask(&a, &sign(3)).await.unwrap(), signature(&sign(3)));
}

#[tokio::test(start_paused = true)]
async fn a_tenant_has_a_rate_and_a_number_for_each_day() {
    let shared = Shared::for_tests();
    let rt = tenant(&shared);
    tokio::spawn(answers(host(&shared)));
    let t0 = Instant::now();
    for _ in 0..BURST + RATE {
        ask(&rt, &sign(1)).await.unwrap();
    }
    let took = t0.elapsed();
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_secs(3),
        "{took:?}"
    );
    for _ in BURST + RATE..DAY_MAX {
        ask(&rt, &sign(1)).await.unwrap();
    }
    let e = ask(&rt, &sign(1)).await.unwrap_err();
    assert!(e.contains("in a day"), "{e}");
    assert!(
        ask(&tenant(&shared), &sign(1)).await.is_ok(),
        "another tenant"
    );
    tokio::time::sleep(DAY).await;
    assert!(ask(&rt, &sign(1)).await.is_ok());
}

#[test]
fn the_pause_grows_to_its_end_and_a_signature_ends_it() {
    let t = Instant::now();
    let mut l = Limits::new(t);
    let mut all = vec![];
    for _ in 0..9 {
        l.failed(t);
        all.push(l.pause.as_secs());
    }
    assert_eq!(all, [2, 4, 8, 16, 32, 64, 128, 256, 300]);
    assert!(l.may_sign(t + PAUSE_MAX - Duration::from_secs(1)).is_err());
    assert!(l.may_sign(t + PAUSE_MAX).is_ok());
    l.signed(t);
    l.failed(t);
    assert_eq!(l.pause, PAUSE);
}
