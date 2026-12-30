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
    let a = rt.clone().ask(f, f.request(m).unwrap()).await;
    a.map(|a| a.message)
}

/// The zone's end of a connection to the port.
async fn client(rt: &Arc<Runtime>) -> TcpStream {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    let (gateway, _) = l.accept().await.unwrap();
    tokio::spawn(rt.clone().client(gateway, Fingerprint::of(&key())));
    c
}

async fn send(c: &mut TcpStream, m: &[u8]) -> Vec<u8> {
    c.write_all(&framed(m)).await.unwrap();
    receive(c, MAX_REPLY).await.unwrap()
}

fn because(why: &str) -> Vec<u8> {
    [vec![6], framed(why.as_bytes())].concat()
}

/// The host's end of a new stream.
fn host(s: &Shared) -> UnixStream {
    let (a, b) = UnixStream::pair().unwrap();
    s.signer.give(a);
    b
}

async fn closed(h: &mut UnixStream) {
    let end = timeout(Duration::from_secs(5), receive(h, MAX_REQUEST)).await;
    assert!(matches!(end, Ok(Err(_))), "not closed: {end:?}");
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

/// The host is gone and the end of its stream did not come: its next one closes that, also while
/// nobody asks for a signature.
#[tokio::test]
async fn a_new_stream_ends_the_one_before_at_once() {
    let shared = Shared::for_tests();
    let rt = tenant(&shared);
    let mut old = host(&shared);
    assert!(shared.signer.is_there());
    let new = host(&shared);
    closed(&mut old).await;
    tokio::spawn(answers(new));
    assert_eq!(ask(&rt, &sign(1)).await.unwrap(), signature(&sign(1)));
}

/// The host starts again while it is asked: nobody waits for an answer of the one that is gone, and
/// the tenant that asked has no pause for it.
#[tokio::test(start_paused = true)]
async fn a_new_stream_ends_the_request_on_the_one_before() {
    let shared = Shared::for_tests();
    let (a, b) = (tenant(&shared), tenant(&shared));
    let mut old = host(&shared);
    let me = a.clone();
    let asked = tokio::spawn(async move { ask(&me, &sign(1)).await });
    receive(&mut old, MAX_REQUEST).await.unwrap();
    let waits = tokio::spawn(async move { ask(&b, &sign(2)).await });
    let t0 = Instant::now();
    tokio::spawn(answers(host(&shared)));
    assert_eq!(asked.await.unwrap().unwrap(), REFUSAL);
    assert_eq!(waits.await.unwrap().unwrap(), signature(&sign(2)));
    assert_eq!(ask(&a, &sign(3)).await.unwrap(), signature(&sign(3)));
    assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
    closed(&mut old).await;
}

/// Git with many jobs: more connections than are served at once wait, and none is hung up on.
#[tokio::test]
async fn more_connections_than_places_wait() {
    let shared = Shared::for_tests();
    let rt = tenant(&shared);
    tokio::spawn(answers(host(&shared)));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = l.local_addr().unwrap();
    tokio::spawn(rt.clone().accept(l, Fingerprint::of(&key())));
    let mut all = vec![];
    for _ in 0..CONNECTIONS * 2 {
        let mut c = TcpStream::connect(to).await.unwrap();
        c.write_all(&framed(&sign(1))).await.unwrap();
        all.push(c);
    }
    for mut c in all {
        assert_eq!(
            receive(&mut c, MAX_REPLY).await.unwrap(),
            signature(&sign(1))
        );
    }
}

/// Who hangs up while it waits for its turn gives its place back, and the host is not asked for it.
#[tokio::test]
async fn a_client_that_leaves_the_queue_is_not_asked_for() {
    let shared = Shared::for_tests();
    let (a, b) = (tenant(&shared), tenant(&shared));
    let mut h = host(&shared);
    let first = tokio::spawn(async move { ask(&a, &sign(1)).await });
    let m = receive(&mut h, MAX_REQUEST).await.unwrap();
    let mut c = client(&b).await;
    c.write_all(&framed(&sign(2))).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(b.signing.limits.try_lock().is_err(), "it does not wait");
    drop(c);
    let left = timeout(Duration::from_secs(5), b.signing.limits.lock()).await;
    assert!(left.is_ok(), "it still waits");
    drop(left);
    h.write_all(&framed(&signature(&m))).await.unwrap();
    assert!(first.await.unwrap().is_ok());
    let more = timeout(Duration::from_millis(300), receive(&mut h, MAX_REQUEST)).await;
    assert!(more.is_err(), "the host was asked");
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
    assert!(
        e.contains("a pause of 2 seconds more") && e.ends_with("ask them before you try again"),
        "{e}"
    );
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
    assert!(l.may_ask(t + PAUSE_MAX - Duration::from_secs(1)).is_err());
    assert!(l.may_ask(t + PAUSE_MAX).is_ok());
    l.signed(t);
    l.failed(t);
    assert_eq!(l.pause, PAUSE);
}

/// Every answer is that to the request before: none is handed on, and the stream does not stay.
#[tokio::test(start_paused = true)]
async fn a_stream_whose_answers_are_shifted_by_one_is_closed() {
    let shared = Shared::for_tests();
    let (a, b) = (tenant(&shared), tenant(&shared));
    let mut h = host(&shared);
    let shifted = tokio::spawn(async move {
        let mut last = signature(&sign(9));
        while let Ok(m) = receive(&mut h, MAX_REQUEST).await {
            h.write_all(&framed(&last)).await.unwrap();
            last = signature(&m);
        }
    });
    assert_eq!(ask(&a, &sign(1)).await.unwrap(), REFUSAL);
    assert!(!shared.signer.is_there());
    let end = timeout(Duration::from_secs(5), shifted).await;
    assert!(end.is_ok(), "closed");
    assert_eq!(ask(&b, &sign(2)).await.unwrap_err(), NONE);
    tokio::spawn(answers(host(&shared)));
    assert_eq!(ask(&b, &sign(2)).await.unwrap(), signature(&sign(2)));
}

/// An answer of another kind.
#[tokio::test]
async fn a_stream_with_an_answer_that_is_none_is_closed() {
    let shared = Shared::for_tests();
    let rt = tenant(&shared);
    let mut h = host(&shared);
    let asked = tokio::spawn(async move { ask(&rt, &sign(1)).await });
    receive(&mut h, MAX_REQUEST).await.unwrap();
    h.write_all(&framed(&[6])).await.unwrap();
    assert_eq!(asked.await.unwrap().unwrap(), REFUSAL);
    closed(&mut h).await;
}

/// One answer too many: the host sees the end of its stream, and so can open another.
#[tokio::test]
async fn a_stream_with_an_answer_left_over_is_closed() {
    let shared = Shared::for_tests();
    let rt = tenant(&shared);
    let mut h = host(&shared);
    let me = rt.clone();
    let asked = tokio::spawn(async move { ask(&me, &sign(1)).await });
    let m = receive(&mut h, MAX_REQUEST).await.unwrap();
    for _ in 0..2 {
        h.write_all(&framed(&signature(&m))).await.unwrap();
    }
    assert_eq!(asked.await.unwrap().unwrap(), signature(&sign(1)));
    assert_eq!(ask(&rt, &sign(2)).await.unwrap_err(), NONE);
    closed(&mut h).await;
}

/// The rules change while the request waits for that of another tenant: the host is not asked.
#[tokio::test]
async fn what_waits_when_the_rules_change_does_not_reach_the_host() {
    let shared = Shared::for_tests();
    let (a, b) = (tenant(&shared), tenant(&shared));
    let mut h = host(&shared);
    let first = tokio::spawn(async move { ask(&a, &sign(1)).await });
    let m = receive(&mut h, MAX_REQUEST).await.unwrap();
    let me = b.clone();
    let waits = tokio::spawn(async move { ask(&me, &sign(2)).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    b.set_rules(TenantRules::default());
    h.write_all(&framed(&signature(&m))).await.unwrap();
    assert!(first.await.unwrap().is_ok());
    let more = timeout(Duration::from_millis(300), receive(&mut h, MAX_REQUEST)).await;
    assert!(more.is_err(), "the host was asked");
    assert_eq!(waits.await.unwrap().unwrap_err(), OFF);
}

/// However long the others take, a tenant gets its turn.
#[tokio::test(start_paused = true)]
async fn slow_tenants_do_not_make_others_be_refused() {
    let shared = Shared::for_tests();
    let mut h = host(&shared);
    tokio::spawn(async move {
        while let Ok(m) = receive(&mut h, MAX_REQUEST).await {
            tokio::time::sleep(ANSWER - Duration::from_secs(1)).await;
            h.write_all(&framed(&signature(&m))).await.unwrap();
        }
    });
    let all: Vec<_> = (1..=4)
        .map(|n| {
            let rt = tenant(&shared);
            tokio::spawn(async move { ask(&rt, &sign(n)).await == Ok(signature(&sign(n))) })
        })
        .collect();
    for a in all {
        assert!(a.await.unwrap());
    }
}

#[tokio::test(start_paused = true)]
async fn all_tenants_together_stay_below_what_the_host_gives() {
    let shared = Shared::for_tests();
    tokio::spawn(answers(host(&shared)));
    for _ in 0..DAY_ALL / DAY_MAX {
        let rt = tenant(&shared);
        for _ in 0..DAY_MAX {
            ask(&rt, &sign(1)).await.unwrap();
        }
    }
    let rt = tenant(&shared);
    let e = ask(&rt, &sign(1)).await.unwrap_err();
    assert!(e.contains("all tenants"), "{e}");
    tokio::time::sleep(DAY).await;
    assert!(ask(&rt, &sign(1)).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn after_a_list_that_failed_the_host_is_left_alone_too() {
    let shared = Shared::for_tests();
    let rt = tenant(&shared);
    let mut h = host(&shared);
    let asked = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let n = asked.clone();
    tokio::spawn(async move {
        while receive(&mut h, MAX_REQUEST).await.is_ok() {
            n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            h.write_all(&framed(&[5])).await.unwrap();
        }
    });
    for _ in 0..50 {
        assert!(ask(&rt, &[11]).await.is_err());
    }
    assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_refusal_takes_its_time_and_the_client_can_ask_why() {
    let shared = Shared::for_tests();
    let rt = tenant(&shared);
    let mut c = client(&rt).await;
    let t0 = Instant::now();
    for _ in 0..3 {
        // remove all keys
        assert_eq!(send(&mut c, &[19]).await, REFUSAL);
    }
    assert!(t0.elapsed() >= REFUSED * 3, "{:?}", t0.elapsed());
    let why = send(&mut c, WHY).await;
    assert!(
        String::from_utf8_lossy(&why).contains("remove all keys"),
        "{why:?}"
    );

    assert_eq!(send(&mut c, &sign(1)).await, REFUSAL);
    assert_eq!(send(&mut c, WHY).await, because(NONE));

    let mut h = host(&shared);
    tokio::spawn(async move {
        // a locked agent, then one that signs
        receive(&mut h, MAX_REQUEST).await.unwrap();
        h.write_all(&framed(&[12, 0, 0, 0, 0])).await.unwrap();
        answers(h).await;
    });
    assert_eq!(send(&mut c, &[11]).await, [12, 0, 0, 0, 0]);
    assert_eq!(send(&mut c, WHY).await, because(MISSING));
    assert_eq!(send(&mut c, &sign(1)).await, signature(&sign(1)));
    assert_eq!(send(&mut c, WHY).await, because(""));
}
