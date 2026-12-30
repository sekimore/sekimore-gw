//! What a zone can make the gateway take of memory, measured, over real connections.
#![allow(clippy::unwrap_used)]

mod zones;

use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use bytes::Bytes;
use sekimore_gw_forge_http::Room;
use tokio::io::AsyncReadExt;
use zones::*;

/// One test, as all of the program is measured.
#[tokio::test]
async fn a_zone_takes_no_more_than_its_part() {
    let before = NOW.load(SeqCst);
    let most = || MOST.swap(NOW.load(SeqCst), SeqCst).saturating_sub(before) / MIB;

    // 128 MiB to hold for one zone and as much to work with
    let room = Room::new(512 * MIB);
    let z = zone(&room);
    let log = Bytes::from("line of a log\n".repeat((15 << 20) / 14));
    let at = serve(z.clone(), log.clone()).await;
    // one after the other until there is no room; how long one takes is up to the machine
    let mut kept = Vec::new();
    while kept.len() < 40 {
        match ask(at, "GET", LOG, "").await {
            (s, 200) => kept.push(s),
            (_, status) => {
                assert_eq!(status, 503);
                break;
            }
        }
    }
    let good = kept.len();
    // and then many at the same time
    let more: Vec<_> = (0..20)
        .map(|_| tokio::spawn(async move { ask(at, "GET", LOG, "").await.1 }))
        .collect();
    for one in more {
        assert_eq!(one.await.unwrap(), 503);
    }
    let took = most();
    println!("{good} logs of 15 MiB not read: {took} MiB");
    assert!((5..=8).contains(&good), "{good}");
    assert!(took < 128 + 128, "{took}");

    // nobody asks for more of them, and still their memory comes back
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(301)).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    tokio::time::resume();
    let left = NOW.load(SeqCst).saturating_sub(before) / MIB;
    println!("after five minutes: {left} MiB");
    assert!(left < 15 + 8, "{left}");
    let (mut s, status) = ask(at, "GET", LOG, "").await;
    assert_eq!(status, 200);
    let mut all = Vec::new();
    let mut part = vec![0; 1 << 16];
    while all.len() < log.len() {
        let n = s.read(&mut part).await.unwrap();
        assert!(n > 0, "the answer ends after {}", all.len());
        all.extend_from_slice(&part[..n]);
    }
    assert!(all.ends_with(b"\n") && all.windows(4).any(|w| w == b"\r\n\r\n"));
    // one that was not read in time has no good end
    let mut rest = Vec::new();
    let _ = kept[0].read_to_end(&mut rest).await;
    assert!(rest.len() < log.len(), "{}", rest.len());
    drop((kept, s, all, part, rest));

    // requests and replies that are all structure
    most();
    let maps = format!("{{\"title\":[{}1]}}", "{\"a\":1},".repeat(125_000));
    let jobs: Vec<_> = (0..8)
        .map(|_| {
            let maps = maps.clone();
            tokio::spawn(async move { ask(at, "POST", PULLS, &maps).await.1 })
        })
        .collect();
    for j in jobs {
        assert_eq!(j.await.unwrap(), 400);
    }
    let took = most();
    println!("8 requests of 1 MB of small maps: {took} MiB");
    assert!(took < 64, "{took}");
    let list = format!("[{}1]", "{\"a\":1},".repeat((7 << 20) / 8));
    let at = serve(z, list.into()).await;
    let (_, status) = ask(at, "GET", PULLS, "").await;
    let took = most();
    println!("a list of 7 MiB of small maps: {took} MiB");
    assert_eq!(status, 413);
    assert!(took < 64, "{took}");
}
