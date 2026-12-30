//! What the process has of the machine's memory while several zones do their worst: the allocator
//! keeps what was freed, and no count of ours sees that.
#![allow(clippy::unwrap_used)]
#![cfg(target_os = "linux")]

mod zones;

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

use sekimore_gw_forge_http::Room;
use tokio::io::AsyncReadExt;
use zones::*;

fn resident() -> usize {
    let all = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = all.lines().find(|l| l.starts_with("VmRSS:")).unwrap();
    line.split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<usize>()
        .unwrap()
        / 1024
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_process_stays_near_the_bound() {
    const BOUND: usize = 256;
    static DONE: AtomicBool = AtomicBool::new(false);
    let room = Room::new(BOUND * MIB);
    let log = "line of a log\n".repeat((7 << 20) / 14);
    let list = format!("[{}1]", "{\"a\":1},".repeat(300 << 7));
    let mut at = Vec::new();
    for _ in 0..4 {
        let z = zone(&room);
        at.push((serve(z.clone(), log.clone().into()).await, LOG));
        at.push((serve(z, list.clone().into()).await, PULLS));
    }
    let (before, counted) = (resident(), NOW.load(SeqCst) / MIB);
    let watch = std::thread::spawn(|| {
        let mut most = 0;
        while !DONE.load(SeqCst) {
            most = most.max(resident());
            std::thread::sleep(Duration::from_millis(2));
        }
        most
    });
    let started = Instant::now();
    let all: Vec<_> = (0..16)
        .map(|i| {
            let (at, what) = at[i % at.len()];
            tokio::spawn(async move {
                let mut good = [0; 2];
                for _ in 0..3 {
                    let (mut s, status) = ask(at, "GET", what, "").await;
                    good[i % 2] += usize::from(status == 200);
                    // the connection stays open: read what there is, or until nothing comes
                    let mut part = vec![0; 1 << 16];
                    let more = Duration::from_millis(300);
                    while let Ok(Ok(1..)) = tokio::time::timeout(more, s.read(&mut part)).await {}
                }
                good
            })
        })
        .collect();
    let mut good = [0; 2];
    for a in all {
        let one = a.await.unwrap();
        good = [good[0] + one[0], good[1] + one[1]];
    }
    let took = started.elapsed();
    DONE.store(true, SeqCst);
    let most = watch.join().unwrap() - before;
    let counted = MOST.load(SeqCst) / MIB - counted;
    println!(
        "{good:?} of 48 in {took:.1?}: {counted} MiB allocated, {most} MiB resident; {} at the end",
        resident() - before
    );
    assert_eq!(good, [24, 24]);
    assert!(counted < BOUND, "{counted}");
    // not given back to the system it came to two to four times of what is counted
    #[cfg(target_env = "gnu")]
    assert!(most < BOUND, "{most}");
}
