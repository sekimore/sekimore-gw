//! Pushes that are small and swell when they are unpacked, cut by the zone again and again.
#![allow(clippy::unwrap_used)]

mod zones;

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use http::Request;
use sekimore_gw_forge_http::Room;
use sekimore_gw_handler::{Handler, full};
use zones::*;

/// A pack with 40 commits that say almost 1 MiB of the same each.
fn pack() -> (String, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!("sekimore-forge-swell-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let git = |args: &[&str], input: &[u8]| {
        let mut c = Command::new("git");
        c.current_dir(&dir).args(args).env("HOME", &dir);
        for who in ["AUTHOR", "COMMITTER"] {
            c.env(format!("GIT_{who}_NAME"), "A");
            c.env(format!("GIT_{who}_EMAIL"), "a@example.com");
        }
        let c = c.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut c = c.spawn().unwrap();
        let mut to = c.stdin.take().unwrap();
        to.write_all(input).unwrap();
        drop(to);
        let o = c.wait_with_output().unwrap();
        assert!(o.status.success(), "{args:?}");
        o.stdout
    };
    let word = |b: Vec<u8>| String::from_utf8(b).unwrap().trim().to_string();
    git(&["init", "-q"], b"");
    let tree = word(git(&["mktree"], b""));
    let (mut commit, mut ids) = (String::new(), format!("{tree}\n"));
    for i in 0..40 {
        let text = i.to_string() + &"x".repeat(MIB - 1000);
        commit = word(git(&["commit-tree", &tree], text.as_bytes()));
        ids += &format!("{commit}\n");
    }
    let pack = git(
        &["pack-objects", "--stdout", "-q", "--window=0"],
        ids.as_bytes(),
    );
    std::fs::remove_dir_all(&dir).unwrap();
    (commit, pack)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pushes_that_swell_and_are_cut_stay_in_the_bound() {
    let (commit, pack) = pack();
    assert!(pack.len() < 100_000, "{}", pack.len());
    let none = "0".repeat(40);
    let line = |s: &str| format!("{:04x}{s}", s.len() + 4);
    let refs = [
        &line("# service=git-receive-pack\n"),
        "0000",
        &line(&format!(
            "{none} capabilities^{{}}\0report-status delete-refs ofs-delta\n"
        )),
        "0000",
    ];
    let command = line(&format!("{none} {commit} refs/heads/me/x\0report-status"));
    let body = [command.as_bytes(), b"0000", &pack].concat();
    let push = || {
        Request::post("/org/app.git/git-receive-pack")
            .header("host", "git.example")
            .header("content-type", "application/x-git-receive-pack-request")
            .body(full(body.clone().into()))
            .unwrap()
    };
    let up = Arc::new(Up(refs.concat().into()));
    let before = NOW.load(SeqCst);
    MOST.store(before, SeqCst);
    let zones: Vec<_> = {
        let room = Room::new(256 * MIB);
        (0..4).map(|_| zone(&room)).collect()
    };
    for round in 0..60u64 {
        let all = zones.iter().flat_map(|z| [z, z]).map(|z| {
            let (z, up, push) = (z.clone(), up.clone(), push());
            tokio::spawn(async move {
                let cut = Duration::from_millis(3 + round % 8);
                let _ = tokio::time::timeout(cut, z.judge(push, up)).await;
            })
        });
        for one in all.collect::<Vec<_>>() {
            one.await.unwrap();
        }
    }
    let most = (MOST.load(SeqCst) - before) / MIB;
    println!("480 pushes that were cut: {most} MiB");
    assert!(most > 8, "nothing was unpacked: {most}");
    assert!(most < 256, "{most}");
}
