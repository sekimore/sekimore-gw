//! What reading a `config.yml` takes at most. It is written where an AI agent works, so it can be
//! made to cost as much as possible.
#![allow(clippy::unwrap_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use sekimore_gw_config::rules::{MAX_BRACKETS, MAX_RULES_BYTES, Project};

struct Counting;
static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

fn more(n: usize) {
    MOST.fetch_max(NOW.fetch_add(n, Relaxed) + n, Relaxed);
}

// SAFETY: hands everything on to the system's allocator as it is.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        more(l.size());
        // SAFETY: as given
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(l.size(), Relaxed);
        // SAFETY: as given
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        more(size);
        NOW.fetch_sub(l.size(), Relaxed);
        // SAFETY: as given
        unsafe { System.realloc(p, l, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// MiB, and whether it was read as rules.
fn takes(text: &str) -> (usize, bool) {
    let before = NOW.load(Relaxed);
    MOST.store(before, Relaxed);
    let ok = Project::read(text.as_bytes(), &["p".into()]).is_ok();
    ((MOST.load(Relaxed) - before) >> 20, ok)
}

/// `head`, about as many of `unit` as are still taken, `tail`.
fn largest(head: &str, unit: &str, tail: &str) -> String {
    let room = (MAX_RULES_BYTES - head.len() - tail.len()) / unit.len();
    let marks = unit.matches([',', '-', '?', ':']).count();
    let n = 19_990_usize
        .checked_div(marks)
        .map_or(room, |n| n.min(room));
    format!("{head}{}{tail}", unit.repeat(n))
}

#[test]
fn a_document_takes_little_whatever_it_is_made_of() {
    let deep = format!("p: {}", "[".repeat(MAX_BRACKETS));
    // 2 takes a minute in a release build
    let long: usize = std::env::var("UNITS").map_or(1, |n| n.parse().unwrap());
    let signs = [
        "a", "-", "?", ":", ",", " ", "\n", "\"", "'", "]", "}", "!", "|", "#", "0.5",
    ];
    let mut units: Vec<String> = [
        "- ? \n",
        "- - a\n",
        "a: b,",
        "? - 1.5\n",
        "- !t a\n",
        "\"\":,",
        "? : ",
        "\n ? a: b",
    ]
    .map(String::from)
    .to_vec();
    let mut last = vec![String::new()];
    for _ in 0..long {
        last = last
            .iter()
            .flat_map(|u| signs.iter().map(move |s| format!("{u}{s}")))
            .collect();
        units.extend(last.iter().cloned());
    }
    let (mut most, mut read) = ((0, String::new()), 0);
    for (head, tail) in [
        ("p:\n ", ""),
        ("p: [", "]"),
        ("p: {", "}"),
        (deep.as_str(), ""),
        ("p: \"", "\""),
        ("", ""),
    ] {
        for unit in &units {
            let text = largest(head, unit, tail);
            let (mib, ok) = takes(&text);
            read += usize::from(ok);
            if mib > most.0 {
                most = (mib, format!("{head:?} {unit:?} {tail:?}"));
            }
        }
    }
    println!("{most:?}, {read} read as rules");
    assert!(read > 0);
    assert!(most.0 < 24, "{most:?}");
}
