//! One line per event on stderr. Under systemd (JOURNAL_STREAM set) each line carries its
//! syslog level prefix so journald files it at that level.

use std::io::Write;
use std::sync::OnceLock;

fn journal() -> bool {
    static J: OnceLock<bool> = OnceLock::new();
    *J.get_or_init(|| std::env::var_os("JOURNAL_STREAM").is_some())
}

fn emit(level: u8, msg: std::fmt::Arguments<'_>) {
    let mut e = std::io::stderr().lock();
    let _ = if journal() {
        writeln!(e, "<{level}>{msg}")
    } else {
        writeln!(e, "{msg}")
    };
}

pub fn emit_info(msg: std::fmt::Arguments<'_>) {
    emit(6, msg);
}

pub fn emit_warn(msg: std::fmt::Arguments<'_>) {
    emit(4, msg);
}

pub fn emit_error(msg: std::fmt::Arguments<'_>) {
    emit(3, msg);
}

macro_rules! info { ($($t:tt)*) => { $crate::log::emit_info(format_args!($($t)*)) } }
macro_rules! warning { ($($t:tt)*) => { $crate::log::emit_warn(format_args!($($t)*)) } }
macro_rules! error { ($($t:tt)*) => { $crate::log::emit_error(format_args!($($t)*)) } }
pub(crate) use {error, info, warning};
