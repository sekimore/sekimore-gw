//! `sekimore-gw`: the service (`serve`) and the CLI that talks to it over its unix socket.

mod api;
mod bundle;
mod cli;
mod credentials;
mod events;
mod http;
mod log;
mod login;
mod manage;
mod record;
mod scan;
mod secrets;
mod serve;
mod signing;
mod sigv4;
mod tenant;
mod terminate;
mod upstream;
mod way;
mod wipe;

#[global_allocator]
static MEMORY: wipe::Wiping = wipe::Wiping;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The range of API versions this build answers (`/v1/...`).
pub const API_MIN: u32 = 1;
pub const API_MAX: u32 = 1;

fn main() {
    wipe::few_arenas();
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(cli::main(&args));
}
