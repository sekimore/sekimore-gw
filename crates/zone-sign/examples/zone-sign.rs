//! The part of the `sekimore` program that git calls, by itself, for the tests.
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(sekimore_gw_zone_sign::run(&args));
}
