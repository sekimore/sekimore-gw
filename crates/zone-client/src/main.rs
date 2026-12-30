//! `sekimore` in a zone's container.

use sekimore_gw_zone_client::{api, run};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // git's gpg.ssh.program, which has no subcommands of ours
    if args.first().is_some_and(|a| a == "-Y") {
        std::process::exit(sekimore_gw_zone_sign::run(&args));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let code = match runtime {
        Ok(rt) => {
            let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
            let out = run::Out {
                out: &mut out,
                err: &mut err,
            };
            rt.block_on(run::run(&args, &api::Place::default(), out))
        }
        Err(e) => {
            eprintln!("sgw-agent: {e}");
            api::FAILED
        }
    };
    std::process::exit(code);
}
