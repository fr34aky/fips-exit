//! fips-exit-client: the client's side of a fips exit (`docs/client.md`).
//!
//! `daemon` carries packets between the exit and a TUN (`daemon.rs`), and
//! relays DNS to the exit's resolver (`relay.rs`). `up` and `down` make and
//! take away the namespace the carried programs run in, with its routes,
//! firewall and resolver (`up.rs`); `run` starts a program there
//! (`run.rs`); `status` says what the daemon counted (`status.rs`); `use`
//! chooses another exit (`choose.rs`); `check` says what of the way through
//! it works (`check.rs`). So far for Linux, and for programs (the apps'
//! mode): the whole machine and a network behind a router come with later
//! phases.

use std::ffi::OsString;

mod check;
mod choose;
mod config;
mod daemon;
mod relay;
mod run;
mod status;
mod up;

const USAGE: &str = "usage: fips-exit-client <command> [--config FILE]   (default /etc/fips-exit/client.conf)\n\
  --version               the release it came with\n\
  daemon                  the tunnel to the exit, and its DNS relay (the service runs it)\n\
  up                      the namespace the carried programs run in (the service runs it)\n\
  run -- <program> ...    a program in that namespace, through the exit (as yourself)\n\
  status                  what the daemon counted\n\
  use <npub>              go through this exit: written into the config, and the daemon told\n\
  check                   what of the way through the exit works\n\
  down                    take the namespace away (stop the service first)";

/// `[--config FILE]` and nothing else. A config of one's own is root's: a
/// command run as root for someone else (through sudo, doas or pkexec)
/// reads the default one, which root wrote, since a config names files
/// these commands write and rulesets they load.
fn config_path(args: &[OsString]) -> Result<String, String> {
    match args {
        [] => Ok(config::DEFAULT_CONFIG.into()),
        [flag, path] if flag == "--config" => {
            if run::caller()?.is_some() {
                return Err("--config is root's: through sudo, the default config is read".into());
            }
            path.clone().into_string().map_err(|_| "--config: not text".into())
        }
        _ => Err(USAGE.into()),
    }
}

fn config_only(args: &[OsString]) -> Result<config::Config, String> {
    config::read(&config_path(args)?)
}

fn root() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("this needs root (sudo)".into());
    }
    Ok(())
}

fn main() {
    // Arguments as the system gives them: a program's may not be text.
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    // The release it came with, as fips-exitd says its own (release.yml
    // holds both to the tag): a node may have the client alone.
    if matches!(args.first().and_then(|a| a.to_str()), Some("--version" | "-V")) {
        println!("fips-exit-client {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let (command, rest) = args.split_first().map_or(("", &[][..]), |(c, r)| (c.to_str().unwrap_or(""), r));
    let result = match command {
        "daemon" => config_path(rest).and_then(daemon::run),
        "up" => root().and_then(|()| config_only(rest)).and_then(|c| up::up(&c)),
        "down" => root().and_then(|()| config_only(rest)).and_then(|c| up::down(&c)),
        "run" => run::main(rest),
        "status" => config_only(rest).and_then(|c| status::show(&c)),
        "use" => root().and_then(|()| choose::main(rest)),
        "check" => root().and_then(|()| config_only(rest)).and_then(|c| check::check(&c)),
        "-h" | "--help" => {
            println!("{USAGE}");
            return;
        }
        _ => Err(USAGE.into()),
    };
    if let Err(e) = result {
        eprintln!("fips-exit-client: {e}");
        std::process::exit(1);
    }
}
