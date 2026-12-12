//! fips-exit-client: the client's side of a fips exit (`docs/client.md`).
//!
//! `daemon` carries packets between the exit and a TUN (`daemon.rs`), and
//! relays DNS to the exit's resolver (`relay.rs`). `up` and `down` make and
//! take away the namespace the carried programs run in, with its routes,
//! firewall and resolver (`up.rs`); `run` starts a program there
//! (`run.rs`); `status` says what the daemon counted (`status.rs`); `use`
//! chooses another exit (`choose.rs`); `check` says what of the way through
//! it works (`check.rs`). With `MODE=machine`, `up` routes the whole
//! machine through the exit instead (`machine.rs`), with fips's sockets
//! kept out of it by a mark that `mark-fips` puts on them (`bpf.rs`); with
//! `MODE=network`, on a router, what it forwards from `NETWORK_IF`
//! (`network.rs`), whose rules both modes keep with `rules.rs`. So far for
//! Linux; OpenWrt's package comes with phase 5's second half.

use std::ffi::OsString;

mod bpf;
mod check;
mod choose;
mod config;
mod daemon;
mod history;
mod machine;
mod network;
mod openwrt;
mod relay;
mod rules;
mod run;
mod served;
mod status;
mod up;

const USAGE: &str = "usage: fips-exit-client <command> [--config FILE]   (default /etc/fips-exit/client.conf)\n\
  --version               the release it came with\n\
  daemon [--up]           the tunnel to the exit, and its DNS relay (the service runs it); with\n\
                          --up, then up, as OpenWrt's service does\n\
  up                      the namespace the carried programs run in; with MODE=machine the\n\
                          whole machine's routes, firewall and DNS; with MODE=network, on a\n\
                          router, those of the devices behind NETWORK_IF (the service runs it)\n\
  run -- <program> ...    a program in that namespace, through the exit (as yourself)\n\
  status                  what the daemon counted\n\
  use <npub>              go through this exit: written into the config, and the daemon told\n\
  check                   what of the way through the exit works\n\
  down                    take away what up set up, any mode (stop the service first)\n\
  stopped                 the unit's ExecStopPost=: with MODE=network and KILL_SWITCH=off, the devices' DNS to the router's resolver\n\
  mark-fips <unit>        fips's sockets marked, from the unit's ExecStartPre= (up writes it)";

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
        // `--up`: `up` too, once the TUN is there, and again until it works
        // (OpenWrt's procd has no ExecStartPost=).
        "daemon" => {
            let up = rest.first().is_some_and(|a| a == "--up");
            config_path(if up { &rest[1..] } else { rest }).and_then(|path| daemon::run(path, up))
        }
        "up" => root().and_then(|()| config_only(rest)).and_then(|c| up::up(&c)),
        "down" => root().and_then(|()| config_only(rest)).and_then(|c| up::down(&c)),
        "stopped" => root().and_then(|()| config_only(rest)).map(|c| network::stopped(&c)),
        "run" => run::main(rest),
        "status" => config_only(rest).and_then(|c| status::show(&c)),
        "use" => root().and_then(|()| choose::main(rest)),
        "check" => root().and_then(|()| config_only(rest)).and_then(|c| check::check(&c)),
        // The unit's name, not a config: a config that does not read must
        // not keep fips from starting.
        "mark-fips" => root().and_then(|()| match rest {
            [unit] => unit.to_str().ok_or_else(|| USAGE.to_string()).and_then(bpf::mark_fips),
            _ => Err(USAGE.into()),
        }),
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
