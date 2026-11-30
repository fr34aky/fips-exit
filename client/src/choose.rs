//! `fips-exit-client use <npub>`: another exit.
//!
//! The exit is written into the config as `EXIT=`, by its npub where it is
//! named by one, and the rest of the file is left as it was. A daemon that
//! runs is told (SIGHUP, as `systemctl reload` does), and what `up` puts
//! the exit's address into (fips's firewall drop-in, the node's own rule)
//! is done again. This is the one way an exit is chosen: never by what
//! `fips-exit-pay` keeps for a user, since the exit sees what it carries,
//! and choosing it is root's.

use crate::config::{self, Config};
use std::ffi::OsString;
use std::io::Write;
use std::net::Ipv6Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::time::{Duration, Instant};

/// `text` with `EXIT=value` in place of the first `EXIT=` line, and without
/// any later one (the last would count); at the end if there is none.
/// Comments, the order and the other keys stay as they were.
pub fn with_exit(text: &str, value: &str) -> String {
    let mut out = String::with_capacity(text.len() + value.len() + 6);
    let mut written = false;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        let is_exit = !trimmed.starts_with('#') && trimmed.split_once('=').is_some_and(|(key, _)| key.trim() == "EXIT");
        if !is_exit {
            out.push_str(line);
        } else if !written {
            out.push_str(&format!("EXIT={value}\n"));
            written = true;
        }
    }
    if !written {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("EXIT={value}\n"));
    }
    out
}

/// Written whole beside it and renamed into place, with the file's mode;
/// where it is a link, in place of the file the link leads to.
fn write_config(path: &str, text: &str) -> Result<(), String> {
    let real = std::fs::canonicalize(path).map_err(|e| format!("{path}: {e}"))?;
    let path = real.to_str().ok_or_else(|| format!("{path}: leads to a name that is not text"))?;
    let mode = std::fs::metadata(path).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0o644);
    let temp = format!("{path}.tmp");
    let written = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(&temp).and_then(
        |mut file| {
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            file.write_all(text.as_bytes())?;
            file.sync_all()
        },
    );
    written.and_then(|()| std::fs::rename(&temp, path)).map_err(|e| {
        let _ = std::fs::remove_file(&temp);
        format!("{path}: {e}")
    })
}

/// The daemon's process, from its status file, if it is this program's
/// daemon still: the name and the command a process id could otherwise
/// have been given again.
#[cfg(target_os = "linux")]
fn daemon_pid(config: &Config) -> Option<i32> {
    let pid: i32 = crate::status::read(&config.status)?.get("pid")?.parse().ok().filter(|pid| *pid > 1)?;
    let command = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let mut words = command.split(|b| *b == 0);
    let program = words.next()?;
    let ours = program.rsplit(|b| *b == b'/').next() == Some(b"fips-exit-client".as_slice());
    (ours && words.next() == Some(b"daemon".as_slice())).then_some(pid)
}

#[cfg(not(target_os = "linux"))]
fn daemon_pid(_config: &Config) -> Option<i32> {
    None
}

/// `use <npub | fips address> [--config FILE]`.
pub fn main(args: &[OsString]) -> Result<(), String> {
    let mut named = None;
    let mut rest = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--config" {
            rest.push(arg.clone());
            rest.extend(args.next().cloned());
        } else if named.is_none() {
            named = Some(arg.clone());
        } else {
            return Err("use: one exit".into());
        }
    }
    let named = named.ok_or("use <the exit's npub>")?;
    let named = named.to_str().ok_or("use: not an npub")?;
    let path = crate::config_path(&rest)?;
    let (exit, npub) = fips_exit_net::identity::node(named)
        .ok_or_else(|| format!("{}: neither an npub nor a fips address", named.escape_debug()))?;

    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let before = config::parse(&text).map_err(|e| format!("{path}: {e}; set it right first"))?;
    if fips_exit_net::mesh_address(&before.mesh_if) == Some(exit) {
        return Err("that is this node itself: an exit is another node".into());
    }
    let value = npub.clone().unwrap_or_else(|| Ipv6Addr::from(exit).to_string());
    let changed = with_exit(&text, &value);
    let after = config::parse(&changed).map_err(|e| format!("{path}: {e}"))?;
    if after.exit != Some(exit) {
        return Err(format!("{path}: EXIT did not take"));
    }
    if changed != text {
        write_config(&path, &changed)?;
    }
    println!("{path}: EXIT={value}");

    if !crate::up::daemon_alive(&after) {
        println!("The daemon is not running; it goes through this exit when it starts.");
    } else {
        let pid = daemon_pid(&after).ok_or(format!(
            "the daemon runs, but its process is not known: {}, to tell it",
            crate::openwrt::service("reload")
        ))?;
        if unsafe { libc::kill(pid, libc::SIGHUP) } != 0 {
            return Err(format!("telling the daemon (pid {pid}): {}", std::io::Error::last_os_error()));
        }
        // The daemon writes its status every few seconds, with the exit in it.
        let wanted = Ipv6Addr::from(exit).to_string();
        let deadline = Instant::now() + Duration::from_secs(10);
        while crate::status::read(&after.status).and_then(|s| s.get("exit").cloned()) != Some(wanted.clone()) {
            if Instant::now() > deadline {
                return Err(format!("the daemon did not take the exit: {} says why", crate::openwrt::logs()));
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        crate::up::up(&after)?;
    }
    hints(&after);
    Ok(())
}

/// What to do next.
fn hints(config: &Config) {
    println!("Whether it carries this node: {}fips-exit-client check", crate::openwrt::sudo());
    match &config.exit_npub {
        Some(_) => println!("At a paid exit, whether this node has a package there: fips-exit-pay terms"),
        None => println!(
            "At a paid exit, whether this node has a package there: fips-exit-pay terms <its npub> (or `use` it \
             by its npub, which fips-exit-pay then asks by itself)"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_exit_is_written_and_nothing_else_is_touched() {
        let npub = "npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl";
        let example = "# the exit\nEXIT=\n\n# DNS\n#DNS=exit\nNETNS=fips-exit\n";
        let written = with_exit(example, npub);
        assert_eq!(written, format!("# the exit\nEXIT={npub}\n\n# DNS\n#DNS=exit\nNETNS=fips-exit\n"));
        assert_eq!(config::parse(&written).unwrap().exit_npub.as_deref(), Some(npub));
        // Again: the same.
        assert_eq!(with_exit(&written, npub), written);
        // A commented one stays a comment; one more later is dropped, since
        // the last would count; spaces around the key are a key still.
        assert_eq!(
            with_exit("#EXIT=fd00::1\n EXIT = fd00::2\nMODE=apps\nEXIT=fd00::3", "fd00::9"),
            "#EXIT=fd00::1\nEXIT=fd00::9\nMODE=apps\n"
        );
        // None at all: at the end, on a line of its own.
        assert_eq!(with_exit("MODE=apps", "fd00::9"), "MODE=apps\nEXIT=fd00::9\n");
        assert_eq!(with_exit("", "fd00::9"), "EXIT=fd00::9\n");
        // A key that only begins like it is another key.
        assert_eq!(with_exit("EXITS=1\n", "fd00::9"), "EXITS=1\nEXIT=fd00::9\n");
    }
}
