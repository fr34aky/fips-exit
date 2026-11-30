//! `fips-exit-client status`: what the daemon wrote, as words.

use crate::config::Config;
use std::collections::HashMap;
use std::path::Path;

fn shown_bytes(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.1} GiB", n as f64 / f64::from(1u32 << 30)),
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / f64::from(1u32 << 20)),
        n if n >= 1 << 10 => format!("{:.1} KiB", n as f64 / 1024.0),
        n => format!("{n} bytes"),
    }
}

fn ago(now: u64, then: u64) -> String {
    match now.saturating_sub(then) {
        s if s < 120 => format!("{s} s ago"),
        s if s < 7200 => format!("{} min ago", s / 60),
        s => format!("{} h ago", s / 3600),
    }
}

/// The status file's `key=value` lines.
pub fn read(path: &str) -> Option<HashMap<String, String>> {
    let text = std::fs::read_to_string(path).ok()?;
    Some(text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect())
}

pub fn show(config: &Config) -> Result<(), String> {
    let namespace = Path::new(&crate::up::netns_path(config)).exists();
    let alive = crate::up::daemon_alive(config);
    let machine = config.mode == crate::config::Mode::Machine;
    let Some(s) = read(&config.status).filter(|_| alive) else {
        println!("The daemon is not running (no fresh {}).", config.status);
        if namespace {
            println!("Its namespace {} is there, with no way out until the daemon is back.", config.netns);
        }
        if let Some(mode) = crate::machine::up_mode() {
            let (what, meanwhile, nothing) = match mode {
                crate::config::Mode::Network => (
                    "A network's",
                    "the devices' traffic, their names too, goes by the router's own connection",
                    "Nothing of the devices' leaves around the exit",
                ),
                _ => (
                    "The whole machine's",
                    "this machine's traffic goes by its own connection",
                    "Nothing leaves this machine around the exit",
                ),
            };
            println!("{what} routes are set up: {}fips-exit-client down takes them away.", crate::openwrt::sudo());
            if !config.kill_switch {
                println!("With KILL_SWITCH=off, {meanwhile} until the daemon is back.");
            } else if crate::machine::behind_present() {
                println!("{nothing} until it is back.");
            } else {
                println!(
                    "THE ROUTE BEHIND THE TUNNEL'S IS GONE (table {}): with the daemon stopped, only the \
                     firewall keeps traffic from leaving around the exit. Start the service again.",
                    crate::machine::ROUTE_TABLE
                );
            }
        }
        return Err("not running".into());
    };
    let n = |k: &str| s.get(k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let now = n("updated");
    let exit = s.get("exit").map_or("?", |v| v);
    let npub = s.get("exit_npub").filter(|v| !v.is_empty());
    println!(
        "Through the exit {}, as {} and {}.",
        npub.map_or(exit.to_string(), |npub| format!("{npub} ({exit})")),
        s.get("inner_ipv4").map_or("?", |v| v),
        s.get("inner_ipv6").map_or("?", |v| v)
    );
    if config.mode == crate::config::Mode::Network {
        println!(
            "A network: what {} forward{} goes through the exit{}.",
            config.network_if.join(", "),
            if config.network_if.len() == 1 { "s" } else { "" },
            if crate::machine::up_mode() != Some(crate::config::Mode::Network) {
                format!(": NOT SET UP, {}fips-exit-client up", crate::openwrt::sudo())
            } else if config.kill_switch {
                ", and nothing else of theirs while the tunnel is down".into()
            } else {
                " (KILL_SWITCH=off)".into()
            }
        );
        if !config.lan_access.is_empty() {
            let nets: Vec<String> = config.lan_access.iter().map(|n| n.to_string()).collect();
            println!("They reach directly: {}.", nets.join(", "));
        }
        println!("Their names: the exit's resolver, through the relay on port {}.", crate::network::RELAY_PORT);
    } else if machine {
        println!(
            "The whole machine: {}{}.",
            if crate::machine::is_up() { "through the exit" } else { "NOT SET UP: sudo fips-exit-client up" },
            if config.kill_switch { ", and nothing else while the tunnel is down" } else { " (KILL_SWITCH=off)" }
        );
        match s.get("fips_marked").map(String::as_str) {
            Some("yes") => println!("fips's own traffic: marked, and kept out of the tunnel."),
            Some("no") => println!(
                "fips's own traffic: NOT MARKED, so no route into the tunnel until it is \
                 (journalctl -u fips-exit-client says why)."
            ),
            _ => {}
        }
        println!(
            "Private networks, reached directly, as no exit carries them: {}.",
            crate::machine::PRIVATE4.iter().chain(&crate::machine::PRIVATE6).copied().collect::<Vec<_>>().join(", ")
        );
    } else {
        println!(
            "Namespace {}: {}.",
            config.netns,
            if namespace { "there (fips-exit-client run -- <program>)" } else { "NOT THERE: fips-exit-client up" }
        );
    }
    println!(
        "Sent to the exit {} in {} packets; received {} in {} packets.",
        shown_bytes(n("to_exit_bytes")),
        n("to_exit_packets"),
        shown_bytes(n("from_exit_bytes")),
        n("from_exit_packets")
    );
    match n("last_from_exit") {
        0 => println!("The exit has sent nothing yet."),
        t => println!("The exit last sent something {}.", ago(now, t)),
    }
    // Sent to, and silent since: an exit that does not carry this node, as
    // likely as not. `check` says more.
    let (sent, heard) = (n("last_to_exit"), n("last_from_exit"));
    if sent > heard + 10 && now.saturating_sub(sent) < 60 {
        println!(
            "Nothing back from the exit lately: {}fips-exit-client check says what still answers.",
            crate::openwrt::sudo()
        );
    }
    if n("relay_queries") > 0 {
        println!("DNS: {} asked of the exit, {} answered.", n("relay_queries"), n("relay_answers"));
    }
    let dropped: Vec<String> = [
        ("not_from_exit", "from other nodes than the exit"),
        ("from_exit_blocked_source", "from the exit, from private or reserved addresses"),
        ("from_exit_blocked_icmp_error", "ICMP errors from the exit, from private addresses"),
        ("from_exit_not_to_us", "from the exit, for another address"),
        ("from_exit_malformed", "from the exit, malformed"),
        ("tun_not_ours", "from a program, from another address than this node's"),
        ("tun_fips_port", "from fips's own port (fips's traffic routed into the tunnel?)"),
        ("tun_write_failed", "the TUN did not take"),
        ("send_failed", "could not be sent to the exit"),
        ("relay_dropped", "DNS queries the relay dropped"),
    ]
    .iter()
    .filter(|(k, _)| n(k) > 0)
    .map(|(k, what)| format!("  {} {what}", n(k)))
    .collect();
    if !dropped.is_empty() {
        println!("Dropped:\n{}", dropped.join("\n"));
    }
    Ok(())
}
