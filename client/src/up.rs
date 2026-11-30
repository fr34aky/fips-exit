//! `fips-exit-client up` and `down`, for the apps' mode on Linux
//! (docs/client.md, *Apps*); the whole machine's is in `machine.rs`, and
//! `down` takes away what either left.
//!
//! `up` makes the network namespace the carried programs run in, and moves
//! the daemon's TUN into it: the namespace's only way out. It gives the TUN
//! this node's inner IPv4 address and its fips address and a default route
//! for each family; loads a firewall in the namespace that lets in nothing
//! but replies; writes the namespace's `resolv.conf` (the daemon's relay)
//! and `nsswitch.conf` (names through DNS alone, not systemd-resolved or
//! mDNS, which would ask through the host's network); and opens fips's own
//! firewall to the exit's tunnel packets. It can be run again at any time,
//! and the daemon's unit runs it whenever the daemon starts: a TUN made
//! again by a daemon started again goes back into the same namespace, so
//! what runs there keeps running through the gap.
//!
//! `down` takes all of it away. It refuses while the daemon runs: with the
//! namespace gone, the TUN would go with it.
//!
//! Everything here is done with `ip` and `nft`, with names the config has
//! already held to what such a name may be (`config.rs`).

use crate::config::{Config, Dns, Mode};
use fips_exit_net::{inner_ipv4, mesh_address};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

/// The name of the nftables table, in the namespace and in the node's own.
pub(crate) const TABLE: &str = "fips_exit_client";
/// TCP's MSS through the exit: 1280 bytes of mesh packet, less the outer
/// IPv6 header (40), the inner header and TCP's (the exit clamps the same).
pub(crate) const MSS_V4: u16 = 1200;
pub(crate) const MSS_V6: u16 = 1180;

pub(crate) fn command(program: &str, args: &[&str], input: Option<&str>) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin.write_all(text.as_bytes()).map_err(|e| format!("{program}: {e}"))?;
    }
    let out = child.wait_with_output().map_err(|e| format!("{program}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub(crate) fn ip(args: &[&str]) -> Result<String, String> {
    command("ip", args, None)
}

pub fn netns_path(config: &Config) -> String {
    format!("/run/netns/{}", config.netns)
}

fn etc_dir(config: &Config) -> String {
    format!("{}/{}", config.netns_etc, config.netns)
}

fn dropin_path(config: &Config) -> Option<String> {
    if config.fips_firewall.is_empty() {
        return None;
    }
    let dir = Path::new(&config.fips_firewall).parent()?.join("fips.d");
    dir.is_dir().then(|| dir.join("fips-exit-client.nft").to_string_lossy().into_owned())
}

/// Load fips's own firewall again, if it is loaded: its service is
/// optional, and a firewall that is not there is not to be started here.
fn reload_fips_firewall(config: &Config) -> Result<(), String> {
    if command("nft", &["list", "table", "inet", "fips"], None).is_ok() {
        command("nft", &["-f", &config.fips_firewall], None)?;
    }
    Ok(())
}

/// The namespace's firewall: nothing in but replies; TCP's MSS clamped both
/// ways. Loaded whole, in place of what was there.
fn namespace_ruleset(tun: &str) -> String {
    let clamp = |dir: &str| {
        format!(
            "\t\t{dir} \"{tun}\" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size gt {MSS_V4} tcp option maxseg size set {MSS_V4}\n\
             \t\t{dir} \"{tun}\" meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size gt {MSS_V6} tcp option maxseg size set {MSS_V6}\n"
        )
    };
    format!(
        "add table inet {TABLE}\n\
         delete table inet {TABLE}\n\
         table inet {TABLE} {{\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority filter; policy drop;\n\
         \t\tiif \"lo\" accept\n\
         \t\tct state established,related accept\n\
         \t}}\n\
         \tchain forward {{\n\
         \t\ttype filter hook forward priority filter; policy drop;\n\
         \t}}\n\
         \tchain clamp_out {{\n\
         \t\ttype filter hook output priority mangle; policy accept;\n\
         {}\
         \t}}\n\
         \tchain clamp_in {{\n\
         \t\ttype filter hook prerouting priority mangle; policy accept;\n\
         {}\
         \t}}\n\
         }}\n",
        clamp("oifname"),
        clamp("iifname")
    )
}

/// In the node's own namespace: no ICMPv6 *destination unreachable* to the
/// exit over the mesh. A node that has the kernel's tunnel module loaded
/// (from an `ip6tnl` set up by hand) would answer each of the exit's tunnel
/// packets with one, beside the daemon taking it.
fn host_ruleset(mesh_if: &str, exit: &Ipv6Addr) -> String {
    format!(
        "add table inet {TABLE}\n\
         delete table inet {TABLE}\n\
         table inet {TABLE} {{\n\
         \tchain output {{\n\
         \t\ttype filter hook output priority filter; policy accept;\n\
         \t\toifname \"{mesh_if}\" ip6 daddr {exit} icmpv6 type destination-unreachable drop\n\
         \t}}\n\
         }}\n"
    )
}

/// The namespace's `nsswitch.conf`: the host's, with names looked up in
/// `/etc/hosts` and DNS only, and the machine's own name where the host had
/// it (`myhostname`, which asks nobody): neither systemd-resolved nor mDNS,
/// which would ask through the host's network.
fn namespace_nsswitch(host: &str) -> String {
    let mut out = String::from("# Written by fips-exit-client up: the host's, with names through DNS alone.\n");
    let mut hosts = false;
    for line in host.lines() {
        if let Some(sources) = line.trim_start().strip_prefix("hosts:") {
            if !hosts {
                let own = sources.split_whitespace().any(|s| s == "myhostname");
                out.push_str(if own { "hosts: files myhostname dns\n" } else { "hosts: files dns\n" });
            }
            hosts = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !hosts {
        out.push_str("hosts: files dns\n");
    }
    out
}

fn namespace_resolv(dns: Dns) -> String {
    let server = match dns {
        Dns::Exit => "127.0.0.1".to_string(),
        Dns::Server(addr) => addr.to_string(),
    };
    format!("# Written by fips-exit-client up.\nnameserver {server}\n")
}

/// Written whole and renamed into place.
pub(crate) fn write_file(path: &str, text: &str) -> Result<(), String> {
    let temp = format!("{path}.tmp");
    std::fs::write(&temp, text).and_then(|()| std::fs::rename(&temp, path)).map_err(|e| format!("{path}: {e}"))
}

/// This node's fips address, once fips has put it on its interface.
pub(crate) fn own_address(config: &Config) -> Result<Ipv6Addr, String> {
    (0..60)
        .find_map(|i| {
            if i > 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
            mesh_address(&config.mesh_if)
        })
        .map(Ipv6Addr::from)
        .ok_or_else(|| format!("{} has no fips address: is fips running?", config.mesh_if))
}

/// fips's own firewall, opened to the exit's tunnel packets by a drop-in
/// beside it, where it has the directory for one.
pub(crate) fn fips_firewall_dropin(config: &Config, exit: &Ipv6Addr) -> Result<(), String> {
    if let Some(dropin) = dropin_path(config) {
        let rule = format!(
            "# Written by fips-exit-client; do not edit.\nip6 saddr {exit} ip6 nexthdr {{ 4, 41, 44 }} accept\n"
        );
        if std::fs::read_to_string(&dropin).ok().as_deref() != Some(rule.as_str()) {
            write_file(&dropin, &rule)?;
            reload_fips_firewall(config)?;
        }
    }
    Ok(())
}

/// `up`, in the config's mode.
pub fn up(config: &Config) -> Result<(), String> {
    if crate::openwrt::is_openwrt() && config.mode != Mode::Network {
        return Err("on OpenWrt only a network's mode is built: MODE=network and NETWORK_IF= \
                    (docs/using-an-exit.md, A network behind a router)"
            .into());
    }
    match config.mode {
        Mode::Apps => apps_up(config),
        Mode::Machine => crate::machine::up(config),
        Mode::Network => crate::network::up(config),
    }
}

fn apps_up(config: &Config) -> Result<(), String> {
    if !cfg!(target_os = "linux") {
        return Err("up: not on this system yet (docs/client.md, Phases)".into());
    }
    if let Some(mode) = crate::machine::up_mode() {
        return Err(format!(
            "{} is still set up: sudo systemctl stop fips-exit-client, sudo fips-exit-client down, \
             then start the service again",
            if mode == Mode::Network { "a network's mode" } else { "the whole machine's mode" }
        ));
    }
    let exit = Ipv6Addr::from(config.exit()?);
    let ns = config.netns.as_str();
    let tun = config.tun.as_str();
    let own6 = own_address(config)?;
    let own4 = Ipv4Addr::from(inner_ipv4(&own6.octets()));

    if !Path::new(&netns_path(config)).exists() {
        ip(&["netns", "add", ns])?;
    }
    ip(&["-n", ns, "link", "set", "dev", "lo", "up"])?;

    // The TUN: in the namespace already, or the daemon's, still beside it.
    let mut found = false;
    for _ in 0..120 {
        if ip(&["-n", ns, "link", "show", "dev", tun]).is_ok() {
            found = true;
            break;
        }
        if ip(&["link", "show", "dev", tun]).is_ok() {
            ip(&["link", "set", "dev", tun, "netns", ns])?;
            found = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    if !found {
        return Err(format!("no {tun}: is the daemon running? (fips-exit-client daemon)"));
    }
    // Moved, it is down and has no address. No link-local address either:
    // the kernel's own IPv6 on it would only be dropped by the daemon.
    ip(&["-n", ns, "link", "set", "dev", tun, "addrgenmode", "none"])?;
    ip(&["-n", ns, "link", "set", "dev", tun, "mtu", "1280", "up"])?;
    ip(&["-n", ns, "addr", "replace", &format!("{own4}/32"), "dev", tun])?;
    ip(&["-n", ns, "-6", "addr", "replace", &format!("{own6}/128"), "dev", tun, "nodad"])?;
    ip(&["-n", ns, "route", "replace", "default", "dev", tun])?;
    ip(&["-n", ns, "-6", "route", "replace", "default", "dev", tun, "src", &own6.to_string()])?;
    command("ip", &["netns", "exec", ns, "nft", "-f", "-"], Some(&namespace_ruleset(tun)))?;

    let etc = etc_dir(config);
    std::fs::create_dir_all(&etc).map_err(|e| format!("{etc}: {e}"))?;
    write_file(&format!("{etc}/resolv.conf"), &namespace_resolv(config.dns))?;
    // The host's own, or its vendor's where it has none of its own.
    let host = std::fs::read_to_string("/etc/nsswitch.conf")
        .or_else(|_| std::fs::read_to_string("/usr/etc/nsswitch.conf"))
        .unwrap_or_default();
    write_file(&format!("{etc}/nsswitch.conf"), &namespace_nsswitch(&host))?;

    fips_firewall_dropin(config, &exit)?;
    command("nft", &["-f", "-"], Some(&host_ruleset(&config.mesh_if, &exit)))?;

    println!("up: {ns} reaches the internet through the exit {}, as {own4} and {own6}.", config.exit_shown());
    println!("Start a program there with: fips-exit-client run -- <program>");
    Ok(())
}

/// Is the daemon running? Its status file is rewritten every few seconds,
/// and names its process, which is gone at once when it stops: a file
/// still fresh from a daemon just stopped does not count.
pub fn daemon_alive(config: &Config) -> bool {
    let fresh = std::fs::metadata(&config.status)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age < Duration::from_secs(10));
    let pid = crate::status::read(&config.status).and_then(|s| s.get("pid")?.parse::<u32>().ok());
    fresh && pid.is_none_or(|pid| Path::new(&format!("/proc/{pid}")).exists())
}

pub fn down(config: &Config) -> Result<(), String> {
    if !cfg!(target_os = "linux") {
        return Err("down: not on this system yet (docs/client.md, Phases)".into());
    }
    if daemon_alive(config) {
        return Err(format!("the daemon is still running: stop it first ({})", crate::openwrt::service("stop")));
    }
    let ns = config.netns.as_str();
    let mut still = String::new();
    let namespace = Path::new(&netns_path(config)).exists();
    if namespace {
        still = ip(&["netns", "pids", ns]).unwrap_or_default().split_whitespace().collect::<Vec<_>>().join(" ");
        ip(&["netns", "del", ns])?;
    }
    let etc = etc_dir(config);
    for file in ["resolv.conf", "nsswitch.conf"] {
        let _ = std::fs::remove_file(format!("{etc}/{file}"));
    }
    let _ = std::fs::remove_dir(&etc);
    if let Some(dropin) = dropin_path(config)
        && std::fs::remove_file(&dropin).is_ok()
    {
        reload_fips_firewall(config)?;
    }
    let _ = command("nft", &["delete", "table", "inet", TABLE], None);
    let machine = Path::new(crate::machine::STATE).exists();
    // The rules and routes first, then fw4's sections: a failure of either
    // leaves the other done.
    let routing = crate::machine::down(config);
    let firewall = crate::openwrt::firewall_down();
    routing?;
    firewall?;
    if machine || config.mode != Mode::Apps {
        println!(
            "down: the routes, rules, firewall and DNS of the whole machine's or a network's mode are gone, and what they changed is back."
        );
    }
    if namespace || config.mode == Mode::Apps {
        println!("down: {ns} and its firewall, DNS and drop-in are gone.");
    }
    if !still.is_empty() {
        println!("Still running in it, now with no way out at all: {still}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_namespaces_nsswitch_asks_dns_alone() {
        let host = "passwd: files systemd\nhosts: mymachines mdns_minimal [NOTFOUND=return] resolve files myhostname dns\nnetworks: files\n";
        let ns = namespace_nsswitch(host);
        assert!(ns.contains("\nhosts: files myhostname dns\n"), "{ns}");
        assert!(ns.contains("passwd: files systemd\n") && ns.contains("networks: files\n"));
        assert!(!ns.contains("resolve") && !ns.contains("mdns"));
        assert!(namespace_nsswitch("").ends_with("hosts: files dns\n"));
        assert!(namespace_nsswitch("hosts: files dns mdns4\n").contains("\nhosts: files dns\n"));
    }

    #[test]
    fn the_namespaces_resolver() {
        assert!(namespace_resolv(Dns::Exit).contains("\nnameserver 127.0.0.1\n"));
        assert!(namespace_resolv(Dns::Server("9.9.9.9".parse().unwrap())).contains("\nnameserver 9.9.9.9\n"));
    }

    #[test]
    fn the_rulesets() {
        let ns = namespace_ruleset("fipsexitc0");
        assert!(ns.contains("policy drop;\n\t\tiif \"lo\" accept\n\t\tct state established,related accept\n"));
        assert!(ns.contains("oifname \"fipsexitc0\" meta nfproto ipv4") && ns.contains("set 1200"));
        assert!(ns.contains("iifname \"fipsexitc0\" meta nfproto ipv6") && ns.contains("set 1180"));
        let host = host_ruleset("fips0", &"fd99::2".parse().unwrap());
        assert!(host.contains("oifname \"fips0\" ip6 daddr fd99::2 icmpv6 type destination-unreachable drop"));
    }
}
