//! `up` and `down` for the whole machine's mode, on Linux (docs/client.md,
//! *The whole machine*).
//!
//! The TUN stays in the host's namespace, and routing sends the machine's
//! traffic into it, the way `wg-quick` does:
//!
//! - **fips's sockets carry a mark from their creation** (`bpf.rs`), put
//!   there by `fips-exit-client mark-fips` as `ExecStartPre=` of fips's
//!   unit, from a drop-in written here. Without the mark fips does not
//!   start, and while fips runs without it (outside its unit, or started
//!   before the drop-in) this mode is refused, and the daemon takes the
//!   routes into the TUN away again (`keep`).
//! - **A routing table of its own** ([`ROUTE_TABLE`]): a default route for
//!   each family into the TUN, and a blackhole behind them.
//! - **The rules**, in order: what carries the mark, to the main table;
//!   the mesh (`fd00::/8`) and IPv6's link-local addresses, to the main
//!   table; the LAN, to the main table; everything else, to the table of
//!   its own. The LAN is the host's connected prefixes that lie within the
//!   private ranges, kept in step with its addresses by the daemon: not
//!   the main table's routes in general, which a hostile DHCP server can
//!   fill (TunnelVision, CVE-2024-3661).
//! - **Loose reverse paths** on the uplinks: replies to fips come in
//!   unmarked, and a strict check would look their source up in the
//!   tunnel's table and drop them.
//! - **The firewall**: from the TUN, replies only; TCP's MSS clamped; and,
//!   with the kill switch, the guarantee behind the routes: what leaves by
//!   any interface but the TUN, `lo`, fips's and the relay's is dropped
//!   unless it carries fips's mark or goes to the LAN, and DNS does not
//!   leave by them at all.
//! - **DNS**: the daemon's relay listens on [`RELAY`], on a dummy link of
//!   its own ([`DNS_LINK`]), and systemd-resolved sends every name there: a
//!   delegate of the client's (systemd 258 and later), or before 258 the
//!   dummy link's own DNS settings. Other links lose their default route
//!   for DNS while the mode is on.
//!
//! What `down` has to put back (reverse-path settings, links' DNS default
//! routes, the drop-in) is written down in [`STATE`] as it is changed.

use crate::bpf;
use crate::config::{Config, Dns, Resolver};
use crate::up::{MSS_V4, MSS_V6, TABLE, command, ip, write_file};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The routing table of the client's own (the exit's is 5170).
pub const ROUTE_TABLE: &str = "5171";
const PRIORITY_MARK: u32 = 32700;
const PRIORITY_MESH: u32 = 32701;
const PRIORITY_LAN: u32 = 32702;
const PRIORITY_REST: u32 = 32703;
const PRIORITIES: [u32; 4] = [PRIORITY_MARK, PRIORITY_MESH, PRIORITY_LAN, PRIORITY_REST];
const METRIC_TUN: &str = "1";
const METRIC_BLACKHOLE: &str = "4000";
/// The dummy link the relay's address is on.
pub const DNS_LINK: &str = "fipsexitdns0";
/// Where the relay listens in this mode.
pub const RELAY: Ipv4Addr = Ipv4Addr::new(169, 254, 53, 53);
/// What `down` puts back, and whether `up` has finished.
pub const STATE: &str = "/run/fips-exit-client.machine";
const DELEGATE: &str = "/etc/systemd/dns-delegate.d/fips-exit-client.dns-delegate";
/// The exit's own TUN, there while a node is an exit.
const EXIT_TUN: &str = "fipsexit0";

// ---- The LAN --------------------------------------------------------------------

/// A network: its address (the host part zero) and length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

fn network(addr: IpAddr, len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask))
        }
        IpAddr::V6(a) => {
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len)) };
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask))
        }
    }
}

/// The length of the private range an address is in: RFC 1918, IPv4's
/// link-local, and unique-local IPv6. (IPv6's link-local addresses have a
/// rule of their own, and the mesh is unique-local too.)
fn private_range(addr: IpAddr) -> Option<u8> {
    match addr {
        IpAddr::V4(a) => match a.octets() {
            [10, ..] => Some(8),
            [172, b, ..] if b & 0xf0 == 16 => Some(12),
            [192, 168, ..] => Some(16),
            [169, 254, ..] => Some(16),
            _ => None,
        },
        IpAddr::V6(a) => (a.octets()[0] & 0xfe == 0xfc).then_some(7),
    }
}

/// The LAN: the networks of these addresses (interface, address, prefix
/// length) that lie within a private range, not wider than it, on any
/// interface but those in `skip`. Sorted, each once: IPv4's, then IPv6's.
pub fn lan(addresses: &[(String, IpAddr, u8)], skip: &[&str]) -> (Vec<Prefix>, Vec<Prefix>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for (name, addr, len) in addresses {
        if skip.contains(&name.as_str()) {
            continue;
        }
        let Some(range) = private_range(*addr) else { continue };
        if *len < range {
            continue;
        }
        let prefix = Prefix { addr: network(*addr, *len), len: *len };
        if addr.is_ipv4() { v4.push(prefix) } else { v6.push(prefix) }
    }
    for list in [&mut v4, &mut v6] {
        list.sort();
        list.dedup();
    }
    (v4, v6)
}

/// The host's addresses on interfaces that are up: (interface, address,
/// prefix length).
#[cfg(target_os = "linux")]
fn addresses() -> Vec<(String, IpAddr, u8)> {
    let mut out = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return out;
    }
    let mut at = list;
    while !at.is_null() {
        let entry = unsafe { &*at };
        at = entry.ifa_next;
        if entry.ifa_addr.is_null() || entry.ifa_netmask.is_null() || entry.ifa_flags & libc::IFF_UP as u32 == 0 {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_string_lossy().into_owned();
        let family = i32::from(unsafe { (*entry.ifa_addr).sa_family });
        let found = match family {
            libc::AF_INET => unsafe {
                let addr = &*(entry.ifa_addr as *const libc::sockaddr_in);
                let mask = &*(entry.ifa_netmask as *const libc::sockaddr_in);
                Some((
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr))),
                    u32::from_be(mask.sin_addr.s_addr).count_ones() as u8,
                ))
            },
            libc::AF_INET6 => unsafe {
                let addr = &*(entry.ifa_addr as *const libc::sockaddr_in6);
                let mask = &*(entry.ifa_netmask as *const libc::sockaddr_in6);
                Some((
                    IpAddr::V6(Ipv6Addr::from(addr.sin6_addr.s6_addr)),
                    u128::from_be_bytes(mask.sin6_addr.s6_addr).count_ones() as u8,
                ))
            },
            _ => None,
        };
        if let Some((addr, len)) = found {
            out.push((name, addr, len));
        }
    }
    unsafe { libc::freeifaddrs(list) };
    out
}

#[cfg(not(target_os = "linux"))]
fn addresses() -> Vec<(String, IpAddr, u8)> {
    Vec::new()
}

/// The LAN now: the host's private networks, but not those of the mesh,
/// the TUN or the relay's link.
pub fn lan_now(config: &Config) -> (Vec<Prefix>, Vec<Prefix>) {
    lan(&addresses(), &["lo", &config.mesh_if, &config.tun, DNS_LINK])
}

/// What the firewall lets leave by the LAN's interfaces besides the LAN:
/// multicast, IPv4's limited broadcast and IPv6's link-local addresses
/// (neighbour discovery, router solicitations, DHCP's first message).
const ALSO_LAN4: [&str; 2] = ["224.0.0.0/4", "255.255.255.255/32"];
const ALSO_LAN6: [&str; 2] = ["fe80::/10", "ff00::/8"];

fn set_elements(fixed: &[&str], lan: &[Prefix]) -> String {
    fixed.iter().map(|s| s.to_string()).chain(lan.iter().map(Prefix::to_string)).collect::<Vec<_>>().join(", ")
}

// ---- Rules, routes and the firewall ------------------------------------------------

fn flush_rules(family: &str, priority: u32) {
    for _ in 0..512 {
        if ip(&[family, "rule", "del", "pref", &priority.to_string()]).is_err() {
            break;
        }
    }
}

/// The rules at one priority, as `ip rule show` prints them after `from
/// all`: `to 192.168.1.0/24 lookup main`. A host's prefix, which it prints
/// without its length, with it.
fn rules_at(shown: &str, priority: u32, v6: bool) -> Vec<String> {
    let head = format!("{priority}:");
    shown
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix(&head)?.trim().strip_prefix("from all")?.trim();
            let mut words: Vec<String> = rest.split_whitespace().map(str::to_string).collect();
            if words.first().is_some_and(|w| w == "to") && words.get(1).is_some_and(|w| !w.contains('/')) {
                words[1] = format!("{}/{}", words[1], if v6 { 128 } else { 32 });
            }
            Some(words.join(" "))
        })
        .collect()
}

/// The rules one priority should hold, written as `rules_at` reads them.
fn rules_wanted(v6: bool, priority: u32, lan: &(Vec<Prefix>, Vec<Prefix>)) -> Vec<String> {
    match priority {
        PRIORITY_MARK => vec![format!("fwmark {:#x}/{:#x} lookup main", bpf::MARK, bpf::MARK)],
        PRIORITY_MESH if v6 => vec!["to fd00::/8 lookup main".into(), "to fe80::/10 lookup main".into()],
        PRIORITY_LAN => {
            (if v6 { &lan.1 } else { &lan.0 }).iter().map(|prefix| format!("to {prefix} lookup main")).collect()
        }
        PRIORITY_REST => vec![format!("lookup {ROUTE_TABLE}")],
        _ => Vec::new(),
    }
}

/// The rules made what they should be: what is missing added first, in the
/// order of their priorities, then what is no longer wanted taken away, so
/// that no moment is without them.
fn sync_rules(lan: &(Vec<Prefix>, Vec<Prefix>)) -> Result<(), String> {
    for (family, v6) in [("-4", false), ("-6", true)] {
        let shown = ip(&[family, "rule", "show"])?;
        for priority in PRIORITIES {
            let (have, want) = (rules_at(&shown, priority, v6), rules_wanted(v6, priority, lan));
            for rule in want.iter().filter(|r| !have.contains(r)) {
                let pref = priority.to_string();
                let mut args = vec![family, "rule", "add", "pref", &pref];
                args.extend(rule.split_whitespace());
                ip(&args)?;
            }
            for rule in have.iter().filter(|r| !want.contains(r)) {
                let pref = priority.to_string();
                let mut args = vec![family, "rule", "del", "pref", &pref];
                args.extend(rule.split_whitespace());
                let _ = ip(&args);
            }
        }
    }
    Ok(())
}

fn lan_sets(lan: &(Vec<Prefix>, Vec<Prefix>)) -> String {
    format!(
        "flush set inet {TABLE} lan4\nadd element inet {TABLE} lan4 {{ {} }}\n\
         flush set inet {TABLE} lan6\nadd element inet {TABLE} lan6 {{ {} }}\n",
        set_elements(&ALSO_LAN4, &lan.0),
        set_elements(&ALSO_LAN6, &lan.1)
    )
}

/// The default routes into the TUN, in the table of the client's own.
fn tun_routes(add: bool, tun: &str, own4: Ipv4Addr, own6: Ipv6Addr) -> Result<(), String> {
    let (own4, own6) = (own4.to_string(), own6.to_string());
    let verb = if add { "replace" } else { "del" };
    for (family, own) in [("-4", &own4), ("-6", &own6)] {
        let r =
            ip(&[family, "route", verb, "default", "dev", tun, "src", own, "table", ROUTE_TABLE, "metric", METRIC_TUN]);
        if add {
            r?;
        }
    }
    Ok(())
}

fn blackholes(add: bool) -> Result<(), String> {
    for family in ["-4", "-6"] {
        let verb = if add { "replace" } else { "del" };
        let r = ip(&[family, "route", verb, "blackhole", "default", "table", ROUTE_TABLE, "metric", METRIC_BLACKHOLE]);
        if add {
            r?;
        }
    }
    Ok(())
}

/// The node's firewall in this mode, loaded whole in place of the apps'
/// mode's (the same table).
pub fn ruleset(config: &Config, exit: &Ipv6Addr, lan: &(Vec<Prefix>, Vec<Prefix>)) -> String {
    let (tun, mesh) = (config.tun.as_str(), config.mesh_if.as_str());
    let clamp = |dir: &str| {
        format!(
            "\t\t{dir} \"{tun}\" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size gt {MSS_V4} tcp option maxseg size set {MSS_V4}\n\
             \t\t{dir} \"{tun}\" meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size gt {MSS_V6} tcp option maxseg size set {MSS_V6}\n"
        )
    };
    let guard = if config.kill_switch {
        format!(
            "\tchain guard {{\n\
             \t\ttype filter hook postrouting priority filter; policy accept;\n\
             \t\toifname {{ \"{tun}\", \"lo\", \"{mesh}\", \"{DNS_LINK}\" }} accept\n\
             \t\tmeta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} drop\n\
             \t\tmeta mark & {mark:#x} == {mark:#x} accept\n\
             \t\tip daddr @lan4 accept\n\
             \t\tip6 daddr @lan6 accept\n\
             \t\tdrop\n\
             \t}}\n",
            mark = bpf::MARK
        )
    } else {
        String::new()
    };
    format!(
        "add table inet {TABLE}\n\
         delete table inet {TABLE}\n\
         table inet {TABLE} {{\n\
         \tset lan4 {{\n\t\ttype ipv4_addr; flags interval; auto-merge;\n\t\telements = {{ {lan4} }}\n\t}}\n\
         \tset lan6 {{\n\t\ttype ipv6_addr; flags interval; auto-merge;\n\t\telements = {{ {lan6} }}\n\t}}\n\
         \tchain output {{\n\
         \t\ttype filter hook output priority filter; policy accept;\n\
         \t\toifname \"{mesh}\" ip6 daddr {exit} icmpv6 type destination-unreachable drop\n\
         \t}}\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority filter; policy accept;\n\
         \t\tiifname \"{tun}\" ct state established,related accept\n\
         \t\tiifname \"{tun}\" drop\n\
         \t}}\n\
         \tchain forward {{\n\
         \t\ttype filter hook forward priority filter; policy accept;\n\
         \t\tiifname \"{tun}\" ct state established,related accept\n\
         \t\tiifname \"{tun}\" drop\n\
         \t}}\n\
         \tchain clamp_out {{\n\t\ttype filter hook output priority mangle; policy accept;\n{out}\t}}\n\
         \tchain clamp_forward {{\n\t\ttype filter hook forward priority mangle; policy accept;\n{out}\t}}\n\
         \tchain clamp_in {{\n\t\ttype filter hook prerouting priority mangle; policy accept;\n{inward}\t}}\n\
         {guard}\
         }}\n",
        lan4 = set_elements(&ALSO_LAN4, &lan.0),
        lan6 = set_elements(&ALSO_LAN6, &lan.1),
        out = clamp("oifname"),
        inward = clamp("iifname"),
    )
}

// ---- What down puts back -------------------------------------------------------------

fn state_lines() -> Vec<String> {
    std::fs::read_to_string(STATE).unwrap_or_default().lines().map(str::to_string).collect()
}

fn remember(line: &str) -> Result<(), String> {
    let mut file =
        std::fs::OpenOptions::new().create(true).append(true).open(STATE).map_err(|e| format!("{STATE}: {e}"))?;
    file.write_all(format!("{line}\n").as_bytes()).map_err(|e| format!("{STATE}: {e}"))
}

/// Has `up` finished, so that the daemon may keep what it set up?
pub fn is_up() -> bool {
    state_lines().iter().any(|line| line == "up")
}

// ---- Reverse paths ----------------------------------------------------------------------

/// The interfaces with a default route in the main table.
fn uplinks(routes: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in routes.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        for pair in words.windows(2) {
            let name = pair[1];
            let plain = !name.is_empty()
                && name.len() <= 15
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
                && !name.starts_with(['-', '.']);
            if pair[0] == "dev" && plain && !out.iter().any(|n| n == name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

fn rp_filter_path(name: &str) -> String {
    format!("/proc/sys/net/ipv4/conf/{name}/rp_filter")
}

fn rp_filter(name: &str) -> Option<u8> {
    std::fs::read_to_string(rp_filter_path(name)).ok()?.trim().parse().ok()
}

/// A strict reverse-path check on the uplinks made loose (the kernel takes
/// the larger of `all`'s and the interface's), each change written down.
fn loosen_uplinks() -> Result<(), String> {
    let all = rp_filter("all").unwrap_or(0);
    let routes = ip(&["-4", "route", "show", "default"]).unwrap_or_default();
    for name in uplinks(&routes) {
        let Some(now) = rp_filter(&name) else { continue };
        if now.max(all) == 1 {
            remember(&format!("rp_filter {name} {now}"))?;
            std::fs::write(rp_filter_path(&name), "2").map_err(|e| format!("{}: {e}", rp_filter_path(&name)))?;
        }
    }
    Ok(())
}

/// firewalld checks IPv6's reverse paths itself, before connection tracking:
/// strictly, unless told `IPv6_rpfilter=loose`.
fn firewalld_strict(conf: &str) -> Option<String> {
    let value = conf
        .lines()
        .filter_map(|line| line.trim().strip_prefix("IPv6_rpfilter="))
        .next_back()
        .map(|v| v.trim().trim_matches('"').to_ascii_lowercase())
        .unwrap_or_else(|| "yes".into());
    matches!(value.as_str(), "yes" | "true" | "strict" | "strict-forward").then_some(value)
}

// ---- fips: its mark, and a peer it reaches without a name -----------------------------

/// The drop-in on fips's unit: the mark before fips starts, and no fips
/// without it (no `-` in front of the command).
fn dropin_path(unit: &str) -> String {
    format!("/etc/systemd/system/{unit}.d/fips-exit-client.conf")
}

fn dropin_text(program: &str, unit: &str) -> String {
    format!(
        "# Written by fips-exit-client up (MODE=machine); fips-exit-client down removes it.\n\
         # fips's sockets carry the mark that keeps them out of the tunnel from\n\
         # their creation, and fips does not start without it: unmarked, it would\n\
         # send its traffic into the tunnel it carries.\n\
         [Service]\n\
         ExecStartPre={program} mark-fips {unit}\n"
    )
}

fn write_fips_dropin(unit: &str) -> Result<(), String> {
    let program = std::env::current_exe().map_err(|e| format!("this program's path: {e}"))?;
    let program =
        program.to_str().filter(|p| !p.contains(char::is_whitespace)).ok_or("this program's path has spaces")?;
    let path = dropin_path(unit);
    let text = dropin_text(program, unit);
    if std::fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
        let dir = Path::new(&path).parent().unwrap_or(Path::new("/"));
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        remember(&format!("dropin {path}"))?;
        write_file(&path, &text)?;
        command("systemctl", &["daemon-reload"], None)?;
    }
    Ok(())
}

/// Do fips's sockets carry the mark? Its unit runs, the program is on its
/// cgroup, and no fips runs anywhere else.
pub fn fips_marked(unit: &str) -> Result<(), String> {
    let group = command("systemctl", &["show", "-p", "ControlGroup", "--value", unit], None)?;
    let group = group.trim();
    if group.is_empty() {
        return Err(format!("{unit} is not running"));
    }
    if !group.starts_with('/') || group.split('/').any(|part| part == "..") {
        return Err(format!("{unit}'s cgroup is {group}"));
    }
    let path = format!("/sys/fs/cgroup{group}");
    if !bpf::attached(&path)? {
        return Err(format!(
            "{unit} started before the mark was set up for it, and its sockets carry none: \
             sudo systemctl restart {unit} (this service restarts with it)"
        ));
    }
    for entry in std::fs::read_dir("/proc").map_err(|e| format!("/proc: {e}"))?.flatten() {
        let pid = entry.file_name();
        let Some(pid) = pid.to_str().filter(|p| p.bytes().all(|b| b.is_ascii_digit())) else { continue };
        if std::fs::read_to_string(format!("/proc/{pid}/comm")).ok().as_deref() != Some("fips\n") {
            continue;
        }
        let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok();
        if cgroup.as_deref().and_then(bpf::own_cgroup).as_deref() != Some(path.as_str()) {
            return Err(format!("a fips runs outside {unit} (pid {pid}), and its sockets carry no mark"));
        }
    }
    Ok(())
}

/// Can fips come up without a name? Its peers' host names, its relays and
/// its STUN servers resolve through the tunnel that fips carries, so one
/// way in has to need none: a static peer by address (UDP or TCP to an IP
/// address, or Ethernet or Bluetooth), or LAN rendezvous. A plain reading
/// of fips's YAML: block style, as fips's own examples are written.
pub fn peer_without_name(yaml: &str) -> bool {
    let mut path: Vec<(usize, String)> = Vec::new();
    let mut item: (Option<String>, Option<String>) = (None, None);
    let mut found = false;
    let by_address = |item: &(Option<String>, Option<String>)| match item {
        (Some(transport), Some(addr)) => match transport.split('/').next().unwrap_or("") {
            "ethernet" | "ble" => true,
            "udp" | "tcp" => addr.parse::<std::net::SocketAddr>().is_ok(),
            _ => false,
        },
        _ => false,
    };
    for raw in yaml.lines() {
        let line = raw.split(" #").next().unwrap_or("").trim_end();
        let text = line.trim_start();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let mut indent = line.len() - text.len();
        let mut text = text;
        let new_item = text.starts_with("- ");
        if new_item {
            text = text[2..].trim_start();
            indent += 2;
        }
        let Some((key, value)) = text.split_once(':') else { continue };
        let (key, value) = (key.trim(), value.trim().trim_matches(['"', '\'']));
        while path.last().is_some_and(|(at, _)| *at >= indent) {
            path.pop();
        }
        let in_peers = path.first().is_some_and(|(_, k)| k == "peers") || (indent == 0 && key == "peers");
        if in_peers && (new_item || key == "npub") {
            found |= by_address(&item);
            item = (None, None);
        }
        match key {
            "transport" if in_peers => item.0 = Some(value.to_string()),
            "addr" if in_peers => item.1 = Some(value.to_string()),
            "enabled" if value == "true" => {
                let keys: Vec<&str> = path.iter().map(|(_, k)| k.as_str()).collect();
                found |= keys == ["node", "rendezvous", "lan"] || keys == ["node", "discovery", "lan"];
            }
            _ => {}
        }
        if value.is_empty() {
            path.push((indent, key.to_string()));
        }
    }
    found || by_address(&item)
}

// ---- systemd-resolved ---------------------------------------------------------------------

/// systemd's version, from the first line of a program's `--version`.
fn systemd_version(text: &str) -> Option<u32> {
    text.lines().next()?.strip_prefix("systemd ")?.split_whitespace().next()?.parse().ok()
}

fn resolved_ready() -> Result<(), String> {
    let active = command("systemctl", &["is-active", "systemd-resolved"], None).unwrap_or_default();
    if active.trim() != "active" {
        return Err("systemd-resolved is not running, and the whole machine's names go through it: \
                    start it, or set RESOLVER=none and point the machine's resolver at the relay yourself"
            .into());
    }
    let link = std::fs::read_link("/etc/resolv.conf").map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let through = link.contains("/systemd/resolve/")
        || text.lines().any(|l| l.split_whitespace().collect::<Vec<_>>() == ["nameserver", "127.0.0.53"]);
    if !through {
        return Err("/etc/resolv.conf does not lead to systemd-resolved, so its names would not go to the relay: \
                    link it to /run/systemd/resolve/stub-resolv.conf, or set RESOLVER=none"
            .into());
    }
    Ok(())
}

fn delegate_text() -> String {
    format!(
        "# Written by fips-exit-client up (MODE=machine); fips-exit-client down removes it.\n\
         # Every name goes to the client's relay, and on to the exit's resolver.\n\
         [Delegate]\nDNS={RELAY}\nDomains=~.\nDefaultRoute=yes\n"
    )
}

/// The dummy link's own DNS settings (before systemd 258).
fn link_dns() -> Result<(), String> {
    let relay = RELAY.to_string();
    for args in [
        &["dns", DNS_LINK, relay.as_str()][..],
        &["domain", DNS_LINK, "~."],
        &["default-route", DNS_LINK, "yes"],
        &["llmnr", DNS_LINK, "no"],
        &["mdns", DNS_LINK, "no"],
    ] {
        command("resolvectl", args, None)?;
    }
    Ok(())
}

/// Links whose default route for DNS is on (`resolvectl default-route`'s
/// lines: `Link 2 (wlo1): yes`), but the relay's.
fn default_routes(text: &str, mesh_if: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let (link, value) = line.rsplit_once("): ")?;
            let name = link.split_once(" (")?.1;
            (value.trim() == "yes" && name != DNS_LINK && name != mesh_if).then(|| name.to_string())
        })
        .collect()
}

fn other_links_off(mesh_if: &str) -> Result<(), String> {
    let text = command("resolvectl", &["default-route"], None).unwrap_or_default();
    for name in default_routes(&text, mesh_if) {
        remember(&format!("default_route {name}"))?;
        command("resolvectl", &["default-route", &name, "no"], None)?;
    }
    Ok(())
}

fn resolved_up(config: &Config) -> Result<(), String> {
    let version = systemd_version(&command("resolvectl", &["--version"], None)?).unwrap_or(0);
    if version >= 258 {
        if std::fs::read_to_string(DELEGATE).ok().as_deref() != Some(delegate_text().as_str()) {
            std::fs::create_dir_all("/etc/systemd/dns-delegate.d").map_err(|e| format!("dns-delegate.d: {e}"))?;
            remember(&format!("delegate {DELEGATE}"))?;
            write_file(DELEGATE, &delegate_text())?;
            command("systemctl", &["restart", "systemd-resolved"], None)?;
        }
    } else {
        link_dns()?;
    }
    other_links_off(&config.mesh_if)
}

/// What the daemon keeps of resolved's: the dummy link's settings, which a
/// restart of resolved forgets (before 258), and other links' default
/// routes, which their manager may turn on again.
fn keep_resolved(config: &Config) {
    if !Path::new(DELEGATE).exists() {
        let now = command("resolvectl", &["dns", DNS_LINK], None).unwrap_or_default();
        if !now.contains(&RELAY.to_string()) && link_dns().is_ok() {
            eprintln!("fips-exit-client: {DNS_LINK}'s DNS settings were gone (systemd-resolved restarted?): set again");
        }
    }
    let _ = other_links_off(&config.mesh_if);
}

// ---- up and down ---------------------------------------------------------------------------

/// Is this node an exit? Its TUN, or its firewall table.
fn is_exit() -> bool {
    ip(&["link", "show", "dev", EXIT_TUN]).is_ok()
        || command("nft", &["list", "table", "inet", "fips_exit"], None).is_ok()
}

/// The relay's dummy link, with its address.
fn dns_link() -> Result<(), String> {
    if ip(&["link", "show", "dev", DNS_LINK]).is_err() {
        ip(&["link", "add", DNS_LINK, "type", "dummy"])?;
    }
    ip(&["link", "set", "dev", DNS_LINK, "addrgenmode", "none"])?;
    ip(&["addr", "replace", &format!("{RELAY}/32"), "dev", DNS_LINK])?;
    ip(&["link", "set", "dev", DNS_LINK, "up"])?;
    Ok(())
}

pub fn up(config: &Config) -> Result<(), String> {
    if !cfg!(target_os = "linux") {
        return Err("up: the whole machine's mode is not on this system yet (docs/client.md, Phases)".into());
    }
    let exit = Ipv6Addr::from(config.exit()?);
    if is_exit() {
        return Err("this node is an exit (fips-exit is up): its clients' packets would be routed into this \
                    client's tunnel. The whole machine's mode is for a node that is not an exit."
            .into());
    }
    if Path::new(&crate::up::netns_path(config)).exists() {
        return Err(format!(
            "the apps' namespace {} is still there: sudo systemctl stop fips-exit-client, \
             sudo fips-exit-client down, then start the service again",
            config.netns
        ));
    }
    if !config.fips_config.is_empty() {
        let yaml = std::fs::read_to_string(&config.fips_config).map_err(|e| format!("{}: {e}", config.fips_config))?;
        if !peer_without_name(&yaml) {
            return Err(format!(
                "every peer in {} is reached by a host name (or over Nostr or Tor), and in this mode names \
                 resolve only through the tunnel that fips carries: neither would come up. Give fips a \
                 peer by its IP address (or turn on LAN rendezvous), or, where fips reaches one some \
                 other way, set FIPS_CONFIG= to leave this to you",
                config.fips_config
            ));
        }
    }
    if command("systemctl", &["is-active", "firewalld"], None).is_ok_and(|s| s.trim() == "active")
        && let Some(value) =
            firewalld_strict(&std::fs::read_to_string("/etc/firewalld/firewalld.conf").unwrap_or_default())
    {
        return Err(format!(
            "firewalld checks IPv6's reverse paths strictly (IPv6_rpfilter={value}), and would drop the \
             replies to fips: set IPv6_rpfilter=loose in /etc/firewalld/firewalld.conf and reload firewalld"
        ));
    }
    if config.resolver == Resolver::Resolved && config.dns == Dns::Exit {
        resolved_ready()?;
    }
    let own6 = crate::up::own_address(config)?;
    let own4 = Ipv4Addr::from(fips_exit_net::inner_ipv4(&own6.octets()));
    if !config.fips_unit.is_empty() {
        write_fips_dropin(&config.fips_unit)?;
        fips_marked(&config.fips_unit)?;
    }

    // The TUN, in the host's namespace, as the daemon made it.
    let tun = config.tun.as_str();
    let found = (0..120).any(|i| {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(500));
        }
        ip(&["link", "show", "dev", tun]).is_ok()
    });
    if !found {
        return Err(format!("no {tun}: is the daemon running? (fips-exit-client daemon)"));
    }
    ip(&["link", "set", "dev", tun, "addrgenmode", "none"])?;
    ip(&["link", "set", "dev", tun, "mtu", "1280", "up"])?;
    ip(&["addr", "replace", &format!("{own4}/32"), "dev", tun])?;
    ip(&["-6", "addr", "replace", &format!("{own6}/128"), "dev", tun, "nodad"])?;
    tun_routes(true, tun, own4, own6)?;
    blackholes(config.kill_switch)?;
    if config.dns == Dns::Exit {
        dns_link()?;
    }
    let lan = lan_now(config);
    sync_rules(&lan)?;
    command("nft", &["-f", "-"], Some(&ruleset(config, &exit, &lan)))?;
    loosen_uplinks()?;
    crate::up::fips_firewall_dropin(config, &exit)?;
    if config.resolver == Resolver::Resolved && config.dns == Dns::Exit {
        resolved_up(config)?;
    }
    if !is_up() {
        remember("up")?;
    }

    println!(
        "up: this machine reaches the internet through the exit {}, as {own4} and {own6}{}.",
        config.exit_shown(),
        if config.kill_switch { ", and nothing else while the tunnel is down" } else { "" }
    );
    let shown: Vec<String> = lan.0.iter().chain(&lan.1).map(Prefix::to_string).collect();
    println!("The LAN, reached directly: {}.", if shown.is_empty() { "none".into() } else { shown.join(", ") });
    Ok(())
}

/// Everything `up` set up in this mode, taken away; what it changed, put
/// back. Run by `down` whatever the mode, so that a mode changed in the
/// config does not leave the other's behind.
pub fn down() -> Result<(), String> {
    for family in ["-4", "-6"] {
        for priority in PRIORITIES {
            flush_rules(family, priority);
        }
        let _ = ip(&[family, "route", "flush", "table", ROUTE_TABLE]);
    }
    let _ = ip(&["link", "del", DNS_LINK]);
    let lines = state_lines();
    let mut reload = false;
    let mut restart_resolved = false;
    let mut seen = std::collections::HashSet::new();
    for line in &lines {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            // The first value written down is what was there before.
            ["rp_filter", name, value] if seen.insert(format!("rp {name}")) => {
                let _ = std::fs::write(rp_filter_path(name), value);
            }
            ["default_route", name] if seen.insert(format!("dr {name}")) => {
                let _ = command("resolvectl", &["default-route", name, "yes"], None);
            }
            ["dropin", path] if path.starts_with("/etc/systemd/system/") && std::fs::remove_file(path).is_ok() => {
                reload = true;
            }
            ["delegate", path] if *path == DELEGATE && std::fs::remove_file(path).is_ok() => {
                restart_resolved = true;
            }
            _ => {}
        }
    }
    if reload {
        command("systemctl", &["daemon-reload"], None)?;
    }
    if restart_resolved {
        command("systemctl", &["restart", "systemd-resolved"], None)?;
    }
    let _ = std::fs::remove_file(STATE);
    Ok(())
}

// ---- What the daemon keeps ------------------------------------------------------------------

/// What the daemon found, for its status file.
#[derive(Default)]
pub struct Kept {
    /// fips's sockets: 0 not looked at, 1 marked, 2 not.
    pub fips_marked: AtomicU8,
    pub lan: Mutex<String>,
}

/// Every few seconds, once `up` has finished: are fips's sockets still
/// marked (if not, no route into the TUN until they are, and the blackhole
/// holds); the LAN; the uplinks' reverse paths; resolved's settings.
pub fn keep(config: Config, own6: Ipv6Addr, kept: Arc<Kept>) {
    let own4 = Ipv4Addr::from(fips_exit_net::inner_ipv4(&own6.octets()));
    let mut lan: Option<(Vec<Prefix>, Vec<Prefix>)> = None;
    let mut marked: Option<bool> = None;
    loop {
        std::thread::sleep(Duration::from_secs(if lan.is_none() { 1 } else { 5 }));
        if !is_up() {
            lan = None;
            marked = None;
            continue;
        }
        if !config.fips_unit.is_empty() {
            let now = fips_marked(&config.fips_unit);
            if marked != Some(now.is_ok()) {
                match &now {
                    Ok(()) => {
                        if marked.is_some() {
                            eprintln!(
                                "fips-exit-client: fips's sockets carry the mark again: the tunnel's routes are back"
                            );
                        }
                        let _ = tun_routes(true, &config.tun, own4, own6);
                    }
                    Err(e) => {
                        eprintln!("fips-exit-client: {e}: no route into the tunnel until they do");
                        let _ = tun_routes(false, &config.tun, own4, own6);
                    }
                }
                marked = Some(now.is_ok());
            }
            kept.fips_marked.store(if now.is_ok() { 1 } else { 2 }, Ordering::Relaxed);
        }
        let now = lan_now(&config);
        let changed = if lan.as_ref() == Some(&now) {
            Ok(())
        } else {
            sync_rules(&now).and_then(|()| command("nft", &["-f", "-"], Some(&lan_sets(&now))).map(|_| ()))
        };
        match changed {
            Ok(()) => {
                if lan.as_ref().is_some_and(|before| *before != now) {
                    let shown: Vec<String> = now.0.iter().chain(&now.1).map(Prefix::to_string).collect();
                    eprintln!(
                        "fips-exit-client: the LAN is now: {}",
                        if shown.is_empty() { "none".into() } else { shown.join(", ") }
                    );
                }
                *kept.lan.lock().unwrap_or_else(|e| e.into_inner()) =
                    now.0.iter().chain(&now.1).map(Prefix::to_string).collect::<Vec<_>>().join(" ");
                lan = Some(now);
            }
            Err(e) => eprintln!("fips-exit-client: the LAN's rules: {e}"),
        }
        if let Err(e) = loosen_uplinks() {
            eprintln!("fips-exit-client: {e}");
        }
        if config.resolver == Resolver::Resolved && config.dns == Dns::Exit {
            keep_resolved(&config);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        let (addr, len) = s.split_once('/').unwrap();
        Prefix { addr: addr.parse().unwrap(), len: len.parse().unwrap() }
    }

    fn a(name: &str, addr: &str, len: u8) -> (String, IpAddr, u8) {
        (name.into(), addr.parse().unwrap(), len)
    }

    #[test]
    fn the_lan_is_the_connected_private_networks() {
        let (v4, v6) = lan(
            &[
                a("wlo1", "192.168.1.23", 24),
                a("wlo1", "2a02:1234::5", 64), // public: through the exit
                a("wlo1", "fd12:3456::5", 64),
                a("wlo1", "fe80::1", 64), // link-local: a rule of its own
                a("docker0", "172.17.0.1", 16),
                a("eth1", "10.1.2.3", 7),    // wider than 10/8: public space in it
                a("eth2", "100.70.0.5", 10), // carrier-grade NAT: not a LAN
                a("eth3", "8.8.4.4", 24),
                a("fips0", "fd99::1", 128),
                a("lo", "127.0.0.1", 8),
                a("eth4", "192.168.1.99", 24),
            ],
            &["lo", "fips0"],
        );
        assert_eq!(v4, vec![p("172.17.0.0/16"), p("192.168.1.0/24")]);
        assert_eq!(v6, vec![p("fd12:3456::/64")]);
        assert_eq!(network("10.1.2.3".parse().unwrap(), 0), "0.0.0.0".parse::<IpAddr>().unwrap());
        assert_eq!(p("169.254.0.0/16").to_string(), "169.254.0.0/16");
        assert_eq!(private_range("172.31.0.1".parse().unwrap()), Some(12));
        assert_eq!(private_range("172.32.0.1".parse().unwrap()), None);
    }

    #[test]
    fn the_ruleset() {
        let config = crate::config::parse("MODE=machine\n").unwrap();
        let lan = (vec![p("192.168.1.0/24")], vec![p("fd12::/64")]);
        let r = ruleset(&config, &"fd99::2".parse().unwrap(), &lan);
        assert!(r.contains("elements = { 224.0.0.0/4, 255.255.255.255/32, 192.168.1.0/24 }"), "{r}");
        assert!(r.contains("elements = { fe80::/10, ff00::/8, fd12::/64 }"), "{r}");
        assert!(
            r.contains("iifname \"fipsexitc0\" ct state established,related accept\n\t\tiifname \"fipsexitc0\" drop")
        );
        assert!(r.contains("oifname { \"fipsexitc0\", \"lo\", \"fips0\", \"fipsexitdns0\" } accept\n\t\tmeta l4proto { tcp, udp } th dport { 53, 853 } drop\n\t\tmeta mark & 0x10000000 == 0x10000000 accept"), "{r}");
        assert!(r.contains("oifname \"fips0\" ip6 daddr fd99::2 icmpv6 type destination-unreachable drop"));
        assert!(
            r.contains("hook prerouting priority mangle") && r.contains("iifname \"fipsexitc0\" meta nfproto ipv4")
        );
        // Without the kill switch, no guarantee.
        let config = crate::config::parse("MODE=machine\nKILL_SWITCH=off\n").unwrap();
        assert!(!ruleset(&config, &"fd99::2".parse().unwrap(), &lan).contains("chain guard"));
        assert_eq!(
            lan_sets(&lan),
            "flush set inet fips_exit_client lan4\nadd element inet fips_exit_client lan4 { 224.0.0.0/4, 255.255.255.255/32, 192.168.1.0/24 }\n\
             flush set inet fips_exit_client lan6\nadd element inet fips_exit_client lan6 { fe80::/10, ff00::/8, fd12::/64 }\n"
        );
    }

    #[test]
    fn the_rules_as_ip_shows_them() {
        let shown = "0:\tfrom all lookup local\n32700:\tfrom all fwmark 0x10000000/0x10000000 lookup main\n\
                     32702:\tfrom all to 192.168.1.0/24 lookup main\n32702:\tfrom all to 10.0.0.7 lookup main\n\
                     32703:\tfrom all lookup 5171\n32766:\tfrom all lookup main\n";
        let lan = (vec![p("192.168.1.0/24"), p("172.17.0.0/16")], vec![p("fd12::/64")]);
        assert_eq!(rules_at(shown, PRIORITY_MARK, false), rules_wanted(false, PRIORITY_MARK, &lan));
        assert_eq!(rules_at(shown, PRIORITY_REST, false), rules_wanted(false, PRIORITY_REST, &lan));
        assert_eq!(
            rules_at(shown, PRIORITY_LAN, false),
            vec!["to 192.168.1.0/24 lookup main", "to 10.0.0.7/32 lookup main"]
        );
        assert_eq!(
            rules_wanted(false, PRIORITY_LAN, &lan),
            vec!["to 192.168.1.0/24 lookup main", "to 172.17.0.0/16 lookup main"]
        );
        assert_eq!(rules_wanted(true, PRIORITY_LAN, &lan), vec!["to fd12::/64 lookup main"]);
        assert_eq!(
            rules_wanted(true, PRIORITY_MESH, &lan),
            vec!["to fd00::/8 lookup main", "to fe80::/10 lookup main"]
        );
        assert!(rules_wanted(false, PRIORITY_MESH, &lan).is_empty());
        assert_eq!(
            rules_at("32701:\tfrom all to fd00::/8 lookup main\n", PRIORITY_MESH, true),
            vec!["to fd00::/8 lookup main"]
        );
        assert_eq!(
            rules_at("32702:\tfrom all to fd12::5 lookup main\n", PRIORITY_LAN, true),
            vec!["to fd12::5/128 lookup main"]
        );
    }

    #[test]
    fn the_uplinks_and_their_reverse_paths() {
        let routes = "default via 192.168.1.1 dev wlo1 proto dhcp src 192.168.1.23 metric 600\n\
                      default via 10.0.0.1 dev eth0 metric 100\n\
                      default proto static metric 50\n\tnexthop via 10.1.1.1 dev wan1 weight 1\n\
                      default via 192.168.1.1 dev wlo1 metric 700\n\
                      default dev evil;rm metric 1\n";
        assert_eq!(uplinks(routes), vec!["wlo1", "eth0", "wan1"]);
        assert_eq!(firewalld_strict("FirewallBackend=nftables\n"), Some("yes".into()), "strict unless told");
        assert_eq!(firewalld_strict("IPv6_rpfilter=strict\n"), Some("strict".into()));
        assert_eq!(firewalld_strict("IPv6_rpfilter=yes\nIPv6_rpfilter=loose\n"), None, "the last one counts");
        assert_eq!(firewalld_strict("IPv6_rpfilter=no\n"), None);
    }

    #[test]
    fn a_peer_fips_reaches_without_a_name() {
        let by_address = "node:\n  identity:\n    persistent: true\npeers:\n  - npub: \"npub1abc\"\n    alias: \"home\"\n    addresses:\n      - transport: udp\n        addr: \"203.0.113.5:2121\"\n";
        assert!(peer_without_name(by_address));
        let by_name = "peers:\n  - npub: \"npub1abc\"\n    addresses:\n      - transport: udp\n        addr: \"peer.example.com:2121\"\n  - npub: npub1def\n    via_nostr: true\n";
        assert!(!peer_without_name(by_name));
        // IPv6, a TCP transport, a named UDP instance, Ethernet.
        assert!(peer_without_name(
            "peers:\n  - npub: x\n    addresses:\n      - transport: tcp\n        addr: \"[2001:db8::5]:443\"\n"
        ));
        assert!(peer_without_name(
            "peers:\n  - npub: x\n    addresses:\n      - transport: udp/lan\n        addr: 192.168.1.5:2121\n"
        ));
        assert!(peer_without_name(
            "peers:\n  - npub: x\n    addresses:\n      - transport: ethernet\n        addr: \"eth0/aa:bb:cc:dd:ee:ff\"\n"
        ));
        // Tor resolves through the tunnel too.
        assert!(!peer_without_name(
            "peers:\n  - npub: x\n    addresses:\n      - transport: tor\n        addr: \"abc.onion:2121\"\n"
        ));
        // The second address of a peer, and the second peer.
        assert!(peer_without_name(
            "peers:\n  - npub: x\n    addresses:\n      - transport: udp\n        addr: a.example:1\n      - transport: udp\n        addr: \"198.51.100.7:2121\"\n"
        ));
        assert!(peer_without_name(
            "peers:\n  - npub: x\n    addresses:\n      - transport: udp\n        addr: a.example:1\n  - npub: y\n    addresses:\n      - addr: \"198.51.100.7:2121\"\n        transport: udp\n"
        ));
        // An address with a name, beside a key elsewhere named addr.
        assert!(!peer_without_name(
            "transports:\n  udp:\n    addr: \"0.0.0.0:2121\"\npeers:\n  - npub: x\n    addresses:\n      - transport: udp\n        addr: a.example:1\n"
        ));
        // LAN rendezvous, under its name and its old one.
        assert!(peer_without_name("node:\n  rendezvous:\n    lan:\n      enabled: true\npeers: []\n"));
        assert!(peer_without_name("node:\n  discovery:\n    lan:\n      enabled: true\n"));
        assert!(!peer_without_name(
            "node:\n  rendezvous:\n    lan:\n      enabled: false\n    nostr:\n      enabled: true\n"
        ));
        assert!(!peer_without_name(""));
    }

    #[test]
    fn resolved() {
        assert_eq!(systemd_version("systemd 262 (262.1-1-arch)\n+PAM +AUDIT\n"), Some(262));
        assert_eq!(systemd_version("systemd 255 (255.4-1ubuntu8)\n"), Some(255));
        assert_eq!(systemd_version("something else\n"), None);
        let text = "Link 2 (wlo1): yes\nLink 3 (eno2): no\nLink 5 (fips0): yes\nLink 9 (fipsexitdns0): yes\nLink 4 (br0): yes\n";
        assert_eq!(default_routes(text, "fips0"), vec!["wlo1", "br0"]);
        let d = delegate_text();
        assert!(d.contains("\n[Delegate]\nDNS=169.254.53.53\nDomains=~.\nDefaultRoute=yes\n"));
    }

    // As root, on a machine with systemd: test/machine-root.sh runs these,
    // in CI and by hand. Not with `cargo test`: they change the machine.

    /// `fips_marked` for a unit whose sockets carry the mark
    /// (`FIPS_EXIT_TEST_UNIT`, which the script starts), and for others.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn root_fips_marked() {
        let unit = std::env::var("FIPS_EXIT_TEST_UNIT").expect("FIPS_EXIT_TEST_UNIT: the stand-in's unit");
        assert_eq!(fips_marked(&unit), Ok(()));
        let e = fips_marked("systemd-journald.service").unwrap_err();
        assert!(e.contains("started before the mark"), "{e}");
        assert!(fips_marked("fips-exit-no-such.service").unwrap_err().contains("not running"));
    }

    /// The same unit, while a process called fips runs outside it.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn root_fips_outside_its_unit() {
        let unit = std::env::var("FIPS_EXIT_TEST_UNIT").expect("FIPS_EXIT_TEST_UNIT: the stand-in's unit");
        let e = fips_marked(&unit).unwrap_err();
        assert!(e.contains("a fips runs outside"), "{e}");
    }

    /// systemd-resolved sends a name the machine asks to the relay's
    /// address: the delegate (258 and later) or the dummy link's own
    /// settings (before), as `up` sets them. This test answers there itself.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn root_resolved_sends_every_name_to_the_relay() {
        use std::net::UdpSocket;
        assert!(!Path::new(STATE).exists(), "{STATE}: the whole machine's mode is set up here");
        let config = crate::config::parse("MODE=machine\n").unwrap();
        resolved_ready().unwrap();
        dns_link().unwrap();
        let relay = UdpSocket::bind((RELAY, 53)).unwrap();
        relay.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        let up = resolved_up(&config);
        let name = format!("fips-exit-root-test-{}.example.com", std::process::id());
        let asked = name.clone();
        let asker = std::thread::spawn(move || {
            let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in asked.split('.') {
                q.push(label.len() as u8);
                q.extend_from_slice(label.as_bytes());
            }
            q.extend_from_slice(&[0, 0, 1, 0, 1]);
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            s.send_to(&q, "127.0.0.53:53").unwrap();
            let mut buf = [0u8; 1500];
            s.recv(&mut buf).map(|n| buf[..n].to_vec())
        });
        // Answer as the relay would, until the name comes, or nothing does.
        let mut reached = false;
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = relay.recv_from(&mut buf) {
            let mut end = 12;
            let mut labels = Vec::new();
            while end < n && buf[end] != 0 {
                let len = usize::from(buf[end]);
                labels.push(String::from_utf8_lossy(&buf[end + 1..(end + 1 + len).min(n)]).to_lowercase());
                end += 1 + len;
            }
            if end + 5 > n || labels.join(".") != name {
                continue;
            }
            let mut answer = buf[..2].to_vec();
            answer.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            answer.extend_from_slice(&buf[12..end + 5]);
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
            relay.send_to(&answer, from).unwrap();
            reached = true;
            break;
        }
        let answer = asker.join().unwrap();
        let shown = command("resolvectl", &["status"], None).unwrap_or_default();
        down().unwrap();
        up.unwrap();
        assert!(reached, "the name did not reach the relay; resolvectl status said:\n{shown}");
        let answer = answer.expect("no answer from systemd-resolved");
        assert!(answer.ends_with(&[1, 2, 3, 4]), "the relay's answer did not come back: {answer:?}");
        assert!(!Path::new(STATE).exists() && ip(&["link", "show", "dev", DNS_LINK]).is_err(), "down left it");
    }

    #[test]
    fn the_drop_in_fails_closed() {
        let text = dropin_text("/usr/local/bin/fips-exit-client", "fips.service");
        assert!(text.contains("\n[Service]\nExecStartPre=/usr/local/bin/fips-exit-client mark-fips fips.service\n"));
        assert!(!text.contains("ExecStartPre=-"), "without the mark, no fips");
        assert_eq!(dropin_path("fips.service"), "/etc/systemd/system/fips.service.d/fips-exit-client.conf");
    }
}
