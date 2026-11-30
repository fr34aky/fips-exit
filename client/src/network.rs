//! `up` for a network's mode, on a Linux router (docs/client.md, *A
//! network*): what the router forwards from chosen interfaces
//! (`NETWORK_IF`) goes through the exit; the router's own traffic, fips's
//! included, is not touched, so nothing needs a mark.
//!
//! - **Routing:** a rule per chosen interface takes what comes in there to
//!   the table of the tunnel ([`machine::ROUTE_TABLE`]): the default routes
//!   into the TUN, and, with the kill switch, the route into the client's
//!   dummy link behind them, so that nothing leaves while the tunnel is
//!   down. Rules before them take the networks of `LAN_ACCESS` to the main
//!   table; all other destinations, private ones among them, go into the
//!   tunnel, where the exit refuses them: a guest network is cut off from
//!   the LAN by default. What goes to the router itself is delivered
//!   locally before any rule. One more rule routes what carries the
//!   probe mark ([`PROBE_MARK`], `check`'s) into the tunnel: not a rule by
//!   the router's inner addresses, since its fips address is one, and what
//!   fips and the daemon send over the mesh from it must stay there. The
//!   reverse-path check's lookups do not match a rule on an incoming
//!   interface, so they never reach the tunnel's table.
//! - **NAT:** the exit carries only this node's inner addresses, so what
//!   the devices send is translated to them on its way into the TUN, by
//!   naming the address (`snat`): IPv4 to the inner IPv4 address, IPv6 to
//!   the fips address.
//! - **The firewall:** from the TUN, replies only; TCP's MSS clamped on what
//!   is forwarded, since the devices think in 1500 bytes. With the kill
//!   switch, the devices reach nothing but the TUN and `LAN_ACCESS`.
//! - **Reverse path:** a reply that comes in on the TUN has a source the
//!   main table routes by the uplink, so the TUN's check is set loose.
//! - **DNS:** the devices' questions on UDP port 53, to whatever address,
//!   are sent (DNAT) to the relay at fixed addresses of the client's dummy
//!   link, [`machine::RELAY`] and [`RELAY6`], port [`RELAY_PORT`], and on to
//!   the exit's resolver: one socket for each, so that an answer comes
//!   from the address the question was sent to, whatever addresses the
//!   devices' interface has, and nothing listens before `up` has made the
//!   link and the firewall that guards it. TCP to the router's port 53 is
//!   refused, since the router's resolver would answer by the uplink; TCP
//!   to other resolvers goes through the tunnel like the rest. With
//!   `KILL_SWITCH=off` the service's stop takes both away ([`stopped`]), so
//!   that the devices ask the router's resolver while there is no relay.

use crate::config::{Config, Mode};
use crate::machine::{self, ROUTE_TABLE};
use crate::rules::Rule;
use crate::up::{MSS_V4, MSS_V6, TABLE, command, ip};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Where the relay listens in this mode: on the dummy link's
/// [`machine::RELAY`] and [`RELAY6`] (the firewall lets the chosen
/// interfaces and `lo` reach it, nothing else).
pub const RELAY_PORT: u16 = 5370;
/// The relay's IPv6 address, on the dummy link: unique-local, outside the
/// mesh's `fd00::/8`, and routed to nobody but this router.
pub const RELAY6: Ipv6Addr = Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0x53);
const PRIORITY_PROBE: u32 = 32700;
/// What `check` marks its probes with, in this mode: they, and only they,
/// of what the router sends itself, go into the tunnel. Not the whole
/// machine's mark (fips's), which keeps things out of it.
pub const PROBE_MARK: u32 = 0x2000_0000;
const PRIORITY_ACCESS: u32 = 32701;
const PRIORITY_DEVICES: u32 = 32702;

/// The rules of this mode.
pub fn network_rules(config: &Config) -> Vec<Rule> {
    let probe = format!("{PROBE_MARK:#x}/{PROBE_MARK:#x}");
    let mut rules = vec![
        Rule::new(false, PRIORITY_PROBE, &[("fwmark", &probe)], ROUTE_TABLE),
        Rule::new(true, PRIORITY_PROBE, &[("fwmark", &probe)], ROUTE_TABLE),
    ];
    for name in &config.network_if {
        for net in &config.lan_access {
            let to = net.to_string();
            rules.push(Rule::new(net.addr.is_ipv6(), PRIORITY_ACCESS, &[("iif", name), ("to", &to)], "main"));
        }
        for v6 in [false, true] {
            rules.push(Rule::new(v6, PRIORITY_DEVICES, &[("iif", name)], ROUTE_TABLE));
        }
    }
    rules
}

fn quoted(names: &[String]) -> String {
    names.iter().map(|n| format!("\"{n}\"")).collect::<Vec<_>>().join(", ")
}

/// The router's firewall in this mode, loaded whole (the client's table).
pub fn ruleset(config: &Config, exit: &Ipv6Addr, own4: Ipv4Addr, own6: Ipv6Addr) -> String {
    let (tun, mesh) = (config.tun.as_str(), config.mesh_if.as_str());
    let devices = quoted(&config.network_if);
    let mut access_ok = String::new();
    let mut sets = String::new();
    for (name, v6) in [("access4", false), ("access6", true)] {
        let nets: Vec<String> =
            config.lan_access.iter().filter(|n| n.addr.is_ipv6() == v6).map(|n| n.to_string()).collect();
        if !nets.is_empty() {
            let kind = if v6 { "ipv6_addr" } else { "ipv4_addr" };
            sets.push_str(&format!(
                "\tset {name} {{\n\t\ttype {kind}; flags interval; auto-merge;\n\t\telements = {{ {} }}\n\t}}\n",
                nets.join(", ")
            ));
            access_ok.push_str(&format!(
                "\t\tiifname {{ {devices} }} {} daddr @{name} accept\n",
                if v6 { "ip6" } else { "ip" }
            ));
        }
    }
    let guarantee = if config.kill_switch {
        format!("\t\tiifname {{ {devices} }} oifname \"{tun}\" accept\n{access_ok}\t\tiifname {{ {devices} }} drop\n")
    } else {
        String::new()
    };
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
         {sets}\
         \tchain output {{\n\
         \t\ttype filter hook output priority filter; policy accept;\n\
         \t\toifname \"{mesh}\" ip6 daddr {exit} icmpv6 type destination-unreachable drop\n\
         \t}}\n\
         \tchain dns {{\n\
         \t\ttype nat hook prerouting priority dstnat; policy accept;\n\
         \t\tiifname {{ {devices} }} meta nfproto ipv4 udp dport 53 dnat ip to {relay4}:{RELAY_PORT}\n\
         \t\tiifname {{ {devices} }} meta nfproto ipv6 udp dport 53 dnat ip6 to [{RELAY6}]:{RELAY_PORT}\n\
         \t}}\n\
         \tchain dns_tcp {{\n\
         \t\ttype filter hook input priority filter; policy accept;\n\
         \t\tiifname {{ {devices} }} tcp dport 53 reject with tcp reset\n\
         \t}}\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority filter; policy accept;\n\
         \t\tudp dport {RELAY_PORT} iifname != {{ {devices}, \"lo\" }} drop\n\
         \t\tiifname \"{tun}\" ct state established,related accept\n\
         \t\tiifname \"{tun}\" drop\n\
         \t}}\n\
         \tchain forward {{\n\
         \t\ttype filter hook forward priority filter; policy accept;\n\
         \t\tiifname \"{tun}\" ct state established,related accept\n\
         \t\tiifname \"{tun}\" drop\n\
         {guarantee}\
         \t}}\n\
         \tchain nat {{\n\
         \t\ttype nat hook postrouting priority srcnat; policy accept;\n\
         \t\toifname \"{tun}\" meta nfproto ipv4 snat ip to {own4}\n\
         \t\toifname \"{tun}\" meta nfproto ipv6 snat ip6 to {own6}\n\
         \t}}\n\
         \tchain clamp_forward {{\n\t\ttype filter hook forward priority mangle; policy accept;\n{out}{inward}\t}}\n\
         \tchain clamp_out {{\n\t\ttype filter hook output priority mangle; policy accept;\n{out}\t}}\n\
         }}\n",
        out = clamp("oifname"),
        inward = clamp("iifname"),
        relay4 = machine::RELAY,
    )
}

fn sysctl(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

/// The TUN's reverse-path check, loose (the kernel takes the larger of
/// `all`'s and the interface's): a reply from the exit has a source the
/// main table routes by the uplink. The TUN is the daemon's, made again
/// when it starts, so nothing is to be put back.
fn loosen_tun(tun: &str) -> Result<(), String> {
    let path = format!("/proc/sys/net/ipv4/conf/{tun}/rp_filter");
    if sysctl(&path).as_deref() != Some("2") {
        std::fs::write(&path, "2").map_err(|e| format!("{path}: {e}"))?;
    }
    Ok(())
}

pub fn up(config: &Config) -> Result<(), String> {
    if !cfg!(target_os = "linux") {
        return Err("up: a network's mode is not on this system yet (docs/client.md, Phases)".into());
    }
    let exit = Ipv6Addr::from(config.exit()?);
    if Path::new(&crate::up::netns_path(config)).exists() {
        return Err(format!(
            "the apps' namespace {} is still there: {}, {}fips-exit-client down, then start the service again",
            config.netns,
            crate::openwrt::service("stop"),
            crate::openwrt::sudo()
        ));
    }
    if machine::up_mode() == Some(Mode::Machine) {
        return Err(format!(
            "the whole machine's mode is still set up: {}, {}fips-exit-client down, then start the service again",
            crate::openwrt::service("stop"),
            crate::openwrt::sudo()
        ));
    }
    if sysctl("/proc/sys/net/ipv4/ip_forward").as_deref() != Some("1") {
        return Err(
            "this node does not forward (net.ipv4.ip_forward is not 1): a network's mode is for a router".into()
        );
    }
    machine::firewalld_ready("the devices")?;
    let own6 = crate::up::own_address(config)?;
    let own4 = Ipv4Addr::from(fips_exit_net::inner_ipv4(&own6.octets()));
    machine::remember("mode network")?;
    machine::remember("up")?;

    let tun = config.tun.as_str();
    machine::tun_up(tun, own4, own6)?;
    // The relay's addresses, which the devices' questions are sent to.
    machine::dns_link()?;
    ip(&["-6", "addr", "replace", &format!("{RELAY6}/128"), "dev", machine::DNS_LINK, "nodad"])?;
    if config.kill_switch {
        machine::dummy_for_routes(own4, own6)?;
        machine::behind_routes(true, own4, own6)?;
    } else {
        machine::behind_routes(false, own4, own6)?;
    }
    crate::rules::sync(&network_rules(config), &[])?;
    command("nft", &["-f", "-"], Some(&ruleset(config, &exit, own4, own6)))?;
    loosen_tun(tun)?;
    // fips's firewall opened to the exit's tunnel: on OpenWrt, fw4's, with
    // what else fw4 has to be told.
    let openwrt = crate::openwrt::is_openwrt();
    let fw4_notes = if openwrt { crate::openwrt::firewall_up(config, &exit)? } else { Vec::new() };
    if !openwrt {
        crate::up::fips_firewall_dropin(config, &exit)?;
    }

    println!(
        "up: what {} forward{} goes through the exit {}, as {own4} and {own6}{}.",
        config.network_if.join(", "),
        if config.network_if.len() == 1 { "s" } else { "" },
        config.exit_shown(),
        if config.kill_switch { ", and nothing of theirs leaves while the tunnel is down" } else { "" }
    );
    if !config.lan_access.is_empty() {
        let nets: Vec<String> = config.lan_access.iter().map(|n| n.to_string()).collect();
        println!("They reach directly: {}.", nets.join(", "));
    }
    let missing: Vec<&str> =
        config.network_if.iter().filter(|n| ip(&["link", "show", "dev", n]).is_err()).map(String::as_str).collect();
    if !missing.is_empty() {
        println!("Not there yet (taken as they come): {}.", missing.join(", "));
    }
    if sysctl("/proc/sys/net/ipv6/conf/all/forwarding").as_deref() != Some("1") {
        println!("This router does not forward IPv6 (net.ipv6.conf.all.forwarding): the devices' IPv6 is not carried.");
    }
    if openwrt {
        for note in fw4_notes {
            println!("{note}");
        }
    } else {
        println!(
            "The router's own firewall has to let {} forward to {tun}, as it lets them forward to the uplink.",
            config.network_if.join(", ")
        );
    }
    Ok(())
}

/// Every few seconds, once `up` has begun: the firewall's table, the rules
/// and the routes put back when someone took them away; the TUN's reverse
/// path loose. By the config as it is now, which `up` set up last (a
/// reload runs it), not as it was when the daemon started.
pub fn keep(started: Config, state: Arc<crate::daemon::State>) {
    let own6 = Ipv6Addr::from(state.own6);
    let own4 = Ipv4Addr::from(fips_exit_net::inner_ipv4(&state.own6));
    let mut first = true;
    loop {
        std::thread::sleep(Duration::from_secs(if first { 1 } else { 5 }));
        if machine::up_mode() != Some(Mode::Network) {
            first = true;
            continue;
        }
        first = false;
        let config = state.config_now(&started);
        if command("nft", &["list", "table", "inet", TABLE], None).is_err() {
            let exit = Ipv6Addr::from(state.exit());
            match command("nft", &["-f", "-"], Some(&ruleset(&config, &exit, own4, own6))) {
                Ok(_) => {
                    eprintln!("fips-exit-client: the firewall's table was gone (an nftables reload?): loaded again")
                }
                Err(e) => eprintln!("fips-exit-client: the firewall's table is gone, and loading it failed: {e}"),
            }
        }
        if let Err(e) = crate::rules::sync(&network_rules(&config), &[]) {
            eprintln!("fips-exit-client: the rules: {e}");
        }
        let shown = ["-4", "-6"].map(|family| ip(&[family, "route", "show", "table", ROUTE_TABLE]).unwrap_or_default());
        if !shown.iter().all(|r| r.contains(&format!("dev {} ", config.tun))) {
            let _ = machine::tun_routes(true, &config.tun, own4, own6);
        }
        if config.kill_switch && !shown.iter().all(|r| r.contains(&format!("dev {} ", machine::DNS_LINK))) {
            eprintln!("fips-exit-client: the route behind the tunnel's was gone: set again");
            let _ = machine::dummy_for_routes(own4, own6).and_then(|()| machine::behind_routes(true, own4, own6));
        }
        let _ = loosen_tun(&config.tun);
    }
}

/// What `check` asks the relay at, in this mode.
pub fn relay_address() -> std::net::SocketAddr {
    std::net::SocketAddr::new(IpAddr::V4(machine::RELAY), RELAY_PORT)
}

/// The service stopped (`ExecStopPost=`): with `KILL_SWITCH=off`, the
/// devices' DNS is no longer sent to a relay that is not there, so that
/// they ask the router's resolver, as they use its connection, until the
/// daemon is back and `up` loads the whole table again. With the kill
/// switch nothing changes: nothing of theirs is to leave meanwhile.
pub fn stopped(config: &Config) {
    if config.mode != Mode::Network || config.kill_switch || machine::up_mode() != Some(Mode::Network) {
        return;
    }
    for chain in ["dns", "dns_tcp"] {
        // Its rules first: a chain is deleted only empty.
        let script = format!("flush chain inet {TABLE} {chain}\ndelete chain inet {TABLE} {chain}\n");
        let _ = command("nft", &["-f", "-"], Some(&script));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(extra: &str) -> Config {
        crate::config::parse(&format!("MODE=network\nNETWORK_IF=br-guest wg0\n{extra}")).unwrap()
    }

    #[test]
    fn the_rules() {
        let rules = network_rules(&config("LAN_ACCESS=192.168.1.0/24 fd12::/64\n"));
        assert!(rules.contains(&Rule::new(false, 32700, &[("fwmark", "0x20000000/0x20000000")], "5171")));
        assert!(rules.contains(&Rule::new(true, 32700, &[("fwmark", "0x20000000/0x20000000")], "5171")));
        // Nothing by the router's own addresses: its fips address carries
        // the mesh, which must not go into the tunnel.
        assert!(!rules.iter().any(|r| r.sel.contains_key("from")));
        assert_eq!(PROBE_MARK.count_ones(), 1);
        assert_ne!(PROBE_MARK, crate::bpf::MARK);
        assert!(rules.contains(&Rule::new(false, 32701, &[("iif", "wg0"), ("to", "192.168.1.0/24")], "main")));
        assert!(rules.contains(&Rule::new(true, 32701, &[("iif", "br-guest"), ("to", "fd12::/64")], "main")));
        assert!(rules.contains(&Rule::new(true, 32702, &[("iif", "br-guest")], "5171")));
        assert_eq!(rules.len(), 2 + 2 * 2 + 2 * 2, "probes, access per interface, devices per interface and family");
        // No LAN_ACCESS: nothing but the tunnel.
        assert_eq!(network_rules(&config("")).len(), 2 + 4);
    }

    #[test]
    fn the_ruleset() {
        let c = config("LAN_ACCESS=192.168.1.0/24\n");
        let r = ruleset(&c, &"fd99::2".parse().unwrap(), "100.84.0.5".parse().unwrap(), "fd14::5".parse().unwrap());
        assert!(
            r.contains(
                "iifname { \"br-guest\", \"wg0\" } meta nfproto ipv4 udp dport 53 dnat ip to 169.254.53.53:5370"
            ),
            "{r}"
        );
        assert!(
            r.contains("iifname { \"br-guest\", \"wg0\" } meta nfproto ipv6 udp dport 53 dnat ip6 to [fc00::53]:5370"),
            "{r}"
        );
        // The refusal in a chain of its own, which `stopped` takes away with the dns chain.
        assert!(r.contains("chain dns_tcp {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tiifname { \"br-guest\", \"wg0\" } tcp dport 53 reject with tcp reset\n\t}"), "{r}");
        assert!(r.contains("udp dport 5370 iifname != { \"br-guest\", \"wg0\", \"lo\" } drop"), "{r}");
        assert!(r.contains("iifname { \"br-guest\", \"wg0\" } tcp dport 53 reject with tcp reset"));
        assert!(r.contains("oifname \"fipsexitc0\" meta nfproto ipv4 snat ip to 100.84.0.5"));
        assert!(r.contains("oifname \"fipsexitc0\" meta nfproto ipv6 snat ip6 to fd14::5"));
        assert!(r.contains(
            "iifname { \"br-guest\", \"wg0\" } oifname \"fipsexitc0\" accept\n\t\tiifname { \"br-guest\", \"wg0\" } ip daddr @access4 accept\n\t\tiifname { \"br-guest\", \"wg0\" } drop\n"
        ), "{r}");
        assert!(r.contains("set access4 {") && !r.contains("set access6"), "a set only for a family with networks");
        assert!(
            r.contains("iifname \"fipsexitc0\" ct state established,related accept\n\t\tiifname \"fipsexitc0\" drop")
        );
        // Without the kill switch, the devices are not held to the tunnel.
        let off = ruleset(
            &config("KILL_SWITCH=off\n"),
            &"fd99::2".parse().unwrap(),
            "100.84.0.5".parse().unwrap(),
            "fd14::5".parse().unwrap(),
        );
        assert!(!off.contains("} drop\n\t}") && !off.contains("oifname \"fipsexitc0\" accept"), "{off}");
    }
}
