//! `client.conf`: lines `KEY=value` (or `KEY="value"`), `#` comments. One
//! file for the daemon and the commands; a key none of them knows is left
//! alone, so that a later version's keys do not stop an earlier one.
//!
//! Every name that ends up in a command line or a path (the namespace, the
//! interfaces) is held to the characters a name of that kind may have, and
//! every path must be absolute: `up` and `run` run as root.

use std::net::{IpAddr, Ipv4Addr};

pub const DEFAULT_CONFIG: &str = "/etc/fips-exit/client.conf";

/// What is carried (`MODE`).
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Mode {
    /// Programs started with `run`, in a network namespace (the default).
    Apps,
    /// The whole machine: its own traffic, routed into the TUN, with fips's
    /// own kept out by a mark (`machine.rs`).
    Machine,
    /// A network: what a router forwards from chosen interfaces, routed into
    /// the TUN and translated to this node's inner addresses (`network.rs`).
    Network,
}

/// A network, as `LAN_ACCESS` names one: its address (the host part zero)
/// and its length.
#[derive(Debug, PartialEq, Eq, Clone, Copy, PartialOrd, Ord)]
pub struct Net {
    pub addr: IpAddr,
    pub len: u8,
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl Net {
    /// `10.0.0.0/8`, `fd12::/64`, or an address alone (the one host); the
    /// host part of the address is cleared.
    pub fn parse(text: &str) -> Option<Net> {
        let (addr, len) = match text.split_once('/') {
            Some((addr, len)) => (addr.parse::<IpAddr>().ok()?, len.parse::<u8>().ok()?),
            None => {
                let addr = text.parse::<IpAddr>().ok()?;
                (addr, if addr.is_ipv4() { 32 } else { 128 })
            }
        };
        let addr = match addr {
            IpAddr::V4(a) if len <= 32 => {
                let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
                IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask))
            }
            IpAddr::V6(a) if len <= 128 => {
                let mask = if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len)) };
                IpAddr::V6(std::net::Ipv6Addr::from(u128::from(a) & mask))
            }
            _ => return None,
        };
        Some(Net { addr, len })
    }
}

/// Who points the machine's names at the relay, in the whole machine's mode
/// (`RESOLVER`).
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Resolver {
    /// systemd-resolved, set up by `up` (the default).
    Resolved,
    /// Nobody: the relay listens on its address, and the machine's resolver
    /// is pointed at it by whoever runs it.
    None,
}

/// Where the carried programs' names are looked up (`DNS`).
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Dns {
    /// The exit's resolver, through the daemon's relay (the default).
    Exit,
    /// A resolver of the user's, reached through the tunnel like any traffic.
    Server(IpAddr),
}

#[derive(Debug, PartialEq, Clone)]
pub struct Config {
    /// The exit's fips address (`EXIT`); the daemon and `up` need it.
    pub exit: Option<[u8; 16]>,
    /// Its npub, where `EXIT` names it by one: what `fips-exit-pay` asks
    /// the exit by, and what is shown.
    pub exit_npub: Option<String>,
    /// The namespace the carried programs run in (`NETNS`).
    pub netns: String,
    /// fips's interface, whose fips address is this node's (`MESH_IF`).
    pub mesh_if: String,
    /// The TUN the daemon makes (`TUN`).
    pub tun: String,
    /// The ports of fips's own transports (`FIPS_PORTS`), whose packets are
    /// never carried.
    pub fips_ports: Vec<u16>,
    /// Where the daemon writes its counts (`STATUS`).
    pub status: String,
    /// The history of sessions (`HISTORY`): unset for the default, empty
    /// for none kept, or a path. See [`Config::history`].
    pub history: Option<Option<String>>,
    /// How often the session under way is written (`HISTORY_EVERY`,
    /// seconds); unset for the default.
    pub history_every: Option<u64>,
    pub dns: Dns,
    /// fips's own nftables file (`FIPS_FIREWALL`); empty for none. A drop-in
    /// beside it, in `fips.d/`, lets the exit's tunnel packets in.
    pub fips_firewall: String,
    /// Where the namespace's own `resolv.conf` and `nsswitch.conf` are kept
    /// (`NETNS_ETC`, then the namespace's name): `/etc/netns`, where `ip
    /// netns exec` looks for them too.
    pub netns_etc: String,
    /// What `check` pings through the exit (`CHECK_TO`): a public address.
    pub check_to: IpAddr,
    pub mode: Mode,
    /// The whole machine's mode: with the tunnel down, nothing leaves
    /// around it (`KILL_SWITCH`, on unless `off`).
    pub kill_switch: bool,
    /// fips's systemd unit (`FIPS_UNIT`), whose sockets the whole machine's
    /// mode marks; empty where fips marks its sockets itself.
    pub fips_unit: String,
    /// fips's configuration (`FIPS_CONFIG`), read for a peer that fips
    /// reaches without a name; empty to leave that to whoever runs it.
    pub fips_config: String,
    pub resolver: Resolver,
    /// A network's mode: the interfaces whose devices go through the exit
    /// (`NETWORK_IF`).
    pub network_if: Vec<String>,
    /// A network's mode: the networks those devices may still reach
    /// directly, not through the exit (`LAN_ACCESS`); none by default.
    pub lan_access: Vec<Net>,
}

impl Config {
    /// Where the history of sessions is kept, if anywhere, and how often the
    /// session under way is written: as `HISTORY` and `HISTORY_EVERY` say,
    /// or by default where this is. On OpenWrt `/var` is in memory, so the
    /// history is in `/etc/fips-exit/`, which an upgrade keeps, and is
    /// written seldom: that is flash.
    pub fn history(&self) -> (Option<String>, u64) {
        let openwrt = crate::openwrt::is_openwrt();
        let path = match &self.history {
            Some(path) => path.clone(),
            None if openwrt => Some(crate::history::OPENWRT.into()),
            None => Some(crate::history::DEFAULT.into()),
        };
        let every =
            self.history_every.unwrap_or(if openwrt { crate::history::OPENWRT_EVERY } else { crate::history::EVERY });
        (path, every)
    }

    pub fn exit(&self) -> Result<[u8; 16], String> {
        self.exit.ok_or_else(|| "no EXIT in the config: which exit to send to (its npub)".to_string())
    }

    /// The exit as a person knows it: its npub and its address, or its
    /// address alone.
    pub fn exit_shown(&self) -> String {
        match (&self.exit_npub, self.exit) {
            (Some(npub), Some(exit)) => format!("{npub} ({})", std::net::Ipv6Addr::from(exit)),
            (None, Some(exit)) => std::net::Ipv6Addr::from(exit).to_string(),
            _ => "none".into(),
        }
    }
}

/// Does the exit send to this address? It refuses private and reserved ones.
fn public(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => !fips_exit_net::blocked_v4(a.octets()),
        IpAddr::V6(a) => !fips_exit_net::blocked_v6(&a.octets()),
    }
}

/// A name for an interface: what Linux takes, at most 15 characters.
fn interface_name(key: &str, value: &str) -> Result<String, String> {
    let ok = !value.is_empty()
        && value.len() <= 15
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        && !value.starts_with(['-', '.']);
    ok.then(|| value.to_string()).ok_or_else(|| format!("{key}={value}: not an interface name"))
}

fn absolute_path(key: &str, value: &str) -> Result<String, String> {
    let ok = value.starts_with('/') && !value.split('/').any(|part| part == "..") && !value.contains('\0');
    ok.then(|| value.to_string()).ok_or_else(|| format!("{key}={value}: not an absolute path"))
}

pub fn parse(text: &str) -> Result<Config, String> {
    let mut config = Config {
        exit: None,
        exit_npub: None,
        netns: "fips-exit".into(),
        mesh_if: "fips0".into(),
        tun: "fipsexitc0".into(),
        fips_ports: vec![2121],
        status: "/run/fips-exit-client/status".into(),
        history: None,
        history_every: None,
        dns: Dns::Exit,
        fips_firewall: "/etc/fips/fips.nft".into(),
        netns_etc: "/etc/netns".into(),
        check_to: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        mode: Mode::Apps,
        kill_switch: true,
        fips_unit: "fips.service".into(),
        fips_config: "/etc/fips/fips.yaml".into(),
        resolver: Resolver::Resolved,
        network_if: Vec::new(),
        lan_access: Vec::new(),
    };
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {}: not KEY=value", n + 1));
        };
        let key = key.trim();
        let value = value.trim();
        let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
        match key {
            "EXIT" if !value.is_empty() => {
                let (addr, npub) = fips_exit_net::identity::node(value)
                    .ok_or_else(|| format!("EXIT={value}: neither an npub nor a fips address (fd…)"))?;
                config.exit = Some(addr);
                config.exit_npub = npub;
            }
            "CHECK_TO" if !value.is_empty() => {
                config.check_to = value
                    .parse::<IpAddr>()
                    .ok()
                    .filter(|addr| public(*addr))
                    .ok_or_else(|| format!("CHECK_TO={value}: not a public address"))?;
            }
            "MODE" if !value.is_empty() => match value {
                "apps" => config.mode = Mode::Apps,
                "machine" => config.mode = Mode::Machine,
                "network" => config.mode = Mode::Network,
                _ => return Err(format!("MODE={value}: neither apps, machine nor network")),
            },
            "NETWORK_IF" => {
                let mut names: Vec<String> = Vec::new();
                for word in value.split(|c: char| c == ',' || c.is_whitespace()).filter(|w| !w.is_empty()) {
                    let name = interface_name(key, word)?;
                    // lo would take the router's own traffic, fips's too; the
                    // dummy link is the client's own.
                    if name == "lo" || name == crate::machine::DNS_LINK {
                        return Err(format!("NETWORK_IF: {name} is not an interface devices are behind"));
                    }
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
                config.network_if = names;
            }
            "LAN_ACCESS" => {
                let mut nets: Vec<Net> = Vec::new();
                for word in value.split(|c: char| c == ',' || c.is_whitespace()).filter(|w| !w.is_empty()) {
                    let net = Net::parse(word)
                        .ok_or_else(|| format!("LAN_ACCESS: {word} is not a network (192.168.1.0/24)"))?;
                    if net.len == 0 {
                        return Err(format!(
                            "LAN_ACCESS: {word} is everything: for the devices to use the router's own \
                             connection, do not carry them"
                        ));
                    }
                    // The same network twice (192.168.1.0/24 and 192.168.1.5/24): once.
                    if !nets.contains(&net) {
                        nets.push(net);
                    }
                }
                config.lan_access = nets;
            }
            "KILL_SWITCH" if !value.is_empty() => {
                config.kill_switch = match value {
                    "on" => true,
                    "off" => false,
                    _ => return Err(format!("KILL_SWITCH={value}: on or off")),
                }
            }
            "FIPS_UNIT" => {
                // A unit's name: what systemctl takes, and the last part of
                // the cgroup's path.
                let ok = value.is_empty()
                    || (value.len() <= 128
                        && value.ends_with(".service")
                        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"@._-:".contains(&b))
                        && !value.starts_with(['-', '.']));
                if !ok {
                    return Err(format!("FIPS_UNIT={value}: not the name of a service (fips.service)"));
                }
                config.fips_unit = value.into();
            }
            "FIPS_CONFIG" => {
                config.fips_config = if value.is_empty() { String::new() } else { absolute_path(key, value)? }
            }
            "RESOLVER" if !value.is_empty() => {
                config.resolver = match value {
                    "resolved" => Resolver::Resolved,
                    "none" => Resolver::None,
                    _ => return Err(format!("RESOLVER={value}: resolved or none")),
                }
            }
            "NETNS" if !value.is_empty() => {
                // A file name under /run/netns.
                let ok = value.len() <= 64
                    && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
                    && !value.starts_with(['-', '.']);
                if !ok {
                    return Err(format!("NETNS={value}: not a name for a namespace"));
                }
                config.netns = value.into();
            }
            "MESH_IF" if !value.is_empty() => config.mesh_if = interface_name(key, value)?,
            "TUN" if !value.is_empty() => config.tun = interface_name(key, value)?,
            "STATUS" if !value.is_empty() => config.status = absolute_path(key, value)?,
            "HISTORY" => config.history = Some(if value.is_empty() { None } else { Some(absolute_path(key, value)?) }),
            "HISTORY_EVERY" if !value.is_empty() => {
                let every = value.parse::<u64>().ok().filter(|every| (60..=86_400).contains(every));
                config.history_every =
                    Some(every.ok_or_else(|| format!("HISTORY_EVERY={value}: seconds, 60 to 86400"))?);
            }
            "NETNS_ETC" if !value.is_empty() => config.netns_etc = absolute_path(key, value)?,
            "FIPS_FIREWALL" => {
                config.fips_firewall = if value.is_empty() { String::new() } else { absolute_path(key, value)? }
            }
            "DNS" if !value.is_empty() => {
                config.dns = if value == "exit" {
                    Dns::Exit
                } else {
                    let addr =
                        value.parse::<IpAddr>().map_err(|_| format!("DNS={value}: neither exit nor an address"))?;
                    // The exit refuses to send to these, so a resolver there
                    // would answer nothing.
                    if !public(addr) {
                        return Err(format!(
                            "DNS={value}: the exit does not send to that address (private or reserved); \
                             name a public resolver, or leave DNS=exit"
                        ));
                    }
                    Dns::Server(addr)
                }
            }
            "FIPS_PORTS" if !value.is_empty() => {
                config.fips_ports = value
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .filter(|p| !p.is_empty())
                    .map(|p| {
                        p.parse::<u16>()
                            .ok()
                            .filter(|&p| p != 0)
                            .ok_or_else(|| format!("FIPS_PORTS: {p} is not a port"))
                    })
                    .collect::<Result<_, _>>()?;
                if config.fips_ports.is_empty() {
                    return Err("FIPS_PORTS: no port (leave it out for fips's default, 2121)".into());
                }
            }
            _ => {}
        }
    }
    if config.mode == Mode::Network {
        if config.network_if.is_empty() {
            return Err("MODE=network: NETWORK_IF= names the interfaces whose devices go through the exit".into());
        }
        if config.network_if.contains(&config.mesh_if) || config.network_if.contains(&config.tun) {
            return Err("NETWORK_IF: fips's interface and the TUN carry the tunnel, not devices".into());
        }
        if config.dns != Dns::Exit {
            return Err("DNS=<address> is for the apps' mode: a network's names are sent to the exit's resolver".into());
        }
    }
    if config.mode == Mode::Machine && config.dns != Dns::Exit && config.resolver == Resolver::Resolved {
        return Err("DNS=<address> is for the apps' mode: the whole machine's names go to the exit's resolver \
                    (DNS=exit), or to whatever its resolver is pointed at with RESOLVER=none"
            .into());
    }
    Ok(config)
}

pub fn read(path: &str) -> Result<Config, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    parse(&text).map_err(|e| format!("{path}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a6(s: &str) -> [u8; 16] {
        s.parse::<std::net::Ipv6Addr>().unwrap().octets()
    }

    #[test]
    fn the_history_where_it_is_said() {
        let c = parse("").unwrap();
        assert_eq!((c.history.clone(), c.history_every), (None, None), "unset: where this is says");
        if !crate::openwrt::is_openwrt() {
            assert_eq!(c.history(), (Some(crate::history::DEFAULT.into()), crate::history::EVERY));
        }
        let none = parse("HISTORY=\n").unwrap();
        assert_eq!(none.history().0, None, "empty: none kept");
        let said = parse("HISTORY=/srv/history\nHISTORY_EVERY=600\n").unwrap();
        assert_eq!(said.history(), (Some("/srv/history".into()), 600));
        assert!(parse("HISTORY=history\n").unwrap_err().contains("not an absolute path"));
        for every in ["59", "86401", "hourly", "-1"] {
            assert!(parse(&format!("HISTORY_EVERY={every}\n")).unwrap_err().contains("60 to 86400"), "{every}");
        }
    }

    #[test]
    fn the_config() {
        let c =
            parse("# a comment\nEXIT=\"fd99:8877:6655:4433::2\"\nFIPS_PORTS=2121, 8443\nMODE=apps\nSOMETHING=else\n")
                .unwrap();
        assert_eq!(c.exit, Some(a6("fd99:8877:6655:4433::2")));
        assert_eq!(c.fips_ports, vec![2121, 8443]);
        assert_eq!((c.mesh_if.as_str(), c.tun.as_str(), c.netns.as_str()), ("fips0", "fipsexitc0", "fips-exit"));
        assert_eq!(c.dns, Dns::Exit);
        assert!(parse("MESH_IF=fips0\n").unwrap().exit().unwrap_err().contains("no EXIT"));
        assert!(parse("EXIT=2001:db8::1\n").unwrap_err().contains("neither an npub nor a fips address"));
        assert!(parse("EXIT=npub1xyz\n").unwrap_err().contains("neither an npub nor a fips address"));
        assert_eq!(c.exit_npub, None);
        assert_eq!(c.exit_shown(), "fd99:8877:6655:4433::2");
        // By its npub: the address follows from it.
        let npub = "npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl";
        let c = parse(&format!("EXIT={npub}\n")).unwrap();
        assert_eq!(c.exit, Some(a6("fd14:af5b:b52d:a042:618:847d:f4e1:32dc")));
        assert_eq!(c.exit_npub.as_deref(), Some(npub));
        assert_eq!(c.exit_shown(), format!("{npub} (fd14:af5b:b52d:a042:618:847d:f4e1:32dc)"));
        assert!(parse("EXIT=fd00::1\nFIPS_PORTS=0\n").unwrap_err().contains("not a port"));
        assert_eq!(parse("EXIT=fd00::1\nFIPS_PORTS=\n").unwrap().fips_ports, vec![2121]);
        assert!(parse("EXIT=fd00::1\nFIPS_PORTS=,\n").unwrap_err().contains("no port"));
        assert!(parse("EXIT fd00::1\n").unwrap_err().contains("not KEY=value"));
    }

    #[test]
    fn names_and_paths_that_reach_a_command_are_held() {
        assert!(parse("NETNS=a b\n").unwrap_err().contains("not a name"));
        assert!(parse("NETNS=../etc\n").unwrap_err().contains("not a name"));
        assert!(parse("NETNS=-n\n").unwrap_err().contains("not a name"));
        assert!(parse("TUN=fipsexitc0;rm\n").unwrap_err().contains("not an interface name"));
        assert!(parse("TUN=sixteen-letters1\n").unwrap_err().contains("not an interface name"));
        assert!(parse("MESH_IF=-x\n").unwrap_err().contains("not an interface name"));
        assert!(parse("STATUS=run/status\n").unwrap_err().contains("not an absolute path"));
        assert!(parse("NETNS_ETC=/etc/../root\n").unwrap_err().contains("not an absolute path"));
        assert_eq!(parse("FIPS_FIREWALL=\n").unwrap().fips_firewall, "");
        assert_eq!(parse("NETNS=fips-exit.2\n").unwrap().netns, "fips-exit.2");
    }

    #[test]
    fn mode_and_dns() {
        assert!(parse("MODE=networks\n").unwrap_err().contains("neither"));
        assert_eq!(parse("MODE=machine\n").unwrap().mode, Mode::Machine);
        assert_eq!(parse("").unwrap().mode, Mode::Apps);
        assert!(parse("MODE=vpn\n").unwrap_err().contains("neither"));
        assert_eq!(parse("DNS=9.9.9.9\n").unwrap().dns, Dns::Server("9.9.9.9".parse().unwrap()));
        assert_eq!(parse("DNS=2620:fe::fe\n").unwrap().dns, Dns::Server("2620:fe::fe".parse().unwrap()));
        assert!(parse("DNS=192.168.1.1\n").unwrap_err().contains("does not send to that address"));
        assert!(parse("DNS=fd00::53\n").unwrap_err().contains("does not send to that address"));
        assert!(parse("DNS=example\n").unwrap_err().contains("neither exit nor an address"));
        assert_eq!(parse("").unwrap().check_to, "1.1.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(parse("CHECK_TO=9.9.9.9\n").unwrap().check_to, "9.9.9.9".parse::<IpAddr>().unwrap());
        assert!(parse("CHECK_TO=10.0.0.1\n").unwrap_err().contains("not a public address"));
        assert!(parse("CHECK_TO=one\n").unwrap_err().contains("not a public address"));
    }

    #[test]
    fn a_network() {
        let c = parse("MODE=network\nNETWORK_IF=br-guest, wg0\nLAN_ACCESS=192.168.1.0/24 192.168.1.77 fd12::5/64\n")
            .unwrap();
        assert_eq!(c.mode, Mode::Network);
        assert_eq!(c.network_if, ["br-guest", "wg0"]);
        assert_eq!(
            c.lan_access.iter().map(Net::to_string).collect::<Vec<_>>(),
            ["192.168.1.0/24", "192.168.1.77/32", "fd12::/64"]
        );
        assert!(parse("MODE=network\n").unwrap_err().contains("NETWORK_IF"));
        assert!(parse("MODE=network\nNETWORK_IF=fips0\n").unwrap_err().contains("carry the tunnel"));
        assert!(parse("MODE=network\nNETWORK_IF=br;x\n").unwrap_err().contains("not an interface name"));
        assert!(parse("LAN_ACCESS=lan\n").unwrap_err().contains("not a network"));
        assert!(parse("LAN_ACCESS=10.0.0.0/33\n").unwrap_err().contains("not a network"));
        assert!(parse("LAN_ACCESS=0.0.0.0/0\n").unwrap_err().contains("everything"));
        assert!(parse("LAN_ACCESS=::/0\n").unwrap_err().contains("everything"));
        assert!(parse("NETWORK_IF=lo\n").unwrap_err().contains("not an interface devices are behind"));
        assert!(parse("NETWORK_IF=fipsexitdns0\n").unwrap_err().contains("not an interface devices are behind"));
        // Each once, however often named.
        let c = parse("NETWORK_IF=br0 br0,wg0\nLAN_ACCESS=192.168.1.0/24 192.168.1.5/24\n").unwrap();
        assert_eq!((c.network_if.len(), c.lan_access.len()), (2, 1));
        assert!(parse("MODE=network\nNETWORK_IF=br0\nDNS=9.9.9.9\n").unwrap_err().contains("apps' mode"));
        assert_eq!(Net::parse("10.1.2.3/8").unwrap().to_string(), "10.0.0.0/8", "the host part cleared");
    }

    #[test]
    fn the_whole_machine() {
        let c = parse("MODE=machine\n").unwrap();
        assert!(c.kill_switch);
        assert_eq!((c.fips_unit.as_str(), c.fips_config.as_str()), ("fips.service", "/etc/fips/fips.yaml"));
        assert_eq!(c.resolver, Resolver::Resolved);
        assert!(!parse("KILL_SWITCH=off\n").unwrap().kill_switch);
        assert!(parse("KILL_SWITCH=no\n").unwrap_err().contains("on or off"));
        assert_eq!(parse("FIPS_UNIT=fips@mesh.service\n").unwrap().fips_unit, "fips@mesh.service");
        assert_eq!(parse("FIPS_UNIT=\n").unwrap().fips_unit, "");
        for bad in ["fips", "fips.service;x", "../fips.service", "-x.service", "a b.service"] {
            assert!(parse(&format!("FIPS_UNIT={bad}\n")).unwrap_err().contains("not the name of a service"), "{bad}");
        }
        assert_eq!(parse("FIPS_CONFIG=\n").unwrap().fips_config, "");
        assert!(parse("FIPS_CONFIG=fips.yaml\n").unwrap_err().contains("not an absolute path"));
        assert_eq!(parse("RESOLVER=none\n").unwrap().resolver, Resolver::None);
        assert!(parse("RESOLVER=dnsmasq\n").unwrap_err().contains("resolved or none"));
        // Names of the whole machine go to the exit's resolver, unless its
        // resolver is someone else's to point.
        assert!(parse("MODE=machine\nDNS=9.9.9.9\n").unwrap_err().contains("apps' mode"));
        assert!(parse("MODE=machine\nDNS=9.9.9.9\nRESOLVER=none\n").is_ok());
    }
}
