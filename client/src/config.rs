//! `client.conf`: lines `KEY=value` (or `KEY="value"`), `#` comments. One
//! file for the daemon and the commands; a key none of them knows is left
//! alone, so that a later version's keys do not stop an earlier one.
//!
//! Every name that ends up in a command line or a path (the namespace, the
//! interfaces) is held to the characters a name of that kind may have, and
//! every path must be absolute: `up` and `run` run as root.

use std::net::{IpAddr, Ipv4Addr};

pub const DEFAULT_CONFIG: &str = "/etc/fips-exit/client.conf";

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
}

impl Config {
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
        dns: Dns::Exit,
        fips_firewall: "/etc/fips/fips.nft".into(),
        netns_etc: "/etc/netns".into(),
        check_to: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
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
                "apps" => {}
                "machine" | "network" => {
                    return Err(format!("MODE={value}: not yet; it comes with a later phase (docs/client.md)"));
                }
                _ => return Err(format!("MODE={value}: neither apps, machine nor network")),
            },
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
        assert!(parse("MODE=machine\n").unwrap_err().contains("later phase"));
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
}
