//! OpenWrt (docs/client.md, *A network*): what a network's mode needs there
//! besides what it does on any Linux router.
//!
//! fw4 owns the router's firewall. Its forward chain drops what goes to an
//! interface in no zone, and a zone that rejects input (a guest network's,
//! as a rule) rejects the relay's port. The client's own table cannot accept
//! what fw4's drops, so fw4 is told, in sections of `/etc/config/firewall`
//! that are the client's alone, all named `fips_exit…`:
//!
//! - a zone for the TUN, [`ZONE`], which takes in nothing but replies (the
//!   client's table drops the rest besides) and lets the router out;
//! - for each zone that holds a device of `NETWORK_IF`, a forwarding into
//!   it, and a rule that lets those devices reach the relay's port;
//! - a rule that lets the exit's tunnel packets (IPv4 and IPv6 in IPv6,
//!   protocols 4 and 41) in from the zone of fips's interface, or from any
//!   where it is in none: fips's zone takes in nothing but replies, and on
//!   Linux a drop-in in fips's own firewall does this.
//!
//! `up` makes them what they should be and reloads fw4 only when they
//! changed; `down` takes them away. fw4 flushes only its own table when it
//! reloads, so the client's is left as it is. The rest is as on Linux: the
//! client's rules and table, kept by the daemon, and its config file,
//! `/etc/fips-exit/client.conf`, as fips keeps its own file there. Only a
//! network's mode is built for OpenWrt.

use crate::config::Config;
use crate::up::command;
use std::net::Ipv6Addr;
use std::os::fd::AsRawFd;
use std::path::Path;

/// The TUN's firewall zone, and the start of every section's name that is
/// the client's in `/etc/config/firewall`.
pub const ZONE: &str = "fips_exit";

pub fn is_openwrt() -> bool {
    cfg!(target_os = "linux") && Path::new("/etc/openwrt_release").exists()
}

/// How the service is told to do something, as this system does it.
pub fn service(verb: &str) -> String {
    if is_openwrt() {
        format!("/etc/init.d/fips-exit-client {verb}")
    } else {
        format!("sudo systemctl {verb} fips-exit-client")
    }
}

/// Where the daemon's messages are read.
pub fn logs() -> &'static str {
    if is_openwrt() { "logread -e fips-exit-client" } else { "journalctl -u fips-exit-client" }
}

/// What a command of root's starts with: nothing on OpenWrt, where one is root.
pub fn sudo() -> &'static str {
    if is_openwrt() { "" } else { "sudo " }
}

/// One section of the client's in `/etc/config/firewall`: its name, its
/// type, and its options, a list's values one by one.
#[derive(Debug, Clone, PartialEq)]
struct Section {
    name: String,
    kind: &'static str,
    options: Vec<(&'static str, Vec<String>)>,
}

/// Options that are lists in fw4's sections.
const LISTS: [&str; 2] = ["device", "proto"];

impl Section {
    fn new(name: String, kind: &'static str, options: &[(&'static str, &[&str])]) -> Section {
        let options = options.iter().map(|(k, vs)| (*k, vs.iter().map(|v| v.to_string()).collect())).collect();
        Section { name, kind, options }
    }

    /// As `uci show firewall` prints it: the section's line, and one for
    /// each option, a list's values on one line.
    fn shown(&self) -> Vec<String> {
        let mut lines = vec![format!("firewall.{}={}", self.name, self.kind)];
        for (key, values) in &self.options {
            let values: Vec<String> = values.iter().map(|v| format!("'{v}'")).collect();
            lines.push(format!("firewall.{}.{key}={}", self.name, values.join(" ")));
        }
        lines
    }

    /// As `uci batch` makes it. No value of the client's holds a quote.
    fn batch(&self) -> String {
        let mut out = format!("set firewall.{}={}\n", self.name, self.kind);
        for (key, values) in &self.options {
            for value in values {
                let verb = if LISTS.contains(key) { "add_list" } else { "set" };
                out.push_str(&format!("{verb} firewall.{}.{key}='{value}'\n", self.name));
            }
        }
        out
    }
}

/// A zone's name as part of a section's: UCI's names hold letters, digits
/// and underscores.
fn ident(zone: &str) -> String {
    zone.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect()
}

/// The client's sections as they should be: the TUN's zone; a forwarding
/// into it and the relay's rule for each of `zones`; the exit's tunnel
/// packets let in from `mesh_zone` (any zone where there is none).
fn wanted(tun: &str, zones: &[String], mesh_zone: Option<&str>, exit: &Ipv6Addr) -> Vec<Section> {
    let mut sections = vec![Section::new(
        ZONE.into(),
        "zone",
        &[
            ("name", &[ZONE]),
            ("device", &[tun]),
            ("input", &["REJECT"]),
            ("output", &["ACCEPT"]),
            ("forward", &["REJECT"]),
        ],
    )];
    let port = crate::network::RELAY_PORT.to_string();
    let mut ids: Vec<String> = Vec::new();
    for zone in zones {
        // Each zone's own, where two differ only in what UCI's names cannot hold.
        let base = ident(zone);
        let mut id = base.clone();
        let mut n = 2;
        while ids.contains(&id) {
            id = format!("{base}_{n}");
            n += 1;
        }
        ids.push(id.clone());
        sections.push(Section::new(format!("{ZONE}_from_{id}"), "forwarding", &[("src", &[zone]), ("dest", &[ZONE])]));
        let name = format!("fips-exit-client: the DNS relay, for {zone}");
        sections.push(Section::new(
            format!("{ZONE}_relay_{id}"),
            "rule",
            &[
                ("name", &[&name]),
                ("src", &[zone]),
                ("proto", &["udp"]),
                ("dest_port", &[&port]),
                ("target", &["ACCEPT"]),
            ],
        ));
    }
    let exit = exit.to_string();
    sections.push(Section::new(
        format!("{ZONE}_tunnel"),
        "rule",
        &[
            ("name", &["fips-exit-client: the tunnel, from the exit"]),
            ("src", &[mesh_zone.unwrap_or("*")]),
            ("family", &["ipv6"]),
            ("src_ip", &[&exit]),
            ("proto", &["4", "41"]),
            ("target", &["ACCEPT"]),
        ],
    ));
    sections
}

/// The section a line of `uci show firewall` is of, if it is one of the
/// client's.
fn ours(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("firewall.")?;
    let name = &rest[..rest.find(['.', '='])?];
    (name == ZONE || name.strip_prefix(ZONE).is_some_and(|r| r.starts_with('_'))).then_some(name)
}

/// The lines of the client's sections, sorted, and their names.
fn ours_shown(shown: &str) -> (Vec<String>, Vec<String>) {
    let mut lines: Vec<String> = shown.lines().filter(|l| ours(l).is_some()).map(str::to_string).collect();
    lines.sort();
    let mut names: Vec<String> = lines.iter().filter_map(|l| ours(l)).map(str::to_string).collect();
    names.sort();
    names.dedup();
    (lines, names)
}

/// The zone that fw4 says holds `device`: none where it holds none, or
/// where fw4 has not started.
fn zone_of(device: &str) -> Option<String> {
    command("fw4", &["-q", "device", device], None).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn fw4_loaded() -> bool {
    command("nft", &["list", "table", "inet", "fw4"], None).is_ok()
}

/// Whether fw4's loaded table has what the client's sections say: they
/// may have been written, and fw4's reload have failed, since.
fn loaded_as_wanted(table: &str, zones: &[String], tun: &str, exit: &Ipv6Addr) -> bool {
    let chain = |name: &str| -> Option<&str> {
        let body = &table[table.find(&format!("chain {name} {{"))?..];
        Some(&body[..body.find("\n\t}").unwrap_or(body.len())])
    };
    chain(&format!("accept_to_{ZONE}")).is_some_and(|c| c.contains(&format!("oifname \"{tun}\"")))
        && table.contains(&format!("ip6 saddr {exit} "))
        && zones
            .iter()
            .all(|z| chain(&format!("forward_{z}")).is_some_and(|c| c.contains(&format!("jump accept_to_{ZONE}"))))
}

/// Held while the client's sections are read and written: `up` may run
/// twice at once (the daemon's `--up`, a reload on an interface's coming
/// up, `use`), and two batches would add to each other's lists.
fn lock() -> Result<std::fs::File, String> {
    let path = "/var/lock/fips-exit-client.lock";
    let file = std::fs::OpenOptions::new().create(true).append(true).open(path).map_err(|e| format!("{path}: {e}"))?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(format!("{path}: {}", std::io::Error::last_os_error()));
    }
    Ok(file)
}

/// fw4's sections for a network's mode, as they should be (`up`). Returns
/// what to tell the user.
pub fn firewall_up(config: &Config, exit: &Ipv6Addr) -> Result<Vec<String>, String> {
    if !Path::new("/sbin/fw4").exists() {
        return Err("no fw4 here: a network's mode on OpenWrt needs its firewall4 (OpenWrt 22.03 and later)".into());
    }
    // Before fw4 has started it knows no zones: what is there is left, not
    // taken for zones that hold nothing.
    if !fw4_loaded() {
        return Ok(vec![format!(
            "fw4 is not running, so the devices' zones are not known: the firewall's sections for the client are \
             left as they are. Once it runs: {}",
            service("reload")
        )]);
    }
    let _held = lock()?;
    let mut notes = Vec::new();
    let mut zones: Vec<String> = Vec::new();
    for device in &config.network_if {
        match zone_of(device) {
            Some(zone) if !zones.contains(&zone) => zones.push(zone),
            Some(_) => {}
            None => notes.push(format!(
                "{device} is in no firewall zone (or not up yet): fw4 forwards nothing of its devices. Its network \
                 in a zone of /etc/config/firewall, then {}",
                service("reload")
            )),
        }
    }
    let want = wanted(&config.tun, &zones, zone_of(&config.mesh_if).as_deref(), exit);
    let mut want_lines: Vec<String> = want.iter().flat_map(Section::shown).collect();
    want_lines.sort();
    let (have_lines, have_names) = ours_shown(&command("uci", &["-q", "show", "firewall"], None).unwrap_or_default());
    let changed = have_lines != want_lines;
    if changed {
        let mut batch: String = have_names.iter().map(|n| format!("delete firewall.{n}\n")).collect();
        batch.extend(want.iter().map(Section::batch));
        batch.push_str("commit firewall\n");
        command("uci", &["batch"], Some(&batch))?;
    }
    let table = command("nft", &["list", "table", "inet", "fw4"], None).unwrap_or_default();
    if changed || !loaded_as_wanted(&table, &zones, &config.tun, exit) {
        command("fw4", &["-q", "reload"], None)?;
    }
    if !zones.is_empty() {
        notes.push(format!(
            "fw4: {} forward{} to the zone {ZONE} and reach{} the relay.",
            zones.join(", "),
            if zones.len() == 1 { "s" } else { "" },
            if zones.len() == 1 { "es" } else { "" }
        ));
    }
    Ok(notes)
}

/// fw4's sections of the client's taken away (`down`).
pub fn firewall_down() -> Result<(), String> {
    if !is_openwrt() {
        return Ok(());
    }
    let _held = lock()?;
    let (_, names) = ours_shown(&command("uci", &["-q", "show", "firewall"], None).unwrap_or_default());
    if names.is_empty() {
        return Ok(());
    }
    let mut batch: String = names.iter().map(|n| format!("delete firewall.{n}\n")).collect();
    batch.push_str("commit firewall\n");
    command("uci", &["batch"], Some(&batch))?;
    if fw4_loaded() {
        command("fw4", &["-q", "reload"], None)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sections() {
        let exit: Ipv6Addr = "fd12::1".parse().unwrap();
        let s = wanted("fipsexitc0", &["guest".into(), "iot-2".into()], Some("fips"), &exit);
        let lines: Vec<String> = s.iter().flat_map(Section::shown).collect();
        for line in [
            "firewall.fips_exit=zone",
            "firewall.fips_exit.device='fipsexitc0'",
            "firewall.fips_exit.input='REJECT'",
            "firewall.fips_exit_from_guest=forwarding",
            "firewall.fips_exit_from_guest.src='guest'",
            "firewall.fips_exit_from_guest.dest='fips_exit'",
            "firewall.fips_exit_relay_guest.dest_port='5370'",
            "firewall.fips_exit_from_iot_2.src='iot-2'",
            "firewall.fips_exit_tunnel.src='fips'",
            "firewall.fips_exit_tunnel.src_ip='fd12::1'",
            "firewall.fips_exit_tunnel.proto='4' '41'",
        ] {
            assert!(lines.iter().any(|l| l == line), "{line} not in {lines:#?}");
        }
        let batch: String = s.iter().map(Section::batch).collect();
        assert!(
            batch.contains(
                "add_list firewall.fips_exit_tunnel.proto='4'\nadd_list firewall.fips_exit_tunnel.proto='41'\n"
            )
        );
        assert!(
            batch.contains("set firewall.fips_exit_relay_guest.name='fips-exit-client: the DNS relay, for guest'\n")
        );
        assert!(!s.iter().flat_map(|s| s.options.iter().flat_map(|(_, v)| v)).any(|v| v.contains('\'')));
        // fips's interface in no zone: from any.
        let any = wanted("fipsexitc0", &[], None, &exit);
        assert!(any.iter().flat_map(Section::shown).any(|l| l == "firewall.fips_exit_tunnel.src='*'"));
        assert_eq!(any.len(), 2, "the zone and the tunnel, no forwarding");
        // Two zones that UCI's names would make one: each its own sections.
        let two = wanted("fipsexitc0", &["iot-2".into(), "iot_2".into()], None, &exit);
        let names: Vec<&str> = two.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"fips_exit_from_iot_2") && names.contains(&"fips_exit_from_iot_2_2"), "{names:?}");
    }

    #[test]
    fn what_fw4_has_loaded() {
        let exit: Ipv6Addr = "fd12:3456::1".parse().unwrap();
        let table = "table inet fw4 {\n\tchain forward_guest {\n\t\tjump accept_to_fips_exit comment \"x\"\n\t}\n\
                     \tchain input_fips {\n\t\tmeta l4proto 4 ip6 saddr fd12:3456::1 counter accept\n\t}\n\
                     \tchain accept_to_fips_exit {\n\t\toifname \"fipsexitc0\" counter accept\n\t}\n}\n";
        assert!(loaded_as_wanted(table, &["guest".into()], "fipsexitc0", &exit));
        assert!(!loaded_as_wanted(table, &["guest".into(), "iot".into()], "fipsexitc0", &exit), "no forward_iot");
        assert!(!loaded_as_wanted(table, &["guest".into()], "fipsexitc0", &"fd12:3456::2".parse().unwrap()));
        assert!(!loaded_as_wanted(&table.replace("fd12:3456::1 ", "fd12:3456::10 "), &[], "fipsexitc0", &exit));
        assert!(!loaded_as_wanted("table inet fw4 {\n}\n", &[], "fipsexitc0", &exit));
    }

    #[test]
    fn only_the_clients_sections() {
        let shown = "firewall.@zone[0]=zone\nfirewall.@zone[0].name='lan'\nfirewall.fips=zone\n\
                     firewall.fips_exit=zone\nfirewall.fips_exit.name='fips_exit'\nfirewall.fips_exitx=rule\n\
                     firewall.fips_exit_tunnel=rule\nfirewall.fips_exit_tunnel.proto='4' '41'\n";
        let (lines, names) = ours_shown(shown);
        assert_eq!(names, ["fips_exit", "fips_exit_tunnel"]);
        assert_eq!(lines.len(), 4);
        assert_eq!(ident("iot-2.4g"), "iot_2_4g");
    }
}
