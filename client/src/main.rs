//! fips-exit-client: the client's side of a fips exit (`docs/client.md`).
//!
//! This is phase 1 of that design: the daemon, on Linux. It is the other end
//! of `fips-exitd`, for one exit:
//!
//! ```text
//!   programs ⇄ TUN (fipsexitc0) ⇄ this daemon ⇄ raw sockets, protocol 4 and 41 ⇄ mesh (fips0) ⇄ the exit
//! ```
//!
//! What it reads from the TUN it sends to the exit as the payload of a mesh
//! packet (plain IP-in-IPv6, RFC 2473, as fips2go does), and what the exit
//! sends back it writes to the TUN. A packet larger than a mesh packet beside
//! the outer header goes as two fragments of the outer packet, which the
//! kernel makes and puts back together on the raw sockets: that is why this
//! is a daemon and not the kernel's `ip6tnl`, which does not.
//!
//! What it decides is what may pass, both ways:
//!
//! - from the mesh, only a datagram from the exit's address (fips rebuilds a
//!   packet's source from the session's key, so that is the exit), whose
//!   inner packet is of the family its outer header names, whole, addressed
//!   to this node's inner address, and from an address the exit itself never
//!   sends a client to (`fips_exit_net::BLOCKED_V4` and `_V6`): no reply of
//!   the internet's comes from a private, mesh or reserved address, and one
//!   that does is a packet made to pass for a host this node trusts;
//! - from the TUN, only a packet from this node's own inner addresses (its
//!   inner IPv4 address, its fips address), and never one from fips's own
//!   transports' ports: fips's traffic sent into the tunnel by mistake is not
//!   carried inside the mesh that carries it.
//!
//! It keeps no connection state: that only replies get in is the firewall's,
//! in front of the TUN. What it does not do yet: the routes, the namespace,
//! that firewall and DNS (`fips-exit-client up`, phase 2). It counts what it
//! did in a status file. SIGHUP reads the config again, for another exit.

use fips_exit_net::{
    PROTO_IPV4, PROTO_IPV6, blocked_v4, blocked_v6, inner_ipv4, mesh_address, open_tun, raw_socket, sockaddr,
};
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_CONFIG: &str = "/etc/fips-exit/client.conf";

// ---- The config -------------------------------------------------------------

/// What the daemon reads from `client.conf`: lines `KEY=value` (or
/// `KEY="value"`), `#` comments. Keys it does not know are left to the other
/// commands, which read the same file.
#[derive(Debug, PartialEq)]
struct Config {
    /// The exit's fips address.
    exit: [u8; 16],
    /// fips's interface, whose fips address is this node's (`MESH_IF`).
    mesh_if: String,
    /// The TUN this daemon makes (`TUN`).
    tun: String,
    /// The ports of fips's own transports (`FIPS_PORTS`), whose packets are
    /// never carried.
    fips_ports: Vec<u16>,
    /// Where the counts are written (`STATUS`).
    status: String,
}

fn parse_config(text: &str) -> Result<Config, String> {
    let mut exit = None;
    let mut config = Config {
        exit: [0; 16],
        mesh_if: "fips0".into(),
        tun: "fipsexitc0".into(),
        fips_ports: vec![2121],
        status: "/run/fips-exit-client/status".into(),
    };
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {}: not KEY=value", n + 1));
        };
        let value = value.trim();
        let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
        match key.trim() {
            "EXIT" => {
                let addr = value
                    .parse::<Ipv6Addr>()
                    .ok()
                    .map(|a| a.octets())
                    .filter(|a| a[0] == 0xfd)
                    .ok_or_else(|| format!("EXIT={value}: not a fips address (fd…)"))?;
                exit = Some(addr);
            }
            "MESH_IF" if !value.is_empty() => config.mesh_if = value.into(),
            "TUN" if !value.is_empty() => config.tun = value.into(),
            "STATUS" if !value.is_empty() => config.status = value.into(),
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
    config.exit = exit.ok_or("no EXIT: which exit to send to (its fips address)")?;
    Ok(config)
}

// ---- What may pass ------------------------------------------------------------

/// The header length of a whole IPv4 packet: version 4, a header of at least
/// 20 bytes that fits, and a total length that is the packet's.
fn ipv4_whole(p: &[u8]) -> Option<usize> {
    let header = usize::from(*p.first()? & 0x0f) * 4;
    (p.len() >= 20
        && p[0] >> 4 == 4
        && header >= 20
        && header <= p.len()
        && usize::from(u16::from_be_bytes([p[2], p[3]])) == p.len())
    .then_some(header)
}

/// A whole IPv6 packet: version 6, and a payload length that is the packet's.
fn ipv6_whole(p: &[u8]) -> bool {
    p.len() >= 40 && p[0] >> 4 == 6 && usize::from(u16::from_be_bytes([p[4], p[5]])) + 40 == p.len()
}

#[derive(Debug, PartialEq)]
enum FromExit {
    Carry,
    /// Not of the family the outer header names, or not whole.
    Malformed,
    /// Not addressed to this node's inner address.
    NotToUs,
    /// From an address no reply of the internet's has.
    BlockedSource,
    /// The same, an ICMP error: refused as well, and counted apart, since an
    /// exit behind a home router sends its own from its LAN address.
    BlockedIcmpError,
}

/// May `inner`, received from the exit under next-header `proto`, enter the
/// TUN?
fn from_exit(proto: i32, inner: &[u8], own4: [u8; 4], own6: &[u8; 16]) -> FromExit {
    let (blocked, icmp_error) = match proto {
        PROTO_IPV4 => {
            let Some(header) = ipv4_whole(inner) else { return FromExit::Malformed };
            if inner[16..20] != own4 {
                return FromExit::NotToUs;
            }
            // ICMP: destination unreachable, time exceeded, parameter problem.
            let icmp_error = inner[9] == 1 && inner.get(header).is_some_and(|t| matches!(t, 3 | 11 | 12));
            (blocked_v4(inner[12..16].try_into().unwrap()), icmp_error)
        }
        PROTO_IPV6 => {
            if !ipv6_whole(inner) {
                return FromExit::Malformed;
            }
            if inner[24..40] != own6[..] {
                return FromExit::NotToUs;
            }
            // ICMPv6 errors are its types 1 to 127; 1 to 4 are defined.
            let icmp_error = inner[6] == 58 && inner.get(40).is_some_and(|t| (1..=127).contains(t));
            (blocked_v6(&inner[8..24].try_into().unwrap()), icmp_error)
        }
        _ => return FromExit::Malformed,
    };
    match (blocked, icmp_error) {
        (false, _) => FromExit::Carry,
        (true, false) => FromExit::BlockedSource,
        (true, true) => FromExit::BlockedIcmpError,
    }
}

#[derive(Debug, PartialEq)]
enum FromTun {
    /// To the exit, under this next-header.
    Carry(i32),
    Malformed,
    /// Not from this node's own inner address.
    NotOurs,
    /// IPv6 from a link-local or the unspecified address: the kernel's own on
    /// the TUN (router solicitations, MLD), never meant for the exit.
    LinkLocal,
    /// From one of fips's own transports' ports.
    FipsPort,
}

/// The source port of a TCP or UDP packet whose transport header starts at
/// `at`, if it is there.
fn source_port(packet: &[u8], protocol: u8, at: usize) -> Option<u16> {
    (matches!(protocol, 6 | 17) && packet.len() >= at + 2).then(|| u16::from_be_bytes([packet[at], packet[at + 1]]))
}

/// The source port of a TCP or UDP packet in IPv6, behind whatever
/// extension headers come first (hop-by-hop, routing, destination options,
/// authentication, and a fragment header if it is the first fragment), up to
/// eight of them. None where there is no port to read.
fn ipv6_source_port(p: &[u8]) -> Option<u16> {
    let (mut next, mut at) = (p[6], 40);
    for _ in 0..8 {
        match next {
            6 | 17 => return source_port(p, next, at),
            0 | 43 | 60 if p.len() >= at + 2 => (next, at) = (p[at], at + (usize::from(p[at + 1]) + 1) * 8),
            51 if p.len() >= at + 2 => (next, at) = (p[at], at + (usize::from(p[at + 1]) + 2) * 4),
            // A later fragment carries no ports.
            44 if p.len() >= at + 8 && u16::from_be_bytes([p[at + 2], p[at + 3]]) >> 3 == 0 => {
                (next, at) = (p[at], at + 8)
            }
            _ => return None,
        }
    }
    None
}

/// Where a packet read from the TUN goes.
fn from_tun(inner: &[u8], own4: [u8; 4], own6: &[u8; 16], fips_ports: &[u16]) -> FromTun {
    let (proto, port) = match inner.first().map(|byte| byte >> 4) {
        Some(4) => {
            let Some(header) = ipv4_whole(inner) else { return FromTun::Malformed };
            if inner[12..16] != own4 {
                return FromTun::NotOurs;
            }
            // Only the first fragment carries the ports.
            let first = u16::from_be_bytes([inner[6], inner[7]]) & 0x1fff == 0;
            (PROTO_IPV4, if first { source_port(inner, inner[9], header) } else { None })
        }
        Some(6) => {
            if !ipv6_whole(inner) {
                return FromTun::Malformed;
            }
            if inner[8..24] != own6[..] {
                let link_local = inner[8] == 0xfe && inner[9] & 0xc0 == 0x80;
                return if link_local || inner[8..24] == [0; 16] { FromTun::LinkLocal } else { FromTun::NotOurs };
            }
            (PROTO_IPV6, ipv6_source_port(inner))
        }
        _ => return FromTun::Malformed,
    };
    if port.is_some_and(|p| fips_ports.contains(&p)) {
        return FromTun::FipsPort;
    }
    FromTun::Carry(proto)
}

// ---- The daemon ---------------------------------------------------------------

#[derive(Default)]
struct Counters {
    to_exit_packets: AtomicU64,
    to_exit_bytes: AtomicU64,
    from_exit_packets: AtomicU64,
    from_exit_bytes: AtomicU64,
    /// Tunnel packets from a node of the mesh that is not the exit.
    not_from_exit: AtomicU64,
    from_exit_malformed: AtomicU64,
    from_exit_not_to_us: AtomicU64,
    from_exit_blocked_source: AtomicU64,
    from_exit_blocked_icmp_error: AtomicU64,
    /// From the exit and to be carried, but the TUN did not take it.
    tun_write_failed: AtomicU64,
    tun_malformed: AtomicU64,
    tun_not_ours: AtomicU64,
    tun_link_local: AtomicU64,
    tun_fips_port: AtomicU64,
    send_failed: AtomicU64,
    /// Whether the last send failed: a failure is said once each time sends
    /// start failing, not once ever.
    send_failing: AtomicBool,
    /// When the exit last sent anything that was carried (unix seconds).
    last_from_exit: AtomicU64,
}

struct State {
    config_path: String,
    exit: RwLock<[u8; 16]>,
    own6: [u8; 16],
    own4: [u8; 4],
    fips_ports: Vec<u16>,
    counters: Counters,
}

impl State {
    fn exit(&self) -> [u8; 16] {
        *self.exit.read().unwrap_or_else(|e| e.into_inner())
    }

    /// SIGHUP: the config again. Only the exit is taken from it; the rest
    /// needs a restart. A config that does not read leaves the exit as it is.
    fn reload(&self) {
        let read = std::fs::read_to_string(&self.config_path).map_err(|e| format!("{}: {e}", self.config_path));
        match read.and_then(|text| parse_config(&text)) {
            Ok(config) if config.exit == self.own6 => {
                eprintln!("fips-exit-client: EXIT is this node itself; keeping the exit as it is")
            }
            Ok(config) => {
                let mut exit = self.exit.write().unwrap_or_else(|e| e.into_inner());
                if *exit != config.exit {
                    eprintln!("fips-exit-client: the exit is now {}", Ipv6Addr::from(config.exit));
                    *exit = config.exit;
                }
            }
            Err(e) => eprintln!("fips-exit-client: {e}; keeping the exit as it is"),
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Mesh → TUN, for one next-header value. Returns only on a socket error.
fn mesh_to_tun(state: &State, socket: RawFd, proto: i32, tun: RawFd) -> io::Error {
    let c = &state.counters;
    let mut buf = vec![0u8; 65536];
    loop {
        let mut from: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let n =
            unsafe { libc::recvfrom(socket, buf.as_mut_ptr().cast(), buf.len(), 0, (&raw mut from).cast(), &mut len) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return e;
        }
        if from.sin6_addr.s6_addr != state.exit() {
            c.not_from_exit.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let inner = &buf[..n as usize];
        let counter = match from_exit(proto, inner, state.own4, &state.own6) {
            FromExit::Carry => None,
            FromExit::Malformed => Some(&c.from_exit_malformed),
            FromExit::NotToUs => Some(&c.from_exit_not_to_us),
            FromExit::BlockedSource => Some(&c.from_exit_blocked_source),
            FromExit::BlockedIcmpError => Some(&c.from_exit_blocked_icmp_error),
        };
        if let Some(counter) = counter {
            counter.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        // A failed write is that packet's loss: the TUN's queue is full, or
        // the TUN is down.
        if unsafe { libc::write(tun, inner.as_ptr().cast(), inner.len()) } != inner.len() as isize {
            c.tun_write_failed.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        c.from_exit_packets.fetch_add(1, Ordering::Relaxed);
        c.from_exit_bytes.fetch_add(inner.len() as u64, Ordering::Relaxed);
        c.last_from_exit.store(unix_now(), Ordering::Relaxed);
    }
}

/// TUN → mesh. Returns only on a TUN error.
fn tun_to_mesh(state: &State, tun: RawFd, socket4: RawFd, socket6: RawFd) -> io::Error {
    let c = &state.counters;
    let mut buf = vec![0u8; 65536];
    loop {
        let n = unsafe { libc::read(tun, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return e;
        }
        let inner = &buf[..n as usize];
        let proto = match from_tun(inner, state.own4, &state.own6, &state.fips_ports) {
            FromTun::Carry(proto) => proto,
            FromTun::Malformed => {
                c.tun_malformed.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            FromTun::NotOurs => {
                c.tun_not_ours.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            FromTun::LinkLocal => {
                c.tun_link_local.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            FromTun::FipsPort => {
                c.tun_fips_port.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };
        let to = sockaddr(&state.exit());
        let socket = if proto == PROTO_IPV4 { socket4 } else { socket6 };
        // Larger than the mesh's MTU beside the outer header: the kernel
        // sends it as fragments, which the exit reassembles.
        let sent = unsafe {
            libc::sendto(
                socket,
                inner.as_ptr().cast(),
                inner.len(),
                0,
                (&raw const to).cast(),
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            // Said once each time sends start failing: a cause that persists
            // would otherwise fill the journal.
            let e = io::Error::last_os_error();
            c.send_failed.fetch_add(1, Ordering::Relaxed);
            if !c.send_failing.swap(true, Ordering::Relaxed) {
                eprintln!("fips-exit-client: send to the exit failed: {e} (said again only after a send that works)");
            }
            continue;
        }
        c.send_failing.store(false, Ordering::Relaxed);
        c.to_exit_packets.fetch_add(1, Ordering::Relaxed);
        c.to_exit_bytes.fetch_add(inner.len() as u64, Ordering::Relaxed);
    }
}

/// The status file's text: one `key=value` a line.
fn status_text(state: &State) -> String {
    let c = &state.counters;
    let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
    format!(
        "exit={}\ninner_ipv4={}\ninner_ipv6={}\n\
         to_exit_packets={}\nto_exit_bytes={}\nfrom_exit_packets={}\nfrom_exit_bytes={}\n\
         last_from_exit={}\nnot_from_exit={}\nfrom_exit_malformed={}\nfrom_exit_not_to_us={}\n\
         from_exit_blocked_source={}\nfrom_exit_blocked_icmp_error={}\ntun_write_failed={}\n\
         tun_malformed={}\ntun_not_ours={}\ntun_link_local={}\ntun_fips_port={}\nsend_failed={}\n\
         updated={}\n",
        Ipv6Addr::from(state.exit()),
        Ipv4Addr::from(state.own4),
        Ipv6Addr::from(state.own6),
        n(&c.to_exit_packets),
        n(&c.to_exit_bytes),
        n(&c.from_exit_packets),
        n(&c.from_exit_bytes),
        n(&c.last_from_exit),
        n(&c.not_from_exit),
        n(&c.from_exit_malformed),
        n(&c.from_exit_not_to_us),
        n(&c.from_exit_blocked_source),
        n(&c.from_exit_blocked_icmp_error),
        n(&c.tun_write_failed),
        n(&c.tun_malformed),
        n(&c.tun_not_ours),
        n(&c.tun_link_local),
        n(&c.tun_fips_port),
        n(&c.send_failed),
        unix_now(),
    )
}

/// Written whole and renamed into place, so a reader never sees half.
fn write_status(path: &str, text: &str) -> io::Result<()> {
    if let Some(dir) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(dir)?;
    }
    let temp = format!("{path}.tmp");
    std::fs::File::create(&temp)?.write_all(text.as_bytes())?;
    std::fs::rename(&temp, path)
}

/// SIGHUP, kept from every thread so that one thread can wait for it. To be
/// called before any other thread is started: they take over the mask.
fn hold_hangup() -> libc::sigset_t {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGHUP);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    set
}

fn daemon(config_path: String) -> Result<(), String> {
    let text = std::fs::read_to_string(&config_path).map_err(|e| format!("{config_path}: {e}"))?;
    let config = parse_config(&text).map_err(|e| format!("{config_path}: {e}"))?;
    let hangup = hold_hangup();
    // fips brings its interface up a moment after it starts.
    let own6 = (0..60)
        .find_map(|i| {
            if i > 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
            mesh_address(&config.mesh_if)
        })
        .ok_or_else(|| format!("{} has no fips address: is fips running?", config.mesh_if))?;
    if config.exit == own6 {
        return Err("EXIT is this node itself".into());
    }

    let socket4 = raw_socket(PROTO_IPV4, &own6).map_err(|e| e.to_string())?;
    let socket6 = raw_socket(PROTO_IPV6, &own6).map_err(|e| e.to_string())?;
    let tun = open_tun(&config.tun).map_err(|e| e.to_string())?;
    let state = Arc::new(State {
        config_path,
        exit: RwLock::new(config.exit),
        own6,
        own4: inner_ipv4(&own6),
        fips_ports: config.fips_ports,
        counters: Counters::default(),
    });
    eprintln!(
        "fips-exit-client: {} ⇄ {} as {} and {}, through the exit {}",
        config.mesh_if,
        config.tun,
        Ipv6Addr::from(state.own6),
        Ipv4Addr::from(state.own4),
        Ipv6Addr::from(config.exit)
    );

    for (socket, proto) in [(socket4.as_raw_fd(), PROTO_IPV4), (socket6.as_raw_fd(), PROTO_IPV6)] {
        let state = state.clone();
        let tun = tun.as_raw_fd();
        std::thread::spawn(move || {
            let e = mesh_to_tun(&state, socket, proto, tun);
            eprintln!("fips-exit-client: mesh socket (next-header {proto}): {e}");
            std::process::exit(1);
        });
    }
    {
        let state = state.clone();
        std::thread::spawn(move || {
            loop {
                let mut signal = 0;
                if unsafe { libc::sigwait(&hangup, &mut signal) } == 0 {
                    state.reload();
                }
            }
        });
    }
    {
        // Every few seconds, so that a count can stand beside the exit's.
        let state = state.clone();
        let path = config.status;
        std::thread::spawn(move || {
            let mut failed = false;
            loop {
                match write_status(&path, &status_text(&state)) {
                    Ok(()) => failed = false,
                    Err(e) if !failed => {
                        eprintln!("fips-exit-client: {path}: {e}");
                        failed = true;
                    }
                    Err(_) => {}
                }
                std::thread::sleep(Duration::from_secs(3));
            }
        });
    }
    let e = tun_to_mesh(&state, tun.as_raw_fd(), socket4.as_raw_fd(), socket6.as_raw_fd());
    Err(format!("TUN: {e}"))
}

const USAGE: &str = "usage: fips-exit-client daemon [--config FILE]   (default /etc/fips-exit/client.conf)\n\
                     The other commands (up, down, run, status, use, check) come with the next phases: docs/client.md.";

fn main() {
    let mut argv = std::env::args().skip(1);
    let result = match argv.next().as_deref() {
        Some("daemon") => match (argv.next().as_deref(), argv.next(), argv.next()) {
            (None, ..) => daemon(DEFAULT_CONFIG.into()),
            (Some("--config"), Some(path), None) => daemon(path),
            _ => Err(USAGE.into()),
        },
        Some("-h" | "--help") => {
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

#[cfg(test)]
mod tests {
    use super::*;

    const OWN6: &str = "fd11:2233:4455:6677::1";

    fn own() -> ([u8; 4], [u8; 16]) {
        let own6 = OWN6.parse::<Ipv6Addr>().unwrap().octets();
        (inner_ipv4(&own6), own6)
    }

    fn v4(src: [u8; 4], dst: [u8; 4], protocol: u8, sport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[9] = protocol;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p
    }

    fn v6(src: &[u8; 16], dst: &[u8; 16], next: u8, sport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&8u16.to_be_bytes());
        p[6] = next;
        p[8..24].copy_from_slice(src);
        p[24..40].copy_from_slice(dst);
        p[40..42].copy_from_slice(&sport.to_be_bytes());
        p
    }

    fn a6(s: &str) -> [u8; 16] {
        s.parse::<Ipv6Addr>().unwrap().octets()
    }

    #[test]
    fn from_the_exit_only_public_sources_to_us() {
        let (own4, own6) = own();
        let web = [8, 8, 8, 2];
        assert_eq!(from_exit(PROTO_IPV4, &v4(web, own4, 17, 53), own4, &own6), FromExit::Carry);
        assert_eq!(from_exit(PROTO_IPV6, &v6(&a6("2001:4860::2"), &own6, 17, 53), own4, &own6), FromExit::Carry);
        // To another address than ours.
        assert_eq!(from_exit(PROTO_IPV4, &v4(web, [100, 64, 0, 9], 17, 53), own4, &own6), FromExit::NotToUs);
        assert_eq!(
            from_exit(PROTO_IPV6, &v6(&a6("2001:4860::2"), &a6("fd99::1"), 17, 53), own4, &own6),
            FromExit::NotToUs
        );
        // Passing for a LAN host, a mesh node, or a private host behind NAT64.
        assert_eq!(from_exit(PROTO_IPV4, &v4([192, 168, 1, 1], own4, 17, 53), own4, &own6), FromExit::BlockedSource);
        assert_eq!(from_exit(PROTO_IPV4, &v4([100, 70, 1, 1], own4, 6, 80), own4, &own6), FromExit::BlockedSource);
        assert_eq!(from_exit(PROTO_IPV6, &v6(&a6("fd99:8877::2"), &own6, 6, 22), own4, &own6), FromExit::BlockedSource);
        assert_eq!(
            from_exit(PROTO_IPV6, &v6(&a6("64:ff9b::c0a8:101"), &own6, 6, 22), own4, &own6),
            FromExit::BlockedSource
        );
        // The family the outer header names, whole.
        assert_eq!(from_exit(PROTO_IPV6, &v4(web, own4, 17, 53), own4, &own6), FromExit::Malformed);
        assert_eq!(from_exit(PROTO_IPV4, &v4(web, own4, 17, 53)[..27], own4, &own6), FromExit::Malformed);
        assert_eq!(from_exit(PROTO_IPV4, &[0x45; 10], own4, &own6), FromExit::Malformed);
    }

    #[test]
    fn to_the_exit_only_our_own_and_never_fips() {
        let (own4, own6) = own();
        let ports = [2121];
        let web = [8, 8, 8, 2];
        assert_eq!(from_tun(&v4(own4, web, 17, 40000), own4, &own6, &ports), FromTun::Carry(PROTO_IPV4));
        assert_eq!(
            from_tun(&v6(&own6, &a6("2001:4860::2"), 6, 40000), own4, &own6, &ports),
            FromTun::Carry(PROTO_IPV6)
        );
        // From another source address.
        assert_eq!(from_tun(&v4([192, 168, 1, 5], web, 17, 40000), own4, &own6, &ports), FromTun::NotOurs);
        assert_eq!(from_tun(&v6(&a6("2001:db8::5"), &a6("2001:4860::2"), 6, 1), own4, &own6, &ports), FromTun::NotOurs);
        // fips's own port, UDP or TCP, in either family.
        assert_eq!(from_tun(&v4(own4, web, 17, 2121), own4, &own6, &ports), FromTun::FipsPort);
        assert_eq!(from_tun(&v4(own4, web, 6, 2121), own4, &own6, &ports), FromTun::FipsPort);
        assert_eq!(from_tun(&v6(&own6, &a6("2001:4860::2"), 17, 2121), own4, &own6, &ports), FromTun::FipsPort);
        // Not ICMP, whose bytes there are no port.
        assert_eq!(from_tun(&v4(own4, web, 1, 2121), own4, &own6, &ports), FromTun::Carry(PROTO_IPV4));
        assert_eq!(from_tun(&[0x00; 40], own4, &own6, &ports), FromTun::Malformed);
    }

    #[test]
    fn ipv4_header_length_is_checked() {
        let (own4, own6) = own();
        let mut p = v4([8, 8, 8, 2], own4, 17, 53);
        p[0] = 0x44; // IHL 4: shorter than any IPv4 header
        assert_eq!(from_exit(PROTO_IPV4, &p, own4, &own6), FromExit::Malformed);
        p[0] = 0x4f; // IHL 15: 60 bytes, longer than the packet
        assert_eq!(from_exit(PROTO_IPV4, &p, own4, &own6), FromExit::Malformed);
        let mut q = v4(own4, [8, 8, 8, 2], 17, 2121);
        q[0] = 0x4f;
        assert_eq!(from_tun(&q, own4, &own6, &[2121]), FromTun::Malformed);
    }

    #[test]
    fn icmp_errors_from_a_private_address_are_counted_apart() {
        let (own4, own6) = own();
        let mut p = v4([192, 168, 1, 10], own4, 1, 0);
        p[20] = 11; // time exceeded, from an exit behind a home router
        assert_eq!(from_exit(PROTO_IPV4, &p, own4, &own6), FromExit::BlockedIcmpError);
        p[20] = 0; // an echo reply is not an error
        assert_eq!(from_exit(PROTO_IPV4, &p, own4, &own6), FromExit::BlockedSource);
        let mut q = v6(&a6("fd99::1"), &own6, 58, 0);
        q[40] = 1;
        assert_eq!(from_exit(PROTO_IPV6, &q, own4, &own6), FromExit::BlockedIcmpError);
        // From a public address an error is carried like anything else.
        p[12..16].copy_from_slice(&[8, 8, 8, 2]);
        p[20] = 3;
        assert_eq!(from_exit(PROTO_IPV4, &p, own4, &own6), FromExit::Carry);
    }

    #[test]
    fn the_kernels_own_ipv6_on_the_tun_is_counted_apart() {
        let (own4, own6) = own();
        assert_eq!(from_tun(&v6(&a6("fe80::1"), &a6("ff02::2"), 58, 0), own4, &own6, &[]), FromTun::LinkLocal);
        assert_eq!(from_tun(&v6(&a6("::"), &a6("ff02::16"), 0, 0), own4, &own6, &[]), FromTun::LinkLocal);
        assert_eq!(from_tun(&v6(&a6("2001:db8::5"), &a6("2001:4860::2"), 6, 1), own4, &own6, &[]), FromTun::NotOurs);
    }

    #[test]
    fn fips_port_behind_extension_headers() {
        let (own4, own6) = own();
        // Destination options (8 bytes), then UDP from fips's port.
        let mut p = vec![0u8; 56];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&16u16.to_be_bytes());
        p[6] = 60;
        p[8..24].copy_from_slice(&own6);
        p[24..40].copy_from_slice(&a6("2001:4860::2"));
        p[40] = 17;
        p[48..50].copy_from_slice(&2121u16.to_be_bytes());
        assert_eq!(from_tun(&p, own4, &own6, &[2121]), FromTun::FipsPort);
        // Hop-by-hop, then a first fragment, then UDP.
        let mut q = vec![0u8; 64];
        q[0] = 0x60;
        q[4..6].copy_from_slice(&24u16.to_be_bytes());
        q[6] = 0;
        q[8..24].copy_from_slice(&own6);
        q[24..40].copy_from_slice(&a6("2001:4860::2"));
        q[40] = 44;
        q[48] = 17;
        q[56..58].copy_from_slice(&2121u16.to_be_bytes());
        assert_eq!(from_tun(&q, own4, &own6, &[2121]), FromTun::FipsPort);
    }

    #[test]
    fn fips_port_behind_a_fragment_header() {
        let (own4, own6) = own();
        let mut p = vec![0u8; 56];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&16u16.to_be_bytes());
        p[6] = 44;
        p[8..24].copy_from_slice(&own6);
        p[24..40].copy_from_slice(&a6("2001:4860::2"));
        p[40] = 17; // the fragment header's next header; offset 0
        p[48..50].copy_from_slice(&2121u16.to_be_bytes());
        assert_eq!(from_tun(&p, own4, &own6, &[2121]), FromTun::FipsPort);
        // A later fragment: no ports to read, carried.
        p[42..44].copy_from_slice(&(185u16 << 3).to_be_bytes());
        assert_eq!(from_tun(&p, own4, &own6, &[2121]), FromTun::Carry(PROTO_IPV6));
    }

    #[test]
    fn the_config() {
        let c =
            parse_config("# a comment\nEXIT=\"fd99:8877:6655:4433::2\"\nFIPS_PORTS=2121, 8443\nMODE=apps\n").unwrap();
        assert_eq!(c.exit, a6("fd99:8877:6655:4433::2"));
        assert_eq!(c.fips_ports, vec![2121, 8443]);
        assert_eq!((c.mesh_if.as_str(), c.tun.as_str()), ("fips0", "fipsexitc0"));
        assert!(parse_config("MESH_IF=fips0\n").unwrap_err().contains("no EXIT"));
        assert!(parse_config("EXIT=2001:db8::1\n").unwrap_err().contains("not a fips address"));
        assert!(parse_config("EXIT=npub1xyz\n").unwrap_err().contains("not a fips address"));
        assert!(parse_config("EXIT=fd00::1\nFIPS_PORTS=0\n").unwrap_err().contains("not a port"));
        assert_eq!(parse_config("EXIT=fd00::1\nFIPS_PORTS=\n").unwrap().fips_ports, vec![2121]);
        assert!(parse_config("EXIT=fd00::1\nFIPS_PORTS=,\n").unwrap_err().contains("no port"));
        assert!(parse_config("EXIT fd00::1\n").unwrap_err().contains("not KEY=value"));
    }
}
