//! `fips-exit-client check`: what of the way through the exit works.
//!
//! Five questions, each asked twice at most and answered or not within a
//! couple of seconds:
//!
//! - From this node, over the mesh: does the exit answer a ping, and one
//!   the size of a whole mesh packet (1280 bytes)? Not reached at all is a
//!   way to the exit that fips does not have; the small one alone, a way
//!   that loses large packets.
//! - From inside the namespace, through the tunnel: does `CHECK_TO` answer
//!   a ping, and one of 1278 bytes, which is more than a mesh packet once
//!   it is in one, and so goes as two fragments? Nothing at all, where the
//!   exit answers on the mesh, is an exit that does not carry this node:
//!   one that has not added it, or a paid exit where it has no package.
//! - From inside the namespace: is a name answered, by the exit's resolver
//!   through the daemon's relay, or by `DNS`?
//!
//! In the whole machine's mode the same, from the machine itself, with the
//! relay at its own address; and one more: does systemd-resolved answer
//! the machine's names, which it should send to the relay?
//!
//! The pings are ICMP echo requests on raw sockets, and so this is root's.

use crate::config::Config;
#[cfg(target_os = "linux")]
use crate::config::{Dns, Mode, Resolver};

#[cfg(target_os = "linux")]
mod probe {
    use std::io;
    use std::net::{IpAddr, SocketAddr, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::{Duration, Instant};

    /// How long one try waits for its answer, and how many tries there are.
    pub const WAIT: Duration = Duration::from_secs(2);
    pub const TRIES: u16 = 2;

    /// The Internet checksum (RFC 1071).
    pub fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 =
            data.chunks(2).map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]))).sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// An echo request of `total` bytes with its IP header (20 for IPv4, 40
    /// for IPv6): the ICMP part of it.
    pub fn echo_request(v6: bool, total: usize, id: u16, seq: u16) -> Vec<u8> {
        let mut packet = vec![0u8; total - if v6 { 40 } else { 20 }];
        packet[0] = if v6 { 128 } else { 8 };
        packet[4..6].copy_from_slice(&id.to_be_bytes());
        packet[6..8].copy_from_slice(&seq.to_be_bytes());
        for (i, byte) in packet[8..].iter_mut().enumerate() {
            *byte = i as u8;
        }
        if !v6 {
            // ICMPv6's is the kernel's: it covers the addresses as well.
            let sum = checksum(&packet);
            packet[2..4].copy_from_slice(&sum.to_be_bytes());
        }
        packet
    }

    /// Is `got` (what a raw socket gave: with the IPv4 header, without the
    /// IPv6 one) the echo reply to `id` and `seq`, whole?
    pub fn is_reply(v6: bool, got: &[u8], id: u16, seq: u16, length: usize) -> bool {
        let icmp = if v6 {
            got
        } else {
            let header = usize::from(got.first().map_or(0, |b| b & 0x0f)) * 4;
            if header < 20 || got.len() < header {
                return false;
            }
            &got[header..]
        };
        icmp.len() == length
            && icmp[0] == if v6 { 129 } else { 0 }
            && icmp[4..6] == id.to_be_bytes()
            && icmp[6..8] == seq.to_be_bytes()
    }

    fn sockaddr(to: IpAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let length = match to {
            IpAddr::V4(a) => {
                let sin = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 0,
                    sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(a.octets()) },
                    sin_zero: [0; 8],
                };
                unsafe { std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in, sin) };
                std::mem::size_of::<libc::sockaddr_in>()
            }
            IpAddr::V6(a) => {
                let sin6 = fips_exit_net::sockaddr(&a.octets());
                unsafe { std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in6, sin6) };
                std::mem::size_of::<libc::sockaddr_in6>()
            }
        };
        (storage, length as libc::socklen_t)
    }

    fn from_address(storage: &libc::sockaddr_storage) -> Option<IpAddr> {
        match i32::from(storage.ss_family) {
            libc::AF_INET => {
                let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
                Some(IpAddr::from(sin.sin_addr.s_addr.to_ne_bytes()))
            }
            libc::AF_INET6 => {
                let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
                Some(IpAddr::from(sin6.sin6_addr.s6_addr))
            }
            _ => None,
        }
    }

    /// Ping `to` with a packet of `total` bytes, from `from` if named. How
    /// long the answer took, or `None` if none came.
    pub fn ping(
        to: IpAddr,
        from: Option<IpAddr>,
        mark: Option<u32>,
        total: usize,
        seq: u16,
    ) -> io::Result<Option<Duration>> {
        let v6 = to.is_ipv6();
        let (family, protocol) =
            if v6 { (libc::AF_INET6, libc::IPPROTO_ICMPV6) } else { (libc::AF_INET, libc::IPPROTO_ICMP) };
        let fd = unsafe { libc::socket(family, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        if let Some(mark) = mark {
            let size = std::mem::size_of::<u32>() as libc::socklen_t;
            if unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_MARK, &mark as *const u32 as *const _, size) }
                != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        if let Some(from) = from {
            let (address, size) = sockaddr(from);
            if unsafe { libc::bind(fd, &address as *const _ as *const libc::sockaddr, size) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let id = (std::process::id() & 0xffff) as u16;
        let request = echo_request(v6, total, id, seq);
        let (address, length) = sockaddr(to);
        let mut buffer = [0u8; 2048];
        for _ in 0..TRIES {
            let start = Instant::now();
            let sent = unsafe {
                libc::sendto(
                    socket.as_raw_fd(),
                    request.as_ptr().cast(),
                    request.len(),
                    0,
                    &address as *const _ as *const libc::sockaddr,
                    length,
                )
            };
            if sent < 0 {
                // No route: the namespace without its TUN, say.
                return Err(io::Error::last_os_error());
            }
            while let Some(left) = WAIT.checked_sub(start.elapsed()) {
                let mut poll = libc::pollfd { fd: socket.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                let millis = left.as_millis().clamp(1, 60_000) as libc::c_int;
                if unsafe { libc::poll(&mut poll, 1, millis) } <= 0 {
                    break;
                }
                let mut from: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let mut from_length = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                let got = unsafe {
                    libc::recvfrom(
                        socket.as_raw_fd(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                        0,
                        &mut from as *mut _ as *mut libc::sockaddr,
                        &mut from_length,
                    )
                };
                if got > 0
                    && from_address(&from) == Some(to)
                    && is_reply(v6, &buffer[..got as usize], id, seq, request.len())
                {
                    return Ok(Some(start.elapsed()));
                }
            }
        }
        Ok(None)
    }

    /// A question for a name's address (type A), with `id`.
    pub fn query(id: u16, name: &str) -> Vec<u8> {
        let mut query = Vec::with_capacity(17 + name.len());
        query.extend_from_slice(&id.to_be_bytes());
        query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        query
    }

    /// Ask `server` for a name. How long the answer took and its code
    /// (RFC 1035's RCODE: 0 an answer, 2 a failure, 3 no such name).
    pub fn ask(server: SocketAddr, name: &str) -> io::Result<Option<(Duration, u8)>> {
        let socket = UdpSocket::bind(if server.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" })?;
        socket.connect(server)?;
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
        let id = (nanos ^ std::process::id()) as u16;
        let mut buffer = [0u8; 1500];
        for try_ in 0..TRIES {
            let start = Instant::now();
            socket.send(&query(id, name))?;
            while let Some(left) = WAIT.checked_sub(start.elapsed()) {
                socket.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
                match socket.recv(&mut buffer) {
                    Ok(n) if n >= 12 && buffer[..2] == id.to_be_bytes() && buffer[2] & 0x80 != 0 => {
                        return Ok(Some((start.elapsed(), buffer[3] & 0x0f)));
                    }
                    Ok(_) => continue,
                    Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => break,
                    // Refused: nothing listens there (yet). Once more after
                    // a moment, then said as it is.
                    Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                        if try_ + 1 == TRIES {
                            return Err(e);
                        }
                        std::thread::sleep(Duration::from_secs(1));
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
fn shown(answer: &std::io::Result<Option<std::time::Duration>>) -> String {
    match answer {
        Ok(Some(took)) => format!("answers ({} ms)", took.as_millis()),
        Ok(None) => "no answer".into(),
        Err(e) => format!("not sent ({e})"),
    }
}

#[cfg(target_os = "linux")]
pub fn check(config: &Config) -> Result<(), String> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::AsRawFd;

    if !crate::up::daemon_alive(config) {
        return Err(format!("the daemon is not running: {}", crate::openwrt::service("start")));
    }
    // The exit the daemon goes through, which the config names unless it
    // was changed and the daemon not told.
    let status = crate::status::read(&config.status).unwrap_or_default();
    let exit: Ipv6Addr = status
        .get("exit")
        .and_then(|exit| exit.parse().ok())
        .ok_or_else(|| format!("{}: names no exit", config.status))?;
    let npub = status.get("exit_npub").filter(|npub| !npub.is_empty());
    let named = npub.map_or(exit.to_string(), |npub| format!("{npub} ({exit})"));
    if config.exit != Some(exit.octets()) {
        println!(
            "The daemon goes through {named}; the config names {}: {}, for that one.",
            config.exit_shown(),
            crate::openwrt::service("reload")
        );
    }
    let machine = config.mode == Mode::Machine;
    let network = config.mode == Mode::Network;
    let netns = crate::up::netns_path(config);
    let namespace = if machine || network {
        None
    } else {
        Some(std::fs::File::open(&netns).map_err(|e| format!("{netns}: {e}: sudo fips-exit-client up"))?)
    };
    let own6 = fips_exit_net::mesh_address(&config.mesh_if)
        .ok_or_else(|| format!("{} has no fips address: is fips running?", config.mesh_if))?;
    println!("Through the exit {named}:");

    // Over the mesh, from here.
    let exit_ip = IpAddr::V6(exit);
    let mesh_small = probe::ping(exit_ip, Some(IpAddr::from(own6)), None, 64, 1);
    let mesh_large = match mesh_small {
        Ok(Some(_)) => probe::ping(exit_ip, Some(IpAddr::from(own6)), None, 1280, 2),
        _ => Ok(None),
    };
    print!("  the exit, over the mesh: {}", shown(&mesh_small));
    if let Ok(Some(_)) = mesh_small {
        print!("; a whole mesh packet (1280 bytes): {}", shown(&mesh_large));
    }
    println!();

    // Through the tunnel: from inside the namespace, or from the machine.
    if let Some(namespace) = &namespace
        && unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } != 0
    {
        return Err(format!("entering {netns}: {}", std::io::Error::last_os_error()));
    }
    let to = config.check_to;
    // From this node's inner addresses; in a network's mode with the probe
    // mark, which alone takes what the router sends itself into the tunnel.
    let from = match (to.is_ipv6(), network) {
        (true, _) => Some(IpAddr::from(own6)),
        (false, true) => Some(IpAddr::V4(Ipv4Addr::from(fips_exit_net::inner_ipv4(&own6)))),
        (false, false) => None,
    };
    let mark = network.then_some(crate::network::PROBE_MARK);
    let small = probe::ping(to, from, mark, 64, 3);
    let large = probe::ping(to, from, mark, 1278, 4);
    println!(
        "  {to} through the exit: {}; a large packet (1278 bytes, two fragments on the mesh): {}",
        shown(&small),
        shown(&large)
    );
    let relay = if machine { crate::machine::RELAY } else { Ipv4Addr::LOCALHOST };
    let (resolver, server) = match config.dns {
        Dns::Exit if network => ("the exit's resolver".to_string(), crate::network::relay_address()),
        Dns::Exit => ("the exit's resolver".to_string(), SocketAddr::new(IpAddr::V4(relay), 53)),
        Dns::Server(addr) => (format!("{addr} through the exit"), SocketAddr::new(addr, 53)),
    };
    let name = probe::ask(server, "example.com");
    let name_shown = match &name {
        Ok(Some((took, 0))) => format!("answered ({} ms)", took.as_millis()),
        Ok(Some((took, 3))) => format!("answered, no such name ({} ms)", took.as_millis()),
        Ok(Some((_, code))) => format!("a failure (code {code})"),
        Ok(None) => "no answer".into(),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused && config.dns == Dns::Exit => format!(
            "refused: the daemon's relay does not listen {} ({})",
            if machine || network { format!("on {server}") } else { "in the namespace".into() },
            crate::openwrt::logs()
        ),
        Err(e) => format!("not asked ({e})"),
    };
    println!("  a name (example.com), from {resolver}: {name_shown}");
    // The machine's own names: systemd-resolved, which sends them to the
    // relay. Answered there and not here is resolved not sending them.
    let machine_names = (machine && config.resolver == Resolver::Resolved && config.dns == Dns::Exit).then(|| {
        let answer = probe::ask(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)), 53), "example.com");
        let shown = match &answer {
            Ok(Some((took, 0 | 3))) => format!("answered ({} ms)", took.as_millis()),
            Ok(Some((_, code))) => format!("a failure (code {code})"),
            Ok(None) => "no answer".into(),
            Err(e) => format!("not asked ({e})"),
        };
        println!("  a name, from this machine's resolver (systemd-resolved): {shown}");
        matches!(answer, Ok(Some((_, 0 | 3))))
    });

    let answered = |a: &std::io::Result<Option<std::time::Duration>>| matches!(a, Ok(Some(_)));
    let name_ok = matches!(name, Ok(Some((_, 0 | 3))));
    let paid_hint = match (npub, &config.exit_npub) {
        (Some(npub), Some(named)) if npub == named => "fips-exit-pay terms".to_string(),
        (Some(npub), _) => format!("fips-exit-pay terms {npub}"),
        (None, _) => "fips-exit-pay terms <its npub>".to_string(),
    };
    let got = Got {
        mesh_small: answered(&mesh_small),
        mesh_large: answered(&mesh_large),
        small: answered(&small),
        large: answered(&large),
        name: name_ok,
        machine_names,
    };
    let (verdict, works) = verdict(got, &to.to_string(), &paid_hint);
    println!("{verdict}");
    if works { Ok(()) } else { Err("not all of it works".into()) }
}

/// What answered: the exit over the mesh, small and whole; `CHECK_TO`
/// through it, small and large; a name.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct Got {
    mesh_small: bool,
    mesh_large: bool,
    small: bool,
    large: bool,
    name: bool,
    /// The machine's resolver, in the whole machine's mode.
    machine_names: Option<bool>,
}

/// What it means, in one line, and whether all of it works. What came
/// through the exit counts before what the exit answered over the mesh: an
/// exit may drop pings, and nothing would come through one not reached.
#[cfg(target_os = "linux")]
fn verdict(got: Got, to: &str, paid_hint: &str) -> (String, bool) {
    let through = got.small || got.large || got.name;
    let line = if got.small && got.large && got.name && got.machine_names != Some(false) {
        return ("All of it works.".into(), true);
    } else if got.small && got.large && got.name {
        "Names through the relay are answered, and this machine's own are not: systemd-resolved does not send \
         them to it (resolvectl status says where it does)."
            .to_string()
    } else if !through && !got.mesh_small {
        "The exit is not reached over the mesh: is it up, and does fips have a way to it?".to_string()
    } else if !through {
        format!(
            "The exit answers on the mesh and carries nothing for this node: it has not added this node, or, at a \
             paid exit, this node has no package there ({paid_hint} says)."
        )
    } else if got.mesh_small && !got.mesh_large && !got.large {
        match got.name {
            true => "Large packets are lost on the way to the exit: names resolve, and pages do not load.".to_string(),
            false => "Large packets are lost on the way to the exit, and names are not answered.".to_string(),
        }
    } else if got.small && !got.large {
        "Small packets go through and large ones are lost: fragments do not make it, between here and the exit or \
         beyond it."
            .to_string()
    } else if !got.name {
        "Packets go through and names are not answered: name a public resolver with DNS= in the config.".to_string()
    } else {
        format!("{to} does not answer pings through the exit (some exits or networks drop them); names do.")
    };
    (line, false)
}

#[cfg(not(target_os = "linux"))]
pub fn check(_config: &Config) -> Result<(), String> {
    Err("check: not on this system yet (docs/client.md, Phases)".into())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::probe::*;
    use super::{Got, verdict};

    #[test]
    fn what_answered_is_said_as_what_it_means() {
        let all = Got { mesh_small: true, mesh_large: true, small: true, large: true, name: true, machine_names: None };
        let said = |got: Got| verdict(got, "1.1.1.1", "fips-exit-pay terms");
        assert_eq!(said(all), ("All of it works.".to_string(), true));
        let none =
            Got { mesh_small: false, mesh_large: false, small: false, large: false, name: false, machine_names: None };
        assert!(said(none).0.contains("not reached over the mesh"));
        assert!(said(Got { mesh_small: true, ..none }).0.contains("carries nothing for this node"));
        // An exit that drops pings, behind which pings are dropped too:
        // names go through, so it is reached, and it carries.
        let quiet = Got { name: true, ..none };
        let (line, works) = said(quiet);
        assert!(line.contains("1.1.1.1 does not answer pings") && !works, "{line}");
        // Large packets lost on the way: names are said to resolve only when
        // they did.
        let lossy = Got { mesh_small: true, small: true, ..none };
        assert!(said(lossy).0.contains("and names are not answered"), "{}", said(lossy).0);
        assert!(said(Got { name: true, ..lossy }).0.contains("names resolve"));
        // Through the exit small and not large, the exit whole over the mesh.
        assert!(said(Got { mesh_large: true, name: true, ..lossy }).0.contains("fragments do not make it"));
        assert!(said(Got { name: false, ..all }).0.contains("names are not answered"));
        // The whole machine: its own resolver too.
        assert_eq!(said(Got { machine_names: Some(true), ..all }), ("All of it works.".to_string(), true));
        let (line, works) = said(Got { machine_names: Some(false), ..all });
        assert!(line.contains("systemd-resolved does not send them") && !works, "{line}");
    }

    #[test]
    fn an_echo_request_is_one() {
        let request = echo_request(false, 1278, 0x1234, 7);
        assert_eq!(request.len(), 1258, "1278 with the IPv4 header");
        assert_eq!((request[0], request[1]), (8, 0));
        assert_eq!(checksum(&request), 0, "the checksum is in it");
        let request6 = echo_request(true, 1280, 0x1234, 7);
        assert_eq!(request6.len(), 1240, "1280 with the IPv6 header");
        assert_eq!(request6[0], 128);
        // The reply: the same with another type, and IPv4's header before it.
        let mut reply = vec![0x45u8];
        reply.extend_from_slice(&[0; 19]);
        let mut icmp = request.clone();
        icmp[0] = 0;
        reply.extend_from_slice(&icmp);
        assert!(is_reply(false, &reply, 0x1234, 7, request.len()));
        assert!(!is_reply(false, &reply, 0x1234, 8, request.len()), "another one");
        assert!(!is_reply(false, &reply[..200], 0x1234, 7, request.len()), "cut short");
        assert!(!is_reply(false, &reply[..10], 0x1234, 7, request.len()));
        let mut reply6 = request6.clone();
        reply6[0] = 129;
        assert!(is_reply(true, &reply6, 0x1234, 7, request6.len()));
        assert!(!is_reply(true, &request6, 0x1234, 7, request6.len()), "a request is no reply");
    }

    #[test]
    fn the_question() {
        let query = query(0xbeef, "example.com");
        assert_eq!(&query[..4], &[0xbe, 0xef, 0x01, 0x00]);
        assert_eq!(&query[12..], b"\x07example\x03com\x00\x00\x01\x00\x01");
    }

    #[test]
    fn the_checksum_is_rfc_1071s() {
        // RFC 1071's example: 0001 f203 f4f5 f6f7, summed to ddf2.
        assert_eq!(checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]), !0xddf2);
        assert_eq!(checksum(&[0xff]), !0xff00);
    }
}
