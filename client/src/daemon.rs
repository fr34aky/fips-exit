//! The daemon (`fips-exit-client daemon`): the other end of `fips-exitd`, for
//! one exit:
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
//! in front of the TUN, which `fips-exit-client up` loads with the routes
//! (`up.rs`). It relays the carried programs' DNS to the exit's resolver
//! (`relay.rs`), counts what it did in a status file, and reads the config
//! again on SIGHUP, for another exit.

use fips_exit_net::{
    PROTO_IPV4, PROTO_IPV6, blocked_v4, blocked_v6, follow_interface, inner_ipv4, mesh_address, open_tun, raw_socket,
    sockaddr,
};
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
pub(crate) struct Counters {
    pub(crate) to_exit_packets: AtomicU64,
    to_exit_bytes: AtomicU64,
    pub(crate) from_exit_packets: AtomicU64,
    pub(crate) from_exit_bytes: AtomicU64,
    /// Tunnel packets from a node of the mesh that is not the exit.
    not_from_exit: AtomicU64,
    from_exit_malformed: AtomicU64,
    from_exit_not_to_us: AtomicU64,
    from_exit_blocked_source: AtomicU64,
    pub(crate) from_exit_blocked_icmp_error: AtomicU64,
    /// From the exit and to be carried, but the TUN did not take it.
    tun_write_failed: AtomicU64,
    tun_malformed: AtomicU64,
    tun_not_ours: AtomicU64,
    tun_link_local: AtomicU64,
    tun_fips_port: AtomicU64,
    pub(crate) send_failed: AtomicU64,
    /// Whether the last send failed: a failure is said once each time sends
    /// start failing, not once ever.
    send_failing: AtomicBool,
    /// DNS queries the relay took from the carried programs, the exit's
    /// answers, the queries it sent the exit that got none (history.rs), and
    /// what it dropped (too many at once, or not a query).
    pub(crate) relay_queries: AtomicU64,
    pub(crate) relay_answers: AtomicU64,
    pub(crate) relay_unanswered: AtomicU64,
    pub(crate) relay_dropped: AtomicU64,
    /// When the exit last sent anything that was carried (unix seconds).
    last_from_exit: AtomicU64,
    /// When a program last sent anything to the exit (unix seconds).
    last_to_exit: AtomicU64,
    // The session under way (`history.rs`). All of the above start again
    // from nothing when the exit changes; a session that ends with the exit
    // unchanged (`Counters::split`) leaves them, for the status, and counts
    // its bytes from where they stood then.
    /// When it started (unix seconds).
    session_start: AtomicU64,
    /// The bytes to and from the exit when it started.
    base_to_bytes: AtomicU64,
    base_from_bytes: AtomicU64,
    /// The first packet or question to the exit, and the first anything
    /// back from it (unix milliseconds; 0 for none yet).
    pub(crate) first_to_ms: AtomicU64,
    pub(crate) first_from_ms: AtomicU64,
    /// How many answers of the exit's resolver took each millisecond, up to
    /// [`crate::history::LATENCY_MAX_MS`].
    latency: Mutex<Vec<u32>>,
    /// What the status thread notes (`history::Sampler`): the most bits a
    /// second that came from the exit, the drops, the seconds that carried.
    pub(crate) peak_bps: AtomicU64,
    pub(crate) drops: AtomicU64,
    pub(crate) active_secs: AtomicU64,
    /// Served as paid (served.rs): 1 where the exit's payment service said,
    /// in the session, that this node's package was live; when it first
    /// said so while the tunnel carried nothing (unix seconds; 0 for never).
    pub(crate) paid: AtomicU64,
    pub(crate) unserved: AtomicU64,
    /// The package the exit said was live: its name and its date; 1 where
    /// it said later that the package was not live any more.
    pub(crate) package: Mutex<Option<(String, Option<u64>)>>,
    pub(crate) over: AtomicU64,
    /// The time with nothing back the exit last said was unserved (when it
    /// began, as the sampler has it), and the seconds that went unserved:
    /// the sampler counts them, of that time, as it counts `active_secs`.
    pub(crate) unserved_stall: Mutex<Option<std::time::Instant>>,
    pub(crate) unserved_secs: AtomicU64,
    /// The same of the time it said the package was paused, and how many
    /// such times there were.
    pub(crate) paused_stall: Mutex<Option<std::time::Instant>>,
    pub(crate) paused_secs: AtomicU64,
    pub(crate) pauses: AtomicU64,
    /// One more at each new session, for the sampler to start again.
    pub(crate) epoch: AtomicU64,
}

impl Counters {
    /// Everything back to nothing, for the session with another exit that
    /// starts at `now`. The epoch first: a look of the sampler's under way
    /// when this begins then adds nothing of the old session to the new one.
    fn reset(&self, now: u64) {
        self.epoch.fetch_add(1, Ordering::Relaxed);
        for counter in [
            &self.to_exit_packets,
            &self.to_exit_bytes,
            &self.from_exit_packets,
            &self.from_exit_bytes,
            &self.not_from_exit,
            &self.from_exit_malformed,
            &self.from_exit_not_to_us,
            &self.from_exit_blocked_source,
            &self.from_exit_blocked_icmp_error,
            &self.tun_write_failed,
            &self.tun_malformed,
            &self.tun_not_ours,
            &self.tun_link_local,
            &self.tun_fips_port,
            &self.send_failed,
            &self.relay_queries,
            &self.relay_answers,
            &self.relay_unanswered,
            &self.relay_dropped,
            &self.last_from_exit,
            &self.last_to_exit,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
        self.new_session(now, 0, 0);
    }

    /// A new session with the same exit, from `now`: the status's counts
    /// stay as they are.
    fn split(&self, now: u64) {
        self.epoch.fetch_add(1, Ordering::Relaxed);
        let (to, from) = (self.to_exit_bytes.load(Ordering::Relaxed), self.from_exit_bytes.load(Ordering::Relaxed));
        self.new_session(now, to, from);
    }

    /// The session's own counts back to nothing, its bytes counted from
    /// `to` and `from`.
    fn new_session(&self, now: u64, to: u64, from: u64) {
        for counter in [
            &self.first_to_ms,
            &self.first_from_ms,
            &self.peak_bps,
            &self.drops,
            &self.active_secs,
            &self.paid,
            &self.unserved,
            &self.over,
            &self.unserved_secs,
            &self.paused_secs,
            &self.pauses,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
        *self.package.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.unserved_stall.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.paused_stall.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.base_to_bytes.store(to, Ordering::Relaxed);
        self.base_from_bytes.store(from, Ordering::Relaxed);
        self.latency.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.session_start.store(now, Ordering::Relaxed);
    }

    /// Packets from the exit, whatever became of them here: carried, or
    /// refused (malformed, not to this node, from a source or an ICMP error
    /// the lists hold, not taken by the TUN). Something came back.
    pub(crate) fn heard_from_exit(&self) -> u64 {
        [
            &self.from_exit_packets,
            &self.from_exit_malformed,
            &self.from_exit_not_to_us,
            &self.from_exit_blocked_source,
            &self.from_exit_blocked_icmp_error,
            &self.tun_write_failed,
        ]
        .iter()
        .map(|counter| counter.load(Ordering::Relaxed))
        .sum()
    }

    /// An answer of the exit's resolver, `ms` after its question went.
    pub(crate) fn answered_in(&self, ms: u128) {
        let mut counts = self.latency.lock().unwrap_or_else(|e| e.into_inner());
        if counts.is_empty() {
            counts.resize(crate::history::LATENCY_MAX_MS + 1, 0);
        }
        let at = (ms as usize).min(crate::history::LATENCY_MAX_MS);
        counts[at] = counts[at].saturating_add(1);
    }
}

/// The first of something in a session: when, in unix milliseconds.
pub(crate) fn mark(first: &AtomicU64) {
    if first.load(Ordering::Relaxed) == 0 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(1).max(1);
        let _ = first.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed);
    }
}

pub(crate) struct State {
    config_path: String,
    /// The exit's address, and its npub where the config names it by one.
    exit: RwLock<([u8; 16], Option<String>)>,
    pub(crate) own6: [u8; 16],
    own4: [u8; 4],
    fips_ports: Vec<u16>,
    pub(crate) counters: Counters,
    mode: crate::config::Mode,
    /// What the whole machine's mode found, kept by its thread.
    pub(crate) kept: Arc<crate::machine::Kept>,
    /// The sessions this node had through exits.
    history: crate::history::History,
    /// The daemon stops: the session under way has ended, once.
    finished: AtomicBool,
    /// The sockets to the exit, IPv4-in-IPv6 and IPv6-in-IPv6, for the ping
    /// through the tunnel (served.rs); open while the daemon runs.
    pub(crate) sockets: (RawFd, RawFd),
}

impl State {
    /// The config as it is now, for what keeps the routing: `up`, which
    /// `systemctl reload` runs, may have set up changed settings. The one
    /// the daemon started with where it does not read, or names another mode.
    pub(crate) fn config_now(&self, started: &crate::config::Config) -> crate::config::Config {
        crate::config::read(&self.config_path)
            .ok()
            .filter(|now| now.mode == started.mode && now.tun == started.tun)
            .unwrap_or_else(|| started.clone())
    }

    pub(crate) fn exit(&self) -> [u8; 16] {
        self.exit.read().unwrap_or_else(|e| e.into_inner()).0
    }

    /// This node's inner IPv4 address, what it sends through the tunnel as.
    pub(crate) fn own4(&self) -> [u8; 4] {
        self.own4
    }

    /// The exit's payment service answered (served.rs), of the session
    /// numbered `epoch` with `exit`: its `package`, and `unserved`, when and
    /// of which time with nothing back (the sampler's start of it) it was
    /// not served as paid. Noted only where that session is the one under
    /// way, held as a change of exit or a new session is, so that it cannot
    /// go into the next. A package named is the session's; one named after
    /// another ends the session there, into the history, so that each
    /// package has its own time, and the next session is the new one's.
    /// Live, it is not over; not live, after one was named, it is, and what
    /// goes unserved from then on is not counted. Paused, it is not over
    /// either, and `paused`, the time with nothing back it was said to be
    /// paused in (the sampler's start of it), is counted apart from then
    /// on: one pause more where it is a new one.
    pub(crate) fn answered(
        &self,
        epoch: u64,
        exit: [u8; 16],
        package: &crate::served::Package,
        unserved: Option<(u64, std::time::Instant)>,
        paused: Option<std::time::Instant>,
    ) {
        use crate::served::Package;
        let c = &self.counters;
        let ours = || c.epoch.load(Ordering::Relaxed) == epoch && self.exit() == exit;
        let another = || match package {
            Package::Live { id: Some(id), .. } | Package::Paused { id: Some(id), .. } => {
                c.package.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|(named, _)| named != id)
            }
            _ => false,
        };
        let note = || {
            let mut named = c.package.lock().unwrap_or_else(|e| e.into_inner());
            match package {
                Package::Live { id, until, .. } | Package::Paused { id, until } => {
                    c.paid.store(1, Ordering::Relaxed);
                    c.over.store(0, Ordering::Relaxed);
                    if let Some(id) = id {
                        *named = Some((id.clone(), *until));
                    }
                }
                Package::NotLive => {
                    if named.is_some() {
                        c.over.store(1, Ordering::Relaxed);
                    }
                }
            }
            // Each time with nothing back is what the exit says of it last:
            // unserved, paused, or neither.
            if !matches!(package, Package::Live { .. }) {
                *c.unserved_stall.lock().unwrap_or_else(|e| e.into_inner()) = None;
            }
            {
                let mut stall = c.paused_stall.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(since) = paused
                    && *stall != Some(since)
                {
                    c.pauses.fetch_add(1, Ordering::Relaxed);
                }
                *stall = paused;
            }
            if let Some((at, since)) = unserved {
                let _ = c.unserved.compare_exchange(0, at.max(1), Ordering::Relaxed, Ordering::Relaxed);
                *c.unserved_stall.lock().unwrap_or_else(|e| e.into_inner()) = Some(since);
            }
        };
        let split = self.history.held(|| {
            if !ours() {
                return false;
            }
            if another() {
                return true;
            }
            note();
            false
        });
        if split {
            let now = unix_now();
            let ended = self.history.end_with(now, || {
                if !ours() {
                    return None;
                }
                let ended = another()
                    .then(|| {
                        let ended = self.session(now);
                        c.split(now);
                        ended
                    })
                    .flatten();
                note();
                ended
            });
            if let Err(e) = ended {
                eprintln!("fips-exit-client: the history: {e}");
            }
        }
    }

    pub(crate) fn exit_npub(&self) -> Option<String> {
        self.exit.read().unwrap_or_else(|e| e.into_inner()).1.clone()
    }

    /// SIGHUP: the config again. Only the exit is taken from it; the rest
    /// needs a restart. A config that does not read leaves the exit as it is.
    fn reload(&self) {
        match crate::config::read(&self.config_path).and_then(|config| Ok((config.exit()?, config))) {
            Ok((exit, _)) if exit == self.own6 => {
                eprintln!("fips-exit-client: EXIT is this node itself; keeping the exit as it is")
            }
            Ok((exit, config)) => {
                let new = (exit, config.exit_npub.clone());
                let before = self.exit.read().unwrap_or_else(|e| e.into_inner()).clone();
                if before.0 != exit {
                    eprintln!("fips-exit-client: the exit is now {}", config.exit_shown());
                    // The session with the exit before ends here, and its
                    // counts with it: the status says the new one's. All
                    // of it with the history held, so that the status
                    // thread's write of the session under way comes before
                    // or after, not between.
                    let now = unix_now();
                    let ended = self.history.end_with(now, || {
                        let ended = self.session(now);
                        *self.exit.write().unwrap_or_else(|e| e.into_inner()) = new;
                        self.counters.reset(now);
                        ended
                    });
                    if let Err(e) = ended {
                        eprintln!("fips-exit-client: the history: {e}");
                    }
                } else if before.1 != new.1 {
                    // The same exit, named now by its npub or no longer: the
                    // same session.
                    *self.exit.write().unwrap_or_else(|e| e.into_inner()) = new;
                }
            }
            Err(e) => eprintln!("fips-exit-client: {e}; keeping the exit as it is"),
        }
    }
}

impl State {
    /// The session under way, as it stands at `now`; none if this node has
    /// sent nothing to the exit in it.
    fn session(&self, now: u64) -> Option<crate::history::Session> {
        let c = &self.counters;
        let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let (to, from) = (n(&c.first_to_ms), n(&c.first_from_ms));
        if to == 0 || self.finished.load(Ordering::Relaxed) {
            return None;
        }
        let start = match n(&c.session_start) {
            0 => to / 1000,
            start => start,
        };
        let latency = crate::history::latency_of(&c.latency.lock().unwrap_or_else(|e| e.into_inner()));
        let package = c.package.lock().unwrap_or_else(|e| e.into_inner()).clone();
        Some(crate::history::Session {
            start,
            end: now.max(start),
            exit: Ipv6Addr::from(self.exit()).to_string(),
            npub: self.exit_npub(),
            reached: from != 0,
            connect_ms: (from != 0).then(|| from.saturating_sub(to)),
            latency_ms: latency,
            peak_bps: Some(n(&c.peak_bps)).filter(|&bps| bps > 0),
            drops: n(&c.drops),
            seconds: n(&c.active_secs),
            bytes_to: n(&c.to_exit_bytes).saturating_sub(n(&c.base_to_bytes)),
            bytes_from: n(&c.from_exit_bytes).saturating_sub(n(&c.base_from_bytes)),
            paid: n(&c.paid) != 0,
            unserved: Some(n(&c.unserved)).filter(|&at| at != 0),
            package: package.as_ref().map(|(id, _)| id.clone()),
            until: package.and_then(|(_, until)| until),
            over: n(&c.over) != 0,
            unserved_seconds: n(&c.unserved_secs),
            pauses: n(&c.pauses),
            paused_seconds: n(&c.paused_secs),
        })
    }

    /// Whether the session under way is to end at `now` with the exit
    /// unchanged: the exit has not answered for long (`long_drop`, the
    /// sampler's), or nothing came back from it by the end of the day (UTC)
    /// this node first sent to it, ten minutes after that at least. A daemon
    /// that runs for months then has sessions that did not reach an exit
    /// which still advertises and no longer carries, as *avoid* needs
    /// (history.rs).
    fn session_over(&self, now: u64, long_drop: bool) -> bool {
        let c = &self.counters;
        let (to, from) = (c.first_to_ms.load(Ordering::Relaxed) / 1000, c.first_from_ms.load(Ordering::Relaxed));
        let day = crate::history::DAY;
        long_drop
            || (to != 0
                && from == 0
                && to / day < now / day
                && now.saturating_sub(to) >= crate::history::UNREACHED_ENDS)
    }

    /// The session under way ended, the exit unchanged: into the history,
    /// and the next begins.
    fn split(&self, now: u64) {
        let ended = self.history.end_with(now, || {
            let ended = self.session(now);
            self.counters.split(now);
            ended
        });
        if let Err(e) = ended {
            eprintln!("fips-exit-client: the history: {e}");
        }
    }

    /// The daemon stops: the session under way ends, into the history.
    /// Once, of all the ways it stops (a signal, a socket that fails, both
    /// at once).
    fn finish(&self) {
        let now = unix_now();
        let ended = self.history.end_with(now, || {
            let ended = self.session(now);
            self.finished.store(true, Ordering::Relaxed);
            ended
        });
        if let Err(e) = ended {
            eprintln!("fips-exit-client: the history: {e}");
        }
    }

    /// The session under way, as it stands, written into the history.
    fn checkpoint(&self) {
        let now = unix_now();
        if let Err(e) = self.history.write_with(now, || self.session(now)) {
            eprintln!("fips-exit-client: the history: {e}");
        }
    }
}

pub(crate) fn unix_now() -> u64 {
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
        // Whatever it is, the exit answered.
        mark(&c.first_from_ms);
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
        // Sent or not, it was for the exit: a session whose sends all fail,
        // the exit gone from the mesh, did not reach it (history.rs).
        mark(&c.first_to_ms);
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
        c.last_to_exit.store(unix_now(), Ordering::Relaxed);
    }
}

/// The status file's text: one `key=value` a line.
fn status_text(state: &State) -> String {
    let c = &state.counters;
    let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
    format!(
        "pid={}\nexit={}\nexit_npub={}\ninner_ipv4={}\ninner_ipv6={}\n\
         to_exit_packets={}\nto_exit_bytes={}\nfrom_exit_packets={}\nfrom_exit_bytes={}\n\
         last_from_exit={}\nlast_to_exit={}\nnot_from_exit={}\nfrom_exit_malformed={}\nfrom_exit_not_to_us={}\n\
         from_exit_blocked_source={}\nfrom_exit_blocked_icmp_error={}\ntun_write_failed={}\n\
         tun_malformed={}\ntun_not_ours={}\ntun_link_local={}\ntun_fips_port={}\nsend_failed={}\n\
         relay_queries={}\nrelay_answers={}\nrelay_dropped={}\nmode={}\nfips_marked={}\nupdated={}\n",
        std::process::id(),
        Ipv6Addr::from(state.exit()),
        state.exit_npub().unwrap_or_default(),
        Ipv4Addr::from(state.own4),
        Ipv6Addr::from(state.own6),
        n(&c.to_exit_packets),
        n(&c.to_exit_bytes),
        n(&c.from_exit_packets),
        n(&c.from_exit_bytes),
        n(&c.last_from_exit),
        n(&c.last_to_exit),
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
        n(&c.relay_queries),
        n(&c.relay_answers),
        n(&c.relay_dropped),
        match state.mode {
            crate::config::Mode::Apps => "apps",
            crate::config::Mode::Machine => "machine",
            crate::config::Mode::Network => "network",
        },
        match state.kept.fips_marked.load(Ordering::Relaxed) {
            1 => "yes",
            2 => "no",
            _ => "",
        },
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

/// What the thread that waits for signals is handed: the daemon's state,
/// once it is made, and whether a SIGHUP came before.
#[derive(Default)]
struct Ready {
    state: Option<Arc<State>>,
    hangup: bool,
}

/// SIGHUP, SIGTERM and SIGINT, kept from every thread so that one thread can
/// wait for them: the exit read again, or the session ended and the daemon
/// stopped. To be called before any other thread is started: they take over
/// the mask.
fn hold_signals() -> libc::sigset_t {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGHUP);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    set
}

pub fn run(config_path: String, up_too: bool) -> Result<(), String> {
    let config = crate::config::read(&config_path)?;
    let exit = config.exit()?;
    let signals = hold_signals();
    // The thread that waits for them, at once: a stop is taken while the
    // daemon still waits for fips below. The state, once it is made, is
    // handed to it; a SIGHUP before then is kept for it.
    let ready: Arc<Mutex<Ready>> = Arc::default();
    {
        let ready = ready.clone();
        std::thread::spawn(move || {
            loop {
                let mut signal = 0;
                if unsafe { libc::sigwait(&signals, &mut signal) } != 0 {
                    continue;
                }
                let state = {
                    let mut ready = ready.lock().unwrap_or_else(|e| e.into_inner());
                    if ready.state.is_none() && signal == libc::SIGHUP {
                        ready.hangup = true;
                    }
                    ready.state.clone()
                };
                match (signal == libc::SIGHUP, state) {
                    (true, Some(state)) => state.reload(),
                    (true, None) => {}
                    (false, state) => {
                        // Nothing carried yet, nothing to end.
                        if let Some(state) = state {
                            state.finish();
                        }
                        std::process::exit(0);
                    }
                }
            }
        });
    }
    // fips brings its interface up a moment after it starts.
    let own6 = (0..60)
        .find_map(|i| {
            if i > 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
            mesh_address(&config.mesh_if)
        })
        .ok_or_else(|| format!("{} has no fips address: is fips running?", config.mesh_if))?;
    if exit == own6 {
        return Err("EXIT is this node itself".into());
    }

    let socket4 = raw_socket(PROTO_IPV4, &own6, &config.mesh_if).map_err(|e| e.to_string())?;
    let socket6 = raw_socket(PROTO_IPV6, &own6, &config.mesh_if).map_err(|e| e.to_string())?;
    // fips makes its interface again when it starts again, which the
    // daemon is not told of: the sockets go with it.
    let on_mesh =
        vec![socket4.try_clone().map_err(|e| e.to_string())?, socket6.try_clone().map_err(|e| e.to_string())?];
    follow_interface(on_mesh, config.mesh_if.clone(), "fips-exit-client").map_err(|e| e.to_string())?;
    let tun = open_tun(&config.tun).map_err(|e| e.to_string())?;
    let state = Arc::new(State {
        config_path,
        exit: RwLock::new((exit, config.exit_npub.clone())),
        own6,
        own4: inner_ipv4(&own6),
        fips_ports: config.fips_ports.clone(),
        counters: Counters::default(),
        mode: config.mode,
        kept: Arc::default(),
        history: {
            let (path, every) = config.history();
            crate::history::History::load(path, every)
        },
        finished: AtomicBool::new(false),
        sockets: (socket4.as_raw_fd(), socket6.as_raw_fd()),
    });
    state.counters.session_start.store(unix_now(), Ordering::Relaxed);
    let hangup = {
        let mut ready = ready.lock().unwrap_or_else(|e| e.into_inner());
        ready.state = Some(state.clone());
        std::mem::take(&mut ready.hangup)
    };
    if hangup {
        // The config changed while the daemon started.
        state.reload();
    }
    eprintln!(
        "fips-exit-client: {} ⇄ {} as {} and {}, through the exit {}",
        config.mesh_if,
        config.tun,
        Ipv6Addr::from(state.own6),
        Ipv4Addr::from(state.own4),
        config.exit_shown()
    );

    if config.dns == crate::config::Dns::Exit {
        let link = crate::machine::DNS_LINK.to_string();
        let listen = match config.mode {
            crate::config::Mode::Apps => vec![crate::relay::Listen::Namespace(format!("/run/netns/{}", config.netns))],
            crate::config::Mode::Machine => {
                vec![crate::relay::Listen::Address(std::net::SocketAddrV4::new(crate::machine::RELAY, 53), link)]
            }
            // One for each family, on the dummy link, which `up` makes:
            // nothing listens before the firewall that guards it is there.
            crate::config::Mode::Network => vec![
                crate::relay::Listen::Address(
                    std::net::SocketAddrV4::new(crate::machine::RELAY, crate::network::RELAY_PORT),
                    link.clone(),
                ),
                crate::relay::Listen::Address6(
                    std::net::SocketAddrV6::new(crate::network::RELAY6, crate::network::RELAY_PORT, 0, 0),
                    link,
                ),
            ],
        };
        for listen in listen {
            crate::relay::spawn(state.clone(), listen, config.mesh_if.clone())
                .map_err(|e| format!("the DNS relay: {e}"))?;
        }
    }
    if config.mode == crate::config::Mode::Machine {
        // What `up` set up, kept: fips's mark, the rules, reverse paths, DNS.
        let (config, state) = (config.clone(), state.clone());
        std::thread::spawn(move || crate::machine::keep(config, state));
    }
    if config.mode == crate::config::Mode::Network {
        let (config, state) = (config.clone(), state.clone());
        std::thread::spawn(move || crate::network::keep(config, state));
    }
    if up_too {
        // As the service's ExecStartPost= and Restart= would: `up`, in a
        // process of its own, until it works.
        let path = state.config_path.clone();
        std::thread::spawn(move || {
            let Ok(exe) = std::env::current_exe() else {
                eprintln!("fips-exit-client: --up: this program's path is not known");
                return;
            };
            // The default config by itself: through sudo, `--config` is refused.
            let mut args = vec!["up".to_string()];
            if path != crate::config::DEFAULT_CONFIG {
                args.extend(["--config".to_string(), path]);
            }
            loop {
                match std::process::Command::new(&exe).args(&args).status() {
                    Ok(status) if status.success() => break,
                    Ok(_) => eprintln!("fips-exit-client: up did not work: again in 10 s"),
                    Err(e) => eprintln!("fips-exit-client: up: {e}: again in 10 s"),
                }
                std::thread::sleep(Duration::from_secs(10));
            }
        });
    }
    for (socket, proto) in [(socket4.as_raw_fd(), PROTO_IPV4), (socket6.as_raw_fd(), PROTO_IPV6)] {
        let state = state.clone();
        let tun = tun.as_raw_fd();
        std::thread::spawn(move || {
            let e = mesh_to_tun(&state, socket, proto, tun);
            eprintln!("fips-exit-client: mesh socket (next-header {proto}): {e}");
            state.finish();
            std::process::exit(1);
        });
    }
    {
        // Every few seconds, so that a count can stand beside the exit's;
        // and what the history keeps of the session under way, noted.
        let state = state.clone();
        let path = config.status;
        let (mesh_if, check_to) = (config.mesh_if.clone(), config.check_to);
        std::thread::spawn(move || {
            let mut failed = false;
            let mut sampler = crate::history::Sampler::default();
            let mut written = Instant::now();
            let mut asking = crate::served::Asking::new(mesh_if, check_to);
            loop {
                let long_drop = sampler.tick(&state.counters, Instant::now(), unix_now());
                asking.look(&state, sampler.stalled_long(Instant::now()));
                let now = unix_now();
                if state.session_over(now, long_drop) {
                    state.split(now);
                }
                if written.elapsed() >= state.history.every {
                    state.checkpoint();
                    written = Instant::now();
                }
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
    state.finish();
    Err(format!("TUN: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN6: &str = "fd11:2233:4455:6677::1";

    /// A daemon's state with no sockets, its config and history in `dir`.
    fn state_in(dir: &std::path::Path, exit: &str) -> State {
        let (own4, own6) = own();
        State {
            config_path: dir.join("client.conf").to_string_lossy().into_owned(),
            exit: RwLock::new((exit.parse::<Ipv6Addr>().unwrap().octets(), None)),
            own6,
            own4,
            fips_ports: vec![2121],
            counters: Counters::default(),
            mode: crate::config::Mode::Apps,
            kept: Arc::default(),
            history: crate::history::History::load(Some(dir.join("history").to_string_lossy().into_owned()), 3600),
            finished: AtomicBool::new(false),
            sockets: (-1, -1),
        }
    }

    #[test]
    fn a_session_is_what_was_counted_and_ends_where_the_exit_changes() {
        let dir = std::env::temp_dir().join(format!("fips-exit-client-session-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = state_in(&dir, "fd00::1");
        let c = &state.counters;
        c.session_start.store(1_800_000_000, Ordering::Relaxed);
        assert_eq!(state.session(1_800_000_060), None, "nothing sent: no session");
        c.first_to_ms.store(1_800_000_001_000, Ordering::Relaxed);
        let unanswered = state.session(1_800_000_060).unwrap();
        assert!(!unanswered.reached);
        assert_eq!(unanswered.connect_ms, None);
        c.first_from_ms.store(1_800_000_001_250, Ordering::Relaxed);
        c.answered_in(30);
        c.answered_in(5000);
        c.to_exit_bytes.store(100, Ordering::Relaxed);
        c.from_exit_bytes.store(900, Ordering::Relaxed);
        c.active_secs.store(57, Ordering::Relaxed);
        let session = state.session(1_800_000_060).unwrap();
        assert_eq!(
            session.line(),
            "start=1800000000 end=1800000060 exit=fd00::1 reached=1 connect_ms=250 latency_ms=30 drops=0 seconds=57 \
             bytes_to=100 bytes_from=900"
        );
        // Another exit: the session ends, into the history, and the counts
        // start again, so that the status says the new exit's.
        std::fs::write(dir.join("client.conf"), "EXIT=fd00::2\n").unwrap();
        state.reload();
        assert_eq!(state.exit(), "fd00::2".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(c.from_exit_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(c.first_to_ms.load(Ordering::Relaxed), 0);
        assert_eq!(c.epoch.load(Ordering::Relaxed), 1);
        let text = std::fs::read_to_string(dir.join("history")).unwrap();
        assert_eq!(text.lines().filter(|line| line.contains("exit=fd00::1 reached=1")).count(), 1, "{text}");
        // The same exit again changes nothing; nor does naming it by its npub.
        state.reload();
        assert_eq!(c.epoch.load(Ordering::Relaxed), 1);
        let npub = "npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl";
        std::fs::write(dir.join("client.conf"), "EXIT=fd14:af5b:b52d:a042:618:847d:f4e1:32dc\n").unwrap();
        state.reload();
        std::fs::write(dir.join("client.conf"), format!("EXIT={npub}\n")).unwrap();
        state.reload();
        assert_eq!(state.exit_npub().as_deref(), Some(npub));
        assert_eq!(c.epoch.load(Ordering::Relaxed), 2, "the same exit by its npub is the same session");
        // The session ends with the exit unchanged: the status's counts stay,
        // the next session's bytes count from there.
        c.first_to_ms.store(1_800_000_200_000, Ordering::Relaxed);
        c.first_from_ms.store(1_800_000_200_050, Ordering::Relaxed);
        c.to_exit_bytes.store(5000, Ordering::Relaxed);
        c.from_exit_bytes.store(7000, Ordering::Relaxed);
        assert!(!state.session_over(1_800_000_300, false));
        assert!(state.session_over(1_800_000_300, true), "a long drop");
        state.split(1_800_000_300);
        assert_eq!(c.epoch.load(Ordering::Relaxed), 3);
        assert_eq!((c.to_exit_bytes.load(Ordering::Relaxed), c.first_to_ms.load(Ordering::Relaxed)), (5000, 0));
        let text = std::fs::read_to_string(dir.join("history")).unwrap();
        assert!(text.contains("end=1800000300 exit=fd14:"), "{text}");
        assert!(text.contains("reached=1 connect_ms=50 drops=0 seconds=0 bytes_to=5000 bytes_from=7000"), "{text}");
        c.to_exit_bytes.store(5100, Ordering::Relaxed);
        c.first_to_ms.store(1_800_000_400_000, Ordering::Relaxed);
        let next = state.session(1_800_000_500).unwrap();
        assert_eq!((next.start, next.reached, next.bytes_to, next.bytes_from), (1_800_000_300, false, 100, 0));
        // Not reached: over with the day it first sent, ten minutes on.
        let day = crate::history::DAY;
        let midnight = (1_800_000_400 / day + 1) * day;
        assert!(!state.session_over(midnight - 1, false), "the same day");
        assert!(state.session_over(midnight + 1, false), "the next");
        c.first_to_ms.store((midnight - 30) * 1000, Ordering::Relaxed);
        assert!(!state.session_over(midnight + 60, false), "sent just before midnight: not yet");
        assert!(state.session_over(midnight - 30 + 600, false));
        c.first_from_ms.store((midnight - 29) * 1000, Ordering::Relaxed);
        assert!(!state.session_over(midnight + day, false), "reached: not over with the day");
        c.first_from_ms.store(0, Ordering::Relaxed);
        c.first_to_ms.store(0, Ordering::Relaxed);

        // Stopped twice (a signal, and a socket failing meanwhile): one line.
        c.first_to_ms.store(1_800_000_100_000, Ordering::Relaxed);
        state.checkpoint();
        let written = std::fs::read_to_string(dir.join("history")).unwrap().lines().count();
        state.finish();
        state.finish();
        state.checkpoint();
        let text = std::fs::read_to_string(dir.join("history")).unwrap();
        assert_eq!(text.lines().count(), written, "the session under way, ended once: {text}");
        assert_eq!(text.lines().filter(|line| line.contains(&format!("npub={npub} reached=0"))).count(), 1, "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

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

    /// What the exit's payment service answered goes into the session it
    /// was asked in, and no other: not after a change of exit, nor after a
    /// new session begun with the same exit.
    #[test]
    fn an_answer_goes_into_its_own_session() {
        use crate::served::Package;
        let dir = std::env::temp_dir().join(format!("fips-exit-client-test-{}-answered", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = state_in(&dir, "fd12::1");
        let c = &state.counters;
        let exit = state.exit();
        let epoch = c.epoch.load(Ordering::Relaxed);
        let live = Package::Live { ipv4: true, id: Some("p0123456789abcdef".into()), until: Some(1_800_086_400) };
        let named = || c.package.lock().unwrap().clone();
        let said = || *c.unserved_stall.lock().unwrap();
        let (one, two) = (Instant::now(), Instant::now() + Duration::from_secs(90));
        state.answered(epoch, exit, &live, None, None);
        assert_eq!((c.paid.load(Ordering::Relaxed), c.unserved.load(Ordering::Relaxed)), (1, 0));
        assert_eq!(named(), Some(("p0123456789abcdef".to_string(), Some(1_800_086_400))));
        state.answered(epoch, exit, &live, Some((1_800_000_000, one)), None);
        assert_eq!(said(), Some(one));
        state.answered(epoch, exit, &live, Some((1_800_000_060, two)), None);
        assert_eq!(c.unserved.load(Ordering::Relaxed), 1_800_000_000, "the first time");
        assert_eq!(said(), Some(two), "the time said last");
        // Live with no name: paid, and the package named stays.
        state.answered(epoch, exit, &Package::Live { ipv4: true, id: None, until: None }, None, None);
        assert_eq!(named().map(|(id, _)| id).as_deref(), Some("p0123456789abcdef"));
        assert_eq!(c.over.load(Ordering::Relaxed), 0);
        // Not live, after it was: over, and what goes unserved from then on
        // is not counted; live again, named or not: not over.
        state.answered(epoch, exit, &Package::NotLive, None, None);
        assert_eq!((c.over.load(Ordering::Relaxed), said()), (1, None));
        state.answered(epoch, exit, &Package::Live { ipv4: true, id: None, until: None }, None, None);
        assert_eq!(c.over.load(Ordering::Relaxed), 0, "live, though it names none");
        state.answered(epoch, exit, &Package::NotLive, None, None);
        state.answered(epoch, exit, &live, None, None);
        assert_eq!(c.over.load(Ordering::Relaxed), 0);
        // Another package named: the session ends there, the one before's,
        // into the history, and the next is the new one's.
        c.session_start.store(1_799_999_000, Ordering::Relaxed);
        c.first_to_ms.store(1_799_999_001_000, Ordering::Relaxed);
        c.active_secs.store(900, Ordering::Relaxed);
        let other = Package::Live { ipv4: true, id: Some("pfedcba9876543210".into()), until: None };
        state.answered(epoch, exit, &other, Some((1_800_000_090, two)), None);
        let epoch = c.epoch.load(Ordering::Relaxed);
        let written = std::fs::read_to_string(dir.join("history")).unwrap();
        let ended = written.lines().last().unwrap();
        for word in [" seconds=900 ", " unserved=1800000000 ", " package=p0123456789abcdef "] {
            assert!(ended.contains(word), "{word}: {ended}");
        }
        assert_eq!(named(), Some(("pfedcba9876543210".to_string(), None)));
        assert_eq!(
            (c.paid.load(Ordering::Relaxed), c.unserved.load(Ordering::Relaxed), c.active_secs.load(Ordering::Relaxed)),
            (1, 1_800_000_090, 0)
        );
        // A new session: what was asked in the last does not count in it.
        c.split(1_800_000_100);
        let later = c.epoch.load(Ordering::Relaxed);
        assert_eq!((c.paid.load(Ordering::Relaxed), c.unserved.load(Ordering::Relaxed)), (0, 0));
        assert_eq!((named(), said()), (None, None));
        state.answered(epoch, exit, &live, Some((1_800_000_200, two)), None);
        assert_eq!((c.paid.load(Ordering::Relaxed), c.unserved.load(Ordering::Relaxed)), (0, 0));
        assert_eq!((named(), said()), (None, None));
        // Another exit, the same session number: not counted either.
        state.answered(later, "fd12::2".parse::<Ipv6Addr>().unwrap().octets(), &live, Some((1_800_000_300, two)), None);
        assert_eq!(c.unserved.load(Ordering::Relaxed), 0);
        state.answered(later, exit, &Package::NotLive, None, None);
        assert_eq!(c.paid.load(Ordering::Relaxed), 0, "not live is not paid");
        assert_eq!(c.over.load(Ordering::Relaxed), 0, "nor over, where none was named");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Paused, a package is paid and not over, and the time with nothing
    /// back it was said paused in is the pause's from then on, not
    /// unserved: one pause, however often it is asked about.
    #[test]
    fn a_pause_is_neither_over_nor_unserved() {
        use crate::served::Package;
        let dir = std::env::temp_dir().join(format!("fips-exit-client-test-{}-paused", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = state_in(&dir, "fd12::1");
        let c = &state.counters;
        let (exit, epoch) = (state.exit(), c.epoch.load(Ordering::Relaxed));
        let n = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let id = Some("p0123456789abcdef".to_string());
        let live = Package::Live { ipv4: true, id: id.clone(), until: Some(1_800_086_400) };
        let paused = Package::Paused { id: id.clone(), until: Some(1_800_086_400) };
        let (one, two) = (Instant::now(), Instant::now() + Duration::from_secs(90));
        let stalls = || (*c.unserved_stall.lock().unwrap(), *c.paused_stall.lock().unwrap());
        state.answered(epoch, exit, &live, Some((1_800_000_000, one)), None);
        assert_eq!(stalls(), (Some(one), None));
        state.answered(epoch, exit, &paused, None, Some(one));
        assert_eq!(stalls(), (None, Some(one)), "the pause's from then on");
        assert_eq!((n(&c.paid), n(&c.over), n(&c.pauses)), (1, 0, 1));
        assert_eq!(c.package.lock().unwrap().clone(), Some(("p0123456789abcdef".into(), Some(1_800_086_400))));
        state.answered(epoch, exit, &paused, None, Some(one));
        assert_eq!(n(&c.pauses), 1, "the same pause");
        // Asked with nothing under way: no pause is counted.
        state.answered(epoch, exit, &paused, None, None);
        assert_eq!((n(&c.pauses), stalls()), (1, (None, None)));
        state.answered(epoch, exit, &paused, None, Some(two));
        assert_eq!(n(&c.pauses), 2, "another");
        // Live again: the pause is over, and so is its time.
        state.answered(epoch, exit, &live, None, None);
        assert_eq!((n(&c.over), stalls()), (0, (None, None)));
        // A package from before pauses that reads "paused" as not live is
        // over; one that reads it: not.
        state.answered(epoch, exit, &Package::NotLive, None, None);
        assert_eq!(n(&c.over), 1);
        state.answered(epoch, exit, &paused, None, None);
        assert_eq!(n(&c.over), 0);
        // In the session's line.
        c.first_to_ms.store(1_799_999_001_000, Ordering::Relaxed);
        c.session_start.store(1_799_999_000, Ordering::Relaxed);
        c.paused_secs.store(300, Ordering::Relaxed);
        let line = state.session(1_800_000_000).unwrap().line();
        assert!(line.ends_with(" package=p0123456789abcdef until=1800086400 pauses=2 paused_seconds=300"), "{line}");
        // Another package named, paused: the session ends there.
        let other = Package::Paused { id: Some("pfedcba9876543210".into()), until: None };
        state.answered(epoch, exit, &other, None, Some(two));
        let written = std::fs::read_to_string(dir.join("history")).unwrap();
        assert!(written.lines().last().unwrap().contains(" pauses=2 paused_seconds=300"), "{written}");
        assert_eq!((n(&c.pauses), n(&c.paused_secs)), (1, 0), "the new session's own");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
