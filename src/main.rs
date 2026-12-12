//! fips-exitd: the data plane of a fips exit node.
//!
//! Clients send their internet traffic to this node as plain IP-in-IPv6 over
//! the mesh (RFC 2473): the client's packet is the payload of a mesh packet
//! with next-header 4 (IPv4) or 41 (IPv6). This daemon is the tunnel's end:
//!
//! ```text
//!   mesh (fips0)  ⇄  raw sockets, protocol 4 and 41  ⇄  TUN (fipsexit0)  ⇄  kernel NAT ⇄ uplink
//! ```
//!
//! It replaces the kernel's `ip6tnl` for one reason. A mesh packet is 1280
//! bytes, so an inner packet over 1240 bytes has to travel as fragments of
//! the OUTER packet (RFC 2473 section 7.1) — IPv6 promises every host 1280
//! bytes and has no in-path fragmentation. Linux's `ip6tnl` does not do
//! that; a raw socket does, and reassembles what the clients send the same
//! way. So nothing here fragments or reassembles: the kernel does both, on
//! the sockets.
//!
//! What the daemon decides is who may use the tunnel and as whom:
//!
//! - a packet from the mesh is accepted only from a listed client, and only
//!   if its inner source is that client's own address — its fips address
//!   for IPv6, [`inner_ipv4`] of it for IPv4;
//! - a packet from the TUN goes to the client its destination belongs to,
//!   and nowhere if it belongs to none.
//!
//! Everything else (the TUN's routes, NAT, the firewall) is `fips-exit up`.
//!
//! Who is a client: an address on the operator's list, carried without a
//! count; or a member of an *account*, carried while the account has bytes
//! left ([`Account`]). Accounts are not this daemon's idea: something else
//! (a payment service) makes them over the control socket
//! ([`serve_control`]), which is there with `--control PATH`, or at
//! [`CONTROL_SOCKET`] when the config in the environment says
//! `ACCESS=paid`. Without either there are no accounts. The daemon counts
//! and stops; it knows nothing about money.
//!
//! It also answers its clients' DNS. A fips2go phone sends every lookup to
//! UDP port 53 on its exit's fips address, over the mesh and outside the
//! tunnel, so that no name leaves through the phone's own network. Without
//! an answer there the exit carries packets nobody can address. The daemon
//! forwards a listed client's query to the host's resolvers and returns the
//! answer; it does not parse names and caches nothing ([`serve_dns`]).
//! The client list is re-read on SIGHUP.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fips_exit_net::{
    PROTO_IPV4, PROTO_IPV6, bind_to_device, follow_interface, inner_ipv4, last_error, mesh_address,
    open_tun, raw_socket, sockaddr,
};

/// What an account may use and what it has used. An account is how
/// something outside this daemon lets addresses that are not on the
/// operator's list use the exit, for a number of bytes. The three numbers
/// only ever grow: nothing is subtracted, so no arithmetic here can wrap
/// round to "unlimited" ([`MAX_NUMBER`] keeps what is put in far from the
/// top).
#[derive(Default)]
struct Account {
    /// Bytes the account may use in all, both directions together.
    granted: AtomicU64,
    /// Bytes carried from its members towards the internet.
    used_in: AtomicU64,
    /// Bytes carried towards its members.
    used_out: AtomicU64,
    /// When the account ends, whatever is left of its bytes: Unix seconds,
    /// or 0 for no end. Unlike the other three this one can be set, by the
    /// one command that is for it (`until`): it is a time somebody sold,
    /// and may be put later or earlier. `put` only ever moves it later.
    until: AtomicU64,
}

/// The time, in Unix seconds. A clock that cannot be read ends every account
/// that has an end.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |since| since.as_secs())
}

impl Account {
    /// May another packet be carried? The packet that crosses the line was:
    /// the overdraft is one packet for each thread that carries packets.
    ///
    /// And is it still its time? At the second it ends, it has ended. The
    /// clock is asked only for an account that has an end.
    fn funded(&self) -> bool {
        let until = self.until.load(Ordering::Relaxed);
        if until != 0 && unix_now() >= until {
            return false;
        }
        let used = self
            .used_in
            .load(Ordering::Relaxed)
            .saturating_add(self.used_out.load(Ordering::Relaxed));
        used < self.granted.load(Ordering::Relaxed)
    }

    /// Bring each number up to the given one. Never down: a command that
    /// arrives twice, or late, takes nothing back and gives nothing twice.
    fn raise(&self, granted: u64, used_in: u64, used_out: u64) {
        self.granted.fetch_max(granted, Ordering::Relaxed);
        self.used_in.fetch_max(used_in, Ordering::Relaxed);
        self.used_out.fetch_max(used_out, Ordering::Relaxed);
    }
}

/// What a client on the operator's list has moved, when that is counted: the
/// bytes carried from it and to it since it was put on the list, or since
/// the daemon started. Nothing is decided by these numbers.
#[derive(Default)]
struct Tally {
    from: AtomicU64,
    to: AtomicU64,
}

/// What a packet that was carried is counted against.
enum Counted {
    /// A member's account, which the packet uses up.
    Account(Arc<Account>),
    /// A listed client's tally.
    Tally(Arc<Tally>),
}

impl Counted {
    /// Count a packet that was passed on, of `bytes`, from the client or
    /// (`from` false) to it.
    fn count(&self, from: bool, bytes: usize) {
        let counter = match (self, from) {
            (Counted::Account(account), true) => &account.used_in,
            (Counted::Account(account), false) => &account.used_out,
            (Counted::Tally(tally), true) => &tally.from,
            (Counted::Tally(tally), false) => &tally.to,
        };
        counter.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

/// Who an address in the table is.
enum Client {
    /// On the operator's list: carried without a limit. Counted only when
    /// the operator asked for that ([`Clients::count_listed`]): then there
    /// is a tally here, two numbers that end with the client's place on
    /// the list.
    Static(Option<Arc<Tally>>),
    /// A member of an account: carried while the account has bytes left,
    /// and until its end if it has one.
    Member(Arc<Account>),
}

/// What is to happen to a packet. `Carry` names what to count it against
/// once it has really been passed on; `None` is a client on the operator's
/// list that is not counted.
enum Verdict<T> {
    /// Not a client's packet, or not a packet.
    Refused,
    /// A member's, whose account has no bytes left, or whose time is over.
    Exhausted,
    Carry(T, Option<Counted>),
}

impl<T> Verdict<T> {
    #[cfg(test)]
    fn carried(self) -> Option<T> {
        match self {
            Verdict::Carry(what, _) => Some(what),
            _ => None,
        }
    }
}

/// How a member sits in the table: what `put` and `members` answer for each.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Seat {
    /// Carried in both families.
    V4,
    /// Carried for IPv6 only: its inner IPv4 address is another client's.
    No4,
    /// On the operator's list as well, which wins: carried, not counted.
    Static,
}

impl Seat {
    fn word(self) -> &'static str {
        match self {
            Seat::V4 => "v4",
            Seat::No4 => "no4",
            Seat::Static => "static",
        }
    }
}

/// How each member of an account sits, in the order they were given.
type Seats = Vec<([u8; 16], Seat)>;

/// An account and the addresses that share it, as they were given: a member
/// is listed here whether or not it could be seated.
struct Entry {
    account: Arc<Account>,
    members: Vec<[u8; 16]>,
}

/// The most accounts, and the most members of one. Both are a peer's on the
/// control socket to choose, so both have an end.
const MAX_ACCOUNTS: usize = 16384;
const MAX_MEMBERS: usize = 32;
/// How long an inner IPv4 address that was given up is kept from everyone
/// but its last holder. Replies are routed by their destination alone
/// ([`Clients::route`]): handed on at once, the address would bring its new
/// holder what was still on its way to the old one.
const HOLD_DOWN: Duration = Duration::from_secs(300);

/// The clients, by both of their inner addresses.
#[derive(Default)]
struct Clients {
    /// fips address → who it is (the inner IPv6 address is the same).
    by_v6: HashMap<[u8; 16], Client>,
    /// Inner IPv4 address → the fips address that holds it. Whoever is here
    /// is in `by_v6` too.
    by_v4: HashMap<[u8; 4], [u8; 16]>,
    /// How many of `by_v6` are the operator's.
    listed: usize,
    /// The accounts, by name.
    accounts: BTreeMap<String, Entry>,
    /// Member → the name of its account. An address is in one account.
    member_of: HashMap<[u8; 16], String>,
    /// Inner IPv4 addresses given up: the last holder, and until when only
    /// that holder may have the address back.
    held: HashMap<[u8; 4], ([u8; 16], Instant)>,
    /// Whether the clients on the operator's list are counted. Off unless
    /// the operator turned it on: what a client moved is not kept for no
    /// reason.
    count_listed: bool,
    /// Whether some member sits without its inner IPv4 address. It is
    /// seated again from time to time ([`Clients::seat_all`]), and gets the
    /// address once nobody holds it and nobody is waited for.
    waiting: bool,
}

/// The operator's list: `<fips address> [name]` per line, `#` comments. A
/// line that is not a fips address is skipped with a message, never fatal,
/// and so is an address whose inner IPv4 address an earlier line has.
fn parse_list(text: &str) -> Vec<[u8; 16]> {
    let mut list = Vec::new();
    let mut by_v4: HashMap<[u8; 4], [u8; 16]> = HashMap::new();
    for line in text.lines() {
        let Some(field) = line
            .split('#')
            .next()
            .and_then(|l| l.split_whitespace().next())
        else {
            continue;
        };
        match field.parse::<Ipv6Addr>() {
            Ok(addr) if addr.octets()[0] == 0xfd => {
                let addr = addr.octets();
                // 22 bits, so two clients can derive one address. Their
                // replies could not be told apart: the first keeps it.
                // (`fips-exit add` refuses the second; this is for a list
                // edited by hand.)
                match by_v4.get(&inner_ipv4(&addr)) {
                    Some(other) if *other != addr => {
                        eprintln!(
                            "fips-exitd: {field} has the same inner IPv4 address as {}, skipped",
                            Ipv6Addr::from(*other)
                        );
                    }
                    // The same line twice is one client.
                    Some(_) => {}
                    None => {
                        by_v4.insert(inner_ipv4(&addr), addr);
                        list.push(addr);
                    }
                }
            }
            _ => eprintln!("fips-exitd: not a fips address, skipped: {field}"),
        }
    }
    list
}

impl Clients {
    #[cfg(test)]
    fn parse(text: &str) -> Self {
        let mut clients = Self::default();
        clients.set_list(parse_list(text), Instant::now());
        clients
    }

    /// The clients on the operator's list.
    fn len(&self) -> usize {
        self.listed
    }

    /// Replace the operator's list and leave the accounts as they are. A
    /// client on the list wins over a member: it takes the member's place
    /// when it is the same address, and the inner IPv4 address when that is
    /// what they share. It takes them at once, with no wait: the list is the
    /// operator's word, and what was still on its way to the member then
    /// reaches a client of the operator's own.
    ///
    /// A member that a removed line stood in front of is seated again, with
    /// its own address at once, and with an inner IPv4 address the removed
    /// client held once the wait for that client is over.
    fn set_list(&mut self, list: Vec<[u8; 16]>, now: Instant) {
        // A client that stays on the list keeps its tally; one that is
        // taken off it loses it, with its place.
        let mut tallies: HashMap<[u8; 16], Arc<Tally>> = HashMap::new();
        let mut old = Vec::new();
        for (addr, client) in &self.by_v6 {
            if let Client::Static(tally) = client {
                old.push(*addr);
                if let Some(tally) = tally {
                    tallies.insert(*addr, tally.clone());
                }
            }
        }
        for addr in &old {
            self.unseat(addr, now);
        }
        for addr in &list {
            let tally = self
                .count_listed
                .then(|| tallies.remove(addr).unwrap_or_default());
            self.by_v6.insert(*addr, Client::Static(tally));
            self.by_v4.insert(inner_ipv4(addr), *addr);
            self.held.remove(&inner_ipv4(addr));
        }
        self.listed = list.len();
        self.seat_all(now);
    }

    /// Seat every account's members again. A member that sits keeps what it
    /// has; one that waited for its inner IPv4 address gets it if it is
    /// free by now. Done when the list changes, and once a minute while
    /// someone waits.
    fn seat_all(&mut self, now: Instant) {
        self.held.retain(|_, (_, until)| now < *until);
        self.waiting = false;
        let names: Vec<String> = self.accounts.keys().cloned().collect();
        for name in names {
            self.seat(&name, now);
        }
    }

    /// Take `addr` out of the tables. An inner IPv4 address it held is kept
    /// for it for [`HOLD_DOWN`].
    fn unseat(&mut self, addr: &[u8; 16], now: Instant) {
        self.by_v6.remove(addr);
        let inner = inner_ipv4(addr);
        if self.by_v4.get(&inner) == Some(addr) {
            self.by_v4.remove(&inner);
            self.held.insert(inner, (*addr, now + HOLD_DOWN));
        }
    }

    /// Put an account's members into the tables, as far as each can be, and
    /// say how each sits. A member that already sits keeps what it has; one
    /// without its inner IPv4 address gets it if it has become free.
    fn seat(&mut self, name: &str, now: Instant) -> Seats {
        let Some(entry) = self.accounts.get(name) else {
            return Vec::new();
        };
        let (account, members) = (entry.account.clone(), entry.members.clone());
        let mut seats = Vec::with_capacity(members.len());
        for addr in members {
            let client = self
                .by_v6
                .entry(addr)
                .or_insert_with(|| Client::Member(account.clone()));
            if matches!(client, Client::Static(_)) {
                seats.push((addr, Seat::Static));
                continue;
            }
            let inner = inner_ipv4(&addr);
            let kept_for_another = matches!(self.held.get(&inner), Some((last, until)) if *last != addr && now < *until);
            let has_v4 = match self.by_v4.get(&inner) {
                // The first holder keeps it.
                Some(holder) => *holder == addr,
                None if kept_for_another => false,
                None => {
                    self.by_v4.insert(inner, addr);
                    self.held.remove(&inner);
                    true
                }
            };
            self.waiting |= !has_v4;
            seats.push((addr, if has_v4 { Seat::V4 } else { Seat::No4 }));
        }
        seats
    }

    /// An address is in one account: `members` may all join `name`, or the
    /// first that is somewhere else is named.
    fn may_join(&self, name: &str, members: &[[u8; 16]]) -> Result<(), String> {
        for addr in members {
            if self.member_of.get(addr).is_some_and(|other| other != name) {
                return Err(format!("elsewhere {}", Ipv6Addr::from(*addr)));
            }
        }
        Ok(())
    }

    /// Replace an account's members: all of it, or on an error none of it.
    fn set_members(
        &mut self,
        name: &str,
        members: Vec<[u8; 16]>,
        now: Instant,
    ) -> Result<Seats, String> {
        if !self.accounts.contains_key(name) {
            return Err("no-account".into());
        }
        self.may_join(name, &members)?;
        self.held.retain(|_, (_, until)| now < *until);
        let Some(entry) = self.accounts.get_mut(name) else {
            return Err("no-account".into());
        };
        let old = std::mem::replace(&mut entry.members, members.clone());
        for addr in old.iter().filter(|addr| !members.contains(addr)) {
            self.member_of.remove(addr);
            // Its seat, unless a client on the operator's list has it.
            if matches!(self.by_v6.get(addr), Some(Client::Member(_))) {
                self.unseat(addr, now);
            }
        }
        for addr in &members {
            self.member_of.insert(*addr, name.to_string());
        }
        Ok(self.seat(name, now))
    }

    /// Make the account, or bring it up to these numbers ([`Account::raise`]),
    /// and replace its members. What the payment service sends for every
    /// account after this daemon has started with an empty table.
    fn put(
        &mut self,
        name: &str,
        numbers: [u64; 3],
        until: Option<u64>,
        members: Vec<[u8; 16]>,
        now: Instant,
    ) -> Result<Seats, String> {
        self.may_join(name, &members)?;
        let made = !self.accounts.contains_key(name);
        if made {
            if self.accounts.len() >= MAX_ACCOUNTS {
                return Err("too-many-accounts".into());
            }
            self.accounts.insert(
                name.to_string(),
                Entry {
                    account: Arc::default(),
                    members: Vec::new(),
                },
            );
        }
        if let Some(entry) = self.accounts.get(name) {
            entry.account.raise(numbers[0], numbers[1], numbers[2]);
            // The end comes with the numbers, and before a member is
            // seated: an account that is put again after its time must not
            // be carried for the moment until a second command says so. On
            // an account that was there already, a put is like its numbers
            // and takes nothing back: it moves an end later, and neither
            // earlier nor away. A put that arrives late, after the end was
            // extended, must not cut the extension off. Anything else about
            // the end is `until`'s to say.
            match until {
                Some(until) if made => entry.account.until.store(until, Ordering::Relaxed),
                // (Nothing else writes the end meanwhile: this holds the
                // table for writing, and `until` holds it for reading.)
                Some(until) if until != 0 => {
                    let end = entry.account.until.load(Ordering::Relaxed);
                    if end != 0 && until > end {
                        entry.account.until.store(until, Ordering::Relaxed);
                    }
                }
                _ => {}
            }
        }
        self.set_members(name, members, now)
    }

    /// Remove an account and unseat its members.
    fn drop_account(&mut self, name: &str, now: Instant) -> bool {
        self.set_members(name, Vec::new(), now).is_ok() && self.accounts.remove(name).is_some()
    }

    /// Raise an account's grant to `granted` in all.
    fn grant(&self, name: &str, granted: u64) -> bool {
        match self.accounts.get(name) {
            Some(entry) => {
                entry.account.granted.fetch_max(granted, Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    /// Set when an account ends: Unix seconds, or 0 for no end.
    fn until(&self, name: &str, until: u64) -> bool {
        match self.accounts.get(name) {
            Some(entry) => {
                entry.account.until.store(until, Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    /// What `addr` is here: on the operator's list; a member, with its inner
    /// IPv4 address or without; or free to join, and whether it would get
    /// that address if it joined now.
    fn check(&self, addr: &[u8; 16], now: Instant) -> String {
        let inner = inner_ipv4(addr);
        let word = |has_v4: bool| {
            if has_v4 {
                Seat::V4.word()
            } else {
                Seat::No4.word()
            }
        };
        let holds = self.by_v4.get(&inner) == Some(addr);
        let kept_for_another =
            matches!(self.held.get(&inner), Some((last, until)) if last != addr && now < *until);
        match (self.by_v6.get(addr), self.member_of.get(addr)) {
            (Some(Client::Static(_)), _) => "static".into(),
            (_, Some(name)) => format!("member {name} {}", word(holds)),
            _ => format!(
                "free {}",
                word(!self.by_v4.contains_key(&inner) && !kept_for_another)
            ),
        }
    }

    /// One line for each account, or for the one named: its name, its
    /// three numbers, and when it ends (0 for no end).
    fn usage(&self, name: Option<&str>) -> Vec<String> {
        self.accounts
            .iter()
            .filter(|(account, _)| name.is_none_or(|wanted| wanted == account.as_str()))
            .map(|(account, entry)| {
                format!(
                    "account {account} {} {} {} {}",
                    entry.account.granted.load(Ordering::Relaxed),
                    entry.account.used_in.load(Ordering::Relaxed),
                    entry.account.used_out.load(Ordering::Relaxed),
                    entry.account.until.load(Ordering::Relaxed)
                )
            })
            .collect()
    }

    /// One line for each client on the operator's list that is counted: its
    /// address, and the bytes carried from it and to it. None when the
    /// operator did not ask for the count.
    fn tallies(&self) -> Vec<String> {
        let mut lines: Vec<([u8; 16], String)> = Vec::new();
        for (addr, client) in &self.by_v6 {
            if let Client::Static(Some(tally)) = client {
                let (from, to) = (
                    tally.from.load(Ordering::Relaxed),
                    tally.to.load(Ordering::Relaxed),
                );
                lines.push((
                    *addr,
                    format!("client {} {from} {to}", Ipv6Addr::from(*addr)),
                ));
            }
        }
        lines.sort();
        lines.into_iter().map(|(_, line)| line).collect()
    }

    /// Is `addr` someone the resolver answers: a client on the operator's
    /// list, or a member whose account has bytes left?
    fn resolves_for(&self, addr: &[u8; 16]) -> bool {
        match self.by_v6.get(addr) {
            Some(Client::Static(_)) => true,
            Some(Client::Member(account)) => account.funded(),
            None => false,
        }
    }

    /// May `inner`, received from `src` under next-header `proto`, enter
    /// the TUN? Only a client's packet of the family its outer header
    /// names, whole, and sent from that client's own inner address.
    fn admits(&self, proto: i32, src: &[u8; 16], inner: &[u8]) -> Verdict<()> {
        let Some(client) = self.by_v6.get(src) else {
            return Verdict::Refused;
        };
        let its_own = match proto {
            PROTO_IPV4 => {
                inner.len() >= 20
                    && inner[0] >> 4 == 4
                    && usize::from(u16::from_be_bytes([inner[2], inner[3]])) == inner.len()
                    && inner[12..16] == inner_ipv4(src)
                    // Derived from its address, and held by it: a member
                    // admitted for IPv6 only derives the address of the
                    // client that holds it.
                    && self.by_v4.get(&inner_ipv4(src)) == Some(src)
            }
            _ => {
                inner.len() >= 40
                    && inner[0] >> 4 == 6
                    && usize::from(u16::from_be_bytes([inner[4], inner[5]])) + 40 == inner.len()
                    && inner[8..24] == src[..]
            }
        };
        if !its_own {
            return Verdict::Refused;
        }
        match client {
            Client::Static(tally) => Verdict::Carry((), tally.clone().map(Counted::Tally)),
            Client::Member(account) if account.funded() => {
                Verdict::Carry((), Some(Counted::Account(account.clone())))
            }
            Client::Member(_) => Verdict::Exhausted,
        }
    }

    /// Where a packet read from the TUN goes: the next-header to send it
    /// under and the client its destination address belongs to.
    fn route(&self, inner: &[u8]) -> Verdict<(i32, [u8; 16])> {
        let to = match inner.first().map(|byte| byte >> 4) {
            Some(4) if inner.len() >= 20 => {
                let dst: [u8; 4] = inner[16..20].try_into().unwrap();
                self.by_v4.get(&dst).map(|client| (PROTO_IPV4, *client))
            }
            Some(6) if inner.len() >= 40 => {
                let dst: [u8; 16] = inner[24..40].try_into().unwrap();
                Some((PROTO_IPV6, dst))
            }
            _ => None,
        };
        let Some((proto, client)) = to else {
            return Verdict::Refused;
        };
        match self.by_v6.get(&client) {
            Some(Client::Static(tally)) => {
                Verdict::Carry((proto, client), tally.clone().map(Counted::Tally))
            }
            Some(Client::Member(account)) if account.funded() => {
                Verdict::Carry((proto, client), Some(Counted::Account(account.clone())))
            }
            Some(Client::Member(_)) => Verdict::Exhausted,
            None => Verdict::Refused,
        }
    }
}

#[derive(Default)]
struct Counters {
    to_internet: AtomicU64,
    to_clients: AtomicU64,
    refused: AtomicU64,
    /// Packets of clients to a network this host is on ([`Networks`]).
    to_host: AtomicU64,
    /// Packets of members whose account had no bytes left or was over,
    /// either way.
    exhausted: AtomicU64,
    unrouted: AtomicU64,
    send_failed: AtomicU64,
    dns_answered: AtomicU64,
    dns_refused: AtomicU64,
    dns_failed: AtomicU64,
}

/// SIGHUP, kept from every thread so that one thread can wait for it
/// ([`State::reload`]). To be called before any other thread is started:
/// they take over the mask.
fn hold_hangup() -> libc::sigset_t {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGHUP);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    set
}

struct State {
    clients_path: String,
    clients: RwLock<Clients>,
    counters: Counters,
    /// When this daemon started, in nanoseconds: a different number after
    /// every start. Whoever keeps accounts here reads it (`stat`) to know
    /// that the table is empty again.
    epoch: u64,
    /// Whether the resolver is answering.
    resolver: AtomicBool,
    /// Whether accounts may be made here. Not on a socket that is open only
    /// for the counts of the clients on the list: an exit that sells
    /// nothing carries nobody for an account, and answers none of their
    /// lookups.
    accounts: bool,
    /// The networks this host is on, where no client goes: as the kernel
    /// has them now ([`watch_networks`]).
    networks: RwLock<Networks>,
}

impl State {
    /// The table, for reading. A thread that panicked while it held the lock
    /// must not take the packet threads with it: the table is still a table.
    fn clients(&self) -> RwLockReadGuard<'_, Clients> {
        self.clients
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn clients_mut(&self) -> RwLockWriteGuard<'_, Clients> {
        self.clients
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn networks(&self) -> RwLockReadGuard<'_, Networks> {
        self.networks
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Read the client list again: what a SIGHUP asks for, which `fips-exit
    /// add` and `remove` send. At once, and not when the next packet
    /// happens to arrive: a client that was removed is cut off now, and its
    /// count is gone before it can be put back. A list that cannot be read
    /// leaves the current one in place. The accounts stay as they are
    /// either way.
    fn reload(&self) {
        match std::fs::read_to_string(&self.clients_path) {
            Ok(text) => {
                let list = parse_list(&text);
                eprintln!("fips-exitd: client list reloaded, {} client(s)", list.len());
                self.clients_mut().set_list(list, Instant::now());
            }
            Err(e) => eprintln!(
                "fips-exitd: {}: {e}; keeping the current list",
                self.clients_path
            ),
        }
    }
}

// ---- The networks this host is on --------------------------------------------

/// Where no client goes, whatever the script's lists say: the networks this
/// host is directly on, and its own addresses. On a home network the uplink
/// is the LAN, and its IPv6 prefix is the ISP's: global, so in no list, and
/// the router, a NAS and a printer are in it. A server's uplink is often a
/// public network it shares with the provider's other customers. A client's
/// packet to either would leave by the uplink as this host's, a neighbour's,
/// which the LAN's firewall, or the neighbour's, lets in.
///
/// Of every interface but the TUN, whose routes are the clients': what
/// would leave by another interface than the uplink the script's table
/// drops anyway, so the daemon need not know which one is the uplink. Of
/// each address, the address and its network; and the routes without a
/// gateway that the kernel made or a router announced ([`on_link`]), which
/// is how an on-link prefix is known that no address of this host's is in
/// (DHCPv6 gives a /128, the router's advertisement the /64). And of a
/// global IPv6 network, the /56 around it ([`SITE`]). Read from the kernel
/// when the daemon starts and again whenever it says something changed
/// ([`watch_networks`]).
#[derive(Default, PartialEq)]
struct Networks {
    /// (network, mask)
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl Networks {
    fn add_v4(&mut self, addr: u32, len: u32) {
        let mask = if len == 0 {
            0
        } else {
            u32::MAX << (32 - len.min(32))
        };
        self.v4.push((addr & mask, mask));
    }

    fn add_v6(&mut self, addr: u128, len: u32) {
        let mask = if len == 0 {
            0
        } else {
            u128::MAX << (128 - len.min(128))
        };
        self.v6.push((addr & mask, mask));
    }

    /// With the site around each global IPv6 network ([`SITE`]): a network,
    /// a /64 or wider, and not an address alone (a /128, or a /127 between
    /// two routers), which says nothing of a site.
    fn and_sites(mut self) -> Self {
        let site = u128::MAX << (128 - SITE);
        let global = |net: u128| net >> 125 == 1; // 2000::/3
        let network = |mask: u128| mask & site == site && mask.count_ones() <= 64;
        let sites: Vec<u128> = self
            .v6
            .iter()
            .filter(|&&(net, mask)| global(net) && network(mask))
            .map(|&(net, _)| net)
            .collect();
        for net in sites {
            self.add_v6(net, SITE);
        }
        self
    }

    /// Each network once, and none that another holds.
    fn tidy(mut self) -> Self {
        // The widest first, so that what holds another is kept before it.
        self.v4.sort_by_key(|&(net, mask)| (mask.count_ones(), net));
        self.v6.sort_by_key(|&(net, mask)| (mask.count_ones(), net));
        let mut tidy = Networks::default();
        for (net, mask) in self.v4 {
            if !tidy.v4.iter().any(|&(n, m)| net & m == n) {
                tidy.v4.push((net, mask));
            }
        }
        for (net, mask) in self.v6 {
            if !tidy.v6.iter().any(|&(n, m)| net & m == n) {
                tidy.v6.push((net, mask));
            }
        }
        tidy
    }

    /// Is the destination of `inner`, an IP packet, in one of them? What is
    /// too short to have one is, as nothing that short is a client's.
    fn holds(&self, inner: &[u8]) -> bool {
        match inner.first().map(|byte| byte >> 4) {
            Some(4) if inner.len() >= 20 => {
                let to = u32::from_be_bytes(inner[16..20].try_into().unwrap());
                self.v4.iter().any(|&(net, mask)| to & mask == net)
            }
            Some(6) if inner.len() >= 40 => {
                let to = u128::from_be_bytes(inner[24..40].try_into().unwrap());
                self.v6.iter().any(|&(net, mask)| to & mask == net)
            }
            _ => true,
        }
    }
}

impl fmt::Display for Networks {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let v4 = self
            .v4
            .iter()
            .map(|&(net, mask)| format!("{}/{}", std::net::Ipv4Addr::from(net), mask.count_ones()));
        let v6 = self
            .v6
            .iter()
            .map(|&(net, mask)| format!("{}/{}", Ipv6Addr::from(net), mask.count_ones()));
        write!(f, "{}", v4.chain(v6).collect::<Vec<_>>().join(", "))
    }
}

/// How much of a global IPv6 network is the site it belongs to: a home's
/// router is delegated a /56 and gives each of its networks (the LAN, a
/// guest Wi-Fi, the cameras') a /64 of it, and forwards between them. A
/// client's packet to a sibling of the exit's /64 would leave by the
/// default route, and the router would pass it from the exit's address,
/// LAN to LAN. A site delegated a /48 has to name it in `BLOCK_CIDRS`.
const SITE: u32 = 56;

/// Who made a route: the kernel, for an address's network ...
const RTPROT_KERNEL: u8 = libc::RTPROT_KERNEL;
/// ... or a router's advertisement, by the kernel or a network manager.
const RTPROT_RA: u8 = 9;
/// A route's attributes that say it goes by a gateway, and its destination
/// and interface.
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_MULTIPATH: u16 = 9;
const RTA_VIA: u16 = 18;
const RTA_NH_ID: u16 = 30;

/// From a dump of the kernel's routes (netlink, `RTM_NEWROUTE` messages),
/// those that say a network is on a link of this host's: unicast, not a
/// default, without a gateway, not out of the interface numbered `skip`,
/// and made by the kernel or from a router's advertisement. A route someone
/// added by hand or by a program is not one, whatever it says: a VPN sends
/// the whole internet out of its own interface without a gateway
/// (`0.0.0.0/1`, `::/1` and their halves, from wg-quick or OpenVPN), and
/// none of that is on a link. True once the dump is done.
fn on_link(messages: &[u8], skip: u32, into: &mut Networks) -> Result<bool, String> {
    let u16_at = |b: &[u8], at: usize| u16::from_ne_bytes([b[at], b[at + 1]]);
    let u32_at = |b: &[u8], at: usize| u32::from_ne_bytes(b[at..at + 4].try_into().unwrap());
    let mut at = 0;
    while at < messages.len() {
        let rest = &messages[at..];
        let len = if rest.len() >= 16 {
            u32_at(rest, 0) as usize
        } else {
            0
        };
        if len < 16 || len > rest.len() {
            return Err("netlink: a message cut short".into());
        }
        let (kind, body) = (u16_at(rest, 4), &rest[16..len]);
        at += (len + 3) & !3;
        match i32::from(kind) {
            libc::NLMSG_DONE => return Ok(true),
            libc::NLMSG_ERROR => {
                let code = if body.len() >= 4 {
                    i32::from_ne_bytes(body[..4].try_into().unwrap())
                } else {
                    -libc::EIO
                };
                if code != 0 {
                    return Err(format!("netlink: {}", io::Error::from_raw_os_error(-code)));
                }
                continue;
            }
            _ if kind == libc::RTM_NEWROUTE && body.len() >= 12 => {}
            _ => continue,
        }
        let (family, dst_len, protocol, route_type) =
            (body[0], u32::from(body[1]), body[5], body[7]);
        if route_type != libc::RTN_UNICAST
            || dst_len == 0
            || !matches!(protocol, RTPROT_KERNEL | RTPROT_RA)
        {
            continue;
        }
        let (mut dst, mut oif, mut by_gateway) = (None, None, false);
        let mut attrs = &body[12..];
        while attrs.len() >= 4 {
            let attr_len = usize::from(u16_at(attrs, 0));
            if attr_len < 4 || attr_len > attrs.len() {
                return Err("netlink: a route's attribute cut short".into());
            }
            let data = &attrs[4..attr_len];
            match u16_at(attrs, 2) & 0x3fff {
                RTA_DST => dst = Some(data),
                RTA_OIF if data.len() == 4 => oif = Some(u32_at(data, 0)),
                RTA_GATEWAY | RTA_MULTIPATH | RTA_VIA | RTA_NH_ID => by_gateway = true,
                _ => {}
            }
            attrs = &attrs[((attr_len + 3) & !3).min(attrs.len())..];
        }
        if by_gateway || oif == Some(skip) {
            continue;
        }
        match (i32::from(family), dst) {
            (libc::AF_INET, Some(dst)) if dst.len() == 4 && dst_len <= 32 => {
                into.add_v4(u32::from_be_bytes(dst.try_into().unwrap()), dst_len)
            }
            (libc::AF_INET6, Some(dst)) if dst.len() == 16 && dst_len <= 128 => {
                into.add_v6(u128::from_be_bytes(dst.try_into().unwrap()), dst_len)
            }
            _ => return Err("netlink: a route without its destination".into()),
        }
    }
    Ok(false)
}

/// The routes of both families, of every table, asked of the kernel: those
/// [`on_link`] takes. A change while it answers is no matter: it is also
/// told to [`watch_networks`], which asks again.
fn routes(skip: u32, into: &mut Networks) -> io::Result<()> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(last_error("netlink socket"));
    }
    let _socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let ten = libc::timeval {
        tv_sec: 10,
        tv_usec: 0,
    };
    let len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const ten).cast(),
            len,
        )
    } < 0
    {
        return Err(last_error("netlink timeout"));
    }
    let mut buf = vec![0u8; 65536];
    for family in [libc::AF_INET, libc::AF_INET6] {
        // A header (length, type, flags, sequence, port) and a struct
        // rtmsg that names nothing but the family.
        let mut ask = [0u8; 28];
        ask[0..4].copy_from_slice(&28u32.to_ne_bytes());
        ask[4..6].copy_from_slice(&libc::RTM_GETROUTE.to_ne_bytes());
        ask[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
        ask[8..12].copy_from_slice(&1u32.to_ne_bytes());
        ask[16] = family as u8;
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        if unsafe {
            libc::sendto(
                fd,
                ask.as_ptr().cast(),
                ask.len(),
                0,
                (&raw const kernel).cast(),
                len,
            )
        } < 0
        {
            return Err(last_error("netlink: asking for the routes"));
        }
        loop {
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(io::Error::new(
                    e.kind(),
                    format!("netlink: the routes: {e}"),
                ));
            }
            if on_link(&buf[..n as usize], skip, into).map_err(io::Error::other)? {
                break;
            }
        }
    }
    Ok(())
}

/// The addresses of every interface but `skip`, and their networks.
fn addresses(skip: &str, into: &mut Networks) -> io::Result<()> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(last_error("getifaddrs"));
    }
    let mut at = list;
    while !at.is_null() {
        let entry = unsafe { &*at };
        at = entry.ifa_next;
        if entry.ifa_addr.is_null()
            || unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_bytes() == skip.as_bytes()
        {
            continue;
        }
        let mask = entry.ifa_netmask;
        match i32::from(unsafe { (*entry.ifa_addr).sa_family }) {
            libc::AF_INET => {
                let addr = u32::from_be(unsafe {
                    (*(entry.ifa_addr as *const libc::sockaddr_in))
                        .sin_addr
                        .s_addr
                });
                let len = if mask.is_null() {
                    32
                } else {
                    u32::from_be(unsafe { (*(mask as *const libc::sockaddr_in)).sin_addr.s_addr })
                        .count_ones()
                };
                into.add_v4(addr, 32);
                into.add_v4(addr, len);
            }
            libc::AF_INET6 => {
                let addr = u128::from_be_bytes(unsafe {
                    (*(entry.ifa_addr as *const libc::sockaddr_in6))
                        .sin6_addr
                        .s6_addr
                });
                let len = if mask.is_null() {
                    128
                } else {
                    u128::from_be_bytes(unsafe {
                        (*(mask as *const libc::sockaddr_in6)).sin6_addr.s6_addr
                    })
                    .count_ones()
                };
                into.add_v6(addr, 128);
                into.add_v6(addr, len);
            }
            _ => {}
        }
    }
    unsafe { libc::freeifaddrs(list) };
    Ok(())
}

/// The networks this host is on now, as the kernel says them; `tun` is the
/// daemon's own device.
fn local_networks(tun: &str) -> Result<Networks, String> {
    let name = std::ffi::CString::new(tun).map_err(|_| format!("{tun}: not an interface name"))?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(format!("{tun}: {}", io::Error::last_os_error()));
    }
    let mut networks = Networks::default();
    addresses(tun, &mut networks).map_err(|e| e.to_string())?;
    routes(index, &mut networks).map_err(|e| e.to_string())?;
    Ok(networks.and_sites().tidy())
}

/// A socket that wakes when an address, a route or a link of this host
/// changes, in either family (netlink, as `ip monitor` listens), and after
/// a minute without that.
fn network_changes() -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(last_error("netlink socket"));
    }
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    sa.nl_groups = (libc::RTMGRP_LINK
        | libc::RTMGRP_IPV4_IFADDR
        | libc::RTMGRP_IPV4_ROUTE
        | libc::RTMGRP_IPV6_IFADDR
        | libc::RTMGRP_IPV6_ROUTE) as u32;
    let len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    if unsafe { libc::bind(fd, (&raw const sa).cast(), len) } < 0 {
        return Err(last_error("netlink bind"));
    }
    let minute = libc::timeval {
        tv_sec: 60,
        tv_usec: 0,
    };
    let len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const minute).cast(),
            len,
        )
    } < 0
    {
        return Err(last_error("netlink timeout"));
    }
    Ok(socket)
}

/// Keeps [`State::networks`] what the kernel says: read again whenever
/// `changes` ([`network_changes`]) wakes, whatever it says, and once a
/// minute. Returns only when it cannot go on, and then the daemon stops:
/// nobody could say any more where a client may go.
fn watch_networks(state: &State, changes: RawFd, tun: &str) -> String {
    let mut buf = vec![0u8; 8192];
    loop {
        if unsafe { libc::recv(changes, buf.as_mut_ptr().cast(), buf.len(), 0) } < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR) => continue,
                // A minute without a word, or more news than the socket
                // could hold: read all the same.
                Some(libc::EAGAIN | libc::ENOBUFS) => {}
                _ => return format!("netlink: {e}"),
            }
        }
        // What else has come is in the reading below.
        while unsafe {
            libc::recv(
                changes,
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        } > 0
        {}
        let networks = match local_networks(tun) {
            Ok(networks) => networks,
            Err(e) => return e,
        };
        if *state.networks() != networks {
            eprintln!("fips-exitd: no client reaches this host's networks: {networks}");
            *state
                .networks
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = networks;
        }
    }
}

/// Mesh → TUN, for one next-header value. Returns only on a socket error.
fn from_mesh(state: &State, socket: RawFd, proto: i32, tun: RawFd) -> io::Error {
    let mut buf = vec![0u8; 65536];
    loop {
        let mut from: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                socket,
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                (&raw mut from).cast(),
                &mut len,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return e;
        }
        let inner = &buf[..n as usize];
        // The lock is given back before the write: it never spans a syscall.
        let verdict = state
            .clients()
            .admits(proto, &from.sin6_addr.s6_addr, inner);
        let payer = match verdict {
            Verdict::Carry((), payer) => payer,
            Verdict::Exhausted => {
                state.counters.exhausted.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Verdict::Refused => {
                state.counters.refused.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };
        // Not to a network this host is on, nor to this host: not counted,
        // since it is not passed on.
        if state.networks().holds(inner) {
            state.counters.to_host.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        // A failed write is that packet's loss (the TUN's queue is full),
        // and nobody's bill: only what was passed on is counted.
        if unsafe { libc::write(tun, inner.as_ptr().cast(), inner.len()) } != inner.len() as isize {
            continue;
        }
        state.counters.to_internet.fetch_add(1, Ordering::Relaxed);
        if let Some(counted) = payer {
            counted.count(true, inner.len());
        }
    }
}

/// TUN → mesh. Returns only on a TUN error.
fn from_tun(state: &State, tun: RawFd, socket4: RawFd, socket6: RawFd) -> io::Error {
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
        let verdict = state.clients().route(inner);
        let (proto, client, payer) = match verdict {
            Verdict::Carry((proto, client), payer) => (proto, client, payer),
            Verdict::Exhausted => {
                state.counters.exhausted.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Verdict::Refused => {
                state.counters.unrouted.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };
        let to = sockaddr(&client);
        let socket = if proto == PROTO_IPV4 {
            socket4
        } else {
            socket6
        };
        // Larger than the mesh's MTU beside the outer header: the kernel
        // sends it as fragments, which the client reassembles.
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
            // That packet's loss; said once per kind of failure, since a
            // cause that persists would otherwise fill the journal.
            let e = io::Error::last_os_error();
            if state.counters.send_failed.fetch_add(1, Ordering::Relaxed) == 0 {
                eprintln!("fips-exitd: send to a client failed (reported once): {e}");
            }
            continue;
        }
        state.counters.to_clients.fetch_add(1, Ordering::Relaxed);
        if let Some(counted) = payer {
            counted.count(false, inner.len());
        }
    }
}

// ---- DNS for the clients ---------------------------------------------------

const DNS_PORT: u16 = 53;
/// The largest query read and the largest answer taken from an upstream.
const DNS_BUFFER: usize = 4096;
/// The largest answer sent to a client in one piece. A mesh packet is 1280
/// bytes; an answer that would not fit one is replaced by a truncated one
/// ([`dns_reply`]) rather than sent as fragments, which a client's small
/// in-process stack may not put together again.
const DNS_MAX_REPLY: usize = 1232;
/// How long one upstream is waited for.
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
/// Queries being forwarded at once. Each is a thread waiting on a socket;
/// beyond this a query is dropped and the client's resolver asks again.
const DNS_IN_FLIGHT: usize = 256;
/// And of those, the most for one client. A query whose upstreams are all
/// silent holds its place for their timeouts together; without this, one
/// client asking fast enough has every place and nobody else gets a name.
/// 64 is what the whole exit had before clients were counted one by one, so
/// a client on its own is refused nothing it was given then.
const DNS_IN_FLIGHT_PER_CLIENT: usize = 64;

/// A setting as systemd hands it over from the config file: possibly quoted,
/// and with whatever followed a `#` on the line. Unset is empty.
fn plain(setting: Option<&str>) -> &str {
    setting
        .map(|s| {
            s.split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim()
        })
        .unwrap_or("")
}

/// Where the control socket is when the config says `ACCESS=paid` or
/// `CLIENT_COUNTS=on` and nothing on the command line says otherwise.
const CONTROL_SOCKET: &str = "/run/fips-exit/control.sock";

/// The resolvers to forward to, from `DNS_UPSTREAMS` (IP addresses, spaces
/// or commas between them) or, when that is unset, the host's
/// `/etc/resolv.conf`. `Ok(None)`: `DNS_UPSTREAMS=off`, no resolver is run.
fn dns_upstreams(
    setting: Option<&str>,
    resolv_conf: &str,
) -> Result<Option<Vec<SocketAddr>>, String> {
    let setting = plain(setting);
    if setting == "off" {
        return Ok(None);
    }
    let named: Vec<&str> = if setting.is_empty() {
        // `nameserver <address>` lines; a zone index (fe80::1%eth0) is cut.
        resolv_conf
            .lines()
            .filter_map(|l| l.split('#').next()?.trim().strip_prefix("nameserver"))
            .filter_map(|rest| rest.split_whitespace().next())
            .map(|a| a.split('%').next().unwrap_or(a))
            .collect()
    } else {
        setting
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let mut upstreams = Vec::new();
    for text in named {
        let ip: IpAddr = text
            .parse()
            .map_err(|_| format!("DNS upstream is not an IP address: {text}"))?;
        let addr = SocketAddr::new(ip, DNS_PORT);
        if !upstreams.contains(&addr) {
            upstreams.push(addr);
        }
    }
    if upstreams.is_empty() {
        return Err("no DNS upstream: set DNS_UPSTREAMS, or DNS_UPSTREAMS=off".into());
    }
    upstreams.truncate(4);
    Ok(Some(upstreams))
}

/// Where the question section of a DNS message with exactly one question
/// ends, or `None` for anything else. The only place a query is looked
/// into, and the bytes are a client's: every step is bounds-checked.
fn question_end(message: &[u8]) -> Option<usize> {
    if message.len() < 12 || message[4..6] != [0, 1] {
        return None;
    }
    let mut at = 12;
    loop {
        let len = usize::from(*message.get(at)?);
        if len == 0 {
            at += 1;
            break;
        }
        // A label, not a compression pointer: a question has none.
        if len > 63 {
            return None;
        }
        at += 1 + len;
        if at > 12 + 255 {
            return None;
        }
    }
    // QTYPE and QCLASS.
    (at + 4 <= message.len()).then_some(at + 4)
}

/// An answer with no records for `query`: its header and question with the
/// response bit set, the truncated bit if `truncated`, and `rcode`. `None`
/// for a query that is not exactly one question, which gets no answer.
fn dns_reply(query: &[u8], truncated: bool, rcode: u8) -> Option<Vec<u8>> {
    let end = question_end(query)?;
    let mut reply = query[..end].to_vec();
    // QR, the query's opcode and RD, and TC when asked for.
    reply[2] = 0x80 | (query[2] & 0x79) | if truncated { 0x02 } else { 0 };
    // RA, and the code.
    reply[3] = 0x80 | (rcode & 0x0f);
    // One question; no answer, authority or additional records.
    reply[6..12].fill(0);
    Some(reply)
}

/// Ask the upstreams in turn; the first answer to this query wins.
fn dns_forward(query: &[u8], upstreams: &[SocketAddr]) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; DNS_BUFFER];
    for upstream in upstreams {
        let bind: SocketAddr = match upstream {
            SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
            SocketAddr::V6(_) => ([0u16; 8], 0).into(),
        };
        let Ok(socket) = UdpSocket::bind(bind) else {
            continue;
        };
        // Connected: the kernel drops datagrams from anyone else.
        if socket.connect(upstream).is_err()
            || socket.set_read_timeout(Some(DNS_TIMEOUT)).is_err()
            || socket.send(query).is_err()
        {
            continue;
        }
        let deadline = std::time::Instant::now() + DNS_TIMEOUT;
        while std::time::Instant::now() < deadline {
            match socket.recv(&mut buf) {
                // The same id, and a response.
                Ok(n) if n >= 12 && buf[..2] == query[..2] && buf[2] & 0x80 != 0 => {
                    return Some(buf[..n].to_vec());
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
    }
    None
}

/// The queries being forwarded: how many in all, and how many for each
/// client.
#[derive(Default)]
struct InFlight(Mutex<(usize, HashMap<[u8; 16], usize>)>);

impl InFlight {
    /// Take a place for a query of `client`'s, if there is one left in all
    /// and one left of its own.
    fn enter(&self, client: [u8; 16]) -> bool {
        let mut places = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (all, each) = &mut *places;
        let its = each.entry(client).or_insert(0);
        if *all >= DNS_IN_FLIGHT || *its >= DNS_IN_FLIGHT_PER_CLIENT {
            if *its == 0 {
                each.remove(&client);
            }
            return false;
        }
        *all += 1;
        *its += 1;
        true
    }

    /// Give the place back.
    fn leave(&self, client: &[u8; 16]) {
        let mut places = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (all, each) = &mut *places;
        *all = all.saturating_sub(1);
        if let Some(its) = each.get_mut(client) {
            *its = its.saturating_sub(1);
            if *its == 0 {
                each.remove(client);
            }
        }
    }
}

/// The resolver: UDP port 53 on this node's fips address. Answers clients
/// only — the operator's list, and members of an account that has bytes left
/// (the source of a packet on the mesh is its sender's fips address: fips
/// authenticates it, and the socket hears the mesh alone) — so this is not
/// an open resolver for the mesh. A query is not counted against an
/// account. Returns only if the socket fails.
fn serve_dns(state: Arc<State>, socket: UdpSocket, upstreams: Vec<SocketAddr>) -> io::Error {
    let socket = Arc::new(socket);
    let upstreams = Arc::new(upstreams);
    let in_flight: Arc<InFlight> = Arc::default();
    let mut buf = [0u8; DNS_BUFFER];
    loop {
        let (n, peer) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return e,
        };
        let IpAddr::V6(source) = peer.ip() else {
            continue;
        };
        let source = source.octets();
        let listed = state.clients().resolves_for(&source);
        // A response bit set is not a query: never answer an answer.
        if !listed || n < 12 || buf[2] & 0x80 != 0 {
            state.counters.dns_refused.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if !in_flight.enter(source) {
            state.counters.dns_failed.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let query = buf[..n].to_vec();
        let (state, socket, upstreams, in_flight) = (
            state.clone(),
            socket.clone(),
            upstreams.clone(),
            in_flight.clone(),
        );
        std::thread::spawn(move || {
            let reply = match dns_forward(&query, &upstreams) {
                Some(answer) if answer.len() <= DNS_MAX_REPLY => {
                    state.counters.dns_answered.fetch_add(1, Ordering::Relaxed);
                    Some(answer)
                }
                // Too large for one mesh packet: tell the client so.
                Some(_) => {
                    state.counters.dns_answered.fetch_add(1, Ordering::Relaxed);
                    dns_reply(&query, true, 0)
                }
                // No upstream answered: SERVFAIL now, not a timeout later.
                None => {
                    state.counters.dns_failed.fetch_add(1, Ordering::Relaxed);
                    dns_reply(&query, false, 2)
                }
            };
            if let Some(reply) = reply {
                let _ = socket.send_to(&reply, peer);
            }
            in_flight.leave(&source);
        });
    }
}

// ---- The control socket -----------------------------------------------------
//
// How accounts come to be: a Unix socket for whatever sells access. One
// command a line, words with spaces between them, and every answer ends in a
// line that begins `ok` or `err`. Every number is a total and never a
// difference, so a command sent again because its answer was lost changes
// nothing.
//
//   put <account> <granted> <used_in> <used_out> <address,…|-> [until]
//   grant <account> <granted>
//   until <account> <unix seconds|0>
//   members <account> <address,…|->
//   drop <account>
//   usage [account]
//   clients
//   check <address>
//   stat
//
// Whoever may connect decides who uses the exit and for how much; it cannot
// touch the operator's list, name a file, or run anything.

/// The longest line read.
const CONTROL_MAX_LINE: usize = 4096;
/// Connections served at once; one more is closed at once.
const CONTROL_CONNECTIONS: usize = 4;
/// How long a peer may be silent, and how long one line may take to arrive.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
/// The largest number taken. Far above any real count of bytes, and far
/// enough below the top of a u64 that adding real traffic to it cannot wrap.
const MAX_NUMBER: u64 = u64::MAX / 4;

#[derive(Debug, PartialEq)]
enum Command {
    Put {
        name: String,
        numbers: [u64; 3],
        members: Vec<[u8; 16]>,
        until: Option<u64>,
    },
    Grant {
        name: String,
        granted: u64,
    },
    Until {
        name: String,
        until: u64,
    },
    Members {
        name: String,
        members: Vec<[u8; 16]>,
    },
    Drop {
        name: String,
    },
    Usage {
        name: Option<String>,
    },
    Clients,
    Check {
        addr: [u8; 16],
    },
    Stat,
}

/// An account's name: 1 to 64 of `A-Z a-z 0-9 . _ -`.
fn account_name(word: &str) -> Result<String, String> {
    let fits = (1..=64).contains(&word.len())
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if fits {
        Ok(word.to_string())
    } else {
        Err("name".into())
    }
}

/// The latest end an account may have: the last second of the year 9999.
/// Far beyond any time that is sold, and well below a time written in
/// milliseconds or nanoseconds by mistake, which is refused for it.
const MAX_UNTIL: u64 = 253_402_300_799;

/// An account's end: Unix seconds up to [`MAX_UNTIL`], or 0 for none.
fn end(word: &str) -> Result<u64, String> {
    number(word)
        .ok()
        .filter(|until| *until <= MAX_UNTIL)
        .ok_or_else(|| "number".into())
}

/// A count of bytes: digits only, at most [`MAX_NUMBER`].
fn number(word: &str) -> Result<u64, String> {
    if word.is_empty() || word.len() > 20 || !word.bytes().all(|b| b.is_ascii_digit()) {
        return Err("number".into());
    }
    match word.parse::<u64>() {
        Ok(value) if value <= MAX_NUMBER => Ok(value),
        _ => Err("number".into()),
    }
}

/// A fips address.
fn address(word: &str) -> Result<[u8; 16], String> {
    match word.parse::<Ipv6Addr>() {
        Ok(addr) if addr.octets()[0] == 0xfd => Ok(addr.octets()),
        _ => Err("address".into()),
    }
}

/// An account's members: fips addresses with commas between them, or `-`
/// for none. No address twice, and no more than [`MAX_MEMBERS`].
fn member_list(word: &str) -> Result<Vec<[u8; 16]>, String> {
    let mut members = Vec::new();
    if word == "-" {
        return Ok(members);
    }
    for part in word.split(',') {
        let addr = address(part)?;
        if members.contains(&addr) {
            return Err("duplicate".into());
        }
        if members.len() >= MAX_MEMBERS {
            return Err("too-many-members".into());
        }
        members.push(addr);
    }
    Ok(members)
}

/// One line as a command. The bytes are a peer's: anything that is not
/// exactly a command is an error, and nothing here can panic on them.
fn parse_command(line: &[u8]) -> Result<Command, String> {
    let Ok(line) = std::str::from_utf8(line) else {
        return Err("syntax".into());
    };
    if !line.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return Err("syntax".into());
    }
    let words: Vec<&str> = line.split(' ').filter(|word| !word.is_empty()).collect();
    match words.as_slice() {
        ["put", name, granted, used_in, used_out, members, until @ ..] if until.len() <= 1 => {
            Ok(Command::Put {
                name: account_name(name)?,
                numbers: [number(granted)?, number(used_in)?, number(used_out)?],
                members: member_list(members)?,
                until: until.first().map(|until| end(until)).transpose()?,
            })
        }
        ["grant", name, granted] => Ok(Command::Grant {
            name: account_name(name)?,
            granted: number(granted)?,
        }),
        ["until", name, until] => Ok(Command::Until {
            name: account_name(name)?,
            until: end(until)?,
        }),
        ["members", name, members] => Ok(Command::Members {
            name: account_name(name)?,
            members: member_list(members)?,
        }),
        ["drop", name] => Ok(Command::Drop {
            name: account_name(name)?,
        }),
        ["usage"] => Ok(Command::Usage { name: None }),
        ["usage", name] => Ok(Command::Usage {
            name: Some(account_name(name)?),
        }),
        ["clients"] => Ok(Command::Clients),
        ["check", addr] => Ok(Command::Check {
            addr: address(addr)?,
        }),
        ["stat"] => Ok(Command::Stat),
        [] => Err("syntax".into()),
        [
            "put" | "grant" | "until" | "members" | "drop" | "usage" | "clients" | "check" | "stat",
            ..,
        ] => Err("arguments".into()),
        _ => Err("command".into()),
    }
}

/// How each member sits, for the answer to `put` and `members`.
fn seats_line(seats: &Seats) -> String {
    let mut line = String::from("ok");
    for (addr, seat) in seats {
        line.push_str(&format!(" {}={}", Ipv6Addr::from(*addr), seat.word()));
    }
    line.push('\n');
    line
}

/// Do what one line asks and give the answer, its last line beginning `ok`
/// or `err`. A line that is not a command changes nothing.
fn control_reply(state: &State, line: &[u8], now: Instant) -> String {
    let command = match parse_command(line) {
        Ok(command) => command,
        Err(reason) => return format!("err {reason}\n"),
    };
    let about_accounts = matches!(
        command,
        Command::Put { .. }
            | Command::Grant { .. }
            | Command::Until { .. }
            | Command::Members { .. }
            | Command::Drop { .. }
    );
    if about_accounts && !state.accounts {
        return "err no-accounts-here\n".into();
    }
    let done = match command {
        Command::Put {
            name,
            numbers,
            members,
            until,
        } => state
            .clients_mut()
            .put(&name, numbers, until, members, now)
            .map(|seats| seats_line(&seats)),
        Command::Until { name, until } => {
            if state.clients().until(&name, until) {
                Ok("ok\n".into())
            } else {
                Err("no-account".into())
            }
        }
        Command::Members { name, members } => state
            .clients_mut()
            .set_members(&name, members, now)
            .map(|seats| seats_line(&seats)),
        Command::Grant { name, granted } => {
            if state.clients().grant(&name, granted) {
                Ok("ok\n".into())
            } else {
                Err("no-account".into())
            }
        }
        Command::Drop { name } => {
            if state.clients_mut().drop_account(&name, now) {
                Ok("ok\n".into())
            } else {
                Err("no-account".into())
            }
        }
        Command::Usage { name } => {
            let lines = state.clients().usage(name.as_deref());
            if name.is_some() && lines.is_empty() {
                Err("no-account".into())
            } else {
                let mut reply: String = lines.iter().map(|line| format!("{line}\n")).collect();
                reply.push_str(&format!("ok {}\n", lines.len()));
                Ok(reply)
            }
        }
        Command::Clients => {
            let lines = state.clients().tallies();
            let mut reply: String = lines.iter().map(|line| format!("{line}\n")).collect();
            reply.push_str(&format!("ok {}\n", lines.len()));
            Ok(reply)
        }
        Command::Check { addr } => Ok(format!("ok {}\n", state.clients().check(&addr, now))),
        Command::Stat => Ok(format!(
            "ok epoch={} accounts={} resolver={} counts={}\n",
            state.epoch,
            state.clients().accounts.len(),
            u8::from(state.resolver.load(Ordering::Relaxed)),
            u8::from(state.clients().count_listed)
        )),
    };
    done.unwrap_or_else(|reason: String| format!("err {reason}\n"))
}

/// Listen at `path`, for root alone. A socket an earlier run left there is
/// replaced; anything else at that path is not this daemon's to remove.
fn control_listener(path: &str) -> io::Result<UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exists and is not a socket",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // The mode comes from the umask, so the socket is never there with a
    // wider one, not even for a moment.
    let before = unsafe { libc::umask(0o177) };
    let listener = UnixListener::bind(path);
    unsafe { libc::umask(before) };
    listener
}

/// The group a payment service runs in, which the control socket is opened
/// to when accounts are made over it: `install.sh` makes it, and the
/// service's unit puts the service in it.
const CONTROL_GROUP: &str = "fips-exit";

/// The id of group `name`, if there is one.
fn group_id(name: &str) -> Option<libc::gid_t> {
    let name = std::ffi::CString::new(name).ok()?;
    let mut group: libc::group = unsafe { std::mem::zeroed() };
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
    let mut found: *mut libc::group = std::ptr::null_mut();
    let status = unsafe {
        libc::getgrnam_r(
            name.as_ptr(),
            &mut group,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut found,
        )
    };
    (status == 0 && !found.is_null()).then_some(group.gr_gid)
}

/// Let the members of `group` connect to the socket at `path`: the socket
/// becomes the group's, readable and writable by it. Its directory is left
/// as it is. systemd made that one (`RuntimeDirectory=`), and puts it back
/// to the unit's owner, everything in it with it, whenever it starts one of
/// the unit's commands and finds the directory's owner changed: the
/// directory given to the group would take the socket back from it a moment
/// later. The unit makes the directory passable instead (0711); one that is
/// not is said. Without the group, or when the socket cannot be given to
/// it, the socket stays root's alone, which is said.
fn share_with_group(path: &str, group: &str) {
    let Some(gid) = group_id(group) else {
        eprintln!("fips-exitd: no group {group}: the control socket is root's alone");
        return;
    };
    let Ok(c_path) = std::ffi::CString::new(path) else {
        eprintln!("fips-exitd: {path}: not a path: the control socket is root's alone");
        return;
    };
    let shared = unsafe {
        libc::chown(c_path.as_ptr(), u32::MAX, gid) == 0 && libc::chmod(c_path.as_ptr(), 0o660) == 0
    };
    if !shared {
        let error = io::Error::last_os_error();
        // Whatever was done is undone: root's alone, as before.
        unsafe { libc::chmod(c_path.as_ptr(), 0o600) };
        eprintln!("fips-exitd: the control socket could not be given to group {group}: {error}");
        return;
    }
    eprintln!("fips-exitd: the control socket is open to group {group}");
    let directory = std::path::Path::new(path)
        .parent()
        .unwrap_or(std::path::Path::new("/"));
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata(directory) {
        Ok(meta) if meta.mode() & 0o001 != 0 || (meta.gid() == gid && meta.mode() & 0o010 != 0) => {
        }
        Ok(_) => eprintln!(
            "fips-exitd: but group {group} cannot pass {}: RuntimeDirectoryMode=0711 in fips-exit.service \
             (install.sh puts it there)",
            directory.display()
        ),
        Err(e) => eprintln!(
            "fips-exitd: {}: {e}: whether group {group} can pass it is not known",
            directory.display()
        ),
    }
}

enum Line {
    Read,
    TooLong,
    /// The peer closed, was silent for too long, or took too long over a line.
    Over,
}

/// Read one line into `line`, without its end: at most [`CONTROL_MAX_LINE`]
/// bytes, and all of it within [`CONTROL_TIMEOUT`] of its first byte. (The
/// wait for that first byte is the socket's own timeout, the same length.)
fn read_line(reader: &mut BufReader<&UnixStream>, line: &mut Vec<u8>) -> Line {
    line.clear();
    let mut deadline = None;
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Line::Over,
        };
        if available.is_empty() {
            return Line::Over;
        }
        let (take, ended) = match available.iter().position(|byte| *byte == b'\n') {
            Some(at) => (at, true),
            None => (available.len(), false),
        };
        if line.len() + take > CONTROL_MAX_LINE {
            return Line::TooLong;
        }
        line.extend_from_slice(&available[..take]);
        reader.consume(take + usize::from(ended));
        if ended {
            return Line::Read;
        }
        if Instant::now() >= *deadline.get_or_insert_with(|| Instant::now() + CONTROL_TIMEOUT) {
            return Line::Over;
        }
    }
}

/// One peer, until it closes or goes silent. A line that is not a command
/// gets an error and the next line is read; a line without an end within
/// the limit ends the session, since nothing after it can be told apart.
fn control_session(state: &State, stream: &UnixStream) {
    let _ = stream.set_read_timeout(Some(CONTROL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONTROL_TIMEOUT));
    let mut reader = BufReader::new(stream);
    let mut writer = stream;
    let mut line = Vec::new();
    loop {
        match read_line(&mut reader, &mut line) {
            Line::Read => {}
            Line::TooLong => {
                let _ = writer.write_all(b"err line\n");
                return;
            }
            Line::Over => return,
        }
        if writer
            .write_all(control_reply(state, &line, Instant::now()).as_bytes())
            .is_err()
        {
            return;
        }
    }
}

/// One of the [`CONTROL_CONNECTIONS`] places, given back when it is dropped.
struct Place(Arc<AtomicUsize>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The control socket: a thread for each peer, [`CONTROL_CONNECTIONS`] at
/// most. Never returns. A peer that cannot be taken (no descriptor left, no
/// memory) is said once and the next one is waited for: to stop listening
/// would leave the accounts as they are, with nothing left that could
/// change them or read them.
fn serve_control(state: Arc<State>, listener: UnixListener) -> ! {
    let open = Arc::new(AtomicUsize::new(0));
    let mut failing = false;
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => {
                failing = false;
                stream
            }
            Err(e) => {
                if !failing {
                    eprintln!("fips-exitd: control socket: {e}; trying again");
                }
                failing = true;
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        // Counted down when the session ends, however it ends.
        let place = Place(open.clone());
        if open.fetch_add(1, Ordering::Relaxed) >= CONTROL_CONNECTIONS {
            continue;
        }
        let state = state.clone();
        // A thread that cannot be started is that peer's loss, like a place
        // that is taken: the peer is closed and its place given back.
        let _ = std::thread::Builder::new().spawn(move || {
            let _place = place;
            control_session(&state, &stream);
        });
    }
}

struct Args {
    clients: String,
    mesh_if: String,
    tun: String,
    /// Where the control socket is; empty for none.
    control: String,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        clients: "/etc/fips-exit/clients".into(),
        mesh_if: "fips0".into(),
        tun: "fipsexit0".into(),
        control: String::new(),
    };
    let mut argv = std::env::args().skip(1);
    while let Some(flag) = argv.next() {
        let slot = match flag.as_str() {
            "--clients" => &mut args.clients,
            "--mesh-if" => &mut args.mesh_if,
            "--tun" => &mut args.tun,
            "--control" => &mut args.control,
            other => {
                return Err(format!(
                    "unknown argument {other}\n\
                     usage: fips-exitd [--clients FILE] [--mesh-if IF] [--tun NAME] [--control SOCKET]"
                ));
            }
        };
        *slot = argv.next().ok_or_else(|| format!("{flag} needs a value"))?;
    }
    Ok(args)
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let hangup = hold_hangup();
    // fips brings its interface up a moment after it starts.
    let local = (0..60)
        .find_map(|i| {
            if i > 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
            mesh_address(&args.mesh_if)
        })
        .ok_or_else(|| format!("{} has no fips address: is fips running?", args.mesh_if))?;

    let socket4 = raw_socket(PROTO_IPV4, &local, &args.mesh_if).map_err(|e| e.to_string())?;
    let socket6 = raw_socket(PROTO_IPV6, &local, &args.mesh_if).map_err(|e| e.to_string())?;
    // The sockets bound to the mesh interface, to be bound to it again when
    // fips makes it again (`follow_interface`): these two, and the
    // resolver's.
    let mut on_mesh = vec![
        socket4.try_clone().map_err(|e| e.to_string())?,
        socket6.try_clone().map_err(|e| e.to_string())?,
    ];
    let tun = open_tun(&args.tun).map_err(|e| e.to_string())?;
    // The networks this host is on: watched first, so that nothing changes
    // unseen between reading them and watching. Without them nobody is
    // carried: the daemon does not start.
    let changes =
        network_changes().map_err(|e| format!("cannot watch this host's networks: {e}"))?;
    let networks = local_networks(&args.tun).map_err(|e| format!("this host's networks: {e}"))?;

    // Whether the clients on the list are counted: only if the config says
    // so (CLIENT_COUNTS=on). Decided before the list is read, and for as
    // long as the daemon runs. A word that is neither on nor off is said,
    // and is off: `fips-exit up` refuses it, this is for a daemon started
    // by hand.
    let counts = std::env::var("CLIENT_COUNTS").ok();
    let count_listed = plain(counts.as_deref()) == "on";
    if !matches!(plain(counts.as_deref()), "" | "on" | "off") {
        eprintln!(
            "fips-exitd: CLIENT_COUNTS is neither on nor off: the clients on the list are NOT counted"
        );
    }
    // Whether accounts are made here: where access is sold, or where a
    // socket was asked for by name.
    let sells = plain(std::env::var("ACCESS").ok().as_deref()) == "paid";
    let mut clients = Clients {
        count_listed,
        ..Clients::default()
    };
    match std::fs::read_to_string(&args.clients) {
        Ok(text) => clients.set_list(parse_list(&text), Instant::now()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", args.clients)),
    }
    eprintln!(
        "fips-exitd: {} ⇄ {} as {}, {} client(s)",
        args.mesh_if,
        args.tun,
        Ipv6Addr::from(local),
        clients.len()
    );
    eprintln!("fips-exitd: no client reaches this host's networks: {networks}");
    let state = Arc::new(State {
        clients_path: args.clients,
        clients: RwLock::new(clients),
        counters: Counters::default(),
        epoch: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos() as u64),
        resolver: AtomicBool::new(false),
        accounts: sells || !args.control.is_empty(),
        networks: RwLock::new(networks),
    });
    {
        let (state, tun) = (state.clone(), args.tun.clone());
        std::thread::spawn(move || {
            let e = watch_networks(&state, changes.as_raw_fd(), &tun);
            eprintln!(
                "fips-exitd: this host's networks: {e}; stopping, as nobody could say where a client may go"
            );
            std::process::exit(1);
        });
    }

    for (socket, proto) in [
        (socket4.as_raw_fd(), PROTO_IPV4),
        (socket6.as_raw_fd(), PROTO_IPV6),
    ] {
        let (state, tun) = (state.clone(), tun.as_raw_fd());
        std::thread::spawn(move || {
            let e = from_mesh(&state, socket, proto, tun);
            eprintln!("fips-exitd: mesh socket (protocol {proto}): {e}");
            std::process::exit(1);
        });
    }
    // DNS for the clients. A resolver that cannot start is said loudly and is
    // not fatal: the tunnel works without it for anyone who brings their own.
    let resolv_conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    match dns_upstreams(std::env::var("DNS_UPSTREAMS").ok().as_deref(), &resolv_conf) {
        Ok(None) => eprintln!("fips-exitd: DNS_UPSTREAMS=off: no DNS for clients"),
        Err(e) => eprintln!("fips-exitd: NO DNS FOR CLIENTS: {e}"),
        Ok(Some(upstreams)) => {
            // On the fips address, and over the mesh only: a query that
            // came in by another interface is from no client fips vouched
            // for ([`bind_to_device`]).
            let listening =
                UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(local)), DNS_PORT))
                    .and_then(|socket| {
                        bind_to_device(socket.as_raw_fd(), &args.mesh_if)?;
                        Ok(socket)
                    });
            match listening {
                Ok(socket) => {
                    on_mesh.push(OwnedFd::from(
                        socket.try_clone().map_err(|e| e.to_string())?,
                    ));
                    let list: Vec<String> = upstreams.iter().map(|u| u.ip().to_string()).collect();
                    eprintln!(
                        "fips-exitd: DNS for clients on port {DNS_PORT}, forwarding to {}",
                        list.join(", ")
                    );
                    let state = state.clone();
                    state.resolver.store(true, Ordering::Relaxed);
                    std::thread::spawn(move || {
                        let e = serve_dns(state, socket, upstreams);
                        eprintln!("fips-exitd: DNS socket: {e}");
                        std::process::exit(1);
                    });
                }
                Err(e) => eprintln!(
                    "fips-exitd: NO DNS FOR CLIENTS: cannot listen on [{}]:{DNS_PORT}: {e}",
                    Ipv6Addr::from(local)
                ),
            }
        }
    }
    follow_interface(on_mesh, args.mesh_if.clone(), "fips-exitd").map_err(|e| e.to_string())?;
    // Accounts, for whatever sells access: with `--control`, or at the usual
    // place when the config says `ACCESS=paid`. With `CLIENT_COUNTS=on` the
    // socket is there for the counts, and takes no accounts unless one of
    // the other two holds. After the TUN, which a second
    // daemon could not have opened: the socket of a running one is never
    // replaced. And after the resolver, so that from the socket's first
    // answer `stat` says how it is. A socket that cannot be made is said
    // loudly and is not fatal: the clients on the operator's list are
    // carried without it, and nobody else is.
    let control = if !args.control.is_empty() {
        args.control.as_str()
    } else if sells || count_listed {
        // The counts of listed clients are read over the same socket.
        CONTROL_SOCKET
    } else {
        ""
    };
    if !control.is_empty() {
        let what = match (state.accounts, count_listed) {
            (true, true) => "accounts, and the counts of the clients on the list,",
            (true, false) => "accounts",
            (false, _) => "the counts of the clients on the list (no accounts: ACCESS is not paid)",
        };
        match control_listener(control) {
            Ok(listener) => {
                eprintln!("fips-exitd: {what} over {control}");
                // Accounts are made by a payment service that is not root.
                // The counts alone are root's to read. Only the socket at its
                // own place is given to the group, and not its directory,
                // which stays root's (0711, systemd's): a socket put anywhere
                // else (--control) stays root's.
                if state.accounts && control == CONTROL_SOCKET {
                    share_with_group(control, CONTROL_GROUP);
                }
                let state = state.clone();
                std::thread::spawn(move || serve_control(state, listener));
            }
            // The clients are counted all the same; the counts are in
            // nobody's reach until the daemon is started again with a socket.
            Err(e) => eprintln!(
                "fips-exitd: NO SOCKET FOR {}: {control}: {e}",
                what.to_uppercase()
            ),
        }
    }
    // The list, read again whenever a SIGHUP says so.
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
        // Once a minute, and only if something moved: a line for the journal.
        let state = state.clone();
        std::thread::spawn(move || {
            let mut last = (0, 0, 0, 0, 0, 0, 0, 0, 0);
            loop {
                std::thread::sleep(Duration::from_secs(60));
                // A member that waits for its inner IPv4 address has it
                // within a minute of its becoming free.
                if state.clients().waiting {
                    state.clients_mut().seat_all(Instant::now());
                }
                let c = &state.counters;
                let now = (
                    c.to_internet.load(Ordering::Relaxed),
                    c.to_clients.load(Ordering::Relaxed),
                    c.refused.load(Ordering::Relaxed),
                    c.to_host.load(Ordering::Relaxed),
                    c.exhausted.load(Ordering::Relaxed),
                    c.unrouted.load(Ordering::Relaxed),
                    c.dns_answered.load(Ordering::Relaxed),
                    c.dns_refused.load(Ordering::Relaxed),
                    c.dns_failed.load(Ordering::Relaxed),
                );
                if now != last {
                    eprintln!(
                        "fips-exitd: packets to internet {}, to clients {}, refused {}, to this host's networks {}, \
                         out of bytes or time {}, unrouted {}; DNS answered {}, refused {}, failed {}",
                        now.0, now.1, now.2, now.3, now.4, now.5, now.6, now.7, now.8
                    );
                    last = now;
                }
            }
        });
    }
    let e = from_tun(
        &state,
        tun.as_raw_fd(),
        socket4.as_raw_fd(),
        socket6.as_raw_fd(),
    );
    Err(format!("TUN: {e}"))
}

fn main() {
    // What is installed, for whatever installs and updates the exit (fips-ui, a
    // shell): Cargo.toml's version, which a release's tag has to match
    // (release.yml). The payment service's crates keep versions of their own.
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("fips-exitd {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if let Err(e) = run() {
        eprintln!("fips-exitd: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "fd11:2233:4455:6677::1";
    const B: &str = "fd99:8877:6655:4433::2";

    fn addr(text: &str) -> [u8; 16] {
        text.parse::<Ipv6Addr>().unwrap().octets()
    }

    fn clients() -> Clients {
        Clients::parse(&format!(
            "# clients\n{A} alice-phone\n\n{B}   # bob\nnot-an-address x\n2001:db8::1\n"
        ))
    }

    fn v4(src: [u8; 4], dst: [u8; 4], len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p
    }

    fn v6(src: [u8; 16], dst: [u8; 16], len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
        p[8..24].copy_from_slice(&src);
        p[24..40].copy_from_slice(&dst);
        p
    }

    /// A route as the kernel tells it over netlink (`RTM_NEWROUTE`), with
    /// its destination, interface and, if it has one, gateway.
    fn route(
        to: &str,
        len: u8,
        protocol: u8,
        route_type: u8,
        oif: u32,
        via: Option<&str>,
    ) -> Vec<u8> {
        let bytes = |a: &str| match a.parse::<IpAddr>().unwrap() {
            IpAddr::V4(a) => (libc::AF_INET as u8, a.octets().to_vec()),
            IpAddr::V6(a) => (libc::AF_INET6 as u8, a.octets().to_vec()),
        };
        let (family, dst) = bytes(to);
        let mut attrs = Vec::new();
        let mut attr = |kind: u16, data: &[u8]| {
            attrs.extend_from_slice(&(4 + data.len() as u16).to_ne_bytes());
            attrs.extend_from_slice(&kind.to_ne_bytes());
            attrs.extend_from_slice(data);
            attrs.resize((attrs.len() + 3) & !3, 0);
        };
        attr(15, &254u32.to_ne_bytes()); // RTA_TABLE, which is no matter
        if len > 0 {
            attr(RTA_DST, &dst);
        }
        attr(RTA_OIF, &oif.to_ne_bytes());
        if let Some(via) = via {
            attr(RTA_GATEWAY, &bytes(via).1);
        }
        let mut m = Vec::new();
        m.extend_from_slice(&((16 + 12 + attrs.len()) as u32).to_ne_bytes());
        m.extend_from_slice(&libc::RTM_NEWROUTE.to_ne_bytes());
        m.extend_from_slice(&(libc::NLM_F_MULTI as u16).to_ne_bytes());
        m.extend_from_slice(&[0; 8]);
        m.extend_from_slice(&[family, len, 0, 0, 254, protocol, 0, route_type, 0, 0, 0, 0]);
        m.extend_from_slice(&attrs);
        m
    }

    fn done() -> Vec<u8> {
        let mut m = 20u32.to_ne_bytes().to_vec();
        m.extend_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
        m.extend_from_slice(&[0; 14]);
        m
    }

    #[test]
    fn the_hosts_networks_are_the_routes_of_its_links() {
        const KERNEL: u8 = RTPROT_KERNEL;
        const RA: u8 = RTPROT_RA;
        const BOOT: u8 = 3; // `ip route add`, as wg-quick and OpenVPN do
        const STATIC: u8 = 4;
        const UNICAST: u8 = libc::RTN_UNICAST;
        let (wan, vpn, tun) = (2, 3, 7);
        let mut dump = Vec::new();
        // On the links: an address's network, by the kernel, and a prefix
        // the router announced, of either family.
        dump.extend(route("5.6.7.0", 24, KERNEL, UNICAST, wan, None));
        dump.extend(route("2a02:8100:1::", 64, KERNEL, UNICAST, wan, None));
        dump.extend(route("2a02:8100:3::", 64, RA, UNICAST, wan, None));
        // Not: a default, a route by a gateway, the kernel's own local and
        // broadcast routes, one out of the daemon's TUN.
        dump.extend(route("0.0.0.0", 0, BOOT, UNICAST, wan, Some("8.8.8.2")));
        dump.extend(route("::", 0, RA, UNICAST, wan, Some("fe80::1")));
        dump.extend(route("10.9.0.0", 16, BOOT, UNICAST, wan, Some("5.6.7.9")));
        dump.extend(route("2001:db9::", 32, RA, UNICAST, wan, Some("fe80::1")));
        dump.extend(route("5.6.7.1", 32, KERNEL, libc::RTN_LOCAL, wan, None));
        dump.extend(route(
            "5.6.7.255",
            32,
            KERNEL,
            libc::RTN_BROADCAST,
            wan,
            None,
        ));
        dump.extend(route("100.64.0.0", 10, KERNEL, UNICAST, tun, None));
        // Nor a VPN's split default, out of its interface without a
        // gateway: wg-quick's and OpenVPN's.
        for (to, len) in [
            ("0.0.0.0", 1),
            ("128.0.0.0", 1),
            ("::", 1),
            ("8000::", 1),
            ("::", 3),
            ("2000::", 4),
        ] {
            dump.extend(route(to, len, BOOT, UNICAST, vpn, None));
        }
        dump.extend(route("192.0.2.0", 24, STATIC, UNICAST, wan, None));
        let mut networks = Networks::default();
        // In two datagrams, as a dump comes.
        let half = route("5.6.7.0", 24, KERNEL, UNICAST, wan, None).len();
        assert!(!on_link(&dump[..half], tun, &mut networks).unwrap());
        assert!(on_link(&[&dump[half..], &done()[..]].concat(), tun, &mut networks).unwrap());
        assert_eq!(
            networks.and_sites().tidy().to_string(),
            "5.6.7.0/24, 2a02:8100:1::/56, 2a02:8100:3::/56"
        );
        // What the kernel would not send stops the daemon, rather than
        // leaving a network out.
        let mut cut = route("5.6.7.0", 24, KERNEL, UNICAST, wan, None);
        assert!(on_link(&cut[..cut.len() - 1], tun, &mut Networks::default()).is_err());
        cut[16 + 12] = 200; // an attribute longer than the message
        assert!(on_link(&cut, tun, &mut Networks::default()).is_err());
        let mut error = done();
        error[4..6].copy_from_slice(&(libc::NLMSG_ERROR as u16).to_ne_bytes());
        error[16..20].copy_from_slice(&(-libc::EPERM).to_ne_bytes());
        assert!(on_link(&error, tun, &mut Networks::default()).is_err());
    }

    #[test]
    fn no_client_goes_to_a_network_of_the_hosts() {
        let mut networks = Networks::default();
        networks.add_v4(u32::from_be_bytes([5, 6, 7, 1]), 24);
        networks.add_v4(u32::from_be_bytes([5, 6, 7, 1]), 32);
        networks.add_v4(u32::from_be_bytes([8, 8, 8, 1]), 32);
        networks.add_v6(u128::from_be_bytes(addr("2a02:8100:1::1")), 64);
        networks.add_v6(u128::from_be_bytes(addr("2a02:8100:1::1")), 128);
        networks.add_v6(u128::from_be_bytes(addr("2a02:8100:1::")), 64);
        let networks = networks.tidy();
        // Each once, and none that another holds.
        assert_eq!(
            networks.to_string(),
            "5.6.7.0/24, 8.8.8.1/32, 2a02:8100:1::/64"
        );
        let me = addr(A);
        for (to, held) in [
            ([5, 6, 7, 50], true),
            ([8, 8, 8, 1], true),
            ([8, 8, 8, 2], false),
            ([5, 6, 8, 1], false),
        ] {
            assert_eq!(
                networks.holds(&v4([100, 81, 34, 51], to, 40)),
                held,
                "{to:?}"
            );
        }
        for (to, held) in [
            ("2a02:8100:1::50", true),
            ("2a02:8100:1:1::50", false),
            ("2001:4860::1", false),
        ] {
            assert_eq!(networks.holds(&v6(me, addr(to), 60)), held, "{to}");
        }
        // A global network's site: the router's other networks, the guest
        // Wi-Fi's, the cameras'. Not the next site, nor around a network
        // that is not global (unique-local, link-local), nor around an
        // address alone, nor in IPv4.
        let mut networks = Networks {
            v4: networks.v4.clone(),
            v6: vec![],
        };
        networks.add_v6(u128::from_be_bytes(addr("2a02:8100:1::1")), 64);
        networks.add_v6(u128::from_be_bytes(addr("fd12:3456:789a::1")), 64);
        networks.add_v6(u128::from_be_bytes(addr("fe80::1")), 64);
        networks.add_v6(u128::from_be_bytes(addr("2001:4860:1::1")), 128);
        let networks = networks.and_sites().tidy();
        assert_eq!(
            networks.to_string(),
            "5.6.7.0/24, 8.8.8.1/32, 2a02:8100:1::/56, fd12:3456:789a::/64, fe80::/64, 2001:4860:1::1/128"
        );
        for (to, held) in [
            ("2a02:8100:1:1::50", true),
            ("2a02:8100:1:ff::50", true),
            ("2a02:8100:1:100::50", false),
            ("fd12:3456:789a:1::50", false),
            ("2001:4860:1::1", true),
            ("2001:4860:1::2", false),
        ] {
            assert_eq!(networks.holds(&v6(me, addr(to), 60)), held, "{to}");
        }
        // Nothing to look at is not let through.
        assert!(networks.holds(&[]));
        assert!(networks.holds(&[0x45; 19]));
        assert!(networks.holds(&[0x60; 39]));
        // With none, everything passes that has a destination.
        assert!(!Networks::default().holds(&v4([100, 81, 34, 51], [5, 6, 7, 50], 40)));
    }

    #[test]
    fn the_list_takes_fips_addresses_and_skips_the_rest() {
        let c = clients();
        assert_eq!(c.len(), 2);
        assert_eq!(c.by_v4.get(&[100, 0x51, 0x22, 0x33]), Some(&addr(A)));
        // The same list as it is read at a reload.
        assert_eq!(
            parse_list(&format!("{A}\n{A} again\nnot-an-address\n")),
            vec![addr(A)]
        );
    }

    /// The same vectors as fips2go's `exit::tests` and its exit container's
    /// `test_exitctl.py`: all three derive one address for one client.
    #[test]
    fn the_inner_address_follows_the_shared_formula() {
        let inner = |b1, b2, b3| {
            let mut a = [0u8; 16];
            a[0] = 0xfd;
            a[1..4].copy_from_slice(&[b1, b2, b3]);
            inner_ipv4(&a)
        };
        assert_eq!(inner(0xab, 0xcd, 0xef), [100, 107, 205, 239]);
        assert_eq!(inner(0xff, 0xff, 0xff), [100, 127, 255, 255]);
        assert_eq!(inner(0, 0, 0), [100, 64, 0, 0]);
    }

    /// Two addresses that differ only above the 22 bits derive one inner
    /// address. The first on the list keeps it; the second is not a client.
    #[test]
    fn a_second_client_with_the_same_inner_address_is_skipped() {
        let c = Clients::parse("fd11:2233::1 first\nfd51:2233::2 second\n");
        assert_eq!(c.len(), 1);
        let first: [u8; 16] = "fd11:2233::1".parse::<Ipv6Addr>().unwrap().octets();
        let second: [u8; 16] = "fd51:2233::2".parse::<Ipv6Addr>().unwrap().octets();
        assert_eq!(inner_ipv4(&first), inner_ipv4(&second));
        assert_eq!(c.by_v4.get(&inner_ipv4(&first)), Some(&first));
        assert!(!c.by_v6.contains_key(&second));
        // The same line twice is one client, not a clash.
        assert_eq!(Clients::parse("fd11:2233::1\nfd11:2233::1\n").len(), 1);
    }

    #[test]
    fn a_client_sends_only_as_itself() {
        let c = clients();
        let (a, b) = (addr(A), addr(B));
        let internet4 = [1, 1, 1, 1];
        let internet6 = [0x20; 16];
        // Its own addresses, the family the outer header names.
        assert!(
            c.admits(PROTO_IPV4, &a, &v4(inner_ipv4(&a), internet4, 60))
                .carried()
                .is_some()
        );
        assert!(
            c.admits(PROTO_IPV6, &a, &v6(a, internet6, 60))
                .carried()
                .is_some()
        );
        // Another client's address, in either family.
        assert!(
            c.admits(PROTO_IPV4, &a, &v4(inner_ipv4(&b), internet4, 60))
                .carried()
                .is_none()
        );
        assert!(
            c.admits(PROTO_IPV6, &a, &v6(b, internet6, 60))
                .carried()
                .is_none()
        );
        // An address that is nobody's.
        assert!(
            c.admits(PROTO_IPV4, &a, &v4([192, 168, 1, 5], internet4, 60))
                .carried()
                .is_none()
        );
        // The wrong family for the next-header, and a length that lies.
        assert!(
            c.admits(PROTO_IPV6, &a, &v4(inner_ipv4(&a), internet4, 60))
                .carried()
                .is_none()
        );
        assert!(
            c.admits(PROTO_IPV4, &a, &v6(a, internet6, 60))
                .carried()
                .is_none()
        );
        let mut short = v4(inner_ipv4(&a), internet4, 60);
        short.truncate(40);
        assert!(c.admits(PROTO_IPV4, &a, &short).carried().is_none());
        // A node that is not a client, even with a plausible packet.
        let stranger = addr("fd77::7");
        assert!(
            c.admits(
                PROTO_IPV4,
                &stranger,
                &v4(inner_ipv4(&stranger), internet4, 60)
            )
            .carried()
            .is_none()
        );
        assert!(
            c.admits(PROTO_IPV6, &stranger, &v6(stranger, internet6, 60))
                .carried()
                .is_none()
        );
    }

    #[test]
    fn a_reply_goes_to_the_client_its_destination_belongs_to() {
        let c = clients();
        let (a, b) = (addr(A), addr(B));
        assert_eq!(
            c.route(&v4([1, 1, 1, 1], inner_ipv4(&b), 60)).carried(),
            Some((PROTO_IPV4, b))
        );
        assert_eq!(
            c.route(&v6([0x20; 16], a, 60)).carried(),
            Some((PROTO_IPV6, a))
        );
        // Nobody's address, too short, not IP.
        assert_eq!(
            c.route(&v4([1, 1, 1, 1], [100, 64, 9, 9], 60)).carried(),
            None
        );
        assert_eq!(
            c.route(&v6([0x20; 16], addr("fd77::7"), 60)).carried(),
            None
        );
        assert_eq!(c.route(&[0x45; 10]).carried(), None);
        assert_eq!(c.route(&[]).carried(), None);
    }

    // ---- accounts ---------------------------------------------------------------

    const C: &str = "fd55:aaaa:bbbb:cccc::3";
    const D: &str = "fd66:1234:5678:9abc::4";

    fn at(clients: &mut Clients, line: &str, now: Instant) -> String {
        let state = State {
            clients_path: String::new(),
            clients: RwLock::new(std::mem::take(clients)),
            counters: Counters::default(),
            epoch: 7,
            resolver: AtomicBool::new(true),
            accounts: true,
            networks: RwLock::default(),
        };
        let reply = control_reply(&state, line.as_bytes(), now);
        *clients = std::mem::take(&mut *state.clients_mut());
        reply
    }

    fn ctl(clients: &mut Clients, line: &str) -> String {
        at(clients, line, Instant::now())
    }

    /// Carry a packet as the daemon's loops do: ask, and count it if carried.
    fn send(c: &Clients, from: [u8; 16], len: usize) -> bool {
        match c.admits(PROTO_IPV6, &from, &v6(from, [0x20; 16], len)) {
            Verdict::Carry((), payer) => {
                if let Some(counted) = payer {
                    counted.count(true, len);
                }
                true
            }
            _ => false,
        }
    }

    fn reply_to(c: &Clients, to: [u8; 16], len: usize) -> bool {
        match c.route(&v6([0x20; 16], to, len)) {
            Verdict::Carry(_, payer) => {
                if let Some(counted) = payer {
                    counted.count(false, len);
                }
                true
            }
            _ => false,
        }
    }

    #[test]
    fn a_member_is_carried_while_its_account_has_bytes() {
        let mut c = clients();
        let m = addr(C);
        // Not a client at all.
        assert!(!send(&c, m, 100));
        // A member of an account with nothing granted: known, and not carried.
        assert_eq!(
            ctl(&mut c, &format!("put pkg 0 0 0 {C}")),
            format!("ok {C}=v4\n")
        );
        assert!(matches!(
            c.admits(PROTO_IPV6, &m, &v6(m, [0x20; 16], 100)),
            Verdict::Exhausted
        ));
        assert!(matches!(
            c.route(&v6([0x20; 16], m, 100)),
            Verdict::Exhausted
        ));
        assert!(!c.resolves_for(&m), "no names for an account without bytes");
        // Granted 250 bytes: 100 out, 100 back, and the packet that crosses
        // the line is the last one carried, in either direction.
        assert_eq!(ctl(&mut c, "grant pkg 250"), "ok\n");
        assert!(c.resolves_for(&m));
        assert!(send(&c, m, 100));
        assert!(reply_to(&c, m, 100));
        assert!(
            send(&c, m, 100),
            "200 of 250 used: the next packet is carried"
        );
        assert!(!send(&c, m, 100), "300 of 250 used");
        assert!(!reply_to(&c, m, 100));
        assert!(!c.resolves_for(&m));
        assert_eq!(
            ctl(&mut c, "usage pkg"),
            "account pkg 250 200 100 0\nok 1\n"
        );
        // More is granted: it is carried again, from where it stood.
        assert_eq!(ctl(&mut c, "grant pkg 1000"), "ok\n");
        assert!(send(&c, m, 100));
        assert_eq!(ctl(&mut c, "usage"), "account pkg 1000 300 100 0\nok 1\n");
        // IPv4 too, from its own derived address.
        assert!(
            c.admits(PROTO_IPV4, &m, &v4(inner_ipv4(&m), [1, 1, 1, 1], 60))
                .carried()
                .is_some()
        );
        assert_eq!(
            c.route(&v4([1, 1, 1, 1], inner_ipv4(&m), 60)).carried(),
            Some((PROTO_IPV4, m))
        );
        // A client on the operator's list is carried and never counted.
        assert!(send(&c, addr(A), 1280));
        assert_eq!(ctl(&mut c, "usage"), "account pkg 1000 300 100 0\nok 1\n");
    }

    #[test]
    fn members_of_one_account_share_its_bytes() {
        let mut c = Clients::default();
        assert_eq!(
            ctl(&mut c, &format!("put shared 300 0 0 {C},{D}")),
            format!("ok {C}=v4 {D}=v4\n")
        );
        assert!(send(&c, addr(C), 200));
        assert!(send(&c, addr(D), 200), "200 of 300 used: carried");
        assert!(!send(&c, addr(C), 60), "what one used the other has not");
        assert!(!send(&c, addr(D), 60));
        // An address is in one account.
        assert_eq!(
            ctl(&mut c, &format!("put other 100 0 0 {D}")),
            format!("err elsewhere {D}\n")
        );
        assert_eq!(
            ctl(&mut c, "usage other"),
            "err no-account\n",
            "a refused put makes nothing"
        );
        // Taken out of the first, it can join the second, and is carried on that one's bytes.
        assert_eq!(
            ctl(&mut c, &format!("members shared {C}")),
            format!("ok {C}=v4\n")
        );
        assert_eq!(
            ctl(&mut c, &format!("put other 100 0 0 {D}")),
            format!("ok {D}=v4\n")
        );
        assert!(send(&c, addr(D), 60));
        assert!(!send(&c, addr(C), 60));
        // Dropped: its member is nobody.
        assert_eq!(ctl(&mut c, "drop other"), "ok\n");
        assert!(matches!(
            c.admits(PROTO_IPV6, &addr(D), &v6(addr(D), [0x20; 16], 60)),
            Verdict::Refused
        ));
        assert_eq!(ctl(&mut c, "drop other"), "err no-account\n");
    }

    /// Every number is a total. A command that arrives again, or after a
    /// later one, takes nothing back and gives nothing twice.
    #[test]
    fn a_command_sent_twice_changes_nothing() {
        let mut c = Clients::default();
        let put = format!("put pkg 1000 400 100 {C}");
        assert_eq!(ctl(&mut c, &put), format!("ok {C}=v4\n"));
        assert!(send(&c, addr(C), 50));
        assert_eq!(ctl(&mut c, "usage"), "account pkg 1000 450 100 0\nok 1\n");
        // The same put again, and an older grant: the counts stay.
        assert_eq!(ctl(&mut c, &put), format!("ok {C}=v4\n"));
        assert_eq!(ctl(&mut c, "grant pkg 500"), "ok\n");
        assert_eq!(ctl(&mut c, "grant pkg 1000"), "ok\n");
        assert_eq!(ctl(&mut c, "usage"), "account pkg 1000 450 100 0\nok 1\n");
        assert_eq!(ctl(&mut c, "grant nobody 5"), "err no-account\n");
    }

    /// An account may have an end: from that second on its members are not
    /// carried, whatever is left of its bytes.
    #[test]
    fn an_account_ends_at_its_time() {
        let mut c = Clients::default();
        let m = addr(C);
        let (past, future) = (unix_now() - 1, unix_now() + 3600);
        assert_eq!(
            ctl(&mut c, &format!("put pkg 1000 0 0 {C}")),
            format!("ok {C}=v4\n")
        );
        assert!(send(&c, m, 100), "no end");
        assert_eq!(ctl(&mut c, &format!("until pkg {future}")), "ok\n");
        assert!(
            send(&c, m, 100) && reply_to(&c, m, 100) && c.resolves_for(&m),
            "before its end"
        );
        assert_eq!(
            ctl(&mut c, "usage"),
            format!("account pkg 1000 200 100 {future}\nok 1\n")
        );
        // Over: not for packets either way, and not for names. Its bytes are as they were.
        assert_eq!(ctl(&mut c, &format!("until pkg {past}")), "ok\n");
        assert!(matches!(
            c.admits(PROTO_IPV6, &m, &v6(m, [0x20; 16], 100)),
            Verdict::Exhausted
        ));
        assert!(matches!(
            c.route(&v6([0x20; 16], m, 100)),
            Verdict::Exhausted
        ));
        assert!(!c.resolves_for(&m));
        assert_eq!(
            ctl(&mut c, "usage"),
            format!("account pkg 1000 200 100 {past}\nok 1\n")
        );
        // At the second it ends, it has ended.
        let now = unix_now();
        assert_eq!(ctl(&mut c, &format!("until pkg {now}")), "ok\n");
        assert!(!send(&c, m, 100));
        // More bytes do not give it more time; a later end does, and so does none.
        assert_eq!(ctl(&mut c, "grant pkg 100000"), "ok\n");
        assert!(!send(&c, m, 100));
        assert_eq!(ctl(&mut c, &format!("until pkg {future}")), "ok\n");
        assert!(send(&c, m, 100));
        assert_eq!(ctl(&mut c, &format!("until pkg {past}")), "ok\n");
        assert_eq!(ctl(&mut c, "until pkg 0"), "ok\n");
        assert!(send(&c, m, 100));
        assert_eq!(ctl(&mut c, "until nobody 0"), "err no-account\n");
        // Put with its end, as after the daemon started again: an account
        // whose time is over is not carried for a moment in between, and a
        // put without an end leaves the end as it is.
        let mut c = Clients::default();
        assert_eq!(
            ctl(&mut c, &format!("put pkg 1000 0 0 {C} {past}")),
            format!("ok {C}=v4\n")
        );
        assert!(!send(&c, m, 100));
        assert_eq!(
            ctl(&mut c, &format!("put pkg 1000 0 0 {C}")),
            format!("ok {C}=v4\n")
        );
        assert!(!send(&c, m, 100));
        assert_eq!(
            ctl(&mut c, &format!("put pkg 1000 0 0 {C} {future}")),
            format!("ok {C}=v4\n")
        );
        assert!(send(&c, m, 100));
        // On an account that is there, a put takes nothing back: the one
        // that made it, arriving again after the end was extended, does not
        // cut the extension off; nor does it take an end away, or give one
        // to an account that has none.
        let end_of = |c: &mut Clients| {
            let usage = ctl(c, "usage pkg");
            usage
                .lines()
                .next()
                .unwrap()
                .rsplit(' ')
                .next()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            ctl(&mut c, &format!("put pkg 1000 0 0 {C} {past}")),
            format!("ok {C}=v4\n")
        );
        assert_eq!(
            end_of(&mut c),
            future.to_string(),
            "an earlier end in a put"
        );
        assert_eq!(
            ctl(&mut c, &format!("put pkg 1000 0 0 {C} 0")),
            format!("ok {C}=v4\n")
        );
        assert_eq!(end_of(&mut c), future.to_string(), "no end in a put");
        assert_eq!(
            ctl(&mut c, &format!("put pkg 1000 0 0 {C} {}", future + 60)),
            format!("ok {C}=v4\n")
        );
        assert_eq!(
            end_of(&mut c),
            (future + 60).to_string(),
            "a later end in a put"
        );
        assert_eq!(ctl(&mut c, "until pkg 0"), "ok\n");
        assert_eq!(
            ctl(&mut c, &format!("put pkg 1000 0 0 {C} {past}")),
            format!("ok {C}=v4\n")
        );
        assert_eq!(
            end_of(&mut c),
            "0",
            "an end in a put for an account that has none"
        );
        assert!(send(&c, m, 100));
        assert_eq!(ctl(&mut c, &format!("until pkg {future}")), "ok\n");
        // A member on the operator's list is not the account's concern.
        c.set_list(vec![m], Instant::now());
        assert_eq!(ctl(&mut c, &format!("until pkg {past}")), "ok\n");
        assert!(send(&c, m, 100));
    }

    /// The clients on the operator's list are counted only when the
    /// operator asked for it, and a client's count ends with its place on
    /// the list.
    #[test]
    fn listed_clients_are_counted_only_when_asked() {
        let (a, b) = (addr(A), addr(B));
        // Not asked: carried, and nothing is kept.
        let mut c = clients();
        assert!(send(&c, a, 100) && reply_to(&c, a, 300));
        assert!(matches!(
            c.admits(PROTO_IPV6, &a, &v6(a, [0x20; 16], 60)),
            Verdict::Carry((), None)
        ));
        assert_eq!(ctl(&mut c, "clients"), "ok 0\n");
        assert!(ctl(&mut c, "stat").ends_with(" counts=0\n"));
        // Asked: bytes each way, per client, in the order of their addresses.
        let mut c = Clients {
            count_listed: true,
            ..Clients::default()
        };
        c.set_list(parse_list(&format!("{B}\n{A}\n")), Instant::now());
        assert!(ctl(&mut c, "stat").ends_with(" counts=1\n"));
        assert_eq!(
            ctl(&mut c, "clients"),
            format!("client {A} 0 0\nclient {B} 0 0\nok 2\n")
        );
        assert!(send(&c, a, 100) && send(&c, a, 60) && reply_to(&c, a, 300) && send(&c, b, 40));
        assert_eq!(
            ctl(&mut c, "clients"),
            format!("client {A} 160 300\nclient {B} 40 0\nok 2\n")
        );
        // The list is read again: who stays keeps its count, who is new
        // starts one, and who is gone leaves nothing, also when it comes back.
        c.set_list(parse_list(&format!("{A}\n{C}\n")), Instant::now());
        assert_eq!(
            ctl(&mut c, "clients"),
            format!("client {A} 160 300\nclient {C} 0 0\nok 2\n")
        );
        c.set_list(parse_list(&format!("{A}\n{B}\n")), Instant::now());
        assert_eq!(
            ctl(&mut c, "clients"),
            format!("client {A} 160 300\nclient {B} 0 0\nok 2\n")
        );
        // A listed client that is a member too is counted as a client, and
        // its account not at all; a member is no client here.
        assert_eq!(
            ctl(&mut c, &format!("put pkg 1000 0 0 {A},{D}")),
            format!("ok {A}=static {D}=v4\n")
        );
        assert!(send(&c, a, 40) && send(&c, addr(D), 70));
        assert_eq!(
            ctl(&mut c, "clients"),
            format!("client {A} 200 300\nclient {B} 0 0\nok 2\n")
        );
        assert_eq!(ctl(&mut c, "usage"), "account pkg 1000 70 0 0\nok 1\n");
    }

    /// A socket that is open only for the counts takes no accounts: an exit
    /// that sells nothing carries nobody for one.
    #[test]
    fn no_accounts_where_nothing_is_sold() {
        let state = State {
            clients_path: String::new(),
            clients: RwLock::new(Clients {
                count_listed: true,
                ..Clients::default()
            }),
            counters: Counters::default(),
            epoch: 1,
            resolver: AtomicBool::new(true),
            accounts: false,
            networks: RwLock::default(),
        };
        let say = |line: &str| control_reply(&state, line.as_bytes(), Instant::now());
        for line in [
            format!("put pkg 1000 0 0 {C}"),
            "grant pkg 5".into(),
            "until pkg 0".into(),
            format!("members pkg {C}"),
            "drop pkg".into(),
        ] {
            assert_eq!(say(&line), "err no-accounts-here\n", "{line}");
        }
        assert_eq!(say("usage"), "ok 0\n");
        assert_eq!(say("clients"), "ok 0\n");
        assert_eq!(say(&format!("check {C}")), "ok free v4\n");
        assert_eq!(say("stat"), "ok epoch=1 accounts=0 resolver=1 counts=1\n");
        assert_eq!(
            say("nonsense"),
            "err command\n",
            "what is no command is still said to be none"
        );
        assert!(!state.clients().resolves_for(&addr(C)));
    }

    #[test]
    fn the_operators_list_wins_over_a_member() {
        let mut c = clients();
        // A is on the list: as a member it is carried as before, and not counted.
        assert_eq!(
            ctl(&mut c, &format!("put pkg 0 0 0 {A},{C}")),
            format!("ok {A}=static {C}=v4\n")
        );
        assert!(send(&c, addr(A), 100));
        assert!(!send(&c, addr(C), 100));
        assert_eq!(ctl(&mut c, "usage"), "account pkg 0 0 0 0\nok 1\n");
        assert_eq!(ctl(&mut c, &format!("check {A}")), "ok static\n");
        // The list is read again without A, and with a new client that has
        // C's inner IPv4 address. The account is still there; A is now only
        // a member; the new client takes the IPv4 address from C.
        let rival = "fd95:aaaa::9";
        assert_eq!(inner_ipv4(&addr(rival)), inner_ipv4(&addr(C)));
        c.set_list(parse_list(&format!("{B}\n{rival}\n")), Instant::now());
        assert_eq!(c.len(), 2);
        assert!(
            !send(&c, addr(A), 100),
            "a member now, of an account without bytes"
        );
        assert_eq!(ctl(&mut c, "grant pkg 10000"), "ok\n");
        assert!(send(&c, addr(A), 100));
        assert_eq!(ctl(&mut c, &format!("check {C}")), "ok member pkg no4\n");
        assert_eq!(
            c.route(&v4([1, 1, 1, 1], inner_ipv4(&addr(C)), 60))
                .carried(),
            Some((PROTO_IPV4, addr(rival)))
        );
        assert_eq!(ctl(&mut c, "usage"), "account pkg 10000 100 0 0\nok 1\n");
    }

    /// Two addresses that derive one inner IPv4 address: the first keeps it,
    /// and the second, admitted for IPv6 only, cannot send as the first.
    #[test]
    fn a_member_without_its_ipv4_address_cannot_send_as_its_holder() {
        let mut c = Clients::default();
        let (first, second) = (addr(C), addr("fd95:aaaa::9"));
        assert_eq!(inner_ipv4(&first), inner_ipv4(&second));
        assert_eq!(ctl(&mut c, &format!("check {C}")), "ok free v4\n");
        assert_eq!(
            ctl(&mut c, &format!("put one 10000 0 0 {C}")),
            format!("ok {C}=v4\n")
        );
        assert_eq!(ctl(&mut c, "check fd95:aaaa::9"), "ok free no4\n");
        assert_eq!(
            ctl(&mut c, "put two 10000 0 0 fd95:aaaa::9"),
            "ok fd95:aaaa::9=no4\n"
        );
        // IPv6 for both, each as itself.
        assert!(send(&c, first, 60));
        assert!(send(&c, second, 60));
        // IPv4 from the address both derive: the holder's packet only.
        let packet = v4(inner_ipv4(&first), [1, 1, 1, 1], 60);
        assert!(c.admits(PROTO_IPV4, &first, &packet).carried().is_some());
        assert!(matches!(
            c.admits(PROTO_IPV4, &second, &packet),
            Verdict::Refused
        ));
        assert_eq!(
            c.route(&v4([1, 1, 1, 1], inner_ipv4(&first), 60)).carried(),
            Some((PROTO_IPV4, first))
        );
    }

    /// An inner IPv4 address that was given up is its last holder's alone
    /// for a while, and then anybody's.
    #[test]
    fn an_ipv4_address_given_up_is_not_handed_on_at_once() {
        let mut c = Clients::default();
        let t0 = Instant::now();
        let rival = "fd95:aaaa::9";
        assert_eq!(
            at(&mut c, &format!("put one 100 0 0 {C}"), t0),
            format!("ok {C}=v4\n")
        );
        assert_eq!(at(&mut c, "drop one", t0), "ok\n");
        assert_eq!(at(&mut c, &format!("check {rival}"), t0), "ok free no4\n");
        assert_eq!(
            at(&mut c, &format!("put two 100 0 0 {rival}"), t0),
            format!("ok {rival}=no4\n")
        );
        // The last holder may have it back at once.
        assert_eq!(at(&mut c, &format!("check {C}"), t0), "ok free v4\n");
        assert!(c.waiting);
        // Seated again before the wait is over: still without it.
        c.seat_all(t0 + HOLD_DOWN - Duration::from_secs(1));
        assert_eq!(
            at(&mut c, &format!("check {rival}"), t0),
            "ok member two no4\n"
        );
        assert!(c.waiting);
        // After the wait the other gets it, without anyone asking: the
        // daemon seats those who wait once a minute.
        let later = t0 + HOLD_DOWN + Duration::from_secs(1);
        c.seat_all(later);
        assert_eq!(
            at(&mut c, &format!("check {rival}"), later),
            "ok member two v4\n"
        );
        assert!(!c.waiting && c.held.is_empty());
        let packet = v4(inner_ipv4(&addr(rival)), [1, 1, 1, 1], 60);
        assert!(
            c.admits(PROTO_IPV4, &addr(rival), &packet)
                .carried()
                .is_some()
        );
        assert_eq!(
            at(&mut c, &format!("put one 100 0 0 {C}"), later),
            format!("ok {C}=no4\n")
        );
        assert!(c.waiting);
    }

    /// A member that shares its inner IPv4 address with a client on the
    /// list has it once that client is off the list and the wait for it is
    /// over; and a client put on the list takes it from a member at once.
    #[test]
    fn a_member_gets_the_ipv4_address_a_listed_client_gave_up() {
        let rival = "fd95:aaaa::9";
        let (member, listed) = (addr(C), addr(rival));
        let mut c = Clients::default();
        let t0 = Instant::now();
        c.set_list(vec![listed], t0);
        assert_eq!(
            at(&mut c, &format!("put pkg 1000 0 0 {C}"), t0),
            format!("ok {C}=no4\n")
        );
        c.set_list(Vec::new(), t0);
        assert_eq!(
            at(&mut c, &format!("check {C}"), t0),
            "ok member pkg no4\n",
            "the wait for the removed client"
        );
        c.seat_all(t0 + HOLD_DOWN + Duration::from_secs(1));
        assert_eq!(at(&mut c, &format!("check {C}"), t0), "ok member pkg v4\n");
        assert_eq!(
            c.route(&v4([1, 1, 1, 1], inner_ipv4(&member), 60))
                .carried(),
            Some((PROTO_IPV4, member))
        );
        // Back on the list: the operator's client has the address at once.
        c.set_list(vec![listed], t0 + HOLD_DOWN + Duration::from_secs(2));
        assert_eq!(
            c.route(&v4([1, 1, 1, 1], inner_ipv4(&member), 60))
                .carried(),
            Some((PROTO_IPV4, listed))
        );
        assert_eq!(at(&mut c, &format!("check {C}"), t0), "ok member pkg no4\n");
        assert!(c.waiting);
    }

    #[test]
    fn a_reload_of_the_list_leaves_the_accounts() {
        let mut c = clients();
        assert_eq!(
            ctl(&mut c, &format!("put pkg 500 0 0 {C}")),
            format!("ok {C}=v4\n")
        );
        assert!(send(&c, addr(C), 100));
        for list in [format!("{A}\n"), String::new(), format!("{A}\n{B}\n")] {
            c.set_list(parse_list(&list), Instant::now());
            assert!(send(&c, addr(C), 100), "after a reload to {list:?}");
        }
        assert_eq!(ctl(&mut c, "usage"), "account pkg 500 400 0 0\nok 1\n");
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn the_limits_on_accounts_and_members_hold() {
        let mut c = Clients::default();
        let many: Vec<String> = (0..=MAX_MEMBERS)
            .map(|i| format!("fd00:{i:x}::1"))
            .collect();
        assert_eq!(
            ctl(&mut c, &format!("put pkg 1 0 0 {}", many.join(","))),
            "err too-many-members\n"
        );
        assert!(
            ctl(
                &mut c,
                &format!("put pkg 1 0 0 {}", many[..MAX_MEMBERS].join(","))
            )
            .starts_with("ok ")
        );
        assert_eq!(
            ctl(&mut c, &format!("put pkg 1 0 0 {C},{C}")),
            "err duplicate\n"
        );
        for i in 1..MAX_ACCOUNTS {
            assert_eq!(ctl(&mut c, &format!("put a{i} 1 0 0 -")), "ok\n");
        }
        assert_eq!(
            ctl(&mut c, "put one-too-many 1 0 0 -"),
            "err too-many-accounts\n"
        );
        assert_eq!(
            ctl(&mut c, "put a1 2 0 0 -"),
            "ok\n",
            "an account that exists can still be put"
        );
        assert_eq!(
            ctl(&mut c, "stat"),
            format!("ok epoch=7 accounts={MAX_ACCOUNTS} resolver=1 counts=0\n")
        );
    }

    #[test]
    fn a_line_is_a_command_or_an_error() {
        let fd = |text: &str| addr(text);
        assert_eq!(
            parse_command(b"put pkg-1.a_B 10 2 3 fd11::1,fd22::2"),
            Ok(Command::Put {
                name: "pkg-1.a_B".into(),
                numbers: [10, 2, 3],
                members: vec![fd("fd11::1"), fd("fd22::2")],
                until: None,
            })
        );
        assert_eq!(
            parse_command(b"put x 1 0 0 - 1800000000"),
            Ok(Command::Put {
                name: "x".into(),
                numbers: [1, 0, 0],
                members: vec![],
                until: Some(1_800_000_000)
            })
        );
        assert_eq!(
            parse_command(b"until x 0"),
            Ok(Command::Until {
                name: "x".into(),
                until: 0
            })
        );
        assert_eq!(parse_command(b"  stat  "), Ok(Command::Stat));
        assert_eq!(parse_command(b"usage"), Ok(Command::Usage { name: None }));
        assert_eq!(
            parse_command(b"members x -"),
            Ok(Command::Members {
                name: "x".into(),
                members: vec![]
            })
        );
        let bad = |line: &[u8], why: &str| {
            assert_eq!(parse_command(line), Err(why.to_string()), "{:?}", line)
        };
        bad(b"", "syntax");
        bad(b"   ", "syntax");
        bad(b"stat\t", "syntax");
        bad(b"stat\0", "syntax");
        bad("stät".as_bytes(), "syntax");
        bad(&[0xff, 0xfe, b' ', 0x80], "syntax");
        bad(b"reboot now", "command");
        bad(b"PUT a 1 0 0 -", "command");
        bad(b"stat please", "arguments");
        bad(b"clients all", "arguments");
        assert_eq!(parse_command(b"clients"), Ok(Command::Clients));
        bad(b"put pkg 10 2 3", "arguments");
        bad(b"put pkg 10 2 3 - 5 6", "arguments");
        bad(b"put pkg 10 2 3 - soon", "number");
        bad(b"until pkg", "arguments");
        bad(b"until pkg tomorrow", "number");
        bad(b"until pkg -1", "number");
        // A time in milliseconds or nanoseconds is not a time in seconds.
        bad(b"until pkg 1800000000000", "number");
        bad(b"put pkg 10 2 3 - 1800000000000000000", "number");
        assert!(parse_command(format!("until pkg {MAX_UNTIL}").as_bytes()).is_ok());
        bad(format!("until pkg {}", MAX_UNTIL + 1).as_bytes(), "number");
        bad(b"grant pkg", "arguments");
        bad(b"grant a/b 1", "name");
        bad(b"grant ../../etc/passwd 1", "name");
        bad(format!("grant {} 1", "a".repeat(65)).as_bytes(), "name");
        bad(b"grant pkg -1", "number");
        bad(b"grant pkg +1", "number");
        bad(b"grant pkg 1e3", "number");
        bad(b"grant pkg 0x10", "number");
        bad(b"grant pkg 18446744073709551615", "number");
        bad(b"grant pkg 99999999999999999999999", "number");
        bad(
            format!("grant pkg {}", MAX_NUMBER as u128 + 1).as_bytes(),
            "number",
        );
        assert!(parse_command(format!("grant pkg {MAX_NUMBER}").as_bytes()).is_ok());
        bad(b"check 2001:db8::1", "address");
        bad(b"check fd11::1%eth0", "address");
        bad(b"check 10.0.0.1", "address");
        bad(b"members x fd11::1,", "address");
        bad(b"members x ,", "address");
        bad(b"members x fd11::1,fd11:0::1", "duplicate");
    }

    /// The parser reads bytes anyone on the socket chose. Whatever they are,
    /// it answers, and the table is as it was.
    #[test]
    fn no_line_makes_the_parser_panic_or_the_table_change() {
        let mut c = Clients::default();
        assert_eq!(
            ctl(&mut c, &format!("put pkg 500 1 2 {C}")),
            format!("ok {C}=v4\n")
        );
        let words: [&[u8]; 16] = [
            b"put",
            b"grant",
            b"until",
            b"members",
            b"drop",
            b"usage",
            b"clients",
            b"check",
            b"stat",
            b"pkg",
            b"-",
            b"1",
            b"fd55:aaaa:bbbb:cccc::3",
            b",",
            b"\xff",
            b"99999999999999999999",
        ];
        // A fixed sequence, not a random one: the same lines every run.
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..20_000 {
            let mut line = Vec::new();
            for _ in 0..next() % 9 {
                match next() % 4 {
                    0 => line.push((next() % 256) as u8),
                    1 => line.push(b' '),
                    _ => line.extend_from_slice(words[(next() % words.len() as u64) as usize]),
                }
            }
            // Anything that would change the account is left out; the rest
            // must be answered and must leave it alone.
            let changes = matches!(
                parse_command(&line),
                Ok(Command::Put { .. }
                    | Command::Grant { .. }
                    | Command::Until { .. }
                    | Command::Members { .. }
                    | Command::Drop { .. })
            );
            if changes {
                continue;
            }
            let reply = at(&mut c, &String::from_utf8_lossy(&line), Instant::now());
            assert!(reply.ends_with('\n') && !reply.is_empty());
            let last = reply.trim_end().lines().last().unwrap_or("");
            assert!(
                last.starts_with("ok") || last.starts_with("err "),
                "{line:?} -> {reply:?}"
            );
        }
        assert_eq!(ctl(&mut c, "usage"), "account pkg 500 1 2 0\nok 1\n");
    }

    /// The socket itself: root's alone, a line too long ends the session,
    /// and a line that is not a command does not.
    #[test]
    fn the_socket_answers_a_line_at_a_time() {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("fips-exitd-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("control.sock");
        let path = path.to_str().unwrap();
        // Something that is not a socket is left alone.
        std::fs::write(path, "not a socket").unwrap();
        assert!(control_listener(path).is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "not a socket");
        std::fs::remove_file(path).unwrap();
        // A socket from an earlier run is replaced.
        drop(control_listener(path).unwrap());
        let listener = control_listener(path).unwrap();
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A group there is not: root's alone, as it was.
        share_with_group(path, "no-such-group-for-fips-exitd");
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A group this user is in: the socket becomes it, and its directory
        // is left as it was (systemd's, on a real host).
        let own = unsafe { libc::getegid() };
        let before = std::fs::metadata(&dir).unwrap();
        let mut name = vec![0 as libc::c_char; 16 * 1024];
        let mut group: libc::group = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::group = std::ptr::null_mut();
        unsafe { libc::getgrgid_r(own, &mut group, name.as_mut_ptr(), name.len(), &mut found) };
        if !found.is_null() {
            let own_name = unsafe { std::ffi::CStr::from_ptr(group.gr_name) }
                .to_str()
                .unwrap()
                .to_string();
            assert_eq!(group_id(&own_name), Some(own));
            share_with_group(path, &own_name);
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o660
            );
            assert_eq!(
                std::os::unix::fs::MetadataExt::gid(&std::fs::metadata(path).unwrap()),
                own
            );
            use std::os::unix::fs::MetadataExt;
            let after = std::fs::metadata(&dir).unwrap();
            let seen =
                |m: &std::fs::Metadata| (m.mode(), m.uid(), m.gid(), m.ctime(), m.ctime_nsec());
            assert_eq!(seen(&after), seen(&before), "the directory is not touched");
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let state = Arc::new(State {
            clients_path: String::new(),
            clients: RwLock::new(Clients::default()),
            counters: Counters::default(),
            epoch: 42,
            resolver: AtomicBool::new(false),
            accounts: true,
            networks: RwLock::default(),
        });
        std::thread::spawn(move || serve_control(state, listener));

        let talk = |lines: &[u8]| {
            let mut stream = UnixStream::connect(path).unwrap();
            stream.write_all(lines).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            let mut reply = String::new();
            stream.read_to_string(&mut reply).unwrap();
            reply
        };
        assert_eq!(
            talk(b"stat\n"),
            "ok epoch=42 accounts=0 resolver=0 counts=0\n"
        );
        let mut lines = b"nonsense\n\xff\xfe\n".to_vec();
        lines.extend_from_slice(format!("put pkg 9 0 0 {C}\nusage\n").as_bytes());
        assert_eq!(
            talk(&lines),
            format!("err command\nerr syntax\nok {C}=v4\naccount pkg 9 0 0 0\nok 1\n")
        );
        // The account outlives the connection that made it.
        assert_eq!(talk(b"usage pkg\n"), "account pkg 9 0 0 0\nok 1\n");
        // A line with no end within the limit: one answer, and nothing after
        // it is read as a command.
        let mut long = vec![b'x'; CONTROL_MAX_LINE + 1];
        long.extend_from_slice(b"\ndrop pkg\n");
        assert_eq!(talk(&long), "err line\n");
        assert_eq!(talk(b"usage pkg\n"), "account pkg 9 0 0 0\nok 1\n");
        // A line of exactly the limit is still a line.
        let mut full = vec![b' '; CONTROL_MAX_LINE - 4];
        full.extend_from_slice(b"stat\n");
        assert_eq!(talk(&full), "ok epoch=42 accounts=1 resolver=0 counts=0\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn upstreams_come_from_the_setting_or_the_hosts_resolv_conf() {
        let at = |text: &str| SocketAddr::new(text.parse().unwrap(), 53);
        let conf = "# resolv.conf\nnameserver 127.0.0.53\nnameserver fe80::1%eth0\noptions edns0\nsearch lan\n";
        assert_eq!(
            dns_upstreams(None, conf),
            Ok(Some(vec![at("127.0.0.53"), at("fe80::1")]))
        );
        assert_eq!(
            dns_upstreams(Some(""), conf),
            Ok(Some(vec![at("127.0.0.53"), at("fe80::1")]))
        );
        // The setting replaces the file, and is trimmed like the script's values.
        assert_eq!(
            dns_upstreams(Some("\"9.9.9.9, 2620:fe::fe 9.9.9.9\""), conf),
            Ok(Some(vec![at("9.9.9.9"), at("2620:fe::fe")]))
        );
        assert_eq!(dns_upstreams(Some("off"), conf), Ok(None));
        // A comment after the value arrives with it from the unit's environment.
        assert_eq!(
            dns_upstreams(Some("9.9.9.9  # quad9"), conf),
            Ok(Some(vec![at("9.9.9.9")]))
        );
        assert_eq!(dns_upstreams(Some("off # for now"), conf), Ok(None));
        // The same reading for every setting that comes that way.
        assert_eq!(plain(Some("\"paid\"  # sells access")), "paid");
        assert_eq!(plain(Some(" paid ")), "paid");
        assert_eq!(plain(None), "");
        assert!(
            dns_upstreams(Some("dns.example.org"), conf).is_err(),
            "a name is not an address"
        );
        assert!(
            dns_upstreams(None, "search lan\n").is_err(),
            "nothing to forward to"
        );
        // No more than four are asked.
        let many = "1.1.1.1 1.0.0.1 9.9.9.9 8.8.8.8 8.8.4.4";
        assert_eq!(dns_upstreams(Some(many), "").unwrap().unwrap().len(), 4);
    }

    /// One client cannot have every place among the queries in flight.
    #[test]
    fn a_client_has_its_own_limit_of_queries_in_flight() {
        let queries = InFlight::default();
        let (a, b) = (addr(A), addr(B));
        for _ in 0..DNS_IN_FLIGHT_PER_CLIENT {
            assert!(queries.enter(a));
        }
        assert!(!queries.enter(a), "one more than its own");
        assert!(queries.enter(b), "another client is not kept out by it");
        queries.leave(&a);
        assert!(queries.enter(a), "a place given back is a place");
        // In all: clients that each stay within their own limit fill it.
        let queries = InFlight::default();
        let mut taken = 0;
        for client in 0..=u8::MAX {
            let mut address = [0xfd; 16];
            address[15] = client;
            while taken < DNS_IN_FLIGHT + 5 && queries.enter(address) {
                taken += 1;
            }
        }
        assert_eq!(taken, DNS_IN_FLIGHT);
        // Nothing is left behind for a client that was refused or has left.
        for client in 0..=u8::MAX {
            let mut address = [0xfd; 16];
            address[15] = client;
            for _ in 0..DNS_IN_FLIGHT_PER_CLIENT {
                queries.leave(&address);
            }
        }
        let places = queries.0.lock().unwrap();
        assert_eq!((places.0, places.1.len()), (0, 0));
    }

    /// `example.com A IN`, id abcd, recursion desired.
    fn query() -> Vec<u8> {
        let mut q = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        q
    }

    #[test]
    fn the_question_is_found_or_the_query_is_left_alone() {
        let q = query();
        assert_eq!(question_end(&q), Some(q.len()));
        // With an EDNS record after it, the question still ends where it ends.
        let mut edns = q.clone();
        edns[11] = 1;
        edns.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(question_end(&edns), Some(q.len()));
        // Truncated anywhere, two questions, a pointer, an endless name: none.
        for cut in 0..q.len() {
            assert_eq!(question_end(&q[..cut]), None, "cut at {cut}");
        }
        let mut two = q.clone();
        two[5] = 2;
        assert_eq!(question_end(&two), None);
        let mut pointer = q.clone();
        pointer[12] = 0xc0;
        assert_eq!(question_end(&pointer), None);
        let mut long = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for _ in 0..10 {
            long.push(63);
            long.extend_from_slice(&[b'a'; 63]);
        }
        long.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert_eq!(question_end(&long), None, "a name over 255 bytes");
    }

    #[test]
    fn an_empty_answer_keeps_the_id_and_the_question() {
        let q = query();
        let fail = dns_reply(&q, false, 2).unwrap();
        assert_eq!(fail[..2], q[..2], "the id");
        assert_eq!(fail[2], 0x81, "a response, recursion desired as asked");
        assert_eq!(fail[3], 0x82, "recursion available, SERVFAIL");
        assert_eq!(
            fail[4..12],
            [0, 1, 0, 0, 0, 0, 0, 0],
            "one question, no records"
        );
        assert_eq!(fail[12..], q[12..], "the question as asked");
        let cut = dns_reply(&q, true, 0).unwrap();
        assert_eq!(cut[2], 0x83, "truncated");
        assert_eq!(cut[3], 0x80);
        // The EDNS record of a query is not echoed: the count says none.
        let mut edns = q.clone();
        edns[11] = 1;
        edns.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(dns_reply(&edns, false, 2).unwrap(), fail);
        assert_eq!(
            dns_reply(&q[..14], false, 2),
            None,
            "no answer to what is not a question"
        );
    }
}
