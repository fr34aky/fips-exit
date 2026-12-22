//! `fips-exit-pay find`: the exits that say on Nostr that they are there.
//!
//! An exit advertises itself with one event, signed with its own fips key
//! (`fips-exit-proto` has its tags). Its author IS the exit, and that is all
//! an advert proves: what it says is its operator's word, and a paid exit
//! is asked for its own terms before anything is paid (`terms`).
//!
//! The relays are asked once, when this is run, and never otherwise: a relay
//! that is asked learns that this address looked for an exit. What a relay
//! answers is not trusted: an event counts only if its id is the hash of
//! what it says and its signature is its author's (NIP-01, BIP-340), only
//! the newest of each author counts, and that one only as `Advert::read`
//! reads it, which passes over anything odd or out of date.
//!
//! A relay is `wss://` anywhere, or `ws://<npub>.fips` on the mesh, where
//! fips has encrypted and authenticated the connection already (the same
//! rule as the exit's own publisher, `fips-exit advert`).
//!
//! An exit may also announce itself on the local network (`ADVERT_MDNS=on`):
//! a DNS-SD service of its own, [`MDNS_SERVICE`], whose TXT record carries
//! the same signed advert, in pieces (`e0`, `e1`, ...; `payd/proto/vectors/
//! mdns.json`). The network is listened to for a few seconds while the
//! relays are asked, but with `--no-lan`, and what is announced there counts
//! as what a relay gives does: only as an event that holds. Anyone on the
//! network can announce anything; nothing but the signed event is taken
//! from it, so a false announcement can at most name an exit that signed
//! that advert. Such an exit is marked *announced on this network*, which
//! is all that is known: a copy of a distant exit's current advert,
//! announced here, is marked so too. Listening, on the interfaces that
//! broadcast (not fips's, not a tunnel), says on the network that something
//! here looks.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fips_exit_proto::history::{self, Session, Standing, Summary};
use fips_exit_proto::report::Problem;
use fips_exit_proto::tokens::Keys;
use fips_exit_proto::{Access, Advert, D_TAG, KIND, Term, bytes_shown, date, is_country, operator};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tungstenite::Message;

use crate::seen::{self, Seen};
use crate::show::{ascii, plain};
use crate::{Around, Asked, DONE, Kept, Stop, explorer, identity, now, operators};

/// Asked where `--relays` names none, and what `default` stands for in it:
/// the relays exits publish to by default, and fips2go asks.
pub use fips_exit_proto::DEFAULT_RELAYS;
const MAX_RELAYS: usize = 12;

/// The service exits announce themselves as on a local network (mDNS), with
/// their signed advert in its TXT record (`fips-exit advert`, ADVERT_MDNS=on).
pub const MDNS_SERVICE: &str = "_fips-exit._udp.local.";
/// How long the local network is listened to.
const LAN_WAIT: Duration = Duration::from_secs(3);
/// The most pieces, and bytes, of one announced advert that are read (a
/// piece is at most 255 bytes, a TXT string's); and the most announcements
/// kept.
const MAX_PIECES: usize = 64;
const MAX_ANNOUNCED: usize = 8 * 1024;
const MAX_ANNOUNCEMENTS: usize = 500;

/// The advert an announcement's TXT record carries (`get` is its value of a
/// key): its pieces `e0`, `e1`, ... joined, as JSON. `None` for a record of
/// another version, or one too large.
pub fn announced(get: &dyn Fn(&str) -> Option<Vec<u8>>) -> Option<Value> {
    if get("v")? != b"1" {
        return None;
    }
    let mut text = Vec::new();
    for i in 0..MAX_PIECES {
        let Some(piece) = get(&format!("e{i}")) else { break };
        text.extend_from_slice(&piece);
        if text.len() > MAX_ANNOUNCED {
            return None;
        }
    }
    serde_json::from_slice(&text).ok().filter(Value::is_object)
}

/// The interfaces that are no local network, as Linux says
/// (`/sys/class/net`): those that do not broadcast, as fips's interface,
/// a tunnel and loopback do not. None where there is no such directory.
fn not_networks() -> Vec<String> {
    const IFF_BROADCAST: u32 = 0x2;
    let Ok(dir) = std::fs::read_dir("/sys/class/net") else { return Vec::new() };
    dir.filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let flags = std::fs::read_to_string(entry.path().join("flags")).ok()?;
            let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok()?;
            (flags & IFF_BROADCAST == 0).then_some(name)
        })
        .collect()
}

/// The adverts announced on this network within `wait`: what browsing for
/// [`MDNS_SERVICE`] resolves, on the interfaces that broadcast, read by
/// [`announced`], not yet checked.
pub fn lan_events(wait: Duration) -> Result<Vec<Value>, String> {
    let daemon = mdns_sd::ServiceDaemon::new().map_err(|e| format!("mDNS: {e}"))?;
    for name in not_networks() {
        let _ = daemon.disable_interface(mdns_sd::IfKind::Name(name));
    }
    let browsing = daemon.browse(MDNS_SERVICE).map_err(|e| format!("mDNS: {e}"))?;
    let deadline = Instant::now() + wait;
    let mut events = Vec::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match browsing.recv_timeout(left) {
            Ok(mdns_sd::ServiceEvent::ServiceResolved(service)) => {
                let txt = service.get_properties();
                let get = |key: &str| txt.get_property_val(key).flatten().map(<[u8]>::to_vec);
                if let Some(event) = announced(&get)
                    && events.len() < MAX_ANNOUNCEMENTS
                {
                    events.push(event);
                }
            }
            Ok(_) => {}
            // Over, or the daemon gone.
            Err(_) => break,
        }
    }
    let _ = daemon.shutdown();
    Ok(events)
}

/// What a relay, or the local network, gave: events not yet checked, or why none.
type Given = Result<Vec<Value>, String>;

/// The relays named, in order and each once, with `default` standing for
/// [`DEFAULT_RELAYS`] where it is written.
fn named_relays(text: &str) -> Vec<&str> {
    let mut urls: Vec<&str> = Vec::new();
    for word in text.split(|c: char| c == ',' || c.is_whitespace()).filter(|word| !word.is_empty()) {
        let words = if word == "default" { DEFAULT_RELAYS.to_vec() } else { vec![word] };
        for url in words {
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
    }
    urls
}
/// A relay is waited for this long to connect, and then this long in all:
/// for the WebSocket, its answers and what is sent to it.
const CONNECT: Duration = Duration::from_secs(5);
pub(crate) const WAIT: Duration = Duration::from_secs(10);
/// Operators whose lists are asked for in one question, and lists asked
/// for each: a relay keeps an author's newest, and some keep more. A full
/// answer may have left an operator out, crowded by others' older lists:
/// those it left out are asked again, in as many questions as this at most.
const OPERATORS_ASKED: usize = 50;
const LISTS_EACH: usize = 2;
const LIST_QUESTIONS: usize = 10;
/// Events asked of a relay, and the largest message read from one.
const MAX_EVENTS: usize = 500;
const MAX_MESSAGE: usize = 128 * 1024;
/// Exits listed at most: anyone can publish an advert.
const MAX_LISTED: usize = 100;
/// The subscription's name, as relays are asked; and the start of each list
/// question's, for the lists of the operators a relay's adverts name, which
/// is a name of its own: what a relay still sends for a question taken back
/// is no answer to the next.
const SUBSCRIPTION: &str = "fips-exit-find";
const SUBSCRIPTION_LISTS: &str = "fips-exit-find-lists";

/// A relay, as it may be named.
#[derive(Debug, Clone, PartialEq)]
pub struct Relay {
    pub url: String,
    pub tls: bool,
    pub host: String,
    pub port: u16,
    /// What follows the host and port, `/` where nothing does.
    pub path: String,
}

impl Relay {
    /// What it is, however it was written: two names of one relay are one.
    fn which(&self) -> (bool, &str, u16, &str) {
        (self.tls, &self.host, self.port, &self.path)
    }
}

/// `url` as a relay: `wss://host[:port][/path]`, or `ws://<npub>.fips…`.
pub fn relay(url: &str) -> Result<Relay, String> {
    let not = |why: &str| Err(format!("{}: {why}", plain(url, 80)));
    let (tls, rest) = match (url.strip_prefix("wss://"), url.strip_prefix("ws://")) {
        (Some(rest), _) => (true, rest),
        (_, Some(rest)) => (false, rest),
        _ => return not("not a relay (wss://, or ws://<npub>.fips on the mesh)"),
    };
    if url.len() > 256 || url.bytes().any(|b| !b.is_ascii_graphic()) {
        return not("not a relay's address");
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = match authority.strip_prefix('[') {
        Some(bracketed) => match bracketed.split_once(']') {
            Some((host, port)) if host.parse::<std::net::Ipv6Addr>().is_ok() => (host, port.strip_prefix(':')),
            _ => return not("not a relay's address"),
        },
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let name_ok = !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if !name_ok && host.parse::<std::net::Ipv6Addr>().is_err() {
        return not("not a relay's address");
    }
    let port = match port {
        None => {
            if tls {
                443
            } else {
                80
            }
        }
        Some(port) => match port.parse::<u16>() {
            Ok(port) if port != 0 => port,
            _ => return not("not a port"),
        },
    };
    let host = host.to_ascii_lowercase();
    let on_the_mesh = host.strip_suffix(".fips").is_some_and(|npub| identity::npub_key(npub).is_some());
    match (tls, on_the_mesh) {
        (false, false) => not("a relay on the mesh is ws://<npub>.fips; any other is wss://"),
        (true, true) => not("a relay on the mesh is ws://, not wss://: fips encrypts already"),
        _ => {
            let path = &rest[authority.len()..];
            let path = if path.is_empty() { "/".to_string() } else { path.to_string() };
            Ok(Relay { url: url.to_string(), tls, host, port, path })
        }
    }
}

/// An event whose id and signature hold.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub id: [u8; 32],
    pub pubkey: [u8; 32],
    pub created_at: u64,
    pub kind: u64,
    pub tags: Vec<Vec<String>>,
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `N` bytes written as `2N` digits of lower-case hex, and nothing else.
fn unhex<const N: usize>(value: &Value) -> Option<[u8; N]> {
    let text = value.as_str()?;
    if text.len() != 2 * N || !text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// The event in `value`, if its id is the hash of what it says (NIP-01's
/// serialization) and its signature is its author's. `None` for anything
/// else.
pub fn verified(secp: &secp256k1::Secp256k1<secp256k1::VerifyOnly>, value: &Value) -> Option<Event> {
    let id = unhex::<32>(&value["id"])?;
    let pubkey = unhex::<32>(&value["pubkey"])?;
    let sig = unhex::<64>(&value["sig"])?;
    let created_at = value["created_at"].as_u64()?;
    let kind = value["kind"].as_u64()?;
    let content = value["content"].as_str()?;
    let tags: Vec<Vec<String>> = value["tags"]
        .as_array()?
        .iter()
        .map(|tag| tag.as_array()?.iter().map(|word| word.as_str().map(str::to_string)).collect())
        .collect::<Option<_>>()?;
    let said = serde_json::to_string(&json!([0, hex(&pubkey), created_at, kind, tags, content])).ok()?;
    if <[u8; 32]>::from(Sha256::digest(said.as_bytes())) != id {
        return None;
    }
    let key = secp256k1::XOnlyPublicKey::from_slice(&pubkey).ok()?;
    let signature = secp256k1::schnorr::Signature::from_slice(&sig).ok()?;
    secp.verify_schnorr(&signature, &secp256k1::Message::from_digest(id), &key).ok()?;
    Some(Event { id, pubkey, created_at, kind, tags })
}

/// The npub of a key (bech32, NIP-19).
pub fn npub_of(key: &[u8; 32]) -> String {
    const BECH32: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    fn polymod(values: &[u8]) -> u32 {
        const GENERATOR: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
        let mut check = 1u32;
        for value in values {
            let top = check >> 25;
            check = (check & 0x1ff_ffff) << 5 ^ u32::from(*value);
            for (i, generator) in GENERATOR.iter().enumerate() {
                if (top >> i) & 1 == 1 {
                    check ^= generator;
                }
            }
        }
        check
    }
    let (mut values, mut acc, mut bits) = (Vec::with_capacity(58), 0u32, 0u32);
    for byte in key {
        acc = (acc << 8 | u32::from(*byte)) & 0x1fff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            values.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        values.push(((acc << (5 - bits)) & 31) as u8);
    }
    let mut expanded: Vec<u8> = b"npub".iter().map(|c| c >> 5).collect();
    expanded.push(0);
    expanded.extend(b"npub".iter().map(|c| c & 31));
    expanded.extend(&values);
    expanded.extend([0; 6]);
    let check = polymod(&expanded) ^ 1;
    values.extend((0..6).map(|i| ((check >> (5 * (5 - i))) & 31) as u8));
    let mut npub = String::from("npub1");
    npub.extend(values.iter().map(|v| BECH32[usize::from(*v)] as char));
    npub
}

/// An exit that was found: its npub, its advert, and when it said so.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub npub: String,
    pub advert: Advert,
    pub created_at: u64,
}

/// The newest advert of each exit, as it reads at `now`, of those that say
/// they are in `country` and serve as `access` says, where asked, and that
/// `only` keeps: by what
/// this node's history says of each (`standing`: *worked for you* first,
/// *avoid* last), then by name; [`MAX_LISTED`] at most, and how many there
/// were.
pub fn select(
    events: &[Event],
    now: u64,
    country: Option<&str>,
    access: Option<Access>,
    only: &dyn Fn(&Found) -> bool,
    standing: &dyn Fn(&str) -> Standing,
) -> (Vec<Found>, usize) {
    let mut found: Vec<Found> = newest_adverts(events, now)
        .into_iter()
        .filter(|found| country.is_none_or(|country| found.advert.country.as_deref() == Some(country)))
        .filter(|found| access.is_none_or(|access| found.advert.access == access))
        .filter(|found| only(found))
        .collect();
    found.sort_by_cached_key(|found| (standing(&found.npub), found.advert.name.to_lowercase(), found.npub.clone()));
    let all = found.len();
    found.truncate(MAX_LISTED);
    (found, all)
}

/// The newest advert of each exit, as it reads at `now`: of one exit's, the
/// newer replaces; of two of the same moment, the lower id (NIP-01). One
/// that does not read (out of its form, or over) is no exit's.
fn newest_adverts(events: &[Event], now: u64) -> Vec<Found> {
    let mut newest: std::collections::HashMap<[u8; 32], &Event> = std::collections::HashMap::new();
    let marked = |event: &&Event| {
        event.kind == u64::from(KIND)
            && event.tags.iter().find(|tag| tag.first().is_some_and(|name| name == "d")).and_then(|tag| tag.get(1))
                == Some(&D_TAG.to_string())
    };
    for event in events.iter().filter(marked) {
        // The newer one replaces; of two of the same moment, the lower id
        // (NIP-01).
        let keep =
            newest.get(&event.pubkey).is_none_or(|kept| (event.created_at, kept.id) > (kept.created_at, event.id));
        if keep {
            newest.insert(event.pubkey, event);
        }
    }
    newest
        .values()
        .filter_map(|event| {
            let advert = Advert::read(&event.tags, event.created_at, now)?;
            Some(Found { npub: npub_of(&event.pubkey), advert, created_at: event.created_at })
        })
        .collect()
}

/// The connection to a relay: plain on the mesh, TLS anywhere else.
pub(crate) enum Stream {
    Plain(Timed),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, Timed>>),
}

impl Stream {
    fn until(&self) -> Instant {
        match self {
            Stream::Plain(timed) => timed.until,
            Stream::Tls(tls) => tls.sock.until,
        }
    }
}

/// The TCP connection under a relay's WebSocket, with one deadline for all
/// of it: each read and each write waits only for what is left until then,
/// and none begins after it. A timeout for each read alone does not hold a
/// relay to its time: tungstenite reads on until a frame is whole, and
/// rustls until a record is, so a relay that sends a byte every few seconds
/// would be waited for without end, and `find` with it.
pub(crate) struct Timed {
    tcp: TcpStream,
    until: Instant,
}

/// What a read or a write of a relay's connection says once its time is up.
const TIME_UP: &str = "the relay's time is up";

fn time_up() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, TIME_UP)
}

impl Timed {
    fn left(&self) -> io::Result<Duration> {
        self.until.checked_duration_since(Instant::now()).filter(|left| !left.is_zero()).ok_or_else(time_up)
    }

    /// The socket's own timeout, which is the deadline's: said as such.
    /// (Unix says it as WouldBlock, which tungstenite would take for a
    /// socket that is not blocking, and its handshake for one to resume.)
    fn timed<T>(done: io::Result<T>) -> io::Result<T> {
        done.map_err(|e| match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => time_up(),
            _ => e,
        })
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(Some(self.left()?))?;
        Timed::timed(self.tcp.read(buf))
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp.set_write_timeout(Some(self.left()?))?;
        Timed::timed(self.tcp.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(timed) => timed.read(buf),
            Stream::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(timed) => timed.write(buf),
            Stream::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Stream::Plain(timed) => timed.flush(),
            Stream::Tls(tls) => tls.flush(),
        }
    }
}

pub(crate) use crate::explorer::tls_config;

/// Ask `relay`, at one of `at`, for adverts: the events it gave, as given.
/// What came before a relay stopped short counts.
pub(crate) type Socket = tungstenite::WebSocket<Stream>;

/// A WebSocket to `relay`, at the first of `at` that answers: from then on
/// it has [`WAIT`] for everything ([`until`]).
pub(crate) fn connect(relay: &Relay, at: &[SocketAddr], tls: &Arc<rustls::ClientConfig>) -> Result<Socket, String> {
    connect_sized(relay, at, tls, MAX_MESSAGE)
}

/// The same, a message at most `most` bytes.
pub(crate) fn connect_sized(
    relay: &Relay,
    at: &[SocketAddr],
    tls: &Arc<rustls::ClientConfig>,
    most: usize,
) -> Result<Socket, String> {
    let mut last = String::from("no address");
    let tcp = at
        .iter()
        .find_map(|at| TcpStream::connect_timeout(at, CONNECT).map_err(|e| last = e.to_string()).ok())
        .ok_or(last)?;
    let timed = Timed { tcp, until: Instant::now() + WAIT };
    let stream = if relay.tls {
        let name = rustls::pki_types::ServerName::try_from(relay.host.clone()).map_err(|e| e.to_string())?;
        let connection = rustls::ClientConnection::new(tls.clone(), name).map_err(|e| e.to_string())?;
        Stream::Tls(Box::new(rustls::StreamOwned::new(connection, timed)))
    } else {
        Stream::Plain(timed)
    };
    let config =
        tungstenite::protocol::WebSocketConfig::default().max_message_size(Some(most)).max_frame_size(Some(most));
    let (socket, _) =
        tungstenite::client::client_with_config(relay.url.as_str(), stream, Some(config)).map_err(|e| match e {
            tungstenite::HandshakeError::Failure(e) => e.to_string(),
            // Only a stream that would block is interrupted: this one's
            // time is up then.
            tungstenite::HandshakeError::Interrupted(_) => TIME_UP.to_string(),
        })?;
    Ok(socket)
}

/// When the relay's time is up, for everything on this connection.
fn until(socket: &Socket) -> Instant {
    socket.get_ref().until()
}

/// Ask `filter` of the relay as `subscription`, and read its events until
/// it says it has sent all (EOSE), `most` of them, or the connection's time
/// is up; then take the question back. The events, not yet checked, and
/// why it stopped short, if it did.
pub(crate) fn question(
    socket: &mut Socket,
    subscription: &str,
    filter: Value,
    most: usize,
) -> (Vec<Value>, Option<String>) {
    let deadline = until(socket);
    let asked = json!(["REQ", subscription, filter]);
    if let Err(e) = socket.send(Message::text(asked.to_string())) {
        return (Vec::new(), Some(e.to_string()));
    }
    let mut events = Vec::new();
    let stopped = loop {
        if Instant::now() >= deadline {
            break Some("no end of its answer in time".to_string());
        }
        match socket.read() {
            Ok(Message::Text(text)) => {
                let Ok(Value::Array(message)) = serde_json::from_str::<Value>(text.as_str()) else { continue };
                let ours = message.get(1).and_then(Value::as_str) == Some(subscription);
                match message.first().and_then(Value::as_str) {
                    Some("EVENT") if ours => {
                        events.extend(message.get(2).cloned());
                        if events.len() >= most {
                            break None;
                        }
                    }
                    Some("EOSE") if ours => break None,
                    Some("CLOSED") if ours => {
                        let why = message.get(2).and_then(Value::as_str).unwrap_or("");
                        break Some(format!("it refused: {}", plain(why, 120)));
                    }
                    _ => {}
                }
            }
            Ok(Message::Close(_)) => break Some("it closed the connection".to_string()),
            Ok(_) => {}
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) =>
            {
                break Some("no end of its answer in time".to_string());
            }
            Err(e) => break Some(e.to_string()),
        }
    };
    let _ = socket.send(Message::text(json!(["CLOSE", subscription]).to_string()));
    (events, stopped)
}

/// Send `event` to the relay, and read what it says of it (NIP-01's `OK`):
/// what it says, if it took it, or why not. Within the connection's time.
pub(crate) fn send(socket: &mut Socket, event: &Value) -> Result<String, String> {
    let id = event["id"].as_str().unwrap_or_default();
    socket.send(Message::text(json!(["EVENT", event]).to_string())).map_err(|e| e.to_string())?;
    let deadline = until(socket);
    loop {
        if Instant::now() >= deadline {
            return Err("no answer in time".into());
        }
        match socket.read() {
            Ok(Message::Text(text)) => {
                let Ok(Value::Array(message)) = serde_json::from_str::<Value>(text.as_str()) else { continue };
                if message.first().and_then(Value::as_str) == Some("OK")
                    && message.get(1).and_then(Value::as_str) == Some(id)
                {
                    let said = plain(message.get(3).and_then(Value::as_str).unwrap_or_default(), 120);
                    return match message.get(2) {
                        Some(Value::Bool(true)) => Ok(said),
                        _ => Err(format!("it refused: {said}")),
                    };
                }
            }
            Ok(Message::Close(_)) => return Err("it closed the connection".into()),
            Ok(_) => {}
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) =>
            {
                return Err("no answer in time".into());
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// The connection closed, as a relay is to be left.
pub(crate) fn leave(mut socket: Socket) {
    let _ = socket.close(None);
    let _ = socket.flush();
}

/// The operators (keys, hex) that the adverts among `events` name, each
/// once, in their order: of adverts that hold, as `Advert::read` reads them
/// at `now`, so that what nobody signed, or what is out of date, asks for
/// nothing.
fn named_operators(events: &[Event], now: u64) -> Vec<String> {
    let mut named: Vec<String> = Vec::new();
    for event in events {
        if let Some(key) = Advert::read(&event.tags, event.created_at, now).and_then(|advert| advert.operator)
            && !named.contains(&key)
        {
            named.push(key);
        }
    }
    named
}

/// The lists of `operators` the relay has, asked [`OPERATORS_ASKED`] at a
/// time until the connection's time is up; not yet checked.
fn lists_of(socket: &mut Socket, operators: &[String]) -> Vec<Value> {
    let mut left: Vec<&str> = operators.iter().map(String::as_str).collect();
    let mut lists = Vec::new();
    for n in 0..LIST_QUESTIONS {
        if left.is_empty() {
            break;
        }
        let asked: Vec<&str> = left.iter().take(OPERATORS_ASKED).copied().collect();
        let most = asked.len() * LISTS_EACH;
        let filter = json!({ "kinds": [KIND], "authors": asked, "#d": [operator::D_TAG], "limit": most });
        let (given, stopped) = question(socket, &format!("{SUBSCRIPTION_LISTS}-{n}"), filter, most);
        let full = given.len() >= most;
        let named: Vec<&str> = given.iter().filter_map(|event| event["pubkey"].as_str()).collect();
        let before = left.len();
        left.retain(|key| !asked.contains(key) || (full && !named.contains(key)));
        lists.extend(given.iter().cloned());
        if stopped.is_some() || left.len() == before {
            break;
        }
    }
    lists
}

/// What a relay gave, or why nothing.
type RelayAnswer = Result<Answered, String>;

/// What one relay gave: adverts, and the lists of the operators they name,
/// asked on the same connection (docs/reputation.md, phase 5), each an
/// event that holds (a list's content empty too); and whether it gave as
/// many adverts as were asked for, and may have more.
#[derive(Debug, Default, PartialEq)]
struct Answered {
    adverts: Vec<Event>,
    lists: Vec<Event>,
    full: bool,
}

/// Ask the relay for adverts and then, on the same connection and within
/// the same [`WAIT`], for the lists of the operators those that hold at
/// `now` name. A relay is asked for the lists its own adverts name: an exit
/// carries its operator's list to the relays it publishes to, every hour.
fn ask(relay: &Relay, at: &[SocketAddr], tls: &Arc<rustls::ClientConfig>, now: u64) -> RelayAnswer {
    let mut socket = connect(relay, at, tls)?;
    let filter = json!({ "kinds": [KIND], "#d": [D_TAG], "limit": MAX_EVENTS });
    let (given, stopped) = question(&mut socket, SUBSCRIPTION, filter, MAX_EVENTS);
    let secp = secp256k1::Secp256k1::verification_only();
    let adverts: Vec<Event> = given.iter().filter_map(|event| verified(&secp, event)).collect();
    let operators = named_operators(&adverts, now);
    // A relay that stopped short is not asked more.
    let lists = match stopped {
        None if !operators.is_empty() => lists_of(&mut socket, &operators),
        _ => Vec::new(),
    };
    leave(socket);
    let lists = lists.iter().filter_map(|event| operators::held(&secp, event)).collect();
    match stopped {
        Some(why) if given.is_empty() => Err(why),
        _ => Ok(Answered { adverts, lists, full: given.len() >= MAX_EVENTS }),
    }
}

/// A price for a person: millisatoshi as satoshi, with what is below one.
fn sat_shown(msat: u64) -> String {
    match msat % 1000 {
        0 => format!("{} sat", msat / 1000),
        rest => format!("{}.{} sat", msat / 1000, format!("{rest:03}").trim_end_matches('0')),
    }
}

/// What a found exit is, on one line after its name.
fn described(advert: &Advert) -> String {
    match (&advert.terms, advert.access) {
        (Some(terms), _) => {
            let packages: Vec<String> = terms
                .packages
                .iter()
                .map(|p| format!("{} for {} {} sat", bytes_shown(p.bytes), p.term, p.sat))
                .collect();
            let packages =
                if packages.is_empty() { String::new() } else { format!("; packages: {}", packages.join(", ")) };
            format!("paid, {} a GB{packages}", sat_shown(terms.price_msat_per_gb))
        }
        (None, Access::Open) => "open to every fips node".into(),
        (None, Access::AllowList) => "for the nodes its operator adds".into(),
        (None, Access::Paid) => "paid".into(),
    }
}

/// What `fips-exit-client`'s config at `client_config` sets `name` to: the
/// last it gives, its quotes taken off; none where it sets none.
fn client_setting(client_config: &str, name: &str) -> Option<String> {
    std::fs::read_to_string(client_config).ok().and_then(|text| {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once('=').filter(|(key, _)| key.trim() == name))
            .map(|(_, value)| {
                let value = value.trim();
                value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value).to_string()
            })
            .next_back()
    })
}

/// Where this node's history of sessions through exits is
/// (docs/reputation.md): where `fips-exit-client`'s config at
/// `client_config` says (`HISTORY`), or where the daemon keeps it unless
/// told; none where it keeps none.
fn history_path(client_config: &str) -> Option<String> {
    match client_setting(client_config, "HISTORY") {
        Some(path) if path.is_empty() => None,
        Some(path) => Some(path),
        None if std::path::Path::new("/etc/openwrt_release").exists() => Some(history::OPENWRT_PATH.into()),
        None => Some(history::PATH.into()),
    }
}

/// The day of `unix`, as `2026-12-11`.
fn day(unix: u64) -> String {
    date(unix).chars().take(10).collect()
}

/// Bits a second, in Mbit/s.
fn mbit_shown(bps: u64) -> String {
    let mbit = bps as f64 / 1e6;
    if mbit >= 10.0 { format!("{mbit:.0} Mbit/s") } else { format!("{mbit:.1} Mbit/s") }
}

/// A time, for a person: seconds, minutes or hours.
fn span(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds} s"),
        60..3600 => format!("{} min", seconds / 60),
        3600..36000 => format!("{:.1} h", seconds as f64 / 3600.0),
        _ => format!("{} h", (seconds as f64 / 3600.0).round() as u64),
    }
}

/// `n` packages, `of` them said: "1 package", "2 of 3 packages".
fn packages_said(n: usize, of: usize) -> String {
    match (n, of) {
        (1, 1) => "1 package".into(),
        (n, of) if n == of => format!("{n} packages"),
        (n, of) => format!("{n} of {of} packages"),
    }
}

/// What this node's own history says of an exit, at `now`, on a line of its
/// own.
fn history_line(summary: &Summary, now: u64) -> String {
    let sessions = match summary.sessions {
        1 => "1 session".to_string(),
        n => format!("{n} sessions"),
    };
    let last = match now.saturating_sub(summary.last) / history::DAY {
        0 => "last within a day".to_string(),
        1 => "last 1 day ago".to_string(),
        days => format!("last {days} days ago"),
    };
    let over = summary.packages_served + summary.packages_unserved;
    match summary.standing {
        Standing::Worked => {
            let mut said = vec![format!("reached {} of {}", summary.reached, summary.sessions)];
            said.extend(summary.latency_ms.map(|ms| format!("{ms} ms")));
            said.extend(summary.peak_bps.map(mbit_shown));
            said.push(match summary.drops {
                0 => "no drops".into(),
                1 => "1 drop".into(),
                n => format!("{n} drops"),
            });
            match summary.packages_unserved {
                0 if over > 0 => said.push(format!("served as paid ({})", packages_said(over, over))),
                0 => {}
                unserved => said.push(format!("{} not served as paid", packages_said(unserved, over))),
            }
            if let Some(running) = summary.running.filter(|running| running.unserved_seconds > 0) {
                said.push(format!(
                    "the package in use: {} of {} unserved so far",
                    span(running.unserved_seconds),
                    span(running.seconds.saturating_sub(running.paused_seconds))
                ));
            }
            // A pause is no fault, and costs no time; one that comes often
            // is said all the same.
            match summary.pauses {
                0 => {}
                1 => said.push(format!("paused once ({})", span(summary.paused_seconds))),
                n => said.push(format!("paused {n} times ({})", span(summary.paused_seconds))),
            }
            format!("worked for you: {sessions}, {last}; {}", said.join(", "))
        }
        Standing::Avoid => {
            let before = match summary.reached {
                0 => String::new(),
                reached => format!("; reached {reached} of {}", summary.sessions),
            };
            // Not served as paid says more than not reached: it is said
            // where both hold.
            match summary.served_as_paid {
                Some(false) => format!(
                    "avoid: it stopped carrying while it said this node's package was live, in {} (last {}){before}",
                    packages_said(summary.packages_unserved, over),
                    summary.unserved.map_or_else(|| day(summary.last), day)
                ),
                _ => format!(
                    "avoid: the last {} sessions did not reach it (last {}){before}",
                    history::AVOID_AFTER,
                    day(summary.last)
                ),
            }
        }
        Standing::None => format!("used: {sessions}, {last}; none reached it"),
    }
}

/// Of this node's paid purchases at `npub` in the last 90 days, how many
/// were given tokens and how many not (docs/reputation.md, *No tokens*);
/// None where it kept none.
fn purchases(kept: &Kept, npub: &str) -> Option<(usize, usize)> {
    let counted = crate::tokens::counted(&kept.reports(npub), now());
    (counted != (0, 0)).then_some(counted)
}

/// What is said of purchases without tokens, where there were any.
fn tokens_line((given, none): (usize, usize)) -> Option<String> {
    match (given, none) {
        (_, 0) => None,
        (0, 1) => Some("gave no tokens for your purchase there: a problem with it cannot be reported".into()),
        (0, n) => Some(format!("gave no tokens for any of your {n} purchases there: a problem cannot be reported")),
        (given, none) => Some(format!("gave no tokens for {none} of your {} purchases there", given + none)),
    }
}

/// What this node's own history says of an exit, for `--json`.
fn history_json(summary: &Summary) -> Value {
    json!({
        "state": summary.standing.word(),
        "sessions": summary.sessions,
        "reached": summary.reached,
        "last": summary.last,
        "connect_ms": summary.connect_ms,
        "latency_ms": summary.latency_ms,
        "mbit_s": summary.peak_bps.map(|bps| (bps as f64 / 1e5).round() / 10.0),
        "drops": summary.drops,
        "hours": (summary.seconds as f64 / 360.0).round() / 10.0,
        "bytes_to": summary.bytes_to,
        "bytes_from": summary.bytes_from,
        "served_as_paid": summary.served_as_paid,
        "unserved": summary.unserved,
        "packages_served": summary.packages_served,
        "packages_unserved": summary.packages_unserved,
        "running": summary.running.map(|running| json!({
            "seconds": running.seconds,
            "unserved_seconds": running.unserved_seconds,
            "paused_seconds": running.paused_seconds,
        })),
        "pauses": summary.pauses,
        "paused_seconds": summary.paused_seconds,
    })
}

/// Relays to ask, each at its addresses.
pub(crate) type Asking<'r> = [(&'r Relay, Vec<SocketAddr>)];

/// What others can see of the exits `found`, at `at`: asked again of the
/// relays that answered (`answering`, of all those `reachable`), with the
/// blocks their stamps name, kept or from the explorers; and, only where a
/// report of one is named and `client.conf` gives the user's npub, whom the
/// user follows, from the public relays alone. What could not be had is
/// noted.
pub(crate) fn others_of(
    found: &[Found],
    (answering, reachable): (&Asking, &Asking),
    carried: &HashMap<[u8; 32], Vec<&str>>,
    tls: &Arc<rustls::ClientConfig>,
    kept: &Kept,
    around: &mut Around,
    at: u64,
) -> (Vec<Seen>, Option<HashSet<[u8; 32]>>) {
    let keys: Vec<[u8; 32]> = found.iter().filter_map(|exit| identity::npub_key(&exit.npub)).collect();
    let paid: Vec<[u8; 32]> = found
        .iter()
        .filter(|exit| exit.advert.access == Access::Paid)
        .filter_map(|exit| identity::npub_key(&exit.npub))
        .collect();
    let gathered = seen::gather(answering, tls, &keys, &paid, at);
    for (url, why) in &gathered.failed {
        note!(around, "fips-exit-pay: {}: of what others say of the exits: {}", plain(url, 80), plain(why, 160));
    }
    let mut headers = kept.headers();
    let wanted: Vec<u32> =
        seen::heights(&gathered.events, &keys, at).into_iter().filter(|height| !headers.contains_key(height)).collect();
    let given = around.headers;
    let until = Instant::now() + WAIT;
    let ask = |height: u32| match given {
        Some(given) => given(height),
        None => explorer::header(height, tls, until),
    };
    let (had, unknown) = explorer::headers(&wanted, &ask);
    if let Err(why) = kept.keep_headers(&explorer::lasting(&had, at)) {
        note!(around, "fips-exit-pay: the blocks checked are not kept: {}", plain(&why, 200));
    }
    headers.extend(had);
    if let Some(height) = unknown.keys().min() {
        note!(
            around,
            "fips-exit-pay: the blocks that prove exits' age could not all be checked, and an age that needs one is \
             not shown: block {height}: {}",
            plain(&unknown[height], 160)
        );
    }
    let header = |height: u32| headers.get(&height).copied();
    let others: Vec<Seen> = found
        .iter()
        .map(|exit| {
            let Some(key) = identity::npub_key(&exit.npub) else { return Seen::default() };
            let heard = carried.get(&key).is_some_and(|urls| {
                let whole = |url: &&str| {
                    gathered.certificates_from.iter().any(|(from, whole)| from == url && whole.contains(&key))
                };
                urls.iter().any(whole)
            });
            seen::seen(&key, exit.advert.access == Access::Paid, heard, &gathered, &header, &unknown, at)
        })
        .collect();
    let named = others.iter().any(|seen| !seen.named.is_empty());
    let user =
        named.then(|| client_setting(around.client_config, "NOSTR_NPUB")).flatten().filter(|npub| !npub.is_empty());
    let follows = match user.as_deref().map(|npub| (npub, identity::npub_key(npub))) {
        Some((_, Some(user))) => {
            let follows = seen::follows(reachable, tls, &user);
            if follows.is_none() {
                note!(
                    around,
                    "fips-exit-pay: your follow list (NOSTR_NPUB) was not had from a public relay: whom you follow \
                     is not said"
                );
            }
            follows
        }
        Some((npub, None)) => {
            note!(around, "fips-exit-pay: NOSTR_NPUB in client.conf is not an npub: {}", plain(npub, 80));
            None
        }
        None => None,
    };
    (others, follows)
}

/// The names put to an exit's reports, one for each report named: one the
/// user `follows` first, else the earliest; each npub once, those the user
/// follows first. Whether the user follows each, where that is known.
fn names_shown(seen: &Seen, follows: Option<&HashSet<[u8; 32]>>) -> Vec<([u8; 32], Option<bool>)> {
    let followed = |key: &[u8; 32]| follows.map(|follows| follows.contains(key));
    let mut shown: Vec<([u8; 32], Option<bool>)> = Vec::new();
    for (_, names) in &seen.named {
        let Some(key) = names.iter().find(|key| followed(key) == Some(true)).or(names.first()) else { continue };
        if !shown.iter().any(|(known, _)| known == key) {
            shown.push((*key, followed(key)));
        }
    }
    shown.sort_by_key(|(_, followed)| *followed != Some(true));
    shown
}

/// The most npubs named on an exit's line of names.
const NAMES_SHOWN: usize = 3;

/// A number for a person, in thousands: 1,200.
fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut shown = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            shown.push(',');
        }
        shown.push(digit);
    }
    shown
}

/// A share in per mille, as a percentage: 99.5%, 100%.
fn percent(permille: u16) -> String {
    match permille % 10 {
        0 => format!("{}%", permille / 10),
        tenth => format!("{}.{tenth}%", permille / 10),
    }
}

/// A problem reported, for a person.
fn problem_shown(problem: Problem) -> &'static str {
    match problem {
        Problem::Unreachable => "unreachable",
        Problem::NotServed => "paid but not served",
        Problem::Broken => "broken",
        Problem::AdvertWrong => "advert wrong",
    }
}

/// What others can see of an exit, and what its `advert` says of itself,
/// a line each (docs/reputation.md, *Reading reports*, *Reading the age*):
/// its reports and who named them, its token keys, its own figures, and its
/// age.
fn others_lines(seen: &Seen, follows: Option<&HashSet<[u8; 32]>>, advert: &Advert) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(summary) = seen.reports.as_ref().filter(|summary| summary.count > 0) {
        let reports = match summary.count {
            1 => "1 report".to_string(),
            n => format!("{n} reports"),
        };
        let problems: Vec<String> =
            summary.by_problem.iter().map(|(problem, n)| format!("{n} {}", problem_shown(*problem))).collect();
        lines.push(format!("{reports} in 30 days, backed by {} sat: {}", thousands(summary.sat), problems.join(", ")));
        let names = names_shown(seen, follows);
        if !names.is_empty() {
            let shown: Vec<String> = names
                .iter()
                .take(NAMES_SHOWN)
                .map(|(key, followed)| match followed {
                    Some(true) => format!("{} (you follow them)", npub_of(key)),
                    _ => npub_of(key),
                })
                .collect();
            let more = match names.len().saturating_sub(NAMES_SHOWN) {
                0 => String::new(),
                more => format!(", and {more} more"),
            };
            lines.push(format!("{} of them by {}{more}", seen.named.len(), shown.join(", ")));
        }
    }
    match seen.keys {
        Some(Keys::None) => lines.push("gives no tokens".into()),
        Some(Keys::Changed) => lines.push("changed its token keys in this period".into()),
        Some(Keys::Given) | None => {}
    }
    let mut says: Vec<String> = Vec::new();
    says.extend(advert.uplink_mbit.map(|mbit| format!("{mbit} Mbit/s")));
    says.extend(advert.up_permille.map(|permille| format!("up {} of 30 days", percent(permille))));
    // A band, by its lower bound: never the number (ACTIVE_BANDS).
    says.extend(advert.active_packages.map(|band| format!("{}+ active packages", thousands(u64::from(band)))));
    if !says.is_empty() {
        lines.push(format!("it says: {}", says.join(", ")));
    }
    if let Some(age) = &seen.age {
        let certified = match age.periods {
            1 => "certified this period".to_string(),
            periods => format!("certified {} of the {periods} periods since", age.certified),
        };
        lines.push(format!("on Nostr since {} (proven), {certified}", day(age.since)));
    }
    lines
}

/// The relays `--relays` names (`default` where it does not), each once.
pub(crate) fn relays_asked(asked: &Asked) -> Result<Vec<Relay>, Stop> {
    let mut relays: Vec<Relay> = Vec::new();
    for url in named_relays(asked.value("--relays").unwrap_or("default")) {
        let named = relay(url).map_err(Stop::Usage)?;
        if !relays.iter().any(|known| known.which() == named.which()) {
            relays.push(named);
        }
    }
    if relays.is_empty() || relays.len() > MAX_RELAYS {
        return Err(Stop::Usage(format!(
            "--relays: one to {MAX_RELAYS} relays (default is {} of them)",
            DEFAULT_RELAYS.len()
        )));
    }
    Ok(relays)
}

/// Relays, or the local network, that gave nothing, and why: by URL.
pub(crate) type Missed = Vec<(String, String)>;

/// Where each relay is, looked up one after the other: those that can be
/// asked, at their addresses, and why the others cannot.
pub(crate) fn reachable<'r>(relays: &'r [Relay], around: &Around) -> (Vec<(&'r Relay, Vec<SocketAddr>)>, Missed) {
    let mut failed: Vec<(String, String)> = Vec::new();
    let mut asking = Vec::new();
    for relay in relays.iter() {
        match (around.resolve)(&relay.host, relay.port) {
            Ok(at) if !at.is_empty() && relay.tls => asking.push((relay, at)),
            Ok(at) if !at.is_empty() => {
                // On the mesh, and so without TLS: only at the address that
                // follows from the npub, which fips carries to its holder
                // and to nobody else. Said to be elsewhere, it is not asked.
                let npub = relay.host.trim_end_matches(".fips");
                let its = identity::npub_key(npub).map(|key| IpAddr::V6(identity::key_address(&key)));
                let mesh: Vec<SocketAddr> = at.iter().copied().filter(|at| Some(at.ip()) == its).collect();
                if mesh.is_empty() {
                    let said = at.first().map_or(String::new(), |at| at.ip().to_string());
                    failed
                        .push((relay.url.clone(), format!("said to be at {said}, not the npub's address: not asked")));
                } else {
                    asking.push((relay, mesh));
                }
            }
            Ok(_) => failed.push((relay.url.clone(), "no address".into())),
            Err(e) => failed.push((relay.url.clone(), e.to_string())),
        }
    }
    (asking, failed)
}

/// `find [--country CC] [--free | --paid] [--operator <npub>] [--relays "<url> ..."] [--no-lan]
/// [--history <file>] [--state <dir>] [--json]`.
pub(crate) fn find(asked: &Asked, around: &mut Around) -> Result<u8, Stop> {
    let relays = relays_asked(asked)?;
    let country = asked.value("--country").map(str::to_ascii_uppercase);
    let access = match (asked.has("--free"), asked.has("--paid")) {
        (true, _) => Some(Access::Open),
        (_, true) => Some(Access::Paid),
        _ => None,
    };
    let (asking, mut failed) = reachable(&relays, around);
    let tls = tls_config().map_err(Stop::Failed)?;
    // The local network listened to meanwhile.
    let listen = !asked.has("--no-lan");
    let lan = around.lan;
    let asked_at = now();
    let (answers, heard): (Vec<(&Relay, RelayAnswer)>, Option<Given>) = std::thread::scope(|scope| {
        let heard = listen.then(|| scope.spawn(|| lan(LAN_WAIT)));
        let asked: Vec<_> =
            asking.iter().map(|(relay, at)| (*relay, scope.spawn(|| ask(relay, at, &tls, asked_at)))).collect();
        let answers = asked
            .into_iter()
            .map(|(relay, thread)| (relay, thread.join().unwrap_or_else(|_| Err("failed".into()))))
            .collect();
        (answers, heard.map(|thread| thread.join().unwrap_or_else(|_| Err("failed".into()))))
    });
    let secp = secp256k1::Secp256k1::verification_only();
    let (mut events, mut list_events, mut answered) = (Vec::new(), Vec::new(), 0);
    // The relays that answered, and which of them carried each exit's
    // advert: asked again, for what others can see of those listed.
    let mut answered_by: Vec<&str> = Vec::new();
    let mut carried: HashMap<[u8; 32], Vec<&str>> = HashMap::new();
    for (relay, answer) in answers {
        match answer {
            Ok(given) => {
                answered += 1;
                answered_by.push(&relay.url);
                for advert in &given.adverts {
                    carried.entry(advert.pubkey).or_default().push(&relay.url);
                }
                if given.full {
                    let why = format!("it gave as many adverts as were asked for ({MAX_EVENTS}), and may have more");
                    failed.push((relay.url.clone(), why));
                }
                events.extend(given.adverts);
                list_events.extend(given.lists);
            }
            Err(why) => failed.push((relay.url.clone(), why)),
        }
    }
    // Who announced an advert that holds on this network.
    let mut announced_here: Vec<String> = Vec::new();
    match heard {
        Some(Ok(given)) => {
            for event in given.iter().filter_map(|event| verified(&secp, event)) {
                let npub = npub_of(&event.pubkey);
                if !announced_here.contains(&npub) {
                    announced_here.push(npub);
                }
                events.push(event);
            }
        }
        Some(Err(why)) => failed.push(("this network".into(), why)),
        None => {}
    }
    for (url, why) in &failed {
        note!(around, "fips-exit-pay: {}: {}", plain(url, 80), plain(why, 160));
    }
    // What this node's own history says of each (docs/reputation.md): no
    // file, nothing said.
    // Whether it said: none there is a history of nothing; none named, or
    // one that cannot be read, says nothing.
    let (sessions, history_said): (Vec<Session>, bool) =
        match asked.value("--history").map(str::to_string).or_else(|| history_path(around.client_config)) {
            None => (Vec::new(), false),
            Some(path) => match std::fs::read_to_string(&path) {
                Ok(text) => (history::parse(&text), true),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (Vec::new(), true),
                Err(e) => {
                    note!(around, "fips-exit-pay: {}: {e}", plain(&path, 120));
                    (Vec::new(), false)
                }
            },
        };
    let at = now();
    let kept = Kept::at(asked.value("--state"), around.env);
    // Each package weighs what this node paid for it, as it kept that.
    let summary_of = |npub: &str| {
        let bought = kept.bought(npub);
        let sat_of = |package: &str| bought.get(package).copied();
        identity::npub_key(npub)
            .and_then(|key| history::summary_weighed(&sessions, identity::key_address(&key), at, &sat_of))
    };
    // Who runs each, where the exit names an organization and the
    // organization's own newest list, from a relay now or kept from before,
    // names the exit too (docs/reputation.md, phase 5).
    let kept_lists = kept.lists().unwrap_or_else(|why| {
        note!(around, "fips-exit-pay: the operators' lists kept are not read: {}", plain(&why, 200));
        Vec::new()
    });
    let lists = operators::merged(
        operators::newest(&list_events, at),
        kept_lists.into_iter().map(|(known, _)| known).collect(),
    );
    let runs = |found: &Found| {
        let exit = identity::npub_key(&found.npub).map(|key| hex(&key))?;
        operators::run_by(found.advert.operator.as_deref(), &exit, &lists)
    };
    let only = asked.value("--operator").and_then(identity::npub_key).map(|key| hex(&key));
    let (found, all) = select(
        &events,
        at,
        country.as_deref(),
        access,
        &|found| only.as_ref().is_none_or(|only| runs(found).is_some_and(|(known, _)| known.operator == *only)),
        &|npub| summary_of(npub).map_or(Standing::None, |summary| summary.standing),
    );
    let run: Vec<Option<&(operators::Known, bool)>> = found.iter().map(runs).collect();
    // Kept: the newer list of each operator kept already, and of each shown
    // now; never one that the newest advert of an exit this node used names.
    // That is the exit's word, signed with its key: a list naming the exit
    // is anyone's (docs/reputation.md, phase 5, Kept). Of every advert read,
    // not only those listed. An exit leaves it only where the history said
    // it is not in it: a history that could not be read takes nothing away.
    let used: std::collections::HashSet<std::net::Ipv6Addr> = sessions.iter().map(|session| session.exit).collect();
    let own = |exit: &str| operators::key_of(exit).is_some_and(|key| used.contains(&identity::key_address(&key)));
    let named_by_own: std::collections::HashMap<String, (Option<String>, u64)> = newest_adverts(&events, at)
        .into_iter()
        .filter_map(|found| {
            let exit = identity::npub_key(&found.npub).map(|key| hex(&key))?;
            own(&exit).then_some((exit, (found.advert.operator, found.created_at)))
        })
        .collect();
    let still_own = |exit: &str| !history_said || own(exit);
    let shown: Vec<&str> = run.iter().flatten().map(|(known, _)| known.operator.as_str()).collect();
    let newest: Vec<&operators::Known> = lists.values().map(|(known, _)| known).collect();
    if let Err(why) = kept.keep_lists(&newest, &shown, &named_by_own, &still_own, at) {
        note!(around, "fips-exit-pay: the operators' lists are not kept: {}", plain(&why, 200));
    }
    let summaries: Vec<Option<Summary>> = found.iter().map(|exit| summary_of(&exit.npub)).collect();
    // When each was first listed here: how long it has been around, for
    // this node.
    let listed: Vec<&str> = found.iter().map(|exit| exit.npub.as_str()).collect();
    let known = match kept.seen(&listed, at) {
        Ok(known) => known,
        Err(why) => {
            note!(around, "fips-exit-pay: when exits were first listed is not noted: {}", plain(&why, 200));
            HashMap::new()
        }
    };
    // Of those listed, the ones announced here: what the count says, and
    // what keeps an answer from no relay from being a failure.
    let here: Vec<&String> = found.iter().map(|exit| &exit.npub).filter(|npub| announced_here.contains(npub)).collect();
    if answered == 0 && here.is_empty() {
        let lan = if listen { ", and no exit is announced on this network" } else { "" };
        return Err(Stop::Failed(format!("no relay answered{lan}")));
    }
    if all > found.len() {
        note!(
            around,
            "fips-exit-pay: {} more exits are not shown (anyone can publish an advert): --country, --free or --paid \
             narrow it",
            all - found.len()
        );
    }
    let answering: Vec<(&Relay, Vec<SocketAddr>)> =
        asking.iter().filter(|(relay, _)| answered_by.contains(&relay.url.as_str())).cloned().collect();
    let (others, follows) = others_of(&found, (&answering, &asking), &carried, &tls, &kept, around, at);
    if asked.has("--json") {
        for (((exit, summary), run_by), seen) in found.iter().zip(&summaries).zip(&run).zip(&others) {
            let advert = &exit.advert;
            let terms = advert.terms.as_ref().map(|terms| {
                json!({
                    "price_msat_per_gb": terms.price_msat_per_gb,
                    "methods": terms.methods.iter().map(|method| method.word()).collect::<Vec<_>>(),
                    "port": terms.port,
                    "mints": terms.mints,
                    "packages": terms.packages.iter().map(|p| match p.term {
                        Term::Days(days) => json!({ "id": p.id, "bytes": p.bytes, "sat": p.sat, "days": days }),
                        Term::Seconds(seconds) => {
                            json!({ "id": p.id, "bytes": p.bytes, "sat": p.sat, "seconds": seconds })
                        }
                    }).collect::<Vec<_>>(),
                })
            });
            let line = json!({
                "npub": exit.npub, "name": advert.name, "about": advert.about, "access": advert.access.word(),
                "country": advert.country, "created_at": exit.created_at, "expires": advert.expires, "terms": terms,
                "announced_on_this_network": here.contains(&&exit.npub),
                "history": summary.as_ref().map(history_json), "known_since": known.get(&exit.npub),
                "tokens": purchases(&kept, &exit.npub).map(|(given, none)| json!({ "given": given, "none": none })),
                "operator": run_by.map(|(known, current)| json!({
                    "npub": operators::key_of(&known.operator).map(|key| npub_of(&key)),
                    "name": known.list.name, "about": known.list.about,
                    "list_at": known.created_at, "current": current,
                })),
                "reports": seen.reports.as_ref().map(|summary| json!({
                    "count": summary.count,
                    "sat": summary.sat,
                    "by_problem": summary.by_problem.iter()
                        .map(|(problem, n)| (problem.word().to_string(), json!(n)))
                        .collect::<serde_json::Map<String, Value>>(),
                    "named": names_shown(seen, follows.as_ref()).iter().map(|(key, followed)| json!({
                        "npub": npub_of(key), "follow": followed,
                    })).collect::<Vec<_>>(),
                })),
                "token_keys": seen.keys.map(Keys::word),
                "age": seen.age.as_ref().map(|age| json!({
                    "since": age.since, "first_period": age.first,
                    "certified": age.certified, "periods": age.periods,
                })),
                "age_not_shown": seen.age_not_shown,
                "says": (advert.uplink_mbit.is_some() || advert.up_permille.is_some()
                    || advert.active_packages.is_some())
                .then(|| json!({
                    "uplink_mbit": advert.uplink_mbit, "up_permille": advert.up_permille,
                    "active_packages": advert.active_packages,
                })),
            });
            say!(around, "{}", ascii(&line));
        }
        return Ok(DONE);
    }
    let of = match (&country, access) {
        (Some(country), Some(access)) => format!(" ({}, in {country})", access.word()),
        (Some(country), None) => format!(" (in {country})"),
        (None, Some(access)) => format!(" ({})", access.word()),
        (None, None) => String::new(),
    };
    let lan = match (listen, here.len()) {
        (false, _) => String::new(),
        (true, 0) => ", none announced on this network".into(),
        (true, n) => format!(", {n} announced on this network"),
    };
    say!(around, "{all} exit(s){of}, from {answered} of {} relay(s){lan}", relays.len());
    for (((exit, summary), run_by), seen) in found.iter().zip(&summaries).zip(&run).zip(&others) {
        let advert = &exit.advert;
        let name = if advert.name.is_empty() { "(no name)".to_string() } else { plain(&advert.name, 40) };
        let place = advert.country.as_deref().map(|c| format!(", said to be in {c}")).unwrap_or_default();
        say!(around, "\n{name}{place}: {}", described(advert));
        if !advert.about.is_empty() {
            say!(around, "  {}", plain(&advert.about, 200));
        }
        let lan = if here.contains(&&exit.npub) { " (announced on this network)" } else { "" };
        say!(around, "  {}{lan}", exit.npub);
        if let Some((known, current)) = run_by {
            let name = if known.list.name.is_empty() {
                String::new()
            } else {
                format!("\"{}\", ", plain(&known.list.name, 40))
            };
            let npub = operators::key_of(&known.operator).map(|key| npub_of(&key)).unwrap_or_default();
            // Kept here: no relay reached, or none has a list as new.
            let kept = match (*current, answered) {
                (true, _) => String::new(),
                (false, 0) => format!(" (its list of {}; no relay reached)", day(known.created_at)),
                (false, _) => format!(" (its list of {}, kept here)", day(known.created_at)),
            };
            say!(around, "  run by {name}{npub}{kept}");
        }
        if let Some(summary) = summary {
            say!(around, "  {}", history_line(summary, at));
        }
        if let Some(said) = purchases(&kept, &exit.npub).and_then(tokens_line) {
            say!(around, "  {said}");
        }
        let unserved = summary.as_ref().map_or(&[][..], |summary| &summary.unserved_packages[..]);
        if let Some(command) = crate::report::not_served(&kept, &exit.npub, unserved, at) {
            say!(around, "  report it: {command}");
        }
        for line in others_lines(seen, follows.as_ref(), advert) {
            say!(around, "  {line}");
        }
        // Not on the day it was first listed: that says nothing yet.
        if let Some(&first) = known.get(&exit.npub).filter(|&&first| at.saturating_sub(first) >= history::DAY) {
            say!(around, "  known since {}", day(first));
        }
    }
    if !found.is_empty() {
        let own = if summaries.iter().any(Option::is_some) {
            "\nWorked for you, avoid and used: this node's own sessions through it (docs/reputation.md)."
        } else {
            ""
        };
        let organization = if run.iter().any(Option::is_some) {
            "\nRun by: the organization the exit names, whose own list of its exits names it too; the name is the \
             organization's word, its npub what was checked."
        } else {
            ""
        };
        say!(
            around,
            "\nWhat each says is its operator's word. To go through one: sudo fips-exit-client use <npub>.\n\
             At a paid one, first: fips-exit-pay terms <npub>, and buy.{own}{organization}"
        );
    }
    Ok(DONE)
}

/// Is `code` a country `--country` may name, in either case?
pub fn country_ok(code: &str) -> bool {
    is_country(&code.to_ascii_uppercase())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An advert as the exit's own publisher signs one (`build_event` in
    /// the `fips-exit` script, with the key 07…07 and no auxiliary
    /// randomness): a name with quotes, a backslash and letters beyond
    /// ASCII, and a note with a tab, for NIP-01's serialization.
    const PUBLISHED: &str = r#"{"id": "2111c36cf93d927f20e11fff644a2375ad14bd02e57e9e7a0268b5bc10426406", "pubkey": "989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f", "created_at": 1764000000, "kind": 30078, "tags": [["d", "fips-exit"], ["v", "1"], ["access", "paid"], ["name", "Café \"Ünï\" \\ exit"], ["about", "tab\there, and a line"], ["country", "IE"], ["price", "50000"], ["pay", "bolt11", "cashu"], ["port", "5170"], ["package", "1gb", "1000000000", "50", "1"], ["expiration", "1764086400"]], "content": "", "sig": "36e0a57fc0717cb9f9c3bb99227d6db5edb7ede4374c36a166fed076a586507d8362456309426f9373124eafc9f5c6f61de9ddbd54095207404f92aaf33b42d7"}"#;
    const NOW: u64 = 1_764_000_100;

    fn published() -> Value {
        serde_json::from_str(PUBLISHED).unwrap()
    }

    /// An event signed here, with secret key `secret` repeated.
    pub fn signed(secret: u8, created_at: u64, tags: &Value) -> Value {
        signed_saying(secret, created_at, tags, "")
    }

    pub fn signed_saying(secret: u8, created_at: u64, tags: &Value, content: &str) -> Value {
        signed_as(secret, created_at, u64::from(KIND), tags, content)
    }

    /// An event of `kind` signed here, with secret key `secret` repeated.
    pub fn signed_as(secret: u8, created_at: u64, kind: u64, tags: &Value, content: &str) -> Value {
        let secp = secp256k1::Secp256k1::new();
        let keypair = secp256k1::Keypair::from_seckey_slice(&secp, &[secret; 32]).unwrap();
        let pubkey = hex(&keypair.x_only_public_key().0.serialize());
        let said = serde_json::to_string(&json!([0, pubkey, created_at, kind, tags, content])).unwrap();
        let id: [u8; 32] = Sha256::digest(said.as_bytes()).into();
        let sig = secp.sign_schnorr_no_aux_rand(&secp256k1::Message::from_digest(id), &keypair);
        json!({ "id": hex(&id), "pubkey": pubkey, "created_at": created_at, "kind": kind, "tags": tags,
                "content": content, "sig": hex(&sig.serialize()) })
    }

    pub fn advert_tags(name: &str, access: &str, country: &str, expires: u64) -> Value {
        json!([
            ["d", "fips-exit"],
            ["v", "1"],
            ["access", access],
            ["name", name],
            ["country", country],
            ["expiration", expires.to_string()]
        ])
    }

    #[test]
    fn an_event_counts_only_as_its_author_signed_it() {
        let secp = secp256k1::Secp256k1::verification_only();
        let event = verified(&secp, &published()).expect("the publisher's own event");
        assert_eq!(event.created_at, 1_764_000_000);
        assert_eq!(event.tags[3], vec!["name".to_string(), "Café \"Ünï\" \\ exit".to_string()]);
        // Anything changed, and it is not the author's any more.
        let changes: [(&str, Value); 7] = [
            ("created_at", json!(1_764_000_001u64)),
            ("kind", json!(1)),
            ("content", json!("x")),
            ("tags", json!([["d", "fips-exit"]])),
            ("pubkey", json!("89c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f9")),
            ("id", json!("3111c36cf93d927f20e11fff644a2375ad14bd02e57e9e7a0268b5bc10426406")),
            (
                "sig",
                json!(
                    "46e0a57fc0717cb9f9c3bb99227d6db5edb7ede4374c36a166fed076a586507d8362456309426f9373124eafc9f5c6f61de9ddbd54095207404f92aaf33b42d7"
                ),
            ),
        ];
        for (field, value) in changes {
            let mut changed = published();
            changed[field] = value;
            assert_eq!(verified(&secp, &changed), None, "{field}");
        }
        // Hex in capitals, a number as text, a tag that is not strings.
        let mut odd = published();
        odd["id"] = json!(odd["id"].as_str().unwrap().to_uppercase());
        assert_eq!(verified(&secp, &odd), None);
        let mut odd = published();
        odd["created_at"] = json!("1764000000");
        assert_eq!(verified(&secp, &odd), None);
        let mut odd = published();
        odd["tags"][0][1] = json!(5);
        assert_eq!(verified(&secp, &odd), None);
        // One signed here is read the same way.
        let mine = signed(9, NOW, &advert_tags("mine", "open", "DE", NOW + 3600));
        assert!(verified(&secp, &mine).is_some());
    }

    #[test]
    fn an_npub_is_its_key() {
        let key = [7u8; 32];
        assert_eq!(identity::npub_key(&npub_of(&key)), Some(key));
        let event = verified(&secp256k1::Secp256k1::verification_only(), &published()).unwrap();
        assert_eq!(identity::npub_key(&npub_of(&event.pubkey)), Some(event.pubkey));
        assert_eq!(
            npub_of(&identity::npub_key("npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl").unwrap()),
            "npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl"
        );
    }

    #[test]
    fn the_newest_of_each_exit_as_asked() {
        let secp = secp256k1::Secp256k1::verification_only();
        let events: Vec<Event> = [
            signed(1, NOW - 50, &advert_tags("old name", "open", "DE", NOW + 3600)),
            signed(1, NOW - 10, &advert_tags("beta", "open", "DE", NOW + 3600)),
            signed(2, NOW - 10, &advert_tags("Alpha", "allow-list", "FR", NOW + 3600)),
            // Over already.
            signed(3, NOW - 10, &advert_tags("gone", "open", "DE", NOW - 1)),
            // Newest of its exit and odd: that exit is not listed, though an
            // older advert of it was in order.
            signed(4, NOW - 50, &advert_tags("was fine", "open", "DE", NOW + 3600)),
            signed(4, NOW - 10, &advert_tags("odd", "free-for-all", "DE", NOW + 3600)),
            // Not an advert at all.
            signed(5, NOW - 10, &json!([["d", "something-else"], ["v", "1"], ["access", "open"]])),
            published(),
        ]
        .iter()
        .filter_map(|event| verified(&secp, event))
        .collect();
        let names = |(found, all): (Vec<Found>, usize)| {
            assert_eq!(found.len(), all);
            found.into_iter().map(|f| f.advert.name).collect::<Vec<_>>()
        };
        assert_eq!(
            names(select(&events, NOW, None, None, &|_| true, &|_| Standing::None)),
            ["Alpha", "beta", "Café \"Ünï\" \\ exit"]
        );
        assert_eq!(names(select(&events, NOW, Some("DE"), None, &|_| true, &|_| Standing::None)), ["beta"]);
        assert_eq!(
            names(select(&events, NOW, None, Some(Access::Paid), &|_| true, &|_| Standing::None)),
            ["Café \"Ünï\" \\ exit"]
        );
        assert_eq!(names(select(&events, NOW, None, Some(Access::Open), &|_| true, &|_| Standing::None)), ["beta"]);
        let (paid, _) = select(&events, NOW, Some("IE"), None, &|_| true, &|_| Standing::None);
        assert_eq!(paid[0].npub, npub_of(&unhex::<32>(&published()["pubkey"]).unwrap()));
        assert_eq!(paid[0].advert.terms.as_ref().unwrap().price_msat_per_gb, 50_000);
        assert_eq!(described(&paid[0].advert), "paid, 50 sat a GB; packages: 1 GB for 1 day 50 sat");
    }

    #[test]
    fn what_worked_comes_first_and_what_to_avoid_last() {
        let secp = secp256k1::Secp256k1::verification_only();
        let events: Vec<Event> = [
            signed(1, NOW - 10, &advert_tags("Alpha", "open", "DE", NOW + 3600)),
            signed(2, NOW - 10, &advert_tags("beta", "open", "DE", NOW + 3600)),
            signed(3, NOW - 10, &advert_tags("gamma", "open", "DE", NOW + 3600)),
        ]
        .iter()
        .filter_map(|event| verified(&secp, event))
        .collect();
        let standing = |npub: &str| {
            let secret = identity::npub_key(npub).and_then(|key| {
                (1..=3u8)
                    .find(|&s| npub_of(&unhex::<32>(&signed(s, 0, &json!([]))["pubkey"]).unwrap()) == npub_of(&key))
            });
            match secret {
                Some(1) => Standing::Avoid,
                Some(3) => Standing::Worked,
                _ => Standing::None,
            }
        };
        let (found, _) = select(&events, NOW, None, None, &|_| true, &standing);
        let names: Vec<&str> = found.iter().map(|f| f.advert.name.as_str()).collect();
        assert_eq!(names, ["gamma", "beta", "Alpha"]);
    }

    /// A history line, as the daemon writes one.
    fn session_line(exit: std::net::Ipv6Addr, start: u64, reached: bool, more: &str) -> String {
        format!("start={start} end={} exit={exit} reached={} {more}\n", start + 3600, u8::from(reached))
    }

    /// An exit that stopped carrying while it said this node's package was
    /// live: said of its packages that are over, each judged whole.
    #[test]
    fn not_served_as_paid_is_said() {
        let (now, day) = (1_800_000_000, history::DAY);
        let exit: std::net::Ipv6Addr = "fd12:3456::1".parse().unwrap();
        let line = |text: &str| history_line(&history::summary(&history::parse(text), exit, now).unwrap(), now);
        let session = |back: u64, tail: &str| {
            format!(
                "start={} end={} exit={exit} reached=1 drops=0 seconds=600 bytes_to=1 bytes_from=1 {tail}\n",
                now - back * day,
                now - back * day + 600
            )
        };
        let unserved = session(
            5,
            &format!("unserved={} package=p1111111111111111 over=1 unserved_seconds=300", now - 5 * day + 100),
        );
        let served = session(1, "package=p2222222222222222 over=1");
        assert_eq!(
            line(&unserved),
            format!(
                "avoid: it stopped carrying while it said this node's package was live, in 1 package (last {}); reached 1 of 1",
                day_of(now - 5 * day + 100)
            )
        );
        assert!(
            line(&format!("{unserved}{served}")).ends_with("no drops, 1 of 2 packages not served as paid"),
            "one of each, weighing the same: not avoid"
        );
        assert!(line(&served).ends_with("no drops, served as paid (1 package)"));
        let unreached: String = [3, 2, 1]
            .iter()
            .map(|back| {
                format!(
                    "start={} end={} exit={exit} reached=0 drops=0 seconds=60 bytes_to=1 bytes_from=0\n",
                    now - back * day,
                    now - back * day + 60
                )
            })
            .collect();
        assert!(
            line(&format!("{unserved}{unreached}")).starts_with("avoid: it stopped carrying while"),
            "both: not served says more"
        );
        assert!(line(&unreached).starts_with("avoid: the last 3 sessions did not reach it"));
        // A package in use is not judged yet; what of it went unserved so
        // far is said.
        let running = session(1, &format!("package=p3333333333333333 until={} unserved_seconds=300", now + day));
        assert!(line(&running).ends_with("no drops, the package in use: 5 min of 10 min unserved so far"));
        // Pauses are said apart, and the time paused is not the package's
        // in use.
        let paused = session(
            1,
            &format!("package=p3333333333333333 until={} unserved_seconds=60 pauses=2 paused_seconds=240", now + day),
        );
        assert!(
            line(&paused)
                .ends_with("no drops, the package in use: 1 min of 6 min unserved so far, paused 2 times (4 min)"),
            "{}",
            line(&paused)
        );
        let once = session(1, "package=p2222222222222222 over=1 pauses=1 paused_seconds=30");
        assert!(line(&once).ends_with("no drops, served as paid (1 package), paused once (30 s)"), "{}", line(&once));
    }

    #[test]
    fn what_this_node_had_through_each_is_shown() {
        let now = crate::now();
        let day = history::DAY;
        let heard = vec![
            signed(21, now, &advert_tags("Alpha", "open", "DE", now + 3600)),
            signed(22, now, &advert_tags("beta", "open", "DE", now + 3600)),
            signed(23, now, &advert_tags("gamma", "open", "DE", now + 3600)),
        ];
        let address = |event: &Value| identity::key_address(&unhex::<32>(&event["pubkey"]).unwrap());
        let npub = |event: &Value| npub_of(&unhex::<32>(&event["pubkey"]).unwrap());
        let dir = std::env::temp_dir().join(format!("fips-exit-pay-test-{}-find-history", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // gamma worked; Alpha's newest three did not reach it, on two days.
        let mut text = String::from("# fips-exit-client\n");
        text += &session_line(
            address(&heard[2]),
            now - 3 * day - 7200,
            true,
            "connect_ms=150 latency_ms=42 peak_bps=18000000 drops=1 seconds=3600 bytes_to=10 bytes_from=20 paid=1 \
             package=p0123456789abcdef over=1",
        );
        for back in [2 * day, day, 2 * 3600] {
            text += &session_line(address(&heard[0]), now - back - 3600, false, "seconds=60");
        }
        std::fs::write(dir.join("history"), text).unwrap();
        // Alpha was first listed here long ago.
        std::fs::write(dir.join("seen"), format!("{} 1764000000 1764000000\n", npub(&heard[0]))).unwrap();
        let find = |json: bool, config: &str| {
            let config_path = dir.join("client.conf");
            std::fs::write(&config_path, config).unwrap();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut line: Vec<String> =
                ["find", "--relays", &format!("ws://{NODE}.fips"), "--state"].iter().map(|w| w.to_string()).collect();
            line.push(dir.to_str().unwrap().into());
            if json {
                line.push("--json".into());
            }
            let ended = crate::run(
                &line,
                &mut Around {
                    out: &mut out,
                    err: &mut err,
                    input: &mut std::io::empty(),
                    env: &|_| None,
                    resolve: &|_, _| Err(io::Error::other("no such host")),
                    tty: false,
                    pace: None,
                    client_config: config_path.to_str().unwrap(),
                    lan: &|_| Ok(heard.clone()),
                    certificates: None,
                    headers: None,
                },
            );
            assert_eq!(ended, DONE, "{}", String::from_utf8_lossy(&err));
            String::from_utf8(out).unwrap()
        };
        let history = format!("HISTORY={}\n", dir.join("history").display());
        let out = find(false, &history);
        let at = |name: &str| out.find(&format!("\n{name}, said to be in DE")).unwrap_or_else(|| panic!("{out}"));
        assert!(at("gamma") < at("beta") && at("beta") < at("Alpha"), "{out}");
        assert!(
            out.contains(&format!(
                "  {} (announced on this network)\n  worked for you: 1 session, last 3 days ago; reached 1 of 1, 42 ms, 18 Mbit/s, 1 drop, served as paid (1 package)\n",
                npub(&heard[2])
            )),
            "{out}"
        );
        assert!(
            out.contains(&format!(
                "  {} (announced on this network)\n  avoid: the last 3 sessions did not reach it (last {})\n  known since 2025-11-24\n",
                npub(&heard[0]),
                day_of(now - 2 * 3600)
            )),
            "{out}"
        );
        assert!(
            out.contains(&format!("  {} (announced on this network)\n\nAlpha,", npub(&heard[1]))),
            "nothing of beta: {out}"
        );
        assert!(out.contains("this node's own sessions"), "{out}");
        let json = find(true, &history);
        let lines: Vec<Value> = json.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        assert_eq!(lines[0]["name"], "gamma");
        assert_eq!(lines[0]["history"]["state"], "worked");
        assert_eq!(lines[0]["history"]["mbit_s"], 18.0);
        assert_eq!(lines[0]["history"]["hours"], 1.0);
        assert_eq!(lines[0]["history"]["connect_ms"], 150);
        assert_eq!(lines[0]["history"]["served_as_paid"], true);
        assert_eq!(lines[1]["history"], Value::Null);
        assert_eq!(lines[2]["history"]["state"], "avoid");
        assert_eq!(lines[2]["history"]["served_as_paid"], Value::Null, "no session was paid");
        // No relay was asked: nothing of what others can see.
        for key in ["reports", "token_keys", "age", "age_not_shown", "says"] {
            assert_eq!(lines[0][key], Value::Null, "{key}");
        }
        assert_eq!(lines[2]["known_since"], 1764000000);
        assert!(lines[0]["known_since"].as_u64().is_some_and(|first| first + 60 > now), "noted now");
        // No history kept: nothing said, the list by name.
        let out = find(false, "HISTORY=\n");
        assert!(!out.contains("worked for you") && !out.contains("this node's own"), "{out}");
        assert!(out.find("\nAlpha,").unwrap() < out.find("\ngamma,").unwrap(), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn day_of(unix: u64) -> String {
        day(unix)
    }

    /// The TXT record of an announcement as a map, and its value of a key.
    fn txt_of(strings: &[&str]) -> std::collections::HashMap<String, Vec<u8>> {
        strings
            .iter()
            .map(|s| {
                let (k, v) = s.split_once('=').unwrap();
                (k.to_string(), v.as_bytes().to_vec())
            })
            .collect()
    }

    #[test]
    fn an_announcement_is_read_as_the_vector_says() {
        let vector: Value = serde_json::from_str(include_str!("../../proto/vectors/mdns.json")).unwrap();
        let strings: Vec<&str> = vector["txt"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
        let txt = txt_of(&strings);
        let read = announced(&|key| txt.get(key).cloned()).unwrap();
        assert_eq!(read, vector["event"]);
        let secp = secp256k1::Secp256k1::verification_only();
        let event = verified(&secp, &read).expect("the announced advert holds");
        assert_eq!(format!("npub={}", npub_of(&event.pubkey)), strings[1], "the npub beside it is its author's");
        // A piece missing, another version, none at all, or too much: nothing.
        let mut gap = txt.clone();
        gap.remove("e1");
        assert_eq!(announced(&|key| gap.get(key).cloned()), None);
        let mut other = txt.clone();
        other.insert("v".into(), b"2".to_vec());
        assert_eq!(announced(&|key| other.get(key).cloned()), None);
        assert_eq!(announced(&|key| (key == "v").then(|| b"1".to_vec())), None);
        // An object of JSON in pieces of 255 bytes: read up to the limit, not past it.
        let object = |bytes: usize| {
            let text = format!("{{\"a\":\"{}\"}}", "x".repeat(bytes - 8));
            move |key: &str| match key {
                "v" => Some(b"1".to_vec()),
                _ => {
                    let i: usize = key.strip_prefix('e')?.parse().ok()?;
                    text.as_bytes().chunks(255).nth(i).map(<[u8]>::to_vec)
                }
            }
        };
        assert!(announced(&object(MAX_ANNOUNCED)).is_some());
        assert_eq!(announced(&object(MAX_ANNOUNCED + 1)), None);
        const { assert!(MAX_ANNOUNCED < MAX_PIECES * 255, "the limit is reached before the pieces run out") };
        // A piece changed: read, but it does not hold.
        let mut changed = txt.clone();
        let e0 = String::from_utf8(changed["e0"].clone()).unwrap().replacen("1800000000", "1800000001", 1);
        changed.insert("e0".into(), e0.into_bytes());
        assert_eq!(verified(&secp, &announced(&|key| changed.get(key).cloned()).unwrap()), None);
    }

    #[test]
    fn what_is_announced_here_is_listed_with_or_without_relays() {
        let now = crate::now();
        let here = signed(11, now, &advert_tags("next door", "open", "DE", now + 3600));
        let mut forged = signed(12, now, &advert_tags("forged", "open", "DE", now + 3600));
        forged["tags"][4][1] = json!("changed after signing");
        let heard = vec![here.clone(), forged, json!({"not": "an event"})];
        let find = |args: &[&str]| {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut line = vec!["find".to_string(), "--relays".into(), format!("ws://{NODE}.fips")];
            line.extend(args.iter().map(|a| a.to_string()));
            let ended = crate::run(
                &line,
                &mut Around {
                    out: &mut out,
                    err: &mut err,
                    input: &mut std::io::empty(),
                    env: &|_| None,
                    // No relay is reached.
                    resolve: &|_, _| Err(io::Error::other("no such host")),
                    tty: false,
                    pace: None,
                    client_config: "/nonexistent/client.conf",
                    lan: &|_| Ok(heard.clone()),
                    certificates: None,
                    headers: None,
                },
            );
            (ended, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
        };
        let (ended, out, err) = find(&[]);
        assert_eq!(ended, DONE, "{err}");
        assert!(out.starts_with("1 exit(s), from 0 of 1 relay(s), 1 announced on this network"), "{out}");
        let npub = npub_of(&unhex::<32>(&here["pubkey"]).unwrap());
        assert!(out.contains("next door, said to be in DE: open to every fips node"), "{out}");
        assert!(out.contains(&format!("  {npub} (announced on this network)")), "{out}");
        assert!(!out.contains("forged"), "{out}");
        let (_, json, _) = find(&["--json"]);
        assert!(json.contains("\"announced_on_this_network\":true"), "{json}");
        // What is announced and not listed (another country) is not counted,
        // and is no answer: as before, nothing answered.
        let (ended, out, err) = find(&["--country", "IE"]);
        assert_eq!((ended, out.as_str()), (crate::FAILED, ""), "{err}");
        assert!(err.contains("no relay answered, and no exit is announced on this network"), "{err}");
        // Not listened to: as before, nothing answered.
        let (ended, out, err) = find(&["--no-lan"]);
        assert_eq!((ended, out.as_str()), (crate::FAILED, ""), "{err}");
        assert!(err.contains("no relay answered") && !err.contains("this network"), "{err}");
    }

    const NODE: &str = "npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl";

    /// A relay that answers one connection as `answer` says, on 127.0.0.1.
    fn stand_in(
        answer: impl FnOnce(&mut tungstenite::WebSocket<TcpStream>) + Send + 'static,
    ) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let served = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            answer(&mut socket);
        });
        (at, served)
    }

    /// A relay that answers one connection as `answer` says, on 127.0.0.1,
    /// and gives back what `answer` returns.
    fn stand_in_with<T: Send + 'static>(
        answer: impl FnOnce(&mut tungstenite::WebSocket<TcpStream>) -> T + Send + 'static,
    ) -> (SocketAddr, std::thread::JoinHandle<T>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let served = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            answer(&mut socket)
        });
        (at, served)
    }

    fn question_of(socket: &mut tungstenite::WebSocket<TcpStream>) -> Value {
        serde_json::from_str(socket.read().unwrap().into_text().unwrap().as_str()).unwrap()
    }

    #[test]
    fn a_relay_is_asked_for_adverts_and_its_answer_read() {
        let (at, served) = stand_in(|socket| {
            let question = question_of(socket);
            assert_eq!(
                (&question[0], &question[2]["kinds"], &question[2]["#d"]),
                (&json!("REQ"), &json!([KIND]), &json!([D_TAG]))
            );
            let ours = question[1].clone();
            for message in [
                json!(["NOTICE", "hello"]),
                json!(["EVENT", "somebody-else", published()]),
                json!(["EVENT", ours, published()]),
                json!("not a message"),
                json!(["EOSE", ours]),
            ] {
                socket.send(Message::text(message.to_string())).unwrap();
            }
            // The question is taken back, and the connection closed.
            assert_eq!(question_of(socket), json!(["CLOSE", ours]));
        });
        let relay = relay(&format!("ws://{NODE}.fips")).unwrap();
        let secp = secp256k1::Secp256k1::verification_only();
        assert_eq!(
            ask(&relay, &[at], &tls_config().unwrap(), NOW),
            Ok(Answered { adverts: vec![verified(&secp, &published()).unwrap()], lists: vec![], full: false })
        );
        served.join().unwrap();

        // A relay that refuses the question says why.
        let (at, served) = stand_in(|socket| {
            let ours = question_of(socket)[1].clone();
            socket
                .send(Message::text(json!(["CLOSED", ours, "auth-required: \u{1b}[2J who are you"]).to_string()))
                .unwrap();
            let _ = socket.read();
        });
        let refused = ask(&relay, &[at], &tls_config().unwrap(), NOW).unwrap_err();
        assert!(refused.contains("it refused: auth-required:") && !refused.contains('\u{1b}'), "{refused}");
        served.join().unwrap();
    }

    /// A relay that answers every question from `kept`, newest first and as
    /// many as asked for (by author, where it is asked so), on one
    /// connection on 127.0.0.1. The questions it was asked.
    fn answering(kept: Vec<Value>) -> (SocketAddr, std::thread::JoinHandle<Vec<Value>>) {
        stand_in_with(move |socket| {
            let mut asked = Vec::new();
            let mut kept = kept;
            kept.sort_by_key(|event| std::cmp::Reverse(event["created_at"].as_u64()));
            while let Ok(message) = socket.read() {
                let Message::Text(text) = message else { continue };
                let message: Value = serde_json::from_str(text.as_str()).unwrap();
                if message[0] != "REQ" {
                    continue;
                }
                let filter = &message[2];
                let given = kept
                    .iter()
                    .filter(|event| filter["#d"][0] == event["tags"][0][1])
                    .filter(|event| {
                        filter["authors"].as_array().is_none_or(|authors| authors.contains(&event["pubkey"]))
                    })
                    .take(filter["limit"].as_u64().unwrap() as usize);
                // What is sent after the question is taken back may find
                // the connection gone.
                for event in given {
                    let _ = socket.send(Message::text(json!(["EVENT", message[1], event]).to_string()));
                }
                let _ = socket.send(Message::text(json!(["EOSE", message[1]]).to_string()));
                asked.push(filter.clone());
            }
            asked
        })
    }

    fn naming(secret: u8, created_at: u64, operator: &str, expires: u64) -> Value {
        let mut tags = advert_tags("Run", "open", "DE", expires);
        tags.as_array_mut().unwrap().push(json!(["operator", operator]));
        signed(secret, created_at, &tags)
    }

    fn key_of_secret(secret: u8) -> String {
        signed(secret, NOW, &json!([]))["pubkey"].as_str().unwrap().to_string()
    }

    #[test]
    fn the_lists_of_the_operators_a_relays_adverts_name_are_asked_on_the_same_connection() {
        let operator_key = key_of_secret(31);
        let advert = naming(32, NOW - 10, &operator_key, NOW + 3600);
        let exit = advert["pubkey"].as_str().unwrap().to_string();
        let list = signed(31, NOW - 60, &json!([["d", operator::D_TAG], ["p", exit]]));
        let (advert_sent, list_sent) = (advert.clone(), list.clone());
        let operator_asked = operator_key.clone();
        let (at, served) = stand_in(move |socket| {
            let first = question_of(socket);
            let ours = first[1].clone();
            for message in [json!(["EVENT", ours, advert_sent]), json!(["EOSE", ours])] {
                socket.send(Message::text(message.to_string())).unwrap();
            }
            assert_eq!(question_of(socket), json!(["CLOSE", ours]));
            let second = question_of(socket);
            assert_eq!(
                (&second[0], &second[2]),
                (
                    &json!("REQ"),
                    &json!({ "kinds": [KIND], "authors": [operator_asked], "#d": [operator::D_TAG], "limit": 2 })
                )
            );
            assert_ne!(second[1], ours, "a subscription of its own");
            let theirs = second[1].clone();
            for message in [json!(["EVENT", theirs, list_sent]), json!(["EOSE", theirs])] {
                socket.send(Message::text(message.to_string())).unwrap();
            }
            assert_eq!(question_of(socket), json!(["CLOSE", theirs]));
        });
        let relay = relay(&format!("ws://{NODE}.fips")).unwrap();
        let secp = secp256k1::Secp256k1::verification_only();
        assert_eq!(
            ask(&relay, &[at], &tls_config().unwrap(), NOW),
            Ok(Answered {
                adverts: vec![verified(&secp, &advert).unwrap()],
                lists: vec![verified(&secp, &list).unwrap()],
                full: false
            })
        );
        served.join().unwrap();
    }

    #[test]
    fn every_operator_that_an_advert_that_holds_names_is_asked_for_and_only_those() {
        // 60 exits, each naming an operator of its own: two questions.
        let mut kept: Vec<Value> =
            (100..160).map(|secret| naming(secret, NOW - 10, &format!("{secret:064x}"), NOW + 3600)).collect();
        // Named by what nobody signed, by an advert out of date, or as no key:
        // not asked for.
        let mut forged = naming(160, NOW - 10, &"0f".repeat(32), NOW + 3600);
        forged["sig"] = json!("00".repeat(64));
        kept.push(forged);
        kept.push(naming(161, NOW - 7200, &"0e".repeat(32), NOW - 3600));
        kept.push(naming(162, NOW - 10, &"0D".repeat(32), NOW + 3600));
        let (at, served) = answering(kept);
        let relay = relay(&format!("ws://{NODE}.fips")).unwrap();
        let answered = ask(&relay, &[at], &tls_config().unwrap(), NOW).unwrap();
        assert_eq!(answered.adverts.len(), 62);
        let asked = served.join().unwrap();
        let authors: Vec<Vec<Value>> =
            asked[1..].iter().map(|filter| filter["authors"].as_array().unwrap().clone()).collect();
        assert_eq!(authors.iter().map(Vec::len).collect::<Vec<_>>(), [OPERATORS_ASKED, 60 - OPERATORS_ASKED]);
        let all: Vec<&Value> = authors.iter().flatten().collect();
        assert!(["0f", "0e", "0D", "0d"].iter().all(|hex| !all.contains(&&json!(hex.repeat(32)))), "{all:?}");

        // An operator that keeps many lists crowds another's out of a full
        // answer: that one is asked again.
        let (a, b) = (key_of_secret(41), key_of_secret(42));
        let mut kept = vec![naming(43, NOW - 10, &a, NOW + 3600), naming(44, NOW - 10, &b, NOW + 3600)];
        kept.extend((0..5).map(|back| signed(41, NOW - 100 - back, &json!([["d", operator::D_TAG]]))));
        let b_list = signed(42, NOW - 1000, &json!([["d", operator::D_TAG]]));
        kept.push(b_list.clone());
        let (at, served) = answering(kept);
        let answered = ask(&relay, &[at], &tls_config().unwrap(), NOW).unwrap();
        let secp = secp256k1::Secp256k1::verification_only();
        assert!(answered.lists.contains(&verified(&secp, &b_list).unwrap()), "{:?}", answered.lists);
        let asked = served.join().unwrap();
        assert_eq!(asked.len(), 3, "{asked:?}");
        assert_eq!(asked[2]["authors"], json!([b]));
    }

    #[test]
    fn who_runs_an_exit_is_shown_where_both_say_it() {
        let now = crate::now();
        let operator_hex = signed(41, now, &json!([]))["pubkey"].as_str().unwrap().to_string();
        let operator_npub = npub_of(&unhex::<32>(&json!(operator_hex)).unwrap());
        let other_hex = signed(42, now, &json!([]))["pubkey"].as_str().unwrap().to_string();
        let naming = |secret: u8, name: &str, operator: Option<&str>| {
            let mut tags = advert_tags(name, "open", "DE", now + 3600);
            if let Some(operator) = operator {
                tags.as_array_mut().unwrap().push(json!(["operator", operator]));
            }
            signed(secret, now, &tags)
        };
        let heard = vec![
            naming(43, "Listed", Some(&operator_hex)),
            naming(44, "Unlisted", Some(&operator_hex)),
            naming(45, "Nobody's", None),
            naming(46, "Other's", Some(&other_hex)),
        ];
        let key = |event: &Value| event["pubkey"].as_str().unwrap().to_string();
        let dir = std::env::temp_dir().join(format!("fips-exit-pay-test-{}-find-run-by", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The operator's list, kept from before: it names Listed, and an exit
        // that is not here. No relay is reached.
        let list_at = now - 86_400;
        std::fs::write(
            dir.join("operators"),
            json!({ "lists": [{
                "operator": operator_hex, "created_at": list_at, "id": "11".repeat(32),
                "name": "Example Networks", "about": "", "exits": [key(&heard[0]), "0c".repeat(32)], "shown": 1,
            }]})
            .to_string(),
        )
        .unwrap();
        let find = |more: &[&str]| {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut line: Vec<String> =
                ["find", "--relays", &format!("ws://{NODE}.fips"), "--state"].iter().map(|w| w.to_string()).collect();
            line.push(dir.to_str().unwrap().into());
            line.extend(more.iter().map(|w| w.to_string()));
            let ended = crate::run(
                &line,
                &mut Around {
                    out: &mut out,
                    err: &mut err,
                    input: &mut std::io::empty(),
                    env: &|_| None,
                    resolve: &|_, _| Err(io::Error::other("no such host")),
                    tty: false,
                    pace: None,
                    client_config: "/nonexistent/client.conf",
                    lan: &|_| Ok(heard.clone()),
                    certificates: None,
                    headers: None,
                },
            );
            assert_eq!(ended, DONE, "{}", String::from_utf8_lossy(&err));
            String::from_utf8(out).unwrap()
        };
        let out = find(&[]);
        let npub = |event: &Value| npub_of(&unhex::<32>(&event["pubkey"]).unwrap());
        assert!(
            out.contains(&format!(
                "  {} (announced on this network)\n  run by \"Example Networks\", {operator_npub} (its list of {}; no relay \
                 reached)\n",
                npub(&heard[0]),
                day_of(list_at)
            )),
            "{out}"
        );
        assert_eq!(out.matches("  run by ").count(), 1, "only where both say it: {out}");
        assert!(out.contains("\nRun by: the organization the exit names"), "{out}");
        // Shown now: kept, with when.
        let kept: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("operators")).unwrap()).unwrap();
        assert!(kept["lists"][0]["shown"].as_u64().unwrap() + 60 > now, "{kept}");
        let lines: Vec<Value> = find(&["--json"]).lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        let listed = lines.iter().find(|line| line["name"] == "Listed").unwrap();
        assert_eq!(
            listed["operator"],
            json!({ "npub": operator_npub, "name": "Example Networks", "about": "", "list_at": list_at, "current": false })
        );
        assert!(lines.iter().filter(|line| line["name"] != "Listed").all(|line| line["operator"].is_null()));
        // --operator: that organization's exits alone.
        let only = find(&["--operator", &operator_npub, "--json"]);
        let names: Vec<Value> =
            only.lines().map(|line| serde_json::from_str::<Value>(line).unwrap()["name"].clone()).collect();
        assert_eq!(names, vec![json!("Listed")]);
        // Kept for good: the list of the operator an exit of this node's
        // history names in its advert, not a list that names the exit. A
        // stranger's list that names Listed too, kept from before:
        let stranger = "0d".repeat(32);
        let mut file: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("operators")).unwrap()).unwrap();
        file["lists"].as_array_mut().unwrap().push(json!({
            "operator": stranger, "created_at": list_at, "id": "11".repeat(32),
            "name": "Stranger", "about": "", "exits": [key(&heard[0])], "shown": 1,
        }));
        std::fs::write(dir.join("operators"), file.to_string()).unwrap();
        let runs_of = |operator: &str| {
            let kept: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("operators")).unwrap()).unwrap();
            kept["lists"].as_array().unwrap().iter().find(|list| list["operator"] == operator).unwrap()["runs"].clone()
        };
        let history = dir.join("history");
        let address = identity::key_address(&unhex::<32>(&heard[0]["pubkey"]).unwrap());
        std::fs::write(&history, session_line(address, now - 7200, true, "")).unwrap();
        find(&["--history", history.to_str().unwrap()]);
        assert_eq!(runs_of(&operator_hex), json!([key(&heard[0])]));
        assert_eq!(runs_of(&stranger), Value::Null, "a list naming the exit is anyone's");
        // A history that cannot be read (a directory) takes nothing away; one
        // that says the exit is not in it does.
        find(&["--history", dir.to_str().unwrap()]);
        assert_eq!(runs_of(&operator_hex), json!([key(&heard[0])]));
        std::fs::write(&history, "").unwrap();
        find(&["--history", history.to_str().unwrap()]);
        assert_eq!(runs_of(&operator_hex), Value::Null);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_relay_on_the_mesh_is_asked_only_at_its_npubs_address() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let asked = std::cell::Cell::new(false);
        let ended = crate::run(
            &["find".to_string(), "--relays".to_string(), format!("ws://{NODE}.fips")],
            &mut Around {
                out: &mut out,
                err: &mut err,
                input: &mut std::io::empty(),
                env: &|_| None,
                // Somebody's address on the internet, for the npub's name.
                resolve: &|_, port| {
                    asked.set(true);
                    Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
                },
                tty: false,
                pace: None,
                client_config: "/nonexistent/client.conf",
                lan: &|_| Ok(Vec::new()),
                certificates: None,
                headers: None,
            },
        );
        let err = String::from_utf8(err).unwrap();
        assert!(asked.get(), "the name was looked up");
        assert_eq!(ended, crate::FAILED, "{err}");
        assert!(err.contains("said to be at 127.0.0.1, not the npub's address: not asked"), "{err}");
    }

    #[test]
    fn what_others_can_see_is_shown_a_line_each() {
        let key = |n: u8| [n; 32];
        let advert = |tags: Value| {
            Advert::read(&serde_json::from_value::<Vec<Vec<String>>>(tags).unwrap(), NOW - 10, NOW).unwrap()
        };
        let mut tags = advert_tags("x", "open", "DE", NOW + 3600);
        let plain_advert = advert(tags.clone());
        tags.as_array_mut().unwrap().extend([json!(["uplink", "100"]), json!(["up", "995"])]);
        let figures = advert(tags);
        let summary = fips_exit_proto::report::Summary {
            count: 3,
            sat: 1_200,
            by_problem: vec![(Problem::NotServed, 2), (Problem::Unreachable, 1)],
            authors: vec![key(1), key(2), key(3)],
        };
        let seen = Seen {
            reports: Some(summary.clone()),
            named: vec![(key(1), vec![key(11)]), (key(2), vec![key(12), key(13)])],
            keys: Some(Keys::None),
            age: Some(fips_exit_proto::stamp::Age { since: 1_773_446_400, first: 684, certified: 9, periods: 10 }),
            age_not_shown: None,
        };
        // Followed: 13, who named 2's report after 12; shown first.
        let follows: HashSet<[u8; 32]> = [key(13)].into_iter().collect();
        assert_eq!(
            others_lines(&seen, Some(&follows), &figures),
            vec![
                "3 reports in 30 days, backed by 1,200 sat: 2 paid but not served, 1 unreachable".to_string(),
                format!("2 of them by {} (you follow them), {}", npub_of(&key(13)), npub_of(&key(11))),
                "gives no tokens".into(),
                "it says: 100 Mbit/s, up 99.5% of 30 days".into(),
                "on Nostr since 2026-03-14 (proven), certified 9 of the 10 periods since".into(),
            ]
        );
        // A paid exit's live packages, by band.
        let busy = Advert { active_packages: Some(2500), ..figures.clone() };
        assert!(
            others_lines(&seen, Some(&follows), &busy)
                .contains(&"it says: 100 Mbit/s, up 99.5% of 30 days, 2,500+ active packages".to_string())
        );
        // Not knowing whom the user follows: the earliest name of each.
        assert_eq!(
            others_lines(&seen, None, &plain_advert)[1],
            format!("2 of them by {}, {}", npub_of(&key(11)), npub_of(&key(12)))
        );
        assert_eq!(names_shown(&seen, None), vec![(key(11), None), (key(12), None)]);
        assert_eq!(names_shown(&seen, Some(&follows)), vec![(key(13), Some(true)), (key(11), Some(false))]);
        // One report, five names: three shown; changed keys; one period.
        let one = Seen {
            reports: Some(fips_exit_proto::report::Summary {
                count: 1,
                sat: 10,
                by_problem: vec![(Problem::Broken, 1)],
                authors: vec![key(1)],
            }),
            named: (1..=5).map(|n| (key(n), vec![key(20 + n)])).collect(),
            keys: Some(Keys::Changed),
            age: Some(fips_exit_proto::stamp::Age { since: 1_796_000_000, first: 693, certified: 1, periods: 1 }),
            age_not_shown: None,
        };
        let lines = others_lines(&one, Some(&HashSet::new()), &plain_advert);
        assert_eq!(lines[0], "1 report in 30 days, backed by 10 sat: 1 broken");
        assert!(lines[1].starts_with("5 of them by npub1") && lines[1].ends_with(", and 2 more"), "{}", lines[1]);
        assert_eq!(lines[1].matches("npub1").count(), 3, "{}", lines[1]);
        assert_eq!(lines[2], "changed its token keys in this period");
        assert_eq!(lines[3], format!("on Nostr since {} (proven), certified this period", day(1_796_000_000)));
        // No reports, keys given, nothing it says, no age: no lines.
        let quiet = Seen {
            reports: Some(fips_exit_proto::report::Summary::default()),
            keys: Some(Keys::Given),
            ..Seen::default()
        };
        assert_eq!(others_lines(&quiet, None, &plain_advert), Vec::<String>::new());
        assert_eq!(others_lines(&Seen::default(), None, &plain_advert), Vec::<String>::new());
        assert_eq!(
            (thousands(0), thousands(999), thousands(1_000), thousands(1_234_567)),
            ("0".into(), "999".into(), "1,000".into(), "1,234,567".into())
        );
        assert_eq!(
            (percent(0), percent(5), percent(995), percent(1000)),
            ("0%".into(), "0.5%".into(), "99.5%".into(), "100%".into())
        );
    }

    #[test]
    fn a_list_cut_short_says_how_many_there_were() {
        let secp = secp256k1::Secp256k1::verification_only();
        let events: Vec<Event> = (1..=(MAX_LISTED as u8 + 5))
            .map(|secret| {
                signed(secret, NOW - 10, &advert_tags(&format!("exit {secret:03}"), "open", "DE", NOW + 3600))
            })
            .filter_map(|event| verified(&secp, &event))
            .collect();
        let (found, all) = select(&events, NOW, None, None, &|_| true, &|_| Standing::None);
        assert_eq!((found.len(), all), (MAX_LISTED, MAX_LISTED + 5));
    }

    #[test]
    fn default_is_the_exits_list_in_its_place() {
        // fips-exit-proto holds the list equal to the script's.
        assert!(DEFAULT_RELAYS.iter().all(|url| relay(url).is_ok()) && DEFAULT_RELAYS.len() < MAX_RELAYS);
        assert!(!relay(DEFAULT_RELAYS[0]).unwrap().tls, "the mesh relay first");
        assert_eq!(named_relays("default"), DEFAULT_RELAYS);
        let mut mine = vec!["wss://mine.example"];
        mine.extend(DEFAULT_RELAYS);
        assert_eq!(named_relays("wss://mine.example, default wss://nos.lol default"), mine);
    }

    #[test]
    fn a_relay_is_named_as_the_publisher_names_one() {
        let npub = "npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl";
        let r = relay("wss://relay.damus.io").unwrap();
        assert_eq!((r.tls, r.host.as_str(), r.port), (true, "relay.damus.io", 443));
        let r = relay("wss://Relay.Example.org:7443/nostr?x=1").unwrap();
        assert_eq!((r.host.as_str(), r.port, r.path.as_str()), ("relay.example.org", 7443, "/nostr?x=1"));
        // One relay, however it is written.
        assert_eq!(relay("wss://NOS.LOL").unwrap().which(), relay("wss://nos.lol:443/").unwrap().which());
        assert_ne!(relay("wss://nos.lol/a").unwrap().which(), relay("wss://nos.lol/").unwrap().which());
        let r = relay(&format!("ws://{npub}.fips/")).unwrap();
        assert_eq!((r.tls, r.port), (false, 80));
        assert!(relay("wss://[2001:db8::1]:7000").is_ok());
        for bad in [
            "ws://relay.damus.io".to_string(),
            format!("wss://{npub}.fips"),
            "ws://npub1xyz.fips".to_string(),
            "https://relay.damus.io".to_string(),
            "wss://".to_string(),
            "wss://user@relay.example.org".to_string(),
            "wss://relay.example.org:0".to_string(),
            "wss://relay.example.org:99999".to_string(),
            "wss://relay .example.org".to_string(),
            "wss://relay.example.org/\x1b[2J".to_string(),
            "wss://[nonsense]".to_string(),
        ] {
            assert!(relay(&bad).is_err(), "{bad:?}");
        }
        assert_eq!(sat_shown(50_000), "50 sat");
        assert_eq!(sat_shown(1_500), "1.5 sat");
        assert_eq!(sat_shown(1), "0.001 sat");
        assert!(country_ok("ie") && country_ok("IE") && !country_ok("EU"));
    }
    /// A relay that sends `head` at once and then `rest` a byte at a time,
    /// one every `every`, on 127.0.0.1: as slow as it may be, it gets no
    /// more than its time.
    fn trickling(head: Vec<u8>, rest: Vec<u8>, every: Duration) -> SocketAddr {
        use std::io::{BufRead, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut key = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("sec-websocket-key")
                {
                    key = value.trim().to_string();
                }
            }
            let accept = tungstenite::handshake::derive_accept_key(key.as_bytes());
            let head = String::from_utf8(head).unwrap().replace("{accept}", &accept);
            let _ = stream.write_all(head.as_bytes());
            for byte in rest {
                std::thread::sleep(every);
                if stream.write_all(&[byte]).is_err() {
                    return;
                }
            }
            std::thread::sleep(Duration::from_secs(60));
        });
        at
    }

    #[test]
    fn a_relay_that_trickles_its_handshake_is_given_up_in_time() {
        let head = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
            Sec-WebSocket-Accept: {accept}\r\nX-Pad: "
            .to_vec();
        let rest = [vec![b'a'; 13], b"\r\n\r\n".to_vec()].concat();
        // A byte every three seconds: none comes as the ten are up, so the
        // time runs out in a read, as the socket's own timeout.
        let at = trickling(head, rest, Duration::from_secs(3));
        let relay = relay(&format!("ws://{NODE}.fips")).unwrap();
        let started = Instant::now();
        let answer = ask(&relay, &[at], &tls_config().unwrap(), NOW);
        assert!(started.elapsed() < WAIT + Duration::from_secs(2), "{:?} {answer:?}", started.elapsed());
        assert_eq!(answer, Err(format!("IO error: {TIME_UP}")));
    }

    #[test]
    fn a_relay_that_trickles_a_message_is_given_up_in_time() {
        let head = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
            Sec-WebSocket-Accept: {accept}\r\n\r\n"
            .to_vec();
        // A text frame, unmasked as a server's are, of 14 bytes.
        let rest = [vec![0x81, 14], br#"["NOTICE","x"]"#.to_vec()].concat();
        let at = trickling(head, rest, Duration::from_secs(3));
        let relay = relay(&format!("ws://{NODE}.fips")).unwrap();
        let started = Instant::now();
        let answer = ask(&relay, &[at], &tls_config().unwrap(), NOW);
        assert!(started.elapsed() < WAIT + Duration::from_secs(2), "{:?} {answer:?}", started.elapsed());
        assert_eq!(answer, Err("no end of its answer in time".into()));
    }
}
