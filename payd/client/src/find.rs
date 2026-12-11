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
//!
//! Who runs an exit is the one thing an advert can prove besides its
//! author: the operator signs, with their own Nostr key, that they run it
//! until a date, and the advert carries that signature
//! (`fips_exit_proto::Operator`). An exit is shown as run by them only when
//! the signature holds; one that names an operator otherwise is shown as
//! *operator not confirmed*, without the key it names, which any exit could
//! write. The confirmed operators' names are then asked of the relays that
//! answered, in one question: a profile's name is its author's word.
//!
//! Whether the user knows a confirmed operator, by their follows on Nostr
//! (`fips_exit_proto::follows`), is asked only when they gave their npub
//! (`--from`, remembered): first their contact list and their relay list
//! (NIP-65), of the public relays that answered, at once, and of their own
//! relays; then, of one relay after another, the contact lists of the
//! people they follow that name an operator, at most five for each. Those
//! relays learn that this address looks for that npub, and whom it follows.
//! The relay on the mesh is not asked: it keeps adverts and nothing else.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fips_exit_proto::follows::{self, ContactList, Distance};
use fips_exit_proto::{Access, Advert, D_TAG, KIND, MAX_NAME, OperatorTag, bytes_shown, date, is_country, tidy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tungstenite::Message;

use crate::kept::Kept;
use crate::show::{ascii, plain};
use crate::{Around, Asked, DONE, Stop, identity, now};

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
/// `default` where it is written: [`DEFAULT_RELAYS`], for `find`.
pub(crate) fn named_relays<'a>(text: &'a str, default: &[&'a str]) -> Vec<&'a str> {
    let mut urls: Vec<&str> = Vec::new();
    for word in text.split(|c: char| c == ',' || c.is_whitespace()).filter(|word| !word.is_empty()) {
        let words = if word == "default" { default.to_vec() } else { vec![word] };
        for url in words {
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
    }
    urls
}
/// A relay is waited for this long to connect, and this long in all; for
/// the operators' names, which are not worth a search taking twice as long,
/// less.
pub(crate) const CONNECT: Duration = Duration::from_secs(5);
const WAIT: Duration = Duration::from_secs(10);
const NAMES_WAIT: Duration = Duration::from_secs(4);
/// Events asked of a relay, and the largest message read from one.
const MAX_EVENTS: usize = 500;
const MAX_MESSAGE: usize = 128 * 1024;
/// The largest contact list read: one that follows some 50000, more than
/// relays take. One larger would end its relay's answer.
const MAX_LIST_MESSAGE: usize = 4 * 1024 * 1024;
/// What one question reads at most, all its messages together.
const MAX_QUESTION_BYTES: usize = 16 * 1024 * 1024;
/// The second round's time, all its relays together: those not reached by
/// then are not asked.
const FOLLOWS_WAIT: Duration = Duration::from_secs(30);
/// Why a relay was not asked in the second round: its time had run out.
const NO_TIME_LEFT: &str = "no time left";
/// A user's relays (NIP-65): where their contact list is, and their
/// follows' are likely to be.
const RELAY_LIST_KIND: u64 = 10002;
/// Of the user's relays, so many are asked at most.
const MAX_OWN_RELAYS: usize = 6;
/// Exits listed at most: anyone can publish an advert.
const MAX_LISTED: usize = 100;
/// A profile (NIP-01): its content is JSON, with a `name` and perhaps a
/// `display_name`.
const PROFILE_KIND: u64 = 0;
/// The subscription's name, as relays are asked.
const SUBSCRIPTION: &str = "fips-exit-find";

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
    pub(crate) fn which(&self) -> (bool, &str, u16, &str) {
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
    pub content: String,
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `N` bytes written as `2N` digits of lower-case hex, and nothing else.
fn unhex<const N: usize>(value: &Value) -> Option<[u8; N]> {
    unhex_text(value.as_str()?)
}

pub(crate) fn unhex_text<const N: usize>(text: &str) -> Option<[u8; N]> {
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
pub fn verified<C: secp256k1::Verification>(secp: &secp256k1::Secp256k1<C>, value: &Value) -> Option<Event> {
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
    Some(Event { id, pubkey, created_at, kind, tags, content: content.to_string() })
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

/// Who runs an exit, as far as its advert shows it.
#[derive(Debug, Clone, PartialEq)]
pub enum RunBy {
    /// The operator signed that they run it, until `until`.
    Confirmed { key: [u8; 32], npub: String, until: u64 },
    /// The advert names an operator, and that does not hold. Whom it names
    /// is not kept: any exit can write any key there.
    NotConfirmed,
}

/// Whether the operator's tag in the advert of the exit `exit` holds:
/// their signature of what they signed for this exit, and their key not
/// the exit's own.
pub fn run_by<C: secp256k1::Verification>(secp: &secp256k1::Secp256k1<C>, exit: &[u8; 32], tag: &OperatorTag) -> RunBy {
    let OperatorTag::Signed(operator) = tag else { return RunBy::NotConfirmed };
    let holds = || {
        let key = unhex_text::<32>(&operator.key).filter(|key| key != exit)?;
        let sig = unhex_text::<64>(&operator.sig)?;
        let id: [u8; 32] = Sha256::digest(operator.signed(&hex(exit)).as_bytes()).into();
        let public = secp256k1::XOnlyPublicKey::from_slice(&key).ok()?;
        let signature = secp256k1::schnorr::Signature::from_slice(&sig).ok()?;
        secp.verify_schnorr(&signature, &secp256k1::Message::from_digest(id), &public).ok()?;
        Some(key)
    };
    match holds() {
        Some(key) => RunBy::Confirmed { key, npub: npub_of(&key), until: operator.expiration },
        None => RunBy::NotConfirmed,
    }
}

/// An exit that was found: its npub, its advert, when it said so, and who
/// runs it, where the advert says.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub npub: String,
    pub advert: Advert,
    pub created_at: u64,
    pub operator: Option<RunBy>,
}

/// The newest advert of each exit, as it reads at `now`, of those that say
/// they are in `country` and serve as `access` says, where asked: by name.
/// Who runs each is checked with `secp`.
pub fn select(
    secp: &secp256k1::Secp256k1<secp256k1::VerifyOnly>,
    events: &[Event],
    now: u64,
    country: Option<&str>,
    access: Option<Access>,
) -> Vec<Found> {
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
    let mut found: Vec<Found> = newest
        .values()
        .filter_map(|event| {
            let advert = Advert::read(&event.tags, event.created_at, now)?;
            let operator = advert.operator.as_ref().map(|tag| run_by(secp, &event.pubkey, tag));
            Some(Found { npub: npub_of(&event.pubkey), advert, created_at: event.created_at, operator })
        })
        .filter(|found| country.is_none_or(|country| found.advert.country.as_deref() == Some(country)))
        .filter(|found| access.is_none_or(|access| found.advert.access == access))
        .collect();
    found.sort_by(|a, b| (a.advert.name.to_lowercase(), &a.npub).cmp(&(b.advert.name.to_lowercase(), &b.npub)));
    found
}

/// The exits of `found` to list: those whose operator is known to the user
/// (`known`) first, and only those where `only_known`; else in the order
/// they come. [`MAX_LISTED`] at most, and how many there were.
pub fn listed(mut found: Vec<Found>, known: impl Fn(&Found) -> bool, only_known: bool) -> (Vec<Found>, usize) {
    if only_known {
        found.retain(|exit| known(exit));
    }
    found.sort_by_key(|exit| !known(exit));
    let all = found.len();
    found.truncate(MAX_LISTED);
    (found, all)
}

/// Each author's name, from the newest of their profiles: its
/// `display_name`, else its `name`, tidied as an advert's name is. What a
/// profile says is its author's word.
pub fn names(events: &[Event]) -> std::collections::HashMap<[u8; 32], String> {
    let mut newest: std::collections::HashMap<[u8; 32], &Event> = std::collections::HashMap::new();
    for event in events.iter().filter(|event| event.kind == PROFILE_KIND) {
        let keep =
            newest.get(&event.pubkey).is_none_or(|kept| (event.created_at, kept.id) > (kept.created_at, event.id));
        if keep {
            newest.insert(event.pubkey, event);
        }
    }
    newest
        .into_iter()
        .filter_map(|(key, event)| {
            let profile: Value = serde_json::from_str(&event.content).ok()?;
            let name = ["display_name", "name"]
                .iter()
                .filter_map(|field| profile.get(field)?.as_str())
                .map(|name| tidy(name, MAX_NAME))
                .find(|name| !name.is_empty())?;
            Some((key, name))
        })
        .collect()
}

/// An event as `fips_exit_proto::follows` reads a contact list.
fn contact_list(event: &Event) -> ContactList {
    ContactList {
        id: hex(&event.id),
        author: hex(&event.pubkey),
        created_at: event.created_at,
        kind: event.kind,
        tags: event.tags.clone(),
    }
}

/// The public relays `me` names in the newest of their relay lists (NIP-65)
/// among `events`, for reading or writing: each once, none of `known`, and
/// [`MAX_OWN_RELAYS`] at most. One on the mesh, which keeps adverts and
/// nothing else, or one this program does not ask (`ws://` off the mesh,
/// and the like), is passed over.
pub fn own_relays(events: &[Event], me: &[u8; 32], known: &[&Relay]) -> Vec<Relay> {
    let newest = events
        .iter()
        .filter(|event| event.kind == RELAY_LIST_KIND && event.pubkey == *me)
        .max_by_key(|event| (event.created_at, std::cmp::Reverse(event.id)));
    let mut own: Vec<Relay> = Vec::new();
    for tag in newest.map_or(&[][..], |event| &event.tags[..]) {
        let [name, url, ..] = tag.as_slice() else { continue };
        if name != "r" || own.len() == MAX_OWN_RELAYS {
            continue;
        }
        let Some(relay) = relay(url).ok().filter(|relay| relay.tls) else { continue };
        let mut known = known.iter().map(|known| known.which()).chain(own.iter().map(Relay::which));
        if !known.any(|which| which == relay.which()) {
            own.push(relay);
        }
    }
    own
}

/// How the second round asks a relay, by its index, one question of the
/// filters given: the contact lists it gave, checked.
type Asking<'a> = dyn FnMut(usize, &[Value]) -> Result<Vec<ContactList>, String> + 'a;

/// The second round (`fips_exit_proto::follows`): `relays` relays asked one
/// after the other, each by `asking` (its index, and the filters of one
/// question), for the contact lists of the people `me` follows that name
/// one of `operators`; again while it gives someone new for an operator
/// still short of [`follows::MAX_COUNTED`] (there is less to ask about
/// after), then the next, until none is short or no relay is left. What they give goes into `lists`, as far as
/// it is the contact list of someone it was asked about. Those that failed,
/// and why: what one gave before it did counts.
fn second_round(
    me: &str,
    operators: &[&str],
    lists: &mut Vec<ContactList>,
    relays: usize,
    asking: &mut Asking,
) -> Vec<(usize, String)> {
    let left = |asks: &[follows::Ask]| -> usize { asks.iter().map(|ask| ask.authors.len()).sum() };
    let mut failed = Vec::new();
    for relay in 0..relays {
        loop {
            let asks = follows::to_ask(me, lists, operators);
            if asks.is_empty() {
                return failed;
            }
            let before = left(&asks);
            let mut stopped = None;
            for question in follows::questions(&asks) {
                let filters: Vec<Value> = question
                    .iter()
                    .map(|ask| {
                        json!({ "kinds": [follows::CONTACTS_KIND], "authors": ask.authors, "#p": [ask.operator],
                                "limit": ask.limit })
                    })
                    .collect();
                match asking(relay, &filters) {
                    Ok(given) => lists.extend(given.into_iter().filter(|list| {
                        list.kind == follows::CONTACTS_KIND
                            && question.iter().any(|ask| ask.authors.contains(&list.author))
                    })),
                    Err(why) => {
                        stopped = Some(why);
                        break;
                    }
                }
            }
            if let Some(why) = stopped {
                failed.push((relay, why));
                break;
            }
            if left(&follows::to_ask(me, lists, operators)) >= before {
                break;
            }
        }
    }
    failed
}

/// How far each of `operators` is from `me` (`fips_exit_proto::follows`),
/// as `public`, the public relays that answered, and `me`'s own relays say;
/// what each failed at is said. Only those whose distance is known: none
/// but `me` where their contact list is not found.
fn reckon(
    me: &[u8; 32],
    operators: &[[u8; 32]],
    public: &[(&Relay, Vec<SocketAddr>)],
    tls: &Arc<rustls::ClientConfig>,
    around: &mut Around,
) -> std::collections::HashMap<[u8; 32], Distance> {
    let secp = secp256k1::Secp256k1::verification_only();
    let mine = hex(me);
    let theirs = |kinds: &[u64]| -> Vec<Value> {
        kinds.iter().map(|kind| json!({ "kinds": [kind], "authors": [mine], "limit": 3 })).collect()
    };
    // At once, of each: what each gave of the user's own, and who failed.
    let ask_each =
        |relays: &[(&Relay, Vec<SocketAddr>)], filters: &[Value]| -> Vec<(usize, Result<Vec<Event>, String>)> {
            std::thread::scope(|scope| {
                let asked: Vec<_> = relays
                    .iter()
                    .map(|(relay, at)| scope.spawn(|| ask_for(relay, at, tls, filters, WAIT, MAX_LIST_MESSAGE)))
                    .collect();
                asked
                    .into_iter()
                    .map(|thread| thread.join().unwrap_or_else(|_| Err("failed".into())))
                    .map(|given| {
                        given.map(|given| {
                            given
                                .iter()
                                .filter_map(|event| verified(&secp, event))
                                .filter(|event| event.pubkey == *me)
                                .collect()
                        })
                    })
                    .enumerate()
                    .collect()
            })
        };
    let failed = |around: &mut Around, url: &str, why: &str| {
        note!(around, "fips-exit-pay: {}, asked whom you follow: {}", plain(url, 80), plain(why, 160));
    };
    // The user's contact list and relay list, of the public relays.
    let mut events: Vec<Event> = Vec::new();
    let mut answered: Vec<(&Relay, &[SocketAddr])> = Vec::new();
    let mut publics: Vec<(&Relay, &[SocketAddr])> = Vec::new();
    for (i, given) in ask_each(public, &theirs(&[follows::CONTACTS_KIND, RELAY_LIST_KIND])) {
        match given {
            Ok(given) => {
                events.extend(given);
                publics.push((public[i].0, &public[i].1));
            }
            Err(why) => failed(around, &public[i].0.url, &why),
        }
    }
    // Their contact list of their own relays, which hold it.
    let known: Vec<&Relay> = public.iter().map(|(relay, _)| *relay).collect();
    let own = own_relays(&events, me, &known);
    let (own_asking, own_failed) = located(&own, around);
    for (url, why) in own_failed {
        failed(around, &url, &why);
    }
    for (i, given) in ask_each(&own_asking, &theirs(&[follows::CONTACTS_KIND])) {
        match given {
            Ok(given) => {
                events.extend(given);
                answered.push((own_asking[i].0, &own_asking[i].1));
            }
            Err(why) => failed(around, &own_asking[i].0.url, &why),
        }
    }
    // Then theirs that follow an operator: of the user's own relays first,
    // which hold whom they follow already.
    answered.extend(publics);
    let mut lists: Vec<ContactList> =
        events.iter().filter(|event| event.kind == follows::CONTACTS_KIND).map(contact_list).collect();
    let operators_hex: Vec<String> = operators.iter().map(|key| hex(key)).collect();
    let operators_hex: Vec<&str> = operators_hex.iter().map(String::as_str).collect();
    if lists.is_empty() {
        note!(
            around,
            "fips-exit-pay: no contact list of {} on the relays asked: whom it follows is not known",
            npub_of(me)
        );
    } else {
        let until = Instant::now() + FOLLOWS_WAIT;
        let mut open: Option<(usize, tungstenite::WebSocket<Stream>, Instant, u32)> = None;
        let mut asking = |relay: usize, filters: &[Value]| -> Result<Vec<ContactList>, String> {
            if open.as_ref().is_none_or(|(at, ..)| *at != relay) {
                if let Some((_, mut socket, ..)) = open.take() {
                    let _ = socket.close(None);
                    let _ = socket.flush();
                }
                // Each relay has the ten seconds, and none past the round's.
                let wait = until.saturating_duration_since(Instant::now()).min(WAIT);
                if wait.is_zero() {
                    return Err(NO_TIME_LEFT.into());
                }
                let (which, at) = answered[relay];
                let socket = open_for(which, at, tls, wait, MAX_LIST_MESSAGE)?;
                open = Some((relay, socket, Instant::now() + wait, 0));
            }
            let Some((_, socket, deadline, questions)) = open.as_mut() else { return Err("failed".into()) };
            *questions += 1;
            let given = question(socket, &format!("{SUBSCRIPTION}-{questions}"), filters, *deadline);
            if given.is_err() {
                open = None;
            }
            Ok(given?.iter().filter_map(|event| verified(&secp, event)).map(|event| contact_list(&event)).collect())
        };
        let stopped = second_round(&mine, &operators_hex, &mut lists, answered.len(), &mut asking);
        if let Some((_, mut socket, ..)) = open.take() {
            let _ = socket.close(None);
            let _ = socket.flush();
        }
        let (late, stopped): (Vec<_>, Vec<_>) = stopped.into_iter().partition(|(_, why)| why == NO_TIME_LEFT);
        for (relay, why) in stopped {
            failed(around, &answered[relay].0.url, &why);
        }
        if !late.is_empty() {
            note!(
                around,
                "fips-exit-pay: {} relay(s) not asked whom you follow follows the operators: their {} s ran out",
                late.len(),
                FOLLOWS_WAIT.as_secs()
            );
        }
    }
    operators
        .iter()
        .zip(follows::distances(&mine, &lists, &operators_hex))
        .filter_map(|(key, distance)| Some((*key, distance?)))
        .collect()
}

/// How far an operator is, for a person: on their line, under the exit.
fn distance_said(distance: &Distance, theirs: bool) -> String {
    let n = match distance.by_your_follows {
        follows::MAX_COUNTED => "5 or more".to_string(),
        n => n.to_string(),
    };
    let s = if distance.by_your_follows == 1 { "s" } else { "" };
    match (theirs, distance.by_you, distance.by_your_follows) {
        (true, ..) => "that is you".into(),
        (false, true, 0) => "you follow them".into(),
        (false, true, 1) => "you follow them, and so does 1 you follow".into(),
        (false, true, _) => format!("you follow them, and so do {n} you follow"),
        (false, false, 0) => "nobody you follow follows them, that the relays asked know of".into(),
        (false, false, _) => format!("{n} you follow follow{s} them"),
    }
}

/// The connection to a relay: plain on the mesh, TLS anywhere else.
pub(crate) enum Stream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Stream {
    pub(crate) fn tcp(&self) -> &TcpStream {
        match self {
            Stream::Plain(tcp) => tcp,
            Stream::Tls(tls) => &tls.sock,
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(tcp) => tcp.read(buf),
            Stream::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(tcp) => tcp.write(buf),
            Stream::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Stream::Plain(tcp) => tcp.flush(),
            Stream::Tls(tls) => tls.flush(),
        }
    }
}

pub(crate) fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// A WebSocket to `relay`, at one of `at`: connected within [`CONNECT`],
/// and each read and write of it given `wait`.
pub(crate) fn open(
    relay: &Relay,
    at: &[SocketAddr],
    tls: &Arc<rustls::ClientConfig>,
    wait: Duration,
) -> Result<tungstenite::WebSocket<Stream>, String> {
    open_for(relay, at, tls, wait, MAX_MESSAGE)
}

/// As [`open`], reading messages of up to `message` bytes.
fn open_for(
    relay: &Relay,
    at: &[SocketAddr],
    tls: &Arc<rustls::ClientConfig>,
    wait: Duration,
    message: usize,
) -> Result<tungstenite::WebSocket<Stream>, String> {
    let mut last = String::from("no address");
    let tcp = at
        .iter()
        .find_map(|at| TcpStream::connect_timeout(at, CONNECT).map_err(|e| last = e.to_string()).ok())
        .ok_or(last)?;
    tcp.set_read_timeout(Some(wait)).and_then(|()| tcp.set_write_timeout(Some(wait))).map_err(|e| e.to_string())?;
    let stream = if relay.tls {
        let name = rustls::pki_types::ServerName::try_from(relay.host.clone()).map_err(|e| e.to_string())?;
        let connection = rustls::ClientConnection::new(tls.clone(), name).map_err(|e| e.to_string())?;
        Stream::Tls(Box::new(rustls::StreamOwned::new(connection, tcp)))
    } else {
        Stream::Plain(tcp)
    };
    let config =
        tungstenite::protocol::WebSocketConfig::default().max_message_size(Some(message)).max_frame_size(Some(message));
    let (socket, _) =
        tungstenite::client::client_with_config(relay.url.as_str(), stream, Some(config)).map_err(|e| match e {
            tungstenite::HandshakeError::Failure(e) => e.to_string(),
            tungstenite::HandshakeError::Interrupted(_) => "interrupted".to_string(),
        })?;
    Ok(socket)
}

/// The filter adverts are asked for with.
fn adverts() -> Value {
    json!({ "kinds": [KIND], "#d": [D_TAG], "limit": MAX_EVENTS })
}

/// The relays `--relays` names, each once, with `default` standing for
/// `default`; or those of `default`, where it names none.
pub(crate) fn relays_named(asked: &Asked, default: &[&str]) -> Result<Vec<Relay>, Stop> {
    let mut relays: Vec<Relay> = Vec::new();
    for url in named_relays(asked.value("--relays").unwrap_or("default"), default) {
        let named = relay(url).map_err(Stop::Usage)?;
        if !relays.iter().any(|known| known.which() == named.which()) {
            relays.push(named);
        }
    }
    if relays.is_empty() || relays.len() > MAX_RELAYS {
        return Err(Stop::Usage(format!(
            "--relays: one to {MAX_RELAYS} relays (default is {} of them)",
            default.len()
        )));
    }
    Ok(relays)
}

/// Where each of `relays` is, as this node resolves its name: those that
/// can be connected to, at what, and why each other cannot be.
#[allow(clippy::type_complexity)]
pub(crate) fn located<'r>(
    relays: &'r [Relay],
    around: &Around,
) -> (Vec<(&'r Relay, Vec<SocketAddr>)>, Vec<(String, String)>) {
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

/// Ask `relay`, at one of `at`, for the events `filter` names, for `wait`
/// at most: the events it gave, as given. What came before a relay stopped
/// short counts.
fn ask(
    relay: &Relay,
    at: &[SocketAddr],
    tls: &Arc<rustls::ClientConfig>,
    filter: &Value,
    wait: Duration,
) -> Result<Vec<Value>, String> {
    ask_for(relay, at, tls, std::slice::from_ref(filter), wait, MAX_MESSAGE)
}

/// As [`ask`], with `filters` in one question, and messages of up to
/// `message` bytes.
fn ask_for(
    relay: &Relay,
    at: &[SocketAddr],
    tls: &Arc<rustls::ClientConfig>,
    filters: &[Value],
    wait: Duration,
    message: usize,
) -> Result<Vec<Value>, String> {
    let deadline = Instant::now() + wait;
    let mut socket = open_for(relay, at, tls, wait, message)?;
    let given = question(&mut socket, SUBSCRIPTION, filters, deadline);
    let _ = socket.close(None);
    let _ = socket.flush();
    given
}

/// Ask a relay, on `socket`, for the events `filters` name, as the
/// subscription `id`, until `deadline` at most: the events it gave, as
/// given, and no more than the filters' limits add up to. What came before
/// a relay stopped short counts. The subscription is closed after.
fn question(
    socket: &mut tungstenite::WebSocket<Stream>,
    id: &str,
    filters: &[Value],
    deadline: Instant,
) -> Result<Vec<Value>, String> {
    let most = filters
        .iter()
        .map(|filter| filter["limit"].as_u64().map_or(MAX_EVENTS, |limit| usize::try_from(limit).unwrap_or(MAX_EVENTS)))
        .fold(0, usize::saturating_add)
        .min(MAX_EVENTS);
    let mut question = vec![json!("REQ"), json!(id)];
    question.extend(filters.iter().cloned());
    socket.send(Message::text(Value::Array(question).to_string())).map_err(|e| e.to_string())?;
    let mut events = Vec::new();
    let mut read = 0usize;
    let stopped = loop {
        let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero()) else {
            break Some("no end of its answer in time".to_string());
        };
        let _ = socket.get_ref().tcp().set_read_timeout(Some(left));
        match socket.read() {
            Ok(Message::Text(text)) => {
                read = read.saturating_add(text.len());
                if read > MAX_QUESTION_BYTES {
                    break Some(format!("it gave more than {} MiB", MAX_QUESTION_BYTES >> 20));
                }
                let Ok(Value::Array(message)) = serde_json::from_str::<Value>(text.as_str()) else { continue };
                let ours = message.get(1).and_then(Value::as_str) == Some(id);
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
    let _ = socket.send(Message::text(json!(["CLOSE", id]).to_string()));
    match stopped {
        Some(why) if events.is_empty() => Err(why),
        _ => Ok(events),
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
                .map(|p| format!("{} for {} day(s) {} sat", bytes_shown(p.bytes), p.days, p.sat))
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

/// `find [--country CC] [--free | --paid] [--relays "<url> ..."] [--no-lan]
/// [--from <npub> | none] [--known] [--json]`.
pub(crate) fn find(asked: &Asked, around: &mut Around) -> Result<u8, Stop> {
    let relays = relays_named(asked, DEFAULT_RELAYS)?;
    // Whose follows count: the npub named, which is remembered, or the one
    // remembered; none, once forgotten.
    let kept = Kept::at(asked.value("--state"), around.env);
    let me: Option<[u8; 32]> = match asked.value("--from") {
        Some("none") => {
            if let Err(why) = kept.keep_find_from(None) {
                note!(around, "fips-exit-pay: the npub remembered is not forgotten: {why}");
            }
            None
        }
        Some(npub) => {
            match kept.keep_find_from(Some(npub)) {
                Ok(_) => note!(
                    around,
                    "fips-exit-pay: {npub} is remembered for find, which asks the public relays whom it follows \
                     (it tells them that this address looks for it): find --from none forgets it"
                ),
                Err(why) => note!(around, "fips-exit-pay: {npub} counts for this search, and is not remembered: {why}"),
            }
            identity::npub_key(npub)
        }
        None => kept.find_from().and_then(|npub| identity::npub_key(&npub)),
    };
    if asked.has("--known") && me.is_none() {
        return Err(Stop::Usage("--known: known to whom? Give your npub with --from".into()));
    }
    let country = asked.value("--country").map(str::to_ascii_uppercase);
    let access = match (asked.has("--free"), asked.has("--paid")) {
        (true, _) => Some(Access::Open),
        (_, true) => Some(Access::Paid),
        _ => None,
    };
    // Where each is, looked up here and one after the other; then all of
    // them asked at once.
    let (asking, mut failed) = located(&relays, around);
    let tls = tls_config().map_err(Stop::Failed)?;
    // The local network listened to meanwhile.
    let listen = !asked.has("--no-lan");
    let lan = around.lan;
    let (answers, heard): (Vec<(&Relay, Given)>, Option<Given>) = std::thread::scope(|scope| {
        let heard = listen.then(|| scope.spawn(|| lan(LAN_WAIT)));
        let asked: Vec<_> =
            asking.iter().map(|(relay, at)| (*relay, scope.spawn(|| ask(relay, at, &tls, &adverts(), WAIT)))).collect();
        let answers = asked
            .into_iter()
            .map(|(relay, thread)| (relay, thread.join().unwrap_or_else(|_| Err("failed".into()))))
            .collect();
        (answers, heard.map(|thread| thread.join().unwrap_or_else(|_| Err("failed".into()))))
    });
    let secp = secp256k1::Secp256k1::verification_only();
    let (mut events, mut answered) = (Vec::new(), Vec::new());
    for (relay, answer) in answers {
        match answer {
            Ok(given) => {
                answered.push(relay);
                if given.len() >= MAX_EVENTS {
                    let why = format!("it gave as many adverts as were asked for ({MAX_EVENTS}), and may have more");
                    failed.push((relay.url.clone(), why));
                }
                events.extend(given.iter().filter_map(|event| verified(&secp, event)));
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
    let found = select(&secp, &events, now(), country.as_deref(), access);
    // Of those found, the ones announced here: what the count says, and
    // what keeps an answer from no relay from being a failure.
    let here: Vec<String> =
        found.iter().map(|exit| &exit.npub).filter(|npub| announced_here.contains(npub)).cloned().collect();
    if answered.is_empty() && here.is_empty() {
        let lan = if listen { ", and no exit is announced on this network" } else { "" };
        return Err(Stop::Failed(format!("no relay answered{lan}")));
    }
    // The confirmed operators, each once: as many as exits are listed, of
    // the exits in the order they come, and how many more there were.
    let mut operators: Vec<[u8; 32]> = Vec::new();
    let mut more_operators: Vec<[u8; 32]> = Vec::new();
    for exit in &found {
        if let Some(RunBy::Confirmed { key, .. }) = &exit.operator
            && !operators.contains(key)
            && !more_operators.contains(key)
        {
            if operators.len() < MAX_LISTED {
                operators.push(*key);
            } else {
                more_operators.push(*key);
            }
        }
    }
    if !more_operators.is_empty() {
        note!(
            around,
            "fips-exit-pay: {} more operators are not asked about, by name or by follows: --country, --free or \
             --paid narrow it",
            more_operators.len()
        );
    }
    // Their names, asked of the relays that answered, at once: one more
    // question to each, and only where there is someone to ask about. And
    // meanwhile, where the user gave their npub, how far each is from them,
    // asked of the public relays that answered.
    let answering: Vec<(&Relay, Vec<SocketAddr>)> =
        asking.iter().filter(|(relay, _)| answered.contains(relay)).cloned().collect();
    let public: Vec<(&Relay, Vec<SocketAddr>)> = answering.iter().filter(|(relay, _)| relay.tls).cloned().collect();
    let (names, distances) = std::thread::scope(|scope| {
        let names = (!operators.is_empty()).then(|| {
            scope.spawn(|| {
                let profiles = json!({
                    "kinds": [PROFILE_KIND],
                    "authors": operators.iter().map(|key| hex(key)).collect::<Vec<_>>(),
                    "limit": MAX_EVENTS,
                });
                let given: Vec<Value> = std::thread::scope(|scope| {
                    let asked: Vec<_> = answering
                        .iter()
                        .map(|(relay, at)| scope.spawn(|| ask(relay, at, &tls, &profiles, NAMES_WAIT)))
                        .collect();
                    asked.into_iter().filter_map(|thread| thread.join().ok()?.ok()).flatten().collect()
                });
                let profiles: Vec<Event> = given
                    .iter()
                    .filter_map(|event| verified(&secp, event))
                    .filter(|event| operators.contains(&event.pubkey))
                    .collect();
                names(&profiles)
            })
        });
        let distances = match me {
            Some(_) if !operators.is_empty() && public.is_empty() => {
                note!(around, "fips-exit-pay: no public relay answered, to ask whom you follow");
                std::collections::HashMap::new()
            }
            Some(me) if !operators.is_empty() => reckon(&me, &operators, &public, &tls, around),
            _ => std::collections::HashMap::new(),
        };
        let names = names.and_then(|thread| thread.join().ok()).unwrap_or_default();
        (names, distances)
    });
    let distance_of = |exit: &Found| match &exit.operator {
        Some(RunBy::Confirmed { key, .. }) => distances.get(key).copied(),
        _ => None,
    };
    let known = |exit: &Found| distance_of(exit).is_some_and(|d| d.by_you || d.by_your_follows > 0);
    let (found, all) = listed(found, known, asked.has("--known"));
    if all > found.len() {
        note!(
            around,
            "fips-exit-pay: {} more exits are not shown (anyone can publish an advert): --country, --free or --paid \
             narrow it",
            all - found.len()
        );
    }
    if asked.has("--json") {
        for exit in &found {
            let advert = &exit.advert;
            let terms = advert.terms.as_ref().map(|terms| {
                json!({
                    "price_msat_per_gb": terms.price_msat_per_gb,
                    "methods": terms.methods.iter().map(|method| method.word()).collect::<Vec<_>>(),
                    "port": terms.port,
                    "mints": terms.mints,
                    "packages": terms.packages.iter().map(|p| json!({
                        "id": p.id, "bytes": p.bytes, "sat": p.sat, "days": p.days,
                    })).collect::<Vec<_>>(),
                })
            });
            let (operator, operator_name, until, confirmed) = match &exit.operator {
                Some(RunBy::Confirmed { key, npub, until }) => (Some(npub), names.get(key), Some(until), Some(true)),
                Some(RunBy::NotConfirmed) => (None, None, None, Some(false)),
                None => (None, None, None, None),
            };
            let distance = distance_of(exit);
            let line = json!({
                "npub": exit.npub, "name": advert.name, "about": advert.about, "access": advert.access.word(),
                "country": advert.country, "created_at": exit.created_at, "expires": advert.expires, "terms": terms,
                "announced_on_this_network": here.contains(&exit.npub),
                "operator": operator, "operator_name": operator_name, "operator_until": until,
                "operator_confirmed": confirmed,
                "followed_by_you": distance.map(|d| d.by_you),
                "followed_by_your_follows": distance.map(|d| d.by_your_follows),
            });
            say!(around, "{}", ascii(&line));
        }
        return Ok(DONE);
    }
    let mut of: Vec<String> = Vec::new();
    of.extend(access.map(|access| access.word().to_string()));
    of.extend(country.as_ref().map(|country| format!("in {country}")));
    if asked.has("--known") {
        of.push("run by someone you or those you follow follow".into());
    }
    let of = if of.is_empty() { String::new() } else { format!(" ({})", of.join(", ")) };
    let listed_here = found.iter().filter(|exit| here.contains(&exit.npub)).count();
    let lan = match (listen, listed_here) {
        (false, _) => String::new(),
        (true, 0) => ", none announced on this network".into(),
        (true, n) => format!(", {n} announced on this network"),
    };
    say!(around, "{all} exit(s){of}, from {} of {} relay(s){lan}", answered.len(), relays.len());
    for exit in &found {
        let advert = &exit.advert;
        let name = if advert.name.is_empty() { "(no name)".to_string() } else { plain(&advert.name, 40) };
        let place = advert.country.as_deref().map(|c| format!(", said to be in {c}")).unwrap_or_default();
        say!(around, "\n{name}{place}: {}", described(advert));
        if !advert.about.is_empty() {
            say!(around, "  {}", plain(&advert.about, 200));
        }
        let lan = if here.contains(&exit.npub) { " (announced on this network)" } else { "" };
        say!(around, "  {}{lan}", exit.npub);
        match &exit.operator {
            Some(RunBy::Confirmed { key, npub, until }) => {
                let by = names.get(key).map_or_else(|| npub.clone(), |name| format!("{} ({npub})", plain(name, 40)));
                say!(around, "  run by {by}, confirmed until {}", date(*until));
                if let Some(distance) = distance_of(exit) {
                    say!(around, "  {}", distance_said(&distance, me.as_ref() == Some(key)));
                }
            }
            Some(RunBy::NotConfirmed) => say!(around, "  operator not confirmed"),
            None => {}
        }
    }
    if !found.is_empty() {
        say!(
            around,
            "\nWhat each says is its operator's word, but for who runs it where that is confirmed (signed by \
             them); a name beside them is their own word. To go through one: sudo fips-exit-client use <npub>.\n\
             At a paid one, first: fips-exit-pay terms <npub>, and buy."
        );
        if found.iter().any(|exit| distance_of(exit).is_some()) {
            say!(around, "Who follows whom is as the relays asked say: a follow says interest, not trust.");
        }
    }
    Ok(DONE)
}

/// Is `code` a country `--country` may name, in either case?
pub fn country_ok(code: &str) -> bool {
    is_country(&code.to_ascii_uppercase())
}

#[cfg(test)]
mod tests {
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
        signed_as(secret, created_at, u64::from(KIND), tags, "")
    }

    fn signed_as(secret: u8, created_at: u64, kind: u64, tags: &Value, content: &str) -> Value {
        let secp = secp256k1::Secp256k1::new();
        let keypair = secp256k1::Keypair::from_seckey_slice(&secp, &[secret; 32]).unwrap();
        let pubkey = hex(&keypair.x_only_public_key().0.serialize());
        let said = serde_json::to_string(&json!([0, pubkey, created_at, kind, tags, content])).unwrap();
        let id: [u8; 32] = Sha256::digest(said.as_bytes()).into();
        let sig = secp.sign_schnorr_no_aux_rand(&secp256k1::Message::from_digest(id), &keypair);
        json!({ "id": hex(&id), "pubkey": pubkey, "created_at": created_at, "kind": kind, "tags": tags,
                "content": content, "sig": hex(&sig.serialize()) })
    }

    /// The key of secret key `secret` repeated.
    fn key_of(secret: u8) -> [u8; 32] {
        let secp = secp256k1::Secp256k1::new();
        secp256k1::Keypair::from_seckey_slice(&secp, &[secret; 32]).unwrap().x_only_public_key().0.serialize()
    }

    /// The operator's tag, signed by `secret` repeated, that they run the
    /// exit `exit` from `created_at` for a day.
    fn operator_tag(secret: u8, exit: &[u8; 32], created_at: u64) -> Value {
        let operator = fips_exit_proto::Operator {
            key: hex(&key_of(secret)),
            created_at,
            expiration: created_at + 86_400,
            sig: String::new(),
        };
        let secp = secp256k1::Secp256k1::new();
        let keypair = secp256k1::Keypair::from_seckey_slice(&secp, &[secret; 32]).unwrap();
        let id: [u8; 32] = Sha256::digest(operator.signed(&hex(exit)).as_bytes()).into();
        let sig = secp.sign_schnorr_no_aux_rand(&secp256k1::Message::from_digest(id), &keypair);
        json!([
            "p",
            operator.key,
            "",
            "operator",
            created_at.to_string(),
            operator.expiration.to_string(),
            hex(&sig.serialize())
        ])
    }

    /// An advert's tags with the operator's tag after the country.
    fn with_operator(tags: Value, operator: Value) -> Value {
        let mut tags = tags.as_array().unwrap().clone();
        tags.insert(5, operator);
        Value::Array(tags)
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
        let names = |found: Vec<Found>| found.into_iter().map(|f| f.advert.name).collect::<Vec<_>>();
        assert_eq!(names(select(&secp, &events, NOW, None, None)), ["Alpha", "beta", "Café \"Ünï\" \\ exit"]);
        assert_eq!(names(select(&secp, &events, NOW, Some("DE"), None)), ["beta"]);
        assert_eq!(names(select(&secp, &events, NOW, None, Some(Access::Paid))), ["Café \"Ünï\" \\ exit"]);
        assert_eq!(names(select(&secp, &events, NOW, None, Some(Access::Open))), ["beta"]);
        let paid = select(&secp, &events, NOW, Some("IE"), None);
        assert_eq!(paid[0].npub, npub_of(&unhex::<32>(&published()["pubkey"]).unwrap()));
        assert_eq!(paid[0].advert.terms.as_ref().unwrap().price_msat_per_gb, 50_000);
        assert_eq!(described(&paid[0].advert), "paid, 50 sat a GB; packages: 1 GB for 1 day(s) 50 sat");
        assert_eq!(paid[0].operator, None, "it names nobody");
    }

    /// Whether an operator's signature holds, against the cases the crate
    /// and the exit's publisher are held to.
    #[test]
    fn an_operator_is_confirmed_as_the_vectors_say() {
        let vectors: Value = serde_json::from_str(include_str!("../../proto/vectors/advert.json")).unwrap();
        let secp = secp256k1::Secp256k1::verification_only();
        let cases = vectors["operator"].as_array().unwrap();
        assert!(cases.len() >= 5);
        for case in cases {
            let name = case["case"].as_str().unwrap();
            let fields = &case["operator"];
            let operator = fips_exit_proto::Operator {
                key: fields["key"].as_str().unwrap().into(),
                created_at: fields["created_at"].as_u64().unwrap(),
                expiration: fields["expiration"].as_u64().unwrap(),
                sig: fields["sig"].as_str().unwrap().into(),
            };
            let said = operator.signed(case["exit"].as_str().unwrap());
            assert_eq!(said, case["signed"].as_str().unwrap(), "{name}");
            assert_eq!(hex(&Sha256::digest(said.as_bytes())), case["id"].as_str().unwrap(), "{name}");
            let exit = unhex::<32>(&case["exit"]).unwrap();
            let expected = if case["holds"].as_bool().unwrap() {
                let key = unhex::<32>(&fields["key"]).unwrap();
                RunBy::Confirmed { key, npub: npub_of(&key), until: operator.expiration }
            } else {
                RunBy::NotConfirmed
            };
            assert_eq!(run_by(&secp, &exit, &OperatorTag::Signed(operator)), expected, "{name}");
        }
        assert_eq!(run_by(&secp, &[3; 32], &OperatorTag::NotConfirmed), RunBy::NotConfirmed);
    }

    #[test]
    fn an_exit_is_run_by_whoever_signed_so_for_it() {
        let secp = secp256k1::Secp256k1::verification_only();
        let tags = |name: &str| advert_tags(name, "open", "DE", NOW + 3600);
        let mut broken = operator_tag(5, &key_of(2), NOW - 60);
        broken[6] = json!("00".repeat(64));
        let events: Vec<Event> = [
            signed(1, NOW - 10, &with_operator(tags("confirmed"), operator_tag(5, &key_of(1), NOW - 60))),
            // Signed for exit 1, and copied into exit 2's advert.
            signed(2, NOW - 10, &with_operator(tags("copied"), operator_tag(5, &key_of(1), NOW - 60))),
            signed(3, NOW - 10, &with_operator(tags("broken"), broken)),
            // The exit's own key as its operator's.
            signed(4, NOW - 10, &with_operator(tags("itself"), operator_tag(4, &key_of(4), NOW - 60))),
            // Not a key at all: the exit is listed all the same.
            signed(6, NOW - 10, &with_operator(tags("nobody"), json!(["p", "", "", "operator"]))),
            signed(7, NOW - 10, &tags("unnamed")),
        ]
        .iter()
        .filter_map(|event| verified(&secp, event))
        .collect();
        let found = select(&secp, &events, NOW, None, None);
        let by: Vec<(&str, Option<&RunBy>)> =
            found.iter().map(|exit| (exit.advert.name.as_str(), exit.operator.as_ref())).collect();
        let confirmed = RunBy::Confirmed { key: key_of(5), npub: npub_of(&key_of(5)), until: NOW - 60 + 86_400 };
        assert_eq!(
            by,
            [
                ("broken", Some(&RunBy::NotConfirmed)),
                ("confirmed", Some(&confirmed)),
                ("copied", Some(&RunBy::NotConfirmed)),
                ("itself", Some(&RunBy::NotConfirmed)),
                ("nobody", Some(&RunBy::NotConfirmed)),
                ("unnamed", None),
            ]
        );
    }

    #[test]
    fn a_name_is_the_newest_profiles_own_word_tidied() {
        let secp = secp256k1::Secp256k1::verification_only();
        let profile = |secret: u8, at: u64, content: &str| {
            verified(&secp, &signed_as(secret, at, PROFILE_KIND, &json!([]), content)).unwrap()
        };
        let events = [
            profile(1, NOW - 50, r#"{"name": "old"}"#),
            profile(1, NOW - 10, r#"{"name": "alice", "display_name": "Alice  \u202eecilA\n"}"#),
            profile(2, NOW - 10, r#"{"name": "bob", "display_name": "  "}"#),
            profile(3, NOW - 10, "not JSON"),
            profile(4, NOW - 10, r#"{"display_name": 7}"#),
            profile(5, NOW - 10, &format!(r#"{{"name": "{}"}}"#, "x".repeat(100))),
            // An advert is no profile.
            verified(&secp, &signed(6, NOW - 10, &advert_tags("an exit", "open", "DE", NOW + 3600))).unwrap(),
        ];
        let named = names(&events);
        assert_eq!(named.get(&key_of(1)).map(String::as_str), Some("Alice ecilA"));
        assert_eq!(named.get(&key_of(2)).map(String::as_str), Some("bob"));
        assert_eq!(named.get(&key_of(5)).map(String::len), Some(MAX_NAME));
        assert_eq!(named.len(), 3, "{named:?}");
    }

    #[test]
    fn who_runs_an_exit_is_shown_where_it_holds() {
        let now = crate::now();
        let tags = |name: &str| advert_tags(name, "open", "DE", now + 3600);
        let heard = vec![
            signed(21, now, &with_operator(tags("run by five"), operator_tag(5, &key_of(21), now - 60))),
            signed(22, now, &with_operator(tags("copied"), operator_tag(5, &key_of(21), now - 60))),
            signed(23, now, &tags("unnamed")),
        ];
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
                    resolve: &|_, _| Err(io::Error::other("no such host")),
                    tty: false,
                    pace: None,
                    client_config: "/nonexistent/client.conf",
                    lan: &|_| Ok(heard.clone()),
                },
            );
            assert_eq!(ended, DONE, "{}", String::from_utf8_lossy(&err));
            String::from_utf8(out).unwrap()
        };
        let out = find(&[]);
        let five = npub_of(&key_of(5));
        let until = date(now - 60 + 86_400);
        assert!(
            out.contains(&format!(
                "run by five, said to be in DE: open to every fips node\n  {}",
                npub_of(&key_of(21))
            )),
            "{out}"
        );
        assert!(out.contains(&format!("  run by {five}, confirmed until {until}")), "{out}");
        assert_eq!(out.matches("run by npub").count(), 1, "{out}");
        assert!(out.contains(&format!("copied, said to be in DE: open to every fips node\n  {} (announced on this network)\n  operator not confirmed", npub_of(&key_of(22)))), "{out}");
        assert_eq!(out.matches(&five).count(), 1, "the key a copy names is not shown: {out}");
        let json: Vec<Value> = find(&["--json"]).lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        let of = |name: &str| json.iter().find(|exit| exit["name"] == name).unwrap();
        assert_eq!(
            (
                &of("run by five")["operator"],
                &of("run by five")["operator_until"],
                &of("run by five")["operator_confirmed"]
            ),
            (&json!(five), &json!(now - 60 + 86_400), &json!(true))
        );
        assert_eq!(of("run by five")["operator_name"], Value::Null, "no relay answered, so no name");
        assert_eq!((&of("copied")["operator"], &of("copied")["operator_confirmed"]), (&Value::Null, &json!(false)));
        assert_eq!((&of("unnamed")["operator"], &of("unnamed")["operator_confirmed"]), (&Value::Null, &Value::Null));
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
        assert_eq!(ask(&relay, &[at], &tls_config().unwrap(), &adverts(), WAIT), Ok(vec![published()]));
        served.join().unwrap();

        // A relay that refuses the question says why.
        let (at, served) = stand_in(|socket| {
            let ours = question_of(socket)[1].clone();
            socket
                .send(Message::text(json!(["CLOSED", ours, "auth-required: \u{1b}[2J who are you"]).to_string()))
                .unwrap();
            let _ = socket.read();
        });
        let refused = ask(&relay, &[at], &tls_config().unwrap(), &adverts(), WAIT).unwrap_err();
        assert!(refused.contains("it refused: auth-required:") && !refused.contains('\u{1b}'), "{refused}");
        served.join().unwrap();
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
            },
        );
        let err = String::from_utf8(err).unwrap();
        assert!(asked.get(), "the name was looked up");
        assert_eq!(ended, crate::FAILED, "{err}");
        assert!(err.contains("said to be at 127.0.0.1, not the npub's address: not asked"), "{err}");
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
        let found = select(&secp, &events, NOW, None, None);
        let (listed_all, all) = listed(found.clone(), |_| false, false);
        assert_eq!((listed_all.len(), all), (MAX_LISTED, MAX_LISTED + 5));
        assert_eq!(listed_all[0].advert.name, "exit 001");
        // Those known first, in the order they came; and only those, where
        // asked: their count is theirs.
        let known = |exit: &Found| ["exit 105", "exit 050"].contains(&exit.advert.name.as_str());
        let (first, all) = listed(found.clone(), known, false);
        let names: Vec<&str> = first.iter().take(3).map(|exit| exit.advert.name.as_str()).collect();
        assert_eq!((names, first.len(), all), (vec!["exit 050", "exit 105", "exit 001"], MAX_LISTED, MAX_LISTED + 5));
        let (only, all) = listed(found, known, true);
        assert_eq!(
            (only.iter().map(|exit| exit.advert.name.as_str()).collect::<Vec<_>>(), all),
            (vec!["exit 050", "exit 105"], 2)
        );
    }

    /// Whether `event` is one `filter` asks for: its kinds, its authors and
    /// its `#p`, as a relay reads them.
    fn matches(filter: &Value, event: &Value) -> bool {
        let among = |field: &str, value: &Value| {
            filter.get(field).is_none_or(|values| values.as_array().unwrap().contains(value))
        };
        let named = filter.get("#p").is_none_or(|keys| {
            event["tags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|tag| tag[0] == "p" && keys.as_array().unwrap().contains(&tag[1]))
        });
        among("kinds", &event["kind"]) && among("authors", &event["pubkey"]) && named
    }

    /// A relay on 127.0.0.1 that keeps `events`, and answers each question
    /// on each connection as a relay does: of each filter, the newest that
    /// match, as many as its limit. What it was asked is in the second; it
    /// stops when the third is set.
    fn relay_of(
        events: Vec<Value>,
    ) -> (SocketAddr, Arc<std::sync::Mutex<Vec<Value>>>, Arc<std::sync::atomic::AtomicBool>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (questions, stopped) = (asked.clone(), stop.clone());
        let events = Arc::new(events);
        std::thread::spawn(move || {
            while !stopped.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok((stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                let (questions, events) = (questions.clone(), events.clone());
                std::thread::spawn(move || {
                    let Ok(mut socket) = tungstenite::accept(stream) else { return };
                    while let Ok(message) = socket.read() {
                        let Ok(text) = message.into_text() else { continue };
                        let Ok(Value::Array(message)) = serde_json::from_str::<Value>(text.as_str()) else { continue };
                        if message[0] != "REQ" {
                            continue;
                        }
                        questions.lock().unwrap().push(Value::Array(message.clone()));
                        for filter in &message[2..] {
                            let mut given: Vec<&Value> = events.iter().filter(|event| matches(filter, event)).collect();
                            given.sort_by_key(|event| std::cmp::Reverse(event["created_at"].as_u64()));
                            given.truncate(filter["limit"].as_u64().map_or(usize::MAX, |n| n as usize));
                            for event in given {
                                let _ = socket.send(Message::text(json!(["EVENT", message[1], event]).to_string()));
                            }
                        }
                        let _ = socket.send(Message::text(json!(["EOSE", message[1]]).to_string()));
                    }
                });
            }
        });
        (at, asked, stop)
    }

    /// A contact list signed by `secret`, at `at`, following `keys`.
    fn contacts(secret: u8, at: u64, keys: &[[u8; 32]]) -> Value {
        let tags: Vec<Value> = keys.iter().map(|key| json!(["p", hex(key)])).collect();
        signed_as(secret, at, follows::CONTACTS_KIND, &Value::Array(tags), "")
    }

    /// A relay as the stand-ins are: at 127.0.0.1, without TLS.
    fn plain_relay(name: &str) -> Relay {
        Relay { url: format!("ws://{name}"), tls: false, host: name.to_string(), port: 80, path: "/".into() }
    }

    /// An Around for a test, its notes into `err`.
    fn around_of<'a>(out: &'a mut Vec<u8>, err: &'a mut Vec<u8>) -> Around<'a> {
        Around {
            out,
            err,
            input: Box::leak(Box::new(std::io::empty())),
            env: &|_| None,
            resolve: &|_, port| Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]),
            tty: false,
            pace: None,
            client_config: "/nonexistent/client.conf",
            lan: &|_| Ok(Vec::new()),
        }
    }

    #[test]
    fn follows_are_counted_of_one_relay_after_another() {
        const ME: u8 = 30;
        let follows: Vec<[u8; 32]> = (31..=36).map(key_of).collect();
        let (operator, other) = (key_of(5), key_of(6));
        let mut mine = follows.clone();
        mine.push(operator);
        // The first relay: the user's list, an older one that follows
        // nobody, and their relays (one on the mesh and one in clear: not
        // asked). Five lists of one they follow, as snort keeps them, and an
        // older one of another; and a list of somebody they do not follow.
        let mesh = format!("ws://{NODE}.fips");
        let mut first = vec![
            contacts(ME, NOW, &mine),
            contacts(ME, NOW - 100, &[]),
            signed_as(ME, NOW, RELAY_LIST_KIND, &json!([["r", mesh], ["r", "ws://plain.example"]]), ""),
            contacts(32, NOW - 500, &[operator]),
            contacts(40, NOW, &[operator]),
        ];
        first.extend((0..5).map(|n| contacts(31, NOW - n, &[operator, other])));
        // The second: three more, one that does not name the operator, and
        // one that does no more.
        let second = vec![
            contacts(33, NOW, &[operator]),
            contacts(34, NOW, &[operator]),
            contacts(35, NOW, &[operator]),
            contacts(36, NOW, &[other]),
            contacts(36, NOW - 50, &[operator]),
        ];
        let (first_at, first_asked, first_stop) = relay_of(first);
        let (second_at, second_asked, second_stop) = relay_of(second);
        let (a, b) = (plain_relay("first.example"), plain_relay("second.example"));
        let public = [(&a, vec![first_at]), (&b, vec![second_at])];
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let distances = reckon(
            &key_of(ME),
            &[operator, other, key_of(ME)],
            &public,
            &tls_config().unwrap(),
            &mut around_of(&mut out, &mut err),
        );
        first_stop.store(true, std::sync::atomic::Ordering::Relaxed);
        second_stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let err = String::from_utf8(err).unwrap();
        assert_eq!(distances[&operator], Distance { by_you: true, by_your_follows: 5 }, "{err}");
        // 36's newest list names the other, its older one the operator.
        assert_eq!(distances[&other], Distance { by_you: false, by_your_follows: 2 }, "{err}");
        assert_eq!(distances[&key_of(ME)], Distance { by_you: true, by_your_follows: 0 }, "{err}");
        assert_eq!(err, "", "every relay answered, and no other was asked");
        // The first relay: once for the user's own, then again while it gave
        // someone new; the second, until each was at five or none was left.
        let first_asked = first_asked.lock().unwrap().clone();
        let second_asked = second_asked.lock().unwrap().clone();
        let mine_hex = hex(&key_of(ME));
        assert_eq!(first_asked[0][2], json!({ "kinds": [3], "authors": [mine_hex], "limit": 3 }));
        assert_eq!(first_asked[0][3], json!({ "kinds": [RELAY_LIST_KIND], "authors": [mine_hex], "limit": 3 }));
        let filters = |question: &Value| -> Vec<(String, usize, u64)> {
            question.as_array().unwrap()[2..]
                .iter()
                .map(|f| {
                    (
                        f["#p"][0].as_str().unwrap().to_string(),
                        f["authors"].as_array().unwrap().len(),
                        f["limit"].as_u64().unwrap(),
                    )
                })
                .collect()
        };
        // Of the people followed, all but the operator, about the operator;
        // all, the operator too, about the other; nobody about the user.
        let (op, ot) = (hex(&operator), hex(&other));
        assert_eq!(filters(&first_asked[1]), [(op.clone(), 6, 5), (ot.clone(), 7, 5)]);
        // 31 counted for both after the first; 32 for the operator after the
        // second: then nothing new.
        assert_eq!(filters(&first_asked[2]), [(op.clone(), 5, 4), (ot.clone(), 6, 4)]);
        assert_eq!(filters(&first_asked[3]), [(op.clone(), 4, 3), (ot.clone(), 6, 4)]);
        assert_eq!(first_asked.len(), 4);
        assert_eq!(filters(&second_asked[1]), [(op.clone(), 4, 3), (ot.clone(), 6, 4)]);
        // The operator at five; the other short, and nothing new.
        assert_eq!(filters(&second_asked[2]), [(ot, 5, 3)]);
        assert_eq!(second_asked.len(), 3);
        // A question of its own to each, on one connection.
        let ids: Vec<&Value> = first_asked.iter().skip(1).map(|question| &question[1]).collect();
        assert_eq!(ids, [&json!("fips-exit-find-1"), &json!("fips-exit-find-2"), &json!("fips-exit-find-3")]);
    }

    #[test]
    fn without_the_users_own_list_nothing_is_counted() {
        let operator = key_of(5);
        let (at, asked, stop) = relay_of(vec![contacts(31, NOW, &[operator])]);
        let a = plain_relay("first.example");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let distances = reckon(
            &key_of(30),
            &[operator],
            &[(&a, vec![at])],
            &tls_config().unwrap(),
            &mut around_of(&mut out, &mut err),
        );
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let err = String::from_utf8(err).unwrap();
        assert!(distances.is_empty());
        assert!(err.contains(&format!("no contact list of {} on the relays asked", npub_of(&key_of(30)))), "{err}");
        assert_eq!(asked.lock().unwrap().len(), 1, "only the user's own was asked for");
    }

    #[test]
    fn the_users_own_relays_are_the_newest_lists() {
        let secp = secp256k1::Secp256k1::verification_only();
        let me = key_of(30);
        let list = |secret: u8, at: u64, tags: Value| {
            verified(&secp, &signed_as(secret, at, RELAY_LIST_KIND, &tags, "")).unwrap()
        };
        let known = relay("wss://nos.lol").unwrap();
        let events = [
            list(30, NOW - 10, json!([["r", "wss://old.example"]])),
            list(
                30,
                NOW,
                json!([
                    ["r", format!("ws://{NODE}.fips")],
                    ["r", "wss://mine.example", "write"],
                    ["r", "wss://Mine.Example/"],
                    ["r", "wss://read.example", "read"],
                    ["r", "wss://nos.lol"],
                    ["r", "ws://plain.example"],
                    ["relay", "wss://other.example"],
                    ["r"],
                    ["r", "wss://a.example"],
                    ["r", "wss://b.example"],
                    ["r", "wss://c.example"],
                    ["r", "wss://d.example"],
                    ["r", "wss://e.example"]
                ]),
            ),
            list(31, NOW + 10, json!([["r", "wss://theirs.example"]])),
        ];
        let own: Vec<String> = own_relays(&events, &me, &[&known]).into_iter().map(|relay| relay.url).collect();
        assert_eq!(
            own,
            [
                "wss://mine.example",
                "wss://read.example",
                "wss://a.example",
                "wss://b.example",
                "wss://c.example",
                "wss://d.example"
            ]
        );
        assert!(own_relays(&events, &key_of(32), &[]).is_empty());
    }

    /// The rounds on the public relays of the default list, for the npub
    /// `FIND_FROM` and the operators `FIND_OPERATORS` (npubs, a space
    /// between): `FIND_FROM=npub1… FIND_OPERATORS="npub1… npub1…" cargo test
    /// follows_on_the_public_relays -- --ignored --nocapture`.
    #[test]
    #[ignore = "asks the public relays"]
    fn follows_on_the_public_relays() {
        let key = |npub: &str| identity::npub_key(npub).expect("an npub");
        let me = key(&std::env::var("FIND_FROM").expect("FIND_FROM"));
        let operators: Vec<[u8; 32]> =
            std::env::var("FIND_OPERATORS").expect("FIND_OPERATORS").split_whitespace().map(key).collect();
        let relays: Vec<Relay> = DEFAULT_RELAYS.iter().map(|url| relay(url).unwrap()).filter(|r| r.tls).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut around = Around {
            out: &mut out,
            err: &mut err,
            input: &mut std::io::empty(),
            env: &|_| None,
            resolve: &crate::resolve,
            tty: false,
            pace: None,
            client_config: "/nonexistent/client.conf",
            lan: &|_| Ok(Vec::new()),
        };
        let (public, failed) = located(&relays, &around);
        let started = Instant::now();
        let distances = reckon(&me, &operators, &public, &tls_config().unwrap(), &mut around);
        println!("{failed:?}\n{}", String::from_utf8_lossy(&err));
        for operator in &operators {
            println!("{}: {:?}", npub_of(operator), distances.get(operator));
        }
        println!("in {:?}", started.elapsed());
    }

    /// A relay asked by `second_round`, as a closure: of each filter, the
    /// newest of `kept` that match, as many as its limit; and what it was
    /// asked, as (operator, authors, limit) of each filter.
    #[allow(clippy::type_complexity)]
    fn kept_by(kept: Vec<ContactList>) -> impl FnMut(&[Value]) -> (Vec<ContactList>, Vec<(String, usize, u64)>) {
        move |filters: &[Value]| {
            let mut given = Vec::new();
            let mut asked = Vec::new();
            for filter in filters {
                let operator = filter["#p"][0].as_str().unwrap().to_string();
                let authors: Vec<&str> =
                    filter["authors"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
                let limit = filter["limit"].as_u64().unwrap();
                let mut matching: Vec<&ContactList> = kept
                    .iter()
                    .filter(|list| {
                        authors.contains(&list.author.as_str())
                            && list.tags.iter().any(|tag| tag[0] == "p" && tag[1] == operator)
                    })
                    .collect();
                matching.sort_by_key(|list| std::cmp::Reverse(list.created_at));
                given.extend(matching.into_iter().take(limit as usize).cloned());
                asked.push((operator, authors.len(), limit));
            }
            (given, asked)
        }
    }

    fn list_by(author: u8, at: u64, keys: &[u8]) -> ContactList {
        let tags = keys.iter().map(|key| vec!["p".to_string(), hex(&key_of(*key))]).collect();
        ContactList {
            id: format!("{author:02x}{at:062x}"),
            author: hex(&key_of(author)),
            created_at: at,
            kind: 3,
            tags,
        }
    }

    #[test]
    fn a_relay_is_asked_past_the_old_lists_it_keeps() {
        // The user (30) follows 31, 32 and 33. 31's newest list, at hand,
        // follows another (6); the relay keeps five older ones of 31 that
        // follow the operator (5), and 32's and 33's, which do.
        let (me, operator) = (hex(&key_of(30)), hex(&key_of(5)));
        let mut lists = vec![list_by(30, NOW, &[31, 32, 33]), list_by(31, NOW, &[6])];
        let mut kept: Vec<ContactList> = (1..=5).map(|n| list_by(31, NOW - n, &[5])).collect();
        kept.push(list_by(32, NOW - 100, &[5]));
        kept.push(list_by(33, NOW - 100, &[5]));
        let mut relay = kept_by(kept);
        let mut asked = Vec::new();
        let failed = second_round(&me, &[&operator], &mut lists, 1, &mut |_, filters| {
            let (given, filters) = relay(filters);
            asked.push(filters);
            Ok(given)
        });
        assert!(failed.is_empty());
        assert_eq!(follows::distance(&me, &lists, &operator), Some(Distance { by_you: false, by_your_follows: 2 }));
        // 31's old lists fill the first answer; then 32's and 33's; then
        // nobody is left to ask about.
        assert_eq!(asked, [vec![(operator.clone(), 3, 5)], vec![(operator, 2, 5)]]);
    }

    #[test]
    fn a_relay_that_fails_is_left_for_the_next() {
        let (me, operator) = (hex(&key_of(30)), hex(&key_of(5)));
        let mut lists = vec![list_by(30, NOW, &[31, 32])];
        let mut second = kept_by(vec![list_by(31, NOW, &[5]), list_by(32, NOW, &[5])]);
        let failed = second_round(&me, &[&operator], &mut lists, 3, &mut |relay, filters| match relay {
            0 => Err("it refused: no".into()),
            1 => Ok(second(filters).0),
            _ => panic!("nobody is left to ask about: the third is not asked"),
        });
        assert_eq!(failed, [(0, "it refused: no".to_string())]);
        assert_eq!(follows::distance(&me, &lists, &operator), Some(Distance { by_you: false, by_your_follows: 2 }));
    }

    #[test]
    fn a_distance_is_said_as_a_count() {
        let d = |by_you, by_your_follows| Distance { by_you, by_your_follows };
        assert_eq!(distance_said(&d(true, 0), false), "you follow them");
        assert_eq!(distance_said(&d(true, 1), false), "you follow them, and so does 1 you follow");
        assert_eq!(distance_said(&d(true, 3), false), "you follow them, and so do 3 you follow");
        assert_eq!(distance_said(&d(false, 1), false), "1 you follow follows them");
        assert_eq!(distance_said(&d(false, 5), false), "5 or more you follow follow them");
        assert_eq!(distance_said(&d(false, 0), false), "nobody you follow follows them, that the relays asked know of");
        assert_eq!(distance_said(&d(true, 0), true), "that is you");
    }

    #[test]
    fn the_npub_given_is_remembered_and_forgotten() {
        let dir = std::env::temp_dir().join(format!("fips-exit-pay-find-from-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let me = npub_of(&key_of(30));
        let find = |args: &[&str]| {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut line: Vec<String> = ["find", "--relays", &format!("ws://{NODE}.fips"), "--no-lan", "--state"]
                .iter()
                .map(|a| a.to_string())
                .collect();
            line.push(dir.display().to_string());
            line.extend(args.iter().map(|a| a.to_string()));
            let ended = crate::run(&line, &mut around_of(&mut out, &mut err));
            (ended, String::from_utf8(err).unwrap())
        };
        let (ended, err) = find(&["--known"]);
        assert_eq!(ended, crate::USAGE);
        assert!(err.contains("--known: known to whom? Give your npub with --from"), "{err}");
        let (ended, err) = find(&["--from", "npub1nothing"]);
        assert_eq!(ended, crate::USAGE, "{err}");
        let (_, err) = find(&["--from", &me]);
        assert!(err.contains(&format!("{me} is remembered for find")), "{err}");
        let kept = Kept::at(Some(&dir.display().to_string()), &|_| None);
        assert_eq!(kept.find_from(), Some(me.clone()));
        // Remembered: --known is known to whom.
        let (_, err) = find(&["--known"]);
        assert!(!err.contains("known to whom"), "{err}");
        let (ended, err) = find(&["--from", "none", "--known"]);
        assert_eq!(ended, crate::USAGE, "{err}");
        let _ = find(&["--from", "none"]);
        assert_eq!(kept.find_from(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_is_the_exits_list_in_its_place() {
        // fips-exit-proto holds the list equal to the script's.
        assert!(DEFAULT_RELAYS.iter().all(|url| relay(url).is_ok()) && DEFAULT_RELAYS.len() < MAX_RELAYS);
        assert!(!relay(DEFAULT_RELAYS[0]).unwrap().tls, "the mesh relay first");
        assert_eq!(named_relays("default", DEFAULT_RELAYS), DEFAULT_RELAYS);
        let mut mine = vec!["wss://mine.example"];
        mine.extend(DEFAULT_RELAYS);
        assert_eq!(named_relays("wss://mine.example, default wss://nos.lol default", DEFAULT_RELAYS), mine);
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
}
