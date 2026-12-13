//! What others can see of the exits `find` lists (docs/reputation.md,
//! *Reading reports* and *Reading the age*): buyers' reports and the names
//! put to them, what an exit's certificates say of its token keys, and how
//! long its key has provably been there.
//!
//! Asked of the relays that gave adverts, once the exits to list are known,
//! on a connection of its own to each: the listed exits' certificates and
//! the proofs of their stamps, by author; the reports of the paid ones of
//! the last 30 days, by `p`; and the names put to those reports, by `d`.
//! Every event is checked, its id and signature, then read as
//! fips-exit-proto reads it: nothing a relay says counts otherwise.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use fips_exit_proto::KIND;
use fips_exit_proto::report::{self, Name, Read, Report, Summary};
use fips_exit_proto::stamp::{self, Age, Proof};
use fips_exit_proto::tokens::{self, Certificate, Keys};
use serde_json::{Value, json};

use crate::find::{self, Event, Relay};

/// Events asked for at a time, and the most taken of each question from
/// one relay.
const PAGE: usize = 500;
const MOST: usize = 2000;
/// Report keys whose names are asked at a time, and the most asked of one
/// relay.
const NAMES_ASKED: usize = 100;
const MOST_NAMES: usize = 1000;
/// The user's follow lists asked of each relay, the newest first.
const FOLLOW_LISTS: usize = 3;

/// An event that holds, and its content.
#[derive(Debug, Clone, PartialEq)]
pub struct Got {
    pub event: Event,
    pub content: String,
}

/// What the relays gave, each event once.
#[derive(Debug, Default, PartialEq)]
pub struct Gathered {
    pub events: Vec<Got>,
    /// The relays (URLs) that answered all they were asked of the
    /// certificates: what an exit whose advert one of them carries has
    /// there is all it has there.
    pub certificates_from: Vec<String>,
    /// Whether a relay answered all it was asked of the reports.
    pub reports: bool,
    /// The relays that gave nothing, or stopped short, and why; and those
    /// that gave as many as were asked for, and may have more.
    pub failed: Vec<(String, String)>,
}

/// What one relay gave.
#[derive(Debug, Default)]
struct Gave {
    events: Vec<Value>,
    certificates: bool,
    reports: bool,
    full: bool,
    stopped: Option<String>,
}

/// Ask `filter` a page at a time, older and older (`until` the oldest of
/// the last page), until a page is not full, `most` are had, a page brings
/// nothing older, or the relay stops short: what it gave, why it stopped
/// short, and whether it may have more. Each page is a question of its own
/// name, so that the end of one cannot be read as the end of the next.
fn pages(socket: &mut find::Socket, name: &str, filter: &Value, most: usize) -> (Vec<Value>, Option<String>, bool) {
    let mut given = Vec::new();
    let mut until: Option<u64> = None;
    let mut page = 0;
    loop {
        let mut asked = filter.clone();
        asked["limit"] = json!(PAGE);
        if let Some(until) = until {
            asked["until"] = json!(until);
        }
        let (events, stopped) = find::question(socket, &format!("{name}-{page}"), asked, PAGE);
        let (n, oldest) = (events.len(), events.iter().filter_map(|event| event["created_at"].as_u64()).min());
        given.extend(events);
        if stopped.is_some() {
            return (given, stopped, false);
        }
        if n < PAGE {
            return (given, None, false);
        }
        if given.len() >= most || oldest.is_none() || oldest == until {
            return (given, None, true);
        }
        until = oldest;
        page += 1;
    }
}

/// Ask one relay, on one connection within [`find::WAIT`], for what others
/// can see of `exits` (keys, hex): their certificates and proofs; the
/// reports of the `paid` among them dated `since` or later; and the names
/// put to those.
fn ask(
    relay: &Relay,
    at: &[SocketAddr],
    tls: &Arc<rustls::ClientConfig>,
    exits: &[String],
    paid: &[String],
    since: u64,
) -> Result<Gave, String> {
    let mut socket = find::connect(relay, at, tls)?;
    let mut gave = Gave::default();
    let certificates = json!({ "kinds": [KIND], "#t": [tokens::T_TAG], "authors": exits });
    let (events, stopped, full) = pages(&mut socket, "fips-exit-find-certificates", &certificates, MOST);
    (gave.certificates, gave.full, gave.stopped) = (stopped.is_none() && !full, full, stopped);
    gave.events.extend(events);
    if gave.stopped.is_none() {
        let proofs = json!({ "kinds": [stamp::KIND], "#k": [KIND.to_string()], "authors": exits });
        let (events, stopped, full) = pages(&mut socket, "fips-exit-find-proofs", &proofs, MOST);
        (gave.full, gave.stopped) = (gave.full || full, stopped);
        gave.events.extend(events);
    }
    if gave.stopped.is_none() && !paid.is_empty() {
        let reports = json!({ "kinds": [KIND], "#t": [report::REPORT_T], "#p": paid, "since": since });
        let (events, stopped, full) = pages(&mut socket, "fips-exit-find-reports", &reports, MOST);
        (gave.reports, gave.full, gave.stopped) = (stopped.is_none() && !full, gave.full || full, stopped);
        // The names of their report keys, each asked once.
        let mut keys: Vec<&str> = Vec::new();
        for key in events.iter().filter_map(|event| event["pubkey"].as_str()) {
            if keys.len() < MOST_NAMES && !keys.contains(&key) {
                keys.push(key);
            }
        }
        let named: Vec<String> = keys.iter().map(|key| format!("{}:{key}", report::NAMED_T)).collect();
        gave.events.extend(events);
        for (n, asked) in named.chunks(NAMES_ASKED).enumerate() {
            if gave.stopped.is_some() {
                break;
            }
            let names = json!({ "kinds": [KIND], "#d": asked });
            let (events, stopped, full) = pages(&mut socket, &format!("fips-exit-find-names-{n}"), &names, MOST);
            (gave.full, gave.stopped) = (gave.full || full, stopped);
            gave.events.extend(events);
        }
    }
    find::leave(socket);
    match &gave.stopped {
        Some(why) if gave.events.is_empty() => Err(why.clone()),
        _ => Ok(gave),
    }
}

/// Ask every relay of `asking` at once, at `now`, for what others can see
/// of `exits`, and of the `paid` among them their reports too.
pub fn gather(
    asking: &[(&Relay, Vec<SocketAddr>)],
    tls: &Arc<rustls::ClientConfig>,
    exits: &[[u8; 32]],
    paid: &[[u8; 32]],
    now: u64,
) -> Gathered {
    let mut gathered = Gathered::default();
    if exits.is_empty() || asking.is_empty() {
        return gathered;
    }
    let exits: Vec<String> = exits.iter().map(|key| find::hex(key)).collect();
    let paid: Vec<String> = paid.iter().map(|key| find::hex(key)).collect();
    let since = now.saturating_sub(report::SHOWN);
    let answers: Vec<(&Relay, Result<Gave, String>)> = std::thread::scope(|scope| {
        let asked: Vec<_> = asking
            .iter()
            .map(|(relay, at)| {
                let (exits, paid) = (&exits, &paid);
                (*relay, scope.spawn(move || ask(relay, at, tls, exits, paid, since)))
            })
            .collect();
        asked
            .into_iter()
            .map(|(relay, thread)| (relay, thread.join().unwrap_or_else(|_| Err("failed".into()))))
            .collect()
    });
    let secp = secp256k1::Secp256k1::verification_only();
    let mut ids: HashSet<[u8; 32]> = HashSet::new();
    for (relay, answer) in answers {
        let gave = match answer {
            Ok(gave) => gave,
            Err(why) => {
                gathered.failed.push((relay.url.clone(), why));
                continue;
            }
        };
        if gave.certificates {
            gathered.certificates_from.push(relay.url.clone());
        }
        gathered.reports |= gave.reports;
        if let Some(why) = gave.stopped {
            gathered.failed.push((relay.url.clone(), why));
        } else if gave.full {
            gathered
                .failed
                .push((relay.url.clone(), format!("it gave as many as were asked for ({MOST}), and may have more")));
        }
        for value in &gave.events {
            let Some(event) = find::verified(&secp, value) else { continue };
            if ids.insert(event.id) {
                let content = value["content"].as_str().unwrap_or_default().to_string();
                gathered.events.push(Got { event, content });
            }
        }
    }
    gathered
}

/// What others can see of one exit.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Seen {
    /// Its reports, where it is paid and a relay answered for them.
    pub reports: Option<Summary>,
    /// The reports of it that someone put a name to: the report key, and
    /// who named it (each signed by the report key too), the earliest name
    /// first.
    pub named: Vec<([u8; 32], Vec<[u8; 32]>)>,
    /// What its certificates of the current period say of its token keys,
    /// where it is paid and a relay that carries its advert answered for
    /// them.
    pub keys: Option<Keys>,
    pub age: Option<Age>,
    /// Why its age is not shown, where a block it needs could not be had.
    pub age_not_shown: Option<String>,
}

/// The exit's certificates among `events`, each with its id: signed by it,
/// read as certificates.
pub fn certificates_of(events: &[Got], exit: &[u8; 32]) -> Vec<([u8; 32], Certificate)> {
    events
        .iter()
        .filter(|got| got.event.pubkey == *exit && got.event.kind == u64::from(KIND) && got.content.is_empty())
        .filter_map(|got| Some((got.event.id, Certificate::read(&got.event.tags, got.event.created_at)?)))
        .collect()
}

/// The proofs among `events` by the exit of `certificates` (its own) of a
/// certificate among them, of a period up to the current one at `now`.
pub fn proofs_of(events: &[Got], exit: &[u8; 32], certificates: &[([u8; 32], Certificate)], now: u64) -> Vec<Proof> {
    let current = tokens::period_of(now);
    let ids: HashSet<[u8; 32]> =
        certificates.iter().filter(|(_, certificate)| certificate.period <= current).map(|(id, _)| *id).collect();
    events
        .iter()
        .filter(|got| got.event.pubkey == *exit && got.event.kind == u64::from(stamp::KIND))
        .filter_map(|got| Proof::read(&got.event.tags, &got.content))
        .filter(|proof| ids.contains(&proof.certificate))
        .collect()
}

/// The heights of the blocks that the proofs of `exits` among `events`
/// name, at `now`: the headers their age needs, each once. Taken from each
/// exit in turn, the lowest of each first, so that one exit's many proofs
/// (anyone's to make by their own key, naming any block) cannot keep the
/// blocks of another's from being asked.
pub fn heights(events: &[Got], exits: &[[u8; 32]], now: u64) -> Vec<u32> {
    let each: Vec<Vec<u32>> = exits
        .iter()
        .map(|exit| {
            let proofs = proofs_of(events, exit, &certificates_of(events, exit), now);
            let mut heights: Vec<u32> = proofs.iter().map(|proof| proof.attested.height).collect();
            heights.sort_unstable();
            heights.dedup();
            heights
        })
        .collect();
    let mut once = HashSet::new();
    let mut heights = Vec::new();
    for at in 0..each.iter().map(Vec::len).max().unwrap_or(0) {
        for height in each.iter().filter_map(|heights| heights.get(at)) {
            if once.insert(*height) {
                heights.push(*height);
            }
        }
    }
    heights
}

/// The report key whose report of `exit` the name `got` names, if it holds:
/// read as a name, its proof the report key's signature of the name's
/// author and the exit.
fn named_report(secp: &secp256k1::Secp256k1<secp256k1::VerifyOnly>, got: &Got, exit: &[u8; 32]) -> Option<[u8; 32]> {
    if got.event.kind != u64::from(KIND) || !got.content.is_empty() {
        return None;
    }
    let name = Name::read(&got.event.tags).filter(|name| name.exit == *exit)?;
    let digest = secp256k1::Message::from_digest(Name::digest(&got.event.pubkey, exit));
    let key = secp256k1::XOnlyPublicKey::from_slice(&name.report).ok()?;
    let signature = secp256k1::schnorr::Signature::from_slice(&name.proof).ok()?;
    secp.verify_schnorr(&signature, &digest, &key).ok()?;
    Some(name.report)
}

/// What `gathered` shows of the exit `exit` at `now`: its age, with the
/// headers `header` gives (checked), unless a block it needs is among
/// `unknown`, which could not be had; and where it is `paid`, its reports
/// and the names put to them, and what its certificates say of its keys
/// where `certificates_heard` (a relay that carries its advert answered).
pub fn seen(
    exit: &[u8; 32],
    paid: bool,
    certificates_heard: bool,
    gathered: &Gathered,
    header: &dyn Fn(u32) -> Option<[u8; 80]>,
    unknown: &HashMap<u32, String>,
    now: u64,
) -> Seen {
    let events = &gathered.events;
    let certificates = certificates_of(events, exit);
    let proofs = proofs_of(events, exit, &certificates, now);
    let mut seen = Seen::default();
    match proofs.iter().find_map(|proof| unknown.get(&proof.attested.height)) {
        Some(why) => seen.age_not_shown = Some(why.clone()),
        None => seen.age = stamp::age(&certificates, &proofs, header, now),
    }
    if !paid {
        return seen;
    }
    let only: Vec<Certificate> = certificates.into_iter().map(|(_, certificate)| certificate).collect();
    if certificates_heard {
        seen.keys = Some(Keys::of(&only, tokens::period_of(now)));
    }
    if gathered.reports {
        let reads: Vec<Read> = events
            .iter()
            .filter(|got| got.event.kind == u64::from(KIND) && got.content.is_empty())
            .filter_map(|got| {
                let report = Report::read(&got.event.tags, got.event.created_at, now)?;
                Some(Read { author: got.event.pubkey, created_at: got.event.created_at, id: got.event.id, report })
            })
            .collect();
        let summary = Summary::of(exit, &reads, &only, now);
        let secp = secp256k1::Secp256k1::verification_only();
        let mut names: Vec<(&Got, [u8; 32])> =
            events.iter().filter_map(|got| Some((got, named_report(&secp, got, exit)?))).collect();
        names.sort_by_key(|(got, _)| (got.event.created_at, got.event.id));
        for report_key in &summary.authors {
            let mut by: Vec<[u8; 32]> = Vec::new();
            for (got, _) in names.iter().filter(|(_, key)| key == report_key) {
                if !by.contains(&got.event.pubkey) {
                    by.push(got.event.pubkey);
                }
            }
            if !by.is_empty() {
                seen.named.push((*report_key, by));
            }
        }
        seen.reports = Some(summary);
    }
    seen
}

/// The keys `user` follows (NIP-02: the `p` tags of its newest kind 3
/// event), as the public relays among `asking` have them: never a relay on
/// the mesh, which would learn which fips node that npub is. On a
/// connection of its own to each. None where no relay gave the list.
pub fn follows(
    asking: &[(&Relay, Vec<SocketAddr>)],
    tls: &Arc<rustls::ClientConfig>,
    user: &[u8; 32],
) -> Option<HashSet<[u8; 32]>> {
    let public: Vec<(&Relay, Vec<SocketAddr>)> = asking.iter().filter(|(relay, _)| relay.tls).cloned().collect();
    follows_from(&public, tls, user)
}

/// The keys `user` follows, as every relay of `asking` has them.
fn follows_from(
    asking: &[(&Relay, Vec<SocketAddr>)],
    tls: &Arc<rustls::ClientConfig>,
    user: &[u8; 32],
) -> Option<HashSet<[u8; 32]>> {
    if asking.is_empty() {
        return None;
    }
    // A few, not the newest alone: one that does not hold (a relay's
    // forgery) is not to hide the user's own.
    let filter = json!({ "kinds": [3], "authors": [find::hex(user)], "limit": FOLLOW_LISTS });
    let given: Vec<Value> = std::thread::scope(|scope| {
        let asked: Vec<_> = asking
            .iter()
            .map(|(relay, at)| {
                let filter = filter.clone();
                scope.spawn(move || {
                    let mut socket = find::connect(relay, at, tls).ok()?;
                    let (events, _) = find::question(&mut socket, "fips-exit-find-follows", filter, FOLLOW_LISTS);
                    find::leave(socket);
                    Some(events)
                })
            })
            .collect();
        asked.into_iter().filter_map(|thread| thread.join().ok().flatten()).flatten().collect()
    });
    let secp = secp256k1::Secp256k1::verification_only();
    let newest = given
        .iter()
        .filter_map(|value| find::verified(&secp, value))
        .filter(|event| event.pubkey == *user && event.kind == 3)
        .max_by_key(|event| (event.created_at, std::cmp::Reverse(event.id)))?;
    Some(
        newest
            .tags
            .iter()
            .filter(|tag| tag.first().is_some_and(|name| name == "p"))
            .filter_map(|tag| crate::operators::key_of(tag.get(1)?))
            .collect(),
    )
}

#[cfg(test)]
#[path = "seen_tests.rs"]
mod tests;
