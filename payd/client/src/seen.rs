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
/// one relay. A page is no larger than relays give at a time (strfry's 500,
/// and most others' more): a page smaller than asked for is the last.
const PAGE: usize = 100;
const MOST: usize = 2000;
/// Report keys whose names are asked at a time, and the most asked of one
/// relay.
const NAMES_ASKED: usize = 100;
const MOST_NAMES: usize = 1000;
/// The user's follow lists asked of each relay, the newest first, and the
/// most one may be: one of thousands of keys is larger than any advert.
const FOLLOW_LISTS: usize = 3;
const FOLLOW_MOST: usize = 1 << 20;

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
    /// Of each relay (URL), the exits whose certificates it gave all of:
    /// what an exit whose advert it carries has there is all it has there.
    pub certificates_from: Vec<(String, HashSet<[u8; 32]>)>,
    /// The paid exits whose reports a relay gave all of.
    pub reports_for: HashSet<[u8; 32]>,
    /// The reports of each paid exit, counted against its certificates from
    /// every relay.
    pub summaries: HashMap<[u8; 32], Summary>,
    /// The relays that gave nothing, or stopped short, and why; and those
    /// that gave as many as were asked for, and may have more.
    pub failed: Vec<(String, String)>,
}

/// What one relay gave of a question asked of many keys.
#[derive(Debug, Default)]
struct Answer {
    events: Vec<Value>,
    /// The keys (hex) whose answer was all the relay has.
    whole: HashSet<String>,
    full: bool,
    stopped: Option<String>,
}

/// What one relay gave of all it was asked.
#[derive(Debug, Default)]
struct Gave {
    events: Vec<Value>,
    /// The keys (hex) whose answer was all the relay has: of the
    /// certificates' question, and of the reports'.
    certificates: HashSet<String>,
    reports: HashSet<String>,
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

/// The keys (hex) an event is of, as `field` asks for them: its author, or
/// the keys its `p` tags name.
fn keys_of_event<'e>(event: &'e Value, field: &str) -> Vec<&'e str> {
    if field == "authors" {
        return event["pubkey"].as_str().into_iter().collect();
    }
    let tags = event["tags"].as_array().map_or(&[][..], Vec::as_slice);
    tags.iter().filter(|tag| tag[0] == "p").filter_map(|tag| tag[1].as_str()).collect()
}

/// Ask `filter` of `keys`, put in its `field` (`authors`, or `#p`): of all
/// at once and, where that answer may not be all (one key's flood, say), of
/// each on its own, those with the fewest events in it first, so that one
/// key's flood leaves the others' answers whole. The events, the keys whose
/// answer is all the relay has, whether it may have more, and why it
/// stopped short.
fn of_each(socket: &mut find::Socket, name: &str, filter: &Value, field: &str, keys: &[String]) -> Answer {
    let mut all = filter.clone();
    all[field] = json!(keys);
    let (events, stopped, full) = pages(socket, name, &all, MOST);
    let mut answer = Answer { events, stopped, ..Answer::default() };
    if answer.stopped.is_some() {
        return answer;
    }
    if !full {
        answer.whole = keys.iter().cloned().collect();
        return answer;
    }
    let mut counted: HashMap<&str, usize> = HashMap::new();
    for key in answer.events.iter().flat_map(|event| keys_of_event(event, field)) {
        *counted.entry(key).or_default() += 1;
    }
    let mut order: Vec<&String> = keys.iter().collect();
    order.sort_by_key(|key| counted.get(key.as_str()).copied().unwrap_or(0));
    let mut whole = HashSet::new();
    let mut more = Vec::new();
    for (n, key) in order.into_iter().enumerate() {
        let mut one = filter.clone();
        one[field] = json!([key]);
        let (events, stopped, full) = pages(socket, &format!("{name}-of-{n}"), &one, MOST);
        more.extend(events);
        if stopped.is_some() {
            answer.stopped = stopped;
            break;
        }
        if full {
            answer.full = true;
        } else {
            whole.insert(key.clone());
        }
    }
    answer.events.extend(more);
    answer.whole = whole;
    answer
}

/// Ask one relay, on `socket`, for what others can see of `exits` (keys,
/// hex): their certificates and proofs, and the reports of the `paid` among
/// them dated `since` or later.
fn ask(socket: &mut find::Socket, exits: &[String], paid: &[String], since: u64) -> Gave {
    let certificates = json!({ "kinds": [KIND], "#t": [tokens::T_TAG] });
    let asked = of_each(socket, "fips-exit-find-certificates", &certificates, "authors", exits);
    let mut gave = Gave {
        events: asked.events,
        certificates: asked.whole,
        full: asked.full,
        stopped: asked.stopped,
        ..Gave::default()
    };
    if gave.stopped.is_none() {
        let proofs = json!({ "kinds": [stamp::KIND], "#k": [KIND.to_string()] });
        let asked = of_each(socket, "fips-exit-find-proofs", &proofs, "authors", exits);
        gave.events.extend(asked.events);
        (gave.full, gave.stopped) = (gave.full || asked.full, asked.stopped);
    }
    if gave.stopped.is_none() && !paid.is_empty() {
        let reports = json!({ "kinds": [KIND], "#t": [report::REPORT_T], "since": since });
        let asked = of_each(socket, "fips-exit-find-reports", &reports, "#p", paid);
        gave.events.extend(asked.events);
        (gave.reports, gave.full, gave.stopped) = (asked.whole, gave.full || asked.full, asked.stopped);
    }
    gave
}

/// What a relay gave of the names asked, whether it may have more, and why
/// it stopped short.
type Named = (Vec<Value>, bool, Option<String>);

/// Ask one relay, on `socket`, for the names put to the reports of the
/// report keys `keys` (hex), so many at a time.
fn names(socket: &mut find::Socket, keys: &[String]) -> Named {
    let (mut given, mut full) = (Vec::new(), false);
    for (n, asked) in keys.chunks(NAMES_ASKED).enumerate() {
        let named: Vec<String> = asked.iter().map(|key| format!("{}:{key}", report::NAMED_T)).collect();
        let filter = json!({ "kinds": [KIND], "#d": named });
        let (events, stopped, more) = pages(socket, &format!("fips-exit-find-names-{n}"), &filter, MOST);
        given.extend(events);
        full |= more;
        if stopped.is_some() {
            return (given, full, stopped);
        }
    }
    (given, full, None)
}

/// The reports of `exit` among `events` at `now`, counted against its
/// certificates among them.
fn summary_of(events: &[Got], exit: &[u8; 32], now: u64) -> Summary {
    let certificates: Vec<Certificate> =
        certificates_of(events, exit).into_iter().map(|(_, certificate)| certificate).collect();
    let reads: Vec<Read> = events
        .iter()
        .filter(|got| got.event.kind == u64::from(KIND) && got.content.is_empty())
        .filter_map(|got| {
            let report = Report::read(&got.event.tags, got.event.created_at, now)?;
            Some(Read { author: got.event.pubkey, created_at: got.event.created_at, id: got.event.id, report })
        })
        .collect();
    Summary::of(exit, &reads, &certificates, now)
}

/// Ask every relay of `asking` at once, at `now`, for what others can see
/// of `exits`, and of the `paid` among them their reports too; then, on the
/// same connections, for the names put to the reports that count. A report
/// that does not count is anyone's to make, for nothing: it is asked no
/// name, so that many of them cannot keep the names of those that count
/// from being asked.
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
    let hexes = |keys: &[[u8; 32]]| -> Vec<String> { keys.iter().map(|key| find::hex(key)).collect() };
    let (exits_hex, paid_hex) = (hexes(exits), hexes(paid));
    let since = now.saturating_sub(report::SHOWN);
    type First = Result<(Gave, find::Socket), String>;
    let first: Vec<(&Relay, First)> = std::thread::scope(|scope| {
        let asked: Vec<_> = asking
            .iter()
            .map(|(relay, at)| {
                let (exits, paid) = (&exits_hex, &paid_hex);
                (
                    *relay,
                    scope.spawn(move || {
                        let mut socket = find::connect(relay, at, tls)?;
                        let gave = ask(&mut socket, exits, paid, since);
                        Ok((gave, socket))
                    }),
                )
            })
            .collect();
        asked
            .into_iter()
            .map(|(relay, thread)| (relay, thread.join().unwrap_or_else(|_| Err("failed".into()))))
            .collect()
    });
    let secp = secp256k1::Secp256k1::verification_only();
    let mut ids: HashSet<[u8; 32]> = HashSet::new();
    let mut take = |gathered: &mut Gathered, values: &[Value]| {
        for value in values {
            let Some(event) = find::verified(&secp, value) else { continue };
            if ids.insert(event.id) {
                let content = value["content"].as_str().unwrap_or_default().to_string();
                gathered.events.push(Got { event, content });
            }
        }
    };
    let key_set = |hexes: &HashSet<String>| -> HashSet<[u8; 32]> {
        hexes.iter().filter_map(|key| crate::operators::key_of(key)).collect()
    };
    let more = format!("it gave as many as were asked for ({MOST}), and may have more");
    let mut open = Vec::new();
    for (relay, answer) in first {
        let (gave, socket) = match answer {
            Ok(answer) => answer,
            Err(why) => {
                gathered.failed.push((relay.url.clone(), why));
                continue;
            }
        };
        take(&mut gathered, &gave.events);
        gathered.certificates_from.push((relay.url.clone(), key_set(&gave.certificates)));
        gathered.reports_for.extend(key_set(&gave.reports));
        match gave.stopped {
            Some(why) => {
                gathered.failed.push((relay.url.clone(), why));
                find::leave(socket);
            }
            None => {
                if gave.full {
                    gathered.failed.push((relay.url.clone(), more.clone()));
                }
                open.push((relay, socket, gave.full));
            }
        }
    }
    for exit in paid {
        gathered.summaries.insert(*exit, summary_of(&gathered.events, exit, now));
    }
    let mut keys: Vec<String> = Vec::new();
    for key in paid.iter().filter_map(|exit| gathered.summaries.get(exit)).flat_map(|summary| &summary.authors) {
        let key = find::hex(key);
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    let cut = keys.len() > MOST_NAMES;
    keys.truncate(MOST_NAMES);
    let named: Vec<(&Relay, bool, Named)> = std::thread::scope(|scope| {
        let asked: Vec<_> = open
            .into_iter()
            .map(|(relay, mut socket, noted)| {
                let keys = &keys;
                (
                    relay,
                    noted,
                    scope.spawn(move || {
                        let answer = if keys.is_empty() { (Vec::new(), false, None) } else { names(&mut socket, keys) };
                        find::leave(socket);
                        answer
                    }),
                )
            })
            .collect();
        asked
            .into_iter()
            .map(|(relay, noted, thread)| {
                (relay, noted, thread.join().unwrap_or_else(|_| (Vec::new(), false, Some("failed".into()))))
            })
            .collect()
    });
    for (relay, noted, (events, full, stopped)) in named {
        take(&mut gathered, &events);
        match stopped {
            Some(why) => gathered.failed.push((relay.url.clone(), why)),
            None if (full || cut) && !noted => gathered.failed.push((relay.url.clone(), more.clone())),
            None => {}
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
    if gathered.reports_for.contains(exit) {
        let summary = gathered.summaries.get(exit).cloned().unwrap_or_else(|| summary_of(events, exit, now));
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
                    let mut socket = find::connect_sized(relay, at, tls, FOLLOW_MOST).ok()?;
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
