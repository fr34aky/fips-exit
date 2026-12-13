//! Tokens at purchase (docs/reputation.md, *At purchase* and *What the
//! client keeps*): what lets this node report a problem with an exit later,
//! weighed by what it paid there, without saying who it is.
//!
//! Where the exit's terms name a key set, a purchase reads the exit's
//! certificate of it from the relays, makes a report key, splits the price
//! into denominations, and blinds a message for each with the key of its
//! denomination. What unblinds the signatures is kept before the order is
//! sent, in the exit's file (`reports`, see `kept`): for an invoice or an
//! address they come once it is paid, often in a later run. When they come,
//! each is unblinded and checked against the certificate's key. A purchase
//! whose tokens do not all check counts as one without tokens, as does one
//! at an exit that names none, or keys not those on the relays.
//!
//! What is kept of each purchase:
//!
//! ```text
//! { "order": "o…", "token": <SHA-256 of the cashu token, hex: a purchase by token>, "package": "p…" once paid,
//!   "at": <unix>, "sat": <its price>,
//!   "key": <the report key's secret, hex>, "report": <the report key, hex>, "keys": <the key set's id>,
//!   "asked":  [ { "key": <key id>, "nonce", "blinded", "secret" } ],   until the signatures come
//!   "tokens": [ { "key": <key id>, "nonce", "signature" } ],           then: [] where it has none,
//!   "why": <why it has none>, "by_exit": <whether that is the exit's doing>,
//!   "certificate": <the certificate event, as signed>,
//!   "sent": null }
//! ```

use std::net::SocketAddr;

use fips_exit_proto::KIND;
use fips_exit_proto::tokens::{self, Certificate};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::find::{self, Relay};

/// How many certificates of one period a relay is asked for: every
/// exit's, an exit's twice where it changed its keys.
const CERTIFICATES_ASKED: usize = 500;
const SUBSCRIPTION: &str = "fips-exit-pay-certificates";
/// Within a day of a period's boundary, the exit may give tokens of the
/// adjacent period's keys, as payd takes them.
const DAY: u64 = 86_400;

/// The key set the exit's terms say its tokens are signed with now: its
/// period and id. None where they name none: an exit before tokens, one
/// that sells nothing, or one whose keys are not made yet.
pub fn named(terms: &Value) -> Option<(u64, String)> {
    let tokens = terms.get("tokens")?;
    let period = tokens["period"].as_u64()?;
    let keys = tokens["keys"].as_str()?;
    let hex = keys.len() == 64 && keys.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    hex.then(|| (period, keys.to_string()))
}

/// Whether tokens of `period` may be given at `now`: of the period it is,
/// or, within a day of its boundary, of the adjacent one. Keys of any other
/// period would set this purchase apart from the others there.
pub fn current(period: u64, now: u64) -> bool {
    let current = tokens::period_of(now);
    period == current
        || (period == current + 1 && now.saturating_add(DAY) >= tokens::begins(period))
        || (current > 0 && period + 1 == current && now < tokens::begins(current).saturating_add(DAY))
}

/// The exit's certificate, as the relays have it.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub certificate: Certificate,
    /// The event, as signed: a report carries it, for a relay to have the
    /// keys its tokens are checked with.
    pub event: Value,
}

/// What the relays have of the exit's certificates of a period.
#[derive(Debug, Clone, PartialEq)]
pub enum Certified {
    /// The certificate of the key set the terms name.
    Same(Found),
    /// Certificates of the period, of other keys than the terms name, or
    /// of keys where the terms name none.
    Other,
    /// None that names keys.
    Nothing,
}

/// What `events` (not yet checked) have of `exit`'s certificates of
/// `period`, against the key set its terms name, `keys`: those signed by the
/// exit and read as certificates of that period count.
pub fn among(events: &[Value], exit: &[u8; 32], period: u64, keys: Option<&str>) -> Certified {
    let secp = secp256k1::Secp256k1::verification_only();
    let mut other = false;
    for value in events {
        let Some(event) = find::verified(&secp, value) else { continue };
        if event.pubkey != *exit || event.kind != u64::from(KIND) || value["content"] != "" {
            continue;
        }
        let Some(certificate) = Certificate::read(&event.tags, event.created_at) else { continue };
        if certificate.period != period {
            continue;
        }
        match keys {
            Some(keys) if certificate.key_set() == keys => {
                return Certified::Same(Found { certificate, event: value.clone() });
            }
            Some(_) => other = true,
            None => other |= !certificate.keys.is_empty(),
        }
    }
    if other { Certified::Other } else { Certified::Nothing }
}

/// Ask `asking` (relays, at their addresses) for every certificate of
/// `period`, as `find` asks for every advert: no relay learns which exit
/// this node is about to buy from, as one asked for one author's would.
/// All at once, within [`find::WAIT`]; what they gave, not yet checked,
/// why those that gave nothing gave nothing, and how many answered.
pub fn certificates(asking: &[(&Relay, Vec<SocketAddr>)], period: u64) -> (Vec<Value>, Vec<String>, usize) {
    #[cfg(test)]
    if let Some(given) = tests::GIVEN.with(|given| given.borrow().clone()) {
        return (given, Vec::new(), 1);
    }
    let tls = match find::tls_config() {
        Ok(tls) => tls,
        Err(why) => return (Vec::new(), vec![why], 0),
    };
    let dated = tokens::made(period);
    let filter = json!({
        "kinds": [KIND], "#t": [tokens::T_TAG], "since": dated, "until": dated, "limit": CERTIFICATES_ASKED,
    });
    std::thread::scope(|scope| {
        let asked: Vec<_> = asking
            .iter()
            .map(|(relay, at)| {
                let (tls, filter) = (&tls, filter.clone());
                let thread = scope.spawn(move || {
                    let mut socket = find::connect(relay, at, tls)?;
                    let (events, stopped) = find::question(&mut socket, SUBSCRIPTION, filter, CERTIFICATES_ASKED);
                    find::leave(socket);
                    match stopped {
                        Some(why) if events.is_empty() => Err(why),
                        _ => Ok(events),
                    }
                });
                (relay.url.as_str(), thread)
            })
            .collect();
        let (mut events, mut failed, mut answered) = (Vec::new(), Vec::new(), 0);
        for (url, thread) in asked {
            match thread.join().unwrap_or_else(|_| Err("failed".into())) {
                Ok(given) => {
                    events.extend(given);
                    answered += 1;
                }
                Err(why) => failed.push(format!("{url}: {why}")),
            }
        }
        (events, failed, answered)
    })
}

/// What a purchase for `sat` at `exit`, whose certificate is `found`, asks
/// for, made at `now`: what is kept of it, before the order is sent, and
/// what the order carries as its `tokens`. None where the price is given
/// no tokens.
pub fn asking(sat: u64, exit: &[u8; 32], found: &Found, now: u64) -> Option<(Value, Value)> {
    let denominations = tokens::split(sat);
    if denominations.is_empty() {
        return None;
    }
    let secp = secp256k1::Secp256k1::new();
    // A secret secp256k1 takes: all but once in some 2^128 draws.
    let keypair = loop {
        if let Ok(keypair) = secp256k1::Keypair::from_seckey_slice(&secp, &tokens::random()) {
            break keypair;
        }
    };
    let report = keypair.x_only_public_key().0.serialize();
    let mut asked = Vec::with_capacity(denominations.len());
    for denomination in denominations {
        let at = tokens::DENOMINATIONS.iter().position(|sat| *sat == denomination)?;
        let der = found.certificate.keys.get(at)?;
        let key = tokens::read_key(der)?;
        let nonce = tokens::random();
        let blinded = tokens::blind(&key, &tokens::message(exit, &report, &nonce))?;
        asked.push(json!({
            "key": tokens::hex(&tokens::key_id(der)),
            "nonce": tokens::hex(&nonce),
            "blinded": tokens::base64(&blinded.blinded),
            "secret": tokens::base64(&blinded.secret),
        }));
    }
    let keys = found.certificate.key_set();
    let entry = json!({
        "at": now,
        "sat": sat,
        "key": tokens::hex(&keypair.secret_bytes()),
        "report": tokens::hex(&report),
        "keys": keys,
        "asked": asked,
        "certificate": found.event,
        "sent": null,
    });
    let sent = asked_again(&entry)?;
    Some((entry, sent))
}

/// What an order carries as its `tokens` for the kept `entry`: the blinded
/// messages it kept, never new ones, as the exit answers an order sent
/// again with what it signed for those. None where it waits for none.
pub fn asked_again(entry: &Value) -> Option<Value> {
    let asked = entry["asked"].as_array().filter(|asked| !asked.is_empty())?;
    let blinded: Vec<Value> = asked.iter().map(|asked| asked["blinded"].clone()).collect();
    Some(json!({ "keys": entry["keys"], "blinded": blinded }))
}

/// Whether the kept `entry` waits for its signatures.
pub fn waits(entry: &Value) -> bool {
    entry["asked"].as_array().is_some_and(|asked| !asked.is_empty())
}

/// The name a purchase with the cashu `token` is kept under: the token's
/// SHA-256, so that the token itself is not kept twice.
pub fn token_id(token: &str) -> String {
    tokens::hex(&Sha256::digest(token.trim().as_bytes()))
}

/// What is kept of a purchase for `sat` without tokens, made at `now`;
/// `why` it has none, and whether that is the exit's doing (`by_exit`), as
/// opposed to what may be this node's: its clock, or relays its network
/// does not reach.
pub fn without(sat: u64, now: u64, why: &str, by_exit: bool) -> Value {
    json!({ "at": now, "sat": sat, "tokens": [], "why": why, "by_exit": by_exit, "sent": null })
}

/// What came of the signatures an answer carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Given {
    /// Every token checks: so many, for so many sat.
    Tokens(usize, u64),
    /// Not every one does, or the exit gave none: none counts, and the
    /// purchase is one without tokens.
    Unchecked,
    /// None signed yet: asked again later.
    NotYet,
    /// Nothing waited for them.
    Settled,
}

/// What the signatures an answer carried, `signatures` (its `tokens`: one
/// for each message asked for, in their order, or null until all are
/// signed; not there where the exit kept none), give the kept `entry` of a
/// purchase at `exit`: each unblinded and checked against its key in the
/// kept certificate. The entry is changed where they came: its tokens
/// filled, or emptied with why; what unblinds them dropped either way.
pub fn given(entry: &mut Value, signatures: Option<&Value>, exit: &[u8; 32]) -> Given {
    if !waits(entry) {
        return Given::Settled;
    }
    let checked = match signatures {
        Some(Value::Null) => return Given::NotYet,
        None => Err("the exit gave no tokens"),
        Some(signatures) => checked(entry, signatures, exit).ok_or("the exit's tokens did not check"),
    };
    entry["asked"] = json!([]);
    match checked {
        Ok((tokens, sat)) => {
            let count = tokens.len();
            entry["tokens"] = Value::Array(tokens);
            Given::Tokens(count, sat)
        }
        Err(why) => {
            entry["tokens"] = json!([]);
            entry["why"] = json!(why);
            entry["by_exit"] = json!(true);
            Given::Unchecked
        }
    }
}

/// The tokens `signatures` give `entry`, and what they are for in all;
/// None unless each of them checks.
fn checked(entry: &Value, signatures: &Value, exit: &[u8; 32]) -> Option<(Vec<Value>, u64)> {
    let asked = entry["asked"].as_array()?;
    let signatures = signatures.as_array().filter(|signatures| signatures.len() == asked.len())?;
    let event = &entry["certificate"];
    let tags: Vec<Vec<String>> = serde_json::from_value(event["tags"].clone()).ok()?;
    let certificate = Certificate::read(&tags, event["created_at"].as_u64()?)?;
    let report: [u8; 32] = unhex(entry["report"].as_str()?)?;
    let (mut tokens, mut sat) = (Vec::with_capacity(asked.len()), 0u64);
    for (asked, signature) in asked.iter().zip(signatures) {
        let id: [u8; 32] = unhex(asked["key"].as_str()?)?;
        let at = certificate.keys.iter().position(|der| tokens::key_id(der) == id)?;
        let key = tokens::read_key(&certificate.keys[at])?;
        let nonce: [u8; 32] = unhex(asked["nonce"].as_str()?)?;
        let secret = tokens::from_base64(asked["secret"].as_str()?)?;
        let blind = tokens::from_base64(signature.as_str()?)?;
        let message = tokens::message(exit, &report, &nonce);
        let token = tokens::finalize(&key, &secret, &blind, &message)?;
        if !tokens::verify(&key, &token, &message) {
            return None;
        }
        sat += tokens::DENOMINATIONS[at];
        tokens.push(json!({ "key": asked["key"], "nonce": asked["nonce"], "signature": tokens::base64(&token) }));
    }
    Some((tokens, sat))
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..N).map(|at| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).ok()).collect();
    bytes?.try_into().ok()
}

/// Of the purchases kept for an exit that were paid in the 90 days before
/// `now`, how many were given tokens and how many not, by the exit's doing:
/// those that still wait for theirs count as neither, and so do those
/// without where that may be this node's doing.
pub fn counted(entries: &[Value], now: u64) -> (usize, usize) {
    let since = now.saturating_sub(crate::kept::REPORTS_KEPT);
    let (mut given, mut none) = (0, 0);
    for entry in entries.iter().filter(|entry| entry["package"].is_string() && !waits(entry)) {
        if entry["at"].as_u64().is_none_or(|at| at < since) {
            continue;
        }
        match entry["tokens"].as_array() {
            Some(tokens) if !tokens.is_empty() => given += 1,
            Some(_) if entry["by_exit"] == true => none += 1,
            _ => {}
        }
    }
    (given, none)
}

#[cfg(test)]
#[path = "tokens_tests.rs"]
pub(crate) mod tests;
