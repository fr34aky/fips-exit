//! Reports of exits, made and sent (docs/reputation.md, *The report*, *A
//! name to a report*, *Sending*). Nothing here talks to an exit:
//!
//! - `report <exit>`: what this node bought there, what of it can report a
//!   problem, and what it reported.
//! - `report <exit> <problem>`: a report, with the tokens of a purchase
//!   (the newest that has them, or `--order`'s), signed with its report key
//!   and kept beside them, to go out 2 to 26 hours later.
//! - `report <exit> --name <npub>`: the event that puts that npub's name to
//!   the report, to be signed in a Nostr signer; `--publish-name <file>`
//!   takes it signed, and it goes out with the report.
//! - `report --send`: what is due, at every exit, sent to the public relays
//!   on connections of its own, after a wait of up to an hour; an hourly
//!   user timer runs it (`fips-exit-pay-report.timer`).
//!
//! What it adds to an entry of `reports` (`kept.rs`): `reported`, the
//! report as signed, the newest made; `named`, a name to it, as signed;
//! `due`, when what of those is not sent yet goes; and of what was sent,
//! `sent` (when), `sent_id` and `sent_dated` (the report's id and date: a
//! report that replaces it is never dated before it) and `name_sent_id`;
//! and `given_up`, the id of a report that can no longer go, which is
//! said as not sent.

use std::collections::HashMap;
use std::io::Read;
use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use fips_exit_proto::report::{DAY, LIFETIME, Name, Problem, Report, Token, day_of};
use fips_exit_proto::tokens::{Certificate, DENOMINATIONS, MAX_TOKENS, key_id};
use fips_exit_proto::{KIND, date};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::find::{self, Relay};
use crate::show::{ascii, plain};
use crate::{Around, Asked, DONE, Kept, Stop, WAITING, identity, now, tokens};

/// A report goes out this long after it is made, at the soonest and at the
/// latest: when, between them, is drawn at random as it is made.
const SOONEST: u64 = 2 * 3600;
const LATEST: u64 = 26 * 3600;
/// `report --send` waits up to this long before it sends, drawn afresh.
const SEND_WAIT: u64 = 3600;
/// What is due goes this long after its time at the latest, as the user
/// timer runs it: each hour, a fresh wait of up to an hour after.
const SEND_LATE: u64 = 2 * 3600;
/// A report made now goes out a day later at the latest, and is to be
/// taken then: what it says is dated at least this much less than its
/// lifetime ago.
const SENT_WITHIN: u64 = 2 * DAY;
/// The most of a signed name that is read.
const MOST_READ: u64 = 16 * 1024;
/// Where fips-exit-client says what it does, unless its config says
/// elsewhere (`STATUS`).
const STATUS: &str = "/run/fips-exit-client/status";
/// This node's own addresses, as Linux lists them.
const ADDRESSES: &str = "/proc/net/if_inet6";

const PROBLEMS: &str = "unreachable, not-served, broken or advert-wrong";

impl Asked {
    /// Is a `report` command asked as it is to be asked?
    pub(crate) fn report_rightly(&self) -> Result<(), Stop> {
        let usage = |why: String| Err(Stop::Usage(why));
        if self.has("--send") {
            let flags = ["--send", "--no-wait", "--relays", "--state", "--json"];
            if let Some(odd) = self.flags.keys().find(|flag| !flags.contains(flag)) {
                return usage(format!("report --send takes no {odd}"));
            }
            if self.words.len() > 1 {
                return usage("report --send sends what is due at every exit: it names no exit, nor anything".into());
            }
            return Ok(());
        }
        if self.has("--no-wait") {
            return usage("--no-wait goes with report --send".into());
        }
        match (self.value("--name"), self.has("--publish-name")) {
            (Some(_), true) => return usage("--name and --publish-name: one, then the other".into()),
            (Some(npub), false) => {
                self.takes(&["--name", "--order"], 0, 0)?;
                if identity::npub_key(&npub.trim().to_ascii_lowercase()).is_none() {
                    return usage("--name: an npub, the reporter's own".into());
                }
            }
            (None, true) => self.takes(&["--publish-name"], 0, 0)?,
            (None, false) if self.words.len() > 2 => {
                self.takes(&["--day", "--sat", "--order"], 1, 1)?;
                if Problem::from_word(&self.words[2]).is_none() {
                    return usage(format!("report: {} is no problem: {PROBLEMS}", plain(&self.words[2], 40)));
                }
                if self.value("--sat").is_some_and(|sat| sat.parse::<u64>().map_or(true, |sat| sat == 0)) {
                    return usage("--sat: a number of sat, more than none".into());
                }
                if self.value("--day").is_some_and(|day| day_named(day).is_none()) {
                    return usage("--day: a date, as 2026-12-10 (UTC)".into());
                }
            }
            (None, false) => self.takes(&[], 0, 0)?,
        }
        Ok(())
    }
}

/// `report <exit> ...`, of the exit `npub`.
pub(crate) fn report(npub: &str, asked: &Asked, around: &mut Around) -> Result<u8, Stop> {
    let exit = identity::npub_key(npub).ok_or_else(|| Stop::Usage(format!("{} is no npub", plain(npub, 80))))?;
    let kept = Kept::at(asked.value("--state"), around.env);
    let at = At { kept: &kept, npub, exit, json: asked.has("--json") };
    if let Some(reporter) = asked.value("--name") {
        return at.name(&reporter.trim().to_ascii_lowercase(), asked, around);
    }
    if let Some(file) = asked.value("--publish-name") {
        return at.publish_name(file, around);
    }
    match asked.words.get(2) {
        Some(word) => at.make(word, asked, around),
        None => at.list(around),
    }
}

/// The reports of one exit, kept in `kept`.
struct At<'a> {
    kept: &'a Kept,
    npub: &'a str,
    exit: [u8; 32],
    json: bool,
}

impl At<'_> {
    /// The purchase `--order` names (its order, or its channel), or else
    /// the newest that `fit` takes; `none` says why there is none.
    fn chosen(&self, asked: &Asked, fit: impl Fn(&Value) -> bool, none: &str) -> Result<Value, Stop> {
        let entries = self.kept.reports(self.npub);
        match asked.value("--order") {
            Some(id) => {
                entries.into_iter().rev().find(|entry| entry["order"] == id || entry["channel"] == id).ok_or_else(
                    || {
                        Stop::Failed(format!(
                            "no purchase {} at this exit is kept here: fips-exit-pay report {} lists them",
                            plain(id, 70),
                            self.npub
                        ))
                    },
                )
            }
            None => entries
                .into_iter()
                .filter(|entry| fit(entry))
                .max_by_key(|entry| entry["at"].as_u64().unwrap_or(0))
                .ok_or_else(|| Stop::Failed(none.to_string())),
        }
    }

    /// `report <exit> <problem> [--day <date>] [--sat <n>] [--order <id>]`.
    fn make(&self, word: &str, asked: &Asked, around: &mut Around) -> Result<u8, Stop> {
        let problem = Problem::from_word(word).ok_or_else(|| Stop::Usage(format!("report: {PROBLEMS}")))?;
        let entry = self.chosen(
            asked,
            reportable,
            &format!(
                "no purchase at this exit holds tokens to report with: a report is made of a purchase's (fips-exit-pay \
                 report {} lists what is kept)",
                self.npub
            ),
        )?;
        if tokens::waits(&entry) {
            let again = match entry["order"].as_str() {
                Some(order) => format!("fips-exit-pay order {} {order} asks for them", self.npub),
                None if entry["channel"].is_string() => {
                    "the channel's next payment, or its close, asks for them".into()
                }
                None => "the same purchase again asks for them".into(),
            };
            return Err(Stop::Failed(format!("the tokens of {} are not signed yet: {again}", label(&entry))));
        }
        let held = entry["tokens"].as_array().cloned().unwrap_or_default();
        if held.is_empty() {
            return Err(Stop::Failed(format!(
                "{} was given no tokens ({}): it cannot be reported",
                label(&entry),
                plain(entry["why"].as_str().unwrap_or("none were asked for"), 120)
            )));
        }
        let now = now();
        let today = day_of(now);
        let day = asked.value("--day").and_then(day_named).unwrap_or(today);
        let bought = day_of(entry["at"].as_u64().unwrap_or(0));
        if day > today {
            return Err(Stop::Failed(format!("--day {}: a day to come (it is {} UTC now)", day_said(day), date(now))));
        }
        if day < bought {
            return Err(Stop::Failed(format!(
                "--day {}: before {} was bought, on {}",
                day_said(day),
                label(&entry),
                day_said(bought)
            )));
        }
        if day.saturating_add(LIFETIME) <= now.saturating_add(SENT_WITHIN) {
            return Err(Stop::Failed(format!(
                "--day {}: too long ago. A report lasts {} days from its day, and goes out up to a day after it is made",
                day_said(day),
                LIFETIME / DAY
            )));
        }
        // Relays keep the later of two reports of one key, and of two of a
        // second the lower id: one that replaces a report sent is dated
        // its day or later; and a second after the one it replaces on its
        // day, sent or not, as that one may be going out right now.
        if let Some(sent) = entry["sent_dated"].as_u64().filter(|&sent| day < day_of(sent)) {
            return Err(Stop::Failed(format!(
                "the report of {} sent before is of {}: one that replaces it is dated that day or later, as relays \
                 keep the later one",
                label(&entry),
                day_said(sent)
            )));
        }
        let earlier = [entry["sent_dated"].as_u64(), entry["reported"]["created_at"].as_u64()];
        let created_at =
            earlier.into_iter().flatten().filter(|&at| day_of(at) == day).map(|at| at + 1).fold(day, u64::max);
        let price = entry["sat"].as_u64().unwrap_or(0);
        let most = match asked.value("--sat").and_then(|sat| sat.parse::<u64>().ok()) {
            Some(sat) if sat > price => {
                return Err(Stop::Failed(format!(
                    "--sat {sat}: more than {} paid ({price} sat): a report carries no more than was bought",
                    label(&entry)
                )));
            }
            Some(sat) => sat,
            // As other buyers' reports look: the largest power of ten not
            // over the price.
            None => power_of_ten_under(price),
        };
        let worth = denominations(&entry);
        let chosen = chosen_tokens(&held, &worth, most);
        let sat: u64 = chosen.iter().map(|(_, sat)| sat).sum();
        if chosen.is_empty() {
            let least = held.iter().filter_map(|token| worth.get(token["key"].as_str()?)).min();
            return Err(Stop::Failed(format!(
                "--sat {most}: {} has no token that small (its smallest is worth {} sat)",
                label(&entry),
                least.map_or_else(|| "?".to_string(), u64::to_string)
            )));
        }
        let report = Report { exit: self.exit, problem, tokens: chosen.into_iter().map(|(token, _)| token).collect() };
        let tags =
            report.tags(created_at).ok_or_else(|| Stop::Failed("no report can be made of these tokens".into()))?;
        let secret = unhex32(&entry["key"])
            .ok_or_else(|| Stop::Failed(format!("the report key of {} is not kept", label(&entry))))?;
        let event = signed(&secret, created_at, &tags)
            .ok_or_else(|| Stop::Failed(format!("the report key of {} does not sign", label(&entry))))?;
        let due = now + drawn(SOONEST, LATEST);
        let key = entry["report"].clone();
        let kept = self.kept.change_reports(self.npub, now, |reports| {
            let kept = reports.iter_mut().find(|kept| kept["report"] == key)?;
            kept["reported"] = event.clone();
            kept["due"] = json!(due);
            Some(())
        });
        match kept {
            Ok(Some(())) => {}
            Ok(None) => return Err(Stop::Failed(format!("{} is no longer kept", label(&entry)))),
            Err(why) => return Err(Stop::Failed(format!("the report could not be kept: {why}"))),
        }
        if self.json {
            say!(around, "{}", ascii(&json!({ "report": event, "due": due })));
            return Ok(DONE);
        }
        if sat < most && asked.has("--sat") {
            note!(around, "fips-exit-pay: --sat {most}: its tokens make {sat} of it");
        }
        if let Some(before) = entry["reported"].as_object() {
            let before = Value::Object(before.clone());
            note!(
                around,
                "fips-exit-pay: it replaces the report made before ({}, of {})",
                problem_of(&before),
                day_said(before["created_at"].as_u64().unwrap_or(0))
            );
        }
        let count = report.tokens.len();
        say!(
            around,
            "report of {}: {}, of {}, with {count} token{} worth {sat} sat ({}, {price} sat)",
            self.npub,
            problem.word(),
            day_said(created_at),
            if count == 1 { "" } else { "s" },
            label(&entry)
        );
        say!(
            around,
            "It goes to the relays from {} on, sent by `fips-exit-pay report --send`: a timer of your own runs it every \
             hour (systemctl --user enable --now fips-exit-pay-report.timer)",
            date(due)
        );
        Ok(DONE)
    }

    /// `report <exit> --name <npub> [--order <id>]`: the event that puts
    /// `reporter`'s name to the report, printed to be signed.
    fn name(&self, reporter: &str, asked: &Asked, around: &mut Around) -> Result<u8, Stop> {
        let key = identity::npub_key(reporter).ok_or_else(|| Stop::Usage("--name: an npub".into()))?;
        if own(&key) {
            return Err(Stop::Failed(NODES_OWN.into()));
        }
        let entry = self.chosen(
            asked,
            |entry| entry["reported"].is_object(),
            &format!("no report of this exit is made here: fips-exit-pay report {} <problem> makes one", self.npub),
        )?;
        if !entry["reported"].is_object() {
            return Err(Stop::Failed(format!(
                "{} is not reported: fips-exit-pay report {} <problem> --order {} makes its report",
                label(&entry),
                self.npub,
                entry["order"].as_str().or(entry["channel"].as_str()).unwrap_or_default()
            )));
        }
        if !nameable(&entry, now()) {
            return Err(Stop::Failed(NOT_SENT.into()));
        }
        let (Some(secret), Some(report)) = (unhex32(&entry["key"]), unhex32(&entry["report"])) else {
            return Err(Stop::Failed(format!("the report key of {} is not kept", label(&entry))));
        };
        let secp = secp256k1::Secp256k1::new();
        let keypair = secp256k1::Keypair::from_seckey_slice(&secp, &secret)
            .map_err(|_| Stop::Failed(format!("the report key of {} does not sign", label(&entry))))?;
        let digest = secp256k1::Message::from_digest(Name::digest(&key, &self.exit));
        let proof = secp.sign_schnorr_with_aux_rand(&digest, &keypair, &fips_exit_proto::tokens::random());
        let name = Name { report, exit: self.exit, proof: proof.serialize() };
        say!(
            around,
            "{}",
            json!({ "pubkey": find::hex(&key), "created_at": now(), "kind": KIND, "tags": name.tags(), "content": "" })
        );
        note!(
            around,
            "fips-exit-pay: the event above puts the name of {reporter} to the report of {}. Sign it with that key, in \
             any Nostr signer (nak, a NIP-46 bunker, Amber, ...), and give it back: fips-exit-pay report {} \
             --publish-name <file>, the signed event in it (- for standard input). It goes out with the report, and \
             tells everyone that this npub bought from this exit",
            label(&entry),
            self.npub
        );
        Ok(DONE)
    }

    /// `report <exit> --publish-name <file>`: the signed name in `file` (`-`
    /// for standard input), checked as a reader checks one, kept to go out
    /// with its report.
    fn publish_name(&self, file: &str, around: &mut Around) -> Result<u8, Stop> {
        let mut text = String::new();
        let read = match file {
            "-" => around.input.take(MOST_READ + 1).read_to_string(&mut text),
            file => std::fs::File::open(file).and_then(|file| file.take(MOST_READ + 1).read_to_string(&mut text)),
        };
        read.map_err(|e| Stop::Failed(format!("the name could not be read from {}: {e}", plain(file, 200))))?;
        if text.len() as u64 > MOST_READ {
            return Err(Stop::Failed(format!(
                "what was given is longer than a name is ({} KiB at most)",
                MOST_READ / 1024
            )));
        }
        let event: Value = serde_json::from_str(text.trim()).map_err(|_| {
            Stop::Failed("what was given is no Nostr event: one JSON object, as a signer gives it".into())
        })?;
        let secp = secp256k1::Secp256k1::verification_only();
        let held = find::verified(&secp, &event).ok_or_else(|| {
            Stop::Failed(
                "its id or its signature does not hold: is it signed? (id, pubkey and sig, as a signer gives it)"
                    .into(),
            )
        })?;
        if held.kind != u64::from(KIND) || event["content"] != "" {
            return Err(Stop::Failed(format!("no name to a report: kind {KIND}, its content empty")));
        }
        let name = Name::read(&held.tags).ok_or_else(|| {
            Stop::Failed(
                "no name to a report as readers read one (docs/reputation.md, A name to a report): its d, p, t, a and \
                 proof, and nothing else"
                    .into(),
            )
        })?;
        if name.exit != self.exit {
            return Err(Stop::Failed("it names a report of another exit".into()));
        }
        let report = find::hex(&name.report);
        let entry = self.kept.reports(self.npub).into_iter().find(|entry| entry["report"] == report.as_str());
        let Some(entry) = entry.filter(|entry| entry["reported"].is_object()) else {
            return Err(Stop::Failed("no report of this exit made here has its report key".into()));
        };
        let proved = (|| {
            let signature = secp256k1::schnorr::Signature::from_slice(&name.proof).ok()?;
            let key = secp256k1::XOnlyPublicKey::from_slice(&name.report).ok()?;
            let digest = secp256k1::Message::from_digest(Name::digest(&held.pubkey, &self.exit));
            secp.verify_schnorr(&signature, &digest, &key).ok()
        })();
        if proved.is_none() {
            return Err(Stop::Failed(
                "its proof does not hold: it was made for another npub than the one that signed it (fips-exit-pay \
                 report <exit> --name <npub>, the npub that signs)"
                    .into(),
            ));
        }
        if own(&held.pubkey) {
            return Err(Stop::Failed(NODES_OWN.into()));
        }
        let now = now();
        if !nameable(&entry, now) {
            return Err(Stop::Failed(NOT_SENT.into()));
        }
        // With the report, where it is still to go; on its own otherwise.
        let together = with_report(&entry, now);
        let due = match entry["due"].as_u64() {
            Some(due) if together => due,
            _ => now + drawn(SOONEST, LATEST),
        };
        let kept = self.kept.change_reports(self.npub, now, |reports| {
            let kept = reports.iter_mut().find(|kept| kept["report"] == report.as_str())?;
            kept["named"] = event.clone();
            kept["due"] = json!(due);
            Some(())
        });
        match kept {
            Ok(Some(())) => {}
            Ok(None) => return Err(Stop::Failed(format!("{} is no longer kept", label(&entry)))),
            Err(why) => return Err(Stop::Failed(format!("the name could not be kept: {why}"))),
        }
        let with = if together { "with the report, " } else { "" };
        say!(
            around,
            "the name of {} to the report of {}: it goes to the relays {with}from {} on",
            find::npub_of(&held.pubkey),
            label(&entry),
            date(due)
        );
        Ok(DONE)
    }

    /// `report <exit>`: what this node bought there and kept, the newest
    /// first, and what it reported.
    fn list(&self, around: &mut Around) -> Result<u8, Stop> {
        let mut entries = self.kept.reports(self.npub);
        entries.sort_by_key(|entry| std::cmp::Reverse(entry["at"].as_u64().unwrap_or(0)));
        if self.json {
            for entry in &entries {
                let reported = entry["reported"].as_object().map(|_| {
                    json!({ "problem": problem_of(&entry["reported"]), "created_at": entry["reported"]["created_at"],
                            "sat": report_sat(entry), "sent": !report_waits(entry) && !given_up_said(entry),
                            "given_up": given_up_said(entry), "named": entry["named"].is_object() })
                });
                let line = json!({
                    "order": entry["order"], "channel": entry["channel"], "package": entry["package"],
                    "at": entry["at"], "sat": entry["sat"], "tokens_sat": tokens_sat(entry),
                    "waits": tokens::waits(entry), "why": entry["why"], "reported": reported,
                    "due": entry["due"], "sent": entry["sent"],
                });
                say!(around, "{}", ascii(&line));
            }
            return Ok(DONE);
        }
        if entries.is_empty() {
            say!(around, "no purchase at this exit is kept here: a report is made with a purchase's tokens");
            return Ok(DONE);
        }
        for entry in &entries {
            let held = match (tokens::waits(entry), tokens_sat(entry)) {
                (true, _) => "its tokens are not signed yet".to_string(),
                (false, 0) => format!("no tokens ({})", plain(entry["why"].as_str().unwrap_or("none asked for"), 100)),
                (false, sat) => format!("tokens worth {sat} sat"),
            };
            say!(
                around,
                "{}, {}, {} sat: {held}",
                label(entry),
                day_said(entry["at"].as_u64().unwrap_or(0)),
                entry["sat"].as_u64().unwrap_or(0)
            );
            if entry["reported"].is_object() {
                let sent = match (report_waits(entry), entry["due"].as_u64()) {
                    _ if given_up_said(entry) => {
                        "not sent: it expired, or the one before went out while it was made (report again to replace \
                         it)"
                        .to_string()
                    }
                    (true, Some(due)) => format!("goes out from {} on", date(due)),
                    (true, None) => "not sent".to_string(),
                    _ => format!("sent {}", date(entry["sent"].as_u64().unwrap_or(0))),
                };
                let named = match &entry["named"]["pubkey"] {
                    Value::String(key) => unhex32(&json!(key)).map(|key| format!(", named by {}", find::npub_of(&key))),
                    _ => None,
                };
                say!(
                    around,
                    "  reported: {}, of {}, worth {} sat; {sent}{}",
                    problem_of(&entry["reported"]),
                    day_said(entry["reported"]["created_at"].as_u64().unwrap_or(0)),
                    report_sat(entry),
                    named.unwrap_or_default()
                );
            }
        }
        say!(
            around,
            "\nTo report a problem: fips-exit-pay report {} <problem> [--order <order>] [--day <date>]; the problem is \
             {PROBLEMS} (docs/reputation.md, Reports)",
            self.npub
        );
        Ok(DONE)
    }
}

/// The command that reports the newest of `unserved` (packages this node's
/// history says the exit `npub` did not serve, each with when) that a
/// purchase kept in `kept` can report and has not: what `find` suggests
/// (docs/reputation.md, *Sending*).
pub(crate) fn not_served(kept: &Kept, npub: &str, unserved: &[(String, u64)], now: u64) -> Option<String> {
    let entries = kept.reports(npub);
    unserved.iter().find_map(|(package, at)| {
        // As `report` takes it: late enough in a report's days, and of a
        // purchase made by then.
        let day = day_of(*at);
        if day.saturating_add(LIFETIME) <= now.saturating_add(SENT_WITHIN) {
            return None;
        }
        let entry = entries.iter().rev().find(|entry| {
            entry["package"] == package.as_str()
                && reportable(entry)
                && !entry["reported"].is_object()
                && day_of(entry["at"].as_u64().unwrap_or(u64::MAX)) <= day
        })?;
        let id = entry["order"].as_str().or(entry["channel"].as_str())?;
        Some(format!("fips-exit-pay report {npub} not-served --order {id} --day {}", day_said(*at)))
    })
}

const NODES_OWN: &str = "that npub is this node's own fips key, which the exit knows: a name is the reporter's own \
                         Nostr key, never the node's";

/// Why no name can be put to a report: none of the purchase goes, and none
/// that went is still read.
const NOT_SENT: &str = "its report does not go out, or not before it expires, and no earlier one of it is kept by \
                        relays long enough: report again, then name it";

/// Can `entry` report a problem: tokens, all of them had?
fn reportable(entry: &Value) -> bool {
    !tokens::waits(entry) && entry["tokens"].as_array().is_some_and(|tokens| !tokens.is_empty())
}

/// The purchase `entry` is, for a person.
fn label(entry: &Value) -> String {
    match (entry["order"].as_str(), entry["channel"].as_str()) {
        (Some(order), _) => format!("order {order}"),
        (None, Some(channel)) => format!("channel {}…", &channel[..channel.len().min(12)]),
        _ => "the purchase".into(),
    }
}

/// The problem a report says.
fn problem_of(event: &Value) -> String {
    let tags = event["tags"].as_array().cloned().unwrap_or_default();
    tags.iter().find(|tag| tag[0] == "problem").and_then(|tag| tag[1].as_str()).unwrap_or("?").to_string()
}

/// What each token's key is worth, of the certificates `entry` keeps: by
/// the key's id, hex.
fn denominations(entry: &Value) -> HashMap<String, u64> {
    tokens::certificates_of(entry).iter().flat_map(certified_keys).collect()
}

/// The keys the certificate `event` names: each one's id, hex, and what a
/// token of it is worth.
fn certified_keys(event: &Value) -> Vec<(String, u64)> {
    let tags: Option<Vec<Vec<String>>> = serde_json::from_value(event["tags"].clone()).ok();
    let certificate =
        tags.zip(event["created_at"].as_u64()).and_then(|(tags, created_at)| Certificate::read(&tags, created_at));
    certificate
        .iter()
        .flat_map(|certificate| certificate.keys.iter().zip(DENOMINATIONS))
        .map(|(der, sat)| (find::hex(&key_id(der)), sat))
        .collect()
}

/// What `entry`'s tokens are worth.
fn tokens_sat(entry: &Value) -> u64 {
    let worth = denominations(entry);
    let held = entry["tokens"].as_array().cloned().unwrap_or_default();
    held.iter().filter_map(|token| worth.get(token["key"].as_str()?)).sum()
}

/// What `entry`'s report is worth.
fn report_sat(entry: &Value) -> u64 {
    let worth = denominations(entry);
    let tags = entry["reported"]["tags"].as_array().cloned().unwrap_or_default();
    tags.iter().filter(|tag| tag[0] == "token").filter_map(|tag| worth.get(tag[1].as_str()?)).sum()
}

/// Of `held`, tokens worth `most` sat at the most, as close to it as they
/// come, the largest first, [`MAX_TOKENS`] at the most: the denominations
/// are powers of ten, each a tenth of the next, so the largest first comes
/// as close as any choice does. Each with what it is worth.
fn chosen_tokens(held: &[Value], worth: &HashMap<String, u64>, most: u64) -> Vec<(Token, u64)> {
    let mut known: Vec<(Token, u64)> = held
        .iter()
        .filter_map(|token| {
            let sat = *worth.get(token["key"].as_str()?)?;
            let token = Token {
                key: unhex32(&token["key"])?,
                nonce: unhex32(&token["nonce"])?,
                signature: fips_exit_proto::tokens::from_base64(token["signature"].as_str()?)?,
            };
            Some((token, sat))
        })
        .collect();
    known.sort_by_key(|(_, sat)| std::cmp::Reverse(*sat));
    let (mut left, mut chosen) = (most, Vec::new());
    for (token, sat) in known {
        if chosen.len() == MAX_TOKENS {
            break;
        }
        if sat <= left && !chosen.iter().any(|(had, _): &(Token, u64)| had.key == token.key && had.nonce == token.nonce)
        {
            left -= sat;
            chosen.push((token, sat));
        }
    }
    chosen
}

/// The largest power of ten not over `sat` (1 for none).
fn power_of_ten_under(sat: u64) -> u64 {
    let mut power = 1u64;
    while power.checked_mul(10).is_some_and(|next| next <= sat) {
        power *= 10;
    }
    power
}

/// The start of the day `text` names, as `2026-12-10` (UTC); None for any
/// other text, or a day that is not.
fn day_named(text: &str) -> Option<u64> {
    let parts: Vec<&str> = text.split('-').collect();
    let [year, month, day] = parts[..] else { return None };
    let digits = |part: &str, length: usize| part.len() == length && part.bytes().all(|b| b.is_ascii_digit());
    if !digits(year, 4) || !digits(month, 2) || !digits(day, 2) {
        return None;
    }
    let (year, month, day): (i64, i64, i64) = (year.parse().ok()?, month.parse().ok()?, day.parse().ok()?);
    // A date to days in the proleptic Gregorian calendar (Howard Hinnant's
    // days_from_civil), as `date` turns them back.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let unix = u64::try_from(era * 146_097 + doe - 719_468).ok()?.checked_mul(DAY)?;
    date(unix).starts_with(text).then_some(unix)
}

/// The day of `unix`, as `2026-12-10`.
fn day_said(unix: u64) -> String {
    date(unix).chars().take(10).collect()
}

/// A number between `least` and `most`, drawn at random.
fn drawn(least: u64, most: u64) -> u64 {
    let random = fips_exit_proto::tokens::random();
    let number = u64::from_le_bytes(random[..8].try_into().expect("eight bytes"));
    least + number % (most - least + 1)
}

fn unhex32(value: &Value) -> Option<[u8; 32]> {
    let text = value.as_str()?;
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (at, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * at..2 * at + 2)?, 16).ok()?;
    }
    Some(out)
}

/// A kind 30078 event of the key whose secret is `secret`, dated
/// `created_at`, with `tags` and no content: signed (NIP-01, BIP-340).
fn signed(secret: &[u8; 32], created_at: u64, tags: &[Vec<String>]) -> Option<Value> {
    let secp = secp256k1::Secp256k1::new();
    let keypair = secp256k1::Keypair::from_seckey_slice(&secp, secret).ok()?;
    let pubkey = find::hex(&keypair.x_only_public_key().0.serialize());
    let said = serde_json::to_string(&json!([0, pubkey, created_at, KIND, tags, ""])).ok()?;
    let id: [u8; 32] = Sha256::digest(said.as_bytes()).into();
    let message = secp256k1::Message::from_digest(id);
    let sig = secp.sign_schnorr_with_aux_rand(&message, &keypair, &fips_exit_proto::tokens::random());
    Some(json!({ "id": find::hex(&id), "pubkey": pubkey, "created_at": created_at, "kind": KIND, "tags": tags,
                 "content": "", "sig": find::hex(&sig.serialize()) }))
}

/// Is the report kept in `entry` still to go out?
fn report_waits(entry: &Value) -> bool {
    let id = &entry["reported"]["id"];
    id.is_string() && *id != entry["sent_id"] && *id != entry["given_up"]
}

/// Is the report kept in `entry` one given up?
fn given_up_said(entry: &Value) -> bool {
    entry["given_up"].is_string() && entry["given_up"] == entry["reported"]["id"]
}

/// Is the name kept in `entry` still to go out?
fn name_waits(entry: &Value) -> bool {
    entry["named"]["id"].is_string() && entry["named"]["id"] != entry["name_sent_id"]
}

/// Is the key `key` this node's own fips key: is its address one of this
/// node's?
fn own(key: &[u8; 32]) -> bool {
    let text = std::fs::read_to_string(ADDRESSES).unwrap_or_default();
    own_addresses(&text).contains(&identity::key_address(key))
}

/// The addresses Linux lists in `text` (`/proc/net/if_inet6`: 32 hex
/// digits each, first on its line).
fn own_addresses(text: &str) -> Vec<Ipv6Addr> {
    text.lines()
        .filter_map(|line| {
            let hex = line.split_whitespace().next()?;
            (hex.len() == 32).then(|| u128::from_str_radix(hex, 16).ok().map(Ipv6Addr::from)).flatten()
        })
        .collect()
}

/// The address of the exit the whole machine goes through now, as
/// fips-exit-client's daemon says in its status (`mode=machine`, and
/// `exit=`, which it writes however its config names the exit): where its
/// config (`client_config`) puts that (`STATUS`), or the usual place. The
/// status is there while the daemon runs.
fn machine_exit(client_config: &str) -> Option<Ipv6Addr> {
    let mut status = STATUS.to_string();
    let config = std::fs::read_to_string(client_config).unwrap_or_default();
    for line in config.lines().map(str::trim).filter(|line| !line.starts_with('#')) {
        let Some((key, value)) = line.split_once('=') else { continue };
        let value = value.trim();
        let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
        if key.trim() == "STATUS" && !value.is_empty() {
            status = value.to_string();
        }
    }
    let status = std::fs::read_to_string(status).ok()?;
    let field = |name: &str| status.lines().find_map(|line| line.strip_prefix(name)).map(str::trim);
    if field("mode=")? != "machine" {
        return None;
    }
    field("exit=")?.parse().ok()
}

/// Why the report `entry` has still to go out is given up, at `now`, if it
/// is: it expired, which relays drop; or it is dated no later than one that
/// went out while it was made, which relays would keep instead.
fn given_up(entry: &Value, now: u64) -> Option<String> {
    if !report_waits(entry) {
        return None;
    }
    let created_at = entry["reported"]["created_at"].as_u64().unwrap_or(0);
    if created_at.saturating_add(LIFETIME) <= now {
        return Some("it expired before a relay took it".into());
    }
    let sent = entry["sent_dated"].as_u64().unwrap_or(0);
    (created_at <= sent).then(|| {
        format!(
            "it was made while the one before went out, which is dated {} and would stay: report it again to replace \
             that",
            date(sent)
        )
    })
}

/// Can the name `entry` has still to go out no longer go at `now`: no
/// report of it goes with it, or went and is still read?
fn name_given_up(entry: &Value, now: u64) -> bool {
    name_waits(entry) && !(entry["reported"].is_object() && (goes(entry, now) || read(entry, now)))
}

/// Can a name be put, at `now`, to the report kept in `entry`: it goes with
/// that report ([`with_report`]), or by itself to one of the purchase that
/// went, which relays still keep when it goes, 2 to 26 hours on and as the
/// timer runs after?
fn nameable(entry: &Value, now: u64) -> bool {
    entry["reported"].is_object() && (with_report(entry, now) || read(entry, now + LATEST + SEND_LATE))
}

/// Does a name kept at `now` go with the report kept in `entry`: it is still
/// to go, and is not given up when it goes, at its time (or now, where that
/// is past) and as the timer runs after?
fn with_report(entry: &Value, now: u64) -> bool {
    let Some(due) = entry["due"].as_u64() else { return false };
    goes(entry, due.max(now) + SEND_LATE)
}

/// Does a report of the purchase kept in `entry` that went still count at
/// `at`: relays keep it until 90 days after its date?
fn read(entry: &Value, at: u64) -> bool {
    entry["sent_dated"].as_u64().is_some_and(|dated| dated.saturating_add(LIFETIME) > at)
}

/// Is the report kept in `entry` still to go, and not one the next send
/// gives up (expired, or given up by 0.16.0, which did not mark it)?
fn goes(entry: &Value, now: u64) -> bool {
    report_waits(entry) && given_up(entry, now).is_none()
}

/// Of `entries`, those still to go at `now`, at the exit `npub`: what can no
/// longer go is given up, said, and kept so. Only what was given up: what
/// was made meanwhile is kept, with its time; a name that still goes, by
/// itself, goes the next time.
fn given_up_in(kept: &Kept, npub: &str, entries: Vec<Value>, now: u64, around: &mut Around) -> Vec<Value> {
    let mut going = Vec::new();
    for entry in entries {
        let why = given_up(&entry, now);
        if why.is_none() && !name_given_up(&entry, now) {
            going.push(entry);
            continue;
        }
        let (key, given, name) = (&entry["report"], &entry["reported"]["id"], &entry["named"]["id"]);
        let _ = kept.change_reports(npub, now, |reports| {
            let Some(kept) = reports.iter_mut().find(|kept| kept["report"] == *key) else { return };
            if why.is_some() && kept["reported"]["id"] == *given {
                kept["given_up"] = given.clone();
            }
            if kept["named"]["id"] == *name && name_given_up(kept, now) {
                kept["named"] = Value::Null;
            }
            if !report_waits(kept) && !name_waits(kept) {
                kept["due"] = Value::Null;
            }
        });
        let report = format!(
            "{}, of {}",
            problem_of(&entry["reported"]),
            day_said(entry["reported"]["created_at"].as_u64().unwrap_or(0))
        );
        match why {
            Some(why) => note!(around, "fips-exit-pay: the report of {npub} ({report}) is not sent: {why}"),
            None => note!(
                around,
                "fips-exit-pay: the name to the report of {npub} ({report}) is not sent: no report of it went out \
                 that relays still keep"
            ),
        }
    }
    going
}

/// Of every exit `kept` keeps, the entries with a report or a name to go
/// out at `now`: by the exit's npub.
fn due(kept: &Kept, now: u64) -> Vec<(String, Vec<Value>)> {
    kept.exits()
        .into_iter()
        .filter_map(|npub| {
            let entries: Vec<Value> = kept
                .reports(&npub)
                .into_iter()
                .filter(|entry| entry["due"].as_u64().is_some_and(|due| due <= now))
                .filter(|entry| report_waits(entry) || name_waits(entry))
                .collect();
            (!entries.is_empty()).then_some((npub, entries))
        })
        .collect()
}

/// `report --send [--no-wait] [--relays "<url> ..."]`: what is due at every
/// exit, after a wait of up to an hour, to the public relays: never to the
/// relay on the mesh, which knows this node's npub, and not while the
/// whole machine goes through the exit a report is of.
pub(crate) fn send(asked: &Asked, around: &mut Around) -> Result<u8, Stop> {
    let kept = Kept::at(asked.value("--state"), around.env);
    let relays: Vec<Relay> = match asked.value("--relays") {
        Some(_) => find::relays_asked(asked)?,
        None => find::DEFAULT_RELAYS.iter().filter_map(|url| find::relay(url).ok()).filter(|relay| relay.tls).collect(),
    };
    if relays.iter().any(|relay| !relay.tls) {
        return Err(Stop::Usage(
            "--relays: reports go to public relays (wss://), never to one on the mesh, which knows this node's npub"
                .into(),
        ));
    }
    if due(&kept, now()).is_empty() {
        return Ok(DONE);
    }
    if !asked.has("--no-wait") {
        std::thread::sleep(around.pace.unwrap_or(Duration::from_secs(drawn(0, SEND_WAIT))));
    }
    let now = now();
    let machine = machine_exit(around.client_config);
    let (mut sending, mut waiting) = (Vec::new(), 0);
    for (npub, entries) in due(&kept, now) {
        let entries = given_up_in(&kept, &npub, entries, now, around);
        let its = identity::npub_key(&npub).map(|key| identity::key_address(&key));
        if entries.is_empty() {
            continue;
        }
        if machine.is_some() && machine == its {
            note!(
                around,
                "fips-exit-pay: the reports of {npub} wait: the whole machine goes through that exit, which would see \
                 them go"
            );
            waiting += entries.len();
            continue;
        }
        sending.extend(entries.into_iter().map(|entry| (npub.clone(), entry)));
    }
    if sending.is_empty() {
        return Ok(if waiting == 0 { DONE } else { WAITING });
    }
    let (asking, missed) = find::reachable(&relays, around);
    for (url, why) in &missed {
        note!(around, "fips-exit-pay: {}: {}", plain(url, 80), plain(why, 160));
    }
    let left = sent(&kept, &sending, &asking, now, asked.has("--json"), around)?;
    Ok(if left + waiting == 0 { DONE } else { WAITING })
}

/// What a relay said of each event sent to it, in their order; or why it
/// was not reached.
type Said = Result<Vec<Result<String, String>>, String>;

/// What goes out for one entry: its events, in their order, and where its
/// report and its name are among them.
struct Going {
    npub: String,
    key: Value,
    events: Vec<Value>,
    report: Option<usize>,
    name: Option<usize>,
}

/// What goes out for `entry`, of the exit `npub`: the certificates its
/// report's tokens are of, first, so that a relay that checks tokens has
/// their keys; the report; and its name, last.
fn going(npub: &str, entry: &Value) -> Going {
    let mut events = Vec::new();
    let mut report = None;
    if report_waits(entry) {
        let tags = entry["reported"]["tags"].as_array().cloned().unwrap_or_default();
        let keys: Vec<&str> = tags.iter().filter(|tag| tag[0] == "token").filter_map(|tag| tag[1].as_str()).collect();
        for event in tokens::certificates_of(entry) {
            if certified_keys(&event).iter().any(|(key, _)| keys.contains(&key.as_str())) {
                events.push(event);
            }
        }
        report = Some(events.len());
        events.push(entry["reported"].clone());
    }
    let mut name = None;
    if name_waits(entry) {
        name = Some(events.len());
        events.push(entry["named"].clone());
    }
    Going { npub: npub.to_string(), key: entry["report"].clone(), events, report, name }
}

/// What `events` come to at each relay of `asking`, sent on a connection
/// of their own to each.
fn sent_to<'r>(
    events: &[Value],
    asking: &[(&'r Relay, Vec<SocketAddr>)],
    tls: &std::sync::Arc<rustls::ClientConfig>,
) -> Vec<(&'r Relay, Said)> {
    std::thread::scope(|scope| {
        let threads: Vec<_> = asking
            .iter()
            .map(|(relay, at)| {
                let thread = scope.spawn(move || {
                    let mut socket = find::connect(relay, at, tls)?;
                    let said = events.iter().map(|event| find::send(&mut socket, event)).collect();
                    find::leave(socket);
                    Ok(said)
                });
                (*relay, thread)
            })
            .collect();
        threads
            .into_iter()
            .map(|(relay, thread)| (relay, thread.join().unwrap_or_else(|_| Err("failed".into()))))
            .collect()
    })
}

/// Send what is due in `sending` (an exit's npub, and its entry) to each
/// relay of `asking`, each entry's on connections of its own, so that a
/// relay is not shown two report keys together; and keep what one relay or
/// more took as sent, at `now`. How many entries have something still to
/// go.
fn sent(
    kept: &Kept,
    sending: &[(String, Value)],
    asking: &[(&Relay, Vec<SocketAddr>)],
    now: u64,
    json: bool,
    around: &mut Around,
) -> Result<usize, Stop> {
    let tls = find::tls_config().map_err(Stop::Failed)?;
    let (mut left, mut unreached) = (0, Vec::new());
    for (npub, entry) in sending {
        let going = going(npub, entry);
        let said = sent_to(&going.events, asking, &tls);
        for (relay, said) in &said {
            if let Err(why) = said
                && !unreached.contains(&relay.url)
            {
                note!(around, "fips-exit-pay: {}: {}", plain(&relay.url, 80), plain(why, 160));
                unreached.push(relay.url.clone());
            }
        }
        let taken = |at: Option<usize>| -> Option<(usize, Option<String>)> {
            let at = at?;
            let mut why = None;
            let count = said
                .iter()
                .filter(|(_, said)| match said.as_ref().map(|said| &said[at]) {
                    Ok(Ok(_)) => true,
                    Ok(Err(e)) => {
                        why.get_or_insert_with(|| e.clone());
                        false
                    }
                    Err(_) => false,
                })
                .count();
            Some((count, why))
        };
        let (report, name) = (taken(going.report), taken(going.name));
        let report_sent = report.as_ref().is_some_and(|(count, _)| *count > 0);
        let name_sent = name.as_ref().is_some_and(|(count, _)| *count > 0);
        let (report_id, name_id) = (entry["reported"]["id"].clone(), entry["named"]["id"].clone());
        let created_at = entry["reported"]["created_at"].as_u64().unwrap_or(0);
        let changed = kept.change_reports(&going.npub, now, |reports| {
            let Some(kept) = reports.iter_mut().find(|kept| kept["report"] == going.key) else { return };
            if report_sent {
                // Taken, whatever replaced it meanwhile: what replaces it
                // is dated after it.
                kept["sent"] = json!(now);
                kept["sent_dated"] = json!(kept["sent_dated"].as_u64().unwrap_or(0).max(created_at));
                if kept["reported"]["id"] == report_id {
                    kept["sent_id"] = report_id.clone();
                }
            }
            if name_sent && kept["named"]["id"] == name_id {
                kept["name_sent_id"] = name_id.clone();
            }
            if !report_waits(kept) && !name_waits(kept) {
                kept["due"] = Value::Null;
            }
        });
        if let Err(why) = changed {
            note!(
                around,
                "fips-exit-pay: what went out could not be kept as sent ({why}): the next run sends it again"
            );
        }
        if (report.is_some() && !report_sent) || (name.is_some() && !name_sent) {
            left += 1;
        }
        let of = format!(
            "{}, of {}, worth {} sat",
            problem_of(&entry["reported"]),
            day_said(entry["reported"]["created_at"].as_u64().unwrap_or(0)),
            report_sat(entry)
        );
        let relays = asking.len();
        if json {
            let count = |taken: &Option<(usize, Option<String>)>| taken.as_ref().map(|(count, _)| *count);
            say!(
                around,
                "{}",
                ascii(&json!({ "exit": going.npub, "problem": problem_of(&entry["reported"]),
                               "created_at": entry["reported"]["created_at"], "sat": report_sat(entry),
                               "report_taken": count(&report), "name_taken": count(&name), "relays": relays }))
            );
            continue;
        }
        match &report {
            Some((0, why)) => note!(
                around,
                "fips-exit-pay: report of {} ({of}): no relay took it{}: the next run sends it again",
                going.npub,
                why.as_ref().map(|why| format!(" ({})", plain(why, 120))).unwrap_or_default()
            ),
            Some((count, _)) => say!(around, "report of {} ({of}): taken by {count} of {relays} relays", going.npub),
            None => {}
        }
        match &name {
            Some((0, why)) => note!(
                around,
                "fips-exit-pay: the name to the report of {}: no relay took it{}: the next run sends it again",
                going.npub,
                why.as_ref().map(|why| format!(" ({})", plain(why, 120))).unwrap_or_default()
            ),
            Some((count, _)) => {
                say!(around, "the name to the report of {}: taken by {count} of {relays} relays", going.npub)
            }
            None => {}
        }
    }
    Ok(left)
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
