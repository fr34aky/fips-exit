//! *Run by*: the organization that runs an exit, shown where the exit names
//! it in its advert and the organization's own newest list names the exit
//! too: neither can claim the other alone (docs/reputation.md, phase 5).
//!
//! The lists come from the relays, asked on the same connection as the
//! adverts for the operators those adverts name, and from what is kept
//! here ([`crate::kept::Kept::lists`]): the newest of each operator this
//! node has shown as running an exit. A relay that still has an older list
//! cannot undo a taking off this node has seen, and a node that reaches no
//! relay still knows the link, as of the kept list's date.
//!
//! `fips-exit-pay operator` is the organization's side: it shows its newest
//! list on the relays, prints a new one to be signed, dated after that one,
//! and checks a signed one as a client will before it publishes it. Any
//! Nostr tool can sign; nothing here holds a key.

use std::collections::HashMap;
use std::io::Read;
use std::net::SocketAddr;

use fips_exit_proto::operator::{self, List};
use fips_exit_proto::{KIND, MAX_ABOUT, MAX_NAME, date, tidy};
use serde_json::{Value, json};

use crate::find::{self, Event, Relay, hex, npub_of, verified};
use crate::show::plain;
use crate::{Around, Asked, DONE, FAILED, Stop, identity, now};

/// An operator's list, as a relay gave it or as it was kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    /// The operator's key, hex.
    pub operator: String,
    pub created_at: u64,
    /// The list event's id, hex: of two of the same second, the lower one
    /// counts (NIP-01).
    pub id: String,
    pub list: List,
}

impl Known {
    /// Does this list replace `than`, of the same operator?
    pub fn newer(&self, than: &Known) -> bool {
        operator::newer((self.created_at, &self.id), (than.created_at, &than.id))
    }
}

/// A list as a relay gave it, if it holds (id and signature) and its
/// content is empty, as a list's is: as the exits and the relay on the mesh
/// read one.
pub fn held(secp: &secp256k1::Secp256k1<secp256k1::VerifyOnly>, value: &Value) -> Option<Event> {
    if value["content"] != "" {
        return None;
    }
    verified(secp, value)
}

/// The newest list of each operator among `events`, which hold already (id
/// and signature), as read at `now`: by operator's key, hex.
pub fn newest(events: &[Event], now: u64) -> HashMap<String, Known> {
    let mut newest: HashMap<String, Known> = HashMap::new();
    for event in events.iter().filter(|event| event.kind == u64::from(KIND)) {
        let Some(list) = List::read(&event.tags, event.created_at, now) else { continue };
        let known = Known { operator: hex(&event.pubkey), created_at: event.created_at, id: hex(&event.id), list };
        if newest.get(&known.operator).is_none_or(|kept| known.newer(kept)) {
            newest.insert(known.operator.clone(), known);
        }
    }
    newest
}

/// Of the lists found now and those kept, the newer of each operator, and
/// whether it is one a relay gave now.
pub fn merged(found: HashMap<String, Known>, kept: Vec<Known>) -> HashMap<String, (Known, bool)> {
    let mut lists: HashMap<String, (Known, bool)> =
        found.into_iter().map(|(operator, known)| (operator, (known, true))).collect();
    for known in kept {
        match lists.get(&known.operator) {
            Some((found, _)) if !known.newer(found) => {}
            _ => {
                lists.insert(known.operator.clone(), (known, false));
            }
        }
    }
    lists
}

/// A key written as hex ([`operator::is_key`]), as bytes.
pub fn key_of(hex: &str) -> Option<[u8; 32]> {
    if !operator::is_key(hex) {
        return None;
    }
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(key)
}

/// The list, and whether a relay gave it now, of the operator that runs
/// the exit `exit` (its key, hex), which names `named` in its advert: if
/// that operator's newest list names the exit too.
pub fn run_by<'a>(
    named: Option<&str>,
    exit: &str,
    lists: &'a HashMap<String, (Known, bool)>,
) -> Option<&'a (Known, bool)> {
    lists.get(named?).filter(|(known, _)| known.list.names(exit))
}

/// Lists asked of a relay for one operator: a relay keeps the newest of an
/// author's, but some keep more.
const ASKED_LISTS: usize = 10;
/// The subscription's name, as the relays are asked for one operator's lists.
const SUBSCRIPTION: &str = "fips-exit-operator";
/// The longest signed list read: one of 100 exits is some 8 KiB.
const MOST_READ: u64 = 64 * 1024;

/// The list that `--exits`, `--name` and `--about` ask for, if they do: said
/// before anyone is asked.
pub(crate) fn list_asked(asked: &Asked) -> Result<Option<List>, String> {
    let Some(exits) = asked.value("--exits") else { return Ok(None) };
    let mut keys: Vec<String> = Vec::new();
    for word in exits.split(|c: char| c == ',' || c.is_whitespace()).filter(|word| !word.is_empty()) {
        let key = identity::npub_key(word).ok_or_else(|| format!("--exits: {} is no npub", plain(word, 80)))?;
        if keys.contains(&hex(&key)) {
            return Err(format!("--exits: {} is named twice", plain(word, 80)));
        }
        keys.push(hex(&key));
    }
    if keys.len() > operator::MAX_EXITS {
        return Err(format!("--exits: {} at most", operator::MAX_EXITS));
    }
    let text = |flag: &str, limit: usize| {
        let said = tidy(asked.value(flag).unwrap_or_default(), usize::MAX);
        match said.chars().count() {
            n if n > limit => Err(format!("{flag}: {limit} characters at most ({n} given)")),
            _ => Ok(said),
        }
    };
    let list = List { name: text("--name", MAX_NAME)?, about: text("--about", MAX_ABOUT)?, exits: keys };
    list.tags().map_err(|why| format!("--exits, --name, --about: {why}"))?;
    Ok(Some(list))
}

/// What each relay of `asking` has of `operator`'s lists, asked of all at
/// once: the newest that holds, as read at `now`, or none; or why it said
/// nothing.
fn newest_on<'r>(
    asking: &[(&'r Relay, Vec<SocketAddr>)],
    operator: &str,
    now: u64,
) -> Vec<(&'r Relay, Result<Option<Known>, String>)> {
    let tls = match find::tls_config() {
        Ok(tls) => tls,
        Err(why) => return asking.iter().map(|(relay, _)| (*relay, Err(why.clone()))).collect(),
    };
    let secp = secp256k1::Secp256k1::verification_only();
    let filter = json!({ "kinds": [KIND], "authors": [operator], "#d": [operator::D_TAG], "limit": ASKED_LISTS });
    std::thread::scope(|scope| {
        let asked: Vec<_> = asking
            .iter()
            .map(|(relay, at)| {
                let (tls, filter) = (&tls, filter.clone());
                let thread = scope.spawn(move || {
                    let mut socket = find::connect(relay, at, tls)?;
                    let deadline = std::time::Instant::now() + find::WAIT;
                    let (events, stopped) = find::question(&mut socket, SUBSCRIPTION, filter, ASKED_LISTS, deadline);
                    find::leave(socket);
                    match stopped {
                        Some(why) if events.is_empty() => Err(why),
                        _ => Ok(events),
                    }
                });
                (*relay, thread)
            })
            .collect();
        asked
            .into_iter()
            .map(|(relay, thread)| {
                let given = thread.join().unwrap_or_else(|_| Err("failed".into()));
                let held = given.map(|events| {
                    let events: Vec<Event> = events.iter().filter_map(|event| held(&secp, event)).collect();
                    newest(&events, now).remove(operator)
                });
                (relay, held)
            })
            .collect()
    })
}

/// The newest of the lists the relays have.
fn newest_of<'a>(found: &'a [(&Relay, Result<Option<Known>, String>)]) -> Option<&'a Known> {
    found
        .iter()
        .filter_map(|(_, held)| held.as_ref().ok()?.as_ref())
        .reduce(|newest, known| if known.newer(newest) { known } else { newest })
}

/// Who `known` is, as shown: its name, as its word, and its npub.
fn who(known: &Known) -> String {
    let npub = key_of(&known.operator).map(|key| npub_of(&key)).unwrap_or_default();
    match known.list.name.as_str() {
        "" => npub,
        name => format!("\"{}\", {npub}", plain(name, MAX_NAME)),
    }
}

/// An exit's key, hex, as its npub.
fn npub_hex(key: &str) -> String {
    key_of(key).map(|key| npub_of(&key)).unwrap_or_else(|| key.to_string())
}

/// Every relay not asked, and those that answered nothing, said; and
/// whether any answered. The relay on the mesh is reached only over fips:
/// where it is not, the operator's exits carry the list there.
fn said_of(
    failed: &[(String, String)],
    found: &[(&Relay, Result<Option<Known>, String>)],
    relays: &[Relay],
    around: &mut Around,
) -> bool {
    let mut mesh_missed = false;
    let mut missed: Vec<(String, String)> = failed.to_vec();
    missed.extend(found.iter().filter_map(|(relay, held)| Some((relay.url.clone(), held.as_ref().err()?.clone()))));
    for (url, why) in &missed {
        note!(around, "fips-exit-pay: {}: {}", plain(url, 80), plain(why, 160));
        mesh_missed |= relays.iter().any(|relay| !relay.tls && relay.url == *url);
    }
    if mesh_missed {
        note!(
            around,
            "fips-exit-pay: the relay on the mesh is reached only over fips: the organization's exits carry its list \
             there, each hour"
        );
    }
    found.iter().any(|(_, held)| held.is_ok())
}

/// `operator <npub> [--exits "<npub> ..." [--name <text>] [--about <text>]] [--relays "<url> ..."] [--json]`,
/// and `operator --publish <file> [--relays "<url> ..."]`.
pub(crate) fn operator(asked: &Asked, around: &mut Around) -> Result<u8, Stop> {
    let relays = find::relays_asked(asked)?;
    let (asking, failed) = find::reachable(&relays, around);
    let now = now();
    if let Some(file) = asked.value("--publish") {
        return publish(file, &relays, &asking, &failed, now, around);
    }
    let npub = &asked.words[1];
    let key = identity::npub_key(npub).ok_or_else(|| Stop::Usage(format!("{} is no npub", plain(npub, 80))))?;
    let operator = hex(&key);
    let found = newest_on(&asking, &operator, now);
    let answered = said_of(&failed, &found, &relays, around);
    let newest = newest_of(&found);
    if let Some(list) = list_asked(asked).map_err(Stop::Usage)? {
        if !answered {
            note!(
                around,
                "fips-exit-pay: no relay answered: the list is dated now, which may be before its newest; \
                 --publish checks that"
            );
        }
        return make(&operator, list, newest, now, around);
    }
    if !answered {
        return Err(Stop::Failed("no relay answered".into()));
    }
    let Some(newest) = newest else {
        if asked.has("--json") {
            say!(around, "{}", json!({ "npub": npub_of(&key), "list": Value::Null }));
        } else {
            say!(around, "No relay reached has a list of {}'s.", npub_of(&key));
        }
        return Ok(DONE);
    };
    let on = |held: &Result<Option<Known>, String>| match held {
        Ok(Some(known)) if known.id == newest.id => "this list".to_string(),
        Ok(Some(known)) => format!("an older one, of {}", date(known.created_at)),
        Ok(None) => "none".to_string(),
        Err(_) => "not reached".to_string(),
    };
    if asked.has("--json") {
        let relays: serde_json::Map<String, Value> = found
            .iter()
            .filter(|(_, held)| held.is_ok())
            .map(|(relay, held)| (relay.url.clone(), json!(on(held))))
            .collect();
        let exits: Vec<String> = newest.list.exits.iter().map(|exit| npub_hex(exit)).collect();
        say!(
            around,
            "{}",
            json!({
                "npub": npub_of(&key),
                "list": { "name": newest.list.name, "about": newest.list.about, "list_at": newest.created_at,
                          "id": newest.id, "exits": exits },
                "relays": relays,
            })
        );
        return Ok(DONE);
    }
    say!(around, "{}", who(newest));
    if !newest.list.about.is_empty() {
        say!(around, "  {}", plain(&newest.list.about, MAX_ABOUT));
    }
    let n = newest.list.exits.len();
    let exits = if n == 1 { "1 exit".to_string() } else { format!("{n} exits") };
    say!(around, "  its list of {}, of {exits}:", date(newest.created_at));
    for exit in &newest.list.exits {
        say!(around, "  {}", npub_hex(exit));
    }
    say!(around, "");
    for (relay, held) in found.iter().filter(|(_, held)| held.is_ok()) {
        say!(around, "{}: {}", plain(&relay.url, 80), on(held));
    }
    say!(
        around,
        "\nThe name is the organization's word, its npub what is checked. An exit is shown as run by it where its \
         advert names it too (OPERATOR)."
    );
    Ok(DONE)
}

/// Print `list`, by `operator`, to be signed: dated now, or a second after
/// the newest the relays have, if that is later, so that a signer whose
/// clock ran fast cannot make it lose to an earlier one.
fn make(operator: &str, list: List, newest: Option<&Known>, now: u64, around: &mut Around) -> Result<u8, Stop> {
    let created_at = newest.map_or(now, |newest| now.max(newest.created_at + 1));
    let tags = list.tags().map_err(|why| Stop::Usage(why.to_string()))?;
    say!(
        around,
        "{}",
        json!({ "pubkey": operator, "created_at": created_at, "kind": KIND, "tags": tags, "content": "" })
    );
    if let Some(newest) = newest {
        for exit in list.exits.iter().filter(|exit| !newest.list.names(exit)) {
            note!(around, "fips-exit-pay: added: {}", npub_hex(exit));
        }
        for exit in newest.list.exits.iter().filter(|exit| !list.names(exit)) {
            note!(around, "fips-exit-pay: taken off: {}", npub_hex(exit));
        }
    }
    let after = match newest {
        Some(newest) if created_at > now => {
            format!(", a second after its newest on the relays ({})", date(newest.created_at))
        }
        _ => String::new(),
    };
    note!(
        around,
        "fips-exit-pay: the list above is dated {}{after}. Sign it with the organization's key, in any Nostr signer \
         (nak, a NIP-46 bunker, Amber, ...), keeping its date, and publish it: fips-exit-pay operator --publish \
         <file>, the signed event in it (- for standard input)",
        date(created_at)
    );
    Ok(DONE)
}

/// `operator --publish <file>`: the signed list in `file` (`-` for standard
/// input), checked as a client checks one, and as the relay on the mesh
/// takes one; refused if a relay has a newer one of its operator's, or if
/// no relay answers, which would leave that unknown; then sent to every
/// relay that answered.
fn publish(
    file: &str,
    relays: &[Relay],
    asking: &[(&Relay, Vec<SocketAddr>)],
    failed: &[(String, String)],
    now: u64,
    around: &mut Around,
) -> Result<u8, Stop> {
    let mut text = String::new();
    let read = match file {
        "-" => around.input.take(MOST_READ + 1).read_to_string(&mut text),
        file => std::fs::File::open(file).and_then(|file| file.take(MOST_READ + 1).read_to_string(&mut text)),
    };
    read.map_err(|e| Stop::Failed(format!("the list could not be read from {}: {e}", plain(file, 200))))?;
    if text.len() as u64 > MOST_READ {
        return Err(Stop::Failed(format!(
            "what was given is longer than a list is ({} KiB at most)",
            MOST_READ / 1024
        )));
    }
    let event: Value = serde_json::from_str(text.trim())
        .map_err(|_| Stop::Failed("what was given is no Nostr event: one JSON object, as a signer gives it".into()))?;
    let secp = secp256k1::Secp256k1::verification_only();
    let held = verified(&secp, &event).ok_or_else(|| {
        Stop::Failed(
            "its id or its signature does not hold: is it signed? (id, pubkey and sig, as a signer gives it)".into(),
        )
    })?;
    if held.kind != u64::from(KIND) || event["content"] != "" {
        return Err(Stop::Failed(format!("no operator's list: kind {KIND}, its content empty")));
    }
    let list = List::read(&held.tags, held.created_at, now).ok_or_else(|| {
        Stop::Failed(format!(
            "no operator's list as clients read one (docs/reputation.md, The operator's list): d {}, at most one \
             name of {MAX_NAME} characters and one about of {MAX_ABOUT}, at most {} exits' keys, no other tag, and \
             not dated ahead",
            operator::D_TAG,
            operator::MAX_EXITS
        ))
    })?;
    // Clients cut a name or a note that is too long; the relay on the mesh
    // refuses the list, and the exits could not carry it there.
    for (name, most) in [("name", MAX_NAME), ("about", MAX_ABOUT)] {
        let long = held.tags.iter().find(|tag| tag[0] == name && tag[1].chars().count() > most);
        if let Some(tag) = long {
            return Err(Stop::Failed(format!(
                "its {name} is {} characters long, of {most} at most: clients would cut it, and the relay on the \
                 mesh refuses the list. A new one: fips-exit-pay operator <npub> --exits \"<npub> ...\" --{name} ...",
                tag[1].chars().count()
            )));
        }
    }
    let ours = Known { operator: hex(&held.pubkey), created_at: held.created_at, id: hex(&held.id), list };
    let found = newest_on(asking, &ours.operator, now);
    if !said_of(failed, &found, relays, around) {
        return Err(Stop::Failed("no relay answered: whether this list is the newest is not known. Not sent".into()));
    }
    if let Some((relay, newer)) = found
        .iter()
        .find_map(|(relay, held)| Some((relay, held.as_ref().ok()?.as_ref().filter(|known| known.newer(&ours))?)))
    {
        return Err(Stop::Failed(format!(
            "{} has a newer list of this organization's, of {}: this one would not count. A new one: \
             fips-exit-pay operator {} --exits \"<npub> ...\"",
            plain(&relay.url, 80),
            date(newer.created_at),
            npub_hex(&ours.operator)
        )));
    }
    let tls = find::tls_config().map_err(Stop::Failed)?;
    let answered: Vec<&(&Relay, Vec<SocketAddr>)> = asking
        .iter()
        .filter(|(relay, _)| found.iter().any(|(answered, held)| answered.url == relay.url && held.is_ok()))
        .collect();
    let sent: Vec<(&Relay, Result<String, String>)> = std::thread::scope(|scope| {
        let threads: Vec<_> = answered
            .iter()
            .map(|(relay, at)| {
                let (tls, event) = (&tls, &event);
                let thread = scope.spawn(move || {
                    let mut socket = find::connect(relay, at, tls)?;
                    let said = find::send(&mut socket, event);
                    find::leave(socket);
                    said
                });
                (*relay, thread)
            })
            .collect();
        threads
            .into_iter()
            .map(|(relay, thread)| (relay, thread.join().unwrap_or_else(|_| Err("failed".into()))))
            .collect()
    });
    let n = ours.list.exits.len();
    say!(around, "{}: its list of {}, of {n} exit{}", who(&ours), date(ours.created_at), if n == 1 { "" } else { "s" });
    let mut taken = 0;
    for (relay, said) in &sent {
        match said {
            Ok(said) if said.starts_with("duplicate:") => say!(around, "{}: it had it already", plain(&relay.url, 80)),
            Ok(_) => say!(around, "{}: taken", plain(&relay.url, 80)),
            Err(why) => say!(around, "{}: {}", plain(&relay.url, 80), plain(why, 160)),
        }
        taken += usize::from(said.is_ok());
    }
    Ok(if taken > 0 { DONE } else { FAILED })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::find::tests::{signed, signed_saying};
    use std::net::TcpListener;
    use tungstenite::Message;

    const NOW: u64 = 1_800_000_000;

    fn list_event(secret: u8, created_at: u64, exits: &[&str]) -> Event {
        let mut tags = vec![json!(["d", operator::D_TAG]), json!(["name", "Example Networks"])];
        tags.extend(exits.iter().map(|exit| json!(["p", exit])));
        let secp = secp256k1::Secp256k1::verification_only();
        verified(&secp, &signed(secret, created_at, &json!(tags))).expect("it holds")
    }

    #[test]
    fn the_newest_list_of_each_operator_counts() {
        let (a, b) = ("0a".repeat(32), "0b".repeat(32));
        let events = [
            list_event(1, NOW - 100, &[&a]),
            list_event(1, NOW - 10, &[&b]),
            list_event(1, NOW - 50, &[&a, &b]),
            list_event(2, NOW - 10, &[&a]),
            // Dated ahead of what a reader allows: not counted.
            list_event(2, NOW + 3600, &[&b]),
        ];
        let lists = newest(&events, NOW);
        assert_eq!(lists.len(), 2);
        let first = &lists[&hex(&events[0].pubkey)];
        assert_eq!((first.created_at, &first.list.exits), (NOW - 10, &vec![b.clone()]));
        assert_eq!(lists[&hex(&events[3].pubkey)].list.exits, vec![a.clone()]);
        // Of two of the same second, the lower id.
        let (one, two) = (list_event(3, NOW, &[&a]), list_event(3, NOW, &[&b]));
        let lower = if one.id < two.id { &one } else { &two };
        assert_eq!(newest(&[one.clone(), two.clone()], NOW)[&hex(&one.pubkey)].id, hex(&lower.id));
        assert_eq!(newest(&[two.clone(), one.clone()], NOW)[&hex(&one.pubkey)].id, hex(&lower.id));
    }

    #[test]
    fn a_kept_list_counts_where_it_is_newer_and_run_by_needs_both() {
        let (exit, other) = ("0a".repeat(32), "0b".repeat(32));
        let found = newest(&[list_event(1, NOW - 3600, &[&exit])], NOW);
        let operator = found.keys().next().unwrap().clone();
        // Kept from before, and newer: the exit was taken off since.
        let taken_off = Known { created_at: NOW - 60, id: "00".repeat(32), ..found[&operator].clone() };
        let taken_off = Known { list: List { exits: vec![other.clone()], ..taken_off.list.clone() }, ..taken_off };
        let lists = merged(found.clone(), vec![taken_off.clone()]);
        assert_eq!(lists[&operator], (taken_off.clone(), false));
        assert_eq!(run_by(Some(&operator), &exit, &lists), None);
        // Kept, and older than what a relay gave now: the relay's counts.
        let older = Known { created_at: NOW - 7200, ..taken_off };
        let lists = merged(found.clone(), vec![older]);
        assert_eq!(lists[&operator], (found[&operator].clone(), true));
        assert_eq!(run_by(Some(&operator), &exit, &lists), Some(&(found[&operator].clone(), true)));
        // The exit has to name the operator, and the list the exit.
        assert_eq!(run_by(None, &exit, &lists), None);
        assert_eq!(run_by(Some(&"0c".repeat(32)), &exit, &lists), None);
        assert_eq!(run_by(Some(&operator), &other, &lists), None);
    }

    const RELAY: &str = "ws://npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl.fips";

    /// A relay that keeps what it is sent, and answers a question for
    /// authors with what it keeps of theirs, for `connections` connections,
    /// on 127.0.0.1. What it keeps at the end.
    fn keeping(mut kept: Vec<Value>, connections: usize) -> (SocketAddr, std::thread::JoinHandle<Vec<Value>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let served = std::thread::spawn(move || {
            for _ in 0..connections {
                let (stream, _) = listener.accept().unwrap();
                let mut socket = tungstenite::accept(stream).unwrap();
                let answer = |socket: &mut tungstenite::WebSocket<_>, message: Value| {
                    socket.send(Message::text(message.to_string())).unwrap();
                };
                while let Ok(message) = socket.read() {
                    let Message::Text(text) = message else { continue };
                    let message: Value = serde_json::from_str(text.as_str()).unwrap();
                    match message[0].as_str() {
                        Some("REQ") => {
                            let authors = message[2]["authors"].as_array().unwrap().clone();
                            for event in kept.iter().filter(|event| authors.contains(&event["pubkey"])) {
                                answer(&mut socket, json!(["EVENT", message[1], event]));
                            }
                            answer(&mut socket, json!(["EOSE", message[1]]));
                        }
                        Some("EVENT") => {
                            let had = kept.contains(&message[1]);
                            kept.push(message[1].clone());
                            let said = if had { "duplicate: have it" } else { "" };
                            answer(&mut socket, json!(["OK", message[1]["id"], true, said]));
                        }
                        _ => {}
                    }
                }
            }
            kept
        });
        (at, served)
    }

    fn list_value(secret: u8, created_at: u64, exits: &[&str]) -> Value {
        let mut tags = vec![json!(["d", operator::D_TAG]), json!(["name", "Example Networks"])];
        tags.extend(exits.iter().map(|exit| json!(["p", exit])));
        signed(secret, created_at, &json!(tags))
    }

    /// Run `f` as a command would, with `input` as its standard input: how
    /// it ended, and what it said, on its output and on its errors.
    fn around_of(input: &str, f: impl FnOnce(&mut Around) -> Result<u8, Stop>) -> (Result<u8, Stop>, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut input = input.as_bytes();
        let ended = f(&mut Around {
            out: &mut out,
            err: &mut err,
            input: &mut input,
            env: &|_| None,
            resolve: &|_, _| Err(std::io::Error::other("no such host")),
            tty: false,
            pace: None,
            client_config: "/nonexistent/client.conf",
            lan: &|_| Ok(Vec::new()),
        });
        (ended, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    fn asked(words: &[&str]) -> Asked {
        Asked::of(&words.iter().map(|word| word.to_string()).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn a_new_list_is_asked_for_rightly_and_dated_after_the_newest() {
        let (a, b) = (list_value(51, NOW, &[]), list_value(52, NOW, &[]));
        let (exit_a, exit_b) = (a["pubkey"].as_str().unwrap(), b["pubkey"].as_str().unwrap());
        let npub = |key: &str| npub_hex(key);
        let exits = format!("{}, {}", npub(exit_a), npub(exit_b));
        let list = list_asked(&asked(&["operator", "x", "--exits", &exits, "--name", "  Example \t Networks "]))
            .unwrap()
            .unwrap();
        assert_eq!((list.name.as_str(), list.exits.len()), ("Example Networks", 2));
        assert_eq!(list_asked(&asked(&["operator", "x"])), Ok(None));
        assert_eq!(list_asked(&asked(&["operator", "x", "--exits", ""])).unwrap().unwrap().exits, Vec::<String>::new());
        let twice = format!("{} {}", npub(exit_a), npub(exit_a));
        assert!(list_asked(&asked(&["operator", "x", "--exits", &twice])).unwrap_err().contains("named twice"));
        assert!(list_asked(&asked(&["operator", "x", "--exits", "npub1nope"])).unwrap_err().contains("no npub"));
        let long = "x".repeat(MAX_NAME + 1);
        assert!(
            list_asked(&asked(&["operator", "x", "--exits", "", "--name", &long])).unwrap_err().contains("41 given")
        );

        // The newest on the relays is dated ahead: the new one a second after.
        let operator = "0f".repeat(32);
        let newest = Known {
            operator: operator.clone(),
            created_at: NOW + 300,
            id: "11".repeat(32),
            list: List { name: String::new(), about: String::new(), exits: vec![exit_a.to_string(), "0c".repeat(32)] },
        };
        let (ended, out, err) = around_of("", |around| make(&operator, list.clone(), Some(&newest), NOW, around));
        assert_eq!(ended.ok(), Some(DONE));
        let event: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(event["created_at"], NOW + 301);
        assert_eq!((&event["pubkey"], &event["kind"], &event["content"]), (&json!(operator), &json!(KIND), &json!("")));
        assert_eq!(event["tags"][1], json!(["name", "Example Networks"]));
        assert!(err.contains(&format!("added: {}", npub(exit_b))), "{err}");
        assert!(err.contains(&format!("taken off: {}", npub_hex(&"0c".repeat(32)))), "{err}");
        assert!(!err.contains(&format!("added: {}", npub(exit_a))), "{err}");
        assert!(err.contains("a second after its newest") && err.contains("--publish"), "{err}");
        // None yet, or one in the past: dated now.
        let (_, out, _) = around_of("", |around| make(&operator, list.clone(), None, NOW, around));
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["created_at"], NOW);
    }

    #[test]
    fn the_operator_command_is_asked_for_rightly() {
        let npub = npub_hex(&"0f".repeat(32));
        for (words, said) in [
            (vec!["operator"], "whose?"),
            (vec!["operator", "npub1nope"], "is no npub"),
            (vec!["operator", &npub, &npub], "takes one npub"),
            (vec!["operator", &npub, "--name", "x"], "go with --exits"),
            (vec!["operator", &npub, "--exits", "npub1nope"], "--exits: npub1nope is no npub"),
            (vec!["operator", &npub, "--exits", "", "--json"], "no --json"),
            (vec!["operator", "--publish", "-", &npub], "takes no npub"),
            (vec!["operator", "--publish", "-", "--exits", ""], "--publish sends a list signed already"),
            (vec!["operator", &npub, "--country", "DE"], "operator takes no --country"),
        ] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let ended = crate::run(
                &words.iter().map(|word| word.to_string()).collect::<Vec<_>>(),
                &mut Around {
                    out: &mut out,
                    err: &mut err,
                    input: &mut std::io::empty(),
                    env: &|_| None,
                    resolve: &|_, _| panic!("nothing is looked up for {words:?}"),
                    tty: false,
                    pace: None,
                    client_config: "/nonexistent/client.conf",
                    lan: &|_| Ok(Vec::new()),
                },
            );
            let err = String::from_utf8(err).unwrap();
            assert_eq!(ended, crate::USAGE, "{words:?}: {err}");
            assert!(err.contains(said), "{words:?}: {err}");
        }
    }

    #[test]
    fn the_newest_list_on_the_relays_is_shown() {
        let exit = "0a".repeat(32);
        let (older, newer) =
            (list_value(53, NOW - 100, &[&exit]), list_value(53, NOW - 10, &[&exit, &"0b".repeat(32)]));
        let operator = newer["pubkey"].as_str().unwrap().to_string();
        let (one, served_one) = keeping(vec![older.clone(), list_value(54, NOW, &[])], 1);
        let (two, served_two) = keeping(vec![older, newer.clone()], 1);
        let (three, served_three) = keeping(vec![], 1);
        let relay = find::relay(RELAY).unwrap();
        let asking = [(&relay, vec![one]), (&relay, vec![two]), (&relay, vec![three])];
        let found = newest_on(&asking, &operator, NOW);
        let held: Vec<Option<u64>> =
            found.iter().map(|(_, held)| held.as_ref().unwrap().as_ref().map(|known| known.created_at)).collect();
        assert_eq!(held, [Some(NOW - 100), Some(NOW - 10), None]);
        assert_eq!(newest_of(&found).map(|known| known.id.clone()), newer["id"].as_str().map(str::to_string));
        // A list says nothing in its content: one that does is passed over.
        let secp = secp256k1::Secp256k1::verification_only();
        let saying = signed_saying(53, NOW, &json!([["d", operator::D_TAG]]), "hello");
        assert!(verified(&secp, &saying).is_some() && super::held(&secp, &saying).is_none());
        for served in [served_one, served_two, served_three] {
            served.join().unwrap();
        }
    }

    #[test]
    fn a_signed_list_is_published_only_where_it_holds_and_is_the_newest() {
        let exit = "0a".repeat(32);
        let older = list_value(55, NOW - 100, &[&exit]);
        let ours = list_value(55, NOW - 10, &[]);
        let relay = find::relay(RELAY).unwrap();
        let relays = [relay.clone()];
        let publish_to = |kept: Vec<Value>, connections: usize, given: &str| {
            let (at, served) = keeping(kept, connections);
            let asking = [(&relay, vec![at])];
            let said = around_of(given, |around| publish("-", &relays, &asking, &[], NOW, around));
            (said, served.join().unwrap())
        };
        // Older there: sent, and taken.
        let ((ended, out, err), kept) = publish_to(vec![older.clone()], 2, &ours.to_string());
        assert_eq!(ended.ok(), Some(DONE), "{err}");
        assert!(out.contains("\"Example Networks\", npub1") && out.contains(": taken"), "{out}");
        assert_eq!(kept, vec![older.clone(), ours.clone()]);
        // There already: sent again, which it says.
        let ((ended, out, _), _) = publish_to(vec![ours.clone()], 2, &ours.to_string());
        assert_eq!(ended.ok(), Some(DONE));
        assert!(out.contains("it had it already"), "{out}");
        // A newer one there: not sent anywhere.
        let ((ended, _, _), kept) = publish_to(vec![ours.clone()], 1, &older.to_string());
        match ended {
            Err(Stop::Failed(why)) => assert!(why.contains("has a newer list") && why.contains("--exits"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(kept, vec![ours.clone()]);
        // Not signed, not a list, not one in its form: no relay is asked.
        let mut forged = ours.clone();
        forged["tags"][1][1] = json!("Somebody Else");
        let content = signed_saying(55, NOW, &json!([["d", operator::D_TAG]]), "hello");
        let three_names = signed(55, NOW, &json!([["d", operator::D_TAG], ["name", "a"], ["name", "b"]]));
        for (given, said) in [
            ("not json".to_string(), "no Nostr event"),
            (" ".repeat(MOST_READ as usize + 1), "longer than a list is"),
            (forged.to_string(), "does not hold"),
            (content.to_string(), "its content empty"),
            (three_names.to_string(), "no operator's list as clients read one"),
            (
                signed(55, NOW, &json!([["d", operator::D_TAG], ["name", "x".repeat(MAX_NAME + 1)]])).to_string(),
                "its name is 41 characters long",
            ),
            (
                signed(55, NOW, &json!([["d", operator::D_TAG], ["about", "é".repeat(MAX_ABOUT + 1)]])).to_string(),
                "its about is 201 characters long",
            ),
        ] {
            let asking: [(&Relay, Vec<SocketAddr>); 0] = [];
            let (ended, _, _) = around_of(&given, |around| publish("-", &relays, &asking, &[], NOW, around));
            match ended {
                Err(Stop::Failed(why)) => assert!(why.contains(said), "{why}"),
                other => panic!("{given}: {other:?}"),
            }
        }
        // No relay answered: not sent.
        let asking: [(&Relay, Vec<SocketAddr>); 0] = [];
        let failed = [(RELAY.to_string(), "no such host".to_string())];
        let (ended, _, err) =
            around_of(&ours.to_string(), |around| publish("-", &relays, &asking, &failed, NOW, around));
        match ended {
            Err(Stop::Failed(why)) => assert!(why.contains("no relay answered"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert!(err.contains("reached only over fips"), "{err}");
    }
}
