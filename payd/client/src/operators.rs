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

use std::collections::HashMap;

use fips_exit_proto::KIND;
use fips_exit_proto::operator::{self, List};

use crate::find::{Event, hex};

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::find::tests::signed;
    use crate::find::verified;
    use serde_json::json;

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
}
