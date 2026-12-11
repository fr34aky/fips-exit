//! Follow distance (`docs/web-of-trust.md`, phase 2): whether a client's
//! user follows an exit's operator, or how many of the people they follow
//! do. Reckoned from contact lists (kind 3, NIP-02) the client took from
//! relays and checked (id and signature), and from nothing else.
//!
//! The client asks in two rounds. First the user's own contact list
//! (`authors [me]`). Then, one relay at a time, the contact lists of the
//! people the user follows that name a confirmed operator: one filter for
//! each operator not yet at [`MAX_COUNTED`], `kinds [3]`, `#p [operator]`,
//! `limit` as many as are still to be counted, and as `authors` those the
//! user follows of whom no list that names the operator is at hand yet, in
//! pieces of [`MAX_AUTHORS`] ([`to_ask`]). A relay is asked again while it
//! gives someone new for an operator still short; then the next. Every
//! match is its author's whole contact list, so the cap is what keeps a
//! well-known operator from costing megabytes.
//!
//! What is shown is counted ([`distance`]):
//!
//! - **by you**: the user follows the operator, or is the operator (and
//!   then nothing more is counted, or asked);
//! - **by your follows**: how many of the people the user follows follow
//!   the operator, from 0 to [`MAX_COUNTED`], which reads "5 or more".
//!
//! Of each author only the newest contact list counts (NIP-01: the later
//! `created_at`, and of two at once the lower id). The user's own list
//! decides whom they follow; a list by anyone they do not follow, by the
//! user, or by the operator counts for nothing. Nothing past two hops.
//!
//! A follow says interest, not trust: hence counts, and never a word like
//! *trusted*. It can miss (a list on a relay that was not asked), not
//! invent: a relay can hold events back but not forge them. Almost: a relay
//! that keeps older contact lists (snort does) can give one that names the
//! operator while the author's newer one, which does not, is never asked
//! for (it does not match `#p`), and an unfollow then still counts. To ask
//! for each counted author's newest list as well would cost as much again.

use std::collections::{BTreeMap, BTreeSet};

/// A contact list: NIP-02.
pub const CONTACTS_KIND: u64 = 3;
/// How many of the people a user follows are counted for an operator, at
/// most: five reads "5 or more", and more would cost megabytes to tell.
pub const MAX_COUNTED: u8 = 5;
/// Authors in one question of the second round, at most, in all its
/// filters: some 66 KB. The relays asked on 2026-12-11 took 1392 in one
/// filter (`docs/web-of-trust.md`, *What the relays did*).
pub const MAX_AUTHORS: usize = 1000;
/// Filters in one question, at most: some relays take no more.
pub const MAX_FILTERS: usize = 10;

/// A contact list as a client took it from a relay, its id and signature
/// checked: keys and the id in lower-case hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactList {
    pub id: String,
    pub author: String,
    pub created_at: u64,
    pub kind: u64,
    pub tags: Vec<Vec<String>>,
}

/// How far an operator is from the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Distance {
    /// The user follows the operator, or is the operator.
    pub by_you: bool,
    /// How many of the people the user follows follow the operator: up to
    /// [`MAX_COUNTED`], which means that many or more.
    pub by_your_follows: u8,
}

/// One filter of the second round: at most `limit` contact lists of
/// `authors` that name `operator` (`kinds [3]`, `authors`, `#p [operator]`,
/// `limit`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    pub operator: String,
    pub authors: Vec<String>,
    /// How many are still to be counted for the operator.
    pub limit: u8,
}

fn is_key(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The keys a contact list follows: its `p` tags' keys, those in lower-case
/// hex, each once, in the order the list has them.
pub fn followed(tags: &[Vec<String>]) -> Vec<&str> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut keys: Vec<&str> = Vec::new();
    for tag in tags {
        if let [name, key, ..] = tag.as_slice()
            && name == "p"
            && is_key(key)
            && seen.insert(key)
        {
            keys.push(key);
        }
    }
    keys
}

/// Whether a contact list's tags follow `key`, a key in lower-case hex.
fn follows_key(tags: &[Vec<String>], key: &str) -> bool {
    tags.iter().any(|tag| matches!(tag.as_slice(), [name, followed, ..] if name == "p" && followed == key))
}

/// Of each author, the newest of their contact lists among `lists`; other
/// kinds are passed over.
pub fn newest(lists: &[ContactList]) -> BTreeMap<&str, &ContactList> {
    let mut newest: BTreeMap<&str, &ContactList> = BTreeMap::new();
    for list in lists.iter().filter(|list| list.kind == CONTACTS_KIND) {
        let newer = newest
            .get(list.author.as_str())
            .is_none_or(|kept| (list.created_at, &kept.id) > (kept.created_at, &list.id));
        if newer {
            newest.insert(&list.author, list);
        }
    }
    newest
}

/// Those of the people `me` follows, by their newest list among `newest`,
/// whose own newest list follows `operator`: never `me` or the operator.
fn counted<'a>(me: &str, follows: &[&'a str], newest: &BTreeMap<&str, &ContactList>, operator: &str) -> Vec<&'a str> {
    follows
        .iter()
        .copied()
        .filter(|author| *author != me && *author != operator)
        .filter(|author| newest.get(author).is_some_and(|list| follows_key(&list.tags, operator)))
        .collect()
}

/// How far `operator` is from `me`, by `lists`: None where the user's own
/// contact list is not among them, since whom they follow is then not
/// known; but the user who is the operator is that, and nothing more.
pub fn distance(me: &str, lists: &[ContactList], operator: &str) -> Option<Distance> {
    distances(me, lists, &[operator]).pop().flatten()
}

/// [`distance`] of each of `operators`, in their order.
pub fn distances(me: &str, lists: &[ContactList], operators: &[&str]) -> Vec<Option<Distance>> {
    let newest = newest(lists);
    let follows = newest.get(me).map(|mine| followed(&mine.tags));
    operators
        .iter()
        .map(|operator| {
            if me == *operator {
                return Some(Distance { by_you: true, by_your_follows: 0 });
            }
            let follows = follows.as_ref()?;
            let by_you = follows.contains(operator);
            let found = counted(me, follows, &newest, operator).len();
            Some(Distance { by_you, by_your_follows: u8::try_from(found).unwrap_or(u8::MAX).min(MAX_COUNTED) })
        })
        .collect()
}

/// What the second round is still to ask, given `lists`: for each of
/// `operators` (each once, and not `me`) with fewer than [`MAX_COUNTED`] of
/// the people `me` follows counted, those people of whom `lists` has no
/// contact list that names the operator, in pieces of [`MAX_AUTHORS`], and
/// as many lists as are still to be counted. One of whom such a list is at
/// hand is counted, or has a newer list that does not name the operator: a
/// relay that keeps older lists would give that one again, in the place of
/// someone not asked about yet. Nothing where the user's own list is not
/// among `lists`, or nobody is left to ask about.
pub fn to_ask(me: &str, lists: &[ContactList], operators: &[&str]) -> Vec<Ask> {
    let newest = newest(lists);
    let Some(mine) = newest.get(me) else { return Vec::new() };
    let follows = followed(&mine.tags);
    let mut asks = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for operator in operators.iter().copied().filter(|operator| is_key(operator) && *operator != me) {
        if seen.contains(&operator) {
            continue;
        }
        seen.push(operator);
        let found = counted(me, &follows, &newest, operator);
        if found.len() >= usize::from(MAX_COUNTED) {
            continue;
        }
        let named: BTreeSet<&str> = lists
            .iter()
            .filter(|list| list.kind == CONTACTS_KIND && follows_key(&list.tags, operator))
            .map(|list| list.author.as_str())
            .collect();
        let left: Vec<&str> = follows
            .iter()
            .copied()
            .filter(|author| *author != me && *author != operator && !named.contains(author))
            .collect();
        let limit = MAX_COUNTED - u8::try_from(found.len()).unwrap_or(MAX_COUNTED);
        for piece in left.chunks(MAX_AUTHORS) {
            let authors = piece.iter().map(|author| author.to_string()).collect();
            asks.push(Ask { operator: operator.to_string(), authors, limit });
        }
    }
    asks
}

/// `asks` as questions, in order: as many filters in each as fit in
/// [`MAX_AUTHORS`] and [`MAX_FILTERS`].
pub fn questions(asks: &[Ask]) -> Vec<&[Ask]> {
    let mut questions = Vec::new();
    let (mut start, mut authors) = (0, 0);
    for (i, ask) in asks.iter().enumerate() {
        if i > start && (authors + ask.authors.len() > MAX_AUTHORS || i - start == MAX_FILTERS) {
            questions.push(&asks[start..i]);
            (start, authors) = (i, 0);
        }
        authors += ask.authors.len();
    }
    if start < asks.len() {
        questions.push(&asks[start..]);
    }
    questions
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../vectors/follows.json")).expect("vectors/follows.json is JSON")
    }

    fn text(value: &Value) -> String {
        value.as_str().expect("a string").to_string()
    }

    fn texts(value: &Value) -> Vec<String> {
        value.as_array().expect("strings").iter().map(text).collect()
    }

    fn list_of(value: &Value) -> ContactList {
        ContactList {
            id: text(&value["id"]),
            author: text(&value["author"]),
            created_at: value["created_at"].as_u64().expect("a number"),
            kind: value["kind"].as_u64().expect("a number"),
            tags: value["tags"].as_array().expect("tags").iter().map(texts).collect(),
        }
    }

    /// The key that is `digit` 64 times.
    fn key(digit: char) -> String {
        digit.to_string().repeat(64)
    }

    fn list(author: &str, created_at: u64, follows: &[&str]) -> ContactList {
        ContactList {
            id: format!("{created_at:064x}"),
            author: author.to_string(),
            created_at,
            kind: CONTACTS_KIND,
            tags: follows.iter().map(|key| vec!["p".to_string(), key.to_string()]).collect(),
        }
    }

    #[test]
    fn the_distance_is_what_the_vectors_say() {
        let vectors = vectors();
        let cases = vectors["cases"].as_array().expect("cases");
        assert!(cases.len() >= 15);
        for case in cases {
            let name = case["case"].as_str().unwrap();
            let lists: Vec<ContactList> = case["lists"].as_array().unwrap().iter().map(list_of).collect();
            let me = text(&case["me"]);
            let operators = texts(&case["operators"]);
            let distances = case["distance"].as_array().unwrap();
            assert_eq!(operators.len(), distances.len(), "{name}");
            for (operator, expected) in operators.iter().zip(distances) {
                let expected = (!expected.is_null()).then(|| Distance {
                    by_you: expected["by_you"].as_bool().unwrap(),
                    by_your_follows: u8::try_from(expected["by_your_follows"].as_u64().unwrap()).unwrap(),
                });
                assert_eq!(distance(&me, &lists, operator), expected, "{name}: {operator}");
            }
            let operators: Vec<&str> = operators.iter().map(String::as_str).collect();
            let expected: Vec<Ask> = case["to_ask"]
                .as_array()
                .unwrap()
                .iter()
                .map(|ask| Ask {
                    operator: text(&ask["operator"]),
                    authors: texts(&ask["authors"]),
                    limit: u8::try_from(ask["limit"].as_u64().unwrap()).unwrap(),
                })
                .collect();
            assert_eq!(to_ask(&me, &lists, &operators), expected, "{name}: what is still to ask");
        }
    }

    #[test]
    fn the_people_followed_are_asked_about_in_pieces() {
        let (me, operator) = (key('a'), key('b'));
        let follows: Vec<String> = (1..=2500u32).map(|n| format!("{n:064x}")).collect();
        let mut keys: Vec<&str> = follows.iter().map(String::as_str).collect();
        keys.push(&operator);
        let mut lists = vec![list(&me, 1, &keys)];
        // Two of them counted already: not asked about again.
        lists.push(list(&follows[0], 2, &[&operator]));
        lists.push(list(&follows[1500], 3, &[&operator]));
        let asks = to_ask(&me, &lists, &[&operator, "not a key"]);
        assert_eq!(asks.iter().map(|ask| ask.authors.len()).collect::<Vec<_>>(), [1000, 1000, 498]);
        assert!(asks.iter().all(|ask| ask.operator == operator && ask.limit == 3));
        let asked: Vec<&String> = asks.iter().flat_map(|ask| &ask.authors).collect();
        let left: Vec<&String> = follows.iter().filter(|key| **key != follows[0] && **key != follows[1500]).collect();
        assert_eq!(asked, left);
        // One piece to a question, since each is as large as a question may be.
        assert_eq!(questions(&asks).iter().map(|question| question.len()).collect::<Vec<_>>(), [1, 1, 1]);
    }

    #[test]
    fn an_operator_named_twice_is_asked_about_once() {
        let (me, operator, other) = (key('a'), key('b'), key('c'));
        let lists = [list(&me, 1, &[&key('1'), &key('2')])];
        let asks = to_ask(&me, &lists, &[&operator, &other, &operator]);
        let asked: Vec<(&str, usize)> = asks.iter().map(|ask| (ask.operator.as_str(), ask.authors.len())).collect();
        assert_eq!(asked, [(operator.as_str(), 2), (other.as_str(), 2)]);
    }

    #[test]
    fn filters_are_put_together_into_questions_as_they_fit() {
        let ask = |authors: usize| Ask { operator: key('b'), authors: vec![key('1'); authors], limit: 5 };
        let sizes = |asks: &[Ask]| -> Vec<Vec<usize>> {
            questions(asks).iter().map(|question| question.iter().map(|ask| ask.authors.len()).collect()).collect()
        };
        assert_eq!(sizes(&[]), Vec::<Vec<usize>>::new());
        assert_eq!(sizes(&[ask(400), ask(600), ask(1)]), [vec![400, 600], vec![1]]);
        assert_eq!(sizes(&[ask(1000), ask(1000)]), [vec![1000], vec![1000]]);
        assert_eq!(sizes(&[ask(999), ask(2)]), [vec![999], vec![2]]);
        // No more than ten filters to a question, however few the authors.
        let small: Vec<Ask> = (0..25).map(|_| ask(3)).collect();
        assert_eq!(questions(&small).iter().map(|question| question.len()).collect::<Vec<_>>(), [10, 10, 5]);
    }
}
