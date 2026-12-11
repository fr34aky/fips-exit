//! An operator's list of its exits, and the advert's word for its operator.
//!
//! An organization that offers exits, and wants to be known for them, signs
//! one list with its own Nostr key: kind 30078 (NIP-78), marked `d` =
//! `fips-exit-operator-list`, replaceable, so that its newest list is the
//! only one that counts. Each of its exits names it in its advert
//! (`["operator", <hex>]`, [`crate::Advert::operator`]). An exit is shown as
//! run by the operator only where both say it ([`List::names`]): neither can
//! claim the other alone. Nobody else is asked for anything, and an exit
//! without an operator is no less for it (docs/reputation.md, phase 5).
//!
//! ```text
//! ["d", "fips-exit-operator-list"]
//! ["name", <up to 40 characters>]        optional, at most one
//! ["about", <up to 200 characters>]      optional, at most one
//! ["p", <an exit's key, hex>]            one for each exit, at most 100
//! ```
//!
//! The event's content is empty, and it has no expiration: an exit is taken
//! off by signing the list again without it. The relay on the mesh takes no
//! other tag, and neither does a reader. Held to `vectors/operator.json`,
//! which the exit's script (`fips-exit advert`, which carries its operator's
//! list to its relays) is held to as well.

use crate::{MAX_ABOUT, MAX_NAME, MAX_SKEW_SECS, tidy, value};

/// The `d` tag that marks an operator's list.
pub const D_TAG: &str = "fips-exit-operator-list";
/// The most exits one list names.
pub const MAX_EXITS: usize = 100;

/// A Nostr key as the tags write one: 64 lowercase hex digits.
pub fn is_key(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether the list `(created_at, id)` replaces the list `than` of the same
/// author: it is later, or of the same second and its id is lower, as relays
/// keep one (NIP-01). Not newer than itself.
pub fn newer(list: (u64, &str), than: (u64, &str)) -> bool {
    list.0 > than.0 || (list.0 == than.0 && list.1 < than.1)
}

/// An operator's list of its exits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List {
    /// The operator's name for itself, possibly empty: its word, as an
    /// advert's name is the exit's.
    pub name: String,
    /// The operator's note, possibly empty.
    pub about: String,
    /// The exits' keys, as hex ([`is_key`]), each once, in the list's order.
    pub exits: Vec<String>,
}

/// Why a list cannot be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// The name or the note is longer than its limit, or is not one line of
    /// printable text ([`tidy`]).
    Text,
    /// An exit is not a key, is named twice, or there are more than
    /// [`MAX_EXITS`].
    Exits,
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Invalid::Text => "the name or the note is too long, or is not one line of printable text",
            Invalid::Exits => "an exit is not a key or is named twice, or there are more than 100",
        })
    }
}

impl std::error::Error for Invalid {}

impl List {
    /// The list's tags, in the one order every writer writes them.
    pub fn tags(&self) -> Result<Vec<Vec<String>>, Invalid> {
        for (text, limit) in [(&self.name, MAX_NAME), (&self.about, MAX_ABOUT)] {
            if *text != tidy(text, limit) {
                return Err(Invalid::Text);
            }
        }
        let distinct = self.exits.iter().enumerate().all(|(i, exit)| !self.exits[..i].contains(exit));
        if self.exits.len() > MAX_EXITS || !distinct || !self.exits.iter().all(|exit| is_key(exit)) {
            return Err(Invalid::Exits);
        }
        let tag = |name: &str, value: &str| vec![name.to_string(), value.to_string()];
        let mut tags = vec![tag("d", D_TAG)];
        if !self.name.is_empty() {
            tags.push(tag("name", &self.name));
        }
        if !self.about.is_empty() {
            tags.push(tag("about", &self.about));
        }
        tags.extend(self.exits.iter().map(|exit| tag("p", exit)));
        Ok(tags)
    }

    /// The list in an event's tags, if it is one in its form and not dated
    /// later than a reader's clock allows ([`MAX_SKEW_SECS`]): one `d`, at
    /// most one `name` and one `about`, at most [`MAX_EXITS`] exits, each a
    /// key, and no other tag, every tag a name and one value. `None` for
    /// anything else. The name and the note are cut as an advert's are; an
    /// exit named twice counts once.
    ///
    /// The caller has checked the event's kind and signature; `created_at`
    /// is the event's. A list dated ahead must not outlast the ones signed
    /// after it, which relays would keep.
    pub fn read(tags: &[Vec<String>], created_at: u64, now: u64) -> Option<List> {
        if created_at > now.saturating_add(MAX_SKEW_SECS) {
            return None;
        }
        let count = |name: &str| tags.iter().filter(|tag| tag.first().is_some_and(|first| first == name)).count();
        let in_form = tags.iter().all(|tag| tag.len() == 2 && matches!(tag[0].as_str(), "d" | "name" | "about" | "p"));
        if !in_form || count("d") != 1 || count("name") > 1 || count("about") > 1 || count("p") > MAX_EXITS {
            return None;
        }
        if value(tags, "d")?? != D_TAG {
            return None;
        }
        let mut exits: Vec<String> = Vec::new();
        for tag in tags.iter().filter(|tag| tag[0] == "p") {
            if !is_key(&tag[1]) {
                return None;
            }
            if !exits.contains(&tag[1]) {
                exits.push(tag[1].clone());
            }
        }
        Some(List {
            name: tidy(value(tags, "name").flatten().unwrap_or(""), MAX_NAME),
            about: tidy(value(tags, "about").flatten().unwrap_or(""), MAX_ABOUT),
            exits,
        })
    }

    /// Whether the list names the exit whose key is `exit` (hex).
    pub fn names(&self, exit: &str) -> bool {
        self.exits.iter().any(|named| named == exit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const VECTORS: &str = include_str!("../vectors/operator.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).expect("vectors/operator.json is JSON")
    }

    fn tags_of(value: &Value) -> Vec<Vec<String>> {
        let text = |v: &Value| v.as_str().expect("a tag is strings").to_string();
        let tag = |tag: &Value| tag.as_array().expect("a tag").iter().map(text).collect();
        value.as_array().expect("tags").iter().map(tag).collect()
    }

    fn list_of(value: &Value) -> List {
        let text = |v: &Value| v.as_str().expect("a string").to_string();
        List {
            name: text(&value["name"]),
            about: text(&value["about"]),
            exits: value["exits"].as_array().expect("exits").iter().map(text).collect(),
        }
    }

    #[test]
    fn an_operator_writes_the_tags_the_vectors_say() {
        let vectors = vectors();
        let cases = vectors["write"].as_array().unwrap();
        assert!(cases.len() >= 6);
        for case in cases {
            let name = case["case"].as_str().unwrap();
            let written = list_of(&case["list"]).tags();
            match case.get("tags") {
                Some(tags) => assert_eq!(written, Ok(tags_of(tags)), "{name}"),
                None => assert!(written.is_err(), "{name}: written as {written:?}"),
            }
        }
    }

    #[test]
    fn a_reader_reads_what_the_vectors_say_and_nothing_else() {
        let vectors = vectors();
        let cases = vectors["read"].as_array().unwrap();
        assert!(cases.len() >= 20);
        for case in cases {
            let name = case["case"].as_str().unwrap();
            let (created_at, now) = (case["created_at"].as_u64().unwrap(), case["now"].as_u64().unwrap());
            let read = List::read(&tags_of(&case["tags"]), created_at, now);
            let expected = Some(&case["list"]).filter(|list| !list.is_null()).map(list_of);
            assert_eq!(read, expected, "{name}");
        }
    }

    #[test]
    fn what_is_written_is_read_back() {
        let vectors = vectors();
        for case in vectors["write"].as_array().unwrap() {
            let list = list_of(&case["list"]);
            if let Ok(tags) = list.tags() {
                assert_eq!(List::read(&tags, 1_800_000_000, 1_800_000_000), Some(list), "{}", case["case"]);
            }
        }
    }

    #[test]
    fn the_newer_list_is_the_one_the_vectors_say() {
        let vectors = vectors();
        let cases = vectors["order"].as_array().unwrap();
        assert!(cases.len() >= 4);
        for case in cases {
            let at = |side: &str| (case[side]["created_at"].as_u64().unwrap(), case[side]["id"].as_str().unwrap());
            assert_eq!(newer(at("list"), at("than")), case["newer"].as_bool().unwrap(), "{}", case["case"]);
        }
    }

    #[test]
    fn a_list_names_its_exits_and_no_other() {
        let list = List { name: String::new(), about: String::new(), exits: vec!["a".repeat(64)] };
        assert!(list.names(&"a".repeat(64)));
        assert!(!list.names(&"b".repeat(64)));
    }
}
