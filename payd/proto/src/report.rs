//! A buyer's report of a problem with an exit, and the name a reporter may
//! put to it (docs/reputation.md, *The report* and *A name to a report*).
//!
//! A report is a kind 30078 event signed by its report key, the key the
//! tokens of one purchase were made for ([`crate::tokens::message`]):
//!
//! ```text
//! ["d", "fips-exit-report:<the exit's key, hex>"]
//! ["p", <the exit's key, hex>]
//! ["t", "fips-exit-report"]
//! ["problem", "unreachable" | "not-served" | "broken" | "advert-wrong"]
//! ["token", <key id, hex>, <nonce, hex>, <signature, base64>]   one to 50
//! ["expiration", <created_at + 90 days>]
//! ```
//!
//! It is dated the start of the day (UTC) the problem was on, a second more
//! each time it is replaced on that day, and its content is empty. One
//! report key makes one report of an exit: a later one replaces it. Its
//! weight is the sum of the denominations of its tokens that check against
//! a certificate of that exit's, of any period ([`Report::weight`]).
//!
//! A name is an event of the reporter's own key, never of the node's fips
//! key:
//!
//! ```text
//! ["d", "fips-exit-named:<the report key, hex>"]
//! ["p", <the exit's key, hex>]
//! ["t", "fips-exit-named"]
//! ["a", "30078:<the report key, hex>:fips-exit-report:<the exit's key, hex>"]
//! ["proof", <a BIP-340 signature by the report key of `Name::digest`, hex>]
//! ```
//!
//! Its content is empty. The proof is the report key's signature of the
//! reporter's key (the name's author) and the exit's key: only whoever
//! holds the report key can put a name to the report, the name cannot be
//! taken by another reporter, and it cannot be moved to another exit.
//!
//! This module writes and reads the tags. The events' signatures and a
//! name's proof are checked by the programs that have secp256k1, and the
//! kind and the empty content by whoever reads the event. Held to
//! `vectors/reports.json`.

use blind_rsa_signatures::reexports::hmac_sha256::Hash as Sha256;

use crate::tokens::{self, Certificate, DENOMINATIONS, MAX_TOKENS, SIZE};
use crate::{MAX_SKEW_SECS, number};

/// The `t` tag of every report, for a carrier to ask for all of them.
pub const REPORT_T: &str = "fips-exit-report";
/// The `t` tag of every name.
pub const NAMED_T: &str = "fips-exit-named";
/// How long a report is kept, from its date: its expiration (NIP-40).
pub const LIFETIME: u64 = 90 * DAY;
pub const DAY: u64 = 86_400;
/// What a name's proof signs before the two keys.
pub const PROOF_PREFIX: &[u8; 18] = b"fips-exit-named-v1";

/// What a report says went wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// The exit could not be reached over the mesh.
    Unreachable,
    /// It was paid and did not carry, or carried less than was paid for.
    NotServed,
    /// It carried, but not as an exit is to: DNS, ports, or worse.
    Broken,
    /// Its advert says what it is not: its price, its country, its terms.
    AdvertWrong,
}

impl Problem {
    pub const ALL: [Problem; 4] = [Problem::Unreachable, Problem::NotServed, Problem::Broken, Problem::AdvertWrong];

    /// The word in the `problem` tag.
    pub fn word(self) -> &'static str {
        match self {
            Problem::Unreachable => "unreachable",
            Problem::NotServed => "not-served",
            Problem::Broken => "broken",
            Problem::AdvertWrong => "advert-wrong",
        }
    }

    pub fn from_word(word: &str) -> Option<Problem> {
        Problem::ALL.into_iter().find(|problem| problem.word() == word)
    }
}

/// A token as a report shows it: the id of the key that signed it, its
/// nonce, and the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub key: [u8; 32],
    pub nonce: [u8; 32],
    pub signature: Vec<u8>,
}

impl Token {
    fn tag(&self) -> Vec<String> {
        vec!["token".to_string(), tokens::hex(&self.key), tokens::hex(&self.nonce), tokens::base64(&self.signature)]
    }

    fn read(key: &str, nonce: &str, signature: &str) -> Option<Token> {
        let signature = tokens::from_base64(signature)?;
        (signature.len() == SIZE).then_some(Token { key: hex32(key)?, nonce: hex32(nonce)?, signature })
    }
}

/// A report, of the exit whose key is `exit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub exit: [u8; 32],
    pub problem: Problem,
    /// One to [`MAX_TOKENS`], none of them twice.
    pub tokens: Vec<Token>,
}

impl Report {
    /// The `d` of a report of the exit `exit`: one for each report key and
    /// exit.
    pub fn d_tag(exit: &[u8; 32]) -> String {
        format!("{REPORT_T}:{}", tokens::hex(exit))
    }

    /// Whether it is one: one token or more, at most [`MAX_TOKENS`], each a
    /// signature's length, and none twice.
    fn holds(&self) -> bool {
        let once = self.tokens.iter().enumerate().all(|(at, token)| {
            !self.tokens[..at].iter().any(|other| other.key == token.key && other.nonce == token.nonce)
        });
        (1..=MAX_TOKENS).contains(&self.tokens.len())
            && once
            && self.tokens.iter().all(|token| token.signature.len() == SIZE)
    }

    /// The tags of the report dated `created_at`, in the order they are
    /// written; None where it is not a report ([`Report::read`] would not
    /// read it).
    pub fn tags(&self, created_at: u64) -> Option<Vec<Vec<String>>> {
        if !self.holds() {
            return None;
        }
        let exit = tokens::hex(&self.exit);
        let mut tags = vec![
            vec!["d".to_string(), Report::d_tag(&self.exit)],
            vec!["p".to_string(), exit],
            vec!["t".to_string(), REPORT_T.to_string()],
            vec!["problem".to_string(), self.problem.word().to_string()],
        ];
        tags.extend(self.tokens.iter().map(Token::tag));
        tags.push(vec!["expiration".to_string(), expiration(created_at)?.to_string()]);
        Some(tags)
    }

    /// The report in a kind 30078 event's `tags`, dated `created_at`, as
    /// read at `now`: each tag of [`Report::tags`] once, in any order, the
    /// tokens as many as it takes; nothing else. None for anything else: a
    /// report dated more than [`MAX_SKEW_SECS`] ahead (one dated far ahead
    /// would never go, and nothing could replace it), one expired, an
    /// expiration not its date's, a `d` not its exit's, a word it does not
    /// know, a token not written as one or shown twice. The caller has
    /// checked the event's kind, its signature and its empty content.
    pub fn read(tags: &[Vec<String>], created_at: u64, now: u64) -> Option<Report> {
        if created_at > now.saturating_add(MAX_SKEW_SECS) {
            return None;
        }
        let (mut d, mut p, mut t, mut problem, mut expires) = (None, None, None, None, None);
        let mut shown = Vec::new();
        for tag in tags {
            match tag.iter().map(String::as_str).collect::<Vec<_>>()[..] {
                ["d", value] if d.is_none() => d = Some(value),
                ["p", value] if p.is_none() => p = Some(hex32(value)?),
                ["t", REPORT_T] if t.is_none() => t = Some(()),
                ["problem", word] if problem.is_none() => problem = Some(Problem::from_word(word)?),
                ["token", key, nonce, signature] if shown.len() < MAX_TOKENS => {
                    shown.push(Token::read(key, nonce, signature)?)
                }
                ["expiration", value] if expires.is_none() => expires = Some(number(value, 20)?),
                _ => return None,
            }
        }
        let report = Report { exit: p?, problem: problem?, tokens: shown };
        let dated = t.is_some() && expires? == expiration(created_at)? && expires? > now;
        (dated && d? == Report::d_tag(&report.exit) && report.holds()).then_some(report)
    }

    /// What it weighs, in sat, as signed by the report key `author`: the
    /// denominations of its tokens that check against a key of
    /// `certificates`, each token once. `certificates` are those of the
    /// report's exit, signed by it, of any period: the caller has checked
    /// that.
    pub fn weight(&self, author: &[u8; 32], certificates: &[Certificate]) -> u64 {
        let keys: Vec<([u8; 32], u64, &Vec<u8>)> = certificates
            .iter()
            .flat_map(|certificate| DENOMINATIONS.iter().zip(&certificate.keys))
            .map(|(sat, der)| (tokens::key_id(der), *sat, der))
            .collect();
        let mut counted: Vec<([u8; 32], [u8; 32])> = Vec::new();
        let mut weight = 0u64;
        for token in &self.tokens {
            if counted.contains(&(token.key, token.nonce)) {
                continue;
            }
            let Some((_, sat, der)) = keys.iter().find(|(id, _, _)| *id == token.key) else { continue };
            let Some(key) = tokens::read_key(der) else { continue };
            if tokens::verify(&key, &token.signature, &tokens::message(&self.exit, author, &token.nonce)) {
                counted.push((token.key, token.nonce));
                weight = weight.saturating_add(*sat);
            }
        }
        weight
    }
}

/// How far back the reports a client shows go, from now: 30 days.
pub const SHOWN: u64 = 30 * DAY;

/// A report as read from its event: its author (the report key), date and
/// id, for the newest of an author to replace the others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    pub author: [u8; 32],
    pub created_at: u64,
    pub id: [u8; 32],
    pub report: Report,
}

/// What an exit's reports come to: those of the last [`SHOWN`], the newest
/// of each report key (a later one replaces it, NIP-01: the later date, or
/// the same and the lower id), that weigh anything, and carry no token that
/// does not check against the key it names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub count: usize,
    /// What they weigh together, in sat.
    pub sat: u64,
    /// How many say each problem, the most said first, then in
    /// [`Problem::ALL`]'s order; a problem none says is not there.
    pub by_problem: Vec<(Problem, usize)>,
    /// The report keys of those counted, for the names put to them.
    pub authors: Vec<[u8; 32]>,
}

impl Summary {
    /// The summary of `reports` of `exit` at `now`, weighed against the
    /// exit's `certificates` (of any period). Reports of another exit are
    /// left out. Every report given was read from an event that holds, and
    /// every certificate from one signed by the exit: the caller has
    /// checked that.
    pub fn of(exit: &[u8; 32], reports: &[Read], certificates: &[Certificate], now: u64) -> Summary {
        let mut newest: Vec<&Read> = Vec::new();
        for read in reports.iter().filter(|read| read.report.exit == *exit) {
            match newest.iter_mut().find(|kept| kept.author == read.author) {
                Some(kept) => {
                    if (read.created_at, std::cmp::Reverse(read.id)) > (kept.created_at, std::cmp::Reverse(kept.id)) {
                        *kept = read;
                    }
                }
                None => newest.push(read),
            }
        }
        // The keys read once, for every report: fake reports cost nothing to
        // make, and a reader is not to read the same keys again for each.
        let keys: Vec<([u8; 32], u64, tokens::PublicKey)> = certificates
            .iter()
            .flat_map(|certificate| DENOMINATIONS.iter().zip(&certificate.keys))
            .filter_map(|(sat, der)| Some((tokens::key_id(der), *sat, tokens::read_key(der)?)))
            .collect();
        let mut summary = Summary::default();
        let mut said = [0usize; 4];
        for read in newest.into_iter().filter(|read| read.created_at.saturating_add(SHOWN) > now) {
            let weight = read.report.shown_weight(&read.author, &keys);
            if weight == 0 {
                continue;
            }
            summary.count += 1;
            summary.sat = summary.sat.saturating_add(weight);
            summary.authors.push(read.author);
            if let Some(at) = Problem::ALL.iter().position(|problem| *problem == read.report.problem) {
                said[at] += 1;
            }
        }
        summary.by_problem = Problem::ALL.into_iter().zip(said).filter(|(_, n)| *n > 0).collect();
        summary.by_problem.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        summary
    }
}

impl Report {
    /// What it weighs as a reader shows it: as [`Report::weight`], against
    /// `keys` read already (id, sat, key), but nothing at all where a token
    /// of one of those keys does not check. A buyer's tokens all check: one
    /// that does not is forged, and the report with it. So a fake report
    /// costs a reader one check of a token, not fifty; a token of a key the
    /// reader does not have costs none, and counts for nothing.
    fn shown_weight(&self, author: &[u8; 32], keys: &[([u8; 32], u64, tokens::PublicKey)]) -> u64 {
        let mut counted: Vec<([u8; 32], [u8; 32])> = Vec::new();
        let mut weight = 0u64;
        for token in &self.tokens {
            if counted.contains(&(token.key, token.nonce)) {
                continue;
            }
            let Some((_, sat, key)) = keys.iter().find(|(id, _, _)| *id == token.key) else { continue };
            if !tokens::verify(key, &token.signature, &tokens::message(&self.exit, author, &token.nonce)) {
                return 0;
            }
            counted.push((token.key, token.nonce));
            weight = weight.saturating_add(*sat);
        }
        weight
    }
}

/// A report's expiration, of its date: [`LIFETIME`] later.
pub fn expiration(created_at: u64) -> Option<u64> {
    created_at.checked_add(LIFETIME)
}

/// The start of the day (UTC) `unix` is in: the date of a report of a
/// problem on that day.
pub fn day_of(unix: u64) -> u64 {
    unix - unix % DAY
}

/// A reporter's name to a report: the report key, the exit, and the proof
/// that the report key signed the reporter's key and the exit's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    pub report: [u8; 32],
    pub exit: [u8; 32],
    pub proof: [u8; 64],
}

impl Name {
    /// What the proof is the report key's BIP-340 signature of: the SHA-256
    /// of [`PROOF_PREFIX`], the reporter's key (the author of the name) and
    /// the exit's key.
    pub fn digest(reporter: &[u8; 32], exit: &[u8; 32]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(PROOF_PREFIX);
        hash.update(reporter);
        hash.update(exit);
        hash.finalize()
    }

    /// The `d` of the name to the report of the report key `report`: one for
    /// each report key and reporter.
    pub fn d_tag(report: &[u8; 32]) -> String {
        format!("{NAMED_T}:{}", tokens::hex(report))
    }

    /// The report it names, as NIP-01 addresses an event: kind, author, `d`.
    pub fn a_tag(report: &[u8; 32], exit: &[u8; 32]) -> String {
        format!("{}:{}:{}", crate::KIND, tokens::hex(report), Report::d_tag(exit))
    }

    pub fn tags(&self) -> Vec<Vec<String>> {
        vec![
            vec!["d".to_string(), Name::d_tag(&self.report)],
            vec!["p".to_string(), tokens::hex(&self.exit)],
            vec!["t".to_string(), NAMED_T.to_string()],
            vec!["a".to_string(), Name::a_tag(&self.report, &self.exit)],
            vec!["proof".to_string(), tokens::hex(&self.proof)],
        ]
    }

    /// The name in a kind 30078 event's `tags`: each tag of [`Name::tags`]
    /// once, in any order, and nothing else; None where its `d` and `a` are
    /// not of one report key and its exit. Its proof is the caller's to
    /// check: BIP-340, by `report`, of [`Name::digest`] of the event's
    /// author and `exit`. So are the event's kind, signature and empty
    /// content.
    pub fn read(tags: &[Vec<String>]) -> Option<Name> {
        let (mut d, mut p, mut t, mut a, mut proof) = (None, None, None, None, None);
        for tag in tags {
            match tag.iter().map(String::as_str).collect::<Vec<_>>()[..] {
                ["d", value] if d.is_none() => d = Some(value),
                ["p", value] if p.is_none() => p = Some(hex32(value)?),
                ["t", NAMED_T] if t.is_none() => t = Some(()),
                ["a", value] if a.is_none() => a = Some(value),
                ["proof", value] if proof.is_none() => proof = Some(hex64(value)?),
                _ => return None,
            }
        }
        let report = hex32(d?.strip_prefix(NAMED_T)?.strip_prefix(':')?)?;
        let name = Name { report, exit: p?, proof: proof? };
        (t.is_some() && a? == Name::a_tag(&name.report, &name.exit)).then_some(name)
    }
}

/// 32 bytes written as 64 lowercase hex digits, and in no other way.
fn hex32(text: &str) -> Option<[u8; 32]> {
    unhex(text)?.try_into().ok()
}

fn hex64(text: &str) -> Option<[u8; 64]> {
    unhex(text)?.try_into().ok()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let lower = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    if !text.len().is_multiple_of(2) || !text.bytes().all(lower) {
        return None;
    }
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok()).collect()
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
