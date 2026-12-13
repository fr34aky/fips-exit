//! The proof of a certificate's stamp, and the age the proofs show
//! (docs/reputation.md, *Stamps* and *Reading the age*).
//!
//! The exit sends each certificate's id to OpenTimestamps, and once a
//! Bitcoin block holds it publishes the proof beside the certificate: a
//! kind 1040 event (NIP-03) by the exit's key,
//!
//! ```text
//! ["e", <the certificate's id, hex>]
//! ["k", "30078"]
//! ```
//!
//! dated at the block, its content an `.ots` file (base64) of the
//! certificate's id with one path of SHA-256, append and prepend to one
//! Bitcoin attestation, and nothing else ([`read`]). The message that path
//! leads to is the block's merkle root ([`holds`]).
//!
//! A certificate counts only where the block that proves it is no later
//! than a day after the end of the period it names: the period is the
//! exit's to write, and a key made today could otherwise sign certificates
//! of years past and have them stamped today. [`age`] counts them.
//!
//! This module reads proofs and headers. A header comes from the network:
//! whoever fetches it checks that it is the block's ([`block_hash`]) and
//! has the work its target asks ([`proof_of_work`]). The events' signatures
//! are checked by the programs that have secp256k1, and that a proof and
//! its certificate are by the same key by whoever reads them. Held to
//! `vectors/stamps.json`.

use blind_rsa_signatures::reexports::hmac_sha256::Hash as Sha256;

use crate::tokens::{self, Certificate};

/// The kind of a proof's event (NIP-03).
pub const KIND: u16 = 1040;
/// The most an `.ots` file of a proof may be, in bytes, and the most a
/// message on its path may grow to.
pub const MOST: usize = 4096;
/// How long after its period's end a block still counts for a certificate:
/// for the calendars to reach one.
pub const LATE: u64 = 86_400;
/// The easiest target a header may name, 2^180, big-endian: every block of
/// the last years needs far more work, and a header with less is not one
/// worth taking from anybody.
pub const MOST_TARGET: [u8; 32] = {
    let mut target = [0u8; 32];
    target[9] = 0x10;
    target
};

/// What an `.ots` file begins with: its magic, version 1, and SHA-256 as
/// the hash of the file it stamps.
const HEAD: &[u8] = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08";
const SHA256: u8 = 0x08;
const APPEND: u8 = 0xf0;
const PREPEND: u8 = 0xf1;
const ATTESTATION: u8 = 0x00;
const BITCOIN: [u8; 8] = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];

/// What an `.ots` file says: the digest it stamps, the message its path
/// leads to, and the height of the Bitcoin block it says holds that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    pub digest: [u8; 32],
    pub message: Vec<u8>,
    pub height: u32,
}

/// The number OpenTimestamps writes at `at` (LEB128, nine bytes at most),
/// and where it ends.
fn varuint(data: &[u8], mut at: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for shift in (0..63).step_by(7) {
        let byte = *data.get(at)?;
        value |= u64::from(byte & 0x7f) << shift;
        at += 1;
        if byte & 0x80 == 0 {
            return Some((value, at));
        }
    }
    None
}

/// An `.ots` file as `fips-exit advert` keeps one: of a SHA-256 digest, one
/// path of SHA-256, append (an argument of 1 to [`MOST`] bytes after the
/// message) and prepend (before it) to one Bitcoin attestation, and nothing
/// after it; no message on the path longer than [`MOST`] bytes. None for
/// anything else: a fork, an attestation still pending at a calendar,
/// another chain's, another operation. The relay on the mesh reads it so.
pub fn read(data: &[u8]) -> Option<Attested> {
    let digest: [u8; 32] = data.strip_prefix(HEAD)?.get(..32)?.try_into().ok()?;
    let mut at = HEAD.len() + 32;
    let mut message = digest.to_vec();
    while at < data.len() {
        let tag = data[at];
        at += 1;
        match tag {
            ATTESTATION => {
                if data.get(at..at + 8)? != BITCOIN {
                    return None;
                }
                let (length, start) = varuint(data, at + 8)?;
                let end = start.checked_add(usize::try_from(length).ok()?)?;
                let payload = data.get(start..end)?;
                let (height, used) = varuint(payload, 0)?;
                if used != payload.len() || end != data.len() {
                    return None;
                }
                return Some(Attested { digest, message, height: u32::try_from(height).ok()? });
            }
            SHA256 => message = Sha256::hash(&message).to_vec(),
            APPEND | PREPEND => {
                let (length, start) = varuint(data, at)?;
                let length = usize::try_from(length).ok().filter(|length| (1..=MOST).contains(length))?;
                let argument = data.get(start..start + length)?;
                at = start + length;
                message =
                    if tag == APPEND { [&message[..], argument].concat() } else { [argument, &message[..]].concat() };
            }
            _ => return None,
        }
        if message.len() > MOST {
            return None;
        }
    }
    None
}

/// The proof of a certificate's stamp, as its event says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The id of the certificate it proves.
    pub certificate: [u8; 32],
    pub attested: Attested,
}

impl Proof {
    /// The tags of the proof of the certificate whose id is `certificate`.
    pub fn tags(certificate: &[u8; 32]) -> Vec<Vec<String>> {
        vec![vec!["e".to_string(), tokens::hex(certificate)], vec!["k".to_string(), crate::KIND.to_string()]]
    }

    /// The proof in a kind 1040 event's tags and content: exactly the tags
    /// of [`Proof::tags`], in any order, and an `.ots` file of at most
    /// [`MOST`] bytes, written as [`tokens::base64`] writes it, of the
    /// certificate's id ([`read`]). None for anything else. The caller has
    /// checked the event's kind, its signature, and that its author is the
    /// certificate's.
    pub fn read(tags: &[Vec<String>], content: &str) -> Option<Proof> {
        let (mut e, mut k) = (None, false);
        for tag in tags {
            match tag.iter().map(String::as_str).collect::<Vec<_>>()[..] {
                ["e", id] if e.is_none() => e = Some(hex32(id)?),
                ["k", kind] if !k && kind == crate::KIND.to_string() => k = true,
                _ => return None,
            }
        }
        let certificate = e.filter(|_| k)?;
        let data = tokens::from_base64(content).filter(|data| data.len() <= MOST)?;
        let attested = read(&data).filter(|attested| attested.digest == certificate)?;
        Some(Proof { certificate, attested })
    }
}

/// A block's hash, in the order block explorers write it.
pub fn block_hash(header: &[u8; 80]) -> [u8; 32] {
    let mut hash = Sha256::hash(&Sha256::hash(header));
    hash.reverse();
    hash
}

/// The target a header names, big-endian; None for one that is negative,
/// zero, or past 256 bits.
fn target(header: &[u8; 80]) -> Option<[u8; 32]> {
    let bits = u32::from_le_bytes([header[72], header[73], header[74], header[75]]);
    if bits & 0x0080_0000 != 0 || bits & 0x007f_ffff == 0 {
        return None;
    }
    // The mantissa's three bytes, the most significant first, times 256 to
    // the exponent less three: the byte `n` lands `exponent - 1 - n` bytes
    // from the end, and one that would land below the end is shifted out.
    let exponent = (bits >> 24) as usize;
    let mut target = [0u8; 32];
    for (n, byte) in bits.to_be_bytes()[1..].iter().enumerate() {
        match exponent.checked_sub(1 + n) {
            Some(place) if place < 32 => target[31 - place] = *byte,
            Some(_) if *byte != 0 => return None,
            _ => {}
        }
    }
    Some(target)
}

/// Is the block's hash within the target its header names, and that target
/// no easier than `most_target` ([`MOST_TARGET`], but for tests)?
pub fn proof_of_work(header: &[u8; 80], most_target: &[u8; 32]) -> bool {
    target(header).is_some_and(|target| target <= *most_target && block_hash(header) <= target)
}

/// The block's time, as its header says it.
pub fn block_time(header: &[u8; 80]) -> u64 {
    u64::from(u32::from_le_bytes([header[68], header[69], header[70], header[71]]))
}

/// Does the block of `header` hold what `attested` says: is its merkle root
/// (in the order the header writes it) the message the path leads to?
pub fn holds(header: &[u8; 80], attested: &Attested) -> bool {
    header[36..68] == attested.message[..]
}

/// The latest a block may be for a certificate of `period` to count.
pub fn latest(period: u64) -> u64 {
    tokens::begins(period.saturating_add(1)).saturating_add(LATE)
}

/// How long an exit's key has provably been there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Age {
    /// The time of the earliest block that proves a certificate that
    /// counts.
    pub since: u64,
    /// The first period with a certificate that counts.
    pub first: u64,
    /// The periods from the first to the current one, both counted, that
    /// have a certificate that counts.
    pub certified: u64,
    /// The periods from the first to the current one, both counted.
    pub periods: u64,
}

/// The age `proofs` show of the exit whose `certificates` they are, each
/// with its event's id, at `now`: a certificate of a period up to the
/// current one counts where a proof of it holds in a block (`header` gives
/// the block at a height, checked, or nothing) no later than [`latest`].
/// None where none counts. Every certificate and proof given is the
/// exit's, signed by it: the caller has checked that.
pub fn age(
    certificates: &[([u8; 32], Certificate)],
    proofs: &[Proof],
    header: &dyn Fn(u32) -> Option<[u8; 80]>,
    now: u64,
) -> Option<Age> {
    let current = tokens::period_of(now);
    let mut counted: Vec<(u64, u64)> = Vec::new();
    for (id, certificate) in certificates.iter().filter(|(_, certificate)| certificate.period <= current) {
        let proven = proofs
            .iter()
            .filter(|proof| proof.certificate == *id)
            .filter_map(|proof| header(proof.attested.height).filter(|header| holds(header, &proof.attested)))
            .map(|header| block_time(&header))
            .filter(|&time| time <= latest(certificate.period))
            .min();
        if let Some(time) = proven {
            counted.push((certificate.period, time));
        }
    }
    let first = counted.iter().map(|(period, _)| *period).min()?;
    let since = counted.iter().map(|(_, time)| *time).min()?;
    let mut periods: Vec<u64> = counted.iter().map(|(period, _)| *period).collect();
    periods.sort_unstable();
    periods.dedup();
    Some(Age { since, first, certified: periods.len() as u64, periods: current - first + 1 })
}

/// 32 bytes written as 64 lowercase hex digits, and in no other way.
fn hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (n, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * n..2 * n + 2], 16).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
#[path = "stamp_tests.rs"]
mod tests;
