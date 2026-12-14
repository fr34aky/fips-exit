//! The tokens a purchase is given, and the certificate that names their
//! keys (docs/reputation.md, *Tokens at purchase* and *The token scheme*).
//!
//! A token is a blind RSA signature, RSABSSA-SHA384-PSS-Deterministic
//! (RFC 9474) with a 2048-bit key, as RFC 9578's token type 2, over a
//! message of 114 bytes ([`message`]):
//!
//! ```text
//! "fips-exit-token-v1"   18 bytes, ASCII
//! the exit's key         32 bytes (its fips npub, x-only)
//! the report key         32 bytes (x-only)
//! a nonce                32 bytes, random, one for each token
//! ```
//!
//! The exit has a key for each of [`DENOMINATIONS`] in each period of
//! [`PERIOD`] seconds: the period's key set. A price is given tokens that
//! sum to it, as few as can ([`split`]). The exit signs a period's keys with
//! its fips key, in a certificate (kind 30078, [`Certificate`]):
//!
//! ```text
//! ["d", "fips-exit-tokens:<period>:<key set id>"]
//! ["t", "fips-exit-tokens"]
//! ["period", "<n>"]
//! ["key", "<sat>", <the key, DER, base64>]   five, from 1 sat up; or none
//! ```
//!
//! Its `created_at` is fixed ([`made`]), its content is empty, and it has no
//! other tag: one with an `expiration` is not read. A key is written as
//! RFC 9578 writes one, a SubjectPublicKeyInfo with the id-RSASSA-PSS
//! algorithm and its SHA-384 parameters ([`read_key`]); its id is the
//! SHA-256 of those bytes, and a key set's id the SHA-256 of its five ids,
//! or `none` for a period without keys ([`key_set_id`]).
//!
//! Held to `vectors/tokens.json`, which the exit's script (`fips-exit
//! advert`, which signs the certificates, and the relay on the mesh, which
//! checks tokens) is held to as well.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use blind_rsa_signatures::reexports::hmac_sha256::Hash as Sha256;
use blind_rsa_signatures::{BlindMessage, BlindSignature, BlindingResult, DefaultRng, Secret, Signature};

use crate::number;

/// What signs and checks tokens, for the programs that make keys and sign
/// with them.
pub use blind_rsa_signatures;

/// A token key, as the clients have it.
pub type PublicKey = blind_rsa_signatures::PublicKeySha384PSSDeterministic;
/// A token key, as the exit signs with it.
pub type SecretKey = blind_rsa_signatures::SecretKeySha384PSSDeterministic;
pub type KeyPair = blind_rsa_signatures::KeyPairSha384PSSDeterministic;

/// The amounts there is a key for, in sat, in the order a key set and a
/// certificate list them.
pub const DENOMINATIONS: [u64; 5] = [1, 10, 100, 1_000, 10_000];
/// The most tokens one purchase, one step of a channel, or one report has.
pub const MAX_TOKENS: usize = 50;
/// A key's size, in bits.
pub const KEY_BITS: usize = 2048;
/// A blinded message, a blind signature and a token, in bytes.
pub const SIZE: usize = KEY_BITS / 8;
/// A period, in seconds: period n begins at n times this, for every exit.
pub const PERIOD: u64 = 2_592_000;
/// How long before its period begins a period's keys are made and its
/// certificate dated.
pub const AHEAD: u64 = 7 * 86_400;
/// The certificate's `t` tag, and the beginning of its `d` tag.
pub const T_TAG: &str = "fips-exit-tokens";
/// The key set of a period without keys.
pub const NONE: &str = "none";
/// What a token's message begins with.
pub const MESSAGE_PREFIX: &[u8; 18] = b"fips-exit-token-v1";
pub const MESSAGE_LEN: usize = 114;

/// The period `unix` is in.
pub fn period_of(unix: u64) -> u64 {
    unix / PERIOD
}

/// When `period` begins.
pub fn begins(period: u64) -> u64 {
    period.saturating_mul(PERIOD)
}

/// When `period`'s keys are made, and the date of its certificate:
/// [`AHEAD`] before it begins.
pub fn made(period: u64) -> u64 {
    begins(period).saturating_sub(AHEAD)
}

/// The message a token signs: for the exit whose key is `exit`, the report
/// key `report` and one `nonce`, each 32 bytes.
pub fn message(exit: &[u8; 32], report: &[u8; 32], nonce: &[u8; 32]) -> [u8; MESSAGE_LEN] {
    let mut message = [0u8; MESSAGE_LEN];
    message[..18].copy_from_slice(MESSAGE_PREFIX);
    message[18..50].copy_from_slice(exit);
    message[50..82].copy_from_slice(report);
    message[82..].copy_from_slice(nonce);
    message
}

/// The tokens `sat` is given, by their denominations: as few as sum to it,
/// from 10000 down. Where that is more than [`MAX_TOKENS`], the largest part
/// of it that many can carry.
pub fn split(sat: u64) -> Vec<u64> {
    let mut left = sat;
    let mut tokens = Vec::new();
    for denomination in DENOMINATIONS.iter().rev() {
        while left >= *denomination && tokens.len() < MAX_TOKENS {
            tokens.push(*denomination);
            left -= denomination;
        }
    }
    tokens
}

/// `key` as a certificate writes it: a SubjectPublicKeyInfo, DER, as
/// RFC 9578 writes a token key.
pub fn key_der(key: &PublicKey) -> Vec<u8> {
    // Fails only for a key shorter than any this reads or makes.
    key.to_spki().unwrap_or_default()
}

/// The token key `der` is, if it is one: written as [`key_der`] writes one,
/// exactly, with a modulus of [`KEY_BITS`] and the exponent 65537. One way
/// of writing a key, so that a key has one id.
pub fn read_key(der: &[u8]) -> Option<PublicKey> {
    let key = PublicKey::from_spki(der).ok()?;
    let parts = key.components();
    let n = parts.n();
    let n = &n[n.iter().position(|b| *b != 0)?..];
    let e = parts.e();
    let e = &e[e.iter().position(|b| *b != 0)?..];
    let fits = n.len() == SIZE && n[0] & 0x80 != 0 && e == [1, 0, 1];
    (fits && key_der(&key) == der).then_some(key)
}

/// A key's id: the SHA-256 of `der`, as [`key_der`] writes it.
pub fn key_id(der: &[u8]) -> [u8; 32] {
    Sha256::hash(der)
}

/// A key set's id, of its keys `ders` in the order of [`DENOMINATIONS`]: the
/// SHA-256 of their ids, in hex; [`NONE`] where there are no keys.
pub fn key_set_id(ders: &[Vec<u8>]) -> String {
    if ders.is_empty() {
        return NONE.to_string();
    }
    let mut ids = Sha256::new();
    for der in ders {
        ids.update(key_id(der));
    }
    hex(&ids.finalize())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Bytes as a certificate and a request write them: base64, with its
/// padding.
pub fn base64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

/// The bytes `text` is, written as [`base64`] writes them and in no other
/// way.
pub fn from_base64(text: &str) -> Option<Vec<u8>> {
    let bytes = BASE64.decode(text).ok()?;
    (BASE64.encode(&bytes) == text).then_some(bytes)
}

/// 32 random bytes, from where blinding takes its randomness: a token's
/// nonce, or a report key's secret. As a secret, whoever makes the key
/// draws again where secp256k1 refuses it (zero, or not below the curve's
/// order: once in some 2^128 draws).
pub fn random() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    blind_rsa_signatures::reexports::rand::fill(&mut bytes);
    bytes
}

/// A message blinded for a key: what is sent to be signed, and what turns
/// the blind signature into the token, which the client keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blinded {
    pub blinded: Vec<u8>,
    pub secret: Vec<u8>,
}

/// `message` blinded for `key`.
pub fn blind(key: &PublicKey, message: &[u8]) -> Option<Blinded> {
    let result = key.blind(&mut DefaultRng, message).ok()?;
    Some(Blinded { blinded: result.blind_message.0, secret: result.secret.0 })
}

/// The token for `message`, from the blind signature of what was blinded
/// with `secret` for `key`: None if it is not one, checked.
pub fn finalize(key: &PublicKey, secret: &[u8], blind_signature: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    let result = BlindingResult {
        blind_message: BlindMessage(Vec::new()),
        secret: Secret(secret.to_vec()),
        msg_randomizer: None,
    };
    key.finalize(&BlindSignature(blind_signature.to_vec()), &result, message).ok().map(|token| token.0)
}

/// Whether `token` is `key`'s signature of `message`.
pub fn verify(key: &PublicKey, token: &[u8], message: &[u8]) -> bool {
    token.len() == SIZE && key.verify(&Signature(token.to_vec()), None, message).is_ok()
}

/// Whether `blinded` can be signed with `key`: [`SIZE`] bytes, and less than
/// its modulus. Whatever it is besides, the exit cannot tell, and signs it.
pub fn fits(key: &PublicKey, blinded: &[u8]) -> bool {
    // Big-endian numbers of one length compare as their bytes do.
    blinded.len() == SIZE && blinded < key.components().n().as_slice()
}

/// The blind signature of `blinded` with `key`, where it [`fits`].
pub fn sign(key: &SecretKey, blinded: &[u8]) -> Option<Vec<u8>> {
    if blinded.len() != SIZE {
        return None;
    }
    key.blind_sign(blinded).ok().map(|signature| signature.0)
}

/// What an exit's certificates of a period say of its token keys
/// (docs/reputation.md, *No tokens* and *One set of keys per period*).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keys {
    /// One key set.
    Given,
    /// No certificate, or none that names keys: a paid exit that gives no
    /// tokens.
    None,
    /// Two key sets or more: one without keys followed once by keys is no
    /// change, as a free exit that starts selling.
    Changed,
}

impl Keys {
    /// What `certificates`, the exit's own, say of `period`.
    pub fn of(certificates: &[Certificate], period: u64) -> Keys {
        let mut sets: Vec<String> = certificates
            .iter()
            .filter(|certificate| certificate.period == period && !certificate.keys.is_empty())
            .map(Certificate::key_set)
            .collect();
        sets.sort_unstable();
        sets.dedup();
        match sets.len() {
            0 => Keys::None,
            1 => Keys::Given,
            _ => Keys::Changed,
        }
    }

    /// The word `find --json` writes.
    pub fn word(self) -> &'static str {
        match self {
            Keys::Given => "given",
            Keys::None => "none",
            Keys::Changed => "changed",
        }
    }
}

/// A period's token keys, as the exit signs them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub period: u64,
    /// The keys, as [`key_der`] writes them, for [`DENOMINATIONS`] in their
    /// order: five, or none for an exit that sells nothing.
    pub keys: Vec<Vec<u8>>,
}

impl Certificate {
    /// Its key set's id ([`key_set_id`]).
    pub fn key_set(&self) -> String {
        key_set_id(&self.keys)
    }

    pub fn d_tag(&self) -> String {
        format!("{T_TAG}:{}:{}", self.period, self.key_set())
    }

    /// Its date, whenever it is signed: so that signing it again gives the
    /// same event.
    pub fn created_at(&self) -> u64 {
        made(self.period)
    }

    /// The key for `sat`, if it has one.
    pub fn key(&self, sat: u64) -> Option<PublicKey> {
        let at = DENOMINATIONS.iter().position(|denomination| *denomination == sat)?;
        read_key(self.keys.get(at)?)
    }

    /// Whether it is one: five keys or none, each a key, and none twice.
    fn holds(&self) -> bool {
        let distinct = self.keys.iter().enumerate().all(|(at, key)| !self.keys[..at].contains(key));
        (self.keys.is_empty() || self.keys.len() == DENOMINATIONS.len())
            && distinct
            && self.keys.iter().all(|der| read_key(der).is_some())
    }

    /// The tags, in the order they are written; None where it is not a
    /// certificate ([`Certificate::read`] would not read it).
    pub fn tags(&self) -> Option<Vec<Vec<String>>> {
        if !self.holds() {
            return None;
        }
        let mut tags = vec![
            vec!["d".to_string(), self.d_tag()],
            vec!["t".to_string(), T_TAG.to_string()],
            vec!["period".to_string(), self.period.to_string()],
        ];
        for (sat, der) in DENOMINATIONS.iter().zip(&self.keys) {
            tags.push(vec!["key".to_string(), sat.to_string(), base64(der)]);
        }
        Some(tags)
    }

    /// The certificate in a kind 30078 event's `tags`, dated `created_at`:
    /// None for one that is not as [`Certificate::tags`] writes one, or not
    /// dated as its period's. The caller has checked the event's kind and
    /// signature.
    pub fn read(tags: &[Vec<String>], created_at: u64) -> Option<Certificate> {
        let (mut d, mut t, mut period, mut keys) = (None, None, None, Vec::new());
        for tag in tags {
            match tag.iter().map(String::as_str).collect::<Vec<_>>()[..] {
                ["d", value] if d.is_none() => d = Some(value),
                ["t", T_TAG] if t.is_none() => t = Some(()),
                ["period", value] if period.is_none() => period = Some(number(value, 20)?),
                ["key", sat, key] if keys.len() < DENOMINATIONS.len() => {
                    if sat != DENOMINATIONS[keys.len()].to_string() {
                        return None;
                    }
                    keys.push(from_base64(key)?);
                }
                _ => return None,
            }
        }
        let certificate = Certificate { period: period?, keys };
        let dated = t.is_some() && created_at == certificate.created_at();
        (dated && d? == certificate.d_tag() && certificate.holds()).then_some(certificate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const VECTORS: &str = include_str!("../vectors/tokens.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).expect("vectors/tokens.json is JSON")
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
    }

    fn bytes32(value: &Value) -> [u8; 32] {
        unhex(value.as_str().unwrap()).try_into().unwrap()
    }

    fn tags_of(value: &Value) -> Vec<Vec<String>> {
        let text = |v: &Value| v.as_str().expect("a tag is strings").to_string();
        let tag = |tag: &Value| tag.as_array().expect("a tag").iter().map(text).collect();
        value.as_array().expect("tags").iter().map(tag).collect()
    }

    #[test]
    fn what_certificates_say_of_the_keys_is_what_the_vectors_say() {
        let vectors = vectors();
        for case in vectors["keys_of"].as_array().unwrap() {
            let name = case["case"].as_str().unwrap();
            let certificates: Vec<Certificate> = case["certificates"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| Certificate {
                    period: c["period"].as_u64().unwrap(),
                    keys: c["keys"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|k| from_base64(k.as_str().unwrap()).unwrap())
                        .collect(),
                })
                .collect();
            let keys = Keys::of(&certificates, case["period"].as_u64().unwrap());
            assert_eq!(keys.word(), case["keys"].as_str().unwrap(), "{name}");
        }
    }

    fn keys_of(vectors: &Value) -> Vec<Vec<u8>> {
        let keys = vectors["keys"].as_array().unwrap();
        keys.iter().map(|key| from_base64(key["der"].as_str().unwrap()).unwrap()).collect()
    }

    #[test]
    fn a_price_is_split_as_the_vectors_say() {
        let vectors = vectors();
        let cases = vectors["split"].as_array().unwrap();
        assert!(cases.len() >= 8);
        for case in cases {
            let sat = case["sat"].as_u64().unwrap();
            let tokens: Vec<u64> = case["tokens"].as_array().unwrap().iter().map(|t| t.as_u64().unwrap()).collect();
            assert_eq!(split(sat), tokens, "{sat} sat");
        }
        assert_eq!(split(u64::MAX).len(), MAX_TOKENS);
    }

    #[test]
    fn the_message_is_as_the_vectors_say() {
        let vectors = vectors();
        let case = &vectors["message"];
        let made = message(&bytes32(&case["exit"]), &bytes32(&case["report"]), &bytes32(&case["nonce"]));
        assert_eq!(hex(&made), case["message"].as_str().unwrap());
    }

    #[test]
    fn keys_and_key_sets_have_the_ids_the_vectors_say() {
        let vectors = vectors();
        let keys = vectors["keys"].as_array().unwrap();
        assert_eq!(keys.len(), DENOMINATIONS.len());
        for (key, sat) in keys.iter().zip(DENOMINATIONS) {
            assert_eq!(key["sat"].as_u64(), Some(sat));
            let der = from_base64(key["der"].as_str().unwrap()).unwrap();
            let read = read_key(&der).expect("a key");
            assert_eq!(key_der(&read), der);
            assert_eq!(hex(&key_id(&der)), key["id"].as_str().unwrap());
        }
        assert_eq!(key_set_id(&keys_of(&vectors)), vectors["key_set"].as_str().unwrap());
        assert_eq!(key_set_id(&[]), NONE);
    }

    #[test]
    fn what_is_not_a_key_is_not_read() {
        let vectors = vectors();
        for case in vectors["not_keys"].as_array().unwrap() {
            let name = case["case"].as_str().unwrap();
            let der = from_base64(case["der"].as_str().unwrap()).unwrap();
            assert!(read_key(&der).is_none(), "{name}");
        }
    }

    #[test]
    fn tokens_are_checked_as_the_vectors_say() {
        let vectors = vectors();
        let keys = keys_of(&vectors);
        let cases = vectors["tokens"].as_array().unwrap();
        assert!(cases.len() >= 4);
        for case in cases {
            let name = case["case"].as_str().unwrap();
            let at = DENOMINATIONS.iter().position(|sat| Some(*sat) == case["sat"].as_u64()).unwrap();
            let key = read_key(&keys[at]).unwrap();
            let token = from_base64(case["token"].as_str().unwrap()).unwrap();
            let message = unhex(case["message"].as_str().unwrap());
            assert_eq!(verify(&key, &token, &message), case["valid"].as_bool().unwrap(), "{name}");
        }
    }

    #[test]
    fn a_token_made_blind_checks_and_the_exit_never_sees_it() {
        let pair = KeyPair::generate(&mut DefaultRng, KEY_BITS).unwrap();
        let message = message(&[1; 32], &[2; 32], &[3; 32]);
        let blinded = blind(&pair.pk, &message).unwrap();
        assert!(fits(&pair.pk, &blinded.blinded));
        let signed = sign(&pair.sk, &blinded.blinded).unwrap();
        let token = finalize(&pair.pk, &blinded.secret, &signed, &message).unwrap();
        assert!(verify(&pair.pk, &token, &message));
        assert_ne!(token, signed);
        assert!(!verify(&pair.pk, &token, &super::message(&[1; 32], &[2; 32], &[4; 32])));
        // What another key signed, or nothing that fits, gives no token.
        let other = KeyPair::generate(&mut DefaultRng, KEY_BITS).unwrap();
        let wrong = sign(&other.sk, &blind(&other.pk, &message).unwrap().blinded).unwrap();
        assert_eq!(finalize(&pair.pk, &blinded.secret, &wrong, &message), None);
        // A message blinded for one key is, about half the time, too large
        // for another's modulus: not signed then, and nothing panics.
        if !fits(&other.pk, &blinded.blinded) {
            assert_eq!(sign(&other.sk, &blinded.blinded), None);
        }
        assert!(!fits(&pair.pk, &[0xff; SIZE]));
        assert!(!fits(&pair.pk, &blinded.blinded[1..]));
        assert_eq!(sign(&pair.sk, &blinded.blinded[1..]), None);
    }

    #[test]
    fn a_certificate_is_written_as_the_vectors_say() {
        let vectors = vectors();
        let cases = vectors["certificates"]["write"].as_array().unwrap();
        assert!(cases.len() >= 4);
        for case in cases {
            let name = case["case"].as_str().unwrap();
            let keys = case["keys"].as_array().unwrap();
            let keys = keys.iter().map(|key| from_base64(key.as_str().unwrap()).unwrap()).collect();
            let certificate = Certificate { period: case["period"].as_u64().unwrap(), keys };
            match case.get("tags") {
                Some(tags) => {
                    assert_eq!(certificate.tags(), Some(tags_of(tags)), "{name}");
                    assert_eq!(Some(certificate.created_at()), case["created_at"].as_u64(), "{name}");
                }
                None => assert_eq!(certificate.tags(), None, "{name}"),
            }
        }
    }

    #[test]
    fn a_reader_reads_what_the_vectors_say_and_nothing_else() {
        let vectors = vectors();
        let cases = vectors["certificates"]["read"].as_array().unwrap();
        assert!(cases.len() >= 15);
        for case in cases {
            let name = case["case"].as_str().unwrap();
            let read = Certificate::read(&tags_of(&case["tags"]), case["created_at"].as_u64().unwrap());
            match &case["key_set"] {
                Value::Null => assert_eq!(read, None, "{name}"),
                key_set => {
                    let read = read.unwrap_or_else(|| panic!("{name}: not read"));
                    assert_eq!(read.key_set(), key_set.as_str().unwrap(), "{name}");
                    assert_eq!(Some(read.period), case["period"].as_u64(), "{name}");
                    let again = Certificate::read(&read.tags().unwrap(), read.created_at());
                    assert_eq!(again.as_ref(), Some(&read), "{name}: written again");
                }
            }
        }
    }

    #[test]
    fn periods_begin_for_every_exit_alike() {
        assert_eq!(period_of(begins(700)), 700);
        assert_eq!(period_of(begins(700) - 1), 699);
        assert_eq!(made(700), 700 * PERIOD - AHEAD);
        assert_eq!(made(0), 0);
    }
}
