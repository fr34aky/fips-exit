//! The keys a purchase's tokens are signed with (docs/reputation.md,
//! *Token keys*), and what this service says of them.
//!
//! A key for each period and denomination, made from the wallet's seed: an
//! RSA key of [`KEY_BITS`] made from a ChaCha20 stream, keyed by HKDF-SHA256
//! over the seed ([`root`]) with the info `"fips-exit token key"` ‖ the
//! period (u64, big-endian) ‖ the denomination in sat (u64) ‖ the
//! generation (u32). A machine restored from the seed makes the same keys
//! at the same generation, so that it shows no *changed its token keys*.
//! Once made they are kept in the store, and made again only where that
//! was lost.
//!
//! A period's keys are made a week (`AHEAD`) before it begins, so that its
//! certificate is on the relays before any buyer needs it, and forgotten
//! once it is [`KEPT`] periods old: longer than an order made with them can
//! still be paid. They are made off the service's threads, one making at a
//! time, and the service answers meanwhile: its terms name no key set until
//! there is one.
//! The operator's command `token-keys` lists the current period's keys and
//! the next one's, once they are made, for `fips-exit advert`, which signs
//! them; `token-keys renew` moves to the next generation after a leak. The
//! terms name the key set tokens are signed with now, and nothing more: a
//! client takes the keys themselves from the certificate on the relays.
//!
//! A service that sells nothing (it names no mint, or offers no package)
//! has no keys, and says so.

use std::sync::Arc;
use std::time::Duration;

use chacha20::ChaCha20Rng;
use chacha20::rand_core::SeedableRng;
use fips_exit_proto::tokens::blind_rsa_signatures::reexports::hmac_sha256::HKDF;
use fips_exit_proto::tokens::{DENOMINATIONS, KEY_BITS, KeyPair, key_der, key_id, key_set_id, made, period_of};
use serde::Serialize;

use crate::http::Site;
use crate::store::{Store, TokenKey};
use crate::sync::unix_now;

/// What a token key's stream is keyed with, before the period, the
/// denomination and the generation.
const INFO: &[u8] = b"fips-exit token key";
/// How many periods a period's keys are kept, its own among them. An order
/// is made with the keys of its period, or of the next within a day of its
/// end, and an order by address can still be paid some 100 days after it
/// was made (two days of the address, a week of patience, 90 days kept for
/// what comes late: `invoices`); its tokens are signed then. Six periods are
/// 150 days after the period ends.
pub const KEPT: u64 = 6;
/// How often keys that are due are made, and old ones forgotten; and how
/// soon again where they could not be.
const AGAIN: Duration = Duration::from_secs(3600);
const SOON: Duration = Duration::from_secs(60);

/// What the token keys are made from: HKDF-Extract (SHA-256) of the
/// wallet's seed, without a salt.
pub fn root(seed: &[u8; 64]) -> [u8; 32] {
    HKDF::extract(b"", seed)
}

/// The key for `sat` of `period` and `generation`, made from `root`: the
/// same whenever it is made. Making one takes a while.
pub fn make(root: &[u8; 32], period: u64, sat: u64, generation: u32) -> Option<TokenKey> {
    let pair = KeyPair::generate(&mut ChaCha20Rng::from_seed(stream(root, period, sat, generation)), KEY_BITS).ok()?;
    let public = key_der(&pair.pk);
    let secret = pair.sk.to_der().ok()?;
    Some(TokenKey { period, generation, sat, id: key_id(&public), public, secret })
}

/// What the stream of that key is keyed with: HKDF-Expand of `root`.
fn stream(root: &[u8; 32], period: u64, sat: u64, generation: u32) -> [u8; 32] {
    let mut info = INFO.to_vec();
    info.extend_from_slice(&period.to_be_bytes());
    info.extend_from_slice(&sat.to_be_bytes());
    info.extend_from_slice(&generation.to_be_bytes());
    let mut stream = [0u8; 32];
    HKDF::expand(&mut stream, root, &info);
    stream
}

/// A period's public keys, of one generation, each with the denomination
/// it is for, from the least up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySet {
    pub period: u64,
    pub generation: u32,
    pub keys: Vec<(u64, Vec<u8>)>,
}

impl KeySet {
    pub fn id(&self) -> String {
        key_set_id(&self.keys.iter().map(|(_, public)| public.clone()).collect::<Vec<_>>())
    }
}

/// What the terms say of the tokens: the key set they are signed with now.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Terms {
    pub period: u64,
    pub keys: String,
}

/// Whether this service sells, and so gives tokens: it names a mint, and
/// offers a package.
pub fn sells(site: &Site) -> bool {
    site.desk.is_some() && !site.config.packages.is_empty()
}

/// The periods there are keys of at `now`: the current one, and the next
/// once its keys are due.
fn periods(now: u64) -> Vec<u64> {
    let current = period_of(now);
    if now >= made(current + 1) { vec![current, current + 1] } else { vec![current] }
}

/// The key set of `period` at `generation`, if it is whole.
fn kept(store: &Store, period: u64, generation: u32) -> Result<Option<KeySet>, String> {
    let keys = store.token_publics(period, generation).map_err(|e| e.to_string())?;
    let whole = keys.len() == DENOMINATIONS.len() && keys.iter().zip(DENOMINATIONS).all(|((sat, _), of)| *sat == of);
    Ok(whole.then_some(KeySet { period, generation, keys }))
}

/// The key sets there are at `now`, made where they are due and not kept;
/// and the keys of periods no longer kept, forgotten.
fn at(store: &Store, root: &[u8; 32], now: u64) -> Result<Vec<KeySet>, String> {
    let generation = store.token_generation().map_err(|e| e.to_string())?;
    let sets = of_generation(store, root, now, generation)?;
    let forgotten = store.token_keys_forget(period_of(now).saturating_sub(KEPT - 1)).map_err(|e| e.to_string())?;
    if forgotten > 0 {
        eprintln!("fips-exit-payd: {forgotten} token key(s) of periods no longer kept forgotten");
    }
    Ok(sets)
}

/// The key sets of `generation` at `now`, made where they are not kept.
fn of_generation(store: &Store, root: &[u8; 32], now: u64, generation: u32) -> Result<Vec<KeySet>, String> {
    let mut sets = Vec::new();
    for period in periods(now) {
        if let Some(set) = kept(store, period, generation)? {
            sets.push(set);
            continue;
        }
        let made: Option<Vec<TokenKey>> =
            DENOMINATIONS.iter().map(|sat| make(root, period, *sat, generation)).collect();
        let made = made.ok_or_else(|| format!("the token keys of period {period} could not be made"))?;
        store.token_keys_keep(&made).map_err(|e| e.to_string())?;
        let set = kept(store, period, generation)?
            .ok_or_else(|| format!("the token keys of period {period} were not kept"))?;
        eprintln!("fips-exit-payd: token keys made for period {period}, generation {generation}: key set {}", set.id());
        sets.push(set);
    }
    Ok(sets)
}

/// The key sets there are now, made where they are due: none for a service
/// that sells nothing. Making keys takes a while, and is done off the
/// service's threads.
pub async fn ensure(site: &Site) -> Result<Vec<KeySet>, String> {
    let Some(desk) = site.desk.as_ref().filter(|_| sells(site)) else { return Ok(Vec::new()) };
    let _one = desk.making_keys.lock().await;
    let (store, root) = (site.store.clone(), desk.wallets.token_root);
    tokio::task::spawn_blocking(move || at(&store, &root, unix_now())).await.map_err(|e| e.to_string())?
}

/// Move to `generation`, or to the one after the current: new keys, a new
/// key set, for the current period and the next. Never back. The keys are
/// made first, and the generation moves only once they are kept: a renewal
/// that fails leaves it where it was. The key sets there are then.
pub async fn renew(site: &Site, generation: Option<u32>) -> Result<Vec<KeySet>, String> {
    let Some(desk) = site.desk.as_ref().filter(|_| sells(site)) else {
        return Err("nothing is sold here, and there are no token keys".into());
    };
    let one = desk.making_keys.lock().await;
    let now = site.store.token_generation().map_err(|e| e.to_string())?;
    let to = match generation {
        Some(to) if to > now => to,
        Some(to) => return Err(format!("the token keys are of generation {now}: {to} is not later")),
        None => now.checked_add(1).ok_or("no generation after this one")?,
    };
    let (store, root) = (site.store.clone(), desk.wallets.token_root);
    tokio::task::spawn_blocking(move || of_generation(&store, &root, unix_now(), to))
        .await
        .map_err(|e| e.to_string())??;
    site.store.token_generation_set(to).map_err(|e| e.to_string())?;
    eprintln!("fips-exit-payd: the token keys are renewed: generation {to}, from {now}");
    drop(one);
    ensure(site).await
}

/// The key set tokens are signed with at `now`, as the terms name it: none
/// where nothing is sold, or its keys are not made yet.
pub fn terms(site: &Site, now: u64) -> Option<Terms> {
    if !sells(site) {
        return None;
    }
    let generation = site.store.token_generation().ok()?;
    let set = kept(&site.store, period_of(now), generation).ok()??;
    Some(Terms { period: set.period, keys: set.id() })
}

/// The keys that are due, made; those no longer kept, forgotten: now, and
/// every hour.
pub async fn keep(site: Arc<Site>) {
    loop {
        let wait = match ensure(&site).await {
            Ok(_) => AGAIN,
            Err(e) => {
                eprintln!("fips-exit-payd: token keys: {e}; no tokens are given until they are made");
                SOON
            }
        };
        tokio::time::sleep(wait).await;
    }
}

/// `token-keys`, for the operator's socket: the key sets there are, and the
/// keys of each with the denomination they are for.
pub fn listed(sets: &[KeySet]) -> String {
    let mut out = String::new();
    for set in sets {
        let keys: Vec<String> =
            set.keys.iter().map(|(sat, public)| format!("{sat}:{}", fips_exit_proto::tokens::base64(public))).collect();
        out.push_str(&format!("period {} {} {} {}\n", set.period, set.generation, set.id(), keys.join(" ")));
    }
    format!("{out}ok {}\n", sets.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips_exit_proto::tokens::{
        AHEAD, PERIOD, PublicKey, SecretKey, blind, finalize, hex, message, read_key, sign, verify,
    };

    /// A seed of the wallet's, as its words make one.
    const SEED: [u8; 64] = [7; 64];

    #[test]
    fn the_seed_makes_the_same_keys_and_each_of_them_signs() {
        let root = root(&SEED);
        let key = make(&root, 700, 100, 0).unwrap();
        assert_eq!(make(&root, 700, 100, 0), Some(key.clone()));
        // Shown, it shows nothing of its secret.
        assert!(!format!("{key:?}").contains(&hex(&key.secret)[..16]));
        assert!(!format!("{key:?}").contains(&format!("{:?}", &key.secret[..8])));
        // Another denomination, period, generation or seed: another key.
        let others = [
            make(&root, 700, 10, 0).unwrap(),
            make(&root, 701, 100, 0).unwrap(),
            make(&root, 700, 100, 1).unwrap(),
            make(&super::root(&[8; 64]), 700, 100, 0).unwrap(),
        ];
        for other in &others {
            assert_ne!(other.public, key.public);
        }
        // The same key as `rsa` made it for this release: where another
        // release makes another of the same stream, a machine restored from
        // its seed makes other keys than those it published, and this says
        // so before it is released (docs/reputation.md, *Token keys*).
        // HKDF as Python's hmac computes it, of this seed, for period 700,
        // 100 sat and generation 0; and the key `rsa` made of its stream.
        assert_eq!(
            hex(&stream(&root, 700, 100, 0)),
            "3adc10d259e8874c20d10b7c9a3401a05b18f771a2d5d24a104e4d9745862668"
        );
        assert_eq!(hex(&key.id), "1ca7326243d2b40e88526866cbd4943f48182e842f57b54a03e8b421608eacfa");
        let public = read_key(&key.public).unwrap();
        let secret = SecretKey::from_der(&key.secret).unwrap();
        let message = message(&[1; 32], &[2; 32], &[3; 32]);
        let blinded = blind(&public, &message).unwrap();
        let token = finalize(&public, &blinded.secret, &sign(&secret, &blinded.blinded).unwrap(), &message).unwrap();
        assert!(verify(&public, &token, &message));
        let _: PublicKey = public;
    }

    #[test]
    fn keys_are_made_ahead_kept_and_forgotten() {
        let store = Store::in_memory();
        let root = root(&SEED);
        let begins = 700 * PERIOD;
        // Mid-period: its own keys alone.
        let sets = at(&store, &root, begins + PERIOD / 2).unwrap();
        assert_eq!(sets.iter().map(|set| set.period).collect::<Vec<_>>(), vec![700]);
        let first = sets[0].clone();
        assert_eq!(first.keys.len(), 5);
        // The next period's, from a week before it begins; the same keys
        // for this one, as they are kept.
        let sets = at(&store, &root, begins + PERIOD - AHEAD).unwrap();
        assert_eq!(sets.iter().map(|set| set.period).collect::<Vec<_>>(), vec![700, 701]);
        assert_eq!(sets[0], first);
        // Kept six periods; the keys of the one before those go.
        at(&store, &root, begins + 5 * PERIOD).unwrap();
        assert_eq!(store.token_publics(700, 0).unwrap().len(), 5);
        at(&store, &root, begins + 6 * PERIOD).unwrap();
        assert!(store.token_publics(700, 0).unwrap().is_empty());
        assert_eq!(store.token_publics(701, 0).unwrap().len(), 5);
    }

    #[test]
    fn a_new_generation_is_other_keys_and_never_goes_back() {
        let store = Store::in_memory();
        let root = root(&SEED);
        let now = 700 * PERIOD + 1000;
        let before = at(&store, &root, now).unwrap().remove(0);
        assert_eq!(store.token_generation_set(1).unwrap(), 1);
        let after = at(&store, &root, now).unwrap().remove(0);
        assert_eq!((after.period, after.generation), (700, 1));
        assert_ne!(after.id(), before.id());
        // Kept beside them: what was asked of the first is still signed.
        assert_eq!(store.token_publics(700, 0).unwrap(), before.keys);
        // Not back to keys that were left behind.
        assert_eq!(store.token_generation_set(0).unwrap(), 1);
        assert_eq!(at(&store, &root, now).unwrap().remove(0), after);
    }

    #[test]
    fn the_operator_is_shown_each_key_with_its_denomination() {
        let store = Store::in_memory();
        let sets = at(&store, &root(&SEED), 700 * PERIOD).unwrap();
        let shown = listed(&sets);
        let lines: Vec<&str> = shown.lines().collect();
        assert_eq!(lines.len(), 2);
        let words: Vec<&str> = lines[0].split(' ').collect();
        assert_eq!(&words[..4], &["period", "700", "0", sets[0].id().as_str()]);
        for (word, (sat, public)) in words[4..].iter().zip(&sets[0].keys) {
            let (shown_sat, shown) = word.split_once(':').unwrap();
            assert_eq!(shown_sat, sat.to_string());
            assert_eq!(fips_exit_proto::tokens::from_base64(shown).as_ref(), Some(public));
        }
        assert_eq!(words.len(), 9);
        assert_eq!(lines[1], "ok 1");
        assert_eq!(listed(&[]), "ok 0\n");
    }
}
