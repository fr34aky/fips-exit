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
//!
//! A purchase may send blinded messages to be signed as its tokens
//! (`"tokens": {"keys", "blinded"}`, *At purchase*). They are checked
//! before anything is asked of a mint ([`asked`]): of the key set the terms
//! name, or within a day of a period's end of the other period's; one for
//! each token the price is given, in that order; each of its key's size.
//! They are kept with the order, and signed once it is paid, in full for
//! one paid on the chain: off the service's threads, by a job that is told
//! when an order is paid ([`signing`]), or at once for the answer to a
//! purchase by token ([`signed`]). An answer about the order carries the
//! signatures from then on, the same each time ([`shown`]).
//!
//! A payment channel is given tokens as it pays (*Payment channels*): a
//! payment, or the request that closes it, may send blinded messages
//! (`"tokens": {"keys", "from", "blinded"}`) for what it paid from where
//! its tokens so far end to the balance the request names: 100 sat or more
//! ([`CHANNEL_STEP`]), or any at its close. They are checked before the
//! payment is taken ([`channel_wanted`]), kept with the channel once it is
//! paid as far, and signed for the answer ([`channel_given`]); the same
//! request again is answered with the same signatures.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chacha20::ChaCha20Rng;
use chacha20::rand_core::SeedableRng;
use fips_exit_proto::tokens::blind_rsa_signatures::reexports::hmac_sha256::HKDF;
use fips_exit_proto::tokens::{
    DENOMINATIONS, KEY_BITS, KeyPair, SecretKey, base64, begins, fits, from_base64, key_der, key_id, key_set_id, made,
    period_of, read_key, split,
};
use serde::Serialize;

use crate::http::Site;
use crate::orders::{AskedTokens, Fault};
use crate::store::{BlindedToken, ONCHAIN, Order, Store, TokenAsked, TokenKey};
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
/// Within this long of a period's end, a purchase may send messages for
/// the other period's keys: its terms may be a moment old.
const DAY: u64 = 86_400;
/// How long what a purchase sent, and its signatures, are kept: past the
/// longest an order waits to be paid (some 100 days), and 90 days more.
const TOKENS_KEPT: u64 = 190 * DAY;
/// How often paid orders are looked at for messages not signed yet, where
/// nothing said that one was paid.
const SIGN_AGAIN: Duration = Duration::from_secs(60);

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
        match site.store.tokens_forget(unix_now().saturating_sub(TOKENS_KEPT)) {
            Ok(0) => {}
            Ok(gone) => eprintln!("fips-exit-payd: the tokens of {gone} message(s) kept long enough forgotten"),
            Err(e) => eprintln!("fips-exit-payd: tokens kept long enough could not be forgotten: {e}"),
        }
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

/// The blinded messages `asked` sends for a price of `sat`, checked as
/// they are to be signed: none where none are sent.
pub fn asked(site: &Site, asked: Option<&AskedTokens>, sat: u64, now: u64) -> Result<Vec<BlindedToken>, Fault> {
    let Some(asked) = asked else { return Ok(Vec::new()) };
    let generation = site.store.token_generation()?;
    let current = period_of(now);
    let mut periods = vec![current];
    if now.saturating_add(DAY) >= begins(current + 1) {
        periods.push(current + 1);
    }
    if current > 0 && now < begins(current).saturating_add(DAY) {
        periods.push(current - 1);
    }
    let mut found = None;
    for period in periods.into_iter().filter(|_| sells(site)) {
        if let Some(set) = kept(&site.store, period, generation).map_err(Fault::Store)?
            && set.id() == asked.keys
        {
            found = Some(set);
        }
    }
    let set = found.ok_or(Fault::OtherKeys)?;
    let given = split(sat);
    if given.is_empty() {
        return Err(Fault::Tokens(format!("a price of {sat} sat is given no tokens")));
    }
    if asked.blinded.len() != given.len() {
        return Err(Fault::Tokens(format!(
            "{} blinded messages were sent, and a price of {sat} sat is given {} tokens",
            asked.blinded.len(),
            given.len()
        )));
    }
    let mut tokens = Vec::with_capacity(given.len());
    for (at, (text, sat)) in asked.blinded.iter().zip(given).enumerate() {
        let public = set.keys.iter().find(|(of, _)| *of == sat).map(|(_, public)| public);
        let Some((public, key)) = public.and_then(|public| Some((public, read_key(public)?))) else {
            return Err(Fault::Store(format!("the token key for {sat} sat kept here is not one")));
        };
        let blinded = from_base64(text).filter(|blinded| fits(&key, blinded)).ok_or_else(|| {
            Fault::Tokens(format!("blinded message {at} is not one for the key of {sat} sat (base64 of 256 bytes)"))
        })?;
        tokens.push(BlindedToken { key: key_id(public), blinded });
    }
    Ok(tokens)
}

/// Whether order `id` was asked with the blinded messages `asked` sends,
/// or with none where it sends none: an order asked for again is that order
/// only then.
pub fn same(site: &Site, id: &str, asked: Option<&AskedTokens>) -> bool {
    let Ok(kept) = site.store.tokens_of(id) else { return false };
    let sent = asked.map(|asked| asked.blinded.as_slice()).unwrap_or_default();
    kept.len() == sent.len()
        && kept.iter().zip(sent).all(|(kept, text)| from_base64(text).is_some_and(|blinded| blinded == kept.blinded))
}

/// Whether `order` is paid as its tokens are signed for: in full, where
/// what arrives on the chain may be a part of the price.
fn paid_for_tokens(order: &Order) -> bool {
    order.paid && (order.method != ONCHAIN || order.paid_sat >= order.sat)
}

/// Sign what `owner` sent that is not signed yet, off the service's
/// threads. A message whose key is no longer kept, or that its key does
/// not sign, never will be: it is kept as one that cannot be signed (an
/// empty signature), and said to be none.
async fn sign(site: &Site, owner: &str) -> Result<(), String> {
    let unsigned: Vec<TokenAsked> =
        site.store.tokens_of(owner).map_err(|e| e.to_string())?.into_iter().filter(|t| t.signature.is_none()).collect();
    if unsigned.is_empty() {
        return Ok(());
    }
    let (store, owner) = (site.store.clone(), owner.to_string());
    tokio::task::spawn_blocking(move || {
        let mut secrets: HashMap<[u8; 32], Option<SecretKey>> = HashMap::new();
        for asked in unsigned {
            if let std::collections::hash_map::Entry::Vacant(entry) = secrets.entry(asked.key) {
                // A store that cannot be read is asked again later.
                let kept = store.token_secret(&asked.key).map_err(|e| e.to_string())?;
                entry.insert(kept.and_then(|der| SecretKey::from_der(&der).ok()));
            }
            let secret = secrets.get(&asked.key).and_then(Option::as_ref);
            let signature = secret.and_then(|secret| fips_exit_proto::tokens::sign(secret, &asked.blinded));
            if signature.is_none() {
                eprintln!(
                    "fips-exit-payd: token {} of {owner} cannot be signed: its key is no longer kept, or does not \
                     sign it",
                    asked.position
                );
            }
            store.token_signed(&owner, asked.position, &signature.unwrap_or_default()).map_err(|e| e.to_string())?;
        }
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Sign what every paid order sent that is not signed yet.
pub async fn sign_due(site: &Site) {
    let due = match site.store.tokens_due() {
        Ok(due) => due,
        Err(e) => return eprintln!("fips-exit-payd: the tokens to be signed could not be read: {e}"),
    };
    for owner in due {
        if let Err(e) = sign(site, &owner).await {
            eprintln!("fips-exit-payd: the tokens of {owner} could not be signed: {e}");
        }
    }
}

/// Sign what paid orders sent: when one is paid, and every minute.
pub async fn signing(site: Arc<Site>) {
    let Some(desk) = site.desk.clone() else { return };
    loop {
        sign_due(&site).await;
        tokio::select! {
            () = desk.signing.notified() => {}
            () = tokio::time::sleep(SIGN_AGAIN) => {}
        }
    }
}

/// The blind signatures of `asked`, in their order, once all are signed:
/// each null that cannot be.
fn signatures(asked: &[TokenAsked]) -> Option<Vec<serde_json::Value>> {
    asked
        .iter()
        .map(|token| {
            token.signature.as_deref().map(|signature| match signature {
                [] => serde_json::Value::Null,
                signature => base64(signature).into(),
            })
        })
        .collect()
}

/// The tokens of `order`, for an answer to its buyer: None where it asked
/// for none; the blind signatures, in the order asked, once all are signed,
/// each null that cannot be; null until then (the job that signs is told,
/// where it is paid), and where the store cannot say.
pub fn shown(site: &Site, order: &Order) -> Option<serde_json::Value> {
    let asked = match site.store.tokens_of(&order.id) {
        Ok(asked) if asked.is_empty() => return None,
        Ok(asked) => asked,
        Err(_) => return Some(serde_json::Value::Null),
    };
    let signatures = signatures(&asked);
    if signatures.is_none()
        && paid_for_tokens(order)
        && let Some(desk) = &site.desk
    {
        desk.signing.notify_one();
    }
    Some(signatures.map_or(serde_json::Value::Null, serde_json::Value::Array))
}

/// The same, signed first where the order is paid: for the answer to a
/// purchase by token, which is paid by then.
pub async fn signed(site: &Site, id: &str) -> Option<serde_json::Value> {
    let order = site.store.order(id).ok().flatten()?;
    if paid_for_tokens(&order)
        && let Err(e) = sign(site, id).await
    {
        eprintln!("fips-exit-payd: the tokens of {id} could not be signed: {e}");
    }
    shown(site, &order)
}

/// A channel's tokens are given for this much paid since its last ones, in
/// sat, at the least: so that a channel paid in many small steps is given
/// tokens like a purchase, and its reports do not stand out by their small
/// tokens. At its close, for whatever is left.
#[cfg(feature = "channels")]
pub const CHANNEL_STEP: u64 = 100;

/// The tokens a payment channel asks for with a payment or its close: for
/// what it paid from `from` sat of its balance, where its tokens so far
/// end, to the balance the request names.
#[cfg(feature = "channels")]
#[derive(Debug, Clone, serde::Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ChannelTokens {
    pub keys: String,
    pub from: u64,
    pub blinded: Vec<String>,
}

/// What a channel's request for tokens comes to, once it is checked.
#[cfg(feature = "channels")]
#[derive(Debug, PartialEq)]
pub enum ChannelWanted {
    /// They were given already, up to this balance: the same request
    /// again.
    Given(u64),
    /// New ones, for what it paid from `from` to `to`: as far as the
    /// tokens carry, which is less than asked only where 50 cannot carry
    /// it all, and the rest is for the next ones.
    New { from: u64, to: u64, tokens: Vec<BlindedToken> },
}

/// Check what channel `id` asks for with a request that names the balance
/// `balance`, which pays or closes it: before the payment is taken. Asked
/// again from where tokens were given from, with the same messages, it is
/// those.
#[cfg(feature = "channels")]
pub fn channel_wanted(
    site: &Site,
    id: &str,
    wanted: &ChannelTokens,
    balance: u64,
    closing: bool,
    now: u64,
) -> Result<ChannelWanted, Fault> {
    let asked = AskedTokens { keys: wanted.keys.clone(), blinded: wanted.blinded.clone() };
    if let Some(to) = site.store.channel_tokens_from(id, wanted.from)? {
        if !same(site, &crate::store::channel_owner(id, to), Some(&asked)) {
            return Err(Fault::Tokens(format!(
                "this channel's tokens from {} sat were asked with other messages",
                wanted.from
            )));
        }
        return Ok(ChannelWanted::Given(to));
    }
    let through = site.store.channel_tokens_through(id)?;
    if wanted.from != through || balance <= through {
        return Err(Fault::Tokens(format!(
            "this channel's tokens so far end at {through} sat: they are asked from there, to a balance past it"
        )));
    }
    let sat = balance - through;
    if sat < CHANNEL_STEP && !closing {
        return Err(Fault::Tokens(format!(
            "a channel is given tokens for {CHANNEL_STEP} sat or more paid since its last ones, or at its close"
        )));
    }
    if sat < CHANNEL_STEP && site.store.channel_tokens_small(id, CHANNEL_STEP)? {
        return Err(Fault::Tokens(format!(
            "this channel was given tokens for less than {CHANNEL_STEP} sat once already, at its close"
        )));
    }
    let tokens = self::asked(site, Some(&asked), sat, now)?;
    let carried: u64 = split(sat).iter().sum();
    Ok(ChannelWanted::New { from: through, to: through + carried, tokens })
}

/// The blind signatures of what channel `id` was given tokens for, as
/// `wanted` says: kept first where they are new (for a payment taken
/// before the request; one it takes keeps them with it), and signed where
/// they are not yet. In their order, each null that cannot be signed; null
/// where signing must wait for the next time they are asked.
#[cfg(feature = "channels")]
pub async fn channel_given(site: &Site, id: &str, wanted: ChannelWanted) -> Result<serde_json::Value, Fault> {
    let to = match wanted {
        ChannelWanted::Given(to) => to,
        ChannelWanted::New { from, to, tokens } => {
            let batch = crate::store::ChannelBatch { from, to, tokens: &tokens };
            // Not kept: the same request at once kept them first; or the
            // channel is not paid as far, or ended with nothing that came
            // to this exit; or another request was given tokens from there.
            if !site.store.channel_tokens_in(id, &batch, unix_now())? {
                let first = site.store.tokens_of(&crate::store::channel_owner(id, to))?;
                let same = site.store.channel_tokens_from(id, from)? == Some(to)
                    && first.len() == tokens.len()
                    && first.iter().zip(&tokens).all(|(first, token)| first.blinded == token.blinded);
                if !same {
                    return Err(Fault::Tokens(format!(
                        "no tokens can be given for what this channel paid from {from} sat now"
                    )));
                }
            }
            to
        }
    };
    let owner = crate::store::channel_owner(id, to);
    if let Err(e) = sign(site, &owner).await {
        eprintln!("fips-exit-payd: the tokens of channel {}… could not be signed: {e}", &id[..12.min(id.len())]);
    }
    let asked = site.store.tokens_of(&owner)?;
    Ok(signatures(&asked).map_or(serde_json::Value::Null, serde_json::Value::Array))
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

/// A buyer's side of the tokens, for the tests: messages blinded for the
/// keys a site signs with now, and the tokens its answer makes of them.
#[cfg(test)]
pub mod testing {
    use fips_exit_proto::tokens::{
        Blinded, PublicKey, base64, blind, finalize, from_base64, message, read_key, split, verify,
    };

    use crate::http::Site;
    use crate::orders::AskedTokens;

    pub struct Asking {
        pub keys: String,
        pub sent: Vec<(Vec<u8>, Blinded, PublicKey)>,
    }

    /// Blinded messages for a price of `sat`, for the key set `site` signs
    /// with now.
    pub async fn asking(site: &Site, sat: u64) -> Asking {
        asking_for(&super::ensure(site).await.unwrap().remove(0), sat)
    }

    /// The same, for the key set `set`.
    pub fn asking_for(set: &super::KeySet, sat: u64) -> Asking {
        let sent = split(sat)
            .into_iter()
            .enumerate()
            .map(|(at, sat)| {
                let public = &set.keys.iter().find(|(of, _)| *of == sat).unwrap().1;
                let key = read_key(public).unwrap();
                let message = message(&[0x5a; 32], &[0xa5; 32], &[u8::try_from(at).unwrap(); 32]).to_vec();
                let blinded = blind(&key, &message).unwrap();
                (message, blinded, key)
            })
            .collect();
        Asking { keys: set.id(), sent }
    }

    impl Asking {
        pub fn tokens(&self) -> AskedTokens {
            AskedTokens {
                keys: self.keys.clone(),
                blinded: self.sent.iter().map(|(_, b, _)| base64(&b.blinded)).collect(),
            }
        }

        /// How many of the blind signatures `said` are tokens that check:
        /// all of them, or the test fails.
        pub fn check(&self, said: &serde_json::Value) -> usize {
            let signatures = said.as_array().unwrap_or_else(|| panic!("no tokens: {said}"));
            assert_eq!(signatures.len(), self.sent.len());
            for (signature, (message, blinded, key)) in signatures.iter().zip(&self.sent) {
                let signature = from_base64(signature.as_str().unwrap()).unwrap();
                let token = finalize(key, &blinded.secret, &signature, message).expect("a token");
                assert!(verify(key, &token, message));
            }
            signatures.len()
        }
    }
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

    /// Within a day of a period's end, messages for either period's keys
    /// are taken: the buyer's terms may be a moment old. Not after that,
    /// and never for keys of a generation left behind.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_other_periods_keys_are_taken_within_a_day_of_its_end() {
        let w = crate::orders::testing::world(0, Duration::from_secs(600)).await;
        let (store, root) = (&w.site.store, w.site.desk.as_ref().unwrap().wallets.token_root);
        let ends = 701 * PERIOD;
        let sets = at(store, &root, ends - 3600).unwrap();
        let (before, after) = (&sets[0], &sets[1]);
        assert_eq!((before.period, after.period), (700, 701));
        let taken = |set: &KeySet, now: u64| {
            let tokens = super::testing::asking_for(set, 64).tokens();
            match asked(&w.site, Some(&tokens), 64, now) {
                Ok(asked) => Ok(asked.len()),
                Err(fault) => Err(fault.code()),
            }
        };
        assert_eq!(taken(before, ends - 3600), Ok(10));
        assert_eq!(taken(after, ends - 3600), Ok(10));
        assert_eq!(taken(before, ends + 3600), Ok(10));
        assert_eq!(taken(after, ends + 3600), Ok(10));
        assert_eq!(taken(before, ends + 2 * DAY), Err("token-keys"));
        assert_eq!(taken(after, ends - 2 * DAY), Err("token-keys"));
        // Renewed: the keys of the generation before are not taken.
        store.token_generation_set(1).unwrap();
        at(store, &root, ends - 3600).unwrap();
        assert_eq!(taken(before, ends - 3600), Err("token-keys"));
        assert_eq!(asked(&w.site, None, 64, ends), Ok(Vec::new()));
        // A price given no tokens takes none.
        let current = &at(store, &root, ends - 3600).unwrap()[0];
        let tokens = super::testing::asking_for(current, 64).tokens();
        assert_eq!(asked(&w.site, Some(&tokens), 0, ends - 3600).map_err(|fault| fault.code()), Err("tokens"));
    }

    #[test]
    fn what_a_purchase_sent_is_forgotten_with_its_order_or_after_a_while() {
        let store = Store::in_memory();
        let token = BlindedToken { key: [1; 32], blinded: vec![2; 256] };
        let new = |receipt: &'static [u8; 32]| crate::store::NewOrder {
            buyer: "fd77::7".parse().unwrap(),
            mint: "https://mint.example",
            offer: "small",
            bytes: 1,
            sat: 1,
            term: fips_exit_proto::Term::Days(0),
            target: None,
            receipt,
            value: 1,
            inputs: "",
            change: None,
        };
        store.order_begin_with("o1", &new(&[1; 32]), std::slice::from_ref(&token), 1_000, None).unwrap();
        store.order_begin_with("o2", &new(&[2; 32]), std::slice::from_ref(&token), 5_000, None).unwrap();
        assert_eq!(store.tokens_of("o1").unwrap().len(), 1);
        // Not paid: nothing is due.
        assert!(store.tokens_due().unwrap().is_empty());
        store.token_signed("o1", 0, &[3; 256]).unwrap();
        store.token_signed("o1", 0, &[4; 256]).unwrap();
        assert_eq!(store.tokens_of("o1").unwrap()[0].signature, Some(vec![3; 256]), "signed once");
        store.order_drop("o2").unwrap();
        assert_eq!(store.tokens_forget(0).unwrap(), 1, "the order is gone");
        assert_eq!(store.tokens_forget(1_001).unwrap(), 1, "kept long enough");
        assert!(store.tokens_of("o1").unwrap().is_empty());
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
