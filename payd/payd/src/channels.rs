//! Paying as it goes, by a Cashu Spilman channel, over the mesh.
//!
//! ```text
//! POST /v1/channel        {"params", "funding", "balance", "signature", "key"?}   open one
//!                         {"params", "fund": {"token", "change"}, "key"?}        or fund one from a token
//!                         {"channel", "balance", "signature", "tokens"?}          pay more
//!                         {"channel", "close": true, "balance"?, "tokens"?}       ask for it to be closed
//! GET  /v1/channel/<id>   what it is now, and what it paid out once it is closed
//! ```
//!
//! A payment, or the request that closes a channel, may ask for tokens for
//! what it paid since its last ones (`crate::tokens`, *Payment channels*):
//! `"tokens": {"keys", "from", "blinded"}`, from `tokens_from` in what it
//! is now to the request's `balance`. The answer carries their signatures.
//!
//! A client locks ecash at a mint, for this exit and itself together, and
//! sends what it locked. From then on a payment is a number and a
//! signature: so many sat of it are the exit's now. Each is checked here
//! without asking the mint, and what it adds buys bytes at the exit's price
//! for a package, the client's own or one whose key it sent, as anything
//! else that is paid does. Nothing is carried that is not paid for: a
//! client pays ahead, as little at a time as it likes.
//!
//! What the two ends compute alike is `fips-exit-channel`, one revision of
//! a draft ([`fips_exit_channel::DRAFT`]): the terms name it, and a client
//! of another revision opens nothing. What is decided here is what this
//! exit takes: only a mint the operator named for channels
//! (`CHANNEL_MINTS`), and only after this exit has itself seen that mint do
//! what a channel rests on (see `test`, below); sat; the key the terms
//! name; a channel that lasts two hours at the least and a week at the
//! most.
//!
//! The money is not the exit's until the channel is closed at the mint, and
//! a client can take everything back once the channel has expired. So the
//! exit closes early: at half the channel's life, twelve hours after it
//! was opened at the most, when it is used up, or when the client asks.
//! Closing is two swaps. The first spends what is locked and pays each end
//! its share: its request is written down before it is sent, and when the
//! answer is lost the mint is asked whether what was locked is spent and
//! what it signed for it. The second takes the exit's share into the
//! wallet, and only that makes it money that was sold. The client's share
//! is the client's: the mint's signatures on it are kept here for it to
//! fetch, and the mint has them too.

use std::collections::{BTreeSet, HashMap};
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::Bytes;
use cdk::nuts::{BlindSignature, Id, Proof, SwapRequest};
use fips_exit_channel::{Channel, Params};
use http_body_util::Full;
use hyper::{Method, Request, Response, StatusCode};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::carrier::SALE_MARGIN;
use crate::http::{Answer, Site, answer};
use crate::orders::{self, Desk};
use crate::store::{self, ChannelBatch, NewChannel, Refused};
use crate::sync::unix_now;
use crate::tokens::{ChannelTokens, ChannelWanted};
use crate::wallet::Mint;

#[path = "channel_test.rs"]
pub mod test;

/// A channel is opened only if it has this long to its expiry, in seconds,
/// and no longer than that: two hours, and a week. Less, and it could not
/// be closed in good time; more, and a client's money would be locked for
/// longer than anyone should wait for an exit that is gone.
pub const LEAST_LIFE: u64 = 7200;
pub const MOST_LIFE: u64 = 7 * 86_400;
/// Channels are offered under a [`Room`](crate::carrier::Room) while the
/// longest life is this much above the least, in seconds: a payer keeps ten
/// minutes away from both.
const CHOICE: u64 = 1200;
/// A channel is taken to the mint this long after it was opened, at the
/// latest, in seconds, and at half its life if that is sooner; and never
/// later than this long before its expiry.
const CLOSE_AFTER: u64 = 12 * 3600;
const MARGIN: u64 = 1800;
/// The most proofs what is locked may be: what fits in a request.
pub const MOST_PROOFS: usize = 32;
/// The most a channel may be for, in sat, where the wallet has no limit.
const MOST_CAPACITY: u64 = 10_000_000;
/// How many channels that are not ended one address may have, and all
/// together.
const FOR_ONE: usize = 2;
const IN_ALL: usize = 256;
/// How often the channels are looked at.
const LOOK: Duration = Duration::from_secs(5);
/// And while they are all closed ([`close_all`]).
const CLOSING_LOOK: Duration = Duration::from_millis(300);
/// What is on its way into a wallet has this much longer than the rest.
const TAKING: Duration = Duration::from_secs(5);
/// How long a mint is left alone then after a round that brought nothing
/// further: at first, and at the most.
const CLOSING_WAIT: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(8));
/// One channel is paid into this often at the most: an update costs a few
/// milliseconds of this machine, whoever sends it.
const APART: Duration = Duration::from_millis(100);
/// How long a channel that could not be closed is still tried after its
/// expiry, in seconds: a mint takes the closing swap then too, while its
/// payer has not taken everything back.
const LATE: u64 = 86_400;
/// How long a channel that ended is kept after its end and its expiry.
const KEPT: u64 = 7 * 86_400;

/// What a client is told of channels here, in the terms.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Terms {
    /// The revision of the draft both ends compute by.
    pub draft: &'static str,
    /// The key a channel is opened to.
    pub pubkey: String,
    pub unit: &'static str,
    /// The mints a channel is taken at, now.
    pub mints: Vec<String>,
    /// How long a channel must have to its expiry when it is opened, and
    /// how long it may, in seconds.
    pub life_least: u64,
    pub life_most: u64,
    /// The most a channel may be for, in sat.
    pub capacity_most: u64,
    /// When the exit stops serving, where that is known: a package that
    /// ends later, or never, is not paid into by channel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
}

/// A channel as it is worked with: what both ends compute of it, and the
/// proofs of what is locked.
struct Known {
    channel: Channel,
    funding: Vec<Proof>,
    /// When it was last paid into, or tried.
    last: Mutex<Instant>,
}

/// What is kept of channels while the service runs.
pub struct Channels {
    known: Mutex<HashMap<String, Arc<Known>>>,
    /// The mints that were found to do what a channel rests on, by the
    /// version they were found to at.
    tested: Mutex<HashMap<String, String>>,
    /// The mints a test runs at now; when what a test left locked was last
    /// looked for at a mint; and what there is to say of a mint that is
    /// not tested.
    testing: Mutex<Vec<String>>,
    swept: Mutex<HashMap<String, Instant>>,
    notes: Mutex<HashMap<String, String>>,
    /// Set once the service is to stop ([`close_all`]): no channel is taken
    /// any more.
    ending: AtomicBool,
    /// How many times something is being taken into a wallet: not cut off
    /// for [`close_all`], as the wallet would begin it again while the mint
    /// may still be at the first. And whether no more is to be begun.
    taking: Mutex<(usize, bool)>,
    /// Held while the channels at a mint are taken to it, by its name, one
    /// look at them at a time; and while a channel is opened, by its payer
    /// and parameters: a request sent again waits for the one before it.
    turns: Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
    /// Told when a channel is to be looked at now.
    pub wake: Notify,
    /// How long the two channels of a mint's test have to their expiry,
    /// in seconds: the one that is closed, and the one that is left to
    /// expire. A test of this service shortens them.
    pub test_lives: (u64, u64),
}

/// See [`Channels::takes`].
struct Taking<'a>(&'a Channels);

impl Drop for Taking<'_> {
    fn drop(&mut self) {
        let mut taking = self.0.taking();
        taking.0 -= 1;
    }
}

impl Default for Channels {
    fn default() -> Self {
        Channels {
            known: Mutex::default(),
            tested: Mutex::default(),
            testing: Mutex::default(),
            swept: Mutex::default(),
            notes: Mutex::default(),
            ending: AtomicBool::new(false),
            taking: Mutex::default(),
            turns: Mutex::default(),
            wake: Notify::new(),
            test_lives: test::LIVES,
        }
    }
}

impl Channels {
    fn known(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Known>>> {
        self.known.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Whether the service is to stop: no channel is taken any more, and no
    /// payment on one.
    fn ends(&self) -> bool {
        self.ending.load(Ordering::SeqCst)
    }

    fn taking(&self) -> std::sync::MutexGuard<'_, (usize, bool)> {
        self.taking.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A wallet is at work with the mint, till this is dropped; none, where
    /// that is not to be begun any more.
    fn takes(&self) -> Option<Taking<'_>> {
        let mut taking = self.taking();
        if taking.1 {
            return None;
        }
        taking.0 += 1;
        Some(Taking(self))
    }

    fn is_taking(&self) -> bool {
        self.taking().0 > 0
    }

    /// Waits for the time the service is to stop, and no wallet is at work:
    /// what else is under way is cut off then.
    async fn stops(&self) {
        while !self.ends() || self.is_taking() {
            tokio::time::sleep(CLOSING_LOOK).await;
        }
    }

    fn turn(&self, of: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut turns = self.turns.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        // Kept while somebody holds it or waits for it.
        turns.retain(|_, turn| turn.strong_count() > 0);
        if let Some(turn) = turns.get(of).and_then(Weak::upgrade) {
            return turn;
        }
        let turn = Arc::default();
        turns.insert(of.to_string(), Arc::downgrade(&turn));
        turn
    }

    /// Mint `name` was found to do what a channel rests on, at `version`.
    pub fn passed(&self, name: &str, version: &str) {
        self.tested.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(name.into(), version.into());
    }

    pub fn is_tested(&self, mint: &Mint) -> bool {
        let tested = self.tested.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        tested.get(&mint.name).is_some_and(|version| *version == mint.version())
    }

    fn at_test(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.testing.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn is_testing(&self, name: &str) -> bool {
        self.at_test().iter().any(|testing| testing == name)
    }

    pub fn testing(&self, name: &str) {
        self.at_test().push(name.to_string());
    }

    pub fn tested_now(&self, name: &str) {
        self.at_test().retain(|testing| testing != name);
    }

    /// Whether what a test left locked at mint `name` is to be looked for
    /// now: not more often than every `seconds`.
    pub fn sweep_due(&self, name: &str, seconds: u64) -> bool {
        let swept = self.swept.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        swept.get(name).is_none_or(|at| at.elapsed() >= Duration::from_secs(seconds))
    }

    pub fn swept_now(&self, name: &str) {
        self.swept.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(name.to_string(), Instant::now());
    }

    pub fn note(&self, name: &str, what: String) {
        self.notes.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(name.to_string(), what);
    }

    pub fn noted(&self, name: &str) -> Option<String> {
        self.notes.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).get(name).cloned()
    }
}

/// The longest life a channel opened at `now` may have, in seconds, and the
/// most it may be for, in sat: a week, and [`most_capacity`]; under the
/// carrier's [`Room`](crate::carrier::Room), up to its end, less what an
/// opening takes, and what the bytes that are not owed yet cost, so that
/// no payer locks what it could never pay with. None where that leaves
/// nothing to choose.
pub fn most_now(site: &Site, now: u64) -> Option<(u64, u64)> {
    let Some(room) = site.room() else { return Some((MOST_LIFE, most_capacity(site))) };
    let life = room.until.saturating_sub(now.saturating_add(SALE_MARGIN)).min(MOST_LIFE);
    let left = room.bytes.saturating_sub(site.store.owed(now).ok()?);
    let capacity = store::sat_for(left, site.config.price_msat_per_gb).min(most_capacity(site));
    (capacity > 0 && life >= LEAST_LIFE + CHOICE).then_some((life, capacity))
}

/// The mints a channel is taken at: named for channels, reached, with a
/// wallet that may hold more, and found to do what a channel rests on.
fn mints(site: &Site) -> Vec<&Arc<Mint>> {
    let Some(desk) = &site.desk else { return Vec::new() };
    if desk.channels.ends() {
        return Vec::new();
    }
    let named = |mint: &&Arc<Mint>| site.config.channel_mints.contains(&mint.name);
    desk.wallets.mints.iter().filter(named).filter(|mint| mint.sells() && desk.channels.is_tested(mint)).collect()
}

/// What the terms say of channels, while one is taken anywhere.
pub fn terms(site: &Site) -> Option<Terms> {
    let (life_most, capacity_most) = most_now(site, unix_now())?;
    let mints = mints(site);
    let first = mints.first()?;
    Some(Terms {
        draft: fips_exit_channel::DRAFT,
        pubkey: first.channel_key().public_key().to_hex(),
        unit: "sat",
        mints: mints.iter().map(|mint| mint.name.clone()).collect(),
        life_least: LEAST_LIFE,
        life_most,
        capacity_most,
        until: site.room().map(|room| room.until),
    })
}

fn most_capacity(site: &Site) -> u64 {
    match site.config.wallet_cap {
        0 => MOST_CAPACITY,
        cap => cap.min(MOST_CAPACITY),
    }
}

/// Why something asked of a channel is not done.
#[derive(Debug, PartialEq)]
pub enum Fault {
    /// No channel is taken here now.
    NotOffered,
    /// Not the request this is.
    Bad(String),
    /// A channel this exit does not take: why.
    NotTaken(String),
    /// What is locked, or an update, is not what it must be: why.
    Wrong(String),
    /// No such channel, for whoever asks.
    NoChannel,
    /// The channel is open no more.
    Closed,
    /// What it would buy is more than the exit still carries: it has the
    /// channel at `balance`, and would take it up to `most`.
    NoRoom {
        balance: u64,
        most: u64,
    },
    NoKey,
    TooMany,
    Busy,
    /// The mint could not be asked.
    Again,
    /// What an order is refused for, too: the exit is down, or cannot
    /// serve this address.
    Order(orders::Fault),
    Store(String),
}

impl Fault {
    fn status(&self) -> StatusCode {
        match self {
            Fault::NotOffered | Fault::Again => StatusCode::SERVICE_UNAVAILABLE,
            Fault::Bad(_) => StatusCode::BAD_REQUEST,
            Fault::NotTaken(_) | Fault::Wrong(_) | Fault::NoRoom { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            Fault::NoChannel => StatusCode::NOT_FOUND,
            Fault::Closed => StatusCode::CONFLICT,
            Fault::NoKey => StatusCode::FORBIDDEN,
            Fault::TooMany | Fault::Busy => StatusCode::TOO_MANY_REQUESTS,
            Fault::Order(fault) => fault.status(),
            Fault::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn code(&self) -> &'static str {
        match self {
            Fault::NotOffered => "no-channels",
            Fault::Bad(_) => "bad-request",
            Fault::NotTaken(_) => "not-taken",
            Fault::Wrong(_) => "wrong",
            Fault::NoChannel => "no-such-channel",
            Fault::Closed => "closed",
            Fault::NoRoom { .. } => "no-room",
            Fault::NoKey => "no-key",
            Fault::TooMany => "too-many",
            Fault::Busy => "busy",
            Fault::Again => "try-again",
            Fault::Order(fault) => fault.code(),
            Fault::Store(_) => "store",
        }
    }

    fn words(&self) -> String {
        match self {
            Fault::NotOffered => "No payment channel is taken here right now.".into(),
            Fault::Bad(what) => what.clone(),
            Fault::NotTaken(why) => format!("This exit does not take that channel: {why}."),
            Fault::Wrong(why) => format!("{why}. Nothing was taken."),
            Fault::NoChannel => "No such channel here.".into(),
            Fault::Closed => "That channel is open no more.".into(),
            Fault::NoRoom { balance, most } => format!(
                "That is more than this exit still carries: the channel is paid {balance} sat, and can be paid up to \
                 {most} sat now. Nothing was taken."
            ),
            Fault::NoKey => "No package has that key. Nothing was opened.".into(),
            Fault::TooMany => "Too many channels are open here: close one, or try again later.".into(),
            Fault::Busy => "Too much is being asked here just now: try again in a moment.".into(),
            Fault::Again => "The mint could not be asked just now: try again in a minute.".into(),
            Fault::Order(fault) => fault.words(false),
            Fault::Store(e) => format!("the store: {e}"),
        }
    }
}

impl From<Refused> for Fault {
    fn from(refused: Refused) -> Self {
        match refused {
            Refused::NoChannel => Fault::NoChannel,
            Refused::ChannelClosed => Fault::Closed,
            Refused::TokensMoved => Fault::Order(orders::Fault::Tokens(
                "another request was given this channel's tokens from there meanwhile: nothing was taken, and the \
                 next ones are asked from its tokens_from"
                    .into(),
            )),
            other => Fault::Store(other.to_string()),
        }
    }
}

fn is_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// When a channel opened at `now` that expires at `expiry` is taken to the
/// mint, at the latest.
fn closes(now: u64, expiry: u64) -> u64 {
    let life = expiry.saturating_sub(now);
    (now + (life / 2).min(CLOSE_AFTER)).min(expiry.saturating_sub(MARGIN))
}

/// The channel of `kept`, as both ends compute it: from what is known of
/// it while the service runs, or again from its row.
async fn known(desk: &Desk, mint: &Mint, kept: &store::Channel) -> Result<Arc<Known>, String> {
    if let Some(known) = desk.channels.known().get(&kept.id) {
        return Ok(known.clone());
    }
    let params: Value = serde_json::from_str(&kept.params).map_err(|e| e.to_string())?;
    let params = Params::from_json(&params).map_err(|e| e.to_string())?;
    let keyset = mint.channel_keyset(Some(params.keyset)).await?;
    let channel = Channel::between(params, keyset, &mint.channel_key()).map_err(|e| e.to_string())?;
    let funding: Vec<Proof> = serde_json::from_str(&kept.funding).map_err(|e| e.to_string())?;
    if channel.id() != kept.id {
        return Err("the channel that is kept is not the channel of its name".into());
    }
    let known = Arc::new(Known { channel, funding, last: Mutex::new(Instant::now() - APART) });
    desk.channels.known().insert(kept.id.clone(), known.clone());
    Ok(known)
}

/// The balance `kept` can be paid up to now, under a room.
fn most_of(site: &Site, kept: &store::Channel) -> Option<u64> {
    let room = site.room()?;
    site.store.channel_most(kept, room, site.config.price_msat_per_gb, unix_now()).ok()
}

/// What a channel is now, for its payer.
fn view(site: &Site, kept: &store::Channel, key: Option<String>) -> Value {
    let package = kept.package.as_ref().and_then(|package| site.store.package(package).ok().flatten());
    let mut view = json!({
        "channel": kept.id,
        "state": kept.state,
        "balance": kept.balance,
        "capacity": kept.capacity,
        "expiry": kept.expiry,
        "closes": kept.closes,
        "bytes": kept.bytes,
        "package": kept.package,
    });
    if let Some(package) = package {
        view["left"] = json!(package.left());
        view["standing"] = json!(package.standing(unix_now()).word());
    }
    // Under a room: how far it can be paid now, so that no payer signs
    // over more.
    if kept.state == store::OPEN
        && let Some(most) = most_of(site, kept)
    {
        view["balance_most"] = json!(most);
    }
    // The exit is paused: no payment is taken till it goes on.
    if site.store.paused().ok().flatten().is_some() {
        view["paused"] = json!(true);
    }
    // Once the mint has signed the closing swap: what it signed, of which
    // the payer makes its own share. It says nothing of the exit's that the
    // payer could spend.
    if let (Some(signatures), Some(signed_by)) = (&kept.signatures, &kept.signed_by) {
        let signatures: Value = serde_json::from_str(signatures).unwrap_or(Value::Null);
        view["closed"] = json!({ "balance": kept.balance, "keyset": signed_by, "signatures": signatures });
    }
    if let Some(key) = key {
        view["key"] = json!(key);
    }
    // What is locked, once it is: a payer whose channel the exit funded
    // signs what it is to be closed with by these.
    if kept.state != store::FUNDING
        && let Ok(funding) = serde_json::from_str::<Value>(&kept.funding)
    {
        view["funding"] = funding;
    }
    // And, for a while, the change of the token it was funded from.
    if let (Some(fund), Some(signed)) = (&kept.fund, &kept.change_signed) {
        let fund: Value = serde_json::from_str(fund).unwrap_or(Value::Null);
        let signatures: Value = serde_json::from_str(signed).unwrap_or(Value::Null);
        view["change"] = json!({ "outputs": fund["outputs"], "signatures": signatures });
    }
    // Where the tokens it was given so far end: where the next ones are
    // asked from.
    if crate::tokens::sells(site) {
        match site.store.channel_tokens_through(&kept.id) {
            Ok(through) => view["tokens_from"] = json!(through),
            Err(e) => eprintln!("fips-exit-payd: channel {}…: where its tokens end: {e}", &kept.id[..12]),
        }
    }
    view
}

/// The channel `params` names, if this exit takes it: at a mint channels
/// are taken at, to this exit's key, as both ends compute it. Its mint.
async fn channel_taken(site: &Site, params: Params) -> Result<(Arc<Mint>, Channel), Fault> {
    // What this exit takes, before anything is computed or asked.
    let offered = mints(site);
    if offered.is_empty() {
        return Err(Fault::NotOffered);
    }
    let not_taken = |why: String| Err(Fault::NotTaken(why));
    let Some(mint) = offered.iter().find(|mint| mint.name.trim_end_matches('/') == params.mint) else {
        return not_taken(format!("it is at a mint no channel is taken at here ({:.200})", params.mint));
    };
    let key = mint.channel_key();
    let now = unix_now();
    if params.unit != "sat" {
        return not_taken("it is not in sat".into());
    }
    if params.receiver != key.public_key() {
        return not_taken("it is opened to another key than this exit's".into());
    }
    if params.largest != 0 {
        return not_taken("it limits the amount of an output".into());
    }
    if params.expiry < now + LEAST_LIFE || params.expiry > now + MOST_LIFE {
        return not_taken(format!(
            "it must expire between {LEAST_LIFE} and {MOST_LIFE} seconds from now, by this exit's clock"
        ));
    }
    // What it buys lasts until it expires, and is carried until then.
    if site.room().is_some_and(|room| params.expiry > room.until) {
        return not_taken("it expires after this exit stops serving".into());
    }
    if params.capacity > most_capacity(site) {
        return not_taken(format!("it is for more than {} sat", most_capacity(site)));
    }

    // The channel, as both ends compute it, at a keyset the mint signs with.
    let again = |_| Fault::Again;
    if !mint.signs_with(params.keyset).await.map_err(again)? {
        return not_taken("the mint signs with its keyset no more".into());
    }
    let keyset = mint.channel_keyset(Some(params.keyset)).await.map_err(again)?;
    let channel = Channel::between(params, keyset, &key).map_err(|e| Fault::NotTaken(e.to_string()))?;
    Ok(((*mint).clone(), channel))
}

/// The package key a request to open a channel names, if any.
fn key_named(asked: &Value) -> Result<Option<String>, Fault> {
    match &asked["key"] {
        Value::Null => Ok(None),
        Value::String(key) => Ok(Some(crate::manage::key_of(key).ok_or(Fault::NoKey)?)),
        _ => Err(Fault::Bad("key: text".into())),
    }
}

/// The package with `key`, which a channel is to pay into: one that ends
/// by the room's end, where the exit has a room.
fn target_of(site: &Site, key: Option<String>) -> Result<Option<String>, Fault> {
    let Some(key) = key else { return Ok(None) };
    let package = site.store.package_with_key(&key)?.filter(|package| !package.revoked).ok_or(Fault::NoKey)?;
    if site.room().is_some_and(|room| package.until == 0 || package.until > room.until) {
        return Err(Fault::NotTaken("the package it is to pay into ends after this exit stops serving".into()));
    }
    Ok(Some(package.id))
}

/// Open a channel for `caller`, with its first balance; or, with `fund`,
/// fund one from a token (`fund`).
async fn open(site: &Arc<Site>, caller: Ipv6Addr, asked: &Value) -> Result<Value, Fault> {
    let desk = site.desk.as_ref().ok_or(Fault::NotOffered)?;
    let params = Params::from_json(&asked["params"]).map_err(|e| Fault::Bad(format!("params: {e}")))?;
    let target = key_named(asked)?;
    if !asked["tokens"].is_null() {
        return Err(Fault::Bad("tokens: asked with a payment or the close, not when a channel is opened".into()));
    }
    // One request for a channel at a time: one sent again, as the first was
    // cut off, is answered by what became of that, and is not refused for
    // what has changed since while the first goes on.
    let turn = desk.channels.turn(&format!("{caller} {}", params.to_json()));
    let _turn = turn.lock().await;
    if !asked["fund"].is_null() {
        return fund(site, caller, asked, params, target).await;
    }
    let balance = asked["balance"].as_u64().ok_or_else(|| Fault::Bad("balance: a number of sat".into()))?;
    let signature = asked["signature"].as_str().ok_or_else(|| Fault::Bad("signature: text".into()))?;
    if balance > params.capacity {
        return Err(Fault::Wrong("The balance is more than the channel's capacity".into()));
    }
    // One that is here already: its payer's, sent again because an answer
    // was lost. Found before it is asked what is taken now, which may be
    // no channel any more.
    if let Some(kept) = site.store.channel_with(caller, &params.to_json().to_string())? {
        let mut paid = pay(site, caller, &kept.id, balance, signature, None).await?;
        if let Some(key) = site.store.channel_new_key(&kept.id)? {
            paid["key"] = json!(key);
        }
        return Ok(paid);
    }
    let (mint, channel) = channel_taken(site, params).await?;
    let again = |_| Fault::Again;
    let now = unix_now();
    let id = channel.id().to_string();
    // Another's: told nothing.
    if site.store.channel(&id)?.is_some() {
        return Err(Fault::NoChannel);
    }

    let Value::Array(sent) = &asked["funding"] else {
        return Err(Fault::Bad("funding: the proofs of what is locked".into()));
    };
    if sent.is_empty() || sent.len() > MOST_PROOFS {
        return Err(Fault::Wrong(format!("What is locked is 1 to {MOST_PROOFS} proofs")));
    }
    let funding: Vec<Proof> = serde_json::from_value(asked["funding"].clone())
        .map_err(|e| Fault::Bad(format!("funding: not proofs ({e})")))?;
    channel.check_funding(&funding).map_err(|e| Fault::Wrong(format!("What is locked is not this channel's: {e}")))?;
    channel
        .verify(&funding, balance, signature)
        .map_err(|e| Fault::Wrong(format!("The first balance is not signed: {e}")))?;

    // From here on something is kept, or the mint is asked: within bounds.
    if !desk.spend() {
        return Err(Fault::Busy);
    }
    let (mine, all) = site.store.channels_counted(caller)?;
    if mine >= FOR_ONE || all >= IN_ALL {
        return Err(Fault::TooMany);
    }
    let target = target_of(site, target)?;
    if site.store.paused()?.is_some() {
        return Err(Fault::Order(orders::Fault::Paused));
    }
    desk.can_serve(caller, target.is_none()).await.map_err(Fault::Order)?;
    // Nobody can have spent it without this exit's signature, which was
    // never given for it. The mint is asked all the same: a store that was
    // lost and a seed that was kept would not know what was signed before.
    if mint.spent(&funding).await.map_err(again)? != 0 {
        return Err(Fault::Wrong("What is locked is spent at the mint".into()));
    }
    let new = NewChannel {
        id: &id,
        buyer: caller,
        mint: &mint.name,
        params: &channel.params().to_json().to_string(),
        funding: &serde_json::to_string(&funding).map_err(|e| Fault::Store(e.to_string()))?,
        capacity: channel.params().capacity,
        expiry: channel.params().expiry,
        closes: closes(now, channel.params().expiry),
        target: target.as_deref(),
        // What it can be closed with from the first moment, though it has
        // paid nothing yet.
        signature: (balance == 0).then_some(signature),
        state: store::OPEN,
        fund: None,
    };
    if desk.channels.ends() {
        return Err(Fault::NotOffered);
    }
    // Counted again as it is kept: requests at once do not each find room.
    if !site.store.channel_open(&new, FOR_ONE, IN_ALL, now)? {
        return Err(Fault::TooMany);
    }
    eprintln!(
        "fips-exit-payd: channel {}… opened by {caller} at {}: {} sat, until {}",
        &id[..12],
        mint.name,
        new.capacity,
        new.expiry
    );
    let known = Arc::new(Known { channel, funding, last: Mutex::new(Instant::now() - APART) });
    desk.channels.known().insert(id.clone(), known);
    let paid = pay(site, caller, &id, balance, signature, None).await;
    if paid.is_err() {
        // A first balance that is refused opens nothing.
        site.store.channel_not_opened(&id)?;
    }
    paid
}

/// Fund the channel `params` names from a token of the payer's, for
/// `caller`: the exit swaps it at the mint for what the channel locks
/// (its funding outputs, which both ends compute) and the payer's change
/// (docs/paying-offline.md, *Opening a channel*). The channel is open then,
/// with nothing signed to close it with: the payer signs what it is to be
/// closed with once it has what is locked, which the answer carries.
///
/// ```text
/// {"params", "fund": {"token", "change": {"outputs"}}, "key"?}
/// ```
async fn fund(
    site: &Arc<Site>,
    caller: Ipv6Addr,
    asked: &Value,
    params: Params,
    target: Option<String>,
) -> Result<Value, Fault> {
    let desk = site.desk.as_ref().ok_or(Fault::NotOffered)?;
    // One that is here already: its payer's, sent again because an answer
    // was lost. Its token may be spent for it: found before it is asked
    // what is taken now, which may be no channel any more.
    if let Some(kept) = site.store.channel_with(caller, &params.to_json().to_string())? {
        if kept.state == store::FUNDING {
            let mint = desk.wallets.named(&kept.mint).ok_or(Fault::Order(orders::Fault::NotYet))?;
            let _turn = mint.turn.lock().await;
            funding_settled(site, desk, mint, &kept).await?;
        }
        let kept = site.store.channel(&kept.id)?.ok_or(Fault::NoChannel)?;
        return Ok(view(site, &kept, site.store.channel_new_key(&kept.id)?));
    }
    // Nothing is locked yet: no more than could be paid with now.
    match most_now(site, unix_now()) {
        None => return Err(Fault::NotOffered),
        // The room goes down as others are carried, a little ahead of what
        // is owed: one planned by the terms of a moment ago is taken.
        Some((_, most)) if params.capacity > most.saturating_add((most / 4).max(64)) => {
            return Err(Fault::NotTaken(format!("it is for more than {most} sat")));
        }
        Some(_) => {}
    }
    let (mint, channel) = channel_taken(site, params).await?;
    let id = channel.id().to_string();
    // Another's: told nothing.
    if site.store.channel(&id)?.is_some() {
        return Err(Fault::NoChannel);
    }
    let order = |fault: orders::Fault| Fault::Order(fault);
    let text = asked["fund"]["token"].as_str().ok_or_else(|| Fault::Bad("fund: {\"token\", \"change\"}".into()))?;
    let outputs: Vec<cdk::nuts::BlindedMessage> = serde_json::from_value(asked["fund"]["change"]["outputs"].clone())
        .map_err(|e| Fault::Bad(format!("fund.change.outputs: blinded messages ({e})")))?;
    let (token, text) = crate::wallet::parse(text).map_err(|refusal| order(refusal.into()))?;
    if desk.wallets.mint_of(&token).map_err(|refusal| order(refusal.into()))?.name != mint.name {
        return Err(Fault::NotTaken("the token is of another mint than the channel's".into()));
    }
    if !mint.gives_change() {
        return Err(Fault::NotTaken(format!(
            "{} does not prove its signatures (NUT-12), and the change is checked by them",
            mint.name
        )));
    }
    // What it locks, the capacity and the fees of paying it out, is the
    // price, as an order's is.
    let amount = channel.params().funding;
    let look = mint.look(&token).await.map_err(|refusal| order(refusal.into()))?;
    let net = look.value.saturating_sub(look.fee);
    if net < amount {
        return Err(order(orders::Fault::TooLittle { value: look.value, fee: look.fee, price: amount }));
    }
    if look.value > amount.saturating_mul(orders::MOST_TIMES_THE_PRICE) {
        return Err(order(orders::Fault::Change(format!(
            "the token is worth {} sat, and change is given for one worth at most {} times the {amount} sat the \
             channel locks",
            look.value,
            orders::MOST_TIMES_THE_PRICE
        ))));
    }
    let keys = mint.change_now().ok_or(Fault::Again)?;
    orders::change_fits(&outputs, &keys, net - amount).map_err(order)?;

    // From here on something is kept, or the mint is asked: within bounds.
    if !desk.spend() {
        return Err(Fault::Busy);
    }
    let (mine, all) = site.store.channels_counted(caller)?;
    if mine >= FOR_ONE || all >= IN_ALL {
        return Err(Fault::TooMany);
    }
    let target = target_of(site, target)?;
    if site.store.paused()?.is_some() {
        return Err(Fault::Order(orders::Fault::Paused));
    }
    desk.can_serve(caller, target.is_none()).await.map_err(Fault::Order)?;
    let fund = json!({"inputs": look.inputs, "keyset": keys.id, "outputs": outputs}).to_string();
    let now = unix_now();
    let new = NewChannel {
        id: &id,
        buyer: caller,
        mint: &mint.name,
        params: &channel.params().to_json().to_string(),
        funding: "[]",
        capacity: channel.params().capacity,
        expiry: channel.params().expiry,
        closes: closes(now, channel.params().expiry),
        target: target.as_deref(),
        signature: None,
        state: store::FUNDING,
        fund: Some(&fund),
    };
    if desk.channels.ends() {
        return Err(Fault::NotOffered);
    }
    // Written down before the swap is sent: whatever becomes of it, it is
    // known what was under way. Another request for the same channel that
    // got here first is the one whose token is sent: this one is answered
    // as a request sent again.
    match site.store.channel_begin(&new, FOR_ONE, IN_ALL, now)? {
        store::Opened::New => {}
        store::Opened::Full => return Err(Fault::TooMany),
        store::Opened::There => {
            let kept = site.store.channel(&id)?.ok_or(Fault::NoChannel)?;
            if kept.buyer != caller {
                return Err(Fault::NoChannel);
            }
            if kept.state == store::FUNDING {
                return Err(Fault::Order(orders::Fault::NotYet));
            }
            return Ok(view(site, &kept, None));
        }
    }
    let turn = mint.turn.lock().await;
    // About to stop, since it was written down: nothing went to the mint.
    if desk.channels.ends() {
        site.store.channel_unfunded(&id)?;
        return Err(Fault::NotOffered);
    }
    let inputs = match mint.proofs_of(&text).await {
        Ok(proofs) => proofs.into_iter().map(|proof| Proof { witness: None, dleq: None, p2pk_e: None, ..proof }),
        // Nothing went to the mint.
        Err(e) => {
            site.store.channel_unfunded(&id)?;
            said(&id, &format!("not funded: the token's proofs could not be read ({e})"));
            return Err(Fault::Again);
        }
    };
    let mut messages = channel.funding_messages().map_err(|e| Fault::Store(e.to_string()))?;
    messages.extend(outputs);
    let kept = site.store.channel(&id)?.ok_or(Fault::NoChannel)?;
    let outcome = match mint.swap_as_it_is(SwapRequest::new(inputs.collect(), messages)).await {
        Ok(signatures) => {
            let locked = channel.funding_messages().map_err(|e| Fault::Store(e.to_string()))?.len();
            match (signatures.len() >= locked).then(|| signatures.split_at(locked)) {
                Some((funding, change)) => funded(site, &mint, &channel, &kept, funding, Some(change)).await,
                None => {
                    said(&id, "THE MINT SIGNED FEWER OUTPUTS THAN ITS FUNDING SWAP ASKED: it is asked again");
                    Err(Fault::Order(orders::Fault::NotYet))
                }
            }
        }
        Err(e) => {
            said(&id, &format!("its funding swap is not signed ({e}): the mint is asked what became of it"));
            let refused = matches!(e, crate::wallet::NotSwapped::Refused(_));
            match funding_verdict(desk, &mint, &kept, refused).await {
                Funding::Funded(funding, change) => {
                    funded(site, &mint, &channel, &kept, &funding, change.as_deref()).await
                }
                Funding::Not(why) => {
                    site.store.channel_unfunded(&id)?;
                    Err(order(orders::Fault::Refused(why)))
                }
                Funding::Open => Err(order(orders::Fault::NotYet)),
            }
        }
    };
    drop(turn);
    if outcome == Err(order(orders::Fault::NotYet)) {
        desk.channels.wake.notify_one();
    }
    outcome?;
    let kept = site.store.channel(&id)?.ok_or(Fault::NoChannel)?;
    eprintln!(
        "fips-exit-payd: channel {}… funded for {caller} at {}: {} sat, until {}",
        &id[..12],
        mint.name,
        kept.capacity,
        kept.expiry
    );
    Ok(view(site, &kept, None))
}

/// What became of the swap that funds `kept`.
enum Funding {
    /// The mint signed its funding: those signatures, and the change's if
    /// it signed this request's change. (The funding outputs follow from
    /// the channel, and its payer can have them signed itself: then the
    /// channel is funded, and the token was not taken.)
    Funded(Vec<BlindSignature>, Option<Vec<BlindSignature>>),
    /// It did not take it, and will not: why.
    Not(String),
    Open,
}

/// Ask the mint what became of the swap that funds `kept`: whether it
/// signed the funding outputs, which only that swap asked for, and whether
/// the token is spent. `refused`: the mint said no to it, or something on
/// the way did.
async fn funding_verdict(desk: &Desk, mint: &Mint, kept: &store::Channel, refused: bool) -> Funding {
    let Some(fund) = kept.fund.as_deref().and_then(|fund| serde_json::from_str::<Value>(fund).ok()) else {
        return Funding::Open;
    };
    let theirs = serde_json::from_value::<Vec<cdk::nuts::BlindedMessage>>(fund["outputs"].clone());
    let (Ok(channel), Ok(theirs), Some(inputs)) = (channel_of(mint, kept).await, theirs, fund["inputs"].as_str())
    else {
        return Funding::Open;
    };
    let Ok(messages) = channel.funding_messages() else { return Funding::Open };
    let (Ok(signed), Ok(spent)) = (mint.signed_each(&messages).await, mint.inputs(inputs).await) else {
        return Funding::Open;
    };
    let old = unix_now().saturating_sub(kept.created) >= desk.give_up.as_secs();
    if signed.iter().all(Option::is_none) {
        return match spent {
            crate::wallet::Inputs::Spent | crate::wallet::Inputs::Partly => {
                Funding::Not("the token is spent already".into())
            }
            crate::wallet::Inputs::Unspent if refused || old => Funding::Not("the mint did not take the token".into()),
            crate::wallet::Inputs::Unspent => Funding::Open,
        };
    }
    let Some(funding) = signed.into_iter().collect::<Option<Vec<_>>>() else { return Funding::Open };
    match mint.signed_for(&theirs).await {
        Ok(change) => Funding::Funded(funding, change),
        Err(_) => Funding::Open,
    }
}

/// The channel of `kept`, as both ends compute it, from its row.
async fn channel_of(mint: &Mint, kept: &store::Channel) -> Result<Channel, String> {
    let params: Value = serde_json::from_str(&kept.params).map_err(|e| e.to_string())?;
    let params = Params::from_json(&params).map_err(|e| e.to_string())?;
    let keyset = mint.channel_keyset(Some(params.keyset)).await?;
    let channel = Channel::between(params, keyset, &mint.channel_key()).map_err(|e| e.to_string())?;
    if channel.id() != kept.id {
        return Err("the channel that is kept is not the channel of its name".into());
    }
    Ok(channel)
}

/// The mint signed the funding of `kept`: `funding` are its signatures on
/// the funding outputs, and `change` on the payer's change, where it signed
/// that. The proofs of what is locked and the change are kept, and the
/// channel is open. Not if what is locked is spent: then it is no channel.
/// The caller holds the mint's turn.
async fn funded(
    site: &Site,
    mint: &Mint,
    channel: &Channel,
    kept: &store::Channel,
    funding: &[BlindSignature],
    change: Option<&[BlindSignature]>,
) -> Result<(), Fault> {
    let proofs = match channel.funded(funding) {
        Ok(proofs) => proofs,
        Err(e) => {
            said(&kept.id, &format!("WHAT THE MINT SIGNED TO FUND IT IS NOT WHAT IT SHOULD BE: {e}"));
            return Err(Fault::Order(orders::Fault::NotYet));
        }
    };
    // Nobody can have spent it without this exit's signature; but a store
    // that was lost and a seed that was kept would not know what was
    // signed before, as when a channel is opened.
    match mint.spent(&proofs).await {
        Ok(0) => {}
        Ok(_) => {
            site.store.channel_unfunded(&kept.id)?;
            said(&kept.id, "what it locks is spent at the mint: not opened, and forgotten");
            return Err(Fault::Wrong("What is locked is spent at the mint".into()));
        }
        Err(_) => return Err(Fault::Order(orders::Fault::NotYet)),
    }
    let funding = serde_json::to_string(&proofs).map_err(|e| Fault::Store(e.to_string()))?;
    let change = match change {
        Some(change) => Some(serde_json::to_string(change).map_err(|e| Fault::Store(e.to_string()))?),
        None => None,
    };
    site.store.channel_funded(&kept.id, &funding, change.as_deref(), closes(unix_now(), kept.expiry))?;
    site.changed.notify_one();
    Ok(())
}

/// A channel being funded whose swap's answer was not heard: decided if
/// the mint says. The caller holds the mint's turn.
async fn funding_settled(site: &Site, desk: &Desk, mint: &Mint, kept: &store::Channel) -> Result<(), Fault> {
    match funding_verdict(desk, mint, kept, false).await {
        Funding::Funded(funding, change) => {
            let channel = channel_of(mint, kept).await.map_err(Fault::Store)?;
            funded(site, mint, &channel, kept, &funding, change.as_deref()).await
        }
        Funding::Not(why) => {
            site.store.channel_unfunded(&kept.id)?;
            said(&kept.id, &format!("not funded, and forgotten: {why}"));
            Err(Fault::Order(orders::Fault::Refused(why)))
        }
        Funding::Open => Err(Fault::Order(orders::Fault::NotYet)),
    }
}

/// `balance` sat of channel `id` are the exit's, by `signature`: checked,
/// and what it adds to the balance before becomes bytes. With the tokens
/// `tokens` asks for, up to that balance: checked before the payment is
/// taken, and their signatures in the answer.
async fn pay(
    site: &Arc<Site>,
    caller: Ipv6Addr,
    id: &str,
    balance: u64,
    signature: &str,
    tokens: Option<&ChannelTokens>,
) -> Result<Value, Fault> {
    let kept = site.store.channel(id)?.filter(|kept| kept.buyer == caller).ok_or(Fault::NoChannel)?;
    let wanted = match tokens {
        Some(tokens) => {
            Some(crate::tokens::channel_wanted(site, id, tokens, balance, false, unix_now()).map_err(Fault::Order)?)
        }
        None => None,
    };
    // The same request again, its tokens given already: answered with them
    // whatever the channel is now (its answer lost as it was used up and
    // taken to the mint, say).
    if let Some(given @ ChannelWanted::Given(_)) = wanted {
        let mut view = view(site, &kept, None);
        view["tokens"] = crate::tokens::channel_given(site, id, given).await.map_err(Fault::Order)?;
        return Ok(view);
    }
    if kept.state == store::FUNDING {
        return Err(Fault::Order(orders::Fault::NotYet));
    }
    if kept.state != store::OPEN {
        return Err(Fault::Closed);
    }
    // Paused, nothing is sold: nor is more taken on a channel. What was
    // taken is answered as before, and a channel is closed as ever.
    if balance > kept.balance && site.store.paused()?.is_some() {
        return Err(Fault::Order(orders::Fault::Paused));
    }
    let batch = match &wanted {
        Some(ChannelWanted::New { from, to, tokens }) => Some(ChannelBatch { from: *from, to: *to, tokens }),
        _ => None,
    };
    let (mut view, with_it) = paid(site, &kept, balance, signature, batch.as_ref()).await?;
    if let Some(wanted) = wanted {
        // Kept with the payment it took, or to be kept now for one taken
        // before.
        let wanted = match wanted {
            ChannelWanted::New { to, .. } if with_it => ChannelWanted::Given(to),
            other => other,
        };
        view["tokens"] = crate::tokens::channel_given(site, id, wanted).await.map_err(Fault::Order)?;
        view["tokens_from"] = json!(site.store.channel_tokens_through(id)?);
    }
    Ok(view)
}

/// The payment of [`pay`], to channel `kept`, with the tokens `batch` kept
/// with it where it is taken; and whether it was.
async fn paid(
    site: &Arc<Site>,
    kept: &store::Channel,
    balance: u64,
    signature: &str,
    batch: Option<&ChannelBatch<'_>>,
) -> Result<(Value, bool), Fault> {
    let desk = site.desk.as_ref().ok_or(Fault::NotOffered)?;
    let id = kept.id.as_str();
    // A balance of nothing, for a channel the exit funded: what it can be
    // closed with from now on, checked.
    if balance == 0 && kept.signature.is_none() {
        let mint = desk.wallets.named(&kept.mint).ok_or(Fault::NotOffered)?;
        let known = known(desk, mint, kept).await.map_err(|e| Fault::Store(e.to_string()))?;
        {
            let mut last = known.last.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if last.elapsed() < APART {
                return Err(Fault::Busy);
            }
            *last = Instant::now();
        }
        known
            .channel
            .verify(&known.funding, 0, signature)
            .map_err(|e| Fault::Wrong(format!("The first balance is not signed: {e}")))?;
        site.store.channel_first_signature(id, signature)?;
        let kept = site.store.channel(id)?.ok_or(Fault::NoChannel)?;
        return Ok((view(site, &kept, None), false));
    }
    if balance <= kept.balance {
        // Paid already, or less than is paid: what it is now is the answer.
        // Tokens for it are given on its payer's signature, checked.
        if batch.is_some() {
            let mint = desk.wallets.named(&kept.mint).ok_or(Fault::NotOffered)?;
            let known = known(desk, mint, kept).await.map_err(|e| Fault::Store(e.to_string()))?;
            known
                .channel
                .verify(&known.funding, balance, signature)
                .map_err(|e| Fault::Wrong(format!("The balance is not signed: {e}")))?;
        }
        return Ok((view(site, kept, None), false));
    }
    if balance > kept.capacity {
        return Err(Fault::Wrong("The balance is more than the channel's capacity".into()));
    }
    let mint = desk.wallets.named(&kept.mint).ok_or(Fault::NotOffered)?;
    let known = known(desk, mint, kept).await.map_err(|e| Fault::Store(e.to_string()))?;
    {
        let mut last = known.last.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if last.elapsed() < APART {
            return Err(Fault::Busy);
        }
        *last = Instant::now();
    }
    known
        .channel
        .verify(&known.funding, balance, signature)
        .map_err(|e| Fault::Wrong(format!("The balance is not signed: {e}")))?;
    // About to stop: what would be paid now might never be collected, nor
    // carried.
    if desk.channels.ends() {
        return Err(Fault::Order(orders::Fault::Paused));
    }
    let price = site.config.price_msat_per_gb;
    let taken = match site.store.channel_pay(id, balance, signature, price, batch, site.room(), unix_now()) {
        Err(Refused::NoRoom) => {
            let kept = site.store.channel(id)?.ok_or(Fault::NoChannel)?;
            return Err(Fault::NoRoom { balance: kept.balance, most: most_of(site, &kept).unwrap_or(kept.balance) });
        }
        taken => taken?,
    };
    let Some(paid) = taken else {
        let kept = site.store.channel(id)?.ok_or(Fault::NoChannel)?;
        return Ok((view(site, &kept, None), false));
    };
    // The daemon is told of the bytes at once; and a channel that is used
    // up is taken to the mint.
    site.changed.notify_one();
    if paid.channel.balance >= paid.channel.capacity {
        desk.channels.wake.notify_one();
    }
    Ok((view(site, &paid.channel, paid.key), batch.is_some()))
}

/// What is asked with a POST.
async fn post(site: &Arc<Site>, caller: Ipv6Addr, asked: &Value) -> Result<Value, Fault> {
    if !asked.is_object() {
        return Err(Fault::Bad("a JSON object".into()));
    }
    if !asked["params"].is_null() {
        return open(site, caller, asked).await;
    }
    let id = asked["channel"].as_str().filter(|id| is_id(id)).ok_or(Fault::NoChannel)?;
    let tokens: Option<ChannelTokens> = match &asked["tokens"] {
        Value::Null => None,
        tokens => Some(
            serde_json::from_value(tokens.clone())
                .map_err(|e| Fault::Bad(format!("tokens: {{\"keys\", \"from\", \"blinded\"}} ({e})")))?,
        ),
    };
    let balance = || asked["balance"].as_u64().ok_or_else(|| Fault::Bad("balance: a number of sat".into()));
    if asked["close"] == json!(true) {
        let desk = site.desk.as_ref().ok_or(Fault::NotOffered)?;
        let kept = site.store.channel(id)?.filter(|kept| kept.buyer == caller).ok_or(Fault::NoChannel)?;
        // The tokens for what is left, up to the balance it names, kept
        // before the close is asked for: refused, nothing is asked.
        let given = match &tokens {
            Some(tokens) => {
                let to = balance()?;
                let wanted =
                    crate::tokens::channel_wanted(site, id, tokens, to, true, unix_now()).map_err(Fault::Order)?;
                // What is left: up to the whole balance, and no less.
                if matches!(wanted, ChannelWanted::New { .. }) && to != kept.balance {
                    return Err(Fault::Order(orders::Fault::Tokens(format!(
                        "this channel is paid {} sat: its close names that balance",
                        kept.balance
                    ))));
                }
                Some(crate::tokens::channel_given(site, id, wanted).await.map_err(Fault::Order)?)
            }
            None => None,
        };
        // Asked once: asking again changes nothing, and wakes nothing.
        if site.store.channel_ask(id)? {
            desk.channels.wake.notify_one();
        }
        let mut view = view(site, &site.store.channel(id)?.unwrap_or(kept), None);
        if let Some(given) = given {
            view["tokens"] = given;
        }
        return Ok(view);
    }
    let signature = asked["signature"].as_str().ok_or_else(|| Fault::Bad("signature: text".into()))?;
    pay(site, caller, id, balance()?, signature, tokens.as_ref()).await
}

fn refuse(fault: &Fault) -> Response<Full<Bytes>> {
    let mut said = json!({ "error": fault.words(), "code": fault.code() });
    if let Fault::NoRoom { balance, most } = fault {
        said["balance"] = json!(balance);
        said["balance_most"] = json!(most);
    }
    orders::json(fault.status(), &said)
}

/// A request under `/v1/channel`: answered now, or handed on with what it
/// asks, since opening and paying wait for the mint or the store.
pub fn route<B>(site: &Site, caller: Ipv6Addr, request: &Request<B>, json_from_here: bool, body: &[u8]) -> Answer {
    let plain =
        |status: StatusCode, text: &str| Answer::Now(answer(status, "text/plain; charset=utf-8", format!("{text}\n")));
    let path = request.uri().path();
    let reading = request.method() == Method::GET || request.method() == Method::HEAD;
    match path.strip_prefix("/v1/channel/") {
        Some(_) if !reading => plain(StatusCode::METHOD_NOT_ALLOWED, "only GET, HEAD here"),
        Some(id) => {
            let kept = if is_id(id) { site.store.channel(id).ok().flatten() } else { None };
            Answer::Now(match kept.filter(|kept| kept.buyer == caller) {
                Some(kept) => orders::json(StatusCode::OK, &view(site, &kept, None)),
                None => refuse(&Fault::NoChannel),
            })
        }
        None if request.method() != Method::POST => plain(StatusCode::METHOD_NOT_ALLOWED, "only POST here"),
        None if !json_from_here => plain(StatusCode::FORBIDDEN, "JSON, as application/json, and not from another site"),
        None => match serde_json::from_slice::<Value>(body) {
            Ok(asked) => Answer::Channel(asked),
            Err(e) => Answer::Now(refuse(&Fault::Bad(format!("not JSON: {e}")))),
        },
    }
}

/// Answer what [`route`] handed on.
pub async fn respond(site: &Arc<Site>, caller: Ipv6Addr, asked: &Value) -> Response<Full<Bytes>> {
    match post(site, caller, asked).await {
        Ok(view) => orders::json(StatusCode::OK, &view),
        Err(fault) => refuse(&fault),
    }
}

// ---- taking a channel to the mint ---------------------------------------------

fn said(id: &str, what: &str) {
    eprintln!("fips-exit-payd: channel {}…: {what}", &id[..12.min(id.len())]);
}

/// Is `kept`, which is open, to be taken to the mint now?
fn due(kept: &store::Channel, now: u64) -> bool {
    kept.asked || now >= kept.closes || (kept.balance >= kept.capacity && kept.capacity > 0)
}

/// Write down the swap that closes `kept` at its last balance, and send
/// it. Whether the mint's signatures on it are kept now.
async fn close(site: &Site, desk: &Desk, mint: &Mint, kept: &store::Channel) -> Result<bool, String> {
    let known = known(desk, mint, kept).await?;
    let Some(signature) = &kept.signature else { return Err("no signature to close it with".into()) };
    // The outputs are asked of the channel's keyset while the mint signs
    // with it, and of the one it signs with now where it does no more.
    let own = known.channel.keyset().id;
    let signed_by = if mint.signs_with(own).await? { own } else { mint.channel_keyset(None).await?.id };
    let request = known
        .channel
        .close(&known.funding, kept.balance, signature, &mint.channel_key(), signed_by)
        .map_err(|e| e.to_string())?;
    let written = serde_json::to_string(&request).map_err(|e| e.to_string())?;
    // The mint was asked things since `kept` was read, and an update may
    // have been taken meanwhile: then nothing is written, and the channel
    // is closed at what it has, the next time round.
    if !site
        .store
        .channel_closing(&kept.id, kept.balance, &written, &signed_by.to_string())
        .map_err(|e| e.to_string())?
    {
        return Ok(false);
    }
    send(site, mint, &known, kept, request, signed_by).await
}

/// Send the closing swap `request` of `kept`, which is written down. An
/// answer that does not come decides nothing: [`settle`] asks the mint.
async fn send(
    site: &Site,
    mint: &Mint,
    known: &Known,
    kept: &store::Channel,
    request: SwapRequest,
    signed_by: Id,
) -> Result<bool, String> {
    match mint.swap_as_it_is(request).await {
        Ok(signatures) => signed(site, mint, known, kept, &signatures, signed_by).await,
        Err(e) => {
            said(&kept.id, &format!("its closing swap is not signed ({e}): the mint is asked what became of it"));
            Ok(false)
        }
    }
}

/// The mint signed the closing swap of `kept` with `signatures`: kept, if
/// they are what they must be.
async fn signed(
    site: &Site,
    mint: &Mint,
    known: &Known,
    kept: &store::Channel,
    signatures: &[BlindSignature],
    signed_by: Id,
) -> Result<bool, String> {
    let keys = mint.channel_keyset(Some(signed_by)).await?;
    known.channel.closed(kept.balance, signatures, &keys).map_err(|e| e.to_string())?;
    let written = serde_json::to_string(signatures).map_err(|e| e.to_string())?;
    site.store.channel_closed(&kept.id, &written).map_err(|e| e.to_string())?;
    said(&kept.id, &format!("closed at the mint, at {} of {} sat", kept.balance, kept.capacity));
    Ok(true)
}

/// A closing swap was written down and its answer is not known: the mint
/// is asked whether what was locked is spent, and what it signed for it.
async fn settle(site: &Site, desk: &Desk, mint: &Mint, kept: &store::Channel, now: u64) -> Result<bool, String> {
    let known = known(desk, mint, kept).await?;
    let request: SwapRequest =
        serde_json::from_str(kept.request.as_deref().unwrap_or_default()).map_err(|e| e.to_string())?;
    let signed_by: Id = kept.signed_by.as_deref().unwrap_or_default().parse().map_err(|_| "no keyset kept")?;
    let spent = mint.spent(&known.funding).await?;
    if spent == 0 {
        if now > kept.expiry + LATE {
            site.store.channel_end(&kept.id, store::LOST, now).map_err(|e| e.to_string())?;
            said(
                &kept.id,
                "NOT CLOSED: the mint did not take its closing swap, and its payer can take everything back",
            );
            return Ok(false);
        }
        // Not taken yet. With the keyset it was asked of while the mint
        // signs with that; with the one it signs with now where it does not.
        if !mint.signs_with(signed_by).await? {
            return close(site, desk, mint, kept).await;
        }
        return send(site, mint, &known, kept, request, signed_by).await;
    }
    match mint.signed_for(request.outputs()).await? {
        Some(signatures) if spent == known.funding.len() => {
            signed(site, mint, &known, kept, &signatures, signed_by).await
        }
        _ => {
            // Spent, and not by this swap: by its payer after the expiry,
            // or by a mint that does not hold a channel as it must.
            site.store.channel_end(&kept.id, store::LOST, now).map_err(|e| e.to_string())?;
            said(
                &kept.id,
                &format!(
                    "LOST: what was locked is spent at the mint, and not by this exit's closing swap ({} sat were \
                     its share)",
                    kept.balance
                ),
            );
            Ok(false)
        }
    }
}

/// Take the exit's share of `kept`, whose closing swap the mint signed,
/// into the wallet. Whether it is there now.
async fn collect(site: &Site, desk: &Desk, mint: &Mint, kept: &store::Channel, now: u64) -> Result<bool, String> {
    let known = known(desk, mint, kept).await?;
    let signatures: Vec<BlindSignature> =
        serde_json::from_str(kept.signatures.as_deref().unwrap_or_default()).map_err(|e| e.to_string())?;
    let signed_by: Id = kept.signed_by.as_deref().unwrap_or_default().parse().map_err(|_| "no keyset kept")?;
    let keys = mint.channel_keyset(Some(signed_by)).await?;
    let share = known.channel.closed(kept.balance, &signatures, &keys).map_err(|e| e.to_string())?.receiver;
    if share.is_empty() {
        site.store.channel_end(&kept.id, store::EMPTY, now).map_err(|e| e.to_string())?;
        return Ok(true);
    }
    let _turn = mint.turn.lock().await;
    let Some(_taking) = desk.channels.takes() else { return Ok(false) };
    let arrived = match mint.taken_in(&kept.id).await? {
        Some(arrived) => arrived,
        None => match mint.spent(&share).await? {
            0 => match mint.take_in(share, vec![mint.channel_key()], &kept.id).await {
                Ok(arrived) => arrived,
                Err(e) => {
                    said(&kept.id, &format!("its share is not in the wallet yet ({e}): tried again"));
                    return Ok(false);
                }
            },
            // Spent at the mint, which only this exit's key does, and the
            // wallet has no finished record of it: an answer was lost while
            // it took the share in. The wallet is let to finish what it
            // began; and where it has nothing to finish, its file is behind
            // what its seed has at the mint, and it counts again.
            _ => {
                orders::finish(site, mint, &mut fips_exit_coins::Done::default()).await;
                match mint.taken_in(&kept.id).await? {
                    Some(arrived) => arrived,
                    None => {
                        mint.suspect();
                        let fee = (keys.fee_ppk * share.len() as u64).div_ceil(1000);
                        share.iter().map(|proof| proof.amount.to_u64()).sum::<u64>().saturating_sub(fee)
                    }
                }
            }
        },
    };
    site.store.channel_collected(&kept.id, arrived, now).map_err(|e| e.to_string())?;
    mint.holds_more(arrived);
    desk.channels.known().remove(&kept.id);
    said(&kept.id, &format!("{arrived} sat of it are in the wallet"));
    Ok(true)
}

/// Look at every channel that is not ended, once. How many are on their
/// way through a mint and not through.
pub async fn round(site: &Site) -> usize {
    let Some(desk) = &site.desk else { return 0 };
    let live = match site.store.channels_live() {
        Ok(live) => live,
        Err(e) => {
            eprintln!("fips-exit-payd: the channels could not be read: {e}");
            return 0;
        }
    };
    let mut under_way = 0;
    for name in mints_of(&live) {
        under_way += round_at(site, &name).await;
    }
    // What is worked with is kept for the channels that are not ended, and
    // for no other: one that ended is not computed with again.
    // (One opened since `live` was read is found again from its row.)
    desk.channels.known().retain(|id, _| live.iter().any(|kept| kept.id == *id));
    let now = unix_now();
    if let Err(e) = site.store.channels_forget_change(now.saturating_sub(orders::CHANGE_KEPT)) {
        eprintln!("fips-exit-payd: the change of old channels could not be forgotten: {e}");
    }
    if let Ok(forgotten) = site.store.channels_forget(now.saturating_sub(KEPT))
        && forgotten > 0
    {
        eprintln!("fips-exit-payd: {forgotten} channel(s) that ended long ago are forgotten");
    }
    under_way
}

/// The mints `live` are at, each once.
fn mints_of(live: &[store::Channel]) -> BTreeSet<String> {
    live.iter().map(|kept| kept.mint.clone()).collect()
}

/// The same, of the channels at mint `name` alone, in their turn.
async fn round_at(site: &Site, name: &str) -> usize {
    let Some(desk) = &site.desk else { return 0 };
    let turn = desk.channels.turn(name);
    let _turn = turn.lock().await;
    let mut live: Vec<store::Channel> = match site.store.channels_live() {
        Ok(live) => live.into_iter().filter(|kept| kept.mint == name).collect(),
        Err(e) => {
            eprintln!("fips-exit-payd: the channels could not be read: {e}");
            return 0;
        }
    };
    // Those that paid first, as the service stops, and the others once those
    // are in the wallet: the time there is may be short.
    if desk.channels.ends() && live.iter().any(|kept| kept.balance > 0) {
        live.retain(|kept| kept.balance > 0);
    }
    let now = unix_now();
    let mut under_way = 0;
    for kept in &live {
        if desk.channels.ends() && !closes_at_the_end(kept) {
            continue;
        }
        // At a mint that is named no more, and its payer could long take
        // everything back: given up. One the mint has signed for, or was
        // asked to, is this exit's still if the mint is named again.
        if desk.wallets.named(&kept.mint).is_none() && kept.state == store::OPEN && now > kept.expiry + LATE {
            let end = if kept.balance == 0 { store::EMPTY } else { store::LOST };
            match site.store.channel_end(&kept.id, end, now) {
                Ok(()) => said(&kept.id, &format!("NOT CLOSED ({} sat): its mint is named no more", kept.balance)),
                Err(e) => said(&kept.id, &format!("could not be given up: {e}")),
            }
            continue;
        }
        // A channel at a mint that is named no more, or not reached, waits.
        let Some(mint) = desk.wallets.named(&kept.mint).filter(|mint| mint.ready()) else {
            under_way += usize::from(kept.state != store::OPEN);
            continue;
        };
        let done = match kept.state.as_str() {
            store::OPEN if !due(kept, now) => continue,
            // Nothing signed to close it with: it paid nothing, and its
            // payer takes everything back after the expiry.
            // Ended only if that is still so: a payment may have been taken
            // since `live` was read.
            store::OPEN if kept.signature.is_none() => {
                site.store.channel_end_empty(&kept.id, now).map(|_| true).map_err(|e| e.to_string())
            }
            // It paid nothing and nobody asked for it to be closed: left
            // to expire, which costs the mint and this exit nothing.
            store::OPEN if kept.balance == 0 && !kept.asked => {
                site.store.channel_end_empty(&kept.id, now).map(|_| true).map_err(|e| e.to_string())
            }
            store::OPEN => close(site, desk, mint, kept).await,
            // Not known to be funded long after its payer could take back
            // anything that was: given up.
            store::FUNDING if now > kept.expiry + LATE => {
                said(&kept.id, "its funding was never found to be signed, and it has expired: given up");
                site.store.channel_end(&kept.id, store::EMPTY, now).map(|()| true).map_err(|e| e.to_string())
            }
            store::FUNDING => {
                let _turn = mint.turn.lock().await;
                match funding_settled(site, desk, mint, kept).await {
                    Ok(()) => Ok(true),
                    Err(Fault::Order(orders::Fault::Refused(_))) => continue,
                    Err(fault) => Err(fault.words()),
                }
            }
            store::CLOSING => settle(site, desk, mint, kept, now).await,
            store::CLOSED => collect(site, desk, mint, kept, now).await,
            _ => continue,
        };
        match done {
            // Closed, and now to be collected: at once.
            Ok(true) if kept.state != store::CLOSED => {
                under_way += 1;
                desk.channels.wake.notify_one();
            }
            Ok(true) => {}
            Ok(false) => under_way += 1,
            Err(e) => {
                under_way += 1;
                said(&kept.id, &format!("not through the mint yet: {e}"));
            }
        }
    }
    under_way
}

/// Whether `kept` is taken to the mint before the exit stops: it paid
/// something, or its payer asked for it to be closed, or its closing is
/// under way.
fn closes_at_the_end(kept: &store::Channel) -> bool {
    kept.balance > 0
        || (kept.asked && kept.state != store::FUNDING)
        || [store::CLOSING, store::CLOSED].contains(&kept.state.as_str())
}

/// The rounds at one mint while the channels are closed.
struct Closing {
    round: tokio::task::AbortHandle,
    /// What the paid channels there were as it began.
    before: Vec<(String, String)>,
    /// How long the mint is left alone if the round brings nothing further,
    /// and since when it is.
    wait: Duration,
    idle: Option<Instant>,
}

/// Take every channel that paid something to its mint, for an exit about to
/// stop: none is opened any more and no payment taken, and they are closed
/// here, each mint's beside the others', so that one that hangs keeps
/// nobody waiting; tried again until `within` has passed. How many are not
/// in the wallet by then: they are kept, and closed by the next run while
/// they have not expired. One that paid nothing is left to its payer, unless
/// it was asked to be closed: that is seen to in the same time, after them.
pub async fn close_all(site: &Arc<Site>, within: Duration) -> Result<usize, String> {
    let Some(desk) = &site.desk else { return Ok(0) };
    desk.channels.ending.store(true, Ordering::SeqCst);
    // Cut off with this, as by the service's end: what each did is written
    // down. None goes on once this has answered.
    // Asked a second time, it begins again.
    desk.channels.taking().1 = false;
    let mut rounds = tokio::task::JoinSet::new();
    let mut paid = BTreeSet::new();
    let until = Instant::now() + within;
    let looked = closing(site, desk, until, &mut rounds, &mut paid).await;
    // But for what is on its way into a wallet: that is given a moment, and
    // nothing more is begun. A mint's test stops by itself.
    desk.channels.taking().1 = true;
    while (desk.channels.is_taking() || !desk.channels.at_test().is_empty()) && Instant::now() < until + TAKING {
        tokio::time::sleep(CLOSING_LOOK).await;
    }
    rounds.shutdown().await;
    looked?;
    // Counted by what became of each: one that was lost is not there either.
    let mut left = 0;
    for id in &paid {
        let kept = site.store.channel(id).map_err(|e| e.to_string())?;
        left += usize::from(kept.is_none_or(|kept| kept.state != store::COLLECTED));
    }
    Ok(left)
}

async fn closing(
    site: &Arc<Site>,
    desk: &Arc<Desk>,
    until: Instant,
    rounds: &mut tokio::task::JoinSet<()>,
    paid: &mut BTreeSet<String>,
) -> Result<(), String> {
    let mut at: HashMap<String, Closing> = HashMap::new();
    let mut none_before = false;
    loop {
        // Asked each time: one paid into as this began is found too, and
        // none is said to be left before two looks found none.
        site.store.channels_ask().map_err(|e| e.to_string())?;
        let mut live = site.store.channels_live().map_err(|e| e.to_string())?;
        live.retain(closes_at_the_end);
        paid.extend(live.iter().filter(|kept| kept.balance > 0).map(|kept| kept.id.clone()));
        // Nothing is waited for at a mint that is named no more.
        live.retain(|kept| desk.wallets.named(&kept.mint).is_some());
        if (live.is_empty() && none_before) || Instant::now() >= until {
            return Ok(());
        }
        none_before = live.is_empty();
        for name in mints_of(&live) {
            let here = live.iter().filter(|kept| kept.mint == name);
            let now: Vec<(String, String)> = here.map(|kept| (kept.id.clone(), kept.state.clone())).collect();
            let mut wait = CLOSING_WAIT.0;
            if let Some(last) = at.get_mut(&name) {
                if !last.round.is_finished() {
                    continue;
                }
                // A mint that refuses, or is away, is not asked over and
                // over: it may be that it is asked too often.
                if last.before == now {
                    if last.idle.get_or_insert_with(Instant::now).elapsed() < last.wait {
                        continue;
                    }
                    wait = (last.wait * 2).min(CLOSING_WAIT.1);
                }
            }
            let (site, desk, there) = (site.clone(), desk.clone(), name.clone());
            let round = rounds.spawn(async move {
                // One that was away is looked for now, and not when the
                // wallets are next looked at.
                if let Some(mint) = desk.wallets.named(&there).filter(|mint| !mint.ready())
                    && mint.reach().await.is_err()
                {
                    return;
                }
                round_at(&site, &there).await;
            });
            at.insert(name, Closing { round, before: now, wait, idle: None });
        }
        while rounds.try_join_next().is_some() {}
        tokio::time::sleep(CLOSING_LOOK).await;
    }
}

/// Keep the channels: test the mints named for them, and take each
/// channel to the mint when it is time.
pub async fn keep(site: Arc<Site>) {
    let Some(desk) = site.desk.clone() else { return };
    // With no mint named for channels none is opened, but those that are
    // open are this exit's money all the same, and are taken to the mint.
    let live = site.store.channels_live().map(|live| live.len()).unwrap_or(1);
    if site.config.channel_mints.is_empty() && live == 0 {
        return;
    }
    loop {
        // About to stop: [`close_all`] sees to them, and no test is begun.
        // What is under way here is cut off, so as not to be waited for.
        if desk.channels.ends() {
            return;
        }
        let look = async {
            test::due(&site).await;
            round(&site).await
        };
        let under_way = tokio::select! {
            biased;
            () = desk.channels.stops() => return,
            under_way = look => under_way,
        };
        // Seldom while nothing is on its way: a channel that falls due is
        // found within the minute, and one that is asked for at once.
        let wait = if under_way > 0 { LOOK } else { LOOK * 6 };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = desk.channels.wake.notified() => {}
        }
    }
}

#[cfg(test)]
#[path = "channels_tests.rs"]
mod tests;
