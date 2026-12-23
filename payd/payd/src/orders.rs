//! Buying a package with a Cashu token, over the mesh.
//!
//! ```text
//! POST /v1/orders   {"package", "token", "key"?, "tokens"?}   the package, its key if it is a new one, and its tokens
//! POST /buy         the same as a form, answered with a page
//! ```
//!
//! With `"tokens": {"keys", "blinded"}`, the purchase sends blinded
//! messages to be signed as its tokens (docs/reputation.md, *At purchase*):
//! they are checked before anything is asked of a mint, kept with the
//! order, and signed once it is paid (`tokens`).
//!
//! (The same two ask for an invoice instead, with `"method": "bolt11"`, or
//! for an address on the chain, with `"method": "onchain"`, and no token:
//! see `invoices`.)
//!
//! With a `key`, what is bought is added to the package that key opens;
//! without, it is a package of its own, with the device that asked in it.
//!
//! A token is looked at before anything is asked of its mint: it must be of
//! a mint this exit accepts, and worth the price after the mint's fee, and
//! not much more. One that is not is given back untouched. Then the order
//! is written down, the token is taken to the mint, and only what arrived
//! in the wallet becomes a package: in one place, [`Store::order_settle`].
//!
//! What may go wrong between asking the mint and hearing from it is not
//! guessed at. An order whose answer was lost stays open; the wallet is let
//! to finish what it began; and the mint is asked two things: whether it
//! signed what this wallet asked for in exchange for the token, and whether
//! the token's proofs are spent. One exchange does both at once, so:
//!
//! ```text
//! signed, and spent           the mint took the token for this wallet: paid
//! not signed, and spent       someone else spent it: nothing is granted
//! signed, and not spent       signed before, for something else (the wallet's
//!                             file is behind its seed's use): nothing is
//!                             granted, and the wallet counts again
//! not signed, and not spent   it may yet arrive: asked again, for a while
//! ```
//!
//! The same token sent again by its buyer is answered with what became of
//! it, and with a new key for the package if it made one: the answer that
//! carried the first may not have arrived.
//!
//! With `"change": {"outputs"}`, a token worth more than the price is taken
//! and the rest given back (docs/paying-offline.md): `outputs` are the
//! buyer's blinded messages (NUT-00) for its change, in the keyset its mint
//! signs sat with now, as many as the change is made of. The token goes to
//! the mint in one swap whose outputs are the exit's own, for the price,
//! which follow from the wallet's seed and the order, and the buyer's; the
//! answer carries the mint's signatures on the buyer's (`change`). What
//! became of it is found out as above, by asking the mint whether it signed
//! the exit's outputs and whether the token is spent.

use std::collections::HashSet;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use fips_exit_coins::Done;
use http_body_util::Full;
use hyper::{Response, StatusCode};
use serde::Deserialize;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::carrier::{Carrier, Seat};
use crate::http::{Site, answer};
use crate::manage;
use crate::store::{Begun, MAX_BYTES, NewOrder, Order, Refused, Settled, Store};
use crate::sync::unix_now;
use crate::terms::{bytes_shown, date, escape, shell};
use crate::wallet::{self, ChangeKeys, Inputs, MINT_TIME, Mint, NotSwapped, Own, Recorded, Refusal, Wallets};

/// How long a request waits to hear what became of its order. One that
/// takes longer is answered "not yet", and goes on.
const ANSWER_TIME: Duration = Duration::from_secs(30);
/// How many orders may be under way at once.
const AT_ONCE: usize = 8;
/// Tokens taken to a mint, for the whole service: this many in a burst, and
/// one more every six seconds. Limits for one address stop nobody who can
/// make new addresses. Within what the wallet library itself allows a mint
/// to be asked (20 requests at once, then one every three seconds), with
/// room for what else is asked there: past that the library makes a request
/// wait, and a token would be half taken for longer.
const BURST: f64 = 10.0;
const PER_SECOND: f64 = 1.0 / 6.0;
/// How long after an order began the mint is still asked whether it signed
/// for it, when it has said no so far.
const GIVE_UP: Duration = Duration::from_secs(600);
/// How often open orders are looked at again.
const AGAIN: Duration = Duration::from_secs(20);
/// How many outputs the change of an order may be made of: as a buyer's
/// wallet is held to it (`fips_exit_proto::change`).
pub const MOST_CHANGE_OUTPUTS: usize = fips_exit_proto::change::MOST_OUTPUTS;
/// How many times the price the token of an order that gives change may be
/// worth.
pub const MOST_TIMES_THE_PRICE: u64 = fips_exit_proto::change::MOST_TIMES_THE_PRICE;
/// How long the change of an order is given again, after it was paid.
pub const CHANGE_KEPT: u64 = 7 * 86_400;

/// What a purchase asks for.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    /// The id of a package on offer.
    pub package: String,
    /// The token that pays for it, when a token does.
    #[serde(default)]
    pub token: String,
    /// The key of a package to add to.
    #[serde(default)]
    pub key: Option<String>,
    /// How it is paid: `cashu`, with `token` (and so when nothing is said);
    /// `bolt11`, by an invoice that is asked for here; or `onchain`, to an
    /// address that is.
    #[serde(default)]
    pub method: Option<String>,
    /// For an invoice or an address: the mint to ask for it, of those this
    /// exit accepts.
    #[serde(default)]
    pub mint: Option<String>,
    /// The blinded messages to be signed as the purchase's tokens, where
    /// the buyer wants them.
    #[serde(default)]
    pub tokens: Option<AskedTokens>,
    /// The blinded messages for the change, where the token is worth more
    /// than the price and the buyer wants the rest back.
    #[serde(default)]
    pub change: Option<AskedChange>,
}

/// What a purchase that wants change sends for it: blinded messages
/// (NUT-00), `{"amount", "id", "B_"}`, whose amounts add up to the change.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AskedChange {
    pub outputs: Vec<cdk::nuts::BlindedMessage>,
}

/// Blinded messages a purchase sends to be signed as its tokens: for the key
/// set `keys`, one for each token its price is given, in that order
/// (`fips_exit_proto::tokens::split`), base64.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AskedTokens {
    pub keys: String,
    pub blinded: Vec<String>,
}

/// How a purchase is asked, and so how it is answered.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Json,
    Form,
}

/// A purchase done.
#[derive(Debug, PartialEq)]
pub struct Bought {
    pub order: String,
    /// The package, and what was bought as it was offered: of the order,
    /// whatever a request that sends its token again asks for.
    pub settled: Settled,
    /// Whether this token had paid before, and this is that purchase again.
    pub again: bool,
}

/// Why nothing was bought.
#[derive(Debug, Clone, PartialEq)]
pub enum Fault {
    /// This exit takes no payment (no mint is named, or none is reached).
    NotSold,
    NoOffer(String),
    /// The token cannot be read, or is not one this exit takes.
    Token(String),
    WrongMint(String),
    MintAway(String),
    TooLittle {
        value: u64,
        fee: u64,
        price: u64,
    },
    TooMuch {
        net: u64,
        price: u64,
    },
    /// There is an order for this token already, and it is not the caller's.
    Used,
    /// The order is under way, and what became of it is not known yet.
    NotYet,
    NoKey,
    TakenBack,
    Full,
    /// The caller is on the operator's own list.
    Listed,
    /// The caller would be carried without IPv4.
    NoIpv4,
    ExitDown,
    /// The exit is paused: it sells nothing till it goes on.
    Paused,
    Busy,
    /// The mint did not take the token.
    Refused(String),
    /// The token could not be taken to its mint just now, and is untouched.
    Again,
    Bad(String),
    Store(String),
    /// No invoice is to be had, or no address: no mint gives one for that
    /// much, or the mint that was asked gave none.
    NoInvoice(String),
    /// The caller has this many invoices waiting to be paid already, or
    /// this many addresses.
    TooMany(usize),
    /// There is no such order, as far as the caller may know.
    NoOrder,
    /// The order is not paid, so there is no package of it to have a key.
    NotPaid,
    /// The order made no package of its own to give a key of.
    NoNewKey,
    /// Another request of the caller's is under way, and did not end.
    UnderWay,
    /// The wallet holds as much as it may at the mint: nothing is sold there.
    WalletFull,
    /// The blinded messages sent to be signed as tokens are not as many as
    /// the price is given, or not of the keys they name.
    Tokens(String),
    /// They are for keys this exit does not sign with now.
    OtherKeys,
    /// The change asked for is not as this exit gives it.
    Change(String),
}

impl Fault {
    pub fn status(&self) -> StatusCode {
        match self {
            Fault::NotSold
            | Fault::MintAway(_)
            | Fault::ExitDown
            | Fault::Paused
            | Fault::Again
            | Fault::NoInvoice(_)
            | Fault::WalletFull => StatusCode::SERVICE_UNAVAILABLE,
            Fault::NoOffer(_)
            | Fault::Token(_)
            | Fault::WrongMint(_)
            | Fault::TooMuch { .. }
            | Fault::Bad(_)
            | Fault::Tokens(_)
            | Fault::Change(_) => StatusCode::BAD_REQUEST,
            Fault::TooLittle { .. } => StatusCode::PAYMENT_REQUIRED,
            Fault::Used
            | Fault::TakenBack
            | Fault::Full
            | Fault::Listed
            | Fault::NoIpv4
            | Fault::Refused(_)
            | Fault::NotPaid
            | Fault::NoNewKey
            | Fault::OtherKeys => StatusCode::CONFLICT,
            Fault::NotYet => StatusCode::ACCEPTED,
            Fault::NoKey => StatusCode::FORBIDDEN,
            Fault::NoOrder => StatusCode::NOT_FOUND,
            Fault::Busy | Fault::TooMany(_) | Fault::UnderWay => StatusCode::TOO_MANY_REQUESTS,
            Fault::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// A word for a program.
    pub fn code(&self) -> &'static str {
        match self {
            Fault::NotSold => "not-sold",
            Fault::NoOffer(_) => "no-such-package",
            Fault::Token(_) => "token",
            Fault::WrongMint(_) => "mint",
            Fault::MintAway(_) => "mint-away",
            Fault::TooLittle { .. } => "too-little",
            Fault::TooMuch { .. } => "too-much",
            Fault::Used => "used",
            Fault::NotYet => "not-yet",
            Fault::NoKey => "no-key",
            Fault::TakenBack => "taken-back",
            Fault::Full => "full",
            Fault::Listed => "listed",
            Fault::NoIpv4 => "no-ipv4",
            // As a client from before it knows: nothing went to the mint.
            Fault::ExitDown | Fault::Paused => "exit-down",
            Fault::Busy => "busy",
            Fault::Refused(_) => "refused",
            Fault::Again => "try-again",
            Fault::Bad(_) => "bad-request",
            Fault::Store(_) => "store",
            Fault::NoInvoice(_) => "no-invoice",
            Fault::TooMany(_) => "too-many",
            Fault::NoOrder => "no-such-order",
            Fault::NotPaid => "not-paid",
            Fault::NoNewKey => "no-key-to-give",
            Fault::UnderWay => "under-way",
            Fault::WalletFull => "wallet-full",
            Fault::Tokens(_) => "tokens",
            Fault::OtherKeys => "token-keys",
            Fault::Change(_) => "change",
        }
    }

    /// And words for a person. Whenever the token was not touched, they say
    /// so.
    #[cfg(test)]
    pub fn said(&self) -> String {
        self.words(true)
    }

    /// The same for a purchase that sent a token (`with_token`), or one
    /// that asked for an invoice and so sent none.
    pub fn words(&self, with_token: bool) -> String {
        let untouched = if with_token { "The token was not touched." } else { "" };
        let said = match self {
            Fault::NotSold if !with_token => "Nothing can be bought here right now.".into(),
            Fault::Busy if !with_token => "Too much is being ordered here just now: try again in a minute.".into(),
            Fault::Again if !with_token => "The mint could not be asked just now: try again in a minute.".into(),
            Fault::WrongMint(mint) if !with_token => format!("{mint:.200} is not a mint this exit accepts."),
            Fault::NotSold => "Nothing can be bought here right now: no token is taken to a mint.".into(),
            Fault::NoOffer(id) => format!("No package {id:.40} is offered here. {untouched}"),
            Fault::Token(why) => format!("{why}. {untouched}"),
            Fault::WrongMint(mint) => {
                format!("The token is of {mint:.200}, which is not a mint this exit accepts. {untouched}")
            }
            Fault::MintAway(mint) => format!("The mint {mint} cannot be reached right now. {untouched}"),
            Fault::TooLittle { value, fee, price } => format!(
                "The token is worth {value} sat, and its mint takes {fee} sat for redeeming it: that is less than \
                 the price of {price} sat. {untouched}"
            ),
            Fault::TooMuch { net, price } => format!(
                "The token is worth {net} sat after its mint's fee, and the price is {price} sat: what is over is \
                 not given back, so one that is worth this much more is not taken. {untouched}"
            ),
            Fault::Used => "That token has been used here already.".into(),
            Fault::NotYet => {
                "The token was taken to its mint, and what became of it is not known yet. Send the same token again \
                 in a moment: it is not taken twice."
                    .into()
            }
            Fault::NoKey => format!("No package has that key. {untouched}"),
            Fault::TakenBack => format!("That package was taken back by the operator. {untouched}"),
            Fault::Full => format!("That package cannot hold more. {untouched}"),
            Fault::Listed => {
                format!("This device is on the exit's own list, and is carried without a package. {untouched}")
            }
            Fault::NoIpv4 => format!(
                "Another client of this exit has the inner IPv4 address this device would get, so it would be \
                 carried over IPv6 only: no package is sold to it for now. {untouched}"
            ),
            Fault::ExitDown => format!("The exit is not running. {untouched}"),
            Fault::Paused => format!("The exit is paused: it sells nothing until it goes on. {untouched}"),
            Fault::Busy => format!("Too many tokens are being redeemed just now: try again in a minute. {untouched}"),
            Fault::Refused(why) => format!("The mint did not take the token: {why:.200}. Nothing was bought."),
            Fault::Again => {
                format!("The token could not be taken to its mint just now: send it again in a minute. {untouched}")
            }
            Fault::Bad(what) => what.clone(),
            Fault::Store(e) => format!("the store: {e}"),
            Fault::NoInvoice(why) => format!("{why:.300}"),
            Fault::TooMany(waiting) => format!(
                "This device has {waiting} orders waiting to be paid here: pay one of them, or ask again when one \
                 has run out."
            ),
            Fault::NoOrder => "There is no such order of this device's.".into(),
            Fault::NotPaid => "That order is not paid: there is no package of it yet.".into(),
            Fault::WalletFull => format!(
                "This exit takes no payment at the moment: its wallet holds as much as its operator lets it. \
                 {untouched}"
            ),
            Fault::UnderWay => {
                "Another purchase of this device's is being made here just now: try again in a moment.".into()
            }
            Fault::Tokens(why) => {
                format!("The tokens asked for are not as this exit gives them: {why:.200}. {untouched}")
            }
            Fault::OtherKeys => format!(
                "The tokens asked for are of keys this exit does not sign with now: ask for its terms again, or buy \
                 without tokens. {untouched}"
            ),
            Fault::Change(why) => format!("The change asked for is not as this exit gives it: {why:.300}. {untouched}"),
            Fault::NoNewKey => {
                "No key is given for that order here. What it paid for was added to the package it was asked for; \
                 or its package was taken back; or it was paid with a token, which has its key again by being sent \
                 again."
                    .into()
            }
        };
        said.trim_end().to_string()
    }
}

impl From<Refusal> for Fault {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Token(why) => Fault::Token(why),
            Refusal::WrongMint(mint) => Fault::WrongMint(mint),
            Refusal::MintAway(mint) => Fault::MintAway(mint),
        }
    }
}

impl From<Refused> for Fault {
    fn from(refused: Refused) -> Self {
        Fault::Store(refused.to_string())
    }
}

/// Where tokens are taken: the wallets, and what bounds their use.
pub struct Desk {
    pub wallets: Arc<Wallets>,
    /// What carries the packages' members: it is asked whether an address
    /// can be served before anything is sold to it.
    carrier: Arc<dyn Carrier>,
    /// One question to it at a time.
    asking: tokio::sync::Mutex<()>,
    /// The orders a request is working on now, and who asked: those are not
    /// the reconciler's to decide.
    at_work: Mutex<(HashSet<String>, HashSet<Ipv6Addr>)>,
    places: Arc<Semaphore>,
    /// What is left of the budget, and when that was so.
    budget: Mutex<(f64, Instant)>,
    /// Told when an order is left open, so that it is looked at soon.
    pub wake: Notify,
    pub give_up: Duration,
    /// What is kept of the invoices that wait to be paid.
    pub invoices: crate::invoices::Waiting,
    /// And of sending the wallet on.
    pub sweeping: crate::payouts::Sweeping,
    /// And of the payment channels, in a build that takes them.
    #[cfg(feature = "channels")]
    pub channels: crate::channels::Channels,
    /// Held while token keys are made: one making at a time.
    pub making_keys: tokio::sync::Mutex<()>,
    /// Told when an order is paid: its tokens are to be signed.
    pub signing: Notify,
}

/// An order being worked on by a request, until this is dropped.
pub struct AtWork {
    desk: Arc<Desk>,
    order: String,
    buyer: Ipv6Addr,
}

impl Drop for AtWork {
    fn drop(&mut self) {
        let mut at_work = self.desk.at_work.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        at_work.0.remove(&self.order);
        at_work.1.remove(&self.buyer);
    }
}

impl Desk {
    pub fn new(wallets: Arc<Wallets>, carrier: Arc<dyn Carrier>) -> Desk {
        Desk {
            wallets,
            carrier,
            asking: tokio::sync::Mutex::new(()),
            at_work: Mutex::default(),
            places: Arc::new(Semaphore::new(AT_ONCE)),
            budget: Mutex::new((BURST, Instant::now())),
            wake: Notify::new(),
            give_up: GIVE_UP,
            invoices: crate::invoices::Waiting::default(),
            sweeping: crate::payouts::Sweeping::default(),
            #[cfg(feature = "channels")]
            channels: crate::channels::Channels::default(),
            making_keys: tokio::sync::Mutex::new(()),
            signing: Notify::new(),
        }
    }

    /// What the carrier can still take on, where that is bounded.
    pub fn room(&self) -> Option<crate::carrier::Room> {
        self.carrier.room()
    }

    /// One token's worth of the budget, if there is any. An invoice asked
    /// of a mint is paid for from the same.
    pub fn spend(&self) -> bool {
        let mut budget = self.budget.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        let left = (budget.0 + now.duration_since(budget.1).as_secs_f64() * PER_SECOND).min(BURST);
        *budget = (if left >= 1.0 { left - 1.0 } else { left }, now);
        left >= 1.0
    }

    /// Begin work on `order` for `buyer`: one order at a time for an
    /// address.
    pub fn enter(self: &Arc<Self>, order: &str, buyer: Ipv6Addr) -> Option<AtWork> {
        let mut at_work = self.at_work.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if !at_work.1.insert(buyer) {
            return None;
        }
        at_work.0.insert(order.to_string());
        Some(AtWork { desk: self.clone(), order: order.to_string(), buyer })
    }

    fn is_at_work(&self, order: &str) -> bool {
        self.at_work.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).0.contains(order)
    }

    /// Can `caller` be sold a package of its own? The daemon says what the
    /// address is to it. For a package that is only added to, the exit has
    /// to be running, and that is all.
    pub(crate) async fn can_serve(&self, caller: Ipv6Addr, of_its_own: bool) -> Result<(), Fault> {
        let _one = self.asking.lock().await;
        let seat = tokio::time::timeout(Duration::from_secs(5), self.carrier.check(caller))
            .await
            .map_err(|_| Fault::ExitDown)?
            .map_err(|_| Fault::ExitDown)?;
        match seat {
            _ if !of_its_own => Ok(()),
            Seat::Listed => Err(Fault::Listed),
            Seat::Member { v4: false, .. } | Seat::Free { v4: false } => Err(Fault::NoIpv4),
            Seat::Member { v4: true, .. } | Seat::Free { v4: true } => Ok(()),
        }
    }
}

/// The key the purchase names, if it names one: as a key is written.
pub fn key_asked(asked: &Asked) -> Result<Option<String>, Fault> {
    match asked.key.as_deref().map(str::trim).filter(|key| !key.is_empty()) {
        Some(key) => manage::key_of(key).map(Some).ok_or(Fault::NoKey),
        None => Ok(None),
    }
}

/// An order there already is for the token: what became of it, for its
/// buyer; nothing of it for anyone else.
fn known(site: &Site, caller: Ipv6Addr, order: &Order) -> Result<Bought, Fault> {
    if order.buyer != caller {
        return Err(Fault::Used);
    }
    if !order.paid {
        if let Some(desk) = &site.desk {
            desk.wake.notify_one();
        }
        return Err(Fault::NotYet);
    }
    let settled =
        site.store.order_settle_by(&order.id, order.paid_sat, unix_now(), site.room().map(|room| room.until))?;
    // The key that came with the first answer may never have arrived: a new
    // one, for a package this order made.
    let key = if settled.added { None } else { site.store.order_new_key(&order.id)? };
    Ok(Bought { order: order.id.clone(), settled: Settled { key, ..settled }, again: true })
}

/// Order `id` is paid: `paid` sat arrived. Under the carrier's room, its
/// package ends by the room's end, however late it is decided.
pub fn settle(site: &Site, mint: &Mint, id: &str, paid: u64) -> Result<Bought, Fault> {
    match site.store.order_settle_by(id, paid, unix_now(), site.room().map(|room| room.until)) {
        Ok(settled) => {
            mint.holds_more(paid);
            eprintln!(
                "fips-exit-payd: order {id}: {paid} sat arrived at {}; {} package {}",
                mint.name,
                if settled.added { "added to" } else { "it is" },
                settled.package.id
            );
            site.changed.notify_one();
            if let Some(desk) = &site.desk {
                desk.signing.notify_one();
            }
            Ok(Bought { order: id.to_string(), settled, again: false })
        }
        Err(e) => {
            // What arrived is in the wallet, and the order is open: it is
            // settled when the store takes it.
            eprintln!(
                "fips-exit-payd: ORDER {id} IS PAID ({paid} sat) AND COULD NOT BE SETTLED: {e}. It is tried again."
            );
            Err(Fault::NotYet)
        }
    }
}

/// Take `token` to `mint` for order `id`, which is written down and at work.
async fn take(
    site: Arc<Site>,
    mint: Arc<Mint>,
    id: String,
    token: String,
    receipt: [u8; 32],
    _at_work: AtWork,
    _place: OwnedSemaphorePermit,
) -> Result<Bought, Fault> {
    let Some(desk) = site.desk.clone() else { return Err(Fault::NotSold) };
    let turn = mint.turn.lock().await;
    let outcome = match tokio::time::timeout(MINT_TIME, mint.receive(&token, &id)).await {
        Ok(Ok(paid)) => settle(&site, &mint, &id, paid),
        // The mint said no, or was not reached, or its answer was lost. The
        // wallet knows which: whether it has something unfinished.
        Ok(Err(error)) => {
            // A mint that says it signed before what the wallet asked of it
            // now (in either of the ways mints say it): the wallet's file
            // is behind its seed's use, and what was signed then is not
            // this order's, whatever is found of it later.
            let stale = matches!(error, cdk::Error::BlindedMessageAlreadySigned | cdk::Error::DuplicateOutputs);
            match mint.unfinished(&receipt).await {
                Ok(None) => {
                    site.store.order_drop(&id)?;
                    if stale {
                        mint.suspect();
                        Err(Fault::Again)
                    } else if error.is_definitive_failure() {
                        eprintln!("fips-exit-payd: order {id}: {} did not take the token: {error}", mint.name);
                        Err(Fault::Refused(error.to_string()))
                    } else {
                        Err(Fault::Again)
                    }
                }
                // Unfinished: decided now if the mint can be asked, and
                // else left open. What the mint said is not the end of it
                // by itself: "spent" may be the wallet's own request having
                // spent the token.
                Ok(Some(_)) => {
                    decide(&site, &desk, &mint, Some(Mine { id: &id, stale })).await.mine.unwrap_or(Err(Fault::NotYet))
                }
                Err(_) => Err(Fault::NotYet),
            }
        }
        Err(_) => Err(Fault::NotYet),
    };
    drop(turn);
    if outcome == Err(Fault::NotYet) {
        eprintln!("fips-exit-payd: order {id}: what became of the token at {} is not known yet", mint.name);
        desk.wake.notify_one();
    }
    outcome
}

/// Take `token` to `mint` for order `id`, which is written down and at
/// work and gives change: one swap, the token's proofs in, the exit's own
/// outputs for `price` and the buyer's `theirs` out.
#[allow(clippy::too_many_arguments)]
async fn take_giving_change(
    site: Arc<Site>,
    mint: Arc<Mint>,
    id: String,
    token: String,
    price: u64,
    (keys, theirs): (ChangeKeys, Vec<cdk::nuts::BlindedMessage>),
    _at_work: AtWork,
    _place: OwnedSemaphorePermit,
) -> Result<Bought, Fault> {
    let Some(desk) = site.desk.clone() else { return Err(Fault::NotSold) };
    let turn = mint.turn.lock().await;
    let made = match mint.own_outputs(&id, keys.id, price) {
        Ok(own) => mint.proofs_of(&token).await.map(|proofs| (own, swap_inputs(proofs))),
        Err(e) => Err(e),
    };
    let outcome = match made {
        // Nothing went to the mint.
        Err(e) => {
            eprintln!("fips-exit-payd: order {id}: the swap could not be made: {e}");
            site.store.order_drop(&id)?;
            Err(Fault::Again)
        }
        Ok((own, inputs)) => {
            let mut outputs: Vec<_> = own.iter().map(|own| own.message(keys.id)).collect();
            outputs.extend(theirs.iter().cloned());
            match mint.swap_as_it_is(cdk::nuts::SwapRequest::new(inputs, outputs)).await {
                Ok(signatures) => changed(&site, &mint, &id, price, &keys, &own, signatures).await,
                // The mint's no, or what looks like it: an answer from
                // something on the way can too. The mint says whether it
                // signed, and the order is forgotten only if it did not.
                Err(NotSwapped::Refused(why)) => match site.store.order(&id)? {
                    Some(order) => {
                        match change_verdict(&mint, &order, order.change.as_deref().unwrap_or(""), true).await {
                            Verdict::Changed(keys, own, signatures) => {
                                changed(&site, &mint, &id, price, &keys, &own, signatures).await
                            }
                            Verdict::Open => Err(Fault::NotYet),
                            _ => {
                                eprintln!("fips-exit-payd: order {id}: {} did not take the token: {why}", mint.name);
                                site.store.order_drop(&id)?;
                                Err(Fault::Refused(why))
                            }
                        }
                    }
                    None => Err(Fault::NotYet),
                },
                // Whether the mint took it is for the mint to say.
                Err(NotSwapped::Unheard(_)) => decide(&site, &desk, &mint, Some(Mine { id: &id, stale: false }))
                    .await
                    .mine
                    .unwrap_or(Err(Fault::NotYet)),
            }
        }
    };
    drop(turn);
    if outcome == Err(Fault::NotYet) {
        eprintln!("fips-exit-payd: order {id}: what became of the token at {} is not known yet", mint.name);
        desk.wake.notify_one();
    }
    outcome
}

/// Proofs as a swap's inputs: with nothing on them but what the mint is to
/// see.
fn swap_inputs(proofs: Vec<cdk::nuts::Proof>) -> Vec<cdk::nuts::Proof> {
    proofs.into_iter().map(|proof| cdk::nuts::Proof { witness: None, dleq: None, p2pk_e: None, ..proof }).collect()
}

/// The mint signed the swap of order `id`, paid `price`: `signatures` are
/// on the exit's own outputs `own`, and then on the buyer's change, in that
/// order. The change is kept to be given, the exit's own proofs go into
/// the wallet, and the order is settled. The caller holds the mint's turn.
async fn changed(
    site: &Site,
    mint: &Mint,
    id: &str,
    price: u64,
    keys: &ChangeKeys,
    own: &[Own],
    signatures: Vec<cdk::nuts::BlindSignature>,
) -> Result<Bought, Fault> {
    let Some((ours, theirs)) = (signatures.len() >= own.len()).then(|| signatures.split_at(own.len())) else {
        eprintln!("fips-exit-payd: ORDER {id}: THE MINT SIGNED FEWER OUTPUTS THAN IT WAS ASKED TO. It is asked again.");
        return Err(Fault::NotYet);
    };
    let proofs: Result<Vec<_>, String> = own.iter().zip(ours).map(|(own, signed)| own.proof(signed, keys)).collect();
    let proofs = match proofs {
        Ok(proofs) => proofs,
        Err(e) => {
            eprintln!(
                "fips-exit-payd: ORDER {id}: WHAT THE MINT SIGNED IS NOT WHAT IT SHOULD BE: {e}. It is asked again."
            );
            return Err(Fault::NotYet);
        }
    };
    let kept = serde_json::to_string(theirs).map_err(|e| Fault::Store(e.to_string()))?;
    site.store.order_keep_change(id, &kept)?;
    if let Err(e) = mint.keep_own(proofs).await {
        eprintln!("fips-exit-payd: ORDER {id}: WHAT IT PAID COULD NOT BE PUT IN THE WALLET: {e}. It is tried again.");
        return Err(Fault::NotYet);
    }
    settle(site, mint, id, price)
}

/// What is asked of a new purchase before its token goes anywhere: that it
/// is worth the price and not much more, that the package it is to be added
/// to can take it, and that the caller can be served. The package to add
/// to, if one.
async fn fits(
    site: &Site,
    desk: &Desk,
    caller: Ipv6Addr,
    offer: &fips_exit_proto::Package,
    key: Option<&str>,
    look: &wallet::Look,
) -> Result<Option<String>, Fault> {
    let net = look.value.saturating_sub(look.fee);
    if net < offer.sat {
        return Err(Fault::TooLittle { value: look.value, fee: look.fee, price: offer.sat });
    }
    if net > offer.sat + offer.sat / 10 {
        return Err(Fault::TooMuch { net, price: offer.sat });
    }
    whose(site, desk, caller, offer, key).await
}

/// The same for a purchase that wants change: that the token is worth the
/// price and at most [`MOST_TIMES_THE_PRICE`] times it, and that `outputs`
/// are blinded messages for exactly the rest, after the mint's fee, in the
/// keyset `keys` the mint signs with now.
#[allow(clippy::too_many_arguments)]
async fn fits_change(
    site: &Site,
    desk: &Desk,
    caller: Ipv6Addr,
    offer: &fips_exit_proto::Package,
    key: Option<&str>,
    look: &wallet::Look,
    keys: &ChangeKeys,
    outputs: &[cdk::nuts::BlindedMessage],
) -> Result<Option<String>, Fault> {
    let net = look.value.saturating_sub(look.fee);
    if net < offer.sat {
        return Err(Fault::TooLittle { value: look.value, fee: look.fee, price: offer.sat });
    }
    if look.value > offer.sat.saturating_mul(MOST_TIMES_THE_PRICE) {
        return Err(Fault::Change(format!(
            "the token is worth {} sat, and change is given for one worth at most {MOST_TIMES_THE_PRICE} times the \
             price of {} sat",
            look.value, offer.sat
        )));
    }
    change_fits(outputs, keys, net - offer.sat)?;
    whose(site, desk, caller, offer, key).await
}

/// Are `outputs` blinded messages for `change` sat in `keys`: at most
/// [`MOST_CHANGE_OUTPUTS`] of them, each of a power of two the keyset has
/// a key for, none twice?
pub fn change_fits(outputs: &[cdk::nuts::BlindedMessage], keys: &ChangeKeys, change: u64) -> Result<(), Fault> {
    let no = |why: String| Err(Fault::Change(why));
    if outputs.len() > MOST_CHANGE_OUTPUTS {
        return no(format!("{} outputs, of at most {MOST_CHANGE_OUTPUTS}", outputs.len()));
    }
    let mut total: u64 = 0;
    for (at, output) in outputs.iter().enumerate() {
        if output.keyset_id != keys.id {
            return no(format!("the outputs are to be of keyset {}, the one the mint signs with now", keys.id));
        }
        let amount = u64::from(output.amount);
        if !amount.is_power_of_two() || !keys.keys.contains_key(&amount) {
            return no(format!("an output of {amount} sat, which is no amount of the keyset"));
        }
        if outputs[..at].iter().any(|other| other.blinded_secret == output.blinded_secret) {
            return no("an output twice".into());
        }
        total = total.saturating_add(amount);
    }
    if total != change {
        return no(format!("the outputs add up to {total} sat, and the change is {change} sat"));
    }
    Ok(())
}

/// Whose package a purchase of `offer` by `caller` is to be: the package
/// `key` opens, if it can take it, or (None) one of the caller's own, if
/// the caller can be served.
pub async fn whose(
    site: &Site,
    desk: &Desk,
    caller: Ipv6Addr,
    offer: &fips_exit_proto::Package,
    key: Option<&str>,
) -> Result<Option<String>, Fault> {
    if site.store.paused()?.is_some() {
        return Err(Fault::Paused);
    }
    let target = match key {
        Some(key) => {
            let package = site.store.package_with_key(key)?.ok_or(Fault::NoKey)?;
            if package.revoked {
                return Err(Fault::TakenBack);
            }
            if package.granted.saturating_add(offer.bytes) > MAX_BYTES {
                return Err(Fault::Full);
            }
            Some(package.id)
        }
        None => None,
    };
    desk.can_serve(caller, target.is_none()).await?;
    Ok(target)
}

/// Buy what `asked` asks for, for `caller`, and say what became of it by
/// `until`: the connection that asks lives no longer.
pub async fn buy(site: &Arc<Site>, caller: Ipv6Addr, asked: &Asked, until: Instant) -> Result<Bought, Fault> {
    let desk = site.desk.as_ref().ok_or(Fault::NotSold)?;
    let (token, text) = wallet::parse(&asked.token)?;
    let mint = desk.wallets.mint_of(&token)?;
    // The same token again: what became of it, whatever is asked now and
    // whatever could be sold now. Before everything that is asked only of a
    // new purchase, each of which would say that the token was not touched.
    if let Some(receipt) = mint.receipt(&token).await
        && let Some(order) = site.store.order_with_receipt(&receipt)?
    {
        return known(site, caller, &order);
    }
    if !mint.ready() {
        return Err(Fault::MintAway(mint.name.clone()));
    }
    if mint.full() {
        return Err(Fault::WalletFull);
    }
    if Instant::now() >= until {
        return Err(Fault::Again);
    }
    let offered = site.offered(unix_now());
    let offer =
        offered.iter().find(|offer| offer.id == asked.package).ok_or_else(|| Fault::NoOffer(asked.package.clone()))?;
    let key = key_asked(asked)?;
    let tokens = crate::tokens::asked(site, asked.tokens.as_ref(), offer.sat, unix_now())?;
    // Nothing has been taken anywhere so far, so running out of time is
    // nothing lost.
    let checked = tokio::time::timeout_at(until, async {
        let look = mint.look(&token).await?;
        let Some(asked_change) = &asked.change else {
            let target = fits(site, desk, caller, offer, key.as_deref(), &look).await?;
            return Ok::<_, Fault>((look, target, None));
        };
        if !mint.gives_change() {
            return Err(Fault::Change(format!(
                "no change is given for tokens of {}, which does not prove its signatures (NUT-12)",
                mint.name
            )));
        }
        let keys = mint.change_now().ok_or_else(|| Fault::MintAway(mint.name.clone()))?;
        let target =
            fits_change(site, desk, caller, offer, key.as_deref(), &look, &keys, &asked_change.outputs).await?;
        Ok((look, target, Some((keys, asked_change.outputs.clone()))))
    });
    let (look, target, giving) = checked.await.map_err(|_| Fault::Again)??;
    let change = match &giving {
        Some((keys, outputs)) => Some(
            serde_json::to_string(&serde_json::json!({"keyset": keys.id, "outputs": outputs}))
                .map_err(|e| Fault::Bad(e.to_string()))?,
        ),
        None => None,
    };
    let place = desk.places.clone().try_acquire_owned().map_err(|_| Fault::Busy)?;
    let id = Store::order_id()?;
    let at_work = desk.enter(&id, caller).ok_or(Fault::Busy)?;
    if !desk.spend() {
        return Err(Fault::Busy);
    }
    let new = NewOrder {
        buyer: caller,
        mint: &mint.name,
        offer: &offer.id,
        bytes: offer.bytes,
        sat: offer.sat,
        term: offer.term,
        target: target.as_deref(),
        receipt: &look.receipt,
        value: look.value,
        inputs: &look.inputs,
        change: change.as_deref(),
    };
    // Under a room, it is sold only where it fits with all that is owed,
    // in the transaction that writes it down: two orders at once cannot
    // both take the last of it.
    let begun = match site.store.order_begin_with(&id, &new, &tokens, unix_now(), site.room()) {
        Err(Refused::NoRoom) => return Err(Fault::NoOffer(offer.id.clone())),
        begun => begun?,
    };
    if let Begun::Known(order) = begun {
        return known(site, caller, &order);
    }
    // On its own, so that it goes on whatever becomes of this request: a
    // token half taken is not left because a connection closed. The request
    // waits for it as long as its connection lives, and then says "not
    // yet".
    let task = match giving {
        Some((keys, outputs)) => tokio::spawn(take_giving_change(
            site.clone(),
            mint.clone(),
            id,
            text,
            offer.sat,
            (keys, outputs),
            at_work,
            place,
        )),
        None => tokio::spawn(take(site.clone(), mint.clone(), id, text, look.receipt, at_work, place)),
    };
    let wait = until.saturating_duration_since(Instant::now()).min(ANSWER_TIME);
    match tokio::time::timeout(wait, task).await {
        Ok(Ok(outcome)) => outcome,
        _ => Err(Fault::NotYet),
    }
}

// ---- what was left open -----------------------------------------------------

/// Decide the open orders that no request is working on: those a restart,
/// a lost answer or a slow mint left behind. How many are still open.
pub async fn round(site: &Site) -> usize {
    let Some(desk) = &site.desk else { return 0 };
    if let Err(e) = site.store.orders_forget_change(unix_now().saturating_sub(CHANGE_KEPT)) {
        eprintln!("fips-exit-payd: the change of old orders could not be forgotten: {e}");
    }
    let open = match site.store.orders_open() {
        Ok(open) => open,
        Err(e) => {
            eprintln!("fips-exit-payd: the open orders could not be read: {e}");
            return 0;
        }
    };
    let mut left = 0;
    for mint in &desk.wallets.mints {
        if mint.take_recounted() {
            let _turn = mint.turn.lock().await;
            own_found_again(site, mint).await;
        }
        if open.iter().any(|order| order.mint == mint.name) {
            let _turn = mint.turn.lock().await;
            left += decide(site, desk, mint, None).await.left;
        }
    }
    // An order at a mint that is not accepted any more waits for it.
    left + open.iter().filter(|order| desk.wallets.named(&order.mint).is_none()).count()
}

/// Let the wallet finish what it was interrupted in at `mint`, for
/// something that is not an order: a token it was making, or taking back.
/// What it asked the mint to sign for every open order is kept first, as
/// [`decide`] keeps it: the wallet does not know that any more once it has
/// put itself right, and an order is decided by it. Whether the wallet
/// finished. What the exchanges came to that were finished on the way, and
/// are written down, is added to `done`. The caller holds the mint's turn.
pub async fn finish(site: &Site, mint: &Mint, done: &mut Done) -> bool {
    let Ok(open) = site.store.orders_open() else { return false };
    for order in open.iter().filter(|order| order.mint == mint.name && order.outputs.is_none()) {
        let Ok(receipt) = <[u8; 32]>::try_from(order.receipt.as_slice()) else { continue };
        match mint.unfinished(&receipt).await {
            Ok(Some(wallet::Unfinished { outputs: Some(outputs) })) => {
                if site.store.order_keep_outputs(&order.id, &outputs).is_err() {
                    return false;
                }
            }
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    let exchanged = crate::payouts::finish_exchanges(site, mint).await;
    done.fee = done.fee.saturating_add(exchanged.fee);
    done.struck = done.struck.saturating_add(exchanged.struck);
    mint.put_right().await.is_ok()
}

/// What [`decide`] came to.
struct Decided {
    /// How many orders at the mint are still open.
    left: usize,
    /// What became of the order it was asked about in particular, if that
    /// is known now.
    mine: Option<Result<Bought, Fault>>,
}

/// The order of the request that asks [`decide`].
#[derive(Clone, Copy)]
struct Mine<'a> {
    id: &'a str,
    /// The mint has just said that it signed before what the wallet asked
    /// it to sign for this order: that is not this order's, then.
    stale: bool,
}

/// What an open order has come to.
enum Verdict {
    /// This much arrived.
    Paid(u64),
    /// The mint did not take the token for this wallet, and its proofs are
    /// spent: by someone else.
    SpentElsewhere,
    /// What the mint has signed of this order's outputs it signed before:
    /// the wallet's file is behind its seed's use.
    Stale,
    /// The token was not taken, and will not be now.
    NotTaken,
    /// The mint signed the swap of an order that gives change: these are
    /// its signatures, and what they are on.
    Changed(ChangeKeys, Vec<Own>, Vec<cdk::nuts::BlindSignature>),
    Open,
}

/// What an open order that gives change (`change`, as the store keeps it)
/// has come to. The exit's own outputs and the token decide it: the mint
/// says whether it signed those, which only this order's swap asked for,
/// and whether the token is spent. The buyer's outputs are asked about
/// only to give their signatures: what the mint signed of them before (a
/// wallet behind its counter) says nothing of this order. `old`: long
/// enough after it began that nothing of it is still on its way.
async fn change_verdict(mint: &Mint, order: &Order, change: &str, old: bool) -> Verdict {
    let Ok(change) = serde_json::from_str::<serde_json::Value>(change) else { return Verdict::Open };
    let keyset = change["keyset"].as_str().and_then(|id| id.parse().ok());
    let theirs = serde_json::from_value::<Vec<cdk::nuts::BlindedMessage>>(change["outputs"].clone());
    let (Some(keyset), Ok(theirs)) = (keyset, theirs) else { return Verdict::Open };
    let (Ok(keys), Ok(own)) = (mint.change_keys(Some(keyset)).await, mint.own_outputs(&order.id, keyset, order.sat))
    else {
        return Verdict::Open;
    };
    let messages: Vec<_> = own.iter().map(|own| own.message(keyset)).collect();
    let (Ok(signed), Ok(inputs)) = (mint.signed_each(&messages).await, mint.inputs(&order.inputs).await) else {
        return Verdict::Open;
    };
    if signed.iter().all(Option::is_none) {
        return match inputs {
            Inputs::Spent | Inputs::Partly => Verdict::SpentElsewhere,
            Inputs::Unspent if old => Verdict::NotTaken,
            Inputs::Unspent => Verdict::Open,
        };
    }
    // Signed, so the swap was taken, and with it the buyer's outputs: the
    // mint has their signatures too.
    match (signed.into_iter().collect::<Option<Vec<_>>>(), mint.signed_for(&theirs).await) {
        (Some(mut signatures), Ok(Some(theirs))) => {
            signatures.extend(theirs);
            Verdict::Changed(keys, own, signatures)
        }
        _ => Verdict::Open,
    }
}

/// Decide the open orders at `mint`, whose turn the caller holds: all that
/// no request is working on, and `mine`, the order of the request that
/// asks.
///
/// The one place where the wallet is let to finish what it began, and so
/// the one place that must keep, first, what the wallet asked the mint to
/// sign for every open order: once the wallet has put itself right it does
/// not know any more, and what it concludes is not what is gone by.
async fn decide(site: &Site, desk: &Desk, mint: &Mint, mine: Option<Mine<'_>>) -> Decided {
    let receipt = |order: &Order| <[u8; 32]>::try_from(order.receipt.as_slice()).ok();
    let is_mine = |order: &Order| mine.is_some_and(|mine| mine.id == order.id);
    let all = site.store.orders_open().unwrap_or_default();
    let all: Vec<&Order> = all.iter().filter(|order| order.mint == mint.name).collect();
    let mut open: Vec<Order> = all
        .iter()
        .filter(|order| is_mine(order) || !desk.is_at_work(&order.id))
        .map(|order| (*order).clone())
        .collect();
    let mut decided = Decided { left: all.len() - open.len(), mine: None };
    let mut unfinished = false;
    for order in &mut open {
        let Some(receipt) = receipt(order) else { continue };
        match mint.unfinished(&receipt).await {
            Ok(Some(found)) => {
                unfinished = true;
                if let (None, Some(outputs)) = (&order.outputs, found.outputs) {
                    if let Err(e) = site.store.order_keep_outputs(&order.id, &outputs) {
                        eprintln!(
                            "fips-exit-payd: order {}: what was asked of the mint could not be kept: {e}",
                            order.id
                        );
                        decided.left += open.len();
                        return decided;
                    }
                    order.outputs = Some(outputs);
                }
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("fips-exit-payd: {}: the wallet could not be read: {e}", mint.name);
                decided.left += open.len();
                return decided;
            }
        }
    }
    // Whether the wallet finished what it began, as far as the mint let
    // it. If it did not (the mint was slow, or away), a request of its own
    // may still be on its way, and nothing is given up in this round.
    let mut finished = true;
    if unfinished && let Err(e) = mint.put_right().await {
        eprintln!("fips-exit-payd: {}: the wallet could not finish what it began: {e}", mint.name);
        finished = false;
    }
    for order in &open {
        let Some(receipt) = receipt(order) else { continue };
        let Ok(still) = mint.unfinished(&receipt).await else {
            decided.left += 1;
            continue;
        };
        let old = unix_now().saturating_sub(order.created) >= desk.give_up.as_secs();
        let verdict = if let Some(change) = &order.change {
            change_verdict(mint, order, change, old).await
        } else {
            match &order.outputs {
                Some(_) if mine.is_some_and(|mine| mine.id == order.id && mine.stale) => Verdict::Stale,
                // The mint was asked to sign for it: the mint says whether it
                // did, and whether the token is spent. One exchange does both.
                Some(outputs) => match (mint.signed(outputs).await, mint.inputs(&order.inputs).await) {
                    (Ok(sat), Ok(Inputs::Spent)) if sat > 0 => Verdict::Paid(sat),
                    (Ok(sat), Ok(_)) if sat > 0 => Verdict::Stale,
                    (Ok(_), Ok(Inputs::Spent | Inputs::Partly)) => Verdict::SpentElsewhere,
                    // Neither, so far. Given up only when the wallet has
                    // nothing of it left to ask again, and long enough after it
                    // asked that nothing of it is still on its way.
                    (Ok(_), Ok(Inputs::Unspent)) if old && finished && still.is_none() => Verdict::NotTaken,
                    _ => Verdict::Open,
                },
                // It was not: the wallet either took the token without a hitch
                // and the order was not settled (its record says so), or never
                // came to ask.
                None if still.is_some() => Verdict::Open,
                None => match mint.recorded(&order.id).await {
                    Ok(Recorded::Received(sat, _)) => Verdict::Paid(sat),
                    Ok(_) => Verdict::NotTaken,
                    Err(_) => Verdict::Open,
                },
            }
        };
        // An order that came to nothing is forgotten, and with it what the
        // wallet could not give up by itself.
        let forget = |why: String| async move {
            eprintln!("fips-exit-payd: order {}: {why}: forgotten", order.id);
            if still.is_some()
                && let Err(e) = mint.forget(&receipt).await
            {
                eprintln!("fips-exit-payd: {}: the wallet could not give the token up: {e}", mint.name);
            }
            site.store.order_drop(&order.id).map_err(|e| Fault::Store(e.to_string()))
        };
        let outcome = match verdict {
            Verdict::Open => Err(Fault::NotYet),
            Verdict::SpentElsewhere => {
                let forgotten = forget("the token is spent, and not for this exit".into()).await;
                forgotten.and(Err(Fault::Refused("it is spent already".into())))
            }
            Verdict::NotTaken => forget(format!("{} did not take the token", mint.name)).await.and(Err(Fault::Again)),
            Verdict::Stale => {
                mint.suspect();
                forget("the mint signed what was asked of it before this order".into()).await.and(Err(Fault::Again))
            }
            Verdict::Changed(keys, own, signatures) => {
                changed(site, mint, &order.id, order.sat, &keys, &own, signatures).await
            }
            Verdict::Paid(sat) => {
                let settled = settle(site, mint, &order.id, sat);
                if settled.is_ok() && order.outputs.is_some() {
                    found_again(site, mint).await;
                }
                settled
            }
        };
        if matches!(outcome, Err(Fault::NotYet | Fault::Store(_))) {
            decided.left += 1;
        }
        if is_mine(order) {
            decided.mine = Some(outcome);
        }
    }
    decided
}

/// What the orders at `mint` that gave change paid, found again from the
/// seed: the exit's own outputs of each are made again, the mint gives its
/// signatures on them, and those it has not as spent go into the wallet
/// (`keep_own`). After the wallet's file was lost, or fell behind: the
/// seed's counter does not reach them. The caller holds the mint's turn.
pub async fn own_found_again(site: &Site, mint: &Mint) {
    let Ok(orders) = site.store.orders_paid_giving_change(&mint.name) else { return };
    let mut found = 0;
    for order in orders {
        let keyset = order
            .change
            .as_deref()
            .and_then(|change| serde_json::from_str::<serde_json::Value>(change).ok())
            .and_then(|change| change["keyset"].as_str().and_then(|id| id.parse().ok()));
        let Some(keyset) = keyset else { continue };
        let (Ok(keys), Ok(own)) =
            (mint.change_keys(Some(keyset)).await, mint.own_outputs(&order.id, keyset, order.sat))
        else {
            continue;
        };
        let messages: Vec<_> = own.iter().map(|own| own.message(keyset)).collect();
        let Ok(Some(signatures)) = mint.signed_for(&messages).await else { continue };
        let proofs: Result<Vec<_>, _> =
            own.iter().zip(&signatures).map(|(own, signed)| own.proof(signed, &keys)).collect();
        if let Ok(proofs) = proofs
            && mint.keep_own(proofs).await.is_ok()
        {
            found += 1;
        }
    }
    if found > 0 {
        eprintln!("fips-exit-payd: {}: what {found} orders that gave change paid was looked for again", mint.name);
    }
}

/// An order was settled on the mint's word, and not because the wallet took
/// what was paid without a hitch: if the wallet does not hold it, it is
/// found again from the seed. The caller holds the mint's turn.
pub async fn found_again(site: &Site, mint: &Mint) {
    // What it should hold: what was sold, less what left it since. What it
    // holds back in an exchange is not missing.
    let holds = match (mint.balance().await, mint.held_back().await) {
        (Ok((holds, _)), Ok(back)) => Ok(holds.saturating_add(back)),
        (Err(e), _) | (_, Err(e)) => Err(e),
    };
    let (sold, out) = (site.store.sold(&mint.name), site.store.paid_out(&mint.name));
    if let (Ok(holds), Ok(sold), Ok(out)) = (holds, sold, out)
        && holds.saturating_add(out) < sold
    {
        let found = mint.count_again().await.unwrap_or_else(|e| format!("not counted again: {e}"));
        own_found_again(site, mint).await;
        eprintln!(
            "fips-exit-payd: {}: the wallet held {holds} sat of {sold} sat sold, {out} sat having left it: {found}",
            mint.name
        );
        let _ = mint.balance().await;
    }
}

/// Look at the open orders for as long as the service runs: at its start,
/// when one is left open, and every [`AGAIN`] while there are any.
pub async fn keep(site: Arc<Site>) {
    let Some(desk) = site.desk.clone() else { return };
    loop {
        let left = round(&site).await;
        let wait = if left > 0 { AGAIN } else { Duration::from_secs(600) };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = desk.wake.notified() => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    }
}

// ---- answers ------------------------------------------------------------------

/// Does the caller hold the key of the package it bought or added to: was
/// it given one now, or did it ask with the one that opens it?
fn holds_key(site: &Site, asked: &Asked, bought: &Bought) -> Option<String> {
    if let Some(key) = &bought.settled.key {
        return Some(key.clone());
    }
    let key = key_asked(asked).ok().flatten()?;
    let opens = site.store.package_with_key(&key).ok().flatten()?;
    (opens.id == bought.settled.package.id).then_some(key)
}

pub fn json(status: StatusCode, value: &serde_json::Value) -> Response<Full<Bytes>> {
    answer(status, "application/json", serde_json::to_vec(value).unwrap_or_default())
}

pub fn page(status: StatusCode, title: &str, body: &str) -> Response<Full<Bytes>> {
    answer(status, "text/html; charset=utf-8", shell(title, body))
}

/// What was bought, for a person.
fn bought_words(bought: &Bought) -> String {
    let (settled, offer) = (&bought.settled, &bought.settled.offer);
    let fee =
        if settled.fee_sat > 0 { format!(" (its mint took {} sat more)", settled.fee_sat) } else { String::new() };
    let what = if settled.added {
        format!("{offer} was added to package {}", settled.package.id)
    } else {
        format!("{offer} is package {}", settled.package.id)
    };
    if bought.again {
        format!("This token paid before: {} sat arrived{fee}, and {what}.", settled.paid_sat)
    } else {
        format!("Paid: {} sat arrived{fee}, and {what}.", settled.paid_sat)
    }
}

/// A purchase asked as `kind`, by `caller`, answered by `until`.
pub async fn respond(
    site: &Arc<Site>,
    caller: Ipv6Addr,
    asked: &Asked,
    kind: Kind,
    until: Instant,
) -> Response<Full<Bytes>> {
    // Another way to pay than a token: an invoice is asked for, or an
    // address.
    if asked.method.as_deref().is_some_and(|method| method != crate::store::CASHU) {
        return crate::invoices::respond(site, caller, asked, kind, until).await;
    }
    let outcome = buy(site, caller, asked, until).await;
    match (kind, outcome) {
        (Kind::Json, Err(fault)) => refuse(Kind::Json, &fault),
        (Kind::Form, Err(fault)) => refuse(Kind::Form, &fault),
        (Kind::Json, Ok(bought)) => {
            let holds = holds_key(site, asked, &bought);
            let settled = &bought.settled;
            // Who is in a package is for whoever holds its key.
            let package = match &holds {
                Some(_) => serde_json::to_value(manage::view(site, &settled.package, caller)).unwrap_or_default(),
                None => serde_json::json!({ "id": settled.package.id }),
            };
            let mut said = serde_json::json!({
                "order": bought.order,
                "paid_sat": settled.paid_sat,
                "fee_sat": settled.fee_sat,
                "added": settled.added,
                "again": bought.again,
                "package": package,
            });
            if let Some(key) = &settled.key {
                said["key"] = serde_json::Value::String(key.clone());
            }
            if let Some(tokens) = crate::tokens::signed(site, &bought.order).await {
                said["tokens"] = tokens;
            }
            if let Some(change) = change_given(site, &bought.order) {
                said["change"] = change;
            }
            json(StatusCode::OK, &said)
        }
        (Kind::Form, Ok(bought)) => {
            let done = bought_words(&bought);
            let settled = &bought.settled;
            match (holds_key(site, asked, &bought), &settled.key) {
                // Added to a package whose key the buyer has: its page.
                (Some(key), None) => answer(
                    StatusCode::OK,
                    "text/html; charset=utf-8",
                    manage::page(site, &settled.package, &key, caller, &done),
                ),
                // A package of its own: its key, this once.
                (Some(key), Some(_)) => {
                    let until = match settled.package.until {
                        0 => String::new(),
                        until => format!(", until {}", date(until)),
                    };
                    let again = if bought.again {
                        "<p>The key it had before opens nothing any more: this is its key now.</p>\n"
                    } else {
                        ""
                    };
                    let body = format!(
                        "<p class=\"note\">{done}</p>\n<p>This device is in it: <strong>{left}</strong>{until}.</p>\n\
                         <h2>Its key</h2>\n<p><code>{key}</code></p>\n{again}<p>It is shown this once, and not kept \
                         here: keep it. Whoever has it sees who is in the package, takes devices out of it, and adds \
                         to it. Another device of yours is added by itself: give it the key, and open this exit's \
                         page on it.</p>\n<form method=\"post\" action=\"/package\"><input type=\"hidden\" \
                         name=\"key\" value=\"{key}\"><button>Manage it</button></form>\n<p><a href=\"/\">Back</a></p>\n",
                        done = escape(&done),
                        left = bytes_shown(settled.package.left()),
                        key = escape(&key),
                    );
                    page(StatusCode::OK, "Paid", &body)
                }
                (None, _) => {
                    let body = format!("<p class=\"note\">{}</p>\n<p><a href=\"/\">Back</a></p>\n", escape(&done));
                    page(StatusCode::OK, "Paid", &body)
                }
            }
        }
    }
}

/// The change of order `id`, as it is given: the buyer's outputs, as the
/// order was asked with them, and the mint's signatures on them (NUT-00,
/// with their DLEQ proofs), in the same order. None for an order that gives
/// none, or whose change is forgotten.
pub fn change_given(site: &Site, id: &str) -> Option<serde_json::Value> {
    let order = site.store.order(id).ok().flatten()?;
    let change: serde_json::Value = serde_json::from_str(order.change.as_deref()?).ok()?;
    let signatures: serde_json::Value = serde_json::from_str(order.change_signed.as_deref()?).ok()?;
    Some(serde_json::json!({"outputs": change["outputs"], "signatures": signatures}))
}

/// The keys each mint that gives change signs sat with, as it said when it
/// was last reached (every 15 minutes, and sooner while it fails): nothing
/// is asked of a mint for a request, which anyone on the mesh can send. As
/// this exit's wallet has them from the mint (docs/paying-offline.md, *When the mint's
/// keys changed*): for a buyer with no internet whose wallet saw other
/// keys, which the mint would refuse its change outputs of. By the mint's
/// address, as the terms name it: the keyset as the mint gives it (NUT-01),
/// `{"id", "unit", "keys", "input_fee_ppk", "final_expiry"?}`. A buyer
/// checks that they are the keys of that id (NUT-02: the id of version 2
/// is of the unit, the fee and the expiry too); that they are the mint's it
/// can check only with the mint.
pub fn mint_keys(site: &Site) -> Response<Full<Bytes>> {
    let mut all = serde_json::Map::new();
    if let Some(desk) = &site.desk {
        for mint in desk.wallets.mints.iter().filter(|mint| mint.ready() && mint.gives_change()) {
            if let Some(keys) = mint.change_now() {
                let by_amount: serde_json::Map<String, serde_json::Value> =
                    keys.keys.iter().map(|(amount, key)| (amount.to_string(), key.to_hex().into())).collect();
                let mut keyset = serde_json::json!({
                    "id": keys.id,
                    "unit": "sat",
                    "keys": by_amount,
                    "input_fee_ppk": keys.fee_ppk,
                });
                if let Some(expiry) = keys.final_expiry {
                    keyset["final_expiry"] = expiry.into();
                }
                all.insert(mint.name.clone(), keyset);
            }
        }
    }
    json(StatusCode::OK, &serde_json::Value::Object(all))
}

/// A purchase as JSON.
pub fn asked_json(body: &[u8]) -> Result<Asked, Fault> {
    if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Fault::Bad("not the request this is: a JSON object".into()));
    }
    serde_json::from_slice(body).map_err(|e| Fault::Bad(format!("not the request this is: {e}")))
}

/// A purchase as the page's form sends it.
pub fn asked_form(body: &[u8]) -> Asked {
    let fields = manage::form_fields(body);
    let field = |name: &str| fields.iter().find(|(key, _)| key == name).map(|(_, value)| value.trim().to_string());
    Asked {
        package: field("package").unwrap_or_default(),
        token: field("token").unwrap_or_default(),
        key: field("key").filter(|key| !key.is_empty()),
        method: field("method").filter(|method| !method.is_empty()),
        mint: field("mint").filter(|mint| !mint.is_empty()),
        // A browser cannot blind: no tokens by the form, and no change.
        tokens: None,
        change: None,
    }
}

/// A request that is not a purchase, said as `kind` is answered.
pub fn refuse(kind: Kind, fault: &Fault) -> Response<Full<Bytes>> {
    refuse_as(kind, fault, true)
}

/// The same, for a purchase that sent a token or (`with_token` false) one
/// that sent none.
pub fn refuse_as(kind: Kind, fault: &Fault, with_token: bool) -> Response<Full<Bytes>> {
    let said = fault.words(with_token);
    match kind {
        Kind::Json => json(fault.status(), &serde_json::json!({ "error": said, "code": fault.code() })),
        Kind::Form => page(
            fault.status(),
            match fault {
                Fault::NotYet => "Not known yet",
                Fault::NoOrder => "No such order",
                Fault::NotPaid | Fault::NoNewKey => "No key",
                _ => "Not bought",
            },
            &format!("<p class=\"note\">{}</p>\n<p><a href=\"/\">Back</a></p>\n", escape(&said)),
        ),
    }
}

/// A whole exit's payment side for a test: a mint, a way to it that can
/// lose things, a wallet, a daemon that says what an address is.
#[cfg(test)]
pub mod testing {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use fips_exit_test_mint::Proxy;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;
    use crate::config::{Config, settings};
    use crate::sync::Seats;
    use crate::terms::Exit;

    pub struct World {
        pub site: Arc<Site>,
        /// The mint as the exit names it: by way of `proxy`.
        pub mint: String,
        /// The mint itself: where a test says what becomes of its invoices.
        pub direct: String,
        pub proxy: Proxy,
        pub dir: PathBuf,
        /// What the daemon says an address is, when it is not `free v4`.
        pub seats: Arc<Mutex<HashMap<Ipv6Addr, String>>>,
        /// What becomes of the invoice the wallet is sent on to.
        pub fate: Arc<Mutex<fips_exit_test_mint::Fate>>,
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    static WORLDS: AtomicUsize = AtomicUsize::new(0);

    /// A daemon that answers `check`, and nothing else.
    async fn daemon(listener: tokio::net::UnixListener, seats: Arc<Mutex<HashMap<Ipv6Addr, String>>>) {
        while let Ok((stream, _)) = listener.accept().await {
            let seats = seats.clone();
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let answer = match line.split_whitespace().collect::<Vec<_>>()[..] {
                        ["check", address] => {
                            let seat =
                                address.parse().ok().and_then(|address| seats.lock().unwrap().get(&address).cloned());
                            format!("ok {}\n", seat.unwrap_or_else(|| "free v4".into()))
                        }
                        _ => "err command\n".into(),
                    };
                    if writer.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    }

    /// An exit that sells `small` (10 MB, 64 sat, a day) and `big` (1 GB,
    /// 1500 sat, 30 days) for tokens of a mint of its own, which takes
    /// `fee_ppk` for a proof; an open order is given up after `give_up`.
    pub async fn world(fee_ppk: u64, give_up: Duration) -> World {
        world_with(fee_ppk, give_up, 3600, "", "").await
    }

    /// The same, with invoices that end after `invoice_seconds`, and
    /// `more` packages on offer. An invoice that waits is looked at
    /// whenever a test says so, and given up as soon as it has ended.
    pub async fn world_with(
        fee_ppk: u64,
        give_up: Duration,
        invoice_seconds: u64,
        more: &str,
        settings_too: &str,
    ) -> World {
        let dir = std::env::temp_dir().join(format!(
            "fips-exit-payd-orders-{}-{}",
            std::process::id(),
            WORLDS.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mint =
            fips_exit_test_mint::start_with("127.0.0.1:0".parse().unwrap(), fee_ppk, invoice_seconds).await.unwrap();
        let proxy = fips_exit_test_mint::proxy(&mint).await.unwrap();
        let config = Config::from_settings(&settings(&format!(
            "ACCESS=paid\nPRICE_MSAT_PER_GB=2000000\nPACKAGES=\"small:10MB:64:1 big:1GB:1500:30{more}\"\nMINTS={}\n\
             {}",
            proxy.url,
            // A setting that names the exit's mint, which has no address
            // before it is started.
            settings_too.replace("@mint", &proxy.url)
        )))
        .unwrap()
        .unwrap();
        let exit = Exit {
            npub: "npub1exit".into(),
            address: "fd00::e".parse().unwrap(),
            name: String::new(),
            about: String::new(),
            country: None,
        };
        let control = dir.join("control.sock");
        let seats: Arc<Mutex<HashMap<Ipv6Addr, String>>> = Arc::default();
        tokio::spawn(daemon(tokio::net::UnixListener::bind(&control).unwrap(), seats.clone()));
        let wallets = Arc::new(Wallets::open(&dir, &config.mints).await.unwrap());
        wallets.set_cap(config.wallet_cap);
        for mint in &wallets.mints {
            mint.reach().await.unwrap();
        }
        let mut desk = Desk::new(wallets, Arc::new(crate::carrier::ControlSocket::new(control)));
        desk.give_up = give_up;
        // What is sent on to a Lightning address goes to an invoice of the
        // tests' own making, which meets the fate the test says: no host of
        // an address is asked. An offer is paid as it is, by the mint.
        let fate = Arc::new(Mutex::new(fips_exit_test_mint::Fate::Paid));
        let its_fate = fate.clone();
        if matches!(config.sweep_to, None | Some(crate::config::Payee::Address(_))) {
            desk.sweeping.source = crate::payouts::Source::Invoices(Box::new(move |sat| {
                fips_exit_test_mint::invoice(sat, *its_fate.lock().unwrap())
            }));
        }
        // More than a request waits (3 s) once the wallet library has made
        // its twenty at once.
        desk.sweeping.pay_time = Duration::from_secs(8);
        desk.invoices.at_once(0);
        let mut site = Site::new(config, exit, Arc::new(Store::in_memory()), Seats::default(), Arc::default());
        site.desk = Some(Arc::new(desk));
        World { site: Arc::new(site), mint: proxy.url.clone(), direct: mint, proxy, dir, seats, fate }
    }

    /// A carrier that serves for a while: the test daemon, with a room of
    /// the test's own, as a phone's carrier has.
    pub struct Roomy {
        inner: Arc<dyn Carrier>,
        pub room: Mutex<Option<crate::carrier::Room>>,
    }

    impl Carrier for Roomy {
        fn epoch(&self) -> crate::carrier::Answer<'_, String> {
            self.inner.epoch()
        }

        fn usage(&self) -> crate::carrier::Answer<'_, Vec<crate::carrier::Usage>> {
            self.inner.usage()
        }

        fn put<'a>(
            &'a self,
            account: crate::carrier::Account<'a>,
        ) -> crate::carrier::Answer<'a, Vec<(Ipv6Addr, String)>> {
            self.inner.put(account)
        }

        fn drop<'a>(&'a self, name: &'a str) -> crate::carrier::Answer<'a, ()> {
            Carrier::drop(&*self.inner, name)
        }

        fn check(&self, address: Ipv6Addr) -> crate::carrier::Answer<'_, crate::carrier::Seat> {
            self.inner.check(address)
        }

        fn room(&self) -> Option<crate::carrier::Room> {
            *self.room.lock().unwrap()
        }
    }

    impl World {
        /// The same exit, with its own wallet, carried by a carrier that has
        /// `room`, which the test may change.
        pub fn with_room(&self, room: crate::carrier::Room) -> (Arc<Site>, Arc<Roomy>) {
            self.with_room_as(&self.site.exit.npub, room)
        }

        /// The same, for the exit `npub`.
        pub fn with_room_as(&self, npub: &str, room: crate::carrier::Room) -> (Arc<Site>, Arc<Roomy>) {
            let roomy = Arc::new(Roomy { inner: self.carrier(), room: Mutex::new(Some(room)) });
            let wallets = self.site.desk.as_ref().unwrap().wallets.clone();
            let mut desk = Desk::new(wallets, roomy.clone());
            desk.invoices.at_once(0);
            let mut site = Site::new(
                self.site.config.clone(),
                Exit { npub: npub.to_string(), ..self.site.exit.clone() },
                self.site.store.clone(),
                Seats::default(),
                Arc::default(),
            );
            site.desk = Some(Arc::new(desk));
            (Arc::new(site), roomy)
        }

        /// The test daemon, at its socket, as the service talks to it.
        pub fn carrier(&self) -> Arc<dyn crate::carrier::Carrier> {
            Arc::new(crate::carrier::ControlSocket::new(self.dir.join("control.sock")))
        }

        /// A token of `sat` of the exit's mint, from a wallet of a buyer's.
        pub async fn token(&self, sat: u64) -> String {
            fips_exit_test_mint::new_token(&self.mint, sat, false).await.unwrap()
        }

        pub fn the_mint(&self) -> &Arc<Mint> {
            &self.site.desk.as_ref().unwrap().wallets.mints[0]
        }

        /// What the exit's wallet holds, in sat.
        pub async fn holds(&self) -> u64 {
            self.the_mint().balance().await.unwrap().0
        }

        pub async fn buy(&self, caller: &str, package: &str, token: &str, key: Option<&str>) -> Result<Bought, Fault> {
            let asked = Asked {
                package: package.into(),
                token: token.into(),
                key: key.map(str::to_string),
                ..Asked::default()
            };
            buy(&self.site, caller.parse().unwrap(), &asked, Instant::now() + Duration::from_secs(60)).await
        }

        /// Another wallet on this exit's seed, in a directory of its own
        /// with nothing but the seed: as when a second service is started
        /// with a copy of it, which is not to be done.
        pub async fn second_wallet(&self, name: &str) -> Wallets {
            let dir = self.dir.join(name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::copy(self.dir.join("seed"), dir.join("seed")).unwrap();
            let wallets = Wallets::open(&dir, std::slice::from_ref(&self.mint)).await.unwrap();
            wallets.mints[0].reach().await.unwrap();
            wallets
        }

        /// The same exit with `wallets` in place of its own: as after its
        /// wallet's file was lost, or with a second service on its seed.
        pub fn with_wallets(&self, wallets: Wallets) -> Arc<Site> {
            let mut desk = Desk::new(Arc::new(wallets), self.carrier());
            desk.invoices.at_once(0);
            let mut site = Site::new(
                self.site.config.clone(),
                self.site.exit.clone(),
                self.site.store.clone(),
                Seats::default(),
                Arc::default(),
            );
            site.desk = Some(Arc::new(desk));
            Arc::new(site)
        }

        /// The same exit, with its own wallet, that gives nobody an invoice
        /// which ends within `life` seconds.
        pub fn with_invoice_life(&self, life: u64) -> Arc<Site> {
            let wallets = self.site.desk.as_ref().unwrap().wallets.clone();
            let mut desk = Desk::new(wallets, self.carrier());
            desk.invoices.at_once(life);
            let mut site = Site::new(
                self.site.config.clone(),
                self.site.exit.clone(),
                self.site.store.clone(),
                Seats::default(),
                Arc::default(),
            );
            site.desk = Some(Arc::new(desk));
            Arc::new(site)
        }

        /// The same exit, with its own wallet, where an address is good for
        /// `seconds`.
        pub fn with_chain_life(&self, seconds: u64) -> Arc<Site> {
            self.with_waiting(|waiting| waiting.chain_life = seconds)
        }

        /// The same exit, with its own wallet, where the orders that wait
        /// are looked at as `set` says.
        pub fn with_waiting(&self, set: impl FnOnce(&mut crate::invoices::Waiting)) -> Arc<Site> {
            self.as_exit(&self.site.exit.npub, set)
        }

        /// The same exit again, under the name `npub`.
        pub fn as_exit(&self, npub: &str, set: impl FnOnce(&mut crate::invoices::Waiting)) -> Arc<Site> {
            let wallets = self.site.desk.as_ref().unwrap().wallets.clone();
            let mut desk = Desk::new(wallets, self.carrier());
            desk.invoices.at_once(0);
            set(&mut desk.invoices);
            let mut site = Site::new(
                self.site.config.clone(),
                Exit { npub: npub.to_string(), ..self.site.exit.clone() },
                self.site.store.clone(),
                Seats::default(),
                Arc::default(),
            );
            site.desk = Some(Arc::new(desk));
            Arc::new(site)
        }

        /// `sat` arrive at `address`, which the mint gave, and are
        /// confirmed.
        pub async fn deposit(&self, address: &str, sat: u64) {
            fips_exit_test_mint::deposit(&self.direct, address, sat).await.unwrap();
        }

        /// From now on the mint's invoices are paid when [`World::pay`]
        /// says so.
        pub async fn hold(&self) {
            fips_exit_test_mint::hold(&self.direct).await.unwrap();
        }

        /// Somebody pays the invoice `request`.
        pub async fn pay(&self, request: &str) {
            fips_exit_test_mint::pay(&self.direct, request).await.unwrap();
        }

        /// Is `token` still good: can a wallet of somebody's redeem it?
        pub async fn still_good(&self, token: &str) -> bool {
            let wallet = fips_exit_test_mint::wallet(&self.mint).await.unwrap();
            wallet.receive(token, cdk::wallet::ReceiveOptions::default()).await.is_ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;

    use super::testing::{World, world, world_with};
    use super::*;
    use crate::store::Standing;

    const BUYER: &str = "fd77::7";
    const OTHER: &str = "fd88::8";

    fn a(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    /// Under a carrier's room, what is sold ends by its end and fits in its
    /// bytes with all that is owed: only that is offered, a token alone
    /// pays, no channel is offered, an order that does not fit is refused
    /// as not offered with its token untouched, and a pause gives back no
    /// time past the room's end.
    #[tokio::test]
    async fn under_a_room_only_what_fits_is_sold() {
        let w = world_with(0, Duration::from_secs(60), 3600, " hour:10MB:20:1h three:10MB:40:3h", "").await;
        let now = unix_now();
        let room = crate::carrier::Room { until: now + 2 * 3600 + 600, bytes: 25_000_000 };
        let (site, roomy) = w.with_room(room);
        let ids = |site: &Site| site.offered(unix_now()).into_iter().map(|offer| offer.id).collect::<Vec<_>>();
        assert_eq!(ids(&w.site), ["small", "big", "hour", "three"], "no room, no bound");
        assert_eq!(ids(&site), ["hour"]);
        assert_eq!(site.methods(), [crate::store::CASHU]);
        #[cfg(feature = "channels")]
        assert_eq!(crate::channels::terms(&site), None);
        // And so says what the advert is made from.
        let advert = crate::admin::command(&site, "terms").await;
        let advert: serde_json::Value =
            serde_json::from_str(advert.lines().next().unwrap().strip_prefix("terms ").unwrap()).unwrap();
        assert_eq!(advert["methods"], serde_json::json!(["cashu"]));
        let advertised: Vec<&str> =
            advert["packages"].as_array().unwrap().iter().map(|offer| offer["id"].as_str().unwrap()).collect();
        assert_eq!(advertised, ["hour"], "what is offered now");
        let unbounded = crate::admin::command(&w.site, "terms").await;
        assert!(unbounded.contains(r#""bolt11""#), "no room: as before: {unbounded}");
        let asked = |package: &str, token: &str, key: Option<&str>| Asked {
            package: package.into(),
            token: token.into(),
            key: key.map(str::to_string),
            ..Asked::default()
        };
        let in_a_minute = || Instant::now() + Duration::from_secs(60);

        let first = buy(&site, a(BUYER), &asked("hour", &w.token(20).await, None), in_a_minute()).await.unwrap();
        let until = first.settled.package.until;
        assert!((now + 3600..=now + 3600 + 60).contains(&until), "{until}");
        assert_eq!(ids(&site), ["hour"], "10 MB owed, 10 MB more fit");
        buy(&site, a(OTHER), &asked("hour", &w.token(20).await, None), in_a_minute()).await.unwrap();
        assert_eq!(ids(&site), Vec::<String>::new(), "20 MB owed: 10 MB more do not fit");
        let token = w.token(20).await;
        let full = buy(&site, a("fd99::9"), &asked("hour", &token, None), in_a_minute()).await;
        assert_eq!(full.map(|_| ()), Err(Fault::NoOffer("hour".into())));
        assert_eq!(w.holds().await, 40, "the token untouched");

        // Added to: up to the room's end, and not past it.
        *roomy.room.lock().unwrap() = Some(crate::carrier::Room { bytes: 100_000_000, ..room });
        let key = first.settled.key.clone().unwrap();
        let more = buy(&site, a(BUYER), &asked("hour", &w.token(20).await, Some(&key)), in_a_minute()).await;
        assert_eq!(more.unwrap().settled.package.until, until + 3600);
        let topped = site.store.package(&first.settled.package.id).unwrap().unwrap();
        assert_eq!(ids(&site), ["hour"], "a new one fits");
        assert!(site.offered_to(unix_now(), Some(&topped)).is_empty(), "its page offers no hour more on it");
        let past = buy(&site, a(BUYER), &asked("hour", &w.token(20).await, Some(&key)), in_a_minute()).await;
        assert_eq!(past.map(|_| ()), Err(Fault::NoOffer("hour".into())), "an hour more would end past the room");

        // No invoice: it could be paid after the room's end.
        let invoice = Asked { method: Some(crate::store::BOLT11.into()), ..asked("hour", "", None) };
        let said = crate::invoices::order(&site, a(BUYER), &invoice, in_a_minute()).await;
        assert!(matches!(said, Err(Fault::NoInvoice(_))), "{said:?}");

        // A pause half an hour long gives back no time past the room's end.
        site.store.pause(unix_now() - 1800).unwrap();
        assert!(crate::admin::command(&site, "resume").await.starts_with("ok "));
        assert_eq!(site.store.package(&first.settled.package.id).unwrap().unwrap().until, room.until);
    }

    async fn body(response: Response<Full<Bytes>>) -> String {
        String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
    }

    async fn ask(
        w: &World,
        caller: &str,
        package: &str,
        token: &str,
        key: Option<&str>,
        kind: Kind,
    ) -> (StatusCode, String) {
        let asked =
            Asked { package: package.into(), token: token.into(), key: key.map(str::to_string), ..Asked::default() };
        let response = respond(&w.site, a(caller), &asked, kind, Instant::now() + Duration::from_secs(60)).await;
        (response.status(), body(response).await)
    }

    /// A purchase that sends blinded messages is answered with their
    /// blind signatures, which its buyer makes tokens of; sent again, with
    /// the same.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_purchase_is_given_its_tokens() {
        let w = world(0, GIVE_UP).await;
        let asking = crate::tokens::testing::asking(&w.site, 64).await;
        let token = w.token(64).await;
        let asked =
            Asked { package: "small".into(), token: token.clone(), tokens: Some(asking.tokens()), ..Asked::default() };
        let until = || Instant::now() + Duration::from_secs(60);
        let response = respond(&w.site, a(BUYER), &asked, Kind::Json, until()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let said: serde_json::Value = serde_json::from_str(&body(response).await).unwrap();
        // 64 sat: six tokens of 10 and four of 1.
        assert_eq!(asking.check(&said["tokens"]), 10);
        let again = respond(&w.site, a(BUYER), &asked, Kind::Json, until()).await;
        let again: serde_json::Value = serde_json::from_str(&body(again).await).unwrap();
        assert_eq!((&again["again"], &again["tokens"]), (&true.into(), &said["tokens"]));
        // Without tokens asked for, none are said.
        let plain = Asked { package: "small".into(), token: w.token(64).await, ..Asked::default() };
        let plain: serde_json::Value =
            serde_json::from_str(&body(respond(&w.site, a(OTHER), &plain, Kind::Json, until()).await).await).unwrap();
        assert!(plain.get("order").is_some() && plain.get("tokens").is_none(), "{plain}");
    }

    /// Messages that are not as the price is given, or not of the keys it
    /// is signed with now, are refused before anything is asked of the
    /// mint: the token is untouched.
    #[tokio::test(flavor = "multi_thread")]
    async fn tokens_not_as_they_are_given_are_refused_and_the_token_untouched() {
        let w = world(0, GIVE_UP).await;
        let asking = crate::tokens::testing::asking(&w.site, 64).await;
        let token = w.token(64).await;
        let refused = |tokens: AskedTokens| {
            let asked =
                Asked { package: "small".into(), token: token.clone(), tokens: Some(tokens), ..Asked::default() };
            let w = &w;
            async move {
                let response =
                    respond(&w.site, a(BUYER), &asked, Kind::Json, Instant::now() + Duration::from_secs(60)).await;
                let status = response.status();
                let said: serde_json::Value = serde_json::from_str(&body(response).await).unwrap();
                (status, said["code"].as_str().unwrap().to_string())
            }
        };
        let good = asking.tokens();
        let fewer = AskedTokens { blinded: good.blinded[1..].to_vec(), ..good.clone() };
        assert_eq!(refused(fewer).await, (StatusCode::BAD_REQUEST, "tokens".into()));
        let other = AskedTokens { keys: "ab".repeat(32), ..good.clone() };
        assert_eq!(refused(other).await, (StatusCode::CONFLICT, "token-keys".into()));
        let none = AskedTokens { keys: "none".into(), ..good.clone() };
        assert_eq!(refused(none).await, (StatusCode::CONFLICT, "token-keys".into()));
        let mut short = good.clone();
        short.blinded[3] = fips_exit_proto::tokens::base64(&[1; 255]);
        assert_eq!(refused(short).await, (StatusCode::BAD_REQUEST, "tokens".into()));
        let mut too_big = good.clone();
        too_big.blinded[0] = fips_exit_proto::tokens::base64(&[0xff; 256]);
        assert_eq!(refused(too_big).await, (StatusCode::BAD_REQUEST, "tokens".into()));
        let mut not_base64 = good.clone();
        not_base64.blinded[9] = "not base64".into();
        assert_eq!(refused(not_base64).await, (StatusCode::BAD_REQUEST, "tokens".into()));
        // Messages of the keys of 1 and of 10 sat in each other's places
        // fit either key as far as payd can tell: their tokens would not
        // check, which is the buyer's to find.
        assert!(w.still_good(&token).await);
        assert!(w.site.store.orders(10).unwrap().is_empty());
    }

    /// A request with a field nobody knows is refused, as before.
    #[test]
    fn tokens_with_a_field_nobody_knows_are_not_a_request() {
        let said = asked_json(br#"{"package":"small","token":"x","tokens":{"keys":"none","blinded":[],"more":1}}"#);
        assert!(matches!(said, Err(Fault::Bad(_))), "{said:?}");
        let said = asked_json(br#"{"package":"small","token":"x","tokens":{"keys":"k","blinded":["AA=="]}}"#).unwrap();
        assert_eq!(said.tokens, Some(AskedTokens { keys: "k".into(), blinded: vec!["AA==".into()] }));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_token_buys_a_package() {
        let w = world(0, GIVE_UP).await;
        assert_eq!(w.site.methods(), vec!["cashu", "bolt11", "onchain"], "the tests' mint gives invoices too");
        let token = w.token(64).await;
        let bought = w.buy(BUYER, "small", &format!("  cashu:{token}\n"), None).await.unwrap();
        let (settled, now) = (&bought.settled, unix_now());
        assert!(!bought.again && !settled.added);
        assert_eq!((settled.paid_sat, settled.fee_sat), (64, 0));
        let package = &settled.package;
        assert_eq!(
            (package.granted, package.members.clone(), package.label.as_str()),
            (10_000_000, vec![a(BUYER)], "bought: small")
        );
        assert!((now + 86_390..=now + 86_400).contains(&package.until), "a day from now");
        assert_eq!(package.standing(now), Standing::Live);
        // Its key opens it, and what was paid is in the wallet, once.
        let key = settled.key.clone().unwrap();
        assert_eq!(w.site.store.package_with_key(&key).unwrap().unwrap().id, package.id);
        assert_eq!(w.holds().await, 64);
        assert_eq!(w.site.store.sold(&w.mint).unwrap(), 64);
        let order = w.site.store.order(&bought.order).unwrap().unwrap();
        assert!(order.paid && order.package.as_deref() == Some(package.id.as_str()) && order.outputs.is_none());
        assert_eq!((order.buyer, order.offer.as_str(), order.sat, order.value), (a(BUYER), "small", 64, 64));
        assert!(!w.still_good(&token).await, "the token is the exit's now");
        // A little over the price is taken, and kept.
        let over = w.token(66).await;
        assert_eq!(w.buy(OTHER, "small", &over, None).await.unwrap().settled.paid_sat, 66);
        assert_eq!(w.holds().await, 130);
        // A buyer that was in a package is moved to the one it bought.
        let again = w.token(64).await;
        let moved = w.buy(BUYER, "small", &again, None).await.unwrap();
        assert_ne!(moved.settled.package.id, package.id);
        assert_eq!(w.site.store.package_of(a(BUYER)).unwrap().unwrap().id, moved.settled.package.id);
    }

    /// A package of a term in seconds: it lasts that long, its order says
    /// its term in seconds, and one added to another adds it from its end.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_package_of_hours_lasts_hours() {
        let w = world_with(0, GIVE_UP, 3600, " hour:10MB:64:1h", "").await;
        let bought = w.buy(BUYER, "hour", &w.token(64).await, None).await.unwrap();
        let (package, now) = (&bought.settled.package, unix_now());
        assert!((now + 3590..=now + 3600).contains(&package.until), "an hour from now: {}", package.until - now);
        let order = w.site.store.order(&bought.order).unwrap().unwrap();
        assert_eq!(order.term, fips_exit_proto::Term::Seconds(3600));
        let view = crate::invoices::view(&w.site, &order);
        assert_eq!((view["seconds"].as_u64(), view.get("days")), (Some(3600), None), "{view}");
        // Another hour, with its key: from its end.
        let key = bought.settled.key.clone().unwrap();
        let more = w.buy(BUYER, "hour", &w.token(64).await, Some(&key)).await.unwrap();
        assert_eq!(more.settled.package.until, package.until + 3600);
    }

    /// A paused exit sells nothing, and says so as a client from before
    /// knows: the token untouched. Resumed, it sells again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_paused_exit_sells_nothing() {
        let w = world(0, GIVE_UP).await;
        let bought = w.buy(BUYER, "small", &w.token(64).await, None).await.unwrap();
        let key = bought.settled.key.clone().unwrap();
        assert!(!w.site.methods().is_empty());
        w.site.store.pause(unix_now()).unwrap();
        assert!(w.site.methods().is_empty(), "no way of paying is said");
        let token = w.token(64).await;
        for key in [None, Some(key.as_str())] {
            let refused = w.buy(OTHER, "small", &token, key).await.unwrap_err();
            assert_eq!(refused, Fault::Paused);
            assert_eq!((refused.status(), refused.code()), (StatusCode::SERVICE_UNAVAILABLE, "exit-down"));
            assert!(refused.words(true).contains("paused"), "{}", refused.words(true));
        }
        assert!(w.still_good(&token).await, "its sender has it");
        assert_eq!(w.holds().await, 64);
        let package = w.site.store.package(&bought.settled.package.id).unwrap().unwrap();
        assert_eq!(package.standing(unix_now()), Standing::Paused);
        // As a client asks: paused, with no way of paying, and its package
        // paused, not over.
        let asked = |path: &str| {
            let request = hyper::Request::get(path).header("host", w.site.hosts[0].as_str()).body(()).unwrap();
            let response = crate::http::respond(&w.site, BUYER.parse().unwrap(), &request, b"");
            async move { response.into_body().collect().await.unwrap().to_bytes() }
        };
        let terms: serde_json::Value = serde_json::from_slice(&asked("/v1/terms").await).unwrap();
        assert_eq!((&terms["paused"], &terms["methods"]), (&serde_json::json!(true), &serde_json::json!([])));
        assert_eq!(terms["you"]["package"]["standing"], "paused", "{terms}");
        let page = String::from_utf8(asked("/").await.to_vec()).unwrap();
        assert!(page.contains("this exit is paused") && !page.contains("<textarea"), "{page}");
        assert!(
            page.contains("so far. The exit is paused: nobody is carried") && !page.contains("taken back"),
            "{page}"
        );
        w.site.store.resume(unix_now()).unwrap();
        let terms: serde_json::Value = serde_json::from_slice(&asked("/v1/terms").await).unwrap();
        assert!(terms.get("paused").is_none(), "not said where it is not");
        assert_eq!(terms["you"]["package"]["standing"], "live");
        w.buy(OTHER, "small", &w.token(64).await, None).await.unwrap();
        assert_eq!(w.holds().await, 128);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_same_token_again_is_the_same_purchase() {
        let w = world(0, GIVE_UP).await;
        let token = w.token(64).await;
        let first = w.buy(BUYER, "small", &token, None).await.unwrap();
        let first_key = first.settled.key.clone().unwrap();
        // Its buyer, again (the answer may not have arrived): the same
        // package, and a new key for it. Whatever is asked for this time.
        let again = w.buy(BUYER, "no such package", &token, Some("not a key")).await.unwrap();
        assert!(again.again);
        assert_eq!(again.settled.offer, "small", "what was bought, not what is asked now");
        assert_eq!(
            (again.order.as_str(), &again.settled.package.id),
            (first.order.as_str(), &first.settled.package.id)
        );
        assert_eq!((again.settled.paid_sat, again.settled.package.granted), (64, 10_000_000), "nothing was added");
        let new_key = again.settled.key.clone().unwrap();
        assert_ne!(new_key, first_key);
        assert_eq!(w.site.store.package_with_key(&first_key).unwrap(), None, "the key before opens nothing");
        assert_eq!(w.site.store.package_with_key(&new_key).unwrap().unwrap().id, first.settled.package.id);
        // Anyone else is told that it is used, and nothing of whose it is.
        assert_eq!(w.buy(OTHER, "small", &token, None).await, Err(Fault::Used));
        assert_eq!((w.holds().await, w.site.store.sold(&w.mint).unwrap()), (64, 64), "paid once");
        assert_eq!(w.site.store.orders(10).unwrap().len(), 1);
        // A package the operator took back gets no new key.
        w.site.store.revoke(&first.settled.package.id).unwrap();
        assert_eq!(w.buy(BUYER, "small", &token, None).await.unwrap().settled.key, None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_token_that_does_not_fit_is_not_touched() {
        let w = world(0, GIVE_UP).await;
        let (little, much) = (w.token(63).await, w.token(71).await);
        assert_eq!(w.buy(BUYER, "small", &little, None).await, Err(Fault::TooLittle { value: 63, fee: 0, price: 64 }));
        assert_eq!(w.buy(BUYER, "small", &much, None).await, Err(Fault::TooMuch { net: 71, price: 64 }));
        assert_eq!(w.buy(BUYER, "none", &little, None).await, Err(Fault::NoOffer("none".into())));
        for not_one in ["", "   ", "hello", "cashuBnotbase64!", "cashuAeyJ9", &"cashuB".repeat(5000)] {
            let refused = w.buy(BUYER, "small", not_one, None).await;
            assert!(matches!(refused, Err(Fault::Token(_))), "{not_one:.20}: {refused:?}");
        }
        // Of a mint this exit does not accept: that mint is not asked.
        let elsewhere = fips_exit_test_mint::start("127.0.0.1:0".parse().unwrap(), 0).await.unwrap();
        let foreign = fips_exit_test_mint::new_token(&elsewhere, 64, false).await.unwrap();
        assert_eq!(w.buy(BUYER, "small", &foreign, None).await, Err(Fault::WrongMint(elsewhere.clone())));
        // Nothing was written down, nothing arrived, and each is as good as
        // it was.
        assert!(w.site.store.orders(10).unwrap().is_empty());
        assert_eq!(w.holds().await, 0);
        assert!(w.still_good(&little).await && w.still_good(&much).await);
        let theirs = fips_exit_test_mint::wallet(&elsewhere).await.unwrap();
        assert!(theirs.receive(&foreign, cdk::wallet::ReceiveOptions::default()).await.is_ok());
        for fault in
            [Fault::TooLittle { value: 63, fee: 0, price: 64 }, Fault::WrongMint(elsewhere), Fault::Busy, Fault::Listed]
        {
            assert!(fault.said().contains("The token was not touched."), "{fault:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_mints_fee_is_the_buyers() {
        // A tenth of a sat for every proof redeemed, rounded up.
        let w = world(100, GIVE_UP).await;
        let bare = w.token(64).await;
        let Err(Fault::TooLittle { value: 64, fee, price: 64 }) = w.buy(BUYER, "small", &bare, None).await else {
            panic!("a token of the bare price was taken, though its mint takes a fee")
        };
        assert!(fee >= 1);
        assert!(w.still_good(&bare).await);
        // With the fee on top (how much depends on how many proofs the
        // token is made of): what arrives is the price, or a little more.
        let mut bought = None;
        for over in 1..=6 {
            match w.buy(BUYER, "small", &w.token(64 + over).await, None).await {
                Err(Fault::TooLittle { .. }) => continue,
                other => {
                    bought = Some((64 + over, other.unwrap()));
                    break;
                }
            }
        }
        let (value, bought) = bought.expect("no token of 65 to 70 sat was worth 64 after the fee");
        let settled = &bought.settled;
        assert!(settled.fee_sat >= 1 && settled.paid_sat >= 64);
        assert_eq!(settled.paid_sat + settled.fee_sat, value, "what arrived and the fee are what the token was");
        assert_eq!(w.holds().await, settled.paid_sat);
        assert_eq!(w.site.store.order(&bought.order).unwrap().unwrap().value, value);
    }

    /// The mint says the token is spent. The wallet library does not take
    /// that as final (its own request may have spent it); the mint, asked
    /// what it signed for this wallet, says nothing, and so it is: refused
    /// at once, with nothing left behind in the wallet.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_spent_token_buys_nothing() {
        let w = world(0, GIVE_UP).await;
        let token = w.token(64).await;
        assert!(w.still_good(&token).await, "redeemed by someone else, here");
        let refused = w.buy(BUYER, "small", &token, None).await;
        assert_eq!(refused, Err(Fault::Refused("it is spent already".into())));
        assert!(w.site.store.orders(10).unwrap().is_empty() && w.site.store.packages().unwrap().is_empty());
        assert_eq!(w.the_mint().balance().await.unwrap(), (0, 0), "nothing held, nothing under way");
        // And again, as often as it is sent.
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::Refused("it is spent already".into())));
        assert_eq!(round(&w.site).await, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn what_is_bought_with_a_key_is_added_to_its_package() {
        let w = world(0, GIVE_UP).await;
        let now = unix_now();
        let (id, key) = w.site.store.grant(1000, 2, &[a("fd99::1")], "given", now).unwrap();
        let token = w.token(64).await;
        let bought = w.buy(BUYER, "small", &token, Some(&key.to_uppercase())).await.unwrap();
        assert!(bought.settled.added && bought.settled.key.is_none());
        let package = &bought.settled.package;
        assert_eq!((package.id.as_str(), package.granted), (id.as_str(), 10_001_000));
        assert!((now + 3 * 86_400 - 5..=now + 3 * 86_400 + 5).contains(&package.until), "a day more");
        assert_eq!(package.members, vec![a("fd99::1")], "who paid is not put in by paying");
        // The same again is that addition again, and adds nothing.
        let again = w.buy(BUYER, "small", &token, Some(&key)).await.unwrap();
        assert!(again.again && again.settled.added);
        assert_eq!(again.settled.package.granted, 10_001_000);
        // No such key, or a package taken back: not touched.
        let (next, other) = (w.token(64).await, "0".repeat(64));
        assert_eq!(w.buy(BUYER, "small", &next, Some(&other)).await, Err(Fault::NoKey));
        assert_eq!(w.buy(BUYER, "small", &next, Some("not a key")).await, Err(Fault::NoKey));
        w.site.store.revoke(&id).unwrap();
        assert_eq!(w.buy(BUYER, "small", &next, Some(&key)).await, Err(Fault::TakenBack));
        assert!(w.still_good(&next).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn who_cannot_be_served_is_not_sold_to() {
        let w = world(0, GIVE_UP).await;
        let token = w.token(64).await;
        w.seats.lock().unwrap().insert(a(BUYER), "static".into());
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::Listed));
        w.seats.lock().unwrap().insert(a(BUYER), "free no4".into());
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::NoIpv4));
        w.seats.lock().unwrap().insert(a(BUYER), "member p0123456789abcdef no4".into());
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::NoIpv4));
        // What it adds to a package of someone's is another matter: that
        // package's members are carried, not who pays.
        let (_, key) = w.site.store.grant(1000, 0, &[a("fd99::1")], "", unix_now()).unwrap();
        let other = w.token(64).await;
        assert!(w.buy(BUYER, "small", &other, Some(&key)).await.unwrap().settled.added);
        // And with the exit not running, nothing is sold at all.
        std::fs::remove_file(w.dir.join("control.sock")).unwrap();
        assert_eq!(w.buy(OTHER, "small", &token, None).await, Err(Fault::ExitDown));
        assert_eq!(w.site.store.orders(10).unwrap().len(), 1);
        assert!(w.still_good(&token).await);
    }

    /// The mint took the token and its answer never arrived. The mint is
    /// asked what it signed for this wallet, and the order is paid: within
    /// the same request, when the mint can be asked.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_answer_of_the_mints_that_was_lost_is_found_again() {
        let w = world(0, GIVE_UP).await;
        let token = w.token(64).await;
        w.proxy.lose_swap_answers();
        let bought = w.buy(BUYER, "small", &token, None).await.unwrap();
        assert!(!bought.again && bought.settled.key.is_some());
        assert_eq!((bought.settled.paid_sat, bought.settled.package.granted), (64, 10_000_000));
        assert_eq!((w.the_mint().balance().await.unwrap(), w.site.store.sold(&w.mint).unwrap()), ((64, 0), 64));
        assert!(w.site.store.orders_open().unwrap().is_empty());
    }

    /// The same, and the mint cannot be asked afterwards. The order stays
    /// open, and its buyer is told so; nothing is granted on a guess. When
    /// the mint is back it says what it signed, and the order is paid.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_order_stays_open_while_the_mint_cannot_be_asked() {
        let w = world(0, GIVE_UP).await;
        let token = w.token(64).await;
        w.proxy.lose_a_swap_answer_and_go_away();
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::NotYet));
        let open = w.site.store.orders_open().unwrap();
        assert_eq!(open.len(), 1);
        assert!(open[0].outputs.is_some(), "what the mint was asked to sign is kept");
        assert!(w.site.store.packages().unwrap().is_empty());
        // Asked again meanwhile: not yet, for its buyer; used, for another.
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::NotYet));
        assert_eq!(w.buy(OTHER, "small", &token, None).await, Err(Fault::Used));
        assert_eq!(round(&w.site).await, 1);
        w.proxy.pass();
        assert_eq!(round(&w.site).await, 0);
        let order = w.site.store.order(&open[0].id).unwrap().unwrap();
        assert!(order.paid && order.paid_sat == 64 && order.outputs.is_none());
        let package = w.site.store.package_of(a(BUYER)).unwrap().unwrap();
        assert_eq!((package.granted, order.package.as_deref()), (10_000_000, Some(package.id.as_str())));
        assert_eq!((w.the_mint().balance().await.unwrap(), w.site.store.sold(&w.mint).unwrap()), ((64, 0), 64));
        // And the buyer, asking again, gets the key the lost answer had.
        let again = w.buy(BUYER, "small", &token, None).await.unwrap();
        assert!(again.again && again.settled.key.is_some());
        assert_eq!(round(&w.site).await, 0, "and it is not paid twice");
        assert_eq!(w.site.store.sold(&w.mint).unwrap(), 64);
    }

    /// The mint was away when the token was taken to it. The wallet takes
    /// it there again when the mint is back, and what the mint then takes
    /// is paid. Nothing is given up meanwhile, however old the order: the
    /// wallet's own request may be on its way.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_token_that_did_not_reach_the_mint_is_taken_there_again() {
        let w = world(0, Duration::ZERO).await;
        let (token, another) = (w.token(64).await, w.token(64).await);
        w.proxy.go_away();
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::NotYet));
        assert_eq!(round(&w.site).await, 1);
        assert_eq!(round(&w.site).await, 1);
        assert!(w.site.store.packages().unwrap().is_empty());
        // Its buyer, asking meanwhile, is told that it is not known yet:
        // not that nothing is sold, though the mint is away.
        assert!(w.the_mint().reach().await.is_err() && w.site.methods().is_empty());
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::NotYet));
        assert_eq!(w.buy(OTHER, "small", &another, None).await, Err(Fault::MintAway(w.mint.clone())));
        w.proxy.pass();
        assert_eq!(round(&w.site).await, 0);
        assert_eq!(w.site.store.package_of(a(BUYER)).unwrap().unwrap().granted, 10_000_000);
        assert_eq!(w.the_mint().balance().await.unwrap(), (64, 0));
    }

    /// The mint answers, but not to the swap, and the token is not spent.
    /// The wallet gives it up; the exit asks for a while whether the mint
    /// signed after all, and then forgets the order: the token is its
    /// sender's, as good as it was.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_token_the_mint_did_not_take_is_its_senders() {
        let w = world(0, Duration::ZERO).await;
        let token = w.token(64).await;
        w.proxy.refuse_swaps();
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::Again));
        assert!(Fault::Again.said().contains("The token was not touched."));
        assert!(w.site.store.orders(10).unwrap().is_empty());
        assert_eq!(w.the_mint().balance().await.unwrap(), (0, 0));
        w.proxy.pass();
        assert_eq!(w.buy(BUYER, "small", &token, None).await.unwrap().settled.paid_sat, 64);
        // While the exit still waits, the order is open, and is not begun
        // a second time.
        let w = world(0, GIVE_UP).await;
        let token = w.token(64).await;
        w.proxy.refuse_swaps();
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::NotYet));
        w.proxy.pass();
        assert_eq!(round(&w.site).await, 1);
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::NotYet));
        assert_eq!(w.site.store.orders(10).unwrap().len(), 1);
    }

    /// A token its sender spent elsewhere, taken to the mint, whose answer
    /// ("spent") is lost. All the wallet can find is that the proofs are
    /// spent, which they would also be had the mint taken them for it, and
    /// it cannot finish. The exit asks the mint what it signed for this
    /// wallet, which is nothing: someone else spent it. Nothing is granted,
    /// and the wallet is left holding nothing of it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_token_spent_elsewhere_buys_nothing_though_the_answer_was_lost() {
        let w = world(0, GIVE_UP).await;
        let token = w.token(64).await;
        assert!(w.still_good(&token).await, "its sender redeems it, here");
        w.proxy.lose_swap_answers();
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::Refused("it is spent already".into())));
        assert!(w.site.store.orders(10).unwrap().is_empty(), "forgotten");
        assert!(w.site.store.packages().unwrap().is_empty(), "nothing was granted");
        assert_eq!((w.the_mint().balance().await.unwrap(), w.site.store.sold(&w.mint).unwrap()), ((0, 0), 0));
        // The same, with the mint away after it answered: open until the
        // mint can be asked, and then that.
        w.proxy.pass();
        let token = w.token(64).await;
        assert!(w.still_good(&token).await);
        w.proxy.lose_a_swap_answer_and_go_away();
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::NotYet));
        let order = w.site.store.orders_open().unwrap().remove(0);
        assert_eq!(round(&w.site).await, 1);
        w.proxy.pass();
        assert_eq!(round(&w.site).await, 0);
        assert_eq!(w.site.store.order(&order.id).unwrap(), None);
        assert!(w.site.store.packages().unwrap().is_empty());
        assert_eq!(w.the_mint().balance().await.unwrap(), (0, 0));
        assert_eq!(w.the_mint().recorded(&order.id).await, Ok(Recorded::No));
    }

    /// A wallet whose file is behind what its seed was used for asks the
    /// mint to sign what the mint signed before. The mint refuses, and what
    /// it signed then is not a payment now: nothing is granted, the token
    /// is as good as it was, and nothing is sold until the wallet has
    /// counted again. Here it is behind because a second wallet uses its
    /// seed, which is not to be done.
    #[tokio::test(flavor = "multi_thread")]
    async fn what_the_mint_signed_before_is_not_a_payment() {
        for answer_lost in [false, true] {
            let w = world(0, GIVE_UP).await;
            let second = w.second_wallet("second").await;
            let (_, theirs) = wallet::parse(&w.token(64).await).unwrap();
            assert_eq!(second.mints[0].receive(&theirs, "theirs").await.unwrap(), 64);
            // The exit's wallet would now ask for what the mint signed for
            // the second one.
            let token = w.token(64).await;
            if answer_lost {
                w.proxy.lose_swap_answers();
            }
            assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::Again), "answer lost: {answer_lost}");
            w.proxy.pass();
            assert!(w.site.store.orders(10).unwrap().is_empty() && w.site.store.packages().unwrap().is_empty());
            assert_eq!(w.site.store.sold(&w.mint).unwrap(), 0);
            assert!(!w.the_mint().ready(), "nothing is sold at a mint the wallet is behind at");
            assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::MintAway(w.mint.clone())));
            // Counted again, it knows of what its seed has, and sells.
            w.the_mint().reach().await.unwrap();
            assert_eq!(w.the_mint().balance().await.unwrap(), (64, 0), "what the second wallet took, found");
            assert_eq!(w.buy(BUYER, "small", &token, None).await.unwrap().settled.paid_sat, 64);
            assert_eq!(w.the_mint().balance().await.unwrap(), (128, 0));
        }
    }

    /// What a service that died left behind: a token that arrived in the
    /// wallet and was not yet settled is; an order nothing came of is
    /// forgotten.
    #[tokio::test(flavor = "multi_thread")]
    async fn what_a_restart_left_open_is_decided() {
        let w = world(0, GIVE_UP).await;
        let (store, mint) = (&w.site.store, w.the_mint());
        let begin = |id: &str, receipt: &[u8; 32]| {
            let new = NewOrder {
                buyer: a(BUYER),
                mint: &w.mint,
                offer: "small",
                bytes: 10_000_000,
                sat: 64,
                term: fips_exit_proto::Term::Days(1),
                target: None,
                receipt,
                value: 64,
                inputs: "[]",
                change: None,
            };
            store.order_begin(id, &new, unix_now()).unwrap()
        };
        // Arrived, and the service died before it settled.
        let token = w.token(64).await;
        let (parsed, text) = wallet::parse(&token).unwrap();
        let look = mint.look(&parsed).await.unwrap();
        assert_eq!(begin("o000000000000000a", &look.receipt), Begun::New("o000000000000000a".into()));
        assert_eq!(mint.receive(&text, "o000000000000000a").await.unwrap(), 64);
        // Begun, and the service died before the wallet did anything.
        assert_eq!(begin("o000000000000000b", &[7; 32]), Begun::New("o000000000000000b".into()));
        assert_eq!(round(&w.site).await, 0);
        let paid = store.order("o000000000000000a").unwrap().unwrap();
        assert!(paid.paid && paid.paid_sat == 64);
        assert_eq!(store.package_of(a(BUYER)).unwrap().unwrap().id, paid.package.unwrap());
        assert_eq!(store.order("o000000000000000b").unwrap(), None);
        assert_eq!(store.sold(&w.mint).unwrap(), 64);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_so_much_is_asked_of_a_mint() {
        let w = world(0, GIVE_UP).await;
        let desk = w.site.desk.clone().unwrap();
        // One order at a time for an address.
        let first = desk.enter("o1", a(BUYER)).unwrap();
        assert!(desk.enter("o2", a(BUYER)).is_none());
        assert!(desk.is_at_work("o1") && !desk.is_at_work("o2"));
        let other = desk.enter("o3", a(OTHER)).unwrap();
        drop((first, other));
        assert!(!desk.is_at_work("o1") && desk.enter("o2", a(BUYER)).is_some());
        // And a budget of tokens for everyone together.
        assert!((0..BURST as usize).all(|_| desk.spend()));
        assert!(!desk.spend());
        let token = w.token(64).await;
        assert_eq!(w.buy(BUYER, "small", &token, None).await, Err(Fault::Busy));
        // And a connection that has no time left for an answer asks for
        // nothing.
        let asked = Asked { package: "small".into(), token: token.clone(), ..Asked::default() };
        assert_eq!(buy(&w.site, a(BUYER), &asked, Instant::now()).await, Err(Fault::Again));
        assert!(w.site.store.orders(10).unwrap().is_empty());
        assert!(w.still_good(&token).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_purchase_is_answered_as_it_was_asked() {
        let w = world(0, GIVE_UP).await;
        // As JSON: the package as its key holder sees it, and its key.
        let token = w.token(64).await;
        let (status, said) = ask(&w, BUYER, "small", &token, None, Kind::Json).await;
        let said: serde_json::Value = serde_json::from_str(&said).unwrap();
        assert_eq!(status, StatusCode::OK, "{said}");
        let key = said["key"].as_str().unwrap().to_string();
        assert_eq!(key.len(), 64);
        assert_eq!(
            (&said["paid_sat"], &said["fee_sat"], &said["added"], &said["again"]),
            (&64.into(), &0.into(), &false.into(), &false.into())
        );
        assert_eq!(said["package"]["members"], serde_json::json!([{"address": BUYER, "name": BUYER}]));
        assert_eq!((&said["package"]["you"], &said["package"]["bytes_left"]), (&true.into(), &10_000_000.into()));
        // What went wrong, with a word for a program.
        let (status, said) = ask(&w, OTHER, "small", &token, None, Kind::Json).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&said).unwrap()["code"], "used");
        let (status, said) = ask(&w, OTHER, "big", &w.token(64).await, None, Kind::Json).await;
        assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
        assert!(said.contains("\"code\":\"too-little\"") && said.contains("The token was not touched."), "{said}");
        // Added with a key that is not the package's any more (the buyer
        // has since got a new one): what was paid is said, not who is in it.
        let added = w.token(64).await;
        let (status, _) = ask(&w, OTHER, "small", &added, Some(&key), Kind::Json).await;
        assert_eq!(status, StatusCode::OK);
        let new_key = w.buy(BUYER, "small", &token, None).await.unwrap().settled.key.unwrap();
        let (status, said) = ask(&w, OTHER, "small", &added, Some(&key), Kind::Json).await;
        let said: serde_json::Value = serde_json::from_str(&said).unwrap();
        assert_eq!((status, &said["again"]), (StatusCode::OK, &true.into()));
        assert_eq!(said["package"], serde_json::json!({ "id": said["package"]["id"] }), "{said}");
        assert!(said.get("key").is_none());
        // As a form: a page with the key, once; and the package's page when
        // it was added to with its key.
        let token = w.token(64).await;
        let (status, page) = ask(&w, "fd66::6", "small", &token, None, Kind::Form).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            page.contains("<h1>Paid</h1>") && page.contains("Paid: 64 sat arrived, and small is package p"),
            "{page}"
        );
        assert!(page.contains("<h2>Its key</h2>") && page.contains("<button>Manage it</button>"));
        assert!(page.contains("<strong>10 MB</strong>, until "));
        let (status, page) = ask(&w, "fd66::6", "small", &w.token(64).await, Some(&new_key), Kind::Form).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            page.contains("<h1>Package <code>p")
                && page.contains("Paid: 64 sat arrived, and small was added to package p"),
            "{page}"
        );
        assert!(page.contains("<h2>Add to this package</h2>"), "and more can be added there");
        let (status, page) = ask(&w, "fd66::6", "big", &token, None, Kind::Form).await;
        assert_eq!(status, StatusCode::OK);
        assert!(page.contains("This token paid before: 64 sat arrived, and small is package p"), "{page}");
        assert!(page.contains("The key it had before opens nothing any more"));
        let (status, page) = ask(&w, "fd66::6", "small", "nonsense", None, Kind::Form).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(page.contains("<h1>Not bought</h1>") && page.contains("That is not a Cashu token"), "{page}");
        // And the page offers it while it can be paid for.
        let front = crate::terms::page(&crate::terms::terms(
            &w.site.config,
            &w.site.config.packages,
            &w.site.exit,
            a(OTHER),
            None,
            w.site.methods(),
        ));
        assert!(front.contains("<h2>Buy a package</h2>"));
    }

    /// The whole way: a request on a socket, a token, a package, and the
    /// daemon told at once.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_purchase_over_a_socket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let w = world(0, GIVE_UP).await;
        let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(crate::http::serve(listener, w.site.clone(), crate::http::Limits::default(), |_| true));
        let told = w.site.changed.clone();
        let body = serde_json::json!({ "package": "small", "token": w.token(64).await }).to_string();
        let request = format!(
            "POST /v1/orders HTTP/1.1\r\nHost: npub1exit.fips:5170\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = tokio::net::TcpStream::connect(at).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        tokio::time::timeout(Duration::from_secs(30), stream.read_to_string(&mut answer)).await.unwrap().unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        assert!(
            answer.to_ascii_lowercase().contains("cache-control: no-store"),
            "a key is not kept by anyone on the way"
        );
        let said: serde_json::Value = serde_json::from_str(answer.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        // The caller is the address the connection came from.
        assert_eq!(said["package"]["members"][0]["address"], "::1");
        assert_eq!(said["key"].as_str().unwrap().len(), 64);
        tokio::time::timeout(Duration::from_secs(5), told.notified()).await.expect("the daemon is told at once");
        // A form from the page, with a key: added to that package.
        let key = said["key"].as_str().unwrap();
        let form = format!("package=small&key={key}&token={}", w.token(64).await);
        let request = format!(
            "POST /buy HTTP/1.1\r\nHost: npub1exit.fips:5170\r\nContent-Type: application/x-www-form-urlencoded\r\n\
             Origin: http://npub1exit.fips:5170\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        );
        let mut stream = tokio::net::TcpStream::connect(at).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        tokio::time::timeout(Duration::from_secs(30), stream.read_to_string(&mut answer)).await.unwrap().unwrap();
        assert!(
            answer.starts_with("HTTP/1.1 200 OK\r\n") && answer.contains("small was added to package p"),
            "{answer}"
        );
        assert_eq!(w.site.store.package_of("::1".parse().unwrap()).unwrap().unwrap().granted, 20_000_000);
    }

    /// The seed is words in a file of the service's own; the wallet's file
    /// can be lost, and what it held is found again at the mint.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_seed_finds_again_what_the_wallet_held() {
        use std::os::unix::fs::PermissionsExt;
        let w = world(0, GIVE_UP).await;
        w.buy(BUYER, "small", &w.token(64).await, None).await.unwrap();
        let seed = std::fs::read_to_string(w.dir.join("seed")).unwrap();
        assert_eq!(seed.split_whitespace().count(), 24);
        assert_eq!(std::fs::metadata(w.dir.join("seed")).unwrap().permissions().mode() & 0o777, 0o600);
        // Another directory, with the seed and nothing else.
        let dir = w.dir.join("moved");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("seed"), &seed).unwrap();
        let notes = || {
            std::fs::read_dir(&dir)
                .unwrap()
                .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("recount-"))
                .count()
        };
        let wallets = Wallets::open(&dir, std::slice::from_ref(&w.mint)).await.unwrap();
        assert_eq!(wallets.mints[0].balance().await.unwrap(), (0, 0));
        assert_eq!(notes(), 1, "that it is to be counted again is written down");
        // The service stops before it reached the mint, and starts again:
        // the wallet's file is there now, and it is still to be counted.
        drop(wallets);
        let wallets = Wallets::open(&dir, std::slice::from_ref(&w.mint)).await.unwrap();
        assert_eq!((wallets.mints[0].balance().await.unwrap(), notes()), ((0, 0), 1));
        wallets.mints[0].reach().await.unwrap();
        assert_eq!(wallets.mints[0].balance().await.unwrap(), (64, 0), "counted again from the seed");
        assert_eq!(notes(), 0);
        assert_eq!(std::fs::read_to_string(dir.join("seed")).unwrap(), seed, "and the seed is as it was");
        // A seed that is not one is not replaced: what it holds would be gone.
        std::fs::write(dir.join("seed"), "not a seed").unwrap();
        let refused = Wallets::open(&dir, std::slice::from_ref(&w.mint)).await.err().unwrap();
        assert!(refused.contains("it is not replaced"), "{refused}");
        assert_eq!(std::fs::read_to_string(dir.join("seed")).unwrap(), "not a seed");
        // And a wallet's file without its seed is not given another.
        std::fs::remove_file(dir.join("seed")).unwrap();
        let refused = Wallets::open(&dir, std::slice::from_ref(&w.mint)).await.err().unwrap();
        assert!(refused.contains("seed is missing"), "{refused}");
        assert!(!dir.join("seed").exists());
    }

    /// What a wallet made too far on to be counted from its seed at once is
    /// looked for after that, a little at a time, and on from there after a
    /// stop.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_seed_finds_what_is_further_on_too() {
        let w = world(0, GIVE_UP).await;
        for skipped in [150, 400] {
            w.site.desk.as_ref().unwrap().wallets.mints[0].skip_outputs(skipped).await;
            w.buy(BUYER, "small", &w.token(64).await, None).await.unwrap();
        }
        let dir = w.dir.join("moved");
        std::fs::create_dir(&dir).unwrap();
        std::fs::copy(w.dir.join("seed"), dir.join("seed")).unwrap();
        let kept = || {
            let mut files = std::fs::read_dir(&dir).unwrap().map(|file| file.unwrap());
            let file = files.find(|file| file.file_name().to_string_lossy().starts_with("further-"))?;
            Some(std::fs::read_to_string(file.path()).unwrap())
        };
        let wallets = Wallets::open(&dir, std::slice::from_ref(&w.mint)).await.unwrap();
        wallets.mints[0].reach().await.unwrap();
        assert_eq!(wallets.mints[0].balance().await.unwrap(), (64, 0));
        let first = kept().expect("that there may be more is written down");
        drop(wallets);
        // Where that cannot be read, it is counted again.
        let mut files = std::fs::read_dir(&dir).unwrap().map(|file| file.unwrap().path());
        let file = files.find(|file| file.to_string_lossy().contains("further-")).unwrap();
        std::fs::write(&file, "[[").unwrap();
        let wallets = Wallets::open(&dir, std::slice::from_ref(&w.mint)).await.unwrap();
        wallets.mints[0].reach().await.unwrap();
        assert_eq!(kept().as_ref(), Some(&first));
        drop(wallets);
        let wallets = Wallets::open(&dir, std::slice::from_ref(&w.mint)).await.unwrap();
        let mint = &wallets.mints[0];
        assert!(!mint.to_look_further().await, "not before it is reached");
        mint.reach().await.unwrap();
        // The service does so once a minute: the library lets it ask twenty
        // times in one.
        tokio::time::sleep(Duration::from_secs(3)).await;
        {
            let _turn = mint.turn.lock().await;
            mint.glance_further().await;
        }
        assert_eq!(mint.balance().await.unwrap(), (128, 0));
        assert_ne!(kept(), Some(first), "how far it came is written down");
    }

    /// A wallet's file that is older than its seed's use (an old copy put
    /// back) is found to be behind when the mint is reached, and counts
    /// again before anything is sold.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_wallet_behind_its_seed_counts_again_before_it_sells() {
        let w = world(0, GIVE_UP).await;
        w.buy(BUYER, "small", &w.token(64).await, None).await.unwrap();
        // The seed, and a wallet's file that knows of nothing.
        let dir = w.dir.join("old");
        std::fs::create_dir(&dir).unwrap();
        std::fs::copy(w.dir.join("seed"), dir.join("seed")).unwrap();
        std::fs::write(dir.join("wallet.db"), b"").unwrap();
        let wallets = Wallets::open(&dir, std::slice::from_ref(&w.mint)).await.unwrap();
        assert!(!wallets.ready());
        assert_eq!(wallets.mints[0].balance().await.unwrap(), (0, 0));
        wallets.mints[0].reach().await.unwrap();
        assert_eq!(wallets.mints[0].balance().await.unwrap(), (64, 0));
    }

    /// A mint that is not reached: nothing is offered, and a token of it is
    /// not touched.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_mint_that_is_away_sells_nothing() {
        let w = world(0, GIVE_UP).await;
        let token = w.token(64).await;
        let dir = w.dir.join("away");
        std::fs::create_dir(&dir).unwrap();
        // Nobody listens there.
        let nowhere = "http://127.0.0.1:9".to_string();
        let wallets = Arc::new(Wallets::open(&dir, &[nowhere.clone(), w.mint.clone()]).await.unwrap());
        assert!(wallets.mints[0].reach().await.is_err());
        assert!(!wallets.ready());
        // Never reached: what it sells for is not known, and is not said.
        assert!(!wallets.mints[0].known() && !wallets.mints[1].known());
        let (parsed, _) = wallet::parse(&token).unwrap();
        let named = wallets.mint_of(&parsed).expect("an accepted mint, reached or not");
        assert!(!named.ready(), "not reached yet");
        wallets.mints[1].reach().await.unwrap();
        assert!(wallets.ready() && named.ready());
        assert!(wallets.mints[1].known() && !wallets.mints[0].known());
        // A start after that: the one reached is known before it is reached
        // again, the other still is not.
        drop(wallets);
        let again = Wallets::open(&dir, &[nowhere.clone(), w.mint.clone()]).await.unwrap();
        assert!(again.mints[1].known() && !again.mints[1].ready() && !again.mints[0].known());
        drop(again);
        // Reached last, longer ago than a mint is spoken of: no more.
        let file = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.file_name().unwrap().to_str().unwrap().starts_with("reached-"))
            .expect("when it was reached is written down");
        let long_ago = crate::sync::unix_now() - wallet::KNOWN_FOR - 60;
        std::fs::write(&file, format!("{long_ago}\n")).unwrap();
        let later = Wallets::open(&dir, &[nowhere.clone(), w.mint.clone()]).await.unwrap();
        assert!(!later.mints[1].known());
        drop(later);
        assert!(Wallets::open(&dir, &[w.mint.clone(), format!("{}/", w.mint)]).await.is_err(), "the same mint twice");
    }

    // ---- change --------------------------------------------------------------

    /// What a buyer's wallet makes for its change: blinded messages of
    /// `amounts` in `keys`, and what unblinds each.
    fn change_outputs(
        keys: &ChangeKeys,
        amounts: &[u64],
    ) -> (Vec<cdk::nuts::BlindedMessage>, Vec<(String, cdk::nuts::SecretKey)>) {
        let mut outputs = Vec::new();
        let mut secrets = Vec::new();
        for amount in amounts {
            let secret = cdk::secret::Secret::generate().to_string();
            let (blinded, blinding) = cdk::dhke::blind_message(secret.as_bytes(), None).unwrap();
            outputs.push(cdk::nuts::BlindedMessage::new(cdk::Amount::from(*amount), keys.id, blinded));
            secrets.push((secret, blinding));
        }
        (outputs, secrets)
    }

    /// The buyer unblinds its change, as given in an answer, checking each
    /// signature's proof, and redeems it at the mint itself: what it was
    /// worth.
    async fn redeem_change(
        w: &World,
        keys: &ChangeKeys,
        secrets: &[(String, cdk::nuts::SecretKey)],
        given: &serde_json::Value,
    ) -> u64 {
        let signatures: Vec<cdk::nuts::BlindSignature> = serde_json::from_value(given["signatures"].clone()).unwrap();
        assert_eq!(signatures.len(), secrets.len());
        let proofs: Vec<cdk::nuts::Proof> = signatures
            .iter()
            .zip(secrets)
            .map(|(signature, (secret, blinding))| {
                let amount = u64::from(signature.amount);
                let key = keys.keys[&amount];
                let (blinded, _) = cdk::dhke::blind_message(secret.as_bytes(), Some(blinding.clone())).unwrap();
                signature.verify_dleq(key, blinded).expect("the mint proves that its key signed it");
                let c = cdk::dhke::unblind_message(&signature.c, blinding, &key).unwrap();
                cdk::nuts::Proof::new(
                    signature.amount,
                    signature.keyset_id,
                    cdk::secret::Secret::new(secret.clone()),
                    c,
                )
            })
            .collect();
        let buyer = fips_exit_test_mint::wallet(&w.direct).await.unwrap();
        buyer.receive_proofs(proofs, cdk::wallet::ReceiveOptions::default(), None, None).await.unwrap().to_u64()
    }

    impl World {
        async fn buy_giving_change(
            &self,
            package: &str,
            token: &str,
            outputs: Vec<cdk::nuts::BlindedMessage>,
        ) -> Result<Bought, Fault> {
            let asked = Asked {
                package: package.into(),
                token: token.into(),
                change: Some(AskedChange { outputs }),
                ..Asked::default()
            };
            buy(&self.site, BUYER.parse().unwrap(), &asked, Instant::now() + Duration::from_secs(60)).await
        }

        /// What the mint takes for redeeming `token`.
        async fn fee_of(&self, token: &str) -> u64 {
            let (token, _) = wallet::parse(token).unwrap();
            self.the_mint().look(&token).await.unwrap().fee
        }
    }

    /// A token worth more than the price, with outputs for the rest: the
    /// exit keeps the price, and the buyer gets the rest back, which it
    /// unblinds and redeems itself. With and without a fee, which the buyer
    /// pays as it does now.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_token_worth_more_is_taken_and_the_rest_given_back() {
        for fee_ppk in [0, 100] {
            let w = world(fee_ppk, GIVE_UP).await;
            let token = w.token(500).await;
            let fee = w.fee_of(&token).await;
            let keys = w.the_mint().change_keys(None).await.unwrap();
            let change = 500 - fee - 64;
            let (outputs, secrets) = change_outputs(&keys, &split(change));
            let bought = w.buy_giving_change("small", &token, outputs).await.unwrap();
            assert_eq!((bought.settled.paid_sat, bought.settled.fee_sat), (64, fee));
            assert_eq!(w.holds().await, 64, "the exit has the price, and nothing more");
            assert!(w.site.store.orders_open().unwrap().is_empty());
            let given = change_given(&w.site, &bought.order).expect("the change is given");
            let redeemed = redeem_change(&w, &keys, &secrets, &given).await;
            let swapped_fee = if fee_ppk == 0 { 0 } else { (secrets.len() as u64 * fee_ppk).div_ceil(1000) };
            assert_eq!(redeemed, change - swapped_fee, "worth the change, less the buyer's own swap's fee");
            // The same token again is answered as the first time: the same
            // change, of the same outputs.
            let again = w.buy_giving_change("small", &token, Vec::new()).await.unwrap();
            assert!(again.again);
            assert_eq!(change_given(&w.site, &again.order), Some(given.clone()));
        }
    }

    fn split(total: u64) -> Vec<u64> {
        crate::wallet::split_for_tests(total)
    }

    /// Change that is not as the exit gives it is refused, and the token is
    /// not touched: not the rest, not of the keyset the mint signs with,
    /// too many outputs, one twice, or a token worth too much.
    #[tokio::test(flavor = "multi_thread")]
    async fn change_that_is_not_right_is_refused_untouched() {
        let w = world(0, GIVE_UP).await;
        let token = w.token(500).await;
        let keys = w.the_mint().change_keys(None).await.unwrap();
        let refused = |outcome: Result<Bought, Fault>| match outcome {
            Err(Fault::Change(why)) => why,
            other => panic!("not refused for its change: {other:?}"),
        };
        let (short, _) = change_outputs(&keys, &split(400));
        assert!(refused(w.buy_giving_change("small", &token, short).await).contains("add up to 400 sat"));
        let mut other = keys.clone();
        other.id = "00ffffffffffffff".parse().unwrap();
        let (elsewhere, _) = change_outputs(&other, &split(436));
        assert!(refused(w.buy_giving_change("small", &token, elsewhere).await).contains("keyset"));
        let (mut twice, _) = change_outputs(&keys, &[4, 4]);
        twice[1] = twice[0].clone();
        let (rest, _) = change_outputs(&keys, &split(428));
        twice.extend(rest);
        assert!(refused(w.buy_giving_change("small", &token, twice).await).contains("twice"));
        let (many, _) = change_outputs(&keys, &[1; 65]);
        assert!(refused(w.buy_giving_change("small", &token, many).await).contains("at most 64"));
        let (three, _) = change_outputs(&keys, &[3]);
        assert!(refused(w.buy_giving_change("small", &token, three).await).contains("no amount"));
        let big = w.token(641).await;
        let (rest, _) = change_outputs(&keys, &split(577));
        assert!(refused(w.buy_giving_change("small", &big, rest).await).contains("10 times"));
        assert!(w.site.store.orders(10).unwrap().is_empty(), "no order was begun");
        assert!(w.still_good(&token).await && w.still_good(&big).await, "both are untouched");
    }

    /// The mint's answer to the swap is lost: the mint is asked whether it
    /// signed the exit's outputs and whether the token is spent, and the
    /// change is given from what it signed. While the mint is away the
    /// order stays open, and then it is the same.
    #[tokio::test(flavor = "multi_thread")]
    async fn change_whose_answer_was_lost_is_found_again() {
        let w = world(0, GIVE_UP).await;
        let token = w.token(500).await;
        let keys = w.the_mint().change_keys(None).await.unwrap();
        let (outputs, secrets) = change_outputs(&keys, &split(436));
        w.proxy.lose_swap_answers();
        let bought = w.buy_giving_change("small", &token, outputs.clone()).await.unwrap();
        assert_eq!(bought.settled.paid_sat, 64);
        let given = change_given(&w.site, &bought.order).unwrap();
        assert_eq!(redeem_change(&w, &keys, &secrets, &given).await, 436);
        assert_eq!(w.holds().await, 64);
        // Lost, and the mint away when it is asked.
        w.proxy.pass();
        let token = w.token(500).await;
        let (outputs, secrets) = change_outputs(&keys, &split(436));
        w.proxy.lose_a_swap_answer_and_go_away();
        assert_eq!(w.buy_giving_change("small", &token, outputs).await, Err(Fault::NotYet));
        assert_eq!(w.buy_giving_change("small", &token, Vec::new()).await, Err(Fault::NotYet));
        w.proxy.pass();
        assert_eq!(round(&w.site).await, 0);
        let again = w.buy_giving_change("small", &token, Vec::new()).await.unwrap();
        assert!(again.again && again.settled.paid_sat == 64);
        let given = change_given(&w.site, &again.order).unwrap();
        assert_eq!(redeem_change(&w, &keys, &secrets, &given).await, 436);
        assert_eq!(w.holds().await, 128);
    }

    /// A swap the mint did not take, and a token spent elsewhere: nothing
    /// is granted, the order is forgotten, nothing is given.
    #[tokio::test(flavor = "multi_thread")]
    async fn change_of_a_token_not_taken_is_nothing() {
        let w = world(0, Duration::ZERO).await;
        let keys = w.the_mint().change_keys(None).await.unwrap();
        let token = w.token(500).await;
        w.proxy.refuse_swaps();
        let (outputs, _) = change_outputs(&keys, &split(436));
        assert_eq!(w.buy_giving_change("small", &token, outputs).await, Err(Fault::Again));
        assert!(w.site.store.orders(10).unwrap().is_empty());
        w.proxy.pass();
        let token = w.token(500).await;
        assert!(w.still_good(&token).await, "its sender redeems it, here");
        let (outputs, _) = change_outputs(&keys, &split(436));
        assert!(matches!(w.buy_giving_change("small", &token, outputs).await, Err(Fault::Refused(_))));
        assert!(w.site.store.orders(10).unwrap().is_empty());
        assert!(w.site.store.packages().unwrap().is_empty());
        assert_eq!(w.holds().await, 0);
    }

    /// The change is given for a week after the order was paid, on the
    /// order's page too, and then forgotten. The terms say that change is
    /// given.
    #[tokio::test(flavor = "multi_thread")]
    async fn change_is_given_for_a_week() {
        let w = world(0, GIVE_UP).await;
        let keys = w.the_mint().change_keys(None).await.unwrap();
        let token = w.token(500).await;
        let (outputs, _) = change_outputs(&keys, &split(436));
        let bought = w.buy_giving_change("small", &token, outputs).await.unwrap();
        let order = w.site.store.order(&bought.order).unwrap().unwrap();
        assert!(crate::invoices::view(&w.site, &order).get("change").is_some());
        assert_eq!(w.site.store.orders_forget_change(unix_now()).unwrap(), 0, "not a week old");
        assert_eq!(w.site.store.orders_forget_change(unix_now() + CHANGE_KEPT + 1).unwrap(), 1);
        assert_eq!(change_given(&w.site, &bought.order), None);
        let order = w.site.store.order(&bought.order).unwrap().unwrap();
        assert!(order.paid && crate::invoices::view(&w.site, &order).get("change").is_none());
        let terms = crate::terms::terms(
            &w.site.config,
            &w.site.config.packages,
            &w.site.exit,
            BUYER.parse().unwrap(),
            None,
            vec![crate::store::CASHU.to_string()],
        );
        assert_eq!(serde_json::to_value(&terms).unwrap()["change"], true);
        let packages = &w.site.config.packages;
        let terms =
            crate::terms::terms(&w.site.config, packages, &w.site.exit, BUYER.parse().unwrap(), None, Vec::new());
        assert!(serde_json::to_value(&terms).unwrap().get("change").is_none());
    }

    /// Outputs the mint signed before, sent again with another token (a
    /// wallet behind its counter): the mint refuses the swap, the exit's
    /// own outputs are not signed and the token is not spent, so the order
    /// is forgotten and the token is its sender's, not left open.
    #[tokio::test(flavor = "multi_thread")]
    async fn change_the_mint_signed_before_is_refused_and_the_token_left() {
        let w = world(0, Duration::ZERO).await;
        let keys = w.the_mint().change_keys(None).await.unwrap();
        let (outputs, _) = change_outputs(&keys, &split(436));
        w.buy_giving_change("small", &w.token(500).await, outputs.clone()).await.unwrap();
        let token = w.token(500).await;
        assert!(matches!(w.buy_giving_change("small", &token, outputs).await, Err(Fault::Refused(_))));
        assert!(w.site.store.orders_open().unwrap().is_empty(), "not left open");
        assert!(w.still_good(&token).await, "its sender has it");
        assert_eq!(w.holds().await, 64);
    }

    /// What orders that gave change paid is found again from the seed
    /// after the wallet's file was lost, once and not twice; and long after
    /// their change was forgotten.
    #[tokio::test(flavor = "multi_thread")]
    async fn what_change_orders_paid_is_found_again_from_the_seed() {
        let w = world(0, GIVE_UP).await;
        let keys = w.the_mint().change_keys(None).await.unwrap();
        for _ in 0..2 {
            let (outputs, _) = change_outputs(&keys, &split(436));
            w.buy_giving_change("small", &w.token(500).await, outputs).await.unwrap();
        }
        w.site.store.orders_forget_change(unix_now() + CHANGE_KEPT + 1).unwrap();
        // Nothing more is found where it is there already.
        own_found_again(&w.site, w.the_mint()).await;
        assert_eq!(w.holds().await, 128);
        let lost = w.with_wallets(w.second_wallet("lost").await);
        let mint = lost.desk.as_ref().unwrap().wallets.mints[0].clone();
        assert_eq!(mint.balance().await.unwrap().0, 0);
        own_found_again(&lost, &mint).await;
        own_found_again(&lost, &mint).await;
        assert_eq!(mint.balance().await.unwrap().0, 128);
    }

    /// At a mint that does not prove its signatures, no change is given:
    /// the buyer could not check it.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_change_where_the_mint_proves_nothing() {
        let w = world(0, GIVE_UP).await;
        let keys = w.the_mint().change_keys(None).await.unwrap();
        w.the_mint().set_gives_change(false);
        let token = w.token(500).await;
        let (outputs, _) = change_outputs(&keys, &split(436));
        match w.buy_giving_change("small", &token, outputs).await {
            Err(Fault::Change(why)) => assert!(why.contains("NUT-12")),
            other => panic!("{other:?}"),
        }
        assert!(w.still_good(&token).await);
    }

    /// The keys of the mints that give change, as a buyer checks them: they
    /// are the keys of their id, and the ones the mint signs change with.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_mints_keys_are_given_for_change() {
        let w = world(0, GIVE_UP).await;
        let answer = mint_keys(&w.site);
        assert_eq!(answer.status(), StatusCode::OK);
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        let all: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let given = &all[&w.mint];
        let keys = w.the_mint().change_keys(None).await.unwrap();
        assert_eq!(given["id"], keys.id.to_string());
        assert_eq!((given["unit"].as_str(), given["input_fee_ppk"].as_u64()), (Some("sat"), Some(0)));
        let keyset: cdk::nuts::KeySet = serde_json::from_value(given.clone()).unwrap();
        keyset.verify_id().expect("the keys are of their id");
        assert_eq!(keyset.id, keys.id);
        // Answered from what was kept when the mint was reached: nothing is
        // asked of the mint for a request, which is answered while it is away.
        w.proxy.go_away();
        let body = mint_keys(&w.site).into_body().collect().await.unwrap().to_bytes();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap(), all);
        w.proxy.pass();
        // None for a mint that gives no change.
        w.the_mint().set_gives_change(false);
        let body = mint_keys(&w.site).into_body().collect().await.unwrap().to_bytes();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap(), serde_json::json!({}));
    }
}
