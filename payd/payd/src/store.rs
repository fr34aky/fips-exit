//! What the service keeps: packages, and the fips addresses that share
//! them. SQLite, in the service's own state directory.
//!
//! A package is an account in the exit's daemon: its id is the account's
//! name, and what the daemon has counted is folded in here, so that a
//! restart of either side loses nothing but the last seconds. A package
//! has a key, given once when it is made and kept here only as its hash:
//! whoever holds it manages the package.
//!
//! And what was paid: an order for each token that was taken to a mint,
//! and a credit for each payment that arrived, which can exist once. An
//! order becomes a package in one place, [`Store::order_settle`].

use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::Mutex;

use fips_exit_proto::Term;

use crate::carrier::{Room, SALE_MARGIN};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

/// The schema, by version. Each step is applied once, in order.
const SCHEMA: &[&str] = &[
    "
    CREATE TABLE packages (
        -- The account's name in the daemon: 'p' and 16 hex digits.
        id TEXT PRIMARY KEY,
        -- SHA-256 of the package's key; the key itself is not kept.
        key_hash BLOB NOT NULL UNIQUE,
        label TEXT NOT NULL DEFAULT '',
        granted INTEGER NOT NULL,
        used_in INTEGER NOT NULL DEFAULT 0,
        used_out INTEGER NOT NULL DEFAULT 0,
        -- Unix seconds, or 0 for no end.
        until INTEGER NOT NULL DEFAULT 0,
        created INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
    );
    -- An address is in one package at a time.
    CREATE TABLE members (
        address TEXT PRIMARY KEY,
        package TEXT NOT NULL REFERENCES packages(id) ON DELETE CASCADE
    );
    CREATE INDEX members_by_package ON members(package);
",
    "
    -- The npub an address was named by, when it was: an address is the
    -- hash of its npub, so the npub is a fact about the address, and is
    -- what a person knows a node by.
    CREATE TABLE names (
        address TEXT PRIMARY KEY,
        npub TEXT NOT NULL
    );
",
    "
    -- A payment being taken, or taken: one for a token. One that came to
    -- nothing is not kept.
    CREATE TABLE orders (
        -- 'o' and 16 hex digits.
        id TEXT PRIMARY KEY,
        created INTEGER NOT NULL,
        -- The address that asked, and is put in the package.
        buyer TEXT NOT NULL,
        mint TEXT NOT NULL,
        -- What was offered when it was ordered.
        offer TEXT NOT NULL,
        bytes INTEGER NOT NULL,
        sat INTEGER NOT NULL,
        days INTEGER NOT NULL,
        -- The package to add to, or NULL for a new one.
        target TEXT,
        -- SHA-256 over the token's proofs: a token is one order.
        receipt BLOB NOT NULL UNIQUE,
        -- What the token said it was worth, in sat.
        value INTEGER NOT NULL,
        -- The token's proofs as the mint knows them: it is asked whether
        -- they are spent.
        inputs TEXT NOT NULL,
        -- What the wallet asked the mint to sign in exchange, kept once an
        -- answer of the mint's was lost: the mint is asked about these.
        outputs TEXT,
        paid INTEGER NOT NULL DEFAULT 0,
        -- What arrived in the wallet, and what the mint took, in sat.
        paid_sat INTEGER NOT NULL DEFAULT 0,
        fee_sat INTEGER NOT NULL DEFAULT 0,
        settled INTEGER NOT NULL DEFAULT 0,
        -- The package it became, or was added to.
        package TEXT
    );
    -- What arrived, once each: the key cannot be there twice, so nothing
    -- is granted twice for one payment.
    CREATE TABLE credits (
        -- 'cashu:' and the receipt, for a token; the order's method and
        -- its receipt, for whatever else pays.
        key TEXT PRIMARY KEY,
        at INTEGER NOT NULL,
        sat INTEGER NOT NULL,
        mint TEXT NOT NULL,
        of_order TEXT NOT NULL,
        package TEXT NOT NULL,
        bytes INTEGER NOT NULL,
        days INTEGER NOT NULL
    );
",
    "
    -- How an order is paid: 'cashu', with a token; 'bolt11', by an invoice
    -- of the mint's. A credit's key begins with the same word.
    ALTER TABLE orders ADD COLUMN method TEXT NOT NULL DEFAULT 'cashu';
    -- For an invoice: the mint's quote; the key that quote is locked to,
    -- which is the wallet's, kept here too so that this row is enough to
    -- claim what was paid whatever becomes of the wallet's file; the invoice;
    -- when it ends; and when the order was given up as unpaid, if it was.
    ALTER TABLE orders ADD COLUMN quote TEXT;
    ALTER TABLE orders ADD COLUMN quote_key TEXT;
    ALTER TABLE orders ADD COLUMN request TEXT;
    ALTER TABLE orders ADD COLUMN expires INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE orders ADD COLUMN ended INTEGER NOT NULL DEFAULT 0;
",
    "
    -- What left the wallet, or was to: a token handed out, an invoice paid
    -- for the operator, or the wallet sent on to the operator's address.
    CREATE TABLE withdrawals (
        -- 'w' and 16 hex digits.
        id TEXT PRIMARY KEY,
        created INTEGER NOT NULL,
        mint TEXT NOT NULL,
        -- 'token', 'invoice' or 'sweep'.
        kind TEXT NOT NULL,
        -- What was to leave, in sat: the token's worth, or what was paid.
        sat INTEGER NOT NULL,
        -- What left the wallet for it in all, with what the mint and the
        -- payment took. While it is begun: the most that may.
        cost_sat INTEGER NOT NULL,
        -- 'begun', written down before the mint is asked; 'done'; 'failed',
        -- and nothing left; or 'back', a token that was taken back.
        state TEXT NOT NULL,
        -- Where to, for a payment: the invoice, or the address.
        to_whom TEXT NOT NULL DEFAULT '',
        -- The mint's quote for a payment: what it is asked about by.
        quote TEXT,
        ended INTEGER NOT NULL DEFAULT 0
    );
",
    "
    -- A token that was handed out and that nobody has redeemed, as far as
    -- is known: its text, and its proofs as the mint knows them. Kept here,
    -- and not left to the wallet's file alone, which forgets a token when
    -- it puts itself right: with these a token that is out can be listed,
    -- asked about and taken back whatever the wallet remembers, and is
    -- kept from being counted as the wallet's own again. Both are NULL
    -- once it is redeemed or taken back.
    ALTER TABLE withdrawals ADD COLUMN token TEXT;
    ALTER TABLE withdrawals ADD COLUMN ys TEXT;
",
    "
    -- A payment channel a client opened to this exit: ecash locked at a
    -- mint, of which the client signs the exit a growing share. The tables
    -- are here whether or not the service is built to take channels: a
    -- store is one store, whichever build opens it.
    CREATE TABLE channels (
        -- The channel's name: 64 hex digits that follow from its
        -- parameters and the secret its two ends share.
        id TEXT PRIMARY KEY,
        created INTEGER NOT NULL,
        -- The address that opened it, and is carried for it.
        buyer TEXT NOT NULL,
        mint TEXT NOT NULL,
        -- Its parameters, and the proofs of what is locked, as JSON: all
        -- that is needed to check an update and to close it.
        params TEXT NOT NULL,
        funding TEXT NOT NULL,
        capacity INTEGER NOT NULL,
        -- From when its payer can take everything back alone.
        expiry INTEGER NOT NULL,
        -- When the exit takes it to the mint, at the latest.
        closes INTEGER NOT NULL,
        -- The share that is the exit's by the last update, in sat, and the
        -- payer's signature for it: what the channel is closed with.
        balance INTEGER NOT NULL DEFAULT 0,
        signature TEXT,
        -- The bytes granted for it in all.
        bytes INTEGER NOT NULL DEFAULT 0,
        -- The package to add to, or NULL for one of its own; and the
        -- package it pays into, once it has paid anything.
        target TEXT,
        package TEXT,
        -- 'open'; 'closing', the closing swap written down (request) and
        -- not known to be signed; 'closed', the mint's signatures kept and
        -- the exit's share not yet in the wallet; 'collected'; 'empty',
        -- ended with nothing to collect; 'lost', what was locked spent by
        -- another swap than the exit's.
        state TEXT NOT NULL DEFAULT 'open',
        -- Its payer asked for it to be closed.
        asked INTEGER NOT NULL DEFAULT 0,
        -- The closing swap exactly as it is sent, written before it is; the
        -- keyset its outputs are asked of; and what the mint signed.
        request TEXT,
        signed_by TEXT,
        signatures TEXT,
        -- What arrived in the wallet of it, in sat.
        arrived INTEGER NOT NULL DEFAULT 0,
        ended INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX channels_by_state ON channels(state);
    -- Whether a mint does with a channel what a channel rests on, as this
    -- exit found it for that version of the mint: 'running', with what is
    -- needed to take back what the test locked (material); 'passed'; or
    -- 'failed', and why.
    CREATE TABLE channel_tests (
        mint TEXT PRIMARY KEY,
        version TEXT NOT NULL,
        state TEXT NOT NULL,
        at INTEGER NOT NULL,
        said TEXT NOT NULL DEFAULT '',
        material TEXT
    );
",
    "
    -- The keys a purchase's tokens are signed with (docs/reputation.md,
    -- *Token keys*): one for each period, generation and denomination,
    -- made from the wallet's seed. `public` as a certificate writes it,
    -- `id` its SHA-256, which a blinded message names its key by; `secret`
    -- the private key, PKCS#8 DER.
    CREATE TABLE token_keys (
        period INTEGER NOT NULL,
        generation INTEGER NOT NULL,
        sat INTEGER NOT NULL,
        id BLOB NOT NULL UNIQUE,
        public BLOB NOT NULL,
        secret BLOB NOT NULL,
        PRIMARY KEY (period, generation, sat)
    );
    -- Which generation keys are made of: 0, until they are renewed after a
    -- leak. One row, once there is a generation other than 0.
    CREATE TABLE token_generation (
        one INTEGER PRIMARY KEY CHECK (one = 1),
        generation INTEGER NOT NULL
    );
",
    "
    -- The blinded messages a purchase sent to be signed as its tokens
    -- (docs/reputation.md, *At purchase*), in the order sent, and their
    -- blind signatures once it is paid. `owner` is the order's id; `key`
    -- the id of the token key each is for.
    CREATE TABLE tokens (
        owner TEXT NOT NULL,
        position INTEGER NOT NULL,
        key BLOB NOT NULL,
        blinded BLOB NOT NULL,
        signature BLOB,
        created INTEGER NOT NULL,
        PRIMARY KEY (owner, position)
    );
    CREATE INDEX tokens_unsigned ON tokens(owner) WHERE signature IS NULL;
",
    "
    -- What a payment channel was given tokens for (docs/reputation.md,
    -- *Payment channels*): each time, what it paid from `paid_from` sat to
    -- `paid_to`. Their messages and signatures are in `tokens`, under the
    -- owner `<channel>/<paid_to>`.
    CREATE TABLE channel_tokens (
        channel TEXT NOT NULL,
        paid_from INTEGER NOT NULL,
        paid_to INTEGER NOT NULL,
        created INTEGER NOT NULL,
        PRIMARY KEY (channel, paid_to)
    );
",
    "
    -- An order that gives change (docs/paying-offline.md): the keyset and
    -- the buyer's blinded messages for its change, as JSON
    -- ({\"keyset\", \"outputs\"}), written before the swap is sent; and
    -- the mint's signatures on them once it is known that it signed, which
    -- are given again for a while and then forgotten, with the messages.
    ALTER TABLE orders ADD COLUMN change TEXT;
    ALTER TABLE orders ADD COLUMN change_signed TEXT;
",
    "
    -- A channel funded by the exit from a buyer's token, with change
    -- (docs/paying-offline.md): what the swap was, as JSON (the token's
    -- proofs as the mint knows them, \"inputs\"; the keyset and the buyer's
    -- blinded messages for its change, \"keyset\" and \"outputs\"), written
    -- before it is sent, while the channel is 'funding'; and the mint's
    -- signatures on the change once it is known that it signed.
    ALTER TABLE channels ADD COLUMN fund TEXT;
    ALTER TABLE channels ADD COLUMN change_signed TEXT;
",
    "
    -- A term in seconds, of a package whose term is not in days (a phone's,
    -- of hours): NULL for one in days. `days` holds the days it reaches
    -- into all the same, so that a service from before reads a term where
    -- there is one, and not a package without an end.
    ALTER TABLE orders ADD COLUMN seconds INTEGER;
    ALTER TABLE credits ADD COLUMN seconds INTEGER;
",
    "
    -- The exit stopped selling and carrying for a while: when it began,
    -- and when it ended (0 while it lasts). The packages it found live are
    -- paused, not over, meanwhile, and their end moves later by the time it
    -- lasted (docs/paid-exit.md, *Pauses*). A phone that sells for a few
    -- hours pauses, as on low battery, and the buyers lose nothing by it.
    CREATE TABLE pauses (
        began INTEGER NOT NULL,
        ended INTEGER NOT NULL DEFAULT 0
    );
    -- In a pause, since when a package is held: when the pause began, for
    -- one live then; when it was given, topped up or paid into, for one
    -- that came to life in it. Its end moves later by the time since.
    ALTER TABLE packages ADD COLUMN held_since INTEGER;
",
    "
    -- Where buyers are forgotten (FORGET_BUYERS=on): since when a package
    -- is not live, as first found (its end, for one that ran out of time);
    -- NULL while it is. Once that is older than the time a buyer may ask
    -- for its change again, the addresses are taken off it and what it
    -- was paid with, and its sums are kept.
    ALTER TABLE packages ADD COLUMN stopped INTEGER;
",
];

/// `term` as the store writes it: its days, whole and rounded up, and its
/// seconds where it is in seconds.
fn term_columns(term: Term) -> (i64, Option<i64>) {
    match term {
        Term::Days(days) => (i64::from(days), None),
        Term::Seconds(seconds) => (i64::from(seconds.div_ceil(86_400)), Some(i64::from(seconds))),
    }
}

/// The term the store wrote as `days` and `seconds`.
fn term_of(days: i64, seconds: Option<i64>) -> Term {
    match seconds {
        Some(seconds) => Term::Seconds(u32::try_from(seconds).unwrap_or(0)),
        None => Term::Days(u32::try_from(days).unwrap_or(0)),
    }
}

/// When a package of `term` bought at `now` ends; or, added to one that
/// ends at `until`, when that one ends then: counted from its end, or from
/// now if that has passed. A term of nothing, or a package without an end,
/// keeps the end it has (0 for none).
/// Whether `bytes` for `term`, new or added to `target`, fit in `room`
/// at `now`, where `owed` bytes are owed ([`Store::owed`]): the package
/// ends by the room's end though granted [`SALE_MARGIN`] later, and its
/// bytes fit with what is owed and with what is left of a target over by
/// time, which a top-up brings back to life uncounted till then.
pub fn fits_room(room: Room, owed: u64, bytes: u64, term: Term, target: Option<&Package>, now: u64) -> bool {
    let granted = now.saturating_add(SALE_MARGIN);
    let (until, back) = match target {
        Some(package) => (
            until_with(term, Some(package.until), package.at(granted)),
            if package.over(now) { package.left() } else { 0 },
        ),
        None => (until_with(term, None, granted), 0),
    };
    room.fits(owed.saturating_add(back), bytes, until)
}

/// A package's end `until`, as an order sets it, where no end may be moved
/// past `latest` (the carrier's [`Room`]): an end there was before past it
/// stays; one of none stays none.
fn ended_by(until: u64, before: u64, latest: Option<u64>) -> u64 {
    match latest {
        Some(latest) if until != 0 => until.min(before.max(latest)),
        _ => until,
    }
}

pub fn until_with(term: Term, until: Option<u64>, now: u64) -> u64 {
    match (until, term.seconds()) {
        (Some(until), 0) => until,
        (Some(0), _) => 0,
        (Some(until), seconds) => until.max(now) + seconds,
        (None, 0) => 0,
        (None, seconds) => now + seconds,
    }
}

/// What an order's change (as [`Order::change`] keeps it) adds up to, in
/// sat: 0 for an order that gives none.
pub fn change_total(change: Option<&str>) -> u64 {
    let Some(change) = change.and_then(|change| serde_json::from_str::<serde_json::Value>(change).ok()) else {
        return 0;
    };
    change["outputs"]
        .as_array()
        .map(|outputs| outputs.iter().filter_map(|output| output["amount"].as_u64()).fold(0, u64::saturating_add))
        .unwrap_or(0)
}

/// A token key as it is made and kept: of a period and a generation, for
/// `sat`. Shown, it shows nothing of its secret.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenKey {
    pub period: u64,
    pub generation: u32,
    pub sat: u64,
    /// SHA-256 of `public`.
    pub id: [u8; 32],
    /// As a certificate writes it (SubjectPublicKeyInfo, DER).
    pub public: Vec<u8>,
    /// PKCS#8, DER.
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for TokenKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenKey")
            .field("period", &self.period)
            .field("generation", &self.generation)
            .field("sat", &self.sat)
            .field("id", &hex(&self.id))
            .finish_non_exhaustive()
    }
}

/// A blinded message sent to be signed as a token: for the token key whose
/// id is `key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindedToken {
    pub key: [u8; 32],
    pub blinded: Vec<u8>,
}

/// A blinded message as it is kept, and its blind signature once there is
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenAsked {
    pub position: u32,
    pub key: [u8; 32],
    pub blinded: Vec<u8>,
    pub signature: Option<Vec<u8>>,
}

/// The most a package may be granted: what the daemon takes.
pub const MAX_BYTES: u64 = u64::MAX / 4;
/// The most members a package may have: what the daemon takes.
pub const MAX_MEMBERS: usize = 32;

/// Where buyers are forgotten (`FORGET_BUYERS=on`), how long after a
/// package was last live its buyer's address is kept: the time a buyer may
/// ask for its change again.
pub const KEPT_AFTER: u64 = crate::orders::CHANGE_KEPT;

/// What [`Store::forget_buyers`] took off: members, buyers of orders and of
/// channels, and npubs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Forgotten {
    pub members: usize,
    pub orders: usize,
    pub channels: usize,
    pub names: usize,
}

/// A package as it is kept.
#[derive(Debug, Clone, PartialEq)]
pub struct Package {
    pub id: String,
    pub label: String,
    pub granted: u64,
    pub used_in: u64,
    pub used_out: u64,
    pub until: u64,
    pub created: u64,
    pub revoked: bool,
    pub members: Vec<Ipv6Addr>,
    /// When the pause under way began, where there is one ([`Store::pause`]);
    /// and since when this package is held in it, where it is.
    pub paused: Option<u64>,
    pub held: Option<u64>,
}

/// A payment as it is kept.
#[derive(Debug, Clone, PartialEq)]
pub struct Order {
    pub id: String,
    pub created: u64,
    pub buyer: Ipv6Addr,
    pub mint: String,
    pub offer: String,
    pub bytes: u64,
    pub sat: u64,
    pub term: Term,
    pub target: Option<String>,
    pub receipt: Vec<u8>,
    pub value: u64,
    pub inputs: String,
    pub outputs: Option<String>,
    pub paid: bool,
    pub paid_sat: u64,
    pub fee_sat: u64,
    pub settled: u64,
    pub package: Option<String>,
    /// How it is paid: [`CASHU`] or [`BOLT11`].
    pub method: String,
    /// For an invoice: the mint's quote, the key it is locked to, the
    /// invoice, when that ends, and when the order was given up.
    pub quote: Option<String>,
    pub quote_key: Option<String>,
    pub request: Option<String>,
    pub expires: u64,
    pub ended: u64,
    /// For an order that gives change: the keyset and the buyer's blinded
    /// messages, as JSON; and the mint's signatures on them, once known.
    pub change: Option<String>,
    pub change_signed: Option<String>,
}

/// Something that left the wallet, or was to.
#[derive(Debug, Clone, PartialEq)]
pub struct Withdrawal {
    pub id: String,
    pub created: u64,
    pub mint: String,
    /// `token`, `invoice` or `sweep`.
    pub kind: String,
    pub sat: u64,
    pub cost_sat: u64,
    /// `begun`, `done`, `failed`, or `back` for a token taken back.
    pub state: String,
    pub to_whom: String,
    pub quote: Option<String>,
    pub ended: u64,
    /// For a token that is out: its text, and its proofs as the mint knows
    /// them.
    pub token: Option<String>,
    pub ys: Option<String>,
}

/// What is about to leave the wallet at `mint`, as `kind`: `sat`, costing
/// `cost_most` at the most, to `to_whom`. `reference` is what it is asked
/// about by afterwards: the mint's quote for a payment, the wallet's name
/// for a token.
#[derive(Debug, Clone, Copy)]
pub struct NewWithdrawal<'a> {
    pub mint: &'a str,
    pub kind: &'a str,
    pub sat: u64,
    pub cost_most: u64,
    pub to_whom: &'a str,
    pub reference: &'a str,
}

/// The ways an order is paid, as they are kept.
pub const CASHU: &str = "cashu";
pub const BOLT11: &str = "bolt11";
pub const ONCHAIN: &str = "onchain";

/// What is ordered by invoice: `bytes` for `term`, offered as `offer` for
/// `sat`, by `buyer`; `mint` gave `request` for it under `quote`, which is
/// locked to `quote_key` and ends at `expires`. Added to package `target`,
/// or a package of its own.
#[derive(Debug, Clone)]
pub struct NewInvoice<'a> {
    /// [`BOLT11`], an invoice; or [`ONCHAIN`], an address, to which any
    /// amount may come, more than once.
    pub method: &'a str,
    pub buyer: Ipv6Addr,
    pub mint: &'a str,
    pub offer: &'a str,
    pub bytes: u64,
    pub sat: u64,
    pub term: Term,
    pub target: Option<&'a str>,
    pub quote: &'a str,
    pub quote_key: Option<&'a str>,
    pub request: &'a str,
    pub expires: u64,
}

/// What is ordered: `bytes` for `term`, offered as `offer` for `sat`, by
/// `buyer`, with a token of `mint` worth `value` whose proofs are `inputs`
/// and hash to `receipt`; added to package `target`, or a package of its
/// own.
#[derive(Debug, Clone)]
pub struct NewOrder<'a> {
    pub buyer: Ipv6Addr,
    pub mint: &'a str,
    pub offer: &'a str,
    pub bytes: u64,
    pub sat: u64,
    pub term: Term,
    pub target: Option<&'a str>,
    pub receipt: &'a [u8; 32],
    pub value: u64,
    pub inputs: &'a str,
    /// For an order that gives change: [`Order::change`].
    pub change: Option<&'a str>,
}

/// An order begun: a new one, or the one there already is for that token.
#[derive(Debug, PartialEq)]
pub enum Begun {
    New(String),
    Known(Box<Order>),
}

/// What came to an address was credited: to which package, how much of
/// what was offered as `offer`, and whether it was the first to arrive.
#[derive(Debug, PartialEq)]
pub struct Credited {
    pub package: Package,
    pub offer: String,
    pub first: bool,
    /// What arrived this time, in sat, and the bytes it bought.
    pub sat: u64,
    pub bytes: u64,
    /// What has arrived in all.
    pub arrived: u64,
}

/// An order settled: the package it became or was added to, and that
/// package's key if it is a new one, which is not kept.
#[derive(Debug, PartialEq)]
pub struct Settled {
    pub package: Package,
    /// What was bought, as it was offered.
    pub offer: String,
    pub key: Option<String>,
    /// Whether the bytes were added to a package that was there.
    pub added: bool,
    pub paid_sat: u64,
    pub fee_sat: u64,
}

/// What a package is, at a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Its members are carried.
    Live,
    /// Its bytes are used up.
    UsedUp,
    /// Its time is over.
    Over,
    /// Taken back by the operator.
    Revoked,
    /// Live, but for a pause of the exit's: not carried meanwhile, and its
    /// end moves later by the time the pause lasts.
    Paused,
}

impl Standing {
    pub fn word(self) -> &'static str {
        match self {
            Standing::Live => "live",
            Standing::UsedUp => "used-up",
            Standing::Over => "over",
            Standing::Revoked => "revoked",
            Standing::Paused => "paused",
        }
    }

    /// Its members have it, carried or not: live, or paused.
    pub fn holds(self) -> bool {
        matches!(self, Standing::Live | Standing::Paused)
    }
}

impl Package {
    pub fn used(&self) -> u64 {
        self.used_in.saturating_add(self.used_out)
    }

    pub fn left(&self) -> u64 {
        self.granted.saturating_sub(self.used())
    }

    /// The time its date is measured from at `now`: in a pause, since when
    /// it is held there, as that time is given back when the pause ends
    /// ([`Store::resume`]).
    pub fn at(&self, now: u64) -> u64 {
        match (self.paused, self.held) {
            (Some(_), Some(held)) => held.min(now),
            _ => now,
        }
    }

    /// Its time is over at `now`, as [`at`](Package::at) has it.
    pub fn over(&self, now: u64) -> bool {
        self.until != 0 && self.at(now) >= self.until
    }

    /// In a pause, one live when it began, or come to life since, is
    /// paused.
    pub fn standing(&self, now: u64) -> Standing {
        if self.revoked {
            Standing::Revoked
        } else if self.over(now) {
            Standing::Over
        } else if self.used() >= self.granted {
            Standing::UsedUp
        } else if self.paused.is_some() {
            Standing::Paused
        } else {
            Standing::Live
        }
    }
}

/// Why something asked of the store was not done.
#[derive(Debug, PartialEq)]
pub enum Refused {
    /// No package with that id.
    NoPackage,
    /// An address is a member of another package that is live.
    Elsewhere(Ipv6Addr),
    /// More members than the daemon takes, or an address twice.
    Members,
    /// More bytes than the daemon takes.
    TooMuch,
    /// Its time is over, and a top-up gave it no more days.
    Over,
    /// No order with that id.
    NoOrder,
    /// No channel with that name; or one that is open no more.
    #[cfg(feature = "channels")]
    NoChannel,
    #[cfg(feature = "channels")]
    ChannelClosed,
    /// The tokens a channel's payment asked for start where its tokens so
    /// far no longer end: another request was given some meanwhile.
    #[cfg(feature = "channels")]
    TokensMoved,
    /// It does not fit in what the carrier still has room for
    /// ([`Room`]).
    NoRoom,
    /// The database said no.
    Store(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::NoPackage => f.write_str("no-package"),
            Refused::Elsewhere(address) => write!(f, "elsewhere {address}"),
            Refused::Members => write!(f, "members (at most {MAX_MEMBERS}, none twice)"),
            Refused::TooMuch => f.write_str("too-much"),
            Refused::Over => f.write_str("over (its time has ended: give it days too)"),
            Refused::NoOrder => f.write_str("no-order"),
            #[cfg(feature = "channels")]
            Refused::NoChannel => f.write_str("no-channel"),
            #[cfg(feature = "channels")]
            Refused::ChannelClosed => f.write_str("channel-closed"),
            #[cfg(feature = "channels")]
            Refused::TokensMoved => f.write_str("tokens-moved"),
            Refused::NoRoom => f.write_str("no-room (the carrier has no room left for it)"),
            Refused::Store(e) => write!(f, "store {e}"),
        }
    }
}

impl From<rusqlite::Error> for Refused {
    fn from(e: rusqlite::Error) -> Self {
        Refused::Store(e.to_string())
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `n` random bytes, from the kernel.
pub fn random(n: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn key_hash(key: &str) -> Vec<u8> {
    Sha256::digest(key.as_bytes()).to_vec()
}

fn as_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn as_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub struct Store {
    db: Mutex<Connection>,
}

/// The channels, in a build that takes them. Their tables are in the
/// schema above in every build.
#[cfg(feature = "channels")]
#[path = "store_channels.rs"]
mod channels;
#[cfg(feature = "channels")]
pub use channels::*;

impl Store {
    /// The store at `path`, made if it is not there, and brought to the
    /// current schema.
    pub fn open(path: &Path) -> Result<Store, String> {
        let db = Connection::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Store::with(db)
    }

    #[cfg(test)]
    pub fn in_memory() -> Store {
        Store::with(Connection::open_in_memory().unwrap()).unwrap()
    }

    fn with(db: Connection) -> Result<Store, String> {
        let setup = || -> rusqlite::Result<()> {
            db.pragma_update(None, "journal_mode", "WAL")?;
            db.pragma_update(None, "foreign_keys", true)?;
            db.pragma_update(None, "synchronous", "FULL")?;
            let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
            for (step, sql) in SCHEMA.iter().enumerate().skip(usize::try_from(version).unwrap_or(0)) {
                let tx = db.unchecked_transaction()?;
                tx.execute_batch(sql)?;
                tx.pragma_update(None, "user_version", step + 1)?;
                tx.commit()?;
            }
            Ok(())
        };
        setup().map_err(|e| format!("the store: {e}"))?;
        Ok(Store { db: Mutex::new(db) })
    }

    /// For a test: change the store as no request does (an order made
    /// earlier than it was, or at another price).
    #[cfg(test)]
    pub fn change(&self, sql: &str) {
        self.db().execute(sql, []).unwrap();
    }

    /// How many payment channels are kept that are not ended. In every
    /// build: one that takes no channels says so when there are any.
    #[cfg(not(feature = "channels"))]
    pub fn channels_left(&self) -> usize {
        let left: rusqlite::Result<i64> =
            self.db().query_row("SELECT COUNT(*) FROM channels WHERE ended = 0", [], |row| row.get(0));
        usize::try_from(left.unwrap_or(0)).unwrap_or(0)
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn members_of(db: &Connection, id: &str) -> rusqlite::Result<Vec<Ipv6Addr>> {
        let mut query = db.prepare_cached("SELECT address FROM members WHERE package = ?1 ORDER BY address")?;
        let rows = query.query_map([id], |row| row.get::<_, String>(0))?;
        Ok(rows.filter_map(|row| row.ok()?.parse().ok()).collect())
    }

    fn package_in(db: &Connection, id: &str) -> rusqlite::Result<Option<Package>> {
        let found = db
            .query_row(
                "SELECT id, label, granted, used_in, used_out, until, created, revoked, held_since
                   FROM packages WHERE id = ?1",
                [id],
                |row| {
                    Ok(Package {
                        id: row.get(0)?,
                        label: row.get(1)?,
                        granted: as_u64(row.get(2)?),
                        used_in: as_u64(row.get(3)?),
                        used_out: as_u64(row.get(4)?),
                        until: as_u64(row.get(5)?),
                        created: as_u64(row.get(6)?),
                        revoked: row.get::<_, i64>(7)? != 0,
                        members: Vec::new(),
                        paused: None,
                        held: row.get::<_, Option<i64>>(8)?.map(as_u64),
                    })
                },
            )
            .optional()?;
        match found {
            Some(mut package) => {
                package.members = Store::members_of(db, id)?;
                package.paused = Store::paused_in(db)?;
                Ok(Some(package))
            }
            None => Ok(None),
        }
    }

    fn paused_in(db: &Connection) -> rusqlite::Result<Option<u64>> {
        db.query_row("SELECT began FROM pauses WHERE ended = 0 ORDER BY began LIMIT 1", [], |row| row.get(0))
            .optional()
            .map(|start: Option<i64>| start.map(as_u64))
    }

    /// When the pause under way began, where there is one.
    pub fn paused(&self) -> Result<Option<u64>, Refused> {
        Ok(Store::paused_in(&self.db())?)
    }

    /// The exit pauses at `now`: it sells nothing, and carries nobody, till
    /// it [`resume`](Store::resume)s. Each package live now is held from
    /// now. When the pause began: now, or before, where one is under way
    /// already.
    pub fn pause(&self, now: u64) -> Result<u64, Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        if let Some(start) = Store::paused_in(&tx)? {
            return Ok(start);
        }
        tx.execute("INSERT INTO pauses (began) VALUES (?1)", [as_i64(now)])?;
        tx.execute(
            "UPDATE packages SET held_since = ?1
              WHERE revoked = 0 AND (until = 0 OR until > ?1) AND used_in + used_out < granted",
            [as_i64(now)],
        )?;
        tx.commit()?;
        Ok(now)
    }

    /// Package `id` was given, topped up or paid into: to be called after
    /// each of those. Where buyers are forgotten, it is not stopped (it is
    /// found so again when it is): a week is counted from its last life.
    /// In a pause, it is held from `now`, where it was not and has come to
    /// life.
    pub(crate) fn hold_in(db: &Connection, id: &str, now: u64) -> rusqlite::Result<()> {
        db.execute("UPDATE packages SET stopped = NULL WHERE id = ?1 AND stopped IS NOT NULL", [id])?;
        db.execute(
            "UPDATE packages SET held_since = MAX(?2, (SELECT MIN(began) FROM pauses WHERE ended = 0))
              WHERE id = ?1 AND held_since IS NULL AND revoked = 0 AND (until = 0 OR until > ?2)
                AND used_in + used_out < granted AND EXISTS (SELECT 1 FROM pauses WHERE ended = 0)",
            params![id, as_i64(now)],
        )?;
        Ok(())
    }

    /// The pause under way ends at `now`: each package it held has its end
    /// moved later by the time it was held. How long the pause lasted,
    /// where there was one.
    pub fn resume(&self, now: u64) -> Result<Option<u64>, Refused> {
        self.resume_by(now, None)
    }

    /// The same, with no end moved past `latest`, where it is given (the
    /// end of the carrier's [`Room`]): what the pause took past it is lost,
    /// as with any exit that stops. An end past it already stays.
    pub fn resume_by(&self, now: u64, latest: Option<u64>) -> Result<Option<u64>, Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let Some(start) = Store::paused_in(&tx)? else {
            return Ok(None);
        };
        let end = now.max(start);
        tx.execute(
            "UPDATE packages SET until = MIN(until + (?1 - MIN(held_since, ?1)), MAX(until, ?2))
              WHERE held_since IS NOT NULL AND revoked = 0 AND until != 0",
            params![as_i64(end), as_i64(latest.unwrap_or(u64::MAX))],
        )?;
        tx.execute("UPDATE packages SET held_since = NULL WHERE held_since IS NOT NULL", [])?;
        tx.execute("UPDATE pauses SET ended = ?2 WHERE ended = 0 AND began = ?1", params![as_i64(start), as_i64(end)])?;
        tx.commit()?;
        Ok(Some(end - start))
    }

    pub fn package(&self, id: &str) -> Result<Option<Package>, Refused> {
        Ok(Store::package_in(&self.db(), id)?)
    }

    /// Every package, newest first.
    pub fn packages(&self) -> Result<Vec<Package>, Refused> {
        let db = self.db();
        let ids: Vec<String> = {
            let mut query = db.prepare_cached("SELECT id FROM packages ORDER BY created DESC, id")?;
            query.query_map([], |row| row.get(0))?.collect::<rusqlite::Result<_>>()?
        };
        Ok(ids.iter().filter_map(|id| Store::package_in(&db, id).ok().flatten()).collect())
    }

    /// How many packages are live at `now` that somebody paid for: by an
    /// order, which leaves a credit for the package, or by a payment
    /// channel, which names the package it pays into from its first
    /// payment (its credit comes only once it is collected). A package the
    /// operator gave away counts once it is topped up by a payment. Live
    /// as [`Package::standing`] says, in one query. What the advert says of
    /// it is a band of this (`fips-exit`'s `active_band`), not the number.
    pub fn active_paid(&self, now: u64) -> Result<usize, Refused> {
        let live: i64 = self.db().query_row(
            "SELECT count(*) FROM packages
              WHERE revoked = 0 AND (until = 0 OR until > ?1) AND used_in + used_out < granted
                AND id IN (SELECT package FROM credits
                           UNION SELECT package FROM channels WHERE package IS NOT NULL)",
            params![as_i64(now)],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(live).unwrap_or(0))
    }

    /// Put `members` into package `id` and take every other address out of
    /// it. An address in another package that is live is refused, and
    /// nothing changes; one in a package that is not live any more is moved,
    /// and so is `mover`, wherever it is: the address that asks for itself.
    /// Nobody can be held in a stranger's package by being put there, since
    /// it can always move itself out (or [`Store::leave`]).
    fn seat(db: &Connection, id: &str, members: &[Ipv6Addr], now: u64, mover: Option<Ipv6Addr>) -> Result<(), Refused> {
        if members.len() > MAX_MEMBERS || members.iter().enumerate().any(|(at, m)| members[..at].contains(m)) {
            return Err(Refused::Members);
        }
        for member in members {
            let other: Option<String> = db
                .query_row("SELECT package FROM members WHERE address = ?1", [member.to_string()], |row| row.get(0))
                .optional()?;
            if let Some(other) = other.filter(|other| other != id)
                && mover != Some(*member)
                && Store::package_in(db, &other)?.is_some_and(|p| p.standing(now).holds())
            {
                return Err(Refused::Elsewhere(*member));
            }
        }
        db.execute("DELETE FROM members WHERE package = ?1", [id])?;
        for member in members {
            db.execute(
                "INSERT INTO members (address, package) VALUES (?1, ?2)
                 ON CONFLICT(address) DO UPDATE SET package = excluded.package",
                params![member.to_string(), id],
            )?;
        }
        Ok(())
    }

    /// A new package: `bytes` for `members`, for `days` from `now` (0 for no
    /// end). Its id and its key; the key is not kept, only its hash.
    pub fn grant(
        &self,
        bytes: u64,
        days: u32,
        members: &[Ipv6Addr],
        label: &str,
        now: u64,
    ) -> Result<(String, String), Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let until = until_with(Term::Days(days), None, now);
        let made = Store::grant_in(&tx, bytes, until, members, label, now, None)?;
        tx.commit()?;
        Ok(made)
    }

    /// The same, within a transaction, until `until` (0 for no end);
    /// `mover` as [`Store::seat`] takes it.
    fn grant_in(
        db: &Connection,
        bytes: u64,
        until: u64,
        members: &[Ipv6Addr],
        label: &str,
        now: u64,
        mover: Option<Ipv6Addr>,
    ) -> Result<(String, String), Refused> {
        if bytes == 0 || bytes > MAX_BYTES {
            return Err(Refused::TooMuch);
        }
        let id = format!("p{}", hex(&random(8).map_err(|e| Refused::Store(e.to_string()))?));
        let key = hex(&random(32).map_err(|e| Refused::Store(e.to_string()))?);
        db.execute(
            "INSERT INTO packages (id, key_hash, label, granted, until, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, key_hash(&key), label, as_i64(bytes), as_i64(until), as_i64(now)],
        )?;
        Store::hold_in(db, &id, now)?;
        Store::seat(db, &id, members, now, mover)?;
        Ok((id, key))
    }

    /// More bytes for package `id`, and more days: counted from its end, or
    /// from now if that has passed. A package without an end keeps none.
    pub fn top_up(&self, id: &str, bytes: u64, days: u32, now: u64) -> Result<(), Refused> {
        let db = self.db();
        let package = Store::package_in(&db, id)?.ok_or(Refused::NoPackage)?;
        let granted = package.granted.checked_add(bytes).filter(|g| *g <= MAX_BYTES).ok_or(Refused::TooMuch)?;
        // Bytes alone would leave it as over as it was, and say otherwise.
        if days == 0 && package.over(now) {
            return Err(Refused::Over);
        }
        // More days from its end, or from now once that has passed; in a
        // pause, from when it began, as the pause is added when it ends.
        let until = until_with(Term::Days(days), Some(package.until), package.at(now));
        db.execute(
            "UPDATE packages SET granted = ?2, until = ?3 WHERE id = ?1",
            params![id, as_i64(granted), as_i64(until)],
        )?;
        Store::hold_in(&db, id, now)?;
        Ok(())
    }

    pub fn set_members(&self, id: &str, members: &[Ipv6Addr], now: u64) -> Result<(), Refused> {
        self.set_members_for(id, members, now, None)
    }

    /// The same, asked by `mover` (the address a request came from), which
    /// may move itself out of another live package.
    pub fn set_members_for(
        &self,
        id: &str,
        members: &[Ipv6Addr],
        now: u64,
        mover: Option<Ipv6Addr>,
    ) -> Result<(), Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        Store::package_in(&tx, id)?.ok_or(Refused::NoPackage)?;
        Store::seat(&tx, id, members, now, mover)?;
        tx.commit()?;
        Ok(())
    }

    /// The package whose key this is, if any. The key itself is not kept:
    /// its hash is looked for.
    pub fn package_with_key(&self, key: &str) -> Result<Option<Package>, Refused> {
        let db = self.db();
        let id: Option<String> = db
            .query_row("SELECT id FROM packages WHERE key_hash = ?1", [key_hash(key)], |row| row.get(0))
            .optional()?;
        match id {
            Some(id) => Ok(Store::package_in(&db, &id)?),
            None => Ok(None),
        }
    }

    /// A key holder's change, in one transaction, so that two at once do not
    /// lose one: `remove` taken out of the package whose key this is, and
    /// `join`, the caller itself, put in, out of whatever package it is in.
    /// Nobody else is put in by a key: a device joins by asking itself.
    pub fn change_members(
        &self,
        key: &str,
        join: Option<Ipv6Addr>,
        remove: &[Ipv6Addr],
        now: u64,
    ) -> Result<Package, Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let id: String = tx
            .query_row("SELECT id FROM packages WHERE key_hash = ?1", [key_hash(key)], |row| row.get(0))
            .optional()?
            .ok_or(Refused::NoPackage)?;
        let package = Store::package_in(&tx, &id)?.ok_or(Refused::NoPackage)?;
        let mut members: Vec<Ipv6Addr> = package.members.into_iter().filter(|m| !remove.contains(m)).collect();
        if let Some(caller) = join
            && !members.contains(&caller)
        {
            members.push(caller);
        }
        Store::seat(&tx, &id, &members, now, join)?;
        let changed = Store::package_in(&tx, &id)?.ok_or(Refused::NoPackage)?;
        tx.commit()?;
        Ok(changed)
    }

    /// Take `address` out of whatever package it is in. The package it was
    /// in, if any.
    pub fn leave(&self, address: Ipv6Addr) -> Result<Option<String>, Refused> {
        let db = self.db();
        let id: Option<String> = db
            .query_row("SELECT package FROM members WHERE address = ?1", [address.to_string()], |row| row.get(0))
            .optional()?;
        db.execute("DELETE FROM members WHERE address = ?1", [address.to_string()])?;
        Ok(id)
    }

    /// Take package `id` back. Its members are carried no more; it is kept,
    /// with what it used.
    pub fn revoke(&self, id: &str) -> Result<(), Refused> {
        let changed = self.db().execute("UPDATE packages SET revoked = 1 WHERE id = ?1", [id])?;
        if changed == 0 { Err(Refused::NoPackage) } else { Ok(()) }
    }

    /// What the daemon has counted for package `id`. Counts only grow: a
    /// lower number (the daemon started again, and has not been told yet)
    /// changes nothing.
    pub fn fold_usage(&self, id: &str, used_in: u64, used_out: u64) -> Result<(), Refused> {
        self.db().execute(
            "UPDATE packages SET used_in = MAX(used_in, ?2), used_out = MAX(used_out, ?3) WHERE id = ?1",
            params![id, as_i64(used_in), as_i64(used_out)],
        )?;
        Ok(())
    }

    /// Remember that `address` is `npub`'s. The caller has checked that it is.
    pub fn remember(&self, address: Ipv6Addr, npub: &str) -> Result<(), Refused> {
        self.db().execute(
            "INSERT INTO names (address, npub) VALUES (?1, ?2) ON CONFLICT(address) DO UPDATE SET npub = excluded.npub",
            params![address.to_string(), npub],
        )?;
        Ok(())
    }

    /// How a person knows `address`: its npub if it was ever named by it,
    /// and otherwise the address.
    pub fn name_of(&self, address: Ipv6Addr) -> String {
        self.db()
            .query_row("SELECT npub FROM names WHERE address = ?1", [address.to_string()], |row| row.get(0))
            .unwrap_or_else(|_| address.to_string())
    }

    /// The package `address` is a member of, if there is one.
    pub fn package_of(&self, address: Ipv6Addr) -> Result<Option<Package>, Refused> {
        let db = self.db();
        let id: Option<String> = db
            .query_row("SELECT package FROM members WHERE address = ?1", [address.to_string()], |row| row.get(0))
            .optional()?;
        match id {
            Some(id) => Ok(Store::package_in(&db, &id)?),
            None => Ok(None),
        }
    }

    // ---- what was paid ------------------------------------------------------

    const ORDER: &str = "SELECT id, created, buyer, mint, offer, bytes, sat, days, target, receipt, value, outputs, \
                         paid, paid_sat, fee_sat, settled, package, inputs, method, quote, quote_key, request, \
                         expires, ended, change, change_signed, seconds FROM orders";

    fn order_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<Order> {
        Ok(Order {
            id: row.get(0)?,
            created: as_u64(row.get(1)?),
            buyer: row.get::<_, String>(2)?.parse().unwrap_or(Ipv6Addr::UNSPECIFIED),
            mint: row.get(3)?,
            offer: row.get(4)?,
            bytes: as_u64(row.get(5)?),
            sat: as_u64(row.get(6)?),
            term: term_of(row.get(7)?, row.get(26)?),
            target: row.get(8)?,
            receipt: row.get(9)?,
            value: as_u64(row.get(10)?),
            outputs: row.get(11)?,
            paid: row.get::<_, i64>(12)? != 0,
            paid_sat: as_u64(row.get(13)?),
            fee_sat: as_u64(row.get(14)?),
            settled: as_u64(row.get(15)?),
            package: row.get(16)?,
            inputs: row.get(17)?,
            method: row.get(18)?,
            quote: row.get(19)?,
            quote_key: row.get(20)?,
            request: row.get(21)?,
            expires: as_u64(row.get(22)?),
            ended: as_u64(row.get(23)?),
            change: row.get(24)?,
            change_signed: row.get(25)?,
        })
    }

    fn orders_where(db: &Connection, condition: &str, values: &[&dyn rusqlite::ToSql]) -> rusqlite::Result<Vec<Order>> {
        let mut query = db.prepare_cached(&format!("{} {condition}", Store::ORDER))?;
        query.query_map(values, Store::order_of)?.collect()
    }

    /// A name for an order to come: `o` and 16 hex digits.
    pub fn order_id() -> Result<String, Refused> {
        Ok(format!("o{}", hex(&random(8).map_err(|e| Refused::Store(e.to_string()))?)))
    }

    /// Begin order `id`: written down before its token is taken to the
    /// mint, so that whatever happens then, it is known what was under way.
    /// A token there is an order for already begins none: that order is
    /// given.
    #[cfg(test)]
    pub fn order_begin(&self, id: &str, new: &NewOrder<'_>, now: u64) -> Result<Begun, Refused> {
        self.order_begin_with(id, new, &[], now, None)
    }

    /// The same, with the blinded messages to be signed as its `tokens`,
    /// kept with it in one transaction. A token there is an order for
    /// already keeps the tokens of that order. Under a `room`, an order
    /// that does not fit in it ([`Store::fits_in`]) is refused.
    pub fn order_begin_with(
        &self,
        id: &str,
        new: &NewOrder<'_>,
        tokens: &[BlindedToken],
        now: u64,
        room: Option<Room>,
    ) -> Result<Begun, Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        if let Some(known) = Store::orders_where(&tx, "WHERE receipt = ?1", &[&new.receipt.as_slice()])?.pop() {
            return Ok(Begun::Known(Box::new(known)));
        }
        if let Some(room) = room
            && !Store::fits_in(&tx, room, new, now)?
        {
            return Err(Refused::NoRoom);
        }
        Store::tokens_in(&tx, id, tokens, now)?;
        tx.execute(
            "INSERT INTO orders (id, created, buyer, mint, offer, bytes, sat, days, target, receipt, value, inputs,
                                 change, seconds)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                id,
                as_i64(now),
                new.buyer.to_string(),
                new.mint,
                new.offer,
                as_i64(new.bytes),
                as_i64(new.sat),
                term_columns(new.term).0,
                new.target,
                new.receipt.as_slice(),
                as_i64(new.value),
                new.inputs,
                new.change,
                term_columns(new.term).1
            ],
        )?;
        tx.commit()?;
        Ok(Begun::New(id.to_string()))
    }

    pub fn order(&self, id: &str) -> Result<Option<Order>, Refused> {
        Ok(Store::orders_where(&self.db(), "WHERE id = ?1", &[&id])?.pop())
    }

    pub fn order_with_receipt(&self, receipt: &[u8; 32]) -> Result<Option<Order>, Refused> {
        Ok(Store::orders_where(&self.db(), "WHERE receipt = ?1", &[&receipt.as_slice()])?.pop())
    }

    /// What is owed at `now`, in bytes: what every live package may still
    /// use, and what every order not yet paid or ended is for.
    pub fn owed(&self, now: u64) -> Result<u64, Refused> {
        Ok(Store::owed_in(&self.db(), now)?)
    }

    fn owed_in(db: &Connection, now: u64) -> rusqlite::Result<u64> {
        let live: i64 = db.query_row(
            "SELECT COALESCE(SUM(granted - used_in - used_out), 0) FROM packages
              WHERE revoked = 0 AND (until = 0 OR until > ?1) AND used_in + used_out < granted",
            [as_i64(now)],
            |row| row.get(0),
        )?;
        let ordered: i64 =
            db.query_row("SELECT COALESCE(SUM(bytes), 0) FROM orders WHERE paid = 0 AND ended = 0", [], |row| {
                row.get(0)
            })?;
        Ok(u64::try_from(live).unwrap_or(0).saturating_add(u64::try_from(ordered).unwrap_or(0)))
    }

    /// Whether `new`, ordered at `now`, fits in `room` ([`fits_room`]).
    /// Added to a package that is not there, it fits nowhere.
    fn fits_in(db: &Connection, room: Room, new: &NewOrder<'_>, now: u64) -> Result<bool, Refused> {
        let target = match new.target {
            Some(target) => match Store::package_in(db, target)? {
                Some(package) => Some(package),
                None => return Ok(false),
            },
            None => None,
        };
        Ok(fits_room(room, Store::owed_in(db, now)?, new.bytes, new.term, target.as_ref(), now))
    }

    /// The orders whose token is not known to have arrived, oldest first.
    pub fn orders_open(&self) -> Result<Vec<Order>, Refused> {
        Ok(Store::orders_where(&self.db(), "WHERE paid = 0 AND method = 'cashu' ORDER BY created, id", &[])?)
    }

    /// Begin order `id`, which is paid by an invoice: written down before
    /// the invoice is shown to anyone, so that no invoice can be paid that
    /// this exit does not know of. An order is a quote of a mint's, once.
    #[cfg(test)]
    pub fn invoice_begin(&self, id: &str, new: &NewInvoice<'_>, now: u64) -> Result<(), Refused> {
        self.invoice_begin_with(id, new, &[], now)
    }

    /// The same, with the blinded messages to be signed as its `tokens`,
    /// kept with it in one transaction.
    pub fn invoice_begin_with(
        &self,
        id: &str,
        new: &NewInvoice<'_>,
        tokens: &[BlindedToken],
        now: u64,
    ) -> Result<(), Refused> {
        let mut receipt = Sha256::new();
        for part in [new.method, new.mint, new.quote] {
            receipt.update(part.as_bytes());
            receipt.update([0]);
        }
        let mut db = self.db();
        let tx = db.transaction()?;
        Store::tokens_in(&tx, id, tokens, now)?;
        tx.execute(
            "INSERT INTO orders (id, created, buyer, mint, offer, bytes, sat, days, target, receipt, value, inputs,
                                 method, quote, quote_key, request, expires, seconds)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?7, '', ?15, ?11, ?12, ?13, ?14, ?16)",
            params![
                id,
                as_i64(now),
                new.buyer.to_string(),
                new.mint,
                new.offer,
                as_i64(new.bytes),
                as_i64(new.sat),
                term_columns(new.term).0,
                new.target,
                receipt.finalize().as_slice(),
                new.quote,
                new.quote_key,
                new.request,
                as_i64(new.expires),
                new.method,
                term_columns(new.term).1
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The orders a mint is still asked about, oldest first: an invoice
    /// that is neither paid nor given up; and an address until its order
    /// has ended, paid or not, since more may come to it.
    pub fn invoices_open(&self) -> Result<Vec<Order>, Refused> {
        Ok(Store::orders_where(
            &self.db(),
            "WHERE ended = 0 AND ((method = 'bolt11' AND paid = 0) OR method = 'onchain') ORDER BY created, id",
            &[],
        )?)
    }

    /// How many orders paid by `method` (invoices, or addresses) wait to be
    /// paid that can still be, and that nothing was paid for: of `buyer`,
    /// and in all.
    pub fn invoices_waiting(&self, buyer: Ipv6Addr, method: &str, now: u64) -> Result<(usize, usize), Refused> {
        let db = self.db();
        let count = |more: &str, values: &[&dyn rusqlite::ToSql]| -> rusqlite::Result<usize> {
            let sql = format!(
                "SELECT COUNT(*) FROM orders WHERE paid = 0 AND ended = 0 AND method = ?2 AND expires > ?1 {more}"
            );
            db.query_row(&sql, values, |row| row.get::<_, i64>(0)).map(|n| usize::try_from(n).unwrap_or(usize::MAX))
        };
        let now = as_i64(now);
        Ok((count("AND buyer = ?3", &[&now, &method, &buyer.to_string()])?, count("", &[&now, &method])?))
    }

    /// The newest order of this kind (by invoice, or by address) that
    /// waits for just what `asked` asks, at the price and for the bytes
    /// and term it is offered at now, was asked for at `since` or after,
    /// and does not end before `lasts`: what the same request, sent again,
    /// is answered with, of these the newest that was asked with the same
    /// tokens. Newest first.
    pub fn invoices_recent(&self, asked: &NewInvoice<'_>, since: u64, lasts: u64) -> Result<Vec<Order>, Refused> {
        Ok(Store::orders_where(
            &self.db(),
            "WHERE paid = 0 AND ended = 0 AND method = ?7 AND buyer = ?1 AND mint = ?2 AND offer = ?3
               AND target IS ?4 AND created >= ?5 AND expires >= ?6 AND sat = ?8 AND bytes = ?9 AND days = ?10
               AND seconds IS ?11
             ORDER BY created DESC, id",
            &[
                &asked.buyer.to_string(),
                &asked.mint,
                &asked.offer,
                &asked.target,
                &as_i64(since),
                &as_i64(lasts),
                &asked.method,
                &as_i64(asked.sat),
                &as_i64(asked.bytes),
                &term_columns(asked.term).0,
                &term_columns(asked.term).1,
            ],
        )?)
    }

    /// Order `id` has ended: an invoice unpaid, and given up; an address,
    /// paid to or not, at which nothing more is looked for. An invoice that
    /// is paid is not ended.
    pub fn invoice_end(&self, id: &str, now: u64) -> Result<(), Refused> {
        self.db().execute(
            "UPDATE orders SET ended = ?2
             WHERE id = ?1 AND ((method = 'bolt11' AND paid = 0) OR method = 'onchain')",
            params![id, as_i64(now.max(1))],
        )?;
        Ok(())
    }

    /// Forget the invoices that were given up before `before`: nobody asks
    /// what became of them any more. And the orders by address that ended
    /// before `addresses_before` with nothing arrived: kept for longer,
    /// since what is sent to an address may be confirmed long after, and
    /// the order is what claims it.
    pub fn invoices_forget(&self, before: u64, addresses_before: u64) -> Result<usize, Refused> {
        Ok(self.db().execute(
            "DELETE FROM orders WHERE paid = 0 AND ended > 0
               AND ((method = 'bolt11' AND ended < ?1) OR (method = 'onchain' AND ended < ?2))",
            [as_i64(before), as_i64(addresses_before)],
        )?)
    }

    /// The newest orders, `most` at most.
    pub fn orders(&self, most: usize) -> Result<Vec<Order>, Refused> {
        let most = i64::try_from(most).unwrap_or(i64::MAX);
        Ok(Store::orders_where(&self.db(), "ORDER BY created DESC, id LIMIT ?1", &[&most])?)
    }

    /// Keep what the wallet asked the mint to sign for order `id`.
    pub fn order_keep_outputs(&self, id: &str, outputs: &str) -> Result<(), Refused> {
        let changed =
            self.db().execute("UPDATE orders SET outputs = ?2 WHERE id = ?1 AND paid = 0", params![id, outputs])?;
        if changed == 0 { Err(Refused::NoOrder) } else { Ok(()) }
    }

    /// Keep the mint's signatures on the change of order `id`, as JSON: the
    /// mint signed them, whether or not the order is settled yet.
    pub fn order_keep_change(&self, id: &str, signed: &str) -> Result<(), Refused> {
        let changed = self.db().execute(
            "UPDATE orders SET change_signed = ?2 WHERE id = ?1 AND change IS NOT NULL",
            params![id, signed],
        )?;
        if changed == 0 { Err(Refused::NoOrder) } else { Ok(()) }
    }

    /// The paid orders at `mint` that gave change: what they paid is in
    /// outputs of the exit's own, which follow from the seed and the order
    /// and its keyset, kept for that when the change is forgotten.
    pub fn orders_paid_giving_change(&self, mint: &str) -> Result<Vec<Order>, Refused> {
        Ok(Store::orders_where(
            &self.db(),
            "WHERE paid = 1 AND change IS NOT NULL AND mint = ?1 ORDER BY created, id",
            &[&mint],
        )?)
    }

    /// Forget the change of the orders settled before `before`: the buyer
    /// has had it, or will not ask any more. Its keyset is kept. How many.
    pub fn orders_forget_change(&self, before: u64) -> Result<usize, Refused> {
        Ok(self.db().execute(
            "UPDATE orders SET change = json_object('keyset', json_extract(change, '$.keyset')), change_signed = NULL
             WHERE change_signed IS NOT NULL AND paid = 1 AND settled > 0 AND settled < ?1",
            params![as_i64(before)],
        )?)
    }

    /// Where buyers are forgotten: note since when each package is not
    /// live, and take the addresses off what stopped [`KEPT_AFTER`] before
    /// `now`: its members, the buyer of each order it was paid with and of
    /// each channel that ended as long ago, and the npubs of addresses
    /// named nowhere else. A package something may still pay into (a
    /// channel not ended; an order not settled or given up, or an address
    /// on the chain still looked at) keeps its members, to be carried when
    /// it is paid. Its sums, and the orders', are kept.
    pub fn forget_buyers(&self, now: u64) -> Result<Forgotten, Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let ids: Vec<(String, Option<i64>)> = {
            let mut query = tx.prepare("SELECT id, stopped FROM packages")?;
            query.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?.collect::<rusqlite::Result<_>>()?
        };
        for (id, stopped) in ids {
            let Some(package) = Store::package_in(&tx, &id)? else { continue };
            match (package.standing(now).holds(), stopped) {
                (true, Some(_)) => {
                    tx.execute("UPDATE packages SET stopped = NULL WHERE id = ?1", [&id])?;
                }
                (false, None) => {
                    let since = if package.until != 0 && package.until <= now { package.until } else { now };
                    tx.execute("UPDATE packages SET stopped = ?2 WHERE id = ?1", params![id, as_i64(since)])?;
                }
                _ => {}
            }
        }
        let before = as_i64(now.saturating_sub(KEPT_AFTER));
        let old = "SELECT id FROM packages WHERE stopped IS NOT NULL AND stopped <= ?1
                   AND id NOT IN (SELECT package FROM channels WHERE ended = 0 AND package IS NOT NULL)
                   AND id NOT IN (SELECT target FROM channels WHERE ended = 0 AND target IS NOT NULL)
                   AND id NOT IN (SELECT package FROM orders WHERE package IS NOT NULL AND ended = 0
                                  AND (settled = 0 OR method = 'onchain'))
                   AND id NOT IN (SELECT target FROM orders WHERE target IS NOT NULL AND ended = 0
                                  AND (settled = 0 OR method = 'onchain'))";
        let members = tx.execute(&format!("DELETE FROM members WHERE package IN ({old})"), [before])?;
        let orders = tx
            .execute(&format!("UPDATE orders SET buyer = '' WHERE buyer != '' AND package IN ({old})"), [before])?
            + tx.execute(
                "UPDATE orders SET buyer = '' WHERE buyer != '' AND package IS NULL AND ended != 0 AND ended <= ?1",
                [before],
            )?;
        let channels =
            tx.execute("UPDATE channels SET buyer = '' WHERE buyer != '' AND ended != 0 AND ended <= ?1", [before])?;
        let names = tx.execute(
            "DELETE FROM names WHERE address NOT IN (SELECT address FROM members)
             AND address NOT IN (SELECT buyer FROM orders) AND address NOT IN (SELECT buyer FROM channels)",
            [],
        )?;
        tx.commit()?;
        Ok(Forgotten { members, orders, channels, names })
    }

    /// Forget order `id`, which came to nothing: its token was not taken.
    /// One that is paid is not forgotten.
    pub fn order_drop(&self, id: &str) -> Result<(), Refused> {
        self.db().execute("DELETE FROM orders WHERE id = ?1 AND paid = 0", [id])?;
        Ok(())
    }

    /// What has arrived at `mint` in all, in sat.
    pub fn sold(&self, mint: &str) -> Result<u64, Refused> {
        let sat: i64 =
            self.db()
                .query_row("SELECT COALESCE(SUM(sat), 0) FROM credits WHERE mint = ?1", [mint], |row| row.get(0))?;
        Ok(as_u64(sat))
    }

    // ---- what was paid out ------------------------------------------------------

    fn withdrawals_where(
        db: &Connection,
        condition: &str,
        values: &[&dyn rusqlite::ToSql],
    ) -> rusqlite::Result<Vec<Withdrawal>> {
        let sql = format!(
            "SELECT id, created, mint, kind, sat, cost_sat, state, to_whom, quote, ended, token, ys FROM withdrawals \
             {condition}"
        );
        let mut query = db.prepare_cached(&sql)?;
        query
            .query_map(values, |row| {
                Ok(Withdrawal {
                    id: row.get(0)?,
                    created: as_u64(row.get(1)?),
                    mint: row.get(2)?,
                    kind: row.get(3)?,
                    sat: as_u64(row.get(4)?),
                    cost_sat: as_u64(row.get(5)?),
                    state: row.get(6)?,
                    to_whom: row.get(7)?,
                    quote: row.get(8)?,
                    ended: as_u64(row.get(9)?),
                    token: row.get(10)?,
                    ys: row.get(11)?,
                })
            })?
            .collect()
    }

    /// Something is about to leave the wallet: written down before the
    /// mint is asked, so that whatever happens then it is known what was
    /// under way. Its name.
    pub fn withdrawal_begin(&self, new: &NewWithdrawal<'_>, now: u64) -> Result<String, Refused> {
        let id = format!("w{}", hex(&random(8).map_err(|e| Refused::Store(e.to_string()))?));
        self.db().execute(
            "INSERT INTO withdrawals (id, created, mint, kind, sat, cost_sat, state, to_whom, quote)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'begun', ?7, ?8)",
            params![
                id,
                as_i64(now),
                new.mint,
                new.kind,
                as_i64(new.sat),
                as_i64(new.cost_most),
                new.to_whom,
                new.reference
            ],
        )?;
        Ok(id)
    }

    /// Withdrawal `id` came to an end: it is `done`; or it failed, and
    /// what was to leave did not. `cost_sat` is what left the wallet for it
    /// either way: for one that failed, what the mint took for the try, if
    /// anything.
    pub fn withdrawal_end(&self, id: &str, done: bool, cost_sat: u64, now: u64) -> Result<(), Refused> {
        let state = if done { "done" } else { "failed" };
        self.db().execute(
            "UPDATE withdrawals SET state = ?2, cost_sat = ?3, ended = ?4 WHERE id = ?1 AND state = 'begun'",
            params![id, state, as_i64(cost_sat), as_i64(now)],
        )?;
        Ok(())
    }

    /// `cost_sat` left the wallet at `mint` for nothing that was to leave
    /// it: what the mint took for something that was cut off (`kind`).
    pub fn withdrawal_lost(&self, mint: &str, kind: &str, cost_sat: u64, now: u64) -> Result<(), Refused> {
        let id = format!("w{}", hex(&random(8).map_err(|e| Refused::Store(e.to_string()))?));
        self.db().execute(
            "INSERT INTO withdrawals (id, created, mint, kind, sat, cost_sat, state, ended)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, 'failed', ?2)",
            params![id, as_i64(now), mint, kind, as_i64(cost_sat)],
        )?;
        Ok(())
    }

    /// What left the wallet so far for withdrawal `id`, which is under way:
    /// as it was measured, in place of the most it might be.
    pub fn withdrawal_cost(&self, id: &str, cost_sat: u64) -> Result<(), Refused> {
        self.db().execute(
            "UPDATE withdrawals SET cost_sat = ?2 WHERE id = ?1 AND state = 'begun'",
            params![id, as_i64(cost_sat)],
        )?;
        Ok(())
    }

    /// The token of withdrawal `id` was made, and is out: its text and its
    /// proofs (`ys`) are kept, and what it cost.
    pub fn withdrawal_token(&self, id: &str, token: &str, ys: &str, cost_sat: u64, now: u64) -> Result<(), Refused> {
        self.db().execute(
            "UPDATE withdrawals SET state = 'done', cost_sat = ?2, ended = ?3, token = ?4, ys = ?5
             WHERE id = ?1 AND kind = 'token' AND state = 'begun'",
            params![id, as_i64(cost_sat), as_i64(now), token, ys],
        )?;
        Ok(())
    }

    /// The token of withdrawal `id` was redeemed: it is out no more.
    pub fn withdrawal_redeemed(&self, id: &str) -> Result<(), Refused> {
        self.db().execute("UPDATE withdrawals SET token = NULL, ys = NULL WHERE id = ?1", [id])?;
        Ok(())
    }

    /// The token of withdrawal `id` was taken back, and `back` sat of it
    /// are the wallet's again: what it cost is what the mint took.
    pub fn withdrawal_back(&self, id: &str, back: u64, now: u64) -> Result<(), Refused> {
        self.db().execute(
            "UPDATE withdrawals SET state = 'back', cost_sat = MAX(cost_sat - ?2, 0), ended = ?3, token = NULL, ys = NULL
             WHERE id = ?1 AND kind = 'token' AND state = 'done' AND token IS NOT NULL",
            params![id, as_i64(back), as_i64(now)],
        )?;
        Ok(())
    }

    /// The tokens that are out, at `mint` or (None) at any: oldest first.
    pub fn tokens_out(&self, mint: Option<&str>) -> Result<Vec<Withdrawal>, Refused> {
        Ok(Store::withdrawals_where(
            &self.db(),
            "WHERE kind = 'token' AND state = 'done' AND token IS NOT NULL AND (?1 IS NULL OR mint = ?1)
             ORDER BY created, id",
            &[&mint],
        )?)
    }

    /// The withdrawal that paid `to_whom`, or is paying it: one that was
    /// begun or is done, not one that failed.
    pub fn withdrawal_to(&self, to_whom: &str) -> Result<Option<Withdrawal>, Refused> {
        Ok(Store::withdrawals_where(
            &self.db(),
            "WHERE to_whom = ?1 AND state IN ('begun', 'done') ORDER BY created LIMIT 1",
            &[&to_whom],
        )?
        .pop())
    }

    /// The newest withdrawals, `most` at most.
    pub fn withdrawals(&self, most: usize) -> Result<Vec<Withdrawal>, Refused> {
        let most = i64::try_from(most).unwrap_or(i64::MAX);
        Ok(Store::withdrawals_where(&self.db(), "ORDER BY created DESC, id LIMIT ?1", &[&most])?)
    }

    /// The withdrawals at `mint` that were begun and whose end is not
    /// known, oldest first.
    pub fn withdrawals_begun(&self, mint: &str) -> Result<Vec<Withdrawal>, Refused> {
        Ok(Store::withdrawals_where(&self.db(), "WHERE state = 'begun' AND mint = ?1 ORDER BY created, id", &[&mint])?)
    }

    /// What has left the wallet at `mint` in all, in sat, counting what is
    /// under way as gone, and what a try that failed or a token taken back
    /// cost.
    pub fn paid_out(&self, mint: &str) -> Result<u64, Refused> {
        let sat: i64 = self.db().query_row(
            "SELECT COALESCE(SUM(cost_sat), 0) FROM withdrawals WHERE mint = ?1",
            [mint],
            |row| row.get(0),
        )?;
        Ok(as_u64(sat))
    }

    /// Order `id` is paid: `paid_sat` arrived in the wallet. The one place
    /// where a payment becomes bytes, in one transaction: the credit, which
    /// can be there once; the package, new with its buyer in it, or the one
    /// that was to be added to; the order, paid. Asked again for an order
    /// that is paid, it changes nothing and gives the package, without a
    /// key.
    ///
    /// If the package to add to is gone or was taken back meanwhile, the
    /// buyer gets a package of its own: what arrived is not kept for
    /// nothing.
    pub fn order_settle(&self, id: &str, paid_sat: u64, now: u64) -> Result<Settled, Refused> {
        self.order_settle_by(id, paid_sat, now, None)
    }

    /// The same, with no end moved past `latest`, where it is given (the
    /// end of the carrier's [`Room`]): an order decided late, its mint
    /// slow, ends with the room all the same.
    pub fn order_settle_by(&self, id: &str, paid_sat: u64, now: u64, latest: Option<u64>) -> Result<Settled, Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let order = Store::orders_where(&tx, "WHERE id = ?1", &[&id])?.pop().ok_or(Refused::NoOrder)?;
        if order.paid {
            let package = match &order.package {
                Some(package) => Store::package_in(&tx, package)?,
                None => None,
            };
            let package = package.ok_or(Refused::NoPackage)?;
            return Ok(Settled {
                package,
                offer: order.offer,
                key: None,
                added: order.target.is_some() && order.target == order.package,
                paid_sat: order.paid_sat,
                fee_sat: order.fee_sat,
            });
        }
        let target = match &order.target {
            Some(target) => Store::package_in(&tx, target)?.filter(|package| !package.revoked),
            None => None,
        };
        let (package, key) = match target {
            Some(package) => {
                let granted = package.granted.saturating_add(order.bytes).min(MAX_BYTES);
                let until = until_with(order.term, Some(package.until), package.at(now));
                let until = ended_by(until, package.until, latest);
                tx.execute(
                    "UPDATE packages SET granted = ?2, until = ?3 WHERE id = ?1",
                    params![package.id, as_i64(granted), as_i64(until)],
                )?;
                Store::hold_in(&tx, &package.id, now)?;
                (package.id, None)
            }
            None => {
                let label = format!("bought: {}", order.offer);
                let until = ended_by(until_with(order.term, None, now), 0, latest);
                let (package, key) =
                    Store::grant_in(&tx, order.bytes, until, &[order.buyer], &label, now, Some(order.buyer))?;
                (package, Some(key))
            }
        };
        // What the token was worth, less what arrived and what was given
        // back as change, is what the mint took.
        let fee_sat = order.value.saturating_sub(paid_sat).saturating_sub(change_total(order.change.as_deref()));
        tx.execute(
            "INSERT INTO credits (key, at, sat, mint, of_order, package, bytes, days, seconds)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                format!("{}:{}", order.method, hex(&order.receipt)),
                as_i64(now),
                as_i64(paid_sat),
                order.mint,
                order.id,
                package,
                as_i64(order.bytes),
                term_columns(order.term).0,
                term_columns(order.term).1
            ],
        )?;
        tx.execute(
            "UPDATE orders SET paid = 1, paid_sat = ?2, fee_sat = ?3, settled = ?4, package = ?5, outputs = NULL WHERE id = ?1",
            params![order.id, as_i64(paid_sat), as_i64(fee_sat), as_i64(now), package],
        )?;
        let settled = Store::package_in(&tx, &package)?.ok_or(Refused::NoPackage)?;
        tx.commit()?;
        Ok(Settled { package: settled, offer: order.offer, added: key.is_none(), key, paid_sat, fee_sat })
    }

    /// `arrived` sat have come, in all, to the address of order `id`, which
    /// is paid on the chain, and are in the wallet. What arrives buys at
    /// the rate of what was ordered, whatever part or multiple of its price
    /// it is: so much of its bytes, and so much of its time. The first that
    /// arrives makes the package, with its buyer in it, or goes to the one
    /// that was to be added to; what arrives after is added to the same.
    /// One transaction for each arrival, with a credit whose key can exist
    /// once. None when `arrived` is no more than was credited already.
    pub fn order_credit(&self, id: &str, arrived: u64, now: u64) -> Result<Option<Credited>, Refused> {
        self.order_credit_by(id, arrived, now, None)
    }

    /// The same, with no end moved past `latest`, where it is given (the
    /// end of the carrier's [`Room`]): an address paid into late, given
    /// before there was a room, ends with the room all the same.
    pub fn order_credit_by(
        &self,
        id: &str,
        arrived: u64,
        now: u64,
        latest: Option<u64>,
    ) -> Result<Option<Credited>, Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let order = Store::orders_where(&tx, "WHERE id = ?1 AND method = 'onchain'", &[&id])?.pop();
        let order = order.ok_or(Refused::NoOrder)?;
        if arrived <= order.paid_sat {
            return Ok(None);
        }
        // Of the whole that has arrived, less what was credited of it: so
        // that parts add up to what the whole buys, to the byte.
        let part = |of: u64, sat: u64| -> u64 {
            let part = u128::from(of) * u128::from(sat) / u128::from(order.sat.max(1));
            u64::try_from(part).unwrap_or(u64::MAX).min(MAX_BYTES)
        };
        let seconds = order.term.seconds();
        let bytes = part(order.bytes, arrived) - part(order.bytes, order.paid_sat);
        let time = part(seconds, arrived) - part(seconds, order.paid_sat);
        // The package it went to before; or the one it was to be added to;
        // or, where that is gone or taken back, one of its own.
        let before = match order.package.as_ref().or(order.target.as_ref()) {
            Some(package) => Store::package_in(&tx, package)?.filter(|package| !package.revoked),
            None => None,
        };
        let package = match before {
            Some(package) => {
                let granted = package.granted.saturating_add(bytes).min(MAX_BYTES);
                // As an invoice's order: one without an end keeps none.
                let until = match (package.until, order.term.seconds()) {
                    (0, _) | (_, 0) => package.until,
                    (until, _) => until.max(package.at(now)).saturating_add(time),
                };
                let until = ended_by(until, package.until, latest);
                tx.execute(
                    "UPDATE packages SET granted = ?2, until = ?3 WHERE id = ?1",
                    params![package.id, as_i64(granted), as_i64(until)],
                )?;
                Store::hold_in(&tx, &package.id, now)?;
                package.id
            }
            None => {
                let label = format!("bought: {}", order.offer);
                let until = if order.term.seconds() == 0 { 0 } else { now.saturating_add(time.max(60)) };
                let until = ended_by(until, 0, latest);
                Store::grant_in(&tx, bytes.max(1), until, &[order.buyer], &label, now, Some(order.buyer))?.0
            }
        };
        // The part of the term it bought, as the order's is written.
        let (days, seconds) = match order.term {
            Term::Days(_) => (as_i64(time / 86_400), None),
            Term::Seconds(_) => (as_i64(time.div_ceil(86_400)), Some(as_i64(time))),
        };
        tx.execute(
            "INSERT INTO credits (key, at, sat, mint, of_order, package, bytes, days, seconds)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                format!("{}:{}:{arrived}", order.method, hex(&order.receipt)),
                as_i64(now),
                as_i64(arrived - order.paid_sat),
                order.mint,
                order.id,
                package,
                as_i64(bytes),
                days,
                seconds
            ],
        )?;
        tx.execute(
            "UPDATE orders SET paid = 1, paid_sat = ?2, package = ?3,
                               settled = CASE WHEN settled = 0 THEN ?4 ELSE settled END
             WHERE id = ?1",
            params![order.id, as_i64(arrived), package, as_i64(now)],
        )?;
        let package = Store::package_in(&tx, &package)?.ok_or(Refused::NoPackage)?;
        tx.commit()?;
        Ok(Some(Credited {
            package,
            offer: order.offer,
            first: order.paid_sat == 0,
            sat: arrived - order.paid_sat,
            bytes,
            arrived,
        }))
    }

    // ---- token keys -----------------------------------------------------------

    /// The generation token keys are made of now.
    pub fn token_generation(&self) -> Result<u32, Refused> {
        let kept: Option<i64> =
            self.db().query_row("SELECT generation FROM token_generation", [], |row| row.get(0)).optional()?;
        Ok(kept.and_then(|generation| u32::try_from(generation).ok()).unwrap_or(0))
    }

    /// Make `generation` the one token keys are made of, where it is later
    /// than the one they are: never back to keys that were left for a leak.
    /// The generation it is now.
    pub fn token_generation_set(&self, generation: u32) -> Result<u32, Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        tx.execute(
            "INSERT INTO token_generation (one, generation) VALUES (1, ?1)
             ON CONFLICT (one) DO UPDATE SET generation = MAX(generation, excluded.generation)",
            params![i64::from(generation)],
        )?;
        let now: i64 = tx.query_row("SELECT generation FROM token_generation", [], |row| row.get(0))?;
        tx.commit()?;
        Ok(u32::try_from(now).unwrap_or(u32::MAX))
    }

    /// The public keys of `period` and `generation`, with the denomination
    /// each is for, from the least up. Their secrets are read only where
    /// something is signed.
    pub fn token_publics(&self, period: u64, generation: u32) -> Result<Vec<(u64, Vec<u8>)>, Refused> {
        let db = self.db();
        let mut query =
            db.prepare_cached("SELECT sat, public FROM token_keys WHERE period = ?1 AND generation = ?2 ORDER BY sat")?;
        let keys = query
            .query_map(params![as_i64(period), i64::from(generation)], |row| Ok((as_u64(row.get(0)?), row.get(1)?)))?;
        Ok(keys.collect::<rusqlite::Result<_>>()?)
    }

    /// Keep `keys`, a period's keys of one generation, all of them or
    /// none: those kept already stay as they are.
    pub fn token_keys_keep(&self, keys: &[TokenKey]) -> Result<(), Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        for key in keys {
            tx.execute(
                "INSERT OR IGNORE INTO token_keys (period, generation, sat, id, public, secret)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    as_i64(key.period),
                    i64::from(key.generation),
                    as_i64(key.sat),
                    key.id.as_slice(),
                    key.public,
                    key.secret
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The secret of the token key whose id is `id`, if it is kept: read
    /// only where something is signed with it.
    pub fn token_secret(&self, id: &[u8; 32]) -> Result<Option<Vec<u8>>, Refused> {
        Ok(self
            .db()
            .query_row("SELECT secret FROM token_keys WHERE id = ?1", params![id.as_slice()], |row| row.get(0))
            .optional()?)
    }

    fn tokens_in(
        tx: &rusqlite::Transaction<'_>,
        owner: &str,
        tokens: &[BlindedToken],
        now: u64,
    ) -> rusqlite::Result<()> {
        for (position, token) in tokens.iter().enumerate() {
            tx.execute(
                "INSERT INTO tokens (owner, position, key, blinded, created) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![owner, as_i64(position as u64), token.key.as_slice(), token.blinded, as_i64(now)],
            )?;
        }
        Ok(())
    }

    /// The blinded messages `owner` sent, in their order, with what is
    /// signed of them.
    pub fn tokens_of(&self, owner: &str) -> Result<Vec<TokenAsked>, Refused> {
        let db = self.db();
        let mut query = db.prepare_cached(
            "SELECT position, key, blinded, signature FROM tokens WHERE owner = ?1 ORDER BY position",
        )?;
        let rows = query.query_map(params![owner], |row| {
            Ok(TokenAsked {
                position: u32::try_from(row.get::<_, i64>(0)?).unwrap_or(u32::MAX),
                key: row.get::<_, Vec<u8>>(1)?.try_into().unwrap_or([0; 32]),
                blinded: row.get(2)?,
                signature: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The blind signature of `owner`'s message at `position`, kept where
    /// there is none yet: signing again gives the same.
    pub fn token_signed(&self, owner: &str, position: u32, signature: &[u8]) -> Result<(), Refused> {
        self.db().execute(
            "UPDATE tokens SET signature = ?3 WHERE owner = ?1 AND position = ?2 AND signature IS NULL",
            params![owner, i64::from(position), signature],
        )?;
        Ok(())
    }

    /// The orders that are paid, and have messages that are not signed
    /// yet: paid in full, for one paid on the chain, where what arrives may
    /// be a part of the price.
    pub fn tokens_due(&self) -> Result<Vec<String>, Refused> {
        let db = self.db();
        let mut query = db.prepare_cached(
            "SELECT DISTINCT tokens.owner FROM tokens JOIN orders ON orders.id = tokens.owner
             WHERE tokens.signature IS NULL AND orders.paid = 1
               AND (orders.method <> 'onchain' OR orders.paid_sat >= orders.sat)
             ORDER BY tokens.owner",
        )?;
        let owners = query.query_map([], |row| row.get(0))?;
        Ok(owners.collect::<rusqlite::Result<_>>()?)
    }

    /// Forget the messages and signatures kept since before `before`, and
    /// those of orders and channels that are gone. How many went.
    pub fn tokens_forget(&self, before: u64) -> Result<usize, Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        tx.execute(
            "DELETE FROM channel_tokens WHERE created < ?1 OR channel NOT IN (SELECT id FROM channels)",
            params![as_i64(before)],
        )?;
        let gone = tx.execute(
            "DELETE FROM tokens WHERE created < ?1
               OR (owner NOT IN (SELECT id FROM orders)
                   AND owner NOT IN (SELECT channel || '/' || paid_to FROM channel_tokens))",
            params![as_i64(before)],
        )?;
        tx.commit()?;
        Ok(gone)
    }

    /// Forget the keys of the periods before `period`. How many went.
    pub fn token_keys_forget(&self, period: u64) -> Result<usize, Refused> {
        Ok(self.db().execute("DELETE FROM token_keys WHERE period < ?1", params![as_i64(period)])?)
    }

    /// A new key for the package order `id` made, for its buyer who asks
    /// again with the token that paid for it (the answer that carried the
    /// first key may never have arrived). The key before it opens nothing
    /// any more. None if the order made no package of its own (it was added
    /// to the one it was meant for), or the package was taken back.
    pub fn order_new_key(&self, id: &str) -> Result<Option<String>, Refused> {
        let key = hex(&random(32).map_err(|e| Refused::Store(e.to_string()))?);
        let changed = self.db().execute(
            "UPDATE packages SET key_hash = ?2 WHERE revoked = 0 AND id =
                 (SELECT package FROM orders WHERE id = ?1 AND paid = 1 AND (target IS NULL OR target <> package))",
            params![id, key_hash(&key)],
        )?;
        Ok((changed == 1).then_some(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn a(n: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfd00, n, 0, 0, 0, 0, 0, 1)
    }

    #[test]
    fn a_package_is_made_with_a_key_that_is_not_kept() {
        let store = Store::in_memory();
        let (id, key) = store.grant(1_000_000, 30, &[a(1), a(2)], "a friend", NOW).unwrap();
        assert!(id.len() == 17 && id.starts_with('p') && id[1..].bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()));
        let p = store.package(&id).unwrap().unwrap();
        assert_eq!((p.granted, p.used(), p.until, p.label.as_str()), (1_000_000, 0, NOW + 30 * 86_400, "a friend"));
        assert_eq!(p.members, vec![a(1), a(2)]);
        assert_eq!(p.standing(NOW), Standing::Live);
        let hash: Vec<u8> = store.db().query_row("SELECT key_hash FROM packages", [], |row| row.get(0)).unwrap();
        assert_eq!(hash, key_hash(&key));
        let dumped: String = store
            .db()
            .query_row("SELECT group_concat(id || label || granted, '') FROM packages", [], |row| row.get(0))
            .unwrap();
        assert!(!dumped.contains(&key));
        // Another package is another id and another key.
        let (other, other_key) = store.grant(1, 0, &[a(3)], "", NOW).unwrap();
        assert!(other != id && other_key != key);
        assert_eq!(store.package(&other).unwrap().unwrap().until, 0);
    }

    #[test]
    fn an_address_is_in_one_live_package_at_a_time() {
        let store = Store::in_memory();
        let (first, _) = store.grant(1000, 1, &[a(1)], "", NOW).unwrap();
        assert_eq!(store.grant(1000, 1, &[a(2), a(1)], "", NOW), Err(Refused::Elsewhere(a(1))));
        assert_eq!(store.packages().unwrap().len(), 1, "a refused grant leaves nothing behind");
        let (second, _) = store.grant(1000, 1, &[a(2)], "", NOW).unwrap();
        assert_eq!(store.set_members(&second, &[a(2), a(1)], NOW), Err(Refused::Elsewhere(a(1))));
        assert_eq!(store.package(&second).unwrap().unwrap().members, vec![a(2)], "nothing changed");
        // Once the first is over, its member may be moved.
        assert_eq!(store.set_members(&second, &[a(2), a(1)], NOW + 86_400), Ok(()));
        assert!(store.package(&first).unwrap().unwrap().members.is_empty());
        assert_eq!(store.package_of(a(1)).unwrap().unwrap().id, second);
        // And once a package is revoked, too.
        store.revoke(&second).unwrap();
        let (third, _) = store.grant(1000, 0, &[a(1)], "", NOW).unwrap();
        assert_eq!(store.package_of(a(1)).unwrap().unwrap().id, third);
        assert_eq!(store.set_members(&third, &[a(5), a(5)], NOW), Err(Refused::Members));
        let many: Vec<Ipv6Addr> = (10..10 + MAX_MEMBERS as u16 + 1).map(a).collect();
        assert_eq!(store.set_members(&third, &many, NOW), Err(Refused::Members));
        assert_eq!(store.set_members("p0000000000000000", &[a(9)], NOW), Err(Refused::NoPackage));
    }

    #[test]
    fn a_package_stands_by_its_bytes_its_time_and_the_operator() {
        let store = Store::in_memory();
        let (id, _) = store.grant(1000, 1, &[a(1)], "", NOW).unwrap();
        store.fold_usage(&id, 400, 500).unwrap();
        store.fold_usage(&id, 100, 100).unwrap();
        let p = store.package(&id).unwrap().unwrap();
        assert_eq!((p.used_in, p.used_out, p.left()), (400, 500, 100), "counts only grow");
        assert_eq!(p.standing(NOW), Standing::Live);
        assert_eq!(p.standing(NOW + 86_400), Standing::Over);
        store.fold_usage(&id, 500, 500).unwrap();
        assert_eq!(store.package(&id).unwrap().unwrap().standing(NOW), Standing::UsedUp);
        store.top_up(&id, 1000, 0, NOW).unwrap();
        assert_eq!(store.package(&id).unwrap().unwrap().standing(NOW), Standing::Live);
        // More days: from its end, or from now once that has passed.
        store.top_up(&id, 0, 2, NOW).unwrap();
        assert_eq!(store.package(&id).unwrap().unwrap().until, NOW + 3 * 86_400);
        assert_eq!(store.top_up(&id, 500, 0, NOW + 10 * 86_400), Err(Refused::Over), "bytes alone, when it is over");
        store.top_up(&id, 0, 1, NOW + 10 * 86_400).unwrap();
        assert_eq!(store.package(&id).unwrap().unwrap().until, NOW + 11 * 86_400);
        store.revoke(&id).unwrap();
        assert_eq!(store.package(&id).unwrap().unwrap().standing(NOW), Standing::Revoked);
        assert_eq!(store.revoke("p0000000000000000"), Err(Refused::NoPackage));
        assert_eq!(store.top_up(&id, MAX_BYTES, 0, NOW), Err(Refused::TooMuch));
        assert_eq!(store.grant(0, 1, &[a(7)], "", NOW), Err(Refused::TooMuch));
        assert_eq!(store.grant(MAX_BYTES + 1, 1, &[a(7)], "", NOW), Err(Refused::TooMuch));
    }

    /// A pause holds the packages as they were when it began, and gives
    /// them the time it lasted when it ends.
    #[test]
    fn a_pause_holds_the_packages_and_gives_their_time_back() {
        let store = Store::in_memory();
        let (live, _) = store.grant(1000, 1, &[a(1)], "", NOW).unwrap();
        let (forever, _) = store.grant(1000, 0, &[a(2)], "", NOW).unwrap();
        let (used, _) = store.grant(1000, 1, &[a(3)], "", NOW).unwrap();
        store.fold_usage(&used, 1000, 0).unwrap();
        let (over, _) = store.grant(1000, 1, &[a(4)], "", NOW - 2 * 86_400).unwrap();
        let (taken, _) = store.grant(1000, 1, &[a(5)], "", NOW).unwrap();
        store.revoke(&taken).unwrap();
        let (topped, _) = store.grant(1000, 1, &[a(7)], "", NOW).unwrap();
        let (revived, _) = store.grant(1000, 1, &[a(8)], "", NOW).unwrap();
        store.fold_usage(&revived, 1000, 0).unwrap();
        assert_eq!(store.paused().unwrap(), None);
        assert_eq!(store.resume(NOW).unwrap(), None, "no pause, nothing to end");

        let start = NOW + 3600;
        assert_eq!(store.pause(start).unwrap(), start);
        assert_eq!(store.pause(start + 60).unwrap(), start, "paused already: from when it began");
        assert_eq!(store.paused().unwrap(), Some(start));
        let standing = |id: &str, at: u64| store.package(id).unwrap().unwrap().standing(at);
        // Past its end on the clock, and paused all the same: its end moves.
        assert_eq!(standing(&live, start + 86_400), Standing::Paused);
        assert!(Standing::Paused.holds() && !Standing::Over.holds());
        assert_eq!(standing(&forever, start), Standing::Paused);
        assert_eq!(standing(&used, start), Standing::UsedUp);
        assert_eq!(standing(&over, start), Standing::Over);
        assert_eq!(standing(&taken, start), Standing::Revoked);
        // Bytes alone are taken for one paused past its end on the clock;
        // days are added to its end, as the pause is when it ends.
        store.top_up(&live, 10, 0, start + 86_400).unwrap();
        store.top_up(&topped, 0, 1, start + 86_400).unwrap();
        assert_eq!(store.package(&topped).unwrap().unwrap().until, NOW + 2 * 86_400);
        // One over before the pause, given days in it: held from then, and
        // that time added when it ends. One used up, given bytes: the same.
        store.top_up(&over, 0, 1, start + 60).unwrap();
        assert_eq!(standing(&over, start + 60), Standing::Paused);
        assert_eq!(standing(&revived, start + 3600), Standing::UsedUp, "used up when it began: not held");
        store.top_up(&revived, 500, 0, start + 3600).unwrap();
        assert_eq!(standing(&revived, start + 3600), Standing::Paused);
        // One granted in the pause is paused from then on.
        let (late, _) = store.grant(1000, 1, &[a(6)], "", start + 1800).unwrap();
        assert_eq!(standing(&late, start + 1800), Standing::Paused);
        // A member's address stays its package's: it is not over.
        assert_eq!(store.grant(1000, 1, &[a(1)], "", start + 60), Err(Refused::Elsewhere(a(1))));

        let end = start + 7200;
        assert_eq!(store.resume(end).unwrap(), Some(7200));
        assert_eq!(store.paused().unwrap(), None);
        assert_eq!(store.resume(end + 60).unwrap(), None, "resumed already");
        let until = |id: &str| store.package(id).unwrap().unwrap().until;
        assert_eq!(until(&live), NOW + 86_400 + 7200);
        assert_eq!(until(&late), start + 1800 + 86_400 + 5400, "from when it was granted");
        assert_eq!(until(&forever), 0);
        assert_eq!(until(&used), NOW + 86_400, "used up when it began: not paused");
        assert_eq!(until(&topped), NOW + 2 * 86_400 + 7200);
        assert_eq!(until(&over), start + 86_400 + 7200, "a day from when it was resumed");
        assert_eq!(until(&revived), NOW + 86_400 + 3600, "held for the last hour of it alone");
        assert_eq!(until(&taken), NOW + 86_400);
        assert_eq!(standing(&live, end), Standing::Live);
        assert_eq!(standing(&live, NOW + 86_400 + 7199), Standing::Live);
        assert_eq!(standing(&live, NOW + 86_400 + 7200), Standing::Over);

        // Another pause, kept apart from the first.
        assert_eq!(store.pause(end + 100).unwrap(), end + 100);
        assert_eq!(store.resume(end + 160).unwrap(), Some(60));
        assert_eq!(until(&live), NOW + 86_400 + 7260);
    }

    #[test]
    fn a_key_finds_its_package_and_an_address_may_move_itself() {
        let store = Store::in_memory();
        let (first, first_key) = store.grant(1000, 0, &[a(1)], "", NOW).unwrap();
        let (second, second_key) = store.grant(1000, 0, &[a(2)], "", NOW).unwrap();
        assert_eq!(store.package_with_key(&first_key).unwrap().unwrap().id, first);
        assert_eq!(store.package_with_key(&second_key).unwrap().unwrap().id, second);
        for wrong in ["", "00", &first_key[..63], &format!("{first_key}0"), &first_key.to_uppercase()] {
            assert_eq!(store.package_with_key(wrong).unwrap(), None, "{wrong:?}");
        }
        // Whoever holds the second key cannot take a(1) from the first, live
        // package; a(1) itself, asking, can move.
        assert_eq!(store.set_members_for(&second, &[a(2), a(1)], NOW, None), Err(Refused::Elsewhere(a(1))));
        assert_eq!(store.set_members_for(&second, &[a(2), a(1)], NOW, Some(a(3))), Err(Refused::Elsewhere(a(1))));
        assert_eq!(store.set_members_for(&second, &[a(2), a(1)], NOW, Some(a(1))), Ok(()));
        assert_eq!(store.package_of(a(1)).unwrap().unwrap().id, second);
        assert!(store.package(&first).unwrap().unwrap().members.is_empty());
        // A key holder's change: the caller in, out of where it was; others out.
        let changed = store.change_members(&first_key, Some(a(2)), &[], NOW).unwrap();
        assert_eq!(changed.members, vec![a(2)]);
        assert_eq!(store.package_of(a(2)).unwrap().unwrap().id, first);
        let changed = store.change_members(&first_key, None, &[a(2), a(9)], NOW).unwrap();
        assert!(changed.members.is_empty());
        assert_eq!(store.change_members("0", None, &[], NOW), Err(Refused::NoPackage));
        store.set_members(&second, &[a(2), a(1)], NOW).unwrap();
        // And an address can always leave, whoever put it there.
        assert_eq!(store.leave(a(1)), Ok(Some(second.clone())));
        assert_eq!(store.package_of(a(1)).unwrap(), None);
        assert_eq!(store.leave(a(1)), Ok(None));
        assert_eq!(store.package(&second).unwrap().unwrap().members, vec![a(2)]);
    }

    /// A term in seconds is kept as it is, beside the days it reaches into,
    /// which a service from before reads; and so is what it buys.
    #[test]
    fn a_term_in_seconds_is_kept_with_its_days() {
        let store = Store::in_memory();
        let new = NewOrder {
            buyer: a(1),
            mint: "https://mint.example",
            offer: "90m",
            bytes: 1000,
            sat: 10,
            term: Term::Seconds(5400),
            target: None,
            receipt: &[7; 32],
            value: 10,
            inputs: "[]",
            change: None,
        };
        store.order_begin("o1", &new, NOW).unwrap();
        assert_eq!(store.order("o1").unwrap().unwrap().term, Term::Seconds(5400));
        let columns = |table: &str| -> (i64, Option<i64>) {
            store
                .db()
                .query_row(&format!("SELECT days, seconds FROM {table}"), [], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
        };
        assert_eq!(columns("orders"), (1, Some(5400)));
        let settled = store.order_settle("o1", 10, NOW).unwrap();
        assert_eq!(settled.package.until, NOW + 5400);
        assert_eq!(columns("credits"), (1, Some(5400)));
    }

    /// What is owed is what the live packages may still use and what the
    /// orders not yet paid are for. Under a room, an order is begun only
    /// where its package, or the one it adds to, ends by the room's end
    /// though granted a margin later, and its bytes fit with what is owed.
    /// A pause's end gives back no time past the room's end.
    #[test]
    fn under_a_room_an_order_fits_or_is_refused() {
        fn order<'a>(receipt: &'a [u8; 32], bytes: u64, term: Term, target: Option<&'a str>) -> NewOrder<'a> {
            NewOrder {
                buyer: a(9),
                mint: "https://mint.example",
                offer: "o",
                bytes,
                sat: 10,
                term,
                target,
                receipt,
                value: 10,
                inputs: "[]",
                change: None,
            }
        }
        let store = Store::in_memory();
        let (live, _) = store.grant(1000, 1, &[a(1)], "", NOW).unwrap();
        store.fold_usage(&live, 300, 100).unwrap();
        let (used, _) = store.grant(1000, 1, &[a(2)], "", NOW).unwrap();
        store.fold_usage(&used, 1000, 0).unwrap();
        let (over, _) = store.grant(1000, 1, &[a(3)], "", NOW - 2 * 86_400).unwrap();
        let (taken, _) = store.grant(1000, 1, &[a(4)], "", NOW).unwrap();
        store.revoke(&taken).unwrap();
        assert_eq!(store.owed(NOW).unwrap(), 600, "what the live one may still use");

        let (hour, three_hours) = (Term::Seconds(3600), Term::Seconds(3 * 3600));
        let room = Room { until: NOW + 2 * 3600, bytes: 1600 };
        let begin = |id: &str, new: &NewOrder<'_>, room: Option<Room>| store.order_begin_with(id, new, &[], NOW, room);
        assert!(matches!(begin("o1", &order(&[1; 32], 1000, hour, None), Some(room)), Ok(Begun::New(_))));
        assert_eq!(store.owed(NOW).unwrap(), 1600, "and what an open order is for");
        assert_eq!(begin("o2", &order(&[2; 32], 1, hour, None), Some(room)), Err(Refused::NoRoom), "no bytes left");
        assert!(matches!(begin("o1", &order(&[1; 32], 1000, hour, None), Some(room)), Ok(Begun::Known(_))));
        assert!(matches!(begin("o2", &order(&[2; 32], 1, hour, None), None), Ok(Begun::New(_))), "no room, no bound");
        store.order_drop("o2").unwrap();

        let roomy = Room { bytes: u64::MAX, ..room };
        let late = |receipt, term| begin("o3", &order(receipt, 1, term, None), Some(roomy));
        assert_eq!(late(&[3; 32], three_hours), Err(Refused::NoRoom), "past the room's end");
        assert_eq!(late(&[3; 32], Term::Days(1)), Err(Refused::NoRoom));
        assert_eq!(
            late(&[3; 32], Term::Seconds(2 * 3600 - SALE_MARGIN as u32 + 1)),
            Err(Refused::NoRoom),
            "the margin"
        );
        assert!(matches!(late(&[3; 32], Term::Seconds(2 * 3600 - SALE_MARGIN as u32)), Ok(Begun::New(_))));
        store.order_drop("o3").unwrap();

        // Added to: by the end of the package it adds to.
        let package = store.order_settle("o1", 10, NOW).unwrap().package;
        assert_eq!(package.until, NOW + 3600);
        let top_up = |id: &str, receipt| begin(id, &order(receipt, 1, hour, Some(&package.id)), Some(roomy));
        assert!(matches!(top_up("o4", &[4; 32]), Ok(Begun::New(_))));
        assert_eq!(store.order_settle("o4", 10, NOW).unwrap().package.until, NOW + 2 * 3600, "the room's end");
        assert_eq!(top_up("o5", &[5; 32]), Err(Refused::NoRoom), "an hour more would end past it");
        let nowhere = begin("o5", &order(&[5; 32], 1, hour, Some("p0000000000000000")), Some(roomy));
        assert_eq!(nowhere, Err(Refused::NoRoom), "added to what is not there");
        assert_eq!(late(&[3; 32], hour), Ok(Begun::New("o3".into())));

        // Decided late, its mint slow: it ends with the room all the same.
        let settled = store.order_settle_by("o3", 10, NOW + 6000, Some(room.until)).unwrap();
        assert_eq!(settled.package.until, room.until);
        assert_eq!(ended_by(NOW + 9000, NOW + 3000, Some(NOW + 7200)), NOW + 7200);
        assert_eq!(ended_by(NOW + 9000, NOW + 8000, Some(NOW + 7200)), NOW + 8000, "past it before: stays");
        assert_eq!(ended_by(0, 0, Some(NOW + 7200)), 0, "none stays none");
        assert_eq!(ended_by(NOW + 9000, 0, None), NOW + 9000);

        // Added to one over by time: what is left of it comes back to life,
        // and counts with what is owed.
        let owed = store.owed(NOW).unwrap();
        let revive = |receipt, bytes| {
            let room = Room { bytes: owed + bytes, ..roomy };
            begin("o6", &order(receipt, 10, hour, Some(&over)), Some(room))
        };
        assert_eq!(revive(&[6; 32], 1009), Err(Refused::NoRoom), "its 1000 bytes left, and 10 more");
        assert!(matches!(revive(&[6; 32], 1010), Ok(Begun::New(_))));

        // A pause gives back no time past the room's end; an end past it
        // already stays, and gets no more.
        store.pause(NOW + 60).unwrap();
        assert_eq!(store.resume_by(NOW + 1860, Some(room.until)).unwrap(), Some(1800));
        assert_eq!(store.package(&package.id).unwrap().unwrap().until, room.until);
        assert_eq!(store.package(&live).unwrap().unwrap().until, NOW + 86_400);
        store.pause(NOW + 2000).unwrap();
        store.resume_by(NOW + 2100, None).unwrap();
        assert_eq!(store.package(&live).unwrap().unwrap().until, NOW + 86_400 + 100, "no room, no bound");
    }

    #[test]
    fn an_end_counts_from_the_later_of_now_and_the_end_there_is() {
        let (hour, day) = (Term::Seconds(3600), Term::Days(1));
        assert_eq!(until_with(hour, None, NOW), NOW + 3600);
        assert_eq!(until_with(day, None, NOW), NOW + 86_400);
        assert_eq!(until_with(hour, Some(NOW + 10), NOW), NOW + 3610, "from its end");
        assert_eq!(until_with(hour, Some(NOW - 10), NOW), NOW + 3600, "from now, its end passed");
        assert_eq!(until_with(hour, Some(0), NOW), 0, "a package without an end keeps none");
        assert_eq!(until_with(Term::Days(0), Some(NOW + 10), NOW), NOW + 10, "a term of nothing adds nothing");
        assert_eq!(until_with(Term::Days(0), None, NOW), 0, "and grants no end");
    }

    #[test]
    fn an_order_becomes_a_package_once() {
        let store = Store::in_memory();
        fn order<'a>(receipt: &'a [u8; 32], target: Option<&'a str>) -> NewOrder<'a> {
            NewOrder {
                buyer: a(1),
                mint: "https://mint.example",
                offer: "1gb",
                bytes: 1000,
                sat: 10,
                term: Term::Days(1),
                target,
                receipt,
                value: 11,
                inputs: "[]",
                change: None,
            }
        }
        assert_eq!(store.order_begin("o1", &order(&[1; 32], None), NOW), Ok(Begun::New("o1".into())));
        // The same token again begins nothing: the order there is.
        let Ok(Begun::Known(known)) = store.order_begin("o2", &order(&[1; 32], None), NOW) else { panic!() };
        assert_eq!((known.id.as_str(), known.paid, known.value), ("o1", false, 11));
        assert_eq!(store.orders_open().unwrap().len(), 1);
        let settled = store.order_settle("o1", 10, NOW).unwrap();
        assert_eq!((settled.paid_sat, settled.fee_sat, settled.added, settled.offer.as_str()), (10, 1, false, "1gb"));
        assert_eq!((settled.package.granted, settled.package.members.clone()), (1000, vec![a(1)]));
        let key = settled.key.clone().unwrap();
        assert_eq!(store.package_with_key(&key).unwrap().unwrap().id, settled.package.id);
        // Settled again, nothing is added and no key is given.
        let again = store.order_settle("o1", 10, NOW).unwrap();
        assert_eq!(
            (again.key.clone(), again.package.granted, store.sold("https://mint.example")),
            (None, 1000, Ok(10))
        );
        assert_eq!(store.packages().unwrap().len(), 1);
        assert!(store.orders_open().unwrap().is_empty());
        store.order_drop("o1").unwrap();
        assert!(store.order("o1").unwrap().unwrap().paid, "a paid order is not forgotten");
        // A new key for its buyer; the one before opens nothing.
        let new_key = store.order_new_key("o1").unwrap().unwrap();
        assert_eq!(store.package_with_key(&key).unwrap(), None);
        assert_eq!(store.package_with_key(&new_key).unwrap().unwrap().id, settled.package.id);
        // Added to a package: its bytes and days, and no key.
        let (target, _) = store.grant(500, 2, &[a(2)], "", NOW).unwrap();
        store.order_begin("o3", &order(&[3; 32], Some(&target)), NOW).unwrap();
        let added = store.order_settle("o3", 10, NOW).unwrap();
        assert!(added.added && added.key.is_none());
        assert_eq!((added.package.granted, added.package.until), (1500, NOW + 3 * 86_400));
        assert_eq!(store.order_new_key("o3"), Ok(None), "it made no package of its own");
        // The package to add to was taken back meanwhile: what arrived is
        // not kept for nothing, and its buyer can get that package's key.
        store.order_begin("o4", &order(&[4; 32], Some(&target)), NOW).unwrap();
        store.revoke(&target).unwrap();
        let own = store.order_settle("o4", 10, NOW).unwrap();
        assert!(!own.added && own.package.id != target && own.key.is_some());
        // Live and paid for: the o1 package and o4's own; the target was
        // paid into, and then taken back; a package given away and never
        // paid for does not count.
        store.grant(500, 2, &[a(5)], "", NOW).unwrap();
        assert_eq!(store.active_paid(NOW), Ok(2));
        assert_eq!(store.active_paid(NOW + 3 * 86_400), Ok(0), "over");
        // A channel's package counts from its first payment, before the
        // channel is collected and leaves a credit.
        let (paid_by_channel, _) = store.grant(500, 1, &[a(6)], "", NOW).unwrap();
        store
            .db()
            .execute(
                "INSERT INTO channels (id, created, buyer, mint, params, funding, capacity, expiry, closes, package)
                 VALUES ('c1', ?1, ?2, 'https://mint.example', '{}', '[]', 100, ?3, ?3, ?4)",
                params![as_i64(NOW), a(6).to_string(), as_i64(NOW + 86_400), paid_by_channel],
            )
            .unwrap();
        assert_eq!(store.active_paid(NOW), Ok(3));
        store.revoke(&paid_by_channel).unwrap();
        assert_eq!(store.active_paid(NOW), Ok(2), "revoked");
        let again = store.order_new_key("o4").unwrap().unwrap();
        assert_eq!(store.package_with_key(&again).unwrap().unwrap().id, own.package.id);
        // An order that is not there, and one that came to nothing.
        assert_eq!(store.order_settle("o9", 10, NOW), Err(Refused::NoOrder));
        store.order_begin("o5", &order(&[5; 32], None), NOW).unwrap();
        store.order_keep_outputs("o5", "[1]").unwrap();
        assert_eq!(store.orders_open().unwrap()[0].outputs.as_deref(), Some("[1]"));
        store.order_drop("o5").unwrap();
        assert_eq!(store.order("o5").unwrap(), None);
        assert_eq!(store.order_keep_outputs("o5", "[1]"), Err(Refused::NoOrder));
        assert_eq!(store.orders(2).unwrap().len(), 2);
    }

    #[test]
    fn the_store_outlives_the_service() {
        let dir = std::env::temp_dir().join(format!("fips-exit-payd-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("payd.db");
        let id = {
            let store = Store::open(&path).unwrap();
            let (id, _) = store.grant(5000, 0, &[a(1)], "kept", NOW).unwrap();
            store.fold_usage(&id, 10, 20).unwrap();
            id
        };
        let store = Store::open(&path).unwrap();
        let p = store.package(&id).unwrap().unwrap();
        assert_eq!((p.used_in, p.used_out, p.label.as_str(), p.members.clone()), (10, 20, "kept", vec![a(1)]));
        let version: i64 = store.db().pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, SCHEMA.len() as i64);
        // A name, kept too.
        store.remember(a(1), "npub1kept").unwrap();
        drop(store);
        let store = Store::open(&path).unwrap();
        assert_eq!(store.name_of(a(1)), "npub1kept");
        assert_eq!(store.name_of(a(2)), a(2).to_string());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Where buyers are forgotten: what stopped long enough ago keeps its
    /// sums and loses its addresses; what is live, or still paid into, or
    /// came back, keeps them.
    #[test]
    fn forgotten_buyers_leave_only_the_sums() {
        let store = Store::in_memory();
        fn order<'a>(buyer: Ipv6Addr, receipt: &'a [u8; 32], target: Option<&'a str>) -> NewOrder<'a> {
            NewOrder {
                buyer,
                mint: "https://mint.example",
                offer: "1gb",
                bytes: 1000,
                sat: 10,
                term: Term::Days(1),
                target,
                receipt,
                value: 10,
                inputs: "[]",
                change: None,
            }
        }
        // Bought, for a day; given, without an end; paid into by a channel
        // still open; to be added to by an order not paid yet; taken back.
        store.order_begin("o1", &order(a(1), &[1; 32], None), NOW).unwrap();
        let old = store.order_settle("o1", 10, NOW).unwrap().package.id;
        store.fold_usage(&old, 300, 400).unwrap();
        let (live, _) = store.grant(1000, 0, &[a(2)], "", NOW).unwrap();
        let (channeled, _) = store.grant(500, 1, &[a(3)], "", NOW).unwrap();
        let (targeted, _) = store.grant(500, 1, &[a(4)], "", NOW).unwrap();
        let (revoked, _) = store.grant(500, 1, &[a(5)], "", NOW).unwrap();
        store.revoke(&revoked).unwrap();
        store.order_begin("o2", &order(a(4), &[2; 32], Some(&targeted)), NOW).unwrap();
        // An order given up, and a channel that ended.
        store.order_begin("o3", &order(a(7), &[3; 32], None), NOW).unwrap();
        let channel =
            "INSERT INTO channels (id, created, buyer, mint, params, funding, capacity, expiry, closes, package)
                       VALUES (?1, ?2, ?3, 'https://mint.example', '{}', '[]', 100, ?4, ?4, ?5)";
        {
            let db = store.db();
            db.execute("UPDATE orders SET ended = ?1 WHERE id = 'o3'", [as_i64(NOW)]).unwrap();
            db.execute(channel, params!["c1", as_i64(NOW), a(3).to_string(), as_i64(NOW + 86_400), channeled]).unwrap();
            db.execute(channel, params!["c2", as_i64(NOW), a(6).to_string(), as_i64(NOW + 86_400), None::<String>])
                .unwrap();
            db.execute("UPDATE channels SET state = 'collected', ended = ?1 WHERE id = 'c2'", [as_i64(NOW + 1)])
                .unwrap();
        }
        for n in 1..=7 {
            store.remember(a(n), &format!("npub1buyer{n}")).unwrap();
        }
        let buyer = |id: &str| store.order(id).unwrap().unwrap().buyer;

        // Nothing is forgotten before its time: the one taken back is seen
        // to be so from now.
        assert_eq!(store.forget_buyers(NOW), Ok(Forgotten::default()));
        let day = 86_400;
        assert_eq!(store.forget_buyers(NOW + KEPT_AFTER - 1), Ok(Forgotten::default()));
        // The day's package ended at its end, NOW + 1 day: forgotten a week
        // after that, with the one taken back, its order, the order given
        // up, the channel that ended, and the npubs named nowhere else.
        let gone = store.forget_buyers(NOW + day + KEPT_AFTER).unwrap();
        assert_eq!(gone, Forgotten { members: 2, orders: 2, channels: 1, names: 4 });
        assert_eq!(store.package_of(a(1)).unwrap(), None);
        assert_eq!(store.package_of(a(5)).unwrap(), None);
        assert_eq!((buyer("o1"), buyer("o3")), (Ipv6Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED));
        assert_eq!(buyer("o2"), a(4), "not paid yet");
        for n in [1, 5, 6, 7] {
            assert_eq!(store.name_of(a(n)), a(n).to_string(), "{n}");
        }
        // The sums are kept.
        let kept = store.package(&old).unwrap().unwrap();
        assert_eq!((kept.granted, kept.used_in, kept.used_out, kept.members.len()), (1000, 300, 400, 0));
        assert!(store.order("o1").unwrap().unwrap().paid);
        assert_eq!(store.sold("https://mint.example"), Ok(10));
        // Live, paid into by an open channel, or to be added to: kept.
        assert_eq!(store.package_of(a(2)).unwrap().map(|p| p.id), Some(live.clone()));
        assert_eq!(store.package_of(a(3)).unwrap().map(|p| p.id), Some(channeled.clone()));
        assert_eq!(store.package_of(a(4)).unwrap().map(|p| p.id), Some(targeted.clone()));
        assert_eq!(store.name_of(a(2)), "npub1buyer2");
        // The order is paid: the package is live again, and its end is
        // counted afresh.
        let later = NOW + day + KEPT_AFTER;
        store.order_settle("o2", 10, later).unwrap();
        assert_eq!(store.forget_buyers(later + 1), Ok(Forgotten::default()));
        let ends = store.package(&targeted).unwrap().unwrap().until;
        assert_eq!(store.forget_buyers(ends + KEPT_AFTER - 1), Ok(Forgotten::default()));
        // The channel ends: then its package and its buyer go too.
        store.db().execute("UPDATE channels SET state = 'empty', ended = ?1 WHERE id = 'c1'", [as_i64(ends)]).unwrap();
        let gone = store.forget_buyers(ends + KEPT_AFTER).unwrap();
        assert_eq!(gone, Forgotten { members: 2, orders: 1, channels: 1, names: 2 });
        assert_eq!((store.package_of(a(3)).unwrap(), store.package_of(a(4)).unwrap()), (None, None));
        assert_eq!(store.package_of(a(2)).unwrap().map(|p| p.id), Some(live), "live without an end");
        assert_eq!(store.forget_buyers(ends + KEPT_AFTER + 1), Ok(Forgotten::default()), "once");
    }

    /// A package an address on the chain may still pay into keeps its
    /// buyer; and a package that came back to life and stopped again
    /// between two looks is counted from its last life.
    #[test]
    fn forgotten_buyers_wait_for_what_may_still_pay() {
        let store = Store::in_memory();
        let day = 86_400;
        let address = NewInvoice {
            method: ONCHAIN,
            buyer: a(1),
            mint: "https://mint.example",
            offer: "1gb",
            bytes: 1000,
            sat: 10,
            term: Term::Days(1),
            target: None,
            quote: "q1",
            quote_key: None,
            request: "bc1qexample",
            expires: NOW + 2 * day,
        };
        store.invoice_begin("o1", &address, NOW).unwrap();
        let bought = store.order_credit("o1", 10, NOW).unwrap().unwrap().package.id;
        store.grant(1000, 1, &[a(2)], "", NOW).unwrap();
        assert_eq!(store.forget_buyers(NOW + day), Ok(Forgotten::default()));
        // A week after both ended: the address is still looked at, and what
        // comes to it goes to that package.
        let later = NOW + day + KEPT_AFTER;
        let gone = store.forget_buyers(later).unwrap();
        assert_eq!(gone, Forgotten { members: 1, orders: 0, channels: 0, names: 0 }, "the given one alone");
        assert_eq!(store.package_of(a(1)).unwrap().map(|p| p.id), Some(bought.clone()));
        assert_eq!(store.order("o1").unwrap().unwrap().buyer, a(1));
        // Nothing more is looked for there: forgotten.
        store.invoice_end("o1", later).unwrap();
        let gone = store.forget_buyers(later + 1).unwrap();
        assert_eq!(gone, Forgotten { members: 1, orders: 1, channels: 0, names: 0 });

        // Topped up a week after it was found over, and used up again
        // before the next look: a week from now, not from before.
        let (back, _) = store.grant(1000, 1, &[a(3)], "", later).unwrap();
        assert_eq!(store.forget_buyers(later + day), Ok(Forgotten::default()));
        let revived = later + day + KEPT_AFTER + 60;
        store.top_up(&back, 1000, 1, revived).unwrap();
        store.fold_usage(&back, 1000, 1000).unwrap();
        assert_eq!(store.forget_buyers(revived + 600), Ok(Forgotten::default()), "its last life was just now");
        assert_eq!(store.package_of(a(3)).unwrap().map(|p| p.id), Some(back.clone()));
        let gone = store.forget_buyers(revived + 600 + KEPT_AFTER).unwrap();
        assert_eq!(gone, Forgotten { members: 1, orders: 0, channels: 0, names: 0 });
    }
}
