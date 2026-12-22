//! The exit's own Cashu wallet: where what is paid arrives, as ecash at the
//! mints the operator accepts (`MINTS`).
//!
//! The wallet is the wallet library's (cdk): nothing of blind signatures is
//! written here. What is here is what the exit needs around it: a seed kept
//! as words, one wallet for each accepted mint, what can be said of a token
//! before anything is asked of the mint, and one question the library does
//! not put by itself: did the mint sign what *this* wallet asked for in
//! exchange for a token? After an answer of the mint's was lost, the library
//! goes by whether the token's proofs are spent, whoever spent them: it
//! then either cannot finish, or, where the mint cannot say what it signed,
//! counts the token as received. The exit asks the mint what it signed for
//! this wallet, and grants only that (see `orders`).
//!
//! Two files in the service's state directory: `seed`, 24 words (BIP-39),
//! and `wallet.db`, the library's store. Whoever has the seed has what the
//! wallet holds, and can find it again at the mints with any wallet that
//! restores from a seed (NUT-13).
//!
//! What is paid by Lightning arrives the same way: the mint gives an invoice
//! (a quote), and once that is paid the wallet mints ecash for it. A quote
//! is locked to a key of the wallet's (NUT-20, where the mint has it), so
//! that nobody else mints what was paid.
//!
//! What the wallet holds leaves it in two ways, both the library's: as a
//! token, which is ecash for whoever has its text; or by the mint paying a
//! Lightning invoice for it (a melt, NUT-05). Nothing here decides that
//! either happens: `payouts` does, for the operator.
//!
//! What the wallet asks a mint to sign follows from the seed and a counter
//! in the wallet's file. A file that is behind its seed's use (a new one, or
//! an old copy put back) would ask for what the mint has signed already:
//! the mint refuses that, and what it signed before must not be taken for
//! a payment. So before anything is sold at a mint the wallet's next
//! requests are asked about there, and a wallet that is behind counts again
//! from its seed first. One wallet for a seed: two at once are each behind
//! the other.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use cdk::amount::SplitTarget;
use cdk::cdk_database::WalletDatabase;
use cdk::mint_url::MintUrl;
use cdk::nuts::nut00::KnownMethod;
use cdk::nuts::nut04::MintMethodOptions;
use cdk::nuts::{
    BlindedMessage, CheckStateRequest, CurrencyUnit, MeltOptions, MeltQuoteState, MintQuoteState, PaymentMethod,
    PreMintSecrets, ProofsMethods, PublicKey, RestoreRequest, SecretKey, State, Token,
};
use cdk::wallet::types::{
    KeysetLoadPolicy, OperationData, ReceiveSagaState, SendSagaState, TransactionDirection, TransactionId,
    TransactionStatus, WalletSagaState,
};
use cdk::wallet::{ReceiveOptions, Restored, Wallet};
use cdk_sqlite::wallet::WalletSqliteDatabase;
use fips_exit_coins::{Done, Further, Looked};
use sha2::{Digest, Sha256};

use crate::store::random;

/// How long anything asked of a mint may take. The library sets no limit
/// of its own on a request.
pub const MINT_TIME: Duration = Duration::from_secs(25);
/// How long an operator waits, at the most, for which of the wallet's proofs
/// are spent before something leaves it ([`Mint::look_over`]); and how long
/// a buyer may have to, while that is asked with nobody waiting for it.
pub const LOOK_TIME: Duration = Duration::from_secs(50);
const GLANCE_TIME: Duration = Duration::from_secs(5);
/// How many hundreds of outputs are looked through at once for what is
/// further on ([`Mint::glance_further`]).
const FURTHER: usize = 3;
/// And how long a buyer may have to wait for that, at a mint that is slow.
const FURTHER_TIME: Duration = Duration::from_secs(10);
/// How long a mint may take to pay an invoice before the payment is left
/// as under way: a Lightning payment finds its way, or does not, in about
/// that.
pub const PAY_TIME: Duration = Duration::from_secs(60);
/// The longest token read, in characters, and the most proofs in one: a
/// bound on what a stranger can make this service, and the mint, work on.
pub const MAX_TOKEN: usize = 24 * 1024;
pub const MAX_PROOFS: usize = 64;
/// How many of the wallet's next requests to a mint are asked about, to
/// find out whether its file is behind its seed's use: as many as a wallet
/// asks about at a time when it counts again.
const AHEAD: u32 = 100;

/// Why a token is not taken, found without asking the mint anything about
/// it: the token is untouched.
#[derive(Debug, Clone, PartialEq)]
pub enum Refusal {
    /// Not a token, or not one this wallet can take.
    Token(String),
    /// From a mint this exit does not accept.
    WrongMint(String),
    /// From an accepted mint that has not been reached yet.
    MintAway(String),
}

/// What a token is, as far as can be said here.
#[derive(Debug, Clone, PartialEq)]
pub struct Look {
    /// SHA-256 over its proofs: the same proofs are the same token, however
    /// they are written.
    pub receipt: [u8; 32],
    /// What it says it is worth, in sat, and what the mint takes for
    /// redeeming it.
    pub value: u64,
    pub fee: u64,
    /// Its proofs as the mint knows them (their `Y`s, as JSON): what the
    /// mint is asked about when it is asked whether they are spent.
    pub inputs: String,
}

/// What a token's proofs are at the mint.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Inputs {
    /// All spent: by whoever the mint took them from.
    Spent,
    /// Some spent: by someone else, since an exchange takes all or none.
    Partly,
    /// None spent, yet.
    Unspent,
}

/// What the wallet was in the middle of for a token, when it was
/// interrupted.
#[derive(Debug, Clone, PartialEq)]
pub struct Unfinished {
    /// What it asked the mint to sign in exchange, as JSON, once it had got
    /// as far as asking.
    pub outputs: Option<String>,
}

/// What the wallet's own record says of an order's token.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Recorded {
    /// Nothing, or that it failed.
    No,
    /// That it is under way.
    Pending,
    /// That this much arrived, in sat, for this fee.
    Received(u64, u64),
}

/// What a mint says of the invoices it gives, in sat.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Lightning {
    /// The least and the most an invoice may be for.
    least: u64,
    most: u64,
    /// Whether an invoice may say what it is for.
    describes: bool,
}

/// What a mint says of payments it takes on the chain, in sat.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Chain {
    /// The least and the most one may be.
    pub least: u64,
    pub most: u64,
    /// How often a payment has to be confirmed before the mint counts it.
    pub confirmations: u32,
}

impl Chain {
    /// What a mint's description of itself says of them (NUT-04, for the
    /// method `onchain`), if it takes any for sat.
    fn of(info: &cdk::nuts::MintInfo) -> Option<Chain> {
        let minting = &info.nuts.nut04;
        minting.get_settings(&CurrencyUnit::Sat, &onchain()).filter(|_| !minting.disabled).map(|its| Chain {
            least: its.min_amount.map_or(1, |least| least.to_u64().max(1)),
            most: its.max_amount.map_or(u64::MAX, |most| most.to_u64()),
            confirmations: match its.options {
                Some(MintMethodOptions::Onchain { confirmations }) => confirmations,
                _ => 0,
            },
        })
    }
}

/// An invoice of a mint's, or an address it gave for a payment on the
/// chain, and the quote it stands for there.
#[derive(Debug, Clone, PartialEq)]
pub struct Quote {
    pub id: String,
    /// The invoice, a BOLT11 payment request; or the address.
    pub request: String,
    /// When it ends, in Unix seconds.
    pub expires: u64,
    /// The key the quote is locked to, where the wallet made one.
    pub key: Option<String>,
}

/// What a mint says of a quote.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Paid {
    /// Its invoice is not paid.
    No,
    /// It is, and nothing was minted for it yet.
    Yes,
    /// It is, and this much was minted for it, in sat: for this wallet,
    /// which alone knows the quote and holds its key.
    Minted(u64),
}

impl Lightning {
    /// What a mint's description of itself says of its invoices (NUT-04),
    /// if it gives any for sat.
    fn of(info: &cdk::nuts::MintInfo) -> Option<Lightning> {
        let minting = &info.nuts.nut04;
        minting.get_settings(&CurrencyUnit::Sat, &bolt11()).filter(|_| !minting.disabled).map(|its| Lightning {
            least: its.min_amount.map_or(1, |least| least.to_u64().max(1)),
            most: its.max_amount.map_or(u64::MAX, |most| most.to_u64()),
            describes: matches!(its.options, Some(MintMethodOptions::Bolt11 { description: true })),
        })
    }
}

/// What the wallet has of a token it was to hand out.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TokenState {
    /// Made, and not redeemed as far as the wallet knows: it is out.
    Out,
    /// Begun and not made: the wallet may hold something for it still.
    Unfinished,
    /// Nothing: it was never made, or was redeemed, or taken back.
    Nothing,
}

/// What paying an invoice from the wallet takes, as the mint quotes it.
#[derive(Debug, Clone, PartialEq)]
pub struct Payable {
    /// The mint's quote: what the payment is made by, and asked about by.
    pub quote: String,
    /// What is paid, and the most the mint may take on top (what it does
    /// not use of that comes back), in sat.
    pub sat: u64,
    pub fee_most: u64,
    /// When the quote ends, in Unix seconds.
    pub expires: u64,
}

/// What became of a payment from the wallet.
#[derive(Debug, Clone, PartialEq)]
pub enum Left {
    /// Paid: this much, for this fee, with the proof of it where the mint
    /// gave one.
    Paid { sat: u64, fee: u64, proof: Option<String> },
    /// Under way: the mint has what pays for it, and has not said.
    Pending,
    /// Not paid, and nothing left the wallet: why.
    Not(String),
}

fn onchain() -> PaymentMethod {
    PaymentMethod::Known(KnownMethod::Onchain)
}

fn bolt11() -> PaymentMethod {
    PaymentMethod::Known(KnownMethod::Bolt11)
}

fn bolt12() -> PaymentMethod {
    PaymentMethod::Known(KnownMethod::Bolt12)
}

/// Does a mint's description of itself say that it pays BOLT12 offers in
/// sat (NUT-05, for the method `bolt12`: NUT-25)?
fn pays_offers(info: &cdk::nuts::MintInfo) -> bool {
    let melting = &info.nuts.nut05;
    !melting.disabled && melting.get_settings(&CurrencyUnit::Sat, &bolt12()).is_some()
}

/// Is `request` a BOLT12 offer, rather than an invoice? Either is written
/// in either case.
pub fn is_offer(request: &str) -> bool {
    request.trim().to_ascii_lowercase().starts_with("lno1")
}

/// The amount `offer` names, in millisatoshi, if it names one; or why it
/// cannot be paid from here.
fn offer_amount(offer: &str) -> Result<Option<u64>, String> {
    use lightning::offers::offer::{Amount, Offer};
    let read: Offer = offer.parse().map_err(|e| format!("that is no BOLT12 offer ({e:?})"))?;
    if read.is_expired() {
        return Err("the offer has ended".into());
    }
    let bitcoin = lightning::bitcoin::constants::ChainHash::using_genesis_block(lightning::bitcoin::Network::Bitcoin);
    if !read.supports_chain(bitcoin) {
        return Err("the offer is for another chain than bitcoin's".into());
    }
    match read.amount() {
        None => Ok(None),
        // The wallet pays whole sat.
        Some(Amount::Bitcoin { amount_msats }) if amount_msats % 1000 != 0 => Err(format!(
            "the offer names {amount_msats} msat, which is no whole number of sat: it is not paid from here"
        )),
        Some(Amount::Bitcoin { amount_msats }) => Ok(Some(amount_msats)),
        Some(Amount::Currency { .. }) => Err("the offer names an amount in another currency than bitcoin".into()),
    }
}

fn said(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// `asked` of a mint, within [`MINT_TIME`].
async fn within<T, E: std::fmt::Display>(asked: impl Future<Output = Result<T, E>>) -> Result<T, String> {
    match tokio::time::timeout(MINT_TIME, asked).await {
        Ok(answer) => answer.map_err(said),
        Err(_) => Err("the mint did not answer in time".into()),
    }
}

/// A token as text: `cashuA…` or `cashuB…`, with whatever a person pasted
/// around it (spaces, line breaks, a `cashu:` in front). The token, and its
/// text without those.
pub fn parse(text: &str) -> Result<(Token, String), Refusal> {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let text = text.strip_prefix("cashu:").unwrap_or(&text);
    if text.is_empty() {
        return Err(Refusal::Token("No token was given".into()));
    }
    if text.len() > MAX_TOKEN {
        return Err(Refusal::Token(format!("A token of more than {MAX_TOKEN} characters is not read")));
    }
    let token =
        Token::from_str(text).map_err(|_| Refusal::Token("That is not a Cashu token (cashuA… or cashuB…)".into()))?;
    Ok((token, text.to_string()))
}

/// The receipt of a set of proofs: SHA-256 over their `Y`s, in order.
fn receipt_of(proofs: &cdk::nuts::Proofs) -> Result<[u8; 32], String> {
    let mut ys: Vec<[u8; 33]> = proofs.ys().map_err(said)?.iter().map(|y| y.to_bytes()).collect();
    ys.sort_unstable();
    let before = ys.len();
    ys.dedup();
    if ys.len() != before {
        return Err("The token has the same proof twice".into());
    }
    let mut hash = Sha256::new();
    for y in &ys {
        hash.update(y);
    }
    Ok(hash.finalize().into())
}

/// The wallet at one mint.
pub struct Mint {
    /// The mint as the config names it.
    pub name: String,
    url: MintUrl,
    wallet: Wallet,
    db: Arc<WalletSqliteDatabase>,
    seed: [u8; 64],
    /// Whether tokens are taken at it: it has been reached, and its keys
    /// are known.
    ready: AtomicBool,
    /// When it was last reached, in Unix seconds, 0 for never: by this run
    /// or an earlier one, which wrote it down in `reached_file`. Reached is
    /// what [`Mint::reach`] calls it, every check passed, not only that the
    /// mint answered. A mint named wrongly, or never there, never was.
    reached_at: AtomicU64,
    reached_file: PathBuf,
    /// The seed was here and the wallet's file was not: what the seed has
    /// at the mint is counted again before anything else is done there. A
    /// file says so until it is done, since the wallet's file is there from
    /// the first start on.
    count_first: AtomicBool,
    marker: PathBuf,
    /// The wallet's next requests are to be asked about before anything is
    /// sold: at the start, and when the mint has refused one as signed
    /// already.
    look_ahead: AtomicBool,
    /// Told when this mint is to be reached again now.
    again: Arc<tokio::sync::Notify>,
    /// What the mint said of its invoices when it was last reached, if it
    /// gives any for sat.
    lightning: std::sync::Mutex<Option<Lightning>>,
    /// And of payments on the chain, if it takes any for sat.
    chain: std::sync::Mutex<Option<Chain>>,
    /// Whether it said that it pays BOLT12 offers (NUT-25).
    offers: AtomicBool,
    /// Whether it said that it proves its signatures (NUT-12): change is
    /// given only where it does, as the buyer checks its change by them.
    proves: AtomicBool,
    /// The wallet was counted again from its seed since this was last
    /// asked: what orders that gave change paid is to be found again too,
    /// as the seed's counter does not reach it.
    recounted: AtomicBool,
    /// The mint said which of the wallet's proofs are spent
    /// ([`Mint::looked_over`]).
    looked_over: AtomicBool,
    /// When it is next asked that, where it did not say.
    look_again: AtomicU64,
    /// When it is next asked what became of an exchange, where it took too
    /// long for that ([`Mint::to_finish`]).
    finish_again: AtomicU64,
    /// Where more of the wallet's may be, further on from its seed, the file
    /// that is kept in, and when it is next looked for
    /// ([`Mint::glance_further`]).
    further: tokio::sync::Mutex<Further>,
    further_file: PathBuf,
    further_again: AtomicU64,
    /// How far [`Mint::look_over`] has come.
    looked: tokio::sync::Mutex<Looked>,
    /// The keyset it signs sat with, as it said when it was last reached:
    /// what change is made in, and what is given to buyers whose wallets
    /// saw older keys. None until it is reached.
    change_now: std::sync::Mutex<Option<ChangeKeys>>,
    /// What the wallet held here when that was last asked, in sat; and the
    /// most it may hold (0: any amount), from where on nothing is sold.
    held: AtomicU64,
    cap: AtomicU64,
    /// The proofs of the tokens that were handed out here and that nobody
    /// has redeemed (each token's `Y`s, as JSON): somebody else's, however
    /// unspent the mint calls them.
    out: std::sync::Mutex<Vec<String>>,
    /// One thing at a time at a mint: a token taken, an invoice asked for
    /// or minted, or what was interrupted put right, never two at once.
    pub turn: tokio::sync::Mutex<()>,
    /// What the mint called itself and its version when it was last
    /// reached: what it does with a channel was found for that version.
    version: std::sync::Mutex<String>,
}

/// How long a mint that is away is still spoken of as one the exit sells
/// at: a week. A mint gone for good drops out of the advert after that.
pub const KNOWN_FOR: u64 = 7 * 24 * 3600;

impl Mint {
    pub fn ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    /// Whether it was reached within [`KNOWN_FOR`]: what the exit says it
    /// sells for may rest on it while it is away for a while, and not
    /// before it was ever reached, nor once it has been away for long.
    pub fn known(&self) -> bool {
        let at = self.reached_at.load(Ordering::Relaxed);
        at != 0 && crate::sync::unix_now().saturating_sub(at) <= KNOWN_FOR
    }

    /// Reach the mint: its description and its keys, and what an earlier
    /// run of this wallet left there if its file was lost. Said in the log
    /// when it changes.
    pub async fn reach(&self) -> Result<(), String> {
        let reached = async {
            // Asked of the mint itself: what the wallet remembers of it
            // does not say that it is there.
            let info = within(self.wallet.fetch_mint_info()).await?.ok_or("it says nothing of itself")?;
            // What is done after an answer was lost rests on these two: the
            // state of a proof (NUT-07) and what was signed (NUT-09).
            if !info.nuts.nut07.supported || !info.nuts.nut09.supported {
                return Err("it does not say what it has signed (NUT-07 and NUT-09): tokens of it are not taken".into());
            }
            let keysets = within(self.wallet.keysets(KeysetLoadPolicy::CacheThenNetwork)).await?;
            if !keysets.iter().any(|keyset| keyset.unit == CurrencyUnit::Sat) {
                return Err("it has no keys for sat".to_string());
            }
            // Which it signs with now, as it says now: what the wallet keeps
            // of it may be an hour old, or older where the mint failed to
            // say since.
            let signs_with = within(self.wallet.mint_connector().get_mint_keysets()).await?.keysets;
            // Whether it gives invoices, as it says itself (NUT-04).
            let version = info.version.as_ref().map(|v| format!("{} {}", v.name, v.version)).unwrap_or_default();
            *self.version.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = version;
            *self.lightning.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Lightning::of(&info);
            *self.chain.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Chain::of(&info);
            self.offers.store(pays_offers(&info), Ordering::Relaxed);
            self.proves.store(info.nuts.nut12.supported, Ordering::Relaxed);
            // The keyset change is made in, as the mint says now, and not as
            // the wallet keeps it (for an hour, or longer where the mint
            // fails to say): what is given and taken until it is reached
            // again.
            let change = self.change_keys_asked(&signs_with).await.ok();
            *self.change_now.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = change;
            if self.count_first.load(Ordering::Relaxed) || self.look_ahead.load(Ordering::Relaxed) {
                let _turn = self.turn.lock().await;
                if self.count_first.load(Ordering::Relaxed) || self.behind().await? {
                    let found = self.count_again().await?;
                    self.recounted.store(true, Ordering::Relaxed);
                    eprintln!("fips-exit-payd: {}: the wallet's file was behind its seed's use: {found}", self.name);
                    if self.behind().await? {
                        return Err(
                            "it has signed more for this wallet's seed than the wallet knows of, and counting \
                                    again did not find it: is another wallet using the seed?"
                                .into(),
                        );
                    }
                }
                match std::fs::remove_file(&self.marker) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        return Err(format!("{}: {e}", self.marker.display()));
                    }
                    _ => {}
                }
                self.count_first.store(false, Ordering::Relaxed);
                self.look_ahead.store(false, Ordering::Relaxed);
            }
            Ok(())
        }
        .await;
        let was = self.ready.swap(reached.is_ok(), Ordering::Relaxed);
        if reached.is_ok() {
            // Written down at most once an hour: a mint is reached often.
            let now = crate::sync::unix_now();
            if now.saturating_sub(self.reached_at.swap(now, Ordering::Relaxed)) >= 3600
                && let Err(e) = std::fs::write(&self.reached_file, format!("{now}\n"))
            {
                eprintln!("fips-exit-payd: {}: {e}", self.reached_file.display());
            }
        }
        match &reached {
            Ok(()) if !was => eprintln!("fips-exit-payd: {}: reached, tokens of this mint are taken", self.name),
            Err(e) if was => eprintln!("fips-exit-payd: {}: not reached any more ({e})", self.name),
            _ => {}
        }
        reached
    }

    /// Has the mint signed any of the wallet's next requests already? Then
    /// the wallet's file is behind what its seed was used for. The caller
    /// holds [`Mint::turn`].
    async fn behind(&self) -> Result<bool, String> {
        let keyset = within(self.wallet.active_keyset()).await?.id;
        let next = self.db.increment_keyset_counter(&keyset, 0).await.map_err(said)?;
        let outputs = PreMintSecrets::restore_batch(keyset, &self.seed, next, next.saturating_add(AHEAD))
            .map_err(said)?
            .blinded_messages();
        let answer = within(self.wallet.mint_connector().post_restore(RestoreRequest { outputs })).await?;
        Ok(!answer.signatures.is_empty())
    }

    /// The mint has signed before what the wallet asked it to sign now:
    /// nothing is sold here until the wallet has counted again, at once.
    pub fn suspect(&self) {
        // Counted again in full, not only looked ahead: the request the
        // mint refused has moved the wallet's counter past what it signed
        // before, and what was signed there is the wallet's all the same.
        // Written down, so that a restart does not forget it.
        self.count_first.store(true, Ordering::Relaxed);
        if let Err(e) = std::fs::write(&self.marker, format!("{}\n", self.name)) {
            eprintln!("fips-exit-payd: {}: {e}", self.marker.display());
        }
        self.look_ahead.store(true, Ordering::Relaxed);
        if self.ready.swap(false, Ordering::Relaxed) {
            eprintln!(
                "fips-exit-payd: {}: THE MINT HAS SIGNED BEFORE WHAT THE WALLET ASKED OF IT NOW: the wallet's file is \
                 behind its seed's use. Nothing is sold here until it has counted again.",
                self.name
            );
        }
        self.again.notify_one();
    }

    /// The receipt of `token`, if this wallet knows its mint's keys:
    /// without them it has taken no token of it. Nothing is asked of the
    /// mint.
    pub async fn receipt(&self, token: &Token) -> Option<[u8; 32]> {
        let keysets = self.db.get_mint_keysets(self.url.clone()).await.ok().flatten()?;
        receipt_of(&token.proofs(&keysets).ok()?).ok()
    }

    /// What the proofs `inputs` (as [`Look`] has them) are at the mint
    /// (NUT-07).
    pub async fn inputs(&self, inputs: &str) -> Result<Inputs, String> {
        let ys: Vec<PublicKey> = serde_json::from_str(inputs).map_err(said)?;
        let answer =
            within(self.wallet.mint_connector().post_check_state(CheckStateRequest { ys: ys.clone() })).await?;
        let spent = ys
            .iter()
            .filter(|y| answer.states.iter().any(|state| state.y == **y && state.state == State::Spent))
            .count();
        Ok(match spent {
            0 => Inputs::Unspent,
            all if all == ys.len() => Inputs::Spent,
            _ => Inputs::Partly,
        })
    }

    /// What `token`, which names this mint, is: its proofs, its worth, the
    /// mint's fee. Nothing is asked of the mint about the token.
    pub async fn look(&self, token: &Token) -> Result<Look, Refusal> {
        let no = |why: &str| Refusal::Token(why.to_string());
        if token.unit().unwrap_or_default() != CurrencyUnit::Sat {
            return Err(no("The token is not in sat"));
        }
        let keysets = self
            .db
            .get_mint_keysets(self.url.clone())
            .await
            .ok()
            .flatten()
            .ok_or_else(|| Refusal::MintAway(self.name.clone()))?;
        let proofs = token.proofs(&keysets).map_err(|_| no("The token's proofs are not of its mint's keys"))?;
        if proofs.is_empty() || proofs.len() > MAX_PROOFS {
            return Err(no(&format!("A token of 1 to {MAX_PROOFS} proofs is taken")));
        }
        let value = proofs.total_amount().map_err(|_| no("The token's amounts do not add up"))?.to_u64();
        let receipt = receipt_of(&proofs).map_err(|e| no(&e))?;
        let inputs = proofs.ys().ok().and_then(|ys| serde_json::to_string(&ys).ok());
        let inputs = inputs.ok_or_else(|| no("The token's proofs cannot be read"))?;
        let fee = within(self.wallet.get_proofs_fee(&proofs))
            .await
            .map_err(|_| Refusal::MintAway(self.name.clone()))?
            .total
            .to_u64();
        Ok(Look { receipt, value, fee, inputs })
    }

    /// Redeem `token` at the mint, for `order`. What arrived, in sat.
    ///
    /// The caller holds this mint's [`Mint::turn`]. An error does not say
    /// whether the mint took the token: [`Mint::unfinished`] does.
    pub async fn receive(&self, token: &str, order: &str) -> Result<u64, cdk::Error> {
        let options = ReceiveOptions {
            metadata: HashMap::from([("order".to_string(), order.to_string())]),
            ..Default::default()
        };
        Ok(self.wallet.receive(token, options).await?.to_u64())
    }

    /// What the wallet has begun for the token with `receipt` and not
    /// finished, as its store keeps it.
    async fn begun(&self, receipt: &[u8; 32]) -> Result<Option<cdk::wallet::types::WalletSaga>, String> {
        let keysets = self.db.get_mint_keysets(self.url.clone()).await.map_err(said)?.unwrap_or_default();
        for saga in self.db.get_incomplete_sagas().await.map_err(said)? {
            let (WalletSagaState::Receive(_), OperationData::Receive(data)) = (&saga.state, &saga.data) else {
                continue;
            };
            let its = data
                .token
                .as_deref()
                .and_then(|token| Token::from_str(token).ok())
                .and_then(|token| token.proofs(&keysets).ok())
                .and_then(|proofs| receipt_of(&proofs).ok());
            if saga.mint_url == self.url && its.as_ref() == Some(receipt) {
                return Ok(Some(saga));
            }
        }
        Ok(None)
    }

    /// What the wallet has still under way for the token with `receipt`:
    /// something it began and did not finish.
    pub async fn unfinished(&self, receipt: &[u8; 32]) -> Result<Option<Unfinished>, String> {
        let Some(saga) = self.begun(receipt).await? else { return Ok(None) };
        let outputs = match (&saga.state, &saga.data) {
            (WalletSagaState::Receive(ReceiveSagaState::SwapRequested), OperationData::Receive(data)) => {
                match &data.blinded_messages {
                    Some(outputs) if !outputs.is_empty() => Some(serde_json::to_string(outputs).map_err(said)?),
                    _ => None,
                }
            }
            _ => None,
        };
        Ok(Some(Unfinished { outputs }))
    }

    /// Give up what the wallet began for the token with `receipt`, which
    /// the mint did not take for this wallet: the token's proofs, which the
    /// wallet held as under way, its note of what it began, and its record
    /// of a payment that was none. As the library gives a token up itself,
    /// for one it cannot: the caller holds [`Mint::turn`], and knows from
    /// the mint that nothing was signed.
    pub async fn forget(&self, receipt: &[u8; 32]) -> Result<(), String> {
        let Some(saga) = self.begun(receipt).await? else { return Ok(()) };
        let held = self.db.get_reserved_proofs(&saga.id).await.map_err(said)?;
        self.db.update_proofs(Vec::new(), held.iter().map(|proof| proof.y).collect()).await.map_err(said)?;
        self.db.delete_saga(&saga.id).await.map_err(said)?;
        self.db.remove_transaction(TransactionId::from_saga_id(saga.id)).await.map_err(said)
    }

    /// Let the wallet put right what it was interrupted in: asking the mint
    /// again, or giving up what the mint did not take. The caller holds
    /// [`Mint::turn`], and has kept the outputs of everything unfinished
    /// first: what the wallet concludes here is not what the exit goes by.
    ///
    /// An exchange that was cut off is left as it is: that is for
    /// [`Mint::finish_exchanges`].
    pub async fn put_right(&self) -> Result<(), String> {
        self.may_give_back().await?;
        let report = within(fips_exit_coins::recover(&self.wallet)).await?;
        if report.recovered + report.compensated + report.skipped + report.failed > 0 {
            eprintln!(
                "fips-exit-payd: {}: the wallet put right what it was interrupted in: {} finished, {} given up, \
                 {} waiting for the mint, {} it could not",
                self.name, report.recovered, report.compensated, report.skipped, report.failed
            );
        }
        Ok(())
    }

    /// How many sat the mint has signed of `outputs` (as [`Unfinished`]
    /// kept them): what this wallet asked it to sign in exchange for a
    /// token. Nothing, if the exchange did not happen; the mint signs them
    /// for nobody else, since nobody else can ask for them. It may have
    /// signed them for this wallet before, if the wallet's file is behind:
    /// so this is a payment only together with the token's proofs being
    /// spent ([`Mint::inputs`]), which one exchange does at once.
    pub async fn signed(&self, outputs: &str) -> Result<u64, String> {
        let outputs: Vec<BlindedMessage> = serde_json::from_str(outputs).map_err(said)?;
        let asked: Vec<_> = outputs.iter().map(|output| output.blinded_secret).collect();
        let answer = within(self.wallet.mint_connector().post_restore(RestoreRequest { outputs })).await?;
        // Only what was asked about counts, whatever the mint adds.
        let mut sat = 0u64;
        for (output, signature) in answer.outputs.iter().zip(&answer.signatures) {
            if asked.contains(&output.blinded_secret) {
                sat = sat.saturating_add(signature.amount.to_u64());
            }
        }
        Ok(sat)
    }

    /// Exchange all the wallet holds for as few proofs as there can be.
    #[cfg(test)]
    pub async fn in_few_proofs(&self) {
        let all = self.wallet.get_unspent_proofs().await.unwrap();
        let few = SplitTarget::Values(vec![cdk::Amount::from(1024)]);
        self.wallet.swap(None, few, all, None, false, false).await.unwrap();
    }

    /// The proofs the wallet has to spend, in sat each.
    #[cfg(test)]
    pub async fn proofs_held(&self) -> Vec<u64> {
        self.wallet.get_unspent_proofs().await.unwrap().iter().map(|proof| proof.amount.to_u64()).collect()
    }

    /// As if the wallet had made so many outputs that are nothing by now, for
    /// tests.
    #[cfg(test)]
    pub async fn skip_outputs(&self, many: u32) {
        let keyset = self.wallet.active_keyset().await.unwrap().id;
        self.db.increment_keyset_counter(&keyset, many).await.unwrap();
    }

    /// An exchange for a token, begun and left: for the first sum the
    /// wallet has no proofs for.
    #[cfg(test)]
    pub async fn leave_an_exchange(&self) {
        for sat in 1.. {
            match fips_exit_coins::token(&self.wallet, &self.seed, sat, &mut Done::default()).await {
                Ok(fits) => fits.cancel().await.unwrap(),
                Err(_) => return,
            }
        }
    }

    /// All the proofs the wallet has to spend, as a token.
    #[cfg(test)]
    pub async fn all_as_a_token(&self) -> String {
        let all = self.wallet.get_unspent_proofs().await.unwrap();
        Token::new(self.url.clone(), all, None, CurrencyUnit::Sat).to_string()
    }

    /// Count the proofs `ys` (as the store keeps them) as the wallet's own.
    #[cfg(test)]
    pub async fn count_as_own(&self, ys: &str) {
        self.db.update_proofs_state(serde_json::from_str(ys).unwrap(), State::Unspent).await.unwrap();
    }

    /// What the wallet's own record says of `order`'s token.
    pub async fn recorded(&self, order: &str) -> Result<Recorded, String> {
        let all = self.wallet.list_transactions(Some(TransactionDirection::Incoming)).await.map_err(said)?;
        let mut found = Recorded::No;
        for transaction in all.iter().filter(|t| t.metadata.get("order").map(String::as_str) == Some(order)) {
            match transaction.status {
                TransactionStatus::Completed => {
                    return Ok(Recorded::Received(transaction.amount.to_u64(), transaction.fee.to_u64()));
                }
                TransactionStatus::Pending => found = Recorded::Pending,
                TransactionStatus::Failed => {}
            }
        }
        Ok(found)
    }

    /// What the wallet holds at this mint, and what it has under way, in
    /// sat: with what it holds back ([`Mint::held_back`]), which is its own
    /// all the same.
    pub async fn balance(&self) -> Result<(u64, u64), String> {
        let holds = self.wallet.total_balance().await.map_err(said)?.to_u64();
        let pending = self.wallet.total_pending_balance().await.map_err(said)?.to_u64();
        let back = self.held_back().await?;
        self.held.store(holds.saturating_add(back), Ordering::Relaxed);
        Ok((holds, pending.saturating_add(back)))
    }

    /// `sat` more arrived: counted to what is held until that is asked
    /// again, so that a wallet which has just become full sells no more.
    pub fn holds_more(&self, sat: u64) {
        self.held.fetch_add(sat, Ordering::Relaxed);
    }

    /// Is the wallet full here: did it hold as much as it may, or more,
    /// when that was last asked ([`Mint::balance`])? Nothing is sold at a
    /// mint where it is.
    pub fn full(&self) -> bool {
        let cap = self.cap.load(Ordering::Relaxed);
        cap != 0 && self.held.load(Ordering::Relaxed) >= cap
    }

    /// Whether anything is sold at this mint now: it is reached, and the
    /// wallet may hold more.
    pub fn sells(&self) -> bool {
        self.ready() && !self.full()
    }

    /// A token worth `sat` to whoever redeems it: what its mint takes for
    /// redeeming it is added to it. Its text. `named` is told the name the
    /// wallet keeps it by, before it is made: what is written down of it
    /// then says, after a stop, whether it was. What was exchanged for it
    /// comes to `done`, whatever becomes of the token. The caller holds
    /// [`Mint::turn`].
    ///
    /// The text is the money: whoever has it has what it is worth.
    pub async fn token_out(
        &self,
        sat: u64,
        done: &mut Done,
        named: impl FnOnce(&str) -> Result<(), String>,
    ) -> Result<String, String> {
        let prepared = within(fips_exit_coins::token(&self.wallet, &self.seed, sat, done)).await;
        self.exchanged(done);
        let prepared = prepared?;
        if let Err(e) = named(&prepared.operation_id().to_string()) {
            let _ = prepared.cancel().await;
            return Err(e);
        }
        Ok(within(prepared.confirm(None)).await?.to_string())
    }

    /// What the wallet holds back in exchanges it was cut off in, in sat:
    /// a sum it had no proofs for has the mint exchange some first
    /// (`fips_exit_coins`), and what became of that is not known yet.
    pub async fn held_back(&self) -> Result<u64, String> {
        fips_exit_coins::held_back(&self.wallet).await.map_err(said)
    }

    /// Whether [`Mint::finish_exchanges`] is due without anyone waiting for
    /// it: the wallet holds proofs for something it has not finished, or has
    /// an exchange on record that was cut off. Not for a while where the mint
    /// took too long for that.
    pub async fn to_finish(&self) -> bool {
        if crate::sync::unix_now() < self.finish_again.load(Ordering::Relaxed) {
            return false;
        }
        let holds = self.wallet.total_reserved_balance().await.map_or(true, |sat| sat.to_u64() > 0);
        holds || fips_exit_coins::any_open(&self.wallet).await.unwrap_or(true)
    }

    /// Ask the mint what became of those exchanges, and of nothing else, and
    /// finish or undo them by that. One the mint does not say it of stays as
    /// it is. What it came to is added to `done`, whether or not all of it
    /// was heard. The caller holds [`Mint::turn`].
    pub async fn finish_exchanges(&self, done: &mut Done) -> Result<(), String> {
        let finish = fips_exit_coins::finish(&self.wallet, &self.seed, done);
        let finished = tokio::time::timeout(MINT_TIME, finish).await;
        self.exchanged(done);
        if finished.is_err() {
            self.finish_again.store(crate::sync::unix_now() + 300, Ordering::Relaxed);
        }
        finished.map_err(|_| "the mint did not answer in time".to_string())?.map(|_| ()).map_err(said)
    }

    /// Exchanges came to `done`: said in the log where that is not as it
    /// should be, and counted again where the wallet's file is behind.
    fn exchanged(&self, done: &Done) {
        if done.struck > 0 {
            eprintln!(
                "fips-exit-payd: {}: {} sat the wallet counted as its own are spent, and struck off",
                self.name, done.struck
            );
        }
        if done.behind {
            self.suspect();
        }
    }

    /// What the wallet has at this mint, with what it holds back for
    /// something that is not finished, in sat.
    pub async fn all_held(&self) -> Result<u64, String> {
        let holds = self.wallet.total_balance().await.map_err(said)?.to_u64();
        Ok(holds.saturating_add(self.wallet.total_reserved_balance().await.map_err(said)?.to_u64()))
    }

    /// Whether the mint has said which of the wallet's proofs are spent, since
    /// the start and since the library may last have given something up: none
    /// of those it counts as its own is, then.
    pub fn looked_over(&self) -> bool {
        self.looked_over.load(Ordering::Relaxed)
    }

    /// Whether it is time to ask the mint that ([`Mint::look_over`]).
    pub fn to_look_over(&self) -> bool {
        !self.looked_over() && crate::sync::unix_now() >= self.look_again.load(Ordering::Relaxed)
    }

    /// The library is about to finish what it began: what it gives up of
    /// that it holds again, and spent proofs with it, perhaps.
    async fn may_give_back(&self) -> Result<(), String> {
        if fips_exit_coins::may_give_back(&self.wallet).await.map_err(said)? {
            self.looked_over.store(false, Ordering::Relaxed);
            *self.looked.lock().await = Looked::default();
        }
        Ok(())
    }

    /// Strike off, of the proofs the wallet counts as its own to spend,
    /// those the mint calls spent, if that was not done yet. The library
    /// leaves such behind where it gives up a token or a payment inside
    /// which the mint had exchanged some (`fips_exit_coins`), as an earlier
    /// version had it do. A token with one in it is refused whole, so this
    /// goes before something leaves the wallet; nothing that is sold rests
    /// on it, and no buyer waits for it. A mint that does not say is asked
    /// again in a quarter of an hour. It takes as long as `most` (a mint
    /// answers for a hundred proofs at once, and the library asks twenty
    /// times in a row and then every three seconds), and goes on from there
    /// the next time. Whether it is any further. The caller holds
    /// [`Mint::turn`].
    pub async fn look_over(&self, most: Duration) -> bool {
        if self.looked_over() {
            return true;
        }
        let mut looked = self.looked.lock().await;
        let before = looked.asked();
        let strike = fips_exit_coins::strike_spent(&self.wallet, MINT_TIME, &mut looked);
        let done = tokio::time::timeout(most, strike).await.unwrap_or(Err(cdk::Error::Timeout));
        self.exchanged(&Done { struck: std::mem::take(&mut looked.struck), ..Done::default() });
        // Where there are more than it was asked about in that time, it is
        // asked about the others when it next can be.
        let further = done.is_ok() || looked.asked() > before;
        let again = if further { 0 } else { crate::sync::unix_now() + 900 };
        self.look_again.store(again, Ordering::Relaxed);
        match done {
            Ok(()) => {
                *looked = Looked::default();
                self.looked_over.store(true, Ordering::Relaxed);
            }
            Err(e) if !further => {
                eprintln!("fips-exit-payd: {}: not asked which of the wallet's proofs are spent: {e}", self.name);
            }
            Err(_) => {}
        }
        further
    }

    /// The same where nobody waits for it, but a buyer may have to: for a
    /// few seconds, and if it is time for it.
    pub async fn glance_over(&self) {
        if self.to_look_over() {
            self.look_over(GLANCE_TIME).await;
        }
    }

    /// Whether it is time to look for more of a wallet that was counted from
    /// its seed ([`Mint::glance_further`]).
    pub async fn to_look_further(&self) -> bool {
        self.ready()
            && crate::sync::unix_now() >= self.further_again.load(Ordering::Relaxed)
            && !self.further.lock().await.is_done()
    }

    /// Look for what the wallet library put too far on to be found when the
    /// wallet was counted from its seed (`fips_exit_coins::look_further`),
    /// a few hundred outputs at a time: a buyer may have to wait for it, for
    /// ten seconds at the most. It goes on from there the next time, also
    /// after a stop. The caller holds [`Mint::turn`].
    pub async fn glance_further(&self) {
        if !self.to_look_further().await {
            return;
        }
        let mut further = self.further.lock().await;
        let (before, mut sums, asked) = (further.clone(), Restored::default(), std::time::Instant::now());
        // A few at a time, each to its end: most of what the library lets a
        // minute ask is left for the buyers.
        let look = async {
            for _ in 0..FURTHER {
                fips_exit_coins::look_further(&self.wallet, &self.seed, &mut further, &mut sums, 1).await?;
                if further.is_done() || asked.elapsed() > GLANCE_TIME {
                    break;
                }
            }
            Ok(())
        };
        let done = tokio::time::timeout(FURTHER_TIME, look).await.unwrap_or(Err(cdk::Error::Timeout));
        // A token that is out is its holder's, here too, and also where this
        // was given up on after it was found.
        if let Err(e) = self.keep_out().await {
            eprintln!("fips-exit-payd: {}: {e}", self.name);
        }
        if let Err(e) = done {
            // A mint that does not say, or is that slow, is asked again in a
            // while.
            self.further_again.store(crate::sync::unix_now() + 900, Ordering::Relaxed);
            eprintln!("fips-exit-payd: {}: not asked for more of the wallet's: {e}", self.name);
        }
        if sums.unspent.to_u64() > 0 {
            eprintln!("fips-exit-payd: {}: {} sat more of the wallet's found at the mint", self.name, sums.unspent);
        }
        if *further != before
            && let Err(e) = self.keep_further(&further)
        {
            eprintln!("fips-exit-payd: {}: {e}", self.name);
        }
    }

    /// Put the tokens that are out back as that, where a stop may have come
    /// between their being found and that ([`Mint::glance_further`]).
    pub async fn keep_out_found(&self) -> Result<(), String> {
        match self.further.lock().await.is_done() {
            true => Ok(()),
            false => self.keep_out().await,
        }
    }

    /// Write down what is left to look through, or that nothing is.
    fn keep_further(&self, further: &Further) -> Result<(), String> {
        use std::io::Write;
        let kept = match further.is_done() {
            true => std::fs::remove_file(&self.further_file),
            // Whole, or as it was: a stop may come at any time.
            false => {
                let (kept, new) = (serde_json::to_vec(further).map_err(said)?, self.further_file.with_extension("new"));
                std::fs::File::create(&new)
                    .and_then(|mut file| file.write_all(&kept).and_then(|()| file.sync_all()))
                    .and_then(|()| std::fs::rename(&new, &self.further_file))
            }
        };
        match kept {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{}: {e}", self.further_file.display())),
            _ => Ok(()),
        }
    }

    /// Let go of the proofs a stop left held while a token was being
    /// prepared, of which nothing was asked of the mint. For a wallet that
    /// was just opened, and is not at work on anything.
    pub async fn let_go(&self) -> Result<(), String> {
        fips_exit_coins::let_go(&self.wallet).await.map_err(said)
    }

    /// What the wallet has, at this mint, of the token it keeps as `name`.
    pub async fn token_state(&self, name: &str) -> Result<TokenState, String> {
        let Ok(name) = name.parse() else { return Ok(TokenState::Nothing) };
        let saga = self.db.get_saga(&name).await.map_err(said)?.filter(|saga| saga.mint_url == self.url);
        Ok(match saga.map(|saga| (saga.state, saga.data)) {
            Some((WalletSagaState::Send(SendSagaState::TokenCreated), OperationData::Send(data)))
                if data.token.is_some() =>
            {
                TokenState::Out
            }
            Some((WalletSagaState::Send(_), _)) => TokenState::Unfinished,
            _ => TokenState::Nothing,
        })
    }

    /// The text of the token the wallet keeps as `name`, while it keeps it.
    pub async fn token_text(&self, name: &str) -> Result<Option<String>, String> {
        let Ok(name) = name.parse() else { return Ok(None) };
        let saga = self.db.get_saga(&name).await.map_err(said)?.filter(|saga| saga.mint_url == self.url);
        Ok(match saga.map(|saga| saga.data) {
            Some(OperationData::Send(data)) => data.token,
            _ => None,
        })
    }

    /// Tell the wallet that the token it keeps as `name` is out no more
    /// (redeemed, or taken back): it strikes it off by asking the mint.
    /// What the wallet keeps of a token is not gone by, so this may fail.
    pub async fn token_struck(&self, name: &str) {
        if let Ok(name) = name.parse() {
            let _ = within(self.wallet.check_send_status(name)).await;
        }
    }

    /// Did the mint say, when it was last reached, that it pays BOLT12
    /// offers (NUT-25)?
    pub fn pays_offers(&self) -> bool {
        self.offers.load(Ordering::Relaxed)
    }

    /// The keyset change is made in at this mint, as it said when it was
    /// last reached.
    pub fn change_now(&self) -> Option<ChangeKeys> {
        self.change_now.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    }

    /// Whether change is given at this mint: it proves its signatures.
    pub fn gives_change(&self) -> bool {
        self.proves.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn set_gives_change(&self, gives: bool) {
        self.proves.store(gives, Ordering::Relaxed);
    }

    /// Whether the wallet was counted again from its seed since this was
    /// last asked.
    pub fn take_recounted(&self) -> bool {
        self.recounted.swap(false, Ordering::Relaxed)
    }

    fn offers_paid_here(&self) -> Result<(), String> {
        match self.pays_offers() {
            true => Ok(()),
            false => Err(format!("{} does not say that it pays BOLT12 offers (NUT-25)", self.name)),
        }
    }

    /// What it takes to pay `request` from the wallet, as the mint quotes
    /// it: a Lightning invoice, or a BOLT12 offer. An offer that names no
    /// amount is paid `sat`; one that does, that amount (and `sat`, if it
    /// is said, must be it); an invoice, what it names. Nothing is paid by
    /// asking. The caller holds [`Mint::turn`].
    pub async fn payable(&self, request: &str, sat: Option<u64>) -> Result<Payable, String> {
        let request = request.trim();
        let quote = if is_offer(request) {
            let offer = request.to_ascii_lowercase();
            let msat = sat.map(|sat| sat.checked_mul(1000).ok_or("too much")).transpose()?;
            let options = match (offer_amount(&offer)?, msat) {
                (Some(_), None) => None,
                (Some(named), Some(msat)) if named == msat => None,
                (Some(named), Some(_)) => {
                    return Err(format!("the offer names {} sat, and is paid that or nothing", named / 1000));
                }
                (None, Some(msat)) => Some(MeltOptions::new_amountless(msat)),
                (None, None) => return Err("the offer names no amount: say how much".into()),
            };
            self.offers_paid_here()?;
            within(self.wallet.melt_quote(bolt12(), offer, options, None)).await?
        } else {
            if sat.is_some() {
                return Err("an invoice names its amount itself: an amount is said for an offer only".into());
            }
            within(self.wallet.melt_quote(bolt11(), request, None, None)).await?
        };
        Ok(Payable {
            quote: quote.id,
            sat: quote.amount.to_u64(),
            fee_most: quote.fee_reserve.to_u64(),
            expires: quote.expiry,
        })
    }

    /// The same for `sat` sent to `payee`:
    ///
    /// - a Lightning address: its host is asked for an invoice of that much
    ///   (and nothing else is asked of it), which the library checks to be
    ///   for that much and for that address;
    /// - a BOLT12 offer: paid that much as it is;
    /// - a BIP-353 name: the offer its DNSSEC-signed TXT record names,
    ///   which the library proves (asking Google's public resolvers for the
    ///   proof), paid that much.
    ///
    /// The library checks the mint's quote to be for that much. Besides the
    /// payable, what is paid: the payee as it is written, and for a name
    /// the offer it stood for this time (`₿name@domain:lno1…`), which its
    /// domain may change between one payment and the next.
    pub async fn payable_to(&self, payee: &crate::config::Payee, sat: u64) -> Result<(Payable, String), String> {
        use crate::config::Payee;
        let msat = sat.checked_mul(1000).ok_or("too much")?;
        let quote = match payee {
            Payee::Address(address) => {
                within(self.wallet.melt_lightning_address_quote(address, cdk::Amount::from(msat))).await?
            }
            Payee::Offer(offer) => {
                self.offers_paid_here()?;
                let options = Some(MeltOptions::new_amountless(msat));
                within(self.wallet.melt_quote(bolt12(), offer, options, None)).await?
            }
            #[cfg(feature = "bip353")]
            Payee::Name(name) => {
                self.offers_paid_here()?;
                let asked = self.wallet.melt_bip353_quote(name, cdk::Amount::from(msat), bitcoin::Network::Bitcoin);
                within(asked).await?
            }
            // Refused when the config is read: a payee from before is not.
            #[cfg(not(feature = "bip353"))]
            Payee::Name(_) => return Err("this build pays no BIP-353 name (it is built without bip353)".into()),
        };
        let to_whom = match payee {
            Payee::Name(name) => format!("{name}:{}", quote.request.to_ascii_lowercase()),
            other => other.as_str().to_string(),
        };
        let payable = Payable {
            quote: quote.id,
            sat: quote.amount.to_u64(),
            fee_most: quote.fee_reserve.to_u64(),
            expires: quote.expiry,
        };
        Ok((payable, to_whom))
    }

    /// What the wallet's file knows of `quote`, a payment it asked a price
    /// for: what it takes, and the invoice it is for.
    pub async fn quoted(&self, quote: &str) -> Result<Option<(Payable, String)>, String> {
        let known = self.db.get_melt_quote(quote).await.map_err(said)?;
        Ok(known.filter(|known| known.mint_url.as_ref().is_none_or(|url| *url == self.url)).map(|known| {
            let payable = Payable {
                quote: known.id,
                sat: known.amount.to_u64(),
                fee_most: known.fee_reserve.to_u64(),
                expires: known.expiry,
            };
            (payable, known.request)
        }))
    }

    /// Is the wallet in the middle of paying for `quote`?
    async fn paying(&self, quote: &str) -> Result<bool, String> {
        let sagas = self.db.get_incomplete_sagas().await.map_err(said)?;
        Ok(sagas.iter().any(|saga| {
            saga.mint_url == self.url && matches!(&saga.data, OperationData::Melt(data) if data.quote_id == quote)
        }))
    }

    /// Have the mint pay what `quote` is for, with what the wallet holds.
    /// What was exchanged for it comes to `done`. The caller holds
    /// [`Mint::turn`].
    ///
    /// What is said is what is known: a payment whose end is not known
    /// after `wait` (the mint took its time, or could not be asked what
    /// became of it) is under way, and [`Mint::payment`] says later what
    /// became of it.
    pub async fn pay(&self, quote: &str, wait: Duration, done: &mut Done) -> Left {
        let prepared = within(fips_exit_coins::payment(&self.wallet, &self.seed, quote, done)).await;
        self.exchanged(done);
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(e) => return Left::Not(e),
        };
        let unknown = |why: String| async move {
            match self.paying(quote).await {
                Ok(false) => Left::Not(why),
                _ => Left::Pending,
            }
        };
        match tokio::time::timeout(wait, prepared.confirm()).await {
            Ok(Ok(melt)) => match melt.state() {
                MeltQuoteState::Paid => Left::Paid {
                    sat: melt.amount().to_u64(),
                    fee: melt.fee_paid().to_u64(),
                    proof: melt.payment_proof().map(str::to_string),
                },
                MeltQuoteState::Pending | MeltQuoteState::Unknown => Left::Pending,
                MeltQuoteState::Unpaid | MeltQuoteState::Failed => unknown("the mint did not pay it".into()).await,
            },
            Ok(Err(e)) => unknown(e.to_string()).await,
            Err(_) => unknown("the mint did not answer in time".into()).await,
        }
    }

    /// What became of a payment for `quote` that was under way, as the mint
    /// says now: the wallet finishes what it began for it by asking. Its
    /// fee is not said here: the most it may have been is what the quote
    /// said. The caller holds [`Mint::turn`].
    pub async fn payment(&self, quote: &str) -> Result<Left, String> {
        self.may_give_back().await?;
        let now = within(self.wallet.check_melt_quote_status(quote)).await?;
        Ok(match now.state {
            MeltQuoteState::Paid => {
                Left::Paid { sat: now.amount.to_u64(), fee: now.fee_reserve.to_u64(), proof: now.payment_proof }
            }
            MeltQuoteState::Pending | MeltQuoteState::Unknown => Left::Pending,
            // Not paid, as far as the mint says: an end only once the
            // wallet has nothing of it left that it may still be asking.
            MeltQuoteState::Unpaid | MeltQuoteState::Failed if self.paying(quote).await? => Left::Pending,
            MeltQuoteState::Unpaid | MeltQuoteState::Failed => Left::Not("the mint did not pay it".into()),
        })
    }

    /// Does the mint give invoices, as far as it has said: for `sat`, or
    /// (for none) at all?
    pub fn gives_invoices(&self, sat: Option<u64>) -> bool {
        let lightning = *self.lightning.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        lightning.is_some_and(|its| sat.is_none_or(|sat| (its.least..=its.most).contains(&sat)))
    }

    /// Ask the mint for an invoice of `sat`, which says it is for `about`
    /// where the mint lets an invoice say anything. The caller holds
    /// [`Mint::turn`].
    ///
    /// The invoice is read here, and is one of exactly `sat`: a buyer is
    /// shown nothing else.
    pub async fn invoice(&self, sat: u64, about: &str) -> Result<Quote, String> {
        let lightning = *self.lightning.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let describes = lightning.is_some_and(|its| its.describes);
        let about = describes.then(|| about.to_string());
        let quote = within(self.wallet.mint_quote(bolt11(), Some(cdk::Amount::from(sat)), about, None)).await?;
        let invoice = cdk::Bolt11Invoice::from_str(&quote.request)
            .map_err(|e| format!("what the mint gave is not an invoice: {e}"))?;
        if invoice.amount_milli_satoshis() != sat.checked_mul(1000) {
            return Err(format!("the mint's invoice is not for {sat} sat"));
        }
        // It ends when the mint says its quote does, or when the invoice
        // itself does: whichever is first.
        let ends = invoice.expires_at().map_or(u64::MAX, |ends| ends.as_secs());
        let expires = if quote.expiry == 0 { ends } else { quote.expiry.min(ends) };
        if expires == u64::MAX {
            return Err("the mint's invoice does not say when it ends".into());
        }
        Ok(Quote {
            id: quote.id,
            request: quote.request,
            expires,
            key: quote.secret_key.as_ref().map(SecretKey::to_secret_hex),
        })
    }

    /// What the mint says of `quote`, which `key` is locked to. The caller
    /// holds [`Mint::turn`].
    ///
    /// A quote the wallet's file does not know (the file is a new one, or
    /// an old one put back) is learnt from the mint again, and its key from
    /// what the order kept: so what was paid can be minted whatever became
    /// of the wallet's file. Where the wallet was interrupted in minting
    /// for the quote, it finishes that here.
    pub async fn quote_state(&self, quote: &str, key: Option<&str>) -> Result<Paid, String> {
        let now = self.quote_now(quote, key, bolt11()).await?;
        Ok(match now.state {
            MintQuoteState::Unpaid => Paid::No,
            MintQuoteState::Paid => Paid::Yes,
            MintQuoteState::Issued => Paid::Minted(now.amount_issued.to_u64()),
        })
    }

    /// The quote as the mint has it now, learnt again where the wallet's
    /// file does not know it, with its key put to it where that is missing.
    async fn quote_now(
        &self,
        quote: &str,
        key: Option<&str>,
        method: PaymentMethod,
    ) -> Result<cdk::wallet::types::MintQuote, String> {
        let known = match self.db.get_mint_quote(quote).await.map_err(said)? {
            Some(known) => known,
            None => within(self.wallet.fetch_mint_quote(quote, Some(method))).await?,
        };
        // Its key, whenever the wallet's file has the quote without it: it
        // is learnt from the mint without one, and may have been left so.
        if known.secret_key.is_none()
            && let Some(key) = key
        {
            let mut with_key = known;
            with_key.secret_key = Some(SecretKey::from_hex(key).map_err(said)?);
            self.db.add_mint_quote(with_key).await.map_err(said)?;
        }
        within(self.wallet.check_mint_quote_status(quote)).await
    }

    /// Does the mint take a payment on the chain, as far as it has said:
    /// of `sat`, or (for none) at all? How often one has to be confirmed
    /// before the mint counts it.
    pub fn takes_onchain(&self, sat: Option<u64>) -> Option<Chain> {
        let chain = *self.chain.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        chain.filter(|its| sat.is_none_or(|sat| (its.least..=its.most).contains(&sat)))
    }

    /// Ask the mint for an address to pay to on the chain: a quote that
    /// names no amount, at which whatever arrives and is confirmed can be
    /// minted for. Its end is 0 where the mint names none. The caller holds
    /// [`Mint::turn`].
    ///
    /// The address is read here: a buyer is shown nothing that is not one.
    pub async fn address(&self) -> Result<Quote, String> {
        let quote = within(self.wallet.mint_quote(onchain(), None, None, None)).await?;
        bitcoin::Address::from_str(&quote.request)
            .map_err(|e| format!("what the mint gave is not a Bitcoin address: {e}"))?;
        Ok(Quote {
            id: quote.id,
            request: quote.request,
            expires: quote.expiry,
            key: quote.secret_key.as_ref().map(SecretKey::to_secret_hex),
        })
    }

    /// What the mint says arrived at the address of `quote`, which `key` is
    /// locked to, and is confirmed; and how much of that was minted
    /// already, for this wallet. In sat. The caller holds [`Mint::turn`].
    /// As [`Mint::quote_state`] for an invoice, a quote the wallet's file
    /// does not know is learnt again, and the wallet finishes here what it
    /// was interrupted in.
    pub async fn arrived(&self, quote: &str, key: Option<&str>) -> Result<(u64, u64), String> {
        let now = self.quote_now(quote, key, onchain()).await?;
        Ok((now.amount_paid.to_u64(), now.amount_issued.to_u64()))
    }

    /// Have the wallet's file know `quote` without its key: as when it
    /// learnt the quote from the mint and stopped there.
    #[cfg(test)]
    pub async fn forget_key(&self, quote: &str) {
        let mut known = self.db.get_mint_quote(quote).await.unwrap().unwrap();
        known.secret_key = None;
        self.db.add_mint_quote(known).await.unwrap();
    }

    /// Mint what `quote`'s invoice paid for. What arrived, in sat. The
    /// caller holds [`Mint::turn`], and sets the time it may take.
    pub async fn mint_paid(&self, quote: &str) -> Result<u64, cdk::Error> {
        let proofs = self.wallet.mint(quote, SplitTarget::default(), None).await?;
        Ok(proofs.total_amount()?.to_u64())
    }

    /// The tokens that are out here, by their proofs (each token's `Y`s as
    /// JSON): what [`Mint::count_again`] must not take for the wallet's.
    pub fn set_out(&self, ys: Vec<String>) {
        *self.out.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = ys;
    }

    /// A token that was handed out and not redeemed is unspent at the mint,
    /// and counting takes whatever is unspent for the wallet's own. It is
    /// its holder's: its proofs are put back as out, so that nothing is
    /// spent from under them.
    async fn keep_out(&self) -> Result<(), String> {
        let out = self.out.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
        for ys in out {
            let ys: Vec<PublicKey> = serde_json::from_str(&ys).map_err(said)?;
            self.db.update_proofs_state(ys, State::PendingSpent).await.map_err(said)?;
        }
        Ok(())
    }

    /// Find again, from the seed, what this wallet has at the mint
    /// (NUT-09). The caller holds [`Mint::turn`].
    pub async fn count_again(&self) -> Result<String, String> {
        let found = fips_exit_coins::restore(&self.wallet, &self.seed, MINT_TIME * 8).await;
        self.keep_out().await?;
        let (sums, further) = found.map_err(said)?;
        // Counted from the seed alone: a wallet that was in use may have
        // more, further on. That is looked for later, a little at a time.
        if self.count_first.load(Ordering::Relaxed) {
            self.keep_further(&further)?;
            *self.further.lock().await = further;
        }
        Ok(format!("{} sat found again at the mint, {} spent, {} under way", sums.unspent, sums.spent, sums.pending))
    }
}

/// What a payment channel asks of a mint and of the wallet, in a build
/// that takes channels.
#[cfg(feature = "channels")]
#[path = "wallet_channels.rs"]
mod channels;

/// Swaps sent as they are, in every build.
#[path = "wallet_swap.rs"]
mod swap;
pub use swap::NotSwapped;

/// The exit's own outputs of an order that gives change.
#[path = "wallet_change.rs"]
mod change;
#[cfg(test)]
pub use change::split as split_for_tests;
pub use change::{ChangeKeys, Own};

/// The wallets, one for each accepted mint.
pub struct Wallets {
    pub mints: Vec<Arc<Mint>>,
    /// What the token keys are made from: the seed, through HKDF-SHA256
    /// (`tokens::root`). Whoever has the seed has them too.
    pub token_root: [u8; 32],
    /// Told when a mint is to be reached again now.
    again: Arc<tokio::sync::Notify>,
}

/// The seed in `path`, made if it is not there: 24 words, for this user
/// alone. Whether it was there already. Not made beside a wallet's file
/// that is there (`wallet_there`): what that holds was made with a seed
/// that is gone, and a new one would only be mistaken for it.
fn seed(path: &Path, wallet_there: bool) -> Result<([u8; 64], bool), String> {
    use std::os::unix::fs::MetadataExt;
    let wrong = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let missing = || {
        Err(wrong(
            &"the wallet's seed is missing, and its file (wallet.db) is there: what that holds was made with the \
              seed. Put the seed back; or, for a new wallet, move wallet.db away",
        ))
    };
    // Where a new seed is written whole before it is the seed (`made`).
    let first = path.with_extension("new");
    match std::fs::read_to_string(path) {
        // Nothing in it: what an older start left that stopped between
        // making the file and writing the words to the disk. Nothing was
        // made with words that were never there.
        Ok(words) if words.trim().is_empty() => {
            if wallet_there {
                return missing();
            }
            std::fs::remove_file(path).map_err(|e| wrong(&e))?;
            Ok((made(path, &first)?, false))
        }
        Ok(words) => {
            let mnemonic = bip39::Mnemonic::parse_normalized(words.trim()).map_err(|e| {
                wrong(&format!("not a seed of words ({e}); it is not replaced: what it holds would be lost"))
            })?;
            // The seed's first name, if a start stopped just after it became
            // the seed: the same file, so nothing goes with it.
            if let (Ok(seed), Ok(left)) = (std::fs::metadata(path), std::fs::symlink_metadata(&first))
                && (seed.dev(), seed.ino()) == (left.dev(), left.ino())
            {
                let _ = std::fs::remove_file(&first);
            }
            Ok((mnemonic.to_seed_normalized(""), true))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && wallet_there => missing(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((made(path, &first)?, false)),
        Err(e) => Err(wrong(&e)),
    }
}

/// A new seed, in `path`, where there is none. Written whole to `first`
/// (for this user alone from the start) and to the disk, and only then
/// given its name: a start that stops at any point leaves either no seed
/// or the whole of one, never an empty or half-written file that would
/// stop every start after it. A link and not a rename, as a link fails
/// where a seed is there, which is never replaced ([`named`]).
fn made(path: &Path, first: &Path) -> Result<[u8; 64], String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let wrong = |at: &Path, e: &dyn std::fmt::Display| format!("{}: {e}", at.display());
    let entropy = random(32).map_err(|e| wrong(path, &e))?;
    let mnemonic = bip39::Mnemonic::from_entropy(&entropy).map_err(|e| wrong(path, &e))?;
    // Left by a start that stopped before it was the seed: nothing was
    // made with it.
    if let Err(e) = std::fs::remove_file(first)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(wrong(first, &e));
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(first)
        .map_err(|e| wrong(first, &e))?;
    file.write_all(format!("{mnemonic}\n").as_bytes()).and_then(|()| file.sync_all()).map_err(|e| wrong(first, &e))?;
    drop(file);
    let android = cfg!(target_os = "android");
    named(first, path, |from, to| std::fs::hard_link(from, to), android).map_err(|e| wrong(path, &e))?;
    let _ = std::fs::remove_file(first);
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::File::open(dir).and_then(|dir| dir.sync_all()).map_err(|e| wrong(dir, &e))?;
    Ok(mnemonic.to_seed_normalized(""))
}

/// `first` given the name `path` by `link`, where no file has it. Where
/// links are refused and `android` (Android lets no app make one),
/// renamed instead, after a look that nothing is there yet: a phone's app
/// is the one process that writes in its own directory, which no other
/// app can, and opens its wallets one at a time, so nothing comes in
/// between. Elsewhere two services could share a directory, where a seed
/// could be renamed over another's: there a refused link is the error.
fn named(
    first: &Path,
    path: &Path,
    link: impl Fn(&Path, &Path) -> std::io::Result<()>,
    android: bool,
) -> std::io::Result<()> {
    match link(first, path) {
        Err(e) if android && e.kind() == std::io::ErrorKind::PermissionDenied => {
            match std::fs::symlink_metadata(path) {
                Ok(_) => Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists)),
                Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => std::fs::rename(first, path),
                Err(other) => Err(other),
            }
        }
        done => done,
    }
}

impl Wallets {
    /// The wallets for `mints`, kept in `dir`. Nothing is asked of a mint
    /// here: [`Mint::reach`] does that.
    pub async fn open(dir: &Path, mints: &[String]) -> Result<Wallets, String> {
        let file = dir.join("wallet.db");
        let file_was_there = file.exists();
        let (seed, seed_was_there) = seed(&dir.join("seed"), file_was_there)?;
        // A seed with no wallet's file: what the seed has at each mint is
        // counted again there. Written down before the file is made, and
        // until it is done for that mint: the file is there from now on.
        let marker = |name: &str| dir.join(format!("recount-{}", &crate::store::hex(&Sha256::digest(name))[..16]));
        // Where more of such a wallet's may be, till it was looked for.
        let further = |name: &str| dir.join(format!("further-{}", &crate::store::hex(&Sha256::digest(name))[..16]));
        // When each mint was last reached, for what the exit says it sells.
        let reached = |name: &str| dir.join(format!("reached-{}", &crate::store::hex(&Sha256::digest(name))[..16]));
        if seed_was_there && !file_was_there {
            for name in mints {
                std::fs::write(marker(name), format!("{name}\n")).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
        }
        let db = Arc::new(WalletSqliteDatabase::new(&file).await.map_err(|e| format!("{}: {e}", file.display()))?);
        let again = Arc::new(tokio::sync::Notify::new());
        let mut opened = Vec::new();
        for name in mints {
            let url = MintUrl::from_str(name).map_err(|e| format!("MINTS: {name}: {e}"))?;
            if opened.iter().any(|other: &Arc<Mint>| other.url == url) {
                return Err(format!("MINTS: {name} twice"));
            }
            let wallet = Wallet::new(name, CurrencyUnit::Sat, db.clone(), seed, None)
                .map_err(|e| format!("MINTS: {name}: {e}"))?;
            // What the mint said of its invoices when it was last reached,
            // as the wallet's file remembers it: so that what the exit says
            // it sells for does not change with every start.
            let remembered = db.get_mint(url.clone()).await.ok().flatten();
            let lightning = remembered.as_ref().and_then(Lightning::of);
            let chain = remembered.as_ref().and_then(Chain::of);
            // How far that had come. Where it cannot be read, it is counted
            // again: nothing else says that there may be more.
            let (left, unread) = match std::fs::read(further(name)) {
                Ok(kept) => match serde_json::from_slice(&kept) {
                    Ok(left) => (left, false),
                    Err(e) => {
                        eprintln!("fips-exit-payd: {name}: counted again: {}: {e}", further(name).display());
                        (Further::default(), true)
                    }
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Further::default(), false),
                Err(e) => return Err(format!("{}: {e}", further(name).display())),
            };
            opened.push(Arc::new(Mint {
                name: name.clone(),
                url,
                wallet,
                db: db.clone(),
                seed,
                ready: AtomicBool::new(false),
                reached_at: AtomicU64::new(
                    std::fs::read_to_string(reached(name)).ok().and_then(|text| text.trim().parse().ok()).unwrap_or(0),
                ),
                reached_file: reached(name),
                count_first: AtomicBool::new(marker(name).exists() || unread),
                marker: marker(name),
                look_ahead: AtomicBool::new(true),
                again: again.clone(),
                lightning: std::sync::Mutex::new(lightning),
                chain: std::sync::Mutex::new(chain),
                offers: AtomicBool::new(remembered.as_ref().is_some_and(pays_offers)),
                proves: AtomicBool::new(remembered.as_ref().is_some_and(|info| info.nuts.nut12.supported)),
                recounted: AtomicBool::new(false),
                looked_over: AtomicBool::new(false),
                look_again: AtomicU64::new(0),
                finish_again: AtomicU64::new(0),
                further: tokio::sync::Mutex::new(left),
                further_file: further(name),
                further_again: AtomicU64::new(0),
                looked: tokio::sync::Mutex::default(),
                change_now: std::sync::Mutex::new(None),
                held: AtomicU64::new(0),
                cap: AtomicU64::new(0),
                out: std::sync::Mutex::new(Vec::new()),
                turn: tokio::sync::Mutex::new(()),
                version: std::sync::Mutex::new(String::new()),
            }));
        }
        Ok(Wallets { mints: opened, again, token_root: crate::tokens::root(&seed) })
    }

    /// Whether a token is taken at any mint now.
    pub fn ready(&self) -> bool {
        self.mints.iter().any(|mint| mint.sells())
    }

    /// Whether any mint at which something is sold now gives invoices.
    pub fn invoicing(&self) -> bool {
        self.mints.iter().any(|mint| mint.sells() && mint.gives_invoices(None))
    }

    /// Whether any of them takes payments on the chain.
    pub fn chaining(&self) -> bool {
        self.mints.iter().any(|mint| mint.sells() && mint.takes_onchain(None).is_some())
    }

    /// The most the wallet may hold at a mint, in sat (0: any amount): at
    /// that, nothing is sold there.
    pub fn set_cap(&self, sat: u64) {
        for mint in &self.mints {
            mint.cap.store(sat, Ordering::Relaxed);
        }
    }

    /// The wallet at the mint `token` names, which must be an accepted
    /// one. Whether it is reached is another matter ([`Mint::ready`]).
    pub fn mint_of(&self, token: &Token) -> Result<&Arc<Mint>, Refusal> {
        let named = token.mint_url().map_err(|_| Refusal::Token("A token of one mint is taken".into()))?;
        self.mints.iter().find(|mint| mint.url == named).ok_or_else(|| Refusal::WrongMint(named.to_string()))
    }

    pub fn named(&self, name: &str) -> Option<&Arc<Mint>> {
        self.mints.iter().find(|mint| mint.name == name)
    }

    /// Reach every mint, and again: often while one is away, seldom once
    /// all are there (their keys change seldom).
    pub async fn keep(self: Arc<Self>) {
        loop {
            let mut all = true;
            for mint in &self.mints {
                all &= mint.reach().await.is_ok();
            }
            tokio::select! {
                () = tokio::time::sleep(if all { Duration::from_secs(900) } else { Duration::from_secs(30) }) => {}
                () = self.again.notified() => {}
            }
        }
    }
}

#[cfg(test)]
mod seed_tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use super::{named, seed};

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fips-exit-payd-seed-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> =
            std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    #[test]
    fn a_new_seed_is_whole_and_for_this_user_alone() {
        let dir = dir("new");
        let path = dir.join("seed");
        let (made, there) = seed(&path, false).unwrap();
        assert!(!there);
        assert_eq!(std::fs::read_to_string(&path).unwrap().split_whitespace().count(), 24);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(names(&dir), ["seed"], "nothing else is left");
        assert_eq!(seed(&path, true).unwrap(), (made, true), "and it is read again");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Where links are refused on Android: renamed instead, never over a
    /// seed that is there. Elsewhere the refusal is the error.
    #[test]
    fn a_seed_is_named_where_links_are_refused() {
        let dir = dir("refused");
        let (first, path) = (dir.join("seed.new"), dir.join("seed"));
        let refused = |_: &Path, _: &Path| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        std::fs::write(&first, "the words").unwrap();
        let elsewhere = named(&first, &path, refused, false).unwrap_err();
        assert_eq!(elsewhere.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(names(&dir), ["seed.new"], "not renamed off Android");
        named(&first, &path, refused, true).unwrap();
        assert_eq!(names(&dir), ["seed"]);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "the words");
        std::fs::write(&first, "other words").unwrap();
        let there = named(&first, &path, refused, true).unwrap_err();
        assert_eq!(there.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "the words", "never replaced");
        // Any other failure is that failure.
        let full = |_: &Path, _: &Path| Err(std::io::Error::other("no room"));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(named(&first, &path, full, true).unwrap_err().to_string(), "no room");
        assert_eq!(names(&dir), ["seed.new"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_start_that_stopped_while_making_one_does_not_stop_the_next() {
        let dir = dir("stopped");
        let path = dir.join("seed");
        // Stopped before the words were the seed: a file of its own, of
        // words nothing was made with.
        std::fs::write(dir.join("seed.new"), "abandon abandon").unwrap();
        let (made, there) = seed(&path, false).unwrap();
        assert!(!there);
        assert_eq!(names(&dir), ["seed"]);
        // Stopped just after: the seed has a second name, which goes.
        std::fs::hard_link(&path, dir.join("seed.new")).unwrap();
        assert_eq!(seed(&path, false).unwrap(), (made, true));
        assert_eq!(names(&dir), ["seed"]);
        // A file of the same name that is not the seed's is left alone.
        std::fs::write(dir.join("seed.new"), "someone's").unwrap();
        assert_eq!(seed(&path, false).unwrap(), (made, true));
        assert_eq!(std::fs::read_to_string(dir.join("seed.new")).unwrap(), "someone's");
        // An empty seed, as an older start left it, is made again, where
        // no wallet's file was made with it; beside one, it is missing.
        std::fs::remove_file(dir.join("seed.new")).unwrap();
        std::fs::write(&path, "").unwrap();
        let refused = seed(&path, true).unwrap_err();
        assert!(refused.contains("seed is missing"), "{refused}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        let (again, there) = seed(&path, false).unwrap();
        assert!(!there && again != made);
        assert_eq!(std::fs::read_to_string(&path).unwrap().split_whitespace().count(), 24);
        assert_eq!(names(&dir), ["seed"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_is_not_a_seed_is_neither_replaced_nor_repeated() {
        let dir = dir("other");
        let path = dir.join("seed");
        std::fs::write(&path, "my secret notes").unwrap();
        let refused = seed(&path, false).unwrap_err();
        assert!(refused.contains("it is not replaced") && !refused.contains("secret"), "{refused}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "my secret notes");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
