//! The coins for what leaves a wallet: a token, or a payment.
//!
//! Where a wallet has no proofs of just the sum that is to leave it, its
//! mint exchanges some first. The wallet library (cdk 0.18.3) does that
//! inside the token or the payment, and holds the proofs it exchanges in
//! the name of that. Where the mint's answer is lost, it later finishes the
//! exchange with nothing to strike off, and gives up the token or the
//! payment, which gives back the very proofs the mint took: they are
//! counted beside what came for them, and a token with one of them in it is
//! refused whole.
//!
//! So nothing is left for the library to exchange. [`token`] and
//! [`payment`] pick proofs that fit, or have the mint exchange some, as a
//! thing of its own, before the token or the payment is begun. An exchange
//! that was cut off holds its own proofs, and [`finish`] asks the mint what
//! became of it, and of nothing else. The library's own recovery would undo
//! an exchange the mint may still make, and its restore would take from it
//! what it holds: [`recover`] and [`restore`] are the two with that left
//! alone, and are asked for instead.
//!
//! Every function here wants the wallet to itself at its mint: the caller
//! sees to it that nothing else is spent there meanwhile. A mint that takes
//! its time is waited for: how long is the caller's to say, and what is
//! given up on is what [`finish`] is for.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cdk::amount::{Amount, FeeAndAmounts, SplitTarget};
use cdk::dhke::{construct_proofs, hash_to_curve};
use cdk::nuts::{
    BlindSignature, BlindedMessage, CheckStateRequest, CurrencyUnit, Id, KeySet, PreMintSecrets, Proof, Proofs,
    ProofsMethods, PublicKey, RestoreRequest, State, SwapRequest,
};
use cdk::types::ProofInfo;
use cdk::wallet::types::{
    KeysetLoadPolicy, MeltSagaState, OperationData, SendSagaState, SwapOperationData, SwapSagaState, TransactionId,
    WalletSaga, WalletSagaState,
};
use cdk::wallet::{PreparedMelt, PreparedSend, RecoveryReport, Restored, SendKind, SendOptions, Wallet};
use cdk::{Error, ensure_cdk};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// How often a mint is asked to exchange something for one sum. Once is
/// enough, unless proofs turn out to be spent, or it takes up new keys in
/// between.
const EXCHANGES: usize = 3;

/// Proofs in one token or payment, at the most: a mint, and whoever is
/// given a token, may take no more. A sum has fewer amounts.
const PROOFS: usize = 64;

/// What redeeming one token or payment may cost, in sat, at the most.
const COSTS: u64 = 1000;

/// How long a mint that does not say what became of an exchange is asked for
/// it again, in seconds; and how long the last request may still be under
/// way somewhere after that, before the exchange is given up.
const ASKED: u64 = 60 * 60;

/// Proofs, or outputs, a mint is asked about at once: it may bound how many.
const AT_ONCE: usize = 100;

/// So many outputs in a row that the mint did not sign are the end of what a
/// wallet made (NUT-13: three hundred).
const EMPTY: u32 = 300;

/// How long a mint may take for an exchange it was asked for before.
const AGAIN: Duration = Duration::from_secs(8);

/// How long a mint may take to say which proofs are spent.
const ANSWER: Duration = Duration::from_secs(25);

/// What the exchanges came to that were made, or finished, on the way.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Done {
    /// What the mint took for them, in sat.
    pub fee: u64,
    /// Proofs that were counted and are spent, struck off, in sat: they
    /// were not there to begin with.
    pub struck: u64,
    /// The mint had signed before what it was asked to sign now: the
    /// wallet's file is behind what its seed was used for, and what it
    /// holds is to be counted again.
    pub behind: bool,
}

/// A token worth `sat` to whoever redeems it, prepared, with nothing left
/// to exchange when it is confirmed. `seed` is the wallet's; what the
/// exchanges for it came to is added to `done`, whatever becomes of it.
pub async fn token<'w>(
    wallet: &'w Wallet,
    seed: &[u8; 64],
    sat: u64,
    done: &mut Done,
) -> Result<PreparedSend<'w>, Error> {
    let these = fitting(wallet, seed, sat.into(), done).await?;
    let ys = these.ys()?;
    // The library picks by itself: from these alone, as the others are held
    // while it does.
    let others = wallet.get_unspent_proofs().await?.ys()?.into_iter().filter(|y| !ys.contains(y)).collect::<Vec<_>>();
    let held = held_by(wallet);
    if !others.is_empty() {
        wallet.localstore.reserve_proofs(others, &held).await?;
    }
    // What the mint takes for redeeming them is in their sum.
    let options = SendOptions { send_kind: SendKind::OfflineExact, include_fee: false, ..SendOptions::default() };
    let prepared = wallet.prepare_send(these.total_amount()?, options).await;
    let released = wallet.localstore.release_proofs(&held).await;
    let prepared = prepared?;
    if let Err(e) = released {
        let _ = prepared.cancel().await;
        return Err(e.into());
    }
    if !prepared.proofs_to_swap().is_empty() || prepared.proofs().len() != these.len() {
        prepared.cancel().await?;
        return Err(unfit());
    }
    Ok(prepared)
}

/// A payment for the mint's `quote`, prepared, with nothing left to
/// exchange when it is confirmed. `seed` and `done` are as in [`token`].
pub async fn payment<'w>(
    wallet: &'w Wallet,
    seed: &[u8; 64],
    quote: &str,
    done: &mut Done,
) -> Result<PreparedMelt<'w>, Error> {
    let asked = wallet.localstore.get_melt_quote(quote).await?.ok_or(Error::UnknownQuote)?;
    // Nothing is exchanged, for a fee perhaps, for what cannot be paid: to
    // the library that is also a quote with no end (0).
    let now = now();
    ensure_cdk!(asked.expiry > now, Error::ExpiredQuote(asked.expiry, now));
    ensure_cdk!(asked.used_by_operation.is_none(), Error::Custom("that quote is being paid already".into()));
    let sum = asked.amount.checked_add(asked.fee_reserve).ok_or(Error::AmountOverflow)?;
    let these = fitting(wallet, seed, sum, done).await?;
    wallet.prepare_melt_proofs(quote, these, HashMap::new()).await
}

/// How many sat are held back in exchanges that were cut off: part of
/// neither what the wallet holds nor what it has under way, by its own
/// account.
pub async fn held_back(wallet: &Wallet) -> Result<u64, Error> {
    let mut sat = 0u64;
    for saga in begun(wallet).await? {
        if matches!(saga.state, WalletSagaState::Swap(_)) {
            let mut its = wallet.localstore.get_reserved_proofs(&saga.id).await?;
            // Not what is spent, where a stop left it on record.
            its.retain(|its| its.state == State::Reserved);
            sat = sat.saturating_add(sat_of(&its));
        }
    }
    Ok(sat)
}

/// Let go of what a stop left held while a token or a payment was being
/// prepared: nobody is preparing one now, and nothing was asked of the mint
/// for it. For when a wallet is opened; [`finish`] does it too.
pub async fn let_go(wallet: &Wallet) -> Result<(), Error> {
    let store = &wallet.localstore;
    store.release_proofs(&held_by(wallet)).await?;
    for saga in begun(wallet).await? {
        if !being_prepared(&saga) {
            continue;
        }
        let its = store.get_reserved_proofs(&saga.id).await?;
        let recorded = store.get_transaction(TransactionId::from_saga_id(saga.id)).await?.is_some();
        // None held, some given out already, or on record: it was being
        // made, by this version or, with an exchange inside it, by an older
        // one. That is for the library to undo.
        let prepared = !its.is_empty() && its.iter().all(|its| its.state == State::Reserved);
        if prepared && !recorded && !inside(wallet).await? {
            store.release_melt_quote(&saga.id).await?;
            undone(wallet, &saga.id).await?;
        }
    }
    Ok(())
}

/// Whether `saga` is a token or a payment of which nothing was asked of the
/// mint, but perhaps an exchange inside it.
fn being_prepared(saga: &WalletSaga) -> bool {
    use WalletSagaState::{Melt, Send};
    matches!(saga.state, Send(SendSagaState::ProofsReserved) | Melt(MeltSagaState::ProofsReserved))
}

/// Whether the library has something begun that it will give up when it is
/// next let to ([`recover`], or a payment's state asked for), and with that
/// hold proofs again which may be spent: [`strike_spent`] is for after. One
/// the mint was asked for itself, it gives up only where that is unspent.
pub async fn may_give_back(wallet: &Wallet) -> Result<bool, Error> {
    Ok(begun(wallet).await?.iter().any(being_prepared))
}

/// Whether an exchange inside a token or a payment, of the library's making,
/// is unfinished: it holds nothing by itself.
async fn inside(wallet: &Wallet) -> Result<bool, Error> {
    for saga in begun(wallet).await? {
        let swap = matches!(saga.state, WalletSagaState::Swap(_)) && saga.unit != aside();
        if swap && wallet.localstore.get_reserved_proofs(&saga.id).await?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Finish or undo what else was cut off: the library's own recovery, which
/// is not shown the exchanges ([`may_give_back`] is asked before).
pub async fn recover(wallet: &Wallet) -> Result<RecoveryReport, Error> {
    cut_off(wallet).await?;
    wallet.recover_incomplete_sagas().await
}

/// What [`strike_spent`] came to so far: it goes on from there.
#[derive(Debug, Default)]
pub struct Looked {
    /// The proofs the mint was asked about.
    asked: HashSet<PublicKey>,
    /// How many sat were struck off.
    pub struck: u64,
}

impl Looked {
    /// How many proofs the mint was asked about.
    pub fn asked(&self) -> usize {
        self.asked.len()
    }
}

/// Strike off, of the proofs the wallet counts as its own to spend, those
/// the mint calls spent. The library leaves such behind where it gave up a
/// token or a payment with an exchange inside (above). The mint is asked
/// once for every hundred of them, and may take `each` to answer: an error
/// where it does not. What it said until then, or until this was given up
/// on, is in `looked`, and is not asked again.
pub async fn strike_spent(wallet: &Wallet, each: Duration, looked: &mut Looked) -> Result<(), Error> {
    let mut held = Vec::new();
    for proof in wallet.get_unspent_proofs().await? {
        held.push((proof.y()?, proof.amount.to_u64()));
    }
    held.retain(|(y, _)| !looked.asked.contains(y));
    for held in held.chunks(AT_ONCE) {
        let mint = wallet.mint_connector();
        let ys: Vec<_> = held.iter().map(|(y, _)| *y).collect();
        let asked = tokio::time::timeout(each, mint.post_check_state(CheckStateRequest { ys: ys.clone() }));
        let said = asked.await.map_err(|_| Error::Timeout)??;
        let gone = |y: &PublicKey| said.states.iter().any(|said| said.y == *y && said.state == State::Spent);
        let spent: Vec<_> = held.iter().filter(|(y, _)| gone(y)).copied().collect();
        if !spent.is_empty() {
            wallet.localstore.update_proofs_state(spent.iter().map(|(y, _)| *y).collect(), State::Spent).await?;
            looked.struck = spent.iter().fold(looked.struck, |sat, (_, more)| sat.saturating_add(*more));
        }
        looked.asked.extend(ys);
    }
    Ok(())
}

/// Where more of a wallet's may be than [`restore`] finds: of each keyset,
/// from which of its outputs on, and to which. [`look_further`] goes on with
/// what is left of it, and it can be kept meanwhile.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Further(Vec<(Id, u32, u32)>);

impl Further {
    /// Whether nothing is left of it.
    pub fn is_done(&self) -> bool {
        self.0.is_empty()
    }
}

/// Find again, from its seed, what the wallet has at the mint, for `most`
/// long: what was found until then is kept. What an exchange that was cut
/// off holds, or a token that is out, or a payment under way, stays with
/// that. `seed` is as in [`token`]. Looked for is what comes from the first
/// output on, and from the wallet's own count on, each till there is no
/// more for a while.
///
/// The library's own (cdk 0.18.3) gives those back too, and counts on by as
/// far as the wallet had come, each time, in place of going on from there:
/// what a wallet in use made after it is then too far on to be found from
/// the seed. Where there may be such is given back, for [`look_further`].
pub async fn restore(wallet: &Wallet, seed: &[u8; 64], most: Duration) -> Result<(Restored, Further), Error> {
    let (mut sums, mut further) = (Restored::default(), Further::default());
    let search = async {
        // What is learnt of its keysets is kept under a mint that is known.
        if wallet.localstore.get_mint(wallet.mint_url.clone()).await?.is_none() {
            wallet.fetch_mint_info().await?;
        }
        for keyset in wallet.keysets(KeysetLoadPolicy::Refresh).await? {
            let count = wallet.localstore.increment_keyset_counter(&keyset.id, 0).await?;
            let (mut looked, mut next) = find(wallet, seed, &keyset, 0..EMPTY, &mut sums).await?;
            let end = count.saturating_add(EMPTY);
            if end > looked {
                if count > looked {
                    further.0.push((keyset.id, looked, count));
                }
                let (to, more) = find(wallet, seed, &keyset, looked.max(count)..end, &mut sums).await?;
                (looked, next) = (to, next.max(more));
            }
            if skipped(next) > looked {
                further.0.push((keyset.id, looked, skipped(next)));
            }
        }
        Ok(())
    };
    tokio::time::timeout(most, search).await.unwrap_or(Err(Error::Timeout))?;
    Ok((sums, further))
}

/// Look where more may be, and on from what is found there: through `most`
/// hundreds of outputs, each of which takes the mint two requests at the
/// most. What is found is added to `sums`, and what was looked through is
/// taken off `further`: this can be given up on at any time, and goes on
/// from there. A keyset the mint does not answer for is left for last, here
/// and the next time, and why is given back.
pub async fn look_further(
    wallet: &Wallet,
    seed: &[u8; 64],
    further: &mut Further,
    sums: &mut Restored,
    most: usize,
) -> Result<(), Error> {
    let (mut failed, mut why) = (0, None);
    for _ in 0..most {
        let Some(&(id, from, _)) = further.0.get(..further.0.len().saturating_sub(failed)).and_then(<[_]>::first)
        else {
            break;
        };
        // Behind the others till it is answered, also where this is given
        // up on meanwhile.
        further.0.rotate_left(1);
        let asked = match wallet.keyset(id).await {
            Ok(keyset) => batch(wallet, seed, &keyset, from, sums).await,
            Err(e) => Err(e),
        };
        let next = match asked {
            Ok(next) => next,
            // Its mint has no such keyset any more.
            Err(Error::UnknownKeySet) => {
                further.0.retain(|(of, ..)| *of != id);
                continue;
            }
            Err(e) => {
                (failed, why) = (failed + 1, Some(e));
                continue;
            }
        };
        further.0.rotate_right(1);
        let last = further.0.iter_mut().filter(|(of, ..)| *of == id).max_by_key(|(.., to)| *to);
        if let (Some((.., to)), Some(next)) = (last, next) {
            *to = (*to).max(skipped(next));
        }
        let (_, looked, to) = &mut further.0[0];
        *looked = from.saturating_add(AT_ONCE as u32);
        if *looked >= *to {
            further.0.remove(0);
        }
    }
    why.map_or(Ok(()), Err)
}

/// How far on there may be more, after the library skipped twice as much as
/// there was (`next`: what comes after the last of that).
fn skipped(next: u32) -> u32 {
    next.saturating_mul(3).saturating_add(EMPTY)
}

/// Find what the wallet has of `keyset` among the outputs `there`, and on
/// from any found till no more is. How far that went, and what comes after
/// the last that was found (0 where none was).
async fn find(
    wallet: &Wallet,
    seed: &[u8; 64],
    keyset: &KeySet,
    there: Range<u32>,
    sums: &mut Restored,
) -> Result<(u32, u32), Error> {
    let (mut from, mut till, mut next) = (there.start, there.end, 0);
    while from < till {
        if let Some(more) = batch(wallet, seed, keyset, from, sums).await? {
            next = more;
            till = till.max(more.saturating_add(EMPTY));
        }
        from = from.saturating_add(AT_ONCE as u32);
    }
    Ok((from, next))
}

/// The same of the hundred outputs from `from` on, at once: what comes after
/// the last that was found. Whoever gives up on this can ask it again.
async fn batch(
    wallet: &Wallet,
    seed: &[u8; 64],
    keyset: &KeySet,
    from: u32,
    sums: &mut Restored,
) -> Result<Option<u32>, Error> {
    let (store, mint) = (&wallet.localstore, wallet.mint_connector());
    let not_said = |what: &str| Error::InvalidMintResponse(what.into());
    let secrets = PreMintSecrets::restore_batch(keyset.id, seed, from, from.saturating_add(AT_ONCE as u32))?;
    let answer = mint.post_restore(RestoreRequest { outputs: secrets.blinded_messages() }).await?;
    // It says for what sum it signed each: that was not kept.
    let signed = |mut output: BlindedMessage| {
        let at = answer.outputs.iter().position(|said| said.blinded_secret == output.blinded_secret)?;
        let signature = answer.signatures.get(at)?.clone();
        output.amount = signature.amount;
        Some((output, signature))
    };
    let (outputs, signed): (Vec<_>, Vec<_>) = secrets.blinded_messages().into_iter().filter_map(signed).unzip();
    ensure_cdk!(
        answer.outputs.len() == answer.signatures.len() && answer.outputs.len() == outputs.len(),
        not_said("what it signed is not what it was asked for")
    );
    let mut made = made_of(wallet, keyset, &outputs, signed, secrets)?;
    let Some(last) = made.iter().filter_map(|made| made.derivation_index).max() else { return Ok(None) };

    let ys: Vec<_> = made.iter().map(|made| made.y).collect();
    let said = mint.post_check_state(CheckStateRequest { ys }).await?.states;
    let mut its = Restored::default();
    for made in &mut made {
        let state = said.iter().find(|said| said.y == made.y).map(|said| said.state);
        let sum = match state {
            Some(State::Unspent) => &mut its.unspent,
            Some(State::Pending) => &mut its.pending,
            Some(State::Spent) => &mut its.spent,
            _ => return Err(not_said("it is to say of each proof whether it is spent")),
        };
        *sum = sum.checked_add(made.proof.amount).ok_or(Error::AmountOverflow)?;
        made.state = state.unwrap_or(State::Pending);
    }
    let sum = |a: Amount, b: Amount| a.checked_add(b).ok_or(Error::AmountOverflow);
    let all = Restored {
        unspent: sum(sums.unspent, its.unspent)?,
        spent: sum(sums.spent, its.spent)?,
        pending: sum(sums.pending, its.pending)?,
    };
    // Those that are spent are that, whoever holds them.
    let spent: Vec<_> = made.iter().filter(|made| made.state == State::Spent).map(|made| made.y).collect();
    if !spent.is_empty() {
        store.update_proofs_state(spent, State::Spent).await?;
    }
    let mut held = HashSet::new();
    for saga in begun(wallet).await? {
        held.extend(store.get_reserved_proofs(&saga.id).await?.into_iter().map(|its| its.y));
    }
    made.retain(|made| made.state != State::Spent && !held.contains(&made.y));
    if !made.is_empty() {
        store.update_proofs(made, vec![]).await?;
    }
    // It goes on from there, once they are kept.
    let (next, count) = (last.saturating_add(1), store.increment_keyset_counter(&keyset.id, 0).await?);
    if next > count {
        store.increment_keyset_counter(&keyset.id, next - count).await?;
    }
    *sums = all;
    Ok(Some(next))
}

/// Whether an exchange that was cut off is left, whatever it holds.
pub async fn any_open(wallet: &Wallet) -> Result<bool, Error> {
    Ok(!cut_off(wallet).await?.is_empty())
}

/// Finish the exchanges that were cut off, or undo them, by what the mint
/// says became of each. One it does not say that of keeps what it holds
/// back ([`held_back`]) until this is asked again. Nothing is asked of the
/// mint where there are none. Whether none is left. `seed` and `done` are
/// as in [`token`].
pub async fn finish(wallet: &Wallet, seed: &[u8; 64], done: &mut Done) -> Result<bool, Error> {
    let_go(wallet).await?;
    let mut all = true;
    let mut open = cut_off(wallet).await?;
    // The one that was not asked about for longest goes first: this may be
    // given up on before the last.
    open.sort_by_key(|(saga, ..)| saga.updated_at);
    for (mut saga, data, inputs) in open {
        if saga.state == WalletSagaState::Swap(SwapSagaState::ProofsReserved) {
            undone(wallet, &saga.id).await?;
            continue;
        }
        saga.update_state(saga.state);
        ensure_cdk!(wallet.localstore.update_saga(saga.clone()).await?, Error::ConcurrentUpdate);
        // One that cannot be asked about now does not keep the others from
        // it.
        let end = end_of(wallet, seed, &saga, &data, inputs, false, done).await;
        all &= !matches!(end, Err(_) | Ok(End::Open(_)));
    }
    Ok(all)
}

/// What became of an exchange that was cut off.
#[derive(Debug)]
enum End {
    /// It is made: what it brought is in the wallet.
    Made,
    /// Proofs of it are spent, and brought nothing: they are struck off,
    /// and the others are there again.
    Struck,
    /// It did not happen, for this: its proofs are there again.
    Undone(Error),
    /// The mint did not say.
    Open(Error),
}

/// An exchange, what is written down of it, and the proofs it holds.
type Cut = (WalletSaga, SwapOperationData, Vec<ProofInfo>);

/// The unit an exchange is kept under, so that the library, which finishes
/// what is of the wallet's unit, leaves it alone.
fn aside() -> CurrencyUnit {
    CurrencyUnit::Custom("exchange".into())
}

/// The exchanges that were cut off, with the proofs each holds. One of the
/// library's making is for this crate alone to finish from now on, unless it
/// is inside a token or a payment.
async fn cut_off(wallet: &Wallet) -> Result<Vec<Cut>, Error> {
    let mut all = Vec::new();
    for mut saga in begun(wallet).await? {
        let (WalletSagaState::Swap(_), OperationData::Swap(data)) = (&saga.state, &saga.data) else { continue };
        let data = data.clone();
        let inputs = wallet.localstore.get_reserved_proofs(&saga.id).await?;
        if saga.unit != aside() {
            if inputs.is_empty() {
                // Inside a token or a payment, of the library's making.
                continue;
            }
            saga.unit = aside();
            saga.version += 1;
            ensure_cdk!(wallet.localstore.update_saga(saga.clone()).await?, Error::ConcurrentUpdate);
        }
        all.push((saga, data, inputs));
    }
    Ok(all)
}

/// What the wallet began at its mint and has not finished.
async fn begun(wallet: &Wallet) -> Result<Vec<WalletSaga>, Error> {
    let all = wallet.localstore.get_incomplete_sagas().await?.into_iter();
    let ours = |unit: &CurrencyUnit| *unit == wallet.unit || *unit == aside();
    Ok(all.filter(|saga| saga.mint_url == wallet.mint_url && ours(&saga.unit)).collect())
}

fn sat_of(proofs: &[ProofInfo]) -> u64 {
    proofs.iter().fold(0, |sat, info| sat.saturating_add(info.proof.amount.to_u64()))
}

async fn undone(wallet: &Wallet, id: &Uuid) -> Result<(), Error> {
    wallet.localstore.release_proofs(id).await?;
    Ok(wallet.localstore.delete_saga(id).await?)
}

/// Ask the mint for the exchange `saga` of `inputs`, and what became of it. An
/// error is one of the store, or of the way to the mint: nothing is decided
/// then. `first`: it was not asked for yet.
async fn end_of(
    wallet: &Wallet,
    seed: &[u8; 64],
    saga: &WalletSaga,
    data: &SwapOperationData,
    inputs: Vec<ProofInfo>,
    first: bool,
    done: &mut Done,
) -> Result<End, Error> {
    let store = &wallet.localstore;
    let mint = wallet.mint_connector();
    let ys: Vec<PublicKey> = inputs.iter().map(|input| input.y).collect();
    let outputs = data.blinded_messages.clone().unwrap_or_default();
    let brings = outputs.iter().fold(0u64, |sat, output| sat.saturating_add(output.amount.to_u64()));
    let fee = data.input_amount.to_u64().saturating_sub(brings);
    let secrets = match (outputs.first(), data.counter_start, data.counter_end) {
        (Some(output), Some(start), Some(end)) => PreMintSecrets::restore_batch(output.keyset_id, seed, start, end)?,
        // Without them it can neither be asked for again nor found: only
        // whether its proofs are spent.
        _ => {
            let spent = spent_of(wallet, &ys).await?;
            return end_unsigned(wallet, saga, &inputs, &spent, false, Error::Timeout, done).await;
        }
    };

    let brought: Vec<PublicKey> =
        secrets.secrets.iter().map(|made| hash_to_curve(&made.secret.to_bytes())).collect::<Result<_, _>>()?;
    let there: Vec<_> = store.get_proofs_by_ys(brought.clone()).await?.into_iter().map(|info| info.y).collect();
    // Which of both are spent: asked at once, a slow mint is asked less.
    let both = [&ys[..], &brought[..]].concat();
    let taken = |spent: &[PublicKey]| ys.iter().all(|y| spent.contains(y));
    let mut spent = match first && there.is_empty() {
        true => Vec::new(),
        false => spent_of(wallet, &both).await?,
    };
    // The wallet has what it brought already, or some of it (a restore that
    // broke off): or had it before, where it is behind.
    if !there.is_empty() {
        if !taken(&spent) {
            done.behind = true;
            spent.retain(|y| ys.contains(y));
            return end_unsigned(wallet, saga, &inputs, &spent, true, Error::BlindedMessageAlreadySigned, done).await;
        }
        if there.len() == brought.len() {
            return was_made(wallet, saga, Vec::new(), ys, fee, done).await;
        }
    }

    // For the first time, or the same request again: it is taken now, or
    // refused as it was taken before. Either way the first one, still under
    // way somewhere, can do nothing any more (`over`). That takes the mint's
    // own word, and not that of whatever stands before it, nor that
    // something went wrong there; and it takes the same request, not one for
    // what a restore left of its proofs.
    let (mut signed, mut why, mut over) = (None, Error::Timeout, false);
    let whole = !ys.is_empty() && sat_of(&inputs) == data.input_amount.to_u64();
    if whole && there.is_empty() && (first || !taken(&spent)) && age(saga) <= ASKED {
        let proofs = inputs.iter().map(|input| input.proof.clone()).collect::<Proofs>();
        let asked = mint.post_swap(SwapRequest::new(proofs, outputs.clone()));
        let answer = match first {
            true => asked.await,
            // One that hangs on it may say what became of it all the same.
            false => tokio::time::timeout(AGAIN, asked).await.unwrap_or(Err(Error::Timeout)),
        };
        match answer {
            Ok(answer) if answer.signatures.len() == outputs.len() => signed = Some(answer.signatures),
            Ok(_) => why = Error::Custom("the mint did not sign all it was asked to".into()),
            Err(e) => {
                over = match &e {
                    Error::HttpError(..) => false,
                    Error::TokenAlreadySpent | Error::BlindedMessageAlreadySigned => true,
                    e => e.is_definitive_failure(),
                };
                why = e;
            }
        }
        if signed.is_some() {
            // Signed before, for a wallet that is behind, some may be spent:
            // a mint may answer what it was asked before as it did then. Most
            // likely it was not: that it does not say so is in no way.
            spent = spent_of(wallet, &brought).await.unwrap_or_default();
        } else {
            spent = spent_of(wallet, &both).await?;
        }
    }
    let signed = match signed {
        Some(signed) => signed,
        None => {
            // Which are spent, and only then what it signed: spent, and
            // nothing signed for it after, they were spent on something else.
            let mut signed = Vec::with_capacity(outputs.len());
            for outputs in outputs.chunks(AT_ONCE) {
                let answer = mint.post_restore(RestoreRequest { outputs: outputs.to_vec() }).await?;
                let of = |output: &BlindedMessage| {
                    let at = answer.outputs.iter().position(|said| said.blinded_secret == output.blinded_secret)?;
                    answer.signatures.get(at).cloned()
                };
                signed.extend(outputs.iter().filter_map(of));
            }
            if !signed.is_empty() && !taken(&spent) {
                // Made in between, or signed for something else before.
                spent = spent_of(wallet, &both).await?;
            }
            if signed.len() < outputs.len() || !taken(&spent) {
                done.behind |= !signed.is_empty();
                // With one of its outputs signed, the first can do nothing
                // any more either.
                over |= !signed.is_empty();
                spent.retain(|y| ys.contains(y));
                return end_unsigned(wallet, saga, &inputs, &spent, over, why, done).await;
            }
            signed
        }
    };
    let keys = wallet.keyset(outputs[0].keyset_id).await?;
    let mut made = match made_of(wallet, &keys, &outputs, signed, secrets) {
        Ok(made) => made,
        // If it took them, what it gave for them is worth nothing, or is
        // what it gave for something before, where the wallet is behind.
        Err(e) => {
            let spent = spent_of(wallet, &ys).await?;
            done.behind |= !spent.is_empty();
            return end_unsigned(wallet, saga, &inputs, &spent, false, e, done).await;
        }
    };
    done.behind |= made.iter().any(|made| spent.contains(&made.y));
    made.retain(|made| !there.contains(&made.y) && !spent.contains(&made.y));
    was_made(wallet, saga, made, ys, fee, done).await
}

/// An exchange was made: it brought `made`, for the proofs `ys` it held and
/// `fee`.
async fn was_made(
    wallet: &Wallet,
    saga: &WalletSaga,
    made: Vec<ProofInfo>,
    ys: Vec<PublicKey>,
    fee: u64,
    done: &mut Done,
) -> Result<End, Error> {
    let store = &wallet.localstore;
    if !made.is_empty() {
        store.update_proofs(made, Vec::new()).await?;
    }
    match ys.is_empty() {
        // Cut off within [`restore`], it holds none: they are among those
        // the wallet has to spend.
        true => {
            let mut looked = Looked::default();
            strike_spent(wallet, ANSWER, &mut looked).await?;
            done.struck = done.struck.saturating_add(looked.struck);
        }
        false => store.update_proofs_state(ys, State::Spent).await?,
    }
    store.delete_saga(&saga.id).await?;
    done.fee = done.fee.saturating_add(fee);
    Ok(End::Made)
}

/// How long ago an exchange was begun, in seconds.
fn age(saga: &WalletSaga) -> u64 {
    now().saturating_sub(saga.created_at)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

/// The exchange `saga` of `inputs` brought nothing, and `spent` of them are
/// spent. Where none is, it is undone only once it is `over`: a request that
/// may still reach the mint is waited for. `why` it brought nothing.
async fn end_unsigned(
    wallet: &Wallet,
    saga: &WalletSaga,
    inputs: &[ProofInfo],
    spent: &[PublicKey],
    over: bool,
    why: Error,
    done: &mut Done,
) -> Result<End, Error> {
    if !spent.is_empty() {
        let gone: Vec<_> = inputs.iter().filter(|input| spent.contains(&input.y)).cloned().collect();
        let sat = sat_of(&gone);
        wallet.localstore.update_proofs_state(spent.to_vec(), State::Spent).await?;
        done.struck = done.struck.saturating_add(sat);
        undone(wallet, &saga.id).await?;
        return Ok(End::Struck);
    }
    if over || age(saga) > 2 * ASKED {
        undone(wallet, &saga.id).await?;
        return Ok(End::Undone(why));
    }
    Ok(End::Open(why))
}

/// Which of the proofs `ys` the mint has as spent. An error where it does
/// not say it of each, or is in the middle of something with one.
async fn spent_of(wallet: &Wallet, ys: &[PublicKey]) -> Result<Vec<PublicKey>, Error> {
    let mut spent = Vec::new();
    for ys in ys.chunks(AT_ONCE) {
        let said = wallet.mint_connector().post_check_state(CheckStateRequest { ys: ys.to_vec() }).await?;
        for y in ys {
            match said.states.iter().find(|said| said.y == *y).map(|said| said.state) {
                Some(State::Spent) => spent.push(*y),
                Some(State::Unspent) => {}
                _ => return Err(Error::TokenPending),
            }
        }
    }
    Ok(spent)
}

/// The proofs of the mint's signatures `signed` on `outputs`, which must be
/// what was asked of it, by its `keyset`.
fn made_of(
    wallet: &Wallet,
    keyset: &KeySet,
    outputs: &[BlindedMessage],
    signed: Vec<BlindSignature>,
    secrets: PreMintSecrets,
) -> Result<Vec<ProofInfo>, Error> {
    let mut made = Vec::with_capacity(outputs.len());
    for (output, signature) in outputs.iter().zip(signed) {
        ensure_cdk!(
            signature.amount == output.amount && signature.keyset_id == keyset.id && output.keyset_id == keyset.id,
            Error::Custom("the mint signed another amount, or with another keyset, than was asked".into())
        );
        let key = keyset.keys.amount_key(output.amount).ok_or(Error::AmountKey)?;
        if signature.dleq.is_some() {
            signature.verify_dleq(key, output.blinded_secret)?;
        }
        let of = secrets.secrets.iter().find(|made| made.blinded_message.blinded_secret == output.blinded_secret);
        let of = of.ok_or_else(|| Error::Custom("an output is not of the wallet's seed".into()))?;
        for proof in construct_proofs(vec![signature], vec![of.r.clone()], vec![of.secret.clone()], &keyset.keys)? {
            let info = ProofInfo::new(proof, wallet.mint_url.clone(), State::Unspent, wallet.unit.clone())?;
            made.push(match of.derivation_index {
                Some(index) => info.with_derivation_index(index),
                None => info,
            });
        }
    }
    Ok(made)
}

/// What proofs are held by while the library picks from the others: one
/// name for each mint, as each is spent at by itself.
fn held_by(wallet: &Wallet) -> Uuid {
    let hash = Sha256::digest(format!("fips-exit coins held|{}", wallet.mint_url));
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    Uuid::from_bytes(bytes)
}

fn unfit() -> Error {
    Error::Custom("the wallet's proofs could not be made to fit".into())
}

/// Proofs of the wallet's that are worth `net` to whoever redeems them, and
/// no more: those it has, or, where none fit, after an exchange.
async fn fitting(wallet: &Wallet, seed: &[u8; 64], net: Amount, done: &mut Done) -> Result<Proofs, Error> {
    for tried in 0.. {
        let active = wallet.active_keyset().await?.id;
        let fees = wallet.get_keyset_fees_and_amounts().await?;
        let fee = |id: &Id| fees.get(id).map(|fees| fees.fee());
        // What an exchange would bring for it: nothing that costs more to
        // redeem is as good.
        let wanted = split(net, fees.get(&active).ok_or(Error::UnknownKeySet)?)?;
        let most = Amount::try_sum(wanted.iter().copied())?.checked_sub(net).unwrap_or_default();
        if let Some(these) = pick(&wallet.get_unspent_proofs().await?, active, fee, net.to_u64(), most.to_u64()) {
            return Ok(these);
        }
        if tried == EXCHANGES {
            break;
        }
        exchange(wallet, seed, wanted, done).await?;
    }
    Err(unfit())
}

/// The amounts, of a keyset with `fees`, that are worth `net` to whoever
/// redeems them, or as little more as can be: in as little as they can be
/// had for. The library's own (`split_with_fee`) may be a sat or more over
/// that.
fn split(net: Amount, fees: &FeeAndAmounts) -> Result<Vec<Amount>, Error> {
    for cost in 0..=COSTS {
        let split = net.checked_add(cost.into()).ok_or(Error::AmountOverflow)?.split(fees)?;
        if (split.len() as u64).saturating_mul(fees.fee()).div_ceil(1000) <= cost {
            return Ok(split);
        }
    }
    Err(unfit())
}

/// Have the mint exchange as many of the wallet's proofs as it takes for
/// ones of the amounts `wanted`, and of what is over.
async fn exchange(wallet: &Wallet, seed: &[u8; 64], wanted: Vec<Amount>, done: &mut Done) -> Result<(), Error> {
    let sum = Amount::try_sum(wanted.iter().copied())?;
    let active = wallet.active_keyset().await?.id;
    let fees = wallet.get_keyset_fees_and_amounts().await?;
    let of = |id: &Id| fees.get(id).map(|fees| fees.fee());
    let held = wallet.get_unspent_proofs().await?;
    let inputs = enough(&held, active, of, sum.to_u64()).ok_or(Error::InsufficientFunds)?;
    let fee = wallet.get_proofs_fee(&inputs).await?.total;
    let worth = inputs.total_amount()?.checked_sub(fee);
    ensure_cdk!(worth >= Some(sum), Error::InsufficientFunds);
    let brings = inputs.total_amount()?.checked_sub(fee).ok_or(Error::InsufficientFunds)?;
    let (saga, data, inputs) = begin(wallet, seed, wanted, inputs, brings).await?;
    match end_of(wallet, seed, &saga, &data, inputs, true, done).await.unwrap_or_else(End::Open) {
        End::Made | End::Struck => Ok(()),
        End::Undone(e @ (Error::InactiveKeyset | Error::UnknownKeySet | Error::KeysetUnknown(_))) => {
            // Does it sign with other keys by now than the wallet knew of?
            wallet.keysets(KeysetLoadPolicy::Refresh).await?;
            if wallet.active_keyset().await?.id == active { Err(e) } else { Ok(()) }
        }
        End::Undone(e) | End::Open(e) => Err(e),
    }
}

/// An exchange of the wallet's proofs `inputs` for ones of the amounts
/// `wanted` and what is over, `brings` in all, begun: written down with all
/// that says later what became of it, and its proofs held by it. The
/// library's own (`Wallet::swap`) gives the proofs back, and forgets what it
/// asked for, where anything on the way to the mint answers with a refusal.
async fn begin(
    wallet: &Wallet,
    seed: &[u8; 64],
    wanted: Vec<Amount>,
    inputs: Proofs,
    brings: Amount,
) -> Result<Cut, Error> {
    let store = &wallet.localstore;
    let active = wallet.active_keyset().await?.id;
    let fees = wallet.get_keyset_fees_and_amounts_by_id(active).await?;
    let target = SplitTarget::Values(wanted);
    let count = u32::try_from(brings.split_targeted(&target, &fees)?.len()).map_err(|_| Error::AmountOverflow)?;
    let end = store.increment_keyset_counter(&active, count).await?;
    let start = end.checked_sub(count).ok_or(Error::AmountOverflow)?;
    let outputs = PreMintSecrets::from_seed(active, start, seed, brings, &target, &fees)?.blinded_messages();
    let data = SwapOperationData {
        input_amount: inputs.total_amount()?,
        output_amount: brings,
        counter_start: Some(start),
        counter_end: Some(end),
        blinded_messages: Some(outputs),
    };
    let mut saga = WalletSaga::new(
        Uuid::new_v4(),
        WalletSagaState::Swap(SwapSagaState::ProofsReserved),
        data.input_amount,
        wallet.mint_url.clone(),
        aside(),
        OperationData::Swap(data.clone()),
    );
    store.add_saga(saga.clone()).await?;
    if let Err(e) = store.reserve_proofs(inputs.ys()?, &saga.id).await {
        store.delete_saga(&saga.id).await?;
        return Err(e.into());
    }
    saga.update_state(WalletSagaState::Swap(SwapSagaState::SwapRequested));
    ensure_cdk!(store.update_saga(saga.clone()).await?, Error::ConcurrentUpdate);
    let inputs = store.get_reserved_proofs(&saga.id).await?;
    Ok((saga, data, inputs))
}

/// `held` with what each is worth and its keyset's `fee`, for a thousand
/// proofs: the largest first, and of one amount those of keysets the mint
/// signs with no more (other than `active`). Not those of a keyset that has
/// no fee: nothing is known of it.
fn in_order(held: &[Proof], active: Id, fee: impl Fn(&Id) -> Option<u64>) -> Vec<(&Proof, u64, u64)> {
    let mut all: Vec<_> = held
        .iter()
        .filter_map(|proof| Some((proof, proof.amount.to_u64(), fee(&proof.keyset_id)?)))
        .filter(|(_, sat, _)| *sat > 0)
        .collect();
    all.sort_by_key(|(proof, sat, fee)| (Reverse(*sat), proof.keyset_id == active, *fee));
    all
}

/// Of `held`, few proofs that are worth `sum` or more once the mint took its
/// fee for them, and not much more where there is a choice. The library's
/// own choice finds none in some wallets of small proofs, or of old ones,
/// that have enough. `active` and `fee` are as in [`in_order`].
fn enough(held: &[Proof], active: Id, fee: impl Fn(&Id) -> Option<u64>, sum: u64) -> Option<Proofs> {
    let mut left = in_order(held, active, fee);
    // Not those that cost more to spend than they are worth.
    left.retain(|(_, sat, fee)| sat.saturating_mul(1000) > *fee);
    let worth = |sat: u64, ppk: u64| sat.saturating_sub(ppk.div_ceil(1000));
    let (mut sat, mut ppk, mut these) = (0u64, 0u64, Proofs::new());
    while worth(sat, ppk) < sum {
        // The smallest that is enough with the others, or else the largest.
        let last =
            left.iter().rposition(|(_, more, fee)| worth(sat.saturating_add(*more), ppk.saturating_add(*fee)) >= sum);
        if left.is_empty() {
            return None;
        }
        let (proof, more, fee) = left.remove(last.unwrap_or(0));
        (sat, ppk) = (sat.saturating_add(more), ppk.saturating_add(fee));
        these.push(proof.clone());
    }
    Some(these)
}

/// Of `held`, proofs whose sum is `net` and what it costs to redeem them,
/// for as little of that as can be, and `most` at the most: [`PROOFS`] of
/// them, or fewer. `active` and `fee` are as in [`in_order`].
fn pick(held: &[Proof], active: Id, fee: impl Fn(&Id) -> Option<u64>, net: u64, most: u64) -> Option<Proofs> {
    let all = in_order(held, active, fee);
    // Each amount is a multiple of every smaller one: taking the largest
    // that fits finds a sum wherever there is one, in the fewest proofs.
    let of = |only_active: bool| {
        (0..=most.min(COSTS)).find_map(|cost| {
            let (mut left, mut ppk, mut these) = (net.checked_add(cost)?, 0u64, Proofs::new());
            for (proof, sat, fee) in &all {
                if *sat <= left && (!only_active || proof.keyset_id == active) {
                    left -= sat;
                    ppk = ppk.saturating_add(*fee);
                    these.push((*proof).clone());
                }
            }
            (left == 0 && these.len() <= PROOFS && ppk.div_ceil(1000) <= cost).then_some(these)
        })
    };
    // Dearer proofs of another keyset may be in the way of what fits.
    of(false).or_else(|| of(true))
}

#[cfg(test)]
mod tests;
