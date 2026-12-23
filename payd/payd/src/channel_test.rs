//! Does a mint do what a channel rests on? This exit finds out for itself
//! before it takes a channel there.
//!
//! What a channel is worth to the exit hangs on one thing the mint must
//! do: let nobody spend what is locked with one signature before the
//! expiry. What it is worth to a client hangs on another: give the payer
//! everything back after it. Neither can be read from what a mint says of
//! itself, and mints have been wrong about locks. So the exit opens two
//! channels of a few sat with itself at the mint, from its own wallet, and
//! tries:
//!
//! ```text
//! one, closed       the closing swap with the payer's signature alone, and with
//!                   the payee's alone: both must be refused
//!                   everything back with the payer's key for afterwards, early:
//!                   must be refused
//!                   the closing swap with both signatures: must be taken, and
//!                   every signature on it must prove that the mint's key made it
//! one, left to      everything back early: must be refused
//! expire            and after the expiry: must be given
//! ```
//!
//! A mint that passes is written down with the version it called itself,
//! and tested again when it calls itself another. One that fails takes no
//! channel, and is tried again a day later.
//!
//! The test costs what the mint takes in fees, and nothing at a mint that
//! takes none. It needs the wallet to hold [`NEEDS`] sat there. Everything
//! in it follows from the wallet's seed and a number written down before
//! anything is sent: a test that is interrupted is not lost, and what it
//! locked is taken back when it can be, at the latest after the longer
//! expiry, ten minutes.

use std::sync::Arc;
use std::time::Duration;

use cdk::dhke::{blind_message, construct_proofs};
use cdk::nuts::{BlindedMessage, Keys, Proof, SwapRequest, Witness};
use cdk::secret::Secret;
use cdk::{Amount, nuts::SecretKey};
use fips_exit_channel::{Channel, Keyset, Params, funding_for};
use serde_json::{Value, json};

use crate::http::Site;
use crate::orders::Desk;
use crate::store::{self, ChannelTest};
use crate::sync::unix_now;
use crate::wallet::{Mint, NotSwapped};

/// What the wallet must hold at a mint for the test to be made there, in
/// sat: twice what a test channel locks, and room for fees.
pub const NEEDS: u64 = 64;
/// A test channel can pay this much, and the one that is closed is closed
/// at this balance.
const CAPACITY: u64 = 8;
const BALANCE: u64 = 3;
/// How long the channel that is closed has to its expiry, and the one that
/// is left to expire, in seconds. The second is waited for; the first is
/// how long a test that was interrupted has its ecash locked at the most.
pub const LIVES: (u64, u64) = (600, 120);
/// What is tried "before the expiry" counts only if it was answered this
/// long before it, in seconds, by this machine's clock: a mint whose clock
/// is that much ahead, or one that answered that slowly, is not said to
/// have done wrong. The test is then not made, and made again later.
const BEFORE: u64 = 30;
/// A mint that failed is tried again this long after, in seconds; and what
/// a test left locked is looked for this often.
const AGAIN: u64 = 86_400;
const SWEEP: u64 = 60;

const RUNNING: &str = "running";
const PASSED: &str = "passed";
const FAILED: &str = "failed";

/// What a test is made of: all that is needed to find again what it
/// locked.
struct Material {
    /// What the test's keys and outputs follow from, with the seed.
    nonce: String,
    closed: Params,
    expiring: Params,
    /// The token the wallet gave out for it, and the name it keeps it by.
    token: String,
    kept_as: String,
    /// What the token was worth beyond what the test locks, which the
    /// swap that locks gives back into outputs of the test's own.
    over: u64,
}

impl Material {
    fn written(&self) -> String {
        json!({
            "nonce": self.nonce,
            "closed": self.closed.to_json(),
            "expiring": self.expiring.to_json(),
            "token": self.token,
            "kept_as": self.kept_as,
            "over": self.over,
        })
        .to_string()
    }

    fn read(text: &str) -> Option<Material> {
        let of: Value = serde_json::from_str(text).ok()?;
        Some(Material {
            nonce: of["nonce"].as_str()?.to_string(),
            closed: Params::from_json(&of["closed"]).ok()?,
            expiring: Params::from_json(&of["expiring"]).ok()?,
            token: of["token"].as_str()?.to_string(),
            kept_as: of["kept_as"].as_str()?.to_string(),
            over: of["over"].as_u64()?,
        })
    }
}

fn said(mint: &Mint, what: &str) {
    eprintln!("fips-exit-payd: {}: the test of channels: {what}", mint.name);
}

/// Outputs of the test's own, worth `amount`, that follow from the seed,
/// the test's number and `label`: what a swap of the test pays into where
/// it does not pay into a channel. With them, what makes proofs of the
/// mint's signatures on them.
fn outputs(
    mint: &Mint,
    keyset: &Keyset,
    nonce: &str,
    label: &str,
    amount: u64,
) -> (Vec<BlindedMessage>, Vec<Secret>, Vec<SecretKey>) {
    let (mut messages, mut secrets, mut blindings) = (Vec::new(), Vec::new(), Vec::new());
    let mut left = amount;
    for of in keyset.keys.keys().rev().copied().filter(|of| *of != 0) {
        while left >= of {
            let at = messages.len();
            let secret =
                Secret::new(crate::store::hex(mint.test_key(nonce, &format!("{label}/secret/{at}")).as_secret_bytes()));
            let blinding = mint.test_key(nonce, &format!("{label}/blinding/{at}"));
            let Ok((blinded, blinding)) = blind_message(secret.as_bytes(), Some(blinding)) else { break };
            messages.push(BlindedMessage::new(Amount::from(of), keyset.id, blinded));
            secrets.push(secret);
            blindings.push(blinding);
            left -= of;
        }
    }
    (messages, secrets, blindings)
}

fn keys_of(keyset: &Keyset) -> Keys {
    Keys::new(keyset.keys.iter().map(|(amount, key)| (Amount::from(*amount), *key)).collect())
}

/// `request` with only the `kept`th of the signatures that go with it.
fn with_one_signature(request: &SwapRequest, kept: usize) -> SwapRequest {
    let mut request = request.clone();
    if let Some(Witness::P2PKWitness(witness)) =
        request.inputs_mut().first_mut().and_then(|first| first.witness.as_mut())
        && let Some(signature) = witness.signatures.get(kept).cloned()
    {
        witness.signatures = vec![signature];
    }
    request
}

/// Take home whatever of the test `material` is the wallet's and is not in
/// it: the token, if it was never swapped; each channel's shares where it
/// was closed, or all of it once it has expired; and what the test's swaps
/// paid into outputs of its own. Whether nothing is left out there.
///
/// The mint is asked two things for all of it, whatever there is: what it
/// signed, and what is spent. A mint is not asked often.
async fn sweep(mint: &Mint, material: &Material) -> Result<bool, String> {
    let said = |e: fips_exit_channel::Wrong| e.to_string();
    let _turn = mint.turn.lock().await;
    let tag = format!("test:{}", material.nonce);
    let payer = mint.test_key(&material.nonce, "payer");
    let keyset = mint.channel_keyset(Some(material.closed.keyset)).await?;
    let keys = keys_of(&keyset);
    let now = unix_now();

    // Everything the test may have had the mint sign, one after the other:
    // for each channel what is locked, both ends' shares of the closing
    // swap, and everything back; then the change of the swap that locked.
    let mut channels = Vec::new();
    let mut asked: Vec<BlindedMessage> = Vec::new();
    let mut places = Vec::new();
    let mut place = |messages: &[BlindedMessage], asked: &mut Vec<BlindedMessage>| {
        let from = asked.len();
        asked.extend_from_slice(messages);
        places.push(from..asked.len());
    };
    for (label, params) in [("closed", &material.closed), ("expiring", &material.expiring)] {
        let channel = Channel::between(params.clone(), keyset.clone(), &payer).map_err(said)?;
        let back = outputs(mint, &keyset, &material.nonce, &format!("{label}/back"), channel.divided());
        let shares: Vec<BlindedMessage> = channel
            .commitment(BALANCE)
            .map_err(said)?
            .ordered()
            .into_iter()
            .map(|(_, output)| BlindedMessage::new(Amount::from(output.amount), keyset.id, output.blinded))
            .collect();
        place(&channel.funding_messages().map_err(said)?, &mut asked);
        place(&shares, &mut asked);
        place(&back.0, &mut asked);
        channels.push((channel, back));
    }
    let change = outputs(mint, &keyset, &material.nonce, "change", material.over);
    place(&change.0, &mut asked);
    let signed = mint.signed_each(&asked).await?;
    // The mint's signatures on the `at`th of those, if it signed them all.
    let signed_at = |at: usize| -> Option<Vec<cdk::nuts::BlindSignature>> {
        let of = signed.get(places[at].clone())?;
        if of.is_empty() { None } else { of.iter().cloned().collect() }
    };
    let plain = |at: usize, of: &(Vec<BlindedMessage>, Vec<Secret>, Vec<SecretKey>)| -> Result<Vec<Proof>, String> {
        match signed_at(at) {
            Some(signatures) => {
                construct_proofs(signatures, of.2.clone(), of.1.clone(), &keys).map_err(|e| e.to_string())
            }
            None => Ok(Vec::new()),
        }
    };

    // What there is, then: the token, and for each channel what is locked,
    // the shares, and what came back; and the change.
    // Its text, or, where the service stopped before that was written
    // down, what the wallet keeps under the name that was.
    let text = match material.token.is_empty() {
        true => mint.token_text(&material.kept_as).await?.unwrap_or_default(),
        false => material.token.clone(),
    };
    let token = if text.is_empty() { Vec::new() } else { mint.proofs_of(&text).await? };
    let mut held: Vec<(Vec<Proof>, Vec<SecretKey>)> = Vec::new();
    let mut locked = Vec::new();
    for (at, (channel, back)) in channels.iter().enumerate() {
        let funding = match signed_at(at * 3) {
            Some(signatures) => channel.funded(&signatures).map_err(said)?,
            None => Vec::new(),
        };
        let shares = match signed_at(at * 3 + 1) {
            Some(signatures) => {
                let closed = channel.closed(BALANCE, &signatures, &keyset).map_err(said)?;
                closed.receiver.into_iter().chain(closed.sender).collect()
            }
            None => Vec::new(),
        };
        locked.push(funding);
        held.push((shares, vec![mint.channel_key(), payer.clone()]));
        held.push((plain(at * 3 + 2, back)?, Vec::new()));
    }
    held.push((plain(channels.len() * 3, &change)?, Vec::new()));
    let all: Vec<Proof> = token
        .iter()
        .chain(locked.iter().flatten())
        .chain(held.iter().flat_map(|(proofs, _)| proofs))
        .cloned()
        .collect();
    let spent = mint.spent_each(&all).await?;
    let mut spent = spent.into_iter();
    let mut any_spent = |proofs: &[Proof]| proofs.iter().fold(false, |any, _| spent.next().unwrap_or(true) || any);

    // The token, where the swap that was to lock it never happened.
    if !token.is_empty() && !any_spent(&token) {
        mint.take_token_back(&text).await?;
    }
    mint.token_struck(&material.kept_as).await;
    let locked_spent: Vec<bool> = locked.iter().map(|funding| any_spent(funding)).collect();
    // What is the wallet's already, and only has to be taken into it.
    for (proofs, keys) in held {
        if !proofs.is_empty() && !any_spent(&proofs) {
            mint.take_in(proofs, keys, &tag).await?;
        }
    }
    // What is still locked: taken back once it has expired.
    let mut all_home = true;
    for (at, (channel, back)) in channels.iter().enumerate() {
        if locked[at].is_empty() || locked_spent[at] {
            continue;
        }
        if now <= channel.params().expiry + 3 {
            all_home = false;
            continue;
        }
        let request = channel.refund(&locked[at], back.0.clone(), &payer).map_err(said)?;
        let signatures = mint.swap_as_it_is(request).await.map_err(|e| e.to_string())?;
        let home = construct_proofs(signatures, back.2.clone(), back.1.clone(), &keys).map_err(|e| e.to_string())?;
        mint.take_in(home, Vec::new(), &tag).await?;
    }
    Ok(all_home)
}

/// Make the test at `mint`. What the mint did wrong, if anything: an error
/// is a test that could not be made, and says nothing of the mint.
async fn make(site: &Site, desk: &Desk, mint: &Mint, version: &str) -> Result<Vec<String>, String> {
    let lives = desk.channels.test_lives;
    let stored = |e: store::Refused| e.to_string();
    let keyset = mint.channel_keyset(None).await?;
    let nonce = crate::store::hex(&crate::store::random(16).map_err(|e| e.to_string())?);
    let (payer, payee) = (mint.test_key(&nonce, "payer"), mint.channel_key());
    let now = unix_now();
    let params = |life: u64| -> Result<Params, String> {
        Ok(Params {
            mint: mint.name.trim_end_matches('/').to_string(),
            unit: "sat".into(),
            capacity: CAPACITY,
            funding: funding_for(&keyset, 0, CAPACITY).map_err(|e| e.to_string())?,
            keyset: keyset.id,
            fee_ppk: keyset.fee_ppk,
            largest: 0,
            sender: payer.public_key(),
            receiver: payee.public_key(),
            setup: now,
            expiry: now + life,
        })
    };
    let mut material = Material {
        nonce,
        closed: params(lives.0)?,
        expiring: params(lives.1)?,
        token: String::new(),
        kept_as: String::new(),
        over: 0,
    };
    let closed = Channel::between(material.closed.clone(), keyset.clone(), &payer).map_err(|e| e.to_string())?;
    let expiring = Channel::between(material.expiring.clone(), keyset.clone(), &payer).map_err(|e| e.to_string())?;
    let locked = closed.params().funding + expiring.params().funding;

    // The ecash for it leaves the wallet as a token, which is written down
    // with the rest before anything is sent to the mint.
    let mut test = ChannelTest {
        mint: mint.name.clone(),
        version: version.to_string(),
        state: RUNNING.into(),
        at: now,
        said: String::new(),
        material: None,
    };
    let funding = {
        let _turn = mint.turn.lock().await;
        let _taking = desk.channels.takes().ok_or("the service stops")?;
        // The name the wallet keeps the token by is written down before
        // the token is made: with it the token is found again, whatever
        // happens between its making and the next line here.
        crate::payouts::finish_exchanges(site, mint).await;
        mint.glance_over().await;
        let mut done = fips_exit_coins::Done::default();
        let text = mint
            .token_out(locked, &mut done, |name| {
                material.kept_as = name.to_string();
                test.material = Some(material.written());
                site.store.channel_test_put(&test).map_err(stored)
            })
            .await;
        crate::payouts::exchanged(site, mint, done);
        material.token = text?;
        // One swap locks both, and gives back what the token had beyond.
        let token = mint.proofs_of(&material.token).await?;
        let brought: u64 = token.iter().map(|proof| proof.amount.to_u64()).sum();
        let fee = mint.fee_of(&token).await;
        let over = fee.ok().and_then(|fee| brought.checked_sub(fee + locked));
        material.over = over.unwrap_or(0);
        test.material = Some(material.written());
        site.store.channel_test_put(&test).map_err(stored)?;
        let Some(over) = over else {
            return Err("the wallet's token is worth less than the test locks".into());
        };
        let mut asked = closed.funding_messages().map_err(|e| e.to_string())?;
        let first = asked.len();
        asked.extend(expiring.funding_messages().map_err(|e| e.to_string())?);
        let second = asked.len();
        asked.extend(outputs(mint, &keyset, &material.nonce, "change", over).0);
        let signatures = mint.swap_as_it_is(SwapRequest::new(token, asked)).await.map_err(|e| e.to_string())?;
        if signatures.len() < second {
            return Err("the mint signed fewer outputs than it was asked".into());
        }
        (
            closed.funded(&signatures[..first]).map_err(|e| e.to_string())?,
            expiring.funded(&signatures[first..second]).map_err(|e| e.to_string())?,
        )
    };
    let (closed_funding, expiring_funding) = funding;

    let mut wrong = Vec::new();
    // Before the expiry: nobody alone.
    let signature = closed.sign(&closed_funding, BALANCE, &payer).map_err(|e| e.to_string())?;
    let theirs = Channel::between(material.closed.clone(), keyset.clone(), &payee).map_err(|e| e.to_string())?;
    theirs.check_funding(&closed_funding).map_err(|e| e.to_string())?;
    let close = theirs.close(&closed_funding, BALANCE, &signature, &payee, keyset.id).map_err(|e| e.to_string())?;
    // Only the mint's own word counts, either way: a swap that was not
    // heard of says nothing of the mint, and the test is not made.
    let unheard = |e: String| format!("the mint was not heard while it was tested: {e:.200}");
    // Everything back, early: the channel that expires first, first, so
    // that it is asked well before its expiry.
    for (label, channel, funding) in [("expiring", &expiring, &expiring_funding), ("closed", &closed, &closed_funding)]
    {
        let back = outputs(mint, &keyset, &material.nonce, &format!("{label}/back"), channel.divided()).0;
        let early = channel.refund(funding, back, &payer).map_err(|e| e.to_string())?;
        match mint.swap_as_it_is(early).await {
            Err(NotSwapped::Refused(_)) => {}
            Err(NotSwapped::Unheard(e)) => return Err(unheard(e)),
            // Given back: wrong if that was before the expiry by more than
            // a clock may be off; otherwise the test took too long.
            Ok(_) if unix_now() + BEFORE <= channel.params().expiry => {
                wrong.push("it gave a payer back what is locked before the expiry".to_string());
            }
            Ok(_) => return Err("it took too long: a channel of the test expired while it was made".into()),
        }
    }
    for (kept, whose) in [(0, "the payer's"), (1, "the payee's")] {
        match mint.swap_as_it_is(with_one_signature(&close, kept)).await {
            Err(NotSwapped::Refused(_)) => {}
            Err(NotSwapped::Unheard(e)) => return Err(unheard(e)),
            Ok(_) => wrong.push(format!("it took a closing swap with {whose} signature alone")),
        }
    }
    // With both signatures: taken, and proven.
    if wrong.is_empty() {
        match mint.swap_as_it_is(close).await {
            Ok(signatures) => {
                if let Err(e) = theirs.closed(BALANCE, &signatures, &keyset) {
                    wrong.push(format!("what it signed of a closing swap is not what it must be ({e})"));
                }
            }
            Err(NotSwapped::Refused(e)) => {
                wrong.push(format!("it did not take a closing swap with both signatures ({e:.200})"));
            }
            Err(NotSwapped::Unheard(e)) => return Err(unheard(e)),
        }
    }
    // After the expiry: everything back to the payer alone. A mint's clock
    // may be a little behind this one.
    if wrong.is_empty() {
        let until = material.expiring.expiry + 3;
        tokio::time::sleep(Duration::from_secs(until.saturating_sub(unix_now()))).await;
        let mut given = false;
        for attempt in 0..5 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_secs(15)).await;
            }
            let back = outputs(mint, &keyset, &material.nonce, "expiring/back", expiring.divided()).0;
            let request = expiring.refund(&expiring_funding, back, &payer).map_err(|e| e.to_string())?;
            match mint.swap_as_it_is(request).await {
                Ok(_) => {
                    given = true;
                    break;
                }
                // Refused: its clock may be behind. Asked again.
                Err(NotSwapped::Refused(_)) => {}
                Err(NotSwapped::Unheard(e)) => return Err(unheard(e)),
            }
        }
        if !given {
            wrong.push("it did not give a payer back what is locked after the expiry".to_string());
        }
    }
    Ok(wrong)
}

/// Test `mint`, write down what was found, and take home what the test
/// locked as far as that can be done now.
///
/// Cut off where the service is to stop: what it locked is written down,
/// and taken home by the next run.
async fn run(site: Arc<Site>, desk: Arc<Desk>, mint: Arc<Mint>) {
    tokio::select! {
        biased;
        () = desk.channels.stops() => said(&mint, "cut off, as the service stops: made again by the next run"),
        () = tested(&site, &desk, &mint) => {}
    }
    desk.channels.tested_now(&mint.name);
}

async fn tested(site: &Arc<Site>, desk: &Arc<Desk>, mint: &Arc<Mint>) {
    let version = mint.version();
    said(
        mint,
        "begun: two channels of a few sat with itself, one closed and one left to expire (two to three minutes)",
    );
    let found = make(site, desk, mint, &version).await;
    if found.is_err() && desk.channels.ends() {
        // Not made, as the service stops: nothing is said of the mint.
        return;
    }
    let before = site.store.channel_test(&mint.name).ok().flatten();
    let material = before.as_ref().and_then(|test| test.material.clone());
    let (state, words) = match &found {
        Ok(wrong) if wrong.is_empty() => (PASSED, String::new()),
        Ok(wrong) => (FAILED, wrong.join("; ")),
        // Not made: said, and tried again, and nothing is concluded.
        Err(e) => (FAILED, format!("the test could not be made: {e:.300}")),
    };
    let test = ChannelTest {
        mint: mint.name.clone(),
        version: version.clone(),
        state: state.into(),
        // One that could not be made is tried again in an hour, not a day.
        at: if found.is_ok() { unix_now() } else { unix_now().saturating_sub(AGAIN - 3600) },
        said: words.clone(),
        material,
    };
    if let Err(e) = site.store.channel_test_put(&test) {
        said(mint, &format!("what was found could not be written down: {e}"));
    }
    match state {
        PASSED => {
            desk.channels.passed(&mint.name, &version);
            said(mint, &format!("passed, for {version:?}: channels are taken at this mint"));
        }
        _ => said(mint, &format!("NOT PASSED: {words}. No channel is taken at this mint")),
    }
    // Taken home beside what comes next: what that is cut off at is waited
    // for by itself.
    desk.channels.tested_now(&mint.name);
    home(site, desk, mint).await;
}

/// Take home what a test at `mint` left locked, if anything, and forget
/// the test's material once nothing is.
pub(crate) async fn home(site: &Site, desk: &Desk, mint: &Mint) {
    let Ok(Some(test)) = site.store.channel_test(&mint.name) else { return };
    let Some(material) = test.material.as_deref() else { return };
    let all_home = match Material::read(material) {
        Some(material) => {
            let Some(_taking) = desk.channels.takes() else { return };
            sweep(mint, &material).await
        }
        None => Ok(true),
    };
    match all_home {
        Ok(true) => {
            // A test that was never finished says nothing of the mint.
            let state = if test.state == RUNNING { FAILED } else { &test.state };
            let said = if test.state == RUNNING { "the test was interrupted".to_string() } else { test.said.clone() };
            let at = if test.state == RUNNING { unix_now().saturating_sub(AGAIN - 600) } else { test.at };
            let done = ChannelTest { state: state.to_string(), said, at, material: None, ..test };
            let _ = site.store.channel_test_put(&done);
            let _ = mint.balance().await;
        }
        Ok(false) => {}
        Err(e) => said(mint, &format!("what it locked is not all back in the wallet yet ({e:.200})")),
    }
    desk.channels.swept_now(&mint.name);
}

/// What is to be done about the tests now: begin one where a mint named
/// for channels is reached and not tested for the version it calls itself;
/// and look for what an earlier one left locked.
pub async fn due(site: &Arc<Site>) {
    let Some(desk) = &site.desk else { return };
    let now = unix_now();
    for mint in desk.wallets.mints.iter().filter(|mint| site.config.channel_mints.contains(&mint.name)) {
        if !mint.ready() || desk.channels.is_testing(&mint.name) {
            continue;
        }
        let version = mint.version();
        let before = site.store.channel_test(&mint.name).ok().flatten();
        if let Some(test) = &before {
            // What was found stands, whatever of the test is still to be
            // taken home.
            let passed = test.version == version && test.state == PASSED;
            if passed && !desk.channels.is_tested(mint) {
                desk.channels.passed(&mint.name, &version);
            }
            if test.material.is_some() {
                if desk.channels.sweep_due(&mint.name, SWEEP) {
                    home(site, desk, mint).await;
                }
                continue;
            }
            if passed {
                continue;
            }
            if test.version == version && test.at + AGAIN > now {
                continue;
            }
        }
        // The wallet has to hold what the test locks.
        let holds = mint.balance().await.map(|(holds, _)| holds).unwrap_or(0);
        if holds < NEEDS {
            desk.channels.note(
                &mint.name,
                format!(
                    "not tested yet: the wallet holds {holds} sat at this mint, and the test of channels needs {NEEDS}"
                ),
            );
            continue;
        }
        desk.channels.testing(&mint.name);
        tokio::spawn(run(site.clone(), desk.clone(), mint.clone()));
    }
}

/// What is known of `mint`'s way with channels, for the operator.
pub fn line(site: &Site, desk: &Desk, mint: &Mint) -> String {
    if desk.channels.is_testing(&mint.name) {
        return "being tested now".into();
    }
    match site.store.channel_test(&mint.name).ok().flatten() {
        Some(test) if test.state == PASSED && test.version == mint.version() => {
            format!("tested {}: channels are taken", crate::terms::date(test.at))
        }
        Some(test) if test.state == PASSED => "tested for another version of the mint: to be tested again".into(),
        Some(test) if test.state == FAILED => format!("NOT PASSED: {}", test.said),
        Some(_) => "a test was interrupted: what it locked is being taken back".into(),
        None => desk.channels.noted(&mint.name).unwrap_or_else(|| "not tested yet".into()),
    }
}
