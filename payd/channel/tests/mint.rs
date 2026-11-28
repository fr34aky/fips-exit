//! A channel at a real mint: what the mint says to each of its swaps.
//!
//! The mint is the Cashu library's own, started inside the test. What a
//! channel rests on is asked of it here: that it locks what the payer has
//! it sign; that before the expiry it lets nobody spend that with one
//! signature, neither end and not the payer's key for afterwards; that it
//! takes the closing swap with both, once; that each end's share opens with
//! that end's key and no other; and that after the expiry the payer takes
//! everything back alone.

use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cdk::Amount;
use cdk::amount::SplitTarget;
use cdk::dhke::construct_proofs;
use cdk::mint_url::MintUrl;
use cdk::nuts::{
    CheckStateRequest, CurrencyUnit, KeySetInfo, Keys, PreMintSecrets, Proof, RestoreRequest, SecretKey, State,
    SwapRequest, Token, Witness,
};
use cdk::wallet::{HttpClient, MintConnector, ReceiveOptions};
use fips_exit_channel::{Channel, Keyset, Params, funding_for, sign_payout};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// A mint started for one test, and what a channel needs to know of it.
struct At {
    url: String,
    mint: HttpClient,
    keysets: Vec<KeySetInfo>,
    keyset: Keyset,
    keys: Keys,
}

impl At {
    async fn mint(fee_ppk: u64) -> At {
        let url = fips_exit_test_mint::start("127.0.0.1:0".parse().unwrap(), fee_ppk).await.unwrap();
        let mint = HttpClient::new(MintUrl::from_str(&url).unwrap(), None);
        let keysets = mint.get_mint_keysets().await.unwrap().keysets;
        let info = keysets.iter().find(|keyset| keyset.active && keyset.unit == CurrencyUnit::Sat).unwrap();
        assert_eq!(info.input_fee_ppk, fee_ppk);
        let keys = mint.get_mint_keyset(info.id).await.unwrap().keys;
        let keyset = Keyset {
            id: info.id,
            unit: "sat".into(),
            fee_ppk,
            keys: keys.iter().map(|(amount, key)| (u64::from(*amount), *key)).collect(),
        };
        At { url, mint, keysets, keyset, keys }
    }

    /// Outputs of this test's own making, worth `amount`.
    fn fresh(&self, amount: u64) -> PreMintSecrets {
        let amounts = (self.keyset.fee_ppk, self.keyset.keys.keys().copied().collect::<Vec<_>>()).into();
        PreMintSecrets::random(self.keyset.id, Amount::from(amount), &SplitTarget::None, &amounts).unwrap()
    }

    /// What the mint takes for spending `proofs`.
    fn fee(&self, proofs: &[Proof]) -> u64 {
        (self.keyset.fee_ppk * proofs.len() as u64).div_ceil(1000)
    }

    /// A channel of `capacity` that expires `seconds` from now, locked at
    /// the mint by its payer: the payer's view of it, the two keys, and
    /// what is locked.
    async fn open(&self, capacity: u64, seconds: u64) -> (Channel, SecretKey, SecretKey, Vec<Proof>) {
        let (sender, receiver) = (SecretKey::generate(), SecretKey::generate());
        // The payer has ecash: before the channel is made, so that the
        // channel's time runs from when it is locked, not from before a
        // mint was asked for an invoice.
        let funding = funding_for(&self.keyset, 0, capacity).unwrap();
        let token = fips_exit_test_mint::new_token(&self.url, funding, true).await.unwrap();
        let params = Params {
            mint: self.url.clone(),
            unit: "sat".into(),
            capacity,
            funding,
            keyset: self.keyset.id,
            fee_ppk: self.keyset.fee_ppk,
            largest: 0,
            sender: sender.public_key(),
            receiver: receiver.public_key(),
            setup: now(),
            expiry: now() + seconds,
        };
        let channel = Channel::between(params, self.keyset.clone(), &sender).unwrap();

        // It swaps that for what the channel locks.
        let inputs = Token::from_str(&token).unwrap().proofs(&self.keysets).unwrap();
        // What the token is worth beyond that stays the payer's, in outputs
        // of its own after the channel's.
        let brought: u64 = inputs.iter().map(|proof| u64::from(proof.amount)).sum();
        let over = brought - self.fee(&inputs) - channel.params().funding;
        let mut outputs = channel.funding_messages().unwrap();
        let locked = outputs.len();
        outputs.extend(self.fresh(over).blinded_messages());
        let signed = self.mint.post_swap(SwapRequest::new(inputs, outputs)).await.unwrap();
        let funding = channel.funded(&signed.signatures[..locked]).unwrap();
        (channel, sender, receiver, funding)
    }

    async fn states(&self, proofs: &[Proof]) -> Vec<State> {
        let ys = proofs.iter().map(|proof| proof.y().unwrap()).collect();
        let answer = self.mint.post_check_state(CheckStateRequest { ys }).await.unwrap();
        answer.states.iter().map(|state| state.state).collect()
    }
}

fn total(proofs: &[Proof]) -> u64 {
    proofs.iter().map(|proof| u64::from(proof.amount)).sum()
}

/// `request` with only the `kept`th of its signatures.
fn with_one_signature(request: &SwapRequest, kept: usize) -> SwapRequest {
    let mut request = request.clone();
    let Some(Witness::P2PKWitness(witness)) = &mut request.inputs_mut()[0].witness else { panic!("no witness") };
    witness.signatures = vec![witness.signatures[kept].clone()];
    request
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_is_locked_paid_and_closed() {
    let at = At::mint(0).await;
    let (channel, sender, receiver, funding) = at.open(1000, 3600).await;
    assert_eq!(total(&funding), 1000);

    // The payee is sent the parameters and what is locked, and finds the
    // same channel, locked as it must be, without asking the mint.
    let sent = serde_json::to_string(&(channel.params().to_json(), &funding)).unwrap();
    let (params, proofs): (serde_json::Value, Vec<Proof>) = serde_json::from_str(&sent).unwrap();
    let theirs = Channel::between(Params::from_json(&params).unwrap(), at.keyset.clone(), &receiver).unwrap();
    assert_eq!(theirs.id(), channel.id());
    theirs.check_funding(&proofs).unwrap();
    assert!(at.states(&funding).await.iter().all(|state| *state == State::Unspent));

    // Two updates. Each is a number and a signature.
    let first = channel.sign(&funding, 10, &sender).unwrap();
    let second = channel.sign(&funding, 300, &sender).unwrap();
    theirs.verify(&proofs, 10, &first).unwrap();
    theirs.verify(&proofs, 300, &second).unwrap();
    assert!(theirs.verify(&proofs, 300, &first).is_err());

    // Before the expiry the mint lets nobody spend what is locked alone:
    // not the payer, not the payee, and not the payer's key for afterwards.
    let close = theirs.close(&proofs, 300, &second, &receiver, at.keyset.id).unwrap();
    for kept in [0, 1] {
        let alone = with_one_signature(&close, kept);
        assert!(at.mint.post_swap(alone).await.is_err(), "the mint took a closing swap with one signature");
    }
    let back = at.fresh(1000);
    let early = channel.refund(&funding, back.blinded_messages(), &sender).unwrap();
    assert!(at.mint.post_swap(early).await.is_err(), "the mint gave the payer everything back before the expiry");
    // Nor with both signatures for other outputs than they were made for.
    let mut other = close.clone();
    *other.outputs_mut() = back.blinded_messages();
    assert!(at.mint.post_swap(other).await.is_err(), "the mint took signatures for outputs they are not of");
    assert!(at.states(&funding).await.iter().all(|state| *state == State::Unspent));

    // The payee closes at the last balance: once.
    let signed = at.mint.post_swap(close.clone()).await.unwrap();
    let closed = theirs.closed(300, &signed.signatures, &at.keyset).unwrap();
    assert_eq!((total(&closed.receiver), total(&closed.sender)), (300, 700));
    assert!(at.states(&funding).await.iter().all(|state| *state == State::Spent));
    let again = theirs.close(&proofs, 10, &first, &receiver, at.keyset.id).unwrap();
    assert!(at.mint.post_swap(again).await.is_err(), "the mint closed a channel twice");

    // A payer the payee tells nothing finds its share at the mint: it asks
    // for each amount whether the first of it was signed, and for the next
    // of that amount where one was.
    let mut found = Vec::new();
    for amount in at.keyset.keys.keys().copied() {
        for index in 0.. {
            let output = channel.sender_output(amount, index).unwrap();
            let message = cdk::nuts::BlindedMessage::new(Amount::from(amount), at.keyset.id, output.blinded);
            let restored = at.mint.post_restore(RestoreRequest { outputs: vec![message] }).await.unwrap();
            let Some(signature) = restored.signatures.first() else { break };
            found.push((amount, index, signature.clone()));
        }
    }
    let amounts: Vec<u64> = found.iter().map(|(amount, _, _)| *amount).collect();
    assert_eq!(amounts, closed.sender.iter().map(|proof| u64::from(proof.amount)).collect::<Vec<_>>());
    // And all of the swap's signatures again, when it knows the balance.
    let restored = at.mint.post_restore(RestoreRequest { outputs: close.outputs().clone() }).await.unwrap();
    assert_eq!(channel.closed(300, &restored.signatures, &at.keyset).unwrap(), closed);

    // The payee's share goes into a wallet that has the payee's key: the
    // wallet library finds the key of each proof by what goes with it.
    let stranger = fips_exit_test_mint::wallet(&at.url).await.unwrap();
    let wrong = ReceiveOptions { p2pk_signing_keys: vec![sender.clone()], ..ReceiveOptions::default() };
    assert!(stranger.receive_proofs(closed.receiver.clone(), wrong, None, None).await.is_err());
    let wallet = fips_exit_test_mint::wallet(&at.url).await.unwrap();
    let mine = ReceiveOptions { p2pk_signing_keys: vec![receiver.clone()], ..ReceiveOptions::default() };
    assert_eq!(wallet.receive_proofs(closed.receiver.clone(), mine, None, None).await.unwrap(), Amount::from(300));
    assert_eq!(wallet.total_balance().await.unwrap(), Amount::from(300));

    // The payer's share is swapped by hand, as a payer with no wallet
    // does: not without its signatures, not with the payee's key.
    let fresh = at.fresh(700);
    let unsigned = SwapRequest::new(closed.sender.clone(), fresh.blinded_messages());
    assert!(at.mint.post_swap(unsigned).await.is_err(), "the mint gave out the payer's share unsigned");
    assert!(sign_payout(&receiver, &closed.sender).is_err());
    let signed = SwapRequest::new(sign_payout(&sender, &closed.sender).unwrap(), fresh.blinded_messages());
    let swapped = at.mint.post_swap(signed).await.unwrap();
    let plain = construct_proofs(swapped.signatures, fresh.rs(), fresh.secrets(), &at.keys).unwrap();
    assert_eq!(total(&plain), 700);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_at_a_mint_that_takes_fees() {
    // 400 for an input: the swap that locks, the swap that closes and the
    // swaps that pay out each cost, and the payer has paid for all of it.
    let at = At::mint(400).await;
    let (channel, sender, receiver, funding) = at.open(500, 3600).await;
    let theirs = Channel::between(channel.params().clone(), at.keyset.clone(), &receiver).unwrap();
    theirs.check_funding(&funding).unwrap();
    assert!(total(&funding) > 500);

    // 61 is a balance whose share is not 61: see the crate's own tests.
    let signature = channel.sign(&funding, 61, &sender).unwrap();
    let close = theirs.close(&funding, 61, &signature, &receiver, at.keyset.id).unwrap();
    // The mint takes exactly its fee, so the outputs add up to the rest.
    let asked: u64 = close.outputs().iter().map(|output| u64::from(output.amount)).sum();
    assert_eq!(asked, total(&funding) - at.fee(&funding));
    let signed = at.mint.post_swap(close).await.unwrap();
    let closed = theirs.closed(61, &signed.signatures, &at.keyset).unwrap();
    assert_eq!(total(&closed.receiver) + total(&closed.sender), asked);

    // The payee has the balance, or a little more, after the fee of its
    // own swap.
    let wallet = fips_exit_test_mint::wallet(&at.url).await.unwrap();
    let mine = ReceiveOptions { p2pk_signing_keys: vec![receiver.clone()], ..ReceiveOptions::default() };
    let arrived = u64::from(wallet.receive_proofs(closed.receiver.clone(), mine, None, None).await.unwrap());
    assert_eq!(arrived, total(&closed.receiver) - at.fee(&closed.receiver));
    assert!((61..=64).contains(&arrived), "{arrived}");

    // And the payer the rest, after the fee of its own.
    let rest = total(&closed.sender) - at.fee(&closed.sender);
    let fresh = at.fresh(rest);
    let signed = SwapRequest::new(sign_payout(&sender, &closed.sender).unwrap(), fresh.blinded_messages());
    at.mint.post_swap(signed).await.unwrap();
    assert!(rest >= 500 - 64);
}

#[tokio::test(flavor = "multi_thread")]
async fn after_the_expiry_the_payer_takes_everything_back() {
    let at = At::mint(0).await;
    let (channel, sender, receiver, funding) = at.open(64, 8).await;
    let theirs = Channel::between(channel.params().clone(), at.keyset.clone(), &receiver).unwrap();
    let signature = channel.sign(&funding, 40, &sender).unwrap();
    theirs.verify(&funding, 40, &signature).unwrap();

    // Not before, and afterwards not with the key for before.
    let back = at.fresh(64);
    let refund = channel.refund(&funding, back.blinded_messages(), &sender).unwrap();
    assert!(at.mint.post_swap(refund.clone()).await.is_err(), "the mint gave everything back before the expiry");
    tokio::time::sleep(Duration::from_secs((channel.params().expiry + 2).saturating_sub(now()))).await;
    let close = theirs.close(&funding, 40, &signature, &receiver, at.keyset.id).unwrap();
    assert!(at.mint.post_swap(with_one_signature(&close, 0)).await.is_err());

    // The payee never came: the payer has everything again, signature or
    // no signature.
    let signed = at.mint.post_swap(refund).await.unwrap();
    let plain = construct_proofs(signed.signatures, back.rs(), back.secrets(), &at.keys).unwrap();
    assert_eq!(total(&plain), 64);
    assert!(at.states(&funding).await.iter().all(|state| *state == State::Spent));
    // A payee that comes now is too late.
    assert!(at.mint.post_swap(close).await.is_err(), "the mint paid out a channel that was taken back");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_payee_that_closes_late_is_in_a_race_it_may_still_win() {
    // After the expiry the mint still takes the closing swap with both
    // signatures, as long as the payer has not taken everything back. A
    // payee is not to count on it: it closes before.
    let at = At::mint(0).await;
    let (channel, sender, receiver, funding) = at.open(64, 3).await;
    let theirs = Channel::between(channel.params().clone(), at.keyset.clone(), &receiver).unwrap();
    let signature = channel.sign(&funding, 40, &sender).unwrap();
    tokio::time::sleep(Duration::from_secs((channel.params().expiry + 2).saturating_sub(now()))).await;
    let close = theirs.close(&funding, 40, &signature, &receiver, at.keyset.id).unwrap();
    let signed = at.mint.post_swap(close).await.unwrap();
    let closed = theirs.closed(40, &signed.signatures, &at.keyset).unwrap();
    assert_eq!((total(&closed.receiver), total(&closed.sender)), (40, 24));
    // And then the payer's swap for afterwards finds nothing.
    let refund = channel.refund(&funding, at.fresh(64).blinded_messages(), &sender).unwrap();
    assert!(at.mint.post_swap(refund).await.is_err());
}
