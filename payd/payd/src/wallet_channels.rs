//! What a payment channel asks of a mint, and of the wallet.
//!
//! A channel's swaps are not the wallet's: their outputs follow from the
//! channel, not from the wallet's seed, so the wallet library cannot make
//! them. They are sent to the mint as they are, by the wallet's own way to
//! it, and what they pay out is then given to the wallet, which swaps it
//! for proofs of its own with the key the channel locked it to.

use std::collections::HashMap;

use cdk::cdk_database::WalletDatabase;

use cdk::nuts::{
    BlindSignature, BlindedMessage, CheckStateRequest, CurrencyUnit, Id, Proof, PublicKey, RestoreRequest, SecretKey,
    State, SwapRequest,
};
use cdk::wallet::ReceiveOptions;
use fips_exit_channel::Keyset;
use sha2::{Digest, Sha256};

use super::{MINT_TIME, Mint, said, within};

/// Why a swap that was sent as it is did not come back signed.
#[derive(Debug, Clone, PartialEq)]
pub enum NotSwapped {
    /// The mint said no: nothing was spent and nothing signed.
    Refused(String),
    /// Nothing that says either way: no answer, or one that is no answer.
    /// The mint may have taken it.
    Unheard(String),
}

impl std::fmt::Display for NotSwapped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotSwapped::Refused(why) => write!(f, "the mint refused it: {why}"),
            NotSwapped::Unheard(why) => write!(f, "the mint was not heard: {why}"),
        }
    }
}

impl Mint {
    /// The key this exit is paid to in a channel: it follows from the
    /// wallet's seed, so whoever has the seed has it, and nobody else. One
    /// for all mints. It signs nothing but the closing of a channel and the
    /// taking of what a closed channel paid.
    pub fn channel_key(&self) -> SecretKey {
        for round in 0u8..=255 {
            let mut hash = Sha256::new();
            hash.update(b"fips-exit channel key v1");
            hash.update(self.seed);
            hash.update([round]);
            if let Ok(key) = SecretKey::from_slice(&hash.finalize()) {
                return key;
            }
        }
        unreachable!("256 hashes in a row that are no key")
    }

    /// A key of a test of channels: it follows from the seed, the test's
    /// number and `label`, so that nothing of a test has to be kept but
    /// its number.
    pub fn test_key(&self, nonce: &str, label: &str) -> SecretKey {
        for round in 0u8..=255 {
            let mut hash = Sha256::new();
            hash.update(b"fips-exit channel test v1");
            hash.update(self.seed);
            hash.update((nonce.len() as u64).to_be_bytes());
            hash.update(nonce.as_bytes());
            hash.update(label.as_bytes());
            hash.update([round]);
            if let Ok(key) = SecretKey::from_slice(&hash.finalize()) {
                return key;
            }
        }
        unreachable!("256 hashes in a row that are no key")
    }

    /// What the mint takes for spending `proofs`, in sat.
    pub async fn fee_of(&self, proofs: &[Proof]) -> Result<u64, String> {
        Ok(within(self.wallet.get_proofs_fee(&proofs.to_vec())).await?.total.to_u64())
    }

    /// Take a token this wallet gave out, and nobody redeemed, back into
    /// it. The caller holds [`Mint::turn`].
    pub async fn take_token_back(&self, text: &str) -> Result<u64, String> {
        Ok(within(self.wallet.receive(text, ReceiveOptions::default())).await?.to_u64())
    }

    /// What the mint called itself when it was last reached.
    pub fn version(&self) -> String {
        self.version.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    }

    /// The keyset `id` of this mint as a channel needs it, or the one it
    /// signs sat with now. As the wallet knows it: from the mint, when it
    /// was reached.
    pub async fn channel_keyset(&self, id: Option<Id>) -> Result<Keyset, String> {
        let keyset = match id {
            Some(id) => within(self.wallet.keyset(id)).await?,
            None => within(self.wallet.active_keyset()).await?,
        };
        // A keyset whose name is not the hash of its keys is not the
        // mint's, whoever sent it.
        keyset.verify_id().map_err(said)?;
        Ok(Keyset {
            id: keyset.id,
            unit: keyset.unit.to_string(),
            fee_ppk: keyset.input_fee_ppk,
            keys: keyset.keys.iter().map(|(amount, key)| (amount.to_u64(), *key)).collect(),
        })
    }

    /// Whether the mint signs with keyset `id` now.
    pub async fn signs_with(&self, id: Id) -> Result<bool, String> {
        let keysets = within(self.wallet.keysets(cdk::wallet::types::KeysetLoadPolicy::CacheThenNetwork)).await?;
        Ok(keysets
            .iter()
            .any(|keyset| keyset.id == id && keyset.unit == CurrencyUnit::Sat && keyset.active.unwrap_or(true)))
    }

    /// Send `request` to the mint as it is. Refused is the mint's own
    /// word; anything else does not say whether the mint took it:
    /// [`Mint::spent`] and [`Mint::signed_for`] do.
    pub async fn swap_as_it_is(&self, request: SwapRequest) -> Result<Vec<BlindSignature>, NotSwapped> {
        match tokio::time::timeout(MINT_TIME, self.wallet.mint_connector().post_swap(request)).await {
            Ok(Ok(answer)) => Ok(answer.signatures),
            Ok(Err(e)) if e.is_definitive_failure() => Err(NotSwapped::Refused(e.to_string())),
            Ok(Err(e)) => Err(NotSwapped::Unheard(e.to_string())),
            Err(_) => Err(NotSwapped::Unheard("no answer in time".into())),
        }
    }

    /// Which of `proofs` the mint has as spent (NUT-07), in their order:
    /// one question, however many they are.
    pub async fn spent_each(&self, proofs: &[Proof]) -> Result<Vec<bool>, String> {
        if proofs.is_empty() {
            return Ok(Vec::new());
        }
        let ys: Vec<PublicKey> = proofs.iter().map(|proof| proof.y()).collect::<Result<_, _>>().map_err(said)?;
        let answer =
            within(self.wallet.mint_connector().post_check_state(CheckStateRequest { ys: ys.clone() })).await?;
        Ok(ys.iter().map(|y| answer.states.iter().any(|state| state.y == *y && state.state == State::Spent)).collect())
    }

    /// How many of `proofs` the mint has as spent.
    pub async fn spent(&self, proofs: &[Proof]) -> Result<usize, String> {
        Ok(self.spent_each(proofs).await?.into_iter().filter(|spent| *spent).count())
    }

    /// What the mint has signed of each of `outputs` (NUT-09), in their
    /// order: one question, however many they are.
    pub async fn signed_each(&self, outputs: &[BlindedMessage]) -> Result<Vec<Option<BlindSignature>>, String> {
        if outputs.is_empty() {
            return Ok(Vec::new());
        }
        let answer =
            within(self.wallet.mint_connector().post_restore(RestoreRequest { outputs: outputs.to_vec() })).await?;
        Ok(outputs
            .iter()
            .map(|output| {
                let at = answer.outputs.iter().position(|signed| signed.blinded_secret == output.blinded_secret)?;
                answer.signatures.get(at).cloned()
            })
            .collect())
    }

    /// What the mint has signed of `outputs`, in their order: every one of
    /// them, or nothing.
    pub async fn signed_for(&self, outputs: &[BlindedMessage]) -> Result<Option<Vec<BlindSignature>>, String> {
        Ok(self.signed_each(outputs).await?.into_iter().collect())
    }

    /// Take `proofs` into the wallet: each is locked to a key that follows
    /// from one of `keys` and what goes with the proof, or to nothing. For
    /// `channel`, by which the wallet's record of it is found again. What
    /// arrived, in sat. The caller holds [`Mint::turn`]. An error does
    /// not say whether the mint took them: a mint that does not answer is
    /// not waited for without end, and what the wallet had begun then is
    /// for it to put right.
    pub async fn take_in(&self, proofs: Vec<Proof>, keys: Vec<SecretKey>, channel: &str) -> Result<u64, String> {
        let options = ReceiveOptions {
            p2pk_signing_keys: keys,
            metadata: HashMap::from([("channel".to_string(), channel.to_string())]),
            ..Default::default()
        };
        match tokio::time::timeout(MINT_TIME * 2, self.wallet.receive_proofs(proofs, options, None, None)).await {
            Ok(arrived) => Ok(arrived.map_err(said)?.to_u64()),
            Err(_) => Err("the mint did not answer in time".into()),
        }
    }

    /// What the wallet's own record says arrived for `channel`, if it has
    /// one that is finished.
    pub async fn taken_in(&self, channel: &str) -> Result<Option<u64>, String> {
        use cdk::wallet::types::{TransactionDirection, TransactionStatus};
        let all = self.wallet.list_transactions(Some(TransactionDirection::Incoming)).await.map_err(said)?;
        let mut arrived = None;
        for transaction in all.iter().filter(|t| t.metadata.get("channel").map(String::as_str) == Some(channel)) {
            if transaction.status == TransactionStatus::Completed {
                arrived = Some(arrived.unwrap_or(0) + transaction.amount.to_u64());
            }
        }
        Ok(arrived)
    }

    /// The proofs of the token `text`, which is of this mint.
    pub async fn proofs_of(&self, text: &str) -> Result<Vec<Proof>, String> {
        let token: cdk::nuts::Token = text.parse().map_err(said)?;
        let keysets = self.db.get_mint_keysets(self.url.clone()).await.map_err(said)?.unwrap_or_default();
        token.proofs(&keysets).map_err(said)
    }
}
