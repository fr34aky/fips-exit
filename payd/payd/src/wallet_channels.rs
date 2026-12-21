//! What a payment channel asks of a mint, and of the wallet.
//!
//! A channel's swaps are not the wallet's: their outputs follow from the
//! channel, not from the wallet's seed, so the wallet library cannot make
//! them. They are sent to the mint as they are, by the wallet's own way to
//! it, and what they pay out is then given to the wallet, which swaps it
//! for proofs of its own with the key the channel locked it to.

use std::collections::HashMap;

use cdk::nuts::{CurrencyUnit, Id, Proof, SecretKey};
use cdk::wallet::ReceiveOptions;
use fips_exit_channel::Keyset;
use sha2::{Digest, Sha256};

use super::{MINT_TIME, Mint, said, within};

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
}
