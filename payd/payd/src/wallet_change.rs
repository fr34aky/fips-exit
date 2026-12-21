//! An order that gives change (docs/paying-offline.md): the exit's own
//! outputs in the swap that takes the buyer's token.
//!
//! They follow from the wallet's seed and the order, as the wallet's own
//! follow from its seed and a counter: whoever has the seed can make them
//! again, and nobody else can, so that what the mint signed of them is
//! found again after a lost answer or a restart. Their proofs go into the
//! wallet as they are: their secrets are as much the wallet's alone as
//! those it makes itself, and swapping them once more would cost a fee.

use std::collections::BTreeMap;

use cdk::Amount;
use cdk::cdk_database::WalletDatabase;
use cdk::dhke::{blind_message, unblind_message};
use cdk::nuts::{BlindSignature, BlindedMessage, CurrencyUnit, Id, Proof, ProofDleq, PublicKey, SecretKey, State};
use cdk::secret::Secret;
use cdk::types::ProofInfo;
use sha2::{Digest, Sha256};

use super::{Mint, said, within};

/// The keyset change is given in: the one the mint signs sat with now, as
/// the wallet knows it from when the mint was reached.
#[derive(Debug, Clone, PartialEq)]
pub struct ChangeKeys {
    pub id: Id,
    pub fee_ppk: u64,
    /// The mint's key for each amount.
    pub keys: BTreeMap<u64, PublicKey>,
    /// When the keyset ends, if it does: a version 2 id names it too.
    pub final_expiry: Option<u64>,
}

/// One of the exit's own outputs of an order.
#[derive(Debug, Clone, PartialEq)]
pub struct Own {
    pub amount: u64,
    pub secret: String,
    pub blinding: SecretKey,
    pub blinded: PublicKey,
}

impl Own {
    pub fn message(&self, keyset: Id) -> BlindedMessage {
        BlindedMessage::new(Amount::from(self.amount), keyset, self.blinded)
    }

    /// The proof this output is, of the mint's `signature` on it: which
    /// must be of its amount and keyset, and, where it carries a proof
    /// (NUT-12), prove that the mint's key for the amount made it. One
    /// without is taken all the same: the mint signed the swap, the token
    /// is spent, and a signature of a wrong key shows when it is spent.
    pub fn proof(&self, signature: &BlindSignature, keys: &ChangeKeys) -> Result<Proof, String> {
        if u64::from(signature.amount) != self.amount || signature.keyset_id != keys.id {
            return Err("the mint signed another amount, or with another keyset, than was asked".into());
        }
        let key = keys.keys.get(&self.amount).ok_or("the keyset has no key for an amount")?;
        let dleq = match &signature.dleq {
            Some(dleq) => {
                signature
                    .verify_dleq(*key, self.blinded)
                    .map_err(|_| "a signature of the mint's does not prove that its key made it")?;
                Some(ProofDleq::new(dleq.e.clone(), dleq.s.clone(), self.blinding.clone()))
            }
            None => None,
        };
        let c = unblind_message(&signature.c, &self.blinding, key)
            .map_err(|_| "a signature of the mint's cannot be unblinded")?;
        Ok(Proof {
            amount: signature.amount,
            keyset_id: signature.keyset_id,
            secret: Secret::new(self.secret.clone()),
            c,
            witness: None,
            dleq,
            p2pk_e: None,
        })
    }
}

/// The amounts `total` is made of: powers of two, largest first, as a
/// buyer makes its change (`fips_exit_proto::change`).
pub fn split(total: u64) -> Vec<u64> {
    fips_exit_proto::change::amounts(total)
}

impl Mint {
    /// The keyset change is given in now, or keyset `id` of this mint.
    pub async fn change_keys(&self, id: Option<Id>) -> Result<ChangeKeys, String> {
        let keyset = match id {
            Some(id) => within(self.wallet.keyset(id)).await?,
            None => within(self.wallet.active_keyset()).await?,
        };
        // A keyset whose name is not the hash of its keys is not the
        // mint's, whoever sent it.
        keyset.verify_id().map_err(said)?;
        if keyset.unit != CurrencyUnit::Sat {
            return Err("the mint's keyset is not of sat".into());
        }
        Ok(ChangeKeys {
            id: keyset.id,
            fee_ppk: keyset.input_fee_ppk,
            keys: keyset.keys.iter().map(|(amount, key)| (amount.to_u64(), *key)).collect(),
            final_expiry: keyset.final_expiry,
        })
    }

    /// The keyset the mint signs sat with now, asked of the mint itself and
    /// not of what the wallet keeps of it, and checked to be of its id.
    /// One question to the mint, its keysets (which [`Mint::reach`] asks
    /// anyway), and the keys of the one it signs with only where the wallet
    /// does not have them: a mint's requests are counted, and what is
    /// asked here is not asked for anything else.
    pub async fn change_keys_asked(&self, keysets: &[cdk::nuts::KeySetInfo]) -> Result<ChangeKeys, String> {
        // Of those it signs sat with, the one that costs least to spend, as
        // the wallet library takes it.
        let id = keysets
            .iter()
            .filter(|keyset| keyset.unit == CurrencyUnit::Sat && keyset.active)
            .min_by_key(|keyset| keyset.input_fee_ppk)
            .ok_or("the mint signs sat with no keyset")?
            .id;
        // A keyset's keys are what its id says (checked): known once, they
        // are known.
        self.change_keys(Some(id)).await
    }

    /// A scalar of the seed's for `label`.
    fn order_scalar(&self, label: &str) -> SecretKey {
        for round in 0u8..=255 {
            let mut hash = Sha256::new();
            hash.update(b"fips-exit order output v1");
            hash.update(self.seed);
            hash.update((label.len() as u64).to_be_bytes());
            hash.update(label.as_bytes());
            hash.update([round]);
            if let Ok(key) = SecretKey::from_slice(&hash.finalize()) {
                return key;
            }
        }
        unreachable!("256 hashes in a row that are no key")
    }

    /// The exit's own outputs of order `order`, which is paid `price` sat,
    /// in keyset `keyset`: the same every time they are asked for.
    pub fn own_outputs(&self, order: &str, keyset: Id, price: u64) -> Result<Vec<Own>, String> {
        split(price)
            .into_iter()
            .map(|amount| {
                let at = format!("{order}|{keyset}|{amount}");
                let secret: String = self
                    .order_scalar(&format!("{at}|secret"))
                    .to_secret_bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                let blinding = self.order_scalar(&format!("{at}|blinding"));
                let (blinded, blinding) =
                    blind_message(secret.as_bytes(), Some(blinding)).map_err(|_| "an output cannot be blinded")?;
                Ok(Own { amount, secret, blinding, blinded })
            })
            .collect()
    }

    /// Put `proofs`, the exit's own of an order, into the wallet: those it
    /// does not have already, and the mint has not as spent. An order is
    /// settled after its proofs are put in, and one that could not be is
    /// put in again: what was spent in between is not put back. The caller
    /// holds [`Mint::turn`], so that nothing is spent here meanwhile.
    pub async fn keep_own(&self, proofs: Vec<Proof>) -> Result<(), String> {
        let ys: Vec<PublicKey> = proofs.iter().map(|proof| proof.y()).collect::<Result<_, _>>().map_err(said)?;
        let there: Vec<PublicKey> =
            self.db.get_proofs_by_ys(ys.clone()).await.map_err(said)?.into_iter().map(|info| info.y).collect();
        let spent = self.spent_each(&proofs).await?;
        let mut added = Vec::new();
        for ((proof, y), spent) in proofs.into_iter().zip(ys).zip(spent) {
            if !there.contains(&y) && !spent {
                added.push(ProofInfo::new(proof, self.url.clone(), State::Unspent, CurrencyUnit::Sat).map_err(said)?);
            }
        }
        if !added.is_empty() {
            self.db.update_proofs(added, Vec::new()).await.map_err(said)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_price_is_split_into_powers_of_two() {
        assert_eq!(split(64), vec![64]);
        assert_eq!(split(1500), vec![1024, 256, 128, 64, 16, 8, 4]);
        assert_eq!(split(1500).iter().sum::<u64>(), 1500);
        assert!(split(0).is_empty());
    }
}
