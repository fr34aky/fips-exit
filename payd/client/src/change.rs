//! Change for a token worth more than a package's price
//! (docs/paying-offline.md): the exit swaps it at the mint and gives back
//! the mint's signatures on outputs of this node's own, which it unblinds
//! into a token for any wallet. No mint is asked: the keys are the ones the
//! exit passes on (`GET /v1/mints/keys`), checked to be of their id.
//!
//! The outputs follow from a seed made for the purchase and kept, with the
//! keys, before the order goes out: the same token sent again sends the
//! same outputs, and an answer that is given again is unblinded with them.
//! Whoever reads what is kept can take the change, as with a channel.
//!
//! What can be lost is the change: an exit that passed on keys of its own
//! signs change that is worth nothing, which only the mint can tell. A
//! wallet that takes the token asks the mint.

use std::str::FromStr;

use cashu::dhke::{blind_message, construct_proofs};
use cashu::nuts::{BlindSignature, BlindedMessage, CurrencyUnit, Id, KeySet, KeySetInfo, Proof, SecretKey, Token};
use cashu::secret::Secret;
use cashu::{Amount, MintUrl};
use fips_exit_proto::change::{NoChange, amounts, due, fee};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// What a purchase that asks for change sends, and keeps to unblind what
/// comes back.
#[derive(Debug, Clone, PartialEq)]
pub struct Asking {
    /// As it is kept, before it is sent.
    pub kept: Value,
    /// What the order carries: `{"outputs": [...]}`.
    pub change: Value,
    /// The change, in sat.
    pub sat: u64,
}

/// Why no change is asked for.
#[derive(Debug, Clone, PartialEq)]
pub enum Not {
    /// None is due, or none can be had here: the purchase is as it was.
    Without(String),
    /// None is given for a token worth this much, and without it the exit
    /// takes none worth more than a tenth over the price.
    TooMuch(String),
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The mint `token` is of, as a mint's URL is compared.
pub fn mint_of(token: &str) -> Result<MintUrl, String> {
    let read = Token::from_str(token).map_err(|_| "the token is not one this program reads")?;
    read.mint_url().map_err(|_| "the token names no one mint".into())
}

/// The keyset `mint` signs sat with, of what the exit passed on (`all`):
/// taken only if its id is of its keys. The mint is found as the exit
/// finds it, by its URL as one is compared, however it is written.
pub fn relayed(all: &Value, mint: &MintUrl) -> Result<KeySet, String> {
    let at = all
        .as_object()
        .and_then(|all| all.iter().find(|(url, _)| MintUrl::from_str(url).ok().as_ref() == Some(mint)))
        .map(|(_, keyset)| keyset.clone())
        .ok_or("the exit gives no change at the token's mint")?;
    let keyset: KeySet =
        serde_json::from_value(at).map_err(|_| "the exit passed on keys this program does not read")?;
    if keyset.unit != CurrencyUnit::Sat {
        return Err("the exit passed on keys of another unit than sat".into());
    }
    keyset.verify_id().map_err(|_| "the keys the exit passed on are not those their id names: they are not taken")?;
    Ok(keyset)
}

/// The secret and the blinding of output `at` of `seed`.
fn output_of(seed: &[u8], at: usize) -> Result<(Secret, SecretKey), String> {
    let of = |what: &str| {
        Sha256::new().chain_update(seed).chain_update(what).chain_update((at as u64).to_be_bytes()).finalize()
    };
    let secret = Secret::new(hex(&of("fips-exit change secret")));
    let blinding = SecretKey::from_slice(&of("fips-exit change blinding")).map_err(|e| e.to_string())?;
    Ok((secret, blinding))
}

/// The outputs of what is `kept`, with what unblinds them.
fn outputs(kept: &Value) -> Result<Vec<(BlindedMessage, Secret, SecretKey)>, String> {
    let odd = || "what is kept of the change cannot be read".to_string();
    let seed = kept["seed"].as_str().and_then(|seed| SecretKey::from_hex(seed).ok()).ok_or_else(odd)?;
    let id = kept["keyset"]["id"].as_str().and_then(|id| Id::from_str(id).ok()).ok_or_else(odd)?;
    let sat = kept["sat"].as_u64().ok_or_else(odd)?;
    let mut made = Vec::new();
    for (at, amount) in amounts(sat).into_iter().enumerate() {
        let (secret, blinding) = output_of(&seed.secret_bytes(), at)?;
        let (blinded, blinding) = blind_message(secret.as_bytes(), Some(blinding)).map_err(|e| e.to_string())?;
        made.push((BlindedMessage::new(Amount::from(amount), id, blinded), secret, blinding));
    }
    Ok(made)
}

/// What to ask for the change of `token`, at `price`, in `keyset` (of the
/// token's mint, as the exit passed it on), with a seed of its own: what
/// is asked the first time (then [`again`]).
pub fn asking(token: &str, keyset: &KeySet, price: u64, now: u64) -> Result<Asking, Not> {
    let without = |why: &str| Not::Without(why.to_string());
    let read = Token::from_str(token).map_err(|_| without("the token is not one this program reads"))?;
    let mint = read.mint_url().map(|url| url.to_string()).map_err(|_| without("the token names no one mint"))?;
    // A token that names no unit is of sat, as the exit takes it.
    if read.unit().unwrap_or_default() != CurrencyUnit::Sat {
        return Err(without("the token is not in sat"));
    }
    // Its fee is known here only for proofs of the keyset passed on: the
    // one its mint signs with now.
    let info = KeySetInfo {
        id: keyset.id,
        unit: CurrencyUnit::Sat,
        active: true,
        input_fee_ppk: keyset.input_fee_ppk,
        final_expiry: keyset.final_expiry,
    };
    let older =
        || without("the token is of an older keyset of its mint, whose fee is not known here: no change is asked for");
    let proofs = read.proofs(&[info]).map_err(|_| older())?;
    // A short id of version 0 is taken for any keyset of it: each proof is
    // to be of this one, or its fee is not this one's.
    if proofs.iter().any(|proof| proof.keyset_id != keyset.id) {
        return Err(older());
    }
    let value = proofs.iter().map(|proof| proof.amount.to_u64()).fold(0, u64::saturating_add);
    let fee = fee(proofs.iter().map(|_| keyset.input_fee_ppk));
    let sat = match due(value, fee, price) {
        Ok(0) => return Err(without("the token is worth the price: no change is due")),
        Ok(sat) => sat,
        // The exit says so, in its words, and the token is untouched.
        Err(NoChange::TooLittle) => return Err(without("the token is worth less than the price")),
        Err(NoChange::TooMuch) => {
            return Err(Not::TooMuch(format!(
                "the token is worth {value} sat, and change is given for one worth at most {} times the price of \
                 {price} sat: have a wallet make a smaller one",
                fips_exit_proto::change::MOST_TIMES_THE_PRICE
            )));
        }
    };
    let seed = SecretKey::generate().to_secret_hex();
    let keys: serde_json::Map<String, Value> =
        keyset.keys.iter().map(|(amount, key)| (amount.to_string(), json!(key.to_hex()))).collect();
    let kept = json!({
        "token": token_id(token),
        "mint": mint,
        "seed": seed,
        "keyset": { "id": keyset.id.to_string(), "keys": keys },
        "sat": sat,
        "at": now,
    });
    let made = outputs(&kept).map_err(Not::Without)?;
    let change = json!({ "outputs": made.iter().map(|(output, _, _)| output).collect::<Vec<_>>() });
    Ok(Asking { kept, change, sat })
}

/// What was asked with `token` before, as it was `kept`: the same outputs.
pub fn again(token: &str, kept: &Value) -> Result<Asking, Not> {
    if kept["token"] != token_id(token) {
        return Err(Not::Without("what is kept is of another token".into()));
    }
    let made = outputs(kept).map_err(Not::Without)?;
    let change = json!({ "outputs": made.iter().map(|(output, _, _)| output).collect::<Vec<_>>() });
    let sat = kept["sat"].as_u64().unwrap_or_default();
    Ok(Asking { kept: kept.clone(), change, sat })
}

/// The change `given` (an answer's `change`) as proofs, by what was `kept`
/// of the outputs: each signature's DLEQ proof checked against the key of
/// its amount (NUT-12).
pub fn unblind(kept: &Value, given: &Value) -> Result<Vec<Proof>, String> {
    let made = outputs(kept)?;
    let theirs: Vec<BlindedMessage> = serde_json::from_value(given["outputs"].clone())
        .map_err(|_| "the exit's answer names no outputs of the change")?;
    if theirs.len() != made.len() || theirs.iter().zip(&made).any(|(theirs, (ours, _, _))| theirs != ours) {
        return Err("the change was given for other outputs than this node kept: it cannot be unblinded".into());
    }
    let signatures: Vec<BlindSignature> = serde_json::from_value(given["signatures"].clone())
        .map_err(|_| "the exit's answer carries no signatures of the change")?;
    if signatures.len() != made.len() {
        return Err("the exit gave more or fewer signatures than there are outputs".into());
    }
    let keyset = &kept["keyset"];
    let mut keys = std::collections::BTreeMap::new();
    for (amount, key) in keyset["keys"].as_object().ok_or("what is kept of the change cannot be read")? {
        let amount = amount.parse::<u64>().map_err(|e| e.to_string())?;
        let key = key.as_str().and_then(|key| cashu::nuts::PublicKey::from_hex(key).ok()).ok_or("a key")?;
        keys.insert(Amount::from(amount), key);
    }
    let keys = cashu::nuts::Keys::new(keys);
    for (signature, (output, _, _)) in signatures.iter().zip(&made) {
        if signature.amount != output.amount || signature.keyset_id != output.keyset_id {
            return Err("a signature of the change is of another amount or keyset than its output".into());
        }
        let key = keys.amount_key(signature.amount).ok_or("a signature of an amount the keyset has no key for")?;
        if signature.dleq.is_none() || signature.verify_dleq(key, output.blinded_secret).is_err() {
            return Err("a signature of the change is not proven to be of the mint's key (NUT-12)".into());
        }
    }
    let (secrets, blindings): (Vec<Secret>, Vec<SecretKey>) =
        made.into_iter().map(|(_, secret, blinding)| (secret, blinding)).unzip();
    construct_proofs(signatures, blindings, secrets, &keys).map_err(|e| e.to_string())
}

/// `proofs` of what is `kept` as a token: what any wallet takes.
pub fn token_of(kept: &Value, proofs: Vec<Proof>) -> Result<String, String> {
    let mint = MintUrl::from_str(kept["mint"].as_str().unwrap_or_default()).map_err(|e| e.to_string())?;
    let proofs = proofs.into_iter().map(|proof| Proof { dleq: None, ..proof }).collect();
    Ok(Token::new(mint, proofs, None, CurrencyUnit::Sat).to_string())
}

/// How a token is named in what is kept: never by itself.
pub fn token_id(token: &str) -> String {
    hex(&Sha256::digest(token.trim().as_bytes()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::mint::Mint;
    use cashu::nuts::SwapRequest;

    /// Outputs of anyone's for `sat`, in keyset `id`.
    pub(crate) fn anyones(id: Id, sat: u64) -> Vec<BlindedMessage> {
        amounts(sat)
            .into_iter()
            .map(|amount| {
                let secret = Secret::generate();
                let (blinded, _) = blind_message(secret.as_bytes(), None).unwrap();
                BlindedMessage::new(Amount::from(amount), id, blinded)
            })
            .collect()
    }

    /// The keyset the mint at `url` signs with, as an exit passes it on.
    pub(crate) fn passed_on(url: &str) -> Value {
        let mint = Mint::at(url).unwrap();
        let active = mint.active().unwrap();
        let keysets = mint.keysets().unwrap();
        let info = keysets.iter().find(|info| info.id == active.id).unwrap();
        let keys: serde_json::Map<String, Value> =
            active.keys.iter().map(|(amount, key)| (amount.to_string(), json!(key.to_hex()))).collect();
        let mut keyset =
            json!({"id": active.id.to_string(), "unit": "sat", "keys": keys, "input_fee_ppk": info.input_fee_ppk});
        if let Some(expiry) = info.final_expiry {
            keyset["final_expiry"] = json!(expiry);
        }
        json!({ format!("{url}/"): keyset })
    }

    /// The exit's swap: the token in, outputs of its own for `price` and the
    /// buyer's change out. The mint's signatures on the change.
    pub(crate) fn swapped(url: &str, token: &str, price: u64, change: &Value) -> Vec<BlindSignature> {
        let mint = Mint::at(url).unwrap();
        let read = Token::from_str(token).unwrap();
        let inputs: Vec<Proof> = read.proofs(&mint.keysets().unwrap()).unwrap();
        let theirs: Vec<BlindedMessage> = serde_json::from_value(change["outputs"].clone()).unwrap();
        let id = theirs.first().map_or_else(|| mint.active().unwrap().id, |output| output.keyset_id);
        let mut outputs = anyones(id, price);
        outputs.extend(theirs.iter().cloned());
        let signed = mint.swap(&SwapRequest::new(inputs, outputs)).unwrap();
        signed[signed.len() - theirs.len()..].to_vec()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn change_comes_back_as_a_token_any_wallet_takes() {
        for fee_ppk in [0, 100] {
            let url = fips_exit_test_mint::start("127.0.0.1:0".parse().unwrap(), fee_ppk).await.unwrap();
            let token = fips_exit_test_mint::new_token(&url, 128, false).await.unwrap();
            let url2 = url.clone();
            tokio::task::spawn_blocking(move || {
                let url = url2;
                let all = passed_on(&url);
                let keyset = relayed(&all, &mint_of(&token).unwrap()).unwrap();
                let asked = asking(&token, &keyset, 50, 1).unwrap();
                let inputs =
                    Token::from_str(&token).unwrap().proofs(&Mint::at(&url).unwrap().keysets().unwrap()).unwrap();
                let fee = Mint::at(&url).unwrap().fee(&inputs).unwrap();
                assert_eq!(asked.sat, 128 - fee - 50);
                // The same token again, with what was kept: the same outputs.
                assert_eq!(again(&token, &asked.kept).unwrap().change, asked.change);
                let signatures = swapped(&url, &token, 50, &asked.change);
                let given = json!({"outputs": asked.change["outputs"], "signatures": signatures});
                let proofs = unblind(&asked.kept, &given).unwrap();
                assert_eq!(proofs.iter().map(|proof| proof.amount.to_u64()).sum::<u64>(), asked.sat);
                // A wallet takes it: the mint swaps it.
                let home = token_of(&asked.kept, proofs).unwrap();
                let mint = Mint::at(&url).unwrap();
                let back = Token::from_str(&home).unwrap().proofs(&mint.keysets().unwrap()).unwrap();
                let after = asked.sat - mint.fee(&back).unwrap();
                mint.swap(&SwapRequest::new(back, anyones(keyset.id, after))).unwrap();
                // Signatures without their proof, or for other outputs, are not taken.
                let mut bare = given.clone();
                for signature in bare["signatures"].as_array_mut().unwrap() {
                    signature.as_object_mut().unwrap().remove("dleq");
                }
                assert!(unblind(&asked.kept, &bare).is_err());
                let other = asking(&token, &keyset, 50, 3).unwrap();
                assert!(unblind(&other.kept, &given).is_err());
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn keys_not_of_their_id_and_tokens_too_large_are_not_taken() {
        let url = fips_exit_test_mint::start("127.0.0.1:0".parse().unwrap(), 0).await.unwrap();
        let token = fips_exit_test_mint::new_token(&url, 1024, false).await.unwrap();
        tokio::task::spawn_blocking(move || {
            let mint = mint_of(&token).unwrap();
            let mut all = passed_on(&url);
            let keyset = relayed(&all, &mint).unwrap();
            // The exit's name for the mint, written otherwise: the same mint.
            let (at, keys) = all.as_object().unwrap().iter().next().unwrap();
            let shouted = json!({ at.replace("http://", "HTTP://").trim_end_matches('/'): keys });
            assert_eq!(relayed(&shouted, &mint).unwrap().id, keyset.id);
            // Proofs of another keyset than the one passed on: its fee is
            // not this one's, and no change is asked for.
            let mut other_keyset = keyset.clone();
            other_keyset.id = Id::from_str("00ffffffffffffff").unwrap();
            assert!(matches!(asking(&token, &other_keyset, 103, 1), Err(Not::Without(_))));
            assert!(matches!(asking(&token, &keyset, 100, 1), Err(Not::TooMuch(_))));
            assert!(matches!(asking(&token, &keyset, 1024, 1), Err(Not::Without(_))));
            assert!(matches!(asking(&token, &keyset, 2000, 1), Err(Not::Without(_))));
            assert_eq!(asking(&token, &keyset, 103, 1).unwrap().sat, 921);
            // Another key for an amount: not the keys of the id.
            let at = all.as_object().unwrap().keys().next().unwrap().clone();
            let other = SecretKey::generate().public_key().to_hex();
            all[&at]["keys"]["1"] = json!(other);
            assert!(relayed(&all, &mint).is_err());
            assert!(relayed(&json!({}), &mint).is_err());
        })
        .await
        .unwrap();
    }
}
