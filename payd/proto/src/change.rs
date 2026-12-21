//! Change for a token worth more than what it pays (docs/paying-offline.md):
//! the arithmetic both ends of a purchase, or of a channel's funding, do
//! alike, held to `vectors/change.json`.
//!
//! A buyer whose wallet cannot reach its mint hands the exit a token worth
//! more than the price, with blinded messages (NUT-00) for the rest. The
//! exit swaps the token at the mint with outputs of its own for the price
//! and the buyer's for the change, and gives back the mint's signatures on
//! the buyer's, each with its DLEQ proof (NUT-12).
//!
//! ```text
//! GET /v1/terms           "change": true where the exit gives change
//! GET /v1/mints/keys      {"<mint>": {"id", "unit": "sat", "keys": {amount: key},
//!                                     "input_fee_ppk", "final_expiry"?}}
//!                         the keyset each mint that gives change signs sat
//!                         with, as the mint gives it (NUT-01): the outputs
//!                         are of it, and its id is checked to be of its
//!                         keys (NUT-02)
//! POST /v1/orders         {"package", "token", "change": {"outputs": [...]}}
//! POST /v1/channel        {"params", "fund": {"token", "change": {"outputs"}}}
//! the answer              "change": {"outputs": [...], "signatures": [...]}
//!                         the mint's signatures, in the outputs' order, on
//!                         the outputs of the first request with the token
//! ```
//!
//! The change is what the token is worth, less the mint's fee for spending
//! it ([`fee`]), less the price ([`due`]). The outputs are of powers of two
//! that add up to it exactly, [`MOST_OUTPUTS`] at the most ([`fits`]); a
//! buyer makes them as [`amounts`] does, the largest first. A token is
//! given change only up to [`MOST_TIMES_THE_PRICE`] times the price: the
//! exit holds what it swaps, and the buyer's risk is the change.

/// The most outputs change is given in.
pub const MOST_OUTPUTS: usize = 64;
/// A token is given change only if it is worth at most this many times
/// the price.
pub const MOST_TIMES_THE_PRICE: u64 = 10;

/// Why no change is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoChange {
    /// The token, less the mint's fee, does not pay the price.
    TooLittle,
    /// It is worth more than [`MOST_TIMES_THE_PRICE`] times the price.
    TooMuch,
}

impl NoChange {
    /// As the vectors name it.
    pub fn word(&self) -> &'static str {
        match self {
            NoChange::TooLittle => "too-little",
            NoChange::TooMuch => "too-much",
        }
    }
}

/// What the mint takes for spending inputs whose keysets take `fees_ppk`
/// each, in sat (NUT-02): their sum in parts per thousand, rounded up.
pub fn fee(fees_ppk: impl IntoIterator<Item = u64>) -> u64 {
    fees_ppk.into_iter().fold(0u64, u64::saturating_add).div_ceil(1000)
}

/// The change of a token worth `value`, which costs `fee` to spend, for
/// `price`.
pub fn due(value: u64, fee: u64, price: u64) -> Result<u64, NoChange> {
    let net = value.saturating_sub(fee);
    if net < price {
        return Err(NoChange::TooLittle);
    }
    if value > price.saturating_mul(MOST_TIMES_THE_PRICE) {
        return Err(NoChange::TooMuch);
    }
    Ok(net - price)
}

/// The amounts `change` is given in: its powers of two, the largest first.
/// Never more than 64, and none for nothing.
pub fn amounts(change: u64) -> Vec<u64> {
    (0..64).rev().map(|bit| 1u64 << bit).filter(|amount| change & amount != 0).collect()
}

/// Are `amounts` what outputs for `change` may be: powers of two that add
/// up to it, [`MOST_OUTPUTS`] at the most? Why not, in words.
pub fn fits(amounts: &[u64], change: u64) -> Result<(), String> {
    if amounts.len() > MOST_OUTPUTS {
        return Err(format!("{} outputs, of at most {MOST_OUTPUTS}", amounts.len()));
    }
    let mut total: u64 = 0;
    for amount in amounts {
        if !amount.is_power_of_two() {
            return Err(format!("an output of {amount} sat, which is no power of two"));
        }
        total = total.checked_add(*amount).ok_or("outputs beyond counting")?;
    }
    if total != change {
        return Err(format!("the outputs add up to {total} sat, and the change is {change} sat"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vectors a phone's wallet is held to as well.
    #[test]
    fn the_vectors_hold() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!("../vectors/change.json")).unwrap();
        let numbers = |of: &serde_json::Value| -> Vec<u64> {
            of.as_array().unwrap().iter().map(|n| n.as_u64().unwrap()).collect()
        };
        for case in vectors["fee"].as_array().unwrap() {
            assert_eq!(fee(numbers(&case["fees_ppk"])), case["fee"].as_u64().unwrap(), "{case}");
        }
        for case in vectors["due"].as_array().unwrap() {
            let (value, fee, price) =
                (case["value"].as_u64().unwrap(), case["fee"].as_u64().unwrap(), case["price"].as_u64().unwrap());
            let got = due(value, fee, price);
            match case.get("refused").and_then(|why| why.as_str()) {
                Some(why) => assert_eq!(got.map_err(|no| no.word()), Err(why), "{case}"),
                None => {
                    let change = case["change"].as_u64().unwrap();
                    assert_eq!(got, Ok(change), "{case}");
                    assert_eq!(amounts(change), numbers(&case["amounts"]), "{case}");
                    assert_eq!(fits(&amounts(change), change), Ok(()), "{case}");
                }
            }
        }
        for case in vectors["fits"].as_array().unwrap() {
            let fit = fits(&numbers(&case["amounts"]), case["change"].as_u64().unwrap()).is_ok();
            assert_eq!(fit, case["fits"].as_bool().unwrap(), "{case}");
        }
    }

    #[test]
    fn every_change_is_made_of_few_enough_outputs() {
        for change in [0, 1, 2, 3, 1023, 1024, u64::MAX] {
            let made = amounts(change);
            assert!(made.len() <= MOST_OUTPUTS && made.windows(2).all(|two| two[0] > two[1]));
            assert_eq!(fits(&made, change), Ok(()));
        }
    }
}
