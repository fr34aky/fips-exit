//! Swaps sent to a mint as they are, and what the mint is asked of them
//! after: outputs that do not follow from the wallet's seed, so that the
//! wallet library cannot make them. A channel's (`wallet_channels`), and
//! an order's that gives change (`orders`, docs/paying-offline.md).

use cdk::nuts::{
    BlindSignature, BlindedMessage, CheckStateRequest, Proof, PublicKey, RestoreRequest, State, SwapRequest,
};

use cdk::cdk_database::WalletDatabase;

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

    #[cfg_attr(not(feature = "channels"), allow(dead_code))]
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

    #[cfg_attr(not(feature = "channels"), allow(dead_code))]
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

    #[cfg_attr(not(feature = "channels"), allow(dead_code))]
    /// What the mint has signed of `outputs`, in their order: every one of
    /// them, or nothing.
    pub async fn signed_for(&self, outputs: &[BlindedMessage]) -> Result<Option<Vec<BlindSignature>>, String> {
        Ok(self.signed_each(outputs).await?.into_iter().collect())
    }

    /// The proofs of the token `text`, which is of this mint.
    pub async fn proofs_of(&self, text: &str) -> Result<Vec<Proof>, String> {
        let token: cdk::nuts::Token = text.parse().map_err(said)?;
        let keysets = self.db.get_mint_keysets(self.url.clone()).await.map_err(said)?.unwrap_or_default();
        token.proofs(&keysets).map_err(said)
    }
}
