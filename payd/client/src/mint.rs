//! What a channel's payer asks a mint: its keysets, a swap, what is spent,
//! and what it signed.
//!
//! A mint is not on the mesh. It is asked over HTTPS, from this node's own
//! address: **the mint sees where a payer is**, as it sees any wallet. What
//! it answers is a mint's word and no more: a keyset is taken only if its
//! name is the hash of its keys, an answer is so long and takes so long at
//! the most, and what it says in refusing is shown as plain words.

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Duration;

use cashu::nuts::{
    BlindSignature, BlindedMessage, CheckStateRequest, CheckStateResponse, CurrencyUnit, Id, KeySet, KeySetInfo,
    KeysResponse, KeysetResponse, Proof, RestoreRequest, RestoreResponse, State, SwapRequest, SwapResponse,
};
use fips_exit_channel::Keyset;
use serde_json::Value;

use crate::show::plain;

/// The most an answer may be: a keyset's keys are a few kilobytes.
const MOST: u64 = 1024 * 1024;
/// How long a mint may take to answer.
const PATIENCE: Duration = Duration::from_secs(40);
/// How many proofs, or outputs, a mint is asked about at once.
const AT_ONCE: usize = 100;
/// The longest name of a mint.
const NAME: usize = 200;

/// Why a mint did not do what it was asked.
#[derive(Debug, Clone, PartialEq)]
pub enum Not {
    /// It answered, and refused: in its words. Nothing was done.
    Refused(String),
    /// No answer that says what was done: it may have been.
    Unknown(String),
}

impl Not {
    pub fn said(&self) -> &str {
        match self {
            Not::Refused(why) | Not::Unknown(why) => why,
        }
    }
}

/// A mint, by its URL.
pub struct Mint {
    /// As a channel names it: no `/` at its end.
    pub url: String,
    agent: ureq::Agent,
    known: RefCell<HashMap<Id, Keyset>>,
    infos: RefCell<Option<Vec<KeySetInfo>>>,
}

/// A mint's URL as a channel names it: `https://`, a host, and perhaps a
/// port and a path; no `/` at its end. Plain `http://` only to this
/// machine, where the tests' mint is.
pub fn name(url: &str) -> Result<String, String> {
    let url = url.trim().trim_end_matches('/');
    let odd = |why: &str| Err(format!("{} is no mint's address: {why}", plain(url, 80)));
    if url.len() > NAME || !url.is_ascii() || url.bytes().any(|b| b <= b' ' || b"\"'<>\\^`{|}@?#".contains(&b)) {
        return odd("an https:// address of a host, and no more than a port and a path after it");
    }
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let host = rest.split('/').next().unwrap_or_default();
    let bare = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => host.rsplit_once(':').map_or(host, |(name, _)| name),
    };
    if bare.is_empty() {
        return odd("it names no host");
    }
    match scheme.to_ascii_lowercase().as_str() {
        "https" => {}
        "http" if ["127.0.0.1", "::1", "localhost"].contains(&bare) => {}
        "http" => return odd("a mint is asked over https"),
        _ => return odd("it begins with neither https:// nor http://"),
    }
    Ok(format!("{}://{rest}", scheme.to_ascii_lowercase()))
}

impl Mint {
    pub fn at(url: &str) -> Result<Mint, String> {
        let url = name(url)?;
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(PATIENCE))
            .http_status_as_error(false)
            .max_redirects(0)
            .user_agent("fips-exit-pay")
            .build()
            .into();
        Ok(Mint { url, agent, known: RefCell::default(), infos: RefCell::default() })
    }

    /// Ask: `path`, with `body` as JSON if there is one. The answer, which
    /// is JSON, when the mint did what was asked.
    fn ask(&self, path: &str, body: Option<String>) -> Result<Value, Not> {
        let url = format!("{}{path}", self.url);
        let unknown = |why: String| Not::Unknown(format!("the mint {} {}", self.url, plain(&why, 300)));
        let answered = match body {
            Some(body) => self
                .agent
                .post(&url)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .send(body),
            None => self.agent.get(&url).header("Accept", "application/json").call(),
        };
        let mut answer = answered.map_err(|e| unknown(format!("was not asked, or did not answer: {e}")))?;
        let status = answer.status().as_u16();
        let text = answer
            .body_mut()
            .with_config()
            .limit(MOST)
            .read_to_string()
            .map_err(|e| unknown(format!("answered with what cannot be read: {e}")))?;
        let said: Option<Value> = serde_json::from_str(&text).ok();
        match (status, said) {
            (200, Some(said)) => Ok(said),
            // A refusal in a mint's words (NUT-00), with one of the codes a
            // mint refuses with: nothing was done. Mints answer with 400
            // for what went wrong inside them too, with a code of no NUT:
            // that says nothing of what was done.
            (400..=499, Some(said)) if said["code"].as_u64().is_some_and(|code| (10_000..50_000).contains(&code)) => {
                let detail = plain(said["detail"].as_str().unwrap_or_default(), 300);
                let code = said["code"].as_u64().map(|code| format!(" (code {code})")).unwrap_or_default();
                Err(Not::Refused(format!("{detail}{code}")))
            }
            (status, Some(said)) if said["detail"].is_string() => Err(unknown(format!(
                "answered with {status}, which says nothing of what it did: {}",
                said["detail"].as_str().unwrap_or_default()
            ))),
            (status, _) => Err(unknown(format!("answered with {status}, and not as a mint does"))),
        }
    }

    fn asked<T: serde::de::DeserializeOwned>(&self, path: &str, body: Option<String>) -> Result<T, Not> {
        let said = self.ask(path, body)?;
        // What it is not is said in the mint's own bytes: as plain words.
        serde_json::from_value(said).map_err(|e| {
            Not::Unknown(format!(
                "the mint {} answered with what is no answer to that: {}",
                self.url,
                plain(&e.to_string(), 200)
            ))
        })
    }

    /// The mint's keysets, as it lists them. Asked once.
    pub fn keysets(&self) -> Result<Vec<KeySetInfo>, String> {
        if let Some(infos) = self.infos.borrow().as_ref() {
            return Ok(infos.clone());
        }
        let listed: KeysetResponse = self.asked("/v1/keysets", None).map_err(|e| e.said().to_string())?;
        *self.infos.borrow_mut() = Some(listed.keysets.clone());
        Ok(listed.keysets)
    }

    /// The keyset `id`, with its keys: taken only if its name is the hash
    /// of them.
    pub fn keyset(&self, id: Id) -> Result<Keyset, String> {
        if let Some(known) = self.known.borrow().get(&id) {
            return Ok(known.clone());
        }
        let infos = self.keysets()?;
        let info = infos
            .iter()
            .find(|info| info.id == id)
            .ok_or_else(|| format!("the mint {} has no keyset {id}", self.url))?;
        let said: KeysResponse = self.asked(&format!("/v1/keys/{id}"), None).map_err(|e| e.said().to_string())?;
        let keyset: &KeySet = said
            .keysets
            .iter()
            .find(|keyset| keyset.id == id)
            .ok_or_else(|| format!("the mint {} did not say the keys of keyset {id}", self.url))?;
        keyset
            .verify_id()
            .map_err(|_| format!("the mint {} says keys for keyset {id} that are not that keyset's", self.url))?;
        let keyset = Keyset {
            id,
            unit: info.unit.to_string(),
            fee_ppk: info.input_fee_ppk,
            keys: keyset.keys.iter().map(|(amount, key)| (amount.to_u64(), *key)).collect(),
        };
        self.known.borrow_mut().insert(id, keyset.clone());
        Ok(keyset)
    }

    /// The keyset the mint signs sat with now: the one that takes the least
    /// for an input, where it has several.
    pub fn active(&self) -> Result<Keyset, String> {
        let infos = self.keysets()?;
        let info = infos
            .iter()
            .filter(|info| info.active && info.unit == CurrencyUnit::Sat)
            .min_by_key(|info| info.input_fee_ppk)
            .ok_or_else(|| format!("the mint {} signs nothing in sat now", self.url))?;
        self.keyset(info.id)
    }

    /// What the mint takes for spending `proofs`, in sat (NUT-02).
    pub fn fee(&self, proofs: &[Proof]) -> Result<u64, String> {
        let infos = self.keysets()?;
        let mut ppk = 0u64;
        for proof in proofs {
            let info = infos
                .iter()
                .find(|info| info.id == proof.keyset_id)
                .ok_or_else(|| format!("the mint {} has no keyset {}", self.url, proof.keyset_id))?;
            ppk = ppk.checked_add(info.input_fee_ppk).ok_or("a fee beyond counting")?;
        }
        Ok(ppk.div_ceil(1000))
    }

    /// Send `request` as it is. The mint's signatures on its outputs, in
    /// their order.
    pub fn swap(&self, request: &SwapRequest) -> Result<Vec<BlindSignature>, Not> {
        let body = serde_json::to_string(request).map_err(|e| Not::Refused(e.to_string()))?;
        let answer: SwapResponse = self.asked("/v1/swap", Some(body))?;
        if answer.signatures.len() != request.outputs().len() {
            return Err(Not::Unknown(format!("the mint {} signed more or fewer outputs than it was asked", self.url)));
        }
        Ok(answer.signatures)
    }

    /// Whether each of `proofs` is spent at the mint, or on its way to be.
    pub fn spent(&self, proofs: &[Proof]) -> Result<Vec<bool>, String> {
        Ok(self.states(proofs)?.into_iter().map(|state| state != State::Unspent).collect())
    }

    /// What the mint says each of `proofs` is: unspent, spent, or in a swap
    /// that is under way.
    pub fn states(&self, proofs: &[Proof]) -> Result<Vec<State>, String> {
        let mut spent = Vec::new();
        for some in proofs.chunks(AT_ONCE) {
            let ys: Vec<_> = some.iter().map(|proof| proof.y()).collect::<Result<_, _>>().map_err(|e| e.to_string())?;
            let body = serde_json::to_string(&CheckStateRequest { ys: ys.clone() }).map_err(|e| e.to_string())?;
            let answer: CheckStateResponse =
                self.asked("/v1/checkstate", Some(body)).map_err(|e| e.said().to_string())?;
            for y in &ys {
                let state = answer
                    .states
                    .iter()
                    .find(|state| state.y == *y)
                    .ok_or_else(|| format!("the mint {} did not say whether a proof is spent", self.url))?;
                spent.push(state.state);
            }
        }
        Ok(spent)
    }

    /// The mint's signature on each of `outputs`, where it ever signed it
    /// (NUT-09). Each is asked about once, however often it is among them:
    /// a channel's outputs at one balance are in part those at another.
    pub fn signed(&self, outputs: &[BlindedMessage]) -> Result<Vec<Option<BlindSignature>>, String> {
        let mut once: Vec<BlindedMessage> = Vec::new();
        for output in outputs {
            if !once.iter().any(|asked| asked.blinded_secret == output.blinded_secret) {
                once.push(output.clone());
            }
        }
        let mut signed = HashMap::new();
        for some in once.chunks(AT_ONCE) {
            let body = serde_json::to_string(&RestoreRequest { outputs: some.to_vec() }).map_err(|e| e.to_string())?;
            let answer: RestoreResponse = self.asked("/v1/restore", Some(body)).map_err(|e| e.said().to_string())?;
            for (output, signature) in answer.outputs.iter().zip(answer.signatures) {
                signed.insert(output.blinded_secret, signature);
            }
        }
        Ok(outputs.iter().map(|output| signed.get(&output.blinded_secret).cloned()).collect())
    }

    /// The mint's signatures on all of `outputs`, if it signed them all.
    pub fn signed_all(&self, outputs: &[BlindedMessage]) -> Result<Option<Vec<BlindSignature>>, String> {
        if outputs.is_empty() {
            return Ok(Some(Vec::new()));
        }
        Ok(self.signed(outputs)?.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mint_is_asked_over_https_or_on_this_machine() {
        for (url, named) in [
            ("https://mint.example", "https://mint.example"),
            ("https://mint.example/", "https://mint.example"),
            ("HTTPS://mint.example:3338/cashu/", "https://mint.example:3338/cashu"),
            ("http://127.0.0.1:3338", "http://127.0.0.1:3338"),
            ("http://[::1]:3338", "http://[::1]:3338"),
            ("http://localhost:3338", "http://localhost:3338"),
        ] {
            assert_eq!(name(url).as_deref(), Ok(named), "{url}");
        }
        for url in [
            "",
            "mint.example",
            "http://mint.example",
            "http://127.0.0.1.example:3338",
            "ftp://mint.example",
            "https://",
            "https://user@mint.example",
            "https://mint.example/?a=b",
            "https://mint.example/#x",
            "https://mint.example/a b",
            "https://mint.example/\u{1b}[2J",
            "https://m\u{131}nt.example",
        ] {
            assert!(name(url).is_err(), "{url}");
        }
        assert!(name(&format!("https://{}.example", "a".repeat(NAME))).is_err());
    }

    #[test]
    fn what_a_mint_answers_is_a_refusal_only_where_it_says_so_and_plain_words_always() {
        use crate::http::testing::{json, service};
        let answers = vec![
            // Refused, as a mint refuses: nothing was done.
            json("400 Bad Request", "{\"detail\":\"Token already spent\\u001b[2J\",\"code\":11001}"),
            // Something went wrong inside it: that says nothing of what it did.
            json("400 Bad Request", "{\"detail\":\"Internal Error\",\"code\":50000}"),
            json("400 Bad Request", "{\"detail\":\"no code\"}"),
            json("500 Internal Server Error", "{\"detail\":\"down\",\"code\":11001}"),
            json("200 OK", "{\"signatures\":[]}"),
            b"HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:1/\r\ncontent-length: 0\r\n\r\n".to_vec(),
            // What is no answer to the question, in bytes of its choosing.
            json("200 OK", "{\"states\":[{\"Y\":\"02\",\"state\":\"\\u001b]52;c;x\\u0007\\u001b[2J\"}]}"),
        ];
        let (exit, served) = service(answers);
        let mint = Mint::at(&format!("http://{}", exit.at)).unwrap();
        let output = BlindedMessage::new(
            cashu::Amount::from(1),
            "00ad268c4d1f5826".parse().unwrap(),
            cashu::nuts::SecretKey::generate().public_key(),
        );
        let swap = SwapRequest::new(Vec::new(), vec![output]);
        let refused = mint.swap(&swap).unwrap_err();
        assert!(
            matches!(&refused, Not::Refused(why) if why.starts_with("Token already spent") && why.ends_with("(code 11001)"))
        );
        for _ in 0..5 {
            let unknown = mint.swap(&swap).unwrap_err();
            assert!(matches!(unknown, Not::Unknown(_)), "{unknown:?}");
        }
        let proof = Proof::new(
            cashu::Amount::from(1),
            "00ad268c4d1f5826".parse().unwrap(),
            cashu::secret::Secret::new("s"),
            cashu::nuts::SecretKey::generate().public_key(),
        );
        let odd = mint.spent(&[proof]).unwrap_err();
        assert!(odd.contains("no answer to that"), "{odd}");
        for said in [refused.said(), &odd] {
            assert!(!said.contains('\u{1b}') && !said.contains('\u{7}') && said.len() < 400, "{said:?}");
        }
        assert_eq!(served.join().unwrap().len(), 7);
    }
}
