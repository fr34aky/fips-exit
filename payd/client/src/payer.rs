//! A channel as its payer has it: what is kept of one, how it is locked
//! at the mint, and how what is left of it comes home.
//!
//! Everything follows from one key, made for the channel, and the
//! channel's parameters: what is locked, each end's share at any balance,
//! and the outputs of the payer's own that a swap pays into. So nothing is
//! lost with an answer: the mint is asked what it signed (NUT-09) and what
//! is spent (NUT-07), and the rest is computed again. What is kept is
//! written down before anything is sent; whoever has it has the ecash.
//!
//! Nothing here talks to the exit, or to a person: see [`crate::channel`].

use std::str::FromStr;

use cashu::dhke::{blind_message, construct_proofs};
use cashu::nuts::State as Spent;
use cashu::nuts::{
    BlindSignature, BlindedMessage, CurrencyUnit, Id, Keys, Proof, PublicKey, SecretKey, SwapRequest, Token,
};
use cashu::secret::Secret;
use cashu::{Amount, MintUrl};
use fips_exit_channel::{Channel, Keyset, Params, capacity_of, funding_for, sign_payout};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::mint::{Mint, Not, name};

/// The payer alone takes back what is locked this long after the expiry,
/// in seconds: a mint's clock may be a little behind this one.
pub const AFTER: u64 = 5;
/// The most outputs of the payer's own one swap pays into.
const OUTPUTS: usize = 64;
/// How many balances the mint is asked about at once, where it is not
/// known at which a channel was closed.
const BALANCES: usize = 8;

/// Where a channel is, as its payer knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Written down, and the swap that locks it sent or about to be: the
    /// mint knows whether it is locked.
    Locking,
    /// Locked at the mint. The exit has not taken it, or has not said so.
    Locked,
    /// The exit took it.
    Open,
}

impl State {
    fn word(self) -> &'static str {
        match self {
            State::Locking => "locking",
            State::Locked => "locked",
            State::Open => "open",
        }
    }
}

/// What is kept of a channel.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// The payer's key, made for this channel and used for nothing else.
    pub key: SecretKey,
    pub params: Params,
    /// The keyset the channel is of, as the mint said it when it was made.
    pub keyset: Keyset,
    /// The token that was brought for it.
    pub token: String,
    /// What the token is worth beyond what is locked and the mint's fee:
    /// the swap that locks gives it back.
    pub over: u64,
    /// The proofs of what is locked; and of what came back at once.
    pub funding: Vec<Proof>,
    pub change: Vec<Proof>,
    pub state: State,
    /// The most that was ever signed over to the exit, and every balance
    /// that was: the exit closes the channel at one of them.
    pub balance: u64,
    pub signed: Vec<u64>,
    /// The key of the package what it pays is added to, where it was
    /// opened for one: the exit is told with every offer, since it fixes
    /// that when it takes the channel.
    pub add: Option<String>,
    /// Locked by the exit, which swaps the token at the mint for the
    /// channel's funding and this node's change (`fund`), and not by this
    /// node: no mint is asked to lock it.
    pub by_exit: bool,
    /// The exit locked it, and its answer did not carry the change: the
    /// mint is asked for it (NUT-09), as soon as it can be.
    pub change_due: bool,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn keyset_written(keyset: &Keyset) -> Value {
    let keys: serde_json::Map<String, Value> =
        keyset.keys.iter().map(|(amount, key)| (amount.to_string(), json!(key.to_hex()))).collect();
    json!({ "id": keyset.id.to_string(), "unit": keyset.unit, "fee_ppk": keyset.fee_ppk, "keys": keys })
}

fn keyset_read(of: &Value) -> Option<Keyset> {
    let mut keys = std::collections::BTreeMap::new();
    for (amount, key) in of["keys"].as_object()? {
        keys.insert(amount.parse::<u64>().ok()?, PublicKey::from_hex(key.as_str()?).ok()?);
    }
    Some(Keyset {
        id: Id::from_str(of["id"].as_str()?).ok()?,
        unit: of["unit"].as_str()?.to_string(),
        fee_ppk: of["fee_ppk"].as_u64()?,
        keys,
    })
}

impl Record {
    /// As it is kept: JSON, with the channel's name for whoever reads it.
    pub fn written(&self) -> Value {
        json!({
            "channel": self.id(),
            "state": self.state.word(),
            "key": self.key.to_secret_hex(),
            "params": self.params.to_json(),
            "keyset": keyset_written(&self.keyset),
            "token": self.token,
            "over": self.over,
            "funding": self.funding,
            "change": self.change,
            "balance": self.balance,
            "signed": self.signed,
            "add": self.add,
            "by_exit": self.by_exit,
            "change_due": self.change_due,
        })
    }

    /// What was kept, read again. It is this program's own, in a file that
    /// is its owner's: still, a record that is not whole is not taken for
    /// one.
    pub fn read(of: &Value) -> Result<Record, String> {
        let odd = |what: &str| format!("its {what} cannot be read");
        let state = match of["state"].as_str() {
            Some("locking") => State::Locking,
            Some("locked") => State::Locked,
            Some("open") => State::Open,
            _ => return Err(odd("state")),
        };
        let record = Record {
            key: of["key"].as_str().and_then(|key| SecretKey::from_hex(key).ok()).ok_or_else(|| odd("key"))?,
            params: Params::from_json(&of["params"]).map_err(|e| format!("its parameters: {e}"))?,
            keyset: keyset_read(&of["keyset"]).ok_or_else(|| odd("keyset"))?,
            token: of["token"].as_str().ok_or_else(|| odd("token"))?.to_string(),
            over: of["over"].as_u64().ok_or_else(|| odd("change"))?,
            funding: serde_json::from_value(of["funding"].clone()).map_err(|_| odd("proofs"))?,
            change: serde_json::from_value(of["change"].clone()).map_err(|_| odd("proofs"))?,
            state,
            balance: of["balance"].as_u64().ok_or_else(|| odd("balance"))?,
            signed: serde_json::from_value(of["signed"].clone()).map_err(|_| odd("balances"))?,
            add: match &of["add"] {
                Value::Null => None,
                Value::String(key) => Some(key.clone()),
                _ => return Err(odd("package's key")),
            },
            by_exit: of["by_exit"].as_bool().unwrap_or(false),
            change_due: of["change_due"].as_bool().unwrap_or(false),
        };
        let channel = record.channel()?;
        if of["channel"].as_str() != Some(channel.id()) {
            return Err("it is not the channel of its name".into());
        }
        if record.state != State::Locking && record.funding.is_empty() {
            return Err(odd("proofs"));
        }
        Ok(record)
    }

    /// The channel, as both ends compute it.
    pub fn channel(&self) -> Result<Channel, String> {
        Channel::between(self.params.clone(), self.keyset.clone(), &self.key).map_err(|e| e.to_string())
    }

    pub fn id(&self) -> String {
        self.channel().map(|channel| channel.id().to_string()).unwrap_or_default()
    }

    /// The signature that makes `balance` of the channel the exit's.
    pub fn sign(&self, balance: u64) -> Result<String, String> {
        self.channel()?.sign(&self.funding, balance, &self.key).map_err(|e| e.to_string())
    }

    /// Outputs of the payer's own, worth `amount` in `keyset`'s amounts,
    /// that follow from the channel's key and `label`: the same whenever
    /// they are made, so that the mint can be asked for its signatures on
    /// them.
    fn outputs(&self, label: &str, keyset: &Keyset, amount: u64) -> Result<Outputs, String> {
        let id = self.id();
        let derived = |what: &str, at: usize| -> [u8; 32] {
            let mut hash = Sha256::new();
            hash.update(b"fips-exit-pay channel output v1\0");
            hash.update(self.key.as_secret_bytes());
            hash.update(format!("{id}\0{label}\0{what}\0{at}").as_bytes());
            hash.finalize().into()
        };
        let mut outputs = Outputs::default();
        let mut left = amount;
        for of in keyset.keys.keys().rev().copied().filter(|of| *of != 0) {
            while left >= of {
                let at = outputs.messages.len();
                if at >= OUTPUTS {
                    return Err(format!("the mint's keyset makes up {amount} only of more than {OUTPUTS} outputs"));
                }
                let secret = Secret::new(hex(&derived("secret", at)));
                let blinding = SecretKey::from_slice(&derived("blinding", at)).map_err(|e| e.to_string())?;
                let (blinded, blinding) =
                    blind_message(secret.as_bytes(), Some(blinding)).map_err(|e| e.to_string())?;
                outputs.messages.push(BlindedMessage::new(Amount::from(of), keyset.id, blinded));
                outputs.secrets.push(secret);
                outputs.blindings.push(blinding);
                left -= of;
            }
        }
        match left {
            0 => Ok(outputs),
            _ => Err(format!("the mint's keyset cannot make up {amount}")),
        }
    }
}

/// Outputs of the payer's own, and what makes proofs of the mint's
/// signatures on them.
#[derive(Default)]
struct Outputs {
    messages: Vec<BlindedMessage>,
    secrets: Vec<Secret>,
    blindings: Vec<SecretKey>,
}

impl Outputs {
    /// The proofs of `signatures` on these, by the keys of `keyset`, each
    /// proven to be of the key of its amount (DLEQ, NUT-12): signatures
    /// that come from the exit and not from the mint.
    fn proofs_by(&self, keyset: &Keyset, signatures: &[BlindSignature]) -> Result<Vec<Proof>, String> {
        if signatures.len() != self.messages.len() {
            return Err("more or fewer signatures than outputs".into());
        }
        for (signature, message) in signatures.iter().zip(&self.messages) {
            if signature.amount != message.amount || signature.keyset_id != message.keyset_id {
                return Err("a signature of another amount or keyset than its output".into());
            }
            let key = keyset.keys.get(&signature.amount.to_u64()).ok_or("a signature of an amount with no key")?;
            if signature.dleq.is_none() || signature.verify_dleq(*key, message.blinded_secret).is_err() {
                return Err("a signature is not proven to be of the mint's key (NUT-12)".into());
            }
        }
        let keys = Keys::new(keyset.keys.iter().map(|(amount, key)| (Amount::from(*amount), *key)).collect());
        construct_proofs(signatures.to_vec(), self.blindings.clone(), self.secrets.clone(), &keys)
            .map(|proofs| proofs.into_iter().map(|proof| Proof { dleq: None, ..proof }).collect())
            .map_err(|e| e.to_string())
    }

    /// The proofs of the mint's `signatures` on these, in their order. A
    /// signature is unblinded with the keys of the keyset it names.
    fn proofs(&self, mint: &Mint, signatures: &[BlindSignature]) -> Result<Vec<Proof>, String> {
        if signatures.len() != self.messages.len() {
            return Err("the mint signed more or fewer outputs than it was asked".into());
        }
        let mut proofs = Vec::new();
        for (at, signature) in signatures.iter().enumerate() {
            if signature.amount != self.messages[at].amount {
                return Err("the mint signed another amount than it was asked".into());
            }
            let keyset = mint.keyset(signature.keyset_id)?;
            let keys = Keys::new(keyset.keys.iter().map(|(amount, key)| (Amount::from(*amount), *key)).collect());
            let made = construct_proofs(
                vec![signature.clone()],
                vec![self.blindings[at].clone()],
                vec![self.secrets[at].clone()],
                &keys,
            );
            proofs.extend(made.map_err(|e| e.to_string())?);
        }
        Ok(proofs)
    }
}

fn worth(proofs: &[Proof]) -> u64 {
    proofs.iter().map(|proof| proof.amount.to_u64()).fold(0, u64::saturating_add)
}

/// The proofs in the token `text`, which is of `mint`: as they are sent to
/// it, with nothing on them it does not read.
fn token_proofs(mint: &Mint, text: &str) -> Result<Vec<Proof>, String> {
    let token = Token::from_str(text).map_err(|_| "what was given is no Cashu token this program reads")?;
    let of = token.mint_url().map_err(|_| "the token names no one mint")?.to_string();
    if name(&of).ok().as_deref() != Some(mint.url.as_str()) {
        return Err("the token is of another mint".into());
    }
    if token.unit() != Some(CurrencyUnit::Sat) {
        return Err("the token is not in sat".into());
    }
    let proofs = token.proofs(&mint.keysets()?).map_err(|_| "the token is of keysets the mint does not list")?;
    if proofs.is_empty() {
        return Err("the token is empty".into());
    }
    Ok(proofs.into_iter().map(|proof| Proof { dleq: None, ..proof }).collect())
}

/// The mint the token `text` is of, as a channel names a mint.
pub fn mint_of(text: &str) -> Result<String, String> {
    let token = Token::from_str(text).map_err(|_| "what was given is no Cashu token this program reads")?;
    name(&token.mint_url().map_err(|_| "the token names no one mint")?.to_string())
}

/// What a channel is to be.
pub struct Wanted {
    /// The exit's key for channels.
    pub receiver: PublicKey,
    /// The most it may pay, in sat.
    pub most: u64,
    pub now: u64,
    pub expiry: u64,
}

/// A channel of the token `text` at `mint`, as large as the token makes
/// it: with a key of its own, and nothing sent to anyone yet.
pub fn plan(mint: &Mint, text: &str, wanted: &Wanted) -> Result<Record, String> {
    let inputs = token_proofs(mint, text)?;
    let brought = worth(&inputs);
    let fee = mint.fee(&inputs)?;
    let keyset = mint.active()?;
    planned(&mint.url, keyset, text, brought, fee, wanted)
}

/// A channel of the token `text`, locked by the exit (`fund`), in the
/// keyset `keyset` that the token's mint signs with as the exit passed it
/// on (checked to be of its id): nothing is asked of the mint. The
/// token's proofs are to be of that keyset, whose fee is the one known.
pub fn plan_by_exit(keyset: &cashu::nuts::KeySet, text: &str, wanted: &Wanted) -> Result<Record, String> {
    let token = Token::from_str(text).map_err(|_| "what was given is no Cashu token this program reads")?;
    let mint = name(&token.mint_url().map_err(|_| "the token names no one mint")?.to_string())?;
    if token.unit().unwrap_or_default() != CurrencyUnit::Sat {
        return Err("the token is not in sat".into());
    }
    let info = cashu::nuts::KeySetInfo {
        id: keyset.id,
        unit: CurrencyUnit::Sat,
        active: true,
        input_fee_ppk: keyset.input_fee_ppk,
        final_expiry: keyset.final_expiry,
    };
    let inputs = token.proofs(&[info]).map_err(|_| "the token is of an older keyset of its mint")?;
    if inputs.is_empty() || inputs.iter().any(|proof| proof.keyset_id != keyset.id) {
        return Err("the token is of an older keyset of its mint".into());
    }
    let brought = worth(&inputs);
    let fee = fips_exit_proto::change::fee(inputs.iter().map(|_| keyset.input_fee_ppk));
    let keys = keyset.keys.iter().map(|(amount, key)| (amount.to_u64(), *key)).collect();
    let ours = Keyset { id: keyset.id, unit: "sat".into(), fee_ppk: keyset.input_fee_ppk, keys };
    let mut record = planned(&mint, ours, text, brought, fee, wanted)?;
    // The exit gives change for a token worth this much at the most.
    if fips_exit_proto::change::due(brought, fee, record.params.funding).is_err() {
        return Err(format!(
            "the exit locks a channel of a token worth at most {} times what it locks",
            fips_exit_proto::change::MOST_TIMES_THE_PRICE
        ));
    }
    record.by_exit = true;
    Ok(record)
}

/// A channel of the token `text` at the mint `mint`, in `keyset`: the
/// token is worth `brought`, and spending it costs `fee`.
fn planned(mint: &str, keyset: Keyset, text: &str, brought: u64, fee: u64, wanted: &Wanted) -> Result<Record, String> {
    let too_little = || {
        format!(
            "the token is worth too little for a channel: {brought} sat, before the mint's fees (at {fee} sat for it)"
        )
    };
    let there = brought.checked_sub(fee).filter(|there| *there > 0).ok_or_else(too_little)?;
    let mut capacity = capacity_of(&keyset, 0, there).map_err(|e| e.to_string())?.min(wanted.most);
    // The least that covers it: and a little less capacity, where that
    // least is more than there is.
    let mut funding = None;
    for _ in 0..OUTPUTS {
        if capacity == 0 {
            break;
        }
        match funding_for(&keyset, 0, capacity) {
            Ok(least) if least <= there => {
                funding = Some(least);
                break;
            }
            _ => capacity -= 1,
        }
    }
    let funding = funding.ok_or_else(too_little)?;
    let key = SecretKey::generate();
    let record = Record {
        params: Params {
            mint: mint.to_string(),
            unit: "sat".into(),
            capacity,
            funding,
            keyset: keyset.id,
            fee_ppk: keyset.fee_ppk,
            largest: 0,
            sender: key.public_key(),
            receiver: wanted.receiver,
            setup: wanted.now,
            expiry: wanted.expiry,
        },
        key,
        keyset,
        token: text.to_string(),
        over: there - funding,
        funding: Vec::new(),
        change: Vec::new(),
        state: State::Locking,
        balance: 0,
        signed: vec![0],
        add: None,
        by_exit: false,
        change_due: false,
    };
    // Refused here, where it would be refused by the exit: before
    // anything is locked.
    record.channel()?;
    record.outputs("change", &record.keyset, record.over)?;
    Ok(record)
}

/// Lock `record` at the mint, with the token it was made of: one swap,
/// which gives back what the token is worth beyond. Sent again after an
/// answer that was lost, the mint is first asked whether it signed.
///
/// [`NotLocked::Refused`] is the mint's refusal of the swap, now: whether
/// an earlier one locked the channel is for whoever sent it to know.
pub fn lock(mint: &Mint, record: &mut Record) -> Result<(), NotLocked> {
    if record.state != State::Locking {
        return Ok(());
    }
    let before = |why: String| NotLocked::NotSent(why);
    let after = |why: String| NotLocked::Unknown(why);
    let channel = record.channel().map_err(before)?;
    let mut asked = channel.funding_messages().map_err(|e| before(e.to_string()))?;
    let locked = asked.len();
    let change = record.outputs("change", &record.keyset, record.over).map_err(before)?;
    asked.extend(change.messages.iter().cloned());
    let signatures = match mint.signed_all(&asked).map_err(before)? {
        Some(signatures) => signatures,
        None => {
            let inputs = token_proofs(mint, &record.token).map_err(before)?;
            mint.swap(&SwapRequest::new(inputs, asked)).map_err(|not| match not {
                Not::Refused(why) => NotLocked::Refused(why),
                Not::Unknown(why) => NotLocked::Unknown(why),
            })?
        }
    };
    let funding = channel.funded(&signatures[..locked]).map_err(|e| after(format!("what the mint signed: {e}")))?;
    // What the exit will ask of it, asked here first.
    channel.check_funding(&funding).map_err(|e| after(format!("what the mint signed: {e}")))?;
    record.change = change.proofs(mint, &signatures[locked..]).map_err(after)?;
    record.funding = funding;
    record.state = State::Locked;
    Ok(())
}

/// What asks the exit to lock `record` (`fund`): its parameters, the
/// token, and the outputs of its change. Sent again, it is the same.
pub fn fund_asked(record: &Record) -> Result<Value, String> {
    let change = record.outputs("change", &record.keyset, record.over)?;
    let mut asked = json!({
        "params": record.params.to_json(),
        "fund": { "token": record.token, "change": { "outputs": change.messages } },
    });
    if let Some(key) = &record.add {
        asked["key"] = json!(key);
    }
    Ok(asked)
}

/// What the exit says it locked, in its view of the channel: the proofs
/// of what is locked, each checked to be the channel's and signed by the
/// mint's key (DLEQ, NUT-12); and the mint's signatures on the change,
/// checked the same way and unblinded. `record` is then locked.
pub fn funded(record: &mut Record, view: &Value) -> Result<(), String> {
    let channel = record.channel()?;
    let funding: Vec<Proof> = serde_json::from_value(view["funding"].clone())
        .map_err(|_| "the exit's answer carries no proofs of what is locked")?;
    channel.check_funding(&funding).map_err(|e| format!("what the exit says is locked: {e}"))?;
    let change = record.outputs("change", &record.keyset, record.over)?;
    // The exit gives the change for a while only: what is locked is taken
    // without it, and the change is asked of the mint.
    let given = !view["change"]["signatures"].is_null();
    record.change_due = !change.messages.is_empty() && !given;
    let proofs = match change.messages.is_empty() || !given {
        true => Vec::new(),
        false => {
            let given = &view["change"];
            let theirs: Vec<BlindedMessage> = serde_json::from_value(given["outputs"].clone())
                .map_err(|_| "the exit's answer names no outputs of the change")?;
            if theirs != change.messages {
                return Err("the exit gave change for other outputs than this channel's".into());
            }
            let signatures: Vec<BlindSignature> = serde_json::from_value(given["signatures"].clone())
                .map_err(|_| "the exit's answer carries no signatures of the change")?;
            change.proofs_by(&record.keyset, &signatures)?
        }
    };
    record.funding = funding;
    record.change = proofs;
    record.state = State::Locked;
    Ok(())
}

/// The change of a channel the exit locked without giving it, asked of
/// the mint (NUT-09): in `record`, where the mint signed it.
pub fn change_found(mint: &Mint, record: &mut Record) -> Result<(), String> {
    if !record.change_due {
        return Ok(());
    }
    let change = record.outputs("change", &record.keyset, record.over)?;
    if let Some(signatures) = mint.signed_all(&change.messages)? {
        record.change = change.proofs(mint, &signatures)?;
        record.change_due = false;
    }
    Ok(())
}

/// Why a channel is not locked by this call.
#[derive(Debug, Clone, PartialEq)]
pub enum NotLocked {
    /// The swap was not sent: something before it failed. Nothing new is
    /// at the mint.
    NotSent(String),
    /// The mint answered the swap, and refused it.
    Refused(String),
    /// The swap was sent, and what became of it is not known.
    Unknown(String),
}

/// Is the token `record` was made of still whole at the mint: none of it
/// spent, or in a swap that is under way?
pub fn token_whole(mint: &Mint, record: &Record) -> Result<bool, String> {
    Ok(!mint.spent(&token_proofs(mint, &record.token)?)?.contains(&true))
}

/// How what is left of a channel came home.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// The exit closed it, at this balance.
    Closed(u64),
    /// It expired, and the payer took back all of it.
    Expired,
}

/// What became of a channel that was to come home.
#[derive(Debug, PartialEq)]
pub enum Back {
    /// It is over: these proofs are the payer's, like any other ecash.
    Home(Vec<Proof>, How),
    /// Locked still: the exit has not closed it, and it has not expired.
    Locked,
    /// Nothing is locked, by what the mint says now: it signed nothing of
    /// the channel, and the token is whole. A swap that was sent and has
    /// not reached the mint yet could still lock it: the channel's key is
    /// not to be thrown away for this.
    Untouched,
    /// A swap of the channel's is under way at the mint: the same again,
    /// in a moment, says more.
    UnderWay,
}

/// What the exit says the mint signed when it closed the channel: the
/// balance, and the signatures on the closing swap's outputs.
pub type Said = (u64, Vec<BlindSignature>);

/// Bring home what is the payer's of `record`: its share where the exit
/// closed the channel, all of it once it has expired, and what the swap
/// that locked gave back. `said` is the exit's word on how it was closed,
/// which is checked like anything else it says.
///
/// `record` is what is known of the channel afterwards: where it says
/// more than before, it is to be kept.
pub fn back(mint: &Mint, record: &mut Record, said: Option<&Said>, now: u64) -> Result<Back, String> {
    let wrong = |e: fips_exit_channel::Wrong| e.to_string();
    let channel = record.channel()?;
    if record.state == State::Locking {
        let mut asked = channel.funding_messages().map_err(wrong)?;
        let locked = asked.len();
        let change = record.outputs("change", &record.keyset, record.over)?;
        asked.extend(change.messages.iter().cloned());
        match mint.signed_all(&asked)? {
            Some(signatures) => {
                record.funding = channel.funded(&signatures[..locked]).map_err(wrong)?;
                record.change = change.proofs(mint, &signatures[locked..])?;
                record.state = State::Locked;
            }
            None => {
                let token = mint.states(&token_proofs(mint, &record.token)?)?;
                if token.contains(&Spent::Pending) {
                    return Ok(Back::UnderWay);
                }
                if token.iter().all(|state| *state == Spent::Unspent) {
                    return Ok(Back::Untouched);
                }
                return Err("the token is spent at the mint, and the mint says it signed nothing of this channel: \
                            nothing of it is found"
                    .into());
            }
        }
    }
    change_found(mint, record)?;
    let funding = record.funding.clone();
    let locked = mint.states(&funding)?;
    if locked.contains(&Spent::Pending) {
        return Ok(Back::UnderWay);
    }
    let spent = locked.iter().any(|state| *state != Spent::Unspent);
    let own = mint.active()?;
    // Everything back, to the payer alone: what is locked, less the fee
    // of spending it.
    let all = worth(&funding).saturating_sub(mint.fee(&funding)?);
    let returned = record.outputs("back", &own, all)?;
    let with_change = |mut home: Vec<Proof>, record: &Record| {
        home.extend(record.change.iter().cloned());
        home
    };
    if !spent {
        if now <= record.params.expiry + AFTER {
            return Ok(Back::Locked);
        }
        if all == 0 {
            return Ok(Back::Home(with_change(Vec::new(), record), How::Expired));
        }
        let request = channel.refund(&funding, returned.messages.clone(), &record.key).map_err(wrong)?;
        let signatures = mint.swap(&request).map_err(|not| match not {
            Not::Refused(why) => format!(
                "the mint does not give back what is locked ({why}): its clock may be behind this one. Try again in a \
                 minute"
            ),
            Not::Unknown(why) => format!("{why}: the same again finds what became of it"),
        })?;
        return Ok(Back::Home(with_change(returned.proofs(mint, &signatures)?, record), How::Expired));
    }
    // Spent. By this program, after the expiry, with an answer that was
    // lost?
    if let Some(signatures) = mint.signed_all(&returned.messages)?
        && all > 0
    {
        return Ok(Back::Home(with_change(returned.proofs(mint, &signatures)?, record), How::Expired));
    }
    // By the exit, then: at a balance that was signed. What it says the
    // mint signed is taken where it proves itself; else the mint is asked,
    // about the balance the exit names and then about every other.
    let mut closed = None;
    if let Some((balance, signatures)) = said
        && let Some(first) = signatures.first()
        && let Ok(keys) = mint.keyset(first.keyset_id)
        && let Ok(shares) = channel.closed(*balance, signatures, &keys)
    {
        closed = Some((*balance, shares));
    }
    if closed.is_none() {
        let mut balances: Vec<u64> = said.iter().map(|(balance, _)| *balance).collect();
        balances.extend(record.signed.iter().rev().copied());
        balances.push(record.balance);
        balances.retain(|balance| *balance <= record.params.capacity);
        let mut seen = std::collections::HashSet::new();
        balances.retain(|balance| seen.insert(*balance));
        'asked: for some in balances.chunks(BALANCES) {
            let mut asked = Vec::new();
            let mut places = Vec::new();
            for balance in some {
                let commitment = channel.commitment(*balance).map_err(wrong)?;
                let from = asked.len();
                asked.extend(commitment.ordered().into_iter().map(|(_, output)| {
                    BlindedMessage::new(Amount::from(output.amount), record.keyset.id, output.blinded)
                }));
                places.push((*balance, from..asked.len()));
            }
            let signed = mint.signed(&asked)?;
            for (balance, place) in places {
                let Some(signatures) = signed[place].iter().cloned().collect::<Option<Vec<BlindSignature>>>() else {
                    continue;
                };
                let Some(first) = signatures.first() else { continue };
                let keys = mint.keyset(first.keyset_id)?;
                closed = Some((balance, channel.closed(balance, &signatures, &keys).map_err(wrong)?));
                break 'asked;
            }
        }
    }
    let Some((balance, shares)) = closed else {
        return Err(
            "what was locked is spent at the mint, and neither as this program takes it back nor at a balance \
                    it ever signed: nothing of it is found"
                .into(),
        );
    };
    // The payer's share is locked to its key: swapped for ecash like any
    // other, less the fee of that.
    let share = shares.sender;
    let after = worth(&share).saturating_sub(mint.fee(&share)?);
    if share.is_empty() || after == 0 {
        return Ok(Back::Home(with_change(Vec::new(), record), How::Closed(balance)));
    }
    // Named by what the share is of, not by the balance: two balances can
    // divide a channel alike, and are then the same closing.
    let home = record.outputs(&format!("home/{}", worth(&share)), &own, after)?;
    let signatures = match mint.signed_all(&home.messages)? {
        Some(signatures) => signatures,
        None => {
            let inputs = sign_payout(&record.key, &share).map_err(wrong)?;
            mint.swap(&SwapRequest::new(inputs, home.messages.clone())).map_err(|not| match not {
                Not::Refused(why) => format!("the mint does not take the payer's share of the closed channel: {why}"),
                Not::Unknown(why) => format!("{why}: the same again finds what became of it"),
            })?
        }
    };
    Ok(Back::Home(with_change(home.proofs(mint, &signatures)?, record), How::Closed(balance)))
}

/// `proofs`, which are of the mint of `record`, as a token: what any
/// wallet takes.
pub fn token_of(record: &Record, proofs: Vec<Proof>) -> Result<String, String> {
    let mint = MintUrl::from_str(&record.params.mint).map_err(|e| e.to_string())?;
    Ok(Token::new(mint, proofs, None, CurrencyUnit::Sat).to_string())
}

/// What `proofs` are worth, in sat.
pub fn worth_of(proofs: &[Proof]) -> u64 {
    worth(proofs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cashu::nuts::Id;

    /// A mint of the tests' own, taking `fee_ppk` for an input, and a
    /// token of `sat` of it.
    async fn mint_and_token(fee_ppk: u64, sat: u64) -> (String, String) {
        let url = fips_exit_test_mint::start("127.0.0.1:0".parse().unwrap(), fee_ppk).await.unwrap();
        let token = fips_exit_test_mint::new_token(&url, sat, false).await.unwrap();
        (url, token)
    }

    fn now() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
    }

    fn wanted(payee: &SecretKey, most: u64, life: u64) -> Wanted {
        Wanted { receiver: payee.public_key(), most, now: now(), expiry: now() + life }
    }

    /// What `proofs` are worth to whoever spends them: a swap of all of
    /// them into outputs of anyone's is taken by the mint.
    fn spendable(mint: &Mint, record: &Record, proofs: &[Proof]) -> u64 {
        let after = worth(proofs) - mint.fee(proofs).unwrap();
        let fresh = record.outputs("spent-in-a-test", &mint.active().unwrap(), after).unwrap();
        mint.swap(&SwapRequest::new(proofs.to_vec(), fresh.messages)).unwrap();
        after
    }

    /// The payee closes the channel of `record` at `balance`, as an exit
    /// does: with the payer's signature and its own.
    fn closes(mint: &Mint, record: &Record, payee: &SecretKey, balance: u64, signed_by: Id) -> Vec<BlindSignature> {
        let theirs = Channel::between(record.params.clone(), record.keyset.clone(), payee).unwrap();
        theirs.check_funding(&record.funding).unwrap();
        let signature = record.sign(balance).unwrap();
        let request = theirs.close(&record.funding, balance, &signature, payee, signed_by).unwrap();
        mint.swap(&request).unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_channel_that_expires_comes_back_whole_and_one_never_locked_is_untouched() {
        let (url, token) = mint_and_token(0, 100).await;
        tokio::task::spawn_blocking(move || {
            let mint = Mint::at(&url).unwrap();
            let payee = SecretKey::generate();
            // Planned, and never sent: the token is as it was.
            let mut never = plan(&mint, &token, &wanted(&payee, 60, 3600)).unwrap();
            assert_eq!((never.params.capacity, never.params.funding, never.over), (60, 60, 40));
            assert_eq!(back(&mint, &mut never, None, now()), Ok(Back::Untouched));
            assert!(token_whole(&mint, &never).unwrap());

            // Locked, for a few seconds: not to be had before they are over.
            let mut record = plan(&mint, &token, &wanted(&payee, 60, 4)).unwrap();
            assert_eq!(Record::read(&record.written()).unwrap(), record, "as it is kept, it is read again");
            lock(&mint, &mut record).unwrap();
            assert_eq!((record.state, worth(&record.funding), worth(&record.change)), (State::Locked, 60, 40));
            assert!(!token_whole(&mint, &record).unwrap());
            assert_eq!(Record::read(&record.written()).unwrap(), record);
            assert_eq!(back(&mint, &mut record, None, now()), Ok(Back::Locked));
            // The mint says so too, to one who does not wait.
            let later = record.params.expiry + AFTER + 1;
            let early = back(&mint, &mut record, None, later).unwrap_err();
            assert!(early.contains("does not give back what is locked") && early.contains("Try again"), "{early}");
            // The one that was never sent finds nothing of itself, and the
            // token spent: it cannot say more.
            let gone = back(&mint, &mut never, None, now()).unwrap_err();
            assert!(gone.contains("the mint says it signed nothing of this channel"), "{gone}");

            std::thread::sleep(std::time::Duration::from_secs(AFTER + 5));
            let Back::Home(home, how) = back(&mint, &mut record, None, now()).unwrap() else { panic!("not home") };
            assert_eq!((how, worth(&home)), (How::Expired, 100));
            // Asked again, as after an answer that was lost: the same
            // proofs, found at the mint.
            let Back::Home(again, how) = back(&mint, &mut record, None, now()).unwrap() else { panic!("not home") };
            assert_eq!((how, &again), (How::Expired, &home));
            assert_eq!(spendable(&mint, &record, &home), 100);
            let token = token_of(&record, again).unwrap();
            assert_eq!(mint_of(&token).unwrap(), mint.url);
        })
        .await
        .unwrap();
    }

    /// The exit's view of a channel it locked from `record`'s request, as
    /// the exit makes it: the token swapped at the mint for the funding and
    /// the change. `lost`: its answer never came, and is not made.
    pub(crate) fn exit_funds(mint: &Mint, record: &Record, payee: &SecretKey) -> Value {
        let asked = fund_asked(record).unwrap();
        let theirs = Channel::between(record.params.clone(), record.keyset.clone(), payee).unwrap();
        let mut outputs = theirs.funding_messages().unwrap();
        let locked = outputs.len();
        let change: Vec<BlindedMessage> = serde_json::from_value(asked["fund"]["change"]["outputs"].clone()).unwrap();
        outputs.extend(change.iter().cloned());
        let inputs = token_proofs(mint, asked["fund"]["token"].as_str().unwrap()).unwrap();
        let signatures = mint.swap(&SwapRequest::new(inputs, outputs)).unwrap();
        let funding = theirs.funded(&signatures[..locked]).unwrap();
        json!({ "state": "open", "balance": 0, "funding": funding,
                "change": { "outputs": change, "signatures": &signatures[locked..] } })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_channel_the_exit_locks_is_the_same_channel_and_its_change_comes_home() {
        for fee_ppk in [0, 100] {
            let (url, token) = mint_and_token(fee_ppk, 400).await;
            tokio::task::spawn_blocking(move || {
                let mint = Mint::at(&url).unwrap();
                let payee = SecretKey::generate();
                let active = mint.active().unwrap();
                let info = mint.keysets().unwrap().into_iter().find(|info| info.id == active.id).unwrap();
                let keyset = cashu::nuts::KeySet {
                    id: active.id,
                    unit: CurrencyUnit::Sat,
                    active: Some(true),
                    keys: Keys::new(active.keys.iter().map(|(amount, key)| (Amount::from(*amount), *key)).collect()),
                    input_fee_ppk: info.input_fee_ppk,
                    final_expiry: info.final_expiry,
                };
                let mut record = plan_by_exit(&keyset, &token, &wanted(&payee, 200, 3600)).unwrap();
                // The same channel the mint would be asked to lock.
                let at_mint = plan(&mint, &token, &wanted(&payee, 200, 3600)).unwrap();
                assert_eq!(
                    (record.params.capacity, record.params.funding, record.over),
                    (at_mint.params.capacity, at_mint.params.funding, at_mint.over)
                );
                assert!(record.by_exit && Record::read(&record.written()).unwrap().by_exit);
                let view = exit_funds(&mint, &record, &payee);
                // Signatures not proven, or a lock that is not the channel's, are not taken.
                let mut bare = view.clone();
                for signature in bare["change"]["signatures"].as_array_mut().unwrap() {
                    signature.as_object_mut().unwrap().remove("dleq");
                }
                assert!(funded(&mut record.clone(), &bare).is_err());
                let mut short = view.clone();
                short["funding"].as_array_mut().unwrap().pop();
                assert!(funded(&mut record.clone(), &short).is_err());
                funded(&mut record, &view).unwrap();
                assert_eq!(record.state, State::Locked);
                assert_eq!((worth(&record.funding), worth(&record.change)), (record.params.funding, record.over));
                // The change is any wallet's, and the channel closes as any.
                assert_eq!(
                    spendable(&mint, &record, &record.change.clone()),
                    record.over - mint.fee(&record.change).unwrap()
                );
                let signatures = closes(&mint, &record, &payee, 50, record.keyset.id);
                record.state = State::Open;
                let Back::Home(home, how) = back(&mint, &mut record, Some(&(50, signatures)), now()).unwrap() else {
                    panic!("not home")
                };
                assert_eq!(how, How::Closed(50));
                assert!(worth(&home) > 0);
            })
            .await
            .unwrap();
        }
    }

    /// An answer whose change the exit no longer gives: what is locked is
    /// taken, and the change is asked of the mint.
    #[tokio::test(flavor = "multi_thread")]
    async fn change_the_exit_no_longer_gives_is_found_at_the_mint() {
        let (url, token) = mint_and_token(0, 400).await;
        tokio::task::spawn_blocking(move || {
            let mint = Mint::at(&url).unwrap();
            let payee = SecretKey::generate();
            let mut record = plan(&mint, &token, &wanted(&payee, 200, 3600)).unwrap();
            record.by_exit = true;
            let mut view = exit_funds(&mint, &record, &payee);
            view.as_object_mut().unwrap().remove("change");
            funded(&mut record, &view).unwrap();
            assert!(record.change_due && record.change.is_empty());
            assert!(Record::read(&record.written()).unwrap().change_due);
            change_found(&mint, &mut record).unwrap();
            assert!(!record.change_due);
            assert_eq!(worth(&record.change), record.over);
        })
        .await
        .unwrap();
    }

    /// An answer of the exit's that was lost: what it locked is found at the
    /// mint, as for a channel this node locked.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_channel_the_exit_locked_without_a_word_is_found_at_the_mint() {
        let (url, token) = mint_and_token(0, 400).await;
        tokio::task::spawn_blocking(move || {
            let mint = Mint::at(&url).unwrap();
            let payee = SecretKey::generate();
            let mut record = plan(&mint, &token, &wanted(&payee, 200, 3600)).unwrap();
            record.by_exit = true;
            let _ = exit_funds(&mint, &record, &payee);
            assert!(!token_whole(&mint, &record).unwrap());
            assert_eq!(back(&mint, &mut record, None, now()), Ok(Back::Locked));
            assert_eq!((record.state, worth(&record.change)), (State::Locked, record.over));
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_payers_share_is_found_at_whatever_balance_the_channel_was_closed() {
        let (url, token) = mint_and_token(400, 400).await;
        tokio::task::spawn_blocking(move || {
            let mint = Mint::at(&url).unwrap();
            let payee = SecretKey::generate();
            let mut record = plan(&mint, &token, &wanted(&payee, 200, 3600)).unwrap();
            let (capacity, funding, over) = (record.params.capacity, record.params.funding, record.over);
            assert!(capacity == 200 && funding > 200 && funding < 212, "{funding}");
            // The token's own fee is the mint's, and nothing else is.
            let fee = mint.fee(&token_proofs(&mint, &token).unwrap()).unwrap();
            assert_eq!(funding + over + fee, 400);
            // The swap is sent, and what is kept does not know: it finds
            // what the mint signed.
            let mut sent = record.clone();
            lock(&mint, &mut sent).unwrap();
            lock(&mint, &mut record).unwrap();
            assert_eq!(record, sent);
            let mut resumed = Record { state: State::Locking, funding: Vec::new(), change: Vec::new(), ..sent.clone() };
            assert_eq!(back(&mint, &mut resumed, None, now()), Ok(Back::Locked));
            assert_eq!(resumed, sent);

            // Signed over in steps; the exit closes at one that is not the
            // last, and says nothing.
            for balance in [10, 25, 70, 120] {
                record.sign(balance).unwrap();
                record.signed.push(balance);
                record.balance = balance;
            }
            closes(&mint, &record, &payee, 70, record.keyset.id);
            let Back::Home(home, how) = back(&mint, &mut record, None, now()).unwrap() else { panic!("not home") };
            assert_eq!(how, How::Closed(70));
            // What is left, less the mint's fees for the swaps: a few sat.
            let left = worth(&home);
            assert!(
                left <= over + (capacity - 70) + (funding - capacity) && left >= over + (capacity - 70) - 4,
                "{left}"
            );
            // Again, and with what an exit says, true or not: the same.
            let lie = (25, Vec::new());
            for said in [None, Some(&lie)] {
                let Back::Home(again, how) = back(&mint, &mut record, said, now()).unwrap() else { panic!("not home") };
                assert_eq!((how, &again), (How::Closed(70), &home));
            }
            assert!(spendable(&mint, &record, &home) > 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn what_an_exit_says_the_mint_signed_is_taken_only_where_it_proves_itself() {
        let (url, token) = mint_and_token(0, 64).await;
        tokio::task::spawn_blocking(move || {
            let mint = Mint::at(&url).unwrap();
            let payee = SecretKey::generate();
            let mut record = plan(&mint, &token, &wanted(&payee, 64, 3600)).unwrap();
            lock(&mint, &mut record).unwrap();
            // A balance that was never signed over is not looked for: the
            // exit could not have closed there.
            record.signed.push(20);
            record.balance = 20;
            let signatures = closes(&mint, &record, &payee, 20, record.keyset.id);
            // The exit's word, as it is: taken, without the mint being
            // asked what it signed.
            let said = (20, signatures.clone());
            let Back::Home(home, how) = back(&mint, &mut record, Some(&said), now()).unwrap() else {
                panic!("not home")
            };
            assert_eq!((how, worth(&home)), (How::Closed(20), 44));
            // Signatures that are not the mint's on that balance's
            // outputs prove nothing: the mint is asked, and says the same.
            let mut other = signatures.clone();
            other.reverse();
            let odd = (20, other);
            let Back::Home(again, _) = back(&mint, &mut record, Some(&odd), now()).unwrap() else { panic!("not home") };
            assert_eq!(again, home);
            assert_eq!(spendable(&mint, &record, &home), 44);

            // A token that is no token of this mint, or of none.
            let elsewhere = Mint::at("https://mint.example").unwrap();
            assert!(plan(&elsewhere, &token, &wanted(&payee, 64, 3600)).unwrap_err().contains("of another mint"));
            assert!(plan(&mint, "cashuBnotatoken", &wanted(&payee, 64, 3600)).unwrap_err().contains("no Cashu token"));
            // And one that is worth too little for any channel.
            assert!(record.outputs("x", &record.keyset, 0).unwrap().messages.is_empty());
        })
        .await
        .unwrap();
    }

    #[test]
    fn what_is_kept_and_not_whole_is_not_taken_for_a_channel() {
        for odd in [json!({}), json!({ "state": "open" }), json!({ "state": "elsewhere", "key": "00" })] {
            assert!(Record::read(&odd).is_err(), "{odd}");
        }
    }
}
