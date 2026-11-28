//! A Cashu Spilman payment channel: what both of its ends compute.
//!
//! A payer locks ecash at a mint so that it is spent by payer and payee
//! together, or by the payer alone once the channel has expired. The payer
//! then signs, again and again, a larger share of it for the payee: an
//! update is a number and a signature. The payee checks each without asking
//! the mint, and takes the last to the mint before the expiry.
//!
//! This is one revision of a draft, and nothing else: cashubtc/nuts pull
//! request 296, "NUT-XX: Offline Spilman (unidirectional) channel", at the
//! commit [`DRAFT`] names. The draft has changed incompatibly before and
//! will again, and two ends that compute by different revisions agree on
//! nothing; so each says which it has, and a channel is opened only between
//! two that have the same. Of the draft's two ways to commit, this is the
//! ordinary one, which asks nothing new of a mint. Its other
//! ("rerandomized") needs a mint extension that is itself a proposal, and
//! is refused here.
//!
//! Everything in a channel but the mint's signatures follows from its
//! parameters and a secret the two ends share: the amounts, the secrets,
//! the blinding factors, the keys. That is why an update is so small, and
//! why this crate is shared: both ends must compute the same bytes. The
//! draft's own vectors are this crate's tests, and a real mint is asked in
//! `tests/mint.rs` what it says to all of it.
//!
//! Nothing here opens a connection, keeps anything, or decides what a
//! channel may be: which mint, how much, how long are its user's to decide.
//! The blind signature's arithmetic is the Cashu library's.

use std::collections::BTreeMap;
use std::fmt;

use bitcoin::hashes::{Hash, HashEngine, Hmac, HmacEngine, sha256};
use bitcoin::secp256k1::schnorr::Signature;
use cashu::dhke::{blind_message, unblind_message};
use cashu::nuts::nut28::ecdh_kdf;
use cashu::secret::Secret;
use cashu::{
    Amount, BlindSignature, BlindedMessage, Id, P2PKWitness, Proof, ProofDleq, PublicKey, SECP256K1, SecretKey,
    SwapRequest, Witness,
};
use serde_json::{Value, json};

#[cfg(test)]
mod vectors;

/// The revision of the draft this is: the commit of cashubtc/nuts pull
/// request 296 (of 2026-11-06). An end that has another does not open a
/// channel with this one.
pub const DRAFT: &str = "0b8830630f61949f9bd7a50f6e5ab1b0983f5254";

/// The most outputs one side of a swap may have. A keyset of powers of two
/// needs 64 at the most; one of other amounts, or a channel that allows
/// only small outputs, could ask for millions, of whoever checks it.
pub const OUTPUTS: usize = 128;

/// The most a mint may take for an input, in thousandths of the unit, for
/// a channel to be opened there: ten units. Most take none, or a fraction
/// of one. What a balance needs locked is looked for one unit at a time
/// across the fee of [`OUTPUTS`] inputs, so a fee without bound would be
/// work without bound, for whoever checks an update.
pub const FEE_PPK: u64 = 10_000;

/// Why something of a channel is not as it must be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrong(pub String);

impl fmt::Display for Wrong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Wrong {}

fn wrong<T>(why: impl Into<String>) -> Result<T, Wrong> {
    Err(Wrong(why.into()))
}

/// A keyset of the mint's, as a channel needs it: its name, the unit its
/// amounts are of, what the mint takes for an input of it, and its key for
/// each amount. All of it is the mint's word, and whoever makes a channel
/// vouches that the mint said it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keyset {
    pub id: Id,
    /// What its amounts are of: `sat`, at most mints.
    pub unit: String,
    /// The fee for one input, in thousandths of the unit.
    pub fee_ppk: u64,
    pub keys: BTreeMap<u64, PublicKey>,
}

/// A channel's parameters: what its payer chose, and what both ends derive
/// everything else from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    /// The mint's URL. No `/` at its end.
    pub mint: String,
    pub unit: String,
    /// The most the payee can be paid.
    pub capacity: u64,
    /// What is locked: the capacity, and the fees of taking it out again.
    pub funding: u64,
    pub keyset: Id,
    pub fee_ppk: u64,
    /// The largest amount one output may be of. 0: any the keyset has.
    pub largest: u64,
    pub sender: PublicKey,
    pub receiver: PublicKey,
    /// When the payer made it, and from when the payer alone can take back
    /// what is locked: seconds since 1970.
    pub setup: u64,
    pub expiry: u64,
}

impl Params {
    /// As JSON, with the names the draft gives.
    pub fn to_json(&self) -> Value {
        json!({
            "sender_pubkey": self.sender.to_hex(),
            "receiver_pubkey": self.receiver.to_hex(),
            "mint": self.mint,
            "unit": self.unit,
            "capacity": self.capacity,
            "funding_token_amount": self.funding,
            "keyset_id": self.keyset.to_string(),
            "input_fee_ppk": self.fee_ppk,
            "maximum_amount_for_one_output": self.largest,
            "setup_timestamp": self.setup,
            "expiry_timestamp": self.expiry,
        })
    }

    /// From JSON somebody else wrote. A channel that commits the draft's
    /// other way is refused, and so is anything that is not what its name
    /// says.
    pub fn from_json(of: &Value) -> Result<Params, Wrong> {
        let Some(fields) = of.as_object() else { return wrong("a channel's parameters are an object") };
        match fields.get("commitment_mode") {
            None => {}
            Some(Value::String(mode)) if mode == "ordinary" => {}
            Some(Value::String(mode)) if mode == "rerandomized" => {
                return wrong("a channel that commits rerandomized is not opened here");
            }
            Some(_) => return wrong("commitment_mode is not one the draft has"),
        }
        let text = |name: &str| match fields.get(name) {
            Some(Value::String(text)) if !text.is_empty() && text.len() <= 2048 => Ok(text.clone()),
            _ => wrong(format!("{name} is missing or no text")),
        };
        let number = |name: &str| match fields.get(name).and_then(Value::as_u64) {
            Some(number) => Ok(number),
            None => wrong(format!("{name} is missing or no whole number")),
        };
        let key = |name: &str| match PublicKey::from_hex(text(name)?) {
            Ok(key) => Ok(key),
            Err(_) => wrong(format!("{name} is no public key")),
        };
        let Ok(keyset) = text("keyset_id")?.parse::<Id>() else { return wrong("keyset_id is no keyset's name") };
        Ok(Params {
            mint: text("mint")?.trim_end_matches('/').to_string(),
            unit: text("unit")?,
            capacity: number("capacity")?,
            funding: number("funding_token_amount")?,
            keyset,
            fee_ppk: number("input_fee_ppk")?,
            largest: number("maximum_amount_for_one_output")?,
            sender: key("sender_pubkey")?,
            receiver: key("receiver_pubkey")?,
            setup: number("setup_timestamp")?,
            expiry: number("expiry_timestamp")?,
        })
    }
}

/// Whose an output of a channel's last swap is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whose {
    Sender,
    Receiver,
}

/// An output that follows from the channel: its secret, how it is blinded,
/// and what the mint is given to sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub amount: u64,
    /// Which of this amount it is, from 0.
    pub index: u64,
    /// The secret, as the exact text that is blinded.
    pub secret: String,
    pub blinding: SecretKey,
    pub blinded: PublicKey,
    /// For an output of the last swap: the key its lock was made with,
    /// which goes with the proof (`p2pk_e`) so that its owner finds the key
    /// that opens it. A funding output has none.
    pub ephemeral: Option<PublicKey>,
}

impl Output {
    fn message(&self, keyset: Id) -> BlindedMessage {
        BlindedMessage::new(Amount::from(self.amount), keyset, self.blinded)
    }

    /// The proof this output becomes, of the mint's signature on it. The
    /// signature must be of this amount and prove (NUT-12) that the key
    /// `keys` has for the amount made it.
    fn proof(&self, signature: &BlindSignature, keys: &Keyset) -> Result<Proof, Wrong> {
        if u64::from(signature.amount) != self.amount || signature.keyset_id != keys.id {
            return wrong("the mint signed another amount, or with another keyset, than was asked");
        }
        let Some(key) = keys.keys.get(&self.amount) else { return wrong("the keyset has no key for an amount") };
        if signature.verify_dleq(*key, self.blinded).is_err() {
            return wrong("a signature of the mint's does not prove that its key made it");
        }
        let Some(dleq) = &signature.dleq else { return wrong("a signature of the mint's has no proof") };
        let Ok(c) = unblind_message(&signature.c, &self.blinding, key) else {
            return wrong("a signature of the mint's cannot be unblinded");
        };
        Ok(Proof {
            amount: signature.amount,
            keyset_id: signature.keyset_id,
            secret: Secret::new(self.secret.clone()),
            c,
            witness: None,
            dleq: Some(ProofDleq::new(dleq.e.clone(), dleq.s.clone(), self.blinding.clone())),
            p2pk_e: self.ephemeral,
        })
    }
}

/// How a balance divides what is locked: the payee's outputs and the
/// payer's, each in rising order of amount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commitment {
    pub receiver: Vec<Output>,
    pub sender: Vec<Output>,
}

impl Commitment {
    /// The outputs in the order of the swap: by amount, the payee's before
    /// the payer's of the same amount.
    pub fn ordered(&self) -> Vec<(Whose, &Output)> {
        let mut all: Vec<(Whose, &Output)> = self.receiver.iter().map(|output| (Whose::Receiver, output)).collect();
        all.extend(self.sender.iter().map(|output| (Whose::Sender, output)));
        // Stable: within an amount, the order above stays.
        all.sort_by_key(|(_, output)| output.amount);
        all
    }
}

/// What a closed channel paid out: each end's proofs, locked to a key of
/// that end's alone, to be swapped once more before they are money like any
/// other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closed {
    pub receiver: Vec<Proof>,
    pub sender: Vec<Proof>,
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut engine = sha256::Hash::engine();
    for part in parts {
        engine.input(part);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut engine = HmacEngine::<sha256::Hash>::new(key);
    engine.input(message);
    Hmac::<sha256::Hash>::from_engine(engine).to_byte_array()
}

/// A number the curve can multiply by, from `message` under `key`: the
/// HMAC as it is where that is one, else of the message with 0xff after
/// it, else nothing. Never reduced.
fn scalar(key: &[u8], message: &[u8]) -> Result<SecretKey, Wrong> {
    if let Ok(scalar) = SecretKey::from_slice(&hmac(key, message)) {
        return Ok(scalar);
    }
    let mut again = message.to_vec();
    again.push(0xff);
    match SecretKey::from_slice(&hmac(key, &again)) {
        Ok(scalar) => Ok(scalar),
        Err(_) => wrong("no scalar follows from this channel"),
    }
}

/// The secret the two ends of a channel share, each from its own key and
/// the other's: nobody else can compute a channel's outputs, the mint
/// least of all.
pub fn shared_secret(mine: &SecretKey, theirs: &PublicKey) -> Result<[u8; 32], Wrong> {
    let Ok(point) = theirs.mul_tweak(&SECP256K1, &mine.as_scalar()) else {
        return wrong("the keys give no shared secret");
    };
    let dh = sha256(&[&point.serialize()]);
    // HKDF-SHA256 (RFC 5869), with no salt, for the 32 bytes of one block.
    let prk = hmac(&[], &dh);
    let mut info = b"Cashu_Spilman_channel_secret_v1".to_vec();
    info.push(1);
    Ok(hmac(&prk, &info))
}

fn odd(key: &PublicKey) -> bool {
    key.to_bytes()[0] == 3
}

/// `key` hidden by `tweak`: of a key whose point is odd, its negative is
/// taken (as a BIP-340 signature does), and the tweak added.
fn hidden(key: &PublicKey, tweak: &SecretKey) -> Result<PublicKey, Wrong> {
    let base = if odd(key) { key.negate(&SECP256K1) } else { **key };
    match base.combine(&tweak.public_key()) {
        Ok(hidden) => Ok(hidden.into()),
        Err(_) => wrong("a key of this channel cannot be hidden"),
    }
}

/// The secret key of `hidden(mine's public key, tweak)`.
fn hidden_secret(mine: &SecretKey, tweak: &SecretKey) -> Result<SecretKey, Wrong> {
    let base = if odd(&mine.public_key()) { mine.negate() } else { **mine };
    match base.add_tweak(&tweak.as_scalar()) {
        Ok(hidden) => Ok(hidden.into()),
        Err(_) => wrong("a key of this channel cannot be hidden"),
    }
}

/// A whole number as the Lightning TLV format writes one before a record.
fn bigsize(n: u64, to: &mut Vec<u8>) {
    match n {
        0..=0xfc => to.push(n as u8),
        0xfd..=0xffff => {
            to.push(0xfd);
            to.extend_from_slice(&(n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            to.push(0xfe);
            to.extend_from_slice(&(n as u32).to_be_bytes());
        }
        _ => {
            to.push(0xff);
            to.extend_from_slice(&n.to_be_bytes());
        }
    }
}

fn record(kind: u64, value: &[u8], to: &mut Vec<u8>) {
    bigsize(kind, to);
    bigsize(value.len() as u64, to);
    to.extend_from_slice(value);
}

/// A number in as few bytes as hold it, the largest first; none for 0.
fn tu64(n: u64) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    bytes[bytes.iter().take_while(|byte| **byte == 0).count()..].to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The amounts of `keyset` that make up `target`, the largest first: as
/// many of the largest as fit, then of the next. None above `largest`,
/// unless that is 0.
fn amounts(keyset: &Keyset, largest: u64, target: u64) -> Result<Vec<u64>, Wrong> {
    let mut left = target;
    let mut chosen = Vec::new();
    for amount in keyset.keys.keys().rev().copied() {
        if amount == 0 || (largest != 0 && amount > largest) {
            continue;
        }
        let count = left / amount;
        if count > (OUTPUTS - chosen.len()) as u64 {
            return wrong(format!("{target} is more than {OUTPUTS} outputs of this keyset"));
        }
        chosen.extend(std::iter::repeat_n(amount, count as usize));
        left -= count * amount;
    }
    match left {
        0 => Ok(chosen),
        _ => wrong(format!("{target} is not made up of this keyset's amounts")),
    }
}

/// The most outputs any amount up to `total` is made up of, in this
/// keyset: the largest amount as often as it fits, and of each smaller one
/// what fits below the next.
fn most_outputs(keyset: &Keyset, largest: u64, total: u64) -> u64 {
    let usable: Vec<u64> = keyset
        .keys
        .keys()
        .copied()
        .filter(|amount| *amount != 0 && *amount <= total && (largest == 0 || *amount <= largest))
        .collect();
    let Some(top) = usable.last() else { return 0 };
    let below: u64 = usable.windows(2).map(|pair| (pair[1] - 1) / pair[0]).sum();
    (total / top).saturating_add(below)
}

/// What `x` in the channel's outputs is worth once they are spent: less
/// the mint's fee for that many inputs.
pub fn after_fees(keyset: &Keyset, largest: u64, x: u64) -> Result<u64, Wrong> {
    let count = amounts(keyset, largest, x)?.len() as u64;
    let Some(fee) = keyset.fee_ppk.checked_mul(count) else { return wrong("the fee is beyond counting") };
    Ok(x.saturating_sub(fee.div_ceil(1000)))
}

/// The least that is worth `y` or more once it is spent.
pub fn before_fees(keyset: &Keyset, largest: u64, y: u64) -> Result<u64, Wrong> {
    if y == 0 {
        return Ok(0);
    }
    if keyset.fee_ppk > FEE_PPK {
        return wrong(format!("the mint takes more than {FEE_PPK} thousandths for an input"));
    }
    // The fee of what is at most OUTPUTS outputs is the most that has to
    // be added. An amount on the way that the keyset cannot make up, or
    // only in more outputs than that, is passed over.
    let Some(end) = y.checked_add((keyset.fee_ppk * OUTPUTS as u64).div_ceil(1000)) else {
        return wrong("the amount is beyond counting");
    };
    for x in y..=end {
        if after_fees(keyset, largest, x).is_ok_and(|worth| worth >= y) {
            return Ok(x);
        }
    }
    wrong(format!("nothing in this keyset is worth {y} after its fees"))
}

/// The least that must be locked for a channel of `capacity`: what the
/// payee is paid at the most, with the fee of the swap that pays it out and
/// of the swap that closes the channel.
pub fn funding_for(keyset: &Keyset, largest: u64, capacity: u64) -> Result<u64, Wrong> {
    // The draft's least: what is worth, after one fee, what is worth the
    // capacity after another. Where a fee is of a whole unit or more for
    // an input, a little more locked can be worth less, and that least can
    // be too little: then the next that covers the capacity.
    let least = before_fees(keyset, largest, before_fees(keyset, largest, capacity)?)?;
    // The fee is within FEE_PPK here: before_fees refused it otherwise.
    let Some(end) = least.checked_add((keyset.fee_ppk * 2 * OUTPUTS as u64).div_ceil(1000)) else {
        return wrong("the amount is beyond counting");
    };
    for funding in least..=end {
        if capacity_of(keyset, largest, funding).is_ok_and(|covered| covered >= capacity) {
            return Ok(funding);
        }
    }
    wrong(format!("nothing in this keyset covers a capacity of {capacity} and its fees"))
}

/// The most a channel can pay of `funding` locked.
pub fn capacity_of(keyset: &Keyset, largest: u64, funding: u64) -> Result<u64, Wrong> {
    after_fees(keyset, largest, after_fees(keyset, largest, funding)?)
}

/// A channel: its parameters, the keyset they name, the secret its ends
/// share, and what follows from the three.
#[derive(Clone)]
pub struct Channel {
    params: Params,
    keyset: Keyset,
    secret: [u8; 32],
    id: String,
    /// What is left of what is locked when the closing swap has taken its
    /// fee: what the two ends divide.
    divided: u64,
    /// The keys what is locked is locked to, each hidden from the mint:
    /// the payer's, the payee's, and the payer's for after the expiry.
    sender: PublicKey,
    receiver: PublicKey,
    refund: PublicKey,
}

/// A channel is written by its name. Its secret is in no log.
impl fmt::Debug for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Channel({})", self.id)
    }
}

impl Channel {
    /// A channel of these parameters, between the holder of the key `mine'
    /// and the other end, whichever of the two `mine` is.
    pub fn between(params: Params, keyset: Keyset, mine: &SecretKey) -> Result<Channel, Wrong> {
        let me = mine.public_key();
        let theirs = match (me == params.sender, me == params.receiver) {
            (true, false) => params.receiver,
            (false, true) => params.sender,
            (true, true) => return wrong("a channel's two ends have one key"),
            (false, false) => return wrong("this key is neither end of the channel"),
        };
        let secret = shared_secret(mine, &theirs)?;
        Channel::new(params, keyset, secret)
    }

    /// A channel of these parameters and the secret its ends share. It is
    /// refused where the parameters do not hold together; whether they are
    /// wanted is not asked here.
    pub fn new(mut params: Params, keyset: Keyset, secret: [u8; 32]) -> Result<Channel, Wrong> {
        params.mint = params.mint.trim_end_matches('/').to_string();
        if params.keyset != keyset.id || params.fee_ppk != keyset.fee_ppk || params.unit != keyset.unit {
            return wrong("the channel names another keyset, another unit or another fee than the mint has");
        }
        if keyset.fee_ppk > FEE_PPK {
            return wrong(format!("the mint takes more than {FEE_PPK} thousandths for an input"));
        }
        // Whatever the balance, each end's share is some amount up to what
        // is locked: none of them may need more outputs than one side of
        // a swap has, or there would be balances nobody could sign.
        if most_outputs(&keyset, params.largest, params.funding) > OUTPUTS as u64 {
            return wrong(format!("the channel can need more than {OUTPUTS} outputs for one end's share"));
        }
        if params.mint.is_empty() || params.unit.is_empty() {
            return wrong("the channel names no mint, or no unit");
        }
        if params.capacity == 0 {
            return wrong("the channel can pay nothing");
        }
        if params.expiry <= params.setup {
            return wrong("the channel expires before it was made");
        }
        if params.sender == params.receiver {
            return wrong("a channel's two ends have one key");
        }
        let divided = after_fees(&keyset, params.largest, params.funding)?;
        if after_fees(&keyset, params.largest, divided)? < params.capacity {
            return wrong("what is locked does not cover the channel's capacity and its fees");
        }

        let mut stream = Vec::new();
        record(0, &tu64(1), &mut stream);
        record(2, params.mint.as_bytes(), &mut stream);
        record(4, params.unit.as_bytes(), &mut stream);
        record(6, &tu64(params.capacity), &mut stream);
        record(8, &tu64(params.funding), &mut stream);
        record(10, &params.keyset.to_bytes(), &mut stream);
        record(12, &tu64(params.fee_ppk), &mut stream);
        record(14, &tu64(params.largest), &mut stream);
        record(16, &params.sender.to_bytes(), &mut stream);
        record(18, &params.receiver.to_bytes(), &mut stream);
        record(20, &tu64(params.setup), &mut stream);
        record(22, &tu64(params.expiry), &mut stream);
        record(24, &secret, &mut stream);
        let tag = sha256(&[b"Cashu_Spilman_channel_id"]);
        let id = hex(&sha256(&[&tag, &tag, &stream]));

        let tweak =
            |context: &str| scalar(&secret, format!("Cashu_Spilman_stage1_key_tweak_v1{id}|{context}").as_bytes());
        let sender = hidden(&params.sender, &tweak("sender_stage1")?)?;
        let receiver = hidden(&params.receiver, &tweak("receiver_stage1")?)?;
        let refund = hidden(&params.sender, &tweak("sender_stage1_refund")?)?;
        Ok(Channel { params, keyset, secret, id, divided, sender, receiver, refund })
    }

    /// The channel's name: 64 hex digits that follow from its parameters
    /// and its secret.
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    pub fn keyset(&self) -> &Keyset {
        &self.keyset
    }

    /// What the two ends divide between them: what is locked, less the fee
    /// of the swap that closes the channel.
    pub fn divided(&self) -> u64 {
        self.divided
    }

    fn tweak(&self, context: &str) -> Result<SecretKey, Wrong> {
        scalar(&self.secret, format!("Cashu_Spilman_stage1_key_tweak_v1{}|{context}", self.id).as_bytes())
    }

    /// The output of `context` (`funding`, `receiver` or `sender`) that is
    /// the `index`th of `amount`.
    fn output(&self, context: &str, amount: u64, index: u64) -> Result<Output, Wrong> {
        let id = &self.id;
        let nonce = scalar(&self.secret, format!("{id}|{context}|{amount}|nonce|{index}").as_bytes())?;
        let blinding = scalar(&self.secret, format!("{id}|{context}|{amount}|blinding|{index}").as_bytes())?;
        let nonce = hex(&nonce.to_secret_bytes());
        let (secret, ephemeral) = match context {
            "funding" => (
                format!(
                    r#"["P2PK",{{"data":"{}","nonce":"{nonce}","tags":[["pubkeys","{}"],["locktime","{}"],["n_sigs","2"],["refund","{}"],["n_sigs_refund","1"],["sigflag","SIG_ALL"]]}}]"#,
                    self.sender.to_hex(),
                    self.receiver.to_hex(),
                    self.params.expiry,
                    self.refund.to_hex(),
                ),
                None,
            ),
            _ => {
                // Locked to its owner's key, hidden for this output alone
                // as NUT-28 hides one, but with a key that follows from the
                // channel where NUT-28 draws one.
                let owner = if context == "receiver" { &self.params.receiver } else { &self.params.sender };
                let message = format!("Cashu_Spilman_P2BK_ephemeral_v1{id}|{context}_stage2|{amount}|{index}");
                let ephemeral = scalar(&self.secret, message.as_bytes())?;
                let Ok(tweak) = ecdh_kdf(&ephemeral, owner, 0) else {
                    return wrong("no key follows for an output of this channel");
                };
                let locked_to = hidden(owner, &tweak)?;
                (
                    format!(r#"["P2PK",{{"data":"{}","nonce":"{nonce}","tags":[]}}]"#, locked_to.to_hex()),
                    Some(ephemeral.public_key()),
                )
            }
        };
        let Ok((blinded, blinding)) = blind_message(secret.as_bytes(), Some(blinding)) else {
            return wrong("an output of this channel cannot be blinded");
        };
        Ok(Output { amount, index, secret, blinding, blinded, ephemeral })
    }

    /// The payer's output that is the `index`th of `amount` in a closing
    /// swap, whatever balance that swap was of: what a payer asks the mint
    /// about (NUT-09) when the payee closed the channel and did not say.
    pub fn sender_output(&self, amount: u64, index: u64) -> Result<Output, Wrong> {
        self.output("sender", amount, index)
    }

    /// The outputs of `context` that make up `total`, in rising order of
    /// amount.
    fn outputs(&self, context: &str, total: u64) -> Result<Vec<Output>, Wrong> {
        let mut seen: BTreeMap<u64, u64> = BTreeMap::new();
        let mut outputs = Vec::new();
        for amount in amounts(&self.keyset, self.params.largest, total)? {
            let index = seen.entry(amount).or_default();
            outputs.push(self.output(context, amount, *index)?);
            *index += 1;
        }
        outputs.sort_by_key(|output| (output.amount, output.index));
        Ok(outputs)
    }

    /// What is to be locked: the outputs the payer has the mint sign, in
    /// the order they are in everywhere.
    pub fn funding(&self) -> Result<Vec<Output>, Wrong> {
        self.outputs("funding", self.params.funding)
    }

    /// What the payer asks the mint to sign, to lock it.
    pub fn funding_messages(&self) -> Result<Vec<BlindedMessage>, Wrong> {
        Ok(self.funding()?.iter().map(|output| output.message(self.keyset.id)).collect())
    }

    /// For the payer: the proofs of what is locked, of the mint's
    /// signatures on [`Channel::funding_messages`], in that order.
    pub fn funded(&self, signatures: &[BlindSignature]) -> Result<Vec<Proof>, Wrong> {
        let outputs = self.funding()?;
        if outputs.len() != signatures.len() {
            return wrong("the mint signed more or fewer than was asked");
        }
        outputs.iter().zip(signatures).map(|(output, signature)| output.proof(signature, &self.keyset)).collect()
    }

    /// For the payee: are `proofs` what this channel locks, all of it and
    /// in order, and did the mint's keys sign each? Whoever holds proofs of
    /// which this is true, and has signed nothing of this channel, holds
    /// what cannot be spent without them before the expiry.
    pub fn check_funding(&self, proofs: &[Proof]) -> Result<(), Wrong> {
        let outputs = self.funding()?;
        if outputs.len() != proofs.len() {
            return wrong("what is locked is more or fewer proofs than this channel has");
        }
        for (output, proof) in outputs.iter().zip(proofs) {
            if u64::from(proof.amount) != output.amount || proof.keyset_id != self.keyset.id {
                return wrong("a proof is of another amount or keyset than this channel locks");
            }
            if proof.secret.as_bytes() != output.secret.as_bytes() {
                return wrong("a proof is not locked as this channel locks");
            }
            let Some(key) = self.keyset.keys.get(&output.amount) else {
                return wrong("the keyset has no key for an amount");
            };
            if proof.verify_dleq(*key).is_err() {
                return wrong("a proof does not prove that the mint's key signed it");
            }
        }
        Ok(())
    }

    /// How `balance` for the payee divides what is locked.
    pub fn commitment(&self, balance: u64) -> Result<Commitment, Wrong> {
        if balance > self.params.capacity {
            return wrong("the balance is more than the channel's capacity");
        }
        let receiver = before_fees(&self.keyset, self.params.largest, balance)?;
        let Some(sender) = self.divided.checked_sub(receiver) else {
            return wrong("the balance is more than what is locked can pay");
        };
        Ok(Commitment { receiver: self.outputs("receiver", receiver)?, sender: self.outputs("sender", sender)? })
    }

    /// The swap that closes the channel at `balance`, unsigned, and its
    /// outputs. The outputs may be asked of another keyset than the
    /// channel's (`signed_by`): no signature says which, and a mint signs
    /// only with a keyset that is active.
    fn swap(&self, funding: &[Proof], balance: u64, signed_by: Id) -> Result<SwapRequest, Wrong> {
        let commitment = self.commitment(balance)?;
        let outputs = commitment.ordered().into_iter().map(|(_, output)| output.message(signed_by)).collect();
        Ok(SwapRequest::new(inputs(funding), outputs))
    }

    /// For the payer: the signature that makes `balance` the payee's. The
    /// payee can close the channel with it at any time; a smaller balance
    /// signed before stays good too.
    pub fn sign(&self, funding: &[Proof], balance: u64, sender: &SecretKey) -> Result<String, Wrong> {
        let key = hidden_secret(sender, &self.tweak("sender_stage1")?)?;
        if key.public_key() != self.sender {
            return wrong("this is not the key of the channel's payer");
        }
        let message = sig_all(&self.swap(funding, balance, self.keyset.id)?);
        match key.sign(message.as_bytes()) {
            Ok(signature) => Ok(signature.to_string()),
            Err(_) => wrong("the balance cannot be signed"),
        }
    }

    /// For the payee: did the channel's payer sign `balance`? Asks nobody.
    pub fn verify(&self, funding: &[Proof], balance: u64, signature: &str) -> Result<(), Wrong> {
        let Ok(signature) = signature.parse::<Signature>() else { return wrong("that is no signature") };
        let message = sig_all(&self.swap(funding, balance, self.keyset.id)?);
        match self.sender.verify(message.as_bytes(), &signature) {
            Ok(()) => Ok(()),
            Err(_) => wrong("the channel's payer did not sign this balance"),
        }
    }

    /// For the payee: the swap that closes the channel at `balance`, with
    /// the payer's signature for that balance and the payee's own. Its
    /// outputs are asked of the keyset `signed_by`. Sent to the mint, it
    /// spends what is locked: once, whatever the balance.
    ///
    /// Each end's share was sized for the fee of the channel's own keyset.
    /// Signed by another, it is spent at that one's fee: where that is
    /// more, each end has a little less than the balance says, the payee
    /// too. No signature can mend that; a payee asks for another keyset
    /// only when the mint signs with the channel's no longer.
    pub fn close(
        &self,
        funding: &[Proof],
        balance: u64,
        signature: &str,
        receiver: &SecretKey,
        signed_by: Id,
    ) -> Result<SwapRequest, Wrong> {
        self.verify(funding, balance, signature)?;
        let key = hidden_secret(receiver, &self.tweak("receiver_stage1")?)?;
        if key.public_key() != self.receiver {
            return wrong("this is not the key of the channel's payee");
        }
        let mut request = self.swap(funding, balance, signed_by)?;
        let Ok(mine) = key.sign(sig_all(&request).as_bytes()) else { return wrong("the swap cannot be signed") };
        witness(&mut request, vec![signature.to_string(), mine.to_string()])?;
        Ok(request)
    }

    /// For either end: the proofs a channel closed at `balance` paid out,
    /// of the mint's signatures on the closing swap's outputs, in the
    /// swap's order. `keys` is the keyset the mint signed with. Each
    /// signature must prove that the mint's key made it.
    pub fn closed(&self, balance: u64, signatures: &[BlindSignature], keys: &Keyset) -> Result<Closed, Wrong> {
        let commitment = self.commitment(balance)?;
        let ordered = commitment.ordered();
        if ordered.len() != signatures.len() {
            return wrong("the mint signed more or fewer outputs than the closing swap has");
        }
        let mut closed = Closed { receiver: Vec::new(), sender: Vec::new() };
        for ((whose, output), signature) in ordered.into_iter().zip(signatures) {
            let proof = output.proof(signature, keys)?;
            match whose {
                Whose::Receiver => closed.receiver.push(proof),
                Whose::Sender => closed.sender.push(proof),
            }
        }
        Ok(closed)
    }

    /// For the payer, after the expiry: the swap that takes back all that
    /// is locked, into `outputs` of the payer's own making, which must be
    /// worth what is locked less the fee of spending it.
    pub fn refund(
        &self,
        funding: &[Proof],
        outputs: Vec<BlindedMessage>,
        sender: &SecretKey,
    ) -> Result<SwapRequest, Wrong> {
        let key = hidden_secret(sender, &self.tweak("sender_stage1_refund")?)?;
        if key.public_key() != self.refund {
            return wrong("this is not the key of the channel's payer");
        }
        let mut request = SwapRequest::new(inputs(funding), outputs);
        let Ok(mine) = key.sign(sig_all(&request).as_bytes()) else { return wrong("the swap cannot be signed") };
        witness(&mut request, vec![mine.to_string()])?;
        Ok(request)
    }
}

/// Proofs as a swap's inputs: with nothing on them but what the mint is to
/// see.
fn inputs(proofs: &[Proof]) -> Vec<Proof> {
    proofs.iter().map(|proof| Proof { witness: None, dleq: None, p2pk_e: None, ..proof.clone() }).collect()
}

/// What the signatures of a swap whose inputs say `SIG_ALL` are of
/// (NUT-11): every input's secret and signature, every output's amount and
/// blinded message, as text, one after the other.
fn sig_all(request: &SwapRequest) -> String {
    let mut message = String::new();
    for input in request.inputs() {
        message.push_str(&String::from_utf8_lossy(input.secret.as_bytes()));
        message.push_str(&input.c.to_hex());
    }
    for output in request.outputs() {
        message.push_str(&u64::from(output.amount).to_string());
        message.push_str(&output.blinded_secret.to_hex());
    }
    message
}

/// The signatures of a `SIG_ALL` swap go with its first input.
fn witness(request: &mut SwapRequest, signatures: Vec<String>) -> Result<(), Wrong> {
    match request.inputs_mut().first_mut() {
        Some(first) => {
            first.witness = Some(Witness::P2PKWitness(P2PKWitness { signatures }));
            Ok(())
        }
        None => wrong("a swap of no inputs"),
    }
}

/// For either end, of a proof a closed channel paid it: the key that opens
/// it, which follows from the end's own key and what goes with the proof.
pub fn payout_key(mine: &SecretKey, proof: &Proof) -> Result<SecretKey, Wrong> {
    let Some(ephemeral) = &proof.p2pk_e else { return wrong("a proof says nothing of the key it is locked to") };
    let locked_to = serde_json::from_slice::<Value>(proof.secret.as_bytes())
        .ok()
        .and_then(|secret| PublicKey::from_hex(secret[1]["data"].as_str()?).ok());
    let Some(locked_to) = locked_to else { return wrong("a proof is not locked to a key") };
    let Ok(tweak) = ecdh_kdf(mine, ephemeral, 0) else { return wrong("no key follows for a proof") };
    let key = hidden_secret(mine, &tweak)?;
    if key.public_key() != locked_to {
        return wrong("a proof is locked to another key than this end's");
    }
    Ok(key)
}

/// For either end: the proofs a closed channel paid it, signed so that the
/// mint swaps them for proofs like any other. Until that swap they are
/// not to be handed on: the other end of the channel knows how their keys
/// were hidden.
pub fn sign_payout(mine: &SecretKey, proofs: &[Proof]) -> Result<Vec<Proof>, Wrong> {
    proofs
        .iter()
        .map(|proof| {
            let key = payout_key(mine, proof)?;
            let Ok(signature) = key.sign(proof.secret.as_bytes()) else { return wrong("a proof cannot be signed") };
            Ok(Proof {
                witness: Some(Witness::P2PKWitness(P2PKWitness { signatures: vec![signature.to_string()] })),
                dleq: None,
                p2pk_e: None,
                ..proof.clone()
            })
        })
        .collect()
}
