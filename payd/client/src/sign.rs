//! `fips-exit-pay sign`: the event an exit's operator signs, signed with a
//! signer on a phone, such as Amber, over Nostr Connect (NIP-46).
//!
//! `fips-exit operator` prints the event: that whoever signs it runs the
//! exit, until a date. This draws a `nostrconnect://` link for it as a QR
//! code. The signer scans it, and it and this program then speak through
//! relays: the phone and this computer need not reach each other, only the
//! relays, and the operator's key stays on the phone. What the two say is
//! encrypted to the two of them (NIP-44), so a relay learns only that one
//! key spoke to another, from where, and when.
//!
//! The link names a key made for this run and forgotten after it, and a
//! secret: the signer that scanned it says the secret back, and only that
//! signer is listened to afterwards (NIP-46). The link asks for nothing but
//! to sign events of the operator's kind, and the signer is asked for one:
//! the event as the exit printed it, checked before it is asked for. What
//! comes back is taken only if it is that event, signed by a key that is
//! not the exit's, and holds as a client checks it in an advert
//! ([`find::run_by`]). It is written out as the exit takes it back:
//! `sudo fips-exit operator <file>`.

use std::collections::{HashSet, VecDeque};
use std::io::{IsTerminal, Read};
use std::net::SocketAddr;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use fips_exit_proto::{KIND, MAX_OPERATOR_SECS, MAX_SKEW_SECS, OPERATOR_D_TAG, Operator, OperatorTag, date};
use secp256k1::{All, Keypair, Secp256k1, SecretKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tungstenite::Message;

use crate::find::{self, Relay, RunBy, hex, npub_of, run_by, unhex_text, verified};
use crate::show::{code, plain};
use crate::{Around, Asked, DONE, Stop, identity, now};

/// Where the signer and this program meet, where `--relays` names none
/// (and what `default` stands for in it): public relays a phone reaches
/// from anywhere, which pass Nostr Connect's events on. Tried on
/// 2026-12-11: these did, as did nostr.bitcoiner.social and relay.nostr.net;
/// relay.damus.io refused often (503), and relay.nsec.app and nos.lol were
/// not reached from where this was written.
pub const SIGN_RELAYS: &[&str] = &["wss://relay.primal.net", "wss://relay.snort.social"];
/// What the signer and this program send each other (NIP-46).
const NOSTR_CONNECT: u64 = 24133;
/// How long a signer is waited for: to scan the code and connect, and
/// then to answer, which is a person approving on the phone.
const SCAN_WAIT: Duration = Duration::from_secs(10 * 60);
const ANSWER_WAIT: Duration = Duration::from_secs(5 * 60);
/// How long the relays are given to be reached at all.
const REACH_WAIT: Duration = Duration::from_secs(30);
/// How long a relay is listened to before what is to be sent is sent, and
/// how long one that was lost is left before it is connected to again.
const LISTEN: Duration = Duration::from_millis(250);
const AGAIN: Duration = Duration::from_secs(3);
/// How long an advert holds (`fips-exit advert`): an event that runs out
/// sooner names nobody in one.
const ADVERT_SECS: u64 = 3 * 3600;
/// The most that is read as the event: the exit prints a few hundred bytes.
const MAX_READ: u64 = 64 * 1024;
/// The subscription's name, as relays are asked.
const SUBSCRIPTION: &str = "fips-exit-sign";

/// `fips-exit-pay sign <file | ->`: the event in the file signed by a
/// signer that scans the code drawn here, and written out.
pub(crate) fn sign(asked: &Asked, around: &mut Around) -> Result<u8, Stop> {
    let source = asked.words[1].as_str();
    let text = event_text(source, around)?;
    let to_sign = ToSign::read(&text, now()).map_err(|why| Stop::Failed(format!("{}: {why}", plain(source, 80))))?;
    let relays = find::relays_named(asked, SIGN_RELAYS)?;
    let (located, failed) = find::located(&relays, around);
    for (url, why) in &failed {
        note!(around, "fips-exit-pay: {}: {}", plain(url, 80), plain(why, 160));
    }
    if located.is_empty() {
        return Err(Stop::Failed("no relay to meet a signer at".into()));
    }
    let tls = find::tls_config().map_err(Stop::Failed)?;
    let secp = Secp256k1::new();
    let own = Own::new(&secp).map_err(Stop::Failed)?;
    let secret = hex(&random::<16>().map_err(Stop::Failed)?);
    let request = hex(&random::<8>().map_err(Stop::Failed)?);
    let meeting: Vec<&Relay> = located.iter().map(|(relay, _)| *relay).collect();
    let link = link(&own.public, &meeting, &secret);
    let mut intro = format!(
        "Scan this with Amber, or another signer that reads nostrconnect:// links (NIP-46). It is asked to sign\n\
         one event: that you run the exit {} until {}.\n\n",
        npub_of(&to_sign.exit),
        date(to_sign.expiration)
    );
    // Drawn where a person sees it: standard error, at a terminal (what
    // `Around::tty` says is standard output's, the signed event's).
    if !asked.has("--no-qr") && std::io::stderr().is_terminal() {
        match code(&link) {
            Some(code) => intro.push_str(&code),
            None => intro.push_str("(The link is too long for a QR code: give it to the signer as it is.)\n"),
        }
    }
    let urls: Vec<String> = meeting.iter().map(|relay| plain(&relay.url, 80)).collect();
    intro.push_str(&format!(
        "{link}\n\nWaiting {} minutes for it, at {}.\n",
        SCAN_WAIT.as_secs() / 60,
        urls.join(" and ")
    ));
    let mut session = Session::new(own, secret, request, to_sign.clone());
    let (written, signer) = converse(&mut session, &secp, &located, &tls, &intro, around)?;
    say!(around, "{written}");
    note!(
        around,
        "fips-exit-pay: signed by {}: they run {} until {}. Give the exit what was written out: sudo fips-exit \
         operator <file>, or - to paste it",
        npub_of(&signer),
        npub_of(&to_sign.exit),
        date(to_sign.expiration)
    );
    Ok(DONE)
}

/// What `source` holds: a file, or standard input for `-`.
fn event_text(source: &str, around: &mut Around) -> Result<String, Stop> {
    let mut text = String::new();
    let read = if source == "-" {
        (&mut *around.input).take(MAX_READ + 1).read_to_string(&mut text)
    } else {
        std::fs::File::open(source).and_then(|file| file.take(MAX_READ + 1).read_to_string(&mut text))
    };
    read.map_err(|e| Stop::Failed(format!("{}: {e}", plain(source, 80))))?;
    if text.len() as u64 > MAX_READ {
        return Err(Stop::Failed(format!("{}: longer than the event an exit prints", plain(source, 80))));
    }
    Ok(text)
}

/// The event an exit prints for its operator to sign, as `fips-exit
/// operator` prints it: for which exit, from when and until when. The
/// signer is only ever asked for this.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ToSign {
    pub exit: [u8; 32],
    pub created_at: u64,
    pub expiration: u64,
}

impl ToSign {
    /// The event in `text`, if it is one to sign at `now`: all of it, or on
    /// a line of its own among the lines the exit says to a person.
    pub fn read(text: &str, now: u64) -> Result<ToSign, String> {
        let not = |why: &str| Err(format!("not the event an exit prints for its operator: {why}"));
        let event = match serde_json::from_str::<Value>(text) {
            Ok(event) => event,
            Err(_) => {
                let lines: Vec<&str> = text.lines().map(str::trim).filter(|line| line.starts_with('{')).collect();
                let [line] = lines.as_slice() else {
                    return Err(
                        "there is no event in it, or more than one: give it what sudo fips-exit operator prints".into(),
                    );
                };
                let Ok(event) = serde_json::from_str::<Value>(line) else { return not("not JSON") };
                event
            }
        };
        let Some(fields) = event.as_object() else { return not("not an object") };
        if fields.len() != 4 || ["kind", "created_at", "content", "tags"].iter().any(|name| !fields.contains_key(*name))
        {
            return not("its fields are not kind, created_at, content and tags");
        }
        if event["kind"] != json!(KIND) {
            return not("of another kind");
        }
        if event["content"] != json!("") {
            return not("it says something");
        }
        let Some(created_at) = event["created_at"].as_u64() else { return not("it has no time") };
        let tags: Option<Vec<Vec<&str>>> = event["tags"]
            .as_array()
            .and_then(|tags| tags.iter().map(|tag| tag.as_array()?.iter().map(Value::as_str).collect()).collect());
        let (exit, expiration) = match tags.as_deref() {
            Some([d, p, e])
                if d.as_slice() == ["d", OPERATOR_D_TAG]
                    && matches!(p.as_slice(), ["p", _])
                    && matches!(e.as_slice(), ["expiration", _]) =>
            {
                (p[1], e[1])
            }
            _ => return not("its tags are not the operator's (d, p, expiration)"),
        };
        let Some(exit) = unhex_text::<32>(exit) else { return not("the exit it names is no key") };
        let expiration = match expiration {
            e if !e.is_empty() && e.len() <= 19 && e.bytes().all(|b| b.is_ascii_digit()) && !e.starts_with('0') => {
                e.parse::<u64>().map_err(|_| "not a time".to_string())?
            }
            _ => return not("its expiration is not a time"),
        };
        if created_at > now + MAX_SKEW_SECS {
            return Err(format!(
                "it was printed at {}, ahead of this computer's clock: is one of the two clocks wrong?",
                date(created_at)
            ));
        }
        if expiration <= created_at {
            return Err("it ends before it was printed".into());
        }
        if expiration - created_at > MAX_OPERATOR_SECS {
            return Err(format!("it holds for longer than {} days", MAX_OPERATOR_SECS / 86_400));
        }
        if expiration < now + ADVERT_SECS {
            return Err(format!(
                "it runs out on {}, before an advert made now would: print one again (sudo fips-exit operator)",
                date(expiration)
            ));
        }
        Ok(ToSign { exit, created_at, expiration })
    }

    /// Its tags, in the order the exit printed them.
    fn tags(&self) -> Vec<Vec<String>> {
        [
            ["d".to_string(), OPERATOR_D_TAG.to_string()],
            ["p".to_string(), hex(&self.exit)],
            ["expiration".to_string(), self.expiration.to_string()],
        ]
        .into_iter()
        .map(Vec::from)
        .collect()
    }

    /// As a signer is asked to sign it with `by`, the key it named (NIP-46
    /// leaves the author out; signers that read it as an unsigned event of
    /// NIP-01's need it).
    pub fn unsigned(&self, by: &[u8; 32]) -> Value {
        json!({ "kind": KIND, "content": "", "tags": self.tags(), "created_at": self.created_at, "pubkey": hex(by) })
    }

    /// `signed` as it is written out, and who signed it: only if it is this
    /// event, signed by a key that is not the exit's, as a client takes it
    /// from an advert at `now`.
    pub fn checked<C: secp256k1::Verification>(
        &self,
        secp: &Secp256k1<C>,
        signed: &Value,
        now: u64,
    ) -> Result<(Value, [u8; 32]), String> {
        let event = verified(secp, signed).ok_or("its id or its signature does not hold")?;
        if event.kind != u64::from(KIND)
            || event.created_at != self.created_at
            || !event.content.is_empty()
            || event.tags != self.tags()
        {
            return Err("it is not the event that was asked to be signed".into());
        }
        if event.pubkey == self.exit {
            return Err("it is signed with the exit's own key, which says nothing of who runs it".into());
        }
        let sig = signed["sig"].as_str().and_then(unhex_text::<64>).ok_or("its signature is not written as hex")?;
        let operator = Operator {
            key: hex(&event.pubkey),
            created_at: self.created_at,
            expiration: self.expiration,
            sig: hex(&sig),
        };
        let confirmed =
            matches!(run_by(secp, &self.exit, &OperatorTag::Signed(operator.clone())), RunBy::Confirmed { .. });
        if !confirmed || !operator.in_date(now) {
            return Err("it does not hold as a client reads it from an advert".into());
        }
        // As the exit takes it back: a run can wait a quarter of an hour.
        if self.expiration < now + ADVERT_SECS {
            return Err(format!(
                "it runs out on {}, before an advert made now would: print one again (sudo fips-exit operator)",
                date(self.expiration)
            ));
        }
        let written = json!({
            "id": hex(&event.id),
            "pubkey": hex(&event.pubkey),
            "created_at": event.created_at,
            "kind": event.kind,
            "tags": event.tags,
            "content": "",
            "sig": hex(&sig),
        });
        Ok((written, event.pubkey))
    }
}

/// The link a signer scans: this run's key, where to meet, the secret to
/// say back, and what is asked for (NIP-46's `nostrconnect://`).
fn link(client: &[u8; 32], relays: &[&Relay], secret: &str) -> String {
    let relays: Vec<String> = relays.iter().map(|relay| format!("relay={}", escaped(&relay.url))).collect();
    format!(
        "nostrconnect://{}?{}&secret={secret}&name=fips-exit&perms=sign_event%3A{KIND}",
        hex(client),
        relays.join("&")
    )
}

/// `text` as a URL's query has it: all but letters, digits and `-._~`
/// percent-encoded.
fn escaped(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// `N` bytes at random, from the system.
fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|e| format!("no randomness from this system: {e}"))?;
    Ok(bytes)
}

/// A key of this program's own, made for one run.
pub(crate) struct Own {
    secret: SecretKey,
    keypair: Keypair,
    pub public: [u8; 32],
}

impl Own {
    fn new(secp: &Secp256k1<All>) -> Result<Own, String> {
        loop {
            // A secret key is any number below the curve's order: all but
            // one in 2^128 of random ones are.
            if let Ok(secret) = SecretKey::from_slice(&random::<32>()?) {
                return Ok(Own::of(secp, secret));
            }
        }
    }

    fn of(secp: &Secp256k1<All>, secret: SecretKey) -> Own {
        let keypair = Keypair::from_secret_key(secp, &secret);
        let public = keypair.x_only_public_key().0.serialize();
        Own { secret, keypair, public }
    }

    /// An event of this key's (NIP-01): its id the hash of what it says,
    /// signed (BIP-340).
    fn event(
        &self,
        secp: &Secp256k1<All>,
        created_at: u64,
        kind: u64,
        tags: Value,
        content: &str,
    ) -> Result<Value, String> {
        let pubkey = hex(&self.public);
        let said = json!([0, pubkey, created_at, kind, tags, content]).to_string();
        let id: [u8; 32] = Sha256::digest(said.as_bytes()).into();
        let sig =
            secp.sign_schnorr_with_aux_rand(&secp256k1::Message::from_digest(id), &self.keypair, &random::<32>()?);
        Ok(json!({
            "id": hex(&id),
            "pubkey": pubkey,
            "created_at": created_at,
            "kind": kind,
            "tags": tags,
            "content": content,
            "sig": hex(&sig.serialize()),
        }))
    }
}

/// What was heard from a relay, as it bears on signing.
#[derive(Debug, PartialEq)]
pub(crate) enum Heard {
    /// Nothing that counts: not for this run, not from its signer, not an
    /// answer to what was asked, or heard already.
    Nothing,
    /// The signer that scanned the link said its secret back: what asks it
    /// which key it signs with, to be sent through every relay.
    Connected(Value),
    /// It named the key: what asks it to sign the event with it.
    Asked(Value),
    /// The signer asks for a page to be opened first (an auth challenge).
    Open(String),
    /// The signer said no, and why.
    Refused(String),
    /// What came back is not taken, and why.
    Failed(String),
    /// The event, signed and checked, as it is written out; and who signed.
    Signed(Value, [u8; 32]),
}

/// One run's conversation with a signer: it says the secret back, names
/// the key it signs with (`get_public_key`: its own, or another; NIP-46),
/// and signs the event with that key (`sign_event`).
pub(crate) struct Session {
    own: Own,
    /// What the signer is to say back, from the link.
    secret: String,
    /// What the ids of the two requests begin with.
    request: String,
    to_sign: ToSign,
    /// The signer, once it has said the secret back.
    signer: Option<[u8; 32]>,
    /// The key it signs with, once it has named it.
    user: Option<[u8; 32]>,
    /// The events heard: the same may come through every relay.
    heard: HashSet<[u8; 32]>,
}

impl Session {
    pub fn new(own: Own, secret: String, request: String, to_sign: ToSign) -> Session {
        Session { own, secret, request, to_sign, signer: None, user: None, heard: HashSet::new() }
    }

    /// The id of the request that is answered next.
    fn asked(&self) -> String {
        format!("{}-{}", self.request, if self.user.is_none() { "key" } else { "sign" })
    }

    /// What asks `signer`, whose shared key is `key`, for `method`.
    fn asking(
        &self,
        secp: &Secp256k1<All>,
        key: &[u8; 32],
        signer: &[u8; 32],
        now: u64,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let message = json!({ "id": self.asked(), "method": method, "params": params });
        let content = nip44::encrypt(key, &message.to_string(), random::<32>()?)?;
        self.own.event(secp, now, NOSTR_CONNECT, json!([["p", hex(signer)]]), &content)
    }

    /// What `event`, from a relay, says, at `now`.
    pub fn hear(&mut self, secp: &Secp256k1<All>, event: &Value, now: u64) -> Heard {
        let Some(event) = verified(secp, event) else { return Heard::Nothing };
        let ours = hex(&self.own.public);
        let to_us = event.tags.iter().any(|tag| tag.len() >= 2 && tag[0] == "p" && tag[1] == ours);
        if event.kind != NOSTR_CONNECT || !to_us || self.signer.is_some_and(|signer| signer != event.pubkey) {
            return Heard::Nothing;
        }
        if !self.heard.insert(event.id) {
            return Heard::Nothing;
        }
        let Ok(key) = nip44::conversation_key(&self.own.secret, &event.pubkey) else { return Heard::Nothing };
        let Some(said) =
            nip44::decrypt(&key, &event.content).ok().and_then(|said| serde_json::from_str::<Value>(&said).ok())
        else {
            return Heard::Nothing;
        };
        let result = said["result"].as_str();
        let error = said["error"].as_str().filter(|error| !error.is_empty());
        let Some(signer) = self.signer else {
            // Only the signer that scanned the link knows the secret.
            if result != Some(self.secret.as_str()) {
                return Heard::Nothing;
            }
            self.signer = Some(event.pubkey);
            return match self.asking(secp, &key, &event.pubkey, now, "get_public_key", json!([])) {
                Ok(sent) => Heard::Connected(sent),
                Err(why) => Heard::Failed(why),
            };
        };
        if said["id"].as_str() != Some(self.asked().as_str()) {
            return Heard::Nothing;
        }
        let result = match (result, error) {
            (Some("auth_url"), Some(url)) => return Heard::Open(url.to_string()),
            (_, Some(error)) => return Heard::Refused(error.to_string()),
            (None, None) => return Heard::Nothing,
            (Some(result), None) => result,
        };
        let Some(user) = self.user else {
            let Some(user) = unhex_text::<32>(result).or_else(|| identity::npub_key(result)) else {
                return Heard::Failed(format!("it named no key to sign with: {}", plain(result, 80)));
            };
            if user == self.to_sign.exit {
                return Heard::Failed(
                    "it would sign with the exit's own key, which says nothing of who runs it".into(),
                );
            }
            self.user = Some(user);
            let unsigned = self.to_sign.unsigned(&user).to_string();
            return match self.asking(secp, &key, &signer, now, "sign_event", json!([unsigned])) {
                Ok(sent) => Heard::Asked(sent),
                Err(why) => Heard::Failed(why),
            };
        };
        match serde_json::from_str::<Value>(result) {
            Err(_) => Heard::Failed("it is not an event".into()),
            Ok(signed) => match self.to_sign.checked(secp, &signed, now) {
                Ok((_, by)) if by != user => {
                    Heard::Failed("it is signed with another key than the one it named".into())
                }
                Ok((written, by)) => Heard::Signed(written, by),
                Err(why) => Heard::Failed(why),
            },
        }
    }
}

/// What a relay's thread tells the conversation: which relay, by its place.
enum FromRelay {
    /// Connected, and asked.
    Up(usize),
    /// Lost, or not reached, and why.
    Trouble(usize, String),
    /// It refused what was sent to it, and why; still connected.
    Refused(usize, String),
    Event(Value),
}

/// The conversation with a signer, through `located`: listened to until the
/// event comes back signed, or the signer says no, or the time is up.
/// `intro`, with the code, is written once a relay is reached.
fn converse(
    session: &mut Session,
    secp: &Secp256k1<All>,
    located: &[(&Relay, Vec<SocketAddr>)],
    tls: &Arc<rustls::ClientConfig>,
    intro: &str,
    around: &mut Around,
) -> Result<(Value, [u8; 32]), Stop> {
    // No `since`: the key is this run's, so nothing older is to it, and a
    // phone whose clock is behind is not passed over.
    let filter = json!({ "kinds": [NOSTR_CONNECT], "#p": [hex(&session.own.public)] });
    std::thread::scope(|scope| {
        let (tell, heard) = mpsc::channel();
        let mut says = Vec::new();
        for (index, (relay, at)) in located.iter().enumerate() {
            let (say, said) = mpsc::channel();
            says.push(say);
            let (tell, filter) = (tell.clone(), &filter);
            scope.spawn(move || keep_up(index, relay, at, tls, filter, &said, &tell));
        }
        drop(tell);
        let outcome = listen(session, secp, located, intro, &heard, &says, around);
        // Told so, each relay's thread closes its connection and ends.
        drop(says);
        outcome
    })
}

fn listen(
    session: &mut Session,
    secp: &Secp256k1<All>,
    located: &[(&Relay, Vec<SocketAddr>)],
    intro: &str,
    heard: &mpsc::Receiver<FromRelay>,
    says: &[mpsc::Sender<String>],
    around: &mut Around,
) -> Result<(Value, [u8; 32]), Stop> {
    let mut troubled = vec![false; located.len()];
    let (mut shown, mut connected) = (false, false);
    let mut opened: Vec<String> = Vec::new();
    // The last request: sent again through a relay that comes back, since
    // relays keep none of what passes between signer and client, and an
    // answer given while it was away is lost.
    let mut last: Option<String> = None;
    let mut deadline = Instant::now() + REACH_WAIT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Stop::Failed(match (shown, connected) {
                (false, _) => "no relay was reached in time".into(),
                (true, false) => format!(
                    "no signer connected within {} minutes: run it again, for a new code",
                    SCAN_WAIT.as_secs() / 60
                ),
                (true, true) => format!(
                    "the signer did not answer within {} minutes: was it approved there? Run it again, for a new code",
                    ANSWER_WAIT.as_secs() / 60
                ),
            }));
        }
        let message = match heard.recv_timeout(left) {
            Ok(message) => message,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(Stop::Failed("no relay is left to meet the signer at".into()));
            }
        };
        match message {
            FromRelay::Up(index) => {
                troubled[index] = false;
                if !shown {
                    let _ = around.err.write_all(intro.as_bytes());
                    shown = true;
                    deadline = Instant::now() + SCAN_WAIT;
                }
                if let Some(text) = &last {
                    let _ = says[index].send(text.clone());
                }
            }
            FromRelay::Trouble(index, why) => {
                // Said once each time a relay is lost, not at each try; and
                // tried again until the time to reach one is up.
                if !troubled[index] {
                    note!(around, "fips-exit-pay: {}: {}", plain(&located[index].0.url, 80), plain(&why, 160));
                }
                troubled[index] = true;
            }
            FromRelay::Refused(index, why) => {
                let url = plain(&located[index].0.url, 80);
                note!(around, "fips-exit-pay: {url}: it refused what was sent: {}", plain(&why, 160));
            }
            FromRelay::Event(event) => match session.hear(secp, &event, now()) {
                Heard::Nothing => {}
                Heard::Connected(sent) | Heard::Asked(sent) => {
                    if connected {
                        note!(around, "fips-exit-pay: it is asked to sign the event: approve it there.");
                    } else {
                        note!(around, "fips-exit-pay: a signer connected.");
                    }
                    let text = json!(["EVENT", sent]).to_string();
                    for say in says {
                        let _ = say.send(text.clone());
                    }
                    last = Some(text);
                    connected = true;
                    deadline = Instant::now() + ANSWER_WAIT;
                }
                Heard::Open(url) => {
                    // The page takes its own time: the answer is waited for
                    // anew.
                    deadline = Instant::now() + ANSWER_WAIT;
                    if !opened.contains(&url) {
                        note!(
                            around,
                            "fips-exit-pay: the signer asks for this to be opened first: {}",
                            plain(&url, 300)
                        );
                        opened.push(url);
                    }
                }
                Heard::Refused(why) => {
                    return Err(Stop::Failed(format!("the signer said no: {}", plain(&why, 200))));
                }
                Heard::Failed(why) => {
                    return Err(Stop::Failed(format!("what the signer sent back is not taken: {why}")));
                }
                Heard::Signed(written, signer) => return Ok((written, signer)),
            },
        }
    }
}

/// One relay, kept connected to until the conversation ends: what it is
/// told to send is sent, and what it gives under the subscription is told.
/// A relay that is lost is connected to again, and asked again.
fn keep_up(
    index: usize,
    relay: &Relay,
    at: &[SocketAddr],
    tls: &Arc<rustls::ClientConfig>,
    filter: &Value,
    said: &mpsc::Receiver<String>,
    tell: &mpsc::Sender<FromRelay>,
) {
    let mut unsent: VecDeque<String> = VecDeque::new();
    loop {
        let why = match find::open(relay, at, tls, find::CONNECT) {
            Ok(socket) => match talk(index, socket, filter, said, tell, &mut unsent) {
                Some(why) => why,
                None => return,
            },
            Err(why) => why,
        };
        if tell.send(FromRelay::Trouble(index, why)).is_err() {
            return;
        }
        match said.recv_timeout(AGAIN) {
            Ok(text) => unsent.push_back(text),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// One connection to a relay, until it is lost (why) or the conversation
/// ends (None).
fn talk(
    index: usize,
    mut socket: tungstenite::WebSocket<find::Stream>,
    filter: &Value,
    said: &mpsc::Receiver<String>,
    tell: &mpsc::Sender<FromRelay>,
    unsent: &mut VecDeque<String>,
) -> Option<String> {
    if let Err(e) = socket.send(Message::text(json!(["REQ", SUBSCRIPTION, filter]).to_string())) {
        return Some(e.to_string());
    }
    if tell.send(FromRelay::Up(index)).is_err() {
        return None;
    }
    let _ = socket.get_ref().tcp().set_read_timeout(Some(LISTEN));
    loop {
        loop {
            match said.try_recv() {
                Ok(text) => unsent.push_back(text),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    let _ = socket.send(Message::text(json!(["CLOSE", SUBSCRIPTION]).to_string()));
                    let _ = socket.close(None);
                    let _ = socket.flush();
                    return None;
                }
            }
        }
        while let Some(text) = unsent.front() {
            if let Err(e) = socket.send(Message::text(text.clone())) {
                return Some(e.to_string());
            }
            unsent.pop_front();
        }
        match socket.read() {
            Ok(Message::Text(text)) => {
                let Ok(Value::Array(message)) = serde_json::from_str::<Value>(text.as_str()) else { continue };
                let ours = message.get(1).and_then(Value::as_str) == Some(SUBSCRIPTION);
                match message.first().and_then(Value::as_str) {
                    Some("EVENT") if ours => {
                        let Some(event) = message.get(2) else { continue };
                        if tell.send(FromRelay::Event(event.clone())).is_err() {
                            return None;
                        }
                    }
                    Some("CLOSED") if ours => {
                        let why = message.get(2).and_then(Value::as_str).unwrap_or("");
                        return Some(format!("it refused: {}", plain(why, 120)));
                    }
                    Some("OK") if message.get(2) == Some(&Value::Bool(false)) => {
                        let why = message.get(3).and_then(Value::as_str).unwrap_or("");
                        if tell.send(FromRelay::Refused(index, why.to_string())).is_err() {
                            return None;
                        }
                    }
                    _ => {}
                }
            }
            Ok(Message::Close(_)) => return Some("it closed the connection".into()),
            Ok(_) => {}
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(e) => return Some(e.to_string()),
        }
    }
}

/// Encryption between two keys, as NIP-44 (version 2) has it: what a
/// signer and this program say to each other. Only messages of fewer than
/// 65536 bytes, which take its two-byte prefix: what is said here is far
/// shorter.
pub(crate) mod nip44 {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use chacha20::ChaCha20;
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use hkdf::Hkdf;
    use hmac::{Hmac, Mac};
    use secp256k1::{Parity, PublicKey, SecretKey, XOnlyPublicKey};
    use sha2::Sha256;

    /// The longest message, in bytes.
    pub const MAX: usize = 65_535;
    /// The longest payload of such a message: version, nonce, the padded
    /// text with its prefix, and the MAC, in base64.
    const MAX_DATA: usize = 1 + 32 + 2 + MAX + 1 + 32;

    /// The key `secret` and `public` share: the x of their ECDH point,
    /// unhashed, through HKDF's extract with the salt `nip44-v2`.
    pub fn conversation_key(secret: &SecretKey, public: &[u8; 32]) -> Result<[u8; 32], String> {
        let public = XOnlyPublicKey::from_slice(public).map_err(|_| "not a key".to_string())?;
        let point =
            secp256k1::ecdh::shared_secret_point(&PublicKey::from_x_only_public_key(public, Parity::Even), secret);
        let (key, _) = Hkdf::<Sha256>::extract(Some(b"nip44-v2"), &point[..32]);
        Ok(key.into())
    }

    /// The keys of one message: ChaCha20's key and nonce, and the MAC's key.
    fn message_keys(key: &[u8; 32], nonce: &[u8; 32]) -> ([u8; 32], [u8; 12], [u8; 32]) {
        let mut keys = [0u8; 76];
        let hkdf = Hkdf::<Sha256>::from_prk(key).expect("32 bytes are a PRK");
        hkdf.expand(nonce, &mut keys).expect("76 bytes are within what HKDF expands to");
        let (cipher, rest) = keys.split_at(32);
        let (nonce, mac) = rest.split_at(12);
        (cipher.try_into().unwrap(), nonce.try_into().unwrap(), mac.try_into().unwrap())
    }

    /// The length a message of `len` bytes is padded to.
    pub fn padded_len(len: usize) -> usize {
        if len <= 32 {
            return 32;
        }
        let next_power = 1usize << (usize::BITS - (len - 1).leading_zeros());
        let chunk = if next_power <= 256 { 32 } else { next_power / 8 };
        chunk * ((len - 1) / chunk + 1)
    }

    fn mac(key: &[u8; 32], nonce: &[u8; 32], ciphertext: &[u8]) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any length is a key");
        mac.update(nonce);
        mac.update(ciphertext);
        mac
    }

    /// `text`, encrypted with `key` and `nonce`, which is never to be used
    /// twice.
    pub fn encrypt(key: &[u8; 32], text: &str, nonce: [u8; 32]) -> Result<String, String> {
        let bytes = text.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX {
            return Err(format!("a message is 1 to {MAX} bytes"));
        }
        let mut padded = vec![0u8; 2 + padded_len(bytes.len())];
        padded[..2].copy_from_slice(&(bytes.len() as u16).to_be_bytes());
        padded[2..2 + bytes.len()].copy_from_slice(bytes);
        let (cipher, cipher_nonce, mac_key) = message_keys(key, &nonce);
        ChaCha20::new(&cipher.into(), &cipher_nonce.into()).apply_keystream(&mut padded);
        let mac = mac(&mac_key, &nonce, &padded).finalize().into_bytes();
        let mut data = Vec::with_capacity(1 + 32 + padded.len() + 32);
        data.push(2);
        data.extend_from_slice(&nonce);
        data.extend_from_slice(&padded);
        data.extend_from_slice(&mac);
        Ok(STANDARD.encode(data))
    }

    /// What `payload` says, if it was encrypted with `key`.
    pub fn decrypt(key: &[u8; 32], payload: &str) -> Result<String, String> {
        if payload.is_empty() || payload.starts_with('#') {
            return Err("unknown version".into());
        }
        if payload.len() < 132 || payload.len() > MAX_DATA.div_ceil(3) * 4 {
            return Err("invalid payload size".into());
        }
        let data = STANDARD.decode(payload).map_err(|_| "invalid base64".to_string())?;
        if data.len() < 99 || data.len() > MAX_DATA {
            return Err("invalid data size".into());
        }
        if data[0] != 2 {
            return Err(format!("unknown version {}", data[0]));
        }
        let nonce: [u8; 32] = data[1..33].try_into().unwrap();
        let (ciphertext, sent_mac) = data[33..].split_at(data.len() - 33 - 32);
        let (cipher, cipher_nonce, mac_key) = message_keys(key, &nonce);
        // Compared in constant time.
        mac(&mac_key, &nonce, ciphertext).verify_slice(sent_mac).map_err(|_| "invalid MAC".to_string())?;
        let mut padded = ciphertext.to_vec();
        ChaCha20::new(&cipher.into(), &cipher_nonce.into()).apply_keystream(&mut padded);
        let len = usize::from(u16::from_be_bytes([padded[0], padded[1]]));
        // A length of 0 begins the longer prefix, of messages not read here.
        if len == 0 || padded.len() != 2 + padded_len(len) {
            return Err("invalid padding".into());
        }
        String::from_utf8(padded[2..2 + len].to_vec()).map_err(|_| "not UTF-8".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn secret(n: u8) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[31] = n;
        SecretKey::from_slice(&bytes).unwrap()
    }

    fn own(secp: &Secp256k1<All>, n: u8) -> Own {
        Own::of(secp, secret(n))
    }

    fn unhex_vec(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    fn bytes32(text: &str) -> [u8; 32] {
        unhex_vec(text).try_into().unwrap()
    }

    #[test]
    fn what_is_said_is_encrypted_as_nip_44_s_vectors_say() {
        let vectors: Value = serde_json::from_str(include_str!("nip44-vectors.json")).unwrap();
        for pair in vectors["calc_padded_len"].as_array().unwrap() {
            let (len, padded) = (pair[0].as_u64().unwrap() as usize, pair[1].as_u64().unwrap() as usize);
            assert_eq!(nip44::padded_len(len), padded, "{len}");
        }
        for case in vectors["get_conversation_key"].as_array().unwrap() {
            let secret = SecretKey::from_slice(&unhex_vec(case["sec1"].as_str().unwrap())).unwrap();
            let key = nip44::conversation_key(&secret, &bytes32(case["pub2"].as_str().unwrap())).unwrap();
            assert_eq!(hex(&key), case["conversation_key"].as_str().unwrap());
        }
        let secp = Secp256k1::new();
        for case in vectors["encrypt_decrypt"].as_array().unwrap() {
            let (one, two) = (case["sec1"].as_str().unwrap(), case["sec2"].as_str().unwrap());
            let one = SecretKey::from_slice(&unhex_vec(one)).unwrap();
            let two = Own::of(&secp, SecretKey::from_slice(&unhex_vec(two)).unwrap());
            let key = nip44::conversation_key(&one, &two.public).unwrap();
            assert_eq!(hex(&key), case["conversation_key"].as_str().unwrap());
            // Either way round, the same key.
            assert_eq!(nip44::conversation_key(&two.secret, &Own::of(&secp, one).public).unwrap(), key);
            let (text, payload) = (case["plaintext"].as_str().unwrap(), case["payload"].as_str().unwrap());
            let nonce = bytes32(case["nonce"].as_str().unwrap());
            assert_eq!(nip44::encrypt(&key, text, nonce).unwrap(), payload, "{text}");
            assert_eq!(nip44::decrypt(&key, payload).unwrap(), text);
        }
        for case in vectors["invalid_decrypt"].as_array().unwrap() {
            let key = bytes32(case["conversation_key"].as_str().unwrap());
            let refused = nip44::decrypt(&key, case["payload"].as_str().unwrap());
            assert!(refused.is_err(), "{}", case["note"]);
        }
        for case in vectors["invalid_get_conversation_key"].as_array().unwrap() {
            let refused = SecretKey::from_slice(&unhex_vec(case["sec1"].as_str().unwrap()))
                .map_err(|_| String::new())
                .and_then(|secret| nip44::conversation_key(&secret, &bytes32(case["pub2"].as_str().unwrap())));
            assert!(refused.is_err(), "{}", case["note"]);
        }
        for len in vectors["invalid_encrypt_msg_lengths"].as_array().unwrap() {
            let text = "a".repeat(len.as_u64().unwrap() as usize);
            assert!(nip44::encrypt(&[1; 32], &text, [2; 32]).is_err(), "{len}");
        }
    }

    /// The event an exit prints, as `fips-exit operator` prints it.
    fn printed(exit: &[u8; 32], created_at: u64, days: u64) -> String {
        format!(
            r#"{{"kind": 30078, "created_at": {created_at}, "content": "", "tags": [["d", "fips-exit-operator"], ["p", "{}"], ["expiration", "{}"]]}}"#,
            hex(exit),
            created_at + days * 86_400
        )
    }

    #[test]
    fn only_the_event_an_exit_prints_for_its_operator_is_signed() {
        let secp = Secp256k1::new();
        let exit = own(&secp, 3).public;
        let created_at = NOW - 3600;
        let text = printed(&exit, created_at, 182);
        let to_sign = ToSign { exit, created_at, expiration: created_at + 182 * 86_400 };
        assert_eq!(ToSign::read(&text, NOW), Ok(to_sign.clone()));
        // As the exit printed it, with what it said to a person around it.
        let said = format!("fips-exit: sign this event with your own Nostr key ...\n{text}\n\n");
        assert_eq!(ToSign::read(&said, NOW), Ok(to_sign.clone()));
        // And as jq writes it out, over many lines.
        let pretty = serde_json::to_string_pretty(&serde_json::from_str::<Value>(&text).unwrap()).unwrap();
        assert_eq!(ToSign::read(&pretty, NOW), Ok(to_sign.clone()));
        let user = own(&secp, 5).public;
        assert_eq!(
            to_sign.unsigned(&user),
            json!({ "kind": KIND, "content": "", "created_at": created_at, "pubkey": hex(&user), "tags": [
                ["d", "fips-exit-operator"], ["p", hex(&exit)], ["expiration", (created_at + 182 * 86_400).to_string()],
            ]})
        );
        // The longest and the shortest that hold.
        assert!(ToSign::read(&printed(&exit, created_at, 366), NOW).is_ok());
        assert!(ToSign::read(&printed(&exit, NOW - 86_400 + ADVERT_SECS, 1), NOW).is_ok());
        let edited = |from: &str, to: &str| text.replacen(from, to, 1);
        let refused: Vec<(String, &str)> = vec![
            (String::new(), "no event in it"),
            (format!("{text}\n{text}"), "more than one"),
            ("{not json".into(), "not JSON"),
            (edited("30078", "1"), "of another kind"),
            (edited(r#""content": """#, r#""content": "hi""#), "says something"),
            (edited(r#""content": "","#, r#""content": "", "pubkey": "00","#), "its fields"),
            (edited(r#"["d", "fips-exit-operator"], "#, ""), "its tags"),
            (edited("fips-exit-operator", "fips-exit"), "its tags"),
            (edited(&hex(&exit), &hex(&exit).to_uppercase()), "no key"),
            (edited(r#"["expiration", ""#, r#"["expiration", "0"#), "not a time"),
            (printed(&exit, NOW + 601, 30), "ahead of this computer's clock"),
            (printed(&exit, created_at, 367), "longer than 366 days"),
            (printed(&exit, NOW - 86_400 + ADVERT_SECS - 1, 1), "before an advert made now would"),
            (edited(&format!(r#""{}"]]"#, created_at + 182 * 86_400), &format!(r#""{created_at}"]]"#)), "ends before"),
        ];
        for (text, why) in refused {
            let refused = ToSign::read(&text, NOW).unwrap_err();
            assert!(refused.contains(why), "{why}: {refused}");
        }
    }

    #[test]
    fn the_link_names_this_runs_key_where_to_meet_and_what_is_asked() {
        let relays = [find::relay("wss://relay.primal.net").unwrap(), find::relay("wss://relay.nsec.app/x?y").unwrap()];
        let relays: Vec<&Relay> = relays.iter().collect();
        assert_eq!(
            link(&[0xab; 32], &relays, "5ec7e7"),
            format!(
                "nostrconnect://{}?relay=wss%3A%2F%2Frelay.primal.net&relay=wss%3A%2F%2Frelay.nsec.app%2Fx%3Fy\
                 &secret=5ec7e7&name=fips-exit&perms=sign_event%3A30078",
                "ab".repeat(32)
            )
        );
    }

    /// What `from` says to `to`, as a signer and a client say it: an event
    /// whose content is encrypted to the two.
    fn says(secp: &Secp256k1<All>, from: &Own, to: &[u8; 32], message: &Value) -> Value {
        let key = nip44::conversation_key(&from.secret, to).unwrap();
        let content = nip44::encrypt(&key, &message.to_string(), random().unwrap()).unwrap();
        from.event(secp, NOW, NOSTR_CONNECT, json!([["p", hex(to)]]), &content).unwrap()
    }

    /// What `event` says to `to`.
    fn heard_by(to: &Own, event: &Value) -> Value {
        let from = bytes32(event["pubkey"].as_str().unwrap());
        let key = nip44::conversation_key(&to.secret, &from).unwrap();
        serde_json::from_str(&nip44::decrypt(&key, event["content"].as_str().unwrap()).unwrap()).unwrap()
    }

    /// The event `to_sign` asks for, signed by `user`, as a signer sends it
    /// back.
    fn signed_by(secp: &Secp256k1<All>, user: &Own, unsigned: &Value) -> Value {
        user.event(secp, unsigned["created_at"].as_u64().unwrap(), u64::from(KIND), unsigned["tags"].clone(), "")
            .unwrap()
    }

    /// A run's conversation, for an event printed an hour before `at`.
    fn session(secp: &Secp256k1<All>, at: u64) -> (Session, Own, ToSign) {
        let exit = own(secp, 3).public;
        let to_sign = ToSign { exit, created_at: at - 3600, expiration: at - 3600 + 182 * 86_400 };
        let client = own(secp, 9);
        let session = Session::new(own(secp, 9), "5ec7e7".into(), "r1".into(), to_sign.clone());
        (session, client, to_sign)
    }

    /// What a signer (`phone`) answers to `sent`, signing with `user`: the
    /// key it signs with, or the event signed.
    fn answer_of(secp: &Secp256k1<All>, phone: &Own, user: &Own, sent: &Value) -> Value {
        let asking = heard_by(phone, sent);
        let result = match asking["method"].as_str().unwrap() {
            "get_public_key" => hex(&user.public),
            "sign_event" => {
                let unsigned: Value = serde_json::from_str(asking["params"][0].as_str().unwrap()).unwrap();
                signed_by(secp, user, &unsigned).to_string()
            }
            other => panic!("{other}"),
        };
        json!({ "id": asking["id"], "result": result })
    }

    #[test]
    fn a_signer_that_says_the_secret_back_names_its_key_and_signs_the_event() {
        let secp = Secp256k1::new();
        let (mut session, client, to_sign) = session(&secp, NOW);
        // A signer whose key is not the one it signs with, as NIP-46 allows.
        let (phone, user) = (own(&secp, 5), own(&secp, 6));
        let to_client = |from: &Own, message: Value| says(&secp, from, &client.public, &message);
        let connect = |result: &str| to_client(&phone, json!({ "id": "c", "result": result }));
        // Who does not know the secret is not listened to; nor is what is
        // not to this run, or not signed.
        assert_eq!(session.hear(&secp, &connect("ack"), NOW), Heard::Nothing);
        assert_eq!(
            session.hear(&secp, &says(&secp, &phone, &[7; 32], &json!({ "result": "5ec7e7" })), NOW),
            Heard::Nothing
        );
        let mut forged = connect("5ec7e7");
        forged["content"] = json!("changed");
        assert_eq!(session.hear(&secp, &forged, NOW), Heard::Nothing);
        let Heard::Connected(sent) = session.hear(&secp, &connect("5ec7e7"), NOW) else { panic!("not connected") };
        // What is sent asks the signer, and only it, which key it signs with.
        assert!(verified(&secp, &sent).is_some());
        assert_eq!((&sent["kind"], &sent["tags"]), (&json!(NOSTR_CONNECT), &json!([["p", hex(&phone.public)]])));
        assert_eq!(sent["pubkey"], json!(hex(&client.public)));
        assert_eq!(heard_by(&phone, &sent), json!({ "id": "r1-key", "method": "get_public_key", "params": [] }));
        // Another key, and another request's answer, are not listened to.
        let named = answer_of(&secp, &phone, &user, &sent);
        assert_eq!(session.hear(&secp, &to_client(&own(&secp, 7), named.clone()), NOW), Heard::Nothing);
        assert_eq!(session.hear(&secp, &to_client(&phone, json!({ "id": "r2", "error": "no" })), NOW), Heard::Nothing);
        // A page to open is said once, however many relays bring it.
        let challenge =
            to_client(&phone, json!({ "id": "r1-key", "result": "auth_url", "error": "https://example.com/a" }));
        assert_eq!(session.hear(&secp, &challenge, NOW), Heard::Open("https://example.com/a".into()));
        assert_eq!(session.hear(&secp, &challenge, NOW), Heard::Nothing);
        let Heard::Asked(sent) = session.hear(&secp, &to_client(&phone, named), NOW) else { panic!("not asked") };
        // It is asked for the event as the exit printed it, by the key named.
        let asking = heard_by(&phone, &sent);
        assert_eq!((&asking["id"], &asking["method"]), (&json!("r1-sign"), &json!("sign_event")));
        let unsigned: Value = serde_json::from_str(asking["params"][0].as_str().unwrap()).unwrap();
        assert_eq!(unsigned, to_sign.unsigned(&user.public));
        assert_eq!(unsigned["pubkey"], json!(hex(&user.public)));
        let done = answer_of(&secp, &phone, &user, &sent);
        let signed: Value = serde_json::from_str(done["result"].as_str().unwrap()).unwrap();
        let Heard::Signed(written, signer) = session.hear(&secp, &to_client(&phone, done), NOW) else {
            panic!("not signed")
        };
        assert_eq!((written, signer), (signed, user.public));
    }

    /// What a run hears last when the signer (key 5) names its key as
    /// `named` says, and answers the request to sign as `answer` says.
    fn last_heard(secp: &Secp256k1<All>, named: Value, answer: &dyn Fn(&Own, &Value) -> Value) -> Heard {
        let (mut session, client, _) = session(secp, NOW);
        let phone = own(secp, 5);
        let to_client = |message: &Value| says(secp, &phone, &client.public, message);
        let Heard::Connected(_) = session.hear(secp, &to_client(&json!({ "id": "c", "result": "5ec7e7" })), NOW) else {
            panic!("not connected")
        };
        let sent = match session.hear(secp, &to_client(&named), NOW) {
            Heard::Asked(sent) => sent,
            other => return other,
        };
        let unsigned: Value = serde_json::from_str(heard_by(&phone, &sent)["params"][0].as_str().unwrap()).unwrap();
        session.hear(secp, &to_client(&answer(&phone, &unsigned)), NOW)
    }

    #[test]
    fn what_comes_back_is_taken_only_if_it_is_the_event_and_holds() {
        let secp = Secp256k1::new();
        let named = |result: String| json!({ "id": "r1-key", "result": result });
        let its_own = named(hex(&own(&secp, 5).public));
        // What is heard when the key is named; the same answer heard
        // again (through another relay) is nothing.
        let as_named = |named: Value| {
            let (mut session, client, _) = session(&secp, NOW);
            let phone = own(&secp, 5);
            let to_client = |message: &Value| says(&secp, &phone, &client.public, message);
            assert!(matches!(
                session.hear(&secp, &to_client(&json!({ "id": "c", "result": "5ec7e7" })), NOW),
                Heard::Connected(_)
            ));
            session.hear(&secp, &to_client(&named), NOW)
        };
        assert_eq!(
            as_named(json!({ "id": "r1-key", "result": "", "error": "user rejected" })),
            Heard::Refused("user rejected".into())
        );
        assert_eq!(as_named(named("ab".into())), Heard::Failed("it named no key to sign with: ab".into()));
        // An npub is a key named, if not as NIP-46 writes it.
        assert!(matches!(as_named(named(npub_of(&own(&secp, 5).public))), Heard::Asked(_)));
        let exits = as_named(named(hex(&own(&secp, 3).public)));
        assert!(matches!(&exits, Heard::Failed(why) if why.contains("the exit's own key")), "{exits:?}");

        assert_eq!(
            last_heard(
                &secp,
                its_own.clone(),
                &|_, _| json!({ "id": "r1-sign", "result": "", "error": "user rejected" })
            ),
            Heard::Refused("user rejected".into())
        );
        assert_eq!(
            last_heard(&secp, its_own.clone(), &|_, _| json!({ "id": "r1-sign", "result": "{" })),
            Heard::Failed("it is not an event".into())
        );
        let failed = |answer: &dyn Fn(&Own, &Value) -> Value| match last_heard(
            &secp,
            its_own.clone(),
            &|phone, unsigned| json!({ "id": "r1-sign", "result": answer(phone, unsigned).to_string() }),
        ) {
            Heard::Failed(why) => why,
            other => panic!("{other:?}"),
        };
        // Another event: another end, another time, something said.
        let changes: [(&str, Value); 3] =
            [("/tags/2/1", json!((NOW + 86_400).to_string())), ("/created_at", json!(NOW)), ("/content", json!("hi"))];
        for (field, to) in changes {
            let why = failed(&|phone: &Own, unsigned: &Value| {
                let mut unsigned = unsigned.clone();
                *unsigned.pointer_mut(field).unwrap() = to.clone();
                let (created_at, content) =
                    (unsigned["created_at"].as_u64().unwrap(), unsigned["content"].as_str().unwrap());
                phone.event(&secp, created_at, u64::from(KIND), unsigned["tags"].clone(), content).unwrap()
            });
            assert!(why.contains("not the event that was asked"), "{field}: {why}");
        }
        // Signed with the exit's own key, or another than the one named; or
        // not signed as it says.
        assert!(failed(&|_, unsigned| signed_by(&secp, &own(&secp, 3), unsigned)).contains("the exit's own key"));
        let another = failed(&|_, unsigned| signed_by(&secp, &own(&secp, 6), unsigned));
        assert!(another.contains("another key than the one it named"), "{another}");
        let forged = failed(&|phone, unsigned| {
            let mut signed = signed_by(&secp, phone, unsigned);
            signed["sig"] = signed_by(&secp, &own(&secp, 6), unsigned)["sig"].clone();
            signed
        });
        assert!(forged.contains("does not hold"), "{forged}");
    }

    #[test]
    fn what_is_written_out_outlasts_an_advert_made_then() {
        let secp = Secp256k1::new();
        let (_, _, to_sign) = session(&secp, NOW);
        let user = own(&secp, 5);
        let signed = signed_by(&secp, &user, &to_sign.unsigned(&user.public));
        assert!(to_sign.checked(&secp, &signed, NOW).is_ok());
        assert!(to_sign.checked(&secp, &signed, to_sign.expiration - ADVERT_SECS).is_ok());
        // A run waits a while: what is left by then may be too short.
        let late = to_sign.checked(&secp, &signed, to_sign.expiration - ADVERT_SECS + 1).unwrap_err();
        assert!(late.contains("before an advert made now would"), "{late}");
    }

    /// Around a run, with what it writes kept.
    fn around<'a>(out: &'a mut Vec<u8>, err: &'a mut Vec<u8>, input: &'a mut dyn Read) -> Around<'a> {
        Around {
            out,
            err,
            input,
            env: &|_| None,
            resolve: &|_, _| Err(std::io::Error::other("no such host")),
            tty: false,
            pace: None,
            client_config: "/nonexistent/client.conf",
            lan: &|_| Ok(Vec::new()),
        }
    }

    /// The next message a relay is sent.
    fn read_from(socket: &mut tungstenite::WebSocket<std::net::TcpStream>) -> Value {
        serde_json::from_str(socket.read().unwrap().into_text().unwrap().as_str()).unwrap()
    }

    #[test]
    fn a_signer_is_met_at_a_relay_and_the_event_comes_back_signed() {
        let secp = Secp256k1::new();
        // This one is heard at this computer's time.
        let (mut session, _, _) = session(&secp, now());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        // A relay that is the signer as well, as a phone scanning the link
        // would be: it says the secret back, and signs what it is asked.
        let relay_and_phone = std::thread::spawn(move || {
            let secp = Secp256k1::new();
            let phone = own(&secp, 5);
            let (stream, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            let question = read_from(&mut socket);
            assert_eq!((&question[0], &question[2]["kinds"]), (&json!("REQ"), &json!([NOSTR_CONNECT])));
            let (subscription, client) = (question[1].clone(), bytes32(question[2]["#p"][0].as_str().unwrap()));
            let connect = says(&secp, &phone, &client, &json!({ "id": "c", "result": "5ec7e7" }));
            socket.send(Message::text(json!(["EVENT", subscription, connect]).to_string())).unwrap();
            // Asked which key it signs with, and then for the event.
            let mut signed = Value::Null;
            for _ in 0..2 {
                let sent = read_from(&mut socket);
                assert_eq!(sent[0], json!("EVENT"));
                socket.send(Message::text(json!(["OK", sent[1]["id"], true, ""]).to_string())).unwrap();
                let answer = answer_of(&secp, &phone, &phone, &sent[1]);
                if let Ok(event) = serde_json::from_str::<Value>(answer["result"].as_str().unwrap()) {
                    signed = event;
                }
                let answer = says(&secp, &phone, &client, &answer);
                socket.send(Message::text(json!(["EVENT", subscription, answer]).to_string())).unwrap();
            }
            // The subscription is taken back, and the connection closed.
            let closing = read_from(&mut socket);
            assert_eq!(closing, json!(["CLOSE", subscription]));
            signed
        });
        let relay = find::relay(&format!("ws://{}.fips", npub_of(&own(&secp, 8).public))).unwrap();
        let tls = find::tls_config().unwrap();
        let (mut out, mut err, mut input) = (Vec::new(), Vec::new(), std::io::empty());
        let outcome = converse(
            &mut session,
            &secp,
            &[(&relay, vec![at])],
            &tls,
            "Scan this.\n",
            &mut around(&mut out, &mut err, &mut input),
        );
        let signed = relay_and_phone.join().unwrap();
        let err = String::from_utf8(err).unwrap();
        assert_eq!(outcome, Ok((signed, own(&secp, 5).public)), "{err}");
        assert!(
            err.starts_with("Scan this.\nfips-exit-pay: a signer connected.\nfips-exit-pay: it is asked to sign"),
            "{err}"
        );
    }

    #[test]
    fn sign_reads_the_event_and_says_what_stops_it() {
        let secp = Secp256k1::new();
        let run = |args: &[&str], input: &str| {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut input = input.as_bytes();
            let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
            let ended = crate::run(&args, &mut around(&mut out, &mut err, &mut input));
            (ended, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
        };
        let (ended, _, err) = run(&["sign"], "");
        assert_eq!(ended, crate::USAGE);
        assert!(err.contains("sign: which event?"), "{err}");
        let (ended, _, err) = run(&["sign", "-", "--json"], "");
        assert_eq!(ended, crate::USAGE);
        assert!(err.contains("sign takes no --json"), "{err}");
        let (ended, _, err) = run(&["sign", "-"], "{}");
        assert_eq!(ended, crate::FAILED);
        assert!(err.contains("-: not the event an exit prints"), "{err}");
        let (ended, _, err) = run(&["sign", "/nonexistent/event.json"], "");
        assert_eq!(ended, crate::FAILED);
        assert!(err.contains("/nonexistent/event.json: No such file"), "{err}");
        // Read from standard input, and checked; then no relay is reached
        // here, and nothing is shown to scan.
        let text = printed(&own(&secp, 3).public, now() - 60, 30);
        let (ended, out, err) = run(&["sign", "-"], &text);
        assert_eq!((ended, out.as_str()), (crate::FAILED, ""));
        assert!(
            err.contains("wss://relay.primal.net: no such host") && err.contains("no relay to meet a signer at"),
            "{err}"
        );
        assert!(!err.contains("nostrconnect://"), "{err}");
    }
}
