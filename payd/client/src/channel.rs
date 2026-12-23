//! Paying an exit as it goes, by a payment channel (docs/paid-exit.md,
//! *Channels*).
//!
//! ```text
//! fips-exit-pay channel <exit> open --token-file <file>   lock a token's ecash in a channel to the exit
//! fips-exit-pay channel <exit> pay <sat>                  pay that much more through it: it buys bytes
//! fips-exit-pay channel <exit> keep                       pay as it is used, a little ahead, until it is used up
//! fips-exit-pay channel <exit>                            where the channel is
//! fips-exit-pay channel <exit> close                      end it: what is left comes home as a token
//! ```
//!
//! A channel is ecash locked at a mint so that the exit and this node
//! spend it only together, until it expires. Paying is signing over a
//! little more of it, which goes to the exit over the mesh and to nobody
//! else; the exit takes the last of those to the mint, once. What it was
//! not paid comes home.
//!
//! Where the exit gives change, the exit locks the channel (`fund`,
//! docs/paying-offline.md): it swaps the token at the mint for what is
//! locked and this node's change, in the keyset it passes on, and this node
//! checks both by the mint's DLEQ proofs. No mint is asked to open it.
//!
//! **This build holds money**, unlike the one without channels: the key of
//! the channel and the proofs of what is locked are in the file of what is
//! kept for the exit, and so is the token that comes home. Whoever reads
//! that file has them. **The mint is asked from this node's own address**,
//! over the internet and not over the mesh.
//!
//! Where the exit gives tokens (docs/reputation.md, *Payment channels*),
//! a channel is given them for each 100 sat or more it paid since its last
//! ones, asked after the payment, and for what is left at its close: kept
//! in `reports`, under one report key for the channel, as a purchase's
//! are (`tokens`).
//!
//! What can be lost: what was signed over and not yet used, if the exit
//! stops serving; and the use of what is locked until the channel expires,
//! if the exit never closes it. Nothing more, at a mint that is not the
//! exit's own and does what a mint must — which the payer cannot check,
//! and the exit says it did.

use cashu::nuts::{BlindSignature, Proof, PublicKey};
use fips_exit_channel::DRAFT;

use super::*;
use crate::mint::{self, Mint};
use crate::payer::{self, AFTER, Back, How, NotLocked, Record, Said, State, Wanted};

/// What the exit turns a channel it is asked to lock away for before
/// anything goes to the mint (`fund`): its refusals, and an order's.
const BEFORE_THE_MINT: [&str; 18] = [
    "no-channels",
    "bad-request",
    "not-taken",
    "no-key",
    "too-many",
    "token",
    "mint",
    "mint-away",
    "too-little",
    "too-much",
    "change",
    "used",
    "full",
    "taken-back",
    "listed",
    "no-ipv4",
    "exit-down",
    "not-sold",
];

/// How long a channel lasts where nothing else is said, in hours. The exit
/// closes one at half its life, twelve hours at the most: a day is the
/// least that is open that long.
const HOURS: u64 = 24;
/// A channel's life is chosen this far inside what the exit takes, in
/// seconds: its clock and this one differ, and locking takes a moment.
const EDGE: u64 = 600;
/// `keep` has this much paid ahead at the least, in MB, and pays up to
/// twice that when there is less.
const AHEAD: u64 = 50;
/// How often the exit is asked whether it has closed a channel it was
/// asked to close.
const CLOSING: u32 = 24;

pub(crate) const USAGE: &str = "
  channel <exit> open --token-file <file>
                                     lock the token's ecash in a payment channel to the exit
            --hours <n>                how long it lasts at the most (24)
            --sat <n>                  the most it may pay: the rest of the token comes back
            --add                      what it pays buys bytes for the package whose key is kept (or given)
  channel <exit> pay <sat>           pay that much more through the channel: it buys bytes
  channel <exit> keep                pay as it is used, a little ahead, until it is used up
            --ahead <MB>               how much is paid ahead at the least (50)
  channel <exit>                     where the channel is
  channel <exit> close               end it: what is left of it comes home, as a token
            --relays \"<url> ...\"       (pay, keep, close) where the exit's certificate of its token keys is read
  channel <exit> forget              set aside what is kept of a channel that cannot be ended
";

impl Asked {
    /// Is a `channel` command asked as it is to be asked?
    pub(crate) fn channel_rightly(&self) -> Result<(), Stop> {
        let usage = |why: &str| Err(Stop::Usage(why.to_string()));
        let number = |flag: &str| match self.value(flag) {
            Some(value) if value.parse::<u64>().map_or(true, |n| n == 0) => {
                Err(Stop::Usage(format!("{flag}: a number, and more than none")))
            }
            _ => Ok(()),
        };
        match self.words.get(2).map(String::as_str) {
            None => self.takes(&[], 0, 0)?,
            Some("open") => {
                self.takes(&["--token-file", "--hours", "--sat", "--add", "--key-file", "--package"], 1, 1)?;
                if ["--key-file", "--package"].iter().any(|flag| self.has(flag)) && !self.has("--add") {
                    return usage("channel open: a key is for adding to its package: say --add as well");
                }
                number("--hours")?;
                number("--sat")?;
            }
            Some("pay") => {
                self.takes(&["--relays"], 2, 2)?;
                if self.words[3].parse::<u64>().map_or(true, |sat| sat == 0) {
                    return usage("channel pay: how many sat? A number, and more than none");
                }
            }
            Some("keep") => {
                self.takes(&["--ahead", "--relays"], 1, 1)?;
                number("--ahead")?;
            }
            Some("close") => self.takes(&["--relays"], 1, 1)?,
            Some("forget") => self.takes(&[], 1, 1)?,
            Some(other) => {
                return Err(Stop::Usage(format!(
                    "channel: {} is none of open, pay, keep, close, forget",
                    plain(other, 40)
                )));
            }
        }
        Ok(())
    }
}

/// The first of a channel's name, for a person: enough to know it by.
fn short(id: &str) -> String {
    format!("{:.16}", id)
}

impl Run {
    pub(crate) fn channel(&self, around: &mut Around) -> Result<u8, Stop> {
        match self.asked.words.get(2).map(String::as_str) {
            None => self.channel_shown(around),
            Some("open") => self.channel_open(around),
            Some("pay") => {
                let sat = self.asked.words[3].parse().unwrap_or(0);
                let mut record = self.channel_open_here()?;
                let view = self.channel_pay(&mut record, sat)?;
                self.channel_said(around, &record, &view);
                #[cfg(feature = "find")]
                self.channel_tokens(around, &record, &view);
                Ok(DONE)
            }
            Some("keep") => self.channel_keep(around),
            Some("close") => self.channel_close(around),
            _ => self.channel_forget(around),
        }
    }

    /// The channel under way at this exit, as it is kept.
    fn channel_kept(&self) -> Result<Option<Record>, Stop> {
        let Some(kept) = self.kept.channel(&self.exit.npub) else { return Ok(None) };
        Record::read(&kept).map(Some).map_err(|why| {
            Stop::Failed(format!(
                "what is kept of a channel at this exit is not whole ({why}): it is left as it is{}",
                self.kept.file(&self.exit.npub).map(|file| format!(", in {}", file.display())).unwrap_or_default()
            ))
        })
    }

    /// The channel the exit took, or why there is none to pay through.
    fn channel_open_here(&self) -> Result<Record, Stop> {
        match self.channel_kept()? {
            Some(record) if record.state == State::Open => Ok(record),
            Some(_) => Err(Stop::Failed(format!(
                "the channel kept for this exit is not open there yet: `channel {} open` goes on with it",
                self.exit.npub
            ))),
            None => Err(Stop::Failed(format!(
                "no channel is kept for this exit: `channel {} open --token-file <file>` opens one",
                self.exit.npub
            ))),
        }
    }

    fn channel_keep_record(&self, record: &Record) -> Result<(), Stop> {
        self.kept.keep_channel(&self.exit.npub, &record.written()).map(|_| ()).map_err(Stop::Failed)
    }

    /// What became of what is locked, said with every refusal after it is.
    fn locked_said(&self, record: &Record) -> String {
        format!(
            "What is locked ({} sat) is not lost: after {} `channel {} close` takes it back",
            record.params.funding,
            date(record.params.expiry + AFTER),
            self.exit.npub
        )
    }

    /// A channel of `token`, as the exit's terms and the token's mint
    /// allow one: written down, and nothing sent yet.
    fn channel_planned(&self, around: &mut Around, token: &str, add: Option<String>) -> Result<Record, Stop> {
        let failed = |why: String| Stop::Failed(why);
        let terms = self.terms_of()?;
        let offer = &terms["channel"];
        let named = terms["methods"].as_array().is_some_and(|ways| ways.iter().any(|way| way == "channel"));
        if !named || !offer.is_object() {
            return Err(failed("the exit takes no payment channel just now".into()));
        }
        if offer["draft"].as_str() != Some(DRAFT) {
            return Err(failed(format!(
                "the exit takes channels as another revision of their draft has them ({}) than this program makes \
                 ({DRAFT:.12}): nothing is locked",
                text(offer, "draft", 12)
            )));
        }
        if offer["unit"].as_str() != Some("sat") {
            return Err(failed("the exit takes channels in another unit than sat".into()));
        }
        let receiver = offer["pubkey"]
            .as_str()
            .and_then(|key| PublicKey::from_hex(key).ok())
            .ok_or_else(|| failed("the exit names no key for channels".into()))?;
        let of = payer::mint_of(token).map_err(|why| failed(why.to_string()))?;
        let taken: Vec<String> = offer["mints"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .take(8)
            .filter_map(|mint| mint::name(mint).ok())
            .collect();
        if !taken.contains(&of) {
            return Err(failed(format!(
                "the token is of {of}, and the exit takes channels at {}",
                if taken.is_empty() { "no mint".to_string() } else { taken.join(", ") }
            )));
        }
        // How long: inside what the exit takes, by a margin.
        let (least, most) = (offer["life_least"].as_u64().unwrap_or(0), offer["life_most"].as_u64().unwrap_or(0));
        let (from, to) = (least.saturating_add(EDGE), most.saturating_sub(EDGE));
        if from > to {
            return Err(failed("the exit names no length of life a channel could have".into()));
        }
        let life = match self.asked.value("--hours").and_then(|hours| hours.parse::<u64>().ok()) {
            // At the most: less where the exit takes no more.
            Some(hours) => match hours.saturating_mul(3600).min(to) {
                life if life >= from => life,
                _ => {
                    return Err(failed(format!(
                        "the exit takes no channel that lasts less than {} minutes: --hours {} or more",
                        from.div_ceil(60),
                        from.div_ceil(3600)
                    )));
                }
            },
            None => (HOURS * 3600).clamp(from, to),
        };
        // A package that outlasts the exit's time is not paid into there:
        // known before anything is locked.
        if let (Some(key), Some(ends)) = (&add, offer["until"].as_u64()) {
            let answer = ask(&self.exit, "POST", "/v1/package", Some(&json!({ "key": key })), QUESTION)?;
            if answer.status != 200 {
                return Err(failed(refusal(&answer)));
            }
            if answer.body["until"].as_u64().is_none_or(|until| until == 0 || until > ends) {
                return Err(failed(format!(
                    "the exit serves until {}, and the package to add to ends later: no channel pays into it",
                    date(ends)
                )));
            }
        }
        let wished = self.asked.value("--sat").and_then(|sat| sat.parse::<u64>().ok()).unwrap_or(u64::MAX);
        let most = offer["capacity_most"].as_u64().unwrap_or(0).min(wished);
        if most == 0 {
            return Err(failed("the exit names no amount a channel could be of".into()));
        }
        let now = now();
        let wanted = Wanted { receiver, most, now, expiry: now + life };
        // Locked by the exit where it gives change: no mint is asked. Else
        // at the mint, by this node.
        let by_exit = match terms["change"].as_bool() == Some(true) {
            true => self.channel_by_exit(token, &wanted),
            false => Err("the exit gives no change".into()),
        };
        let mut record = match by_exit {
            Ok(record) => record,
            Err(why) => {
                if !self.json() {
                    note!(around, "fips-exit-pay: the channel is locked at the mint by this node: {why}");
                }
                let mint = Mint::at(&of).map_err(failed)?;
                payer::plan(&mint, token, &wanted).map_err(failed)?
            }
        };
        record.add = add;
        // Written down before anything is sent: the key is what brings
        // back what is locked.
        self.kept
            .keep_channel(&self.exit.npub, &record.written())
            .map_err(|why| failed(format!("{why}. Nothing was sent to anyone")))?;
        if !self.json() {
            say!(
                around,
                "a channel that can pay {} sat, at {}, until {}",
                record.params.capacity,
                plain(&record.params.mint, 200),
                date(record.params.expiry)
            );
            let fees = record.params.funding - record.params.capacity;
            match fees {
                0 => say!(around, "  {} sat of the token are locked for it", record.params.funding),
                fees => say!(
                    around,
                    "  {} sat of the token are locked for it: {fees} of them for the mint's fees when it ends",
                    record.params.funding
                ),
            }
            if record.over > 0 {
                say!(around, "  {} sat of the token are not locked, and come home with what is left", record.over);
            }
        }
        Ok(record)
    }

    /// A channel of `token` that the exit locks, in the keyset its mint
    /// signs with as the exit passes it on; or why not.
    fn channel_by_exit(&self, token: &str, wanted: &Wanted) -> Result<Record, String> {
        let mint = crate::change::mint_of(token)?;
        let all = match ask(&self.exit, "GET", "/v1/mints/keys", None, QUESTION) {
            Ok(answer) if answer.status == 200 => answer.body,
            Ok(answer) => return Err(refusal(&answer)),
            Err(failed) => return Err(failed.said().to_string()),
        };
        let keyset = crate::change::relayed(&all, &mint)?;
        payer::plan_by_exit(&keyset, token, wanted)
    }

    /// Have the exit lock `record` (`fund`): it swaps the token at the
    /// mint for the channel's funding and this node's change, and the
    /// channel is open there with nothing signed. `fresh`: nothing of it
    /// was sent by any run before this one.
    fn channel_fund(&self, around: &mut Around, record: &mut Record, fresh: bool) -> Result<(), Stop> {
        let asked = payer::fund_asked(record).map_err(Stop::Failed)?;
        let again =
            format!("run the same again; or `channel {} close`, which asks the mint what became of it", self.exit.npub);
        let view = match self.channel_sent(&asked) {
            Ok(Ok(view)) => view,
            // Turned away, the first time, for what the exit looks at before
            // anything goes to the mint: the key opens nothing. It is set
            // aside all the same, and not thrown away.
            Ok(Err(answer)) if fresh && BEFORE_THE_MINT.contains(&answer.body["code"].as_str().unwrap_or_default()) => {
                self.channel_aside(record.written(), "not-locked")?;
                return Err(Stop::Failed(format!(
                    "the exit did not lock the channel: {}. The token is untouched; what was kept of the channel is \
                     set aside",
                    refusal(&answer)
                )));
            }
            Ok(Err(answer)) if answer.body["code"] == "not-yet" || answer.status >= 500 => {
                return Err(Stop::Waiting(format!("{}: {again}", refusal(&answer))));
            }
            Ok(Err(answer)) => {
                return Err(Stop::Failed(format!(
                    "the exit did not lock the channel: {}. A run before this one sent the same, and what is kept of it stays: {again}",
                    refusal(&answer)
                )));
            }
            Err(Stop::Waiting(why)) => return Err(Stop::Waiting(format!("{why}: {again}"))),
            Err(other) => return Err(other),
        };
        if view["funding"].is_null() {
            return Err(Stop::Waiting(format!("the exit is locking it still: {again}")));
        }
        payer::funded(record, &view)
            .map_err(|why| Stop::Failed(format!("{why}. What is kept of the channel stays: {again}")))?;
        if record.change_due {
            // Asked of the mint now where it can be, else when it is closed.
            if let Ok(mint) = Mint::at(&record.params.mint) {
                let _ = payer::change_found(&mint, record);
            }
        }
        // Open there, with nothing signed: the first signature, of nothing.
        record.state = State::Open;
        self.channel_keep_record(record)?;
        if !self.json() {
            say!(around, "locked at the mint by the exit");
        }
        Ok(())
    }

    fn channel_open(&self, around: &mut Around) -> Result<u8, Stop> {
        let given = match self.asked.value("--token-file") {
            Some(file) => Some(token_from(file, around)?),
            None => None,
        };
        let key = if self.asked.has("--add") { Some(self.key_to_use(around)?.0) } else { None };
        let (mut record, fresh) = match (self.channel_kept()?, given) {
            (Some(record), Some(given)) if given != record.token => {
                return Err(Stop::Failed(format!(
                    "a channel is under way at this exit already, of another token: `channel {0} open` without a \
                     token goes on with it, and `channel {0} close` ends it. The token that was given is untouched",
                    self.exit.npub
                )));
            }
            (Some(record), _) => {
                // What it pays into was said when it was made, and the exit
                // is told the same each time: not something else now.
                if key.is_some() && key != record.add {
                    return Err(Stop::Failed(format!(
                        "the channel under way at this exit was made {}: `channel {} open` goes on with it as it is",
                        if record.add.is_some() { "to add to another package" } else { "without --add" },
                        self.exit.npub
                    )));
                }
                (record, false)
            }
            (None, None) => return Err(Stop::Usage("channel open: of which token? --token-file <file>".into())),
            (None, Some(token)) => (self.channel_planned(around, &token, key)?, true),
        };
        let view = match record.state {
            State::Locking if record.by_exit => {
                self.channel_fund(around, &mut record, fresh)?;
                self.channel_paid(&record)?
            }
            State::Locking => {
                let mint = Mint::at(&record.params.mint).map_err(Stop::Failed)?;
                self.channel_lock(around, &mint, &mut record, fresh)?;
                self.channel_offered(&mut record)?
            }
            State::Open => self.channel_asked(&record)?,
            State::Locked => self.channel_offered(&mut record)?,
        };
        self.channel_said(around, &record, &view);
        Ok(DONE)
    }

    /// Lock `record` at its mint. `fresh`: nothing of it was sent by any
    /// run before this one.
    fn channel_lock(&self, around: &mut Around, mint: &Mint, record: &mut Record, fresh: bool) -> Result<(), Stop> {
        match payer::lock(mint, record) {
            Ok(()) => {
                self.channel_keep_record(record)?;
                if !self.json() {
                    say!(around, "locked at the mint");
                }
                Ok(())
            }
            // Nothing of this channel was ever sent to the mint, by this
            // run or one before: its key opens nothing, and is not kept.
            Err(NotLocked::NotSent(why)) if fresh => {
                self.kept.channel_over(&self.exit.npub, &record.id(), None).map_err(Stop::Failed)?;
                Err(Stop::Failed(format!("{why}. Nothing was sent to the mint, and nothing is kept of the channel")))
            }
            Err(NotLocked::Refused(why)) if fresh => {
                self.kept.channel_over(&self.exit.npub, &record.id(), None).map_err(Stop::Failed)?;
                Err(Stop::Failed(format!(
                    "the mint did not take the token: {why}. Nothing is locked, and nothing is kept of the channel"
                )))
            }
            Err(NotLocked::NotSent(why)) => Err(Stop::Waiting(format!(
                "{why}. Nothing was sent to the mint this time: run the same again, or `channel {} close`, which asks \
                 the mint what became of the channel",
                self.exit.npub
            ))),
            // Refused now, after a run before this one sent the same and
            // heard nothing: with the token whole nothing is locked, by
            // what the mint says. The key is set aside all the same, and
            // not thrown away: what was sent then may not have arrived yet.
            Err(NotLocked::Refused(why)) => {
                if payer::token_whole(mint, record).unwrap_or(false) {
                    self.channel_aside(record.written(), "not-locked")?;
                    return Err(Stop::Failed(format!(
                        "the mint did not take the token: {why}. Nothing is locked; what was kept of the channel is set \
                         aside"
                    )));
                }
                Err(Stop::Failed(format!(
                    "the mint refuses the token ({why}), and a run before this one may have locked it: what is kept of \
                     the channel stays. `channel {} close` asks the mint what became of it",
                    self.exit.npub
                )))
            }
            Err(NotLocked::Unknown(why)) => Err(Stop::Waiting(format!(
                "{why}. Whether the token is locked is not known: run the same again, with the same token; or `channel \
                 {} close`, which asks the mint and ends it",
                self.exit.npub
            ))),
        }
    }

    /// Send `asked` to the exit's channels, again where it is not known
    /// what became of it: everything sent there is the same sent twice.
    /// Its answer where it took it; `Ok(Err)` is its refusal.
    fn channel_sent(&self, asked: &Value) -> Result<Result<Value, Answer>, Stop> {
        let mut why = String::new();
        for attempt in 0..TRIES {
            if attempt > 0 {
                std::thread::sleep(PACE.min(Duration::from_secs(2)));
            }
            match ask(&self.exit, "POST", "/v1/channel", Some(asked), PURCHASE) {
                Ok(answer) if answer.status == 200 => return Ok(Ok(answer.body)),
                Ok(answer) if ["busy", "try-again"].contains(&answer.body["code"].as_str().unwrap_or_default()) => {
                    why = refusal(&answer);
                }
                Ok(answer) => return Ok(Err(answer)),
                Err(Failed::Refused(said)) => return Err(Stop::Failed(said)),
                Err(failed) => why = failed.said().to_string(),
            }
        }
        Err(Stop::Waiting(format!("the exit did not say what became of it ({why})")))
    }

    /// What opens `record` at the exit: sent again, it is the same channel.
    fn channel_opening(&self, record: &Record) -> Result<Value, Stop> {
        let mut opening = json!({
            "params": record.params.to_json(),
            "funding": record.funding,
            "balance": record.balance,
            "signature": record.sign(record.balance).map_err(Stop::Failed)?,
        });
        if let Some(key) = &record.add {
            opening["key"] = json!(key);
        }
        Ok(opening)
    }

    /// Set aside what is kept of a channel: it is under way no more, and
    /// its key and its proofs stay, among the channels that are over.
    fn channel_aside(&self, mut kept: Value, how: &str) -> Result<std::path::PathBuf, Stop> {
        let id = text(&kept, "channel", 64);
        kept["how"] = json!(how);
        kept["ended"] = json!(now());
        self.kept.channel_over(&self.exit.npub, &id, Some(kept)).map_err(Stop::Failed)
    }

    /// Offer the exit the channel that is locked. Its view of it.
    fn channel_offered(&self, record: &mut Record) -> Result<Value, Stop> {
        let opening = self.channel_opening(record)?;
        let again = format!("`channel {} open` offers it again", self.exit.npub);
        match self.channel_sent(&opening) {
            Ok(Ok(view)) => {
                record.state = State::Open;
                self.channel_keep_record(record)?;
                Ok(view)
            }
            Ok(Err(answer)) => Err(Stop::Failed(format!(
                "the exit did not take the channel: {}\n{}; {again}",
                refusal(&answer),
                self.locked_said(record)
            ))),
            Err(Stop::Waiting(why)) => Err(Stop::Waiting(format!("{why}: {again}"))),
            Err(Stop::Failed(why)) => Err(Stop::Failed(format!("{why}\n{}; {again}", self.locked_said(record)))),
            Err(other) => Err(other),
        }
    }

    /// What the exit says of the channel now. Where it has less than was
    /// signed over, the last signature is sent again.
    fn channel_asked(&self, record: &Record) -> Result<Value, Stop> {
        let answer = ask(&self.exit, "GET", &format!("/v1/channel/{}", record.id()), None, QUESTION)?;
        if answer.status != 200 {
            return Err(Stop::Failed(format!("{}\n{}", refusal(&answer), self.locked_said(record))));
        }
        let view = answer.body;
        // The exit has less than was signed over; or, of a channel it
        // locked, maybe not the first signature, of nothing, without which
        // it cannot close it: sent again (the same again is no payment).
        let behind = view["balance"].as_u64().is_some_and(|theirs| theirs < record.balance);
        // Not while the exit is paused: it takes nothing more then.
        let behind = behind && view["paused"] != true;
        if view["state"] == "open" && (behind || (record.by_exit && record.balance == 0)) {
            return self.channel_paid(record);
        }
        Ok(view)
    }

    /// Send the exit the most that was signed over. Its view of the
    /// channel.
    fn channel_paid(&self, record: &Record) -> Result<Value, Stop> {
        let asked = json!({
            "channel": record.id(),
            "balance": record.balance,
            "signature": record.sign(record.balance).map_err(Stop::Failed)?,
        });
        let kept = format!("It is signed and kept: `channel {}` sends it again", self.exit.npub);
        match self.channel_sent(&asked) {
            Ok(Ok(view)) if view["state"] != "open" => Err(Stop::Failed(self.closed_said())),
            Ok(Ok(view)) if view["balance"].as_u64() != Some(record.balance) => {
                Err(Stop::Waiting(format!("the exit has the channel at another balance than was sent. {kept}")))
            }
            Ok(Ok(view)) => {
                // Not kept: only another run's refusal could mistake it.
                let _ = self.kept.channel_paid(&self.exit.npub, &record.id(), record.balance);
                Ok(view)
            }
            Ok(Err(answer)) if answer.body["code"] == "closed" => Err(Stop::Failed(self.closed_said())),
            // Paused, or its daemon down: not now, and not never.
            Ok(Err(answer)) if answer.body["code"] == "exit-down" => {
                Err(Stop::Waiting(format!("{}. {kept}", refusal(&answer))))
            }
            // More than the exit still carries, one that serves for a while:
            // not paid, and not sent again. The next payment goes on from
            // what the exit has.
            Ok(Err(answer)) if answer.body["code"] == "no-room" => {
                let theirs = answer.body["balance"].as_u64().unwrap_or(record.balance);
                self.kept.channel_refused(&self.exit.npub, &record.id(), theirs).map_err(Stop::Failed)?;
                Err(Stop::Failed(format!(
                    "{}\nWhat was signed cannot be taken back: an exit that is not honest could still close the \
                     channel at {} sat",
                    refusal(&answer),
                    record.balance
                )))
            }
            Ok(Err(answer)) => Err(Stop::Failed(refusal(&answer))),
            Err(Stop::Waiting(why)) => Err(Stop::Waiting(format!("{why}. {kept}"))),
            Err(other) => Err(other),
        }
    }

    fn closed_said(&self) -> String {
        format!("the exit has closed the channel: `channel {} close` brings home what is left of it", self.exit.npub)
    }

    /// Sign over `sat` more of `record` to the exit, and send it: written
    /// down first. The exit's view of the channel.
    fn channel_pay(&self, record: &mut Record, sat: u64) -> Result<Value, Stop> {
        let left = record.params.capacity.saturating_sub(record.balance);
        if sat > left {
            return Err(Stop::Failed(format!(
                "the channel has {left} sat left to pay: `channel {} close` ends it, and another can be opened",
                self.exit.npub
            )));
        }
        let balance = record.balance + sat;
        self.kept
            .channel_signed(&self.exit.npub, &record.id(), balance)
            .map_err(|why| Stop::Failed(format!("{why}. Nothing was sent")))?;
        record.balance = balance;
        record.signed.push(balance);
        self.channel_paid(record)
    }

    /// The exit's `view` of the channel, for a person or a program; and
    /// the key of a package the channel made, kept.
    fn channel_said(&self, around: &mut Around, record: &Record, view: &Value) {
        // What the channel paid into its package so far, in the place of
        // what was kept of it: what weighs that package in this node's own
        // history (docs/reputation.md).
        if let Some(package) = view["package"].as_str() {
            let _ =
                self.kept.keep_bought(&self.exit.npub, package, &record.id(), view["balance"].as_u64().unwrap_or(0));
        }
        if self.json() {
            self.line(around, view);
        } else {
            let state = text(view, "state", 12);
            say!(around, "channel {}… at {}: {state}", short(&record.id()), plain(&record.params.mint, 200));
            let theirs = view["balance"].as_u64().unwrap_or(0);
            // The most that ever was, one that the exit refused too: it could
            // close the channel at that.
            let signed = record.signed.iter().copied().fold(record.balance, u64::max);
            let ours = match signed == theirs {
                true => String::new(),
                false => format!(" ({signed} signed over here)"),
            };
            say!(
                around,
                "  paid: {theirs} of {} sat{ours}, which bought {}",
                record.params.capacity,
                bytes_shown(view["bytes"].as_u64().unwrap_or(0))
            );
            if let Some(package) = view["package"].as_str().filter(|id| show::is_package_id(id)) {
                say!(
                    around,
                    "  package {package}: {} left ({})",
                    bytes_shown(view["left"].as_u64().unwrap_or(0)),
                    text(view, "standing", 12)
                );
            }
            match state.as_str() {
                "open" => say!(
                    around,
                    "  the exit closes it by {}; it expires {}",
                    date(view["closes"].as_u64().unwrap_or(0)),
                    date(record.params.expiry)
                ),
                _ => say!(around, "  `channel {} close` brings home what is left of it", self.exit.npub),
            }
        }
        self.channel_key(around, record, view);
    }

    /// Keep the key of the package `view` says the channel pays into. The
    /// exit gives the key of a package the channel made with the first
    /// payment, once: where that answer was lost, the opening is sent
    /// again, which the exit answers with a new key for that package.
    fn channel_key(&self, around: &mut Around, record: &Record, view: &Value) {
        let Some(package) = view["package"].as_str().filter(|id| show::is_package_id(id)) else { return };
        if let Some(key) = view["key"].as_str().filter(|key| show::is_key(key)) {
            return self.key_shown(around, package, key);
        }
        if self.kept.key_of(&self.exit.npub, package).is_some() || view["state"] != "open" {
            return;
        }
        let again = self.channel_opening(record).and_then(|opening| self.channel_sent(&opening));
        let Ok(Ok(again)) = again else { return };
        match (again["key"].as_str().filter(|key| show::is_key(key)), &record.add) {
            (Some(key), _) if again["package"] == package => self.key_shown(around, package, key),
            // No package of the channel's own: the one it was opened to
            // add to, whose key was given then.
            (None, Some(key)) => {
                let _ = self.kept.keep_key(&self.exit.npub, package, key);
            }
            _ => {}
        }
    }

    fn channel_shown(&self, around: &mut Around) -> Result<u8, Stop> {
        let Some(record) = self.channel_kept()? else {
            // None under way: what came home of the last one.
            let Some(last) = self.kept.channels_over(&self.exit.npub).pop() else {
                return Err(Stop::Failed(format!(
                    "no channel is kept for this exit: `channel {} open --token-file <file>` opens one",
                    self.exit.npub
                )));
            };
            if self.json() {
                let mut last = last;
                if let Some(last) = last.as_object_mut() {
                    last.retain(|field, _| !["token", "key", "funding", "change"].contains(&&**field));
                }
                self.line(around, &last);
            } else {
                say!(
                    around,
                    "no channel is under way at this exit. The last, {}…, is over ({}): {} sat came home",
                    short(&text(&last, "channel", 64)),
                    text(&last, "how", 12),
                    last["home_sat"].as_u64().unwrap_or(0)
                );
                let file = text(&last, "token_file", 400);
                if !file.is_empty() {
                    say!(around, "  as a token, in {file}");
                }
            }
            return Ok(DONE);
        };
        match record.state {
            State::Open => {
                let view = self.channel_asked(&record)?;
                self.channel_said(around, &record, &view);
                Ok(DONE)
            }
            State::Locked => Err(Stop::Waiting(format!(
                "channel {}… is locked at the mint, and the exit has not taken it: `channel {} open` offers it \
                 again.\n{}",
                short(&record.id()),
                self.exit.npub,
                self.locked_said(&record)
            ))),
            State::Locking => Err(Stop::Waiting(format!(
                "channel {}… was being locked at the mint, and it is not known whether it is: `channel {} open` \
                 goes on with it",
                short(&record.id()),
                self.exit.npub
            ))),
        }
    }

    /// Pay as the package is used: whenever less is left than is to be
    /// paid ahead, up to twice that, and once in a while at the most. Until
    /// the channel is used up, or the exit closes it.
    ///
    /// What is left is the exit's count, as it is for any package: an exit
    /// that counts wrongly is paid for what was not used, a step at a
    /// time. What a step buys is checked against the exit's own price, and
    /// paying stops where it buys less.
    fn channel_keep(&self, around: &mut Around) -> Result<u8, Stop> {
        let megabytes = self.asked.value("--ahead").and_then(|ahead| ahead.parse::<u64>().ok()).unwrap_or(AHEAD);
        let ahead = megabytes.saturating_mul(1_000_000);
        let price = self.terms_of()?["price_msat_per_gb"].as_u64().filter(|price| *price > 0);
        let price = price.ok_or_else(|| Stop::Failed("the exit names no price".into()))?;
        let (mut silent, mut said_paused, mut said_full) = (0, false, false);
        loop {
            // Read again each time: another run may have paid meanwhile.
            let mut record = self.channel_open_here()?;
            match self.channel_asked(&record) {
                Ok(view) => {
                    silent = 0;
                    if view["state"] != "open" {
                        self.channel_said(around, &record, &view);
                        return Ok(DONE);
                    }
                    let left = view["left"].as_u64().unwrap_or(0);
                    // A package that has bytes and is past its end is no
                    // use: a payment gives it the channel's time.
                    let live = view["standing"] == "live";
                    // Paused, the exit carries nobody, nothing is used, and
                    // it takes no payment: nothing is paid till it goes on.
                    let paused = view["paused"] == true || view["standing"] == "paused";
                    if paused && !said_paused {
                        note!(around, "fips-exit-pay: the exit is paused: nothing is paid ahead till it goes on");
                    }
                    said_paused = paused;
                    if !paused && (left < ahead || !live) {
                        let room = record.params.capacity.saturating_sub(record.balance);
                        if room == 0 {
                            self.channel_said(around, &record, &view);
                            note!(around, "fips-exit-pay: the channel is used up: it pays for no more than is left");
                            return Ok(DONE);
                        }
                        // An exit that serves for a while says how far it
                        // can be paid: no more than that. Not for good:
                        // another's order that lapses makes room again. It
                        // is waited for till the exit closes the channel.
                        let most = view["balance_most"].as_u64().unwrap_or(u64::MAX);
                        let room = room.min(most.saturating_sub(record.balance));
                        if room == 0 {
                            if !said_full {
                                note!(
                                    around,
                                    "fips-exit-pay: the exit has no room for more just now: paid once it has"
                                );
                            }
                            said_full = true;
                            std::thread::sleep(self.pace(around, PACE));
                            continue;
                        }
                        // What brings it to twice that: bytes at the exit's
                        // price, a sat at the least.
                        let wanted = u128::from(ahead.saturating_mul(2).saturating_sub(left)) * u128::from(price);
                        let sat = u64::try_from(wanted.div_ceil(1_000_000_000_000)).unwrap_or(u64::MAX).clamp(1, room);
                        // Paused since it was looked at, say: kept, and sent
                        // again once the exit takes it.
                        let paid = match self.channel_pay(&mut record, sat) {
                            Err(Stop::Waiting(why)) if silent < SILENT => {
                                note!(around, "fips-exit-pay: {why}");
                                silent += 1;
                                std::thread::sleep(self.pace(around, PACE));
                                continue;
                            }
                            // The room went down since it was looked at: it
                            // is looked at again, and less is paid.
                            Err(Stop::Failed(_)) if self.channel_open_here()?.balance < record.balance => {
                                std::thread::sleep(self.pace(around, PACE));
                                continue;
                            }
                            paid => paid?,
                        };
                        said_full = false;
                        match self.json() {
                            true => self.line(around, &paid),
                            false => say!(
                                around,
                                "paid {sat} sat more ({} of {}): {} left",
                                record.balance,
                                record.params.capacity,
                                bytes_shown(paid["left"].as_u64().unwrap_or(0))
                            ),
                        }
                        self.channel_key(around, &record, &paid);
                        #[cfg(feature = "find")]
                        self.channel_tokens(around, &record, &paid);
                        // Did it buy what the exit's price says, within a
                        // hundredth? And is the package live for it?
                        let bought =
                            paid["bytes"].as_u64().unwrap_or(0).saturating_sub(view["bytes"].as_u64().unwrap_or(0));
                        let due =
                            u64::try_from(u128::from(sat) * 1_000_000_000_000 / u128::from(price)).unwrap_or(u64::MAX);
                        if bought < due - due / 100 {
                            return Err(Stop::Failed(format!(
                                "{sat} sat bought {} where the exit's price says {}: nothing more is paid. `terms` says \
                                 what it asks now",
                                bytes_shown(bought),
                                bytes_shown(due)
                            )));
                        }
                        if paid["standing"] != "live" {
                            return Err(Stop::Failed(format!(
                                "the package is not live after a payment ({}): nothing more is paid",
                                text(&paid, "standing", 12)
                            )));
                        }
                    }
                }
                // The exit said nothing: asked again, and not for ever.
                Err(Stop::Failed(why)) | Err(Stop::Waiting(why)) if silent < SILENT => {
                    if silent == 0 {
                        note!(around, "fips-exit-pay: {why}: asking again");
                    }
                    silent += 1;
                }
                Err(stop) => return Err(stop),
            }
            std::thread::sleep(self.pace(around, PACE));
        }
    }

    fn channel_close(&self, around: &mut Around) -> Result<u8, Stop> {
        let Some(mut record) = self.channel_kept()? else {
            return Err(Stop::Failed("no channel is under way at this exit".into()));
        };
        let mint = Mint::at(&record.params.mint).map_err(Stop::Failed)?;
        // One the exit was asked to lock: asked again what became of it, and
        // given the first signature, without which it cannot close it.
        if record.by_exit
            && record.state == State::Locking
            && let Err(Stop::Failed(why) | Stop::Waiting(why)) = self.channel_fund(around, &mut record, false)
        {
            note!(around, "fips-exit-pay: the exit did not say it locked the channel: {why}");
        }
        if record.by_exit && record.state != State::Locking && record.balance == 0 {
            match self.channel_paid(&record) {
                Ok(_) if record.state == State::Locked => {
                    record.state = State::Open;
                    self.channel_keep_record(&record)?;
                }
                Ok(_) => {}
                Err(Stop::Failed(why) | Stop::Waiting(why)) => {
                    note!(around, "fips-exit-pay: the first signature did not reach the exit: {why}");
                }
                Err(other) => return Err(other),
            }
        }
        // The exit is asked to take it to the mint, and waited for: it
        // does so within seconds, when it is there. One that is locked and
        // not known to be open there is asked about too: the exit may have
        // taken it, and its answer been lost.
        let mut said: Option<Said> = None;
        if record.state != State::Locking {
            let id = record.id();
            #[cfg(feature = "find")]
            let (closing, asks) = self.channel_closing(around, &record);
            #[cfg(not(feature = "find"))]
            let (closing, asks) = (json!({ "channel": id, "close": true }), false);
            let sent = self.channel_sent(&closing);
            #[cfg(feature = "find")]
            let sent = if asks { self.channel_closed_tokens(around, &id, &closing, sent) } else { sent };
            // Only where the exit was reached: else closing waits on no
            // more questions to it.
            #[cfg(feature = "find")]
            if sent.is_ok() {
                self.channel_tokens_left(around, &record);
            }
            #[cfg(not(feature = "find"))]
            let _ = asks;
            let mut view = match sent {
                Ok(Ok(view)) => Some(view),
                Ok(Err(answer)) if record.state == State::Locked && answer.body["code"] == "no-such-channel" => None,
                Ok(Err(answer)) => {
                    note!(around, "fips-exit-pay: the exit does not close the channel: {}", refusal(&answer));
                    None
                }
                Err(Stop::Failed(why) | Stop::Waiting(why)) => {
                    note!(around, "fips-exit-pay: the exit was not asked to close the channel: {why}");
                    None
                }
                Err(other) => return Err(other),
            };
            if view.is_some() && record.state == State::Locked {
                record.state = State::Open;
                self.channel_keep_record(&record)?;
            }
            for _ in 0..CLOSING {
                let waits = view.as_ref().is_some_and(|view| {
                    ["open", "closing"].contains(&view["state"].as_str().unwrap_or_default())
                        && view["closed"].is_null()
                });
                if !waits {
                    break;
                }
                std::thread::sleep(self.pace(around, PACE));
                view = match ask(&self.exit, "GET", &format!("/v1/channel/{id}"), None, QUESTION) {
                    Ok(answer) if answer.status == 200 => Some(answer.body),
                    _ => None,
                };
            }
            if let Some(closed) = view.as_ref().map(|view| &view["closed"]).filter(|closed| closed.is_object()) {
                let signatures: Option<Vec<BlindSignature>> = serde_json::from_value(closed["signatures"].clone()).ok();
                if let (Some(balance), Some(signatures)) = (closed["balance"].as_u64(), signatures) {
                    said = Some((balance, signatures));
                }
            }
        }
        let before = record.clone();
        let came = payer::back(&mint, &mut record, said.as_ref(), now());
        if record != before {
            self.channel_keep_record(&record)?;
        }
        match came.map_err(Stop::Failed)? {
            Back::Home(proofs, how) => self.channel_home(around, &record, proofs, how),
            // Nothing is locked, the mint says. The key is set aside and
            // not thrown away: a swap that was sent and never answered may
            // not have reached the mint yet.
            Back::Untouched => {
                self.channel_aside(record.written(), "not-locked")?;
                if !self.json() {
                    say!(
                        around,
                        "nothing is locked: the mint has the token as it was brought. What was kept of the channel is \
                         set aside"
                    );
                }
                Ok(DONE)
            }
            Back::UnderWay => Err(Stop::Waiting(
                "a swap of the channel's is under way at the mint: run the same again in a moment".into(),
            )),
            Back::Locked => Err(Stop::Waiting(match record.state {
                State::Open => format!(
                    "the exit has not closed the channel. Run the same again: when it has, what is left comes home; \
                     and after {} all of it does, whatever the exit does",
                    date(record.params.expiry + AFTER)
                ),
                _ if record.by_exit => format!(
                    "the exit locked the channel and has not taken the first signature: `channel {} close` sends it \
                     again. {}",
                    self.exit.npub,
                    self.locked_said(&record)
                ),
                _ => format!("the exit never took the channel. {}", self.locked_said(&record)),
            })),
        }
    }

    /// What is the payer's of a channel that is over is in `proofs`: kept
    /// as a token, and the channel is under way no more.
    fn channel_home(&self, around: &mut Around, record: &Record, proofs: Vec<Proof>, how: How) -> Result<u8, Stop> {
        let (npub, id) = (&self.exit.npub, record.id());
        let sat = payer::worth_of(&proofs);
        let token = match sat {
            0 => None,
            _ => Some(payer::token_of(record, proofs).map_err(Stop::Failed)?),
        };
        // The token to a file of its own, for a wallet: it is in what is
        // kept as well, should that not be written.
        let file = token.as_deref().map(|token| self.kept.keep_token(npub, &id, token));
        let (word, balance) = match how {
            How::Closed(balance) => ("closed", balance),
            How::Expired => ("expired", 0),
        };
        let mut end = json!({
            "channel": id,
            "mint": record.params.mint,
            "capacity": record.params.capacity,
            "how": word,
            "balance": balance,
            "home_sat": sat,
            "token": token,
            "ended": now(),
        });
        if let Some(Ok(file)) = &file {
            end["token_file"] = json!(file.display().to_string());
        }
        self.kept.channel_over(npub, &id, Some(end.clone())).map_err(|why| {
            Stop::Failed(format!("{why}. What came home is not written down: the same again brings it home again"))
        })?;
        if self.json() {
            if let Some(end) = end.as_object_mut() {
                end.remove("token");
            }
            self.line(around, &end);
            return Ok(DONE);
        }
        match how {
            How::Closed(balance) => {
                say!(
                    around,
                    "channel {}… is over: the exit closed it at {balance} of {} sat",
                    short(&id),
                    record.params.capacity
                )
            }
            How::Expired => say!(around, "channel {}… is over: it expired, and all of it was taken back", short(&id)),
        }
        match (sat, file) {
            (0, _) => say!(around, "nothing is left of it"),
            (sat, Some(Ok(file))) => {
                say!(around, "{sat} sat came home, as a token of {}:", plain(&record.params.mint, 200));
                say!(around, "  {}", file.display());
                say!(around, "  any Cashu wallet takes it, and so does `channel open --token-file`");
            }
            (sat, Some(Err(why))) => {
                say!(around, "{sat} sat came home, as a token of {}", plain(&record.params.mint, 200));
                note!(
                    around,
                    "fips-exit-pay: the token is not in a file of its own ({why}): it is in {}, under channels",
                    self.kept.file(npub).map(|file| file.display().to_string()).unwrap_or_default()
                );
            }
            (_, None) => {}
        }
        Ok(DONE)
    }

    fn channel_forget(&self, around: &mut Around) -> Result<u8, Stop> {
        let Some(kept) = self.kept.channel(&self.exit.npub) else {
            return Err(Stop::Failed("no channel is under way at this exit".into()));
        };
        let id = text(&kept, "channel", 64);
        let file = self.channel_aside(kept, "forgotten")?;
        note!(
            around,
            "fips-exit-pay: channel {}… is set aside: nothing asks about it any more. Its key and what it locked \
             are still in {}, under channels, and with them whatever of it is not spent",
            short(&id),
            file.display()
        );
        Ok(DONE)
    }
}

/// Tokens for what a channel pays (docs/reputation.md, *Payment channels*):
/// under one report key for the channel, kept in one entry with all it was
/// given, for 100 sat or more paid since the last ones, and for what is
/// left at the close.
#[cfg(feature = "find")]
impl Run {
    /// What is kept of the tokens of channel `id`.
    fn channel_entry(&self, id: &str) -> Option<Value> {
        self.kept.reports(&self.exit.npub).into_iter().rev().find(|kept| kept["channel"] == id)
    }

    /// Tokens for what channel `record` paid since its last ones, where
    /// the exit's `view` says that is 100 sat or more: asked in a request of
    /// their own, on a balance the exit has, which is paid already, so that
    /// what becomes of them changes nothing of what is paid. What was asked
    /// before and not answered is asked again first, as it was.
    fn channel_tokens(&self, around: &mut Around, record: &Record, view: &Value) {
        if record.state != State::Open || view["state"] != "open" {
            return;
        }
        let id = record.id();
        let kept = self.channel_entry(&id);
        if let Some(entry) = kept.as_ref().filter(|entry| tokens::waits(entry)) {
            self.channel_tokens_again(around, record, entry);
            return;
        }
        if kept.as_ref().is_some_and(|kept| kept["why"].is_string()) {
            return;
        }
        let Some(from) = view["tokens_from"].as_u64() else {
            if kept.is_none() {
                self.channel_names_none(around, &id, view);
            }
            return;
        };
        // No more than the payer signed over, whatever the exit says it has.
        let balance = view["balance"].as_u64().unwrap_or(0).min(record.balance);
        if balance < from.saturating_add(tokens::CHANNEL_STEP) {
            return;
        }
        let Some(signature) = signed_at(record, balance) else { return };
        let Some(sent) = self.channel_batch(around, record, kept, view, from, balance) else { return };
        let asked = json!({ "channel": id, "balance": balance, "signature": signature, "tokens": sent });
        self.channel_tokens_sent(around, &id, &asked);
    }

    /// What the kept `entry` of channel `record` waits for, asked again as
    /// it was: the exit answers it with what it signed, if it did, whatever
    /// the channel is now.
    fn channel_tokens_again(&self, around: &mut Around, record: &Record, entry: &Value) {
        let (Some(sent), Some(balance)) = (tokens::channel_asked_again(entry), entry["balance"].as_u64()) else {
            return;
        };
        let Some(signature) = signed_at(record, balance) else { return };
        let id = record.id();
        let asked = json!({ "channel": id, "balance": balance, "signature": signature, "tokens": sent });
        self.channel_tokens_sent(around, &id, &asked);
    }

    /// Tokens for what channel `record` paid from `from` to `balance`, as
    /// the exit's `view` has it: blinded with the exit's certificate, and
    /// kept before they are sent, or not asked for. Kept only where what
    /// is kept of the channel is still `kept`: another run that asked for
    /// its tokens meanwhile is not undone. What the request carries as its
    /// `tokens`.
    fn channel_batch(
        &self,
        around: &mut Around,
        record: &Record,
        kept: Option<Value>,
        view: &Value,
        from: u64,
        balance: u64,
    ) -> Option<Value> {
        let id = record.id();
        let found = self.channel_certificate(around, kept.as_ref(), &id, view)?;
        let mut entry = kept.clone().unwrap_or_else(|| json!({ "channel": id }));
        if let Some(package) = view["package"].as_str().filter(|package| show::is_package_id(package)) {
            entry["package"] = json!(package);
        }
        let sent = tokens::channel_asking(&mut entry, &self.exit_key(), &found, from, balance, now())?;
        let changed = self.kept.change_reports(&self.exit.npub, now(), |reports| {
            let at = reports.iter().rposition(|kept| kept["channel"] == id.as_str());
            if at.map(|at| &reports[at]) != kept.as_ref() {
                return false;
            }
            if let Some(at) = at {
                reports.remove(at);
            }
            reports.push(entry);
            true
        });
        match changed {
            Ok(true) => Some(sent),
            // Another run asks for them.
            Ok(false) => None,
            Err(why) => {
                note!(
                    around,
                    "fips-exit-pay: the channel's tokens are not asked for: what unblinds them cannot be kept ({why})"
                );
                None
            }
        }
    }

    /// The exit's certificate for channel `id`'s next tokens: the one its
    /// tokens were given with before, where the terms still name its keys,
    /// or else the relays'. None where tokens are not to be asked for now.
    fn channel_certificate(
        &self,
        around: &mut Around,
        kept: Option<&Value>,
        id: &str,
        view: &Value,
    ) -> Option<tokens::Found> {
        let terms = match self.terms_of() {
            Ok(terms) => terms,
            Err(Stop::Failed(why) | Stop::Waiting(why) | Stop::Usage(why)) => {
                note!(
                    around,
                    "fips-exit-pay: the exit's terms could not be read ({why}): the channel's tokens are asked for with \
                     a later payment"
                );
                return None;
            }
        };
        if let (Some((period, keys)), Some(kept)) = (tokens::named(&terms), kept)
            && tokens::current(period, now())
        {
            for event in tokens::certificates_of(kept) {
                let tags: Option<Vec<Vec<String>>> = serde_json::from_value(event["tags"].clone()).ok();
                let certificate = tags
                    .zip(event["created_at"].as_u64())
                    .and_then(|(tags, created_at)| fips_exit_proto::tokens::Certificate::read(&tags, created_at));
                if let Some(certificate) =
                    certificate.filter(|certificate| certificate.period == period && certificate.key_set() == keys)
                {
                    return Some(tokens::Found { certificate, event });
                }
            }
        }
        // Read not long ago, and no relay answered: not again yet.
        if self.relays_again.get() > now() {
            return None;
        }
        let relays = find::relays_asked(&self.asked).unwrap_or_default();
        match self.certified(around, &terms, &relays) {
            Ok(found) => Some(found),
            Err(without) if without.by_exit => {
                self.channel_without(around, id, view, without.why, &without.said);
                None
            }
            // Perhaps this node's doing: read again a while later.
            Err(without) => {
                self.relays_again.set(now() + RELAYS_AGAIN);
                note!(
                    around,
                    "fips-exit-pay: {}{}: the channel's tokens are asked for with a payment {} minutes from now, or later",
                    without.why,
                    without.said,
                    RELAYS_AGAIN / 60
                );
                None
            }
        }
    }

    /// The exit's answer to the first payment of channel `id`, `view`, names
    /// no tokens: an exit that gives none, where its terms name no token
    /// keys, which is said and kept; else, a fault of the moment, and the
    /// next payment looks again.
    fn channel_names_none(&self, around: &mut Around, id: &str, view: &Value) {
        match self.terms_of() {
            Ok(terms) if tokens::named(&terms).is_none() => {
                self.channel_without(around, id, view, "the exit gives no tokens", "");
            }
            Ok(_) => note!(
                around,
                "fips-exit-pay: the exit's answer names no tokens for the channel, though its terms name token keys: \
                 the next payment asks again"
            ),
            Err(Stop::Failed(why) | Stop::Waiting(why) | Stop::Usage(why)) => note!(
                around,
                "fips-exit-pay: whether the exit gives the channel tokens is not known (its terms: {why}): the next \
                 payment asks again"
            ),
        }
    }

    /// Channel `id` is paid without tokens from now on, by the exit's doing,
    /// `why`: said, and kept so. Those it was given before are kept.
    fn channel_without(&self, around: &mut Around, id: &str, view: &Value, why: &str, said: &str) {
        let (now, balance) = (now(), view["balance"].as_u64().unwrap_or(0));
        let package = view["package"].as_str().filter(|package| show::is_package_id(package)).map(str::to_string);
        let had = self.kept.change_reports(&self.exit.npub, now, |reports| {
            match reports.iter_mut().rev().find(|kept| kept["channel"] == id) {
                Some(kept) => {
                    kept["why"] = json!(why);
                    kept["by_exit"] = json!(true);
                    kept["asked"] = json!([]);
                    kept["tokens"].as_array().map_or(0, Vec::len)
                }
                None => {
                    let mut entry = tokens::without(balance, now, why, true);
                    entry["channel"] = json!(id);
                    if let Some(package) = package {
                        entry["package"] = json!(package);
                    }
                    reports.push(entry);
                    0
                }
            }
        });
        match had {
            Ok(0) | Err(_) => note!(
                around,
                "fips-exit-pay: {why}{said}: the channel is paid without tokens, and a problem with it cannot be reported"
            ),
            Ok(had) => note!(
                around,
                "fips-exit-pay: {why}{said}: no more tokens are asked for the channel. The {had} it was given are \
                 kept, and it counts as a purchase without tokens"
            ),
        }
    }

    /// Send what asks for channel `id`'s tokens, `asked`, and see what came
    /// of it.
    fn channel_tokens_sent(&self, around: &mut Around, id: &str, asked: &Value) {
        match self.channel_sent(asked) {
            Ok(Ok(view)) => self.channel_tokens_came(around, id, &asked["tokens"], &view),
            Ok(Err(answer)) if not_given(&answer) => {
                self.channel_batch_dropped(id);
                note!(
                    around,
                    "fips-exit-pay: the exit gave no tokens ({}): a later payment asks anew",
                    refusal(&answer)
                );
            }
            Ok(Err(answer)) => note!(
                around,
                "fips-exit-pay: whether the exit gave the channel's tokens is not known ({}): its next payment asks \
                 again, for the same",
                refusal(&answer)
            ),
            Err(Stop::Failed(why) | Stop::Waiting(why) | Stop::Usage(why)) => note!(
                around,
                "fips-exit-pay: whether the exit gave the channel's tokens is not known ({why}): its next payment asks \
                 again, for the same"
            ),
        }
    }

    /// What the exit's answer `view` carries of channel `id`'s tokens, asked
    /// as `sent`: none where what the channel waits for is no longer that
    /// (another run's, settled meanwhile).
    fn channel_tokens_came(&self, around: &mut Around, id: &str, sent: &Value, view: &Value) {
        if self.channel_entry(id).as_ref().and_then(tokens::channel_asked_again).as_ref() != Some(sent) {
            return;
        }
        let package = view["package"].as_str().unwrap_or_default();
        self.tokens_came(around, ("channel", id), "", package, view, false);
    }

    /// What channel `id` waits for is not given: dropped.
    fn channel_batch_dropped(&self, id: &str) {
        if self.channel_entry(id).is_some_and(|entry| tokens::waits(&entry)) {
            let _ = self.kept.change_reports(&self.exit.npub, now(), |reports| {
                if let Some(kept) = reports.iter_mut().rev().find(|kept| kept["channel"] == id) {
                    kept["asked"] = json!([]);
                }
            });
        }
    }

    /// What asks the exit to close channel `record`: with tokens for what is
    /// left of it since its last ones, where there is any, and whether it
    /// does. What it waits for is asked again first; where that is still
    /// not known, the close asks for none, and it is asked again after.
    fn channel_closing(&self, around: &mut Around, record: &Record) -> (Value, bool) {
        let id = record.id();
        let plain = json!({ "channel": id, "close": true });
        if record.state != State::Open {
            return (plain, false);
        }
        if let Some(entry) = self.channel_entry(&id).filter(tokens::waits) {
            self.channel_tokens_again(around, record, &entry);
        }
        let kept = self.channel_entry(&id);
        if kept.as_ref().is_some_and(|kept| kept["why"].is_string() || tokens::waits(kept)) {
            return (plain, false);
        }
        let answer = ask(&self.exit, "GET", &format!("/v1/channel/{id}"), None, QUESTION).ok();
        let Some(view) = answer.filter(|answer| answer.status == 200).map(|answer| answer.body) else {
            return (plain, false);
        };
        let (Some(from), Some(balance)) = (view["tokens_from"].as_u64(), view["balance"].as_u64()) else {
            return (plain, false);
        };
        // The close names the balance the exit has: tokens for it only where
        // the payer signed it over.
        if balance <= from || signed_at(record, balance).is_none() {
            return (plain, false);
        }
        match self.channel_batch(around, record, kept, &view, from, balance) {
            Some(sent) => (json!({ "channel": id, "close": true, "balance": balance, "tokens": sent }), true),
            None => (plain, false),
        }
    }

    /// What came of a close that asked for tokens, `sent`: where the exit
    /// refused it, it is asked to close the channel without them. They are
    /// dropped where the refusal says they were not given, and asked again
    /// once the channel is closed where it does not.
    fn channel_closed_tokens(
        &self,
        around: &mut Around,
        id: &str,
        closing: &Value,
        sent: Result<Result<Value, Answer>, Stop>,
    ) -> Result<Result<Value, Answer>, Stop> {
        match sent {
            Ok(Err(answer)) if answer.body["code"] != "no-such-channel" => {
                if not_given(&answer) {
                    self.channel_batch_dropped(id);
                }
                note!(
                    around,
                    "fips-exit-pay: the exit does not close the channel with tokens for what is left of it ({}): it is \
                     asked to close it without",
                    refusal(&answer)
                );
                self.channel_sent(&json!({ "channel": id, "close": true }))
            }
            Ok(Ok(view)) => {
                self.channel_tokens_came(around, id, &closing["tokens"], &view);
                Ok(Ok(view))
            }
            other => other,
        }
    }

    /// What channel `record` still waits for once its close was asked for,
    /// asked again: the exit gives what it signed whatever the channel is.
    fn channel_tokens_left(&self, around: &mut Around, record: &Record) {
        if let Some(entry) = self.channel_entry(&record.id()).filter(tokens::waits) {
            self.channel_tokens_again(around, record, &entry);
        }
    }
}

/// How long a run waits before it reads the relays again for a channel's
/// certificate, where none of them answered.
#[cfg(feature = "find")]
const RELAYS_AGAIN: u64 = 600;

/// The payer's signature on `balance` of channel `record`, where it signed
/// that balance over before: no other is signed for tokens, so that asking
/// for them gives the exit nothing it did not have.
#[cfg(feature = "find")]
fn signed_at(record: &Record, balance: u64) -> Option<String> {
    let signed = balance == record.balance || record.signed.contains(&balance);
    signed.then(|| record.sign(balance).ok()).flatten()
}

/// Does the exit's refusal `answer` say that what it was asked for was not
/// given? A refusal of what was asked (4xx), and not one to ask again
/// (429), nor a fault of its own, which can come after it kept them.
#[cfg(feature = "find")]
fn not_given(answer: &Answer) -> bool {
    (400..500).contains(&answer.status) && answer.status != 429
}
