//! What the store keeps of payment channels: one row for a channel, from
//! when it was checked and opened to when its money is in the wallet, and
//! what was found of each mint's way with a channel.
//!
//! An update becomes bytes in one place, [`Store::channel_pay`], in one
//! transaction with the channel's row; and a channel becomes money that
//! was sold in one place, [`Store::channel_collected`], with a credit that
//! can be there once.

use std::net::Ipv6Addr;

use rusqlite::{Connection, OptionalExtension, params};

use crate::carrier::Room;

use super::{BlindedToken, MAX_BYTES, Package, Refused, Store, as_i64, as_u64, hex, key_hash, random};

/// A payment channel as it is kept.
#[derive(Debug, Clone, PartialEq)]
pub struct Channel {
    pub id: String,
    pub created: u64,
    pub buyer: Ipv6Addr,
    pub mint: String,
    /// Its parameters and the proofs of what is locked, as JSON.
    pub params: String,
    pub funding: String,
    pub capacity: u64,
    pub expiry: u64,
    /// When the exit takes it to the mint, at the latest.
    pub closes: u64,
    /// The exit's share by the last update, and the signature for it.
    pub balance: u64,
    pub signature: Option<String>,
    /// The bytes granted for it in all.
    pub bytes: u64,
    pub target: Option<String>,
    pub package: Option<String>,
    /// [`OPEN`], [`CLOSING`], [`CLOSED`], [`COLLECTED`], [`EMPTY`] or
    /// [`LOST`].
    pub state: String,
    /// Its payer asked for it to be closed.
    pub asked: bool,
    pub request: Option<String>,
    pub signed_by: Option<String>,
    pub signatures: Option<String>,
    pub arrived: u64,
    pub ended: u64,
    /// For a channel the exit funds from a token: the swap, and the mint's
    /// signatures on the buyer's change.
    pub fund: Option<String>,
    pub change_signed: Option<String>,
}

/// What became of a channel to be kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opened {
    New,
    /// One of that name is kept already.
    There,
    /// No room: as many as one address or all may have are open.
    Full,
}

/// What a channel is, as it is kept. [`FUNDING`]: the exit's swap that
/// funds it is written down, and not known to be signed.
pub const FUNDING: &str = "funding";
pub const OPEN: &str = "open";
pub const CLOSING: &str = "closing";
pub const CLOSED: &str = "closed";
pub const COLLECTED: &str = "collected";
pub const EMPTY: &str = "empty";
pub const LOST: &str = "lost";

/// Tokens for what a channel paid from `from` sat to `to`: the blinded
/// messages of `tokens`.
#[derive(Debug, Clone, Copy)]
pub struct ChannelBatch<'a> {
    pub from: u64,
    pub to: u64,
    pub tokens: &'a [BlindedToken],
}

/// Whom the tokens channel `id` was given up to `to` sat belong to, in the
/// table `tokens`.
pub fn channel_owner(id: &str, to: u64) -> String {
    format!("{id}/{to}")
}

/// A channel that was checked and is to be kept: opened by `buyer` at
/// `mint`, to pay into package `target` or one of its own.
#[derive(Debug, Clone)]
pub struct NewChannel<'a> {
    pub id: &'a str,
    pub buyer: Ipv6Addr,
    pub mint: &'a str,
    pub params: &'a str,
    pub funding: &'a str,
    pub capacity: u64,
    pub expiry: u64,
    pub closes: u64,
    pub target: Option<&'a str>,
    /// The payer's signature for a balance of nothing, where the channel
    /// is opened with that: what it can be closed with before it has paid.
    pub signature: Option<&'a str>,
    /// [`OPEN`], or [`FUNDING`] with the swap that funds it.
    pub state: &'a str,
    pub fund: Option<&'a str>,
}

/// An update of a channel was taken: the channel after it, the package it
/// paid into, that package's key if the update made it, and what the
/// update added, in sat and in bytes.
#[derive(Debug, PartialEq)]
pub struct ChannelPaid {
    pub channel: Channel,
    pub package: Package,
    pub key: Option<String>,
    pub sat: u64,
    pub bytes: u64,
}

/// What this exit found a mint to do with a channel.
#[derive(Debug, Clone, PartialEq)]
pub struct ChannelTest {
    pub mint: String,
    /// The mint's version when it was tested, as the mint says it.
    pub version: String,
    /// `running`, `passed` or `failed`.
    pub state: String,
    pub at: u64,
    pub said: String,
    /// While it runs: what is needed to take back what it locked.
    pub material: Option<String>,
}

/// What `sat` buy at `price` (msat a GB), in bytes.
fn bought(sat: u64, price: u64) -> u64 {
    let bytes = u128::from(sat) * 1_000_000_000_000 / u128::from(price.max(1));
    u64::try_from(bytes).unwrap_or(u64::MAX).min(MAX_BYTES)
}

/// The most sat that buy no more than `bytes` at `price`.
pub fn sat_for(bytes: u64, price: u64) -> u64 {
    let sat = ((u128::from(bytes) + 1) * u128::from(price.max(1))).div_ceil(1_000_000_000_000) - 1;
    u64::try_from(sat).unwrap_or(u64::MAX)
}

/// When `package` ends once a channel that expires at `expiry` paid into
/// it: one without an end keeps none.
fn until_paid(package: &Package, expiry: u64) -> u64 {
    if package.until == 0 { 0 } else { package.until.max(expiry) }
}

impl Store {
    const CHANNEL: &'static str = "SELECT id, created, buyer, mint, params, funding, capacity, expiry, closes, balance, \
        signature, bytes, target, package, state, asked, request, signed_by, signatures, arrived, ended, fund, \
        change_signed FROM channels";

    fn channels_where(
        db: &Connection,
        condition: &str,
        values: &[&dyn rusqlite::ToSql],
    ) -> rusqlite::Result<Vec<Channel>> {
        let mut query = db.prepare_cached(&format!("{} {condition}", Store::CHANNEL))?;
        query
            .query_map(values, |row| {
                Ok(Channel {
                    id: row.get(0)?,
                    created: as_u64(row.get(1)?),
                    buyer: row.get::<_, String>(2)?.parse().unwrap_or(Ipv6Addr::UNSPECIFIED),
                    mint: row.get(3)?,
                    params: row.get(4)?,
                    funding: row.get(5)?,
                    capacity: as_u64(row.get(6)?),
                    expiry: as_u64(row.get(7)?),
                    closes: as_u64(row.get(8)?),
                    balance: as_u64(row.get(9)?),
                    signature: row.get(10)?,
                    bytes: as_u64(row.get(11)?),
                    target: row.get(12)?,
                    package: row.get(13)?,
                    state: row.get(14)?,
                    asked: row.get::<_, i64>(15)? != 0,
                    request: row.get(16)?,
                    signed_by: row.get(17)?,
                    signatures: row.get(18)?,
                    arrived: as_u64(row.get(19)?),
                    ended: as_u64(row.get(20)?),
                    fund: row.get(21)?,
                    change_signed: row.get(22)?,
                })
            })?
            .collect()
    }

    pub fn channel(&self, id: &str) -> Result<Option<Channel>, Refused> {
        Ok(Store::channels_where(&self.db(), "WHERE id = ?1", &[&id])?.pop())
    }

    /// The channels that are not ended: open, or on their way through the
    /// mint. The oldest first.
    pub fn channels_live(&self) -> Result<Vec<Channel>, Refused> {
        Ok(Store::channels_where(&self.db(), "WHERE ended = 0 ORDER BY created, id", &[])?)
    }

    /// The last `most` channels, the newest first.
    pub fn channels(&self, most: usize) -> Result<Vec<Channel>, Refused> {
        let most = i64::try_from(most).unwrap_or(i64::MAX);
        Ok(Store::channels_where(&self.db(), "ORDER BY created DESC, id LIMIT ?1", &[&most])?)
    }

    /// How many channels are not ended: of `buyer`, and in all.
    pub fn channels_counted(&self, buyer: Ipv6Addr) -> Result<(usize, usize), Refused> {
        let db = self.db();
        let count = |condition: &str, values: &[&dyn rusqlite::ToSql]| -> rusqlite::Result<usize> {
            let n: i64 =
                db.query_row(&format!("SELECT COUNT(*) FROM channels WHERE ended = 0 {condition}"), values, |row| {
                    row.get(0)
                })?;
            Ok(usize::try_from(n).unwrap_or(usize::MAX))
        };
        Ok((count("AND buyer = ?1", &[&buyer.to_string()])?, count("", &[])?))
    }

    /// What is locked in the channels that are not ended and not yet in
    /// the wallet, at `mint`: the shares that are the exit's by their last
    /// updates, in sat.
    pub fn channels_owed(&self, mint: &str) -> Result<u64, Refused> {
        let sat: i64 = self.db().query_row(
            "SELECT COALESCE(SUM(balance), 0) FROM channels WHERE ended = 0 AND mint = ?1",
            [mint],
            |row| row.get(0),
        )?;
        Ok(as_u64(sat))
    }

    /// Keep a channel that was checked, if its payer has fewer than
    /// `for_one` that are not ended and there are fewer than `in_all`:
    /// counted and kept in one transaction, so that requests at once do not
    /// each find room. Whether it was kept; one of that name that is there
    /// stays as it is, whatever is asked now, and counts as kept.
    pub fn channel_open(&self, new: &NewChannel<'_>, for_one: usize, in_all: usize, now: u64) -> Result<bool, Refused> {
        Ok(self.channel_begin(new, for_one, in_all, now)? != Opened::Full)
    }

    /// The same, saying whether it was kept now, was there already, or
    /// there was no room for it.
    pub fn channel_begin(
        &self,
        new: &NewChannel<'_>,
        for_one: usize,
        in_all: usize,
        now: u64,
    ) -> Result<Opened, Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        if Store::channels_where(&tx, "WHERE id = ?1", &[&new.id])?.pop().is_some() {
            return Ok(Opened::There);
        }
        let count = |condition: &str, values: &[&dyn rusqlite::ToSql]| -> rusqlite::Result<usize> {
            let n: i64 =
                tx.query_row(&format!("SELECT COUNT(*) FROM channels WHERE ended = 0 {condition}"), values, |row| {
                    row.get(0)
                })?;
            Ok(usize::try_from(n).unwrap_or(usize::MAX))
        };
        if count("AND buyer = ?1", &[&new.buyer.to_string()])? >= for_one || count("", &[])? >= in_all {
            return Ok(Opened::Full);
        }
        tx.execute(
            "INSERT OR IGNORE INTO channels
                 (id, created, buyer, mint, params, funding, capacity, expiry, closes, target, signature, state, fund)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                new.id,
                as_i64(now),
                new.buyer.to_string(),
                new.mint,
                new.params,
                new.funding,
                as_i64(new.capacity),
                as_i64(new.expiry),
                as_i64(new.closes),
                new.target,
                new.signature,
                new.state,
                new.fund
            ],
        )?;
        tx.commit()?;
        Ok(Opened::New)
    }

    /// Channel `id`, which was being funded, is: the proofs of what is
    /// locked (`funding`) and the mint's signatures on the buyer's change
    /// (`change_signed`), as JSON. It is open now, with nothing signed to
    /// close it with yet. Whether it was being funded.
    /// It is taken to the mint by `closes` at the latest, which follows
    /// from when it was funded, not from when that began.
    pub fn channel_funded(
        &self,
        id: &str,
        funding: &str,
        change_signed: Option<&str>,
        closes: u64,
    ) -> Result<bool, Refused> {
        Ok(self.db().execute(
            "UPDATE channels SET state = 'open', funding = ?2, change_signed = ?3, closes = ?4
             WHERE id = ?1 AND state = 'funding'",
            params![id, funding, change_signed, as_i64(closes)],
        )? > 0)
    }

    /// End channel `id`, which is open, as [`EMPTY`]: only while it still
    /// paid nothing, and has nothing signed to close it with or nobody
    /// asked for it to be closed. A payment taken since it was looked at
    /// keeps it open. Whether it ended.
    pub fn channel_end_empty(&self, id: &str, now: u64) -> Result<bool, Refused> {
        Ok(self.db().execute(
            "UPDATE channels SET state = 'empty', ended = ?2
             WHERE id = ?1 AND ended = 0 AND state = 'open' AND balance = 0 AND (signature IS NULL OR asked = 0)",
            params![id, as_i64(now)],
        )? > 0)
    }

    /// Forget channel `id`, whose first payment was refused as it was
    /// opened: it has nothing signed to close it with, and its payer is
    /// told that nothing was opened.
    pub fn channel_not_opened(&self, id: &str) -> Result<(), Refused> {
        self.db().execute(
            "DELETE FROM channels
             WHERE id = ?1 AND state = 'open' AND balance = 0 AND signature IS NULL AND package IS NULL",
            params![id],
        )?;
        Ok(())
    }

    /// Forget channel `id`, which was being funded and was not: nothing
    /// is locked.
    pub fn channel_unfunded(&self, id: &str) -> Result<(), Refused> {
        self.db().execute("DELETE FROM channels WHERE id = ?1 AND state = 'funding'", params![id])?;
        Ok(())
    }

    /// The payer's signature for a balance of nothing, on channel `id`
    /// which has none: what it can be closed with before it has paid.
    pub fn channel_first_signature(&self, id: &str, signature: &str) -> Result<(), Refused> {
        self.db().execute(
            "UPDATE channels SET signature = ?2 WHERE id = ?1 AND signature IS NULL AND balance = 0 AND state = 'open'",
            params![id, signature],
        )?;
        Ok(())
    }

    /// Forget the swap and the change of the channels funded before
    /// `before`: their payers have had it. How many.
    pub fn channels_forget_change(&self, before: u64) -> Result<usize, Refused> {
        Ok(self.db().execute(
            "UPDATE channels SET fund = NULL, change_signed = NULL
             WHERE fund IS NOT NULL AND state != 'funding' AND created < ?1",
            params![as_i64(before)],
        )?)
    }

    /// An update of channel `id` was checked: `balance` sat are the exit's
    /// now, by `signature`. What it adds to the balance before buys bytes
    /// at `price_msat_per_gb`, in one transaction with the channel's row:
    /// for the package the channel pays into; or the one it was to be
    /// added to; or, where that is gone or taken back, one of its own with
    /// its payer in it, whose key is given here once. The package lasts
    /// until the channel's expiry at the least. None for a balance that is
    /// no more than the channel has: nothing is granted twice, and nothing
    /// is taken back. With the tokens `tokens` it asked for, kept with it:
    /// refused, and nothing taken, where they no longer begin where its
    /// tokens so far end.
    #[allow(clippy::too_many_arguments)]
    pub fn channel_pay(
        &self,
        id: &str,
        balance: u64,
        signature: &str,
        price_msat_per_gb: u64,
        tokens: Option<&ChannelBatch<'_>>,
        room: Option<Room>,
        now: u64,
    ) -> Result<Option<ChannelPaid>, Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let channel = Store::channels_where(&tx, "WHERE id = ?1", &[&id])?.pop().ok_or(Refused::NoChannel)?;
        if channel.state != OPEN {
            return Err(Refused::ChannelClosed);
        }
        if balance <= channel.balance {
            return Ok(None);
        }
        // Of the whole balance, less what the balance before bought at this
        // price: so that steps add up to what the whole buys, to the byte.
        let bytes = bought(balance, price_msat_per_gb) - bought(channel.balance, price_msat_per_gb);
        let before = Store::channel_package_in(&tx, &channel)?;
        // Under a room, no more is sold than is carried.
        if let Some(room) = room
            && balance > Store::channel_most_in(&tx, &channel, before.as_ref(), room, price_msat_per_gb, now)?
        {
            return Err(Refused::NoRoom);
        }
        let (package, key) = match before {
            Some(package) => {
                let granted = package.granted.saturating_add(bytes).min(MAX_BYTES);
                // One without an end keeps none.
                let until = until_paid(&package, channel.expiry);
                tx.execute(
                    "UPDATE packages SET granted = ?2, until = ?3 WHERE id = ?1",
                    params![package.id, as_i64(granted), as_i64(until)],
                )?;
                Store::hold_in(&tx, &package.id, now)?;
                (package.id, None)
            }
            None => {
                let (package, key) = Store::grant_in(
                    &tx,
                    bytes.max(1),
                    channel.expiry,
                    &[channel.buyer],
                    "paid as it goes: a channel",
                    now,
                    Some(channel.buyer),
                )?;
                (package, Some(key))
            }
        };
        tx.execute(
            "UPDATE channels SET balance = ?2, signature = ?3, bytes = bytes + ?4, package = ?5 WHERE id = ?1",
            params![id, as_i64(balance), signature, as_i64(bytes), package],
        )?;
        // The tokens it asked for, kept with it, or neither is.
        if let Some(batch) = tokens {
            if Store::channel_through_in(&tx, id)? != batch.from || batch.to > balance {
                return Err(Refused::TokensMoved);
            }
            Store::channel_batch_in(&tx, id, batch, now)?;
        }
        let after = Store::channels_where(&tx, "WHERE id = ?1", &[&id])?.pop().ok_or(Refused::NoChannel)?;
        let package = Store::package_in(&tx, &package)?.ok_or(Refused::NoPackage)?;
        tx.commit()?;
        Ok(Some(ChannelPaid { sat: balance - channel.balance, channel: after, package, key, bytes }))
    }

    /// The package channel `channel` pays into, if there is one yet.
    fn channel_package_in(db: &Connection, channel: &Channel) -> rusqlite::Result<Option<Package>> {
        Ok(match channel.package.as_ref().or(channel.target.as_ref()) {
            Some(package) => Store::package_in(db, package)?.filter(|package| !package.revoked),
            None => None,
        })
    }

    /// The highest balance `channel` may be paid up to under `room` at
    /// `now`: what it buys fits with all that is owed, and with what is
    /// left of a package `before` that it brings back; and that package
    /// ends by the room's end. Its balance now, where nothing more fits.
    fn channel_most_in(
        db: &Connection,
        channel: &Channel,
        before: Option<&Package>,
        room: Room,
        price: u64,
        now: u64,
    ) -> rusqlite::Result<u64> {
        let until = before.map_or(channel.expiry, |package| until_paid(package, channel.expiry));
        let back = before.filter(|package| package.over(now)).map_or(0, Package::left);
        let owed = Store::owed_in(db, now)?.saturating_add(back);
        if !room.fits(owed, 0, until) {
            return Ok(channel.balance);
        }
        let bytes = bought(channel.balance, price).saturating_add(room.bytes - owed);
        Ok(sat_for(bytes, price).clamp(channel.balance, channel.capacity.max(channel.balance)))
    }

    /// The same, of channel `id`.
    pub fn channel_most(&self, channel: &Channel, room: Room, price: u64, now: u64) -> Result<u64, Refused> {
        let db = self.db();
        let before = Store::channel_package_in(&db, channel)?;
        Ok(Store::channel_most_in(&db, channel, before.as_ref(), room, price, now)?)
    }

    /// The channel of `buyer` with these parameters, as they are kept: one
    /// whose opening is sent again is found by them before anything else.
    pub fn channel_with(&self, buyer: Ipv6Addr, params: &str) -> Result<Option<Channel>, Refused> {
        let found =
            Store::channels_where(&self.db(), "WHERE buyer = ?1 AND params = ?2", &[&buyer.to_string(), &params])?;
        Ok(found.into_iter().next())
    }

    /// Every open channel that paid something is to be closed now, the exit
    /// being about to stop. How many were not to be before.
    pub fn channels_ask(&self) -> Result<usize, Refused> {
        Ok(self.db().execute("UPDATE channels SET asked = 1 WHERE state = 'open' AND asked = 0 AND balance > 0", [])?)
    }

    /// The payer of channel `id` asks for it to be closed. Whether that
    /// is new: it is open, and was not asked for before.
    pub fn channel_ask(&self, id: &str) -> Result<bool, Refused> {
        let changed =
            self.db().execute("UPDATE channels SET asked = 1 WHERE id = ?1 AND state = 'open' AND asked = 0", [id])?;
        Ok(changed == 1)
    }

    /// Channel `id` is about to be taken to the mint with `request`, which
    /// closes it at `balance` and whose outputs are asked of keyset
    /// `signed_by`: written down before the mint is asked, so that whatever
    /// happens then, it is known what was sent. From here on no update is
    /// taken. Not written, and false, where the channel's balance is no
    /// longer `balance`: an update was taken while the request was made,
    /// and a request for the balance before would leave that update unpaid.
    pub fn channel_closing(&self, id: &str, balance: u64, request: &str, signed_by: &str) -> Result<bool, Refused> {
        let changed = self.db().execute(
            "UPDATE channels SET state = 'closing', request = ?2, signed_by = ?3
             WHERE id = ?1 AND state IN ('open', 'closing') AND balance = ?4",
            params![id, request, signed_by, as_i64(balance)],
        )?;
        Ok(changed == 1)
    }

    /// The mint signed the closing swap of channel `id`: what it signed,
    /// kept, so that both ends' shares can be made of it.
    pub fn channel_closed(&self, id: &str, signatures: &str) -> Result<(), Refused> {
        let changed = self.db().execute(
            "UPDATE channels SET state = 'closed', signatures = ?2 WHERE id = ?1 AND state = 'closing'",
            params![id, signatures],
        )?;
        if changed == 1 { Ok(()) } else { Err(Refused::ChannelClosed) }
    }

    /// The exit's share of channel `id` is in the wallet: `arrived` sat.
    /// The one place where a channel becomes money that was sold, with a
    /// credit that can be there once.
    pub fn channel_collected(&self, id: &str, arrived: u64, now: u64) -> Result<(), Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let channel = Store::channels_where(&tx, "WHERE id = ?1", &[&id])?.pop().ok_or(Refused::NoChannel)?;
        if channel.state == COLLECTED {
            return Ok(());
        }
        tx.execute(
            "INSERT INTO credits (key, at, sat, mint, of_order, package, bytes, days) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)",
            params![
                format!("channel:{id}"),
                as_i64(now),
                as_i64(arrived),
                channel.mint,
                id,
                channel.package.unwrap_or_default(),
                as_i64(channel.bytes)
            ],
        )?;
        tx.execute(
            "UPDATE channels SET state = 'collected', arrived = ?2, ended = ?3 WHERE id = ?1",
            params![id, as_i64(arrived), as_i64(now)],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Channel `id` ended with nothing for the wallet: `state` says how
    /// ([`EMPTY`] or [`LOST`]).
    pub fn channel_end(&self, id: &str, state: &str, now: u64) -> Result<(), Refused> {
        self.db().execute(
            "UPDATE channels SET state = ?2, ended = ?3 WHERE id = ?1 AND ended = 0",
            params![id, state, as_i64(now)],
        )?;
        Ok(())
    }

    /// Forget the channels that ended before `before` and whose expiry has
    /// passed by then too: until its expiry a channel that was closed is
    /// kept, so that it is not opened a second time. How many.
    pub fn channels_forget(&self, before: u64) -> Result<usize, Refused> {
        Ok(self
            .db()
            .execute("DELETE FROM channels WHERE ended <> 0 AND ended < ?1 AND expiry < ?1", [as_i64(before)])?)
    }

    fn channel_through_in(db: &Connection, id: &str) -> rusqlite::Result<u64> {
        let through: i64 =
            db.query_row("SELECT COALESCE(MAX(paid_to), 0) FROM channel_tokens WHERE channel = ?1", [id], |row| {
                row.get(0)
            })?;
        Ok(as_u64(through))
    }

    fn channel_batch_in(
        tx: &rusqlite::Transaction<'_>,
        id: &str,
        batch: &ChannelBatch<'_>,
        now: u64,
    ) -> rusqlite::Result<()> {
        tx.execute(
            "INSERT INTO channel_tokens (channel, paid_from, paid_to, created) VALUES (?1, ?2, ?3, ?4)",
            params![id, as_i64(batch.from), as_i64(batch.to), as_i64(now)],
        )?;
        Store::tokens_in(tx, &channel_owner(id, batch.to), batch.tokens, now)
    }

    /// Say that channel `id` paid `balance`, as a dishonest exit would: for
    /// a test of what its payer signs.
    #[cfg(test)]
    pub fn channel_balance_said(&self, id: &str, balance: u64) {
        self.db().execute("UPDATE channels SET balance = ?2 WHERE id = ?1", params![id, as_i64(balance)]).unwrap();
    }

    /// Where the tokens channel `id` was given so far end, in sat of its
    /// balance: 0 before any.
    pub fn channel_tokens_through(&self, id: &str) -> Result<u64, Refused> {
        Ok(Store::channel_through_in(&self.db(), id)?)
    }

    /// Where the tokens channel `id` was given from `from` sat end, if it
    /// was given any from there.
    pub fn channel_tokens_from(&self, id: &str, from: u64) -> Result<Option<u64>, Refused> {
        let to: Option<i64> = self
            .db()
            .query_row(
                "SELECT paid_to FROM channel_tokens WHERE channel = ?1 AND paid_from = ?2",
                params![id, as_i64(from)],
                |row| row.get(0),
            )
            .optional()?;
        Ok(to.map(as_u64))
    }

    /// Whether channel `id` was given tokens for less than `step` sat at
    /// once: at its close, which is given that once.
    pub fn channel_tokens_small(&self, id: &str, step: u64) -> Result<bool, Refused> {
        Ok(self.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM channel_tokens WHERE channel = ?1 AND paid_to - paid_from < ?2)",
            params![id, as_i64(step)],
            |row| row.get(0),
        )?)
    }

    /// The tokens `batch` kept, for what channel `id` paid before the
    /// request that asks for them: where its tokens so far end where the
    /// batch begins, it is paid as far as the batch ends, and it did not
    /// end with nothing that came to this exit. Whether they were.
    pub fn channel_tokens_in(&self, id: &str, batch: &ChannelBatch<'_>, now: u64) -> Result<bool, Refused> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let channel = Store::channels_where(&tx, "WHERE id = ?1", &[&id])?.pop().ok_or(Refused::NoChannel)?;
        if Store::channel_through_in(&tx, id)? != batch.from
            || batch.to <= batch.from
            || batch.to > channel.balance
            || [LOST, EMPTY].contains(&channel.state.as_str())
        {
            return Ok(false);
        }
        Store::channel_batch_in(&tx, id, batch, now)?;
        tx.commit()?;
        Ok(true)
    }

    /// A new key for the package channel `id` made, for its payer who asks
    /// again (the answer that carried the first may never have arrived).
    /// None if the channel made no package of its own, or the package was
    /// taken back.
    pub fn channel_new_key(&self, id: &str) -> Result<Option<String>, Refused> {
        let key = hex(&random(32).map_err(|e| Refused::Store(e.to_string()))?);
        let changed = self.db().execute(
            "UPDATE packages SET key_hash = ?2 WHERE revoked = 0 AND id =
                 (SELECT package FROM channels WHERE id = ?1 AND package IS NOT NULL
                                                 AND (target IS NULL OR target <> package))",
            params![id, key_hash(&key)],
        )?;
        Ok((changed == 1).then_some(key))
    }

    /// What was found of `mint`'s way with a channel, if it was tested.
    pub fn channel_test(&self, mint: &str) -> Result<Option<ChannelTest>, Refused> {
        Ok(self
            .db()
            .query_row(
                "SELECT mint, version, state, at, said, material FROM channel_tests WHERE mint = ?1",
                [mint],
                |row| {
                    Ok(ChannelTest {
                        mint: row.get(0)?,
                        version: row.get(1)?,
                        state: row.get(2)?,
                        at: as_u64(row.get(3)?),
                        said: row.get(4)?,
                        material: row.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    /// Write down what is found of `mint`'s way with a channel, in place
    /// of what was written before.
    pub fn channel_test_put(&self, test: &ChannelTest) -> Result<(), Refused> {
        self.db().execute(
            "INSERT OR REPLACE INTO channel_tests (mint, version, state, at, said, material) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![test.mint, test.version, test.state, as_i64(test.at), test.said, test.material],
        )?;
        Ok(())
    }
}
