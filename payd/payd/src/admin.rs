//! The operator's own way into the service: a Unix socket in the service's
//! runtime directory, which only the service's user and root can open, and
//! which `fips-exit grant`, `packages`, `top-up`, `members` and `revoke`
//! speak to. Packages made here are given away: nothing is paid for them.
//! `wallet` and `orders` say what was paid, and `terms` what the advert is
//! to say of this exit.
//!
//! One command a line, words with spaces between them; every answer ends in
//! a line that begins `ok` or `err`.
//!
//! ```text
//! grant <size> <days> <npub|address,…> [label…]   ok <id> <key>
//! top-up <id> <size> <days>                       ok
//! members <id> <npub|address,…|->                 ok
//! revoke <id>                                     ok
//! packages                                        package <id> <standing> <granted> <used_in> <used_out> <until> <members|-> [label], … ok <n>
//! active                                          ok <n>: the live packages somebody paid for
//! orders                                          order <id> <paid|open> <created> <buyer> <offer> <sat> <paid sat> <fee sat> <package|-> <mint>, … ok <n>
//! wallet                                          mint <url> <reached|away> <holds sat> <under way sat> <sold sat>, … ok <n>
//! terms                                           terms <JSON: price_msat_per_gb, methods, port, mints, packages>, ok
//! token-keys                                      period <n> <generation> <key set id> <sat>:<key, base64> ×5, … ok <n>
//! token-keys renew [<generation>]                 the same, of the new generation
//! ```
//!
//! `token-keys` lists the token keys of the current period, and of the next
//! once they are made (`tokens`), for `fips-exit advert` to sign; `ok 0`
//! where nothing is sold here.

use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use fips_exit_proto::Term;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::config::size;
use crate::http::Site;
use crate::identity::client;
use crate::payouts;
use crate::store::Store;
use crate::sync::unix_now;
use crate::wallet::Left;

/// The longest line read, and how long one may take.
const MAX_LINE: usize = 4096;
const LINE_TIME: Duration = Duration::from_secs(10);
/// The longest label, in characters.
const MAX_LABEL: usize = 64;
/// The most orders listed: the newest.
const MAX_ORDERS: usize = 200;

/// Members as the operator names them: npubs or fips addresses.
fn members(word: &str) -> Result<Vec<(Ipv6Addr, Option<String>)>, String> {
    if word == "-" {
        return Ok(Vec::new());
    }
    word.split(',').map(|who| client(who).ok_or_else(|| format!("err who {who}"))).collect()
}

fn addresses(named: &[(Ipv6Addr, Option<String>)]) -> Vec<Ipv6Addr> {
    named.iter().map(|(address, _)| *address).collect()
}

/// Once they are in: the npub each was named by, kept for its address, so
/// that it is shown by it.
fn remember(store: &Store, named: &[(Ipv6Addr, Option<String>)]) -> Result<(), String> {
    for (address, npub) in named {
        if let Some(npub) = npub {
            store.remember(*address, npub).map_err(|e| format!("err {e}"))?;
        }
    }
    Ok(())
}

fn days(word: &str) -> Result<u32, String> {
    let fits = !word.is_empty() && word.len() <= 4 && word.bytes().all(|b| b.is_ascii_digit());
    fits.then(|| word.parse().ok()).flatten().filter(|days| *days <= 3660).ok_or_else(|| "err days".into())
}

fn bytes(word: &str) -> Result<u64, String> {
    size(word).ok_or_else(|| "err size (bytes, or MB, GB, TB)".into())
}

/// A label for the operator's own use: one line of printable text.
fn label(words: &[&str]) -> Result<String, String> {
    let text = words.join(" ");
    if text.chars().count() > MAX_LABEL || text.chars().any(char::is_control) {
        return Err(format!("err label (one line, at most {MAX_LABEL} characters)"));
    }
    Ok(text)
}

/// Do what one line asks; the answer, its last line `ok…` or `err…`.
pub fn answer(store: &Store, line: &str, now: u64) -> String {
    let words: Vec<&str> = line.split_whitespace().collect();
    let done = (|| -> Result<String, String> {
        let store_said = |e: crate::store::Refused| format!("err {e}");
        match words[..] {
            ["grant", size, d, who, ref rest @ ..] => {
                let (bytes, days, named, label) = (bytes(size)?, days(d)?, members(who)?, label(rest)?);
                if named.is_empty() {
                    return Err("err who (a package is for someone)".into());
                }
                let (id, key) = store.grant(bytes, days, &addresses(&named), &label, now).map_err(store_said)?;
                remember(store, &named)?;
                Ok(format!("ok {id} {key}\n"))
            }
            ["top-up", id, size, d] => {
                store.top_up(id, bytes(size)?, days(d)?, now).map_err(store_said)?;
                Ok("ok\n".into())
            }
            ["members", id, who] => {
                let named = members(who)?;
                store.set_members(id, &addresses(&named), now).map_err(store_said)?;
                remember(store, &named)?;
                Ok("ok\n".into())
            }
            ["revoke", id] => {
                store.revoke(id).map_err(store_said)?;
                Ok("ok\n".into())
            }
            // When the pause began; how long it lasted, or `-` for none.
            ["pause"] => Ok(format!("ok {}\n", store.pause(now).map_err(store_said)?)),
            ["resume"] => Ok(resumed(store.resume(now))),
            ["packages"] => {
                let packages = store.packages().map_err(store_said)?;
                let mut out = String::new();
                for p in &packages {
                    let members = if p.members.is_empty() {
                        "-".to_string()
                    } else {
                        p.members.iter().map(|m| store.name_of(*m)).collect::<Vec<_>>().join(",")
                    };
                    out.push_str(&format!(
                        "package {} {} {} {} {} {} {members} {}\n",
                        p.id,
                        p.standing(now).word(),
                        p.granted,
                        p.used_in,
                        p.used_out,
                        p.until,
                        p.label
                    ));
                }
                out.push_str(&format!("ok {}\n", packages.len()));
                Ok(out)
            }
            // For the advert, which says a band of it (`fips-exit`).
            ["active"] => Ok(format!("ok {}\n", store.active_paid(now).map_err(store_said)?)),
            ["orders"] => {
                let orders = store.orders(MAX_ORDERS).map_err(store_said)?;
                let mut out = String::new();
                for o in &orders {
                    // Paid; or open, with a token, an invoice or an
                    // address; or one of those that ended unpaid. An
                    // address something arrived at is open for more until
                    // its end: its mint is still asked about it.
                    let state = match o {
                        o if o.paid && o.ended == 0 && o.method == crate::store::ONCHAIN => "more",
                        o if o.paid => "paid",
                        o if o.ended > 0 => "ended",
                        _ => "open",
                    };
                    out.push_str(&format!(
                        "order {} {state} {} {} {} {} {} {} {} {} {}\n",
                        o.id,
                        o.created,
                        store.name_of(o.buyer),
                        o.offer,
                        o.sat,
                        o.paid_sat,
                        o.fee_sat,
                        o.package.as_deref().unwrap_or("-"),
                        o.mint,
                        o.method
                    ));
                }
                out.push_str(&format!("ok {}\n", orders.len()));
                Ok(out)
            }
            [] => Err("err syntax".into()),
            [
                "grant" | "top-up" | "members" | "revoke" | "packages" | "active" | "orders" | "wallet" | "terms"
                | "token" | "tokens" | "take-back" | "quote" | "pay" | "sweep" | "withdrawals",
                ..,
            ] => Err("err arguments".into()),
            _ => Err("err command".into()),
        }
    })();
    match done {
        Ok(out) => out,
        Err(e) => format!("{}\n", e.trim_end()),
    }
}

/// Listen at `path`, for this user alone (and root).
pub fn listen(path: &Path) -> Result<UnixListener, String> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    match std::fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?
        }
        Ok(_) => return Err(format!("{}: exists and is not a socket", path.display())),
        Err(_) => {}
    }
    let listener = UnixListener::bind(path).map_err(|e| format!("{}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(listener)
}

/// Text on one line: what another program's error may say goes into an
/// answer of lines.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(300).collect()
}

/// What became of a payment from the wallet, as a line.
fn left_line(id: &str, left: &Left) -> String {
    match left {
        Left::Paid { sat, fee, proof } => {
            format!("paid {id} {sat} {fee} {}\n", proof.as_deref().filter(|proof| !proof.is_empty()).unwrap_or("-"))
        }
        Left::Pending => format!("pending {id}\n"),
        Left::Not(why) => format!("failed {id} {}\n", one_line(why)),
    }
}

/// How long the pause lasted, or `-` for none; or what went wrong.
fn resumed(done: Result<Option<u64>, crate::store::Refused>) -> String {
    match done {
        Ok(Some(seconds)) => format!("ok {seconds}\n"),
        Ok(None) => "ok -\n".into(),
        Err(e) => format!("err {e}\n"),
    }
}

/// What is asked of the service as it runs, and not of its store alone:
/// the wallet, the terms, and the end of a pause, which the carrier's
/// [`Room`](crate::carrier::Room) bounds. None for any other line.
pub(crate) async fn of_the_site(site: &Site, line: &str) -> Option<String> {
    match line.split_whitespace().collect::<Vec<_>>()[..] {
        // No end moved past the carrier's, where it serves for a while.
        ["resume"] => Some(resumed(site.store.resume_by(unix_now(), site.room().map(|room| room.until)))),
        ["wallet"] => {
            let mut out = String::new();
            let mints = site.desk.as_ref().map(|desk| desk.wallets.mints.as_slice()).unwrap_or_default();
            for mint in mints {
                let (holds, pending) = match mint.balance().await {
                    Ok(balance) => balance,
                    Err(e) => return Some(format!("err wallet {e}\n")),
                };
                let sold = match site.store.sold(&mint.name) {
                    Ok(sold) => sold,
                    Err(e) => return Some(format!("err {e}\n")),
                };
                let out_of_it = match site.store.paid_out(&mint.name) {
                    Ok(out) => out,
                    Err(e) => return Some(format!("err {e}\n")),
                };
                let state = if mint.ready() { "reached" } else { "away" };
                // Whether it gives invoices, as it said when last reached.
                let invoices = if mint.gives_invoices(None) { "invoices" } else { "tokens" };
                // Whether the wallet holds as much as it may there, and
                // whether the mint takes payments on the chain.
                let room = if mint.full() { "full" } else { "room" };
                let chain = if mint.takes_onchain(None).is_some() { "onchain" } else { "offchain" };
                out.push_str(&format!(
                    "mint {} {state} {holds} {pending} {sold} {invoices} {out_of_it} {room} {chain}\n",
                    mint.name
                ));
            }
            // And what the config says of it: the most it may hold at a
            // mint, where it is sent on to, and above how much.
            out.push_str(&format!(
                "ok {} {} {} {}\n",
                mints.len(),
                site.config.wallet_cap,
                site.config.sweep_to.as_ref().map_or("-", crate::config::Payee::as_str),
                site.config.sweep_above
            ));
            Some(out)
        }
        // What leaves the wallet, on the operator's word: see `payouts`.
        ["token", sat] | ["token", sat, _] => {
            let Some(sat) = sat.parse::<u64>().ok().filter(|sat| *sat > 0) else {
                return Some("err a token of how many sat\n".into());
            };
            let mint = line.split_whitespace().nth(2);
            Some(match payouts::token(site, mint, sat).await {
                Ok((id, cost, text)) => format!("token {id} {cost} {text}\nok\n"),
                Err(e) => format!("err {}\n", one_line(&e)),
            })
        }
        ["tokens"] => Some(match payouts::tokens(site).await {
            Ok(out) => {
                // Whether the mint could be asked if it was redeemed.
                let line = |(mint, name, text, asked): &(String, String, String, bool)| {
                    format!("token {name} {mint} {text} {}\n", if *asked { "asked" } else { "unasked" })
                };
                format!("{}ok {}\n", out.iter().map(line).collect::<String>(), out.len())
            }
            Err(e) => format!("err {}\n", one_line(&e)),
        }),
        ["take-back", name] => Some(match payouts::take_back(site, name).await {
            Ok(back) => format!("back {back}\nok\n"),
            Err(e) => format!("err {}\n", one_line(&e)),
        }),
        // quote <invoice or offer> [<mint>|- [<sat>]]: an amount for an offer
        // that names none.
        ["quote", invoice] | ["quote", invoice, _] | ["quote", invoice, _, _] => {
            let mint = line.split_whitespace().nth(2).filter(|mint| *mint != "-");
            let sat = match line.split_whitespace().nth(3).map(str::parse::<u64>) {
                None => None,
                Some(Ok(sat)) if sat > 0 => Some(sat),
                Some(_) => return Some("err an amount is a number of sat, more than none\n".into()),
            };
            Some(match payouts::quote(site, mint, invoice, sat).await {
                Ok((mint, payable)) => {
                    format!(
                        "quote {} {} {} {} {mint}\nok\n",
                        payable.quote, payable.sat, payable.fee_most, payable.expires
                    )
                }
                Err(e) => format!("err {}\n", one_line(&e)),
            })
        }
        ["pay", quote] | ["pay", quote, _] => {
            let mint = line.split_whitespace().nth(2);
            Some(match payouts::pay_quoted(site, mint, quote).await {
                Ok((id, left)) => format!("{}ok\n", left_line(&id, &left)),
                Err(e) => format!("err {}\n", one_line(&e)),
            })
        }
        ["sweep"] | ["sweep", _] => {
            let Some(desk) = &site.desk else { return Some("err there is no wallet\n".into()) };
            if site.config.sweep_to.is_none() {
                return Some("err nowhere to send it: SWEEP_TO is not set\n".into());
            }
            let named = line.split_whitespace().nth(1);
            if let Some(name) = named
                && desk.wallets.named(name).is_none()
            {
                return Some(format!("err {} is not a mint in MINTS\n", one_line(name)));
            }
            // Each mint for itself: what left one is said whatever became
            // of the next.
            let mut out = String::new();
            for mint in desk.wallets.mints.iter().filter(|mint| named.is_none_or(|name| name == mint.name)) {
                match payouts::sweep(site, desk, mint, true).await {
                    Ok(Some((id, left))) => out.push_str(&left_line(&id, &left)),
                    Ok(None) => out.push_str(&format!("nothing {}\n", mint.name)),
                    Err(e) => out.push_str(&format!("error {} {}\n", mint.name, one_line(&e))),
                }
            }
            Some(format!("{out}ok\n"))
        }
        ["withdrawals"] => Some(match site.store.withdrawals(MAX_ORDERS) {
            Ok(all) => format!("{}ok {}\n", all.iter().map(payouts::line).collect::<String>(), all.len()),
            Err(e) => format!("err {e}\n"),
        }),
        // What the advert says of this exit's terms: what is configured,
        // whether or not its mints answer at this moment.
        ["terms"] => {
            // What each mint said when it was last reached, whether or not
            // it answers at this moment; and only of mints reached within
            // a week (`Mint::known`). One that never was (its address
            // wrong, say) sells nothing, and the advert names it nowhere.
            let mints: Option<Vec<&Arc<crate::wallet::Mint>>> =
                site.desk.as_ref().map(|desk| desk.wallets.mints.iter().filter(|mint| mint.known()).collect());
            let mints = mints.unwrap_or_default();
            let named: Vec<&str> = mints.iter().map(|mint| mint.name.as_str()).collect();
            let mut methods: Vec<&str> = Vec::new();
            // Under a carrier's room, a token alone pays (`Site::methods`).
            let bounded = site.room().is_some();
            if !mints.is_empty() {
                methods.push("cashu");
            }
            if !mints.is_empty() && !bounded {
                if mints.iter().any(|mint| mint.gives_invoices(None)) {
                    methods.push("bolt11");
                }
                if mints.iter().any(|mint| mint.takes_onchain(None).is_some()) {
                    methods.push("onchain");
                }
            }
            // A channel, where a mint named for them was found to do what a
            // channel rests on, not before; and under a room, while one
            // can end in it.
            #[cfg(feature = "channels")]
            if let Some(desk) = &site.desk
                && mints
                    .iter()
                    .any(|mint| site.config.channel_mints.contains(&mint.name) && desk.channels.is_tested(mint))
                && crate::channels::most_now(site, unix_now()).is_some()
            {
                methods.push("channel");
            }
            // What is offered now: under a room, what fits in it.
            let offered = site.offered(unix_now());
            let packages: Vec<serde_json::Value> = offered
                .iter()
                .map(|p| match p.term {
                    Term::Days(days) => serde_json::json!({ "id": p.id, "bytes": p.bytes, "sat": p.sat, "days": days }),
                    Term::Seconds(seconds) => {
                        serde_json::json!({ "id": p.id, "bytes": p.bytes, "sat": p.sat, "seconds": seconds })
                    }
                })
                .collect();
            let terms = serde_json::json!({
                "price_msat_per_gb": site.config.price_msat_per_gb,
                "methods": methods,
                "port": site.config.port,
                "mints": named,
                "packages": packages,
            });
            Some(format!("terms {terms}\nok\n"))
        }
        // The token keys, for the advert to sign; and, after a leak, new
        // ones.
        ["token-keys"] => Some(match crate::tokens::ensure(site).await {
            Ok(sets) => crate::tokens::listed(&sets),
            Err(e) => format!("err {}\n", one_line(&e)),
        }),
        ["token-keys", "renew"] | ["token-keys", "renew", _] => {
            let generation = match line.split_whitespace().nth(2).map(str::parse::<u32>) {
                None => None,
                Some(Ok(generation)) => Some(generation),
                Some(Err(_)) => return Some("err a generation is a number\n".into()),
            };
            Some(match crate::tokens::renew(site, generation).await {
                Ok(sets) => crate::tokens::listed(&sets),
                Err(e) => format!("err {}\n", one_line(&e)),
            })
        }
        // The payment channels: what is found of each mint named for
        // them, what is locked for this exit there and not yet in the
        // wallet, and the channels themselves.
        #[cfg(feature = "channels")]
        ["channels"] => {
            let mut out = String::new();
            let Some(desk) = &site.desk else { return Some("ok 0\n".into()) };
            for mint in desk.wallets.mints.iter().filter(|mint| site.config.channel_mints.contains(&mint.name)) {
                let owed = site.store.channels_owed(&mint.name).unwrap_or(0);
                let found = one_line(&crate::channels::test::line(site, desk, mint));
                out.push_str(&format!("channel-mint {} {owed} {found}\n", mint.name));
            }
            let channels = match site.store.channels(MAX_ORDERS) {
                Ok(channels) => channels,
                Err(e) => return Some(format!("err {e}\n")),
            };
            for c in &channels {
                out.push_str(&format!(
                    "channel {} {} {} {} {} {} {} {} {} {} {} {}\n",
                    c.id,
                    c.state,
                    c.created,
                    site.store.name_of(c.buyer),
                    c.balance,
                    c.capacity,
                    c.bytes,
                    c.expiry,
                    c.closes,
                    c.arrived,
                    c.package.as_deref().unwrap_or("-"),
                    c.mint
                ));
            }
            Some(format!("{out}ok {}\n", channels.len()))
        }
        _ => None,
    }
}

/// The answer to the operator's `line`, one command: its lines, the last
/// beginning `ok` or `err`. What changes the packages is told to the
/// carrier now, not in a while.
pub async fn command(site: &Site, line: &str) -> String {
    let reply = match of_the_site(site, line).await {
        Some(reply) => reply,
        None => answer(&site.store, line, unix_now()),
    };
    let first = line.split_whitespace().next().unwrap_or("");
    let changes = ["grant", "top-up", "members", "revoke", "pause", "resume"].contains(&first);
    if changes && reply.lines().last().is_some_and(|last| last.starts_with("ok")) {
        site.changed.notify_one();
    }
    reply
}

async fn session(site: Arc<Site>, stream: UnixStream) {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader).take(MAX_LINE as u64 * 64);
    loop {
        let mut line = String::new();
        let read = match tokio::time::timeout(LINE_TIME, reader.read_line(&mut line)).await {
            Ok(Ok(read)) => read,
            _ => return,
        };
        if read == 0 {
            return;
        }
        let reply =
            if line.len() > MAX_LINE { "err line\n".to_string() } else { command(&site, line.trim_end()).await };
        if writer.write_all(reply.as_bytes()).await.is_err() {
            return;
        }
    }
}

pub async fn serve(listener: UnixListener, site: Arc<Site>) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::spawn(session(site.clone(), stream));
            }
            Err(e) => {
                eprintln!("fips-exit-payd: the operator's socket: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const NPUB: &str = "npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl";

    #[test]
    fn the_operator_grants_tops_up_and_revokes() {
        let store = Store::in_memory();
        let granted = answer(&store, &format!("grant 1GB 30 {NPUB},fd99::2 a friend's phone"), NOW);
        let [ok, id, key] = granted.split_whitespace().collect::<Vec<_>>()[..] else { panic!("{granted}") };
        assert_eq!(ok, "ok");
        assert_eq!(key.len(), 64);
        let listed = answer(&store, "packages", NOW);
        assert_eq!(
            listed,
            format!("package {id} live 1000000000 0 0 {} {NPUB},fd99::2 a friend's phone\nok 1\n", NOW + 30 * 86_400)
        );
        assert_eq!(answer(&store, &format!("top-up {id} 500MB 0"), NOW), "ok\n");
        assert_eq!(answer(&store, &format!("members {id} fd99::3"), NOW), "ok\n");
        let listed = answer(&store, "packages", NOW);
        assert!(listed.starts_with(&format!("package {id} live 1500000000 0 0 ")), "{listed}");
        assert!(listed.contains(" fd99::3 "), "{listed}");
        assert_eq!(answer(&store, &format!("revoke {id}"), NOW), "ok\n");
        assert!(answer(&store, "packages", NOW).starts_with(&format!("package {id} revoked ")));
    }

    /// The operator pauses the exit, and resumes it: told when the pause
    /// began, and how long it lasted.
    #[test]
    fn the_operator_pauses_and_resumes() {
        let store = Store::in_memory();
        let granted = answer(&store, "grant 1GB 1 fd99::2", NOW);
        let id = granted.split_whitespace().nth(1).unwrap().to_string();
        assert_eq!(answer(&store, "resume", NOW), "ok -\n");
        assert_eq!(answer(&store, "pause", NOW), format!("ok {NOW}\n"));
        assert_eq!(answer(&store, "pause", NOW + 60), format!("ok {NOW}\n"));
        assert!(answer(&store, "packages", NOW + 60).starts_with(&format!("package {id} paused ")));
        assert_eq!(answer(&store, "resume", NOW + 600), "ok 600\n");
        let listed = answer(&store, "packages", NOW + 600);
        assert!(listed.starts_with(&format!("package {id} live 1000000000 0 0 {} ", NOW + 86_400 + 600)), "{listed}");
    }

    /// What was paid, as the operator is told it: the wallet at each mint
    /// against what was sold there, the orders, and the terms the advert is
    /// to carry.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_operator_sees_what_was_paid() {
        let w = crate::orders::testing::world(0, Duration::from_secs(600)).await;
        assert_eq!(
            of_the_site(&w.site, "wallet").await.unwrap(),
            format!("mint {} reached 0 0 0 invoices 0 room onchain\nok 1 500000 - 20000\n", w.mint)
        );
        assert_eq!(answer(&w.site.store, "orders", NOW), "ok 0\n");
        let bought = w.buy("fd77::7", "small", &w.token(64).await, None).await.unwrap();
        assert_eq!(
            of_the_site(&w.site, "wallet").await.unwrap(),
            format!("mint {} reached 64 0 64 invoices 0 room onchain\nok 1 500000 - 20000\n", w.mint)
        );
        let orders = answer(&w.site.store, "orders", NOW);
        let [order, id, state, _created, buyer, offer, sat, paid, fee, package, mint, method, ok, n] =
            orders.split_whitespace().collect::<Vec<_>>()[..]
        else {
            panic!("{orders}")
        };
        assert_eq!((order, id, state, buyer, offer), ("order", bought.order.as_str(), "paid", "fd77::7", "small"));
        assert_eq!(
            (sat, paid, fee, package, mint),
            ("64", "64", "0", bought.settled.package.id.as_str(), w.mint.as_str())
        );
        assert_eq!((method, ok, n), ("cashu", "ok", "1"));
        // The package it made is among the packages, said to be bought.
        assert!(answer(&w.site.store, "packages", NOW).contains(" fd77::7 bought: small\n"));
        // An address something arrived at is open for more until it ends.
        let new = crate::store::NewInvoice {
            method: crate::store::ONCHAIN,
            buyer: "fd77::8".parse().unwrap(),
            mint: &w.mint,
            offer: "small",
            bytes: 10_000_000,
            sat: 64,
            term: Term::Days(1),
            target: None,
            quote: "q",
            quote_key: None,
            request: "bcrt1q",
            expires: NOW + 3600,
        };
        w.site.store.invoice_begin("o00000000000000c1", &new, NOW).unwrap();
        let state = |store: &Store| {
            let said = answer(store, "orders", NOW);
            let line = said.lines().find(|line| line.contains("o00000000000000c1")).unwrap().to_string();
            line.split_whitespace().nth(2).unwrap().to_string()
        };
        assert_eq!(state(&w.site.store), "open");
        w.site.store.order_credit("o00000000000000c1", 32, NOW).unwrap().unwrap();
        assert_eq!(state(&w.site.store), "more");
        w.site.store.invoice_end("o00000000000000c1", NOW + 4000).unwrap();
        assert_eq!(state(&w.site.store), "paid");
        w.site.store.change("DELETE FROM orders WHERE id = 'o00000000000000c1'");
        w.site.store.change("DELETE FROM credits WHERE of_order = 'o00000000000000c1'");
        // What leaves the wallet, on the operator's word: a token, which
        // is out until somebody redeems it, and can be taken back.
        let said = of_the_site(&w.site, "token 40").await.unwrap();
        let ["token", id, "40", text, "ok"] = said.split_whitespace().collect::<Vec<_>>()[..] else { panic!("{said}") };
        assert!(id.starts_with('w') && text.starts_with("cashu"), "{said}");
        let out = of_the_site(&w.site, "tokens").await.unwrap();
        let ["token", name, mint, its_text, "asked", "ok", "1"] = out.split_whitespace().collect::<Vec<_>>()[..] else {
            panic!("{out}")
        };
        assert_eq!((mint, its_text), (w.mint.as_str(), text));
        assert_eq!(of_the_site(&w.site, &format!("take-back {name}")).await.unwrap(), "back 40\nok\n");
        assert_eq!(of_the_site(&w.site, "tokens").await.unwrap(), "ok 0\n");
        // An invoice: what it takes is asked, and then it is paid.
        let invoice = fips_exit_test_mint::invoice(20, fips_exit_test_mint::Fate::Paid);
        let said = of_the_site(&w.site, &format!("quote {invoice}")).await.unwrap();
        let ["quote", quote, "20", fee_most, _expires, mint, "ok"] = said.split_whitespace().collect::<Vec<_>>()[..]
        else {
            panic!("{said}")
        };
        assert_eq!((mint, fee_most), (w.mint.as_str(), "2"));
        let said = of_the_site(&w.site, &format!("pay {quote}")).await.unwrap();
        let ["paid", paid_id, "20", _fee, _proof, "ok"] = said.split_whitespace().collect::<Vec<_>>()[..] else {
            panic!("{said}")
        };
        let all = of_the_site(&w.site, "withdrawals").await.unwrap();
        assert!(all.ends_with("ok 2\n"), "{all}");
        assert!(
            all.contains(&format!("withdrawal {id} back ")) && all.contains(&format!("withdrawal {paid_id} done "))
        );
        assert!(all.lines().any(|line| line.ends_with(&format!(" invoice 20 21 {} {invoice}", w.mint))), "{all}");
        assert_eq!(
            of_the_site(&w.site, "wallet").await.unwrap(),
            format!("mint {} reached 43 0 64 invoices 21 room onchain\nok 1 500000 - 20000\n", w.mint)
        );
        // What is not a withdrawal is said on one line, and takes nothing.
        for (asked, why) in [
            ("token 0", "err a token of how many sat"),
            ("token 5000", "err the wallet holds 43 sat"),
            ("token 5 https://mint.example", "err https://mint.example is not a mint in MINTS"),
            ("pay nothing", "err no such quote"),
            ("quote lnbc1", "err "),
            ("take-back nothing", "err no token of that name is out"),
            ("sweep", "err "),
        ] {
            let said = of_the_site(&w.site, asked).await.unwrap();
            assert!(said.starts_with(why) && said.lines().count() == 1, "{asked}: {said}");
        }
        assert!(of_the_site(&w.site, "withdrawals").await.unwrap().ends_with("ok 2\n"));
        let terms = of_the_site(&w.site, "terms").await.unwrap();
        let (line, ok) = terms.trim_end().split_once('\n').unwrap();
        let said: serde_json::Value = serde_json::from_str(line.strip_prefix("terms ").unwrap()).unwrap();
        assert_eq!(
            said,
            serde_json::json!({
                "price_msat_per_gb": 2000000, "methods": ["cashu", "bolt11", "onchain"], "port": 5170, "mints": [w.mint],
                "packages": [{"id": "small", "bytes": 10000000, "sat": 64, "days": 1},
                             {"id": "big", "bytes": 1000000000, "sat": 1500, "days": 30}],
            })
        );
        assert_eq!(ok, "ok");
        assert_eq!(of_the_site(&w.site, "packages").await, None, "the store's commands are the store's");
        assert_eq!(answer(&w.site.store, "wallet now", NOW), "err arguments\n");
    }

    /// A package whose term is in seconds goes to the script with its
    /// seconds, for the advert's tag of its own.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_terms_say_a_term_in_seconds_as_seconds() {
        let w = crate::orders::testing::world_with(0, Duration::from_secs(600), 3600, " hour:10MB:64:1h", "").await;
        let terms = of_the_site(&w.site, "terms").await.unwrap();
        let said: serde_json::Value =
            serde_json::from_str(terms.lines().next().unwrap().strip_prefix("terms ").unwrap()).unwrap();
        assert_eq!(
            said["packages"][2],
            serde_json::json!({"id": "hour", "bytes": 10000000, "sat": 64, "seconds": 3600})
        );
    }

    #[test]
    fn what_is_not_a_command_is_said_and_changes_nothing() {
        let store = Store::in_memory();
        let bad = |line: &str, said: &str| {
            let got = answer(&store, line, NOW);
            assert!(got.starts_with(said) && got.ends_with('\n') && got.lines().count() == 1, "{line:?}: {got:?}");
        };
        bad("", "err syntax");
        bad("reboot", "err command");
        bad("grant 1GB 30", "err arguments");
        bad("grant lots 30 fd99::2", "err size");
        bad("grant 1gb 30 fd99::2", "err size");
        bad("grant 0 30 fd99::2", "err too-much");
        bad("grant 1GB -1 fd99::2", "err days");
        bad("grant 1GB 3661 fd99::2", "err days");
        bad("grant 1GB 30 -", "err who");
        bad("grant 1GB 30 2001:db8::1", "err who");
        bad("grant 1GB 30 npub1mistyped", "err who");
        bad("grant 1GB 30 fd99::2,fd99::2", "err members");
        bad(&format!("grant 1GB 30 fd99::2 {}", "x".repeat(65)), "err label");
        bad("top-up p0000000000000000 1GB 0", "err no-package");
        bad("revoke nothing", "err no-package");
        bad("packages please", "err arguments");
        assert_eq!(answer(&store, "packages", NOW), "ok 0\n");
        bad("active now", "err arguments");
        assert_eq!(answer(&store, "active", NOW), "ok 0\n");
        assert!(answer(&store, "grant 1GB 0 fd99::2", NOW).starts_with("ok "));
        bad("grant 1GB 0 fd99::2", "err elsewhere fd99::2");
    }

    /// The token keys, as the advert is given them to sign; the terms name
    /// their key set; renewed, they are a new one, and never the old again.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_operator_is_given_the_token_keys_and_renews_them() {
        use fips_exit_proto::tokens::period_of;
        let w = crate::orders::testing::world(0, Duration::from_secs(600)).await;
        let period = period_of(unix_now());
        let first = of_the_site(&w.site, "token-keys").await.unwrap();
        let lines: Vec<&str> = first.lines().collect();
        assert!(lines.last().is_some_and(|last| *last == "ok 1" || *last == "ok 2"), "{first}");
        let words: Vec<&str> = lines[0].split(' ').collect();
        assert_eq!((words[0], words[1], words[2], words.len()), ("period", period.to_string().as_str(), "0", 9));
        let terms = crate::tokens::terms(&w.site, unix_now()).unwrap();
        assert_eq!((terms.period, terms.keys.as_str()), (period, words[3]));
        // As a client asks for the terms.
        let terms_of = |site: &Site| {
            let request = hyper::Request::get("/v1/terms").header("host", site.hosts[0].as_str()).body(()).unwrap();
            let response = crate::http::respond(site, "fd77::9".parse().unwrap(), &request, b"");
            async move {
                use http_body_util::BodyExt;
                let body = response.into_body().collect().await.unwrap().to_bytes();
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()
            }
        };
        assert_eq!(terms_of(&w.site).await["tokens"], serde_json::json!({"period": period, "keys": words[3]}));
        // Asked again: the same keys, kept.
        assert_eq!(of_the_site(&w.site, "token-keys").await.unwrap(), first);
        let renewed = of_the_site(&w.site, "token-keys renew").await.unwrap();
        let words_now: Vec<&str> = renewed.lines().next().unwrap().split(' ').collect();
        assert_eq!((words_now[1], words_now[2]), (words[1], "1"));
        assert_ne!(words_now[3], words[3]);
        assert_eq!(crate::tokens::terms(&w.site, unix_now()).unwrap().keys, words_now[3]);
        for (line, said) in [
            ("token-keys renew 1", "err the token keys are of generation 1: 1 is not later"),
            ("token-keys renew one", "err a generation is a number"),
        ] {
            assert_eq!(of_the_site(&w.site, line).await.unwrap(), format!("{said}\n"));
        }
        let skipped = of_the_site(&w.site, "token-keys renew 3").await.unwrap();
        assert_eq!(skipped.lines().next().unwrap().split(' ').nth(2), Some("3"));
        // Where nothing is sold, there are no keys, and the terms name none.
        let free = Site::new(
            w.site.config.clone(),
            w.site.exit.clone(),
            Arc::new(Store::in_memory()),
            crate::sync::Seats::default(),
            Arc::new(tokio::sync::Notify::new()),
        );
        assert_eq!(of_the_site(&free, "token-keys").await.unwrap(), "ok 0\n");
        assert_eq!(crate::tokens::terms(&free, unix_now()), None);
        let said = terms_of(&free).await;
        assert!(said.get("version").is_some() && said.get("tokens").is_none(), "{said}");
        assert!(of_the_site(&free, "token-keys renew").await.unwrap().starts_with("err nothing is sold here"));
    }
}
