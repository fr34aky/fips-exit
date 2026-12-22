//! Keeping the carrier's accounts as the store says ([`crate::carrier`]:
//! the exit's daemon, or an app's own forwarding).
//!
//! The store is the truth. Every few seconds, and at once after a change,
//! the service asks the carrier what it has counted, folds that into the
//! store, and tells it what is to be carried: each live package as an
//! account with its members, and nothing else of the service's. When the
//! carrier has started again (its epoch changes) its table is empty, and
//! every live package is put again, with what it had used.

use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;

use crate::carrier::{Account, Carrier, Said, Seat, ours};
use crate::store::{Standing, Store};

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

/// How often the carrier is asked when nothing has changed here.
pub const EVERY: Duration = Duration::from_secs(2);

/// What was last put for a package: when it is the same, it is not put
/// again. Counts are not in it: they come from the carrier.
#[derive(Debug, Clone, PartialEq)]
struct Pushed {
    granted: u64,
    until: u64,
    members: Vec<Ipv6Addr>,
}

/// What the service knows of the carrier between two rounds.
#[derive(Default)]
pub struct Sync {
    epoch: Option<String>,
    pushed: HashMap<String, Pushed>,
}

/// How each member sits in the carrier (`v4`, `no4`, `static`), as its last
/// `put` said: shared with the pages, which tell a member that is carried
/// for IPv6 only.
pub type Seats = Arc<Mutex<HashMap<Ipv6Addr, String>>>;

/// One round. What it did, for the log.
pub async fn round(
    store: &Store,
    carrier: &dyn Carrier,
    sync: &mut Sync,
    seats: &Seats,
) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    let epoch = Some(carrier.epoch().await.map_err(|e| e.to_string())?);
    if epoch != sync.epoch {
        if sync.epoch.is_some() {
            done.push("the daemon started again: every live package is put again".to_string());
        }
        sync.pushed.clear();
        sync.epoch = epoch;
    }
    // What the carrier has counted, into the store, before anything is
    // decided from the store.
    let mut there = HashSet::new();
    for usage in carrier.usage().await.map_err(|e| e.to_string())? {
        if ours(&usage.name) {
            store.fold_usage(&usage.name, usage.used_in, usage.used_out).map_err(|e| e.to_string())?;
            there.insert(usage.name);
        }
    }
    let now = unix_now();
    let packages = store.packages().map_err(|e| e.to_string())?;
    // First what is not to be carried: every account of the service's that
    // is not a live package (used up, over, revoked, paused, or not in the
    // store at all, which is the truth). Before anything is put, so that an
    // address a package gave up is free when another takes it.
    let live: HashMap<&str, &crate::store::Package> =
        packages.iter().filter(|p| p.standing(now) == Standing::Live).map(|p| (p.id.as_str(), p)).collect();
    let mut gone: Vec<String> =
        there.iter().chain(sync.pushed.keys()).filter(|id| !live.contains_key(id.as_str())).cloned().collect();
    gone.sort();
    gone.dedup();
    for id in gone {
        carrier.drop(&id).await.map_err(|e| e.to_string())?;
        sync.pushed.remove(&id);
        if there.contains(&id) {
            let why = packages.iter().find(|p| p.id == id).map_or("not in the store", |p| p.standing(now).word());
            done.push(format!("{id} is {why}: dropped"));
        }
    }
    // Then every live package that changed. One the carrier refuses is said
    // and passed over, and tried again in the next round, after the others:
    // it must not hold up the packages behind it.
    let mut failed = Vec::new();
    for attempt in 0..2 {
        let todo: Vec<&crate::store::Package> = if attempt == 0 {
            packages.iter().filter(|p| live.contains_key(p.id.as_str())).collect()
        } else {
            std::mem::take(&mut failed).into_iter().map(|(p, _)| p).collect()
        };
        for package in todo {
            let wanted = Pushed { granted: package.granted, until: package.until, members: package.members.clone() };
            if sync.pushed.get(&package.id) == Some(&wanted) && there.contains(&package.id) {
                continue;
            }
            let account = Account {
                name: &package.id,
                granted: package.granted,
                used_in: package.used_in,
                used_out: package.used_out,
                members: &package.members,
                until: package.until,
            };
            let seated = match carrier.put(account).await {
                Ok(seated) => seated,
                // The carrier answered no: this package waits. One that
                // does not answer at all ends the round.
                Err(Said::No(e)) => {
                    failed.push((package, e));
                    continue;
                }
                Err(e) => return Err(e.to_string()),
            };
            seats.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).extend(seated);
            if !there.contains(&package.id) {
                done.push(format!(
                    "{} put: {} member(s), {} bytes left",
                    package.id,
                    package.members.len(),
                    package.left()
                ));
            }
            sync.pushed.insert(package.id.clone(), wanted);
        }
    }
    for (package, e) in failed {
        done.push(format!("{} could not be put, and is tried again: {e}", package.id));
    }
    // How each member sits: an address carried for IPv6 only gets its inner
    // IPv4 address when that is free, without its package changing, so it
    // is asked again; and an address in no live package is nobody's here.
    let members: HashSet<Ipv6Addr> = live.values().flat_map(|p| p.members.iter().copied()).collect();
    let waiting: Vec<Ipv6Addr> = {
        let mut seated = seats.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        seated.retain(|address, _| members.contains(address));
        seated.iter().filter(|(_, seat)| seat.as_str() == "no4").map(|(address, _)| *address).collect()
    };
    for address in waiting {
        let v4 = match carrier.check(address).await.map_err(|e| e.to_string())? {
            Seat::Member { v4, .. } | Seat::Free { v4 } => v4,
            Seat::Listed => continue,
        };
        let seat = if v4 { "v4" } else { "no4" };
        seats.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(address, seat.to_string());
    }
    Ok(done)
}

/// Rounds for as long as the service runs: every [`EVERY`], and at once
/// when `changed` is notified. A carrier that cannot be reached is said
/// once, and again when it can be.
pub async fn keep(store: Arc<Store>, carrier: Arc<dyn Carrier>, seats: Seats, changed: Arc<Notify>) {
    let mut sync = Sync::default();
    let mut failing: Option<String> = None;
    loop {
        match round(&store, carrier.as_ref(), &mut sync, &seats).await {
            Ok(done) => {
                if failing.take().is_some() {
                    eprintln!("fips-exit-payd: the daemon answers again");
                }
                for line in done {
                    eprintln!("fips-exit-payd: {line}");
                }
            }
            Err(e) => {
                if failing.as_deref() != Some(e.as_str()) {
                    eprintln!("fips-exit-payd: the daemon's accounts cannot be kept: {e}");
                }
                // Asked again from the start next time: whatever was put
                // may not be there.
                sync.epoch = None;
                failing = Some(e);
            }
        }
        tokio::select! {
            () = tokio::time::sleep(EVERY) => {}
            () = changed.notified() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    #[test]
    fn only_the_services_own_accounts_are_its() {
        assert!(ours("p0123456789abcdef"));
        for not in ["pkg", "p0123456789ABCDEF", "p0123456789abcde", "q0123456789abcdef", "p0123456789abcdefg", ""] {
            assert!(!ours(not), "{not}");
        }
    }

    /// A daemon on a socket that answers like the real one, from a table
    /// the test can look at.
    #[derive(Default)]
    struct FakeDaemon {
        epoch: u64,
        accounts: HashMap<String, (u64, u64, u64, u64, Vec<String>)>,
        heard: Vec<String>,
        /// An account this daemon refuses to put.
        refuse: Option<String>,
    }

    async fn fake(path: PathBuf, daemon: Arc<Mutex<FakeDaemon>>) {
        let listener = UnixListener::bind(&path).unwrap();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let daemon = daemon.clone();
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let answer = {
                        let mut d = daemon.lock().unwrap();
                        d.heard.push(line.clone());
                        let words: Vec<&str> = line.split_whitespace().collect();
                        match words[..] {
                            ["stat"] => {
                                format!("ok epoch={} accounts={} resolver=1 counts=0\n", d.epoch, d.accounts.len())
                            }
                            ["usage"] => {
                                let mut out: String = d
                                    .accounts
                                    .iter()
                                    .map(|(n, (g, i, o, u, _))| format!("account {n} {g} {i} {o} {u}\n"))
                                    .collect();
                                out.push_str(&format!("ok {}\n", d.accounts.len()));
                                out
                            }
                            ["put", name, ..] if d.refuse.as_deref() == Some(name) => "err elsewhere fd00::1\n".into(),
                            ["check", _] => "ok member x v4\n".into(),
                            ["put", name, g, i, o, members, until] => {
                                let members: Vec<String> = if members == "-" {
                                    vec![]
                                } else {
                                    members.split(',').map(str::to_string).collect()
                                };
                                let seats: String = members.iter().map(|m| format!(" {m}=v4")).collect();
                                let entry = d.accounts.entry(name.to_string()).or_insert((0, 0, 0, 0, vec![]));
                                entry.0 = entry.0.max(g.parse().unwrap());
                                entry.1 = entry.1.max(i.parse().unwrap());
                                entry.2 = entry.2.max(o.parse().unwrap());
                                entry.3 = until.parse().unwrap();
                                entry.4 = members;
                                format!("ok{seats}\n")
                            }
                            ["drop", name] => {
                                if d.accounts.remove(name).is_some() {
                                    "ok\n".into()
                                } else {
                                    "err no-account\n".into()
                                }
                            }
                            _ => "err command\n".into(),
                        }
                    };
                    if writer.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    }

    fn address(n: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfd00, n, 0, 0, 0, 0, 0, 1)
    }

    #[tokio::test]
    async fn the_daemon_is_kept_as_the_store_says() {
        let dir = std::env::temp_dir().join(format!("fips-exit-payd-sync-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("control.sock");
        let _ = std::fs::remove_file(&path);
        let daemon = Arc::new(Mutex::new(FakeDaemon { epoch: 1, ..FakeDaemon::default() }));
        tokio::spawn(fake(path.clone(), daemon.clone()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let store = Store::in_memory();
        let seats: Seats = Arc::default();
        let mut sync = Sync::default();
        let now = unix_now();
        let carrier = crate::carrier::ControlSocket::new(path.clone());

        // A package is put, with its members and its end.
        let (id, _) = store.grant(1000, 1, &[address(1), address(2)], "", now).unwrap();
        round(&store, &carrier, &mut sync, &seats).await.unwrap();
        let account = daemon.lock().unwrap().accounts.get(&id).cloned().unwrap();
        assert_eq!((account.0, account.1, account.2, account.3), (1000, 0, 0, now + 86_400));
        assert_eq!(account.4, vec![address(1).to_string(), address(2).to_string()]);
        assert_eq!(seats.lock().unwrap().get(&address(1)).map(String::as_str), Some("v4"));
        // Nothing changed: it is not put again.
        daemon.lock().unwrap().heard.clear();
        round(&store, &carrier, &mut sync, &seats).await.unwrap();
        assert_eq!(daemon.lock().unwrap().heard, vec!["stat", "usage"]);
        // What the daemon counted goes into the store.
        daemon.lock().unwrap().accounts.get_mut(&id).unwrap().1 = 300;
        daemon.lock().unwrap().accounts.get_mut(&id).unwrap().2 = 200;
        round(&store, &carrier, &mut sync, &seats).await.unwrap();
        assert_eq!(store.package(&id).unwrap().unwrap().used(), 500);
        // The daemon starts again, with nothing: the package is put again,
        // with what it had used.
        {
            let mut d = daemon.lock().unwrap();
            d.epoch = 2;
            d.accounts.clear();
        }
        let done = round(&store, &carrier, &mut sync, &seats).await.unwrap();
        assert!(done.iter().any(|line| line.contains("started again")), "{done:?}");
        let account = daemon.lock().unwrap().accounts.get(&id).cloned().unwrap();
        assert_eq!((account.0, account.1, account.2), (1000, 300, 200));
        // Used up, by the daemon's count: dropped, and the store knows.
        daemon.lock().unwrap().accounts.get_mut(&id).unwrap().2 = 700;
        round(&store, &carrier, &mut sync, &seats).await.unwrap();
        assert!(!daemon.lock().unwrap().accounts.contains_key(&id));
        assert_eq!(store.package(&id).unwrap().unwrap().standing(now), Standing::UsedUp);
        // Topped up: put again, live.
        store.top_up(&id, 5000, 0, now).unwrap();
        round(&store, &carrier, &mut sync, &seats).await.unwrap();
        assert_eq!(daemon.lock().unwrap().accounts.get(&id).map(|a| a.0), Some(6000));
        // Revoked: dropped. An account that is not the service's is left alone.
        daemon.lock().unwrap().accounts.insert("by-hand".into(), (5, 0, 0, 0, vec![]));
        store.revoke(&id).unwrap();
        round(&store, &carrier, &mut sync, &seats).await.unwrap();
        let names: Vec<String> = daemon.lock().unwrap().accounts.keys().cloned().collect();
        assert_eq!(names, vec!["by-hand".to_string()]);
        // An account that looks like the service's and is in no package
        // (its store was lost, say): dropped. The store is the truth.
        daemon.lock().unwrap().accounts.insert("p00000000000000ff".into(), (1000, 0, 0, 0, vec![]));
        round(&store, &carrier, &mut sync, &seats).await.unwrap();
        assert!(!daemon.lock().unwrap().accounts.contains_key("p00000000000000ff"));
        // A package the daemon refuses does not hold up the others.
        let (blocked, _) = store.grant(1000, 0, &[address(7)], "", now).unwrap();
        let (behind, _) = store.grant(1000, 0, &[address(8)], "", now - 1).unwrap();
        daemon.lock().unwrap().refuse = Some(blocked.clone());
        let done = round(&store, &carrier, &mut sync, &seats).await.unwrap();
        assert!(done.iter().any(|line| line.contains("could not be put")), "{done:?}");
        assert!(daemon.lock().unwrap().accounts.contains_key(&behind));
        daemon.lock().unwrap().refuse = None;
        round(&store, &carrier, &mut sync, &seats).await.unwrap();
        assert!(daemon.lock().unwrap().accounts.contains_key(&blocked), "tried again, and put");
        // A member carried for IPv6 only is asked again, and its seat follows.
        seats.lock().unwrap().insert(address(8), "no4".into());
        round(&store, &carrier, &mut sync, &seats).await.unwrap();
        assert_eq!(seats.lock().unwrap().get(&address(8)).map(String::as_str), Some("v4"));
        store.revoke(&behind).unwrap();
        round(&store, &carrier, &mut sync, &seats).await.unwrap();
        assert!(!seats.lock().unwrap().contains_key(&address(8)), "nobody's once its package is gone");
        // A package that is over, and that the daemon still has after the
        // service started again: dropped all the same.
        let (old, _) = store.grant(1000, 1, &[address(3)], "", now - 2 * 86_400).unwrap();
        daemon.lock().unwrap().accounts.insert(old.clone(), (1000, 0, 0, now - 86_400, vec![]));
        let mut fresh = Sync::default();
        round(&store, &carrier, &mut fresh, &seats).await.unwrap();
        assert!(!daemon.lock().unwrap().accounts.contains_key(&old));
        // Paused: dropped, and said to be. Resumed: put again, ending later
        // by the pause.
        let (held, _) = store.grant(1000, 1, &[address(9)], "", now).unwrap();
        round(&store, &carrier, &mut fresh, &seats).await.unwrap();
        assert!(daemon.lock().unwrap().accounts.contains_key(&held));
        store.pause(now).unwrap();
        let done = round(&store, &carrier, &mut fresh, &seats).await.unwrap();
        assert!(done.iter().any(|line| line == &format!("{held} is paused: dropped")), "{done:?}");
        assert!(!daemon.lock().unwrap().accounts.contains_key(&held));
        store.resume(now + 600).unwrap();
        round(&store, &carrier, &mut fresh, &seats).await.unwrap();
        assert_eq!(daemon.lock().unwrap().accounts.get(&held).map(|a| a.3), Some(now + 86_400 + 600));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn no_daemon_is_said() {
        let store = Store::in_memory();
        let mut sync = Sync::default();
        let carrier = crate::carrier::ControlSocket::new("/nonexistent/control.sock".into());
        let said = round(&store, &carrier, &mut sync, &Seats::default()).await;
        assert!(said.unwrap_err().contains("/nonexistent/control.sock"));
    }
}
