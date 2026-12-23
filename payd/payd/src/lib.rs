//! The payment service of a paid fips exit, as a library: what the daemon
//! `fips-exit-payd` runs beside the exit, and what an app that is an exit
//! of its own (a phone that sells its internet) links.
//!
//! It says what the exit costs (`GET /v1/terms`, and a page for a browser
//! at `/`), keeps the packages and tells the carrier whom to carry
//! ([`carrier`]: the exit's daemon, or the app's own forwarding), and sells
//! packages for Cashu tokens of the mints the operator accepts, which
//! arrive in a wallet of its own. A caller is known by the address its
//! connection comes from, which fips authenticates: no account and no
//! login.
//!
//! [`Service::start`] opens the store and the wallet and starts what runs
//! in the background; [`Service::connection`] answers one connection from
//! the mesh, over any stream; [`Service::command`] answers one of the
//! operator's commands (docs/selling-access.md). The service runs until it
//! is dropped.

pub mod admin;
#[cfg(test)]
mod by_command_line;
pub mod carrier;
#[cfg(feature = "channels")]
pub mod channels;
pub mod config;
pub mod http;
pub mod identity;
pub mod invoices;
pub mod manage;
pub mod orders;
pub mod payouts;
pub mod qr;
pub mod store;
pub mod sync;
pub mod terms;
pub mod tokens;
pub mod wallet;

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinHandle;

pub use crate::carrier::{Carrier, ControlSocket, Room};
pub use crate::config::Config;
pub use crate::http::{Limits, Site};
pub use crate::terms::Exit;

/// The service, running: what it keeps, and the tasks that keep it.
pub struct Service {
    pub site: Arc<Site>,
    server: http::Server,
    tasks: Vec<JoinHandle<()>>,
}

impl Service {
    /// Open what is kept in `state` (the packages in `payd.db`; the wallet,
    /// on an exit that names a mint) and start the background: the carrier
    /// kept as the store says, the wallet, the token keys, and what an
    /// earlier run left open.
    pub async fn start(
        config: Config,
        exit: Exit,
        state: &Path,
        carrier: Arc<dyn Carrier>,
        limits: Limits,
    ) -> Result<Service, String> {
        let store = Arc::new(store::Store::open(&state.join("payd.db"))?);
        let seats = sync::Seats::default();
        let changed = Arc::new(tokio::sync::Notify::new());
        let mut site = Site::new(config, exit, store, seats, changed);
        // The wallet, on an exit that names a mint: what is paid arrives
        // there. Opened before anything is started, so that a service that
        // cannot start leaves nothing running.
        let wallets = match site.config.mints.is_empty() {
            true => None,
            false => Some(Arc::new(wallet::Wallets::open(state, &site.config.mints).await?)),
        };
        let mut tasks = vec![tokio::spawn(sync::keep(
            site.store.clone(),
            carrier.clone(),
            site.seats.clone(),
            site.changed.clone(),
        ))];
        if let Some(wallets) = wallets {
            wallets.set_cap(site.config.wallet_cap);
            eprintln!(
                "fips-exit-payd: the wallet is kept in {}: its seed (the file `seed`) is what it holds, to be kept safe",
                state.display()
            );
            site.desk = Some(Arc::new(orders::Desk::new(wallets.clone(), carrier)));
            tasks.push(tokio::spawn(wallets.keep()));
        }
        let site = Arc::new(site);
        // The token keys: made from the seed where the store has none of
        // the current period (docs/reputation.md, *Token keys*), off the
        // service's threads, while it answers. The terms name no key set
        // until then.
        tasks.push(tokio::spawn(tokens::keep(site.clone())));
        // And the tokens of what was paid, signed: when an order is paid.
        tasks.push(tokio::spawn(tokens::signing(site.clone())));
        // Which tokens are out, and what each mint's wallet holds, before
        // anything is sold: a wallet that is full sells nothing from the
        // start.
        payouts::start(&site).await;
        // What an earlier run left open is decided before anything new.
        tasks.push(tokio::spawn(orders::keep(site.clone())));
        tasks.push(tokio::spawn(invoices::keep(site.clone())));
        tasks.push(tokio::spawn(payouts::keep(site.clone())));
        #[cfg(feature = "channels")]
        tasks.push(tokio::spawn(channels::keep(site.clone())));
        #[cfg(not(feature = "channels"))]
        {
            if !site.config.channel_mints.is_empty() {
                eprintln!(
                    "fips-exit-payd: CHANNEL_MINTS is set, and this build takes no payment channels: none is offered \
                     (build with --features channels)"
                );
            }
            // Channels an earlier build opened are money that only a build
            // which takes channels collects.
            match site.store.channels_left() {
                0 => {}
                left => eprintln!(
                    "fips-exit-payd: {left} PAYMENT CHANNEL(S) ARE OPEN, AND THIS BUILD TAKES NONE TO THE MINT: what \
                     is this exit's in them is lost when they expire. Install the build that takes channels \
                     (./install.sh channels) until they are closed"
                ),
            }
        }
        // Where buyers are forgotten, their addresses are taken off what
        // stopped long enough ago.
        if site.config.forget_buyers {
            tasks.push(tokio::spawn(forget_buyers(site.store.clone())));
        }
        let server = http::Server::new(site.clone(), limits);
        Ok(Service { site, server, tasks })
    }

    /// Answer `stream`, a connection from `peer` on the mesh, as the limits
    /// let it: on a task of its own, or dropped. `peer` is the address fips
    /// vouches the connection comes from: whose packages are whose rests on
    /// it alone.
    pub async fn connection<S>(&self, stream: S, peer: IpAddr)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.server.connection(stream, peer).await;
    }

    /// Answer what `listener` accepts, for as long as it does, from the
    /// peers `admit` lets in ([`http::on_the_mesh`]): the daemon's way.
    pub async fn serve(&self, listener: tokio::net::TcpListener, admit: fn(IpAddr) -> bool) {
        http::accept(&self.server, listener, admit).await;
    }

    /// Take every payment channel to the mint before the service is dropped,
    /// for at most `within`, and 5 seconds more for what is on its way into
    /// the wallet then ([`channels::close_all`]): what is not closed
    /// before it expires is its payer's again. How many are left.
    #[cfg(feature = "channels")]
    pub async fn close_channels(&self, within: std::time::Duration) -> Result<usize, String> {
        channels::close_all(&self.site, within).await
    }

    /// The answer to one of the operator's commands, as the operator's
    /// socket gives it: its lines, the last beginning `ok` or `err`.
    pub async fn command(&self, line: &str) -> String {
        admin::command(&self.site, line).await
    }
}

/// How often what names a buyer is looked for, where buyers are forgotten.
const FORGETTING: std::time::Duration = std::time::Duration::from_secs(3600);

/// Take the buyers' addresses off what stopped long enough ago
/// ([`store::Store::forget_buyers`]): at the start, and every hour.
async fn forget_buyers(store: Arc<store::Store>) {
    loop {
        match store.forget_buyers(sync::unix_now()) {
            Ok(gone) if gone == store::Forgotten::default() => {}
            Ok(gone) => eprintln!(
                "fips-exit-payd: buyers forgotten: {} member(s), the buyer of {} order(s) and {} channel(s), {} npub(s)",
                gone.members, gone.orders, gone.channels, gone.names
            ),
            Err(e) => eprintln!("fips-exit-payd: buyers cannot be forgotten now: {e}"),
        }
        tokio::time::sleep(FORGETTING).await;
    }
}

impl Drop for Service {
    /// The background stops; connections being answered end on their own,
    /// within their lifetime.
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::{Account, Answer, Seat, Usage};
    use std::collections::HashMap;
    use std::net::Ipv6Addr;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A carrier of an app's own: a table, and what it was told.
    #[derive(Default)]
    struct Table {
        accounts: Mutex<HashMap<String, (u64, Vec<Ipv6Addr>)>>,
        /// How often it was asked for its epoch: once a round.
        asked: std::sync::atomic::AtomicUsize,
    }

    impl Table {
        fn held(&self) -> HashMap<String, (u64, Vec<Ipv6Addr>)> {
            self.accounts.lock().unwrap().clone()
        }
    }

    impl Carrier for Table {
        fn epoch(&self) -> Answer<'_, String> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Box::pin(async { Ok("1".to_string()) })
        }

        fn usage(&self) -> Answer<'_, Vec<Usage>> {
            let names: Vec<String> = self.accounts.lock().unwrap().keys().cloned().collect();
            Box::pin(
                async move { Ok(names.into_iter().map(|name| Usage { name, used_in: 0, used_out: 1000 }).collect()) },
            )
        }

        fn put<'a>(&'a self, account: Account<'a>) -> Answer<'a, Vec<(Ipv6Addr, String)>> {
            let members = account.members.to_vec();
            self.accounts.lock().unwrap().insert(account.name.to_string(), (account.granted, members.clone()));
            Box::pin(async move { Ok(members.into_iter().map(|member| (member, "v4".to_string())).collect()) })
        }

        fn drop<'a>(&'a self, name: &'a str) -> Answer<'a, ()> {
            self.accounts.lock().unwrap().remove(name);
            Box::pin(async { Ok(()) })
        }

        fn check(&self, _: Ipv6Addr) -> Answer<'_, Seat> {
            Box::pin(async { Ok(Seat::Free { v4: true }) })
        }
    }

    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        for _ in 0..100 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{what}: not in 5 seconds");
    }

    /// An app links the service: the operator's commands go in as lines,
    /// the carrier is told whom to carry, a connection over any stream is
    /// answered, and once the service is dropped nothing more is told.
    #[tokio::test]
    async fn an_app_runs_the_service_with_a_carrier_of_its_own() {
        let state = std::env::temp_dir().join(format!("fips-exit-payd-lib-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(&state).unwrap();
        let settings = "ACCESS=paid\nPRICE_MSAT_PER_GB=2000000\nPACKAGES=1gb:1GB:1500:30\nPAY_PORT=5170\n";
        let config = Config::from_settings(&config::settings(settings)).unwrap().unwrap();
        let exit = Exit {
            npub: "npub1Example".into(),
            address: "fd14::1".parse().unwrap(),
            name: "A phone".into(),
            about: String::new(),
            country: None,
        };
        let table = Arc::new(Table::default());
        let service = Service::start(config, exit, &state, table.clone(), Limits::default()).await.unwrap();
        let phone: Ipv6Addr = "fd99::2".parse().unwrap();

        let granted = service.command(&format!("grant 1GB 1 {phone} a friend")).await;
        let [ok, id, _key] = granted.split_whitespace().collect::<Vec<_>>()[..] else { panic!("{granted}") };
        assert_eq!(ok, "ok");
        until("the grant put", || table.held().get(id) == Some(&(1_000_000_000, vec![phone]))).await;
        // What the carrier counted comes back into the store.
        until("the usage folded", || {
            service.site.store.packages().unwrap().iter().any(|p| p.id == id && p.used_out == 1000)
        })
        .await;

        let (mut ours, theirs) = tokio::io::duplex(64 * 1024);
        service.connection(theirs, phone.into()).await;
        ours.write_all(b"GET /v1/terms HTTP/1.1\r\nHost: npub1example.fips:5170\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut answer = String::new();
        tokio::time::timeout(Duration::from_secs(5), ours.read_to_string(&mut answer)).await.unwrap().unwrap();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        let body: serde_json::Value = serde_json::from_str(answer.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["you"]["package"]["id"], *id);
        assert_eq!(body["you"]["package"]["standing"], "live");
        assert_eq!(body["you"]["package"]["bytes_left"], 1_000_000_000 - 1000);

        // A pause takes the account off the carrier at once; going on puts
        // it back.
        assert!(service.command("pause").await.starts_with("ok "));
        until("the pause dropped", || table.held().is_empty()).await;
        assert!(service.command("resume").await.starts_with("ok "));
        until("the resume put", || table.held().contains_key(id)).await;
        assert!(service.command(&format!("revoke {id}")).await.starts_with("ok"));
        until("the revoke dropped", || table.held().is_empty()).await;

        // Dropped, the service tells the carrier nothing more.
        let site = service.site.clone();
        drop(service);
        let (later, _) = site.store.grant(1_000_000_000, 0, &[phone], "later", sync::unix_now()).unwrap();
        site.changed.notify_one();
        tokio::time::sleep(sync::EVERY + Duration::from_secs(1)).await;
        assert!(!table.held().contains_key(&later), "a stopped service put {later}");
        let _ = std::fs::remove_dir_all(&state);
    }

    /// A service that cannot start (its wallet cannot be opened) leaves
    /// nothing running: the carrier is never asked.
    #[tokio::test]
    async fn a_service_that_cannot_start_leaves_nothing_running() {
        let state = std::env::temp_dir().join(format!("fips-exit-payd-lib-failed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(state.join("seed")).unwrap();
        let settings = "ACCESS=paid\nPRICE_MSAT_PER_GB=2000000\nMINTS=https://mint.example.org\n";
        let config = Config::from_settings(&config::settings(settings)).unwrap().unwrap();
        let exit = Exit {
            npub: "npub1Example".into(),
            address: "fd14::1".parse().unwrap(),
            name: String::new(),
            about: String::new(),
            country: None,
        };
        let table = Arc::new(Table::default());
        let failed = Service::start(config, exit, &state, table.clone(), Limits::default()).await;
        assert!(failed.is_err(), "a seed that is a directory");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(table.asked.load(std::sync::atomic::Ordering::Relaxed), 0);
        let _ = std::fs::remove_dir_all(&state);
    }
}
