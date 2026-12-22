//! What carries the members of the packages: the exit's daemon
//! (`fips-exitd`), told over its control socket; or, where the service is a
//! library in an app, the app's own forwarding. The service keeps the
//! packages, and tells the carrier whom to carry ([`crate::sync`]) and asks
//! it whether an address can be served before anything is sold to it
//! ([`crate::orders::Desk::can_serve`]); the carrier counts what each
//! account used. A carrier that serves for a while only, and up to so many
//! bytes (a phone that sells for a session), says what it still has room
//! for ([`Room`]), and nothing is sold beyond it.
//!
//! [`ControlSocket`] is the daemon's, as its control socket speaks it
//! (docs/paid-exit.md, *The control socket*).

use std::future::Future;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

/// What a carrier answers, in time.
pub type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, Said>> + Send + 'a>>;

/// Why a carrier gave no answer of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// It answered no: what it said. One account it refuses waits, and the
    /// others are put.
    No(String),
    /// It did not answer, or not as it should: whatever was put may not be
    /// there.
    Away(String),
}

impl std::fmt::Display for Said {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Said::No(why) | Said::Away(why) => f.write_str(why),
        }
    }
}

/// An account the carrier is to hold: a package, by its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account<'a> {
    pub name: &'a str,
    pub granted: u64,
    pub used_in: u64,
    pub used_out: u64,
    pub members: &'a [Ipv6Addr],
    /// Its end, in unix seconds; 0 for none.
    pub until: u64,
}

/// What an account held has used, as the carrier counted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage {
    pub name: String,
    pub used_in: u64,
    pub used_out: u64,
}

/// How an address sits, as the carrier would carry it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seat {
    /// On the operator's own list: carried without a package.
    Listed,
    /// A member of the account named; `v4`: carried over IPv4 too.
    Member { account: String, v4: bool },
    /// In no account: carried once one holds it; `v4` as of a member.
    Free { v4: bool },
}

/// What a carrier that serves for a while, and up to so many bytes, can
/// still take on: nothing is sold that would end after `until`, or that
/// would have it carry more than `bytes` with all that is owed already
/// ([`crate::store::Store::owed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// When it stops carrying anybody, in unix seconds.
    pub until: u64,
    /// How many bytes it may carry from now on, of all accounts together.
    pub bytes: u64,
}

/// How long a sale may take, from its order to its package: a package sold
/// under a [`Room`] ends by the room's end though it is granted this long
/// after it was ordered. An order is decided within a minute, as a rule.
pub const SALE_MARGIN: u64 = 300;

impl Room {
    /// Whether a package of `bytes` that ends at `until` (0: never) fits,
    /// where `owed` bytes are owed already.
    pub fn fits(&self, owed: u64, bytes: u64, until: u64) -> bool {
        until != 0 && until <= self.until && owed.saturating_add(bytes) <= self.bytes
    }
}

/// What carries the packages' members. Each of its answers may take a
/// while; [`crate::sync`] asks every few seconds, and at once after a
/// change.
pub trait Carrier: Send + Sync {
    /// A word that changes whenever the carrier has started again with
    /// nothing held: every account is put again then.
    fn epoch(&self) -> Answer<'_, String>;
    /// The accounts it holds, and what each used.
    fn usage(&self) -> Answer<'_, Vec<Usage>>;
    /// Hold `account`, in place of what it held by that name: how each of
    /// its members sits (`v4`, `no4` where another's inner IPv4 address is
    /// the same, or `static`).
    fn put<'a>(&'a self, account: Account<'a>) -> Answer<'a, Vec<(Ipv6Addr, String)>>;
    /// Hold `name` no more: done also where it held none by that name.
    fn drop<'a>(&'a self, name: &'a str) -> Answer<'a, ()>;
    /// How `address` sits.
    fn check(&self, address: Ipv6Addr) -> Answer<'_, Seat>;
    /// What it can still take on, where that is bounded ([`Room`]):
    /// answered at once, from what it holds. None, the default: no bound,
    /// as the exit's daemon has none.
    fn room(&self) -> Option<Room> {
        None
    }
}

/// How long one answer of the daemon's may take.
const ANSWER: Duration = Duration::from_secs(5);

/// The exit's daemon, at its control socket: a connection for each
/// command, closed when it is answered, as the daemon takes few at once
/// (the operator's own tools are to find one free). [`crate::sync`] asks
/// one thing at a time, and so does [`crate::orders::Desk`].
pub struct ControlSocket {
    path: PathBuf,
}

/// One connection to the daemon.
struct Session {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

impl Session {
    async fn connect(path: &PathBuf) -> Result<Session, Said> {
        let stream = UnixStream::connect(path).await.map_err(|e| Said::Away(format!("{}: {e}", path.display())))?;
        let (reader, writer) = stream.into_split();
        Ok(Session { reader: BufReader::new(reader), writer })
    }

    /// Send one command; the lines of the answer, the last of which says
    /// `ok` or `err`.
    async fn ask(&mut self, command: &str) -> Result<Vec<String>, Said> {
        let away = |e: String| Said::Away(e);
        self.writer.write_all(format!("{command}\n").as_bytes()).await.map_err(|e| away(e.to_string()))?;
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            let read = tokio::time::timeout(ANSWER, self.reader.read_line(&mut line))
                .await
                .map_err(|_| away("the daemon did not answer".into()))?
                .map_err(|e| away(e.to_string()))?;
            if read == 0 {
                return Err(away("the daemon closed the connection".into()));
            }
            let line = line.trim_end().to_string();
            let last = line.starts_with("ok") || line.starts_with("err");
            lines.push(line);
            if last || lines.len() > 100_000 {
                return Ok(lines);
            }
        }
    }
}

impl ControlSocket {
    pub fn new(path: PathBuf) -> ControlSocket {
        ControlSocket { path }
    }

    /// The lines of the daemon's answer to `command`, the last saying `ok`.
    async fn ask(&self, command: &str) -> Result<Vec<String>, Said> {
        let answer = Session::connect(&self.path).await?.ask(command).await?;
        let last = answer.last().cloned().unwrap_or_default();
        match last.starts_with("ok") {
            true => Ok(answer),
            false => Err(Said::No(format!("{command:.40}…: {last}"))),
        }
    }

    /// The last line of the answer, which says `ok`.
    async fn tell(&self, command: &str) -> Result<String, Said> {
        Ok(self.ask(command).await?.pop().unwrap_or_default())
    }
}

/// Is `name` an account of this service's: `p` and 16 hex digits?
pub fn ours(name: &str) -> bool {
    name.len() == 17 && name.starts_with('p') && name[1..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Carrier for ControlSocket {
    fn epoch(&self) -> Answer<'_, String> {
        Box::pin(async move {
            let stat = self.tell("stat").await?;
            stat.split_whitespace()
                .find_map(|word| word.strip_prefix("epoch="))
                .map(str::to_string)
                .ok_or_else(|| Said::Away(format!("the daemon's stat: {stat}")))
        })
    }

    fn usage(&self) -> Answer<'_, Vec<Usage>> {
        Box::pin(async move {
            let mut usage = Vec::new();
            for line in self.ask("usage").await? {
                let words: Vec<&str> = line.split_whitespace().collect();
                if let ["account", name, _granted, used_in, used_out, ..] = words[..]
                    && let (Ok(used_in), Ok(used_out)) = (used_in.parse(), used_out.parse())
                {
                    usage.push(Usage { name: name.to_string(), used_in, used_out });
                }
            }
            Ok(usage)
        })
    }

    fn put<'a>(&'a self, account: Account<'a>) -> Answer<'a, Vec<(Ipv6Addr, String)>> {
        Box::pin(async move {
            let members = if account.members.is_empty() {
                "-".to_string()
            } else {
                account.members.iter().map(Ipv6Addr::to_string).collect::<Vec<_>>().join(",")
            };
            let answer = self
                .tell(&format!(
                    "put {} {} {} {} {members} {}",
                    account.name, account.granted, account.used_in, account.used_out, account.until
                ))
                .await?;
            Ok(answer
                .split_whitespace()
                .skip(1)
                .filter_map(|word| word.split_once('='))
                .filter_map(|(address, seat)| Some((address.parse().ok()?, seat.to_string())))
                .collect())
        })
    }

    fn drop<'a>(&'a self, name: &'a str) -> Answer<'a, ()> {
        Box::pin(async move {
            match self.tell(&format!("drop {name}")).await {
                Ok(_) => Ok(()),
                Err(Said::No(why)) if why.ends_with("err no-account") => Ok(()),
                Err(e) => Err(e),
            }
        })
    }

    fn check(&self, address: Ipv6Addr) -> Answer<'_, Seat> {
        Box::pin(async move {
            let answer = self.tell(&format!("check {address}")).await?;
            let words: Vec<&str> = answer.split_whitespace().skip(1).collect();
            match words[..] {
                ["static"] => Ok(Seat::Listed),
                ["member", account, way @ ("v4" | "no4")] => {
                    Ok(Seat::Member { account: account.to_string(), v4: way == "v4" })
                }
                ["free", way @ ("v4" | "no4")] => Ok(Seat::Free { v4: way == "v4" }),
                _ => Err(Said::Away(format!("the daemon's check: {answer}"))),
            }
        })
    }
}
