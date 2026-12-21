//! `fips-exit-pay`: buying and managing packages at a paid fips exit, from
//! the command line of a Linux node.
//!
//! ```text
//! fips-exit-pay terms   <exit>                       what the exit costs, and what this node has there
//! fips-exit-pay buy     <exit> <package> <how>       buy a package: --token-file <file|->, --invoice or --onchain
//! fips-exit-pay order   <exit> [<order>] [--wait]    what became of an order
//! fips-exit-pay key     <exit> [--new [<order>]]     the key of what was bought here
//! fips-exit-pay package <exit>                       the package a key opens: what is left, who is in it
//! fips-exit-pay join    <exit>                       put this node into the package a key opens
//! fips-exit-pay remove  <exit> <member>...           take members out of it
//! fips-exit-pay leave   <exit>                       take this node out of the package it is in
//! fips-exit-pay find    [--country CC] [--free|--paid] [--relays <urls>] [--no-lan] [--json]  exits that advertise on Nostr, and on this network
//! fips-exit-pay operator <npub> [--exits <npubs>] | --publish <file>   an organization's list of its exits
//! ```
//!
//! A build with `--features channels` pays by payment channel as well
//! (`fips-exit-pay channel ...`, in `channel.rs`), and that build does hold
//! money: what is said here of holding none is of the build without.
//!
//! `<exit>` is the exit's npub, which is its name on the mesh and the way
//! to it. Left out, it is the exit `fips-exit-client` goes through, as
//! `EXIT` names it in the client's config: a file root wrote, read and
//! never written here. This program asks the exit's payment service what a browser
//! would ask its page, over the mesh, as this node: fips has authenticated
//! the connection, so the exit knows who is buying, and this program
//! checks that the address it talks to is the one that follows from the
//! npub. It holds no money. A token is the user's, from a wallet of their
//! own, and an invoice or an address is paid from one.
//!
//! An exit is not trusted with more than what is paid to it. What it says
//! is shown as plain words; an invoice is shown to be paid only if it asks
//! for the price the exit's own terms name; and nothing it answers names a
//! file or a command here.

#[cfg(feature = "channels")]
pub mod change;
pub mod http;
#[path = "../../payd/src/identity.rs"]
pub mod identity;
pub mod kept;
#[cfg(feature = "channels")]
pub mod mint;
#[cfg(feature = "channels")]
pub mod payer;
pub mod show;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fips_exit_proto::{Term, bytes_shown, date};
use serde_json::{Value, json};

use http::{Answer, Exit, Failed, ask};
use kept::Kept;
use show::{plain, text};

/// The payment service's port, where an exit's config names no other.
pub const PORT: u16 = 5170;
/// Where `fips-exit-client` keeps its config, with the exit it goes through.
pub const CLIENT_CONFIG: &str = "/etc/fips-exit/client.conf";
/// The commands an exit may be left out of: those where nothing that could
/// be an npub follows it (`remove` names members by their npubs).
const EXIT_LEFT_OUT: [&str; 8] = ["terms", "buy", "order", "key", "package", "join", "leave", "report"];
/// The terms' format this program knows.
const TERMS: u64 = 1;
/// How long a question may take, and a token's purchase: the service takes
/// the token to its mint before it answers.
const QUESTION: Duration = Duration::from_secs(40);
const PURCHASE: Duration = Duration::from_secs(90);
/// How often an order is asked about while it waits: one with an invoice,
/// and one with an address, where things take minutes.
const PACE: Duration = Duration::from_secs(5);
const CHAIN_PACE: Duration = Duration::from_secs(30);
/// How often the same is sent again when it is not known what became of
/// it. The same token is the same purchase, and the same order asked for
/// again within a minute is the same order.
const TRIES: usize = 4;
/// An order is not waited for without end: not while the exit has not
/// answered this many times in a row, and not longer than this after the
/// order's own end, in seconds. The order stays, and `order` asks again.
const SILENT: u32 = 60;
const LATE: u64 = 3600;
/// The longest token an exit reads.
const TOKEN: usize = 24 * 1024;

/// How a run ended, as the shell is told.
pub const DONE: u8 = 0;
pub const FAILED: u8 = 1;
pub const USAGE: u8 = 2;
/// Not decided yet: an order that still waits, a token whose end is not
/// known. The same asked again says more.
pub const WAITING: u8 = 3;

const USAGE_TEXT: &str = "usage: fips-exit-pay <command> <exit's npub> ...

  terms   <exit>                     what the exit costs, and what this node has there
  buy     <exit> <package> <how>     buy a package, paid as <how> says:
              --token-file <file>      with a Cashu token of a mint the exit takes (- for standard input);
                                       one worth more comes back as change, where the exit gives it
                                       (built with channels)
              --invoice                with a Lightning invoice, which is shown to be paid
              --onchain                with bitcoin on the chain, to an address that is shown
            --add                      add it to the package whose key is kept (or given), not a new one
            --mint <url>               the mint to ask for the invoice or the address
            --no-wait                  do not wait for the payment: `order` says what became of it
            --relays \"<url> ...\"       where the exit's certificate of its token keys is read (as find's)
  order   <exit> [<order>] [--wait]  what became of an order (the last one made here, if none is named)
  key     <exit>                     the key of the package bought here, as it is kept
  key     <exit> --new [<order>]     ask the exit for a new key: the one before opens nothing any more
  package <exit>                     the package the key opens: what is left, until when, who is in it
  join    <exit>                     put this node into the package the key opens
  remove  <exit> <member>...         take members (npubs, or fips addresses) out of it
  leave   <exit>                     take this node out of the package it is in
  find    [--country CC] [--free | --paid] [--operator <npub>] [--relays \"<url> ...\"] [--no-lan]
          [--history <file>] [--json]
                                     exits that advertise themselves on Nostr, asked of the relays exits
                                     publish to (a relay on the mesh, and five public ones), or of those
                                     named (`default` among them stands for that list); and those that
                                     announce themselves on this network (mDNS), but with --no-lan. Each
                                     with what this node's own sessions through it say, from
                                     fips-exit-client's history (HISTORY in its config, or --history):
                                     worked for you first, avoid last; and the organization that runs
                                     it, where its own list names the exit too (--operator: only its)
  operator <npub> [--relays \"<url> ...\"] [--json]
                                     an organization's newest list of the exits it runs, on the relays
  operator <npub> --exits \"<npub> ...\" [--name <text>] [--about <text>] [--relays \"<url> ...\"]
                                     a new list of its exits, to be signed with the organization's key in
                                     any Nostr signer: dated after its newest on the relays
  operator --publish <file> [--relays \"<url> ...\"]
                                     check a signed list as clients will (- for standard input), and
                                     publish it to the relays
  report  <exit>                     what was bought there and kept, and what was reported
  report  <exit> <problem>           report a problem with the exit (unreachable, not-served, broken,
                                     advert-wrong), with a purchase's tokens: it goes out 2 to 26 hours
                                     later, by report --send. The exit is not asked
            --order <order>            that purchase's (an order, or a channel), not the newest's
            --day <date>               the day it was on (UTC; today by default)
            --sat <n>                  tokens worth this much (the largest power of ten in the price)
  report  <exit> --name <npub>       the event that puts that npub's name to the report, to be signed
  report  <exit> --publish-name <file>
                                     check the signed name (- for standard input): it goes with the report
  report  --send [--no-wait] [--relays \"<url> ...\"]
                                     send what is due, after a wait of up to an hour, to the public
                                     relays: a timer runs it every hour (fips-exit-pay-report.timer)

  <exit> left out: the exit fips-exit-client goes through (EXIT in /etc/fips-exit/client.conf), but for remove
";
#[cfg(feature = "channels")]
const USAGE_CHANNEL: &str = channel::USAGE;
#[cfg(not(feature = "channels"))]
const USAGE_CHANNEL: &str = "";
const USAGE_REST: &str = "
  --key-file <file>   the key to use, instead of the one kept (also: FIPS_EXIT_KEY in the environment)
  --package <id>      the kept key of this package, instead of the one last bought or used here
  --json              answer with the exit's JSON, a line for each answer
  --no-qr             draw no QR code
  --port <n>          the payment service's port (5170)
  --state <dir>       where orders and keys are kept (~/.local/state/fips-exit-pay)
  --connect <addr>    connect to this address and port, instead of resolving <npub>.fips

  --version           its version

It ends with 0 when it is done, 1 when it is refused or failed, 3 when it is not decided yet.
";

/// What the block explorers say of the block at a height: its header,
/// checked; none, where there is no such block; or why they say nothing.
pub type HeaderOf<'a> = dyn Fn(u32) -> Result<Option<[u8; 80]>, String> + Sync + 'a;

/// What a run has around it: where it writes, what it is given.
pub struct Around<'a> {
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
    /// Standard input: a token, where one is to be read from it.
    pub input: &'a mut dyn Read,
    pub env: &'a dyn Fn(&str) -> Option<String>,
    /// What a name and a port are on this node: [`resolve`].
    pub resolve: &'a dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>>,
    /// Whether what is written is seen by a person at a terminal.
    pub tty: bool,
    /// How long to wait between two looks, for a test; else as the kind of
    /// order has it.
    pub pace: Option<Duration>,
    /// `fips-exit-client`'s config: [`CLIENT_CONFIG`], but for a test.
    pub client_config: &'a str,
    /// The adverts exits announce on this network, listened for so long:
    /// [`lan`], but for a test.
    pub lan: &'a (dyn Fn(Duration) -> Result<Vec<serde_json::Value>, String> + Sync),
    /// What every relay gives when it is asked for the certificates of
    /// exits' token keys, in the place of the relays, for a test; None:
    /// the relays are asked.
    pub certificates: Option<&'a [serde_json::Value]>,
    /// What the block explorers say of the block at a height (its header,
    /// checked; none, where there is no such block; or why they say
    /// nothing), in their place, for a test; None: they are asked.
    pub headers: Option<&'a HeaderOf<'a>>,
}

/// The signed adverts exits announce on this network (mDNS), within
/// `wait`: [`find::lan_events`]. None in a build without `find`.
pub fn lan(wait: Duration) -> Result<Vec<serde_json::Value>, String> {
    #[cfg(feature = "find")]
    return find::lan_events(wait);
    #[cfg(not(feature = "find"))]
    {
        let _ = wait;
        Ok(Vec::new())
    }
}

/// The exit `fips-exit-client` goes through, as the client's config names
/// it (`EXIT=`, the last one): an npub or a fips address. `None` where
/// there is no config, or no exit in it.
pub fn clients_exit(path: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut exit = None;
    for line in text.lines().map(str::trim).filter(|line| !line.starts_with('#')) {
        if let Some((_, value)) = line.split_once('=').filter(|(key, _)| key.trim() == "EXIT") {
            let value = value.trim();
            let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
            // An empty one is none, and the one before it stands, as the
            // client reads it.
            if !value.is_empty() {
                exit = Some(value.to_ascii_lowercase());
            }
        }
    }
    exit
}

/// What `name` and `port` are, as anything on this node resolves a name:
/// on a node that runs fips, a name that ends in `.fips` is fips's to say.
pub fn resolve(name: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    (name, port).to_socket_addrs().map(Iterator::collect)
}

/// Why a run stops short.
#[derive(Debug, PartialEq)]
enum Stop {
    Usage(String),
    Failed(String),
    Waiting(String),
}

impl From<Failed> for Stop {
    fn from(failed: Failed) -> Stop {
        Stop::Failed(failed.said().to_string())
    }
}

/// The flags there are, and whether each takes a value.
const FLAGS: [(&str, bool); 33] = [
    ("--country", true),
    ("--operator", true),
    ("--exits", true),
    ("--name", true),
    ("--about", true),
    ("--publish", true),
    ("--history", true),
    ("--no-lan", false),
    ("--relays", true),
    ("--free", false),
    ("--paid", false),
    ("--port", true),
    ("--connect", true),
    ("--state", true),
    ("--key-file", true),
    ("--package", true),
    ("--token-file", true),
    ("--mint", true),
    ("--hours", true),
    ("--sat", true),
    ("--ahead", true),
    ("--json", false),
    ("--no-qr", false),
    ("--invoice", false),
    ("--onchain", false),
    ("--add", false),
    ("--no-wait", false),
    ("--wait", false),
    ("--new", false),
    ("--day", true),
    ("--order", true),
    ("--send", false),
    ("--publish-name", true),
];
/// The flags every command takes.
const EVERY: [&str; 5] = ["--port", "--connect", "--state", "--json", "--no-qr"];

/// What was asked on the command line.
#[derive(Debug, Default)]
struct Asked {
    words: Vec<String>,
    flags: HashMap<&'static str, String>,
}

impl Asked {
    fn of(args: &[String]) -> Result<Asked, Stop> {
        let mut asked = Asked::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            // A lone `-` is a word; so is everything after `--`.
            if arg == "--" {
                asked.words.extend(args.by_ref().cloned());
            } else if arg.starts_with("--") {
                let (name, takes) = *FLAGS
                    .iter()
                    .find(|(name, _)| name == arg)
                    .ok_or_else(|| Stop::Usage(format!("{}: no such option", plain(arg, 40))))?;
                let value = match takes {
                    true => args.next().ok_or_else(|| Stop::Usage(format!("{name} needs a value")))?.clone(),
                    false => String::new(),
                };
                if asked.flags.insert(name, value).is_some() {
                    return Err(Stop::Usage(format!("{name} is said twice")));
                }
            } else {
                asked.words.push(arg.clone());
            }
        }
        Ok(asked)
    }

    fn has(&self, flag: &str) -> bool {
        self.flags.contains_key(flag)
    }

    fn value(&self, flag: &str) -> Option<&str> {
        self.flags.get(flag).map(String::as_str)
    }

    /// The command takes `flags` and those every command takes, and
    /// between `least` and `most` words after the exit.
    fn takes(&self, flags: &[&str], least: usize, most: usize) -> Result<(), Stop> {
        if let Some(odd) = self.flags.keys().find(|flag| !flags.contains(flag) && !EVERY.contains(flag)) {
            return Err(Stop::Usage(format!("{} takes no {odd}", self.words[0])));
        }
        match self.words.len().saturating_sub(2) {
            n if n < least => Err(Stop::Usage(format!("{} needs more than that", self.words[0]))),
            n if n > most => {
                Err(Stop::Usage(format!("{} takes no {}", self.words[0], plain(&self.words[2 + most], 40))))
            }
            _ => Ok(()),
        }
    }

    /// Is this asked as its command is to be asked? Said before anything
    /// is looked up or anyone is asked.
    fn rightly(&self) -> Result<(), Stop> {
        let usage = |why: &str| Err(Stop::Usage(why.to_string()));
        let keyed = ["--key-file", "--package"];
        match self.words[0].as_str() {
            "terms" | "leave" => self.takes(&[], 0, 0)?,
            "buy" => {
                let flags = [
                    "--token-file",
                    "--invoice",
                    "--onchain",
                    "--add",
                    "--mint",
                    "--no-wait",
                    "--key-file",
                    "--package",
                    "--relays",
                ];
                self.takes(&flags, 1, 1)?;
                let ways = ["--token-file", "--invoice", "--onchain"].into_iter().filter(|way| self.has(way)).count();
                if ways != 1 {
                    return usage("buy: paid how? One of --token-file <file>, --invoice, --onchain");
                }
                if self.has("--token-file") && (self.has("--mint") || self.has("--no-wait")) {
                    return usage("buy: --mint and --no-wait are for an invoice or an address: a token names its mint");
                }
                if keyed.iter().any(|flag| self.has(flag)) && !self.has("--add") {
                    return usage("buy: a key is for adding to its package: say --add as well");
                }
            }
            "order" => self.takes(&["--wait"], 0, 1)?,
            "key" => {
                self.takes(&["--new", "--package"], 0, 1)?;
                if self.words.len() > 2 && !self.has("--new") {
                    return usage("key: an order is named with --new, for a new key of what it bought");
                }
                if self.has("--new") && self.has("--package") {
                    return usage("key: a new key is asked for by an order, not by a package");
                }
            }
            "package" | "join" => self.takes(&keyed, 0, 0)?,
            "remove" => {
                self.takes(&keyed, 1, 32)?;
                if let Some(odd) = self.words[2..].iter().find(|member| identity::client(member).is_none()) {
                    return Err(Stop::Usage(format!("{} is neither an npub nor a fips address", plain(odd, 80))));
                }
            }
            #[cfg(feature = "find")]
            "find" => {
                let flags = [
                    "--country",
                    "--free",
                    "--paid",
                    "--operator",
                    "--relays",
                    "--no-lan",
                    "--history",
                    "--state",
                    "--json",
                ];
                if let Some(odd) = self.flags.keys().find(|flag| !flags.contains(flag)) {
                    return Err(Stop::Usage(format!("find takes no {odd}")));
                }
                if self.words.len() > 1 {
                    return usage("find takes no exit: it finds them");
                }
                if self.has("--free") && self.has("--paid") {
                    return usage("--free or --paid: one or the other");
                }
                if self.value("--country").is_some_and(|code| !find::country_ok(code)) {
                    return usage("--country: a country's two letters, as ISO 3166-1 has them (DE, IE, ...)");
                }
                if self.value("--operator").is_some_and(|npub| identity::npub_key(npub).is_none()) {
                    return usage("--operator: the npub of the organization that runs the exits");
                }
            }
            #[cfg(feature = "find")]
            "operator" => {
                let flags = ["--exits", "--name", "--about", "--publish", "--relays", "--json"];
                if let Some(odd) = self.flags.keys().find(|flag| !flags.contains(flag)) {
                    return Err(Stop::Usage(format!("operator takes no {odd}")));
                }
                let making = ["--exits", "--name", "--about"].iter().any(|flag| self.has(flag));
                if self.has("--publish") {
                    if self.words.len() > 1 {
                        return usage("operator --publish takes no npub: the signed list names its organization");
                    }
                    if making {
                        return usage("--publish sends a list signed already: --exits, --name and --about make one");
                    }
                    if self.has("--json") {
                        return usage("operator --publish takes no --json");
                    }
                } else {
                    match self.words.get(1) {
                        None => return usage("operator: whose? The organization's npub is missing"),
                        Some(npub) if identity::npub_key(npub).is_none() => {
                            return Err(Stop::Usage(format!("{} is no npub", plain(npub, 80))));
                        }
                        Some(_) => {}
                    }
                    if self.words.len() > 2 {
                        return usage("operator takes one npub, the organization's: its exits go with --exits");
                    }
                    if making && !self.has("--exits") {
                        return usage("--name and --about go with --exits, into a new list");
                    }
                    if making && self.has("--json") {
                        return usage("operator --exits prints the list as JSON already: no --json");
                    }
                    operators::list_asked(self).map_err(Stop::Usage)?;
                }
            }
            #[cfg(not(feature = "find"))]
            "operator" => {
                return usage("operator: this fips-exit-pay is built without find (--no-default-features)");
            }
            #[cfg(not(feature = "find"))]
            "find" => {
                return usage(
                    "find: this fips-exit-pay is built without it (--no-default-features): name an exit by its npub",
                );
            }
            #[cfg(feature = "find")]
            "report" => self.report_rightly()?,
            #[cfg(not(feature = "find"))]
            "report" => {
                return usage(
                    "report: this fips-exit-pay is built without find (--no-default-features): it sends no reports",
                );
            }
            #[cfg(feature = "channels")]
            "channel" => self.channel_rightly()?,
            #[cfg(not(feature = "channels"))]
            "channel" => {
                return usage(
                    "channel: this fips-exit-pay pays by no channel. It is built without them: ./install.sh client \
                     channels",
                );
            }
            other => return Err(Stop::Usage(format!("{}: no such command", plain(other, 40)))),
        }
        if self.has("--key-file") && self.has("--package") {
            return usage("--key-file and --package: one or the other");
        }
        if self.value("--package").is_some_and(|id| !show::is_package_id(id)) {
            return usage("--package: a package's name, p and 16 hex digits");
        }
        // An order that is named is named as the service names one.
        let order = match self.words[0].as_str() {
            "order" | "key" => self.words.get(2),
            _ => None,
        };
        match order {
            Some(id) if !show::is_order_id(id) => Err(Stop::Usage(format!("{} is no order's name", plain(id, 40)))),
            _ => Ok(()),
        }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

macro_rules! say {
    ($around:expr, $($arg:tt)*) => {{ let _ = writeln!($around.out, $($arg)*); }};
}
macro_rules! note {
    ($around:expr, $($arg:tt)*) => {{ let _ = writeln!($around.err, $($arg)*); }};
}

// Below the two macros, which they write with.
#[cfg(feature = "channels")]
mod channel;
#[cfg(feature = "headers")]
pub mod explorer;
#[cfg(feature = "find")]
pub mod find;
#[cfg(feature = "find")]
pub mod operators;
#[cfg(feature = "find")]
mod report;
#[cfg(feature = "find")]
pub mod seen;
#[cfg(feature = "find")]
pub mod tokens;

/// Run what `args` ask for (without the program's own name). How it ended.
pub fn run(args: &[String], around: &mut Around) -> u8 {
    // Its own version: the payment service's crates keep theirs.
    if matches!(args, [only] if only == "--version" || only == "-V") {
        say!(around, "fips-exit-pay {}", env!("CARGO_PKG_VERSION"));
        return DONE;
    }
    if args.is_empty() || args.iter().any(|arg| arg == "--help" || arg == "-h") {
        let _ = around.out.write_all(format!("{USAGE_TEXT}{USAGE_CHANNEL}{USAGE_REST}").as_bytes());
        return if args.is_empty() { USAGE } else { DONE };
    }
    match command(args, around) {
        Ok(ended) => ended,
        Err(Stop::Usage(why)) => {
            note!(around, "fips-exit-pay: {why}\n\n{USAGE_TEXT}{USAGE_CHANNEL}{USAGE_REST}");
            USAGE
        }
        Err(Stop::Failed(why)) => {
            note!(around, "fips-exit-pay: {why}");
            FAILED
        }
        Err(Stop::Waiting(why)) => {
            note!(around, "fips-exit-pay: {why}");
            WAITING
        }
    }
}

fn command(args: &[String], around: &mut Around) -> Result<u8, Stop> {
    let mut asked = Asked::of(args)?;
    let name = asked.words.first().cloned().unwrap_or_default();
    // Asked wrongly, it is said so before any name is looked up.
    if asked.words.is_empty() {
        return Err(Stop::Usage("which command?".into()));
    }
    #[cfg(feature = "find")]
    if name == "find" {
        asked.rightly()?;
        return find::find(&asked, around);
    }
    #[cfg(feature = "find")]
    if name == "operator" {
        asked.rightly()?;
        return operators::operator(&asked, around);
    }
    // At every exit, and to none of them.
    #[cfg(feature = "find")]
    if name == "report" && asked.has("--send") {
        asked.rightly()?;
        return report::send(&asked, around);
    }
    // Left out, the exit is the one fips-exit-client goes through. A word
    // that begins as an npub does is one, mistyped or not: it is said so.
    let named = asked
        .words
        .get(1)
        .is_some_and(|word| word.to_ascii_lowercase().starts_with("npub1") || identity::client(word).is_some());
    if !named && EXIT_LEFT_OUT.contains(&name.as_str()) {
        match clients_exit(around.client_config) {
            Some(exit) if identity::npub_key(&exit).is_some() => asked.words.insert(1, exit),
            Some(exit) => {
                return Err(Stop::Usage(format!(
                    "{name} of which exit? fips-exit-client names its exit by its address ({}) in {}: name the \
                     exit's npub here, or choose it by its npub (sudo fips-exit-client use <npub>)",
                    plain(&exit, 60),
                    around.client_config
                )));
            }
            None => {}
        }
    }
    let npub = asked.words.get(1).cloned();
    asked.rightly()?;
    let npub = npub.ok_or_else(|| Stop::Usage(format!("{name} of which exit? Its npub is missing")))?;
    // A report is made here, and the exit is never asked.
    #[cfg(feature = "find")]
    if name == "report" {
        return report::report(&npub.trim().to_ascii_lowercase(), &asked, around);
    }
    let exit = reach(&npub, &asked, around)?;
    let kept = Kept::at(asked.value("--state"), around.env);
    let run = Run {
        exit,
        asked,
        kept,
        #[cfg(all(feature = "find", feature = "channels"))]
        relays_again: Default::default(),
    };
    match name.as_str() {
        "terms" => run.terms(around),
        "buy" => run.buy(around),
        "order" => run.order(around),
        "key" => run.key(around),
        "package" => run.with_key(around, "/v1/package", json!({})),
        "join" => run.join(around),
        "remove" => run.remove(around),
        #[cfg(feature = "channels")]
        "channel" => run.channel(around),
        _ => run.leave(around),
    }
}

/// Where the exit `npub` is: the address that follows from its key, which
/// the name `<npub>.fips` resolves to on a node that runs fips.
fn reach(npub: &str, asked: &Asked, around: &mut Around) -> Result<Exit, Stop> {
    let npub = npub.trim().to_ascii_lowercase();
    let key = identity::npub_key(&npub).ok_or_else(|| Stop::Usage(format!("{} is no npub", plain(&npub, 80))))?;
    let its = identity::key_address(&key);
    let named = match asked.value("--connect") {
        Some(named) => Some(
            named
                .parse::<SocketAddr>()
                .map_err(|_| Stop::Usage("--connect: an address and a port, as in [fd00::1]:5170".into()))?,
        ),
        None => None,
    };
    // The service answers to its name with its own port and to no other:
    // the port that was named; or the one connected to; or the usual one.
    let port = match asked.value("--port") {
        Some(port) => {
            port.parse::<u16>().ok().filter(|port| *port != 0).ok_or_else(|| Stop::Usage("--port: a port".into()))?
        }
        None => named.map_or(PORT, |at| at.port()),
    };
    let at = match named {
        Some(at) => {
            // Named by hand: nothing but the user says who answers there.
            if at.ip() != std::net::IpAddr::V6(its) {
                note!(
                    around,
                    "fips-exit-pay: {} is not the address of that npub ({its}): who answers there is not checked",
                    at.ip()
                );
            }
            at
        }
        None => {
            let name = format!("{npub}.fips");
            let found = (around.resolve)(&name, port).map_err(|e| {
                Stop::Failed(format!(
                    "{name} is not known on this node: is fips running here, and asked for names that end in .fips? ({e})"
                ))
            })?;
            // The mesh carries a connection to that address to the holder of
            // that key and to nobody else: anything else the name is said to
            // be is not the exit.
            *found.iter().find(|at| at.ip() == std::net::IpAddr::V6(its)).ok_or_else(|| {
                Stop::Failed(format!(
                    "{name} is said to be at {}, which is not the address of that npub ({its}): not asked",
                    found.first().map_or("no address".to_string(), |at| at.ip().to_string())
                ))
            })?
        }
    };
    Ok(Exit { host: format!("{npub}.fips:{port}"), npub, at })
}

/// What a purchase asks of tokens (docs/reputation.md, *At purchase*).
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(not(feature = "find"), allow(dead_code))]
enum Plan {
    /// Blinded messages, kept under this report key before they are sent.
    Asking(String),
    /// A token sent before: what was kept of it then, under this report
    /// key (none for a purchase without tokens), waiting or not.
    Again(String),
    /// None, and why: kept so once the purchase is made. Whether it is the
    /// exit's doing, and so says *gave no tokens* of it, or may be this
    /// node's: its clock, or relays its network does not reach.
    Without(String, bool),
    /// None, and nothing kept: a build that reads no relays, or one that
    /// could not keep what unblinds them.
    Unasked,
}

/// Why tokens are not asked for: in a few words, whether that is the
/// exit's doing (and so says *gave no tokens* of it) or may be this
/// node's, and what more there is to say of it.
#[cfg(feature = "find")]
struct Without {
    why: &'static str,
    by_exit: bool,
    said: String,
}

/// Where a purchase this run waited for is paid and its tokens are not
/// signed yet, the order is asked about again this many times.
#[cfg(feature = "find")]
const TOKEN_LOOKS: usize = 3;

/// One run: an exit, what was asked, and what is kept.
struct Run {
    exit: Exit,
    asked: Asked,
    kept: Kept,
    /// When the relays may be read again for a channel's certificate.
    #[cfg(all(feature = "find", feature = "channels"))]
    relays_again: std::cell::Cell<u64>,
}

/// What the service said when it refused: its words, and its word for a
/// program.
fn refusal(answer: &Answer) -> String {
    let (said, code) = (text(&answer.body, "error", 400), text(&answer.body, "code", 40));
    match (said.is_empty(), code.is_empty()) {
        (true, true) => format!("the exit refused, with {}", answer.status),
        (true, false) => format!("the exit refused: {code}"),
        (false, true) => said,
        (false, false) => format!("{said} ({code})"),
    }
}

/// A price in millisatoshi, in sat, for a person.
fn sat_of(msat: u64) -> String {
    match msat % 1000 {
        0 => format!("{} sat", msat / 1000),
        part => format!("{}.{part:03} sat", msat / 1000),
    }
}

/// A package on offer, as a person reads it.
fn offer_shown(offer: &Value) -> String {
    format!("{} ({}, {})", text(offer, "id", 64), bytes_shown(offer["bytes"].as_u64().unwrap_or(0)), term_shown(offer))
}

/// The term of a package on offer, or of an order: its `seconds`, where it
/// says them, else its `days`.
fn term_shown(of: &Value) -> String {
    let number = |key: &str| of[key].as_u64().map(|n| u32::try_from(n).unwrap_or(u32::MAX));
    match number("seconds") {
        Some(seconds) => Term::Seconds(seconds).to_string(),
        None => Term::Days(number("days").unwrap_or(0)).to_string(),
    }
}

/// The packages an exit's terms offer: those whose term is in days, and
/// those whose term is in seconds (`packages_seconds`), in that order.
fn offers_in(terms: &Value) -> Vec<Value> {
    let list = |key: &str| terms[key].as_array().cloned().unwrap_or_default();
    [list("packages"), list("packages_seconds")].concat()
}

/// The ways of paying, as a person names them.
fn way_shown(word: &str) -> String {
    match word {
        "cashu" => "a Cashu token (--token-file)".into(),
        "bolt11" => "a Lightning invoice (--invoice)".into(),
        "onchain" => "bitcoin on the chain (--onchain)".into(),
        #[cfg(feature = "channels")]
        "channel" => "a payment channel (channel open)".into(),
        #[cfg(not(feature = "channels"))]
        "channel" => "a payment channel (which this build does not pay by)".into(),
        other => plain(other, 20),
    }
}

/// The price of the package `id` in an exit's terms, in sat.
fn price_in(terms: &Value, id: &str) -> Option<u64> {
    let offers = offers_in(terms);
    offers.iter().find(|offer| offer["id"].as_str() == Some(id))?["sat"].as_u64().filter(|sat| *sat > 0)
}

impl Run {
    fn json(&self) -> bool {
        self.asked.has("--json")
    }

    fn pace(&self, around: &Around, usual: Duration) -> Duration {
        around.pace.unwrap_or(usual)
    }

    /// The answer as it is, for a program: on one line, in plain ASCII.
    fn line(&self, around: &mut Around, body: &Value) {
        say!(around, "{}", show::ascii(body));
    }

    /// The exit's terms, as the exit itself says them to this node.
    fn terms_of(&self) -> Result<Value, Stop> {
        let answer = ask(&self.exit, "GET", "/v1/terms", None, QUESTION)?;
        if answer.status != 200 {
            return Err(Stop::Failed(refusal(&answer)));
        }
        let terms = answer.body;
        if terms["version"].as_u64() != Some(TERMS) {
            return Err(Stop::Failed(
                "the exit's terms are of a kind this program does not know: nothing is bought".into(),
            ));
        }
        if terms["exit"]["npub"].as_str() != Some(self.exit.npub.as_str()) {
            return Err(Stop::Failed(format!(
                "who answers there says it is {}, not the exit that was asked for",
                text(&terms["exit"], "npub", 80)
            )));
        }
        Ok(terms)
    }

    fn terms(&self, around: &mut Around) -> Result<u8, Stop> {
        let terms = self.terms_of()?;
        if self.json() {
            self.line(around, &terms);
            return Ok(DONE);
        }
        let exit = &terms["exit"];
        let (name, about, country) = (text(exit, "name", 80), text(exit, "about", 300), text(exit, "country", 2));
        let named = if name.is_empty() { "an exit".to_string() } else { name };
        match country.is_empty() {
            true => say!(around, "{named}"),
            false => say!(around, "{named}, said to be in {country}"),
        }
        if !about.is_empty() {
            say!(around, "  {about}");
        }
        say!(around, "  {}", self.exit.npub);
        say!(around, "price: {} for a GB", sat_of(terms["price_msat_per_gb"].as_u64().unwrap_or(0)));
        let offers = offers_in(&terms);
        if offers.is_empty() {
            say!(around, "packages: none");
        } else {
            say!(around, "packages:");
            for offer in offers.iter().take(16) {
                say!(
                    around,
                    "  {:<20} {:>10} {:>10} {:>12}",
                    text(offer, "id", 64),
                    bytes_shown(offer["bytes"].as_u64().unwrap_or(0)),
                    term_shown(offer),
                    format!("{} sat", offer["sat"].as_u64().unwrap_or(0))
                );
            }
        }
        let ways: Vec<String> =
            terms["methods"].as_array().into_iter().flatten().filter_map(Value::as_str).map(way_shown).collect();
        match ways.is_empty() {
            true if terms["paused"] == true => say!(
                around,
                "paid with: nothing just now (the exit is paused: a package it holds ends later by the pause)"
            ),
            true => say!(around, "paid with: nothing just now (the exit sells nothing, or its mint is away)"),
            false => say!(around, "paid with: {}", ways.join("; ")),
        }
        for mint in terms["mints"].as_array().into_iter().flatten().filter_map(Value::as_str).take(8) {
            say!(around, "  tokens of {}", plain(mint, 200));
        }
        let you = &terms["you"];
        match you["package"].as_object() {
            None => say!(around, "this node ({}): in no package here", text(you, "address", 45)),
            Some(_) => {
                let package = &you["package"];
                say!(around, "this node ({}): in package {}", text(you, "address", 45), text(package, "id", 20));
                say!(around, "  {}", standing_shown(package));
                let shared = package["members"].as_u64().unwrap_or(1);
                if shared > 1 {
                    say!(around, "  shared by {shared}");
                }
                if package["ipv4"].as_bool() == Some(false) {
                    say!(
                        around,
                        "  carried over IPv6 only: another client of this exit has this node's inner IPv4 address"
                    );
                }
            }
        }
        Ok(DONE)
    }

    /// The key to use, and whether it was given for this run: the one in
    /// the file that was named, the one in the environment, the one kept
    /// for the package that was named, or the one of the package last
    /// bought or used here.
    fn key_to_use(&self, around: &Around) -> Result<(String, bool), Stop> {
        if let Some(package) = self.asked.value("--package") {
            let key = self.kept.key_of(&self.exit.npub, package);
            return key
                .map(|key| (key, false))
                .ok_or_else(|| Stop::Failed(format!("no key is kept for package {package}")));
        }
        let given = match self.asked.value("--key-file") {
            Some(file) => {
                let said =
                    std::fs::read_to_string(file).map_err(|e| Stop::Failed(format!("{}: {e}", plain(file, 200))))?;
                Some(said.lines().next().unwrap_or_default().trim().to_string())
            }
            None => (around.env)("FIPS_EXIT_KEY").map(|key| key.trim().to_string()),
        };
        match given {
            Some(key) if show::is_key(&key) => Ok((key.to_ascii_lowercase(), true)),
            Some(_) => Err(Stop::Failed("what was given as the key is no key: 64 hex digits".into())),
            None => self.kept.key(&self.exit.npub).map(|(_, key)| (key, false)).ok_or_else(|| {
                Stop::Failed(
                    "no key is kept for this exit: name a file that holds one with --key-file, or buy a package".into(),
                )
            }),
        }
    }

    /// Keep `key` as the key of `package`, which is the one used here from
    /// now on. Said beside what is written: where it is kept, or that it is
    /// not; and which package was used here before, whose key stays.
    fn kept_key(&self, around: &mut Around, package: &str, key: &str) {
        match self.kept.keep_key(&self.exit.npub, package, key) {
            Ok((file, before)) => {
                if !self.json() {
                    say!(around, "  kept in {}", file.display());
                }
                if let Some(before) = before {
                    note!(
                        around,
                        "fips-exit-pay: package {package} is the one used here from now on. The key of {before} is kept \
                         still: --package {before}"
                    );
                }
            }
            Err(why) => note!(around, "fips-exit-pay: THE KEY IS NOT KEPT, write it down: {why}"),
        }
    }

    /// A key that was just had, for a person: said, since whoever bought
    /// has it, and kept.
    fn key_shown(&self, around: &mut Around, package: &str, key: &str) {
        if !self.json() {
            say!(around, "its key: {key}");
            say!(around, "  whoever has the key sees who is in the package, takes members out of it, and adds to it");
        }
        self.kept_key(around, package, key);
    }

    fn buy(&self, around: &mut Around) -> Result<u8, Stop> {
        let word = match () {
            () if self.asked.has("--token-file") => "cashu",
            () if self.asked.has("--invoice") => "bolt11",
            () => "onchain",
        };
        // The token, before anything is asked of anyone.
        let token = match self.asked.value("--token-file") {
            Some(file) => Some(token_from(file, around)?),
            None => None,
        };
        let key = if self.asked.has("--add") { Some(self.key_to_use(around)?.0) } else { None };
        // What the exit itself says it sells, and for how much.
        let terms = self.terms_of()?;
        let offers = offers_in(&terms);
        let wanted = &self.asked.words[2];
        let offer = offers.iter().find(|offer| offer["id"].as_str() == Some(wanted)).ok_or_else(|| {
            let there: Vec<String> = offers.iter().take(16).map(|offer| text(offer, "id", 64)).collect();
            Stop::Failed(format!("the exit sells no package {}: it sells {}", plain(wanted, 64), there.join(", ")))
        })?;
        let price = price_in(&terms, wanted).ok_or_else(|| Stop::Failed("the exit names no price".into()))?;
        let takes: Vec<&str> = terms["methods"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if !takes.contains(&word) {
            let instead: Vec<String> = takes.iter().map(|word| way_shown(word)).collect();
            return Err(Stop::Failed(match instead.is_empty() {
                true => "the exit sells nothing just now".into(),
                false => {
                    format!("the exit does not take {} just now: it takes {}", way_shown(word), instead.join("; "))
                }
            }));
        }
        let mut order = json!({ "package": wanted, "method": word });
        if let Some(key) = &key {
            order["key"] = json!(key);
        }
        if let Some(mint) = self.asked.value("--mint") {
            order["mint"] = json!(mint);
        }
        if !self.json() {
            say!(around, "{} for {price} sat, at {}", offer_shown(offer), self.exit.npub);
        }
        // Change for what the token is worth beyond the price, where the
        // exit gives it: kept before it is asked for.
        // What was asked with the same token before is asked again, whatever
        // the terms say now: the exit gives it again.
        #[cfg(feature = "channels")]
        if let Some(token) = token.as_deref().filter(|token| {
            terms["change"].as_bool() == Some(true)
                || self.kept.change_of(&self.exit.npub, &change::token_id(token)).is_some()
        }) && let Some(asked) = self.change_asked(around, token, price)?
        {
            order["change"] = asked;
        }
        let plan = self.plan(around, &terms, price, token.as_deref(), &mut order)?;
        match token {
            Some(token) => {
                order["token"] = json!(token);
                self.buy_with_token(around, &order, &plan, price)
            }
            None => self.buy_by_order(around, &order, price, &plan),
        }
    }

    /// The change to ask for with `token`, at `price`, as the order carries
    /// it: kept first, and the same as was asked with the same token
    /// before. None where none is due or can be had, said where it could
    /// have been; a stop where the token is too large to be taken at all.
    #[cfg(feature = "channels")]
    fn change_asked(&self, around: &mut Around, token: &str, price: u64) -> Result<Option<Value>, Stop> {
        let npub = &self.exit.npub;
        let again = self.kept.change_of(npub, &change::token_id(token));
        let without = |around: &mut Around, why: &str| {
            note!(around, "fips-exit-pay: no change is asked for: {why}");
            Ok(None)
        };
        let asked = match &again {
            // Sent before: what was asked then, whatever is passed on now.
            Some(kept) => change::again(token, kept),
            None => {
                let mint = match change::mint_of(token) {
                    Ok(mint) => mint,
                    Err(why) => return without(around, &why),
                };
                let all = match ask(&self.exit, "GET", "/v1/mints/keys", None, QUESTION) {
                    Ok(answer) if answer.status == 200 => answer.body,
                    Ok(answer) => return without(around, &refusal(&answer)),
                    Err(failed) => return without(around, failed.said()),
                };
                match change::relayed(&all, &mint) {
                    Ok(keyset) => change::asking(token, &keyset, price, now()),
                    Err(why) => return without(around, &why),
                }
            }
        };
        let asked = match asked {
            Ok(asked) => asked,
            Err(change::Not::TooMuch(why)) => return Err(Stop::Failed(format!("{why}. The token is untouched"))),
            Err(change::Not::Without(why)) if why.contains("no change is due") => return Ok(None),
            Err(change::Not::Without(why)) => return without(around, &why),
        };
        // Another run may have kept one for the same token meanwhile: that is
        // the one asked for.
        let asked = match self.kept.adopt_change(npub, &asked.kept) {
            Ok(kept) if kept == asked.kept => asked,
            Ok(kept) => match change::again(token, &kept) {
                Ok(asked) => asked,
                Err(change::Not::Without(why) | change::Not::TooMuch(why)) => return without(around, &why),
            },
            Err(why) => return without(around, &format!("what unblinds it cannot be kept ({why})")),
        };
        if !self.json() && again.is_none() {
            say!(around, "{} sat of the token are to come back as change", asked.sat);
        }
        Ok(Some(asked.change))
    }

    /// Keep that the change `order` asks for may have been swapped for
    /// (`touched`), or let it go where it was turned away untouched.
    fn change_marked(&self, order: &Value, touched: bool) {
        #[cfg(feature = "channels")]
        if order.get("change").is_some() {
            let (npub, id) = (&self.exit.npub, change::token_id(order["token"].as_str().unwrap_or_default()));
            let _ = match touched {
                true => self.kept.change_touched(npub, &id),
                false => self.kept.forget_change(npub, &id),
            };
        }
        #[cfg(not(feature = "channels"))]
        let _ = (order, touched);
    }

    /// The change that came with `bought`, for the order that asked for it
    /// with `token`: unblinded, and written as a token to a file of its
    /// own, for a wallet.
    #[cfg(feature = "channels")]
    fn change_came(&self, around: &mut Around, token: &str, bought: &Value) {
        let npub = &self.exit.npub;
        let id = change::token_id(token);
        let Some(kept) = self.kept.change_of(npub, &id) else {
            return note!(around, "fips-exit-pay: change came back, and what unblinds it is not kept");
        };
        let Some(given) = bought.get("change").filter(|given| given.is_object()) else {
            let why = match bought["again"].as_bool() {
                Some(true) => "this token bought it before, without change",
                _ => "the exit's answer carries none",
            };
            return note!(around, "fips-exit-pay: no change came back: {why}");
        };
        let made = change::unblind(&kept, given).and_then(|proofs| change::token_of(&kept, proofs));
        let home = match made {
            Ok(home) => home,
            Err(why) => {
                return note!(
                    around,
                    "fips-exit-pay: the change cannot be taken: {why}. Report it: the exit swapped the token"
                );
            }
        };
        let file = self.kept.keep_token(npub, &format!("change-{id}"), &home);
        let sat = kept["sat"].as_u64().unwrap_or_default();
        let written = file.as_ref().ok().map(|file| file.display().to_string());
        let _ = self.kept.change_home(npub, &id, &kept["seed"], &home, written);
        if self.json() {
            let file = file.as_ref().ok().map(|file| file.display().to_string());
            return self.line(around, &json!({ "change": { "sat": sat, "token_file": file } }));
        }
        let mint = plain(kept["mint"].as_str().unwrap_or_default(), 200);
        match file {
            Ok(file) => {
                say!(around, "{sat} sat came back as change, a token of {mint}:");
                say!(around, "  {}", file.display());
                say!(around, "  any Cashu wallet takes it; it asks the mint whether it is good");
            }
            Err(why) => {
                say!(around, "{sat} sat came back as change, a token of {mint}, which is kept ({why}):");
                say!(around, "  {home}");
            }
        }
    }

    /// What this purchase asks of tokens (docs/reputation.md, *At
    /// purchase*), with the order it is to send as `order`: where the exit's
    /// terms name the key set of its certificate on the relays, blinded
    /// messages for its price, kept before they are sent. A token sent
    /// before sends what it sent then, or none where that was answered.
    #[cfg(feature = "find")]
    fn plan(
        &self,
        around: &mut Around,
        terms: &Value,
        price: u64,
        token: Option<&str>,
        order: &mut Value,
    ) -> Result<Plan, Stop> {
        let relays = find::relays_asked(&self.asked)?;
        let now = now();
        if let Some(id) = token.map(tokens::token_id)
            && let Some(kept) = self.kept.reports(&self.exit.npub).into_iter().find(|kept| kept["token"] == id)
        {
            if let Some(sent) = tokens::asked_again(&kept) {
                order["tokens"] = sent;
            }
            return Ok(Plan::Again(kept["report"].as_str().unwrap_or_default().to_string()));
        }
        let exit = self.exit_key();
        let entry = match self.certified(around, terms, &relays) {
            Ok(found) => tokens::asking(price, &exit, &found, now),
            Err(without) => {
                note!(
                    around,
                    "fips-exit-pay: {}{}: it is bought without tokens, and a problem with it cannot be reported",
                    without.why,
                    without.said
                );
                return Ok(Plan::Without(without.why.into(), without.by_exit));
            }
        };
        let Some((mut entry, sent)) = entry else {
            return Ok(self.without(around, "its price is given no tokens", true));
        };
        let report = entry["report"].as_str().unwrap_or_default().to_string();
        if let Some(id) = token.map(tokens::token_id) {
            entry["token"] = json!(id);
        }
        // What unblinds the signatures is kept before they are asked for,
        // or they are not asked for.
        match self.kept.change_reports(&self.exit.npub, now, |reports| reports.push(entry)) {
            Ok(()) => {
                order["tokens"] = sent;
                Ok(Plan::Asking(report))
            }
            Err(why) => {
                note!(around, "fips-exit-pay: no tokens are asked for: what unblinds them cannot be kept ({why})");
                Ok(Plan::Unasked)
            }
        }
    }

    /// The exit's certificate of the key set its `terms` name, from
    /// `relays` (docs/reputation.md, *At purchase*); or why tokens are not
    /// to be asked for.
    #[cfg(feature = "find")]
    fn certified(&self, around: &mut Around, terms: &Value, relays: &[find::Relay]) -> Result<tokens::Found, Without> {
        let now = now();
        let named = tokens::named(terms);
        if let Some((period, _)) = &named
            && !tokens::current(*period, now)
        {
            let why = "the exit's terms name token keys of another period (or this node's clock is wrong)";
            return Err(Without { why, by_exit: false, said: String::new() });
        }
        let period = named.as_ref().map_or_else(|| fips_exit_proto::tokens::period_of(now), |(period, _)| *period);
        if !self.json() {
            say!(around, "reading the exit's token keys on the relays ...");
        }
        let (asking, mut failed) = find::reachable(relays, around);
        let (events, more, answered) = tokens::certificates(&asking, period, around.certificates);
        failed.extend(more.into_iter().map(|why| (String::new(), why)));
        let by_exit = |why| Err(Without { why, by_exit: true, said: String::new() });
        match tokens::among(&events, &self.exit_key(), period, named.as_ref().map(|(_, keys)| keys.as_str())) {
            tokens::Certified::Same(found) => Ok(found),
            tokens::Certified::Other => by_exit("the exit's token keys are not those on the relays"),
            tokens::Certified::Nothing if named.is_none() => by_exit("the exit gives no tokens"),
            tokens::Certified::Nothing => {
                let said = match failed.first() {
                    Some((url, first)) => {
                        let url = if url.is_empty() { String::new() } else { format!("{}: ", plain(url, 80)) };
                        format!(
                            " ({} of {} relays gave nothing; {url}{})",
                            failed.len(),
                            relays.len(),
                            plain(first, 120)
                        )
                    }
                    None => String::new(),
                };
                // The exit's doing only where a relay answered: else this
                // node's network may reach none.
                let why = "no relay has the exit's certificate of its token keys";
                Err(Without { why, by_exit: answered > 0, said })
            }
        }
    }

    #[cfg(not(feature = "find"))]
    fn plan(&self, _: &mut Around, _: &Value, _: u64, _: Option<&str>, _: &mut Value) -> Result<Plan, Stop> {
        Ok(Plan::Unasked)
    }

    /// A purchase that is made without tokens, `why`: said, and kept so
    /// once it is made.
    #[cfg(feature = "find")]
    fn without(&self, around: &mut Around, why: &str, by_exit: bool) -> Plan {
        note!(around, "fips-exit-pay: {why}: it is bought without tokens, and a problem with it cannot be reported");
        Plan::Without(why.into(), by_exit)
    }

    /// The exit's key, which [`reach`] read from its npub.
    #[cfg(feature = "find")]
    fn exit_key(&self) -> [u8; 32] {
        identity::npub_key(&self.exit.npub).unwrap_or_default()
    }

    /// What was kept for a purchase under the report key `report`, dropped:
    /// the purchase was not made.
    fn forget_report(&self, report: &str) {
        if !report.is_empty() {
            self.forget(|kept| kept["report"] == report);
        }
    }

    /// What was kept for purchases at this exit that `which` picks,
    /// dropped; nothing written where it picks none.
    fn forget(&self, which: impl Fn(&Value) -> bool) {
        if self.kept.reports(&self.exit.npub).iter().any(&which) {
            let _ = self.kept.change_reports(&self.exit.npub, now(), |reports| reports.retain(|kept| !which(kept)));
        }
    }

    /// Order `id` ended, and nothing was paid for it: what was kept for its
    /// tokens is dropped.
    fn order_ended(&self, id: &str) {
        self.forget(|kept| kept["order"] == id && !kept["package"].is_string());
    }

    /// What `answer`, which says the purchase is paid, gives to report with:
    /// the purchase kept under `by` (its token's id, or its order) is now of
    /// `package`, and its tokens, where they came, are checked. Where they
    /// are not signed yet and this run `waited` for the payment, the order
    /// `order` is asked about again, a few times.
    #[cfg(feature = "find")]
    fn tokens_came(
        &self,
        around: &mut Around,
        by: (&str, &str),
        order: &str,
        package: &str,
        answer: &Value,
        waited: bool,
    ) {
        let (field, id) = by;
        let exit = self.exit_key();
        let mut answer = answer.clone();
        let mut looks = 0;
        loop {
            let kept = self.kept.reports(&self.exit.npub);
            let Some(entry) = kept.iter().rev().find(|kept| kept[field] == id) else { return };
            if !tokens::waits(entry)
                && entry["package"] == package
                && (entry["order"] == order || !show::is_order_id(order))
            {
                return;
            }
            let given = self.kept.change_reports(&self.exit.npub, now(), |reports| {
                let entry = reports.iter_mut().rev().find(|kept| kept[field] == id)?;
                if show::is_order_id(order) {
                    entry["order"] = json!(order);
                }
                if show::is_package_id(package) {
                    entry["package"] = json!(package);
                }
                let given = tokens::given(entry, answer.get("tokens"), &exit);
                Some((given, entry["why"].as_str().unwrap_or_default().to_string()))
            });
            match given {
                Ok(Some((tokens::Given::NotYet, _))) if waited && looks < TOKEN_LOOKS && show::is_order_id(order) => {
                    looks += 1;
                    std::thread::sleep(self.pace(around, PACE));
                    match ask(&self.exit, "GET", &format!("/v1/orders/{order}"), None, QUESTION) {
                        Ok(asked) if asked.status == 200 => answer = asked.body,
                        _ => looks = TOKEN_LOOKS,
                    }
                }
                Ok(Some((tokens::Given::Tokens(count, sat), _))) => {
                    if !self.json() {
                        let tokens = if count == 1 { "1 token".to_string() } else { format!("{count} tokens") };
                        say!(around, "given {tokens}, for {sat} sat: kept here, to report a problem with this exit");
                    }
                    return;
                }
                Ok(Some((tokens::Given::Unchecked, why))) => {
                    note!(around, "fips-exit-pay: {}: this purchase counts as one without tokens", plain(&why, 120));
                    return;
                }
                Ok(Some((tokens::Given::NotYet, _))) => {
                    // A purchase by token whose answer named no order: the
                    // same token again is answered with its signatures.
                    let again = match (field, show::is_order_id(order)) {
                        ("channel", _) => "the channel asks for them again with its next payment, or its close".into(),
                        (_, true) => format!("`fips-exit-pay order {} {order}` asks for them again", self.exit.npub),
                        _ => "the same again, with the same token, asks for them: it is not paid twice".into(),
                    };
                    note!(around, "fips-exit-pay: its tokens are not signed yet: {again}");
                    return;
                }
                Ok(_) => return,
                Err(why) => {
                    note!(around, "fips-exit-pay: what this purchase was given to report with is not kept ({why})");
                    return;
                }
            }
        }
    }

    /// What a purchase `plan` says once it is made, as `by` (its token's id,
    /// or its order) names it: one without tokens is kept so, once.
    #[cfg(feature = "find")]
    fn made_without(&self, plan: &Plan, by: (&str, &str), price: u64) {
        let Plan::Without(why, by_exit) = plan else { return };
        let (field, id) = by;
        if self.kept.reports(&self.exit.npub).iter().any(|kept| kept[field] == id) {
            return;
        }
        let mut entry = tokens::without(price, now(), why, *by_exit);
        entry[field] = json!(id);
        let _ = self.kept.change_reports(&self.exit.npub, now(), |reports| reports.push(entry));
    }

    /// Send the token. The same token is the same purchase, however often
    /// it is sent: so where the answer is lost, or the exit does not know
    /// yet, it is sent again.
    ///
    /// What was kept for its tokens stays for the same token sent again,
    /// but where the token is known to be untouched: nothing sent, or every
    /// answer a refusal of what was asked. The exit answers a token it took
    /// with that purchase before it looks at anything else, so a refusal of
    /// the tokens themselves (other keys, by now) says the token is
    /// untouched too: what was kept for them is dropped then, and the same
    /// run again asks for new ones.
    fn buy_with_token(&self, around: &mut Around, order: &Value, plan: &Plan, price: u64) -> Result<u8, Stop> {
        let mut why = String::new();
        // Whether an attempt may have reached the exit's wallet, as far as
        // this run can tell.
        let mut touched = false;
        let untouched = |said: String| {
            if let Plan::Asking(report) = plan {
                self.forget_report(report);
            }
            Err(Stop::Failed(said))
        };
        // Turned away by the exit, in its words or unread: the change asked
        // for is let go, unless any run may have had it swapped, and the
        // same token again asks anew.
        let turned_away = |said: String| {
            self.change_marked(order, false);
            untouched(said)
        };
        for attempt in 0..TRIES {
            if attempt > 0 {
                std::thread::sleep(self.pace(around, PACE));
            }
            let answer = match ask(&self.exit, "POST", "/v1/orders", Some(order), PURCHASE) {
                Ok(answer) => answer,
                // Nothing was sent, the first time: the token is untouched.
                Err(Failed::NotReached(said)) if attempt == 0 => return untouched(said),
                // Turned away unread: it would be again.
                Err(Failed::Refused(said)) if !touched => return turned_away(said),
                Err(Failed::Refused(said)) => return Err(Stop::Failed(said)),
                Err(failed) => {
                    touched = true;
                    self.change_marked(order, true);
                    why = failed.said().to_string();
                    continue;
                }
            };
            if answer.status == 200 {
                self.change_marked(order, true);
                return self.bought_with_token(around, &answer.body, order, plan, price);
            }
            let code = answer.body["code"].as_str().unwrap_or_default();
            if ["token-keys", "tokens"].contains(&code) {
                if let Plan::Asking(report) | Plan::Again(report) = plan {
                    self.forget_report(report);
                }
                if !touched {
                    self.change_marked(order, false);
                }
                return Err(Stop::Failed(format!(
                    "{}. The token is untouched: the same again asks for new tokens",
                    refusal(&answer)
                )));
            }
            if !["not-yet", "try-again", "under-way"].contains(&code) {
                return match touched || answer.status >= 500 {
                    true => Err(Stop::Failed(refusal(&answer))),
                    false => turned_away(refusal(&answer)),
                };
            }
            touched = true;
            self.change_marked(order, true);
            why = refusal(&answer);
        }
        Err(Stop::Waiting(format!(
            "what became of the token is not known yet ({why}). Run the same again, with the same token: it is the same \
             purchase, and is not paid twice"
        )))
    }

    fn bought_with_token(
        &self,
        around: &mut Around,
        bought: &Value,
        order: &Value,
        plan: &Plan,
        price: u64,
    ) -> Result<u8, Stop> {
        if self.json() {
            let mut shown = bought.clone();
            // The change is this node's alone, and is written down: not
            // shown as the exit gave it.
            if let Some(shown) = shown.as_object_mut() {
                shown.remove("change");
            }
            self.line(around, &shown);
        }
        #[cfg(feature = "channels")]
        if order.get("change").is_some() || bought.get("change").is_some_and(Value::is_object) {
            self.change_came(around, order["token"].as_str().unwrap_or_default(), bought);
        }
        let package = &bought["package"];
        let id = text(package, "id", 20);
        // What it weighs in this node's own history (docs/reputation.md).
        let paid = bought["paid_sat"].as_u64().unwrap_or(0);
        let _ = self.kept.keep_bought(&self.exit.npub, &id, &text(bought, "order", 20), paid);
        if !self.json() {
            let (paid, fee) = (bought["paid_sat"].as_u64().unwrap_or(0), bought["fee_sat"].as_u64().unwrap_or(0));
            let again = if bought["again"].as_bool() == Some(true) { " (this token bought it before)" } else { "" };
            let fee = if fee > 0 { format!(", after the mint's fee of {fee} sat") } else { String::new() };
            say!(around, "paid: {paid} sat arrived{fee}{again}");
            match bought["added"].as_bool() {
                Some(true) => say!(around, "added to package {id}"),
                _ => {
                    say!(around, "package {id}");
                    self.use_hint(around);
                }
            }
            if package.get("standing").is_some() {
                self.package_shown(around, package);
            }
        }
        // The key of a package this token made: given with the answer.
        if let Some(key) = bought["key"].as_str().filter(|key| show::is_key(key) && show::is_package_id(&id)) {
            self.key_shown(around, &id, key);
        }
        #[cfg(feature = "find")]
        {
            let token = tokens::token_id(order["token"].as_str().unwrap_or_default());
            let made = text(bought, "order", 20);
            self.made_without(plan, ("token", &token), price);
            if !matches!(plan, Plan::Unasked) {
                self.tokens_came(around, ("token", &token), &made, &id, bought, false);
            }
        }
        #[cfg(not(feature = "find"))]
        let _ = (order, plan, price);
        Ok(DONE)
    }

    /// Ask for an invoice or an address, show it, and wait for what is
    /// paid.
    fn buy_by_order(&self, around: &mut Around, asked: &Value, price: u64, plan: &Plan) -> Result<u8, Stop> {
        let made = self.order_made(around, asked, price, plan);
        if let (Plan::Asking(report), Err(_)) = (plan, &made) {
            self.forget_report(report);
        }
        let order = made?;
        let id = text(&order, "order", 20);
        let method = order["method"].as_str().unwrap_or_default().to_string();
        self.shown_to_pay(around, &order);
        if self.asked.has("--no-wait") {
            if !self.json() {
                say!(around, "what became of it: fips-exit-pay order {}", self.exit.npub);
            }
            return Ok(DONE);
        }
        self.wait(around, &id, &method, order["expires"].as_u64())
    }

    /// Ask for an invoice or an address, and keep the order it made, as
    /// `plan` has it: what it asks of tokens, under the order's name.
    fn order_made(&self, around: &mut Around, asked: &Value, price: u64, plan: &Plan) -> Result<Value, Stop> {
        let mut why = String::new();
        let mut made = None;
        for attempt in 0..TRIES {
            if attempt > 0 {
                std::thread::sleep(self.pace(around, PACE));
            }
            match ask(&self.exit, "POST", "/v1/orders", Some(asked), QUESTION) {
                Ok(answer) if answer.status == 201 || answer.status == 200 => {
                    made = Some(answer.body);
                    break;
                }
                Ok(answer)
                    if ["try-again", "under-way"].contains(&answer.body["code"].as_str().unwrap_or_default()) =>
                {
                    why = refusal(&answer);
                }
                Ok(answer) => return Err(Stop::Failed(refusal(&answer))),
                Err(Failed::NotReached(said)) if attempt == 0 => return Err(Stop::Failed(said)),
                Err(Failed::Refused(said)) => return Err(Stop::Failed(said)),
                // Asked again within a minute, it is the same order.
                Err(failed) => why = failed.said().to_string(),
            }
        }
        let order = made.ok_or_else(|| Stop::Failed(format!("the exit gave no order: {why}")))?;
        let id = to_pay(&order, price)?;
        let method = order["method"].as_str().unwrap_or_default().to_string();
        if method != asked["method"].as_str().unwrap_or_default() {
            return Err(Stop::Failed(
                "the exit gave an order paid another way than was asked: nothing is shown".into(),
            ));
        }
        // Written down before it is shown, with its price: an order is
        // found again by its name alone.
        let made = (method.as_str(), asked["package"].as_str().unwrap_or_default(), price);
        if let Err(why) = self.kept.keep_order(&self.exit.npub, &id, made, now()) {
            note!(around, "fips-exit-pay: the order is not written down ({why}): its name is {id}");
        }
        #[cfg(feature = "find")]
        match plan {
            Plan::Asking(report) => {
                let named = self.kept.change_reports(&self.exit.npub, now(), |reports| {
                    if let Some(kept) = reports.iter_mut().find(|kept| kept["report"] == report.as_str()) {
                        kept["order"] = json!(id);
                    }
                });
                if let Err(why) = named {
                    note!(
                        around,
                        "fips-exit-pay: the order is not written beside what unblinds its tokens ({why}): this purchase \
                         will have no tokens"
                    );
                    self.forget_report(report);
                }
            }
            _ => self.made_without(plan, ("order", &id), price),
        }
        #[cfg(not(feature = "find"))]
        let _ = plan;
        Ok(order)
    }

    /// Show what is to be paid for `order`, which [`to_pay`] has read.
    fn shown_to_pay(&self, around: &mut Around, order: &Value) {
        let ends = order["expires"].as_u64().unwrap_or(0);
        // The exit says it can be paid, and this node's clock that it has
        // ended: one of the two clocks is wrong, and which is not known.
        if ends <= now() {
            note!(
                around,
                "fips-exit-pay: by this node's clock the order has ended already ({}): its clock, or the exit's, is wrong",
                date(ends)
            );
        }
        if self.json() {
            return self.line(around, order);
        }
        let (id, sat) = (text(order, "order", 20), order["sat"].as_u64().unwrap_or(0));
        let request = order["request"].as_str().unwrap_or_default();
        let ends = date(ends);
        let what = format!(
            "{} ({}, {})",
            text(order, "offer", 64),
            bytes_shown(order["bytes"].as_u64().unwrap_or(0)),
            term_shown(order)
        );
        let draw = around.tty && !self.asked.has("--no-qr");
        if order["method"] == "onchain" {
            say!(around, "order {id}: send {sat} sat to this address, and {what} is bought");
            if let Some(code) = show::code(&show::address_link(request, sat)).filter(|_| draw) {
                say!(around, "\n{code}");
            }
            say!(around, "{request}");
            say!(
                around,
                "What arrives buys at that rate, whatever part or multiple of {sat} sat it is, once it is confirmed."
            );
            say!(
                around,
                "It ends {ends}. What is confirmed after that is lost: do not send it late, or with a fee too small."
            );
        } else {
            say!(around, "order {id}: pay this invoice of {sat} sat, and {what} is bought");
            if let Some(code) = show::code(&show::invoice_link(request)).filter(|_| draw) {
                say!(around, "\n{code}");
            }
            say!(around, "{request}");
            say!(around, "It ends {ends}. What is paid after that is lost: do not pay it late.");
        }
    }

    /// Ask what became of order `id`, which ends at `ends`, until it is
    /// decided; and not for ever: not of an exit that has stopped
    /// answering, and not long after the order's own end.
    fn wait(&self, around: &mut Around, id: &str, method: &str, ends: Option<u64>) -> Result<u8, Stop> {
        let pace = self.pace(around, if method == "onchain" { CHAIN_PACE } else { PACE });
        if !self.json() {
            say!(around, "waiting for the payment (stop with ctrl-c: the order stays, and `order` asks again) ...");
        }
        let again = format!("the order stays, and `fips-exit-pay order {} {id}` asks again", self.exit.npub);
        let (mut silent, mut ended, mut ends) = (0u32, false, ends);
        loop {
            std::thread::sleep(pace);
            if ends.is_some_and(|ends| now() > ends.saturating_add(LATE)) {
                return Err(Stop::Waiting(format!("the order is not decided long after its end: {again}")));
            }
            let answer = match ask(&self.exit, "GET", &format!("/v1/orders/{id}"), None, QUESTION) {
                Ok(answer) => answer,
                Err(Failed::Refused(said)) => return Err(Stop::Failed(said)),
                // The exit is away for a moment: the order is not.
                Err(failed) => {
                    silent += 1;
                    if silent == 3 {
                        note!(around, "fips-exit-pay: the exit does not answer ({}): still asking", failed.said());
                    }
                    if silent >= SILENT {
                        return Err(Stop::Waiting(format!(
                            "the exit has stopped answering ({}): {again}",
                            failed.said()
                        )));
                    }
                    continue;
                }
            };
            silent = 0;
            if answer.status != 200 {
                return Err(Stop::Failed(refusal(&answer)));
            }
            ends = answer.body["expires"].as_u64().or(ends);
            match answer.body["state"].as_str().unwrap_or_default() {
                "paid" => return self.paid(around, &answer.body, true),
                "expired" => {
                    self.order_ended(id);
                    return Err(Stop::Failed("the order ended, and nothing was paid for it".into()));
                }
                "checking" if !ended => {
                    ended = true;
                    note!(
                        around,
                        "fips-exit-pay: the order can not be paid any more. What was paid in time is still looked for ..."
                    );
                }
                _ => {}
            }
        }
    }

    /// An order is paid: say so. Where this run `waited` for the payment
    /// and the order made a package of its own, have that package's key:
    /// nobody was shown it. Asked about later, an order's key is not asked
    /// for by itself: a key that is asked for takes the place of the one
    /// before, which somebody may hold.
    fn paid(&self, around: &mut Around, order: &Value, waited: bool) -> Result<u8, Stop> {
        let id = text(order, "order", 20);
        let package = text(&order["package"], "id", 20);
        let added = order["added"].as_bool() == Some(true);
        let _ = self.kept.keep_bought(&self.exit.npub, &package, &id, order["paid_sat"].as_u64().unwrap_or(0));
        if self.json() {
            self.line(around, order);
        } else {
            let (paid, sat) = (order["paid_sat"].as_u64().unwrap_or(0), order["sat"].as_u64().unwrap_or(0));
            match order["method"] == "onchain" {
                true => {
                    say!(around, "paid: {paid} sat arrived, of the {sat} sat that {} costs", text(order, "offer", 64))
                }
                false => say!(around, "paid: {paid} sat arrived"),
            }
            match added {
                true => say!(around, "added to package {package}"),
                false => {
                    say!(around, "package {package}, with this node in it");
                    self.use_hint(around);
                }
            }
            if order.get("request").is_some() {
                let ends = date(order["expires"].as_u64().unwrap_or(0));
                say!(
                    around,
                    "its address is good until {ends}: what is confirmed there by then is added to the same package"
                );
            }
        }
        // Its tokens, where it asked for them: signed once it is paid.
        #[cfg(feature = "find")]
        self.tokens_came(around, ("order", &id), &id, &package, order, waited);
        if added || !show::is_order_id(&id) || !show::is_package_id(&package) {
            return Ok(DONE);
        }
        let have = self.kept.key_of(&self.exit.npub, &package).is_some();
        match (have, waited) {
            (true, _) => {}
            (false, true) => match self.new_key(&id) {
                Ok(given) => self.key_given(around, &given),
                Err(Stop::Failed(why)) | Err(Stop::Waiting(why)) | Err(Stop::Usage(why)) => {
                    note!(around, "fips-exit-pay: its key was not had ({why}): ask with `key --new`");
                }
            },
            (false, false) => note!(
                around,
                "fips-exit-pay: no key of package {package} is kept here. `fips-exit-pay key {} --new {id}` asks the exit \
                 for one: any key it gave before opens nothing then",
                self.exit.npub
            ),
        }
        Ok(DONE)
    }

    /// Ask the exit for a new key of the package order `id` made.
    fn new_key(&self, id: &str) -> Result<Value, Stop> {
        let answer = ask(&self.exit, "POST", &format!("/v1/orders/{id}/key"), Some(&json!({})), QUESTION)?;
        if answer.status != 200 {
            return Err(Stop::Failed(refusal(&answer)));
        }
        let package = answer.body["package"]["id"].as_str().is_some_and(show::is_package_id);
        if !package || !answer.body["key"].as_str().is_some_and(show::is_key) {
            return Err(Stop::Failed("the exit gave what is no key of a package".into()));
        }
        Ok(answer.body)
    }

    fn key_given(&self, around: &mut Around, given: &Value) {
        let (package, key) = (text(&given["package"], "id", 20), given["key"].as_str().unwrap_or_default());
        if self.json() {
            self.line(around, given);
        }
        self.key_shown(around, &package, key);
    }

    /// The order that is meant: the one named, or the last one made here.
    fn order_meant(&self) -> Result<String, Stop> {
        match self.asked.words.get(2) {
            Some(id) => Ok(id.clone()),
            None => self
                .kept
                .last_order(&self.exit.npub)
                .ok_or_else(|| Stop::Failed("no order made at this exit is kept here: name one".into())),
        }
    }

    fn order(&self, around: &mut Around) -> Result<u8, Stop> {
        let id = self.order_meant()?;
        // Who answers, and what it sells for: as before anything is bought.
        let terms = self.terms_of()?;
        let answer = ask(&self.exit, "GET", &format!("/v1/orders/{id}"), None, QUESTION)?;
        if answer.status != 200 {
            return Err(Stop::Failed(refusal(&answer)));
        }
        let order = answer.body;
        let method = order["method"].as_str().unwrap_or_default().to_string();
        let ends = order["expires"].as_u64();
        match order["state"].as_str().unwrap_or_default() {
            "paid" => self.paid(around, &order, false),
            "expired" => {
                self.order_ended(&id);
                Err(Stop::Failed(format!("order {id} ended, and nothing was paid for it")))
            }
            "waiting" => {
                // Shown again as something to pay only if it is what was
                // ordered: at the price written down when it was made, or
                // else the one the exit's terms name for it now.
                let made = self.kept.order(&self.exit.npub, &id).and_then(|made| made["sat"].as_u64());
                let price = made.or_else(|| price_in(&terms, order["offer"].as_str().unwrap_or_default())).ok_or_else(
                    || {
                        Stop::Failed(
                            "the exit's terms name no price for what this order buys: nothing is shown to be paid"
                                .into(),
                        )
                    },
                )?;
                to_pay(&order, price)?;
                self.shown_to_pay(around, &order);
                match self.asked.has("--wait") {
                    true => self.wait(around, &id, &method, ends),
                    false => Ok(WAITING),
                }
            }
            _ => {
                if self.json() {
                    self.line(around, &order);
                } else {
                    say!(around, "order {id} can not be paid now; what became of it is still being found out");
                }
                match self.asked.has("--wait") {
                    true => self.wait(around, &id, &method, ends),
                    false => Ok(WAITING),
                }
            }
        }
    }

    fn key(&self, around: &mut Around) -> Result<u8, Stop> {
        if self.asked.has("--new") {
            let id = self.order_meant()?;
            let given = self.new_key(&id)?;
            self.key_given(around, &given);
            return Ok(DONE);
        }
        let kept = match self.asked.value("--package") {
            Some(package) => self.kept.key_of(&self.exit.npub, package).map(|key| (package.to_string(), key)),
            None => self.kept.key(&self.exit.npub),
        };
        let (package, key) = kept.ok_or_else(|| {
            Stop::Failed(
                "no such key is kept for this exit. `key --new` asks the exit for one, for what an order bought".into(),
            )
        })?;
        match self.json() {
            true => self.line(around, &json!({ "key": key, "package": { "id": package } })),
            false => say!(around, "{key}"),
        }
        Ok(DONE)
    }

    /// A package as its key holder sees it.
    fn package_shown(&self, around: &mut Around, package: &Value) {
        say!(around, "  {}", standing_shown(package));
        let members = package["members"].as_array().cloned().unwrap_or_default();
        match members.is_empty() {
            true => say!(around, "  nobody is in it"),
            false => {
                for member in members.iter().take(64) {
                    say!(around, "  in it: {}", text(member, "name", 80));
                }
            }
        }
        match package["you"].as_bool() {
            Some(true) => say!(around, "  this node is in it"),
            Some(false) => say!(around, "  this node is not in it: `join` puts it in"),
            None => {}
        }
    }

    /// Ask something about the package the key opens, and show the package
    /// as it is then.
    fn with_key(&self, around: &mut Around, path: &str, more: Value) -> Result<u8, Stop> {
        let (key, given) = self.key_to_use(around)?;
        let mut body = more;
        body["key"] = json!(key);
        let answer = ask(&self.exit, "POST", path, Some(&body), QUESTION)?;
        if answer.status != 200 {
            return Err(Stop::Failed(refusal(&answer)));
        }
        let id = text(&answer.body, "id", 20);
        if self.json() {
            self.line(around, &answer.body);
        } else {
            say!(around, "package {id}");
            self.package_shown(around, &answer.body);
        }
        // A key that was given, and opens a package: kept, as that package's.
        if given && show::is_package_id(&id) && self.kept.key_of(&self.exit.npub, &id).as_deref() != Some(key.as_str())
        {
            self.kept_key(around, &id, &key);
        }
        Ok(DONE)
    }

    fn join(&self, around: &mut Around) -> Result<u8, Stop> {
        // A node is put in by itself, under the address the exit sees it by.
        let terms = self.terms_of()?;
        let this = terms["you"]["address"]
            .as_str()
            .ok_or_else(|| Stop::Failed("the exit does not say who this node is".into()))?;
        let ended = self.with_key(around, "/v1/package/members", json!({ "add": [this] }))?;
        if ended == DONE && !self.json() {
            self.use_hint(around);
        }
        Ok(ended)
    }

    /// How this node goes through the exit it is now in a package at, if
    /// fips-exit-client does not already: the client's own step, as root.
    fn use_hint(&self, around: &mut Around) {
        let exit = &self.exit.npub;
        let current = clients_exit(around.client_config);
        let through = current.as_deref().and_then(identity::client).map(|(address, _)| address);
        if through != identity::npub_key(exit).map(|key| identity::key_address(&key)) {
            say!(around, "to go through it: sudo fips-exit-client use {exit}");
        }
    }

    fn remove(&self, around: &mut Around) -> Result<u8, Stop> {
        let members: Vec<&String> = self.asked.words[2..].iter().collect();
        self.with_key(around, "/v1/package/members", json!({ "remove": members }))
    }

    fn leave(&self, around: &mut Around) -> Result<u8, Stop> {
        let answer = ask(&self.exit, "POST", "/v1/leave", Some(&json!({})), QUESTION)?;
        if answer.status != 200 {
            return Err(Stop::Failed(refusal(&answer)));
        }
        if self.json() {
            self.line(around, &answer.body);
        } else {
            match answer.body["left"].as_str() {
                Some(left) => say!(around, "this node is out of package {}", plain(left, 20)),
                None => say!(around, "this node was in no package here"),
            }
        }
        Ok(DONE)
    }
}

/// How a package stands, what is left of it, and until when.
fn standing_shown(package: &Value) -> String {
    let until = match package["until"].as_u64() {
        Some(until) => format!("until {}", date(until)),
        None => "with no end".to_string(),
    };
    format!(
        "{}: {} left, {until}",
        text(package, "standing", 12),
        bytes_shown(package["bytes_left"].as_u64().unwrap_or(0))
    )
}

/// Read a token from `file`, or from standard input for `-`: one word, as
/// a wallet writes it, and no longer than an exit reads.
fn token_from(file: &str, around: &mut Around) -> Result<String, Stop> {
    let mut said = String::new();
    let most = TOKEN as u64 + 1024;
    let read = match file {
        "-" => around.input.take(most).read_to_string(&mut said),
        file => std::fs::File::open(file).and_then(|file| file.take(most).read_to_string(&mut said)),
    };
    read.map_err(|e| Stop::Failed(format!("the token could not be read from {}: {e}", plain(file, 200))))?;
    let token = said.trim();
    if !token.to_ascii_lowercase().starts_with("cashu") || token.contains(char::is_whitespace) {
        return Err(Stop::Failed("what was given is no Cashu token: one word that begins with cashu".into()));
    }
    if token.len() > TOKEN {
        return Err(Stop::Failed(format!(
            "the token is longer than an exit reads ({TOKEN} characters): have a wallet make one of fewer proofs"
        )));
    }
    Ok(token.to_string())
}

/// Read an order that waits to be paid, before it is shown as something to
/// pay: its name, that it is for `price`, which the exit's terms named, and
/// that what it asks to be paid is that. An exit is not taken at its word
/// for more.
fn to_pay(order: &Value, price: u64) -> Result<String, Stop> {
    let nothing = |why: &str| Stop::Failed(format!("{why}: nothing is shown to be paid"));
    let id = order["order"]
        .as_str()
        .filter(|id| show::is_order_id(id))
        .ok_or_else(|| nothing("the exit gave an order with no name"))?;
    let sat = order["sat"].as_u64().filter(|sat| *sat > 0).ok_or_else(|| nothing("the exit's order names no price"))?;
    if price != sat {
        return Err(nothing(&format!("the exit's order is for {sat} sat, and what was ordered costs {price} sat")));
    }
    if order["state"] != "waiting" {
        return Err(nothing("the exit's order does not wait to be paid"));
    }
    let request = order["request"].as_str().unwrap_or_default();
    match order["method"].as_str() {
        Some("bolt11") => match show::invoice_sat(request) {
            Some(asks) if asks == sat => {}
            Some(asks) => {
                return Err(nothing(&format!("the exit's invoice asks for {asks} sat, and the price is {sat} sat")));
            }
            None => return Err(nothing("what the exit gave is no invoice for an amount")),
        },
        Some("onchain") if show::is_address(request) => {}
        Some("onchain") => return Err(nothing("what the exit gave is no address")),
        _ => return Err(nothing("the exit's order is paid in a way this program does not know")),
    }
    if order["expires"].as_u64().is_none() {
        return Err(nothing("the exit's order has no end"));
    }
    Ok(id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_string).collect()
    }

    /// No name is known: nothing in a test asks a resolver.
    fn unknown(_: &str, _: u16) -> std::io::Result<Vec<SocketAddr>> {
        Err(std::io::Error::other("no such name"))
    }

    /// Run `line`, with nothing around it. How it ended, what it wrote,
    /// and what it said beside.
    fn ran(line: &str) -> (u8, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let ended = run(
            &words(line),
            &mut Around {
                out: &mut out,
                err: &mut err,
                input: &mut std::io::empty(),
                env: &|_| None,
                resolve: &unknown,
                tty: false,
                pace: None,
                client_config: "/nonexistent/client.conf",
                lan: &|_| Ok(Vec::new()),
                certificates: None,
                headers: None,
            },
        );
        (ended, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    /// An npub: a key of zeros, with its checksum.
    const NPUB: &str = "npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzqujme";

    #[test]
    fn what_is_asked_wrongly_is_said_before_any_name_is_looked_up() {
        assert_eq!(identity::npub_key(NPUB), Some([0u8; 32]), "the tests' npub is one");
        let (ended, out, _) = ran("");
        assert!(ended == USAGE && out.starts_with("usage: fips-exit-pay"));
        let (ended, out, _) = ran("buy --help");
        assert!(ended == DONE && out.contains("--token-file <file>"));
        for (line, why) in [
            ("sell npub1x", "no such command"),
            ("terms", "Its npub is missing"),
            ("terms npub1notone", "is no npub"),
            ("terms fd00::1", "is no npub"),
            (&format!("terms {NPUB} --frobnicate"), "no such option"),
            (&format!("terms {NPUB} --port"), "--port needs a value"),
            (&format!("terms {NPUB} --port 0"), "--port: a port"),
            (&format!("terms {NPUB} --connect localhost"), "--connect: an address and a port"),
            (&format!("terms {NPUB} --json --json"), "--json is said twice"),
            (&format!("terms {NPUB} extra"), "terms takes no extra"),
            (&format!("terms {NPUB} --invoice"), "terms takes no --invoice"),
            (&format!("buy {NPUB} --invoice"), "buy needs more than that"),
            (&format!("buy {NPUB} 1gb"), "paid how?"),
            (&format!("buy {NPUB} 1gb --invoice --onchain"), "paid how?"),
            (&format!("buy {NPUB} 1gb --token-file t --mint https://m.example"), "a token names its mint"),
            (&format!("buy {NPUB} 1gb --invoice --key-file k"), "say --add as well"),
            (&format!("buy {NPUB} 1gb --invoice --add --key-file k --package p0123456789abcdef"), "one or the other"),
            (&format!("package {NPUB} --package ../x"), "--package: a package's name"),
            (&format!("order {NPUB} o123"), "is no order's name"),
            (&format!("order {NPUB} ../../v1/terms"), "is no order's name"),
            (&format!("key {NPUB} o0123456789abcdef"), "an order is named with --new"),
            (&format!("key {NPUB} --new --package p0123456789abcdef"), "by an order, not by a package"),
            (&format!("remove {NPUB}"), "remove needs more than that"),
            (&format!("remove {NPUB} somebody"), "neither an npub nor a fips address"),
        ] {
            // A resolver that is asked says so: none of these gets that far.
            let asked = Cell::new(false);
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let ended = run(
                &words(line),
                &mut Around {
                    out: &mut out,
                    err: &mut err,
                    input: &mut std::io::empty(),
                    env: &|_| None,
                    resolve: &|name, port| {
                        asked.set(true);
                        unknown(name, port)
                    },
                    tty: false,
                    pace: None,
                    client_config: "/nonexistent/client.conf",
                    lan: &|_| Ok(Vec::new()),
                    certificates: None,
                    headers: None,
                },
            );
            let err = String::from_utf8(err).unwrap();
            assert_eq!((ended, asked.get()), (USAGE, false), "{line}: {err}");
            assert!(err.contains(why) && out.is_empty(), "{line}: {err}");
        }
        // What is said of it is plain text, whatever was typed.
        let (_, _, err) = ran("terms npub1\x1b[2Jx");
        assert!(!err.contains('\x1b'), "{err:?}");
    }

    fn clients_exit_of(config: &str) -> Option<String> {
        let dir = scratch(&format!("clients-exit-{}", config.len()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("client.conf"), config).unwrap();
        clients_exit(dir.join("client.conf").to_str().unwrap())
    }

    /// Run `line` with fips-exit-client's config saying `config`: how it
    /// ended, what it said beside, and the names it looked up.
    fn with_client_config(line: &str, config: &str) -> (u8, String, Vec<String>) {
        let dir = scratch(&format!("client-config-{}", line.len() + config.len()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("client.conf");
        std::fs::write(&path, config).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let looked_up = std::cell::RefCell::new(Vec::new());
        let ended = run(
            &words(line),
            &mut Around {
                out: &mut out,
                err: &mut err,
                input: &mut std::io::empty(),
                env: &|_| None,
                resolve: &|name, port| {
                    looked_up.borrow_mut().push(name.to_string());
                    unknown(name, port)
                },
                tty: false,
                pace: None,
                client_config: path.to_str().unwrap(),
                lan: &|_| Ok(Vec::new()),
                certificates: None,
                headers: None,
            },
        );
        (ended, String::from_utf8(err).unwrap(), looked_up.into_inner())
    }

    #[test]
    fn its_version() {
        let (ended, out, _) = ran("--version");
        assert_eq!((ended, out), (DONE, format!("fips-exit-pay {}\n", env!("CARGO_PKG_VERSION"))));
        let (ended, _, err) = ran("terms --version");
        assert!(ended == USAGE && err.contains("--version: no such option"), "{err}");
    }

    #[test]
    fn the_exit_left_out_is_the_clients() {
        let config = format!("# the client\nEXIT=fd00::1\nEXIT=\"{}\"\nMODE=apps\n", NPUB.to_uppercase());
        for line in ["terms", "package", "join", "leave", "order", "buy 1gb --invoice"] {
            let (ended, err, looked_up) = with_client_config(line, &config);
            assert_eq!(looked_up, vec![format!("{NPUB}.fips")], "{line}: {err}");
            assert_eq!(ended, FAILED, "{line}: {err}");
        }
        // Named, it is the one named, whatever the client goes through.
        let other = "npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
        let (ended, err, looked_up) = with_client_config(&format!("terms {other}"), &config);
        assert!(ended == USAGE && looked_up.is_empty() && err.contains("is no npub"), "{err}");
        // Named by its address: still named, and refused, since the exit is
        // asked by its npub.
        let (ended, err, looked_up) = with_client_config("terms fd00::1", &config);
        assert!(ended == USAGE && looked_up.is_empty() && err.contains("is no npub"), "{err}");
        // An empty EXIT after one: the one before stands, as the client reads it.
        assert_eq!(clients_exit_of(&format!("EXIT={NPUB}\nEXIT=\n")), Some(NPUB.to_string()));
        // Not for remove, where a member is named by its npub.
        let (ended, err, looked_up) = with_client_config(&format!("remove {NPUB}"), &config);
        assert!(ended == USAGE && looked_up.is_empty() && err.contains("needs more than that"), "{err}");
        // A client that names its exit by its address: the npub is asked for.
        let (ended, err, looked_up) = with_client_config("terms", "EXIT=fd00::1\n");
        assert!(ended == USAGE && looked_up.is_empty() && err.contains("by its address (fd00::1)"), "{err}");
        // No exit there, or no config: as before.
        for config in ["EXIT=\n", "#EXIT=fd00::1\n"] {
            let (ended, err, _) = with_client_config("terms", config);
            assert!(ended == USAGE && err.contains("Its npub is missing"), "{err}");
        }
        let (ended, _, err) = ran("terms");
        assert!(ended == USAGE && err.contains("Its npub is missing"), "{err}");
        assert_eq!(clients_exit("/nonexistent/client.conf"), None);
    }

    #[test]
    fn a_name_that_is_not_the_npubs_address_is_not_asked() {
        let with = |resolve: &dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>>, line: &str| {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let ended = run(
                &words(line),
                &mut Around {
                    out: &mut out,
                    err: &mut err,
                    input: &mut std::io::empty(),
                    env: &|_| None,
                    resolve,
                    tty: false,
                    pace: None,
                    client_config: "/nonexistent/client.conf",
                    lan: &|_| Ok(Vec::new()),
                    certificates: None,
                    headers: None,
                },
            );
            (ended, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
        };
        // The name is not known here.
        let (ended, out, err) = with(&unknown, &format!("terms {NPUB}"));
        assert!(ended == FAILED && out.is_empty() && err.contains("is not known on this node"), "{err}");
        // It is said to be somebody's, and not the npub's: nobody is asked.
        // (Somebody listens there, and would answer.)
        let (elsewhere, served) = http::testing::service(vec![b"HTTP/1.1 200 OK\r\n\r\n".to_vec()]);
        let at = elsewhere.at;
        let (ended, _, err) = with(&move |_, _| Ok(vec![at]), &format!("terms {NPUB}"));
        assert!(
            ended == FAILED && err.contains("which is not the address of that npub") && err.contains("not asked"),
            "{err}"
        );
        assert!(!served.is_finished(), "nobody connected there");
        // The name asked for is the npub's, with the port that was named.
        let asked = Cell::new((String::new(), 0));
        let (_, _, err) = with(
            &|name, port| {
                asked.set((name.to_string(), port));
                unknown(name, port)
            },
            &format!("terms {} --port 6000", NPUB.to_uppercase()),
        );
        assert_eq!(asked.take(), (format!("{NPUB}.fips"), 6000), "{err}");
        // Named by hand, another address is said to be unchecked.
        let (ended, _, err) = with(&unknown, &format!("terms {NPUB} --connect [::1]:1"));
        assert_eq!(ended, FAILED);
        assert!(err.contains("who answers there is not checked") && err.contains("no connection to"), "{err}");
    }

    #[test]
    fn an_order_is_read_before_it_is_shown_to_be_paid() {
        let soon = now() + 600;
        let order = |method: &str, request: &str, sat: u64| {
            json!({ "order": "o0123456789abcdef", "state": "waiting", "method": method, "sat": sat, "request": request,
                    "expires": soon, "offer": "1gb", "bytes": 1_000_000_000u64, "days": 30 })
        };
        assert_eq!(to_pay(&order("bolt11", "lnbc15u1p5qqqqq", 1500), 1500).unwrap(), "o0123456789abcdef");
        let address = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        assert_eq!(to_pay(&order("onchain", address, 1500), 1500).unwrap(), "o0123456789abcdef");
        let refused = |order: Value| match to_pay(&order, 1500) {
            Err(Stop::Failed(why)) => why,
            other => panic!("{other:?}"),
        };
        // An invoice for more than the price, or the price changed under way.
        assert!(
            refused(order("bolt11", "lnbc20m1p5qqqqq", 1500))
                .contains("asks for 2000000 sat, and the price is 1500 sat")
        );
        assert!(
            refused(order("bolt11", "lnbc20m1p5qqqqq", 2_000_000))
                .contains("is for 2000000 sat, and what was ordered costs 1500 sat")
        );
        assert!(refused(order("bolt11", "lnbc1p5qqqqq", 1500)).contains("no invoice for an amount"));
        assert!(refused(order("onchain", "bc1q\x1b[2J?amount=1", 1500)).contains("no address"));
        assert!(refused(order("channel", "x", 1500)).contains("a way this program does not know"));
        let mut endless = order("bolt11", "lnbc15u1p5qqqqq", 1500);
        endless.as_object_mut().unwrap().remove("expires");
        assert!(refused(endless).contains("has no end"));
        let mut odd = order("bolt11", "lnbc15u1p5qqqqq", 1500);
        odd["order"] = json!("o1/../../x");
        assert!(refused(odd).contains("no name"));
        let mut paid = order("bolt11", "lnbc15u1p5qqqqq", 1500);
        paid["state"] = json!("paid");
        assert!(refused(paid).contains("does not wait to be paid"));
    }

    #[test]
    fn a_token_is_one_word_that_begins_as_one_does_and_no_longer_than_an_exit_reads() {
        let from = |file: &str, said: &str| {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut input = said.as_bytes();
            token_from(
                file,
                &mut Around {
                    out: &mut out,
                    err: &mut err,
                    input: &mut input,
                    env: &|_| None,
                    resolve: &unknown,
                    tty: false,
                    pace: None,
                    client_config: "/nonexistent/client.conf",
                    lan: &|_| Ok(Vec::new()),
                    certificates: None,
                    headers: None,
                },
            )
        };
        assert_eq!(from("-", "cashuBabc\n").unwrap(), "cashuBabc");
        assert!(from("-", "").is_err() && from("-", "lnbc1").is_err() && from("-", "cashuB abc").is_err());
        assert!(from("/nonexistent/token", "").is_err());
        assert_eq!(from("-", &format!("cashuB{}", "a".repeat(TOKEN - 6))).unwrap().len(), TOKEN);
        let Err(Stop::Failed(why)) = from("-", &format!("cashuB{}", "a".repeat(TOKEN))) else { panic!("a token") };
        assert!(why.contains("longer than an exit reads"), "{why}");
    }

    /// Run `line` against a stand-in for an exit that answers with
    /// `answers`, one for each request. How it ended, what it wrote, what
    /// it said beside, and what the stand-in was asked.
    fn against(line: &str, answers: Vec<Vec<u8>>, state: &std::path::Path) -> (u8, String, String, Vec<String>) {
        against_with(line, answers, state, None)
    }

    /// The same, with the relays giving `certificates` where they are asked
    /// for them.
    fn against_with(
        line: &str,
        answers: Vec<Vec<u8>>,
        state: &std::path::Path,
        certificates: Option<&[Value]>,
    ) -> (u8, String, String, Vec<String>) {
        against_service(line, http::testing::service(answers), state, certificates)
    }

    /// The same, against `service`.
    fn against_service(
        line: &str,
        service: (http::Exit, std::thread::JoinHandle<Vec<String>>),
        state: &std::path::Path,
        certificates: Option<&[Value]>,
    ) -> (u8, String, String, Vec<String>) {
        let (exit, served) = service;
        let line = format!("{line} --connect {} --state {}", exit.at, state.display());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let ended = run(
            &words(&line),
            &mut Around {
                out: &mut out,
                err: &mut err,
                input: &mut "cashuBtoken".as_bytes(),
                env: &|_| None,
                resolve: &unknown,
                tty: true,
                pace: Some(Duration::from_millis(20)),
                client_config: "/nonexistent/client.conf",
                lan: &|_| Ok(Vec::new()),
                certificates,
                headers: None,
            },
        );
        // The stand-in ends once it has given its last answer, a moment
        // after the command has it. What it was never asked for, it is not
        // waited for.
        for _ in 0..100 {
            if served.is_finished() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let asked = if served.is_finished() { served.join().unwrap() } else { Vec::new() };
        (ended, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap(), asked)
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fips-exit-pay-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn ok(body: &Value) -> Vec<u8> {
        http::testing::json("200 OK", &body.to_string())
    }

    fn terms_of(npub: &str, name: &str) -> Value {
        json!({ "version": 1, "exit": { "npub": npub, "address": "fd00::e", "name": name, "about": "", "country": "CH" },
                "price_msat_per_gb": 2_000_000, "packages": [{ "id": "1gb", "bytes": 1_000_000_000u64, "sat": 1500, "days": 30 }],
                "mints": ["https://mint.example"], "methods": ["cashu", "bolt11", "onchain"],
                "you": { "address": "fd99::2", "package": null } })
    }

    const ORDER: &str = "o0123456789abcdef";
    const PACKAGE: &str = "p0123456789abcdef";

    fn waiting(request: &str, sat: u64) -> Value {
        json!({ "order": ORDER, "state": "waiting", "method": "bolt11", "offer": "1gb",
                "bytes": 1_000_000_000u64, "days": 30, "sat": sat, "mint": "https://mint.example",
                "request": request, "expires": now() + 600 })
    }

    fn paid_order() -> Value {
        json!({ "order": ORDER, "state": "paid", "method": "bolt11", "offer": "1gb", "bytes": 1_000_000_000u64, "days": 30,
                "sat": 1500, "mint": "https://mint.example", "paid_sat": 1500, "added": false, "package": { "id": PACKAGE } })
    }

    /// An exit selling packages of hours (`packages_seconds`) is shown
    /// them, and one is bought by its name, its order shown with its term.
    #[test]
    fn a_package_of_hours_is_shown_and_bought() {
        let state = scratch("hours");
        let mut terms = terms_of(NPUB, "An exit");
        terms["packages_seconds"] = json!([{ "id": "3h", "bytes": 1_000_000_000u64, "sat": 15, "seconds": 10_800 }]);
        let (ended, out, err, _) = against(&format!("terms {NPUB}"), vec![ok(&terms)], &state);
        assert_eq!(ended, DONE, "{err}");
        assert!(out.contains("  1gb") && out.contains("1 GB    30 days     1500 sat"), "{out}");
        assert!(out.contains("  3h") && out.contains("1 GB        3 h       15 sat"), "{out}");
        let mut order = waiting("lnbc150n1p5qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq", 15);
        order["offer"] = json!("3h");
        order.as_object_mut().unwrap().remove("days");
        order["seconds"] = json!(10_800);
        let created = http::testing::json("201 Created", &order.to_string());
        let line = format!("buy {NPUB} 3h --invoice --no-wait");
        let (ended, out, err, asked) = against(&line, vec![ok(&terms), created], &state);
        assert_eq!(ended, DONE, "{err}");
        assert!(asked[1].ends_with("{\"method\":\"bolt11\",\"package\":\"3h\"}"), "{}", asked[1]);
        assert!(out.contains("3h (1 GB, 3 h) is bought"), "{out}");
    }

    /// A paused exit's terms say why nothing is sold, and what of the
    /// package held.
    #[test]
    fn a_paused_exit_says_so() {
        let state = scratch("paused");
        let mut terms = terms_of(NPUB, "An exit");
        terms["methods"] = json!([]);
        terms["paused"] = json!(true);
        terms["you"]["package"] =
            json!({ "id": "p0123456789abcdef", "standing": "paused", "bytes_left": 5, "until": null, "members": [] });
        let (ended, out, err, _) = against(&format!("terms {NPUB}"), vec![ok(&terms)], &state);
        assert_eq!(ended, DONE, "{err}");
        assert!(out.contains("paid with: nothing just now (the exit is paused"), "{out}");
        assert!(out.contains("  paused: 5 bytes left, with no end"), "{out}");
    }

    const RIGHT: &str = "lnbc15u1p5qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
    const DEAR: &str = "lnbc1500u1p5qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";

    #[test]
    fn an_exit_is_not_taken_at_its_word_for_what_is_to_be_paid() {
        let state = scratch("word");
        let created = |body: &Value| http::testing::json("201 Created", &body.to_string());
        // An invoice for more than the price its own terms name: not shown.
        let line = format!("buy {NPUB} 1gb --invoice --no-wait");
        let (ended, out, err, _) =
            against(&line, vec![ok(&terms_of(NPUB, "An exit")), created(&waiting(DEAR, 1500))], &state);
        assert_eq!(ended, FAILED, "{out}");
        assert!(err.contains("asks for 150000 sat, and the price is 1500 sat: nothing is shown to be paid"), "{err}");
        assert!(!out.contains(DEAR) && !out.contains('█'), "{out}");
        // The price raised between its terms and its order: not shown either.
        let (ended, out, err, _) =
            against(&line, vec![ok(&terms_of(NPUB, "An exit")), created(&waiting(DEAR, 150_000))], &state);
        assert!(ended == FAILED && err.contains("is for 150000 sat, and what was ordered costs 1500 sat"), "{err}");
        assert!(!out.contains(DEAR) && !state.exists(), "and nothing of it is kept: {out}");
        // Another way to pay than was asked.
        let mut other = waiting("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 1500);
        other["method"] = json!("onchain");
        let (ended, _, err, _) = against(&line, vec![ok(&terms_of(NPUB, "An exit")), created(&other)], &state);
        assert!(ended == FAILED && err.contains("paid another way than was asked"), "{err}");
        // As it should be: shown, with a code, and written down with its price.
        let (ended, out, err, asked) =
            against(&line, vec![ok(&terms_of(NPUB, "An exit")), created(&waiting(RIGHT, 1500))], &state);
        assert_eq!(ended, DONE, "{err}");
        assert!(
            out.contains(RIGHT)
                && out.contains('█')
                && out.contains(&format!("order {ORDER}: pay this invoice of 1500 sat"))
        );
        assert!(asked[1].ends_with("{\"method\":\"bolt11\",\"package\":\"1gb\"}"), "{}", asked[1]);
        // The service is asked by its name with the port it was reached at.
        let port = asked[0].split("Host: ").nth(1).unwrap().split("\r\n").next().unwrap().to_string();
        assert!(port.starts_with(&format!("{NPUB}.fips:")) && !port.ends_with(":5170"), "{port}");
        let kept = Kept::at(Some(state.to_str().unwrap()), &|_| None);
        assert_eq!(kept.last_order(NPUB).as_deref(), Some(ORDER));
        assert_eq!(kept.order(NPUB, ORDER).unwrap()["sat"], 1500);
        // Asked about later, the same order with another price and an
        // invoice to match is not what was ordered: not shown.
        let line = format!("order {NPUB}");
        let (ended, out, err, asked) =
            against(&line, vec![ok(&terms_of(NPUB, "x")), ok(&waiting(DEAR, 150_000))], &state);
        assert_eq!((ended, asked.len()), (FAILED, 2), "{out}");
        assert!(err.contains("is for 150000 sat, and what was ordered costs 1500 sat") && !out.contains(DEAR), "{err}");
        // An order this node did not write down is held to the exit's terms.
        let other_state = scratch("word-other");
        let line = format!("order {NPUB} {ORDER}");
        let (ended, out, _, _) =
            against(&line, vec![ok(&terms_of(NPUB, "x")), ok(&waiting(DEAR, 150_000))], &other_state);
        assert!(ended == FAILED && !out.contains(DEAR), "{out}");
        let (ended, out, _, _) =
            against(&line, vec![ok(&terms_of(NPUB, "x")), ok(&waiting(RIGHT, 1500))], &other_state);
        assert!(ended == WAITING && out.contains(RIGHT), "{out}");
        // And whoever answers has to be the exit, for an order too.
        let (ended, _, err, asked) = against(&line, vec![ok(&terms_of("npub1other", "x"))], &other_state);
        assert!(ended == FAILED && asked.len() == 1 && err.contains("not the exit that was asked for"), "{err}");
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn who_answers_is_the_exit_asked_for_or_nothing_is_bought() {
        let state = scratch("who");
        // It says it is another exit; its terms are of another kind; it sells nothing.
        let other = "npub1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsg5nlgr";
        for (terms, why) in [
            (terms_of(other, "x"), "not the exit that was asked for"),
            (json!({ "version": 2, "exit": { "npub": NPUB } }), "of a kind this program does not know"),
        ] {
            let (ended, out, err, asked) = against(&format!("buy {NPUB} 1gb --token-file -"), vec![ok(&terms)], &state);
            assert!(ended == FAILED && err.contains(why) && out.is_empty(), "{err}");
            assert_eq!(asked.len(), 1, "the token was sent to nobody");
        }
        let mut closed = terms_of(NPUB, "x");
        closed["methods"] = json!(["bolt11"]);
        let (ended, _, err, asked) = against(&format!("buy {NPUB} 1gb --token-file -"), vec![ok(&closed)], &state);
        assert!(ended == FAILED && err.contains("does not take a Cashu token") && asked.len() == 1, "{err}");
        // What it says of itself is shown as plain words.
        let loud = terms_of(NPUB, "An exit\u{1b}[2J\u{9b}2J\u{202e}\nof mine");
        let (ended, out, _, _) = against(&format!("terms {NPUB}"), vec![ok(&loud)], &state);
        assert!(ended == DONE && out.starts_with("An exit[2J2J of mine, said to be in CH\n"), "{out:?}");
        assert!(!out.contains('\u{1b}') && out.contains("this node (fd99::2): in no package here"), "{out:?}");
        // And for a program as JSON that is plain ASCII, and the same value.
        let (ended, out, _, _) = against(&format!("terms {NPUB} --json"), vec![ok(&loud)], &state);
        assert!(ended == DONE && out.bytes().all(|b| b == b'\n' || (b' '..=b'~').contains(&b)), "{out:?}");
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), loud);
    }

    #[test]
    fn a_token_whose_answer_is_lost_is_sent_again_and_is_the_same_purchase() {
        let state = scratch("again");
        let bought = json!({ "order": ORDER, "paid_sat": 1500, "fee_sat": 0, "added": false, "again": true,
                             "package": { "id": PACKAGE }, "key": "ab".repeat(32) });
        let not_yet =
            http::testing::json("503 Service Unavailable", "{\"error\":\"Not known yet.\",\"code\":\"not-yet\"}");
        // An answer that is cut off, one that says not yet, and then the purchase.
        let answers =
            vec![ok(&terms_of(NPUB, "x")), b"HTTP/1.1 200 OK\r\ncontent-le".to_vec(), not_yet.clone(), ok(&bought)];
        let line = format!("buy {NPUB} 1gb --token-file -");
        let (ended, out, err, asked) = against(&line, answers, &state);
        assert_eq!(ended, DONE, "{err}");
        assert!(
            out.contains("paid: 1500 sat arrived (this token bought it before)") && out.contains("its key: abab"),
            "{out}"
        );
        assert_eq!(asked.len(), 4);
        assert!(asked[1..].iter().all(|request| request.contains("\"token\":\"cashuBtoken\"")), "the same, each time");
        // Never decided: said so, to be run again, and it ends as not known.
        let answers = [vec![ok(&terms_of(NPUB, "x"))], vec![not_yet; TRIES]].concat();
        let (ended, out, err, asked) = against(&line, answers, &state);
        assert_eq!((ended, asked.len()), (WAITING, 1 + TRIES), "{out}");
        assert!(err.contains("Run the same again, with the same token") && err.contains("not-yet"), "{err}");
        // Refused outright, in the exit's words or unread: not sent again.
        let used = http::testing::json("409 Conflict", "{\"error\":\"This token was spent.\",\"code\":\"used\"}");
        let (ended, _, err, asked) = against(&line, vec![ok(&terms_of(NPUB, "x")), used], &state);
        assert!(ended == FAILED && asked.len() == 2 && err.contains("This token was spent. (used)"), "{err}");
        let unread = b"HTTP/1.1 413 Payload Too Large\r\ncontent-type: text/plain\r\n\r\ntoo long\n".to_vec();
        let (ended, _, err, asked) = against(&line, vec![ok(&terms_of(NPUB, "x")), unread], &state);
        assert!(ended == FAILED && asked.len() == 2 && err.contains("refused, with 413"), "{err}");
        let _ = std::fs::remove_dir_all(&state);
    }

    /// A token worth more than the price, at an exit that gives change:
    /// the change asked for is kept before it is sent, and what comes back
    /// is a token any wallet takes.
    #[cfg(feature = "channels")]
    #[tokio::test(flavor = "multi_thread")]
    async fn change_is_asked_for_and_comes_back_as_a_token() {
        let url = fips_exit_test_mint::start("127.0.0.1:0".parse().unwrap(), 0).await.unwrap();
        let token = fips_exit_test_mint::new_token(&url, 2000, false).await.unwrap();
        tokio::task::spawn_blocking(move || {
            let state = scratch("change");
            std::fs::create_dir_all(&state).unwrap();
            let file = state.join("token");
            std::fs::write(&file, &token).unwrap();
            let line = format!("buy {NPUB} 1gb --token-file {}", file.display());
            let mut terms = terms_of(NPUB, "x");
            terms["change"] = json!(true);
            let passed_on = change::tests::passed_on(&url);
            // The first time: the keys are asked for, and the change is
            // kept before the order goes out.
            let bought = json!({ "order": ORDER, "paid_sat": 1500, "fee_sat": 0, "added": false, "again": true,
                                 "package": { "id": PACKAGE }, "key": "ab".repeat(32) });
            let (ended, out, err, asked) = against(&line, vec![ok(&terms), ok(&passed_on), ok(&bought)], &state);
            assert_eq!(ended, DONE, "{err}");
            assert!(asked[1].starts_with("GET /v1/mints/keys"), "{}", asked[1]);
            let order: Value = serde_json::from_str(asked[2].split("\r\n\r\n").nth(1).unwrap()).unwrap();
            let outputs = order["change"]["outputs"].as_array().unwrap();
            let sum: u64 = outputs.iter().map(|output| output["amount"].as_u64().unwrap()).sum();
            assert_eq!(sum, 500, "{order}");
            assert!(out.contains("500 sat of the token are to come back as change"), "{out}");
            assert!(err.contains("no change came back: this token bought it before"), "{err}");
            // Again, with the answer the exit gives: the same outputs, not
            // asked for again, and the change unblinded.
            let kept = kept::Kept::at(Some(state.to_str().unwrap()), &|_| None);
            let entry = kept.change_of(NPUB, &change::token_id(&token)).unwrap();
            let signatures = change::tests::swapped(&url, &token, 1500, &order["change"]);
            let given = json!({ "outputs": order["change"]["outputs"], "signatures": signatures });
            let mut bought = bought;
            bought["change"] = given;
            let (ended, out, err, asked) = against(&line, vec![ok(&terms), ok(&bought)], &state);
            assert_eq!(ended, DONE, "{err}");
            let again: Value = serde_json::from_str(asked[1].split("\r\n\r\n").nth(1).unwrap()).unwrap();
            assert_eq!(again["change"], order["change"]);
            assert!(out.contains("500 sat came back as change"), "{out}");
            let home = kept.change_of(NPUB, &change::token_id(&token)).unwrap();
            assert_eq!(home["seed"], entry["seed"]);
            let written = std::fs::read_to_string(home["token_file"].as_str().unwrap()).unwrap();
            assert_eq!(written.trim(), home["home"].as_str().unwrap());
            // Any wallet takes it: the mint swaps it.
            let mint = mint::Mint::at(&url).unwrap();
            let proofs = <cashu::nuts::Token as std::str::FromStr>::from_str(written.trim())
                .unwrap()
                .proofs(&mint.keysets().unwrap())
                .unwrap();
            let id = proofs[0].keyset_id;
            mint.swap(&cashu::nuts::SwapRequest::new(proofs, change::tests::anyones(id, 500))).unwrap();
            let _ = std::fs::remove_dir_all(&state);
        })
        .await
        .unwrap();
    }

    /// A channel the exit locks where it gives change: the keys it passes
    /// on, the token sent to it with the change's outputs, the funding and
    /// the change checked and kept, and the first signature sent.
    #[cfg(feature = "channels")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_channel_is_locked_by_the_exit_where_it_gives_change() {
        let url = fips_exit_test_mint::start("127.0.0.1:0".parse().unwrap(), 100).await.unwrap();
        let token = fips_exit_test_mint::new_token(&url, 400, false).await.unwrap();
        tokio::task::spawn_blocking(move || {
            let state = scratch("channel-fund");
            std::fs::create_dir_all(&state).unwrap();
            let file = state.join("token");
            std::fs::write(&file, &token).unwrap();
            let payee = cashu::nuts::SecretKey::generate();
            let mut terms = terms_of(NPUB, "x");
            terms["change"] = json!(true);
            terms["methods"] = json!(["cashu", "channel"]);
            terms["channel"] = json!({ "draft": fips_exit_channel::DRAFT, "unit": "sat",
                                       "pubkey": payee.public_key().to_hex(), "mints": [url],
                                       "life_least": 3600, "life_most": 7 * 86_400, "capacity_most": 100_000 });
            let passed_on = change::tests::passed_on(&url);
            let at = url.clone();
            let exit = move |request: &str| -> Vec<u8> {
                let body: Value =
                    serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap_or("null")).unwrap_or_default();
                if request.starts_with("GET /v1/terms") {
                    return ok(&terms);
                }
                if request.starts_with("GET /v1/mints/keys") {
                    return ok(&passed_on);
                }
                if body.get("fund").is_none() {
                    return ok(&json!({ "channel": body["channel"], "state": "open", "balance": body["balance"] }));
                }
                // The exit's swap: the token in, the funding and the change out.
                let mint = mint::Mint::at(&at).unwrap();
                let params = fips_exit_channel::Params::from_json(&body["params"]).unwrap();
                let theirs = fips_exit_channel::Channel::between(params, mint.active().unwrap(), &payee).unwrap();
                let mut outputs = theirs.funding_messages().unwrap();
                let locked = outputs.len();
                let change: Vec<cashu::nuts::BlindedMessage> =
                    serde_json::from_value(body["fund"]["change"]["outputs"].clone()).unwrap();
                outputs.extend(change.iter().cloned());
                let read = <cashu::nuts::Token as std::str::FromStr>::from_str(body["fund"]["token"].as_str().unwrap())
                    .unwrap();
                let inputs = read.proofs(&mint.keysets().unwrap()).unwrap();
                let signatures = mint.swap(&cashu::nuts::SwapRequest::new(inputs, outputs)).unwrap();
                let funding = theirs.funded(&signatures[..locked]).unwrap();
                ok(&json!({ "channel": theirs.id(), "state": "open", "balance": 0, "funding": funding,
                            "change": { "outputs": change, "signatures": &signatures[locked..] } }))
            };
            let line = format!("channel {NPUB} open --token-file {} --sat 200", file.display());
            let (ended, out, err, asked) = against_service(&line, http::testing::service_by(4, exit), &state, None);
            assert_eq!(ended, DONE, "{out}\n{err}");
            assert!(out.contains("locked at the mint by the exit"), "{out}");
            assert!(asked[1].starts_with("GET /v1/mints/keys") && asked[2].contains("\"fund\""), "{asked:?}");
            assert!(asked[3].contains("\"balance\":0") && asked[3].contains("\"signature\""), "{}", asked[3]);
            let kept = kept::Kept::at(Some(state.to_str().unwrap()), &|_| None);
            let record = payer::Record::read(&kept.channel(NPUB).unwrap()).unwrap();
            assert!(record.by_exit && record.state == payer::State::Open);
            assert_eq!(payer::worth_of(&record.funding), record.params.funding);
            assert_eq!(payer::worth_of(&record.change), record.over);
            assert!(record.over > 0);
            // Asked about later: the first signature is sent again, should
            // it not have arrived.
            let view = json!({ "channel": record.id(), "state": "open", "balance": 0 });
            let (ended, _, err, asked) = against(&format!("channel {NPUB}"), vec![ok(&view), ok(&view)], &state);
            assert_eq!(ended, DONE, "{err}");
            assert!(asked[1].contains("\"balance\":0") && asked[1].contains("\"signature\""), "{asked:?}");
            let _ = std::fs::remove_dir_all(&state);
        })
        .await
        .unwrap();
    }

    /// A channel the exit turned away before anything went to the mint is
    /// not kept; one whose locking is under way is, to be run again.
    #[cfg(feature = "channels")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_channel_the_exit_did_not_lock_is_kept_only_where_it_may_have() {
        let url = fips_exit_test_mint::start("127.0.0.1:0".parse().unwrap(), 0).await.unwrap();
        let token = fips_exit_test_mint::new_token(&url, 400, false).await.unwrap();
        tokio::task::spawn_blocking(move || {
            let state = scratch("channel-fund-not");
            std::fs::create_dir_all(&state).unwrap();
            let file = state.join("token");
            std::fs::write(&file, &token).unwrap();
            let mut terms = terms_of(NPUB, "x");
            terms["change"] = json!(true);
            terms["methods"] = json!(["cashu", "channel"]);
            terms["channel"] = json!({ "draft": fips_exit_channel::DRAFT, "unit": "sat",
                                       "pubkey": cashu::nuts::SecretKey::generate().public_key().to_hex(),
                                       "mints": [url], "life_least": 3600, "life_most": 7 * 86_400,
                                       "capacity_most": 100_000 });
            let passed_on = change::tests::passed_on(&url);
            let line = format!("channel {NPUB} open --token-file {} --sat 200", file.display());
            let kept = kept::Kept::at(Some(state.to_str().unwrap()), &|_| None);
            let refused =
                http::testing::json("400 Bad Request", "{\"error\":\"Not that change.\",\"code\":\"change\"}");
            let (ended, _, err, _) = against(&line, vec![ok(&terms), ok(&passed_on), refused], &state);
            assert!(ended == FAILED && err.contains("set aside"), "{err}");
            assert!(kept.channel(NPUB).is_none());
            assert_eq!(kept.channels_over(NPUB).len(), 1, "the key is set aside, not thrown away");
            let not_yet =
                http::testing::json("503 Service Unavailable", "{\"error\":\"Not known yet.\",\"code\":\"not-yet\"}");
            let (ended, _, err, _) = against(&line, vec![ok(&terms), ok(&passed_on), not_yet], &state);
            assert_eq!(ended, WAITING, "{err}");
            let record = payer::Record::read(&kept.channel(NPUB).unwrap()).unwrap();
            assert!(record.by_exit && record.state == payer::State::Locking);
            // Turned away now, after a run that may have had it locked: kept.
            let refused = http::testing::json("400 Bad Request", "{\"error\":\"No.\",\"code\":\"change\"}");
            let (ended, _, err, _) = against(&format!("channel {NPUB} open"), vec![refused], &state);
            assert!(ended == FAILED && err.contains("what is kept of it stays"), "{err}");
            assert!(kept.channel(NPUB).is_some());
            let _ = std::fs::remove_dir_all(&state);
        })
        .await
        .unwrap();
    }

    /// Change turned away by the exit untouched is let go, and the same token
    /// asks anew; change that may have been swapped for is asked for again
    /// whatever the terms say, and unblinded.
    #[cfg(feature = "channels")]
    #[tokio::test(flavor = "multi_thread")]
    async fn change_turned_away_is_asked_anew_and_change_swapped_for_is_never_lost() {
        let url = fips_exit_test_mint::start("127.0.0.1:0".parse().unwrap(), 0).await.unwrap();
        let token = fips_exit_test_mint::new_token(&url, 2000, false).await.unwrap();
        tokio::task::spawn_blocking(move || {
            let state = scratch("change-again");
            std::fs::create_dir_all(&state).unwrap();
            let file = state.join("token");
            std::fs::write(&file, &token).unwrap();
            let line = format!("buy {NPUB} 1gb --token-file {}", file.display());
            let mut terms = terms_of(NPUB, "x");
            terms["change"] = json!(true);
            let passed_on = change::tests::passed_on(&url);
            let kept = kept::Kept::at(Some(state.to_str().unwrap()), &|_| None);
            let id = change::token_id(&token);
            let refused =
                http::testing::json("400 Bad Request", "{\"error\":\"Not that change.\",\"code\":\"change\"}");
            let (ended, _, err, _) = against(&line, vec![ok(&terms), ok(&passed_on), refused], &state);
            assert_eq!(ended, FAILED, "{err}");
            assert!(kept.change_of(NPUB, &id).is_none(), "let go");
            // Lost on the way: kept, and asked for again with the terms
            // saying nothing of change any more.
            let lost = b"HTTP/1.1 200 OK\r\ncontent-le".to_vec();
            let not_yet =
                http::testing::json("503 Service Unavailable", "{\"error\":\"Not known yet.\",\"code\":\"not-yet\"}");
            let answers = [vec![ok(&terms), ok(&passed_on), lost], vec![not_yet; TRIES - 1]].concat();
            let (ended, _, _, asked) = against(&line, answers, &state);
            assert_eq!(ended, WAITING);
            let order: Value = serde_json::from_str(asked[2].split("\r\n\r\n").nth(1).unwrap()).unwrap();
            assert_eq!(kept.change_of(NPUB, &id).unwrap()["touched"], true);
            let refused = http::testing::json("400 Bad Request", "{\"error\":\"No.\",\"code\":\"change\"}");
            let (ended, _, _, _) = against(&line, vec![ok(&terms_of(NPUB, "x")), refused], &state);
            assert_eq!(ended, FAILED);
            assert!(kept.change_of(NPUB, &id).is_some(), "never let go once it may have been swapped for");
            let signatures = change::tests::swapped(&url, &token, 1500, &order["change"]);
            let bought = json!({ "order": ORDER, "paid_sat": 1500, "fee_sat": 0, "added": false, "again": true,
                                 "package": { "id": PACKAGE },
                                 "change": { "outputs": order["change"]["outputs"], "signatures": signatures } });
            let (ended, out, err, asked) = against(&line, vec![ok(&terms_of(NPUB, "x")), ok(&bought)], &state);
            assert_eq!(ended, DONE, "{err}");
            let again: Value = serde_json::from_str(asked[1].split("\r\n\r\n").nth(1).unwrap()).unwrap();
            assert_eq!(again["change"], order["change"]);
            assert!(out.contains("500 sat came back as change"), "{out}");
            let _ = std::fs::remove_dir_all(&state);
        })
        .await
        .unwrap();
    }

    /// An exit whose key is known, as the tests' relays have its
    /// certificate; and its terms, naming the key set of `period`.
    #[cfg(feature = "find")]
    fn exit_with_tokens(period: u64) -> (String, Value) {
        let npub = find::npub_of(&tokens::tests::key_of(7));
        let mut terms = terms_of(&npub, "x");
        terms["tokens"] = json!({ "period": period, "keys": tokens::tests::certificate(period).key_set() });
        (npub, terms)
    }

    #[cfg(feature = "find")]
    fn reports_at(state: &std::path::Path, npub: &str) -> Vec<Value> {
        Kept::at(state.to_str(), &|_| None).reports(npub)
    }

    #[cfg(feature = "find")]
    #[test]
    fn a_purchase_by_invoice_asks_for_tokens_and_has_them_once_paid() {
        let state = scratch("tokens-invoice");
        let period = fips_exit_proto::tokens::period_of(now());
        let (npub, terms) = exit_with_tokens(period);
        // Among others' certificates, and its own of another period.
        let relays = vec![
            tokens::tests::certificate_event(8, period),
            tokens::tests::certificate_event(7, period + 1),
            tokens::tests::certificate_event(7, period),
        ];
        let created = |body: &Value| http::testing::json("201 Created", &body.to_string());
        let mut unsigned = paid_order();
        unsigned["tokens"] = Value::Null;
        let key = json!({ "package": { "id": PACKAGE }, "key": "ab".repeat(32) });
        let answers =
            [vec![ok(&terms), created(&waiting(RIGHT, 1500))], vec![ok(&unsigned); 1 + TOKEN_LOOKS], vec![ok(&key)]]
                .concat();
        let line = format!("buy {npub} 1gb --invoice");
        let (ended, out, err, asked) = against_with(&line, answers, &state, Some(&relays));
        assert_eq!((ended, asked.len()), (DONE, 7), "{out}{err}");
        assert!(out.contains("reading the exit's token keys on the relays"), "{out}");
        assert!(
            err.contains("its tokens are not signed yet") && err.contains(&format!("order {npub} {ORDER}")),
            "{err}"
        );
        // Kept before the order was sent, and sent with it.
        let kept = reports_at(&state, &npub);
        assert_eq!(kept.len(), 1);
        let entry = &kept[0];
        assert_eq!((&entry["order"], &entry["package"], &entry["sat"]), (&json!(ORDER), &json!(PACKAGE), &json!(1500)));
        let blinded = tokens::asked_again(entry).unwrap()["blinded"].as_array().unwrap().clone();
        assert_eq!(blinded.len(), 6);
        let body: Value = serde_json::from_str(asked[1].split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body["tokens"], json!({ "keys": tokens::tests::certificate(period).key_set(), "blinded": blinded }));
        // Asked about later, the order has its signatures.
        let mut signed = paid_order();
        signed["tokens"] = tokens::tests::signatures_for(entry);
        let line = format!("order {npub} {ORDER}");
        let (ended, out, err, _) = against(&line, vec![ok(&terms), ok(&signed)], &state);
        assert_eq!(ended, DONE, "{err}");
        assert!(out.contains("given 6 tokens, for 1500 sat: kept here"), "{out}");
        let kept = reports_at(&state, &npub);
        assert!(!tokens::waits(&kept[0]) && kept[0]["tokens"].as_array().unwrap().len() == 6, "{}", kept[0]);
        assert_eq!(tokens::counted(&kept, now()), (1, 0));
        // And asked about again, nothing more.
        let (ended, out, _, _) = against(&line, vec![ok(&terms), ok(&signed)], &state);
        assert!(ended == DONE && !out.contains("given"), "{out}");
        assert_eq!(reports_at(&state, &npub), kept);
        // An order that ends unpaid keeps nothing for its tokens.
        let other = "o00000000000000ff";
        let mut made = waiting(RIGHT, 1500);
        made["order"] = json!(other);
        let mut ended_unpaid = made.clone();
        ended_unpaid["state"] = json!("expired");
        let answers = vec![ok(&terms), created(&made), ok(&ended_unpaid)];
        let line = format!("buy {npub} 1gb --invoice");
        let relays = vec![tokens::tests::certificate_event(7, period)];
        let (ended, _, err, _) = against_with(&line, answers, &state, Some(&relays));
        assert!(ended == FAILED && err.contains("nothing was paid for it"), "{err}");
        assert_eq!(reports_at(&state, &npub), kept, "the paid purchase's stays");
        let _ = std::fs::remove_dir_all(&state);
    }

    #[cfg(feature = "find")]
    #[test]
    fn a_token_sent_again_sends_what_it_sent_the_first_time() {
        let state = scratch("tokens-again");
        let period = fips_exit_proto::tokens::period_of(now());
        let (npub, terms) = exit_with_tokens(period);
        let relays = || vec![tokens::tests::certificate_event(7, period)];
        let not_yet =
            http::testing::json("503 Service Unavailable", "{\"error\":\"Not known yet.\",\"code\":\"not-yet\"}");
        let line = format!("buy {npub} 1gb --token-file -");
        let answers = [vec![ok(&terms)], vec![not_yet; TRIES]].concat();
        let (ended, _, _, first) = against_with(&line, answers, &state, Some(&relays()));
        assert_eq!(ended, WAITING);
        let kept = reports_at(&state, &npub);
        assert_eq!((kept.len(), &kept[0]["token"]), (1, &json!(tokens::token_id("cashuBtoken"))));
        let sent = tokens::asked_again(&kept[0]).unwrap();
        let carries = |request: &str| {
            let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            body.get("tokens").cloned()
        };
        assert!(first[1..].iter().all(|request| carries(request).as_ref() == Some(&sent)), "the same, each time");
        // Run again: the same messages, and the relays are not asked.
        let bought = |tokens: Value| {
            json!({ "order": ORDER, "paid_sat": 1500, "fee_sat": 0, "added": false, "again": true,
                    "package": { "id": PACKAGE }, "key": "ab".repeat(32), "tokens": tokens })
        };
        // Answered before its tokens are signed, and with no order named:
        // the same token again asks for them.
        let mut unnamed = bought(Value::Null);
        unnamed.as_object_mut().unwrap().remove("order");
        let (ended, _, err, _) = against(&line, vec![ok(&terms), ok(&unnamed)], &state);
        assert_eq!(ended, DONE, "{err}");
        assert!(err.contains("not signed yet: the same again, with the same token, asks for them"), "{err}");
        assert!(tokens::waits(&reports_at(&state, &npub)[0]));
        let signatures = tokens::tests::signatures_for(&kept[0]);
        let answers = vec![ok(&terms), ok(&bought(signatures.clone()))];
        let (ended, out, err, again) = against_with(&line, answers, &state, Some(&Vec::new()));
        assert_eq!(ended, DONE, "{err}");
        assert_eq!(carries(&again[1]), Some(sent));
        assert!(
            !out.contains("reading the exit's token keys") && out.contains("given 6 tokens, for 1500 sat"),
            "{out}"
        );
        assert_eq!(reports_at(&state, &npub)[0]["package"], PACKAGE);
        // And once more: had, they are not asked for, nor checked again.
        let answers = vec![ok(&terms), ok(&bought(signatures))];
        let (ended, out, _, more) = against(&line, answers, &state);
        assert!(ended == DONE && carries(&more[1]).is_none() && !out.contains("given"), "{out}");
        assert_eq!(tokens::counted(&reports_at(&state, &npub), now()), (1, 0));
        // A token refused keeps nothing of what it asked for.
        let file = state.join("other");
        std::fs::write(&file, "cashuBother").unwrap();
        let used = http::testing::json("409 Conflict", "{\"error\":\"This token was spent.\",\"code\":\"used\"}");
        let line = format!("buy {npub} 1gb --token-file {}", file.display());
        let (ended, _, _, refused) = against_with(&line, vec![ok(&terms), used.clone()], &state, Some(&relays()));
        assert!(ended == FAILED && carries(&refused[1]).is_some());
        assert_eq!(reports_at(&state, &npub).len(), 1);
        // And so does one turned away unread.
        let unread = b"HTTP/1.1 413 Payload Too Large\r\ncontent-type: text/plain\r\n\r\ntoo long\n".to_vec();
        let (ended, _, err, _) = against_with(&line, vec![ok(&terms), unread], &state, Some(&relays()));
        assert!(ended == FAILED && err.contains("413"), "{err}");
        assert_eq!(reports_at(&state, &npub).len(), 1);
        // But where an answer was lost first, the exit may have taken it:
        // what was kept stays, for the same token again.
        let lost = b"HTTP/1.1 200 OK\r\ncontent-le".to_vec();
        let answers = vec![ok(&terms), lost, used];
        let (ended, _, _, _) = against_with(&line, answers, &state, Some(&relays()));
        assert_eq!(ended, FAILED);
        let kept = reports_at(&state, &npub);
        let other = kept.iter().find(|kept| kept["token"] == tokens::token_id("cashuBother")).unwrap();
        assert!(tokens::waits(other));
        // Sent again once the exit signs with other keys: refused, and what
        // was kept is dropped, for the same again to ask for new tokens.
        let other_keys = http::testing::json(
            "409 Conflict",
            "{\"error\":\"The tokens are for other keys.\",\"code\":\"token-keys\"}",
        );
        let (ended, _, err, again) = against(&line, vec![ok(&terms), other_keys], &state);
        assert!(ended == FAILED && err.contains("the same again asks for new tokens"), "{err}");
        assert_eq!(carries(&again[1]), tokens::asked_again(other));
        assert!(!reports_at(&state, &npub).iter().any(|kept| kept["token"] == tokens::token_id("cashuBother")));
        let _ = std::fs::remove_dir_all(&state);
    }

    #[cfg(feature = "find")]
    #[test]
    fn a_purchase_without_tokens_is_said_and_kept_so() {
        let state = scratch("tokens-without");
        let period = fips_exit_proto::tokens::period_of(now());
        let (npub, with) = exit_with_tokens(period);
        let mut other_keys = with.clone();
        other_keys["tokens"]["keys"] = json!("ab".repeat(32));
        let mut none = with.clone();
        none.as_object_mut().unwrap().remove("tokens");
        let mut old = with.clone();
        old["tokens"]["period"] = json!(period - 2);
        let certificate = || vec![tokens::tests::certificate_event(7, period)];
        let bought = json!({ "order": ORDER, "paid_sat": 1500, "fee_sat": 0, "added": false, "again": false,
                             "package": { "id": PACKAGE }, "key": "ab".repeat(32) });
        for (n, (terms, relays, why, by_exit)) in [
            (&with, Some(vec![]), "no relay has the exit's certificate of its token keys", true),
            (&other_keys, Some(certificate()), "the exit's token keys are not those on the relays", true),
            (&none, Some(certificate()), "the exit's token keys are not those on the relays", true),
            (&none, Some(vec![]), "the exit gives no tokens", true),
            (&old, Some(certificate()), "the exit's terms name token keys of another period", false),
            // No relay answered: this node's network may reach none.
            (&with, None, "no relay has the exit's certificate of its token keys", false),
        ]
        .into_iter()
        .enumerate()
        {
            let file = state.join(format!("token-{n}"));
            std::fs::create_dir_all(&state).unwrap();
            std::fs::write(&file, format!("cashuBtoken{n}")).unwrap();
            let line = format!("buy {npub} 1gb --token-file {}", file.display());
            let answers = vec![ok(terms), ok(&bought)];
            let (ended, _, err, asked) = match relays {
                Some(relays) => against_with(&line, answers, &state, Some(&relays)),
                None => against(&line, answers, &state),
            };
            assert_eq!(ended, DONE, "{why}: {err}");
            assert!(err.contains(why) && err.contains("without tokens"), "{why}: {err}");
            assert!(!asked[1].contains("\"tokens\""), "{why}: none asked for");
            let kept = reports_at(&state, &npub);
            let entry = kept.iter().find(|kept| kept["token"] == tokens::token_id(&format!("cashuBtoken{n}"))).unwrap();
            assert!(entry["why"].as_str().unwrap().starts_with(why), "{entry}");
            assert_eq!(
                (&entry["tokens"], &entry["by_exit"], &entry["package"]),
                (&json!([]), &json!(by_exit), &json!(PACKAGE))
            );
        }
        // What may be this node's doing does not count against the exit.
        assert_eq!(tokens::counted(&reports_at(&state, &npub), now()), (0, 4));
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn asking_about_an_order_replaces_nobodys_key() {
        let state = scratch("keys");
        let kept = Kept::at(Some(state.to_str().unwrap()), &|_| None);
        // Paid when it is asked about, with no key of its package kept
        // here: said, and no key is asked for. One may be held elsewhere.
        let line = format!("order {NPUB} {ORDER}");
        let (ended, out, err, asked) = against(&line, vec![ok(&terms_of(NPUB, "x")), ok(&paid_order())], &state);
        assert_eq!((ended, asked.len()), (DONE, 2), "{err}");
        assert!(out.contains("paid: 1500 sat arrived") && !out.contains("its key"), "{out}");
        assert!(err.contains(&format!("key {NPUB} --new {ORDER}")) && err.contains("opens nothing then"), "{err}");
        assert_eq!(kept.key(NPUB), None);
        // Waited for, and paid meanwhile: its key is asked for, once.
        let key = json!({ "key": "ab".repeat(32), "package": { "id": PACKAGE, "you": true } });
        let answers = vec![ok(&terms_of(NPUB, "x")), ok(&waiting(RIGHT, 1500)), ok(&paid_order()), ok(&key)];
        let (ended, out, err, asked) = against(&format!("{line} --wait"), answers, &state);
        assert_eq!((ended, asked.len()), (DONE, 4), "{out} {err}");
        assert!(
            asked[3].starts_with(&format!("POST /v1/orders/{ORDER}/key ")) && out.contains("its key: abab"),
            "{out}"
        );
        assert_eq!(kept.key(NPUB), Some((PACKAGE.to_string(), "ab".repeat(32))));
        // Another package's key, given and used: that one is used here from
        // now on, said so, and the first is kept still.
        let (other, other_key) = ("p00000000000000ff", "cd".repeat(32));
        let file = state.join("friend");
        std::fs::write(&file, &other_key).unwrap();
        let theirs =
            json!({ "id": other, "standing": "live", "bytes_left": 5, "until": null, "members": [], "you": false });
        let (ended, _, err, _) =
            against(&format!("package {NPUB} --key-file {}", file.display()), vec![ok(&theirs)], &state);
        assert!(
            ended == DONE && err.contains(&format!("The key of {PACKAGE} is kept still: --package {PACKAGE}")),
            "{err}"
        );
        assert_eq!(kept.key(NPUB), Some((other.to_string(), other_key)));
        let (ended, out, _, _) = against(&format!("key {NPUB} --package {PACKAGE}"), vec![], &state);
        assert_eq!((ended, out), (DONE, format!("{}\n", "ab".repeat(32))));
        // The first order, asked about again: its package's key is kept, and stays.
        let (ended, _, err, asked) = against(&line, vec![ok(&terms_of(NPUB, "x")), ok(&paid_order())], &state);
        assert!(ended == DONE && asked.len() == 2 && !err.contains("--new"), "{err}");
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn an_order_is_not_waited_for_without_end() {
        let state = scratch("wait");
        // The exit answers once, and then no more: after a while, not known.
        let line = format!("order {NPUB} {ORDER} --wait");
        let began = std::time::Instant::now();
        let (ended, out, err, _) = against(&line, vec![ok(&terms_of(NPUB, "x")), ok(&waiting(RIGHT, 1500))], &state);
        assert_eq!(ended, WAITING, "{out} {err}");
        assert!(
            err.contains("the exit has stopped answering") && err.contains(&format!("order {NPUB} {ORDER}")),
            "{err}"
        );
        assert!(began.elapsed() < Duration::from_secs(20));
        // Long after its end, an order that is still not decided is not either.
        let mut old = waiting(RIGHT, 1500);
        old["expires"] = json!(now() - LATE - 10);
        let mut checking = old.clone();
        checking["state"] = json!("checking");
        let answers = vec![ok(&terms_of(NPUB, "x")), ok(&old), ok(&checking), ok(&checking)];
        let (ended, _, err, _) = against(&line, answers, &state);
        assert!(ended == WAITING && err.contains("not decided long after its end"), "{err}");
        // By this node's clock it had ended when it was shown: said, and shown.
        assert!(err.contains("by this node's clock the order has ended already"), "{err}");
    }

    #[test]
    fn a_price_and_a_refusal_for_a_person() {
        assert_eq!(
            (sat_of(2_000_000), sat_of(1500), sat_of(0)),
            ("2000 sat".into(), "1.500 sat".into(), "0 sat".into())
        );
        let answer = |body: Value| Answer { status: 409, body };
        assert_eq!(
            refusal(&answer(json!({ "error": "This token\x1b[2J was spent.", "code": "used" }))),
            "This token[2J was spent. (used)"
        );
        assert_eq!(refusal(&answer(json!({ "error": "no package has that key" }))), "no package has that key");
        assert_eq!(refusal(&answer(json!({}))), "the exit refused, with 409");
    }
}
