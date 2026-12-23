//! What this program keeps from one run to the next, for each exit: the
//! orders it made there, and the keys of the packages it bought.
//!
//! An order paid by invoice or on the chain is reached again by its name
//! only, and a package is managed by its key only: neither can be asked of
//! the exit by a node that has lost it. So both are written down, in a
//! file that is its owner's alone, for whoever has a package's key
//! manages the package.
//!
//! ```text
//! { "package": "p…",                                   the package used here when none is named
//!   "keys":    [ { "package": "p…", "key": "…" } ],     a key for each package, the newest last
//!   "orders":  [ { "order": "o…", "method", "package": <what was ordered>, "sat", "at" } ],
//!   "bought":  [ { "package": "p…", "by": "<order or channel>", "sat" } ],   what was paid into each package
//!   "reports": [ { "order", "package", "at", "sat", "key", "asked", "tokens", "certificate", "sent", ... } ] }
//! ```
//!
//! `bought` is what weighs a package in this node's own history
//! (docs/reputation.md): of each purchase, once, by what made it, so that
//! one told again, or a channel's balance grown, takes the place of what
//! was kept of it.
//!
//! `reports` is what each purchase was given to report a problem with the
//! exit (docs/reputation.md, *What the client keeps*): its report key, and
//! its tokens, or why it has none. Written before an order that asks for
//! tokens is sent, as what unblinds them is nowhere else; see `tokens`.
//!
//! A build that pays by channel keeps more, and what it keeps then is
//! money: the channel under way with its key and its proofs, and of those
//! that are over what came home of each, as a token.
//!
//! ```text
//!   "channel":  { "channel": "<its name>", "state", "key", "params", ... }   see `payer::Record`
//!   "channels": [ { "channel", "mint", "how", "home_sat", "token", "ended" } ]   the newest last
//! ```

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::show::{is_key, is_order_id, is_package_id};

/// How many orders are remembered for an exit, how many keys, and how
/// many purchases' sat: the newest.
const ORDERS: usize = 20;
const KEYS: usize = 32;
const BOUGHT: usize = 100;
/// What each purchase was given to report with is kept for 90 days after
/// it, as a report can be made or replaced until then; for 100 purchases
/// at most, the newest.
pub const REPORTS_KEPT: u64 = 90 * 86_400;
const REPORTS: usize = 100;
/// How many channels that are over are remembered, with what came home of
/// each: those whose token is in a file of its own as well. One that was
/// set aside with its key, or whose token is nowhere else, is not counted
/// and is never dropped. And how many balances of one that is under way.
#[cfg(feature = "channels")]
const CHANNELS: usize = 8;
/// How many purchases' change is kept: what unblinds it, and where it went.
#[cfg(feature = "channels")]
const CHANGE: usize = 32;
#[cfg(feature = "channels")]
const SIGNED: usize = 4096;

/// On Android, what is kept is changed by one call at a time in this
/// process: Rust's std has no file lock there. Elsewhere the directory's
/// lock keeps threads apart as it keeps processes apart (each call opens
/// the lock file anew), and this is not taken.
#[cfg(target_os = "android")]
static HERE: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// Each temporary file of a token has a name of its own.
#[cfg(feature = "channels")]
static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// What keeps other writers out of `dir` while it is held.
struct Held {
    _file: std::fs::File,
    #[cfg(target_os = "android")]
    _here: std::sync::MutexGuard<'static, ()>,
}

/// Hold `dir`: its lock file, locked. On Android, where there is no file
/// lock, the process's own lock: a phone's app is the one process that
/// keeps in its own directory, which no other app can write.
fn hold(dir: &Path) -> Result<Held, String> {
    let failed = |what: &Path, e: std::io::Error| format!("{}: {e}", what.display());
    #[cfg(target_os = "android")]
    let here = HERE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let lock = dir.join(".lock");
    let file = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&lock);
    let file = file.map_err(|e| failed(&lock, e))?;
    match file.lock() {
        Ok(()) => {}
        #[cfg(target_os = "android")]
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
        Err(e) => return Err(failed(&lock, e)),
    }
    Ok(Held {
        _file: file,
        #[cfg(target_os = "android")]
        _here: here,
    })
}

/// The exits `find` listed, when it first did and when last: one a line,
/// `<npub> <first> <last>` (unix seconds), in [`Kept`]'s directory.
const SEEN: &str = "seen";
/// Exits noted at most: those listed last.
const SEEN_KEPT: usize = 1000;
/// Bitcoin's block headers had from the explorers, for the age of exits
/// ([`crate::explorer`]): "<height> <header, hex>" a line, the highest
/// first, so many at most.
#[cfg(feature = "headers")]
const HEADERS: &str = "headers";
#[cfg(feature = "headers")]
const HEADERS_KEPT: usize = 10_000;
/// The newest list of each operator `find` showed as running an exit, and
/// when it last did (docs/reputation.md, phase 5): JSON, in [`Kept`]'s
/// directory.
#[cfg(feature = "find")]
const OPERATORS: &str = "operators";
/// Operators kept at most: those shown last, and every one that an exit in
/// this node's own history names in its advert besides.
#[cfg(feature = "find")]
const OPERATORS_KEPT: usize = 100;

/// Where things are kept, if anywhere.
#[derive(Debug, Clone, PartialEq)]
pub struct Kept {
    dir: Option<PathBuf>,
}

/// A kept list, when it was last shown, and the exits of this node's own
/// history whose newest advert names its operator ("runs", keys in hex, as
/// fips2go keeps them too): kept for good while there are any.
#[cfg(feature = "find")]
struct Entry {
    known: crate::operators::Known,
    shown: u64,
    runs: Vec<String>,
}

/// A kept list as [`Kept::lists`] reads one: written back into a list's tags
/// and read as a relay's would be, so that what is kept is held to the same
/// form.
/// For each exit of this node's own history whose advert was read, the
/// operator its newest advert names, or none, and that advert's date: what
/// decides each list's "runs". Kept as "named" in the file, so that an
/// older advert a relay serves again does not count.
#[cfg(feature = "find")]
type Named = HashMap<String, (Option<String>, u64)>;

/// The "named" of a kept file; of one written without it, what its lists'
/// "runs" say, as of no date, so that any advert read decides again. An
/// entry out of its form is passed over.
#[cfg(feature = "find")]
fn named_of(kept: &Value, entries: &[Entry]) -> Named {
    use fips_exit_proto::operator::is_key;
    let Some(named) = kept.get("named").and_then(Value::as_object) else {
        return entries
            .iter()
            .flat_map(|entry| entry.runs.iter().map(|exit| (exit.clone(), (Some(entry.known.operator.clone()), 0))))
            .collect();
    };
    named
        .iter()
        .filter_map(|(exit, value)| {
            let at = value["at"].as_u64()?;
            let operator = match value.get("operator")? {
                Value::Null => None,
                Value::String(operator) if is_key(operator) => Some(operator.clone()),
                _ => return None,
            };
            is_key(exit).then(|| (exit.clone(), (operator, at)))
        })
        .collect()
}

#[cfg(feature = "find")]
fn entry_of(value: &Value) -> Option<Entry> {
    use fips_exit_proto::operator::{D_TAG, List, is_key};
    let operator = value["operator"].as_str().filter(|key| is_key(key))?;
    let id = value["id"].as_str().filter(|id| is_key(id))?;
    let created_at = value["created_at"].as_u64()?;
    let mut tags = vec![vec!["d".to_string(), D_TAG.to_string()]];
    for name in ["name", "about"] {
        let text = value[name].as_str()?;
        if !text.is_empty() {
            tags.push(vec![name.to_string(), text.to_string()]);
        }
    }
    for exit in value["exits"].as_array()? {
        tags.push(vec!["p".to_string(), exit.as_str()?.to_string()]);
    }
    let list = List::read(&tags, created_at, created_at)?;
    let known = crate::operators::Known { operator: operator.to_string(), created_at, id: id.to_string(), list };
    // What an older program kept has none: kept like any other then, until
    // the next search says. One that is there is a list of keys, or the
    // whole entry is passed over, as fips2go reads it.
    let runs = match value.get("runs") {
        None => Vec::new(),
        Some(runs) => runs
            .as_array()?
            .iter()
            .map(|exit| exit.as_str().filter(|key| is_key(key)).map(str::to_string))
            .collect::<Option<Vec<String>>>()?,
    };
    Some(Entry { known, shown: value["shown"].as_u64()?, runs })
}

impl Kept {
    /// In `named`, the directory the caller named; or in the user's own
    /// state directory (`$XDG_STATE_HOME`, else `~/.local/state`). Nowhere
    /// if there is none of those.
    pub fn at(named: Option<&str>, env: &dyn Fn(&str) -> Option<String>) -> Kept {
        let absolute = |path: String| Some(PathBuf::from(path)).filter(|path| path.is_absolute());
        let dir = match named {
            Some(dir) => Some(PathBuf::from(dir)),
            None => env("XDG_STATE_HOME")
                .and_then(absolute)
                .or_else(|| env("HOME").and_then(absolute).map(|home| home.join(".local/state")))
                .map(|state| state.join("fips-exit-pay")),
        };
        Kept { dir }
    }

    /// The exits there is a file of: their npubs, in order.
    pub fn exits(&self) -> Vec<String> {
        let Some(entries) = self.dir.as_ref().and_then(|dir| std::fs::read_dir(dir).ok()) else { return Vec::new() };
        let mut npubs: Vec<String> = entries
            .filter_map(|entry| {
                let name = entry.ok()?.file_name().into_string().ok()?;
                let npub = name.strip_suffix(".json")?;
                crate::identity::npub_key(npub).is_some().then(|| npub.to_string())
            })
            .collect();
        npubs.sort();
        npubs
    }

    /// The file of the exit `npub`, which is an npub: letters and digits.
    pub fn file(&self, npub: &str) -> Option<PathBuf> {
        self.dir.as_ref().map(|dir| dir.join(format!("{npub}.json")))
    }

    /// What is kept for `npub`: an object, empty where there is no file.
    /// A file that is there and cannot be read as one is said, not taken
    /// for nothing.
    fn load(&self, npub: &str) -> Result<Value, String> {
        let Some(file) = self.file(npub) else { return Ok(json!({})) };
        let odd = |why: String| format!("{} is not what this program keeps ({why})", file.display());
        match std::fs::read(&file) {
            Ok(bytes) => serde_json::from_slice::<Value>(&bytes)
                .map_err(|e| odd(e.to_string()))
                .and_then(|kept| if kept.is_object() { Ok(kept) } else { Err(odd("no object".into())) }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
            Err(e) => Err(odd(e.to_string())),
        }
    }

    /// What is kept for `npub`, to be read: nothing where there is nothing
    /// that can be.
    pub fn read(&self, npub: &str) -> Value {
        self.load(npub).unwrap_or_else(|_| json!({}))
    }

    /// The key kept for `package` at `npub`.
    pub fn key_of(&self, npub: &str, package: &str) -> Option<String> {
        let kept = self.read(npub);
        let keys = kept["keys"].as_array()?;
        let key = keys.iter().rev().find(|kept| kept["package"] == package)?["key"].as_str()?;
        is_key(key).then(|| key.to_string())
    }

    /// The package used at `npub` when none is named, and its key.
    pub fn key(&self, npub: &str) -> Option<(String, String)> {
        let package = self.read(npub)["package"].as_str().filter(|id| is_package_id(id))?.to_string();
        let key = self.key_of(npub, &package)?;
        Some((package, key))
    }

    /// The order `id` as it was kept at `npub`, when it was made.
    pub fn order(&self, npub: &str, id: &str) -> Option<Value> {
        self.read(npub)["orders"].as_array()?.iter().rev().find(|kept| kept["order"] == id).cloned()
    }

    /// The newest order kept for `npub`.
    pub fn last_order(&self, npub: &str) -> Option<String> {
        let kept = self.read(npub);
        let id = kept["orders"].as_array()?.last()?["order"].as_str()?;
        is_order_id(id).then(|| id.to_string())
    }

    /// Keep for `npub` what `change` makes of what is kept. The file it is
    /// in: its owner's alone, and whole or not there. One run at a time:
    /// what another keeps meanwhile is not lost.
    fn change(&self, npub: &str, change: impl FnOnce(&mut Value)) -> Result<PathBuf, String> {
        let dir = self.dir.as_ref().ok_or("there is nowhere to keep it (no HOME): name a directory with --state")?;
        let file = dir.join(format!("{npub}.json"));
        let failed = |what: &Path, e: std::io::Error| format!("{}: {e}", what.display());
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| failed(dir, e))?;
        let _held = hold(dir)?;
        // A file that is there and is not this program's is left as it is.
        let mut kept = self.load(npub).map_err(|why| format!("{why}: it is left as it is"))?;
        change(&mut kept);
        let new = dir.join(format!(".{npub}.json.{}", std::process::id()));
        let written = (|| {
            let mut out = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&new)?;
            // A file left by a run that died is this user's, and may be
            // wider than it should: narrowed before anything is in it.
            out.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            out.write_all(serde_json::to_string_pretty(&kept).unwrap_or_default().as_bytes())?;
            out.write_all(b"\n")?;
            out.sync_all()?;
            std::fs::rename(&new, &file)
        })();
        written.map_err(|e| {
            let _ = std::fs::remove_file(&new);
            failed(&file, e)
        })?;
        Ok(file)
    }

    /// The block headers kept: each checked again as it is read, its work
    /// within its target ([`fips_exit_proto::stamp::proof_of_work`]), and a
    /// line that is not one passed over. None kept, none had.
    #[cfg(feature = "headers")]
    pub fn headers(&self) -> HashMap<u32, [u8; 80]> {
        use fips_exit_proto::stamp;
        let Some(text) = self.dir.as_ref().and_then(|dir| std::fs::read_to_string(dir.join(HEADERS)).ok()) else {
            return HashMap::new();
        };
        let unhex = |text: &str| -> Option<[u8; 80]> {
            let bytes: Option<Vec<u8>> =
                (0..text.len()).step_by(2).map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok()).collect();
            bytes?.try_into().ok()
        };
        text.lines()
            .filter_map(|line| {
                let (height, header) = line.split_once(' ')?;
                let header = unhex(header).filter(|header| stamp::proof_of_work(header, &stamp::MOST_TARGET))?;
                Some((height.parse().ok()?, header))
            })
            .collect()
    }

    /// Keep `more` headers beside those kept, as had from the explorers and
    /// a day old ([`crate::explorer::lasting`]). Nowhere to keep them,
    /// nothing kept.
    #[cfg(feature = "headers")]
    pub fn keep_headers(&self, more: &[(u32, [u8; 80])]) -> Result<(), String> {
        let Some(dir) = self.dir.as_ref() else { return Ok(()) };
        if more.is_empty() {
            return Ok(());
        }
        let file = dir.join(HEADERS);
        let failed = |what: &Path, e: std::io::Error| format!("{}: {e}", what.display());
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| failed(dir, e))?;
        let _held = hold(dir)?;
        let mut headers = self.headers();
        headers.extend(more.iter().copied());
        let mut kept: Vec<(u32, [u8; 80])> = headers.into_iter().collect();
        kept.sort_by_key(|(height, _)| std::cmp::Reverse(*height));
        kept.truncate(HEADERS_KEPT);
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let text: String = kept.iter().map(|(height, header)| format!("{height} {}\n", hex(header))).collect();
        let new = dir.join(format!(".{HEADERS}.{}", std::process::id()));
        let written = (|| {
            let mut out = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&new)?;
            out.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            out.write_all(text.as_bytes())?;
            out.sync_all()?;
            std::fs::rename(&new, &file)
        })();
        written.map_err(|e| {
            let _ = std::fs::remove_file(&new);
            failed(&file, e)
        })
    }

    /// Note that `find` listed the exits `npubs` at `now`; when it first
    /// listed each, as noted. Nothing noted, nothing said, where there is
    /// nowhere to keep it.
    pub fn seen(&self, npubs: &[&str], now: u64) -> Result<HashMap<String, u64>, String> {
        let Some(dir) = self.dir.as_ref() else { return Ok(HashMap::new()) };
        let file = dir.join(SEEN);
        let failed = |what: &Path, e: std::io::Error| format!("{}: {e}", what.display());
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| failed(dir, e))?;
        let _held = hold(dir)?;
        let mut noted: HashMap<String, (u64, u64)> = HashMap::new();
        match std::fs::read_to_string(&file) {
            Ok(text) => {
                for line in text.lines() {
                    let words: Vec<&str> = line.split_ascii_whitespace().collect();
                    if let [npub, first, last] = words[..]
                        && npub.starts_with("npub1")
                        && npub.bytes().all(|b| b.is_ascii_alphanumeric())
                        && let (Ok(first), Ok(last)) = (first.parse::<u64>(), last.parse::<u64>())
                    {
                        noted.insert(npub.to_string(), (first.min(last), last));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(failed(&file, e)),
        }
        for npub in npubs {
            let seen = noted.entry(npub.to_string()).or_insert((now, now));
            seen.1 = seen.1.max(now);
        }
        let firsts = npubs.iter().filter_map(|npub| Some((npub.to_string(), noted.get(*npub)?.0))).collect();
        let mut kept: Vec<(String, (u64, u64))> = noted.into_iter().collect();
        kept.sort_by(|a, b| b.1.1.cmp(&a.1.1).then_with(|| a.0.cmp(&b.0)));
        kept.truncate(SEEN_KEPT);
        let text: String = kept.iter().map(|(npub, (first, last))| format!("{npub} {first} {last}\n")).collect();
        let new = dir.join(format!(".{SEEN}.{}", std::process::id()));
        let written = (|| {
            let mut out = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&new)?;
            out.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            out.write_all(text.as_bytes())?;
            out.sync_all()?;
            std::fs::rename(&new, &file)
        })();
        written.map_err(|e| {
            let _ = std::fs::remove_file(&new);
            failed(&file, e)
        })?;
        Ok(firsts)
    }

    /// The operators' lists kept: each one as it was when kept, and when
    /// its operator was last shown as running an exit. One that is not in
    /// its form is passed over. Nothing kept, nothing said; a file that is
    /// there and cannot be read is said.
    #[cfg(feature = "find")]
    pub fn lists(&self) -> Result<Vec<(crate::operators::Known, u64)>, String> {
        Ok(self.entries()?.into_iter().map(|entry| (entry.known, entry.shown)).collect())
    }

    #[cfg(feature = "find")]
    fn entries(&self) -> Result<Vec<Entry>, String> {
        Ok(self.state()?.0)
    }

    /// The lists kept, and what this node's exits named ([`Named`]).
    #[cfg(feature = "find")]
    fn state(&self) -> Result<(Vec<Entry>, Named), String> {
        let Some(dir) = self.dir.as_ref() else { return Ok(Default::default()) };
        let file = dir.join(OPERATORS);
        let text = match std::fs::read_to_string(&file) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
            Err(e) => return Err(format!("{}: {e}", file.display())),
        };
        let kept: Value = serde_json::from_str(&text)
            .map_err(|e| format!("{} is not what this program keeps ({e})", file.display()))?;
        let entries: Vec<Entry> =
            kept["lists"].as_array().map(|lists| lists.iter().filter_map(entry_of).collect()).unwrap_or_default();
        let named = named_of(&kept, &entries);
        Ok((entries, named))
    }

    /// Keep `lists`, which hold, where each is newer than what is kept of its
    /// operator: of the operators kept already, and of those in `shown`,
    /// which `find` showed as running an exit at `now`. Then the 100 shown
    /// last, and every one the newest advert of an exit of this node's own
    /// names besides. `named_by_own` is, for each exit in this node's history
    /// (key, hex) whose newest advert `find` read, the operator that advert
    /// names, or none, and its date; `own` says whether an exit is in that
    /// history still. What those exits sign decides which lists are kept for
    /// good, one operator for each exit at most, not what a list says:
    /// operator keys cost nothing, so made-up exits and operators whose lists
    /// name this node's exits could otherwise be kept without end, pushing
    /// out the rest. An advert older than the one already counted for its
    /// exit does not count, so that one a relay serves again does not move
    /// the exit back; and the operator taking the exit off its list does not
    /// make its newer list one to drop while the exit still names it, which
    /// a relay's older list would then undo.
    #[cfg(feature = "find")]
    pub fn keep_lists(
        &self,
        lists: &[&crate::operators::Known],
        shown: &[&str],
        named_by_own: &Named,
        own: &dyn Fn(&str) -> bool,
        now: u64,
    ) -> Result<(), String> {
        let Some(dir) = self.dir.as_ref() else { return Ok(()) };
        let file = dir.join(OPERATORS);
        let failed = |what: &Path, e: std::io::Error| format!("{}: {e}", what.display());
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| failed(dir, e))?;
        let _held = hold(dir)?;
        let (entries, mut named) = self.state()?;
        let mut kept: HashMap<String, Entry> =
            entries.into_iter().map(|entry| (entry.known.operator.clone(), entry)).collect();
        for known in lists {
            match kept.get_mut(&known.operator) {
                Some(was) if known.newer(&was.known) => was.known = (*known).clone(),
                Some(_) => {}
                None if shown.contains(&known.operator.as_str()) => {
                    kept.insert(
                        known.operator.clone(),
                        Entry { known: (*known).clone(), shown: now, runs: Vec::new() },
                    );
                }
                None => {}
            }
        }
        for operator in shown {
            if let Some(was) = kept.get_mut(*operator) {
                was.shown = now;
            }
        }
        // What each exit of this node's names: by its newest advert read,
        // never by one older than what was counted already. A date counted
        // that is later than any advert may be (MAX_SKEW_SECS), read while
        // the clocks were ahead, counts no more: it would hold the exit to
        // what it named then until that date came.
        named.retain(|exit, (_, at)| own(exit) && *at <= now.saturating_add(fips_exit_proto::MAX_SKEW_SECS));
        for (exit, (operator, at)) in named_by_own {
            if own(exit) && named.get(exit).is_none_or(|(_, counted)| at >= counted) {
                named.insert(exit.clone(), (operator.clone(), *at));
            }
        }
        for entry in kept.values_mut() {
            entry.runs = named
                .iter()
                .filter(|(_, (operator, _))| operator.as_deref() == Some(entry.known.operator.as_str()))
                .map(|(exit, _)| exit.clone())
                .collect();
            entry.runs.sort();
        }
        let (mut used, mut rest): (Vec<Entry>, Vec<Entry>) =
            kept.into_values().partition(|entry| !entry.runs.is_empty());
        rest.sort_by(|a, b| b.shown.cmp(&a.shown).then_with(|| a.known.operator.cmp(&b.known.operator)));
        rest.truncate(OPERATORS_KEPT.saturating_sub(used.len()));
        used.append(&mut rest);
        used.sort_by(|a, b| a.known.operator.cmp(&b.known.operator));
        let lists: Vec<Value> = used
            .iter()
            .map(|entry| {
                let known = &entry.known;
                let mut list = json!({
                    "operator": known.operator, "created_at": known.created_at, "id": known.id,
                    "name": known.list.name, "about": known.list.about, "exits": known.list.exits,
                    "shown": entry.shown,
                });
                if !entry.runs.is_empty() {
                    list["runs"] = json!(entry.runs);
                }
                list
            })
            .collect();
        let named: serde_json::Map<String, Value> =
            named.into_iter().map(|(exit, (operator, at))| (exit, json!({ "operator": operator, "at": at }))).collect();
        let text = format!("{}\n", json!({ "lists": lists, "named": named }));
        let new = dir.join(format!(".{OPERATORS}.{}", std::process::id()));
        let written = (|| {
            let mut out = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&new)?;
            out.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            out.write_all(text.as_bytes())?;
            out.sync_all()?;
            std::fs::rename(&new, &file)
        })();
        written.map_err(|e| {
            let _ = std::fs::remove_file(&new);
            failed(&file, e)
        })
    }

    /// Keep `key` as the key of `package` at `npub`, and have that package
    /// be the one used there. The file, and the package that was used
    /// there before if it was another: its key is kept still.
    pub fn keep_key(&self, npub: &str, package: &str, key: &str) -> Result<(PathBuf, Option<String>), String> {
        let mut before = None;
        let file = self.change(npub, |kept| {
            before = kept["package"].as_str().filter(|id| *id != package && is_package_id(id)).map(str::to_string);
            let mut keys: Vec<Value> = kept["keys"].as_array().cloned().unwrap_or_default();
            keys.retain(|kept| kept["package"] != package);
            keys.push(json!({ "package": package, "key": key }));
            let from = keys.len().saturating_sub(KEYS);
            kept["keys"] = Value::Array(keys.split_off(from));
            kept["package"] = json!(package);
        })?;
        Ok((file, before))
    }

    /// Keep that `sat` were paid into `package` at `npub`, by the order or
    /// the channel named `by`: in the place of what was kept of the same
    /// before. Nothing is kept of a name not as the exit's are, or of
    /// nothing paid.
    pub fn keep_bought(&self, npub: &str, package: &str, by: &str, sat: u64) -> Result<Option<PathBuf>, String> {
        if !is_package_id(package) || by.is_empty() || by.len() > 128 || sat == 0 {
            return Ok(None);
        }
        // Told again as it is kept, as a channel's view is at each look:
        // nothing to write.
        let entry = json!({ "package": package, "by": by, "sat": sat });
        if self.read(npub)["bought"].as_array().is_some_and(|bought| bought.contains(&entry)) {
            return Ok(None);
        }
        self.change(npub, |kept| {
            let mut bought: Vec<Value> = kept["bought"].as_array().cloned().unwrap_or_default();
            bought.retain(|kept| kept["by"] != by);
            bought.push(entry);
            let from = bought.len().saturating_sub(BOUGHT);
            kept["bought"] = Value::Array(bought.split_off(from));
        })
        .map(Some)
    }

    /// The sat paid into each package at `npub`, as kept: what weighs it in
    /// this node's own history.
    pub fn bought(&self, npub: &str) -> HashMap<String, u64> {
        let mut paid: HashMap<String, u64> = HashMap::new();
        for kept in self.read(npub)["bought"].as_array().into_iter().flatten() {
            if let (Some(package), Some(sat)) =
                (kept["package"].as_str().filter(|id| is_package_id(id)), kept["sat"].as_u64())
            {
                let sum = paid.entry(package.to_string()).or_default();
                *sum = sum.saturating_add(sat);
            }
        }
        paid
    }

    /// What each purchase at `npub` was given to report with, as kept: the
    /// newest last.
    pub fn reports(&self, npub: &str) -> Vec<Value> {
        self.read(npub)["reports"].as_array().cloned().unwrap_or_default()
    }

    /// Keep for `npub` what `change` makes of what each purchase was given
    /// to report with; then drop what is older than [`REPORTS_KEPT`] at
    /// `now`, and the oldest beyond [`REPORTS`]. What `change` gives back.
    pub fn change_reports<T>(
        &self,
        npub: &str,
        now: u64,
        change: impl FnOnce(&mut Vec<Value>) -> T,
    ) -> Result<T, String> {
        let mut given = None;
        self.change(npub, |kept| {
            let mut reports: Vec<Value> = kept["reports"].as_array().cloned().unwrap_or_default();
            given = Some(change(&mut reports));
            let since = now.saturating_sub(REPORTS_KEPT);
            // A report still to go out is kept until it has gone, or until
            // it expires: a report lasts as long as its purchase is kept,
            // from its own date.
            let going = |kept: &Value| {
                kept["due"].is_u64()
                    && kept["reported"]["created_at"].as_u64().is_some_and(|at| at.saturating_add(REPORTS_KEPT) > now)
            };
            reports.retain(|kept| kept["at"].as_u64().is_some_and(|at| at >= since) || going(kept));
            // The oldest first, of those with nothing to go.
            while reports.len() > REPORTS {
                let oldest = reports.iter().position(|kept| !going(kept)).unwrap_or(0);
                reports.remove(oldest);
            }
            kept["reports"] = Value::Array(reports);
        })?;
        given.ok_or_else(|| "nothing was changed".into())
    }

    /// Keep that order `order` was made at `npub`: `made` is how it is
    /// paid, what was ordered, and its price in sat. At `now`.
    pub fn keep_order(&self, npub: &str, order: &str, made: (&str, &str, u64), now: u64) -> Result<PathBuf, String> {
        let (method, offer, sat) = made;
        self.change(npub, |kept| {
            let mut orders: Vec<Value> = kept["orders"].as_array().cloned().unwrap_or_default();
            orders.retain(|kept| kept["order"] != order);
            orders.push(json!({ "order": order, "method": method, "package": offer, "sat": sat, "at": now }));
            let from = orders.len().saturating_sub(ORDERS);
            kept["orders"] = Value::Array(orders.split_off(from));
        })
    }
}

/// What a build that pays by channel keeps beside.
#[cfg(feature = "channels")]
impl Kept {
    /// The channel under way at `npub`, as it was kept.
    pub fn channel(&self, npub: &str) -> Option<Value> {
        self.read(npub).get("channel").filter(|kept| kept.is_object()).cloned()
    }

    /// The channels at `npub` that are over, the newest last.
    pub fn channels_over(&self, npub: &str) -> Vec<Value> {
        self.read(npub)["channels"].as_array().cloned().unwrap_or_default()
    }

    /// Keep `record` as the channel under way at `npub`. Where it is the
    /// one kept already, no balance that another run signed meanwhile is
    /// lost by it. Refused where another channel is kept.
    pub fn keep_channel(&self, npub: &str, record: &Value) -> Result<PathBuf, String> {
        let (mut other, mut ended) = (false, false);
        let file = self.change(npub, |kept| {
            let mut record = record.clone();
            match kept.get("channel").filter(|before| before.is_object()) {
                Some(before) if before["channel"] == record["channel"] => {
                    let mut signed: Vec<u64> =
                        before["signed"].as_array().into_iter().flatten().filter_map(Value::as_u64).collect();
                    for balance in record["signed"].as_array().into_iter().flatten().filter_map(Value::as_u64) {
                        if !signed.contains(&balance) {
                            signed.push(balance);
                        }
                    }
                    let from = signed.len().saturating_sub(SIGNED);
                    record["signed"] = json!(signed.split_off(from));
                    record["balance"] = json!(before["balance"].as_u64().max(record["balance"].as_u64()));
                    record["paid"] = before["paid"].clone();
                }
                Some(_) => {
                    other = true;
                    return;
                }
                // One that is over is not under way again: a call that read
                // it before another ended it would write it back.
                None if kept["channels"]
                    .as_array()
                    .is_some_and(|over| over.iter().any(|end| end["channel"] == record["channel"])) =>
                {
                    ended = true;
                    return;
                }
                None => {}
            }
            kept["channel"] = record;
        })?;
        match (other, ended) {
            (true, _) => Err("another channel is kept for this exit: nothing is written over it".into()),
            (_, true) => Err("that channel is over: it is not kept as under way again".into()),
            _ => Ok(file),
        }
    }

    /// `balance` of the channel `id` at `npub` is about to be signed over:
    /// written down first. Refused where that channel is not the one kept.
    pub fn channel_signed(&self, npub: &str, id: &str, balance: u64) -> Result<(), String> {
        let mut found = false;
        self.change(npub, |kept| {
            let Some(record) = kept.get_mut("channel").filter(|record| record["channel"] == id) else { return };
            found = true;
            let mut signed: Vec<u64> =
                record["signed"].as_array().into_iter().flatten().filter_map(Value::as_u64).collect();
            signed.retain(|before| *before != balance);
            signed.push(balance);
            let from = signed.len().saturating_sub(SIGNED);
            record["signed"] = json!(signed.split_off(from));
            record["balance"] = json!(record["balance"].as_u64().unwrap_or(0).max(balance));
        })?;
        match found {
            true => Ok(()),
            false => Err("the channel is not the one kept for this exit".into()),
        }
    }

    /// The exit has the channel `id` at `balance`, as it answered: no
    /// refusal of another run's payment brings it back below that.
    pub fn channel_paid(&self, npub: &str, id: &str, balance: u64) -> Result<(), String> {
        self.change(npub, |kept| {
            if let Some(record) = kept.get_mut("channel").filter(|record| record["channel"] == id) {
                for of in ["paid", "balance"] {
                    record[of] = json!(record[of].as_u64().unwrap_or(0).max(balance));
                }
            }
        })?;
        Ok(())
    }

    /// The exit refused what was signed over last and has the channel `id`
    /// at `balance`: that is what the next payment goes on from, or what
    /// another run has paid since. What was signed is still among the
    /// balances it may be closed at.
    pub fn channel_refused(&self, npub: &str, id: &str, balance: u64) -> Result<(), String> {
        self.change(npub, |kept| {
            if let Some(record) = kept.get_mut("channel").filter(|record| record["channel"] == id) {
                let theirs = balance.max(record["paid"].as_u64().unwrap_or(0));
                record["balance"] = json!(record["balance"].as_u64().unwrap_or(0).min(theirs));
            }
        })?;
        Ok(())
    }

    /// The channel `id` at `npub` is over: it is under way no more, and
    /// `end` is kept of it, if anything is. In one write: what came home
    /// is kept before the channel's key is not.
    pub fn channel_over(&self, npub: &str, id: &str, end: Option<Value>) -> Result<PathBuf, String> {
        self.change(npub, |kept| {
            if kept["channel"]["channel"] == id
                && let Some(kept) = kept.as_object_mut()
            {
                kept.remove("channel");
            }
            if let Some(end) = end {
                let mut over: Vec<Value> = kept["channels"].as_array().cloned().unwrap_or_default();
                over.push(end);
                // Dropped, the oldest first: only what is nobody's money.
                let spare =
                    |end: &Value| end["key"].is_null() && (end["token"].is_null() || end["token_file"].is_string());
                let mut beyond = over.iter().filter(|end| spare(end)).count().saturating_sub(CHANNELS);
                over.retain(|end| {
                    let drop = beyond > 0 && spare(end);
                    beyond -= usize::from(drop);
                    !drop
                });
                kept["channels"] = Value::Array(over);
            }
        })
    }

    /// What was kept of the change asked for with the token named `token`
    /// (`change::token_id`) at `npub`.
    pub fn change_of(&self, npub: &str, token: &str) -> Option<Value> {
        self.read(npub)["change"].as_array()?.iter().find(|kept| kept["token"] == token).cloned()
    }

    /// Keep `entry` as what unblinds the change of its token at `npub`,
    /// before it is asked for; unless something is kept of the same token
    /// already, by another run: that is what is asked for, and given back.
    /// Of the rest, the oldest whose change came home as a file are let go
    /// beyond [`CHANGE`]: never one whose change is still to come.
    pub fn adopt_change(&self, npub: &str, entry: &Value) -> Result<Value, String> {
        let mut adopted = entry.clone();
        self.change(npub, |kept| {
            let mut all: Vec<Value> = kept["change"].as_array().cloned().unwrap_or_default();
            match all.iter().find(|kept| kept["token"] == entry["token"]) {
                Some(before) => adopted = before.clone(),
                None => all.push(entry.clone()),
            }
            while all.len() > CHANGE {
                let Some(oldest) = all.iter().position(|kept| kept["token_file"].is_string()) else { break };
                all.remove(oldest);
            }
            kept["change"] = Value::Array(all);
        })?;
        Ok(adopted)
    }

    /// Change `f` the change kept of the token `token` at `npub`, where it
    /// is the one of `seed`.
    fn change_entry(
        &self,
        npub: &str,
        token: &str,
        seed: Option<&Value>,
        f: impl FnOnce(&mut Vec<Value>, usize),
    ) -> Result<PathBuf, String> {
        self.change(npub, |kept| {
            let mut all: Vec<Value> = kept["change"].as_array().cloned().unwrap_or_default();
            if let Some(at) =
                all.iter().position(|kept| kept["token"] == token && seed.is_none_or(|seed| kept["seed"] == *seed))
            {
                f(&mut all, at);
            }
            kept["change"] = Value::Array(all);
        })
    }

    /// That the change of `token` may have been swapped for: never let go
    /// unless it came home.
    pub fn change_touched(&self, npub: &str, token: &str) -> Result<PathBuf, String> {
        self.change_entry(npub, token, None, |all, at| all[at]["touched"] = Value::Bool(true))
    }

    /// Let go of the change of `token` that the exit turned away untouched:
    /// unless anything may have been swapped for it.
    pub fn forget_change(&self, npub: &str, token: &str) -> Result<PathBuf, String> {
        self.change_entry(npub, token, None, |all, at| {
            if all[at]["touched"] != Value::Bool(true) && all[at]["home"].is_null() {
                all.remove(at);
            }
        })
    }

    /// That the change of `token`, of `seed`, came home as `home`, written
    /// to `file` where it could be.
    pub fn change_home(
        &self,
        npub: &str,
        token: &str,
        seed: &Value,
        home: &str,
        file: Option<String>,
    ) -> Result<PathBuf, String> {
        self.change_entry(npub, token, Some(seed), |all, at| {
            all[at]["touched"] = Value::Bool(true);
            all[at]["home"] = Value::String(home.to_string());
            all[at]["token_file"] = file.map_or(Value::Null, Value::String);
        })
    }

    /// Write the token `token`, which is what came home of the channel
    /// `id` at `npub`, to a file of its own beside what is kept: its
    /// owner's alone.
    pub fn keep_token(&self, npub: &str, id: &str, token: &str) -> Result<PathBuf, String> {
        let dir = self.dir.as_ref().ok_or("there is nowhere to keep it")?;
        let file = dir.join(format!("{npub}.{:.16}.cashu", id));
        let failed = |e: std::io::Error| format!("{}: {e}", file.display());
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(failed)?;
        let _held = hold(dir)?;
        let at = WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let new = dir.join(format!(".{npub}.cashu.{}.{at}", std::process::id()));
        let written = (|| {
            let mut out = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&new)?;
            out.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            out.write_all(token.as_bytes())?;
            out.write_all(b"\n")?;
            out.sync_all()?;
            std::fs::rename(&new, &file)
        })();
        written.map_err(|e| {
            let _ = std::fs::remove_file(&new);
            failed(e)
        })?;
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Change is kept once for a token, whichever run keeps it first; is let
    /// go only where nothing may have been swapped for it; and is never
    /// dropped for room before it came home.
    #[cfg(feature = "channels")]
    #[test]
    fn change_still_to_come_is_never_let_go() {
        let dir = std::env::temp_dir().join(format!("kept-change-{}", std::process::id()));
        let kept = Kept { dir: Some(dir.clone()) };
        let entry = |token: usize, seed: &str| json!({ "token": format!("t{token}"), "seed": seed, "sat": 1 });
        assert_eq!(kept.adopt_change("npub1x", &entry(0, "a")).unwrap(), entry(0, "a"));
        // Another run, with another seed: the first is the one asked for.
        assert_eq!(kept.adopt_change("npub1x", &entry(0, "b")).unwrap(), entry(0, "a"));
        // Touched: not let go when turned away.
        kept.change_touched("npub1x", "t0").unwrap();
        kept.forget_change("npub1x", "t0").unwrap();
        assert!(kept.change_of("npub1x", "t0").is_some());
        // Untouched: let go.
        kept.adopt_change("npub1x", &entry(1, "c")).unwrap();
        kept.forget_change("npub1x", "t1").unwrap();
        assert!(kept.change_of("npub1x", "t1").is_none());
        // Many more, still to come: none dropped for room.
        for token in 2..2 + CHANGE {
            kept.adopt_change("npub1x", &entry(token, "d")).unwrap();
        }
        assert!(kept.change_of("npub1x", "t0").is_some() && kept.change_of("npub1x", "t2").is_some());
        // Once one came home, it is the one dropped for room.
        kept.change_home("npub1x", "t2", &json!("d"), "cashuBhome", Some("f".into())).unwrap();
        kept.change_home("npub1x", "t3", &json!("other seed"), "cashuBhome", Some("f".into())).unwrap();
        kept.adopt_change("npub1x", &entry(999, "e")).unwrap();
        let left = kept.read("npub1x")["change"].as_array().unwrap().len();
        let (t2, t3) = (kept.change_of("npub1x", "t2"), kept.change_of("npub1x", "t3"));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(left, CHANGE + 1);
        assert!(t2.is_none(), "came home, so it may go");
        assert!(t3.unwrap()["home"].is_null(), "another seed's change is not this one's");
    }

    /// A channel that is over is not kept as under way again, by a call that
    /// read it before it ended.
    #[cfg(feature = "channels")]
    #[test]
    fn a_channel_over_is_not_written_back() {
        let dir = std::env::temp_dir().join(format!("kept-over-{}", std::process::id()));
        let kept = Kept { dir: Some(dir.clone()) };
        let record = json!({ "channel": "c1", "balance": 0, "signed": [0] });
        kept.keep_channel("npub1x", &record).unwrap();
        kept.channel_over("npub1x", "c1", Some(json!({ "channel": "c1", "token": "cashuB…" }))).unwrap();
        let again = kept.keep_channel("npub1x", &record);
        let under_way = kept.channel("npub1x");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(again.is_err());
        assert_eq!(under_way, None);
    }

    /// Many threads of one process keeping into one file at once: nothing
    /// one keeps is lost by another.
    #[test]
    fn threads_keeping_at_once_lose_nothing() {
        let dir = std::env::temp_dir().join(format!("kept-threads-{}", std::process::id()));
        let kept = Kept { dir: Some(dir.clone()) };
        let threads: Vec<_> = (0..8u8)
            .map(|t| {
                let kept = kept.clone();
                std::thread::spawn(move || {
                    for n in 0..4u8 {
                        let package = format!("p{:016x}", u64::from(t) * 16 + u64::from(n));
                        kept.keep_key("npub1x", &package, &"ab".repeat(32)).unwrap();
                    }
                })
            })
            .collect();
        threads.into_iter().for_each(|t| t.join().unwrap());
        let keys = kept.read("npub1x")["keys"].as_array().map(Vec::len);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(keys, Some(KEYS.min(32)));
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fips-exit-pay-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[cfg(feature = "headers")]
    #[test]
    fn headers_are_kept_checked_again_as_they_are_read_and_the_highest_kept() {
        // Block 900000's and 900001's, as both explorers give them; and one of
        // no work.
        let unhex = |text: &str| -> [u8; 80] {
            (0..160)
                .step_by(2)
                .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
                .collect::<Vec<u8>>()
                .try_into()
                .unwrap()
        };
        let first = unhex(
            "00a0ab20247d4d9f582f9750344cdf62c46d81d046be960340960100000000000000000070f96945530651135839d8adc3f40e595118ec74c7ad81a3d17bb022e554fb0c937f4268743702177ad05f92",
        );
        let next = unhex(
            "00e000208a96960d6d1ca4ee4a283fd83da309b8d5d2bfed380501000000000000000000371c9ffd63d75fb36c57d58eb842d23c0e7ec049daf16d94cc38805c346e9d52e880426874370217973dc83b",
        );
        let dir = scratch("headers");
        let kept = Kept::at(dir.to_str(), &|_| None);
        assert_eq!(kept.headers(), HashMap::new(), "none kept, none had");
        kept.keep_headers(&[(900_000, first), (5, [0u8; 80])]).unwrap();
        kept.keep_headers(&[(900_001, next)]).unwrap();
        assert_eq!(
            kept.headers(),
            [(900_000, first), (900_001, next)].into_iter().collect(),
            "one of no work is not one"
        );
        let text = std::fs::read_to_string(dir.join("headers")).unwrap();
        assert!(text.starts_with("900001 00e00020"), "the highest first: {text}");
        // A line changed: passed over as it is read.
        std::fs::write(dir.join("headers"), text.replacen("900001 00e0", "900001 01e0", 1) + "nonsense\n").unwrap();
        assert_eq!(kept.headers(), [(900_000, first)].into_iter().collect());
        kept.keep_headers(&[(900_001, next)]).unwrap();
        assert_eq!(std::fs::metadata(dir.join("headers")).unwrap().permissions().mode() & 0o777, 0o600);
        // Nowhere to keep them: nothing kept, nothing said.
        let nowhere = Kept::at(None, &|_| None);
        assert_eq!((nowhere.keep_headers(&[(900_000, first)]), nowhere.headers()), (Ok(()), HashMap::new()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_find_listed_is_noted_with_when_first() {
        let dir = scratch("seen");
        let kept = Kept::at(Some(dir.to_str().unwrap()), &|_| None);
        let first = kept.seen(&["npub1a", "npub1b"], 100).unwrap();
        assert_eq!((first["npub1a"], first["npub1b"]), (100, 100));
        let again = kept.seen(&["npub1b", "npub1c"], 200).unwrap();
        assert_eq!((again["npub1b"], again["npub1c"], again.get("npub1a")), (100, 200, None));
        let file = dir.join(SEEN);
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("npub1a 100 100\n") && text.contains("npub1b 100 200\n"), "{text}");
        // Odd lines are passed over; past the most kept, those seen longest
        // ago go first, however long they have been known.
        let mut odd = String::from("junk\nnsec1x 1 2\nnpub1d 5\n");
        for n in 0..=SEEN_KEPT {
            odd.push_str(&format!("npub1n{n} 50 {}\n", 1000 + n));
        }
        std::fs::write(&file, odd).unwrap();
        let firsts = kept.seen(&["npub1n0"], 5000).unwrap();
        assert_eq!(firsts["npub1n0"], 50, "known since it was first listed");
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(text.lines().count(), SEEN_KEPT);
        assert!(!text.contains("junk") && !text.contains("nsec1") && !text.contains("npub1n1 "), "{text}");
        // Nowhere to keep it: nothing said.
        assert!(Kept::at(None, &|_| None).seen(&["npub1a"], 1).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "find")]
    #[test]
    fn the_operators_lists_are_kept_newest_first_and_those_used_for_good() {
        use crate::operators::Known;
        use fips_exit_proto::operator::List;
        let known = |n: usize, created_at: u64, exits: &[&str]| Known {
            operator: format!("{n:064x}"),
            created_at,
            id: "11".repeat(32),
            list: List {
                name: format!("Operator {n}"),
                about: String::new(),
                exits: exits.iter().map(|e| e.to_string()).collect(),
            },
        };
        let dir = scratch("operators");
        let kept = Kept::at(Some(dir.to_str().unwrap()), &|_| None);
        let (exit, used_exit) = ("0a".repeat(32), "0b".repeat(32));
        let none: Named = HashMap::new();
        let never = |_: &str| false;
        // Shown, kept; given but never shown, not.
        let (one, two) = (known(1, 100, &[&exit]), known(2, 100, &[&exit]));
        kept.keep_lists(&[&one, &two], &[&one.operator], &none, &never, 1000).unwrap();
        assert_eq!(kept.lists().unwrap(), vec![(one.clone(), 1000)]);
        assert_eq!(std::fs::metadata(dir.join(OPERATORS)).unwrap().permissions().mode() & 0o777, 0o600);
        // Newer replaces, kept or not shown now; older does not; when it was
        // shown stays.
        let newer = known(1, 200, &[]);
        kept.keep_lists(&[&newer], &[], &none, &never, 2000).unwrap();
        assert_eq!(kept.lists().unwrap(), vec![(newer.clone(), 1000)]);
        kept.keep_lists(&[&one], &[&one.operator], &none, &never, 3000).unwrap();
        assert_eq!(kept.lists().unwrap(), vec![(newer.clone(), 3000)]);
        // Past the most kept, those shown longest ago go, but never one that
        // an exit this node used names in its advert.
        let own = |e: &str| e == used_exit;
        let used = known(0, 100, &[&used_exit]);
        let named = HashMap::from([(used_exit.clone(), (Some(used.operator.clone()), 100))]);
        kept.keep_lists(&[&used], &[&used.operator], &named, &own, 10).unwrap();
        let many: Vec<Known> = (2..=OPERATORS_KEPT + 1).map(|n| known(n, 100, &[&exit])).collect();
        for (i, k) in many.iter().enumerate() {
            kept.keep_lists(&[k], &[&k.operator], &none, &own, 5000 + i as u64).unwrap();
        }
        let lists = kept.lists().unwrap();
        assert_eq!(lists.len(), OPERATORS_KEPT);
        let operators: Vec<&str> = lists.iter().map(|(k, _)| k.operator.as_str()).collect();
        assert!(operators.contains(&used.operator.as_str()), "used, and shown longest ago, kept");
        assert!(!operators.contains(&newer.operator.as_str()) && !operators.contains(&many[0].operator.as_str()));
        // A kept list out of its form is passed over; a file that is not
        // JSON is said.
        std::fs::write(
            dir.join(OPERATORS),
            json!({ "lists": [
                { "operator": "0A".repeat(32), "created_at": 1, "id": "11".repeat(32), "name": "", "about": "",
                  "exits": [], "shown": 1 },
                { "operator": "0a".repeat(32), "created_at": 1, "id": "11".repeat(32), "name": "", "about": "",
                  "exits": ["not a key"], "shown": 1 },
                { "operator": "0a".repeat(32), "created_at": 1, "id": "11".repeat(32), "name": "", "about": "",
                  "exits": [exit], "shown": 1 },
            ]})
            .to_string(),
        )
        .unwrap();
        assert_eq!(kept.lists().unwrap().len(), 1);
        std::fs::write(dir.join(OPERATORS), "not json").unwrap();
        assert!(kept.lists().is_err());
        assert!(kept.keep_lists(&[&one], &[&one.operator], &none, &never, 1).is_err(), "not written over");
        assert_eq!(std::fs::read_to_string(dir.join(OPERATORS)).unwrap(), "not json");
        // Nowhere to keep them: nothing.
        let nowhere = Kept::at(None, &|_| None);
        assert_eq!(nowhere.lists().unwrap(), vec![]);
        assert!(nowhere.keep_lists(&[&one], &[&one.operator], &none, &never, 1).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Which lists are kept for good is what the newest advert of each of
    /// this node's exits signs, not what a list says: a stranger's list that
    /// names one of them is not, however many there are; the operator taking
    /// the exit off its list does not make its newer list one to drop, which
    /// a relay's older list would then undo; an older advert of the exit's,
    /// served again, does not move it back; and one exit keeps one operator's
    /// list at most. fips2go's runby.rs reads and writes this file alike.
    #[cfg(feature = "find")]
    #[test]
    fn what_this_nodes_exits_sign_decides_what_is_kept_for_good() {
        use crate::operators::Known;
        use fips_exit_proto::operator::List;
        let known = |n: usize, created_at: u64, exits: &[&str]| Known {
            operator: format!("{n:064x}"),
            created_at,
            id: "11".repeat(32),
            list: List {
                name: format!("Operator {n}"),
                about: String::new(),
                exits: exits.iter().map(|e| e.to_string()).collect(),
            },
        };
        let dir = scratch("signed");
        let kept = Kept::at(Some(dir.to_str().unwrap()), &|_| None);
        let (mine, theirs) = ("0e".repeat(32), "0f".repeat(32));
        let own = |e: &str| e == mine;
        let names = |operator: Option<&Known>, at: u64| {
            HashMap::from([(mine.clone(), (operator.map(|k| k.operator.clone()), at))])
        };
        let pinned = || -> Vec<String> {
            kept.entries()
                .unwrap()
                .into_iter()
                .filter(|entry| !entry.runs.is_empty())
                .map(|entry| entry.known.operator)
                .collect()
        };
        let runs = known(1, 100, &[&mine]);
        kept.keep_lists(&[&runs], &[&runs.operator], &names(Some(&runs), 1000), &own, 1000).unwrap();
        // Strangers whose lists name this node's exit, and their own, shown.
        let strangers: Vec<Known> = (0..OPERATORS_KEPT + 5).map(|i| known(1000 + i, 100, &[&mine, &theirs])).collect();
        for (i, list) in strangers.iter().enumerate() {
            kept.keep_lists(&[list], &[&list.operator], &names(Some(&runs), 1000), &own, 2000 + i as u64).unwrap();
        }
        assert_eq!(kept.entries().unwrap().len(), OPERATORS_KEPT, "no stranger kept for good");
        assert_eq!(pinned(), vec![runs.operator.clone()]);
        // Written as fips2go reads it: the exits it runs, and what each named when.
        let file: Value = serde_json::from_str(&std::fs::read_to_string(dir.join(OPERATORS)).unwrap()).unwrap();
        let line = file["lists"].as_array().unwrap().iter().find(|l| l["operator"] == runs.operator.as_str()).unwrap();
        assert_eq!(line["runs"], json!([mine]));
        assert_eq!(file["named"], json!({ mine.clone(): { "operator": runs.operator, "at": 1000 } }));
        // The operator takes the exit off its list; the exit's advert still names it.
        let taken_off = known(1, 200, &[&theirs]);
        kept.keep_lists(&[&taken_off], &[], &names(Some(&runs), 1000), &own, 3000).unwrap();
        for (i, list) in strangers.iter().enumerate() {
            kept.keep_lists(&[list], &[&list.operator], &HashMap::new(), &own, 4000 + i as u64).unwrap();
        }
        let of_runs: Vec<Entry> =
            kept.entries().unwrap().into_iter().filter(|entry| entry.known.operator == runs.operator).collect();
        assert_eq!(of_runs.len(), 1, "still kept");
        assert_eq!(of_runs[0].known, taken_off, "the newer list, which a relay's older one does not undo");
        // A newer advert names another operator: that one is kept for good
        // instead; the older advert, served again, does not move it back.
        let next = known(2, 100, &[&mine]);
        kept.keep_lists(&[&next], &[&next.operator], &names(Some(&next), 2000), &own, 5000).unwrap();
        assert_eq!(pinned(), vec![next.operator.clone()]);
        kept.keep_lists(&[], &[], &names(Some(&runs), 1000), &own, 5001).unwrap();
        assert_eq!(pinned(), vec![next.operator.clone()], "an older advert does not count");
        // One exit, one operator: naming a new one in every advert keeps one.
        for i in 0..OPERATORS_KEPT + 5 {
            let fresh = known(5000 + i, 100, &[&mine]);
            kept.keep_lists(
                &[&fresh],
                &[&fresh.operator],
                &names(Some(&fresh), 3000 + i as u64),
                &own,
                6000 + i as u64,
            )
            .unwrap();
            assert_eq!(pinned().len(), 1);
        }
        assert_eq!(kept.entries().unwrap().len(), OPERATORS_KEPT);
        // A newer advert that names nobody: none kept for good.
        kept.keep_lists(&[], &[], &names(None, 9000), &own, 9000).unwrap();
        assert!(pinned().is_empty());
        kept.keep_lists(&[&next], &[&next.operator], &names(Some(&next), 9500), &own, 9500).unwrap();
        assert_eq!(pinned(), vec![next.operator.clone()]);
        // An exit that left this node's history keeps none, nor is named.
        kept.keep_lists(&[], &[], &HashMap::new(), &|_: &str| false, 10_000).unwrap();
        assert!(pinned().is_empty());
        assert!(kept.state().unwrap().1.is_empty());
        // A date counted while the clocks were ahead counts no more once it
        // is later than any advert may be: the advert read now decides.
        let ahead = 10_000 + 10 * 86_400;
        kept.keep_lists(&[&next], &[&next.operator], &names(Some(&next), ahead), &own, ahead).unwrap();
        assert_eq!(pinned(), vec![next.operator.clone()]);
        kept.keep_lists(&[&runs], &[&runs.operator], &names(Some(&runs), 10_001), &own, 10_001).unwrap();
        assert_eq!(pinned(), vec![runs.operator.clone()], "not held to a date from the future");
        // A file written without "named": what "runs" says counts, as of no
        // date, until an advert is read.
        let line = |runs: Value| {
            json!({ "lists": [{ "operator": "0a".repeat(32), "created_at": 1, "id": "11".repeat(32), "name": "",
                                "about": "", "exits": [], "shown": 1, "runs": runs }] })
            .to_string()
        };
        std::fs::write(dir.join(OPERATORS), line(json!([mine]))).unwrap();
        assert_eq!(kept.state().unwrap().1, HashMap::from([(mine.clone(), (Some("0a".repeat(32)), 0))]));
        kept.keep_lists(&[], &[], &HashMap::new(), &own, 11_000).unwrap();
        assert_eq!(pinned(), vec!["0a".repeat(32)]);
        // A "runs" out of its form passes over the whole entry, as fips2go does.
        for wrong in [json!("0e".repeat(32)), json!([mine, "not a key"]), json!([1])] {
            std::fs::write(dir.join(OPERATORS), line(wrong.clone())).unwrap();
            assert!(kept.entries().unwrap().is_empty(), "{wrong}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    const A: &str = "p00000000000000aa";
    const B: &str = "p00000000000000bb";

    #[test]
    fn what_is_kept_is_its_owners_alone_and_read_again() {
        let dir = scratch("kept").join("state/fips-exit-pay");
        let kept = Kept::at(Some(dir.to_str().unwrap()), &|_| None);
        assert_eq!((kept.key("npub1x"), kept.last_order("npub1x")), (None, None));
        let key = "ab".repeat(32);
        let (file, before) = kept.keep_key("npub1x", A, &key).unwrap();
        assert_eq!((file.clone(), before), (dir.join("npub1x.json"), None));
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        kept.keep_order("npub1x", "o0000000000000001", ("bolt11", "1gb", 1500), 1000).unwrap();
        kept.keep_order("npub1x", "o0000000000000002", ("onchain", "5gb", 6000), 2000).unwrap();
        // An order kept again is kept once, as the newest.
        kept.keep_order("npub1x", "o0000000000000001", ("bolt11", "1gb", 1500), 3000).unwrap();
        let again = Kept::at(Some(dir.to_str().unwrap()), &|_| None);
        assert_eq!(again.key("npub1x"), Some((A.to_string(), key.clone())));
        assert_eq!(again.last_order("npub1x").as_deref(), Some("o0000000000000001"));
        assert_eq!(again.read("npub1x")["orders"].as_array().unwrap().len(), 2);
        assert_eq!(again.order("npub1x", "o0000000000000002").unwrap()["sat"], 6000);
        assert_eq!(again.key("npub1y"), None, "an exit's own");
        // Another package's key: that one is used from now on, and the
        // first is kept still.
        let other = "cd".repeat(32);
        assert_eq!(kept.keep_key("npub1x", B, &other).unwrap().1.as_deref(), Some(A));
        assert_eq!(kept.key("npub1x"), Some((B.to_string(), other.clone())));
        assert_eq!(kept.key_of("npub1x", A), Some(key));
        // A new key for a package takes the place of its key, and no other's.
        let new = "ef".repeat(32);
        assert_eq!(kept.keep_key("npub1x", B, &new).unwrap().1, None);
        assert_eq!((kept.key_of("npub1x", B), kept.read("npub1x")["keys"].as_array().unwrap().len()), (Some(new), 2));
        // The newest twenty orders, and no file but the one and its lock.
        for n in 0..30 {
            kept.keep_order("npub1x", &format!("o{n:016x}"), ("bolt11", "1gb", 1500), n).unwrap();
        }
        assert_eq!(kept.read("npub1x")["orders"].as_array().unwrap().len(), ORDERS);
        assert_eq!(kept.last_order("npub1x").as_deref(), Some("o000000000000001d"));
        let mut there: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        there.sort();
        assert_eq!(there, [".lock", "npub1x.json"]);
        let _ = scratch("kept");
    }

    #[cfg(feature = "channels")]
    #[test]
    fn a_channel_is_kept_until_it_is_over_and_what_is_money_is_never_dropped() {
        let dir = scratch("channels");
        let kept = Kept::at(Some(dir.to_str().unwrap()), &|_| None);
        assert_eq!(kept.channel("npub1x"), None);
        let record = |id: &str, balance: u64, signed: &[u64]| json!({ "channel": id, "state": "open", "key": "k", "balance": balance, "signed": signed });
        kept.keep_channel("npub1x", &record("aa", 0, &[0])).unwrap();
        // A balance is written down before it is signed over; and what a
        // run that read the record earlier writes loses none.
        kept.channel_signed("npub1x", "aa", 5).unwrap();
        kept.channel_signed("npub1x", "aa", 9).unwrap();
        assert!(kept.channel_signed("npub1x", "bb", 9).is_err(), "not the one kept");
        kept.keep_channel("npub1x", &record("aa", 5, &[0, 5, 7])).unwrap();
        let now = kept.channel("npub1x").unwrap();
        assert_eq!((&now["balance"], &now["signed"]), (&json!(9), &json!([0, 5, 9, 7])));
        // A payment refused: on from what the exit has, or from what it
        // took of another run since.
        kept.channel_refused("npub1x", "aa", 5).unwrap();
        assert_eq!(kept.channel("npub1x").unwrap()["balance"], 5);
        kept.channel_paid("npub1x", "aa", 7).unwrap();
        kept.channel_signed("npub1x", "aa", 9).unwrap();
        kept.keep_channel("npub1x", &record("aa", 0, &[0])).unwrap();
        kept.channel_refused("npub1x", "aa", 5).unwrap();
        assert_eq!(kept.channel("npub1x").unwrap()["balance"], 7);
        kept.channel_signed("npub1x", "aa", 9).unwrap();
        // Another channel is not written over it.
        assert!(kept.keep_channel("npub1x", &record("bb", 0, &[0])).unwrap_err().contains("another channel"));
        assert_eq!(kept.channel("npub1x").unwrap()["channel"], "aa");
        // Over: under way no more, and what came home is kept.
        kept.channel_over("npub1x", "aa", Some(json!({ "channel": "aa", "token": "cashuBaa", "token_file": "/f" })))
            .unwrap();
        assert_eq!((kept.channel("npub1x"), kept.channels_over("npub1x").len()), (None, 1));
        // One set aside with its key, and one whose token is in no file,
        // stay however many end after them; of the rest, the newest.
        kept.channel_over("npub1x", "k1", Some(json!({ "channel": "k1", "key": "k", "how": "forgotten" }))).unwrap();
        kept.channel_over("npub1x", "t1", Some(json!({ "channel": "t1", "token": "cashuBt1" }))).unwrap();
        for n in 0..12 {
            let end = json!({ "channel": format!("c{n}"), "token": "cashuB", "token_file": "/f" });
            kept.channel_over("npub1x", "none", Some(end)).unwrap();
        }
        let over: Vec<String> =
            kept.channels_over("npub1x").iter().map(|end| end["channel"].as_str().unwrap().to_string()).collect();
        assert_eq!(over, ["k1", "t1", "c4", "c5", "c6", "c7", "c8", "c9", "c10", "c11"]);
        // A token that came home, in a file of its owner's alone.
        let file = kept.keep_token("npub1x", &"ab".repeat(32), "cashuBhome").unwrap();
        assert_eq!(file, dir.join("npub1x.abababababababab.cashu"));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "cashuBhome\n");
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn where_things_are_kept() {
        let env = |home: Option<&'static str>, state: Option<&'static str>| {
            move |name: &str| match name {
                "HOME" => home.map(str::to_string),
                "XDG_STATE_HOME" => state.map(str::to_string),
                _ => None,
            }
        };
        let file = |kept: Kept| kept.file("npub1x").map(|file| file.to_string_lossy().to_string());
        assert_eq!(
            file(Kept::at(None, &env(Some("/home/a"), None))).unwrap(),
            "/home/a/.local/state/fips-exit-pay/npub1x.json"
        );
        assert_eq!(file(Kept::at(None, &env(Some("/home/a"), Some("/s")))).unwrap(), "/s/fips-exit-pay/npub1x.json");
        assert_eq!(
            file(Kept::at(None, &env(Some("/home/a"), Some("relative")))).unwrap(),
            "/home/a/.local/state/fips-exit-pay/npub1x.json"
        );
        assert_eq!(file(Kept::at(Some("/k"), &env(None, None))).unwrap(), "/k/npub1x.json");
        // Nowhere: nothing is read, and keeping says why not.
        let nowhere = Kept::at(None, &env(None, None));
        assert_eq!(file(nowhere.clone()), None);
        assert_eq!(nowhere.key("npub1x"), None);
        assert!(nowhere.keep_key("npub1x", A, &"ab".repeat(32)).unwrap_err().contains("--state"));
    }

    #[test]
    fn a_file_that_is_not_this_programs_is_neither_believed_nor_written_over() {
        let dir = scratch("odd");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("npub1x.json");
        // What is in it and is no key, no package or no order is not taken for one.
        let odd = "{\"package\": \"../x\", \"keys\": [{\"package\": \"../x\", \"key\": \"\\u001b[2J\"}], \"orders\": [{\"order\": \"../x\"}]}";
        std::fs::write(&file, odd).unwrap();
        let kept = Kept::at(Some(dir.to_str().unwrap()), &|_| None);
        assert_eq!((kept.key("npub1x"), kept.key_of("npub1x", "../x"), kept.last_order("npub1x")), (None, None, None));
        // What is no JSON (a hand slipped while editing it) is read as
        // nothing, and is not written over: the key in it is not lost.
        let slipped = format!(
            "{{\"package\": \"{A}\", \"keys\": [{{\"package\": \"{A}\", \"key\": \"{}\"}},]}}",
            "ab".repeat(32)
        );
        std::fs::write(&file, &slipped).unwrap();
        assert_eq!(kept.read("npub1x"), json!({}));
        let refused = kept.keep_order("npub1x", "o0000000000000001", ("bolt11", "1gb", 1500), 1).unwrap_err();
        assert!(refused.contains("is not what this program keeps") && refused.contains("left as it is"), "{refused}");
        assert!(kept.keep_key("npub1x", B, &"cd".repeat(32)).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), slipped);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What was paid into each package: each purchase once, by what made
    /// it, the same told again taking the place of what was kept of it;
    /// nothing of a name not as the exit's are, or of nothing paid.
    #[test]
    fn what_was_paid_into_each_package() {
        let dir = std::env::temp_dir().join(format!("fips-exit-pay-test-{}-bought", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let kept = Kept { dir: Some(dir.clone()) };
        let (one, two) = ("p0123456789abcdef", "pfedcba9876543210");
        kept.keep_bought("npub1x", one, "o0000000000000001", 100).unwrap();
        kept.keep_bought("npub1x", one, "o0000000000000002", 50).unwrap();
        kept.keep_bought("npub1x", two, "channel-a", 10).unwrap();
        kept.keep_bought("npub1x", two, "channel-a", 30).unwrap();
        assert_eq!(kept.keep_bought("npub1x", two, "channel-a", 30), Ok(None), "as kept: not written");
        assert_eq!(kept.keep_bought("npub1x", "P0123", "o0000000000000003", 5), Ok(None));
        assert_eq!(kept.keep_bought("npub1x", one, "o0000000000000004", 0), Ok(None));
        let bought = kept.bought("npub1x");
        assert_eq!((bought.get(one), bought.get(two), bought.len()), (Some(&150), Some(&30), 2));
        assert!(kept.bought("npub1y").is_empty(), "another exit's are its own");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
