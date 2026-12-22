//! The history of this node's sessions through exits (docs/reputation.md):
//! what `fips-exit-pay find` shows of each exit this node used.
//!
//! A session is the daemon carrying traffic to one exit, from its start or
//! a change of exit to its stop or the next change. One a line, `key=value`
//! words, as fips-exit-proto's `history` reads them
//! (`payd/proto/vectors/history.json`, whose `line` [`Session::line`] is
//! held to). A session in which this node sent nothing, through the tunnel
//! or to the exit's resolver, is not written.
//!
//! The file is written whole and renamed into place: when a session ends,
//! when the daemon stops, and every [`EVERY`] (on OpenWrt, whose file is on
//! flash, [`OPENWRT_EVERY`]) with the session under way as it stands, so
//! that a daemon that dies loses that much at most. It holds the newest
//! [`PER_EXIT`] sessions of each of [`EXITS`] exits, those used longest ago
//! dropped first, and nothing older than a year.

use crate::daemon::Counters;
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Where the history is, unless `HISTORY` says: on OpenWrt `/var` is in
/// memory, and `/etc/fips-exit/` is what an upgrade keeps. As
/// fips-exit-proto's `history::PATH` and `OPENWRT_PATH` have them, which
/// `fips-exit-pay find` reads.
pub const DEFAULT: &str = "/var/lib/fips-exit-client/history";
pub const OPENWRT: &str = "/etc/fips-exit/client-history";
/// How often the session under way is written, in seconds, unless
/// `HISTORY_EVERY` says.
pub const EVERY: u64 = 3600;
pub const OPENWRT_EVERY: u64 = 6 * 3600;
const PER_EXIT: usize = 50;
const EXITS: usize = 200;
/// A day, in seconds: the states count days in UTC, and a session that did
/// not reach its exit ends with the day.
pub(crate) const DAY: u64 = 86_400;
const YEAR: u64 = 365 * DAY;
const HEADER: &str = "# fips-exit-client: the sessions this node had through exits (docs/reputation.md)\n";

/// Of the times the exit's resolver took to answer, which is said: the
/// lowest tenth, mostly its cache, so mostly the way there and back.
const LATENCY_PART: u64 = 10;
/// The answers' times are counted in milliseconds up to this, and above it
/// as this.
pub(crate) const LATENCY_MAX_MS: usize = 2000;
/// Speed: what came from the exit over about this long, when it was more
/// than [`PEAK_LEAST`].
const PEAK_OVER: Duration = Duration::from_secs(9);
const PEAK_KEPT: Duration = Duration::from_secs(12);
const PEAK_LEAST: u64 = 1_000_000;
/// A drop: packets went to the exit this long and none came back through
/// the tunnel, after some had; and in that time a question to its resolver
/// went unanswered, or this many packets did. One connection that gets no answer, to a host
/// that is down, sends far fewer (a SYN and its few retries): that is not
/// the exit's.
const DROP_AFTER: Duration = Duration::from_secs(20);
const DROP_PACKETS: u64 = 20;
/// A drop this long ends the session, the exit unchanged: the next one,
/// with nothing back, did not reach it.
const LONG_DROP: Duration = Duration::from_secs(600);
/// The tunnel carried nothing back this long, this node sending as a drop
/// counts it: the exit's payment service is asked whether this node's
/// package is live (served.rs), and a session in which it said so was not
/// served as paid. As fips-exit-proto's `history::UNSERVED_AFTER`. While
/// such a time goes on, the exit is asked again each time this long has
/// passed since it last answered.
pub(crate) const UNSERVED_AFTER: Duration = Duration::from_secs(60);
/// A session that did not reach its exit ends with the day it first sent
/// to it, once this many seconds have passed since: an answer to what was
/// sent just before midnight is not taken for none.
pub(crate) const UNREACHED_ENDS: u64 = 600;
/// Between two looks, more than this by the wall clock is a sleep (the
/// monotonic clock stops while the machine is suspended): no drop is
/// counted across it, as the mesh comes back after one.
const ASLEEP: u64 = 15;

/// One session, as it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Session {
    pub start: u64,
    pub end: u64,
    /// The exit's fips address, as an IPv6 address is written.
    pub exit: String,
    pub npub: Option<String>,
    pub reached: bool,
    pub connect_ms: Option<u64>,
    pub latency_ms: Option<u64>,
    pub peak_bps: Option<u64>,
    pub drops: u64,
    pub seconds: u64,
    pub bytes_to: u64,
    pub bytes_from: u64,
    /// The exit's payment service said this node's package was live.
    pub paid: bool,
    /// When it said so while the tunnel carried nothing (unix seconds).
    pub unserved: Option<u64>,
    /// The package it said was live: its name and its date; whether it said
    /// later that it was not live any more; and the seconds of `seconds`
    /// that went unserved while it said it was.
    pub package: Option<String>,
    pub until: Option<u64>,
    pub over: bool,
    pub unserved_seconds: u64,
    /// The times with nothing back it said the package was paused in, and
    /// their seconds of `seconds`.
    pub pauses: u64,
    pub paused_seconds: u64,
}

impl Session {
    /// As fips-exit-proto's `Session::line` writes it.
    pub fn line(&self) -> String {
        let mut line = format!("start={} end={} exit={}", self.start, self.end, self.exit);
        if let Some(npub) = &self.npub {
            line.push_str(&format!(" npub={npub}"));
        }
        line.push_str(&format!(" reached={}", u8::from(self.reached)));
        for (word, value) in
            [("connect_ms", self.connect_ms), ("latency_ms", self.latency_ms), ("peak_bps", self.peak_bps)]
        {
            if let Some(value) = value {
                line.push_str(&format!(" {word}={value}"));
            }
        }
        line.push_str(&format!(
            " drops={} seconds={} bytes_to={} bytes_from={}",
            self.drops, self.seconds, self.bytes_to, self.bytes_from
        ));
        if self.paid || self.unserved.is_some() || self.package.is_some() {
            line.push_str(" paid=1");
        }
        if let Some(at) = self.unserved {
            line.push_str(&format!(" unserved={at}"));
        }
        if let Some(package) = &self.package {
            line.push_str(&format!(" package={package}"));
        }
        if let Some(until) = self.until.filter(|&until| until != 0) {
            line.push_str(&format!(" until={until}"));
        }
        if self.over {
            line.push_str(" over=1");
        }
        if self.unserved_seconds > 0 {
            line.push_str(&format!(" unserved_seconds={}", self.unserved_seconds));
        }
        if self.pauses > 0 {
            line.push_str(&format!(" pauses={}", self.pauses));
        }
        if self.paused_seconds > 0 {
            line.push_str(&format!(" paused_seconds={}", self.paused_seconds));
        }
        line
    }
}

/// A line of the file: what is needed to keep or drop it, and the line.
#[derive(Debug, Clone, PartialEq)]
struct Line {
    start: u64,
    end: u64,
    exit: String,
    text: String,
}

impl Line {
    fn of(session: &Session) -> Line {
        Line { start: session.start, end: session.end, exit: session.exit.clone(), text: session.line() }
    }

    /// A line of a file as this daemon or a later one wrote it: kept as it
    /// is, if it says when and which exit.
    fn read(text: &str) -> Option<Line> {
        let (mut start, mut end, mut exit) = (None, None, None);
        for word in text.split_ascii_whitespace() {
            match word.split_once('=')? {
                ("start", value) => start = value.parse().ok(),
                ("end", value) => end = value.parse().ok(),
                ("exit", value) => exit = value.parse::<std::net::Ipv6Addr>().ok().map(|a| a.to_string()),
                _ => {}
            }
        }
        Some(Line { start: start?, end: end?, exit: exit?, text: text.to_string() })
    }
}

/// What is kept of `lines` at `now`: the newest [`PER_EXIT`] of each exit,
/// of the [`EXITS`] exits used last, none older than a year; oldest first.
fn kept(lines: Vec<Line>, now: u64) -> Vec<Line> {
    let mut of: HashMap<String, Vec<Line>> = HashMap::new();
    for line in lines.into_iter().filter(|line| line.end.saturating_add(YEAR) >= now) {
        of.entry(line.exit.clone()).or_default().push(line);
    }
    let mut exits: Vec<(u64, Vec<Line>)> = of
        .into_values()
        .map(|mut lines| {
            lines.sort_by(|a, b| (b.start, b.end).cmp(&(a.start, a.end)));
            lines.truncate(PER_EXIT);
            (lines.iter().map(|line| line.end).max().unwrap_or(0), lines)
        })
        .collect();
    exits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1[0].exit.cmp(&b.1[0].exit)));
    exits.truncate(EXITS);
    let mut all: Vec<Line> = exits.into_iter().flat_map(|(_, lines)| lines).collect();
    all.sort_by(|a, b| (a.start, a.end, &a.exit).cmp(&(b.start, b.end, &b.exit)));
    all
}

/// The history file, and the sessions that ended.
pub(crate) struct History {
    path: Option<String>,
    pub every: Duration,
    done: Mutex<Vec<Line>>,
}

impl History {
    /// What `path` holds already; nothing kept where `path` is none. A file
    /// that is there and cannot be read is left as it is, and nothing is
    /// kept this time, rather than written over with this run's sessions
    /// alone; a line that does not read (a byte gone wrong) is passed over.
    pub fn load(path: Option<String>, every: u64) -> History {
        let every = Duration::from_secs(every);
        let (path, done) = match path.as_deref().map(std::fs::read) {
            None => (None, Vec::new()),
            Some(Ok(bytes)) => {
                let lines = String::from_utf8_lossy(&bytes)
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .filter_map(Line::read)
                    .collect();
                (path, lines)
            }
            Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => (path, Vec::new()),
            Some(Err(e)) => {
                eprintln!(
                    "fips-exit-client: {}: {e}: no history is kept until the daemon is started again",
                    path.unwrap_or_default()
                );
                (None, Vec::new())
            }
        };
        History { path, every, done: Mutex::new(done) }
    }

    /// The file written again, with the session under way as `current` says
    /// it stands; `current` asked with the history held, so that what it
    /// says cannot cross a session's end (`end_with`). Nothing where no file
    /// is kept.
    pub fn write_with(&self, now: u64, current: impl FnOnce() -> Option<Session>) -> std::io::Result<()> {
        let done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        let current = current();
        self.write_held(&done, current.as_ref(), now)
    }

    /// The file written again, of `done` and `current`: with `done`'s lock
    /// held, so that two threads (the status thread's every hour, and a
    /// change of exit or a stop) write one after the other.
    fn write_held(&self, done: &[Line], current: Option<&Session>, now: u64) -> std::io::Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        let mut lines = done.to_vec();
        lines.extend(current.map(Line::of));
        let mut text = String::from(HEADER);
        for line in kept(lines, now) {
            text.push_str(&line.text);
            text.push('\n');
        }
        let path = std::path::Path::new(path);
        if let Some(dir) = path.parent() {
            std::fs::DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
        }
        // One name: one write at a time (the lock), and one left by a write
        // that died is written over by the next, not left beside it.
        let mut new = path.as_os_str().to_owned();
        new.push(".new");
        let new = std::path::PathBuf::from(new);
        let written = (|| {
            let mut out = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).open(&new)?;
            out.set_permissions(std::fs::Permissions::from_mode(0o644))?;
            out.write_all(text.as_bytes())?;
            out.sync_all()?;
            std::fs::rename(&new, path)
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&new);
        }
        written
    }

    /// `f`, held as the session's end is ([`Self::end_with`]): a change of
    /// exit or a new session does not come in between.
    pub fn held<T>(&self, f: impl FnOnce() -> T) -> T {
        let _done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        f()
    }

    /// A session that ended, as `ended` says, asked with the history held
    /// (and anything it changes changed meanwhile, the exit and the counts):
    /// kept, and the file written.
    pub fn end_with(&self, now: u64, ended: impl FnOnce() -> Option<Session>) -> std::io::Result<()> {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = ended() {
            done.push(Line::of(&session));
            let all = std::mem::take(&mut *done);
            *done = kept(all, now);
        }
        self.write_held(&done, None, now)
    }
}

/// The lowest tenth of the answers' times, of a count of them by
/// millisecond; none of none.
pub(crate) fn latency_of(counts: &[u32]) -> Option<u64> {
    let total: u64 = counts.iter().map(|&n| u64::from(n)).sum();
    if total == 0 {
        return None;
    }
    let wanted = total.div_ceil(LATENCY_PART);
    let mut seen = 0;
    for (ms, &n) in counts.iter().enumerate() {
        seen += u64::from(n);
        if seen >= wanted {
            return Some(ms as u64);
        }
    }
    None
}

/// What the status thread notes every few seconds, of what is counted
/// meanwhile: how long the session carried anything, its speed, its drops.
#[derive(Default)]
pub(crate) struct Sampler {
    epoch: u64,
    last: Option<(Instant, u64, [u64; 5])>,
    window: VecDeque<(Instant, u64)>,
    /// Since when packets went to the exit and none came back, how many
    /// packets went meanwhile and questions went unanswered, and when the
    /// last went.
    stalled: Option<(Instant, u64, u64, Instant)>,
    /// Of the time under way with nothing back, the seconds counted as
    /// `active_secs` are, and how many of them went into `unserved_secs`
    /// or `paused_secs` since the exit said that time was unserved, or
    /// paused.
    stall_secs: u64,
    stall_counted: u64,
    in_drop: bool,
    /// The session was said to end, for a long drop.
    ended: bool,
}

impl Sampler {
    /// Whether, at `now`, the tunnel has carried nothing back for
    /// [`UNSERVED_AFTER`], this node sending meanwhile as a drop counts it
    /// and still sending (something went within the last [`DROP_AFTER`]):
    /// the moment to ask the exit's payment service (served.rs). Not only
    /// after the exit answered once, as a drop is: an exit that takes the
    /// money and never carries does not serve as paid either. Where so,
    /// when the stall began, which tells one stall from the next.
    pub fn stalled_long(&self, now: Instant) -> Option<Instant> {
        self.stalled
            .filter(|&(since, packets, questions, last)| {
                (questions > 0 || packets >= DROP_PACKETS)
                    && now.duration_since(since) >= UNSERVED_AFTER
                    && now.duration_since(last) <= DROP_AFTER
            })
            .map(|(since, ..)| since)
    }

    /// A look, at `now` (monotonic) and `wall` (unix seconds). Whether the
    /// session is to end: a drop has lasted [`LONG_DROP`] (said once of a
    /// session).
    pub fn tick(&mut self, c: &Counters, now: Instant, wall: u64) -> bool {
        let epoch = c.epoch.load(Ordering::Relaxed);
        if epoch != self.epoch {
            *self = Sampler { epoch, ..Sampler::default() };
        }
        // What is added below belongs to this session: a change of exit
        // meanwhile (`Counters::reset`, which counts the epoch first) and
        // it is not added.
        let ours = || c.epoch.load(Ordering::Relaxed) == epoch;
        let load = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
        // Packets to the exit (sent or tried), from it (whatever became of
        // them here: the exit sent them); questions to its resolver, its
        // answers, and those it sent none for.
        let counts = [
            load(&c.to_exit_packets) + load(&c.send_failed),
            c.heard_from_exit(),
            load(&c.relay_queries),
            load(&c.relay_answers),
            load(&c.relay_unanswered),
        ];
        let from_bytes = load(&c.from_exit_bytes);
        let mut ends = false;
        if let Some((then, then_wall, before)) = self.last {
            let packets = counts[0].saturating_sub(before[0]);
            let questions = counts[2].saturating_sub(before[2]);
            let answers = counts[3].saturating_sub(before[3]);
            let unanswered = counts[4].saturating_sub(before[4]);
            // Back: something through the tunnel; or an answer of the exit's
            // resolver, while no packet went since nothing came back. An
            // answer does not say the tunnel carries.
            let quiet = packets == 0 && self.stalled.is_none_or(|(_, packets, ..)| packets == 0);
            let sent = packets + questions > 0;
            let got = counts[1] > before[1] || (answers > 0 && quiet);
            let secs = now.duration_since(then).as_secs_f64().round() as u64;
            if (sent || got) && ours() {
                c.active_secs.fetch_add(secs, Ordering::Relaxed);
            }
            if got || wall.saturating_sub(then_wall) > ASLEEP {
                (self.stalled, self.in_drop, self.stall_secs, self.stall_counted) = (None, false, 0, 0);
            } else if sent {
                self.stall_secs += secs;
                let (since, stalled_packets, stalled_questions, last) = self.stalled.get_or_insert((then, 0, 0, now));
                *stalled_packets += packets;
                *stalled_questions += unanswered;
                *last = now;
                let reached = load(&c.first_from_ms) != 0;
                let telling = *stalled_questions > 0 || *stalled_packets >= DROP_PACKETS;
                let lasted = now.duration_since(*since);
                if reached && telling && lasted >= DROP_AFTER && ours() {
                    if !self.in_drop {
                        c.drops.fetch_add(1, Ordering::Relaxed);
                        self.in_drop = true;
                    }
                    if lasted >= LONG_DROP && !self.ended {
                        (ends, self.ended) = (true, true);
                    }
                }
            }
        }
        // The time under way said to be unserved, or paused (served.rs):
        // its seconds so far, and from now on as they come, as the exit
        // said last; none unserved past the package's date, when nothing
        // is owed any more.
        let said = |stall: &std::sync::Mutex<Option<Instant>>| *stall.lock().unwrap_or_else(|e| e.into_inner());
        let (unserved, paused) = (said(&c.unserved_stall), said(&c.paused_stall));
        if let Some((since, ..)) = self.stalled
            && ours()
        {
            let more = self.stall_secs - self.stall_counted;
            if unserved == Some(since) {
                let until = c.package.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|(_, until)| *until);
                if until.is_none_or(|until| wall < until) {
                    c.unserved_secs.fetch_add(more, Ordering::Relaxed);
                }
                self.stall_counted = self.stall_secs;
            } else if paused == Some(since) {
                c.paused_secs.fetch_add(more, Ordering::Relaxed);
                self.stall_counted = self.stall_secs;
            }
        }
        self.last = Some((now, wall, counts));
        self.window.push_back((now, from_bytes));
        while self.window.front().is_some_and(|(at, _)| now.duration_since(*at) > PEAK_KEPT) {
            self.window.pop_front();
        }
        if let Some(&(at, bytes)) = self.window.front() {
            let over = now.duration_since(at);
            let came = from_bytes.saturating_sub(bytes);
            if over >= PEAK_OVER && came > PEAK_LEAST && ours() {
                let bps = (came as f64 * 8.0 / over.as_secs_f64()) as u64;
                c.peak_bps.fetch_max(bps, Ordering::Relaxed);
            }
        }
        ends
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unix seconds, for the sampler's wall clock.
    const WALL: u64 = 1_800_000_000;

    fn session(start: u64, exit: &str) -> Session {
        Session {
            start,
            end: start + 60,
            exit: exit.into(),
            npub: None,
            reached: true,
            connect_ms: None,
            latency_ms: None,
            peak_bps: None,
            drops: 0,
            seconds: 60,
            bytes_to: 1,
            bytes_from: 2,
            paid: false,
            unserved: None,
            package: None,
            until: None,
            over: false,
            unserved_seconds: 0,
            pauses: 0,
            paused_seconds: 0,
        }
    }

    /// The line the daemon writes is the one fips-exit-proto reads: the
    /// vectors' `line`, written here from its fields.
    #[test]
    fn the_line_is_the_vectors() {
        let line = Session {
            start: 1799992800,
            end: 1799996400,
            exit: "fd12:3456::1".into(),
            npub: Some("npub1x0examplexitxexamplexitxexamplexitxexamplexitxexample0".into()),
            reached: true,
            connect_ms: Some(120),
            latency_ms: Some(42),
            peak_bps: Some(18000000),
            drops: 0,
            seconds: 3400,
            bytes_to: 1000000,
            bytes_from: 20000000,
            paid: true,
            unserved: None,
            package: Some("p0123456789abcdef".into()),
            until: Some(1800086400),
            over: false,
            unserved_seconds: 0,
            pauses: 0,
            paused_seconds: 0,
        }
        .line();
        let vectors = include_str!("../../payd/proto/vectors/history.json");
        assert!(vectors.contains(&format!("\"text\": \"{line}\"")), "{line}");
    }

    #[test]
    fn what_is_kept_is_the_newest_of_the_exits_used_last() {
        let now = 1_800_000_000;
        let mut lines = Vec::new();
        for n in 0..(PER_EXIT as u64 + 5) {
            lines.push(Line::of(&session(now - 10_000 + n, "fd00::1")));
        }
        lines.push(Line::of(&session(now - YEAR - 61, "fd00::2")));
        let kept = kept(lines, now);
        assert_eq!(kept.len(), PER_EXIT, "the newest of one exit, and nothing older than a year");
        assert_eq!(kept[0].start, now - 10_000 + 5, "the oldest of them first");
        let many: Vec<Line> = (0..(EXITS as u64 + 3))
            .map(|n| Line::of(&session(now - 5000 + n, &format!("fd00::{:x}", n + 16))))
            .collect();
        let kept = super::kept(many, now);
        assert_eq!(kept.len(), EXITS);
        assert!(!kept.iter().any(|line| line.exit == "fd00::10"), "the exit used longest ago went first");
    }

    #[test]
    fn the_file_is_written_whole_and_read_back() {
        let dir = std::env::temp_dir().join(format!("fips-exit-client-history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("sub/history");
        let named = || Some(path.to_string_lossy().into_owned());
        let history = History::load(named(), EVERY);
        let now = 1_800_000_000;
        history.end_with(now, || Some(session(now - 100, "fd00::1"))).unwrap();
        let under_way = session(now - 30, &"FD00:0::2".parse::<std::net::Ipv6Addr>().unwrap().to_string());
        history.write_with(now, || Some(under_way.clone())).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(HEADER));
        assert_eq!(text.lines().count(), 3, "{text}");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o644);
        assert!(!dir.join("sub/history.new").exists(), "nothing left beside it");
        // What is under way is written, not kept as ended: it is written
        // again as it stands.
        let again = History::load(named(), EVERY);
        assert_eq!(again.done.lock().unwrap().len(), 2, "a daemon that died finds the one under way");
        history.end_with(now, || None).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
        // A byte gone wrong costs its line, not the rest.
        let mut bytes = format!("{HEADER}{}\n", Line::of(&session(now - 100, "fd00::1")).text).into_bytes();
        bytes.extend_from_slice(b"start=1 end=2 exit=fd00::\xff reached=1\n");
        std::fs::write(&path, &bytes).unwrap();
        let read = History::load(named(), EVERY);
        let read = read.done.lock().unwrap();
        assert_eq!((read.len(), read[0].exit.as_str()), (1, "fd00::1"), "the other line is read");
        // A file that cannot be read at all is left as it is, and nothing
        // is kept: it is not written over.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let unreadable = History::load(named(), EVERY);
        unreadable.end_with(now, || Some(session(now - 10, "fd00::3"))).unwrap();
        assert!(path.is_dir() && unreadable.path.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nothing_is_written_where_none_is_kept() {
        let history = History::load(None, EVERY);
        history.end_with(100, || Some(session(10, "fd00::1"))).unwrap();
    }

    #[test]
    fn the_lowest_tenth_of_the_answers() {
        assert_eq!(latency_of(&[]), None);
        assert_eq!(latency_of(&[0, 0, 0]), None);
        let mut counts = vec![0u32; 100];
        counts[40] = 9;
        counts[90] = 81;
        assert_eq!(latency_of(&counts), Some(40), "9 of 90 is a tenth");
        counts[40] = 8;
        assert_eq!(latency_of(&counts), Some(90));
        counts[5] = 1;
        assert_eq!(latency_of(&counts), Some(40), "the tenth of 90 is the ninth");
    }

    #[test]
    fn the_sampler_counts_time_speed_and_drops() {
        let c = Counters::default();
        let mut sampler = Sampler::default();
        let t0 = Instant::now();
        let mut tick = |s: u64| sampler.tick(&c, t0 + Duration::from_secs(s), WALL + s);
        tick(0);
        // 3 s of sending and getting, 4 MB in 9 s: a speed.
        for s in [3, 6, 9] {
            c.to_exit_packets.fetch_add(10, Ordering::Relaxed);
            c.from_exit_packets.fetch_add(10, Ordering::Relaxed);
            c.from_exit_bytes.fetch_add(1_333_334, Ordering::Relaxed);
            c.first_from_ms.store(1, Ordering::Relaxed);
            tick(s);
        }
        assert_eq!(c.active_secs.load(Ordering::Relaxed), 9);
        let bps = c.peak_bps.load(Ordering::Relaxed);
        assert!((3_500_000..=3_600_000).contains(&bps), "{bps}");
        // Packets to the exit, nothing back: a drop once 20 s have passed
        // and 20 packets gone, and only one.
        for s in (12..=60).step_by(3) {
            c.to_exit_packets.fetch_add(2, Ordering::Relaxed);
            tick(s);
        }
        assert_eq!(c.drops.load(Ordering::Relaxed), 1);
        // Something back, then a question unanswered for 20 s: another.
        c.from_exit_packets.fetch_add(1, Ordering::Relaxed);
        tick(63);
        for s in (66..=90).step_by(3) {
            if s == 66 {
                c.relay_queries.fetch_add(1, Ordering::Relaxed);
            }
            if s == 72 {
                c.relay_unanswered.fetch_add(1, Ordering::Relaxed);
            }
            c.to_exit_packets.fetch_add(1, Ordering::Relaxed);
            tick(s);
        }
        assert_eq!(c.drops.load(Ordering::Relaxed), 2, "an unanswered question tells");
        // Sends that fail count as sent.
        c.from_exit_packets.fetch_add(1, Ordering::Relaxed);
        tick(93);
        for s in (96..=126).step_by(3) {
            c.send_failed.fetch_add(3, Ordering::Relaxed);
            tick(s);
        }
        assert_eq!(c.drops.load(Ordering::Relaxed), 3, "failed sends tell");
        // Nothing sent: no time counted.
        let time = c.active_secs.load(Ordering::Relaxed);
        tick(129);
        assert_eq!(c.active_secs.load(Ordering::Relaxed), time);
    }

    #[test]
    fn a_long_drop_ends_the_session_once() {
        let c = Counters::default();
        let mut sampler = Sampler::default();
        let t0 = Instant::now();
        let mut tick = |s: u64| sampler.tick(&c, t0 + Duration::from_secs(s), WALL + s);
        c.first_from_ms.store(1, Ordering::Relaxed);
        assert!(!tick(0));
        let mut ended = Vec::new();
        for s in (3..=900).step_by(3) {
            c.to_exit_packets.fetch_add(5, Ordering::Relaxed);
            if tick(s) {
                ended.push(s);
            }
        }
        assert_eq!(ended, [600], "ten minutes after the drop began, and once");
        assert_eq!(c.drops.load(Ordering::Relaxed), 1, "one drop, however long");
        // Not reached: the end of the day ends it, not this.
        let c = Counters::default();
        let mut sampler = Sampler::default();
        for s in (0..=900).step_by(3) {
            c.to_exit_packets.fetch_add(5, Ordering::Relaxed);
            assert!(!sampler.tick(&c, t0 + Duration::from_secs(s), WALL + s));
        }
    }

    #[test]
    fn one_connection_unanswered_or_a_sleep_is_no_drop() {
        let c = Counters::default();
        let mut sampler = Sampler::default();
        let t0 = Instant::now();
        c.first_from_ms.store(1, Ordering::Relaxed);
        sampler.tick(&c, t0, WALL);
        // A connection to a host that is down: its SYN and a few retries.
        for s in (3..=60).step_by(3) {
            if s % 9 == 0 {
                c.to_exit_packets.fetch_add(1, Ordering::Relaxed);
            }
            sampler.tick(&c, t0 + Duration::from_secs(s), WALL + s);
        }
        assert_eq!(c.drops.load(Ordering::Relaxed), 0, "a lone connection unanswered is not the exit's");
        // Much sent, but across a sleep of the machine's: the monotonic
        // clock stopped, the wall clock did not.
        c.from_exit_packets.fetch_add(1, Ordering::Relaxed);
        sampler.tick(&c, t0 + Duration::from_secs(63), WALL + 63);
        for (n, s) in (66..=84).step_by(3).enumerate() {
            c.to_exit_packets.fetch_add(10, Ordering::Relaxed);
            let wall = if n >= 3 { WALL + s + 3600 } else { WALL + s };
            sampler.tick(&c, t0 + Duration::from_secs(s), wall);
        }
        assert_eq!(c.drops.load(Ordering::Relaxed), 0, "a sleep is no drop");
    }

    #[test]
    fn no_drop_before_the_exit_ever_answered() {
        let c = Counters::default();
        let mut sampler = Sampler::default();
        let t0 = Instant::now();
        for s in (0..=60).step_by(3) {
            c.to_exit_packets.fetch_add(10, Ordering::Relaxed);
            sampler.tick(&c, t0 + Duration::from_secs(s), WALL + s);
        }
        assert_eq!(c.drops.load(Ordering::Relaxed), 0, "not reached is not a drop");
    }

    /// The exit's payment service is asked once the tunnel has carried
    /// nothing back for a minute, this node sending as a drop counts it and
    /// still sending, whether or not the exit ever answered; not for a lone
    /// connection unanswered, and no longer once anything comes back from
    /// the exit, carried or refused here.
    /// A time with nothing back that the exit said was unserved counts
    /// toward `unserved_secs` whole, from its start, as `active_secs` counts
    /// it, until something comes back; another, not said to be, does not.
    #[test]
    fn a_time_said_unserved_counts_from_its_start() {
        let c = Counters::default();
        let mut sampler = Sampler::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let send = |sampler: &mut Sampler, s: u64| {
            c.to_exit_packets.fetch_add(10, Ordering::Relaxed);
            sampler.tick(&c, at(s), WALL + s);
        };
        sampler.tick(&c, at(0), WALL);
        for s in (3..=60).step_by(3) {
            send(&mut sampler, s);
        }
        let since = sampler.stalled_long(at(60)).expect("a minute of nothing back");
        assert_eq!(c.unserved_secs.load(Ordering::Relaxed), 0, "not said yet");
        *c.unserved_stall.lock().unwrap() = Some(since);
        send(&mut sampler, 63);
        assert_eq!(c.unserved_secs.load(Ordering::Relaxed), 63, "from its start");
        send(&mut sampler, 66);
        assert_eq!(c.unserved_secs.load(Ordering::Relaxed), 66);
        // Something back: it ends there.
        c.from_exit_packets.fetch_add(1, Ordering::Relaxed);
        sampler.tick(&c, at(69), WALL + 69);
        assert_eq!(c.unserved_secs.load(Ordering::Relaxed), 66);
        // Another time with nothing back, not said to be unserved.
        for s in (72..=150).step_by(3) {
            send(&mut sampler, s);
        }
        assert_eq!(c.unserved_secs.load(Ordering::Relaxed), 66, "the time said was another");
        assert_eq!(c.active_secs.load(Ordering::Relaxed), 150);
        // Said, and the package's date past: nothing is owed then.
        *c.package.lock().unwrap() = Some(("p0123456789abcdef".into(), Some(WALL + 100)));
        *c.unserved_stall.lock().unwrap() = sampler.stalled_long(at(150));
        send(&mut sampler, 153);
        assert_eq!(c.unserved_secs.load(Ordering::Relaxed), 66, "past its date");
    }

    /// A time with nothing back the exit said was paused counts toward
    /// `paused_secs` the same way, and not toward `unserved_secs`; one said
    /// unserved first, and then paused, is each from then on, and no
    /// second is counted twice.
    #[test]
    fn a_time_said_paused_counts_apart() {
        let c = Counters::default();
        let mut sampler = Sampler::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let send = |sampler: &mut Sampler, s: u64| {
            c.to_exit_packets.fetch_add(10, Ordering::Relaxed);
            sampler.tick(&c, at(s), WALL + s);
        };
        let n = |counter: &std::sync::atomic::AtomicU64| counter.load(Ordering::Relaxed);
        sampler.tick(&c, at(0), WALL);
        for s in (3..=60).step_by(3) {
            send(&mut sampler, s);
        }
        let since = sampler.stalled_long(at(60)).expect("a minute of nothing back");
        *c.unserved_stall.lock().unwrap() = Some(since);
        send(&mut sampler, 63);
        assert_eq!((n(&c.unserved_secs), n(&c.paused_secs)), (63, 0));
        // Paused from now on: what comes is the pause's.
        *c.unserved_stall.lock().unwrap() = None;
        *c.paused_stall.lock().unwrap() = Some(since);
        send(&mut sampler, 66);
        send(&mut sampler, 69);
        assert_eq!((n(&c.unserved_secs), n(&c.paused_secs)), (63, 6));
        // Past the package's date: paused all the same, its end moving.
        *c.package.lock().unwrap() = Some(("p0123456789abcdef".into(), Some(WALL)));
        send(&mut sampler, 72);
        assert_eq!(n(&c.paused_secs), 9);
        // Something back: it ends there; the next, said paused, from its
        // start.
        c.from_exit_packets.fetch_add(1, Ordering::Relaxed);
        sampler.tick(&c, at(75), WALL + 75);
        for s in (78..=138).step_by(3) {
            send(&mut sampler, s);
        }
        assert_eq!(n(&c.paused_secs), 9, "not said yet");
        *c.paused_stall.lock().unwrap() = sampler.stalled_long(at(138));
        send(&mut sampler, 141);
        assert_eq!((n(&c.unserved_secs), n(&c.paused_secs)), (63, 9 + 66));
    }

    #[test]
    fn a_minute_with_nothing_back_is_the_time_to_ask() {
        let c = Counters::default();
        let mut sampler = Sampler::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        sampler.tick(&c, at(0), WALL);
        for s in (3..=57).step_by(3) {
            c.to_exit_packets.fetch_add(10, Ordering::Relaxed);
            sampler.tick(&c, at(s), WALL + s);
            assert!(sampler.stalled_long(at(s)).is_none(), "{s} s");
        }
        c.to_exit_packets.fetch_add(10, Ordering::Relaxed);
        sampler.tick(&c, at(60), WALL + 60);
        assert_eq!(sampler.stalled_long(at(60)), Some(at(0)), "never reached, and a minute of nothing back");
        c.from_exit_packets.fetch_add(1, Ordering::Relaxed);
        sampler.tick(&c, at(63), WALL + 63);
        assert!(sampler.stalled_long(at(63)).is_none(), "something came back");
        // A lone connection to a host that is down: a few packets.
        for s in (66..=150).step_by(3) {
            if s % 30 == 0 {
                c.to_exit_packets.fetch_add(1, Ordering::Relaxed);
            }
            sampler.tick(&c, at(s), WALL + s);
        }
        assert!(sampler.stalled_long(at(150)).is_none());
        // A question to the exit's resolver, unanswered, tells as much as
        // many packets.
        for s in (153..=216).step_by(3) {
            c.relay_queries.fetch_add(1, Ordering::Relaxed);
            if s >= 159 {
                c.relay_unanswered.fetch_add(1, Ordering::Relaxed);
            }
            sampler.tick(&c, at(s), WALL + s);
        }
        assert!(sampler.stalled_long(at(216)).is_some());
        // Another exit: its session starts again.
        c.epoch.fetch_add(1, Ordering::Relaxed);
        sampler.tick(&c, at(219), WALL + 219);
        assert!(sampler.stalled_long(at(219)).is_none());
        // A burst, then nothing sent: no longer sending, no question.
        for s in (222..=228).step_by(3) {
            c.to_exit_packets.fetch_add(10, Ordering::Relaxed);
            sampler.tick(&c, at(s), WALL + s);
        }
        for s in (231..=300).step_by(3) {
            sampler.tick(&c, at(s), WALL + s);
        }
        assert!(sampler.stalled_long(at(300)).is_none(), "the last sent more than 20 s ago");
        // What the exit sent that was refused here came back all the same.
        for s in (303..=366).step_by(3) {
            c.to_exit_packets.fetch_add(10, Ordering::Relaxed);
            if s == 360 {
                c.from_exit_blocked_icmp_error.fetch_add(1, Ordering::Relaxed);
            }
            sampler.tick(&c, at(s), WALL + s);
        }
        assert!(sampler.stalled_long(at(366)).is_none(), "an ICMP error refused here is from the exit");
        // The exit's resolver answers and the tunnel carries nothing back,
        // its retries backing off: answers in the ticks with no packet do
        // not end the stall.
        for s in (369..=432).step_by(3) {
            if s % 9 == 0 {
                c.to_exit_packets.fetch_add(10, Ordering::Relaxed);
            }
            c.relay_queries.fetch_add(1, Ordering::Relaxed);
            c.relay_answers.fetch_add(1, Ordering::Relaxed);
            sampler.tick(&c, at(s), WALL + s);
        }
        assert_eq!(sampler.stalled_long(at(432)), Some(at(360)), "the resolver answering is not the tunnel");
        c.from_exit_packets.fetch_add(1, Ordering::Relaxed);
        sampler.tick(&c, at(435), WALL + 435);
        // A host that is down retried, names answered meanwhile, an answer
        // in the tick after its question: nothing telling.
        for s in (438..=501).step_by(3) {
            if s % 30 == 0 {
                c.to_exit_packets.fetch_add(1, Ordering::Relaxed);
            }
            c.relay_queries.fetch_add(1, Ordering::Relaxed);
            if s > 438 {
                c.relay_answers.fetch_add(1, Ordering::Relaxed);
            }
            sampler.tick(&c, at(s), WALL + s);
        }
        assert!(sampler.stalled_long(at(501)).is_none(), "answered questions tell nothing");
        // Questions alone, answered: back.
        for s in (504..=567).step_by(3) {
            c.relay_queries.fetch_add(1, Ordering::Relaxed);
            c.relay_answers.fetch_add(1, Ordering::Relaxed);
            sampler.tick(&c, at(s), WALL + s);
        }
        assert!(sampler.stalled_long(at(567)).is_none());
    }
}
