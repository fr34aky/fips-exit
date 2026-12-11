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
const YEAR: u64 = 365 * 86_400;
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
/// A drop: packets went to the exit this long and none came back, after
/// some had.
const DROP_AFTER: Duration = Duration::from_secs(20);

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
    /// What `path` holds already; nothing kept where `path` is none.
    pub fn load(path: Option<String>, every: u64) -> History {
        let done = path
            .as_deref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .map(|text| {
                text.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .filter_map(Line::read)
                    .collect()
            })
            .unwrap_or_default();
        History { path, every: Duration::from_secs(every), done: Mutex::new(done) }
    }

    /// The file written again, with `current`, the session under way, as it
    /// stands. Nothing where no file is kept.
    pub fn write(&self, current: Option<&Session>, now: u64) -> std::io::Result<()> {
        let done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        self.write_held(&done, current, now)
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
        let new = path.with_extension(format!("new.{}", std::process::id()));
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

    /// A session that ended: kept, and the file written.
    pub fn end(&self, session: Option<Session>, now: u64) -> std::io::Result<()> {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = &session {
            done.push(Line::of(session));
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
    last: Option<(Instant, [u64; 4])>,
    window: VecDeque<(Instant, u64)>,
    /// Since when packets went to the exit and none came back.
    sending_since: Option<Instant>,
    in_drop: bool,
}

impl Sampler {
    pub fn tick(&mut self, c: &Counters, now: Instant) {
        let epoch = c.epoch.load(Ordering::Relaxed);
        if epoch != self.epoch {
            *self = Sampler { epoch, ..Sampler::default() };
        }
        let load = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
        // Packets to the exit, from it; questions to its resolver, answers.
        let counts =
            [load(&c.to_exit_packets), load(&c.from_exit_packets), load(&c.relay_queries), load(&c.relay_answers)];
        let from_bytes = load(&c.from_exit_bytes);
        if let Some((then, before)) = self.last {
            let sent = counts[0] > before[0] || counts[2] > before[2];
            let got = counts[1] > before[1] || counts[3] > before[3];
            if sent || got {
                c.active_secs.fetch_add(now.duration_since(then).as_secs_f64().round() as u64, Ordering::Relaxed);
            }
            if got {
                (self.sending_since, self.in_drop) = (None, false);
            } else if sent {
                let since = *self.sending_since.get_or_insert(then);
                let reached = load(&c.first_from_ms) != 0;
                if reached && !self.in_drop && now.duration_since(since) >= DROP_AFTER {
                    c.drops.fetch_add(1, Ordering::Relaxed);
                    self.in_drop = true;
                }
            }
        }
        self.last = Some((now, counts));
        self.window.push_back((now, from_bytes));
        while self.window.front().is_some_and(|(at, _)| now.duration_since(*at) > PEAK_KEPT) {
            self.window.pop_front();
        }
        if let Some(&(at, bytes)) = self.window.front() {
            let over = now.duration_since(at);
            let came = from_bytes.saturating_sub(bytes);
            if over >= PEAK_OVER && came > PEAK_LEAST {
                let bps = (came as f64 * 8.0 / over.as_secs_f64()) as u64;
                c.peak_bps.fetch_max(bps, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let history = History::load(Some(path.to_string_lossy().into_owned()), EVERY);
        let now = 1_800_000_000;
        history.end(Some(session(now - 100, "fd00::1")), now).unwrap();
        history
            .write(
                Some(&session(now - 30, "FD00:0::2".parse::<std::net::Ipv6Addr>().unwrap().to_string().as_str())),
                now,
            )
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(HEADER));
        assert_eq!(text.lines().count(), 3, "{text}");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o644);
        // What is under way is written, not kept as ended: it is written
        // again as it stands.
        let again = History::load(Some(path.to_string_lossy().into_owned()), EVERY);
        assert_eq!(again.done.lock().unwrap().len(), 2, "a daemon that died finds the one under way");
        history.end(None, now).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nothing_is_written_where_none_is_kept() {
        let history = History::load(None, EVERY);
        history.end(Some(session(10, "fd00::1")), 100).unwrap();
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
        let at = |s: u64| t0 + Duration::from_secs(s);
        sampler.tick(&c, at(0));
        // 3 s of sending and getting, 4 MB in 9 s: a speed.
        for s in [3, 6, 9] {
            c.to_exit_packets.fetch_add(10, Ordering::Relaxed);
            c.from_exit_packets.fetch_add(10, Ordering::Relaxed);
            c.from_exit_bytes.fetch_add(1_333_334, Ordering::Relaxed);
            c.first_from_ms.store(1, Ordering::Relaxed);
            sampler.tick(&c, at(s));
        }
        assert_eq!(c.active_secs.load(Ordering::Relaxed), 9);
        let bps = c.peak_bps.load(Ordering::Relaxed);
        assert!((3_500_000..=3_600_000).contains(&bps), "{bps}");
        // Sending, nothing back: a drop once 20 s have passed, and only one.
        for s in (12..=45).step_by(3) {
            c.to_exit_packets.fetch_add(1, Ordering::Relaxed);
            sampler.tick(&c, at(s));
        }
        assert_eq!(c.drops.load(Ordering::Relaxed), 1);
        // Something back, then nothing again: another.
        c.from_exit_packets.fetch_add(1, Ordering::Relaxed);
        sampler.tick(&c, at(48));
        for s in (51..=75).step_by(3) {
            c.relay_queries.fetch_add(1, Ordering::Relaxed);
            sampler.tick(&c, at(s));
        }
        assert_eq!(c.drops.load(Ordering::Relaxed), 2, "questions to the resolver count as sending");
        // Nothing sent: no time counted.
        let time = c.active_secs.load(Ordering::Relaxed);
        sampler.tick(&c, at(78));
        assert_eq!(c.active_secs.load(Ordering::Relaxed), time);
    }

    #[test]
    fn no_drop_before_the_exit_ever_answered() {
        let c = Counters::default();
        let mut sampler = Sampler::default();
        let t0 = Instant::now();
        for s in (0..=60).step_by(3) {
            c.to_exit_packets.fetch_add(1, Ordering::Relaxed);
            sampler.tick(&c, t0 + Duration::from_secs(s));
        }
        assert_eq!(c.drops.load(Ordering::Relaxed), 0, "not reached is not a drop");
    }
}
