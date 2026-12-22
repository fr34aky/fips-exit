//! What a client learnt of each exit it used: the history of its sessions,
//! and what is shown of it ([Reputation of exits](../../docs/reputation.md)).
//!
//! `fips-exit-client` writes the history, one session a line of `key=value`
//! words. [`parse`] reads it, and [`summary`] says of one exit's sessions
//! what `fips-exit-pay find` and fips2go show: a [`Standing`], and the
//! details. Both are held to `vectors/history.json`, whose `line` is what
//! the daemon writes.
//!
//! ```text
//! # fips-exit-client: the sessions this node had through exits (docs/reputation.md)
//! start=1800000000 end=1800003600 exit=fd12:3456::1 npub=npub1… reached=1 connect_ms=120 latency_ms=42 peak_bps=18000000 drops=0 seconds=3400 bytes_to=1000000 bytes_from=20000000 paid=1 package=p0123456789abcdef until=1800086400
//! ```
//!
//! - `start`, `end`: unix seconds. `exit`: its fips address. `npub`: where
//!   the client's config names the exit by one.
//! - `reached`: 1 when anything came back from the exit, a packet or an
//!   answer of its resolver; 0 when this node sent and nothing came back.
//! - `connect_ms`: from the first packet or question to the exit to the
//!   first back. `latency_ms`: the lowest tenth of the times its resolver
//!   took to answer. `peak_bps`: the most bits a second that came from it,
//!   over about ten seconds, when that was more than 1 MB. Each left out
//!   where there is none.
//! - `drops`: times packets went to the exit for 20 s and none came back,
//!   after some had. `seconds`: how long the session carried anything.
//!   `bytes_to`, `bytes_from`: the inner packets' bytes each way.
//! - `paid`: 1 when the exit's payment service said, in the session, that
//!   this node's package was live (bytes left, its date not past, this node
//!   in it); left out where it did not say so. `unserved`: when it said so
//!   while the tunnel had carried nothing back for a minute, this node
//!   sending meanwhile ([`UNSERVED_AFTER`]), and a ping the client sent
//!   through the tunnel then got nothing back either: the first time in the
//!   session, unix seconds; it says `paid` too. Left out where it did not;
//!   0 is the same as left out.
//! - `package`: the exit's name for that package (`p` and 16 hex digits),
//!   where it said one; it says `paid` too. `until`: the package's date,
//!   as the exit said it; left out where it said none, and 0 is none.
//!   `over`: 1 where the exit said later in the session that the package
//!   was not live any more (spent, past its date, this node taken out).
//!   `unserved_seconds`: of `seconds`, those in which the tunnel carried
//!   nothing back while the exit said the package was live, counted from
//!   the start of each time that was `unserved`; left out where none.
//! - `pauses`: the times with nothing back in which the exit said the
//!   package was *paused* (the exit paused, and its end moves later by the
//!   time the pause lasts); `paused_seconds`: of `seconds`, those, each
//!   such time whole. Neither served nor unserved: a package is judged by
//!   the rest of its time. Left out where none.
//!
//! A word this reader does not know is passed over, so that a later
//! daemon can say more. A line without `start`, `end`, `exit` and
//! `reached`, or with any word that does not read, is passed over whole.

use std::net::Ipv6Addr;

/// Where `fips-exit-client` keeps the history unless its config says
/// (`HISTORY`); on OpenWrt, where `/var` is in memory, in what an upgrade
/// keeps. As `client/src/history.rs` has them.
pub const PATH: &str = "/var/lib/fips-exit-client/history";
pub const OPENWRT_PATH: &str = "/etc/fips-exit/client-history";

/// A day, in seconds: what the states count days in (UTC).
pub const DAY: u64 = 86_400;
/// How far back a [`Standing`] looks.
pub const WINDOW: u64 = 90 * DAY;
/// The newest sessions that, none of them reaching the exit, make it one
/// to avoid; and on how many days at least they were.
pub const AVOID_AFTER: usize = 3;
pub const AVOID_DAYS: usize = 2;
/// How long the tunnel carried nothing back, this node sending, before the
/// exit's payment service is asked whether this node's package is live: a
/// time in which it said so, and the tunnel tried gave nothing back, was
/// not served as paid (`unserved`). A session said `unserved` counts this
/// much of it unserved at least, its `unserved_seconds` or not: the least
/// the time was when it was asked, as a line of 0.13.0 has no more.
pub const UNSERVED_AFTER: u64 = 60;
/// A package is not served as paid where more than one part in this many
/// of the time it was in use went unserved (`unserved_seconds` of
/// `seconds`): a tenth.
pub const UNSERVED_PART: u64 = 10;

/// One session: the daemon carrying traffic to one exit, from its start or
/// the exit's change to its stop or the next change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub start: u64,
    pub end: u64,
    pub exit: Ipv6Addr,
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
    /// The package it said was live: the exit's name for it, and its date.
    pub package: Option<String>,
    pub until: Option<u64>,
    /// It said later in the session that the package was not live.
    pub over: bool,
    /// Of `seconds`, those the tunnel carried nothing back in while it
    /// said the package was live.
    pub unserved_seconds: u64,
    /// The times with nothing back in which it said the package was
    /// paused, and their seconds, of `seconds`.
    pub pauses: u64,
    pub paused_seconds: u64,
}

/// An exit's name for a package, as it says one: `p` and 16 hex digits.
pub fn is_package_id(id: &str) -> bool {
    id.len() == 17 && id.starts_with('p') && id[1..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Session {
    /// The session as a line of the history, without its newline.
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

    /// One line of the history, if it reads as a session.
    pub fn read(line: &str) -> Option<Session> {
        let (mut start, mut end, mut exit, mut reached) = (None, None, None, None);
        let mut session = Session {
            start: 0,
            end: 0,
            exit: Ipv6Addr::UNSPECIFIED,
            npub: None,
            reached: false,
            connect_ms: None,
            latency_ms: None,
            peak_bps: None,
            drops: 0,
            seconds: 0,
            bytes_to: 0,
            bytes_from: 0,
            paid: false,
            unserved: None,
            package: None,
            until: None,
            over: false,
            unserved_seconds: 0,
            pauses: 0,
            paused_seconds: 0,
        };
        for word in line.split_ascii_whitespace() {
            let (key, value) = word.split_once('=')?;
            let number = || value.parse::<u64>().ok();
            match key {
                "start" => start = Some(number()?),
                "end" => end = Some(number()?),
                "exit" => exit = Some(value.parse::<Ipv6Addr>().ok()?),
                "npub" => {
                    let npub = value.to_ascii_lowercase();
                    if !npub.starts_with("npub1") || !npub.bytes().all(|b| b.is_ascii_alphanumeric()) {
                        return None;
                    }
                    session.npub = Some(npub);
                }
                "reached" => {
                    reached = Some(match value {
                        "1" => true,
                        "0" => false,
                        _ => return None,
                    })
                }
                "connect_ms" => session.connect_ms = Some(number()?),
                "latency_ms" => session.latency_ms = Some(number()?),
                "peak_bps" => session.peak_bps = Some(number()?),
                "drops" => session.drops = number()?,
                "seconds" => session.seconds = number()?,
                "bytes_to" => session.bytes_to = number()?,
                "bytes_from" => session.bytes_from = number()?,
                "paid" => {
                    session.paid = match value {
                        "1" => true,
                        "0" => false,
                        _ => return None,
                    }
                }
                // 0 is none, as the daemon counts it.
                "unserved" => session.unserved = Some(number()?).filter(|&at| at != 0),
                "package" => {
                    if !is_package_id(value) {
                        return None;
                    }
                    session.package = Some(value.to_string());
                }
                "until" => session.until = Some(number()?).filter(|&until| until != 0),
                "over" => {
                    session.over = match value {
                        "1" => true,
                        "0" => false,
                        _ => return None,
                    }
                }
                "unserved_seconds" => session.unserved_seconds = number()?,
                "pauses" => session.pauses = number()?,
                "paused_seconds" => session.paused_seconds = number()?,
                _ => {}
            }
        }
        session.start = start?;
        session.end = end?;
        session.exit = exit?;
        session.reached = reached?;
        session.paid |= session.unserved.is_some() || session.package.is_some();
        (session.end >= session.start).then_some(session)
    }
}

/// The sessions in a history's text: comments, empty lines and lines that
/// do not read are passed over.
pub fn parse(text: &str) -> Vec<Session> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(Session::read)
        .collect()
}

/// What a client shows of an exit, from its own history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Standing {
    /// Some session in [`WINDOW`] reached it, and it is not to be avoided.
    Worked,
    /// Neither: sessions that did not reach it, too few or on one day.
    None,
    /// The newest [`AVOID_AFTER`] sessions in [`WINDOW`] did not reach it,
    /// on [`AVOID_DAYS`] days at least (of those that are not passed over
    /// as paused: one that did not reach it while it said it was paused);
    /// or of its packages in [`WINDOW`]
    /// that are over, those not served as paid weigh more than those that
    /// were ([`InUse::served`], [`summary_weighed`]).
    Avoid,
}

impl Standing {
    /// As `--json` says it.
    pub fn word(self) -> &'static str {
        match self {
            Standing::Worked => "worked",
            Standing::None => "none",
            Standing::Avoid => "avoid",
        }
    }
}

/// Of a package, its sessions in [`WINDOW`] summed up: how long it was in
/// use (`seconds`), how much of that went unserved, and how much the exit
/// said it was paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InUse {
    pub seconds: u64,
    pub unserved_seconds: u64,
    pub paused_seconds: u64,
}

impl InUse {
    /// Served as paid: no more than one part in [`UNSERVED_PART`] of its
    /// time in use unserved, of the time it was not paused.
    pub fn served(self) -> bool {
        self.unserved_seconds.saturating_mul(UNSERVED_PART) <= self.seconds.saturating_sub(self.paused_seconds)
    }
}

/// An exit's sessions in [`WINDOW`], summed up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub standing: Standing,
    pub sessions: usize,
    pub reached: usize,
    /// When the newest ended.
    pub last: u64,
    /// The middle of the sessions' own, of those that have one.
    pub connect_ms: Option<u64>,
    pub latency_ms: Option<u64>,
    pub peak_bps: Option<u64>,
    pub drops: u64,
    pub seconds: u64,
    pub bytes_to: u64,
    pub bytes_from: u64,
    /// Whether it served as paid, of its packages that are over: false
    /// where those it did not serve weigh more than those it did, true
    /// where it served them all; none where neither, or where none is over
    /// (as of an exit that sells nothing).
    pub served_as_paid: Option<bool>,
    /// When it last did not serve a package that is over as paid (unix
    /// seconds): the first time in that package's newest session that was
    /// `unserved`.
    pub unserved: Option<u64>,
    /// Its packages that are over, and were in use: how many it served as
    /// paid, and how many not. A paid session that names no package is
    /// one of its own.
    pub packages_served: usize,
    pub packages_unserved: usize,
    /// Those it did not serve, the newest first, of those a session named:
    /// each one's name, and when it went unserved (its newest `unserved`,
    /// or else when its newest session started). What a report of this
    /// node's names.
    pub unserved_packages: Vec<(String, u64)>,
    /// The package in use, not over yet: it is judged once it is.
    pub running: Option<InUse>,
    /// The times the exit said a package was paused while this node used
    /// it, and their seconds: an exit that pauses often shows it.
    pub pauses: u64,
    pub paused_seconds: u64,
}

/// The middle value, the lower of two; none of none.
fn middle(mut values: Vec<u64>) -> Option<u64> {
    values.sort_unstable();
    values.get(values.len().saturating_sub(1) / 2).copied()
}

/// One package's sessions, summed up.
struct Package<'a> {
    /// None for a paid session that names no package: a package of its own.
    id: Option<&'a str>,
    in_use: InUse,
    until: Option<u64>,
    over: bool,
    /// When its newest session started.
    newest: u64,
    /// The newest `unserved` of its sessions.
    unserved: Option<u64>,
}

/// What of `session` went unserved: its `unserved_seconds`, a minute at
/// least where it was said `unserved` ([`UNSERVED_AFTER`]), its `seconds`
/// not paused at most.
fn unserved_of(session: &Session) -> u64 {
    let least = if session.unserved.is_some() { UNSERVED_AFTER } else { 0 };
    session.unserved_seconds.max(least).min(session.seconds.saturating_sub(session.paused_seconds))
}

/// The packages `of`'s sessions name, the newest first (`of` is), each
/// with whether it is over at `now`: its newest session says so (one after
/// says it was live again, as after a top-up), its date is past, or a later
/// session names another. A paid session that names none is a package of
/// its own, over once a later session of the exit comes: the exit is judged
/// by what it says, whether it names its packages or not, as a line of
/// 0.13.0, which names none, is.
fn packages<'a>(of: &[&'a Session], now: u64) -> Vec<(Package<'a>, bool)> {
    let mut packages: Vec<Package> = Vec::new();
    for session in of {
        let id = session.package.as_deref();
        if id.is_none() && !session.paid {
            continue;
        }
        let package = match packages.iter_mut().find(|p| id.is_some() && p.id == id) {
            Some(package) => package,
            None => {
                // Its newest session, `of` being the newest first.
                packages.push(Package {
                    id,
                    in_use: InUse::default(),
                    until: None,
                    over: session.over,
                    newest: session.start,
                    unserved: None,
                });
                packages.last_mut().expect("just pushed")
            }
        };
        package.in_use.seconds = package.in_use.seconds.saturating_add(session.seconds);
        package.in_use.unserved_seconds = package.in_use.unserved_seconds.saturating_add(unserved_of(session));
        package.in_use.paused_seconds =
            package.in_use.paused_seconds.saturating_add(session.paused_seconds.min(session.seconds));
        package.until = package.until.max(session.until);
        package.unserved = package.unserved.max(session.unserved);
    }
    packages
        .into_iter()
        .map(|p| {
            let later = of.iter().any(|s| {
                s.start > p.newest
                    && match p.id {
                        Some(id) => s.package.as_deref().is_some_and(|other| other != id),
                        None => true,
                    }
            });
            let over = p.over || p.until.is_some_and(|until| until <= now) || later;
            (p, over)
        })
        .collect()
}

/// Of `sessions`, those of the exit at `exit`, in [`WINDOW`] before `now`,
/// summed up; none where there is none. Its packages each weigh the same.
pub fn summary(sessions: &[Session], exit: Ipv6Addr, now: u64) -> Option<Summary> {
    summary_weighed(sessions, exit, now, &|_| None)
}

/// [`summary`], each package that is over weighing what `sat_of` says was
/// paid for it, where it says: what this node's own purchases say, which
/// the history does not hold. One it says nothing of, or nothing paid for,
/// weighs the middle of those it does say, and each the same where it
/// says of none.
pub fn summary_weighed(
    sessions: &[Session],
    exit: Ipv6Addr,
    now: u64,
    sat_of: &dyn Fn(&str) -> Option<u64>,
) -> Option<Summary> {
    let mut of: Vec<&Session> =
        sessions.iter().filter(|s| s.exit == exit && s.end.saturating_add(WINDOW) >= now && s.start <= now).collect();
    if of.is_empty() {
        return None;
    }
    // The newest first.
    of.sort_by(|a, b| (b.start, b.end).cmp(&(a.start, a.end)));
    // A session that did not reach the exit while it said it was paused
    // says nothing of whether it can be reached: passed over here.
    let telling: Vec<&Session> = of.iter().copied().filter(|s| s.reached || s.pauses == 0).collect();
    let newest = &telling[..telling.len().min(AVOID_AFTER)];
    let mut days: Vec<u64> = newest.iter().map(|s| s.start / DAY).collect();
    days.dedup();
    let reached = of.iter().filter(|s| s.reached).count();
    let packages = packages(&of, now);
    // Over, and in use: one never used, or used only while it was paused,
    // is not judged.
    let ended: Vec<&Package> = packages
        .iter()
        .filter(|(p, over)| *over && p.in_use.seconds.saturating_sub(p.in_use.paused_seconds) > 0)
        .map(|(p, _)| p)
        .collect();
    let paid = |p: &Package| p.id.and_then(sat_of).filter(|&sat| sat > 0);
    let otherwise = middle(ended.iter().filter_map(|p| paid(p)).collect()).unwrap_or(1);
    let (mut served, mut unserved) = (0u64, 0u64);
    for p in &ended {
        let weight = paid(p).unwrap_or(otherwise);
        match p.in_use.served() {
            true => served = served.saturating_add(weight),
            false => unserved = unserved.saturating_add(weight),
        }
    }
    let not_served: Vec<&&Package> = ended.iter().filter(|p| !p.in_use.served()).collect();
    let served_as_paid = if ended.is_empty() {
        None
    } else if unserved > served {
        Some(false)
    } else if not_served.is_empty() {
        Some(true)
    } else {
        None
    };
    let unreached = newest.len() == AVOID_AFTER && newest.iter().all(|s| !s.reached) && days.len() >= AVOID_DAYS;
    let standing = if unreached || served_as_paid == Some(false) {
        Standing::Avoid
    } else if reached > 0 {
        Standing::Worked
    } else {
        Standing::None
    };
    let some = |value: fn(&Session) -> Option<u64>| middle(of.iter().filter_map(|s| value(s)).collect());
    Some(Summary {
        standing,
        sessions: of.len(),
        reached,
        last: of.iter().map(|s| s.end).max().unwrap_or(0),
        connect_ms: some(|s| s.connect_ms),
        latency_ms: some(|s| s.latency_ms),
        peak_bps: some(|s| s.peak_bps),
        drops: of.iter().map(|s| s.drops).sum(),
        seconds: of.iter().map(|s| s.seconds).sum(),
        bytes_to: of.iter().map(|s| s.bytes_to).sum(),
        bytes_from: of.iter().map(|s| s.bytes_from).sum(),
        served_as_paid,
        unserved: not_served.iter().filter_map(|p| p.unserved).max(),
        packages_served: ended.len() - not_served.len(),
        packages_unserved: not_served.len(),
        unserved_packages: not_served
            .iter()
            .filter_map(|p| Some((p.id?.to_string(), p.unserved.unwrap_or(p.newest))))
            .collect(),
        running: packages.iter().find(|(_, over)| !over).map(|(p, _)| p.in_use),
        pauses: of.iter().map(|s| s.pauses).fold(0, u64::saturating_add),
        paused_seconds: of.iter().map(|s| s.paused_seconds).fold(0, u64::saturating_add),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const VECTORS: &str = include_str!("../vectors/history.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).expect("vectors/history.json is JSON")
    }

    fn opt(value: &Value) -> Option<u64> {
        value.as_u64()
    }

    #[test]
    fn the_line_is_the_vectors() {
        let vectors = vectors();
        let line = vectors["line"]["text"].as_str().unwrap();
        let session = Session::read(line).expect("the vectors' line reads");
        assert_eq!(session.line(), line);
        let fields = &vectors["line"]["session"];
        assert_eq!(session.start, fields["start"].as_u64().unwrap());
        assert_eq!(session.exit.to_string(), fields["exit"].as_str().unwrap());
        assert_eq!(session.npub.as_deref(), fields["npub"].as_str());
        assert_eq!(session.peak_bps, opt(&fields["peak_bps"]));
        assert_eq!(session.paid, fields["paid"].as_bool().unwrap());
        assert_eq!(session.package.as_deref(), fields["package"].as_str());
        assert_eq!(session.until, opt(&fields["until"]));
    }

    #[test]
    fn lines_read_as_the_vectors_say() {
        for case in vectors()["read"].as_array().unwrap() {
            let about = case["case"].as_str().unwrap();
            let read = Session::read(case["line"].as_str().unwrap());
            match &case["session"] {
                Value::Null => assert_eq!(read, None, "{about}"),
                fields => {
                    let read = read.unwrap_or_else(|| panic!("{about}: does not read"));
                    assert_eq!(read.start, fields["start"].as_u64().unwrap(), "{about}");
                    assert_eq!(read.end, fields["end"].as_u64().unwrap(), "{about}");
                    assert_eq!(read.reached, fields["reached"].as_bool().unwrap(), "{about}");
                    assert_eq!(read.npub.as_deref(), fields["npub"].as_str(), "{about}");
                    assert_eq!(read.latency_ms, opt(&fields["latency_ms"]), "{about}");
                    assert_eq!(read.drops, fields["drops"].as_u64().unwrap(), "{about}");
                    assert_eq!(read.paid, fields["paid"].as_bool().unwrap_or(false), "{about}");
                    assert_eq!(read.unserved, opt(&fields["unserved"]), "{about}");
                    assert_eq!(read.package.as_deref(), fields["package"].as_str(), "{about}");
                    assert_eq!(read.until, opt(&fields["until"]), "{about}");
                    assert_eq!(read.over, fields["over"].as_bool().unwrap_or(false), "{about}");
                    assert_eq!(read.unserved_seconds, fields["unserved_seconds"].as_u64().unwrap_or(0), "{about}");
                    assert_eq!(read.pauses, fields["pauses"].as_u64().unwrap_or(0), "{about}");
                    assert_eq!(read.paused_seconds, fields["paused_seconds"].as_u64().unwrap_or(0), "{about}");
                    // Written again, it reads as the same session.
                    assert_eq!(Session::read(&read.line()).as_ref(), Some(&read), "{about}");
                }
            }
        }
    }

    #[test]
    fn histories_sum_up_as_the_vectors_say() {
        for case in vectors()["summary"].as_array().unwrap() {
            let about = case["case"].as_str().unwrap();
            let sessions = parse(case["history"].as_str().unwrap());
            let exit: Ipv6Addr = case["exit"].as_str().unwrap().parse().unwrap();
            let sat = case["sat"].as_object().cloned().unwrap_or_default();
            let sat_of = |id: &str| sat.get(id).and_then(Value::as_u64);
            let got = summary_weighed(&sessions, exit, case["now"].as_u64().unwrap(), &sat_of);
            if sat.is_empty() {
                assert_eq!(got, summary(&sessions, exit, case["now"].as_u64().unwrap()), "{about}");
            }
            match &case["summary"] {
                Value::Null => assert_eq!(got, None, "{about}"),
                want => {
                    let got = got.unwrap_or_else(|| panic!("{about}: no summary"));
                    assert_eq!(got.standing.word(), want["state"].as_str().unwrap(), "{about}");
                    assert_eq!(got.sessions as u64, want["sessions"].as_u64().unwrap(), "{about}");
                    assert_eq!(got.reached as u64, want["reached"].as_u64().unwrap(), "{about}");
                    assert_eq!(got.last, want["last"].as_u64().unwrap(), "{about}");
                    assert_eq!(got.connect_ms, opt(&want["connect_ms"]), "{about}");
                    assert_eq!(got.latency_ms, opt(&want["latency_ms"]), "{about}");
                    assert_eq!(got.peak_bps, opt(&want["peak_bps"]), "{about}");
                    assert_eq!(got.drops, want["drops"].as_u64().unwrap(), "{about}");
                    assert_eq!(got.seconds, want["seconds"].as_u64().unwrap(), "{about}");
                    assert_eq!(got.bytes_from, want["bytes_from"].as_u64().unwrap(), "{about}");
                    assert_eq!(got.served_as_paid, want["served_as_paid"].as_bool(), "{about}");
                    assert_eq!(got.unserved, opt(&want["unserved"]), "{about}");
                    let count = |name: &str| want[name].as_u64().unwrap_or(0) as usize;
                    assert_eq!(got.packages_served, count("packages_served"), "{about}");
                    assert_eq!(got.packages_unserved, count("packages_unserved"), "{about}");
                    let running = want["running"].as_object().map(|running| InUse {
                        seconds: running["seconds"].as_u64().unwrap(),
                        unserved_seconds: running["unserved_seconds"].as_u64().unwrap(),
                        paused_seconds: running.get("paused_seconds").and_then(Value::as_u64).unwrap_or(0),
                    });
                    assert_eq!(got.running, running, "{about}");
                    assert_eq!(got.pauses, want["pauses"].as_u64().unwrap_or(0), "{about}");
                    assert_eq!(got.paused_seconds, want["paused_seconds"].as_u64().unwrap_or(0), "{about}");
                }
            }
        }
    }

    #[test]
    fn a_history_passes_over_what_does_not_read() {
        let text = "# a comment\n\nnot a session\nstart=10 end=20 exit=fd00::1 reached=1\n  \n";
        assert_eq!(parse(text).len(), 1);
    }
}
