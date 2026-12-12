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
//! start=1800000000 end=1800003600 exit=fd12:3456::1 npub=npub1… reached=1 connect_ms=120 latency_ms=42 peak_bps=18000000 drops=0 seconds=3400 bytes_to=1000000 bytes_from=20000000 paid=1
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
/// session in which it said so was not served as paid (`unserved`).
pub const UNSERVED_AFTER: u64 = 60;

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
        if self.paid || self.unserved.is_some() {
            line.push_str(" paid=1");
        }
        if let Some(at) = self.unserved {
            line.push_str(&format!(" unserved={at}"));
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
                _ => {}
            }
        }
        session.start = start?;
        session.end = end?;
        session.exit = exit?;
        session.reached = reached?;
        session.paid |= session.unserved.is_some();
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
    /// on [`AVOID_DAYS`] days at least; or a session in [`WINDOW`] was not
    /// served as paid (`unserved`).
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
    /// Whether it served as paid: false where a session was not
    /// (`unserved`), true where a session was paid and none was not; none
    /// where no session was paid, as of an exit that sells nothing.
    pub served_as_paid: Option<bool>,
    /// When it last did not (unix seconds).
    pub unserved: Option<u64>,
}

/// The middle value, the lower of two; none of none.
fn middle(mut values: Vec<u64>) -> Option<u64> {
    values.sort_unstable();
    values.get(values.len().saturating_sub(1) / 2).copied()
}

/// Of `sessions`, those of the exit at `exit`, in [`WINDOW`] before `now`,
/// summed up; none where there is none.
pub fn summary(sessions: &[Session], exit: Ipv6Addr, now: u64) -> Option<Summary> {
    let mut of: Vec<&Session> =
        sessions.iter().filter(|s| s.exit == exit && s.end.saturating_add(WINDOW) >= now && s.start <= now).collect();
    if of.is_empty() {
        return None;
    }
    // The newest first.
    of.sort_by(|a, b| (b.start, b.end).cmp(&(a.start, a.end)));
    let newest = &of[..of.len().min(AVOID_AFTER)];
    let mut days: Vec<u64> = newest.iter().map(|s| s.start / DAY).collect();
    days.dedup();
    let reached = of.iter().filter(|s| s.reached).count();
    let unserved = of.iter().filter_map(|s| s.unserved).max();
    let served_as_paid = match unserved {
        Some(_) => Some(false),
        None => of.iter().any(|s| s.paid).then_some(true),
    };
    let unreached = newest.len() == AVOID_AFTER && newest.iter().all(|s| !s.reached) && days.len() >= AVOID_DAYS;
    let standing = if unreached || unserved.is_some() {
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
        unserved,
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
            let got = summary(&sessions, exit, case["now"].as_u64().unwrap());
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
