//! Served as paid (docs/reputation.md, phase 1b): whether the exit's
//! payment service says that this node's package is live, and whether the
//! tunnel carries anything back while it says so.
//!
//! The exit's terms (`GET /v1/terms`, at its fips address, port 5170) say,
//! of the address that asks, its package (`you.package`): its standing,
//! `live` while it has bytes left, its date is not past and the address is
//! in it, and whether it is carried over IPv4 too. Asked from this node's
//! fips address over the mesh, which fips vouches for, that is the exit's
//! own account of this node's package, with no key: the key is
//! `fips-exit-pay`'s, in the buyer's home. The daemon asks once a session
//! is reached (`paid`), and when the tunnel has carried nothing back for a
//! minute (history.rs). Then, where the exit says the package is live, it
//! pings `CHECK_TO` through the tunnel itself; only where nothing at all
//! comes back from the exit for [`PING_WAIT`] is the session `unserved`: a
//! program that sends to a host that does not answer is not the exit's.
//!
//! What the exit answers is a stranger's: at most [`MOST`] bytes, within
//! [`DEADLINE`] in all, and read strictly; anything else is no answer.

use crate::daemon::State;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The payment service's port, as fips-exit-pay has it.
pub(crate) const PORT: u16 = 5170;
/// How long the exit has to answer, in all.
const DEADLINE: Duration = Duration::from_secs(10);
/// The most of an answer that is read: the terms are a few kB.
const MOST: usize = 64 * 1024;
/// How deep the answer's JSON may nest.
const DEPTH: usize = 32;
/// After a question that got no answer, how long until the next: twice as
/// long after each more in a row, up to [`LONGEST`]. An exit with no
/// payment service, as an open one is, is asked seldom then, and not every
/// minute.
const AGAIN: Duration = Duration::from_secs(60);
const LONGEST: Duration = Duration::from_secs(3600);
/// How long the ping through the tunnel waits for anything from the exit.
const PING_WAIT: Duration = Duration::from_secs(5);

/// What the exit's terms say of this node's package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Package {
    /// None, or one that is not live.
    NotLive,
    /// Live. `ipv4`: carried over IPv4 too; false where another client of
    /// the exit derives the same inner IPv4 address, and IPv4 sent and not
    /// answered is no sign then. `id`: the exit's name for it, where it
    /// said one as it should (`p` and 16 hex digits); `until`: its date,
    /// where it said one (unix seconds). Without them the package is not
    /// told from the next, and is not judged (docs/reputation.md).
    Live { ipv4: bool, id: Option<String>, until: Option<u64> },
    /// Paused: the exit paused, and carries nobody till it goes on; the
    /// package's end moves later by the time the pause lasts. Neither over
    /// nor unserved: that time is counted apart (`paused_seconds`). `id`
    /// and `until` as of one live.
    Paused { id: Option<String>, until: Option<u64> },
}

/// An exit's name for a package, as it says one: as fips-exit-proto's
/// `history::is_package_id`.
pub(crate) fn is_package_id(id: &str) -> bool {
    id.len() == 17 && id.starts_with('p') && id[1..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// When the daemon asks, the status thread looking: once a session is
/// reached, whether it is paid; and once in each time the tunnel carried
/// nothing back for a minute, and each minute more it goes on, whether it
/// is served as paid, and so whether that time counts as unserved
/// (`unserved_seconds`), or the package is over. One question at
/// a time, in a thread of its own, so that the status goes on meanwhile; a
/// question that got no answer is asked again, [`AGAIN`] later, and longer
/// after each more in a row (`Unanswered`).
pub(crate) struct Asking {
    mesh_if: String,
    check_to: IpAddr,
    busy: Arc<AtomicBool>,
    /// The session whose `paid` was answered: its epoch, one more (0 for
    /// none).
    paid_answered: Arc<AtomicU64>,
    /// The stall whose question was answered last: when it began, and when
    /// the answer came.
    stall_answered: Arc<Mutex<Option<(Instant, Instant)>>>,
    unanswered: Arc<Mutex<Unanswered>>,
}

/// The questions that got no answer, in a row.
#[derive(Debug, Clone, Copy, Default)]
struct Unanswered {
    /// When the last went (unix seconds).
    at: u64,
    /// How many.
    count: u32,
    /// The session they were asked in: its epoch, one more.
    session: u64,
}

impl Unanswered {
    /// Another, asked at `at` in the session numbered `epoch`.
    fn missed(&mut self, at: u64, epoch: u64) {
        let count = if self.session == epoch + 1 { self.count.saturating_add(1) } else { 1 };
        *self = Unanswered { at, count, session: epoch + 1 };
    }

    /// Whether a question may go at `now` in the session numbered `epoch`:
    /// [`AGAIN`] after the last that got no answer, twice as long after
    /// each more in this session, [`LONGEST`] at most.
    fn may_ask(&self, now: u64, epoch: u64) -> bool {
        let count = if self.session == epoch + 1 { self.count } else { self.count.min(1) };
        if count == 0 {
            return true;
        }
        let wait = (AGAIN.as_secs() << (count - 1).min(16)).min(LONGEST.as_secs());
        now.saturating_sub(self.at) >= wait
    }
}

impl Asking {
    pub(crate) fn new(mesh_if: String, check_to: IpAddr) -> Asking {
        Asking {
            mesh_if,
            check_to,
            busy: Arc::new(AtomicBool::new(false)),
            paid_answered: Arc::new(AtomicU64::new(0)),
            stall_answered: Arc::new(Mutex::new(None)),
            unanswered: Arc::new(Mutex::new(Unanswered::default())),
        }
    }

    /// A look: `stalled` is the sampler's `stalled_long`, when the stall
    /// under way began. The exit is asked by its name, which the config
    /// gives where it names the exit by its npub: by its address alone, it
    /// is not asked.
    pub(crate) fn look(&mut self, state: &Arc<State>, stalled: Option<Instant>) {
        let c = &state.counters;
        let epoch = c.epoch.load(Ordering::Relaxed);
        let answered = *self.stall_answered.lock().unwrap_or_else(|e| e.into_inner());
        let stall = to_ask(stalled, answered, Instant::now());
        let reached = c.first_from_ms.load(Ordering::Relaxed) != 0;
        let paid = reached && self.paid_answered.load(Ordering::Relaxed) != epoch + 1;
        if stall.is_none() && !paid {
            return;
        }
        let now = crate::daemon::unix_now();
        if !self.unanswered.lock().unwrap_or_else(|e| e.into_inner()).may_ask(now, epoch) {
            return;
        }
        let Some(npub) = state.exit_npub() else {
            self.paid_answered.store(epoch + 1, Ordering::Relaxed);
            *self.stall_answered.lock().unwrap_or_else(|e| e.into_inner()) =
                stalled.map(|since| (since, Instant::now()));
            return;
        };
        // One at a time: what is not asked now is asked at a later look.
        if self.busy.swap(true, Ordering::SeqCst) {
            return;
        }
        let (exit, own6, mesh_if, check_to) = (state.exit(), state.own6, self.mesh_if.clone(), self.check_to);
        let (state, busy) = (state.clone(), self.busy.clone());
        let (paid_answered, stall_answered, unanswered) =
            (self.paid_answered.clone(), self.stall_answered.clone(), self.unanswered.clone());
        let asked = std::thread::Builder::new().name("served".into()).spawn(move || {
            match package(exit, &npub, own6, &mesh_if) {
                None => {
                    unanswered.lock().unwrap_or_else(|e| e.into_inner()).missed(crate::daemon::unix_now(), epoch);
                }
                Some(package) => {
                    *unanswered.lock().unwrap_or_else(|e| e.into_inner()) = Unanswered::default();
                    let live = matches!(package, Package::Live { .. } | Package::Paused { .. });
                    if reached || live {
                        paid_answered.store(epoch + 1, Ordering::Relaxed);
                    }
                    if let Some(since) = stall {
                        *stall_answered.lock().unwrap_or_else(|e| e.into_inner()) = Some((since, Instant::now()));
                    }
                    // Not served: live, and the tunnel, tried, gave nothing
                    // back. Not tried over IPv4 where the exit carries this
                    // node over IPv6 alone.
                    let unserved = match (stall, &package) {
                        (Some(since), Package::Live { ipv4, .. }) if *ipv4 || check_to.is_ipv6() => {
                            (ping(&state, check_to) == Some(false)).then_some((now, since))
                        }
                        _ => None,
                    };
                    // Paused: that time is the pause's, not tried.
                    let paused = stall.filter(|_| matches!(package, Package::Paused { .. }));
                    state.answered(epoch, exit, &package, unserved, paused);
                }
            }
            busy.store(false, Ordering::SeqCst);
        });
        if asked.is_err() {
            self.busy.store(false, Ordering::SeqCst);
        }
    }
}

/// Of the stall under way, `stalled` (when it began), whether to ask about
/// it at `now`: where no answer came of it yet, or the last, `answered`
/// (of which stall, and when), came [`UNSERVED_AFTER`] ago or more.
///
/// [`UNSERVED_AFTER`]: crate::history::UNSERVED_AFTER
fn to_ask(stalled: Option<Instant>, answered: Option<(Instant, Instant)>, now: Instant) -> Option<Instant> {
    stalled.filter(|since| {
        answered.is_none_or(|(asked, at)| {
            asked != *since || now.saturating_duration_since(at) >= crate::history::UNSERVED_AFTER
        })
    })
}

/// What the exit at `exit`, named `npub`, says of this node's package;
/// none where it did not answer as it should. Asked from `own6` by
/// `mesh_if` alone.
pub(crate) fn package(exit: [u8; 16], npub: &str, own6: [u8; 16], mesh_if: &str) -> Option<Package> {
    let since = Instant::now();
    let stream = connect(exit, PORT, own6, mesh_if).ok()?;
    let answer = exchange(stream, npub, since).ok()?;
    package_in(&answer)
}

/// An echo request to `to` through the tunnel, sent to the exit as any
/// packet of the node's is, and whether anything came back from the exit
/// within [`PING_WAIT`]: anything at all, the echo's reply or not. None
/// where it could not be sent.
fn ping(state: &State, to: IpAddr) -> Option<bool> {
    let c = &state.counters;
    let before = c.heard_from_exit();
    let id = (std::process::id() as u16) ^ 0x6669;
    let (socket, packet) = match to {
        IpAddr::V4(to) => (state.sockets.0, echo_v4(state.own4(), to.octets(), id, 1)),
        IpAddr::V6(to) => (state.sockets.1, echo_v6(&state.own6, &to.octets(), id, 1)),
    };
    let exit = fips_exit_net::sockaddr(&state.exit());
    let size = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    let sent = unsafe { libc::sendto(socket, packet.as_ptr().cast(), packet.len(), 0, (&raw const exit).cast(), size) };
    if sent < 0 {
        return None;
    }
    let since = Instant::now();
    while since.elapsed() < PING_WAIT {
        if c.heard_from_exit() != before {
            return Some(true);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Some(c.heard_from_exit() != before)
}

/// The Internet checksum (RFC 1071) of `parts`, one after the other.
fn checksum(parts: &[&[u8]]) -> u16 {
    let data: Vec<u8> = parts.concat();
    let mut sum: u32 =
        data.chunks(2).map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The ICMP part of an echo request, of eight bytes of its own besides.
fn echo_body(kind: u8, id: u16, seq: u16) -> [u8; 16] {
    let mut body = [0u8; 16];
    body[0] = kind;
    body[4..6].copy_from_slice(&id.to_be_bytes());
    body[6..8].copy_from_slice(&seq.to_be_bytes());
    body[8..].copy_from_slice(b"fips-exi");
    body
}

/// An IPv4 echo request from `from` to `to`, whole.
fn echo_v4(from: [u8; 4], to: [u8; 4], id: u16, seq: u16) -> Vec<u8> {
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&36u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&from);
    packet[16..20].copy_from_slice(&to);
    let sum = checksum(&[&packet]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut body = echo_body(8, id, seq);
    let sum = checksum(&[&body]);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(&body);
    packet
}

/// An IPv6 echo request from `from` to `to`, whole: its checksum covers
/// the addresses too.
fn echo_v6(from: &[u8; 16], to: &[u8; 16], id: u16, seq: u16) -> Vec<u8> {
    let mut packet = vec![0u8; 40];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&16u16.to_be_bytes());
    packet[6] = 58;
    packet[7] = 64;
    packet[8..24].copy_from_slice(from);
    packet[24..40].copy_from_slice(to);
    let mut body = echo_body(128, id, seq);
    let sum = checksum(&[from, to, &16u32.to_be_bytes(), &[0, 0, 0, 58], &body]);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(&body);
    packet
}

/// A connection to the exit's payment service, from this node's fips
/// address and by the mesh interface only: not through the tunnel, and not
/// by another interface that a neighbour could answer on.
fn connect(exit: [u8; 16], port: u16, own6: [u8; 16], mesh_if: &str) -> std::io::Result<TcpStream> {
    let socket: OwnedFd = fips_exit_net::socket_cloexec(libc::AF_INET6, libc::SOCK_STREAM, 0)?;
    let fd = socket.as_raw_fd();
    let local = fips_exit_net::sockaddr(&own6);
    let size = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    if unsafe { libc::bind(fd, (&raw const local).cast(), size) } < 0 {
        return Err(fips_exit_net::last_error("bind"));
    }
    fips_exit_net::bind_to_device(fd, mesh_if)?;
    // The connect waits as long as a send may (Linux).
    let timeout = libc::timeval { tv_sec: DEADLINE.as_secs() as libc::time_t, tv_usec: 0 };
    let tsize = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    if unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDTIMEO, (&raw const timeout).cast(), tsize) } < 0 {
        return Err(fips_exit_net::last_error("send timeout"));
    }
    let mut remote = fips_exit_net::sockaddr(&exit);
    remote.sin6_port = port.to_be();
    if unsafe { libc::connect(fd, (&raw const remote).cast(), size) } < 0 {
        return Err(fips_exit_net::last_error("connect"));
    }
    Ok(TcpStream::from(socket))
}

/// Ask for the terms, and read the answer's body: at most [`MOST`] bytes,
/// within [`DEADLINE`] of `since`; no more once the length it says is in.
fn exchange(mut stream: TcpStream, npub: &str, since: Instant) -> std::io::Result<Vec<u8>> {
    let left = || DEADLINE.checked_sub(since.elapsed()).filter(|left| !left.is_zero());
    let timed_out = || std::io::Error::from(std::io::ErrorKind::TimedOut);
    stream.set_write_timeout(Some(left().ok_or_else(timed_out)?))?;
    let request = format!(
        "GET /v1/terms HTTP/1.1\r\nHost: {npub}.fips:{PORT}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes())?;
    let mut answer = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if whole(&answer) {
            break;
        }
        stream.set_read_timeout(Some(left().ok_or_else(timed_out)?))?;
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) if answer.len() + n > MOST => return Err(std::io::Error::other("too large")),
            Ok(n) => answer.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    body_of(&answer).map(<[u8]>::to_vec).ok_or_else(|| std::io::Error::other("not the terms"))
}

/// The head of `answer`, where it is all there, and where the body begins.
fn head_of(answer: &[u8]) -> Option<(Head, usize)> {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
    let text = std::str::from_utf8(&answer[..end]).ok()?;
    let mut lines = text.split("\r\n");
    let mut words = lines.next()?.split(' ');
    let version = words.next()?;
    let status = words.next()?;
    let mut head = Head { ok: matches!(version, "HTTP/1.0" | "HTTP/1.1") && status == "200", length: None };
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
            return None;
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            head.ok = false;
        }
        if name.eq_ignore_ascii_case("content-length") {
            head.length = Some(value.trim().parse::<usize>().ok()?);
        }
    }
    Some((head, end + 4))
}

struct Head {
    /// A `200` of HTTP/1.0 or 1.1, not sent in chunks.
    ok: bool,
    length: Option<usize>,
}

/// Whether all that `answer`'s head says is to come is in.
fn whole(answer: &[u8]) -> bool {
    head_of(answer).is_some_and(|(head, body)| head.length.is_some_and(|length| answer.len() >= body + length))
}

/// The body of an answer `200` whose length is said, or which ends with the
/// connection; none of any other, or of one sent in chunks.
fn body_of(answer: &[u8]) -> Option<&[u8]> {
    let (head, start) = head_of(answer)?;
    if !head.ok {
        return None;
    }
    let body = &answer[start..];
    match head.length {
        Some(length) => body.get(..length),
        None => Some(body),
    }
}

/// What the terms `body` say of the asker's package (`you.package`): its
/// standing and whether it is carried over IPv4 (true where not said, as
/// before the exit said it), its name and its date; none where `body` is
/// not JSON as it should be. A name or a date not as it should be is
/// none, and the standing stands.
fn package_in(body: &[u8]) -> Option<Package> {
    let text = std::str::from_utf8(body).ok()?;
    let mut reader = Reader { text: text.as_bytes(), at: 0 };
    let value = reader.value(0)?;
    reader.space();
    if reader.at != reader.text.len() {
        return None;
    }
    let Json::Object(_) = value else { return None };
    let package = match value.get("you").and_then(|you| you.get("package")) {
        None | Some(Json::Null) => return Some(Package::NotLive),
        Some(package) => package,
    };
    let ipv4 = match package.get("ipv4") {
        None => true,
        Some(Json::Bool(ipv4)) => *ipv4,
        Some(_) => return None,
    };
    let id = match package.get("id") {
        Some(Json::String(id)) if is_package_id(id) => Some(id.clone()),
        _ => None,
    };
    let until = match package.get("until") {
        Some(Json::Number(Some(until))) if *until != 0 => Some(*until),
        _ => None,
    };
    match package.get("standing") {
        Some(Json::String(standing)) if standing == "live" => Some(Package::Live { ipv4, id, until }),
        Some(Json::String(standing)) if standing == "paused" => Some(Package::Paused { id, until }),
        Some(Json::String(_)) => Some(Package::NotLive),
        _ => None,
    }
}

/// JSON, as much of it as the terms need read: numbers are checked, and
/// kept where they are whole and not below 0 (a package's date).
#[derive(Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(Option<u64>),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    /// The member `name` of an object, the last where it is there twice.
    fn get(&self, name: &str) -> Option<&Json> {
        match self {
            Json::Object(members) => members.iter().rev().find(|(key, _)| key == name).map(|(_, value)| value),
            _ => None,
        }
    }
}

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn space(&mut self) {
        while self.text.get(self.at).is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, word: &[u8]) -> Option<()> {
        self.text.get(self.at..self.at + word.len()).filter(|got| *got == word)?;
        self.at += word.len();
        Some(())
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > DEPTH {
            return None;
        }
        self.space();
        match *self.text.get(self.at)? {
            b'n' => self.eat(b"null").map(|()| Json::Null),
            b't' => self.eat(b"true").map(|()| Json::Bool(true)),
            b'f' => self.eat(b"false").map(|()| Json::Bool(false)),
            b'"' => self.string().map(Json::String),
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                self.space();
                if self.eat(b"]").is_some() {
                    return Some(Json::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.space();
                    match *self.text.get(self.at)? {
                        b',' => self.at += 1,
                        b']' => {
                            self.at += 1;
                            return Some(Json::Array(items));
                        }
                        _ => return None,
                    }
                }
            }
            b'{' => {
                self.at += 1;
                let mut members = Vec::new();
                self.space();
                if self.eat(b"}").is_some() {
                    return Some(Json::Object(members));
                }
                loop {
                    self.space();
                    if self.text.get(self.at) != Some(&b'"') {
                        return None;
                    }
                    let key = self.string()?;
                    self.space();
                    self.eat(b":")?;
                    members.push((key, self.value(depth + 1)?));
                    self.space();
                    match *self.text.get(self.at)? {
                        b',' => self.at += 1,
                        b'}' => {
                            self.at += 1;
                            return Some(Json::Object(members));
                        }
                        _ => return None,
                    }
                }
            }
            b'-' | b'0'..=b'9' => self.number().map(Json::Number),
            _ => None,
        }
    }

    /// A number as JSON writes one: `-`, then `0` or digits not starting
    /// with it, then a fraction and an exponent, each if there. Its value
    /// where it is digits alone and fits.
    fn number(&mut self) -> Option<Option<u64>> {
        let from = self.at;
        let digits = |r: &mut Self| {
            let from = r.at;
            while r.text.get(r.at).is_some_and(u8::is_ascii_digit) {
                r.at += 1;
            }
            (r.at > from).then_some(())
        };
        let _ = self.eat(b"-");
        if self.eat(b"0").is_none() {
            digits(self)?;
        }
        if self.eat(b".").is_some() {
            digits(self)?;
        }
        if self.text.get(self.at).is_some_and(|b| matches!(b, b'e' | b'E')) {
            self.at += 1;
            if self.text.get(self.at).is_some_and(|b| matches!(b, b'+' | b'-')) {
                self.at += 1;
            }
            digits(self)?;
        }
        let written = std::str::from_utf8(&self.text[from..self.at]).ok()?;
        Some(written.bytes().all(|b| b.is_ascii_digit()).then(|| written.parse().ok()).flatten())
    }

    /// A string, its escapes read; an unpaired surrogate is U+FFFD.
    fn string(&mut self) -> Option<String> {
        self.eat(b"\"")?;
        let mut out = String::new();
        loop {
            let b = *self.text.get(self.at)?;
            self.at += 1;
            match b {
                b'"' => return Some(out),
                b'\\' => {
                    let escaped = *self.text.get(self.at)?;
                    self.at += 1;
                    match escaped {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.hex4()?;
                            // A high surrogate and a low one after it are one
                            // character; any other surrogate is U+FFFD, and
                            // what follows it is read on its own.
                            let code = if (0xD800..0xDC00).contains(&unit) {
                                let low = self.text.get(self.at..self.at + 2).filter(|e| *e == b"\\u").and_then(|_| {
                                    let mut ahead = Reader { text: self.text, at: self.at + 2 };
                                    ahead.hex4().filter(|low| (0xDC00..0xE000).contains(low)).map(|low| (low, ahead.at))
                                });
                                match low {
                                    Some((low, at)) => {
                                        self.at = at;
                                        0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                                    }
                                    None => 0xFFFD,
                                }
                            } else {
                                unit
                            };
                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        }
                        _ => return None,
                    }
                }
                0..0x20 => return None,
                _ => {
                    // The rest of a character of more than one byte, whole:
                    // the text is UTF-8 already.
                    let from = self.at - 1;
                    while self.text.get(self.at).is_some_and(|b| b & 0xC0 == 0x80) {
                        self.at += 1;
                    }
                    out.push_str(std::str::from_utf8(&self.text[from..self.at]).ok()?);
                }
            }
        }
    }

    /// Four hex digits, and nothing else: no sign, as `from_str_radix`
    /// would take.
    fn hex4(&mut self) -> Option<u32> {
        let digits = self.text.get(self.at..self.at + 4).filter(|d| d.iter().all(u8::is_ascii_hexdigit))?;
        let code = u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?;
        self.at += 4;
        Some(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    const TERMS: &str = r#"{"version":1,"name":"An exit","price_msat_per_gb":1500,"packages":[{"id":"1gb","bytes":1000000000,"days":1,"sat":50,"note":null}],"you":{"address":"fd99::2","package":{"id":"p0123456789abcdef","standing":"live","bytes_left":750000000,"until":1800000000,"members":2,"ipv4":false}}}"#;

    /// Live, as `TERMS` has it: carried over IPv4 or not.
    fn live(ipv4: bool) -> Package {
        Package::Live { ipv4, id: Some("p0123456789abcdef".into()), until: Some(1_800_000_000) }
    }

    /// Live, with neither a name nor a date.
    fn live_unnamed(ipv4: bool) -> Package {
        Package::Live { ipv4, id: None, until: None }
    }

    /// A stall is asked about once it is one, and again each minute it
    /// goes on; another stall at once.
    #[test]
    fn a_stall_is_asked_about_each_minute() {
        let base = Instant::now();
        let at = |s: u64| base + Duration::from_secs(s);
        assert_eq!(to_ask(None, None, at(60)), None, "no stall");
        assert_eq!(to_ask(Some(base), None, at(60)), Some(base));
        assert_eq!(to_ask(Some(base), Some((base, at(60))), at(119)), None, "asked");
        assert_eq!(to_ask(Some(base), Some((base, at(60))), at(120)), Some(base), "a minute after");
        assert_eq!(to_ask(Some(at(130)), Some((base, at(120))), at(190)), Some(at(130)), "another");
    }

    #[test]
    fn the_standing_is_read_from_the_terms() {
        assert_eq!(package_in(TERMS.as_bytes()), Some(live(false)));
        let four = TERMS.replace("\"ipv4\":false", "\"ipv4\":true");
        assert_eq!(package_in(four.as_bytes()), Some(live(true)));
        let unsaid = TERMS.replace(",\"ipv4\":false", "");
        assert_eq!(package_in(unsaid.as_bytes()), Some(live(true)), "as before the exit said it");
        let over = TERMS.replace("\"live\"", "\"used-up\"");
        assert_eq!(package_in(over.as_bytes()), Some(Package::NotLive));
        let paused = TERMS.replace("\"live\"", "\"paused\"");
        assert_eq!(
            package_in(paused.as_bytes()),
            Some(Package::Paused { id: Some("p0123456789abcdef".into()), until: Some(1_800_000_000) })
        );
        // No package: none said, or null.
        assert_eq!(package_in(br#"{"version":1,"you":{"address":"fd99::2"}}"#), Some(Package::NotLive));
        assert_eq!(package_in(br#"{"you":{"package":null}}"#), Some(Package::NotLive));
        assert_eq!(package_in(br#"{"version":1}"#), Some(Package::NotLive));
        // Escapes, spaces, numbers of every form, and nesting.
        let odd = r#" { "you" : { "package" : { "standing" : "l\u0069ve", "n" : [-0.5e+3, 0, 12, {"a": [true, false, null]}], "s": "\ud83d\ude00\"\\\/" } } } "#;
        assert_eq!(package_in(odd.as_bytes()), Some(live_unnamed(true)));
        // The last of a member said twice, as most readers take it.
        assert_eq!(
            package_in(br#"{"you":{"package":{"standing":"over","standing":"live"}}}"#),
            Some(live_unnamed(true))
        );
        // A high surrogate not followed by a low one: U+FFFD, and what comes
        // after it read on its own.
        let mut reader = Reader { text: br#""\ud83d\u0041""#, at: 0 };
        assert_eq!(reader.string().as_deref(), Some("\u{FFFD}A"));
    }

    /// A name or a date not as it should be is none, and the standing
    /// stands: the package is still live, only not told from the next.
    #[test]
    fn a_name_or_a_date_not_as_it_should_be_is_none() {
        for (from, to) in [
            ("\"p0123456789abcdef\"", "\"P0123456789ABCDEF\""),
            ("\"p0123456789abcdef\"", "\"p0123\""),
            ("\"p0123456789abcdef\"", "17"),
        ] {
            let terms = TERMS.replace(from, to);
            let Some(Package::Live { id, until, .. }) = package_in(terms.as_bytes()) else { panic!("{to}") };
            assert_eq!((id, until), (None, Some(1_800_000_000)), "{to}");
        }
        for until in ["0", "null", "-5", "1.8e9", "\"soon\"", "99999999999999999999"] {
            let terms = TERMS.replace("1800000000", until);
            let Some(Package::Live { id, until: read, .. }) = package_in(terms.as_bytes()) else { panic!("{until}") };
            assert_eq!((id.as_deref(), read), (Some("p0123456789abcdef"), None), "{until}");
        }
    }

    #[test]
    fn what_is_not_json_as_it_should_be_is_no_answer() {
        for wrong in [
            &b""[..],
            b"[]",
            b"{\"you\":{\"package\":{\"standing\":1}}}",
            b"{\"you\":{\"package\":{}}}",
            b"{\"a\":01}",
            b"{\"a\":1.}",
            b"{\"a\":-}",
            b"{\"a\":\"\x01\"}",
            b"{\"a\":\"\\x\"}",
            b"{\"a\":1,}",
            b"{\"a\" 1}",
            b"{\"a\":1} x",
            b"{\"a\":tru}",
            b"{\"a\":\"open",
            b"{\"a\":\"\xff\"}",
            b"{\"you\":{\"package\":{\"standing\":\"l\\u+069ve\"}}}",
            b"{\"you\":{\"package\":{\"standing\":\"live\",\"ipv4\":1}}}",
        ] {
            assert_eq!(package_in(wrong), None, "{}", String::from_utf8_lossy(wrong));
        }
        let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
        assert_eq!(package_in(deep.as_bytes()), None);
    }

    #[test]
    fn only_an_answer_200_has_a_body() {
        let ok = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}junk";
        assert_eq!(body_of(ok), Some(&b"{}"[..]));
        assert_eq!(body_of(b"HTTP/1.1 200 OK\r\n\r\n{}"), Some(&b"{}"[..]));
        assert_eq!(body_of(b"HTTP/1.1 404 Not Found\r\ncontent-length: 2\r\n\r\n{}"), None);
        assert_eq!(body_of(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"), None);
        assert_eq!(body_of(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n{}"), None, "shorter than said");
        assert_eq!(body_of(b"HTTP/1.1 200 OK\r\ncontent-length: x\r\n\r\n{}"), None);
        assert_eq!(body_of(b"HTTP/1.1 200 OK\r\ncontent-length: 2"), None, "no end of the head");
        assert_eq!(body_of(b"SSH-2.0 200\r\n\r\n{}"), None);
        assert_eq!(body_of(b"HTTP/1.x 200 OK\r\n\r\n{}"), None);
        assert_eq!(body_of(b"HTTP/1.1 200 OK\r\ncontent-length : 2\r\n\r\n{}{}"), None, "a name with a space");
    }

    /// A local server that answers one request with `answer`, sent in
    /// pieces `every` apart; what it was asked.
    fn serve(answer: Vec<u8>, every: Duration) -> (u16, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("[::1]:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut asked = Vec::new();
            let mut buf = [0u8; 1024];
            while !asked.ends_with(b"\r\n\r\n") {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                asked.extend_from_slice(&buf[..n]);
            }
            for piece in answer.chunks(if every.is_zero() { answer.len().max(1) } else { 1 }) {
                if stream.write_all(piece).is_err() {
                    break;
                }
                std::thread::sleep(every);
            }
            String::from_utf8(asked).unwrap()
        });
        (port, handle)
    }

    #[test]
    fn the_terms_are_asked_for_by_the_exits_name() {
        let answer = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{TERMS}",
            TERMS.len()
        );
        let (port, server) = serve(answer.into_bytes(), Duration::ZERO);
        let stream = TcpStream::connect(("::1", port)).unwrap();
        let body = exchange(stream, "npub1exit", Instant::now()).unwrap();
        assert_eq!(package_in(&body), Some(live(false)));
        let asked = server.join().unwrap();
        assert!(asked.starts_with("GET /v1/terms HTTP/1.1\r\nHost: npub1exit.fips:5170\r\n"), "{asked}");
    }

    /// An answer whose length is said is read no further than that, though
    /// the connection stays open.
    #[test]
    fn an_answer_is_read_as_far_as_it_says() {
        let listener = TcpListener::bind("[::1]:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).unwrap();
            stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}").unwrap();
            std::thread::sleep(Duration::from_secs(3));
        });
        let started = Instant::now();
        let body = exchange(TcpStream::connect(("::1", port)).unwrap(), "npub1exit", started).unwrap();
        assert_eq!(body, b"{}");
        assert!(started.elapsed() < Duration::from_secs(2), "not until the connection ends");
        server.join().unwrap();
    }

    /// A question that got no answer waits a minute, then twice as long
    /// after each more in a row, an hour at most; an answer, or the next
    /// session, starts again.
    #[test]
    fn unanswered_questions_wait_longer_each_time() {
        let mut u = Unanswered::default();
        assert!(u.may_ask(0, 0));
        u.missed(1000, 0);
        assert!(!u.may_ask(1059, 0));
        assert!(u.may_ask(1060, 0));
        u.missed(1060, 0);
        assert!(!u.may_ask(1179, 0));
        assert!(u.may_ask(1180, 0), "two minutes");
        for _ in 0..40 {
            u.missed(2000, 0);
        }
        assert!(!u.may_ask(2000 + 3599, 0));
        assert!(u.may_ask(2000 + 3600, 0), "an hour at most");
        assert!(!u.may_ask(2000 + 59, 1));
        assert!(u.may_ask(2000 + 60, 1), "another session: a minute");
    }

    /// The echo requests sent through the tunnel are whole: their checksums
    /// hold, the IPv6 one over the addresses too.
    #[test]
    fn the_pings_are_whole() {
        let v4 = echo_v4([100, 64, 1, 2], [1, 1, 1, 1], 7, 1);
        assert_eq!((v4.len(), v4[9], v4[20]), (36, 1, 8));
        assert_eq!(checksum(&[&v4[..20]]), 0, "the IPv4 header's");
        assert_eq!(checksum(&[&v4[20..]]), 0, "the ICMP part's");
        let (from, to) = ([0xfd; 16], std::net::Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111).octets());
        let v6 = echo_v6(&from, &to, 7, 1);
        assert_eq!((v6.len(), v6[6], v6[40]), (56, 58, 128));
        assert_eq!(checksum(&[&from, &to, &16u32.to_be_bytes(), &[0, 0, 0, 58], &v6[40..]]), 0);
    }

    #[test]
    fn an_answer_too_large_or_too_slow_is_none() {
        let mut large = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        large.resize(MOST + 100, b' ');
        let (port, server) = serve(large, Duration::ZERO);
        assert!(exchange(TcpStream::connect(("::1", port)).unwrap(), "npub1exit", Instant::now()).is_err());
        let _ = server.join();
        // A byte a while, for longer than the deadline in all: the time it
        // is given is counted from the start, not from each read.
        let (port, _server) = serve(b"HTTP/1.1 200 OK\r\n\r\n{}".to_vec(), Duration::from_millis(400));
        let started = Instant::now() - (DEADLINE - Duration::from_secs(2));
        assert!(exchange(TcpStream::connect(("::1", port)).unwrap(), "npub1exit", started).is_err());
        assert!(started.elapsed() < DEADLINE + Duration::from_secs(1));
    }

    #[test]
    fn nothing_listening_is_no_answer() {
        // A port nothing listens on, by the loopback interface.
        let port = TcpListener::bind("[::1]:0").unwrap().local_addr().unwrap().port();
        let loopback = std::net::Ipv6Addr::LOCALHOST.octets();
        assert!(connect(loopback, port, loopback, "lo").is_err());
        // One that listens: the connection is made from the address and
        // interface named.
        let listener = TcpListener::bind("[::1]:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = connect(loopback, port, loopback, "lo").unwrap();
        assert_eq!(stream.local_addr().unwrap().ip(), std::net::Ipv6Addr::LOCALHOST);
        assert!(listener.accept().is_ok());
    }
}
