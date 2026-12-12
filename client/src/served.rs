//! Served as paid (docs/reputation.md, phase 1b): whether the exit's
//! payment service says that this node's package is live.
//!
//! The exit's terms (`GET /v1/terms`, at its fips address, port 5170) say,
//! of the address that asks, its package (`you.package`): its standing,
//! `live` while it has bytes left, its date is not past and the address is
//! in it. Asked from this node's fips address over the mesh, which fips
//! vouches for, that is the exit's own account of this node's package, with
//! no key: the key is `fips-exit-pay`'s, in the buyer's home. The daemon
//! asks once a session is reached (`paid`), and when the tunnel has carried
//! nothing back for a minute (`unserved`, history.rs).
//!
//! What the exit answers is a stranger's: at most [`MOST`] bytes, within
//! [`DEADLINE`] in all, and read strictly; anything else is no answer.

use crate::daemon::State;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The payment service's port, as fips-exit-pay has it.
pub(crate) const PORT: u16 = 5170;
/// How long the exit has to answer, in all.
const DEADLINE: Duration = Duration::from_secs(10);
/// The most of an answer that is read: the terms are a few kB.
const MOST: usize = 64 * 1024;
/// How deep the answer's JSON may nest.
const DEPTH: usize = 32;

/// When the daemon asks, the status thread looking: once a session is
/// reached, whether it is paid; and once in each time the tunnel carried
/// nothing back for a minute, whether it is served as paid. One question at
/// a time, in a thread of its own, so that the status goes on meanwhile.
pub(crate) struct Asking {
    mesh_if: String,
    busy: Arc<AtomicBool>,
    /// The session whose `paid` was asked, by its epoch.
    paid_asked: Option<u64>,
    /// The stall under way was asked about.
    stall_asked: bool,
}

impl Asking {
    pub(crate) fn new(mesh_if: String) -> Asking {
        Asking { mesh_if, busy: Arc::new(AtomicBool::new(false)), paid_asked: None, stall_asked: false }
    }

    /// A look: `stalled` is the sampler's `stalled_long`. The exit is asked
    /// by its name, which the config gives where it names the exit by its
    /// npub: by its address alone, it is not asked.
    pub(crate) fn look(&mut self, state: &Arc<State>, stalled: bool) {
        let c = &state.counters;
        let epoch = c.epoch.load(Ordering::Relaxed);
        if !stalled {
            self.stall_asked = false;
        }
        let stall = stalled && !self.stall_asked && c.unserved.load(Ordering::Relaxed) == 0;
        let reached = c.first_from_ms.load(Ordering::Relaxed) != 0;
        let paid = reached && self.paid_asked != Some(epoch);
        if !stall && !paid {
            return;
        }
        let Some(npub) = state.exit_npub() else {
            (self.stall_asked, self.paid_asked) = (stalled, Some(epoch));
            return;
        };
        // One at a time: what is not asked now is asked at a later look.
        if self.busy.swap(true, Ordering::SeqCst) {
            return;
        }
        self.stall_asked |= stall;
        if reached {
            self.paid_asked = Some(epoch);
        }
        let (exit, own6, mesh_if, at) = (state.exit(), state.own6, self.mesh_if.clone(), crate::daemon::unix_now());
        let (state, busy) = (state.clone(), self.busy.clone());
        let asked = std::thread::Builder::new().name("served".into()).spawn(move || {
            let live = package_live(exit, &npub, own6, &mesh_if);
            let c = &state.counters;
            // Of the session it was asked in only: not where the exit was
            // changed meanwhile, or a new session begun.
            if live == Some(true) && c.epoch.load(Ordering::Relaxed) == epoch && state.exit() == exit {
                c.paid.store(1, Ordering::Relaxed);
                if stall {
                    let _ = c.unserved.compare_exchange(0, at.max(1), Ordering::Relaxed, Ordering::Relaxed);
                }
            }
            busy.store(false, Ordering::SeqCst);
        });
        if asked.is_err() {
            self.busy.store(false, Ordering::SeqCst);
        }
    }
}

/// Whether the exit at `exit`, named `npub`, says this node's package is
/// live: `Some(true)` where it does, `Some(false)` where it answered and
/// this node has no package there or one that is not live, `None` where it
/// did not answer as it should. Asked from `own6` by `mesh_if` alone.
pub(crate) fn package_live(exit: [u8; 16], npub: &str, own6: [u8; 16], mesh_if: &str) -> Option<bool> {
    let since = Instant::now();
    let stream = connect(exit, PORT, own6, mesh_if).ok()?;
    let answer = exchange(stream, npub, since).ok()?;
    standing_in(&answer).map(|standing| standing.as_deref() == Some("live"))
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
/// within [`DEADLINE`] of `since`.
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

/// The body of an answer `200` whose length is said, or which ends with the
/// connection; none of any other, or of one sent in chunks.
fn body_of(answer: &[u8]) -> Option<&[u8]> {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&answer[..end]).ok()?;
    let body = &answer[end + 4..];
    let mut lines = head.split("\r\n");
    let status = lines.next()?;
    let mut words = status.split(' ');
    if !words.next()?.starts_with("HTTP/1.") || words.next()? != "200" {
        return None;
    }
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.parse::<usize>().ok()?);
        }
    }
    match length {
        Some(length) => body.get(..length),
        None => Some(body),
    }
}

/// The standing of `you.package` in the terms `body`: `Some(None)` where
/// the terms say no package, none where `body` is not JSON as it should be.
fn standing_in(body: &[u8]) -> Option<Option<String>> {
    let text = std::str::from_utf8(body).ok()?;
    let mut reader = Reader { text: text.as_bytes(), at: 0 };
    let value = reader.value(0)?;
    reader.space();
    if reader.at != reader.text.len() {
        return None;
    }
    let Json::Object(_) = value else { return None };
    let package = match value.get("you").and_then(|you| you.get("package")) {
        None | Some(Json::Null) => return Some(None),
        Some(package) => package,
    };
    match package.get("standing") {
        Some(Json::String(standing)) => Some(Some(standing.clone())),
        _ => None,
    }
}

/// JSON, as much of it as the terms need read: numbers are checked and
/// passed over.
#[derive(Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number,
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
            b'-' | b'0'..=b'9' => self.number().map(|()| Json::Number),
            _ => None,
        }
    }

    /// A number as JSON writes one: `-`, then `0` or digits not starting
    /// with it, then a fraction and an exponent, each if there.
    fn number(&mut self) -> Option<()> {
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
        Some(())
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
                            let code = if (0xD800..0xDC00).contains(&unit) && self.eat(b"\\u").is_some() {
                                let low = self.hex4()?;
                                if (0xDC00..0xE000).contains(&low) {
                                    0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                                } else {
                                    0xFFFD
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

    fn hex4(&mut self) -> Option<u32> {
        let digits = self.text.get(self.at..self.at + 4)?;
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

    #[test]
    fn the_standing_is_read_from_the_terms() {
        assert_eq!(standing_in(TERMS.as_bytes()), Some(Some("live".into())));
        let over = TERMS.replace("\"live\"", "\"used-up\"");
        assert_eq!(standing_in(over.as_bytes()), Some(Some("used-up".into())));
        // No package: none said, or null.
        assert_eq!(standing_in(br#"{"version":1,"you":{"address":"fd99::2"}}"#), Some(None));
        assert_eq!(standing_in(br#"{"you":{"package":null}}"#), Some(None));
        assert_eq!(standing_in(br#"{"version":1}"#), Some(None));
        // Escapes, spaces, numbers of every form, and nesting.
        let odd = r#" { "you" : { "package" : { "standing" : "l\u0069ve", "n" : [-0.5e+3, 0, 12, {"a": [true, false, null]}], "s": "\ud83d\ude00\"\\\/" } } } "#;
        assert_eq!(standing_in(odd.as_bytes()), Some(Some("live".into())));
        // The last of a member said twice, as most readers take it.
        assert_eq!(
            standing_in(br#"{"you":{"package":{"standing":"over","standing":"live"}}}"#),
            Some(Some("live".into()))
        );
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
        ] {
            assert_eq!(standing_in(wrong), None, "{}", String::from_utf8_lossy(wrong));
        }
        let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
        assert_eq!(standing_in(deep.as_bytes()), None);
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
        assert_eq!(standing_in(&body), Some(Some("live".into())));
        let asked = server.join().unwrap();
        assert!(asked.starts_with("GET /v1/terms HTTP/1.1\r\nHost: npub1exit.fips:5170\r\n"), "{asked}");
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
