//! The DNS relay: the carried programs' names, asked of the exit's resolver.
//!
//! The programs in the namespace have one resolver, `127.0.0.1` there
//! (`resolv.conf`, which `up` writes). A thread of the daemon enters the
//! namespace and listens on port 53 there. In the whole machine's mode it
//! listens on an address of the node's own instead, on a dummy link `up`
//! makes for it (`machine.rs`), which systemd-resolved sends every name to.
//! What it hears it sends to port 53 of the exit's fips address, each query
//! from a socket of its own outside the namespace: bound to the node's fips
//! address, so that the exit knows who asks and answers its own client
//! only, and to the mesh interface, on a port the kernel picks and
//! connected to the exit, so that nothing but the exit's resolver, over
//! the mesh, can answer it. The answer goes back to the program that asked.
//!
//! The relay reads a message's header and its question, and nothing more:
//! the ID, which it replaces with a random one of its own; the bit that
//! says query or answer; and the one question, which an answer must repeat.
//! It answers nothing itself, holds at most [`IN_FLIGHT`] queries at once
//! and waits [`TIMEOUT`] for each. A namespace made again (`down`, then
//! `up`) is entered again.
//!
//! A thread, because on Linux a thread can enter a network namespace of its
//! own (`setns`); the BSDs, whose jails are entered by a process, will need a
//! child of the daemon for this (docs/client.md).

use crate::daemon::State;
use std::fs::File;
use std::io::{self, Read};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

/// Queries waiting for an answer, at most.
const IN_FLIGHT: usize = 256;
/// How long a query waits for its answer before it is forgotten.
const TIMEOUT: Duration = Duration::from_secs(5);
/// A DNS message over UDP is at most this here: the exit answers 1232 bytes
/// at most, and a program's query is far smaller.
const BUFFER: usize = 4096;

/// Where the question section of a DNS message ends: after the header and
/// exactly one question, which a query has and its answer repeats. `None`
/// for anything else. The bytes are a program's, or the exit's: every step
/// is bounds-checked. As the exit reads a query (`question_end` in
/// `fips-exitd`).
fn question_end(message: &[u8]) -> Option<usize> {
    if message.len() < 12 || message[4..6] != [0, 1] {
        return None;
    }
    let mut at = 12;
    loop {
        let len = usize::from(*message.get(at)?);
        if len == 0 {
            at += 1;
            break;
        }
        // A label, not a compression pointer: a question has none.
        if len > 63 {
            return None;
        }
        at += 1 + len;
        if at > 12 + 255 {
            return None;
        }
    }
    // QTYPE and QCLASS.
    (at + 4 <= message.len()).then_some(at + 4)
}

/// Is `answer` the answer to `query`, as it was sent: a response, with the
/// query's ID, to the same question. The name is compared without regard to
/// case, as DNS compares names; its type and class exactly.
fn answers(query: &[u8], answer: &[u8]) -> bool {
    let (Some(q), Some(a)) = (question_end(query), question_end(answer)) else {
        return false;
    };
    answer[2] & 0x80 != 0
        && answer[..2] == query[..2]
        && q == a
        && answer[12..a - 4].eq_ignore_ascii_case(&query[12..q - 4])
        && answer[a - 4..a] == query[q - 4..q]
}

/// A place among the queries waiting, given back when it is dropped.
struct Place(Arc<AtomicUsize>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Ask the exit `query`, with a random ID of the relay's own, from a socket
/// of its own; its answer, with the asker's ID put back, or `None`.
fn ask(state: &State, mesh_if: &str, random: &File, mut query: Vec<u8>) -> io::Result<Option<Vec<u8>>> {
    // A question to the exit is the session's traffic, as a packet through
    // the tunnel is (history.rs): sent or not.
    crate::daemon::mark(&state.counters.first_to_ms);
    let theirs = [query[0], query[1]];
    (&*random).read_exact(&mut query[..2])?;
    let exit = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(state.exit()), 53, 0, 0));
    let socket = UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::from(state.own6), 0, 0, 0))?;
    fips_exit_net::bind_to_device(socket.as_raw_fd(), mesh_if)?;
    socket.connect(exit)?;
    socket.send(&query)?;
    let mut buf = vec![0u8; BUFFER];
    let since = Instant::now();
    while let Some(left) = TIMEOUT.checked_sub(since.elapsed()) {
        socket.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            // Nothing listens at the exit (an ICMP error): no answer.
            Err(_) => break,
        };
        // From the exit's resolver, and the answer to this query.
        if from != exit || !answers(&query, &buf[..n]) {
            continue;
        }
        // The exit answered, and how soon: the session's latency.
        crate::daemon::mark(&state.counters.first_from_ms);
        state.counters.answered_in(since.elapsed().as_millis());
        buf[..2].copy_from_slice(&theirs);
        buf.truncate(n);
        return Ok(Some(buf));
    }
    Ok(None)
}

/// The namespace's file, as (device, inode): it changes when the namespace
/// is made again.
fn identity(path: &str) -> Option<(u64, u64)> {
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// Enter the namespace at `path`, on this thread alone.
#[cfg(target_os = "linux")]
fn enter(path: &str) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let file = std::fs::File::open(path)?;
    if unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Not on this system yet: its phase brings its own (docs/client.md).
#[cfg(not(target_os = "linux"))]
fn enter(_path: &str) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "no namespaces on this system yet"))
}

/// Where the relay listens.
pub enum Listen {
    /// On `127.0.0.1:53` in the namespace at this path (the apps' mode).
    Namespace(String),
    /// On this address of the node's own, which is on this link (the whole
    /// machine's mode).
    Address(SocketAddrV4, String),
    /// The same in IPv6 (a network's mode, where the devices' questions are
    /// redirected to one of each family, so that the answer comes from the
    /// address the redirect named, whatever addresses their interface has).
    Address6(SocketAddrV6, String),
}

impl std::fmt::Display for Listen {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Listen::Namespace(path) => write!(f, "in {path}"),
            Listen::Address(addr, link) => write!(f, "on {addr} ({link})"),
            Listen::Address6(addr, link) => write!(f, "on {addr} ({link})"),
        }
    }
}

/// Where it listens now, as something that changes when it is made again:
/// the namespace's file, or the link's index.
fn place(listen: &Listen) -> Option<(u64, u64)> {
    match listen {
        Listen::Namespace(path) => identity(path),
        Listen::Address(_, link) | Listen::Address6(_, link) => {
            let name = std::ffi::CString::new(link.as_str()).ok()?;
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            (index != 0).then_some((u64::from(index), 0))
        }
    }
}

fn bind(listen: &Listen) -> io::Result<UdpSocket> {
    let socket = match listen {
        Listen::Namespace(path) => {
            enter(path)?;
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 53))?
        }
        Listen::Address(addr, _) => UdpSocket::bind(addr)?,
        Listen::Address6(addr, _) => UdpSocket::bind(addr)?,
    };
    socket.set_read_timeout(Some(Duration::from_secs(1)))?;
    Ok(socket)
}

pub fn spawn(state: Arc<State>, listen: Listen, mesh_if: String) -> io::Result<()> {
    // The relay's IDs, from the kernel.
    let random = Arc::new(File::open("/dev/urandom")?);
    let (to_ask, queries) = mpsc::channel::<(Vec<u8>, SocketAddr, Arc<UdpSocket>)>();

    // The exit's side, made here, before any thread enters the namespace:
    // this thread, and each it starts for a query, stays in the node's own,
    // where the mesh is.
    {
        let state = state.clone();
        std::thread::spawn(move || {
            let waiting = Arc::new(AtomicUsize::new(0));
            for (query, asker, socket) in queries {
                if waiting.load(Ordering::Relaxed) >= IN_FLIGHT {
                    state.counters.relay_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                waiting.fetch_add(1, Ordering::Relaxed);
                let place = Place(waiting.clone());
                let (by, mesh_if, random) = (state.clone(), mesh_if.clone(), random.clone());
                let asked = std::thread::Builder::new().spawn(move || {
                    let (_place, state) = (place, by);
                    match ask(&state, &mesh_if, &random, query) {
                        // Counted as the exit's answer whether or not the
                        // asker is still there to take it.
                        Ok(Some(answer)) => {
                            state.counters.relay_answers.fetch_add(1, Ordering::Relaxed);
                            let _ = socket.send_to(&answer, asker);
                        }
                        // Sent, and the exit did not answer.
                        Ok(None) => {
                            state.counters.relay_unanswered.fetch_add(1, Ordering::Relaxed);
                        }
                        // Not sent: no socket on the mesh, or no ID.
                        Err(_) => {
                            state.counters.relay_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
                if asked.is_err() {
                    state.counters.relay_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    }

    // The namespace's side: enter it, listen, and pass each query on.
    std::thread::spawn(move || {
        let mut listener: Option<Arc<UdpSocket>> = None;
        let mut entered = None;
        let mut said = false;
        let mut buf = vec![0u8; BUFFER];
        loop {
            let now_there = place(&listen);
            if now_there.is_none() || now_there != entered {
                listener = None;
                entered = None;
                // Looked for often: `up` makes the namespace (or the
                // link) just after the daemon starts, and is done a
                // moment later, when what runs there may ask at once.
                let Some(there) = now_there else {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                };
                match bind(&listen) {
                    Ok(socket) => {
                        listener = Some(Arc::new(socket));
                        entered = Some(there);
                        said = false;
                    }
                    // The link is there, its address not yet: a moment.
                    Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable => {
                        std::thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                    Err(e) => {
                        if !said {
                            eprintln!("fips-exit-client: the DNS relay {listen}: {e} (trying again)");
                            said = true;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                }
            }
            let Some(socket) = listener.clone() else { continue };
            let (n, asker) = match socket.recv_from(&mut buf) {
                Ok(v) => v,
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    eprintln!("fips-exit-client: the DNS relay: {e}");
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                }
            };
            // A query: the response bit clear, and one question, which its
            // answer must repeat.
            if question_end(&buf[..n]).is_none() || buf[2] & 0x80 != 0 {
                state.counters.relay_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            state.counters.relay_queries.fetch_add(1, Ordering::Relaxed);
            if to_ask.send((buf[..n].to_vec(), asker, socket)).is_err() {
                state.counters.relay_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query for `name`, type A, with the ID `id`.
    fn query(id: [u8; 2], name: &str) -> Vec<u8> {
        let mut q = id.to_vec();
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q
    }

    /// Its answer: the response bit, one address.
    fn answer(query: &[u8]) -> Vec<u8> {
        let mut a = query.to_vec();
        a[2] |= 0x80;
        a[7] = 1;
        a.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        a
    }

    #[test]
    fn a_query_has_one_question() {
        let q = query([0xab, 0xcd], "example.com");
        assert_eq!(question_end(&q), Some(q.len()));
        assert_eq!(question_end(&q[..q.len() - 1]), None, "cut short");
        assert_eq!(question_end(&q[..11]), None, "no header");
        let mut two = q.clone();
        two[5] = 2;
        assert_eq!(question_end(&two), None, "two questions");
        let mut pointer = q.clone();
        pointer[12] = 0xc0;
        assert_eq!(question_end(&pointer), None, "a compression pointer");
        // A name of more than 255 bytes, and no end.
        let mut long = q[..12].to_vec();
        for _ in 0..5 {
            long.push(63);
            long.extend_from_slice(&[b'a'; 63]);
        }
        assert_eq!(question_end(&long), None);
    }

    #[test]
    fn an_answer_is_taken_only_for_its_own_question() {
        let q = query([0x12, 0x34], "example.com");
        assert!(answers(&q, &answer(&q)));
        // DNS compares names without regard to case.
        assert!(answers(&q, &answer(&query([0x12, 0x34], "ExAmple.COM"))));
        // Another ID, another name, another type; not an answer at all;
        // and no question in it.
        assert!(!answers(&q, &answer(&query([0x12, 0x35], "example.com"))));
        assert!(!answers(&q, &answer(&query([0x12, 0x34], "example.org"))));
        assert!(!answers(&q, &answer(&query([0x12, 0x34], "exampl.com"))));
        let mut aaaa = answer(&q);
        aaaa[q.len() - 3] = 28;
        assert!(!answers(&q, &aaaa));
        assert!(!answers(&q, &q), "a query is no answer");
        let mut none = answer(&q);
        none[5] = 0;
        assert!(!answers(&q, &none));
        assert!(!answers(&q, &answer(&q)[..q.len() - 2]));
    }
}
