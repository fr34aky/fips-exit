//! The DNS relay: the carried programs' names, asked of the exit's resolver.
//!
//! The programs in the namespace have one resolver, `127.0.0.1` there
//! (`resolv.conf`, which `up` writes). A thread of the daemon enters the
//! namespace and listens on port 53 there. In the whole machine's mode it
//! listens on an address of the node's own instead, on a dummy link `up`
//! makes for it (`machine.rs`), which systemd-resolved sends every name to.
//! What it hears it sends to port
//! 53 of the exit's fips address from a socket of this node's own, outside
//! the namespace and bound to the node's fips address, so that the exit
//! knows who asks, and answers its own client only. The answer goes back to
//! the program that asked.
//!
//! The relay reads nothing but a message's header: the ID, which it replaces
//! with one of its own so that two programs' queries cannot be mixed up, and
//! the bit that says query or answer. It answers nothing itself, holds at
//! most [`IN_FLIGHT`] queries at once and forgets one after [`TIMEOUT`]. A
//! namespace made again (`down`, then `up`) is entered again.
//!
//! A thread, because on Linux a thread can enter a network namespace of its
//! own (`setns`); the BSDs, whose jails are entered by a process, will need a
//! child of the daemon for this (docs/client.md).

use crate::daemon::State;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Queries waiting for an answer, at most.
const IN_FLIGHT: usize = 256;
/// How long a query waits for its answer before it is forgotten.
const TIMEOUT: Duration = Duration::from_secs(5);
/// A DNS message over UDP is at most this here: the exit answers 1232 bytes
/// at most, and a program's query is far smaller.
const BUFFER: usize = 4096;

/// A query waiting: who asked, and the ID it asked with.
struct Waiting {
    asker: SocketAddr,
    id: [u8; 2],
    since: Instant,
}

#[derive(Default)]
struct Book {
    next: u16,
    waiting: HashMap<u16, Waiting>,
}

impl Book {
    /// An ID of the relay's own for a query, if there is room.
    fn enter(&mut self, asker: SocketAddr, id: [u8; 2], now: Instant) -> Option<u16> {
        self.waiting.retain(|_, w| now.duration_since(w.since) < TIMEOUT);
        if self.waiting.len() >= IN_FLIGHT {
            return None;
        }
        loop {
            self.next = self.next.wrapping_add(1);
            if !self.waiting.contains_key(&self.next) {
                break;
            }
        }
        self.waiting.insert(self.next, Waiting { asker, id, since: now });
        Some(self.next)
    }

    fn take(&mut self, ours: u16) -> Option<Waiting> {
        self.waiting.remove(&ours)
    }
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

pub fn spawn(state: Arc<State>, listen: Listen) -> io::Result<()> {
    // Made here, before any thread enters the namespace: this socket stays
    // in the node's own, where the mesh is.
    let upstream = UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::from(state.own6), 0, 0, 0))?;
    upstream.set_read_timeout(Some(Duration::from_secs(1)))?;
    let upstream = Arc::new(upstream);
    let listener: Arc<Mutex<Option<Arc<UdpSocket>>>> = Arc::default();
    let book: Arc<Mutex<Book>> = Arc::default();

    // The namespace's side: enter it, listen, and pass each query on.
    {
        let (state, upstream, listener, book) = (state.clone(), upstream.clone(), listener.clone(), book.clone());
        std::thread::spawn(move || {
            let mut entered = None;
            let mut said = false;
            let mut buf = vec![0u8; BUFFER];
            loop {
                let now_there = place(&listen);
                if now_there.is_none() || now_there != entered {
                    *listener.lock().unwrap_or_else(|e| e.into_inner()) = None;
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
                            *listener.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(socket));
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
                let Some(socket) = listener.lock().unwrap_or_else(|e| e.into_inner()).clone() else { continue };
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
                // A query: a header, and the response bit clear.
                if n < 12 || buf[2] & 0x80 != 0 {
                    state.counters.relay_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                state.counters.relay_queries.fetch_add(1, Ordering::Relaxed);
                let entry =
                    book.lock().unwrap_or_else(|e| e.into_inner()).enter(asker, [buf[0], buf[1]], Instant::now());
                let Some(ours) = entry else {
                    state.counters.relay_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                buf[..2].copy_from_slice(&ours.to_be_bytes());
                let exit = SocketAddrV6::new(Ipv6Addr::from(state.exit()), 53, 0, 0);
                if upstream.send_to(&buf[..n], exit).is_err() {
                    book.lock().unwrap_or_else(|e| e.into_inner()).take(ours);
                    state.counters.relay_dropped.fetch_add(1, Ordering::Relaxed);
                } else {
                    // A question to the exit is the session's traffic, as a
                    // packet through the tunnel is (history.rs).
                    crate::daemon::mark(&state.counters.first_to_ms);
                }
            }
        });
    }

    // The exit's side: answers, back to whoever asked.
    std::thread::spawn(move || {
        let mut buf = vec![0u8; BUFFER];
        loop {
            let (n, from) = match upstream.recv_from(&mut buf) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let exit = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(state.exit()), 53, 0, 0));
            // An answer, from the exit's resolver.
            if from != exit || n < 12 || buf[2] & 0x80 == 0 {
                continue;
            }
            let Some(waiting) =
                book.lock().unwrap_or_else(|e| e.into_inner()).take(u16::from_be_bytes([buf[0], buf[1]]))
            else {
                continue;
            };
            // The exit answered, and how soon: the session's latency.
            crate::daemon::mark(&state.counters.first_from_ms);
            state.counters.answered_in(waiting.since.elapsed().as_millis());
            buf[..2].copy_from_slice(&waiting.id);
            let socket = listener.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(socket) = socket
                && socket.send_to(&buf[..n], waiting.asker).is_ok()
            {
                state.counters.relay_answers.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_book_keeps_queries_apart_and_bounded() {
        let mut book = Book::default();
        let now = Instant::now();
        let a: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        // Two programs asking with the same ID get IDs of their own.
        let one = book.enter(a, [0xab, 0xcd], now).unwrap();
        let two = book.enter(b, [0xab, 0xcd], now).unwrap();
        assert_ne!(one, two);
        let w = book.take(two).unwrap();
        assert_eq!((w.asker, w.id), (b, [0xab, 0xcd]));
        assert!(book.take(two).is_none(), "an answer is given back once");
        // At most IN_FLIGHT at once, until they time out.
        let mut book = Book::default();
        for i in 0..IN_FLIGHT {
            assert!(book.enter(a, (i as u16).to_be_bytes(), now).is_some());
        }
        assert!(book.enter(a, [0, 0], now).is_none());
        assert!(book.enter(a, [0, 0], now + TIMEOUT).is_some(), "the old ones are forgotten");
    }
}
