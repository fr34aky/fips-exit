//! Bitcoin's block headers, as two block explorers give them, which have to
//! agree (docs/reputation.md, *Reading the age*): the blocks that the
//! proofs of exits' certificates name.
//!
//! What a header says is checked here before it is kept: that it is the
//! block the explorer names (its hash), and that it has the work its target
//! asks of a target no easier than [`stamp::MOST_TARGET`]. An explorer
//! learns which blocks are asked for, and this node's address; a header,
//! once had and a day old, is kept for good
//! ([`crate::kept::Kept::keep_headers`]), as it does not change then.
//!
//! With the `headers` feature alone, and not `find`, for a client of its
//! own that reads the age (fips2go): the same checks, the same explorers.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fips_exit_proto::stamp;

/// The explorers asked, both of them for every block: host and path.
pub const SOURCES: [(&str, &str); 2] = [("mempool.space", "/api"), ("blockstream.info", "/api")];
/// The most an answer may be, head and body: a header is 160 characters.
const MOST: usize = 4096;
const CONNECT: Duration = Duration::from_secs(5);

/// What the explorers say of a block.
pub type Header = Result<Option<[u8; 80]>, String>;
/// A GET to an explorer, host and path: its status and body.
pub type Fetch<'a> = dyn Fn(&str, &str) -> Result<(u16, Vec<u8>), String> + 'a;
/// The headers had, and why each of the others is not.
pub type Had = (Vec<(u32, [u8; 80])>, std::collections::HashMap<u32, String>);

/// What TLS is made with, to the explorers and to the public relays `find`
/// asks: ring, and the Mozilla roots built in (a router has no store of its
/// own).
pub fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// One GET to `host`, over TLS, within `until`: its status and body.
/// HTTP/1.0, so that the answer is not cut into chunks, and ends when the
/// explorer closes the connection.
fn get(host: &str, path: &str, tls: &Arc<rustls::ClientConfig>, until: Instant) -> Result<(u16, Vec<u8>), String> {
    let left = || until.checked_duration_since(Instant::now()).filter(|left| !left.is_zero());
    let at: Vec<_> = (host, 443).to_socket_addrs().map_err(|e| e.to_string())?.collect();
    let mut last = String::from("no address");
    let tcp = at
        .iter()
        .find_map(|at| {
            let wait = left()?.min(CONNECT);
            TcpStream::connect_timeout(at, wait).map_err(|e| last = e.to_string()).ok()
        })
        .ok_or(last)?;
    let wait = left().ok_or("no time left")?;
    tcp.set_read_timeout(Some(wait)).map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(wait)).map_err(|e| e.to_string())?;
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let connection = rustls::ClientConnection::new(tls.clone(), name).map_err(|e| e.to_string())?;
    let mut stream = rustls::StreamOwned::new(connection, tcp);
    exchange(&mut stream, host, path, &left)
}

/// The request on `stream`, and its answer read until the end, within
/// what `left` says is left: the status and the body.
fn exchange(
    stream: &mut (impl Read + Write),
    host: &str,
    path: &str,
    left: &dyn Fn() -> Option<Duration>,
) -> Result<(u16, Vec<u8>), String> {
    let request =
        format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: fips-exit-pay\r\nAccept: text/plain\r\n\r\n");
    stream.write_all(request.as_bytes()).map_err(|e| e.to_string())?;
    let mut answer = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        if left().is_none() {
            return Err("no answer in time".into());
        }
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => answer.extend_from_slice(&buffer[..n]),
            // Closed without TLS's own goodbye: what came is checked as it
            // is, and a header cut short is no header.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                return Err("no answer in time".into());
            }
            Err(e) => return Err(e.to_string()),
        }
        if answer.len() > MOST {
            return Err("an answer too long".into());
        }
    }
    let end = answer.windows(4).position(|window| window == b"\r\n\r\n").ok_or("not an HTTP answer")?;
    let status = std::str::from_utf8(&answer[..end])
        .ok()
        .and_then(|head| head.split(' ').nth(1))
        .filter(|status| status.len() == 3)
        .and_then(|status| status.parse().ok())
        .ok_or("not an HTTP answer")?;
    Ok((status, answer[end + 4..].to_vec()))
}

/// Hex, as an explorer writes a hash or a header: `n` lowercase digits.
fn hex_of(body: &[u8], n: usize) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(body).ok()?.trim();
    if text.len() != n || !text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    (0..n).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok()).collect()
}

/// The header of the block at `height`, as each of [`SOURCES`] gives it
/// through `fetch` (host, path: status, body): its hash the one the
/// explorer names, with the work its target asks, and the same from both.
/// None where one says there is no such block (yet); why not where one
/// fails, or they differ.
pub fn header_from(height: u32, fetch: &Fetch<'_>) -> Header {
    let mut had: Option<[u8; 80]> = None;
    for (host, base) in SOURCES {
        let (status, body) =
            fetch(host, &format!("{base}/block-height/{height}")).map_err(|e| format!("{host}: {e}"))?;
        if status == 404 {
            return Ok(None);
        }
        let hash: [u8; 32] = hex_of(&body, 64)
            .filter(|_| status == 200)
            .and_then(|hash| hash.try_into().ok())
            .ok_or_else(|| format!("{host}: HTTP {status}, not a block's hash"))?;
        let (status, body) =
            fetch(host, &format!("{base}/block/{}/header", hex(&hash))).map_err(|e| format!("{host}: {e}"))?;
        let header: [u8; 80] = hex_of(&body, 160)
            .filter(|_| status == 200)
            .and_then(|header| header.try_into().ok())
            .ok_or_else(|| format!("{host}: HTTP {status}, not a block's header"))?;
        if stamp::block_hash(&header) != hash || !stamp::proof_of_work(&header, &stamp::MOST_TARGET) {
            return Err(format!("{host}: not the header of block {height}"));
        }
        if had.is_some_and(|had| had != header) {
            return Err(format!("{} differ on block {height}", SOURCES.map(|(host, _)| host).join(" and ")));
        }
        had = Some(header);
    }
    Ok(had)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The header of the block at `height`, from the explorers, within `until`.
pub fn header(height: u32, tls: &Arc<rustls::ClientConfig>, until: Instant) -> Header {
    header_from(height, &|host, path| get(host, path, tls, until))
}

/// The most blocks asked for in one run of `find`: the rest wait for the
/// next, the headers had being kept.
pub const MOST_ASKED: usize = 12;

/// How old a block is before its header is kept for good: a newer one may
/// yet be replaced by another at its height.
pub const KEPT_AFTER: u64 = 86_400;

/// Of the headers `had` at `at` (unix seconds), those to keep for good
/// ([`crate::kept::Kept::keep_headers`]): their blocks [`KEPT_AFTER`] old.
pub fn lasting(had: &[(u32, [u8; 80])], at: u64) -> Vec<(u32, [u8; 80])> {
    had.iter().copied().filter(|(_, header)| stamp::block_time(header).saturating_add(KEPT_AFTER) <= at).collect()
}

/// The headers of the blocks at `heights`, the first [`MOST_ASKED`] of them
/// asked through `ask` all at once: those had, and why each of the others
/// is not. A block there is none of (yet) is in neither.
pub fn headers(heights: &[u32], ask: &crate::HeaderOf<'_>) -> Had {
    let (asked, later) = heights.split_at(heights.len().min(MOST_ASKED));
    let answers: Vec<(u32, Header)> = std::thread::scope(|scope| {
        let threads: Vec<_> = asked.iter().map(|&height| (height, scope.spawn(move || ask(height)))).collect();
        threads
            .into_iter()
            .map(|(height, thread)| (height, thread.join().unwrap_or_else(|_| Err("failed".into()))))
            .collect()
    });
    let mut had = Vec::new();
    let mut not = std::collections::HashMap::new();
    for (height, answer) in answers {
        match answer {
            Ok(Some(header)) => had.push((height, header)),
            Ok(None) => {}
            Err(why) => {
                not.insert(height, why);
            }
        }
    }
    for &height in later {
        not.insert(height, format!("more than {MOST_ASKED} blocks to check: the rest next time"));
    }
    (had, not)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Block 900000's header, as both explorers give it (the vectors').
    const HEADER: &str = "00a0ab20247d4d9f582f9750344cdf62c46d81d046be960340960100000000000000000070f96945530651135839d8adc3f40e595118ec74c7ad81a3d17bb022e554fb0c937f4268743702177ad05f92";

    fn header_bytes() -> [u8; 80] {
        hex_of(HEADER.as_bytes(), 160).unwrap().try_into().unwrap()
    }

    /// Block 900001's, as both give it.
    const NEXT: &str = "00e000208a96960d6d1ca4ee4a283fd83da309b8d5d2bfed380501000000000000000000371c9ffd63d75fb36c57d58eb842d23c0e7ec049daf16d94cc38805c346e9d52e880426874370217973dc83b";

    fn next_bytes() -> [u8; 80] {
        hex_of(NEXT.as_bytes(), 160).unwrap().try_into().unwrap()
    }

    #[test]
    fn a_header_is_kept_for_good_once_its_block_is_a_day_old() {
        let (first, next) = (header_bytes(), next_bytes());
        let had = [(900_000, first), (900_001, next)];
        let day_after_next = stamp::block_time(&next) + KEPT_AFTER;
        assert_eq!(lasting(&had, day_after_next), had.to_vec(), "both a day old");
        assert_eq!(lasting(&had, day_after_next - 1), vec![(900_000, first)], "the newer not yet");
        assert_eq!(lasting(&had, 0), vec![]);
    }

    fn hash() -> String {
        hex(&stamp::block_hash(&header_bytes()))
    }

    #[test]
    fn a_header_is_taken_where_both_explorers_give_the_same_with_its_work() {
        let fetch = |host: &str, path: &str| -> Result<(u16, Vec<u8>), String> {
            assert!(SOURCES.iter().any(|(h, _)| *h == host));
            if path == "/api/block-height/900000" {
                Ok((200, format!("{}\n", hash()).into_bytes()))
            } else if path == format!("/api/block/{}/header", hash()) {
                Ok((200, HEADER.as_bytes().to_vec()))
            } else {
                Ok((404, b"Block not found".to_vec()))
            }
        };
        assert_eq!(header_from(900_000, &fetch), Ok(Some(header_bytes())));
        assert_eq!(header_from(900_001, &fetch), Ok(None));
    }

    #[test]
    fn a_header_is_refused_where_an_explorer_fails_lies_or_they_differ() {
        let mut other = header_bytes();
        other[79] ^= 1;
        let cases: Vec<(&str, Box<Fetch<'static>>)> = vec![
            ("down", Box::new(|_: &str, _: &str| Err("connection refused".to_string()))),
            ("not a hash", Box::new(|_: &str, _: &str| Ok((200, b"hello".to_vec())))),
            ("an error", Box::new(|_: &str, _: &str| Ok((500, b"oops".to_vec())))),
            (
                "another block's header",
                Box::new(move |_: &str, path: &str| {
                    if path.contains("height") {
                        Ok((200, hash().into_bytes()))
                    } else {
                        Ok((200, hex(&other).into_bytes()))
                    }
                }),
            ),
            (
                "a header with its work, of another block than the one named",
                Box::new(move |_: &str, path: &str| {
                    if path.contains("height") {
                        Ok((200, hash().into_bytes()))
                    } else {
                        Ok((200, hex(&next_bytes()).into_bytes()))
                    }
                }),
            ),
            (
                "a hash given with an error",
                Box::new(move |_: &str, path: &str| {
                    if path.contains("height") {
                        Ok((503, hash().into_bytes()))
                    } else {
                        Ok((200, HEADER.as_bytes().to_vec()))
                    }
                }),
            ),
            (
                "a header of no work, named by its own hash",
                Box::new(|_: &str, path: &str| {
                    let header = [0u8; 80];
                    let text =
                        if path.contains("height") { stamp::block_hash(&header).to_vec() } else { header.to_vec() };
                    Ok((200, hex(&text).into_bytes()))
                }),
            ),
            (
                "the second explorer gives another block, with its own work",
                Box::new(move |host: &str, path: &str| {
                    let header = if host == SOURCES[1].0 { next_bytes() } else { header_bytes() };
                    if path.contains("height") {
                        Ok((200, hex(&stamp::block_hash(&header)).into_bytes()))
                    } else {
                        Ok((200, hex(&header).into_bytes()))
                    }
                }),
            ),
        ];
        for (name, fetch) in cases {
            assert!(header_from(900_000, &*fetch).is_err(), "{name}");
        }
        let differ = |host: &str, path: &str| -> Result<(u16, Vec<u8>), String> {
            let header = if host == SOURCES[1].0 { next_bytes() } else { header_bytes() };
            let text = if path.contains("height") { stamp::block_hash(&header).to_vec() } else { header.to_vec() };
            Ok((200, hex(&text).into_bytes()))
        };
        assert_eq!(
            header_from(900_000, &differ),
            Err("mempool.space and blockstream.info differ on block 900000".into())
        );
    }

    /// Against the explorers themselves: run by hand, with `--ignored`.
    #[test]
    #[ignore = "asks mempool.space and blockstream.info"]
    fn the_explorers_give_block_900000_as_it_is() {
        let tls = tls_config().unwrap();
        let until = Instant::now() + Duration::from_secs(20);
        assert_eq!(header(900_000, &tls, until), Ok(Some(header_bytes())));
        assert_eq!(header(99_999_999, &tls, until), Ok(None));
    }

    #[test]
    fn so_many_blocks_are_asked_at_once_and_the_rest_wait() {
        let heights: Vec<u32> = (0..MOST_ASKED as u32 + 3).collect();
        let asked = std::sync::Mutex::new(Vec::new());
        let ask = |height: u32| -> Header {
            asked.lock().unwrap().push(height);
            match height {
                0 => Ok(None),
                1 => Err("blockstream.info: connection refused".into()),
                _ => Ok(Some([height as u8; 80])),
            }
        };
        let (had, not) = headers(&heights, &ask);
        let mut asked = asked.into_inner().unwrap();
        asked.sort_unstable();
        assert_eq!(asked, (0..MOST_ASKED as u32).collect::<Vec<_>>());
        let mut had = had;
        had.sort_unstable();
        assert_eq!(had, (2..MOST_ASKED as u32).map(|h| (h, [h as u8; 80])).collect::<Vec<_>>());
        assert_eq!(not.get(&1).map(String::as_str), Some("blockstream.info: connection refused"));
        assert!(!not.contains_key(&0), "no such block: neither had nor failed");
        for height in MOST_ASKED as u32..MOST_ASKED as u32 + 3 {
            assert!(not[&height].contains("the rest next time"), "{height}");
        }
        assert_eq!(not.len(), 4);
    }

    #[test]
    fn an_answer_is_read_to_its_end_and_no_further_than_it_may_be() {
        struct Talk {
            said: Vec<u8>,
            answer: io::Cursor<Vec<u8>>,
        }
        impl Read for Talk {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                self.answer.read(buffer)
            }
        }
        impl Write for Talk {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.said.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let left = || Some(Duration::from_secs(1));
        let mut talk = Talk {
            said: Vec::new(),
            answer: io::Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd".to_vec()),
        };
        assert_eq!(exchange(&mut talk, "mempool.space", "/api/x", &left), Ok((200, b"abcd".to_vec())));
        assert!(String::from_utf8(talk.said).unwrap().starts_with("GET /api/x HTTP/1.0\r\nHost: mempool.space\r\n"));
        let long = [b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), vec![b'a'; MOST]].concat();
        let mut talk = Talk { said: Vec::new(), answer: io::Cursor::new(long) };
        assert_eq!(exchange(&mut talk, "h", "/", &left), Err("an answer too long".into()));
        let mut talk = Talk { said: Vec::new(), answer: io::Cursor::new(b"nonsense".to_vec()) };
        assert_eq!(exchange(&mut talk, "h", "/", &left), Err("not an HTTP answer".into()));
        let mut talk = Talk { said: Vec::new(), answer: io::Cursor::new(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()) };
        assert_eq!(exchange(&mut talk, "h", "/", &|| None), Err("no answer in time".into()));
    }
}
