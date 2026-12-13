use super::*;
use crate::find::tests::{signed, signed_as};
use crate::find::{Found, npub_of};
use crate::tokens::tests::{certificate_event, key_of, pairs};
use crate::{Around, Kept};
use fips_exit_proto::Advert;
use fips_exit_proto::report::{Problem, Token};
use sha2::{Digest, Sha256};
use std::net::TcpStream;
use tungstenite::Message;

const NODE: &str = "npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl";
const DAY: u64 = 86_400;
/// The paid exit's secret, the open one's, and their reporters'.
const PAID: u8 = 7;
const OPEN: u8 = 8;

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fips-exit-pay-seen-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Whether `filter` asks for `event`, as NIP-01 reads a filter.
fn matches(filter: &Value, event: &Value) -> bool {
    filter.as_object().unwrap().iter().all(|(key, value)| match key.as_str() {
        "kinds" => value.as_array().unwrap().contains(&event["kind"]),
        "authors" => value.as_array().unwrap().contains(&event["pubkey"]),
        "since" => event["created_at"].as_u64() >= value.as_u64(),
        "until" => event["created_at"].as_u64() <= value.as_u64(),
        "limit" => true,
        tag if tag.starts_with('#') => event["tags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t[0] == tag[1..] && value.as_array().unwrap().contains(&t[1])),
        _ => false,
    })
}

/// A relay that keeps `kept` and answers each question as NIP-01 says,
/// newest first and as many as asked for, on `connections` connections one
/// after the other, on 127.0.0.1. Each question it was asked: its name and
/// filter.
fn keeping(kept: Vec<Value>, connections: usize) -> (SocketAddr, std::thread::JoinHandle<Vec<(String, Value)>>) {
    keeping_capped(kept, connections, usize::MAX)
}

/// The same, giving no more than `cap` for a question, however many are
/// asked for.
fn keeping_capped(
    kept: Vec<Value>,
    connections: usize,
    cap: usize,
) -> (SocketAddr, std::thread::JoinHandle<Vec<(String, Value)>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let served = std::thread::spawn(move || {
        let mut kept = kept;
        kept.sort_by_key(|event| std::cmp::Reverse(event["created_at"].as_u64()));
        let mut asked = Vec::new();
        for _ in 0..connections {
            let (stream, _) = listener.accept().unwrap();
            let mut socket: tungstenite::WebSocket<TcpStream> = tungstenite::accept(stream).unwrap();
            while let Ok(message) = socket.read() {
                let Message::Text(text) = message else { continue };
                let message: Value = serde_json::from_str(text.as_str()).unwrap();
                if message[0] != "REQ" {
                    continue;
                }
                let (name, filter) = (message[1].as_str().unwrap().to_string(), message[2].clone());
                let limit = (filter["limit"].as_u64().unwrap_or(u64::MAX) as usize).min(cap);
                for event in kept.iter().filter(|event| matches(&filter, event)).take(limit) {
                    let _ = socket.send(Message::text(json!(["EVENT", name, event]).to_string()));
                }
                let _ = socket.send(Message::text(json!(["EOSE", name]).to_string()));
                asked.push((name, filter));
            }
        }
        asked
    });
    (at, served)
}

fn relay() -> Relay {
    find::relay(&format!("ws://{NODE}.fips")).unwrap()
}

fn tls() -> Arc<rustls::ClientConfig> {
    find::tls_config().unwrap()
}

/// A token of the exit's key `pair` (one of [`pairs`]) for the report key
/// whose secret is `reporter`: blinded, signed and made whole as a purchase
/// makes one.
fn token(exit: &[u8; 32], reporter: u8, pair: usize, nonce: u8) -> Token {
    let nonce = [nonce; 32];
    let message = tokens::message(exit, &key_of(reporter), &nonce);
    let key = &pairs()[pair];
    let blinded = tokens::blind(&key.pk, &message).unwrap();
    let signature = tokens::sign(&key.sk, &blinded.blinded).unwrap();
    let signature = tokens::finalize(&key.pk, &blinded.secret, &signature, &message).unwrap();
    Token { key: tokens::key_id(&tokens::key_der(&key.pk)), nonce, signature }
}

/// A report of `exit` by the report key whose secret is `reporter`.
fn report(exit: &[u8; 32], reporter: u8, problem: Problem, tokens: Vec<Token>, created_at: u64) -> Value {
    let report = Report { exit: *exit, problem, tokens };
    signed(reporter, created_at, &json!(report.tags(created_at).unwrap()))
}

/// A name, by the key whose secret is `by`, to the report key whose secret
/// is `reporter`, its proof signed by the key whose secret is `signer`.
fn name(by: u8, reporter: u8, signer: u8, exit: &[u8; 32], created_at: u64) -> Value {
    let secp = secp256k1::Secp256k1::new();
    let keypair = secp256k1::Keypair::from_seckey_slice(&secp, &[signer; 32]).unwrap();
    let digest = secp256k1::Message::from_digest(Name::digest(&key_of(by), exit));
    let proof = secp.sign_schnorr_no_aux_rand(&digest, &keypair).serialize();
    let name = Name { report: key_of(reporter), exit: *exit, proof };
    signed(by, created_at, &json!(name.tags()))
}

/// An `.ots` file of `digest`, a path of one append (`0xf0`) or prepend
/// (`0xf1`) of `beside` and one SHA-256 to a Bitcoin attestation of block
/// `height`: the file, as a proof's content, and the message attested. Two
/// digests, each put beside the other, come to one message, as a calendar
/// puts many in one block.
fn ots(digest: &[u8; 32], (op, beside): (u8, &[u8]), height: u32) -> (String, [u8; 32]) {
    let mut file = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08".to_vec();
    file.extend(digest);
    file.extend([op, beside.len() as u8]);
    file.extend(beside);
    file.push(0x08);
    let joined = if op == 0xf0 { [&digest[..], beside].concat() } else { [beside, &digest[..]].concat() };
    let message: [u8; 32] = Sha256::digest(joined).into();
    file.extend([0x00, 0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01]);
    let mut height_bytes = Vec::new();
    let mut left = height;
    loop {
        let low = (left & 0x7f) as u8;
        left >>= 7;
        if left == 0 {
            height_bytes.push(low);
            break;
        }
        height_bytes.push(low | 0x80);
    }
    file.push(height_bytes.len() as u8);
    file.extend(height_bytes);
    (tokens::base64(&file), message)
}

/// A block header holding `message` as its merkle root, of `time`: what
/// the explorers' stand-in gives (the work is theirs to check).
fn header_of(message: &[u8; 32], time: u64) -> [u8; 80] {
    let mut header = [0u8; 80];
    header[36..68].copy_from_slice(message);
    header[68..72].copy_from_slice(&(time as u32).to_le_bytes());
    header
}

fn id_of(event: &Value) -> [u8; 32] {
    crate::operators::key_of(event["id"].as_str().unwrap()).unwrap()
}

/// The stamp of the certificate `certificate`, by the exit whose secret is
/// `exit`, in block `height` of `time`, `beside` what it was put with on its
/// way there: the proof's event, and the block's header.
fn stamped(exit: u8, certificate: &Value, beside: (u8, &[u8]), height: u32, time: u64) -> (Value, (u32, [u8; 80])) {
    let id = id_of(certificate);
    let (content, message) = ots(&id, beside, height);
    let proof = signed_as(exit, time + 3600, u64::from(stamp::KIND), &json!(Proof::tags(&id)), &content);
    (proof, (height, header_of(&message, time)))
}

fn found(secret: u8, tags: Value, now: u64) -> Found {
    let event = signed(secret, now - 60, &tags);
    let event = find::verified(&secp256k1::Secp256k1::verification_only(), &event).unwrap();
    Found {
        npub: npub_of(&key_of(secret)),
        advert: Advert::read(&event.tags, event.created_at, now).unwrap(),
        created_at: now - 60,
    }
}

fn paid_tags(now: u64) -> Value {
    json!([
        ["d", "fips-exit"],
        ["v", "1"],
        ["access", "paid"],
        ["name", "Paid"],
        ["country", "DE"],
        ["price", "50000"],
        ["pay", "bolt11"],
        ["port", "5170"],
        ["uplink", "100"],
        ["up", "995"],
        ["expiration", (now + 3600).to_string()]
    ])
}

fn open_tags(now: u64) -> Value {
    json!([
        ["d", "fips-exit"],
        ["v", "1"],
        ["access", "open"],
        ["name", "Open"],
        ["country", "DE"],
        ["expiration", (now + 3600).to_string()]
    ])
}

/// What a relay keeps of the paid exit and the open one, at `now`: their
/// certificates of this period and the last, stamped; the paid one's
/// reports and the names put to them. The headers of the blocks.
fn kept_at(now: u64) -> (Vec<Value>, HashMap<u32, [u8; 80]>) {
    let (paid, open) = (key_of(PAID), key_of(OPEN));
    let period = tokens::period_of(now);
    let mut kept = Vec::new();
    let mut headers = HashMap::new();
    let last = certificate_event(PAID, period - 1);
    let this = certificate_event(PAID, period);
    let open_this = certificate_event(OPEN, period);
    // The last period's in a block of its own; this period's of both in
    // one, each put beside the other.
    let (this_id, open_id) = (id_of(&this), id_of(&open_this));
    for (exit, certificate, beside, height, time) in [
        (PAID, &last, (0xf0, &b"beside"[..]), 900_100, tokens::begins(period - 1) + 2 * DAY),
        (PAID, &this, (0xf0, &open_id[..]), 900_200, now - 7200),
        (OPEN, &open_this, (0xf1, &this_id[..]), 900_200, now - 7200),
    ] {
        let (proof, (height, header)) = stamped(exit, certificate, beside, height, time);
        kept.extend([certificate.clone(), proof]);
        assert!(headers.insert(height, header).is_none_or(|had| had == header), "one block, one header");
    }
    kept.extend([
        // Counted: 1,100 sat and 10 sat.
        report(&paid, 41, Problem::NotServed, vec![token(&paid, 41, 2, 1), token(&paid, 41, 3, 2)], now - DAY),
        report(&paid, 42, Problem::Unreachable, vec![token(&paid, 42, 1, 3)], now - 2 * DAY),
        // A forged token: nothing.
        report(
            &paid,
            43,
            Problem::Broken,
            vec![Token { signature: vec![1; tokens::SIZE], ..token(&paid, 43, 0, 4) }],
            now - DAY,
        ),
        // Older than 30 days: not shown.
        report(&paid, 44, Problem::Broken, vec![token(&paid, 44, 4, 5)], now - 31 * DAY),
        // Of the open exit, which is not asked for reports.
        report(&open, 45, Problem::Broken, vec![token(&open, 45, 4, 6)], now - DAY),
        // A name to 41's report by 21, and a later one by 22; one to 42's
        // whose proof another key signed; one to 44's, not shown.
        name(21, 41, 41, &paid, now - 3600),
        name(22, 41, 41, &paid, now - 1800),
        name(23, 42, 43, &paid, now - 3600),
        name(24, 44, 44, &paid, now - 3600),
        // 41's key put 25's name to a report of the open exit: not of this
        // one.
        name(25, 41, 41, &open, now - 3600),
    ]);
    (kept, headers)
}

fn no_env(_: &str) -> Option<String> {
    None
}

fn no_resolve(_: &str, _: u16) -> std::io::Result<Vec<SocketAddr>> {
    Err(std::io::Error::other("no name is looked up in a test"))
}

fn no_lan(_: std::time::Duration) -> Result<Vec<Value>, String> {
    Ok(Vec::new())
}

fn around_with<'a>(
    out: &'a mut Vec<u8>,
    err: &'a mut Vec<u8>,
    input: &'a mut std::io::Empty,
    client_config: &'a str,
    headers: &'a crate::HeaderOf<'a>,
) -> Around<'a> {
    Around {
        out,
        err,
        input,
        env: &no_env,
        resolve: &no_resolve,
        tty: false,
        pace: None,
        client_config,
        lan: &no_lan,
        certificates: None,
        headers: Some(headers),
    }
}

#[test]
fn what_others_can_see_of_the_exits_listed_is_asked_again_and_read() {
    let now = crate::now();
    let period = tokens::period_of(now);
    let (paid, open) = (key_of(PAID), key_of(OPEN));
    let (kept, headers) = kept_at(now);
    let (at, served) = keeping(kept, 1);
    let relay = relay();
    let asking = vec![(&relay, vec![at])];
    let carried: HashMap<[u8; 32], Vec<&str>> =
        [(paid, vec![relay.url.as_str()]), (open, vec![relay.url.as_str()])].into_iter().collect();
    let found = vec![found(PAID, paid_tags(now), now), found(OPEN, open_tags(now), now)];
    let dir = scratch("asked");
    let state = Kept::at(dir.to_str(), &|_| None);
    let asked_for = std::sync::Mutex::new(Vec::new());
    let given = |height: u32| -> Result<Option<[u8; 80]>, String> {
        asked_for.lock().unwrap().push(height);
        Ok(headers.get(&height).copied())
    };
    let (mut out, mut err, mut input) = (Vec::new(), Vec::new(), std::io::empty());
    let mut around = around_with(&mut out, &mut err, &mut input, "/nonexistent/client.conf", &given);
    let (others, follows) = find::others_of(&found, (&asking, &asking), &carried, &tls(), &state, &mut around, now);
    let err = String::from_utf8(err).unwrap();
    assert_eq!(err, "", "nothing failed");
    assert_eq!(follows, None, "no npub in client.conf: nobody is asked whom the user follows");

    let paid_seen = &others[0];
    let summary = paid_seen.reports.as_ref().expect("a relay answered for the reports");
    assert_eq!((summary.count, summary.sat), (2, 1110));
    assert_eq!(summary.by_problem, vec![(Problem::Unreachable, 1), (Problem::NotServed, 1)]);
    assert_eq!(paid_seen.named, vec![(key_of(41), vec![key_of(21), key_of(22)])]);
    assert_eq!(paid_seen.keys, Some(Keys::Given));
    let age = paid_seen.age.as_ref().expect("its stamps hold");
    assert_eq!(
        (age.since, age.first, age.certified, age.periods),
        (tokens::begins(period - 1) + 2 * DAY, period - 1, 2, 2)
    );
    // The open exit: its age, and nothing of reports or keys.
    let open_seen = &others[1];
    assert_eq!((&open_seen.reports, &open_seen.named, open_seen.keys), (&None, &vec![], None));
    assert_eq!(open_seen.age.as_ref().map(|age| (age.certified, age.periods)), Some((1, 1)));

    // What the relay was asked, on one connection: the certificates and
    // proofs of both, the reports of the paid one of the last 30 days, and
    // the names of its reports' keys.
    let asked = served.join().unwrap();
    let names: Vec<&str> = asked.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "fips-exit-find-certificates-0",
            "fips-exit-find-proofs-0",
            "fips-exit-find-reports-0",
            "fips-exit-find-names-0-0"
        ]
    );
    let both = json!([find::hex(&paid), find::hex(&open)]);
    assert_eq!(asked[0].1["authors"], both);
    assert_eq!(asked[0].1["#t"], json!([tokens::T_TAG]));
    assert_eq!((&asked[1].1["authors"], &asked[1].1["kinds"]), (&both, &json!([1040])));
    assert_eq!(asked[2].1["#p"], json!([find::hex(&paid)]));
    assert_eq!(asked[2].1["since"], json!(now - report::SHOWN));
    let mut named = asked[3].1["#d"].as_array().unwrap().clone();
    named.sort_by_key(|d| d.as_str().unwrap().to_string());
    let mut expected: Vec<Value> = [41, 42].iter().map(|r| json!(Name::d_tag(&key_of(*r)))).collect();
    expected.sort_by_key(|d| d.as_str().unwrap().to_string());
    assert_eq!(named, expected, "the keys of the reports that count, each once: not 43's forged one");

    // Each block asked for once; only one a day old is kept.
    let mut asked_for = asked_for.into_inner().unwrap();
    asked_for.sort_unstable();
    assert_eq!(asked_for, vec![900_100, 900_200], "each block once, though two proofs name one");
    let file = std::fs::read_to_string(dir.join("headers")).unwrap();
    assert_eq!(file.lines().map(|line| line.split(' ').next().unwrap()).collect::<Vec<_>>(), ["900100"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_age_whose_blocks_cannot_be_had_is_not_shown_and_a_missing_block_proves_nothing() {
    let now = crate::now();
    let paid = key_of(PAID);
    let (kept, headers) = kept_at(now);
    let relay = relay();
    let carried: HashMap<[u8; 32], Vec<&str>> = [(paid, vec![relay.url.as_str()])].into_iter().collect();
    let found = vec![found(PAID, paid_tags(now), now)];
    let dir = scratch("unknown");
    let state = Kept::at(dir.to_str(), &|_| None);
    // An explorer down for one block: no age, and why.
    let (at, served) = keeping(kept.clone(), 1);
    let asking = vec![(&relay, vec![at])];
    let down = |height: u32| -> Result<Option<[u8; 80]>, String> {
        if height == 900_100 {
            Err("mempool.space: connection refused".into())
        } else {
            Ok(headers.get(&height).copied())
        }
    };
    let (mut out, mut err, mut input) = (Vec::new(), Vec::new(), std::io::empty());
    let mut around = around_with(&mut out, &mut err, &mut input, "/nonexistent/client.conf", &down);
    let (others, _) = find::others_of(&found, (&asking, &asking), &carried, &tls(), &state, &mut around, now);
    served.join().unwrap();
    assert_eq!(others[0].keys, Some(Keys::Given));
    assert_eq!(others[0].age, None);
    assert_eq!(others[0].age_not_shown.as_deref(), Some("mempool.space: connection refused"));
    let err = String::from_utf8(err).unwrap();
    assert!(err.contains("block 900100: mempool.space: connection refused"), "{err}");
    // No such block: the last period's certificate does not count, and the
    // age starts with this one.
    let (at, served) = keeping(kept, 1);
    let asking = vec![(&relay, vec![at])];
    let missing = |height: u32| -> Result<Option<[u8; 80]>, String> {
        Ok(if height == 900_100 { None } else { headers.get(&height).copied() })
    };
    let (mut out, mut err, mut input) = (Vec::new(), Vec::new(), std::io::empty());
    let mut around = around_with(&mut out, &mut err, &mut input, "/nonexistent/client.conf", &missing);
    // And the relay that answered does not carry its advert, another does:
    // nothing said of its keys.
    let elsewhere: HashMap<[u8; 32], Vec<&str>> = [(paid, vec!["wss://elsewhere.example"])].into_iter().collect();
    let (others, _) = find::others_of(&found, (&asking, &asking), &elsewhere, &tls(), &state, &mut around, now);
    served.join().unwrap();
    assert_eq!(others[0].keys, None);
    let age = others[0].age.as_ref().expect("this period's stamp holds");
    assert_eq!((age.since, age.certified, age.periods), (now - 7200, 1, 1));
    assert_eq!(String::from_utf8(err).unwrap(), "");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn keys_are_said_only_where_a_relay_that_carries_the_advert_answered() {
    let now = crate::now();
    let paid = key_of(PAID);
    let (kept, _) = kept_at(now);
    let (at, served) = keeping(kept, 1);
    let relay = relay();
    let asking = vec![(&relay, vec![at])];
    let gathered = gather(&asking, &tls(), &[paid], &[paid], now);
    served.join().unwrap();
    let whole: HashSet<[u8; 32]> = [paid].into_iter().collect();
    assert_eq!(gathered.certificates_from, vec![(relay.url.clone(), whole.clone())]);
    let none = |_: u32| None;
    let unknown = HashMap::new();
    assert_eq!(seen(&paid, true, true, &gathered, &none, &unknown, now).keys, Some(Keys::Given));
    assert_eq!(seen(&paid, true, false, &gathered, &none, &unknown, now).keys, None);
    // An exit that sells and has no certificate there: it gives no tokens.
    let bare = Gathered {
        certificates_from: vec![(relay.url.clone(), whole.clone())],
        reports_for: whole,
        ..Gathered::default()
    };
    let seen_bare = seen(&paid, true, true, &bare, &none, &unknown, now);
    assert_eq!(seen_bare.keys, Some(Keys::None));
    assert_eq!(seen_bare.reports.map(|summary| summary.count), Some(0));
}

#[test]
fn a_question_is_asked_a_page_at_a_time_each_page_of_its_own_name() {
    // 1,100 events, each of its own second: twelve pages, the end of each
    // not read as the end of the next.
    let events: Vec<Value> =
        (0..1100u64).map(|n| json!({ "kind": 1, "created_at": 1_000_000 + n, "pubkey": "x", "tags": [] })).collect();
    let (at, served) = keeping(events, 1);
    let mut socket = find::connect(&relay(), &[at], &tls()).unwrap();
    let (given, stopped, full) = pages(&mut socket, "q", &json!({ "kinds": [1] }), MOST);
    find::leave(socket);
    let asked = served.join().unwrap();
    let mut seconds: Vec<u64> = given.iter().map(|event| event["created_at"].as_u64().unwrap()).collect();
    seconds.sort_unstable();
    seconds.dedup();
    assert_eq!((seconds.len(), stopped, full), (1100, None, false));
    let names: Vec<String> = (0..12).map(|page| format!("q-{page}")).collect();
    assert_eq!(asked.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>(), names);
    assert_eq!(asked[0].1.get("until"), None);
    assert_eq!(asked[1].1["until"], json!(1_001_000));
    // More than the most: as many as that, and it may have more.
    let events: Vec<Value> =
        (0..2600u64).map(|n| json!({ "kind": 1, "created_at": 1_000_000 + n, "pubkey": "x", "tags": [] })).collect();
    let (at, served) = keeping(events, 1);
    let mut socket = find::connect(&relay(), &[at], &tls()).unwrap();
    let (given, stopped, full) = pages(&mut socket, "q", &json!({ "kinds": [1] }), MOST);
    find::leave(socket);
    served.join().unwrap();
    assert!(given.len() >= MOST && given.len() < MOST + PAGE, "{}", given.len());
    assert_eq!((stopped, full), (None, true));
    // A page one short of full is the last.
    let events: Vec<Value> =
        (0..396u64).map(|n| json!({ "kind": 1, "created_at": 1_000_000 + n, "pubkey": "x", "tags": [] })).collect();
    let (at, served) = keeping(events, 1);
    let mut socket = find::connect(&relay(), &[at], &tls()).unwrap();
    let (given, stopped, full) = pages(&mut socket, "q", &json!({ "kinds": [1] }), MOST);
    find::leave(socket);
    assert_eq!((given.len(), stopped, full), (399, None, false), "one twice at each edge of two pages");
    assert_eq!(served.join().unwrap().len(), 4);
}

#[test]
fn a_relay_that_gives_no_more_than_a_page_at_a_time_is_paged_through() {
    // It gives 100 at a time, however many are asked for: all 250 are had.
    let events: Vec<Value> =
        (0..250u64).map(|n| json!({ "kind": 1, "created_at": 1_000_000 + n, "pubkey": "x", "tags": [] })).collect();
    let (at, served) = keeping_capped(events, 1, 100);
    let mut socket = find::connect(&relay(), &[at], &tls()).unwrap();
    let (given, stopped, full) = pages(&mut socket, "q", &json!({ "kinds": [1] }), MOST);
    find::leave(socket);
    served.join().unwrap();
    let mut seconds: Vec<u64> = given.iter().map(|event| event["created_at"].as_u64().unwrap()).collect();
    seconds.sort_unstable();
    seconds.dedup();
    assert_eq!((seconds.len(), stopped, full), (250, None, false));
    // 150 of one second, 100 at a time: the same again, and it may have
    // more.
    let events: Vec<Value> = (0..150u64)
        .map(|n| json!({ "kind": 1, "created_at": 1_000_000, "pubkey": format!("{n}"), "tags": [] }))
        .collect();
    let (at, served) = keeping_capped(events, 1, 100);
    let mut socket = find::connect(&relay(), &[at], &tls()).unwrap();
    let (_, stopped, full) = pages(&mut socket, "q", &json!({ "kinds": [1] }), MOST);
    find::leave(socket);
    served.join().unwrap();
    assert_eq!((stopped, full), (None, true));
}

#[test]
fn one_exits_flood_of_certificates_leaves_the_others_whole() {
    let now = crate::now();
    let (paid, open) = (key_of(PAID), key_of(OPEN));
    // More events by the paid exit under the certificates' tag than are
    // taken (none of them holds), newer than the open exit's certificate.
    let mut events: Vec<Value> = (0..MOST as u64 + 100)
        .map(|n| {
            json!({ "kind": KIND, "created_at": now - n, "pubkey": find::hex(&paid),
                    "tags": [["t", tokens::T_TAG]], "id": "", "sig": "", "content": "" })
        })
        .collect();
    events.push(certificate_event(OPEN, tokens::period_of(now)));
    let (at, served) = keeping(events, 2);
    let relay = relay();
    let gathered = gather(&[(&relay, vec![at])], &tls(), &[paid, open], &[paid], now);
    // The open exit's answer is whole, asked on its own first; the paid
    // one's may not be.
    let whole: HashSet<[u8; 32]> = [open].into_iter().collect();
    assert_eq!(gathered.certificates_from, vec![(relay.url.clone(), whole)]);
    assert_eq!(certificates_of(&gathered.events, &open).len(), 1);
    assert!(gathered.failed[0].1.contains("may have more"), "{:?}", gathered.failed);
    // As find shows it: of the paid exit, nothing of its keys, rather than
    // that it gives no tokens.
    let carried: HashMap<[u8; 32], Vec<&str>> =
        [(paid, vec![relay.url.as_str()]), (open, vec![relay.url.as_str()])].into_iter().collect();
    let found = vec![found(PAID, paid_tags(now), now)];
    let dir = scratch("flood");
    let state = Kept::at(dir.to_str(), &|_| None);
    let none = |_: u32| -> Result<Option<[u8; 80]>, String> { Ok(None) };
    let (mut out, mut err, mut input) = (Vec::new(), Vec::new(), std::io::empty());
    let mut around = around_with(&mut out, &mut err, &mut input, "/nonexistent/client.conf", &none);
    let asking = vec![(&relay, vec![at])];
    let (others, _) = find::others_of(&found, (&asking, &asking), &carried, &tls(), &state, &mut around, now);
    assert_eq!(others[0].keys, None);
    let asked = served.join().unwrap();
    let first_of_each = asked.iter().find(|(name, _)| name == "fips-exit-find-certificates-of-0-0").unwrap();
    assert_eq!(first_of_each.1["authors"], json!([find::hex(&open)]));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn one_exits_flood_of_reports_leaves_the_others_counted() {
    let now = crate::now();
    let period = tokens::period_of(now);
    let (paid, other) = (key_of(PAID), key_of(9));
    // Fake reports of the paid exit, more than are taken, newer than the
    // other exit's one real report.
    let mut events: Vec<Value> = (0..MOST as u64 + 100)
        .map(|n| {
            json!({ "kind": KIND, "created_at": now - n, "pubkey": format!("{n:064x}"),
                    "tags": [["p", find::hex(&paid)], ["t", report::REPORT_T]], "id": "", "sig": "", "content": "" })
        })
        .collect();
    events.extend([
        certificate_event(PAID, period),
        certificate_event(9, period),
        report(&other, 46, Problem::NotServed, vec![token(&other, 46, 2, 7)], now - DAY),
        name(21, 46, 46, &other, now - 3600),
    ]);
    let (at, served) = keeping(events, 1);
    let relay = relay();
    let gathered = gather(&[(&relay, vec![at])], &tls(), &[paid, other], &[paid, other], now);
    let asked = served.join().unwrap();
    assert_eq!(gathered.reports_for, [other].into_iter().collect::<HashSet<_>>());
    let none = |_: u32| None;
    let (unknown, now_) = (HashMap::new(), now);
    let seen_other = seen(&other, true, true, &gathered, &none, &unknown, now_);
    assert_eq!(seen_other.reports.map(|summary| (summary.count, summary.sat)), Some((1, 100)));
    assert_eq!(seen_other.named, vec![(key_of(46), vec![key_of(21)])]);
    assert_eq!(seen(&paid, true, true, &gathered, &none, &unknown, now_).reports, None);
    // Asked of each on its own, the one with the fewest in the first answer
    // first.
    let first_of_each = asked.iter().find(|(name, _)| name == "fips-exit-find-reports-of-0-0").unwrap();
    assert_eq!(first_of_each.1["#p"], json!([find::hex(&other)]));
    // The fake reports were asked no names: only the one that counts.
    let names: Vec<&Value> =
        asked.iter().filter(|(name, _)| name.starts_with("fips-exit-find-names")).map(|(_, filter)| filter).collect();
    assert_eq!(names.len(), 1);
    assert_eq!(names[0]["#d"], json!([Name::d_tag(&key_of(46))]));
}

#[test]
fn the_blocks_of_each_exit_are_asked_in_turn() {
    let now = crate::now();
    let period = tokens::period_of(now);
    // The paid exit's one certificate with twenty proofs, of blocks 1 to
    // 20; the open one's with one, of a higher block.
    let certificate = certificate_event(PAID, period);
    let mut events: Vec<Value> = vec![certificate.clone()];
    for height in 1..=20u32 {
        events.push(stamped(PAID, &certificate, (0xf0, &height.to_be_bytes()), height, now - 7200).0);
    }
    let open_certificate = certificate_event(OPEN, period);
    events.push(open_certificate.clone());
    events.push(stamped(OPEN, &open_certificate, (0xf0, b"x"), 900_000, now - 7200).0);
    let secp = secp256k1::Secp256k1::verification_only();
    let got: Vec<Got> = events
        .iter()
        .map(|value| Got {
            event: find::verified(&secp, value).unwrap(),
            content: value["content"].as_str().unwrap().to_string(),
        })
        .collect();
    let heights = heights(&got, &[key_of(PAID), key_of(OPEN)], now);
    assert_eq!(heights.len(), 21);
    assert_eq!(&heights[..3], &[1, 900_000, 2]);
}

#[test]
fn a_long_follow_list_is_read() {
    // Two thousand keys, each with a relay: larger than an advert may be.
    let tags: Vec<Value> =
        (0..2000u32).map(|n| json!(["p", format!("{n:064x}"), "wss://relay.example.org/"])).collect();
    let list = signed_as(50, 1_000, 3, &json!(tags), "");
    assert!(list.to_string().len() > 128 * 1024);
    let (at, served) = keeping(vec![list], 1);
    let followed = follows_from(&[(&relay(), vec![at])], &tls(), &key_of(50));
    served.join().unwrap();
    assert_eq!(followed.map(|followed| followed.len()), Some(2000));
}

#[test]
fn an_npub_whose_follow_list_is_not_had_is_said() {
    let now = crate::now();
    let paid = key_of(PAID);
    let (kept, headers) = kept_at(now);
    let relay = relay();
    let carried: HashMap<[u8; 32], Vec<&str>> = [(paid, vec![relay.url.as_str()])].into_iter().collect();
    let found = vec![found(PAID, paid_tags(now), now)];
    let dir = scratch("npub");
    let state = Kept::at(dir.to_str(), &|_| None);
    let given = |height: u32| -> Result<Option<[u8; 80]>, String> { Ok(headers.get(&height).copied()) };
    let config = dir.join("client.conf");
    for (npub, said) in [
        (npub_of(&key_of(50)), "your follow list (NOSTR_NPUB) was not had from a public relay"),
        ("npub1nope".to_string(), "NOSTR_NPUB in client.conf is not an npub: npub1nope"),
    ] {
        std::fs::write(&config, format!("NOSTR_NPUB={npub}\n")).unwrap();
        // Only a relay on the mesh: none to ask whom the user follows.
        let (at, served) = keeping(kept.clone(), 1);
        let asking = vec![(&relay, vec![at])];
        let (mut out, mut err, mut input) = (Vec::new(), Vec::new(), std::io::empty());
        let mut around = around_with(&mut out, &mut err, &mut input, config.to_str().unwrap(), &given);
        let (others, follows) = find::others_of(&found, (&asking, &asking), &carried, &tls(), &state, &mut around, now);
        served.join().unwrap();
        assert!(!others[0].named.is_empty());
        assert_eq!(follows, None);
        let err = String::from_utf8(err).unwrap();
        assert!(err.contains(said), "{err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn whom_the_user_follows_is_read_from_its_newest_list_and_never_from_the_mesh() {
    let user = 50u8;
    let older = signed_as(user, 1_000, 3, &json!([["p", find::hex(&key_of(21))]]), "");
    let newer = signed_as(
        user,
        2_000,
        3,
        &json!([["p", find::hex(&key_of(22))], ["p", "not a key"], ["e", find::hex(&key_of(23))]]),
        "",
    );
    // Somebody else's list, and one the relay says is the user's but did
    // not sign.
    let other = signed_as(51, 3_000, 3, &json!([["p", find::hex(&key_of(24))]]), "");
    let mut forged = signed_as(user, 4_000, 3, &json!([["p", find::hex(&key_of(25))]]), "");
    forged["tags"] = json!([["p", find::hex(&key_of(26))]]);
    let (at, served) = keeping(vec![older, newer, other, forged], 1);
    let relay = relay();
    let followed = follows_from(&[(&relay, vec![at])], &tls(), &key_of(user));
    served.join().unwrap();
    assert_eq!(followed, Some([key_of(22)].into_iter().collect()));
    // A relay on the mesh is not asked: nothing to ask, nothing known.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let at = listener.local_addr().unwrap();
    assert_eq!(follows(&[(&relay, vec![at])], &tls(), &key_of(user)), None);
    assert!(listener.accept().is_err(), "nobody came");
}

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
    assert_eq!(kept.headers(), [(900_000, first), (900_001, next)].into_iter().collect(), "one of no work is not one");
    let text = std::fs::read_to_string(dir.join("headers")).unwrap();
    assert!(text.starts_with("900001 00e00020"), "the highest first: {text}");
    // A line changed: passed over as it is read.
    std::fs::write(dir.join("headers"), text.replacen("900001 00e0", "900001 01e0", 1) + "nonsense\n").unwrap();
    assert_eq!(kept.headers(), [(900_000, first)].into_iter().collect());
    use std::os::unix::fs::PermissionsExt;
    kept.keep_headers(&[(900_001, next)]).unwrap();
    assert_eq!(std::fs::metadata(dir.join("headers")).unwrap().permissions().mode() & 0o777, 0o600);
    // Nowhere to keep them: nothing kept, nothing said.
    let nowhere = Kept::at(None, &|_| None);
    assert_eq!((nowhere.keep_headers(&[(900_000, first)]), nowhere.headers()), (Ok(()), HashMap::new()));
    let _ = std::fs::remove_dir_all(&dir);
}
