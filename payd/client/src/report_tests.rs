use super::*;
use crate::find::tests::signed as signed_by;
use crate::tokens::tests::{certificate, certificate_event, key_of, signatures_for};
use std::net::TcpListener;
use tungstenite::Message;

const ORDER: &str = "o0123456789abcdef0123456789abcdef";
const PACKAGE: &str = "p0123456789abcdef";

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fips-exit-pay-report-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The exit whose key's secret is 32 bytes of 7, and its npub.
fn exit() -> ([u8; 32], String) {
    let key = key_of(7);
    (key, find::npub_of(&key))
}

/// A purchase of `sat` at the exit, bought `ago` seconds before now, given
/// its tokens: kept in `state` as `buy` keeps one.
fn bought(state: &std::path::Path, sat: u64, ago: u64) -> Value {
    let (key, npub) = exit();
    let found = tokens::Found { certificate: certificate(700), event: certificate_event(7, 700) };
    let (mut entry, _) = tokens::asking(sat, &key, &found, now() - ago).unwrap();
    let signatures = signatures_for(&entry);
    assert!(matches!(tokens::given(&mut entry, Some(&signatures), &key), tokens::Given::Tokens(..)));
    entry["order"] = json!(ORDER);
    entry["package"] = json!(PACKAGE);
    let kept = Kept::at(state.to_str(), &|_| None);
    kept.change_reports(&npub, now(), |reports| reports.push(entry.clone())).unwrap();
    entry
}

/// Run `line` with `state` as its state directory and `client_config` as
/// fips-exit-client's config: how it ended, what it said, what beside.
fn run_in(state: &std::path::Path, client_config: &str, line: &str, input: &str) -> (u8, String, String) {
    let mut words: Vec<String> = line.split_whitespace().map(str::to_string).collect();
    words.extend(["--state".to_string(), state.to_str().unwrap().to_string()]);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let ended = crate::run(
        &words,
        &mut Around {
            out: &mut out,
            err: &mut err,
            input: &mut input.as_bytes(),
            env: &|_| None,
            resolve: &|_, _| Err(std::io::Error::other("no name is looked up in a test")),
            tty: false,
            pace: Some(Duration::from_millis(10)),
            client_config,
            lan: &|_| Ok(Vec::new()),
            certificates: None,
            headers: None,
        },
    );
    (ended, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
}

fn run(state: &std::path::Path, line: &str) -> (u8, String, String) {
    run_in(state, "/nonexistent/client.conf", line, "")
}

/// What is kept of the purchase in `state`.
fn entry_of(state: &std::path::Path) -> Value {
    Kept::at(state.to_str(), &|_| None).reports(&exit().1).remove(0)
}

#[test]
fn a_report_is_made_of_a_purchases_tokens_and_kept_to_go_out_later() {
    let state = scratch("make");
    let (key, npub) = exit();
    bought(&state, 350, 3 * DAY);
    let now = now();

    let (ended, out, err) = run(&state, &format!("report {npub} not-served"));
    assert_eq!(ended, DONE, "{err}");
    assert!(out.contains("not-served") && out.contains("with 1 token worth 100 sat (order"), "{out}");
    let entry = entry_of(&state);
    let secp = secp256k1::Secp256k1::verification_only();
    let event = find::verified(&secp, &entry["reported"]).expect("signed");
    assert_eq!((find::hex(&event.pubkey), event.created_at), (entry["report"].as_str().unwrap().into(), day_of(now)));
    let report = Report::read(&event.tags, event.created_at, now).expect("a report readers read");
    assert_eq!((report.exit, report.problem, report.tokens.len()), (key, Problem::NotServed, 1));
    assert_eq!(report.weight(&event.pubkey, &[certificate(700)]), 100);
    let due = entry["due"].as_u64().unwrap();
    assert!((now + SOONEST..=now + LATEST + 60).contains(&due), "{due}");

    // Less, from the tokens there are: never more than was bought, nor
    // less than its smallest token.
    let (ended, out, err) = run(&state, &format!("report {npub} broken --sat 50"));
    assert!(ended == DONE && out.contains("5 tokens worth 50 sat"), "{out}{err}");
    assert!(err.contains("it replaces the report made before (not-served"), "{err}");
    let (ended, _, err) = run(&state, &format!("report {npub} broken --sat 351"));
    assert!(ended == crate::FAILED && err.contains("more than order"), "{err}");
    let (ended, _, err) = run(&state, &format!("report {npub} broken --sat 5"));
    assert!(ended == crate::FAILED && err.contains("no token that small (its smallest is worth 10 sat)"), "{err}");

    // Its day: not to come, not before the purchase.
    let (ended, _, err) = run(&state, &format!("report {npub} broken --day {}", day_said(now + DAY)));
    assert!(ended == crate::FAILED && err.contains("a day to come"), "{err}");
    let (ended, _, err) = run(&state, &format!("report {npub} broken --day {}", day_said(now - 4 * DAY)));
    assert!(ended == crate::FAILED && err.contains("before order"), "{err}");

    // Once one is sent, a replacement is dated its day or later, and a
    // second later on its day.
    let sent = day_of(now - DAY);
    let kept = Kept::at(state.to_str(), &|_| None);
    kept.change_reports(&npub, now, |reports| reports[0]["sent_dated"] = json!(sent)).unwrap();
    let (ended, _, err) = run(&state, &format!("report {npub} broken --day {}", day_said(now - 2 * DAY)));
    assert!(ended == crate::FAILED && err.contains("dated that day or later"), "{err}");
    let (ended, _, err) = run(&state, &format!("report {npub} broken --day {}", day_said(now - DAY)));
    assert_eq!(ended, DONE, "{err}");
    assert_eq!(entry_of(&state)["reported"]["created_at"], json!(sent + 1));

    // What is kept, listed.
    let (ended, out, _) = run(&state, &format!("report {npub}"));
    assert!(ended == DONE && out.contains(&format!("order {ORDER}")) && out.contains("tokens worth 350 sat"), "{out}");
    assert!(out.contains("reported: broken, of") && out.contains("worth 100 sat; goes out from"), "{out}");
}

#[test]
fn what_cannot_report_says_why() {
    let state = scratch("cannot");
    let npub = exit().1;
    let (ended, _, err) = run(&state, &format!("report {npub} unreachable"));
    assert!(ended == crate::FAILED && err.contains("no purchase at this exit holds tokens"), "{err}");
    let (ended, out, _) = run(&state, &format!("report {npub}"));
    assert!(ended == DONE && out.contains("no purchase at this exit is kept here"), "{out}");
    let kept = Kept::at(state.to_str(), &|_| None);
    let mut without = tokens::without(500, now(), "the exit names no token keys", true);
    without["order"] = json!(ORDER);
    kept.change_reports(&npub, now(), |reports| reports.push(without)).unwrap();
    let (ended, _, err) = run(&state, &format!("report {npub} unreachable --order {ORDER}"));
    assert!(ended == crate::FAILED && err.contains("was given no tokens (the exit names no token keys)"), "{err}");
    let (ended, _, err) = run(&state, &format!("report {npub} unreachable --order o1"));
    assert!(ended == crate::FAILED && err.contains("no purchase o1"), "{err}");

    for (line, said) in [
        (format!("report {npub} slow"), "slow is no problem"),
        (format!("report {npub} broken --sat 0"), "--sat: a number"),
        (format!("report {npub} broken --day 2026-02-30"), "--day: a date"),
        (format!("report {npub} --name npub1nope"), "--name: an npub"),
        (format!("report {npub} --no-wait"), "--no-wait goes with report --send"),
        (format!("report --send {npub}"), "it names no exit"),
        ("report --send --day 2026-12-01".to_string(), "report --send takes no --day"),
        (format!("report --send --relays ws://{npub}.fips"), "never to one on the mesh"),
    ] {
        let (ended, _, err) = run(&state, &line);
        assert!(ended == crate::USAGE && err.contains(said), "{line}: {err}");
    }
    // Nothing due: nothing is said, and no relay is asked.
    let (ended, out, err) = run(&state, "report --send");
    assert_eq!((ended, out.as_str(), err.as_str()), (DONE, "", ""));
}

#[test]
fn a_name_is_printed_to_be_signed_and_taken_back_signed() {
    let state = scratch("name");
    let (key, npub) = exit();
    let reporter = find::npub_of(&key_of(9));
    bought(&state, 350, DAY);
    let (ended, _, err) = run(&state, &format!("report {npub} --name {reporter}"));
    assert!(ended == crate::FAILED && err.contains("no report of this exit is made here"), "{err}");
    assert_eq!(run(&state, &format!("report {npub} unreachable")).0, DONE);

    let (ended, out, err) = run(&state, &format!("report {npub} --name {reporter}"));
    assert!(ended == DONE && err.contains("Sign it with that key"), "{err}");
    let unsigned: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(unsigned["pubkey"], json!(find::hex(&key_of(9))));
    let name = Name::read(&serde_json::from_value::<Vec<Vec<String>>>(unsigned["tags"].clone()).unwrap()).unwrap();
    assert_eq!((find::hex(&name.report), name.exit), (entry_of(&state)["report"].as_str().unwrap().into(), key));

    // Signed by another key than it was made for, its proof does not hold.
    let file = state.join("name.json");
    let created_at = unsigned["created_at"].as_u64().unwrap();
    std::fs::write(&file, signed_by(10, created_at, &unsigned["tags"]).to_string()).unwrap();
    let (ended, _, err) = run(&state, &format!("report {npub} --publish-name {}", file.display()));
    assert!(ended == crate::FAILED && err.contains("its proof does not hold"), "{err}");
    // Of another exit, it is not this one's.
    let other = find::npub_of(&key_of(8));
    let signed = signed_by(9, created_at, &unsigned["tags"]);
    std::fs::write(&file, signed.to_string()).unwrap();
    let (ended, _, err) = run(&state, &format!("report {other} --publish-name {}", file.display()));
    assert!(ended == crate::FAILED && err.contains("a report of another exit"), "{err}");
    // As it was made: kept, to go with the report.
    let (ended, out, err) =
        run_in(&state, "/nonexistent/client.conf", &format!("report {npub} --publish-name -"), &signed.to_string());
    assert!(ended == DONE && out.contains("it goes to the relays with the report, from"), "{out}{err}");
    let entry = entry_of(&state);
    assert_eq!(entry["named"], signed);
    assert!(name_waits(&entry) && report_waits(&entry));
}

/// A relay on 127.0.0.1 that takes every event sent to it, on
/// `connections` connections, but reports where `refuses` says so. What it
/// was sent on each.
fn relay_taking(refuses: bool, connections: usize) -> (SocketAddr, std::thread::JoinHandle<Vec<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let served = std::thread::spawn(move || {
        let mut each = Vec::new();
        for _ in 0..connections {
            let (stream, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            let mut sent = Vec::new();
            while let Ok(message) = socket.read() {
                let Message::Text(text) = message else { continue };
                let message: Value = serde_json::from_str(text.as_str()).unwrap();
                if message[0] != "EVENT" {
                    continue;
                }
                let report = message[1]["tags"].as_array().unwrap().contains(&json!(["t", "fips-exit-report"]));
                let (taken, said) = if refuses && report { (false, "blocked: not today") } else { (true, "") };
                sent.push(message[1].clone());
                socket.send(Message::text(json!(["OK", message[1]["id"], taken, said]).to_string())).unwrap();
            }
            each.push(sent);
        }
        each
    });
    (at, served)
}

/// What `sent` makes of `sending`, sent to `relay` at `at`: how many are
/// left, and what it said, and beside.
fn sending_to(
    kept: &Kept,
    sending: &[(String, Value)],
    relay: &Relay,
    at: SocketAddr,
    now: u64,
) -> (Result<usize, Stop>, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let left = sent(
        kept,
        sending,
        &[(relay, vec![at])],
        now,
        false,
        &mut Around {
            out: &mut out,
            err: &mut err,
            input: &mut std::io::empty(),
            env: &|_| None,
            resolve: &|_, _| Err(std::io::Error::other("none")),
            tty: false,
            pace: None,
            client_config: "/nonexistent/client.conf",
            lan: &|_| Ok(Vec::new()),
            certificates: None,
            headers: None,
        },
    );
    (left, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
}

#[test]
fn what_is_due_goes_out_in_its_order_and_is_kept_sent() {
    let state = scratch("send");
    let npub = exit().1;
    bought(&state, 350, DAY);
    assert_eq!(run(&state, &format!("report {npub} unreachable")).0, DONE);
    let kept = Kept::at(state.to_str(), &|_| None);
    let now = now();
    assert!(due(&kept, now).is_empty(), "not due yet");
    kept.change_reports(&npub, now, |reports| reports[0]["due"] = json!(now - 1)).unwrap();
    let sending: Vec<(String, Value)> = due(&kept, now)
        .into_iter()
        .flat_map(|(npub, entries)| entries.into_iter().map(move |e| (npub.clone(), e)))
        .collect();
    assert_eq!(sending.len(), 1);
    let relay = find::relay(&format!("ws://{npub}.fips")).unwrap();

    // A relay that refuses it: it is still due.
    let (at, served) = relay_taking(true, 1);
    let (left, _, err) = sending_to(&kept, &sending, &relay, at, now);
    served.join().unwrap();
    assert!(left == Ok(1) && err.contains("no relay took it (it refused: blocked: not today)"), "{err}");
    assert_eq!(due(&kept, now).len(), 1);

    // Taken: the certificate its token is of first, then the report.
    let (at, served) = relay_taking(false, 1);
    let (left, out, _) = sending_to(&kept, &sending, &relay, at, now);
    let events = served.join().unwrap().remove(0);
    let entry = entry_of(&state);
    assert_eq!(events, vec![certificate_event(7, 700), entry["reported"].clone()]);
    assert_eq!(
        (&entry["sent_id"], &entry["sent_dated"], &entry["due"]),
        (&entry["reported"]["id"], &entry["reported"]["created_at"], &Value::Null)
    );
    assert!(left == Ok(0) && out.contains("(unreachable, of") && out.contains("taken by 1 of 1 relays"), "{out}");
    assert!(due(&kept, now).is_empty());
}

#[test]
fn reports_wait_while_the_whole_machine_goes_through_their_exit() {
    let state = scratch("machine");
    let (key, npub) = exit();
    bought(&state, 350, DAY);
    assert_eq!(run(&state, &format!("report {npub} unreachable")).0, DONE);
    let kept = Kept::at(state.to_str(), &|_| None);
    kept.change_reports(&npub, now(), |reports| reports[0]["due"] = json!(now() - 1)).unwrap();
    // The daemon's status, as it writes it where its config names the
    // exit by its address: no npub in it.
    let status = state.join("status");
    let address = identity::key_address(&key);
    let write = |mode: &str| {
        std::fs::write(&status, format!("pid=1\nexit={address}\nexit_npub=\nmode={mode}\nupdated=1\n")).unwrap();
    };
    let config = state.join("client.conf");
    std::fs::write(&config, format!("EXIT={address}\nMODE=apps\nSTATUS=\"{}\"\n", status.display())).unwrap();
    let config = config.to_str().unwrap();
    write("machine");
    assert_eq!(machine_exit(config), Some(address));
    let (ended, out, err) = run_in(&state, config, "report --send", "");
    assert!(ended == WAITING && out.is_empty() && err.contains("the whole machine goes through that exit"), "{err}");
    // Programs alone go through it: it goes, to relays not reached here.
    write("apps");
    assert_eq!(machine_exit(config), None);
    let (ended, _, err) = run_in(&state, config, "report --send --no-wait", "");
    assert!(
        ended == WAITING && err.contains("no name is looked up in a test") && err.contains("no relay took it"),
        "{err}"
    );
    // No daemon, no status: it goes.
    std::fs::remove_file(&status).unwrap();
    assert_eq!(machine_exit(config), None);
}

#[test]
fn what_can_no_longer_go_out_is_given_up() {
    let state = scratch("given-up");
    let npub = exit().1;
    bought(&state, 350, DAY);
    assert_eq!(run(&state, &format!("report {npub} unreachable")).0, DONE);
    let kept = Kept::at(state.to_str(), &|_| None);
    let now = now();
    let entry = entry_of(&state);
    assert_eq!(given_up(&entry, now), None);
    // Dated no later than one that went out while it was made.
    let mut made_meanwhile = entry.clone();
    made_meanwhile["sent_dated"] = made_meanwhile["reported"]["created_at"].clone();
    assert!(given_up(&made_meanwhile, now).unwrap().contains("made while the one before went out"));
    // Expired: relays drop it. Said once, and no relay is asked.
    kept.change_reports(&npub, now, |reports| {
        reports[0]["reported"]["created_at"] = json!(now - LIFETIME);
        reports[0]["due"] = json!(now - 1);
    })
    .unwrap();
    let (ended, _, err) = run(&state, "report --send --no-wait");
    assert!(ended == DONE && err.contains("is not sent: it expired before a relay took it"), "{err}");
    assert!(!err.contains("no name is looked up"), "{err}");
    assert_eq!(entry_of(&state)["due"], Value::Null);
    assert_eq!(run(&state, "report --send --no-wait"), (DONE, String::new(), String::new()));
}

#[test]
fn a_report_replaced_while_it_goes_out_is_dated_after_it() {
    let state = scratch("in-flight");
    let npub = exit().1;
    bought(&state, 350, DAY);
    assert_eq!(run(&state, &format!("report {npub} unreachable")).0, DONE);
    let kept = Kept::at(state.to_str(), &|_| None);
    let now = now();
    kept.change_reports(&npub, now, |reports| reports[0]["due"] = json!(now - 1)).unwrap();
    let sending: Vec<(String, Value)> = vec![(npub.clone(), entry_of(&state))];
    let first = sending[0].1["reported"].clone();
    // Replaced on its day before it went out: a second after it.
    assert_eq!(run(&state, &format!("report {npub} broken")).0, DONE);
    let second = entry_of(&state)["reported"].clone();
    assert_eq!(second["created_at"].as_u64(), first["created_at"].as_u64().map(|at| at + 1));
    // The first goes out meanwhile: kept as dated, and the second waits.
    let (at, served) = relay_taking(false, 1);
    let relay = find::relay(&format!("ws://{npub}.fips")).unwrap();
    let (left, _, _) = sending_to(&kept, &sending, &relay, at, now);
    assert_eq!(served.join().unwrap()[0].last(), Some(&first));
    let entry = entry_of(&state);
    assert!(left == Ok(0) && report_waits(&entry) && entry["sent_id"].is_null(), "{entry}");
    assert_eq!(entry["sent_dated"], first["created_at"]);
    assert_eq!(given_up(&entry, now), None);
}

#[test]
fn each_report_goes_out_on_connections_of_its_own() {
    let state = scratch("apart");
    let npub = exit().1;
    bought(&state, 350, 2 * DAY);
    let kept = Kept::at(state.to_str(), &|_| None);
    let mut other = bought(&state, 120, DAY);
    other["order"] = json!("o1111111111111111111111111111111");
    kept.change_reports(&npub, now(), |reports| reports[1]["order"] = other["order"].clone()).unwrap();
    assert_eq!(run(&state, &format!("report {npub} unreachable --order {ORDER}")).0, DONE);
    assert_eq!(run(&state, &format!("report {npub} broken --order o1111111111111111111111111111111")).0, DONE);
    let now = now();
    kept.change_reports(&npub, now, |reports| reports.iter_mut().for_each(|kept| kept["due"] = json!(now - 1)))
        .unwrap();
    let sending: Vec<(String, Value)> = due(&kept, now)
        .into_iter()
        .flat_map(|(npub, entries)| entries.into_iter().map(move |e| (npub.clone(), e)))
        .collect();
    let (at, served) = relay_taking(false, 2);
    let relay = find::relay(&format!("ws://{npub}.fips")).unwrap();
    let (left, _, _) = sending_to(&kept, &sending, &relay, at, now);
    let each = served.join().unwrap();
    assert_eq!(left, Ok(0));
    // One report key on each: its certificate, then its report.
    for (connection, (_, entry)) in each.iter().zip(&sending) {
        assert_eq!(connection, &vec![certificate_event(7, 700), entry["reported"].clone()]);
    }
}

#[test]
fn the_newest_100_purchases_are_kept_and_those_with_a_report_to_go() {
    let state = scratch("cap");
    let npub = exit().1;
    let kept = Kept::at(state.to_str(), &|_| None);
    let now = now();
    kept.change_reports(&npub, now, |reports| {
        for n in 0..101u64 {
            let mut entry = json!({ "at": now - 101 + n, "order": format!("o{n}") });
            if n == 0 {
                entry["due"] = json!(now + 3600);
                entry["reported"] = json!({ "created_at": now });
            }
            reports.push(entry);
        }
    })
    .unwrap();
    let orders: Vec<Value> = kept.reports(&npub).iter().map(|kept| kept["order"].clone()).collect();
    assert_eq!((orders.len(), &orders[0], &orders[1]), (100, &json!("o0"), &json!("o2")));
}

#[test]
fn find_suggests_reporting_a_package_not_served() {
    let state = scratch("suggest");
    let npub = exit().1;
    bought(&state, 350, 3 * DAY);
    let kept = Kept::at(state.to_str(), &|_| None);
    let at = now() - DAY;
    let unserved = vec![("p1111111111111111".to_string(), at), (PACKAGE.to_string(), at)];
    let now = now();
    assert_eq!(
        not_served(&kept, &npub, &unserved, now),
        Some(format!("fips-exit-pay report {npub} not-served --order {ORDER} --day {}", day_said(at)))
    );
    // What report would refuse is not suggested: a day before the purchase,
    // or too long ago.
    let before = vec![(PACKAGE.to_string(), now - 4 * DAY)];
    assert_eq!(not_served(&kept, &npub, &before, now), None);
    assert_eq!(not_served(&kept, &npub, &unserved, now + 88 * DAY), None);
    // Reported already: nothing more to suggest.
    assert_eq!(run(&state, &format!("report {npub} not-served --day {}", day_said(at))).0, DONE);
    assert_eq!(not_served(&kept, &npub, &unserved, now), None);
}

#[test]
fn days_tokens_and_addresses_are_read_as_they_are_written() {
    assert_eq!(day_named("2026-12-10"), Some(1_796_860_800));
    assert_eq!(day_said(1_796_860_800 + 3600), "2026-12-10");
    assert_eq!(day_named("2024-02-29"), Some(1_709_164_800));
    for odd in ["2026-2-10", "2026-02-30", "2025-02-29", "+026-12-10", "2026-12-10T00:00", "12/10/2026", ""] {
        assert_eq!(day_named(odd), None, "{odd}");
    }
    assert_eq!(
        [0, 1, 9, 10, 350, 5000, 9999, 1_000_000].map(power_of_ten_under),
        [1, 1, 1, 10, 100, 1000, 1000, 1_000_000]
    );
    let listed =
        "fd3f662275b53a056c7fb91fe4e5b98f 0c 40 00 80 fips0\n00000000000000000000000000000001 01 80 10 80 lo\nodd\n";
    assert_eq!(
        own_addresses(listed),
        vec!["fd3f:6622:75b5:3a05:6c7f:b91f:e4e5:b98f".parse::<Ipv6Addr>().unwrap(), Ipv6Addr::LOCALHOST]
    );
}

#[test]
fn a_report_still_to_go_keeps_its_purchase_past_its_90_days() {
    let state = scratch("kept");
    let npub = exit().1;
    bought(&state, 350, 89 * DAY);
    assert_eq!(run(&state, &format!("report {npub} unreachable")).0, DONE);
    let kept = Kept::at(state.to_str(), &|_| None);
    let later = now() + 3 * DAY;
    kept.change_reports(&npub, later, |_| ()).unwrap();
    assert_eq!(kept.reports(&npub).len(), 1, "kept while its report is due");
    kept.change_reports(&npub, later, |reports| reports[0]["due"] = Value::Null).unwrap();
    assert!(kept.reports(&npub).is_empty(), "dropped once it went");
}

/// An `Around` that writes to `out` and `err`, for a function of this
/// module called alone.
fn around<'a>(out: &'a mut Vec<u8>, err: &'a mut Vec<u8>) -> Around<'a> {
    Around {
        out,
        err,
        input: Box::leak(Box::new(std::io::empty())),
        env: &|_| None,
        resolve: &|_, _| Err(std::io::Error::other("none")),
        tty: false,
        pace: None,
        client_config: "/nonexistent/client.conf",
        lan: &|_| Ok(Vec::new()),
        certificates: None,
        headers: None,
    }
}

/// The name of the key whose secret is 32 bytes of `secret` to the report
/// kept in `state`, made, signed and given back as `--publish-name` takes
/// it: how that ended, and what it said.
fn named(state: &std::path::Path, secret: u8) -> (u8, String, String) {
    let npub = exit().1;
    let (ended, out, err) = run(state, &format!("report {npub} --name {}", find::npub_of(&key_of(secret))));
    if ended != DONE {
        return (ended, out, err);
    }
    let unsigned: Value = serde_json::from_str(out.trim()).unwrap();
    let signed = signed_by(secret, unsigned["created_at"].as_u64().unwrap(), &unsigned["tags"]);
    run_in(state, "/nonexistent/client.conf", &format!("report {npub} --publish-name -"), &signed.to_string())
}

#[test]
fn only_what_was_given_up_is_kept_so() {
    let state = scratch("given-up-only");
    let npub = exit().1;
    bought(&state, 350, DAY);
    assert_eq!(run(&state, &format!("report {npub} unreachable")).0, DONE);
    let kept = Kept::at(state.to_str(), &|_| None);
    let now = now();
    // Given up as made while the one before went out; replaced before that
    // was kept: the replacement keeps its time, and goes.
    kept.change_reports(&npub, now, |reports| {
        reports[0]["sent_dated"] = reports[0]["reported"]["created_at"].clone();
        reports[0]["due"] = json!(now - 1);
    })
    .unwrap();
    let stale = entry_of(&state);
    assert_eq!(run(&state, &format!("report {npub} broken")).0, DONE);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let going = given_up_in(&kept, &npub, vec![stale], now, &mut around(&mut out, &mut err));
    assert!(going.is_empty() && String::from_utf8(err).unwrap().contains("is not sent: it was made while"));
    let entry = entry_of(&state);
    assert!(report_waits(&entry) && entry["due"].is_u64() && entry["given_up"].is_null(), "{entry}");
    assert_eq!(problem_of(&entry["reported"]), "broken");
}

#[test]
fn a_name_to_a_report_given_up_goes_by_itself_where_one_went_before() {
    let state = scratch("name-given-up");
    let npub = exit().1;
    bought(&state, 350, DAY);
    assert_eq!(run(&state, &format!("report {npub} unreachable")).0, DONE);
    let kept = Kept::at(state.to_str(), &|_| None);
    let now = now();
    // One went before; this one is given up, as made while it went.
    kept.change_reports(&npub, now, |reports| {
        reports[0]["sent_id"] = json!("0".repeat(64));
        reports[0]["sent"] = json!(now - 60);
        reports[0]["sent_dated"] = reports[0]["reported"]["created_at"].clone();
        reports[0]["due"] = json!(now - 1);
    })
    .unwrap();
    let (ended, _, err) = run(&state, "report --send --no-wait");
    assert!(ended == DONE && err.contains("is not sent: it was made while the one before went out"), "{err}");
    let entry = entry_of(&state);
    assert!(!report_waits(&entry) && entry["due"].is_null() && given_up_said(&entry), "{entry}");
    let (_, out, _) = run(&state, &format!("report {npub}"));
    assert!(out.contains("not sent: it expired, or the one before went out while it was made"), "{out}");
    let (_, out, _) = run(&state, &format!("report {npub} --json"));
    let line: Value = serde_json::from_str(out.lines().next().unwrap()).unwrap();
    assert_eq!((&line["reported"]["given_up"], &line["reported"]["sent"]), (&json!(true), &json!(false)));

    // Named: it goes by itself, and is not given up.
    let (ended, out, err) = named(&state, 9);
    assert!(ended == DONE && !out.contains("with the report"), "{out}{err}");
    kept.change_reports(&npub, now, |reports| reports[0]["due"] = json!(now - 1)).unwrap();
    let due = due(&kept, now);
    assert_eq!(due.len(), 1);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let going = given_up_in(&kept, &npub, due[0].1.clone(), now, &mut around(&mut out, &mut err));
    assert_eq!(going.len(), 1, "{}", String::from_utf8(err).unwrap());
    let sending = vec![(npub.clone(), going[0].clone())];
    let (at, served) = relay_taking(false, 1);
    let relay = find::relay(&format!("ws://{npub}.fips")).unwrap();
    let (left, _, _) = sending_to(&kept, &sending, &relay, at, now);
    let events = served.join().unwrap().remove(0);
    assert_eq!((left, events.len()), (Ok(0), 1));
    assert_eq!(events[0]["pubkey"], json!(find::hex(&key_of(9))));
    let entry = entry_of(&state);
    assert!(!name_waits(&entry) && entry["due"].is_null(), "{entry}");
}

#[test]
fn no_name_goes_where_no_report_of_it_does() {
    let state = scratch("name-nothing-went");
    let npub = exit().1;
    bought(&state, 350, DAY);
    assert_eq!(run(&state, &format!("report {npub} unreachable")).0, DONE);
    let (ended, out, err) = named(&state, 9);
    assert!(ended == DONE && out.contains("with the report"), "{out}{err}");
    let kept = Kept::at(state.to_str(), &|_| None);
    let now = now();
    // The report given up, and nothing went before it: its name with it.
    kept.change_reports(&npub, now, |reports| {
        reports[0]["sent_dated"] = reports[0]["reported"]["created_at"].clone();
        reports[0]["due"] = json!(now - 1);
    })
    .unwrap();
    let mut entry = entry_of(&state);
    entry["given_up"] = entry["reported"]["id"].clone();
    entry["sent_dated"] = Value::Null;
    assert!(name_given_up(&entry, now) && !nameable(&entry, now));
    let (ended, _, err) = run(&state, "report --send --no-wait");
    assert!(ended == DONE && err.contains("is not sent: it was made while"), "{err}");
    // The kept entry still has the date of what went: it was dated so here
    // to give it up. As made, with none of it gone, nothing can be named.
    kept.change_reports(&npub, now, |reports| reports[0]["sent_dated"] = Value::Null).unwrap();
    let (ended, out, err) = run(&state, &format!("report {npub} --name {}", find::npub_of(&key_of(10))));
    assert!(ended == crate::FAILED && out.is_empty() && err.contains("its report does not go out"), "{out}{err}");
    // A name kept to go with a report given up, with none gone: given up.
    kept.change_reports(&npub, now, |reports| reports[0]["due"] = json!(now - 1)).unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let going = given_up_in(&kept, &npub, vec![entry_of(&state)], now, &mut around(&mut out, &mut err));
    let err = String::from_utf8(err).unwrap();
    assert!(going.is_empty() && err.contains("the name to the report") && err.contains("is not sent"), "{err}");
    let entry = entry_of(&state);
    assert!(entry["named"].is_null() && entry["due"].is_null(), "{entry}");
}

#[test]
fn a_name_to_a_report_given_up_before_it_was_kept_so_goes_by_itself() {
    let state = scratch("name-given-up-before");
    let npub = exit().1;
    bought(&state, 350, DAY);
    assert_eq!(run(&state, &format!("report {npub} unreachable")).0, DONE);
    let kept = Kept::at(state.to_str(), &|_| None);
    let now = now();
    // Given up as 0.16.0 gave one up: its time taken, nothing marked; one
    // went before it.
    kept.change_reports(&npub, now, |reports| {
        reports[0]["sent_id"] = json!("0".repeat(64));
        reports[0]["sent_dated"] = reports[0]["reported"]["created_at"].clone();
        reports[0]["due"] = Value::Null;
    })
    .unwrap();
    let (_, out, _) = run(&state, &format!("report {npub}"));
    assert!(out.contains("; not sent") && !out.contains("sent 19"), "{out}");
    let (ended, out, err) = named(&state, 9);
    assert!(ended == DONE && out.contains("it goes to the relays") && !out.contains("with the report"), "{out}{err}");
    assert!(entry_of(&state)["due"].as_u64().is_some_and(|due| due > now));
}

#[test]
fn no_name_goes_with_a_report_the_next_send_gives_up() {
    let state = scratch("name-expiring");
    let npub = exit().1;
    bought(&state, 350, DAY);
    assert_eq!(run(&state, &format!("report {npub} unreachable")).0, DONE);
    let kept = Kept::at(state.to_str(), &|_| None);
    let now = now();
    // Still waiting, but expired, and none of it went: no name.
    kept.change_reports(&npub, now, |reports| reports[0]["reported"]["created_at"] = json!(now - LIFETIME)).unwrap();
    let (ended, out, err) = run(&state, &format!("report {npub} --name {}", find::npub_of(&key_of(9))));
    assert!(ended == crate::FAILED && out.is_empty() && err.contains("its report does not go out"), "{out}{err}");
    // Given up by 0.16.0 as made while one went, unmarked: by itself.
    kept.change_reports(&npub, now, |reports| {
        reports[0]["reported"]["created_at"] = json!(now - DAY);
        reports[0]["sent_dated"] = json!(now - DAY);
    })
    .unwrap();
    let entry = entry_of(&state);
    assert!(report_waits(&entry) && entry["due"].is_u64() && !goes(&entry, now) && nameable(&entry, now));
    let (ended, out, err) = named(&state, 9);
    assert!(ended == DONE && !out.contains("with the report"), "{out}{err}");
}

#[test]
fn a_name_is_judged_by_when_it_goes() {
    let state = scratch("name-when");
    let npub = exit().1;
    bought(&state, 350, DAY);
    assert_eq!(run(&state, &format!("report {npub} unreachable")).0, DONE);
    let kept = Kept::at(state.to_str(), &|_| None);
    let now = now();
    // Refused by relays until its time is past, and within two hours of
    // expiring: the timer would send it no sooner than that, nor a name.
    kept.change_reports(&npub, now, |reports| {
        reports[0]["reported"]["created_at"] = json!(now + SEND_LATE - 1 - LIFETIME);
        reports[0]["due"] = json!(now - DAY);
    })
    .unwrap();
    let entry = entry_of(&state);
    assert!(goes(&entry, now) && !with_report(&entry, now) && !nameable(&entry, now));
    let (ended, out, err) = run(&state, &format!("report {npub} --name {}", find::npub_of(&key_of(9))));
    assert!(ended == crate::FAILED && out.is_empty() && err.contains("not before it expires"), "{out}{err}");
    let mut sooner = entry.clone();
    sooner["reported"]["created_at"] = json!(now + SEND_LATE + 1 - LIFETIME);
    assert!(with_report(&sooner, now) && nameable(&sooner, now));
    // No time to go at, as 0.16.0 left one it gave up: none with it.
    sooner["due"] = Value::Null;
    assert!(goes(&sooner, now) && !with_report(&sooner, now) && !nameable(&sooner, now));

    // By itself, to one that went: relays keep that until it is sent.
    let mut alone = entry.clone();
    alone["given_up"] = alone["reported"]["id"].clone();
    let edge = now;
    alone["sent_dated"] = json!(edge + LATEST + SEND_LATE - LIFETIME);
    assert!(!nameable(&alone, edge) && nameable(&alone, edge - 1));
}

#[test]
fn a_name_goes_with_its_report_up_to_the_report_expiring() {
    let state = scratch("name-near-expiry");
    let npub = exit().1;
    bought(&state, 350, DAY);
    assert_eq!(run(&state, &format!("report {npub} unreachable")).0, DONE);
    let (ended, out, err) = named(&state, 9);
    assert!(ended == DONE && out.contains("with the report"), "{out}{err}");
    let kept = Kept::at(state.to_str(), &|_| None);
    let now = now();
    // Sent an hour before the report expires: both go, the name with it.
    kept.change_reports(&npub, now, |reports| {
        reports[0]["reported"]["created_at"] = json!(now + 3600 - LIFETIME);
        reports[0]["due"] = json!(now - 1);
    })
    .unwrap();
    let due = due(&kept, now);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let going = given_up_in(&kept, &npub, due[0].1.clone(), now, &mut around(&mut out, &mut err));
    assert_eq!(going.len(), 1, "{}", String::from_utf8(err).unwrap());
    assert!(going[0]["named"].is_object() && name_waits(&going[0]));
}
