use super::*;
use crate::tokens::{Certificate, from_base64};
use serde_json::Value;

const VECTORS: &str = include_str!("../vectors/reports.json");
const TOKEN_VECTORS: &str = include_str!("../vectors/tokens.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("vectors/reports.json is JSON")
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn bytes32(value: &Value) -> [u8; 32] {
    hex32(text(value)).expect("32 bytes in hex")
}

fn tags_of(value: &Value) -> Vec<Vec<String>> {
    let tag = |tag: &Value| tag.as_array().expect("a tag").iter().map(|word| text(word).to_string()).collect();
    value.as_array().expect("tags").iter().map(tag).collect()
}

fn report_of(value: &Value) -> Report {
    let token = |token: &Value| Token {
        key: bytes32(&token["key"]),
        nonce: bytes32(&token["nonce"]),
        signature: from_base64(text(&token["signature"])).expect("base64"),
    };
    Report {
        exit: bytes32(&value["exit"]),
        problem: Problem::from_word(text(&value["problem"])).expect("a word"),
        tokens: value["tokens"].as_array().unwrap().iter().map(token).collect(),
    }
}

/// tokens.json's five keys, as the certificate of the vectors' exit.
fn certificate() -> Certificate {
    let vectors: Value = serde_json::from_str(TOKEN_VECTORS).unwrap();
    let keys = vectors["keys"].as_array().unwrap().iter().map(|key| from_base64(text(&key["der"])).unwrap());
    Certificate { period: 700, keys: keys.collect() }
}

fn number_of(value: &Value) -> u64 {
    value.as_u64().expect("a number")
}

/// When the vectors' reports are read.
fn now() -> u64 {
    number_of(&vectors()["now"])
}

#[test]
fn a_report_is_written_as_the_vectors_say() {
    for case in vectors()["write"].as_array().unwrap() {
        let name = text(&case["case"]);
        let tags = report_of(&case["report"]).tags(number_of(&case["created_at"]));
        let want = (!case["tags"].is_null()).then(|| tags_of(&case["tags"]));
        assert_eq!(tags, want, "{name}");
    }
}

#[test]
fn a_report_is_read_as_the_vectors_say() {
    for case in vectors()["read"].as_array().unwrap() {
        let name = text(&case["case"]);
        let read = Report::read(&tags_of(&case["tags"]), number_of(&case["created_at"]), now());
        let want = (!case["report"].is_null()).then(|| report_of(&case["report"]));
        assert_eq!(read, want, "{name}");
    }
}

#[test]
fn what_a_report_carries_weighs_as_the_vectors_say() {
    let vectors = vectors();
    let certified = [certificate()];
    for case in vectors["weight"].as_array().unwrap() {
        let name = text(&case["case"]);
        let report = Report::read(&tags_of(&case["tags"]), 1797033600, now()).expect(name);
        let certificates: &[Certificate] = if case["certified"].as_bool().unwrap() { &certified } else { &[] };
        assert_eq!(report.weight(&bytes32(&case["author"]), certificates), number_of(&case["weight"]), "{name}");
    }
}

#[test]
fn a_name_is_written_and_read_as_the_vectors_say() {
    let names = &vectors()["names"];
    let name_of = |value: &Value| Name {
        report: bytes32(&value["report"]),
        exit: bytes32(&value["exit"]),
        proof: hex64(text(&value["proof"])).unwrap(),
    };
    for case in names["write"].as_array().unwrap() {
        assert_eq!(name_of(&case["name"]).tags(), tags_of(&case["tags"]), "{}", text(&case["case"]));
    }
    for case in names["read"].as_array().unwrap() {
        let want = (!case["name"].is_null()).then(|| name_of(&case["name"]));
        assert_eq!(Name::read(&tags_of(&case["tags"])), want, "{}", text(&case["case"]));
    }
    // What the proof signs, as hashlib computes it: the reporter's key and
    // the exit's.
    let digest = Name::digest(&bytes32(&names["reporter"]), &bytes32(&names["exit"]));
    assert_eq!(tokens::hex(&digest), text(&names["digest"]));
}

#[test]
fn a_report_is_one_of_each_report_key_and_exit_and_goes_after_90_days() {
    let exit = [0x5a; 32];
    assert_eq!(Report::d_tag(&exit), format!("fips-exit-report:{}", "5a".repeat(32)));
    assert_eq!(expiration(1797033600), Some(1797033600 + 90 * 86_400));
    assert_eq!(expiration(u64::MAX), None);
    let report = Report { exit, problem: Problem::Broken, tokens: report_of(&vectors()["write"][0]["report"]).tokens };
    assert_eq!(report.tags(u64::MAX), None, "no date it cannot expire from");
    assert_eq!(day_of(1797033600 + 86_399), 1797033600);
    assert_eq!(day_of(1797033600 + 86_400), 1797033600 + 86_400);
    for problem in Problem::ALL {
        assert_eq!(Problem::from_word(problem.word()), Some(problem));
    }
    assert_eq!(Problem::from_word("Broken"), None);
}

#[test]
fn a_token_shown_twice_in_one_report_is_counted_once() {
    // A report shows a token once; one read from tags never holds it twice,
    // but one made in memory is weighed with each token once all the same.
    let vectors = vectors();
    let mut report = Report::read(&tags_of(&vectors["weight"][0]["tags"]), 1797033600, now()).unwrap();
    report.tokens.push(report.tokens[0].clone());
    assert_eq!(report.weight(&bytes32(&vectors["author"]), &[certificate()]), 100);
    assert_eq!(report.tags(1797033600), None, "and it is not written");
}

#[test]
fn a_names_proof_checks_as_the_vectors_say() {
    let names = &vectors()["names"];
    let secp = secp256k1::Secp256k1::verification_only();
    for case in names["proofs"].as_array().unwrap() {
        let name = text(&case["case"]);
        let report = secp256k1::XOnlyPublicKey::from_slice(&bytes32(&case["report"])).expect(name);
        let proof = secp256k1::schnorr::Signature::from_slice(&hex64(text(&case["proof"])).unwrap()).expect(name);
        let digest = Name::digest(&bytes32(&case["reporter"]), &bytes32(&case["exit"]));
        let checks = secp.verify_schnorr(&proof, &secp256k1::Message::from_digest(digest), &report).is_ok();
        assert_eq!(checks, case["valid"].as_bool().unwrap(), "{name}");
    }
    // The secret the vectors name is the report key's.
    let secp = secp256k1::Secp256k1::new();
    let secret: [u8; 32] = hex32(text(&names["secret"])).unwrap();
    let keypair = secp256k1::Keypair::from_seckey_slice(&secp, &secret).unwrap();
    assert_eq!(tokens::hex(&keypair.x_only_public_key().0.serialize()), text(&names["report"]));
}

#[test]
fn reports_come_to_what_the_vectors_say() {
    let vectors = vectors();
    let summary = &vectors["summary"];
    let certificates: Vec<Certificate> = summary["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Certificate {
            period: number_of(&c["period"]),
            keys: c["keys"].as_array().unwrap().iter().map(|key| from_base64(text(key)).unwrap()).collect(),
        })
        .collect();
    let exit = bytes32(&vectors["exit"]);
    let cases = summary["cases"].as_array().unwrap();
    assert!(cases.len() >= 8);
    for case in cases {
        let name = text(&case["case"]);
        let reports: Vec<Read> = case["reports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| Read {
                author: bytes32(&r["author"]),
                created_at: number_of(&r["created_at"]),
                id: bytes32(&r["id"]),
                report: Report::read(&tags_of(&r["tags"]), number_of(&r["created_at"]), now()).expect(name),
            })
            .collect();
        let got = Summary::of(&exit, &reports, &certificates, now());
        let want = &case["summary"];
        assert_eq!(got.count, number_of(&want["count"]) as usize, "{name}");
        assert_eq!(got.sat, number_of(&want["sat"]), "{name}");
        let by: Vec<(String, usize)> = got.by_problem.iter().map(|(p, n)| (p.word().to_string(), *n)).collect();
        let want_by: Vec<(String, usize)> = want["by_problem"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pair| (text(&pair[0]).to_string(), number_of(&pair[1]) as usize))
            .collect();
        assert_eq!(by, want_by, "{name}");
        let authors: Vec<[u8; 32]> = want["authors"].as_array().unwrap().iter().map(bytes32).collect();
        assert_eq!(got.authors, authors, "{name}");
    }
}

#[test]
fn a_flood_of_forged_reports_costs_a_check_each() {
    // 200 report keys, each with tokens that name the certificate's keys
    // and carry no signature of theirs: none counts, and fifty tokens a
    // report cost about what one does, a check each, not fifty.
    let vectors = vectors();
    let certificate = &vectors["summary"]["certificates"][0];
    let certificates = vec![Certificate {
        period: number_of(&certificate["period"]),
        keys: certificate["keys"].as_array().unwrap().iter().map(|key| from_base64(text(key)).unwrap()).collect(),
    }];
    let exit = bytes32(&vectors["exit"]);
    let key = tokens::key_id(&certificates[0].keys[2]);
    let flood = |each: u8| -> Vec<Read> {
        (0..200u8)
            .map(|n| Read {
                author: [n; 32],
                created_at: now() - DAY,
                id: [n; 32],
                report: Report {
                    exit,
                    problem: Problem::NotServed,
                    tokens: (0..each).map(|t| Token { key, nonce: [t; 32], signature: vec![t; SIZE] }).collect(),
                },
            })
            .collect()
    };
    let timed = |reports: &[Read]| {
        let started = std::time::Instant::now();
        assert_eq!(Summary::of(&exit, reports, &certificates, now()), Summary::default());
        started.elapsed()
    };
    let (one, fifty) = (flood(1), flood(50));
    let (one, fifty) = (timed(&one), timed(&fifty));
    assert!(fifty < one * 5, "fifty tokens a report took {fifty:?}, one {one:?}");
}
