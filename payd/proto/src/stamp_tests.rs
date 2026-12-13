use super::*;
use serde_json::Value;

const VECTORS: &str = include_str!("../vectors/stamps.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("vectors/stamps.json is JSON")
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = text(value);
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex")).collect()
}

fn bytes32(value: &Value) -> [u8; 32] {
    unhex(value).try_into().expect("32 bytes")
}

fn header_of(value: &Value) -> [u8; 80] {
    unhex(value).try_into().expect("80 bytes")
}

fn tags_of(value: &Value) -> Vec<Vec<String>> {
    let tag = |tag: &Value| tag.as_array().expect("a tag").iter().map(|word| text(word).to_string()).collect();
    value.as_array().expect("tags").iter().map(tag).collect()
}

fn attested_of(value: &Value) -> Attested {
    Attested {
        digest: bytes32(&value["digest"]),
        message: unhex(&value["message"]),
        height: u32::try_from(value["height"].as_u64().expect("a height")).expect("a height"),
    }
}

#[test]
fn an_ots_file_is_read_as_the_vectors_say() {
    let vectors = vectors();
    let cases = vectors["read"].as_array().unwrap();
    assert!(cases.len() >= 25);
    for case in cases {
        let name = text(&case["case"]);
        let data = tokens::from_base64(text(&case["ots"])).expect("base64");
        let want = (!case["attested"].is_null()).then(|| attested_of(&case["attested"]));
        assert_eq!(read(&data), want, "{name}");
    }
}

#[test]
fn a_proof_is_read_as_the_vectors_say() {
    let vectors = vectors();
    for case in vectors["proof"].as_array().unwrap() {
        let name = text(&case["case"]);
        let read = Proof::read(&tags_of(&case["tags"]), text(&case["content"]));
        let want = (!case["certificate"].is_null()).then(|| bytes32(&case["certificate"]));
        assert_eq!(read.as_ref().map(|proof| proof.certificate), want, "{name}");
        if let Some(proof) = read {
            // As fips-exit advert writes them: `e` naming this case's
            // certificate, then `k`.
            let certificate = text(&case["certificate"]).to_string();
            let written = vec![vec!["e".to_string(), certificate], vec!["k".to_string(), "30078".to_string()]];
            assert_eq!(Proof::tags(&proof.certificate), written, "{name}");
        }
    }
}

#[test]
fn a_header_is_checked_as_the_vectors_say() {
    let vectors = vectors();
    for case in vectors["headers"].as_array().unwrap() {
        let name = text(&case["case"]);
        let header = header_of(&case["header"]);
        assert_eq!(block_hash(&header), bytes32(&case["hash"]), "{name}");
        assert_eq!(block_time(&header), case["time"].as_u64().unwrap(), "{name}");
        assert_eq!(proof_of_work(&header, &bytes32(&case["most_target"])), case["work"].as_bool().unwrap(), "{name}");
    }
    let at_most =
        vectors["headers"].as_array().unwrap().iter().find(|case| text(&case["most_target"]) != "ff".repeat(32));
    assert_eq!(bytes32(&at_most.unwrap()["most_target"]), MOST_TARGET);
}

#[test]
fn the_age_is_what_the_vectors_say() {
    let vectors = vectors();
    let cases = vectors["age"].as_array().unwrap();
    assert!(cases.len() >= 12);
    for case in cases {
        let name = text(&case["case"]);
        let certificates: Vec<([u8; 32], Certificate)> = case["certificates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| (bytes32(&c["id"]), Certificate { period: c["period"].as_u64().unwrap(), keys: Vec::new() }))
            .collect();
        let proofs: Vec<Proof> = case["proofs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| Proof {
                certificate: bytes32(&p["certificate"]),
                attested: Attested {
                    digest: bytes32(&p["certificate"]),
                    message: unhex(&p["message"]),
                    height: u32::try_from(p["height"].as_u64().unwrap()).unwrap(),
                },
            })
            .collect();
        let headers = case["headers"].as_object().unwrap();
        let header = |height: u32| headers.get(&height.to_string()).map(header_of);
        let want = (!case["age"].is_null()).then(|| Age {
            since: case["age"]["since"].as_u64().unwrap(),
            first: case["age"]["first"].as_u64().unwrap(),
            certified: case["age"]["certified"].as_u64().unwrap(),
            periods: case["age"]["periods"].as_u64().unwrap(),
        });
        assert_eq!(age(&certificates, &proofs, &header, case["now"].as_u64().unwrap()), want, "{name}");
    }
}
