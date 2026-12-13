use super::*;
use crate::find::tests::{signed, signed_saying};
use fips_exit_proto::tokens::blind_rsa_signatures::DefaultRng;
use fips_exit_proto::tokens::{KEY_BITS, KeyPair};
use std::sync::OnceLock;

/// Five token keys, made once for all the tests.
pub(crate) fn pairs() -> &'static [KeyPair] {
    static PAIRS: OnceLock<Vec<KeyPair>> = OnceLock::new();
    PAIRS.get_or_init(|| (0..5).map(|_| KeyPair::generate(&mut DefaultRng, KEY_BITS).unwrap()).collect())
}

pub(crate) fn certificate(period: u64) -> Certificate {
    Certificate { period, keys: pairs().iter().map(|pair| tokens::key_der(&pair.pk)).collect() }
}

/// The certificate of `period`, signed by the key whose secret is 32 bytes
/// of `secret`.
pub(crate) fn certificate_event(secret: u8, period: u64) -> Value {
    let certificate = certificate(period);
    signed(secret, certificate.created_at(), &json!(certificate.tags().unwrap()))
}

/// The key whose secret is 32 bytes of `secret`.
pub(crate) fn key_of(secret: u8) -> [u8; 32] {
    let secp = secp256k1::Secp256k1::new();
    secp256k1::Keypair::from_seckey_slice(&secp, &[secret; 32]).unwrap().x_only_public_key().0.serialize()
}

/// What the exit signs for what `entry` asked: each blinded message, with
/// the key its id names.
pub(crate) fn signatures_for(entry: &Value) -> Value {
    let ids: Vec<String> =
        pairs().iter().map(|pair| tokens::hex(&tokens::key_id(&tokens::key_der(&pair.pk)))).collect();
    let asked = entry["asked"].as_array().expect("it waits");
    asked
        .iter()
        .map(|asked| {
            let at = ids.iter().position(|id| asked["key"] == id.as_str()).expect("a key of the certificate");
            let blinded = tokens::from_base64(asked["blinded"].as_str().unwrap()).unwrap();
            json!(tokens::base64(&tokens::sign(&pairs()[at].sk, &blinded).unwrap()))
        })
        .collect()
}

const DAY: u64 = 86_400;

#[test]
fn the_key_set_the_terms_name_is_read_and_is_of_this_period_or_beside_it() {
    let keys = "ab".repeat(32);
    assert_eq!(named(&json!({ "tokens": { "period": 693, "keys": keys } })), Some((693, keys.clone())));
    for terms in [
        json!({}),
        json!({ "tokens": null }),
        json!({ "tokens": { "period": 693, "keys": "none" } }),
        json!({ "tokens": { "period": 693, "keys": "AB".repeat(32) } }),
        json!({ "tokens": { "period": 693, "keys": "ab".repeat(31) } }),
        json!({ "tokens": { "keys": keys } }),
        json!({ "tokens": { "period": "693", "keys": keys } }),
    ] {
        assert_eq!(named(&terms), None, "{terms}");
    }
    let begins = tokens::begins(700);
    let mid = begins + 10 * DAY;
    assert!(current(700, mid) && !current(699, mid) && !current(701, mid));
    // Within a day of the boundary, the period beside it too.
    let before = begins - 3600;
    assert!(current(700, before) && current(699, before) && !current(701, before) && !current(698, before));
    let after = begins + 3600;
    assert!(current(700, after) && current(699, after) && !current(698, after) && !current(701, after));
    assert!(!current(699, begins + DAY) && !current(700, begins - DAY - 1));
    // A period no exit can mean, at any time: none, and no overflow.
    assert!(!current(u64::MAX, mid) && !current(u64::MAX, 0) && !current(u64::MAX, u64::MAX));
}

#[test]
fn the_certificate_is_the_exits_of_the_period_and_of_the_keys_named() {
    let exit = key_of(7);
    let event = certificate_event(7, 700);
    let keys = certificate(700).key_set();
    match among(std::slice::from_ref(&event), &exit, 700, Some(&keys)) {
        Certified::Same(found) => assert_eq!((found.certificate, found.event), (certificate(700), event.clone())),
        other => panic!("{other:?}"),
    }
    // Another's, of another period, saying something, or not as signed:
    // not the exit's certificate of the period.
    let mut changed = event.clone();
    changed["created_at"] = json!(event["created_at"].as_u64().unwrap() + 1);
    let saying = signed_saying(7, certificate(700).created_at(), &event["tags"], "hello");
    for (case, events) in [
        ("another's", vec![certificate_event(8, 700)]),
        ("another period's", vec![certificate_event(7, 701)]),
        ("one that says something", vec![saying]),
        ("one not as signed", vec![changed]),
        ("none", vec![]),
    ] {
        assert_eq!(among(&events, &exit, 700, Some(&keys)), Certified::Nothing, "{case}");
    }
    // Other keys than the terms name, or keys where they name none.
    assert_eq!(among(std::slice::from_ref(&event), &exit, 700, Some(&"ab".repeat(32))), Certified::Other);
    assert_eq!(among(std::slice::from_ref(&event), &exit, 700, None), Certified::Other);
    // An exit that sells nothing certifies no keys: none named is the same.
    let empty = Certificate { period: 700, keys: Vec::new() };
    let empty = signed(7, empty.created_at(), &json!(empty.tags().unwrap()));
    assert_eq!(among(std::slice::from_ref(&empty), &exit, 700, None), Certified::Nothing);
    assert_eq!(
        among(&[empty, event.clone()], &exit, 700, Some(&keys)),
        Certified::Same(Found { certificate: certificate(700), event })
    );
}

fn found() -> Found {
    Found { certificate: certificate(700), event: certificate_event(7, 700) }
}

#[test]
fn a_purchase_asks_for_its_price_in_tokens_and_has_them_once_they_are_signed() {
    let exit = key_of(7);
    let (mut entry, sent) = asking(1500, &exit, &found(), 1_800_000_000).unwrap();
    // 1000 and five of 100: the fewest tokens.
    assert_eq!(sent["keys"], certificate(700).key_set());
    assert_eq!(sent["blinded"].as_array().unwrap().len(), 6);
    assert_eq!(asked_again(&entry), Some(sent.clone()));
    assert_eq!(
        (entry["at"].as_u64(), entry["sat"].as_u64(), &entry["sent"]),
        (Some(1_800_000_000), Some(1500), &Value::Null)
    );
    // The report key is the secret's.
    let secret: [u8; 32] = unhex(entry["key"].as_str().unwrap()).unwrap();
    let secp = secp256k1::Secp256k1::new();
    let report = secp256k1::Keypair::from_seckey_slice(&secp, &secret).unwrap().x_only_public_key().0.serialize();
    assert_eq!(entry["report"], tokens::hex(&report));
    // Each purchase its own report key and nonces.
    let (other, _) = asking(1500, &exit, &found(), 1_800_000_000).unwrap();
    assert_ne!(other["report"], entry["report"]);
    assert_ne!(other["asked"][0]["nonce"], entry["asked"][0]["nonce"]);
    // Not signed yet: nothing changes.
    let before = entry.clone();
    assert_eq!(given(&mut entry, Some(&Value::Null), &exit), Given::NotYet);
    assert_eq!(entry, before);
    let signatures = signatures_for(&entry);
    assert_eq!(given(&mut entry, Some(&signatures), &exit), Given::Tokens(6, 1500));
    assert!(!waits(&entry) && entry["asked"] == json!([]));
    let tokens_given = entry["tokens"].as_array().unwrap();
    for (token, asked) in tokens_given.iter().zip(before["asked"].as_array().unwrap()) {
        assert_eq!((&token["key"], &token["nonce"]), (&asked["key"], &asked["nonce"]));
        let at =
            certificate(700).keys.iter().position(|der| tokens::hex(&tokens::key_id(der)) == token["key"]).unwrap();
        let nonce: [u8; 32] = unhex(token["nonce"].as_str().unwrap()).unwrap();
        let signature = tokens::from_base64(token["signature"].as_str().unwrap()).unwrap();
        let key = tokens::read_key(&certificate(700).keys[at]).unwrap();
        assert!(tokens::verify(&key, &signature, &tokens::message(&exit, &report, &nonce)));
    }
    // Once had, they are not asked for again, nor checked again.
    assert_eq!(asked_again(&entry), None);
    assert_eq!(given(&mut entry, Some(&signatures), &exit), Given::Settled);
    // A price given no tokens asks for none.
    assert_eq!(asking(0, &exit, &found(), 1_800_000_000), None);
}

#[test]
fn tokens_that_do_not_check_or_are_not_given_count_as_none() {
    let exit = key_of(7);
    let fresh = || asking(1500, &exit, &found(), 1_800_000_000).unwrap().0;
    let entry = fresh();
    let right = signatures_for(&entry);
    let mut fewer = right.clone();
    fewer.as_array_mut().unwrap().pop();
    let mut one_null = right.clone();
    one_null[2] = Value::Null;
    let others = signatures_for(&fresh());
    for (case, signatures, why) in [
        ("one fewer", Some(&fewer), "the exit's tokens did not check"),
        ("one that cannot be signed", Some(&one_null), "the exit's tokens did not check"),
        ("another purchase's", Some(&others), "the exit's tokens did not check"),
        ("for another exit", Some(&right), "the exit's tokens did not check"),
        ("none", None, "the exit gave no tokens"),
    ] {
        let mut entry = entry.clone();
        let exit = if case == "for another exit" { key_of(8) } else { exit };
        assert_eq!(given(&mut entry, signatures, &exit), Given::Unchecked, "{case}");
        assert_eq!((&entry["tokens"], &entry["asked"], &entry["why"]), (&json!([]), &json!([]), &json!(why)), "{case}");
    }
    // Tokens that do not check are the exit's doing.
    let mut unchecked = entry.clone();
    assert_eq!(given(&mut unchecked, None, &exit), Given::Unchecked);
    assert_eq!(unchecked["by_exit"], true);
    // Counted once paid, in the last 90 days, and by the exit's doing:
    // those that still wait count as neither, and so do those without
    // where that may be this node's doing.
    let now = 1_800_000_000;
    let mut had = entry.clone();
    assert_eq!(given(&mut had, Some(&right), &exit), Given::Tokens(6, 1500));
    let mut none = without(1500, now, "the exit gives no tokens", true);
    let mut ours = without(1500, now, "no relay has the exit's certificate of its token keys", false);
    let mut old = without(1500, now - crate::kept::REPORTS_KEPT - 1, "the exit gives no tokens", true);
    let mut waiting = fresh();
    let unpaid = without(1500, now, "the exit gives no tokens", true);
    for entry in [&mut had, &mut none, &mut ours, &mut old, &mut waiting, &mut unchecked] {
        entry["package"] = json!("p0123456789abcdef");
    }
    assert_eq!(counted(&[had, none, ours, old, waiting, unpaid, unchecked], now), (1, 2));
}

#[test]
fn a_purchase_by_token_is_kept_under_the_tokens_hash() {
    let id = token_id("cashuBtoken");
    assert_eq!(id, token_id("cashuBtoken\n"));
    assert!(id.len() == 64 && id != token_id("cashuBother") && !id.contains("cashu"));
}

#[test]
fn a_channel_keeps_one_report_key_and_adds_what_each_payment_is_given() {
    let (exit, now) = (key_of(7), 1_800_000_000);
    let mut entry = json!({ "channel": "c".repeat(64) });
    let sent = channel_asking(&mut entry, &exit, &found(), 0, 150, now).unwrap();
    assert_eq!((&sent["from"], sent["blinded"].as_array().unwrap().len()), (&json!(0), 6));
    assert_eq!((&sent["keys"], channel_asked_again(&entry)), (&json!(certificate(700).key_set()), Some(sent.clone())));
    let (report, key) = (entry["report"].clone(), entry["key"].clone());
    let signatures = signatures_for(&entry);
    assert_eq!(given(&mut entry, Some(&signatures), &exit), Given::Tokens(6, 150));
    assert_eq!(entry["certificates"], json!([found().event]));
    // The next payment's: under the same report key, from where those end.
    let sent = channel_asking(&mut entry, &exit, &found(), 150, 250, now + 60).unwrap();
    assert_eq!((&sent["from"], sent["blinded"].as_array().unwrap().len()), (&json!(150), 1));
    assert_eq!(
        (&entry["report"], &entry["key"], &entry["at"], &entry["sat"]),
        (&report, &key, &json!(now), &json!(250))
    );
    let signatures = signatures_for(&entry);
    assert_eq!(given(&mut entry, Some(&signatures), &exit), Given::Tokens(1, 100));
    assert_eq!(entry["tokens"].as_array().unwrap().len(), 7);
    // One that does not check: those before stay, and the channel is one
    // without by the exit's doing.
    channel_asking(&mut entry, &exit, &found(), 250, 280, now + 120).unwrap();
    assert_eq!(given(&mut entry, None, &exit), Given::Unchecked);
    assert_eq!((entry["tokens"].as_array().unwrap().len(), &entry["by_exit"]), (7, &json!(true)));
    entry["package"] = json!("p0123456789abcdef");
    assert_eq!(counted(std::slice::from_ref(&entry), now), (0, 1));
    // Nothing paid since: nothing to ask for.
    assert_eq!(channel_asking(&mut json!({ "channel": "c".repeat(64) }), &exit, &found(), 280, 280, now), None);
    // A certificate is listed once, the latest with those before.
    let mut two = json!({ "certificate": certificate_event(7, 701), "certificates": [found().event] });
    assert_eq!(certificates_of(&two), vec![found().event, certificate_event(7, 701)]);
    two["certificate"] = found().event;
    assert_eq!(certificates_of(&two), vec![found().event]);
}
