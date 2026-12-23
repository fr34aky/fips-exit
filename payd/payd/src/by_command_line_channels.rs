//! The command-line client paying by channel: a token locked at the mint,
//! paid out of over the socket, closed by this service, and what is left
//! brought home. End to end, with a real mint.

use super::*;
use crate::orders::testing::world_with;
use crate::store::ChannelTest;
use crate::sync::unix_now;

/// An exit that takes channels at its mint, which it has tested: answering
/// on a socket, and keeping its channels as a service does.
async fn shop(fee_ppk: u64) -> Shop {
    shop_as(fee_ppk, NPUB).await
}

/// The same, for the exit `npub`.
async fn shop_as(fee_ppk: u64, npub: &str) -> Shop {
    shop_with(fee_ppk, npub, None).await
}

/// The same, with a room, where it serves for a while.
async fn shop_with(fee_ppk: u64, npub: &str, room: Option<crate::carrier::Room>) -> Shop {
    let w = world_with(fee_ppk, Duration::from_secs(600), 3600, "", "CHANNEL_MINTS=@mint\n").await;
    let site = match room {
        Some(room) => w.with_room_as(npub, room).0,
        None => w.as_exit(npub, |_| {}),
    };
    let mint = w.the_mint();
    let passed = ChannelTest {
        mint: mint.name.clone(),
        version: mint.version(),
        state: "passed".into(),
        at: unix_now(),
        said: String::new(),
        material: None,
    };
    site.store.channel_test_put(&passed).unwrap();
    let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(crate::http::serve(listener, site.clone(), crate::http::Limits::default(), |_| true));
    tokio::spawn(crate::channels::keep(site.clone()));
    // The service offers channels once it has read what it found of the mint.
    for _ in 0..100 {
        if site.methods().contains(&"channel".to_string()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let state = w.dir.join("client-state");
    Shop { w, site, at, state, npub: npub.into(), certificates: Default::default() }
}

impl Shop {
    /// A token of `sat` of the exit's mint, in a file.
    async fn token_file(&self, sat: u64, name: &str) -> PathBuf {
        let file = self.w.dir.join(name);
        std::fs::write(&file, format!("{}\n", self.w.token(sat).await)).unwrap();
        file
    }

    /// The channel under way, as the client keeps it.
    fn kept_channel(&self) -> serde_json::Value {
        self.kept()["channel"].clone()
    }

    /// The file of the token that came home of the channel that ended last.
    fn home(&self) -> (u64, PathBuf) {
        let kept = self.kept();
        let last = kept["channels"].as_array().unwrap().last().unwrap().clone();
        (last["home_sat"].as_u64().unwrap(), PathBuf::from(last["token_file"].as_str().unwrap_or_default()))
    }

    /// The exit's row of the channel `id`, once it is in `state`.
    async fn channel_in(&self, id: &str, state: &str) -> crate::store::Channel {
        for _ in 0..200 {
            let kept = self.site.store.channel(id).unwrap().unwrap();
            if kept.state == state {
                return kept;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the channel did not come to be {state}")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_from_the_command_line_pays_as_it_goes_and_what_is_left_comes_home() {
    let shop = shop(0).await;
    let (ended, terms, _) = shop.run("terms", "").await;
    assert!(ended == DONE && terms.contains("a payment channel (channel open)"), "{terms}");
    // Asked wrongly, or with nothing to go on: said, and nobody is asked.
    for (line, said) in [
        ("channel open", "of which token?"),
        ("channel pay", "needs more than that"),
        ("channel pay none", "how many sat?"),
        ("channel sell", "none of open, pay, keep, close, forget"),
        ("channel open --hours 0 --token-file -", "--hours: a number"),
    ] {
        let (ended, _, err) = shop.run(line, "").await;
        assert!(ended == fips_exit_pay::USAGE && err.contains(said), "{line}: {err}");
    }
    for line in ["channel", "channel pay 5", "channel close", "channel keep"] {
        let (ended, _, err) = shop.run(line, "").await;
        assert!(ended == FAILED && err.contains("no channel is"), "{line}: {err}");
    }

    // A token of 200 sat becomes a channel that can pay 200: this mint
    // takes no fee.
    let token = shop.token_file(200, "token").await;
    let open = format!("channel open --token-file {}", token.display());
    let (ended, out, err) = shop.run(&open, "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert!(out.contains("a channel that can pay 200 sat") && out.contains("200 sat of the token are locked"), "{out}");
    assert!(out.contains("locked at the mint") && out.contains(": open\n"), "{out}");
    assert!(out.contains("paid: 0 of 200 sat, which bought 0 bytes"), "{out}");
    let kept = shop.kept_channel();
    let id = kept["channel"].as_str().unwrap().to_string();
    assert_eq!((kept["state"].as_str(), kept["balance"].as_u64()), (Some("open"), Some(0)));
    assert_eq!(mode(&shop.state.join(format!("{NPUB}.json"))), 0o600);
    let theirs = shop.site.store.channel(&id).unwrap().unwrap();
    assert_eq!((theirs.capacity, theirs.balance, theirs.state.as_str()), (200, 0, "open"));
    // The same again, with the same token, is the same channel; another
    // token is not locked while one is under way.
    let (ended, out, _) = shop.run(&open, "").await;
    assert!(ended == DONE && out.contains("paid: 0 of 200 sat"), "{out}");
    let other = shop.token_file(64, "other").await;
    let (ended, _, err) = shop.run(&format!("channel open --token-file {}", other.display()), "").await;
    assert!(ended == FAILED && err.contains("under way at this exit already") && err.contains("untouched"), "{err}");

    // Paying buys bytes at the exit's price, for a package of its own: its
    // key comes with the first payment, and is kept.
    let (ended, out, err) = shop.run("channel pay 30", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert!(out.contains("paid: 30 of 200 sat, which bought 15 MB"), "{out}");
    let key = key_in(&out);
    let (package, kept_key) = shop.kept_key();
    assert_eq!(kept_key, key);
    assert!(out.contains(&format!("package {package}: 15 MB left (live)")), "{out}");
    let (ended, out, _) = shop.run("channel pay 10", "").await;
    assert!(ended == DONE && out.contains("paid: 40 of 200 sat, which bought 20 MB"), "{out}");
    assert!(!out.contains("its key"), "a key is given once: {out}");
    // Had the answer that carried the key been lost, nothing would be
    // kept of it: the channel is then offered again, which the exit
    // answers with a new key for the package.
    let file = shop.state.join(format!("{NPUB}.json"));
    let mut kept = shop.kept();
    kept.as_object_mut().unwrap().retain(|field, _| field == "channel");
    std::fs::write(&file, kept.to_string()).unwrap();
    let (ended, out, err) = shop.run("channel", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    let (again, new) = shop.kept_key();
    assert!(again == package && new != key && key_in(&out) == new, "{out}");
    assert_eq!(shop.site.store.package_with_key(&new).unwrap().unwrap().id, package);
    let (_, out, _) = shop.run("channel", "").await;
    assert!(!out.contains("its key"), "and is not asked for again: {out}");
    // What a channel pays into is said when it is made, and not later.
    let (ended, _, err) = shop.run("channel open --add", "").await;
    assert!(ended == FAILED && err.contains("was made without --add"), "{err}");
    let (ended, _, err) = shop.run("channel pay 161", "").await;
    assert!(ended == FAILED && err.contains("has 160 sat left to pay"), "{err}");
    let (ended, out, _) = shop.run("channel", "").await;
    assert!(ended == DONE && out.contains("paid: 40 of 200 sat") && out.contains("the exit closes it by "), "{out}");
    let (ended, out, _) = shop.run("channel --json", "").await;
    let view: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!((ended, &view["balance"], &view["channel"]), (DONE, &40.into(), &id.as_str().into()));
    assert_eq!(shop.kept_channel()["signed"], serde_json::json!([0, 30, 40]));
    // Nothing is sold until it is collected.
    assert_eq!(shop.site.store.sold(&shop.w.mint).unwrap(), 0);

    // Closed: the exit takes its 40 to the mint, and 160 come home as a
    // token, in a file that is its owner's alone.
    let (ended, out, err) = shop.run("channel close", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert!(out.contains("the exit closed it at 40 of 200 sat") && out.contains("160 sat came home"), "{out}");
    let (sat, file) = shop.home();
    assert_eq!((sat, mode(&file)), (160, 0o600));
    assert!(out.contains(&file.display().to_string()), "{out}");
    assert!(shop.kept_channel().is_null());
    assert_eq!(shop.channel_in(&id, "collected").await.balance, 40);
    assert_eq!((shop.site.store.sold(&shop.w.mint).unwrap(), shop.w.holds().await), (40, 40));
    let (ended, out, _) = shop.run("channel", "").await;
    assert!(ended == DONE && out.contains("is over (closed): 160 sat came home"), "{out}");
    let (ended, _, err) = shop.run("channel pay 1", "").await;
    assert!(ended == FAILED && err.contains("no channel is kept for this exit"), "{err}");

    // What came home is ecash like any other: the next channel is made of
    // it, pays into the same package by its key, and is kept paid ahead
    // until it is used up.
    let (ended, out, err) = shop.run(&format!("channel open --add --token-file {}", file.display()), "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert!(out.contains("a channel that can pay 160 sat"), "{out}");
    assert_eq!(shop.kept_channel()["add"], shop.kept_key().1.as_str(), "kept, for an offer that is made again");
    let second = shop.kept_channel()["channel"].as_str().unwrap().to_string();
    assert_ne!(second, id);
    // Paused, the exit takes nothing: what is paid is signed and kept, and
    // sent again once it goes on. Nothing is paid ahead meanwhile, nor is
    // what was kept sent again: long enough for the client to have asked
    // (it says so).
    let granted = shop.site.store.package(&package).unwrap().unwrap().granted;
    shop.site.store.pause(unix_now()).unwrap();
    let (ended, out, err) = shop.run("channel pay 10", "").await;
    assert_eq!(ended, WAITING, "{out}{err}");
    assert!(err.contains("The exit is paused") && err.contains("It is signed and kept"), "{err}");
    let ((ended, out, err), ()) = tokio::join!(shop.run("channel keep --ahead 500", ""), async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(shop.site.store.package(&package).unwrap().unwrap().granted, granted, "nothing paid while paused");
        shop.site.store.resume(unix_now()).unwrap();
    });
    assert_eq!(ended, DONE, "{out}{err}");
    assert_eq!(err.matches("the exit is paused: nothing is paid ahead till it goes on").count(), 1, "{err}");
    assert!(!err.contains("exit-down"), "what was kept is not sent while it is paused: {err}");
    assert!(out.contains("paid 150 sat more (160 of 160)"), "{out}");
    let package = shop.site.store.package(&package).unwrap().unwrap();
    assert_eq!(package.granted, 100_000_000, "20 MB of the first channel and 80 MB of the second");
    assert_eq!(shop.site.store.packages().unwrap().len(), 1);
    // Used up, the exit closes it by itself; nothing is left to come home.
    shop.channel_in(&second, "collected").await;
    let (ended, out, err) = shop.run("channel close", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert!(out.contains("the exit closed it at 160 of 160 sat") && out.contains("nothing is left of it"), "{out}");
    assert_eq!((shop.site.store.sold(&shop.w.mint).unwrap(), shop.w.holds().await), (200, 200));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_at_a_mint_that_takes_fees_from_the_command_line() {
    let shop = shop(400).await;
    let token = shop.token_file(300, "token").await;
    let (ended, out, err) = shop.run(&format!("channel open --sat 100 --token-file {}", token.display()), "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert!(
        out.contains("a channel that can pay 100 sat") && out.contains("for the mint's fees when it ends"),
        "{out}"
    );
    assert!(out.contains("of the token are not locked, and come home with what is left"), "{out}");
    let kept = shop.kept_channel();
    let (locked, over) = (kept["params"]["funding_token_amount"].as_u64().unwrap(), kept["over"].as_u64().unwrap());
    assert!(locked > 100 && locked < 110 && over > 180 && locked + over < 300, "{locked} {over}");
    let id = kept["channel"].as_str().unwrap().to_string();
    let (ended, out, err) = shop.run("channel pay 25", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    let (ended, out, err) = shop.run("channel close", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert!(out.contains("the exit closed it at 25 of 100 sat"), "{out}");
    // What comes home is the token less what was paid and the mint's
    // fees: a few sat of those, and no more.
    let (home, file) = shop.home();
    assert!((262..275).contains(&home), "{home}");
    // The exit has its 25, less the fee of taking them into its wallet.
    let theirs = shop.channel_in(&id, "collected").await;
    assert!((22..=25).contains(&theirs.arrived), "{}", theirs.arrived);
    // And what came home is taken by the mint again.
    let (ended, out, err) = shop.run(&format!("channel open --token-file {}", file.display()), "").await;
    assert_eq!(ended, DONE, "{out}{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_of_the_mint_that_is_lost_loses_no_channel() {
    let shop = shop(0).await;
    // Locked at the mint by the payer: where the mint gives no change,
    // the exit does not lock channels.
    shop.w.the_mint().set_gives_change(false);
    let token = shop.token_file(100, "token").await;
    let open = format!("channel open --token-file {}", token.display());
    // The swap that locks is done, and its answer never comes: not known,
    // and what is kept says so.
    shop.w.proxy.lose_swap_answers();
    let (ended, out, err) = shop.run(&open, "").await;
    assert_eq!(ended, WAITING, "{out}{err}");
    assert!(err.contains("Whether the token is locked is not known: run the same again"), "{err}");
    assert_eq!(shop.kept_channel()["state"], "locking");
    let (ended, _, err) = shop.run("channel", "").await;
    assert!(ended == WAITING && err.contains("it is not known whether it is"), "{err}");
    // The same again finds that the mint signed, and goes on.
    shop.w.proxy.pass();
    let (ended, out, err) = shop.run(&open, "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert!(out.contains("locked at the mint") && out.contains("paid: 0 of 100 sat"), "{out}");
    let (ended, _, _) = shop.run("channel pay 10", "").await;
    assert_eq!(ended, DONE);
    // The exit closes it, and the swap for the payer's share loses its
    // answer too: the same again finds the share where it is.
    let id = shop.kept_channel()["channel"].as_str().unwrap().to_string();
    assert!(shop.site.store.channel_ask(&id).unwrap());
    shop.site.desk.as_ref().unwrap().channels.wake.notify_one();
    shop.channel_in(&id, "collected").await;
    shop.w.proxy.lose_swap_answers();
    let (ended, out, err) = shop.run("channel close", "").await;
    assert_eq!(ended, FAILED, "{out}{err}");
    assert!(err.contains("the same again finds what became of it"), "{err}");
    assert_eq!(shop.kept_channel()["state"], "open", "it is kept until what is left is home");
    shop.w.proxy.pass();
    let (ended, out, err) = shop.run("channel close --json", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    let home: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!((&home["how"], &home["balance"], &home["home_sat"]), (&"closed".into(), &10.into(), &90.into()));
    assert!(home["token"].is_null(), "a token is not written where a program's answers go: {out}");
    assert_eq!(shop.home().0, 90);

    // A token the mint does not take locks nothing, and nothing is kept
    // of a channel of it: here, one that is spent.
    let (ended, out, err) = shop.run(&open, "").await;
    assert_eq!(ended, FAILED, "{out}{err}");
    assert!(err.contains("the mint did not take the token") && err.contains("Nothing is locked"), "{err}");
    assert!(shop.kept_channel().is_null());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_the_exit_does_not_take_is_not_lost() {
    let shop = shop(0).await;
    // Locked at the mint by the payer: where the mint gives no change,
    // the exit does not lock channels.
    shop.w.the_mint().set_gives_change(false);
    // The exit takes no more than two channels of one payer: the third is
    // locked at the mint, and refused.
    for n in 0..2 {
        let token = shop.token_file(64, &format!("token{n}")).await;
        let (ended, out, err) = shop.run(&format!("channel open --token-file {}", token.display()), "").await;
        assert_eq!(ended, DONE, "{out}{err}");
        // Set aside, so that another can be opened: the exit has it still.
        let (ended, _, err) = shop.run("channel forget", "").await;
        assert!(ended == DONE && err.contains("is set aside"), "{err}");
    }
    let token = shop.token_file(64, "token2").await;
    let open = format!("channel open --token-file {}", token.display());
    let (ended, out, err) = shop.run(&open, "").await;
    assert_eq!(ended, FAILED, "{out}{err}");
    assert!(err.contains("the exit did not take the channel") && err.contains("(too-many)"), "{err}");
    assert!(err.contains("What is locked (64 sat) is not lost: after "), "{err}");
    assert_eq!(shop.kept_channel()["state"], "locked");
    // It is kept, and said: offered again, or taken back after it expired.
    let (ended, _, err) = shop.run("channel", "").await;
    assert!(ended == WAITING && err.contains("the exit has not taken it"), "{err}");
    let (ended, _, err) = shop.run("channel pay 1", "").await;
    assert!(ended == FAILED && err.contains("is not open there yet"), "{err}");
    let (ended, _, err) = shop.run("channel close", "").await;
    assert!(
        ended == WAITING && err.contains("the exit never took the channel") && err.contains("is not lost"),
        "{err}"
    );
    assert_eq!(shop.kept_channel()["state"], "locked");
    // What was set aside is kept, with its key.
    let kept = shop.kept();
    let aside = kept["channels"].as_array().unwrap();
    assert!(aside.len() == 2 && aside.iter().all(|kept| kept["how"] == "forgotten" && kept["key"].is_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_the_exit_took_without_its_answer_arriving_is_closed_all_the_same() {
    let shop = shop(0).await;
    let token = shop.token_file(64, "token").await;
    let (ended, out, err) = shop.run(&format!("channel open --token-file {}", token.display()), "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    // As it is kept when the exit's answer to the opening never came.
    let file = shop.state.join(format!("{NPUB}.json"));
    let mut kept = shop.kept();
    kept["channel"]["state"] = "locked".into();
    std::fs::write(&file, kept.to_string()).unwrap();
    let (ended, _, err) = shop.run("channel pay 1", "").await;
    assert!(ended == FAILED && err.contains("is not open there yet"), "{err}");
    // The exit is asked all the same: it has the channel, and closes it.
    let (ended, out, err) = shop.run("channel close", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert!(out.contains("the exit closed it at 0 of 64 sat") && out.contains("64 sat came home"), "{out}");
    assert_eq!(shop.home().0, 64);
}

/// The exit whose key's secret is 32 bytes of 7: its key, and its npub.
fn exit_seven() -> ([u8; 32], String) {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let keypair = bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
    let key = keypair.x_only_public_key().0.serialize();
    (key, fips_exit_pay::find::npub_of(&key))
}

/// The certificate of `set`, signed by that exit, as `fips-exit advert`
/// signs it.
fn certificate_of(set: &crate::tokens::KeySet) -> serde_json::Value {
    use fips_exit_proto::tokens::{Certificate, hex};
    use sha2::{Digest, Sha256};
    let certificate = Certificate { period: set.period, keys: set.keys.iter().map(|(_, der)| der.clone()).collect() };
    let (tags, created_at) = (certificate.tags().unwrap(), certificate.created_at());
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let keypair = bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
    let pubkey = hex(&keypair.x_only_public_key().0.serialize());
    let said = serde_json::json!([0, pubkey, created_at, fips_exit_proto::KIND, tags, ""]).to_string();
    let id: [u8; 32] = Sha256::digest(said.as_bytes()).into();
    let sig = secp.sign_schnorr_no_aux_rand(&bitcoin::secp256k1::Message::from_digest(id), &keypair);
    serde_json::json!({ "id": hex(&id), "pubkey": pubkey, "created_at": created_at, "kind": fips_exit_proto::KIND,
                        "tags": tags, "content": "", "sig": hex(&sig.serialize()) })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_from_the_command_line_is_given_tokens_for_what_it_pays() {
    let (exit, npub) = exit_seven();
    let shop = shop_as(0, &npub).await;
    let set = crate::tokens::ensure(&shop.site).await.unwrap().remove(0);
    let certificate = certificate_of(&set);
    let reports = || shop.kept()["reports"].as_array().cloned().unwrap_or_default();
    let of = |id: &str| reports().into_iter().find(|entry| entry["channel"] == id);

    // Relays that answer and have no certificate: the channel is paid
    // without tokens, by the exit's doing, and it is kept so.
    *shop.certificates.lock().unwrap() = Some(Vec::new());
    let token = shop.token_file(400, "first").await;
    let (ended, _, err) = shop.run(&format!("channel open --token-file {}", token.display()), "").await;
    assert_eq!(ended, DONE, "{err}");
    let first = shop.kept_channel()["channel"].as_str().unwrap().to_string();
    let (ended, _, err) = shop.run("channel pay 150", "").await;
    assert_eq!(ended, DONE, "{err}");
    assert!(err.contains("no relay has the exit's certificate") && err.contains("paid without tokens"), "{err}");
    let without = of(&first).unwrap();
    assert_eq!((&without["tokens"], &without["by_exit"]), (&serde_json::json!([]), &true.into()));
    let (ended, out, err) = shop.run("channel close", "").await;
    assert!(ended == DONE && !out.contains("given"), "{out}{err}");
    assert_eq!(shop.site.store.channel_tokens_through(&first).unwrap(), 0);

    // With the certificate on the relays: tokens for 100 sat or more paid
    // since the last ones, in a request of their own.
    *shop.certificates.lock().unwrap() = Some(vec![certificate.clone()]);
    let token = shop.token_file(1000, "second").await;
    let (ended, _, err) = shop.run(&format!("channel open --token-file {}", token.display()), "").await;
    assert_eq!(ended, DONE, "{err}");
    let second = shop.kept_channel()["channel"].as_str().unwrap().to_string();
    let (ended, out, err) = shop.run("channel pay 50", "").await;
    assert!(ended == DONE && !out.contains("given") && of(&second).is_none(), "{out}{err}");
    let (ended, out, err) = shop.run("channel pay 100", "").await;
    assert_eq!(ended, DONE, "{err}");
    assert!(out.contains("reading the exit's token keys") && out.contains("given 6 tokens, for 150 sat"), "{out}");
    let report = of(&second).unwrap()["report"].clone();
    // The relays have nothing now: the certificate kept with the channel's
    // tokens serves, and they are not asked.
    *shop.certificates.lock().unwrap() = Some(Vec::new());
    let (ended, out, err) = shop.run("channel pay 100", "").await;
    assert_eq!(ended, DONE, "{err}");
    assert!(!out.contains("reading the exit's token keys") && out.contains("given 1 token, for 100 sat"), "{out}");
    let (ended, out, _) = shop.run("channel pay 30", "").await;
    assert!(ended == DONE && !out.contains("given"), "{out}");
    // What is left since, at the close: less than 100 sat, once.
    let (ended, out, err) = shop.run("channel close", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert!(out.contains("given 3 tokens, for 30 sat") && out.contains("the exit closed it at 280"), "{out}");
    assert_eq!(shop.site.store.channel_tokens_through(&second).unwrap(), 280);

    // One report key for the channel, and each token checks against the
    // exit's certificate.
    let entry = of(&second).unwrap();
    assert!(!fips_exit_pay::tokens::waits(&entry) && entry["report"] == report, "{entry}");
    assert_eq!(entry["certificates"], serde_json::json!([certificate]));
    let report: [u8; 32] = from_hex(report.as_str().unwrap());
    let given = entry["tokens"].as_array().unwrap();
    assert_eq!(given.len(), 10);
    let mut sat = 0;
    for token in given {
        use fips_exit_proto::tokens::{DENOMINATIONS, from_base64, key_id, message, read_key, verify};
        let at =
            set.keys.iter().position(|(_, der)| fips_exit_proto::tokens::hex(&key_id(der)) == token["key"]).unwrap();
        let key = read_key(&set.keys[at].1).unwrap();
        let nonce: [u8; 32] = from_hex(token["nonce"].as_str().unwrap());
        let signature = from_base64(token["signature"].as_str().unwrap()).unwrap();
        assert!(verify(&key, &signature, &message(&exit, &report, &nonce)));
        sat += DENOMINATIONS[at];
    }
    assert_eq!(sat, 280);
    assert_eq!(fips_exit_pay::tokens::counted(&reports(), unix_now()), (1, 1));
}

fn from_hex<const N: usize>(text: &str) -> [u8; N] {
    let bytes: Vec<u8> =
        (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect();
    bytes.try_into().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_signs_no_more_for_its_tokens_than_it_paid() {
    let (_, npub) = exit_seven();
    let shop = shop_as(0, &npub).await;
    let set = crate::tokens::ensure(&shop.site).await.unwrap().remove(0);
    *shop.certificates.lock().unwrap() = Some(vec![certificate_of(&set)]);
    let token = shop.token_file(1000, "whole").await;
    let (ended, _, err) = shop.run(&format!("channel open --token-file {}", token.display()), "").await;
    assert_eq!(ended, DONE, "{err}");
    let id = shop.kept_channel()["channel"].as_str().unwrap().to_string();
    let (ended, out, err) = shop.run("channel pay 150", "").await;
    assert!(ended == DONE && out.contains("given 6 tokens, for 150 sat"), "{out}{err}");

    // The exit says the whole channel is paid: the payment's answer is not
    // taken, and nothing is asked on it, nor signed for tokens.
    shop.site.store.channel_balance_said(&id, 1000);
    let (ended, out, err) = shop.run("channel pay 100", "").await;
    assert!(ended == WAITING && err.contains("another balance than was sent"), "{out}{err}");
    assert!(!out.contains("given") && !err.contains("tokens"), "{out}{err}");
    assert_eq!(shop.site.store.channel_tokens_through(&id).unwrap(), 150);
    let kept = shop.kept_channel();
    assert_eq!((&kept["balance"], kept["signed"].as_array().unwrap().last()), (&250.into(), Some(&250.into())));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_the_exit_locks_from_the_command_line() {
    let shop = shop(0).await;
    let token = shop.token_file(300, "token").await;
    let (ended, out, err) = shop.run(&format!("channel open --sat 100 --token-file {}", token.display()), "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert!(out.contains("locked at the mint by the exit") && out.contains("paid: 0 of 100 sat"), "{out}");
    let kept = shop.kept_channel();
    assert_eq!((&kept["by_exit"], &kept["over"]), (&true.into(), &200.into()), "{kept}");
    let id = kept["channel"].as_str().unwrap().to_string();
    let (ended, out, err) = shop.run("channel pay 25", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    let (ended, out, err) = shop.run("channel close", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert!(out.contains("the exit closed it at 25 of 100 sat"), "{out}");
    // What was not paid comes home, the change with it.
    assert_eq!(shop.home().0, 275);
    shop.channel_in(&id, "collected").await;
}

/// The mint's answer to the exit's swap is lost: the exit finds what became
/// of it, and the channel is locked, or the same again finds it.
#[tokio::test(flavor = "multi_thread")]
async fn a_channel_the_exit_locks_while_the_mint_loses_its_answer() {
    let shop = shop(0).await;
    let token = shop.token_file(300, "token").await;
    let open = format!("channel open --sat 100 --token-file {}", token.display());
    shop.w.proxy.lose_swap_answers();
    let (ended, out, err) = shop.run(&open, "").await;
    shop.w.proxy.pass();
    if ended != DONE {
        assert_eq!(ended, WAITING, "{out}{err}");
        assert_eq!(shop.kept_channel()["state"], "locking");
        let (ended, out, err) = shop.run(&open, "").await;
        assert_eq!(ended, DONE, "{out}{err}");
    }
    let kept = shop.kept_channel();
    assert_eq!((&kept["state"], &kept["by_exit"]), (&"open".into(), &true.into()), "{kept}");
    let (ended, out, err) = shop.run("channel close", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert_eq!(shop.home().0, 300);
}

/// An exit that serves for a while (a phone): the channel locks no more
/// than it still carries costs, and a payment it has no room for any more
/// is refused, with nothing lost: the next goes on from what was paid.
#[tokio::test(flavor = "multi_thread")]
async fn a_channel_at_an_exit_that_serves_for_a_while() {
    // 20 MB, which cost 40 sat.
    let room = crate::carrier::Room { until: unix_now() + 5 * 3600, bytes: 20_000_000 };
    let shop = shop_with(0, NPUB, Some(room)).await;
    let token = shop.token_file(200, "token").await;
    // A package without an end outlasts the exit's time: known before
    // anything is locked.
    let (_, key) = shop.site.store.grant(1, 0, &["fd99::8".parse().unwrap()], "endless", unix_now()).unwrap();
    let keyed = shop.w.dir.join("endless");
    std::fs::write(&keyed, format!("{key}\n")).unwrap();
    let add = format!("channel open --add --key-file {} --token-file {}", keyed.display(), token.display());
    let (ended, out, err) = shop.run(&add, "").await;
    assert!(ended == FAILED && err.contains("the package to add to ends later"), "{out}{err}");
    let open = |hours: u64| format!("channel open --hours {hours} --token-file {}", token.display());
    let (ended, out, err) = shop.run(&open(2), "").await;
    assert!(ended == FAILED && err.contains("less than 130 minutes: --hours 3 or more"), "{out}{err}");
    // At the most: this exit takes none that lasts so long.
    let (ended, out, err) = shop.run(&open(100), "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert!(out.contains("a channel that can pay 39 sat"), "{out}");
    let id = shop.kept_channel()["channel"].as_str().unwrap().to_string();
    let expiry = shop.site.store.channel(&id).unwrap().unwrap().expiry;
    assert!(expiry <= room.until && expiry > unix_now() + 4 * 3600, "{expiry}");
    let (ended, out, err) = shop.run("channel pay 10", "").await;
    assert_eq!(ended, DONE, "{out}{err}");

    // Another buyer is granted 10 of the 15 MB that were left.
    shop.site.store.grant(9_999_999, 1, &["fd99::9".parse().unwrap()], "another", unix_now()).unwrap();
    let (ended, out, err) = shop.run("channel pay 20", "").await;
    assert!(ended == FAILED && err.contains("can be paid up to 20 sat now"), "{out}{err}");
    assert!(err.contains("could still close the channel at 30 sat"), "{err}");
    let (_, out, _) = shop.run("channel", "").await;
    assert!(out.contains("paid: 10 of 39 sat (30 signed over here)"), "{out}");
    assert_eq!(shop.kept_channel()["balance"], 10, "it goes on from what the exit has");
    let (ended, out, err) = shop.run("channel pay 10", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert_eq!(shop.site.store.channel(&id).unwrap().unwrap().balance, 20);

    assert_eq!(crate::channels::close_all(&shop.site, Duration::from_secs(20)).await, Ok(0));
    assert_eq!(shop.channel_in(&id, crate::store::COLLECTED).await.arrived, 20);
    let (ended, out, err) = shop.run("channel close", "").await;
    assert_eq!(ended, DONE, "{out}{err}");
    assert_eq!(shop.home().0, 180, "20 of the 39 that were locked, and the change of 161");
}
