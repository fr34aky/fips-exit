//! A payer at the other end of the service: it locks ecash at the tests'
//! mint as any client would, and sends what the service is to take.

use std::str::FromStr;

use cdk::Amount;
use cdk::amount::SplitTarget;
use cdk::mint_url::MintUrl;
use cdk::nuts::{PreMintSecrets, SecretKey, Token};
use cdk::wallet::{HttpClient, MintConnector};
use fips_exit_channel::{Keyset, funding_for, sign_payout};

use super::*;
use crate::orders::testing::{World, world_with};
use crate::store::Standing;

const PAYER: &str = "fd77::7";

async fn world(fee_ppk: u64) -> World {
    world_with(fee_ppk, Duration::from_secs(600), 3600, "", "CHANNEL_MINTS=@mint\n").await
}

/// The exit's mint, as tested for channels without the test being made.
fn tested(w: &World) {
    let mint = w.the_mint();
    w.site.desk.as_ref().unwrap().channels.passed(&mint.name, &mint.version());
}

fn caller() -> Ipv6Addr {
    PAYER.parse().unwrap()
}

/// A channel a payer made and locked at the exit's mint.
struct Payer {
    key: SecretKey,
    channel: Channel,
    funding: Vec<Proof>,
    keyset: Keyset,
    mint: HttpClient,
}

impl Payer {
    /// Lock a channel of `capacity` to the exit's key, changed as `change`
    /// says before it is made.
    async fn locks_with(w: &World, capacity: u64, change: impl FnOnce(&mut Params)) -> Payer {
        let keyset = w.the_mint().channel_keyset(None).await.unwrap();
        let key = SecretKey::generate();
        let funding = funding_for(&keyset, 0, capacity).unwrap();
        let token = fips_exit_test_mint::new_token(&w.mint, funding, true).await.unwrap();
        let now = unix_now();
        let mut params = Params {
            mint: w.mint.clone(),
            unit: "sat".into(),
            capacity,
            funding,
            keyset: keyset.id,
            fee_ppk: keyset.fee_ppk,
            largest: 0,
            sender: key.public_key(),
            receiver: w.the_mint().channel_key().public_key(),
            setup: now,
            expiry: now + 6 * 3600,
        };
        change(&mut params);
        let channel = Channel::between(params, keyset.clone(), &key).unwrap();
        let mint = HttpClient::new(MintUrl::from_str(&w.mint).unwrap(), None);
        let keysets = mint.get_mint_keysets().await.unwrap().keysets;
        let inputs = Token::from_str(&token).unwrap().proofs(&keysets).unwrap();
        let brought: u64 = inputs.iter().map(|proof| proof.amount.to_u64()).sum();
        let fee = (keyset.fee_ppk * inputs.len() as u64).div_ceil(1000);
        let mut outputs = channel.funding_messages().unwrap();
        let locked = outputs.len();
        outputs.extend(fresh(&keyset, brought - fee - channel.params().funding).blinded_messages());
        let signed = mint.post_swap(SwapRequest::new(inputs, outputs)).await.unwrap();
        let funding = channel.funded(&signed.signatures[..locked]).unwrap();
        Payer { key, channel, funding, keyset, mint }
    }

    async fn locks(w: &World, capacity: u64) -> Payer {
        Payer::locks_with(w, capacity, |_| {}).await
    }

    fn id(&self) -> String {
        self.channel.id().to_string()
    }

    fn signs(&self, balance: u64) -> String {
        self.channel.sign(&self.funding, balance, &self.key).unwrap()
    }

    /// What the payer sends to open the channel at `balance`.
    fn opening(&self, balance: u64) -> Value {
        json!({
            "params": self.channel.params().to_json(),
            "funding": self.funding,
            "balance": balance,
            "signature": self.signs(balance),
        })
    }

    async fn opens(&self, w: &World, balance: u64) -> Result<Value, Fault> {
        post(&w.site, caller(), &self.opening(balance)).await
    }

    /// Pay up to `balance`. Not sooner after the last than the service
    /// takes one.
    async fn pays(&self, w: &World, balance: u64) -> Result<Value, Fault> {
        tokio::time::sleep(APART).await;
        let asked = json!({ "channel": self.id(), "balance": balance, "signature": self.signs(balance) });
        post(&w.site, caller(), &asked).await
    }

    /// Pay up to `balance`, asking for the tokens `tokens`.
    async fn pays_for(&self, w: &World, balance: u64, tokens: &Value) -> Result<Value, Fault> {
        tokio::time::sleep(APART).await;
        let asked =
            json!({ "channel": self.id(), "balance": balance, "signature": self.signs(balance), "tokens": tokens });
        post(&w.site, caller(), &asked).await
    }

    /// Ask for the channel to be closed, with the tokens `tokens` up to
    /// `balance`.
    async fn closes_for(&self, w: &World, balance: u64, tokens: &Value) -> Result<Value, Fault> {
        post(&w.site, caller(), &json!({ "channel": self.id(), "close": true, "balance": balance, "tokens": tokens }))
            .await
    }

    /// The payer's share of the closed channel, from what the exit says the
    /// mint signed, swapped at the mint for ecash like any other. In sat.
    async fn takes_its_share(&self, view: &Value) -> u64 {
        let balance = view["closed"]["balance"].as_u64().unwrap();
        let signatures: Vec<BlindSignature> = serde_json::from_value(view["closed"]["signatures"].clone()).unwrap();
        let closed = self.channel.closed(balance, &signatures, &self.keyset).unwrap();
        let worth: u64 = closed.sender.iter().map(|proof| proof.amount.to_u64()).sum();
        let after = worth - (self.keyset.fee_ppk * closed.sender.len() as u64).div_ceil(1000);
        if after > 0 {
            let signed = sign_payout(&self.key, &closed.sender).unwrap();
            self.mint.post_swap(SwapRequest::new(signed, fresh(&self.keyset, after).blinded_messages())).await.unwrap();
        }
        after
    }
}

fn fresh(keyset: &Keyset, amount: u64) -> PreMintSecrets {
    let amounts = (keyset.fee_ppk, keyset.keys.keys().copied().collect::<Vec<_>>()).into();
    PreMintSecrets::random(keyset.id, Amount::from(amount), &SplitTarget::None, &amounts).unwrap()
}

fn kept(w: &World, payer: &Payer) -> store::Channel {
    w.site.store.channel(&payer.id()).unwrap().unwrap()
}

/// Look at the channels until none is on its way through the mint.
async fn through(w: &World) {
    for _ in 0..10 {
        if round(&w.site).await == 0 {
            return;
        }
    }
    panic!("a channel did not get through the mint");
}

/// What a payer asks for as the tokens of `sat` paid from `from`, with
/// what checks the answer.
async fn tokens_for(w: &World, from: u64, sat: u64) -> (Value, crate::tokens::testing::Asking) {
    let asking = crate::tokens::testing::asking(&w.site, sat).await;
    (json!({ "keys": asking.keys, "from": from, "blinded": asking.tokens().blinded }), asking)
}

fn refused_for_tokens(said: &Result<Value, Fault>) -> bool {
    matches!(said, Err(Fault::Order(orders::Fault::Tokens(_))))
}

/// A channel is given tokens with a payment, for 100 sat or more paid since
/// its last ones, and at its close for what is left; the same request
/// again is given the same. What is refused for its tokens takes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_channel_is_given_tokens_as_it_pays_and_at_its_close() {
    let w = world(0).await;
    tested(&w);
    let payer = Payer::locks(&w, 1000).await;
    let (some, _) = tokens_for(&w, 0, 10).await;
    let mut opening = payer.opening(0);
    opening["tokens"] = some;
    assert!(matches!(post(&w.site, caller(), &opening).await, Err(Fault::Bad(_))));
    assert_eq!(payer.opens(&w, 0).await.unwrap()["tokens_from"], 0);

    // Less than 100 sat since: not with a payment, and the payment is not
    // taken.
    let (fifty, _) = tokens_for(&w, 0, 50).await;
    assert!(refused_for_tokens(&payer.pays_for(&w, 50, &fifty).await));
    assert_eq!(kept(&w, &payer).balance, 0);
    payer.pays(&w, 50).await.unwrap();
    // 150 sat: a token of 100 and five of 10.
    let (first, asking) = tokens_for(&w, 0, 150).await;
    let paid = payer.pays_for(&w, 150, &first).await.unwrap();
    assert_eq!((asking.check(&paid["tokens"]), &paid["balance"], &paid["tokens_from"]), (6, &150.into(), &150.into()));
    let again = payer.pays_for(&w, 150, &first).await.unwrap();
    assert_eq!(again["tokens"], paid["tokens"]);
    // Again from there with other messages: those are not what was signed.
    let (other_messages, _) = tokens_for(&w, 0, 149).await;
    assert!(refused_for_tokens(&payer.pays_for(&w, 150, &other_messages).await));
    // From anywhere but where the last ones end, or for less than 100 sat:
    // refused, and nothing taken.
    let (from_nought, _) = tokens_for(&w, 0, 250).await;
    assert!(refused_for_tokens(&payer.pays_for(&w, 250, &from_nought).await));
    let (too_few, _) = tokens_for(&w, 150, 50).await;
    assert!(refused_for_tokens(&payer.pays_for(&w, 200, &too_few).await));
    let (other_keys, _) = tokens_for(&w, 150, 100).await;
    let other_keys = json!({ "keys": "none", "from": 150, "blinded": other_keys["blinded"] });
    assert!(matches!(payer.pays_for(&w, 250, &other_keys).await, Err(Fault::Order(orders::Fault::OtherKeys))));
    let (unknown, _) = tokens_for(&w, 150, 100).await;
    let mut unknown = unknown;
    unknown["more"] = json!(1);
    assert!(matches!(payer.pays_for(&w, 250, &unknown).await, Err(Fault::Bad(_))));
    assert_eq!(kept(&w, &payer).balance, 150);
    payer.pays(&w, 207).await.unwrap();
    // Tokens for a balance paid before are given on its signature, checked.
    let (paid_before, _) = tokens_for(&w, 150, 100).await;
    let forged = json!({ "channel": payer.id(), "balance": 250, "signature": payer.signs(207), "tokens": paid_before });
    payer.pays(&w, 250).await.unwrap();
    assert!(matches!(post(&w.site, caller(), &forged).await, Err(Fault::Wrong(_))));
    let (from_150, asking) = tokens_for(&w, 150, 100).await;
    let given = payer.pays_for(&w, 250, &from_150).await.unwrap();
    assert_eq!((asking.check(&given["tokens"]), &given["tokens_from"]), (1, &250.into()));
    // A payment that would have tokens from where they no longer end is
    // not taken at all.
    let price = w.site.config.price_msat_per_gb;
    let moved = store::ChannelBatch { from: 150, to: 250, tokens: &[] };
    let taken = w.site.store.channel_pay(&payer.id(), 260, &payer.signs(260), price, Some(&moved), None, unix_now());
    assert_eq!(taken.err(), Some(Refused::TokensMoved));
    assert_eq!(kept(&w, &payer).balance, 250);
    payer.pays(&w, 300).await.unwrap();

    // At its close, what is left: up to the whole balance, which it names;
    // nothing is asked where that is refused.
    let (rest, asking) = tokens_for(&w, 250, 50).await;
    let no_balance = json!({ "channel": payer.id(), "close": true, "tokens": rest });
    assert!(matches!(post(&w.site, caller(), &no_balance).await, Err(Fault::Bad(_))));
    assert!(refused_for_tokens(&payer.closes_for(&w, 400, &rest).await));
    let (part, _) = tokens_for(&w, 250, 7).await;
    assert!(refused_for_tokens(&payer.closes_for(&w, 257, &part).await));
    assert!(!kept(&w, &payer).asked);
    let closing = payer.closes_for(&w, 300, &rest).await.unwrap();
    assert_eq!(asking.check(&closing["tokens"]), 5);
    assert_eq!(closing["tokens_from"], 300);
    assert!(kept(&w, &payer).asked);
    // Paid into after its close was asked for: less than 100 sat is given
    // tokens once, at the close, and not again.
    payer.pays(&w, 357).await.unwrap();
    let (after, _) = tokens_for(&w, 300, 57).await;
    assert!(refused_for_tokens(&payer.closes_for(&w, 357, &after).await));
    through(&w).await;
    assert_eq!(kept(&w, &payer).state, store::COLLECTED);
    let again = payer.closes_for(&w, 300, &rest).await.unwrap();
    assert_eq!(again["tokens"], closing["tokens"]);

    // Kept while the channel is; forgotten with it.
    assert_eq!(w.site.store.tokens_forget(0).unwrap(), 0);
    w.site.store.change("DELETE FROM channels");
    assert_eq!(w.site.store.tokens_forget(0).unwrap(), 12);
}

/// A payment that uses a channel up is taken to the mint at once: its
/// tokens are given again to the same request all the same, its answer
/// lost. What 50 tokens cannot carry is for the next ones.
#[tokio::test(flavor = "multi_thread")]
async fn a_channel_used_up_gives_its_tokens_again_and_50_carry_what_they_can() {
    let w = world(0).await;
    tested(&w);
    let payer = Payer::locks(&w, 499_999).await;
    payer.opens(&w, 0).await.unwrap();
    // 49 tokens of 10000 and one of 1000: 491000 sat of it.
    let (most, asking) = tokens_for(&w, 0, 499_999).await;
    let paid = payer.pays_for(&w, 499_999, &most).await.unwrap();
    assert_eq!((asking.check(&paid["tokens"]), &paid["tokens_from"]), (50, &491_000.into()));
    through(&w).await;
    assert_eq!(kept(&w, &payer).state, store::COLLECTED);
    let again = payer.pays_for(&w, 499_999, &most).await.unwrap();
    assert_eq!(again["tokens"], paid["tokens"]);
    // The rest at its close: eight of 1000, and nine each of 100, 10 and 1.
    let (rest, asking) = tokens_for(&w, 491_000, 8_999).await;
    let closing = payer.closes_for(&w, 499_999, &rest).await.unwrap();
    assert_eq!((asking.check(&closing["tokens"]), &closing["tokens_from"]), (35, &499_999.into()));
}

/// A channel whose locked ecash was spent by another swap than the exit's
/// came to nothing here: it is given no tokens.
#[tokio::test(flavor = "multi_thread")]
async fn a_channel_that_came_to_nothing_is_given_no_tokens() {
    let w = world(0).await;
    tested(&w);
    let payer = Payer::locks(&w, 1000).await;
    payer.opens(&w, 0).await.unwrap();
    payer.pays(&w, 120).await.unwrap();
    w.site.store.change("UPDATE channels SET state = 'lost'");
    let (all, _) = tokens_for(&w, 0, 120).await;
    assert!(refused_for_tokens(&payer.closes_for(&w, 120, &all).await));
    assert!(w.site.store.tokens_of(&store::channel_owner(&payer.id(), 120)).unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_is_opened_paid_into_and_collected() {
    let w = world(0).await;
    // Not before the mint was found to do what a channel rests on.
    assert_eq!(terms(&w.site), None);
    assert!(!w.site.methods().contains(&"channel".to_string()));
    let payer = Payer::locks(&w, 100).await;
    assert_eq!(payer.opens(&w, 0).await, Err(Fault::NotOffered));
    tested(&w);
    let said = terms(&w.site).unwrap();
    assert_eq!((said.draft, said.unit, said.mints.clone()), (fips_exit_channel::DRAFT, "sat", vec![w.mint.clone()]));
    assert_eq!(said.pubkey, w.the_mint().channel_key().public_key().to_hex());
    assert!(w.site.methods().contains(&"channel".to_string()));

    // Opened with nothing paid: nothing is carried for it yet.
    let opened = payer.opens(&w, 0).await.unwrap();
    assert_eq!(opened["channel"], payer.id());
    assert_eq!(
        (opened["state"].as_str(), opened["balance"].as_u64(), opened["capacity"].as_u64()),
        (Some("open"), Some(0), Some(100))
    );
    assert!(opened["package"].is_null() && opened.get("key").is_none() && opened.get("closed").is_none());
    assert!(w.site.store.package_of(caller()).unwrap().is_none());

    // The first that is paid makes a package with the payer in it, and its
    // key is said once: 2 sat at 2000 sat a GB are a megabyte.
    let paid = payer.pays(&w, 2).await.unwrap();
    assert_eq!(
        (paid["balance"].as_u64(), paid["bytes"].as_u64(), paid["left"].as_u64()),
        (Some(2), Some(1_000_000), Some(1_000_000))
    );
    let key = paid["key"].as_str().unwrap().to_string();
    let package = w.site.store.package_with_key(&key).unwrap().unwrap();
    assert_eq!(paid["package"], package.id);
    assert_eq!((package.members.clone(), package.standing(unix_now())), (vec![caller()], Standing::Live));
    assert_eq!(package.until, payer.channel.params().expiry);

    // More adds to it, and says no key again.
    let more = payer.pays(&w, 5).await.unwrap();
    assert_eq!((more["balance"].as_u64(), more["bytes"].as_u64()), (Some(5), Some(2_500_000)));
    assert!(more.get("key").is_none());
    // The same again, and less, change nothing: nothing is granted twice
    // and nothing is taken back.
    for balance in [5, 3, 0] {
        let again = payer.pays(&w, balance).await.unwrap();
        assert_eq!((again["balance"].as_u64(), again["bytes"].as_u64()), (Some(5), Some(2_500_000)), "{balance}");
    }
    // A balance nobody signed, more than the channel has, and somebody
    // else's channel.
    tokio::time::sleep(APART).await;
    let forged = json!({ "channel": payer.id(), "balance": 9, "signature": payer.signs(8) });
    assert!(matches!(post(&w.site, caller(), &forged).await, Err(Fault::Wrong(_))));
    tokio::time::sleep(APART).await;
    let beyond = json!({ "channel": payer.id(), "balance": 101, "signature": payer.signs(100) });
    assert!(matches!(post(&w.site, caller(), &beyond).await, Err(Fault::Wrong(_))));
    let stranger: Ipv6Addr = "fd77::8".parse().unwrap();
    let theirs = json!({ "channel": payer.id(), "balance": 9, "signature": payer.signs(9) });
    assert_eq!(post(&w.site, stranger, &theirs).await, Err(Fault::NoChannel));
    assert_eq!(post(&w.site, stranger, &json!({ "channel": payer.id(), "close": true })).await, Err(Fault::NoChannel));
    assert_eq!(kept(&w, &payer).balance, 5);
    // Paid too fast: refused, and nothing is lost by sending it again.
    let fast = json!({ "channel": payer.id(), "balance": 6, "signature": payer.signs(6) });
    let first = post(&w.site, caller(), &fast).await;
    let second =
        post(&w.site, caller(), &json!({ "channel": payer.id(), "balance": 7, "signature": payer.signs(7) })).await;
    assert!(first.is_ok() && second == Err(Fault::Busy));

    // Nothing is in the wallet yet: the money is locked at the mint.
    assert_eq!((w.holds().await, w.site.store.sold(&w.mint).unwrap()), (0, 0));
    assert_eq!(w.site.store.channels_owed(&w.mint).unwrap(), 6);
    assert_eq!(round(&w.site).await, 0, "a channel that is not due is left alone");
    assert_eq!(kept(&w, &payer).state, store::OPEN);

    // A closing swap is written down only for the balance the channel has:
    // one made for a balance before an update that came meanwhile would
    // leave that update unpaid, and is not written.
    assert!(!w.site.store.channel_closing(&payer.id(), 5, "{}", "00").unwrap());
    assert_eq!(kept(&w, &payer).state, store::OPEN);

    // The payer asks for it to be closed: the exit takes it to the mint,
    // and its share into the wallet. Asked once: again changes nothing.
    let asked = post(&w.site, caller(), &json!({ "channel": payer.id(), "close": true })).await.unwrap();
    assert_eq!(asked["state"], "open");
    assert!(!w.site.store.channel_ask(&payer.id()).unwrap());
    through(&w).await;
    let closed = kept(&w, &payer);
    assert_eq!((closed.state.as_str(), closed.arrived), (store::COLLECTED, 6));
    assert_eq!((w.holds().await, w.site.store.sold(&w.mint).unwrap()), (6, 6));
    assert_eq!(w.site.store.channels_owed(&w.mint).unwrap(), 0);
    // No more is paid into it, and the package stays as it is.
    assert_eq!(payer.pays(&w, 20).await, Err(Fault::Closed));
    assert_eq!(w.site.store.package(&package.id).unwrap().unwrap().granted, 3_000_000);
    // The payer finds its share in what the exit says the mint signed.
    let view = view(&w.site, &kept(&w, &payer), None);
    assert_eq!((view["state"].as_str(), view["closed"]["balance"].as_u64()), (Some("collected"), Some(6)));
    assert_eq!(payer.takes_its_share(&view).await, 94);
    // And the operator sees it.
    let listed = crate::admin::of_the_site(&w.site, "channels").await.unwrap();
    assert!(listed.contains(&format!("channel-mint {} 0 ", w.mint)), "{listed}");
    assert!(listed.contains(&format!("channel {} collected ", payer.id())) && listed.ends_with("ok 1\n"), "{listed}");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_channel_this_exit_takes_is_opened() {
    let w = world(0).await;
    tested(&w);
    let now = unix_now();
    let other_key = SecretKey::generate().public_key();
    type Change = Box<dyn FnOnce(&mut Params)>;
    let not_taken: [(&str, Change); 6] = [
        ("another mint", Box::new(|p| p.mint = "https://another.example".into())),
        ("another key", Box::new(move |p| p.receiver = other_key)),
        ("too soon to expire", Box::new(move |p| p.expiry = now + LEAST_LIFE - 60)),
        ("too late to expire", Box::new(move |p| p.expiry = now + MOST_LIFE + 600)),
        ("a limit on outputs", Box::new(|p| p.largest = 64)),
        ("too much", Box::new(|p| p.capacity = MOST_CAPACITY + 1)),
    ];
    let good = Payer::locks(&w, 64).await;
    for (what, change) in not_taken {
        // The parameters alone are refused: nothing was locked for them.
        let mut params = good.channel.params().clone();
        change(&mut params);
        let asked =
            json!({ "params": params.to_json(), "funding": good.funding, "balance": 0, "signature": good.signs(0) });
        assert!(matches!(post(&w.site, caller(), &asked).await, Err(Fault::NotTaken(_))), "{what}");
    }
    // What is locked is another channel's, or not all of it, or nothing.
    let other = Payer::locks(&w, 64).await;
    for (what, funding) in [
        ("another channel's", json!(other.funding)),
        ("a part", json!(good.funding[1..])),
        ("nothing", json!([])),
        ("too many", json!(vec![good.funding[0].clone(); MOST_PROOFS + 1])),
    ] {
        let mut asked = good.opening(0);
        asked["funding"] = funding;
        assert!(matches!(post(&w.site, caller(), &asked).await, Err(Fault::Wrong(_))), "{what}");
    }
    // A first balance nobody signed, or beyond the channel.
    let mut asked = good.opening(0);
    asked["balance"] = json!(3);
    assert!(matches!(post(&w.site, caller(), &asked).await, Err(Fault::Wrong(_))));
    asked["balance"] = json!(65);
    assert!(matches!(post(&w.site, caller(), &asked).await, Err(Fault::Wrong(_))));
    // What is no request at all.
    for bad in [json!([]), json!({ "params": 7 }), json!({ "channel": "../x", "balance": 1, "signature": "" })] {
        assert!(matches!(post(&w.site, caller(), &bad).await, Err(Fault::Bad(_) | Fault::NoChannel)), "{bad}");
    }
    // A package key that opens nothing.
    let mut asked = good.opening(0);
    asked["key"] = json!("ab".repeat(32));
    assert_eq!(post(&w.site, caller(), &asked).await, Err(Fault::NoKey));
    assert!(w.site.store.channels_live().unwrap().is_empty(), "nothing of all that was kept");

    // An address the exit cannot serve by a package of its own.
    w.seats.lock().unwrap().insert(caller(), "static".into());
    assert!(matches!(good.opens(&w, 0).await, Err(Fault::Order(orders::Fault::Listed))));
    w.seats.lock().unwrap().clear();
    // Two for one address, and no third.
    good.opens(&w, 0).await.unwrap();
    other.opens(&w, 0).await.unwrap();
    let third = Payer::locks(&w, 64).await;
    assert_eq!(third.opens(&w, 0).await, Err(Fault::TooMany));
    // Counted where it is kept, too: requests at once do not each find room.
    let new = NewChannel {
        id: &third.id(),
        buyer: caller(),
        mint: &w.mint,
        params: "{}",
        funding: "[]",
        capacity: 64,
        expiry: 0,
        closes: 0,
        target: None,
        signature: None,
        state: crate::store::OPEN,
        fund: None,
    };
    assert!(!w.site.store.channel_open(&new, FOR_ONE, IN_ALL, 0).unwrap());
    assert!(
        !w.site.store.channel_open(&NewChannel { buyer: "fd77::8".parse().unwrap(), ..new }, FOR_ONE, 2, 0).unwrap()
    );
    // The same sent again is the same channel, to its payer alone.
    assert_eq!(good.opens(&w, 0).await.unwrap()["channel"], good.id());
    assert_eq!(post(&w.site, "fd77::8".parse().unwrap(), &good.opening(0)).await, Err(Fault::NoChannel));
    assert_eq!(w.site.store.channels_live().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_pays_into_a_package_by_its_key() {
    let w = world(0).await;
    tested(&w);
    let bought = w.buy("fd77::9", "small", &w.token(64).await, None).await.unwrap();
    let key = bought.settled.key.unwrap();
    let before = bought.settled.package;
    let payer = Payer::locks(&w, 64).await;
    let mut asked = payer.opening(4);
    asked["key"] = json!(key);
    let opened = post(&w.site, caller(), &asked).await.unwrap();
    // Added to that package: its payer is not put into it, and no key is said.
    assert_eq!(opened["package"], before.id);
    assert!(opened.get("key").is_none());
    let after = w.site.store.package(&before.id).unwrap().unwrap();
    assert_eq!(after.granted, before.granted + 2_000_000);
    assert_eq!(after.members, before.members);
    // It lasts as long as the channel at the least.
    assert_eq!(after.until, before.until.max(payer.channel.params().expiry));

    // A package that is taken back meanwhile: what is paid then is not
    // paid for nothing, and makes one of the payer's own.
    w.site.store.revoke(&before.id).unwrap();
    let paid = payer.pays(&w, 6).await.unwrap();
    assert_ne!(paid["package"], before.id);
    assert!(paid["key"].is_string());
    assert_eq!(w.site.store.package_of(caller()).unwrap().unwrap().granted, 1_000_000);
    // Sent again as it was opened, a channel that made its own package
    // says a new key, and the one before opens nothing.
    let first = paid["key"].as_str().unwrap().to_string();
    let again = post(&w.site, caller(), &asked).await.unwrap();
    let second = again["key"].as_str().unwrap().to_string();
    assert_ne!(first, second);
    assert!(w.site.store.package_with_key(&first).unwrap().is_none());
    assert!(w.site.store.package_with_key(&second).unwrap().is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_is_taken_to_the_mint_when_it_is_time() {
    let w = world(0).await;
    tested(&w);
    // Used up: at once.
    let used_up = Payer::locks(&w, 8).await;
    used_up.opens(&w, 8).await.unwrap();
    through(&w).await;
    assert_eq!((kept(&w, &used_up).state.as_str(), w.holds().await), (store::COLLECTED, 8));

    // At half its life, or twelve hours, and never close to its expiry.
    assert_eq!(closes(1000, 1000 + 7200), 1000 + 3600);
    assert_eq!(closes(1000, 1000 + 7 * 86_400), 1000 + 12 * 3600);
    assert_eq!(closes(1000, 1000 + 2000), 1000 + 200);
    let aging = Payer::locks(&w, 64).await;
    aging.opens(&w, 3).await.unwrap();
    assert_eq!(round(&w.site).await, 0);
    assert_eq!(kept(&w, &aging).state, store::OPEN);
    w.site.store.change("UPDATE channels SET closes = 1 WHERE state = 'open'");
    through(&w).await;
    assert_eq!((kept(&w, &aging).state.as_str(), w.holds().await), (store::COLLECTED, 11));

    // One that paid nothing is left to expire when its time comes: the
    // mint is not asked, and its payer takes everything back afterwards.
    let idle = Payer::locks(&w, 64).await;
    idle.opens(&w, 0).await.unwrap();
    w.site.store.change("UPDATE channels SET closes = 1 WHERE state = 'open'");
    through(&w).await;
    let ended = kept(&w, &idle);
    assert_eq!((ended.state.as_str(), ended.signatures), (store::EMPTY, None));
    assert_eq!(w.the_mint().spent(&idle.funding).await.unwrap(), 0);
    assert_eq!(idle.pays(&w, 1).await, Err(Fault::Closed));

    // One that paid nothing and whose payer asks: closed at the mint, so
    // that the payer has everything back now and not at the expiry.
    let leaving = Payer::locks(&w, 64).await;
    leaving.opens(&w, 0).await.unwrap();
    post(&w.site, caller(), &json!({ "channel": leaving.id(), "close": true })).await.unwrap();
    through(&w).await;
    let ended = kept(&w, &leaving);
    assert_eq!((ended.state.as_str(), ended.arrived), (store::EMPTY, 0));
    assert_eq!(leaving.takes_its_share(&view(&w.site, &ended, None)).await, 64);
    assert_eq!(w.holds().await, 11);
    // Nothing is kept at hand of a channel that ended, however it ended.
    round(&w.site).await;
    assert!(w.site.desk.as_ref().unwrap().channels.known().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closing_swap_whose_answer_is_lost_is_asked_about() {
    let w = world(0).await;
    tested(&w);
    let payer = Payer::locks(&w, 64).await;
    payer.opens(&w, 5).await.unwrap();
    post(&w.site, caller(), &json!({ "channel": payer.id(), "close": true })).await.unwrap();

    // The mint takes the swap and its answer never arrives: written down,
    // and nothing concluded.
    w.proxy.lose_swap_answers();
    assert_eq!(round(&w.site).await, 1);
    let closing = kept(&w, &payer);
    assert_eq!(closing.state, store::CLOSING);
    assert!(closing.request.is_some() && closing.signatures.is_none());
    assert_eq!(payer.pays(&w, 9).await, Err(Fault::Closed));
    assert_eq!(w.holds().await, 0);
    // Asked again while the mint cannot be heard: still nothing concluded.
    w.proxy.go_away();
    assert_eq!(round(&w.site).await, 1);
    assert_eq!(kept(&w, &payer).state, store::CLOSING);
    // The mint says what was locked is spent, and what it signed for it.
    w.proxy.pass();
    through(&w).await;
    assert_eq!((kept(&w, &payer).state.as_str(), w.holds().await), (store::COLLECTED, 5));
    assert_eq!(payer.takes_its_share(&view(&w.site, &kept(&w, &payer), None)).await, 59);

    // A mint that refuses the swap: tried again, and taken when it is.
    let second = Payer::locks(&w, 64).await;
    second.opens(&w, 7).await.unwrap();
    post(&w.site, caller(), &json!({ "channel": second.id(), "close": true })).await.unwrap();
    w.proxy.refuse_swaps();
    assert_eq!(round(&w.site).await, 1);
    assert_eq!(round(&w.site).await, 1);
    assert_eq!(kept(&w, &second).state, store::CLOSING);
    w.proxy.pass();
    through(&w).await;
    assert_eq!((kept(&w, &second).state.as_str(), w.holds().await), (store::COLLECTED, 12));
}

#[tokio::test(flavor = "multi_thread")]
async fn what_was_locked_and_is_spent_otherwise_is_lost_and_said() {
    let w = world(0).await;
    tested(&w);
    let payer = Payer::locks(&w, 64).await;
    payer.opens(&w, 5).await.unwrap();
    // What is locked is spent by another swap than the one the exit will
    // write down: here one at an earlier balance, which only a mint that
    // does not hold a channel, or the payer after the expiry, could bring
    // about.
    let earlier = payer.channel.sign(&payer.funding, 1, &payer.key).unwrap();
    let theirs = Channel::between(payer.channel.params().clone(), payer.keyset.clone(), &w.the_mint().channel_key());
    let other =
        theirs.unwrap().close(&payer.funding, 1, &earlier, &w.the_mint().channel_key(), payer.keyset.id).unwrap();
    payer.mint.post_swap(other).await.unwrap();

    post(&w.site, caller(), &json!({ "channel": payer.id(), "close": true })).await.unwrap();
    through(&w).await;
    let lost = kept(&w, &payer);
    assert_eq!((lost.state.as_str(), lost.arrived), (store::LOST, 0));
    assert_eq!((w.holds().await, w.site.store.sold(&w.mint).unwrap()), (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_at_a_mint_that_takes_fees() {
    let w = world(400).await;
    tested(&w);
    let payer = Payer::locks(&w, 500).await;
    payer.opens(&w, 61).await.unwrap();
    post(&w.site, caller(), &json!({ "channel": payer.id(), "close": true })).await.unwrap();
    through(&w).await;
    // The exit has the balance, or a little more, after the fee of taking
    // it into the wallet; and the payer the rest, after its own.
    let closed = kept(&w, &payer);
    assert_eq!(closed.state, store::COLLECTED);
    assert!((61..=64).contains(&closed.arrived), "{}", closed.arrived);
    assert_eq!(w.holds().await, closed.arrived);
    let rest = payer.takes_its_share(&view(&w.site, &closed, None)).await;
    assert!(rest >= 500 - 64 - 3, "{rest}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mint_is_tested_before_a_channel_is_taken_there() {
    let mut w = world(0).await;
    // The test's two channels, with lives a test can wait for.
    {
        let site = std::sync::Arc::get_mut(&mut w.site).unwrap();
        let desk = std::sync::Arc::get_mut(site.desk.as_mut().unwrap()).unwrap();
        desk.channels.test_lives = (20, 3);
    }
    let desk = w.site.desk.as_ref().unwrap().clone();
    let mint = w.the_mint().clone();
    let tested = || w.site.store.channel_test(&w.mint).unwrap();
    let finished = || async {
        for _ in 0..200 {
            if !desk.channels.is_testing(&mint.name) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the test did not end");
    };

    // An empty wallet cannot make it: said, and no channel is taken.
    test::due(&w.site).await;
    assert!(!desk.channels.is_testing(&mint.name) && tested().is_none());
    assert!(test::line(&w.site, &desk, &mint).contains("the wallet holds 0 sat"));
    assert_eq!(terms(&w.site), None);

    // With enough in it, but a mint that cannot be asked: not made, which
    // says nothing of the mint; and the ecash that left the wallet for it
    // is back.
    w.buy("fd77::9", "big", &w.token(1500).await, None).await.unwrap();
    assert_eq!(w.holds().await, 1500);
    w.proxy.refuse_swaps();
    test::due(&w.site).await;
    finished().await;
    let not_made = tested().unwrap();
    assert_eq!(not_made.state, "failed");
    assert!(not_made.said.contains("could not be made"), "{}", not_made.said);
    assert_eq!(terms(&w.site), None);
    w.proxy.pass();
    for _ in 0..5 {
        w.site.store.change("UPDATE channel_tests SET at = 0");
        test::home(&w.site, &desk, &mint).await;
        if tested().unwrap().material.is_none() {
            break;
        }
    }
    assert_eq!((tested().unwrap().material, w.holds().await), (None, 1500));

    // Made: both channels, one closed and one left to expire, and
    // everything back in the wallet (this mint takes no fee).
    w.site.store.change("UPDATE channel_tests SET at = 0");
    test::due(&w.site).await;
    assert!(desk.channels.is_testing(&mint.name));
    finished().await;
    let passed = tested().unwrap();
    assert_eq!((passed.state.as_str(), passed.said.as_str(), passed.version.clone()), ("passed", "", mint.version()));
    assert!(terms(&w.site).is_some() && w.site.methods().contains(&"channel".to_string()));
    assert!(test::line(&w.site, &desk, &mint).contains("channels are taken"));
    // The channel that was closed pays both its shares back at once; the
    // rest of what the test locked is home after the longer expiry.
    for _ in 0..40 {
        if tested().unwrap().material.is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        test::home(&w.site, &desk, &mint).await;
    }
    assert_eq!((tested().unwrap().material, w.holds().await), (None, 1500));
    // And nothing of it is counted as under way any more.
    assert_eq!(mint.balance().await.unwrap(), (1500, 0));
    // Not made a second time for the same version; and a start finds what
    // was written down.
    test::due(&w.site).await;
    assert!(!desk.channels.is_testing(&mint.name));
    let restarted = w.as_exit("npub1exit", |_| {});
    assert_eq!(terms(&restarted), None);
    test::due(&restarted).await;
    assert!(terms(&restarted).is_some());
}

#[test]
fn a_request_for_a_channel_is_json_from_here() {
    let config = crate::config::Config::from_settings(&crate::config::settings(
        "ACCESS=paid\nPRICE_MSAT_PER_GB=2000000\nPACKAGES=1gb:1GB:1500:30\n",
    ));
    let exit = crate::terms::Exit {
        npub: "npub1exit".into(),
        address: "fd00::e".parse().unwrap(),
        name: String::new(),
        about: String::new(),
        country: None,
    };
    let store = Arc::new(crate::store::Store::in_memory());
    let site = Site::new(config.unwrap().unwrap(), exit, store, crate::sync::Seats::default(), Arc::default());
    let request = |method: &str, path: &str| {
        Request::builder().method(method).uri(path).header("host", "npub1exit.fips:5170").body(()).unwrap()
    };
    let status = |answer: Answer| match answer {
        Answer::Now(response) => response.status(),
        _ => StatusCode::OK,
    };
    let caller = caller();
    assert_eq!(status(route(&site, caller, &request("GET", "/v1/channel"), true, b"")), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(status(route(&site, caller, &request("POST", "/v1/channel"), false, b"{}")), StatusCode::FORBIDDEN);
    assert_eq!(
        status(route(&site, caller, &request("POST", "/v1/channel"), true, b"not json")),
        StatusCode::BAD_REQUEST
    );
    assert!(matches!(route(&site, caller, &request("POST", "/v1/channel"), true, b"{}"), Answer::Channel(_)));
    let id = "ab".repeat(32);
    assert_eq!(
        status(route(&site, caller, &request("GET", &format!("/v1/channel/{id}")), true, b"")),
        StatusCode::NOT_FOUND
    );
    assert_eq!(status(route(&site, caller, &request("GET", "/v1/channel/../terms"), true, b"")), StatusCode::NOT_FOUND);
    assert_eq!(
        status(route(&site, caller, &request("POST", &format!("/v1/channel/{id}")), true, b"")),
        StatusCode::METHOD_NOT_ALLOWED
    );
}

// ---- funded by the exit, from a token --------------------------------------

/// A payer with ecash and no internet: it makes a channel's parameters and
/// hands the exit a token and outputs for its change, and the exit funds
/// the channel. What it would lock is not locked yet.
struct Funder {
    key: SecretKey,
    channel: Channel,
    keyset: Keyset,
}

impl Funder {
    async fn new(w: &World, capacity: u64) -> Funder {
        let keyset = w.the_mint().channel_keyset(None).await.unwrap();
        let key = SecretKey::generate();
        let now = unix_now();
        let params = Params {
            mint: w.mint.clone(),
            unit: "sat".into(),
            capacity,
            funding: funding_for(&keyset, 0, capacity).unwrap(),
            keyset: keyset.id,
            fee_ppk: keyset.fee_ppk,
            largest: 0,
            sender: key.public_key(),
            receiver: w.the_mint().channel_key().public_key(),
            setup: now,
            expiry: now + 6 * 3600,
        };
        let channel = Channel::between(params, keyset.clone(), &key).unwrap();
        Funder { key, channel, keyset }
    }

    /// Ask the exit to fund it from `token`, with outputs for `change` sat
    /// of change: the request, and what unblinds the change.
    fn asking(&self, token: &str, change: u64) -> (Value, PreMintSecrets) {
        let secrets = fresh(&self.keyset, change);
        let asked = json!({
            "params": self.channel.params().to_json(),
            "fund": {"token": token, "change": {"outputs": secrets.blinded_messages()}},
        });
        (asked, secrets)
    }

    /// What it locks, as the exit's answer gives it, checked as a payee
    /// checks what is locked: the payer signs by these.
    fn locked(&self, view: &Value) -> Vec<Proof> {
        let funding: Vec<Proof> = serde_json::from_value(view["funding"].clone()).unwrap();
        self.channel.check_funding(&funding).unwrap();
        funding
    }

    /// From here on, a payer like any other.
    fn payer(self, w: &World, funding: Vec<Proof>) -> Payer {
        let mint = HttpClient::new(MintUrl::from_str(&w.mint).unwrap(), None);
        Payer { key: self.key, channel: self.channel, funding, keyset: self.keyset, mint }
    }
}

/// The change a view gives, unblinded and redeemed at the mint: in sat.
async fn redeem_change(w: &World, view: &Value, secrets: &PreMintSecrets, keyset: &Keyset) -> u64 {
    let signatures: Vec<BlindSignature> = serde_json::from_value(view["change"]["signatures"].clone()).unwrap();
    let keys = cdk::nuts::Keys::new(keyset.keys.iter().map(|(amount, key)| (Amount::from(*amount), *key)).collect());
    let proofs = cdk::dhke::construct_proofs(signatures, secrets.rs(), secrets.secrets(), &keys).unwrap();
    let buyer = fips_exit_test_mint::wallet(&w.direct).await.unwrap();
    buyer.receive_proofs(proofs, cdk::wallet::ReceiveOptions::default(), None, None).await.unwrap().to_u64()
}

/// A channel funded by the exit from a token worth more than what it
/// locks: the payer gets what is locked and its change, signs its first
/// balance, pays, and the channel closes and pays the exit, as any other.
#[tokio::test(flavor = "multi_thread")]
async fn a_channel_is_funded_from_a_token_and_the_change_given_back() {
    for fee_ppk in [0, 100] {
        let w = world(fee_ppk).await;
        tested(&w);
        let funder = Funder::new(&w, 64).await;
        let token = w.token(500).await;
        let (parsed, _) = crate::wallet::parse(&token).unwrap();
        let fee = w.the_mint().look(&parsed).await.unwrap().fee;
        let change = 500 - fee - funder.channel.params().funding;
        let (asked, secrets) = funder.asking(&token, change);
        let view = post(&w.site, caller(), &asked).await.unwrap();
        assert_eq!((view["state"].as_str(), view["balance"].as_u64()), (Some("open"), Some(0)));
        let keyset = funder.keyset.clone();
        let funding = funder.locked(&view);
        assert_eq!(
            redeem_change(&w, &view, &secrets, &keyset).await,
            change - (fee_ppk * secrets.secrets().len() as u64).div_ceil(1000)
        );
        // Sent again: the same answer, nothing funded twice.
        let again = post(&w.site, caller(), &asked).await.unwrap();
        assert_eq!(again["funding"], view["funding"]);
        assert_eq!(again["change"], view["change"]);
        let payer = funder.payer(&w, funding);
        // Its first balance, signed: what it can be closed with.
        assert!(kept(&w, &payer).signature.is_none());
        payer.opens(&w, 0).await.unwrap();
        assert!(kept(&w, &payer).signature.is_some());
        payer.pays(&w, 32).await.unwrap();
        assert_eq!(kept(&w, &payer).balance, 32);
        post(&w.site, caller(), &json!({"channel": payer.id(), "close": true})).await.unwrap();
        through(&w).await;
        assert_eq!(kept(&w, &payer).state, store::COLLECTED);
    }
}

/// The answer to the funding swap is lost: the mint is asked what it
/// signed, and the channel is funded from that. While the mint is away it
/// is being funded, and nothing can be paid on it; then the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_channel_whose_funding_answer_was_lost_is_funded_all_the_same() {
    let w = world(0).await;
    tested(&w);
    let funder = Funder::new(&w, 64).await;
    let change = 500 - funder.channel.params().funding;
    let (asked, secrets) = funder.asking(&w.token(500).await, change);
    w.proxy.lose_swap_answers();
    let view = post(&w.site, caller(), &asked).await.unwrap();
    assert_eq!(view["state"], "open");
    assert_eq!(redeem_change(&w, &view, &secrets, &funder.keyset.clone()).await, change);
    w.proxy.pass();
    let funder = Funder::new(&w, 64).await;
    let (asked, secrets) = funder.asking(&w.token(500).await, change);
    w.proxy.lose_a_swap_answer_and_go_away();
    assert_eq!(post(&w.site, caller(), &asked).await, Err(Fault::Order(orders::Fault::NotYet)));
    let id = funder.channel.id().to_string();
    assert_eq!(w.site.store.channel(&id).unwrap().unwrap().state, store::FUNDING);
    let pay = json!({"channel": id, "balance": 0, "signature": "x"});
    assert_eq!(post(&w.site, caller(), &pay).await, Err(Fault::Order(orders::Fault::NotYet)));
    w.proxy.pass();
    round(&w.site).await;
    let view = post(&w.site, caller(), &asked).await.unwrap();
    assert_eq!(view["state"], "open");
    funder.locked(&view);
    assert_eq!(redeem_change(&w, &view, &secrets, &funder.keyset.clone()).await, change);
}

/// A token spent elsewhere, or change that is not the rest: nothing is
/// funded or kept, and the token is its sender's where it was untouched.
#[tokio::test(flavor = "multi_thread")]
async fn a_channel_is_not_funded_from_a_token_that_is_not_right() {
    let w = world(0).await;
    tested(&w);
    let funder = Funder::new(&w, 64).await;
    let token = w.token(500).await;
    let (asked, _) = funder.asking(&token, 7);
    assert!(matches!(post(&w.site, caller(), &asked).await, Err(Fault::Order(orders::Fault::Change(_)))));
    let big = w.token(funder.channel.params().funding * 10 + 1).await;
    let (asked, _) = funder.asking(&big, funder.channel.params().funding * 9 + 1);
    assert!(matches!(post(&w.site, caller(), &asked).await, Err(Fault::Order(orders::Fault::Change(_)))));
    assert!(w.still_good(&token).await, "spent by its sender, here");
    let (asked, _) = funder.asking(&token, 500 - funder.channel.params().funding);
    assert!(matches!(post(&w.site, caller(), &asked).await, Err(Fault::Order(orders::Fault::Refused(_)))));
    assert!(w.site.store.channels(10).unwrap().is_empty(), "nothing is kept");
    // Not at a mint that does not prove its signatures.
    w.the_mint().set_gives_change(false);
    let (asked, _) = funder.asking(&w.token(500).await, 500 - funder.channel.params().funding);
    assert!(matches!(post(&w.site, caller(), &asked).await, Err(Fault::NotTaken(_))));
}

/// A paused exit opens no channel, funds none (the token its sender's),
/// and takes no more on one that is open, whose package is paused, not
/// over; what it took before is answered as before.
#[tokio::test(flavor = "multi_thread")]
async fn a_paused_exit_opens_no_channel_and_funds_none() {
    let w = world(0).await;
    tested(&w);
    let paused = |result: Result<Value, Fault>| matches!(result, Err(Fault::Order(orders::Fault::Paused)));
    let open = Payer::locks(&w, 64).await;
    open.opens(&w, 8).await.unwrap();
    w.site.store.pause(unix_now()).unwrap();
    let payer = Payer::locks(&w, 64).await;
    assert!(paused(payer.opens(&w, 8).await));
    let funder = Funder::new(&w, 64).await;
    let token = w.token(500).await;
    let (asked, _) = funder.asking(&token, 500 - funder.channel.params().funding);
    assert!(paused(post(&w.site, caller(), &asked).await));
    assert!(w.still_good(&token).await, "spent by its sender, here");
    assert!(paused(open.pays(&w, 16).await));
    let view = open.pays(&w, 8).await.unwrap();
    assert_eq!((view["balance"].as_u64(), view["standing"].as_str()), (Some(8), Some("paused")), "{view}");
    assert_eq!(view["paused"], true);
    w.site.store.resume(unix_now()).unwrap();
    assert_eq!(payer.opens(&w, 8).await.unwrap()["standing"], "live");
    let view = open.pays(&w, 16).await.unwrap();
    assert_eq!((view["balance"].as_u64(), view.get("paused")), (Some(16), None));
}

/// Two requests to fund the same channel at once: one token is sent to
/// the mint, the other request is answered as one sent again, and its
/// token is its sender's.
#[tokio::test(flavor = "multi_thread")]
async fn a_channel_is_funded_once_from_two_requests_at_once() {
    let w = world(0).await;
    tested(&w);
    let funder = Funder::new(&w, 64).await;
    let change = 500 - funder.channel.params().funding;
    let (one, _) = funder.asking(&w.token(500).await, change);
    let two_token = w.token(500).await;
    let (two, _) = funder.asking(&two_token, change);
    let (first, second) = tokio::join!(post(&w.site, caller(), &one), post(&w.site, caller(), &two));
    let funded = [&first, &second].iter().filter(|said| said.is_ok()).count();
    assert!(funded >= 1, "{first:?} {second:?}");
    let id = funder.channel.id().to_string();
    assert_eq!(w.site.store.channel(&id).unwrap().unwrap().state, store::OPEN);
    // Of the two tokens, one is spent: the other is its sender's.
    let one_token = one["fund"]["token"].as_str().unwrap().to_string();
    assert!(w.still_good(&one_token).await != w.still_good(&two_token).await);
}

/// A payer that had the funding outputs signed itself, and then asks the
/// exit to fund the channel from a token: the channel is funded, by what
/// the payer locked, and the token is untouched, with no change given.
#[tokio::test(flavor = "multi_thread")]
async fn a_channel_its_payer_locked_itself_is_open_and_the_token_untouched() {
    let w = world(0).await;
    tested(&w);
    let payer = Payer::locks(&w, 64).await;
    let token = w.token(500).await;
    let asked = json!({
        "params": payer.channel.params().to_json(),
        "fund": {"token": token, "change": {"outputs": fresh(&payer.keyset, 500 - payer.channel.params().funding).blinded_messages()}},
    });
    let view = post(&w.site, caller(), &asked).await.unwrap();
    assert_eq!(view["state"], "open");
    assert!(view.get("change").is_none());
    let funding: Vec<Proof> = serde_json::from_value(view["funding"].clone()).unwrap();
    assert_eq!(funding, payer.funding);
    assert!(w.still_good(&token).await, "the token was not taken");
    payer.opens(&w, 0).await.unwrap();
    payer.pays(&w, 16).await.unwrap();
    assert_eq!(kept(&w, &payer).balance, 16);
}

/// A channel that paid since the round looked at it is not ended as empty.
#[tokio::test(flavor = "multi_thread")]
async fn a_channel_paid_meanwhile_is_not_ended_as_empty() {
    let w = world(0).await;
    tested(&w);
    let payer = Payer::locks(&w, 64).await;
    payer.opens(&w, 0).await.unwrap();
    payer.pays(&w, 16).await.unwrap();
    assert!(!w.site.store.channel_end_empty(&payer.id(), unix_now()).unwrap());
    assert_eq!(kept(&w, &payer).state, store::OPEN);
    let other = Payer::locks(&w, 64).await;
    other.opens(&w, 0).await.unwrap();
    // Signed at nothing, and nobody asked: it ends.
    assert!(w.site.store.channel_end_empty(&other.id(), unix_now()).unwrap());
}

/// Under a carrier's room (a phone's session): channels are offered while
/// one can live its two hours in it, end by its end, and are paid into up
/// to its bytes. Before the service stops, what they paid is collected.
#[tokio::test(flavor = "multi_thread")]
async fn under_a_room_a_channel_ends_in_it_and_is_closed_as_the_service_stops() {
    let w = world(0).await;
    let start = unix_now();
    let room = crate::carrier::Room { until: start + 4 * 3600, bytes: 3_000_000 };
    let (site, roomy) = w.with_room(room);
    let mint = w.the_mint();
    let desk = site.desk.clone().unwrap();
    desk.channels.passed(&mint.name, &mint.version());
    let set = |room| *roomy.room.lock().unwrap() = Some(room);

    let life = terms(&site).unwrap().life_most;
    assert!((4 * 3600 - SALE_MARGIN - 60..=4 * 3600 - SALE_MARGIN).contains(&life), "{life}");
    assert!(site.methods().contains(&"channel".to_string()));
    assert!(crate::admin::command(&site, "terms").await.contains(r#""channel""#));
    set(crate::carrier::Room { until: start + LEAST_LIFE + CHOICE, ..room });
    assert_eq!(terms(&site), None, "none a payer could choose");
    set(crate::carrier::Room { bytes: 0, ..room });
    assert_eq!(terms(&site), None, "nothing left to carry");
    set(room);

    let post = async |payer: &Payer, balance: u64, opening: bool| {
        tokio::time::sleep(APART).await;
        let asked = match opening {
            true => payer.opening(balance),
            false => json!({ "channel": payer.id(), "balance": balance, "signature": payer.signs(balance) }),
        };
        super::post(&site, caller(), &asked).await
    };
    let long = Payer::locks(&w, 100).await;
    assert!(matches!(post(&long, 0, true).await, Err(Fault::NotTaken(_))), "it expires after the room's end");
    let payer = Payer::locks_with(&w, 100, |params| params.expiry = start + 3 * 3600).await;
    post(&payer, 0, true).await.unwrap();
    // 2 sat are a megabyte: three fit, and not four.
    let paid = post(&payer, 6, false).await.unwrap();
    assert_eq!(paid["left"], 3_000_000);
    let more = post(&payer, 8, false).await;
    assert_eq!(more, Err(Fault::NoRoom { balance: 6, most: 6 }), "what is refused is not taken");
    assert_eq!((kept(&w, &payer).balance, &paid["balance_most"]), (6, &json!(6)));
    assert_eq!(terms(&site), None, "all of it is owed");
    let package = kept(&w, &payer).package.unwrap();
    assert!(site.store.package(&package).unwrap().unwrap().until <= room.until);

    // Closed, whether its keeper runs or not; and nothing is paid into it
    // or opened after that, though an opening sent again is answered.
    let idle = Payer::locks_with(&w, 100, |params| params.expiry = start + 3 * 3600).await;
    set(crate::carrier::Room { bytes: 10_000_000, ..room });
    assert_eq!(terms(&site).unwrap().capacity_most, 14, "seven megabytes more");
    let first = post(&idle, 16, true).await;
    assert_eq!(first, Err(Fault::NoRoom { balance: 0, most: 14 }));
    assert!(site.store.channel(&idle.id()).unwrap().is_none(), "a first balance refused opens nothing");
    assert_eq!(site.store.channels_counted(caller()).unwrap().0, 1, "nor takes a place");
    post(&idle, 0, true).await.unwrap();
    assert_eq!(close_all(&site, Duration::from_secs(20)).await, Ok(0));
    assert_eq!((kept(&w, &payer).state.as_str(), kept(&w, &payer).arrived), (store::COLLECTED, 6));
    assert_eq!(terms(&site), None, "none is taken any more");
    assert_eq!(post(&idle, 2, false).await, Err(Fault::Order(orders::Fault::Paused)));
    assert_eq!(post(&idle, 0, true).await.unwrap()["channel"], idle.id());
}

/// The mint is away as the service is to stop: it is looked for, and its
/// channels closed once it is there; and nothing is left at work after the
/// time given is over.
#[tokio::test(flavor = "multi_thread")]
async fn as_the_service_stops_a_mint_that_was_away_is_looked_for() {
    let w = world(0).await;
    let mint = w.the_mint();
    w.site.desk.as_ref().unwrap().channels.passed(&mint.name, &mint.version());
    let payer = Payer::locks(&w, 100).await;
    super::post(&w.site, caller(), &payer.opening(6)).await.unwrap();
    // Another paid nothing, and its payer wants it back.
    let idle = Payer::locks(&w, 100).await;
    super::post(&w.site, caller(), &idle.opening(0)).await.unwrap();
    super::post(&w.site, caller(), &json!({ "channel": idle.id(), "close": true })).await.unwrap();
    w.proxy.go_away();
    assert!(w.the_mint().reach().await.is_err() && !w.the_mint().ready());
    assert_eq!(close_all(&w.site, Duration::from_secs(2)).await, Ok(1), "kept for the next run");
    assert_eq!(kept(&w, &payer).balance, 6);
    let back = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        w.proxy.pass();
    };
    let (left, ()) = tokio::join!(close_all(&w.site, Duration::from_secs(20)), back);
    assert_eq!((left, kept(&w, &payer).state.as_str()), (Ok(0), store::COLLECTED));
    assert!(site_ended(&w, &idle), "closed for its payer, in the same time");
}

fn site_ended(w: &World, payer: &Payer) -> bool {
    ![store::OPEN, store::FUNDING].contains(&kept(w, payer).state.as_str())
}

/// The first request for a channel is cut off and goes on; the one sent
/// again waits for it, and is told what became of it.
#[tokio::test(flavor = "multi_thread")]
async fn an_opening_sent_again_meanwhile_is_not_turned_away() {
    let w = world(0).await;
    let mint = w.the_mint();
    w.site.desk.as_ref().unwrap().channels.passed(&mint.name, &mint.version());
    let payer = Payer::locks(&w, 100).await;
    let opening = payer.opening(0);
    let (first, second) =
        tokio::join!(super::post(&w.site, caller(), &opening), super::post(&w.site, caller(), &opening));
    assert_eq!((&first.unwrap()["channel"], &second.unwrap()["channel"]), (&json!(payer.id()), &json!(payer.id())));
}

/// A mint's test is under way as the service is to stop: it is cut off,
/// says nothing of the mint, and none is begun after that.
#[tokio::test(flavor = "multi_thread")]
async fn as_the_service_stops_a_mints_test_is_cut_off() {
    let w = world(0).await;
    let (desk, mint) = (w.site.desk.as_ref().unwrap().clone(), w.the_mint().clone());
    w.buy("fd77::9", "big", &w.token(1500).await, None).await.unwrap();
    test::due(&w.site).await;
    assert!(desk.channels.is_testing(&mint.name));
    // Until it has locked something, and waits for the expiry.
    let made = || w.site.store.channel_test(&w.mint).unwrap().is_some();
    for _ in 0..100 {
        if made() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(made());
    assert_eq!(close_all(&w.site, Duration::from_secs(5)).await, Ok(0));
    assert!(!desk.channels.is_testing(&mint.name) && !desk.channels.is_tested(&mint));
    let left = w.site.store.channel_test(&w.mint).unwrap().unwrap();
    assert!(left.state == "running" && left.material.is_some(), "for the next run to take home: {left:?}");
    // The keeper ends, with no test begun.
    tokio::time::timeout(Duration::from_secs(5), keep(w.site.clone())).await.unwrap();
    assert!(!desk.channels.is_testing(&mint.name));
}
