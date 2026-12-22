use std::num::NonZeroU32;
use std::str::FromStr;
use std::sync::Arc;

use cdk::cdk_database::WalletDatabase;
use cdk::nuts::nut00::KnownMethod;
use cdk::nuts::{CurrencyUnit, PaymentMethod, SecretKey};
use cdk::secret::Secret;
use cdk::wallet::{RateLimitConfig, WalletBuilder};
use fips_exit_test_mint as mint;

use super::*;

const SEED: [u8; 64] = [7; 64];

fn keyset(n: u8) -> Id {
    Id::from_str(&format!("00{n:014x}")).unwrap()
}

fn proofs(keyset: Id, sats: &[u64]) -> Proofs {
    let c = SecretKey::generate().public_key();
    sats.iter().map(|sat| Proof::new((*sat).into(), keyset, Secret::generate(), c)).collect()
}

fn sats(these: Option<Proofs>) -> Option<Vec<u64>> {
    these.map(|these| these.iter().map(|proof| proof.amount.to_u64()).collect())
}

#[test]
fn what_fits_is_picked_and_nothing_else() {
    let (now, old, dear) = (keyset(1), keyset(2), keyset(3));
    let fee = |ppk: u64| move |id: &Id| Some(if *id == dear { 2000 } else { ppk });
    let of = |held: &[Proof], ppk, net| sats(pick(held, now, fee(ppk), net, 2));
    let held = proofs(now, &[1, 2, 4, 8, 64, 64]);
    assert_eq!(of(&held, 0, 64), Some(vec![64]));
    assert_eq!(of(&held, 0, 143), Some(vec![64, 64, 8, 4, 2, 1]));
    assert_eq!(of(&held, 0, 16), None, "no such sum is there");
    assert_eq!(of(&held, 0, 144), None, "nor is as much");
    assert_eq!(of(&[], 0, 1), None);
    assert_eq!(of(&proofs(now, &[1; 100]), 0, 65), None, "in more proofs than may be");
    // Two of 8 are as good as one of 16.
    assert_eq!(of(&proofs(now, &[8, 8]), 0, 16), Some(vec![8, 8]));
    // With what redeeming them costs: 64 and 1 for the fee of both.
    assert_eq!(of(&held, 400, 64), Some(vec![64, 1]));
    assert_eq!(of(&held, 1000, 8), Some(vec![8, 2]));
    assert_eq!(of(&held, 1000, 5), None, "4 and 2 or 1 are short, and 8 costs more than it has to");
    // Those of a keyset that is not signed with any more go first.
    let mut both = proofs(now, &[8]);
    both.extend(proofs(old, &[8]));
    assert_eq!(pick(&both, now, fee(0), 8, 0).unwrap()[0].keyset_id, old);
    // Dearer ones do not stand in the way of what fits.
    let mut both = proofs(now, &[8, 8]);
    both.extend(proofs(dear, &[16]));
    let these = pick(&both, now, fee(0), 16, 0).unwrap();
    assert!(these.len() == 2 && these.iter().all(|proof| proof.keyset_id == now));
    // Proofs of a keyset nothing is known of are left alone.
    assert_eq!(sats(pick(&held, now, |_| None, 64, 2)), None);
}

#[test]
fn a_sum_is_split_for_as_little_as_it_can_be() {
    let powers: Vec<u64> = (0..32).map(|power| 1 << power).collect();
    let of = |net: u64, ppk| {
        let split = split(net.into(), &(ppk, powers.clone()).into()).unwrap();
        split.iter().map(|sat| sat.to_u64()).sum::<u64>()
    };
    assert_eq!((of(36, 0), of(36, 400), of(63, 0), of(63, 1000)), (36, 38, 63, 64));
    for (net, ppk) in (1..3000).flat_map(|net| [100, 400, 1000, 2000].map(|ppk| (net, ppk))) {
        let sum = of(net, ppk);
        let worth = |sum: u64| sum.saturating_sub((u64::from(sum.count_ones()) * ppk).div_ceil(1000));
        assert!(worth(sum) >= net && (net..sum).all(|less| worth(less) < net), "{net} at {ppk}: {sum}");
    }
}

#[test]
fn what_is_exchanged_is_enough_and_little_more() {
    let (now, old) = (keyset(1), keyset(2));
    let of = |held: &[Proof], ppk: u64, sum| sats(enough(held, now, |_| Some(ppk), sum));
    let held = proofs(now, &[1024, 256, 64, 2, 1]);
    assert_eq!(of(&held, 0, 3), Some(vec![64]));
    assert_eq!(of(&held, 0, 64), Some(vec![64]));
    assert_eq!(of(&held, 400, 64), Some(vec![256]));
    assert_eq!(of(&held, 0, 1100), Some(vec![1024, 256]));
    assert_eq!(of(&held, 0, 1347), Some(vec![1024, 256, 64, 2, 1]));
    assert_eq!(of(&held, 0, 1348), None);
    assert_eq!(of(&held, 2000, 1342), None, "what is of 1 or 2 sat costs as much");
    // All of many small ones, where all are needed.
    assert_eq!(of(&proofs(now, &[1; 64]), 400, 38).map(|these| these.len()), Some(64));
    assert_eq!(of(&proofs(now, &[1; 64]), 400, 39), None);
    // Of old ones too, that would be enough but for their fee.
    let mut both = proofs(old, &[4, 4]);
    both.extend(proofs(now, &[8]));
    let these = enough(&both, now, |_| Some(400), 8).unwrap();
    assert_eq!(these.len(), 2);
}

struct Held {
    mint: String,
    proxy: mint::Proxy,
    wallet: Wallet,
}

/// A wallet with `sats` at a mint that takes `ppk`, on a way to it that
/// breaks when it is told to.
async fn held(ppk: u64, sats: &[u64]) -> Held {
    let mint = mint::start("127.0.0.1:0".parse().unwrap(), ppk).await.unwrap();
    let proxy = mint::proxy(&mint).await.unwrap();
    let store = Arc::new(cdk_sqlite::wallet::memory::empty().await.unwrap());
    let wallet = Wallet::new(&proxy.url, CurrencyUnit::Sat, store, SEED, None).unwrap();
    // What is exchanged for them costs a fee.
    mint::fill(&wallet, sats.iter().sum::<u64>() + if ppk > 0 { 16 } else { 0 }).await.unwrap();
    let all = wallet.get_unspent_proofs().await.unwrap();
    let split = SplitTarget::Values(sats.iter().map(|sat| (*sat).into()).collect());
    wallet.swap(None, split, all, None, false, false).await.unwrap();
    Held { mint, proxy, wallet }
}

impl Held {
    async fn holds(&self) -> u64 {
        self.wallet.total_balance().await.unwrap().to_u64()
    }

    /// Nothing the wallet counts is spent, and nothing is left unfinished.
    async fn all_is_well(&self) {
        let ys = self.wallet.get_unspent_proofs().await.unwrap().ys().unwrap();
        let said = self.wallet.mint_connector().post_check_state(CheckStateRequest { ys }).await.unwrap();
        assert!(said.states.iter().all(|said| said.state == State::Unspent), "spent proofs are counted");
        assert_eq!(held_back(&self.wallet).await.unwrap(), 0);
        assert_eq!(self.wallet.total_reserved_balance().await.unwrap().to_u64(), 0);
        // Tokens that are out are kept, and nothing else.
        let out = WalletSagaState::Send(SendSagaState::TokenCreated);
        assert!(begun(&self.wallet).await.unwrap().iter().all(|saga| saga.state == out));
    }

    /// A token of `sat` is made, and is worth that to whoever has it.
    async fn gives(&self, sat: u64) {
        let prepared = token(&self.wallet, &SEED, sat, &mut Done::default()).await.unwrap();
        let given = prepared.proofs();
        prepared.confirm(None).await.unwrap();
        let theirs = mint::wallet(&self.mint).await.unwrap();
        let got = theirs.receive_proofs(given, Default::default(), None, None).await.unwrap();
        assert!(got.to_u64() >= sat, "{got} of {sat}");
    }
}

/// The mint's answer to an exchange is lost, and the mint is away or there
/// after it: it is made, nothing is counted twice, and what it cost is said.
#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_whose_answer_was_lost_is_made() {
    for (away, ppk) in [(true, 0), (false, 0), (true, 400), (false, 400)] {
        let w = held(ppk, &[256, 64]).await;
        let holds = w.holds().await;
        match away {
            true => w.proxy.lose_a_swap_answer_and_go_away(),
            false => w.proxy.lose_swap_answers(),
        }
        let mut done = Done::default();
        let tried = token(&w.wallet, &SEED, 100, &mut done).await;
        assert_eq!(tried.is_err(), away, "with the mint there, it is finished at once");
        if away {
            assert_eq!(done, Done::default());
            let back = held_back(&w.wallet).await.unwrap();
            assert!(back > 0 && w.holds().await + back == holds);
            // Asked for in vain, it stays as it is; what is left is spent.
            assert!(!finish(&w.wallet, &SEED, &mut done).await.unwrap());
            assert_eq!((held_back(&w.wallet).await.unwrap(), done), (back, Done::default()));
            let rest = w.wallet.get_unspent_proofs().await.unwrap()[0].amount.to_u64();
            let other = token(&w.wallet, &SEED, rest - ppk.div_ceil(1000), &mut done).await.unwrap();
            other.cancel().await.unwrap();
        } else {
            tried.unwrap().cancel().await.unwrap();
        }
        w.proxy.pass();
        assert!(finish(&w.wallet, &SEED, &mut done).await.unwrap());
        assert_eq!(done, Done { fee: holds - w.holds().await, ..Done::default() });
        assert_eq!(done.fee > 0, ppk > 0);
        w.all_is_well().await;
        w.gives(100).await;
        w.gives(200).await;
        w.all_is_well().await;
    }
}

/// Something on the way answers for the mint, which did the exchange all the
/// same: what it says is not taken for the mint's word.
#[tokio::test(flavor = "multi_thread")]
async fn an_error_from_the_way_is_not_the_mints_word() {
    let w = held(0, &[256, 64]).await;
    w.proxy.answer_swaps_with_an_error();
    w.gives(100).await;
    assert_eq!(w.holds().await, 220);
    w.all_is_well().await;
}

/// The mint was never asked, and does not say anything of it: it may come
/// there yet, and is asked for again until it is known.
#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_the_mint_never_heard_of_is_asked_for_again() {
    let w = held(0, &[256, 64]).await;
    w.proxy.refuse_swaps();
    assert!(token(&w.wallet, &SEED, 3, &mut Done::default()).await.is_err());
    assert!(!finish(&w.wallet, &SEED, &mut Done::default()).await.unwrap());
    assert_eq!(held_back(&w.wallet).await.unwrap(), 64);
    // Long after, it is under way no more.
    for (later, over) in [(ASKED + 1, false), (ASKED, true)] {
        let mut saga = begun(&w.wallet).await.unwrap().remove(0);
        saga.created_at -= later;
        w.wallet.localstore.delete_saga(&saga.id).await.unwrap();
        w.wallet.localstore.add_saga(saga).await.unwrap();
        assert_eq!(finish(&w.wallet, &SEED, &mut Done::default()).await.unwrap(), over);
    }
    assert_eq!(w.holds().await, 320);
    w.all_is_well().await;
    // And another, which the mint hears of the second time.
    assert!(token(&w.wallet, &SEED, 3, &mut Done::default()).await.is_err());
    w.proxy.pass();
    assert!(finish(&w.wallet, &SEED, &mut Done::default()).await.unwrap());
    assert_eq!(w.holds().await, 320);
    w.all_is_well().await;
    w.gives(320).await;
}

/// Neither the library's recovery nor a restore takes from an exchange that
/// was cut off what it holds, whatever becomes of it after.
#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_keeps_what_it_holds() {
    for made in [false, true] {
        let w = held(0, &[256, 64]).await;
        match made {
            true => w.proxy.lose_a_swap_answer_and_go_away(),
            false => w.proxy.refuse_swaps(),
        }
        let mut done = Done::default();
        assert!(token(&w.wallet, &SEED, 3, &mut done).await.is_err());
        // The way back is there, but for swaps.
        w.proxy.refuse_swaps();
        assert_eq!(recover(&w.wallet).await.unwrap().compensated, 0);
        assert_eq!(held_back(&w.wallet).await.unwrap(), 64);
        restore(&w.wallet, &SEED, ANSWER).await.unwrap();
        // Where it was made, that finds what it brought, and what it took.
        let (holds, back) = if made { (320, 0) } else { (256, 64) };
        assert_eq!((w.holds().await, held_back(&w.wallet).await.unwrap()), (holds, back));
        w.proxy.pass();
        assert!(finish(&w.wallet, &SEED, &mut done).await.unwrap());
        assert_eq!((w.holds().await, done), (320, Done::default()));
        w.all_is_well().await;
        // Cut off within a restore, it has nothing to hold any more.
        w.proxy.lose_a_swap_answer_and_go_away();
        assert!(token(&w.wallet, &SEED, 100, &mut done).await.is_err());
        let (saga, _, _) = cut_off(&w.wallet).await.unwrap().remove(0);
        w.wallet.localstore.release_proofs(&saga.id).await.unwrap();
        w.proxy.pass();
        assert!(finish(&w.wallet, &SEED, &mut done).await.unwrap());
        assert_eq!(w.holds().await, 320);
        w.all_is_well().await;
    }
}

/// Proofs the wallet counts and somebody else has spent: they are struck
/// off when the mint refuses them, and the others are spent instead.
#[tokio::test(flavor = "multi_thread")]
async fn spent_proofs_do_not_lock_the_others_away() {
    let w = held(0, &[256, 64]).await;
    let small = w.wallet.get_unspent_proofs().await.unwrap().into_iter().find(|proof| proof.amount == 64.into());
    let theirs = mint::wallet(&w.mint).await.unwrap();
    theirs.receive_proofs(vec![small.unwrap()], Default::default(), None, None).await.unwrap();
    assert_eq!(w.holds().await, 320);
    let mut done = Done::default();
    token(&w.wallet, &SEED, 3, &mut done).await.unwrap().cancel().await.unwrap();
    assert_eq!(done, Done { struck: 64, ..Done::default() });
    assert_eq!(w.holds().await, 256);
    w.all_is_well().await;
    w.gives(3).await;
}

/// A wallet's file that is behind what its seed was used for: the mint has
/// signed before what it is asked for, and refuses. What the wallet gave is
/// not spent, and is its own still; and it is said that it is behind.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_that_is_behind_loses_nothing() {
    let w = held(0, &[256, 64]).await;
    let keyset = w.wallet.active_keyset().await.unwrap().id;
    let before = w.wallet.localstore.increment_keyset_counter(&keyset, 0).await.unwrap();
    // The same sum, exchanged before with the same seed by a copy.
    let store = Arc::new(cdk_sqlite::wallet::memory::empty().await.unwrap());
    let copy = Wallet::new(&w.mint, CurrencyUnit::Sat, store, SEED, None).unwrap();
    copy.active_keyset().await.unwrap();
    copy.localstore.increment_keyset_counter(&keyset, before).await.unwrap();
    let theirs = mint::wallet(&w.mint).await.unwrap();
    mint::fill(&theirs, 64).await.unwrap();
    let theirs = theirs.get_unspent_proofs().await.unwrap();
    let same = SplitTarget::Values(vec![2.into(), 1.into()]);
    copy.receive_proofs(
        theirs,
        cdk::wallet::ReceiveOptions { amount_split_target: same, ..Default::default() },
        None,
        None,
    )
    .await
    .unwrap();

    let mut done = Done::default();
    assert!(token(&w.wallet, &SEED, 3, &mut done).await.is_err());
    assert_eq!(done, Done { behind: true, ..Done::default() });
    assert_eq!(w.holds().await, 320);
    w.all_is_well().await;
}

/// What is in a token that is out is not the wallet's own again for being
/// found at the mint: not where all was found, nor where the mint was away.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_that_is_out_stays_out_when_all_is_found_again() {
    let w = held(0, &[256, 64]).await;
    let prepared = token(&w.wallet, &SEED, 64, &mut Done::default()).await.unwrap();
    let (id, given) = (prepared.operation_id(), prepared.proofs());
    prepared.confirm(None).await.unwrap();
    for there in [true, false] {
        if !there {
            w.proxy.go_away();
        }
        assert_eq!(restore(&w.wallet, &SEED, ANSWER).await.is_ok(), there);
        w.proxy.pass();
        recover(&w.wallet).await.unwrap();
        let its = w.wallet.localstore.get_reserved_proofs(&id).await.unwrap();
        assert_eq!((its.len(), its[0].state), (1, State::PendingSpent));
        assert!(begun(&w.wallet).await.unwrap().iter().any(|saga| saga.id == id));
        assert_eq!(w.holds().await, 256);
        w.all_is_well().await;
    }
    // It is known for what it is once it is taken.
    let theirs = mint::wallet(&w.mint).await.unwrap();
    theirs.receive_proofs(given, Default::default(), None, None).await.unwrap();
    restore(&w.wallet, &SEED, ANSWER).await.unwrap();
    recover(&w.wallet).await.unwrap();
    assert!(begun(&w.wallet).await.unwrap().is_empty());
    assert_eq!(w.holds().await, 256);
}

type Store = Arc<dyn WalletDatabase<cdk::cdk_database::Error> + Send + Sync>;

/// The wallet in `store`, asking its mint as often as it likes: the library
/// waits otherwise, by what is in the store, once it has asked twenty times.
fn unhurried(mint: &str, store: Store) -> Wallet {
    let new = WalletBuilder::new().mint_url(mint.parse().unwrap()).unit(CurrencyUnit::Sat);
    new.localstore(store).seed(SEED).without_rate_limiting().build().unwrap()
}

/// What a wallet with nothing but the seed finds at `mint`.
async fn from_the_seed(mint: &str) -> u64 {
    let new = unhurried(mint, Arc::new(cdk_sqlite::wallet::memory::empty().await.unwrap()));
    let (mut sums, mut further) = restore(&new, &SEED, ANSWER).await.unwrap();
    look_further(&new, &SEED, &mut further, &mut sums, usize::MAX).await.unwrap();
    assert!(further.is_done());
    assert_eq!(new.total_balance().await.unwrap(), sums.unspent);
    sums.unspent.to_u64()
}

/// A wallet of 322 sat that made more than three hundred outputs, and how
/// many.
async fn in_use() -> (Held, Id, u32) {
    let w = held(0, &[256, 64]).await;
    let id = w.wallet.active_keyset().await.unwrap().id;
    for _ in 0..2 {
        // As if so many were made in between, that are nothing by now.
        w.wallet.localstore.increment_keyset_counter(&id, 160).await.unwrap();
        mint::fill(&w.wallet, 1).await.unwrap();
    }
    let made = w.wallet.localstore.increment_keyset_counter(&id, 0).await.unwrap();
    assert!(made > EMPTY);
    (w, id, made)
}

/// A wallet in use has all found again, and goes on from where it was: what
/// it makes after that is found from its seed too.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_made_after_a_restore_is_found_from_the_seed() {
    let (w, id, made) = in_use().await;
    let store = &w.wallet.localstore;
    for _ in 0..2 {
        let wallet = unhurried(&w.proxy.url, store.clone());
        assert_eq!(restore(&wallet, &SEED, ANSWER).await.unwrap().0.unspent.to_u64(), 322);
        assert_eq!(store.increment_keyset_counter(&id, 0).await.unwrap(), made);
    }
    mint::fill(&w.wallet, 32).await.unwrap();
    assert_eq!((w.holds().await, from_the_seed(&w.mint).await), (354, 354));
}

/// Where the library found all of a wallet in use again, twice, it counted
/// on too far: what was made since is found all the same, and what was made
/// after it did so once more.
#[tokio::test(flavor = "multi_thread")]
async fn what_was_made_too_far_on_is_found() {
    let (w, id, made) = in_use().await;
    let library = unhurried(&w.proxy.url, w.wallet.localstore.clone());
    let mut holds = 322;
    for (times, sat) in [(2, 32), (1, 16)] {
        for _ in 0..times {
            library.restore().await.unwrap();
        }
        mint::fill(&w.wallet, sat).await.unwrap();
        holds += sat;
        assert_eq!((w.holds().await, from_the_seed(&w.mint).await), (holds, holds));
    }
    let count = w.wallet.localstore.increment_keyset_counter(&id, 0).await.unwrap();
    assert!(count > 4 * made);
    // An old copy of the wallet that had come so far looks there at once.
    let copy = unhurried(&w.mint, Arc::new(cdk_sqlite::wallet::memory::empty().await.unwrap()));
    copy.active_keyset().await.unwrap();
    copy.localstore.increment_keyset_counter(&id, count - 1).await.unwrap();
    let (sums, _) = restore(&copy, &SEED, ANSWER).await.unwrap();
    assert_eq!(sums.unspent.to_u64(), 322 + 16);
    assert_eq!(copy.localstore.increment_keyset_counter(&id, 0).await.unwrap(), count);
}

/// A search that is given up on goes on from where it was, and what it found
/// till then is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_search_given_up_on_goes_on_from_there() {
    let (w, id, _) = in_use().await;
    let library = unhurried(&w.proxy.url, w.wallet.localstore.clone());
    for _ in 0..2 {
        library.restore().await.unwrap();
    }
    mint::fill(&w.wallet, 32).await.unwrap();
    let store = Arc::new(cdk_sqlite::wallet::memory::empty().await.unwrap());
    // Asks as often as it takes to find the first, and once or twice more.
    let slow = RateLimitConfig::new(NonZeroU32::new(18).unwrap(), NonZeroU32::MIN);
    let new = WalletBuilder::new().mint_url(w.mint.parse().unwrap()).unit(CurrencyUnit::Sat);
    let new = new.localstore(store.clone()).seed(SEED).with_rate_limiting_config(slow).build().unwrap();
    let (mut sums, mut further) = restore(&new, &SEED, ANSWER).await.unwrap();
    assert_eq!((sums.unspent.to_u64(), new.total_balance().await.unwrap().to_u64()), (322, 322));
    let all = further.clone();
    let look = look_further(&new, &SEED, &mut further, &mut sums, usize::MAX);
    assert!(tokio::time::timeout(Duration::from_secs(2), look).await.is_err());
    assert!(further != all && !further.is_done(), "{further:?} of {all:?}");
    let new = unhurried(&w.mint, store);
    look_further(&new, &SEED, &mut further, &mut sums, usize::MAX).await.unwrap();
    assert_eq!((sums.unspent.to_u64(), new.total_balance().await.unwrap().to_u64()), (354, 354));
    let count = w.wallet.localstore.increment_keyset_counter(&id, 0).await.unwrap();
    assert_eq!(new.localstore.increment_keyset_counter(&id, 0).await.unwrap(), count);
}

/// What the mint does not answer for is left for last, and kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_keyset_without_an_answer_does_not_hold_up_the_others() {
    let w = held(0, &[8]).await;
    let id = w.wallet.active_keyset().await.unwrap().id;
    let (first, second) = ((id, 0, 100), (id, 600, 700));
    let (mut further, mut sums) = (Further(vec![first, second]), Restored::default());
    w.proxy.go_away();
    look_further(&w.wallet, &SEED, &mut further, &mut sums, 1).await.unwrap_err();
    assert_eq!(further.0, [second, first]);
    look_further(&w.wallet, &SEED, &mut further, &mut sums, usize::MAX).await.unwrap_err();
    assert_eq!(further.0.len(), 2, "each asked for once, and kept");
    w.proxy.pass();
    look_further(&w.wallet, &SEED, &mut further, &mut sums, usize::MAX).await.unwrap();
    assert!(further.is_done());
    assert_eq!(sums.unspent.to_u64(), 8);
}

/// An answer that is worth nothing says nothing of the proofs that were
/// offered: they are held back, not struck off, and are there again after.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_answer_costs_no_proofs() {
    let w = held(0, &[256, 64]).await;
    w.proxy.answer_swaps_wrongly();
    let mut done = Done::default();
    assert!(token(&w.wallet, &SEED, 3, &mut done).await.is_err());
    assert_eq!((w.holds().await, held_back(&w.wallet).await.unwrap()), (256, 64));
    w.proxy.pass();
    assert!(finish(&w.wallet, &SEED, &mut done).await.unwrap());
    assert_eq!((w.holds().await, done), (320, Done::default()));
    w.all_is_well().await;
}

/// A payment whose quote has ended, or is being paid already, has nothing
/// exchanged for it.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_exchanged_for_what_cannot_be_paid() {
    let w = held(400, &[256, 64]).await;
    let holds = w.holds().await;
    let invoice = mint::invoice(100, mint::Fate::Paid);
    let bolt11 = PaymentMethod::Known(KnownMethod::Bolt11);
    let quote = w.wallet.melt_quote(bolt11, invoice, None, None).await.unwrap();
    let in_use = Some(Uuid::new_v4().to_string());
    for (expiry, used_by_operation) in [(now() - 1, None), (0, None), (quote.expiry, in_use)] {
        let mut kept = w.wallet.localstore.get_melt_quote(&quote.id).await.unwrap().unwrap();
        (kept.expiry, kept.used_by_operation) = (expiry, used_by_operation);
        w.wallet.localstore.add_melt_quote(kept).await.unwrap();
        let mut done = Done::default();
        assert!(payment(&w.wallet, &SEED, &quote.id, &mut done).await.is_err());
        assert_eq!((w.holds().await, done), (holds, Done::default()));
        w.all_is_well().await;
    }
}

/// A wallet put back as it was before it made a token: the same exchange
/// brings the same proofs, and those that are in the token are spent.
#[tokio::test(flavor = "multi_thread")]
async fn what_an_old_copy_made_before_is_not_held_again() {
    let w = held(0, &[256, 64]).await;
    let keyset = w.wallet.active_keyset().await.unwrap().id;
    let before = w.wallet.localstore.increment_keyset_counter(&keyset, 0).await.unwrap();
    let store = Arc::new(cdk_sqlite::wallet::memory::empty().await.unwrap());
    let copy = Wallet::new(&w.proxy.url, CurrencyUnit::Sat, store, SEED, None).unwrap();
    copy.active_keyset().await.unwrap();
    copy.localstore.increment_keyset_counter(&keyset, before).await.unwrap();
    let all = w.wallet.localstore.get_proofs(None, None, None, None).await.unwrap();
    let all = all.into_iter().filter(|info| info.state == State::Unspent).collect();
    copy.localstore.update_proofs(all, vec![]).await.unwrap();
    w.gives(3).await;

    let copy = Held { mint: w.mint.clone(), proxy: w.proxy, wallet: copy };
    let mut done = Done::default();
    // 64 for 1, 2 and 61 once more: only the 61 are there.
    token(&copy.wallet, &SEED, 3, &mut done).await.unwrap().cancel().await.unwrap();
    assert!(done.behind);
    assert_eq!(copy.holds().await, 317);
    copy.all_is_well().await;
}

/// A restore that broke off found some of what an exchange brought: the
/// rest is fetched, and nothing of it twice.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_restore_found_in_part_is_made_whole() {
    let w = held(0, &[256, 64]).await;
    w.proxy.lose_a_swap_answer_and_go_away();
    let mut done = Done::default();
    assert!(token(&w.wallet, &SEED, 3, &mut done).await.is_err());
    w.proxy.pass();
    let had = w.wallet.get_unspent_proofs().await.unwrap().ys().unwrap();
    restore(&w.wallet, &SEED, ANSWER).await.unwrap();
    let now = w.wallet.get_unspent_proofs().await.unwrap().ys().unwrap();
    let brought: Vec<_> = now.into_iter().filter(|y| !had.contains(y)).collect();
    assert!(brought.len() > 3);
    w.wallet.localstore.update_proofs(vec![], brought[2..].to_vec()).await.unwrap();
    assert!(w.holds().await < 320);
    assert!(finish(&w.wallet, &SEED, &mut done).await.unwrap());
    assert_eq!((w.holds().await, done), (320, Done::default()));
    w.all_is_well().await;
}

/// A token that is dropped before it is made, and a stop while the library
/// was picking for one, hold nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_that_was_dropped_holds_nothing() {
    let w = held(0, &[256, 64]).await;
    drop(token(&w.wallet, &SEED, 64, &mut Done::default()).await.unwrap());
    let rest = w.wallet.get_unspent_proofs().await.unwrap().ys().unwrap();
    w.wallet.localstore.reserve_proofs(rest, &held_by(&w.wallet)).await.unwrap();
    assert_eq!(w.holds().await, 0);
    assert!(finish(&w.wallet, &SEED, &mut Done::default()).await.unwrap());
    assert_eq!(w.holds().await, 320);
    w.all_is_well().await;
    // Nor does a payment that was only prepared, and its quote is there to
    // pay again.
    let invoice = mint::invoice(60, mint::Fate::Paid);
    let quote = w.wallet.melt_quote(PaymentMethod::Known(KnownMethod::Bolt11), invoice, None, None).await.unwrap();
    std::mem::forget(payment(&w.wallet, &SEED, &quote.id, &mut Done::default()).await.unwrap());
    assert!(w.holds().await < 320 && may_give_back(&w.wallet).await.unwrap());
    let_go(&w.wallet).await.unwrap();
    assert_eq!((w.holds().await, may_give_back(&w.wallet).await.unwrap()), (320, false));
    payment(&w.wallet, &SEED, &quote.id, &mut Done::default()).await.unwrap().confirm().await.unwrap();
    assert!(w.holds().await <= 260);
    w.all_is_well().await;
}

/// Where the mint takes a fee: a token is worth what was asked, after an
/// exchange too, and proofs that cost more than they are worth are neither
/// spent for one nor lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_fee_is_paid_by_what_is_worth_it() {
    let w = held(2000, &[256, 64, 1, 1, 2]).await;
    w.gives(3).await;
    w.all_is_well().await;
    let small = w.wallet.get_unspent_proofs().await.unwrap().iter().filter(|proof| proof.amount <= 2.into()).count();
    assert!(small >= 3, "{small}");
    // More than can be paid is an error, and holds nothing.
    let holds = w.holds().await;
    assert!(token(&w.wallet, &SEED, holds, &mut Done::default()).await.is_err());
    assert_eq!(w.holds().await, holds);
    w.all_is_well().await;
}
