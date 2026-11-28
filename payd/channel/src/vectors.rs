//! The draft's own test vectors (`tests/XX-tests.md` at the revision
//! [`DRAFT`](super::DRAFT) names), and what the draft leaves to be tested.
//!
//! The keys below are the draft's public test keys, and the keyset is the
//! one it derives from a published mnemonic: nothing here holds money.

use std::collections::BTreeMap;
use std::str::FromStr;

use cashu::dhke::sign_message;

use super::*;

const SECRET: &str = "acfc96a584e645524b017b75cfe0770c3b8dc2ba4f9cef6d99f2cb7bcee691cf";
const ID: &str = "22d8063ac8592223c0cb20d9da883787382db861569c0aa84f664ae75c641781";
const KEYSET: &str = "01fd5a9250eb619ce33b33bf6e752634a5a8ca4bb629c6b48a99db9c94d09d310d";
/// The keyset's keys, from 1 upwards, each amount twice the one before.
const KEYS: [&str; 32] = [
    "025940fded404beb21b53e2bdf8126c988b98389c7356e0b18102231999580a36c",
    "02fd58fdb8a8939ab38e9ba3352167cdee914c71a3e20bdaa7df127ded477703ff",
    "02a9bb3e42b765ce432a1e02bd3e5189b069416a4dd17b92a60b42335854269f60",
    "02c5135a0793aebc1dde718788916fd2f763e8fa95ead4d211eacb965baeca6ae3",
    "0356f90096d7bc3b34a002e5b057ddb7a44be6d6a21b1863aeb152ed248b6a03c4",
    "02cfd62a904934c12c9418c0a1c729b57552ced0f2d3402064e1b3ecd60f76d912",
    "03500bfa755ca5b8e97b88719de7bdd5cea3bb0fd25ce0f50e9dc7b47e19a297c6",
    "0324a535f92e82a5a04b014d742e95a16b85fcf4318e5f792a6a01a87d29c7b048",
    "02fd6baf9d791d5683c6801d5a9898dbed87c87f13520f5296a2e32a511f905296",
    "039a25cccd5849f121ea38abd4252a78175223f91985399c7979a9c1169cf0c403",
    "03a35bd4f4bb07a470230a981960f9fb33acaa5523b6d28217d3d7cf4a14250cc8",
    "03ed874ebb9708b6d35d1f06864f19ce319efaf45543e1e8a7ab1cc27e4abab0c5",
    "032775aa538bb6252ec759b2ca6916ce400bc1f0bc2d24728cdcb7ca90fc08b946",
    "03a493c8d8c653c7bb12e0e7812b463086581537c52901b4eeb4b140470da1b323",
    "02b1aa5a46658beead8c75ffaad088f6f6b4f01525ad08eaa88d64091e3ef3878a",
    "023dc4f1fb0c22e85c10c53dbed19e8487b66b30d1b1abdf055df918f958afb096",
    "032ae7371305dcc9ad5b8749874ab8417d5d1685d91cf2f3dd38fe08f88ee34bd1",
    "030344a937f02e50dbd41a460ed65e44aa3ea94749f82d7217e26c124470749792",
    "02e902875fb29e9cef027c5f27de895b86a967684f5ad84d321fb6ad68df6087ae",
    "02adc12a3ab59b4dd077a1e7c2ddabb2c157315bd992d7bbc8d17eabdf5e351c52",
    "035305b99c4861dc967f084d728b32c28418a52d2b731a96e958ae6079f09b5083",
    "029d4ce4c99ca0c40f8e3086343b08df07b58f301b4695b5ab8cea7e16de36be94",
    "03271e1cf5b9aa0d246ecc402bab0017e8bf55bd6e99045b85c0ed684bec119c3b",
    "02d1567e5866e88bf846aee7cfb7f0219f201dd30656ed89b484d956eaa280e4e9",
    "03edbbcea0f37e3c11113fcb1d1da120c1bc771fa1e98b8477639f5d7baad8daee",
    "031bc3a038bb294887340ba8c7dbf520069ac1a7fc60fd67e32d248634f9b477ed",
    "0209b736cd34ccb545bc2a9a7cb79e47fe575e2409ee9f8571dc2e776411893c70",
    "024cd0e494ee09931b6fb860571b8dedf456c2c6928bd91b88fbd0d02105efea32",
    "03a636f035481eb006825fed06c597d23a63db42e9068ad809d793f7ed2ab3ad8c",
    "03e69698e1242cb31e26e447a56c19a0abfcaabc96e8e31138099d0e754cb06108",
    "021f8dbe172cc14b48654ce9a3b26c8945ce78e3071a3e472111267de7a674cf46",
    "022d410dc2dd4a4e14e4deda462afd1dd7a61a0a2a9f2d3b92b8c7b091bfd45598",
];

fn secret_key(n: u8) -> SecretKey {
    let mut bytes = [0u8; 32];
    bytes[31] = n;
    SecretKey::from_slice(&bytes).unwrap()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

fn keyset(fee_ppk: u64) -> Keyset {
    let keys = KEYS.iter().enumerate().map(|(power, key)| (1u64 << power, PublicKey::from_hex(key).unwrap())).collect();
    Keyset { id: Id::from_str(KEYSET).unwrap(), unit: "sat".into(), fee_ppk, keys }
}

/// The channel of the draft's vectors: 100 sat, no fee, no output above 64.
fn params() -> Params {
    Params {
        mint: "https://vector-mint.example".into(),
        unit: "sat".into(),
        capacity: 100,
        funding: 100,
        keyset: Id::from_str(KEYSET).unwrap(),
        fee_ppk: 0,
        largest: 64,
        sender: secret_key(1).public_key(),
        receiver: secret_key(2).public_key(),
        setup: 1_700_000_000,
        expiry: 1_800_000_000,
    }
}

fn channel() -> Channel {
    Channel::new(params(), keyset(0), unhex(SECRET).try_into().unwrap()).unwrap()
}

/// A mint of this test's own, for a keyset of its own: the keys, and what
/// signs with them.
struct Mint {
    keyset: Keyset,
    secrets: BTreeMap<u64, SecretKey>,
}

impl Mint {
    fn new(fee_ppk: u64) -> Mint {
        let secrets: BTreeMap<u64, SecretKey> = (0..20).map(|power| (1u64 << power, SecretKey::generate())).collect();
        let keys = secrets.iter().map(|(amount, secret)| (*amount, secret.public_key())).collect();
        Mint { keyset: Keyset { id: Id::from_str(KEYSET).unwrap(), unit: "sat".into(), fee_ppk, keys }, secrets }
    }

    fn sign(&self, messages: &[BlindedMessage]) -> Vec<BlindSignature> {
        messages
            .iter()
            .map(|message| {
                let secret = &self.secrets[&u64::from(message.amount)];
                let c = sign_message(secret, &message.blinded_secret).unwrap();
                BlindSignature::new(message.amount, c, message.keyset_id, &message.blinded_secret, secret).unwrap()
            })
            .collect()
    }
}

/// A channel at a mint of this test's, between two keys, funded.
fn funded(sender: &SecretKey, receiver: &SecretKey, capacity: u64, fee_ppk: u64) -> (Mint, Channel, Vec<Proof>) {
    let mint = Mint::new(fee_ppk);
    let params = Params {
        capacity,
        funding: funding_for(&mint.keyset, 0, capacity).unwrap(),
        fee_ppk,
        largest: 0,
        sender: sender.public_key(),
        receiver: receiver.public_key(),
        ..params()
    };
    let channel = Channel::between(params, mint.keyset.clone(), sender).unwrap();
    let proofs = channel.funded(&mint.sign(&channel.funding_messages().unwrap())).unwrap();
    (mint, channel, proofs)
}

#[test]
fn the_secret_the_two_ends_share() {
    let (alice, charlie) = (secret_key(1), secret_key(2));
    assert_eq!(alice.public_key().to_hex(), "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    assert_eq!(charlie.public_key().to_hex(), "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
    assert_eq!(hex(&shared_secret(&alice, &charlie.public_key()).unwrap()), SECRET);
    assert_eq!(hex(&shared_secret(&charlie, &alice.public_key()).unwrap()), SECRET);
    // Each end finds the same channel from its own key.
    for mine in [&alice, &charlie] {
        assert_eq!(Channel::between(params(), keyset(0), mine).unwrap().id(), ID);
    }
    assert!(Channel::between(params(), keyset(0), &secret_key(3)).is_err());
}

#[test]
fn the_channels_name() {
    assert_eq!(channel().id(), ID);
    // The stream the name is the hash of, as the draft writes it out.
    assert_eq!(hex(&tu64(1_700_000_000)), "6553f100");
    assert_eq!(hex(&tu64(100)), "64");
    assert!(tu64(0).is_empty());
    assert_eq!(tu64(u64::MAX).len(), 8);
    // A `/` at the end of the mint's URL is not part of it.
    let slashed = Params { mint: "https://vector-mint.example//".into(), ..params() };
    assert_eq!(Channel::new(slashed, keyset(0), unhex(SECRET).try_into().unwrap()).unwrap().id(), ID);
    // Everything else is.
    let secret: [u8; 32] = unhex(SECRET).try_into().unwrap();
    let msat = Keyset { unit: "msat".into(), ..keyset(0) };
    assert_ne!(Channel::new(Params { unit: "msat".into(), ..params() }, msat, secret).unwrap().id(), ID);
    let others = [
        Params { mint: "https://vector-mint.example:443".into(), ..params() },
        Params { capacity: 99, ..params() },
        Params { funding: 101, ..params() },
        Params { largest: 32, ..params() },
        Params { sender: secret_key(3).public_key(), ..params() },
        Params { receiver: secret_key(3).public_key(), ..params() },
        Params { setup: 1_700_000_001, ..params() },
        Params { expiry: 1_800_000_001, ..params() },
    ];
    for other in others {
        assert_ne!(Channel::new(other.clone(), keyset(0), secret).unwrap().id(), ID, "{other:?}");
    }
    assert_ne!(Channel::new(params(), keyset(0), [7; 32]).unwrap().id(), ID);
    // Written out, a channel is its name: not its secret.
    assert_eq!(format!("{:?}", channel()), format!("Channel({ID})"));
}

#[test]
fn a_record_is_framed_as_lightning_frames_one() {
    let framed = |n: u64| {
        let mut to = Vec::new();
        bigsize(n, &mut to);
        hex(&to)
    };
    assert_eq!(framed(0), "00");
    assert_eq!(framed(0xfc), "fc");
    assert_eq!(framed(0xfd), "fd00fd");
    assert_eq!(framed(0xffff), "fdffff");
    assert_eq!(framed(0x1_0000), "fe00010000");
    assert_eq!(framed(0xffff_ffff), "feffffffff");
    assert_eq!(framed(0x1_0000_0000), "ff0000000100000000");
    // A mint's URL of more than 252 bytes is still one record.
    let long = Params { mint: format!("https://{}.example", "m".repeat(300)), ..params() };
    assert_eq!(Channel::new(long, keyset(0), [7; 32]).unwrap().id().len(), 64);
}

#[test]
fn an_outputs_nonce_and_blinding() {
    let output = channel().output("funding", 64, 0).unwrap();
    assert!(output.secret.contains(r#""nonce":"872b3ae7294249e7bb7a5351623b3a8a400820f5af294cf7f74888eb55a22273""#));
    assert_eq!(output.blinding.to_secret_hex(), "9f395ca331cf075dd3a651037a088b99a76c60a3e49ecda22905e5eff7f92f18");
}

#[test]
fn the_amounts_that_make_up_a_target() {
    assert_eq!(amounts(&keyset(0), 64, 100).unwrap(), [64, 32, 4]);
    assert_eq!(amounts(&keyset(0), 32, 100).unwrap(), [32, 32, 32, 4]);
    assert_eq!(amounts(&keyset(0), 0, 100).unwrap(), [64, 32, 4]);
    assert!(amounts(&keyset(0), 0, 0).unwrap().is_empty());
    // A keyset of tens, as the draft's example has it.
    let key = PublicKey::from_hex(KEYS[0]).unwrap();
    let tens = Keyset { keys: [1, 10, 100, 1000].into_iter().map(|amount| (amount, key)).collect(), ..keyset(0) };
    assert_eq!(amounts(&tens, 0, 543).unwrap(), [100, 100, 100, 100, 100, 10, 10, 10, 10, 1, 1, 1]);
    assert_eq!(amounts(&tens, 99, 543).unwrap().len(), 57);
    // What a keyset cannot make up, and what would be outputs without end.
    let evens = Keyset { keys: [2, 4].into_iter().map(|amount| (amount, key)).collect(), ..keyset(0) };
    assert!(amounts(&evens, 0, 7).is_err());
    assert!(amounts(&keyset(0), 1, OUTPUTS as u64).is_ok());
    assert!(amounts(&keyset(0), 1, OUTPUTS as u64 + 1).is_err());
    assert!(amounts(&keyset(0), 1, u64::MAX).is_err());
    assert!(amounts(&tens, 0, u64::MAX).is_err());
}

#[test]
fn the_keys_what_is_locked_is_locked_to() {
    let channel = channel();
    assert_eq!(
        channel.tweak("sender_stage1").unwrap().to_secret_hex(),
        "c91d056874abe1711778d9674158b43b42ac6754e58072431627ef8dce944218"
    );
    assert_eq!(channel.sender.to_hex(), "025032d5e99037ddabf57564ebd03e79994bd86d77f47302ca81eca7e8555dd80b");
    assert_eq!(
        channel.tweak("receiver_stage1").unwrap().to_secret_hex(),
        "983b646d09e66356f4a1fd6d5f8189c0a59a4412db772e5a13dca08804d01ff6"
    );
    assert_eq!(channel.receiver.to_hex(), "035ab3f5c8bfd229dfddf3d6bd0f4c6a7470c43f3c864f8e4121d6ac86a16e43e4");
    assert_eq!(
        channel.tweak("sender_stage1_refund").unwrap().to_secret_hex(),
        "67def3cde1286293b89db06d5797741c4cbb89a7dd5deb43aca30dfb2c1f6f11"
    );
    assert_eq!(channel.refund.to_hex(), "0262059f95d1ac59f34a29f9e9d5c26b414e1921b0b76d5f162b54d67d0540a72d");
}

#[test]
fn what_is_locked() {
    const TAGS: &str = r#""tags":[["pubkeys","035ab3f5c8bfd229dfddf3d6bd0f4c6a7470c43f3c864f8e4121d6ac86a16e43e4"],["locktime","1800000000"],["n_sigs","2"],["refund","0262059f95d1ac59f34a29f9e9d5c26b414e1921b0b76d5f162b54d67d0540a72d"],["n_sigs_refund","1"],["sigflag","SIG_ALL"]]}]"#;
    let expected = [
        (
            4,
            "cd4bfbda7d1d630ba93d4027eb37fcde4cdcf886809b4a1d38af6b26dc5fdf67",
            "08333c12d6cacac3bb9b53ac724d9cc53ee2bead9b8380353335916a7094f9a0",
            "03d3c8c76a78f1cdb3cdb4a392f77afe1d9a4f19e1681afcffe7cc013ac20d8873",
        ),
        (
            32,
            "7f3dd5bc167eb0a52c0a8fc3a02aacd79520ae5d825974dfb25cc913d21a0955",
            "47f8a37dba6dd9962f324aa46071f75ee290bae336ef341fc9e10ab7b7ac4a2d",
            "02b852b64fd1fcdd6c8e8aa0bd4609ab2925d9dc588b2a883123c7ab27d1a54503",
        ),
        (
            64,
            "872b3ae7294249e7bb7a5351623b3a8a400820f5af294cf7f74888eb55a22273",
            "9f395ca331cf075dd3a651037a088b99a76c60a3e49ecda22905e5eff7f92f18",
            "02ecc9ac363e78600d4b4dc84908d899e7c7eba9f5b93aa5c5d3bf5d7548319b50",
        ),
    ];
    let outputs = channel().funding().unwrap();
    assert_eq!(outputs.len(), 3);
    for (output, (amount, nonce, blinding, blinded)) in outputs.iter().zip(expected) {
        assert_eq!((output.amount, output.index, output.ephemeral), (amount, 0, None));
        assert_eq!(
            output.secret,
            format!(
                r#"["P2PK",{{"data":"025032d5e99037ddabf57564ebd03e79994bd86d77f47302ca81eca7e8555dd80b","nonce":"{nonce}",{TAGS}"#
            )
        );
        assert_eq!(output.blinding.to_secret_hex(), blinding);
        assert_eq!(output.blinded.to_hex(), blinded);
    }
    let messages = channel().funding_messages().unwrap();
    assert!(messages.iter().all(|message| message.keyset_id.to_string() == KEYSET && message.witness.is_none()));
    assert_eq!(messages.iter().map(|message| u64::from(message.amount)).collect::<Vec<_>>(), [4, 32, 64]);
}

/// The outputs of the draft's closing swap at a balance of 50: whose, the
/// amount, the secret, the key that goes with the proof, the blinding
/// factor, the blinded message.
const DIVIDED: [(Whose, u64, &str, &str, &str, &str); 6] = [
    (
        Whose::Receiver,
        2,
        r#"["P2PK",{"data":"0395499a0b6977b755bd762b394dfea023e6829449989209b852e2baef3d5acc04","nonce":"e7cd816bb2de9369901c3d058915cb08e64141df5fed1e7f816591463680ca29","tags":[]}]"#,
        "03f83f09c1b594b8c959865ac9187bc84794867cf1f1f6d5f23e9fe39b5cc62823",
        "997f96b9970fbbdfb5ad707a0678aca7f852234019a4ebfce78b03a5d5534005",
        "02edb30c85ffdf26a839211cb8fdb6e66a2683b63d3a219c18cda91a06ec6a8bf2",
    ),
    (
        Whose::Sender,
        2,
        r#"["P2PK",{"data":"030b30774438c74441f23c2ac465d417bcd8ea843540e4e2966347b314d6a426dc","nonce":"1c2ea5c4c211ca037ccd134f0fa4feeb52751c73f4cfcbe25fd04a9a12881436","tags":[]}]"#,
        "03060bb9b3f46ec85a8c3e2c6b9eb4aa4d342fb77f12a4bbf5f20d601630faf9eb",
        "4cce8c264871220521a6ca7fa0e61e4af38348629d205e984228d378ae5fdc6a",
        "02432306a375dabf1d699278ad5ed5e7a0659c6b1ec7dd2fb924c86534a6cb534b",
    ),
    (
        Whose::Receiver,
        16,
        r#"["P2PK",{"data":"03968acd8b22c3da2f7dfd82418ae566dd4f832d96992f9ccbd9f698c1bf07c0ba","nonce":"82a7afe482d3bacc1f8cc2c6d05445ee2ecec26499698c2934b3685beb363080","tags":[]}]"#,
        "033fcbf07fdeeafc79176cfa5b3084775c55d7a4244413b13519b53b7ebcc87983",
        "8db1bc3dbd5b32a51d99d6ba0e91aaf9df2449aa27b70e12b3a8b065db409c44",
        "03a19de7bde70cd3da6da9c0249c8a4cd4240a20717e7144852c861b8290e9e4c7",
    ),
    (
        Whose::Sender,
        16,
        r#"["P2PK",{"data":"03f9c0f1e4a8c06d8210786dcbcb2f476953d523406eed124bb6c64d2654e81c4e","nonce":"20790520e7ff1e36a0150443664111fee2496cc07632464387ae3ff6735ea80c","tags":[]}]"#,
        "026b9a9bfd5f6f1720eb96a808d7937bf49ada33fc067cb751ab8bbe400ea37e3b",
        "749bf464cf293c7d9fc181894e946498587251d6a39c6e4242bac03c715ec237",
        "02f8b5fc29575571508b6d0e503da0c4f298dc71098fb8d28c0f27fe82ae8e8a5a",
    ),
    (
        Whose::Receiver,
        32,
        r#"["P2PK",{"data":"027d9a5bc962b7c0dbb6032556d6575707e02e5133e9fc6cb8c4c79a9163e02219","nonce":"3de4b352b152e9f42a0bf1a80a2074c808022b85423839ceb962fc163ab5ccb1","tags":[]}]"#,
        "0340c8ee89ad2f338ea2d6500527e1c9ffd97557567d3a4748ffa6961ec2d77e20",
        "645c826ab04b1d7270f10d7c403c3ba8eea43252484ce9f0342720de35d75674",
        "03f0aad58d35ce66a5079fe9d24ff8862a04d7ffdcd6683773e80a67f6f2e461e0",
    ),
    (
        Whose::Sender,
        32,
        r#"["P2PK",{"data":"02f04dbe714c4e574b656448843c816516674ed63ff4bda3970e8df7a203892abf","nonce":"097a16413a89691abc4c196437b6d174a5b737d9e59d9e53d19e35e1e934e7d3","tags":[]}]"#,
        "0227f12894d245777fbc258e8a1fc36a8af80d1bca020b3effdd3ed9b4edf9175f",
        "c68c1540afdd821f401c6163965ce3e45f7275c1485f6351529466b2bec19179",
        "0259f0b01c35e6331d95d25c0e45845fb03189964dc20a35bc6a90023a8c8aa71b",
    ),
];

#[test]
fn how_a_balance_divides_what_is_locked() {
    let commitment = channel().commitment(50).unwrap();
    let ordered = commitment.ordered();
    assert_eq!(ordered.len(), DIVIDED.len());
    for ((whose, output), (whose_expected, amount, secret, ephemeral, blinding, blinded)) in
        ordered.into_iter().zip(DIVIDED)
    {
        assert_eq!((whose, output.amount, output.index), (whose_expected, amount, 0));
        assert_eq!(output.secret, secret);
        assert_eq!(output.ephemeral.unwrap().to_hex(), ephemeral);
        assert_eq!(output.blinding.to_secret_hex(), blinding);
        assert_eq!(output.blinded.to_hex(), blinded);
    }
    // The payer's output of an amount is the same whatever the balance.
    assert_eq!(channel().sender_output(32, 0).unwrap().secret, DIVIDED[5].2);
    // Nothing for the payee, and everything.
    let nothing = channel().commitment(0).unwrap();
    assert!(nothing.receiver.is_empty());
    assert_eq!(nothing.sender.iter().map(|output| output.amount).collect::<Vec<_>>(), [4, 32, 64]);
    let everything = channel().commitment(100).unwrap();
    assert!(everything.sender.is_empty());
    assert_eq!(everything.receiver.iter().map(|output| output.amount).collect::<Vec<_>>(), [4, 32, 64]);
    assert!(channel().commitment(101).is_err());
}

#[test]
fn the_key_that_opens_what_a_closed_channel_pays() {
    // The key that goes with the draft's 32 sat for each end, and the key
    // that end finds from it.
    for (whose, mine) in [(Whose::Receiver, secret_key(2)), (Whose::Sender, secret_key(1))] {
        let commitment = channel().commitment(50).unwrap();
        let outputs = if whose == Whose::Receiver { &commitment.receiver } else { &commitment.sender };
        for output in outputs {
            let proof = Proof {
                p2pk_e: output.ephemeral,
                ..Proof::new(
                    Amount::from(output.amount),
                    Id::from_str(KEYSET).unwrap(),
                    Secret::new(&output.secret),
                    mine.public_key(),
                )
            };
            let key = payout_key(&mine, &proof).unwrap();
            assert!(output.secret.contains(&key.public_key().to_hex()));
            // The other end's key opens nothing of it.
            assert!(payout_key(&secret_key(3), &proof).is_err());
            let signed = sign_payout(&mine, std::slice::from_ref(&proof)).unwrap();
            assert!(signed[0].p2pk_e.is_none() && signed[0].dleq.is_none());
            signed[0].verify_p2pk().unwrap();
            assert!(payout_key(&mine, &Proof { p2pk_e: None, ..proof.clone() }).is_err());
        }
    }
}

#[test]
fn what_a_closing_swaps_signatures_are_of() {
    let c = [
        "0320e3aaf985b86ecee63a5e758c09fdea742467794e76a546e5115b08671e678e",
        "03e89934e5d9246f259e4acea8deb61ac9788849857d1c92cba5f5c68b4599209e",
        "0389162c83564dde12f6296de5cc586eb31cf2ce57b77f57e5a278330158508833",
    ];
    let channel = channel();
    let funding: Vec<Proof> = channel
        .funding()
        .unwrap()
        .iter()
        .zip(c)
        .map(|(output, c)| {
            Proof::new(
                Amount::from(output.amount),
                Id::from_str(KEYSET).unwrap(),
                Secret::new(&output.secret),
                PublicKey::from_hex(c).unwrap(),
            )
        })
        .collect();
    let request = channel.swap(&funding, 50, channel.keyset.id).unwrap();
    assert_eq!(
        hex(&sha256(&[sig_all(&request).as_bytes()])),
        "92cc83021c6a89d461afce624895f38023f99dd82162c0e92acd28407175064d"
    );

    // The payer signs it, the payee finds it signed, and the swap that
    // closes carries both signatures with its first input.
    let (alice, charlie) = (secret_key(1), secret_key(2));
    let signature = channel.sign(&funding, 50, &alice).unwrap();
    channel.verify(&funding, 50, &signature).unwrap();
    assert!(channel.verify(&funding, 51, &signature).is_err());
    assert!(channel.verify(&funding, 49, &signature).is_err());
    assert!(channel.verify(&funding, 50, &channel.sign(&funding, 51, &alice).unwrap()).is_err());
    assert!(channel.verify(&funding, 50, "00").is_err());
    assert!(channel.sign(&funding, 50, &charlie).is_err());
    assert!(channel.sign(&funding, 101, &alice).is_err());
    // Other proofs, or the same in another order, are another swap.
    let mut turned = funding.clone();
    turned.swap(0, 1);
    assert!(channel.verify(&turned, 50, &signature).is_err());

    let close = channel.close(&funding, 50, &signature, &charlie, channel.keyset.id).unwrap();
    assert_eq!(sig_all(&close), sig_all(&request));
    let Some(Witness::P2PKWitness(witness)) = &close.inputs()[0].witness else { panic!("no witness") };
    assert_eq!(witness.signatures.len(), 2);
    assert_eq!(witness.signatures[0], signature);
    let theirs: Signature = witness.signatures[1].parse().unwrap();
    channel.receiver.verify(sig_all(&request).as_bytes(), &theirs).unwrap();
    assert!(close.inputs()[1..].iter().all(|input| input.witness.is_none()));
    assert!(channel.close(&funding, 50, &signature, &alice, channel.keyset.id).is_err());
    assert!(channel.close(&funding, 51, &signature, &charlie, channel.keyset.id).is_err());

    // The payer's swap for after the expiry is signed with a key of its own.
    let refund = channel.refund(&funding, channel.funding_messages().unwrap(), &alice).unwrap();
    let Some(Witness::P2PKWitness(witness)) = &refund.inputs()[0].witness else { panic!("no witness") };
    let mine: Signature = witness.signatures[0].parse().unwrap();
    channel.refund.verify(sig_all(&refund).as_bytes(), &mine).unwrap();
    assert!(channel.sender.verify(sig_all(&refund).as_bytes(), &mine).is_err());
    assert!(channel.refund(&funding, Vec::new(), &charlie).is_err());
}

#[test]
fn a_key_whose_point_is_odd_signs_as_well() {
    // Keys of both kinds, at both ends.
    let keys: Vec<SecretKey> = (1..40).map(secret_key).collect();
    let odd_one = keys.iter().find(|key| odd(&key.public_key())).unwrap();
    let even_one = keys.iter().find(|key| !odd(&key.public_key())).unwrap();
    for (sender, receiver) in [(odd_one, even_one), (even_one, odd_one), (odd_one, &secret_key(77))] {
        let (mint, channel, funding) = funded(sender, receiver, 1000, 0);
        let signature = channel.sign(&funding, 300, sender).unwrap();
        // The payee finds the same channel, and the signature good.
        let theirs = Channel::between(channel.params().clone(), mint.keyset.clone(), receiver).unwrap();
        assert_eq!(theirs.id(), channel.id());
        theirs.verify(&funding, 300, &signature).unwrap();
        let close = theirs.close(&funding, 300, &signature, receiver, mint.keyset.id).unwrap();
        let closed = theirs.closed(300, &mint.sign(close.outputs()), &mint.keyset).unwrap();
        assert_eq!(closed.receiver.iter().map(|proof| u64::from(proof.amount)).sum::<u64>(), 300);
        assert_eq!(closed.sender.iter().map(|proof| u64::from(proof.amount)).sum::<u64>(), 700);
        for (mine, proofs) in [(receiver, &closed.receiver), (sender, &closed.sender)] {
            for signed in sign_payout(mine, proofs).unwrap() {
                signed.verify_p2pk().unwrap();
            }
        }
        assert!(sign_payout(sender, &closed.receiver).is_err());
        channel.refund(&funding, Vec::new(), sender).unwrap();
    }
}

#[test]
fn what_is_locked_is_checked_by_the_payee() {
    let (alice, charlie) = (secret_key(1), secret_key(2));
    let (mint, channel, funding) = funded(&alice, &charlie, 1000, 0);
    channel.check_funding(&funding).unwrap();
    assert_eq!(funding.iter().map(|proof| u64::from(proof.amount)).sum::<u64>(), 1000);

    // Fewer, in another order, of another keyset, with another secret.
    assert!(channel.check_funding(&funding[1..]).is_err());
    let mut turned = funding.clone();
    turned.swap(0, 1);
    assert!(channel.check_funding(&turned).is_err());
    let mut other = funding.clone();
    other[0].keyset_id = Id::from_str("009a1f293253e41e").unwrap();
    assert!(channel.check_funding(&other).is_err());
    let mut unlocked = funding.clone();
    unlocked[0].secret = Secret::new("a secret anyone can spend");
    assert!(channel.check_funding(&unlocked).is_err());
    // Without the mint's proof, and with a signature no key of the mint's made.
    let mut unproven = funding.clone();
    unproven[0].dleq = None;
    assert!(channel.check_funding(&unproven).is_err());
    let mut forged = funding.clone();
    forged[0].c = forged[1].c;
    assert!(channel.check_funding(&forged).is_err());
    // Signed by another mint's keys.
    let stranger = Mint::new(0);
    assert!(channel.funded(&stranger.sign(&channel.funding_messages().unwrap())).is_err());
    assert!(channel.funded(&mint.sign(&channel.funding_messages().unwrap())[1..]).is_err());

    // What the mint signs of a closing swap is checked the same.
    let signature = channel.sign(&funding, 10, &alice).unwrap();
    let close = channel.close(&funding, 10, &signature, &charlie, mint.keyset.id).unwrap();
    let signatures = mint.sign(close.outputs());
    channel.closed(10, &signatures, &mint.keyset).unwrap();
    assert!(channel.closed(11, &signatures, &mint.keyset).is_err());
    assert!(channel.closed(10, &signatures[1..], &mint.keyset).is_err());
    assert!(channel.closed(10, &stranger.sign(close.outputs()), &mint.keyset).is_err());
    let mut unproven = signatures.clone();
    unproven[0].dleq = None;
    assert!(channel.closed(10, &unproven, &mint.keyset).is_err());
}

#[test]
fn the_payer_pays_the_fees() {
    // The draft's example: at 400 for an input, 6 needs 8 locked, not 7.
    let costly = keyset(400);
    assert_eq!(after_fees(&costly, 0, 7).unwrap(), 5);
    assert_eq!(after_fees(&costly, 0, 8).unwrap(), 7);
    assert_eq!(before_fees(&costly, 0, 6).unwrap(), 8);
    assert_eq!(before_fees(&costly, 0, 0).unwrap(), 0);
    assert_eq!(before_fees(&keyset(0), 0, 6).unwrap(), 6);
    // A keyset that cannot make up every amount: 7 is none of its, and 8
    // is worth 7.
    let key = PublicKey::from_hex(KEYS[0]).unwrap();
    let evens = Keyset { keys: [2, 4, 8, 16].into_iter().map(|amount| (amount, key)).collect(), ..keyset(100) };
    assert_eq!(before_fees(&evens, 0, 6).unwrap(), 8);
    // Nothing near 600 is made up of 128 outputs of 4 at the largest.
    assert!(before_fees(&evens, 4, 600).is_err());
    // Whatever the capacity and the fee, what is locked covers it, and one
    // less would not.
    for fee_ppk in [0, 100, 400, 1000, 2500] {
        let keyset = keyset(fee_ppk);
        for capacity in (1..300).chain([1000, 4095, 4096, 65_535, 1_000_000]) {
            let funding = funding_for(&keyset, 0, capacity).unwrap();
            assert!(capacity_of(&keyset, 0, funding).unwrap() >= capacity, "{fee_ppk} {capacity}");
            let less = before_fees(&keyset, 0, capacity).unwrap();
            assert!(after_fees(&keyset, 0, less).unwrap() >= capacity);
            assert!(less == 0 || after_fees(&keyset, 0, less - 1).unwrap() < capacity, "{fee_ppk} {capacity}");
        }
    }

    // A channel with fees: every balance divides exactly what the closing
    // swap leaves, and the payee's share is worth the balance once spent
    // (at 61, for one: 64 in one output, worth 63, where 62 in five would
    // be worth 60).
    let (alice, charlie) = (secret_key(1), secret_key(2));
    let (mint, channel, funding) = funded(&alice, &charlie, 500, 400);
    let locked: u64 = funding.iter().map(|proof| u64::from(proof.amount)).sum();
    assert_eq!(locked, channel.params().funding);
    let fee = (400 * funding.len() as u64).div_ceil(1000);
    assert_eq!(channel.divided(), locked - fee);
    for balance in 0..=500 {
        let commitment = channel.commitment(balance).unwrap();
        let total = |outputs: &[Output]| outputs.iter().map(|output| output.amount).sum::<u64>();
        assert_eq!(total(&commitment.receiver) + total(&commitment.sender), channel.divided());
        let worth = total(&commitment.receiver) - (400 * commitment.receiver.len() as u64).div_ceil(1000);
        // Never less; and more only by what fewer, larger outputs save in
        // fees, which the draft leaves with the payee.
        assert!(worth >= balance && worth <= balance + 3, "{balance}: {worth}");
    }
    assert!(channel.commitment(501).is_err());

    // What is locked must cover the capacity and both fees.
    let short = Params { funding: channel.params().funding - 1, ..channel.params().clone() };
    assert!(Channel::between(short, mint.keyset.clone(), &alice).is_err());
    // More may be locked than is needed: it is the payer's.
    let more = Params { funding: channel.params().funding + 64, ..channel.params().clone() };
    let roomy = Channel::between(more, mint.keyset.clone(), &alice).unwrap();
    assert!(roomy.divided() > channel.divided());
}

#[test]
fn parameters_that_do_not_hold_together_are_no_channel() {
    let secret = [7; 32];
    let refused = [
        Params { capacity: 0, ..params() },
        Params { capacity: 101, ..params() },
        Params { expiry: 1_700_000_000, ..params() },
        Params { fee_ppk: 1, ..params() },
        Params { keyset: Id::from_str("009a1f293253e41e").unwrap(), ..params() },
        Params { receiver: secret_key(1).public_key(), ..params() },
        Params { mint: "/".into(), ..params() },
        Params { unit: String::new(), ..params() },
        // A keyset of another unit than the channel says: a thousand of
        // one is not a thousand of the other.
        Params { unit: "msat".into(), ..params() },
        // More outputs than anyone is to be asked to compute.
        Params { largest: 1, capacity: 1000, funding: 1000, ..params() },
        // And what is locked in few enough, of which a share is not: 127
        // of 64 lock it, and all but one of it is 126 of them and six
        // smaller.
        Params { capacity: 8128, funding: 8128, ..params() },
    ];
    for params in refused {
        assert!(Channel::new(params.clone(), keyset(0), secret).is_err(), "{params:?}");
    }
    Channel::new(params(), keyset(0), secret).unwrap();

    // Whatever is a channel can be signed at every balance: here the most
    // that outputs of 64 at the largest allow.
    let most = Params { capacity: 7871, funding: 7871, ..params() };
    let channel = Channel::new(most, keyset(0), secret).unwrap();
    for balance in [0, 1, 63, 64, 65, 4000, 7807, 7808, 7870, 7871] {
        let commitment = channel.commitment(balance).unwrap();
        assert!(commitment.receiver.len() <= OUTPUTS && commitment.sender.len() <= OUTPUTS, "{balance}");
    }
    assert!(Channel::new(Params { capacity: 7872, funding: 7872, ..params() }, keyset(0), secret).is_err());
    // A mint that takes more for an input than a channel is opened for.
    let costly = keyset(FEE_PPK + 1);
    assert!(
        Channel::new(Params { fee_ppk: FEE_PPK + 1, funding: 100_000, ..params() }, costly.clone(), secret).is_err()
    );
    assert!(before_fees(&costly, 0, 1).is_err() && funding_for(&costly, 0, 100).is_err());
    assert!(before_fees(&keyset(u64::MAX), 0, 1).is_err());
    funding_for(&keyset(FEE_PPK), 0, 100).unwrap();
}

#[test]
fn parameters_as_json() {
    let written = params().to_json();
    assert_eq!(Params::from_json(&written).unwrap(), params());
    assert_eq!(written["funding_token_amount"], 100);
    assert_eq!(written["keyset_id"], KEYSET);
    assert!(written.get("commitment_mode").is_none());

    let with = |name: &str, value: Value| {
        let mut other = written.clone();
        other[name] = value;
        Params::from_json(&other)
    };
    assert_eq!(with("commitment_mode", json!("ordinary")).unwrap(), params());
    assert_eq!(with("mint", json!("https://vector-mint.example/")).unwrap(), params());
    for (name, value) in [
        ("commitment_mode", json!("rerandomized")),
        ("commitment_mode", Value::Null),
        ("commitment_mode", json!(1)),
        ("commitment_mode", json!("other")),
        ("capacity", json!("100")),
        ("capacity", json!(-1)),
        ("capacity", json!(1.5)),
        ("expiry_timestamp", Value::Null),
        ("sender_pubkey", json!("0279be")),
        ("receiver_pubkey", json!(7)),
        ("keyset_id", json!("not one")),
        ("mint", json!("")),
        ("unit", json!("x".repeat(3000))),
    ] {
        assert!(with(name, value.clone()).is_err(), "{name} {value}");
    }
    assert!(Params::from_json(&json!([])).is_err());
    assert!(Params::from_json(&json!({})).is_err());
}
