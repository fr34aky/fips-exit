//! Who a fips node is: its npub, and the fips address that follows from it.
//!
//! A fips address is `fd` and the first 15 bytes of the SHA-256 of the
//! node's key (the 32 bytes in its npub). The same as `payd/payd/src/
//! identity.rs`, which the payment service and `fips-exit-pay` use, and as
//! the `fips-exit` script's `key_address`: here with a SHA-256 of its own,
//! so that the client and the exit's daemon need no crate beyond libc.

const BECH32: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    const GENERATOR: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut check = 1u32;
    for value in values {
        let top = check >> 25;
        check = (check & 0x1ff_ffff) << 5 ^ u32::from(*value);
        for (i, generator) in GENERATOR.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                check ^= generator;
            }
        }
    }
    check
}

/// The 32-byte key in an `npub1…`, if it is one, checksum and all. Lower
/// case only, as an npub is written.
pub fn npub_key(npub: &str) -> Option<[u8; 32]> {
    let data = npub.strip_prefix("npub1")?;
    let values: Vec<u8> =
        data.bytes().map(|c| BECH32.iter().position(|b| *b == c).map(|at| at as u8)).collect::<Option<_>>()?;
    let mut expanded: Vec<u8> = b"npub".iter().map(|c| c >> 5).collect();
    expanded.push(0);
    expanded.extend(b"npub".iter().map(|c| c & 31));
    expanded.extend(&values);
    if values.len() < 6 || bech32_polymod(&expanded) != 1 {
        return None;
    }
    let (mut acc, mut bits, mut key) = (0u32, 0u32, Vec::new());
    for value in &values[..values.len() - 6] {
        acc = (acc << 5 | u32::from(*value)) & 0xfff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push((acc >> bits) as u8);
        }
    }
    key.try_into().ok()
}

/// The fips address of a key, as fips derives it.
pub fn key_address(key: &[u8; 32]) -> [u8; 16] {
    let digest = sha256(key);
    let mut address = [0u8; 16];
    address[0] = 0xfd;
    address[1..].copy_from_slice(&digest[..15]);
    address
}

/// A node as a person names it: its npub, or its fips address (`fd…`). Its
/// address, and the npub (in lower case) if that is what it was named by.
pub fn node(text: &str) -> Option<([u8; 16], Option<String>)> {
    let lower = text.trim().to_ascii_lowercase();
    if lower.starts_with("npub1") {
        return npub_key(&lower).map(|key| (key_address(&key), Some(lower)));
    }
    lower.parse::<std::net::Ipv6Addr>().ok().map(|a| a.octets()).filter(|a| a[0] == 0xfd).map(|a| (a, None))
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

/// SHA-256 (FIPS 180-4), of a message held whole: a key is 32 bytes.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] =
        [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for block in message.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let [a, b, c, d, e, f, g, hh] = v;
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            v = [t1.wrapping_add(s0.wrapping_add(maj)), a, b, c, d.wrapping_add(t1), e, f, g];
        }
        for (x, y) in h.iter_mut().zip(v) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 32];
    for (i, x) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha256_is_sha256() {
        // FIPS 180-4's examples, and messages around a block's edges.
        let cases: [(&[u8], &str); 4] = [
            (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
        ];
        for (message, digest) in cases {
            assert_eq!(hex(&sha256(message)), digest, "{}", String::from_utf8_lossy(message));
        }
        assert_eq!(
            hex(&sha256(&[b'a'; 1_000_000])),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn an_npub_is_a_key_and_its_address_is_what_fips_derives() {
        // The vector payd's identity is held to (payd/payd/src/main.rs).
        const NODE: &str = "npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl";
        const NODE_ADDRESS: &str = "fd14:af5b:b52d:a042:618:847d:f4e1:32dc";
        let address = NODE_ADDRESS.parse::<Ipv6Addr>().unwrap().octets();
        assert_eq!(key_address(&npub_key(NODE).unwrap()), address);
        assert_eq!(node(NODE), Some((address, Some(NODE.to_string()))));
        assert_eq!(node(&format!(" {} ", NODE.to_uppercase())), Some((address, Some(NODE.to_string()))));
        assert_eq!(node(NODE_ADDRESS), Some((address, None)));
        let mistyped = NODE.replace("9gvc", "9gvd");
        for bad in [
            "",
            "npub1",
            "nsec19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl",
            &mistyped,
            &NODE[..NODE.len() - 1],
            &format!("{NODE}q"),
        ] {
            assert_eq!(npub_key(bad), None, "{bad:?}");
            assert_eq!(node(bad), None, "{bad:?}");
        }
        assert_eq!(npub_key(&NODE.to_uppercase()), None, "an npub is written in lower case");
        for not_fips in ["2001:db8::1", "fe80::1", "fd00::1/64", "example.org"] {
            assert_eq!(node(not_fips), None, "{not_fips}");
        }
    }
}
