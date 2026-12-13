"""Buyers' reports for the tests, made as fips-exit-pay makes them: tokens
of a token key of the tests' own (a 2048-bit RSA key made here, from a
seed, the same each run), the report and its name signed with real
secp256k1 keys by fips-exit's own BIP-340, so that a relay that checks
signatures (strfry) takes them as it would a buyer's. A token is the key's
RSASSA-PSS signature of its message, as a blind signature unblinded is:
nothing that checks one can tell the two apart."""

import base64
import hashlib
import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "..", "payd", "proto", "vectors", "tokens.json")) as _file:
    _VECTORS = json.load(_file)
# Keys of the vectors, whose private halves nobody has: the other four
# places of a certificate, beside the tests' own key for 100 sat.
VECTOR_KEYS = [base64.b64decode(key["der"]) for key in _VECTORS["keys"]]
DENOMINATIONS = (1, 10, 100, 1000, 10000)
KEY_HEAD = bytes.fromhex(
    "30820152303d06092a864886f70d01010a3030a00d300b0609608648016503040202a11a301806092a864886f70d010108300b06"
    "09608648016503040202a2030201300382010f003082010a0282010100")
KEY_TAIL = bytes.fromhex("0203010001")
LIFETIME = 90 * 86400


def _probably_prime(n, rng):
    if n % 2 == 0:
        return n == 2
    for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(24):
        a = rng.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(rng):
    while True:
        # The two top bits set: two of them make a modulus of 2048 bits.
        p = rng.getrandbits(1024) | (3 << 1022) | 1
        if (p - 1) % 65537 and _probably_prime(p, rng):
            return p


_keys = {}


def token_key(seed=1):
    """A token key of the tests' own: (its DER, as payd/proto writes one;
    its modulus; its private exponent)."""
    if seed not in _keys:
        rng = random.Random(seed)
        p, q = _prime(rng), _prime(rng)
        n = p * q
        d = pow(65537, -1, (p - 1) * (q - 1))
        _keys[seed] = (KEY_HEAD + n.to_bytes(256, "big") + KEY_TAIL, n, d)
    return _keys[seed]


def _mgf1(seed, length):
    out = b""
    for counter in range((length + 47) // 48):
        out += hashlib.sha384(seed + counter.to_bytes(4, "big")).digest()
    return out[:length]


def token(key, message, salt=None):
    """`key`'s RSASSA-PSS signature of `message` (SHA-384, MGF1 with
    SHA-384, a salt of 48 bytes): a token."""
    _, n, d = key
    salt = os.urandom(48) if salt is None else salt
    h = hashlib.sha384(bytes(8) + hashlib.sha384(message).digest() + salt).digest()
    db = bytes(256 - 48 - 48 - 2) + b"\x01" + salt
    masked = bytes(a ^ b for a, b in zip(db, _mgf1(h, len(db))))
    em = bytes([masked[0] & 0x7F]) + masked[1:] + h + b"\xbc"
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(256, "big")


def message(exit, report, nonce):
    return b"fips-exit-token-v1" + bytes.fromhex(exit) + bytes.fromhex(report) + bytes.fromhex(nonce)


def certificate_keys(key=None):
    """A certificate's five keys, the tests' own for 100 sat."""
    key = token_key() if key is None else key
    return VECTOR_KEYS[:2] + [key[0]] + VECTOR_KEYS[3:]


def certificate(x, exit_secret, period, ders=None):
    """The certificate of `period` by the exit's key, as fips-exit advert
    signs it (`x` is the fips-exit script, loaded)."""
    ders = certificate_keys() if ders is None else ders
    return x.build_event(exit_secret, x.certificate_tags(period, ders), x.certificate_dated(period))


def report(x, report_secret, exit, created_at, key=None, problem="not-served", tokens=1, nonce=None,
           signed_for=None, more=()):
    """A report of `exit` (hex) by the report key `report_secret`, dated
    `created_at`, with `tokens` tokens of `key` (the tests' own by default)
    for its report key, or for `signed_for` (another report key, hex)."""
    key = token_key() if key is None else key
    author = x.schnorr_pubkey(report_secret).hex()
    tags = [["d", f"fips-exit-report:{exit}"], ["p", exit], ["t", "fips-exit-report"], ["problem", problem]]
    for at in range(tokens):
        n = nonce or os.urandom(32).hex()
        signature = token(key, message(exit, signed_for or author, n))
        tags.append(["token", hashlib.sha256(key[0]).hexdigest(), n, base64.b64encode(signature).decode()])
    tags += [list(tag) for tag in more]
    tags.append(["expiration", str(created_at + LIFETIME)])
    return x.build_event(report_secret, tags, created_at)


def name(x, reporter_secret, report_secret, exit, created_at, proof_exit=None):
    """The name put by `reporter_secret` to the report of `report_secret`
    of `exit`, its proof the report key's of the reporter and `proof_exit`
    (the same exit by default)."""
    report_key = x.schnorr_pubkey(report_secret).hex()
    reporter = x.schnorr_pubkey(reporter_secret)
    digest = hashlib.sha256(b"fips-exit-named-v1" + reporter + bytes.fromhex(proof_exit or exit)).digest()
    proof = x.schnorr_sign(digest, report_secret, os.urandom(32))
    tags = [["d", f"fips-exit-named:{report_key}"], ["p", exit], ["t", "fips-exit-named"],
            ["a", f"30078:{report_key}:fips-exit-report:{exit}"], ["proof", proof.hex()]]
    return x.build_event(reporter_secret, tags, created_at)
