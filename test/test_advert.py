"""The exit's advert on Nostr, as `fips-exit advert` makes and sends it.

    python3 -I -m unittest discover -s test

Standard library only, and no network beyond loopback: the relay is a
stand-in that runs inside the test. The tags are held to the same file as
the Rust crate that specifies them, payd/proto/vectors/advert.json.
"""

import base64
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import ipaddress
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
_loader = importlib.machinery.SourceFileLoader("fips_exit", os.path.join(HERE, "..", "fips-exit"))
_spec = importlib.util.spec_from_loader("fips_exit", _loader)
x = importlib.util.module_from_spec(_spec)
_loader.exec_module(x)
# Never the machine's Avahi service file: an advert run without ADVERT_MDNS
# takes it away, as root the live one. One in a directory that is not there,
# as where Avahi is not installed, for every test; the script refuses the
# machine's when it is loaded as a module (avahi_service_file). A test that
# wants Avahi makes the directory, or gives a path of its own.
_NO_AVAHI = tempfile.TemporaryDirectory()
x.AVAHI_SERVICE = os.path.join(_NO_AVAHI.name, "services", "fips-exit.service")
# Never the machine's certificates either, nor its record of runs: a test's
# own, where a test wants them.
x.CERTIFICATES = os.path.join(_NO_AVAHI.name, "certificates")
x.UP_RECORD = os.path.join(_NO_AVAHI.name, "up.json")


# Never the network beyond loopback: no OpenTimestamps calendar and no block
# explorer. A test that stamps stands its own in (Calendars).
def _no_network(url, data=None, accept=None, most=10_000, ends=None):
    raise OSError(f"no network in the tests: {url}")


x.http = _no_network

with open(os.path.join(HERE, "..", "payd", "proto", "vectors", "advert.json")) as _file:
    VECTORS = json.load(_file)
with open(os.path.join(HERE, "..", "payd", "proto", "vectors", "operator.json")) as _file:
    OPERATOR_VECTORS = json.load(_file)
with open(os.path.join(HERE, "..", "payd", "proto", "vectors", "tokens.json")) as _file:
    TOKEN_VECTORS = json.load(_file)
with open(os.path.join(HERE, "..", "payd", "proto", "vectors", "reports.json")) as _file:
    REPORT_VECTORS = json.load(_file)
with open(os.path.join(HERE, "..", "payd", "proto", "vectors", "stamps.json")) as _file:
    STAMP_VECTORS = json.load(_file)
sys.path.insert(0, HERE)
import reports_signed as signed  # noqa: E402  (beside this file)
KEY = bytes(31) + b"\x03"
# An organization's key, which signs its list of exits.
OPERATOR_KEY = bytes(31) + b"\x07"
ZERO = bytes(32)


def bech32(prefix, data):
    """`data` as a bech32 string: what the script only ever reads."""
    acc, bits, values = 0, 0, []
    for byte in data:
        acc, bits = (acc << 8) | byte, bits + 8
        while bits >= 5:
            bits -= 5
            values.append((acc >> bits) & 31)
    if bits:
        values.append((acc << (5 - bits)) & 31)
    expanded = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]
    check = x.bech32_polymod(expanded + values + [0] * 6) ^ 1
    values += [(check >> 5 * (5 - i)) & 31 for i in range(6)]
    return prefix + "1" + "".join(x.BECH32[v] for v in values)


class Schnorr(unittest.TestCase):
    """BIP-340, against the BIP's own vectors."""

    def test_the_bips_signing_vectors(self):
        vectors = [
            ("0000000000000000000000000000000000000000000000000000000000000003",
             "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
             "0000000000000000000000000000000000000000000000000000000000000000",
             "0000000000000000000000000000000000000000000000000000000000000000",
             "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
             "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"),
            ("B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
             "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
             "0000000000000000000000000000000000000000000000000000000000000001",
             "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
             "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341"
             "8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A"),
        ]
        for seckey, pub, aux, message, sig in vectors:
            seckey, message = bytes.fromhex(seckey), bytes.fromhex(message)
            self.assertEqual(x.schnorr_pubkey(seckey).hex().upper(), pub)
            made = x.schnorr_sign(message, seckey, bytes.fromhex(aux))
            self.assertEqual(made.hex().upper(), sig)
            self.assertTrue(x.schnorr_verify(message, bytes.fromhex(pub), made))

    def test_the_bips_verification_vectors(self):
        """BIP-340's test vectors 0 to 14 (bip-0340/test-vectors.csv), those
        of a 32-byte message: public key, message, signature, valid."""
        vectors = [
            ("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9", "00" * 32,
             "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0", True),
            ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
             "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A", True),
            ("DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8", "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
             "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7", True),
            ("25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517", "FF" * 32,
             "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3", True),
            ("D69C3509BB99E412E68B0FE8544E72837DFA30746D8BE2AA65975F29D22DC7B9", "4DF3C3F68FCC83B27E9D42C90431A72499F17875C81A599B566C9889B9696703",
             "00000000000000000000003B78CE563F89A0ED9414F5AA28AD0D96D6795F9C6376AFB1548AF603B3EB45C9F8207DEE1060CB71C04E80F593060B07D28308D7F4", True),
            ("EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
             "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B", False),
            ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
             "FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A14602975563CC27944640AC607CD107AE10923D9EF7A73C643E166BE5EBEAFA34B1AC553E2", False),
            ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
             "1FA62E331EDBC21C394792D2AB1100A7B432B013DF3F6FF4F99FCB33E0E1515F28890B3EDB6E7189B630448B515CE4F8622A954CFE545735AAEA5134FCCDB2BD", False),
            ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
             "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769961764B3AA9B2FFCB6EF947B6887A226E8D7C93E00C5ED0C1834FF0D0C2E6DA6", False),
            ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
             "0000000000000000000000000000000000000000000000000000000000000000123DDA8328AF9C23A94C1FEECFD123BA4FB73476F0D594DCB65C6425BD186051", False),
            ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
             "00000000000000000000000000000000000000000000000000000000000000017615FBAF5AE28864013C099742DEADB4DBA87F11AC6754F93780D5A1837CF197", False),
            ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
             "4A298DACAE57395A15D0795DDBFD1DCB564DA82B0F269BC70A74F8220429BA1D69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B", False),
            ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
             "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B", False),
            ("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
             "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", False),
            ("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC30", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
             "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B", False),
        ]
        for index, (pub, message, sig, valid) in enumerate(vectors):
            self.assertEqual(x.schnorr_verify(bytes.fromhex(message), bytes.fromhex(pub), bytes.fromhex(sig)), valid,
                             index)

    def test_a_changed_message_key_or_signature_does_not_verify(self):
        message = hashlib.sha256(b"advert").digest()
        sig = x.schnorr_sign(message, KEY, os.urandom(32))
        pub = x.schnorr_pubkey(KEY)
        self.assertTrue(x.schnorr_verify(message, pub, sig))
        self.assertFalse(x.schnorr_verify(hashlib.sha256(b"other").digest(), pub, sig))
        self.assertFalse(x.schnorr_verify(message, x.schnorr_pubkey(bytes(31) + b"\x05"), sig))
        self.assertFalse(x.schnorr_verify(message, pub, sig[:-1] + bytes([sig[-1] ^ 1])))
        self.assertFalse(x.schnorr_verify(message, pub, sig[:40]))

    def test_what_is_not_a_key_is_refused(self):
        for bad in (ZERO, bytes.fromhex("ff" * 32), b"\x03", KEY + b"\x00"):
            with self.assertRaises(x.AdvertError):
                x.schnorr_pubkey(bad)
            with self.assertRaises(x.AdvertError):
                x.schnorr_sign(ZERO, bad, ZERO)


class Keys(unittest.TestCase):
    def read(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".key") as f:
            f.write(text)
            f.flush()
            return x.read_key(f.name)

    def test_hex_and_nsec_give_the_same_key(self):
        self.assertEqual(self.read(KEY.hex() + "\n"), KEY)
        self.assertEqual(self.read(KEY.hex().upper()), KEY)
        self.assertEqual(self.read(bech32("nsec", KEY) + "\n"), KEY)
        self.assertEqual(self.read("  " + bech32("nsec", KEY).upper() + "  "), KEY)

    def test_what_is_not_a_key_is_not_read_and_not_repeated(self):
        nsec = bech32("nsec", KEY)
        for bad in (nsec[:-1] + ("q" if nsec[-1] != "q" else "p"), bech32("npub", KEY), nsec[:-4], "", "abc",
                    KEY.hex()[:-2], bech32("nsec", KEY[:20])):
            with self.assertRaises(x.AdvertError) as refused:
                self.read(bad)
            if bad:
                self.assertNotIn(bad, str(refused.exception), "what the file held is not printed")
        # A key as 32 raw bytes, or any file that is not text: the same answer,
        # and no error of Python's own that would quote a byte of it.
        for held in (KEY, bytes(range(200, 232)), b"\xff\xfe" + nsec.encode()):
            with tempfile.NamedTemporaryFile("wb", suffix=".key") as f:
                f.write(held)
                f.flush()
                with self.assertRaises(x.AdvertError) as refused:
                    x.read_key(f.name)
            self.assertIn("holds neither an nsec nor 64 hex digits", str(refused.exception))
            self.assertIsNone(refused.exception.__cause__)
            self.assertTrue(refused.exception.__suppress_context__, "nothing of the first error is shown")
        with self.assertRaises(x.AdvertError) as missing:
            x.read_key("/nonexistent/fips.key")
        self.assertIn("/nonexistent/fips.key", str(missing.exception))

    def test_the_address_of_a_key_is_what_fips_derives(self):
        # One identity three ways: its npub, its public key, its address.
        pub = x.schnorr_pubkey(KEY)
        self.assertEqual(x.bech32_key(bech32("npub", pub), "npub"), pub)
        self.assertEqual(x.npub_to_address(bech32("npub", pub)), x.key_address(pub))
        self.assertEqual(x.key_address(pub).packed, b"\xfd" + hashlib.sha256(pub).digest()[:15])
        for bad in ("npub1", "nsec1" + bech32("npub", pub)[5:], bech32("npub", pub)[:-1] + "!"):
            with self.assertRaises(ValueError):
                x.npub_to_address(bad)


class Tags(unittest.TestCase):
    """What an exit writes, against the cases the Rust crate is held to."""

    def test_an_exit_writes_the_tags_the_vectors_say(self):
        self.assertGreaterEqual(len(VECTORS["write"]), 45)
        for case in VECTORS["write"]:
            with self.subTest(case["case"]):
                if "tags" in case:
                    self.assertEqual(x.advert_tags(case["advert"], case["now"]), case["tags"])
                else:
                    with self.assertRaises(x.AdvertError):
                        x.advert_tags(case["advert"], case["now"])

    def test_an_exit_names_its_operator_as_a_key(self):
        advert = {"access": "allow-list", "name": "", "about": "", "expires": 1_800_010_800, "terms": None}
        self.assertNotIn("operator", [tag[0] for tag in x.advert_tags(advert, 1_800_000_000)])
        named = x.advert_tags(dict(advert, operator="0a" * 32), 1_800_000_000)
        self.assertEqual(named[-2:], [["operator", "0a" * 32], ["expiration", "1800010800"]])
        for wrong in ("0A" * 32, "0a" * 31, 42, "npub1" + "q" * 58):
            with self.assertRaises(x.AdvertError):
                x.advert_tags(dict(advert, operator=wrong), 1_800_000_000)

    def test_the_countries_are_the_vectors(self):
        self.assertEqual(x.COUNTRIES, VECTORS["countries"].split())
        self.assertEqual(len(x.COUNTRIES), 249)

    def test_an_access_word_nobody_knows_is_refused(self):
        advert = {"access": "invite", "name": "", "about": "", "expires": 10, "terms": None}
        with self.assertRaises(x.AdvertError):
            x.advert_tags(advert, 1)

    def test_text_is_tidied_as_the_vectors_say(self):
        self.assertGreaterEqual(len(VECTORS["tidy"]), 70)
        for case in VECTORS["tidy"]:
            with self.subTest(repr(case["text"])):
                self.assertEqual(x.tidy(case["text"], case["limit"]), case["tidy"])
                # An exit writes only what a reader would show as it is.
                self.assertEqual(x.text_in_order(case["text"], case["limit"]), case["text"] == case["tidy"])

    def test_no_character_that_cannot_be_seen_is_written_in_these_files(self):
        """The script, this test and the vectors name such characters by
        number or as escapes. As themselves they could not be reviewed, and
        an editor that drops them would change what the code does."""
        files = ("../fips-exit", "test_advert.py", "../payd/proto/vectors/advert.json", "../payd/proto/src/lib.rs")
        for name in files:
            with open(os.path.join(HERE, name), encoding="utf-8") as file:
                for number, line in enumerate(file, 1):
                    unseen = [hex(ord(c)) for c in line.rstrip("\n") if x._among(c, x.HIDDEN)]
                    self.assertEqual(unseen, [], f"{name}:{number}")


class OperatorList(unittest.TestCase):
    """An operator's list as the exit checks it before it carries one,
    against the cases the Rust crate is held to."""

    def test_a_list_is_read_as_the_vectors_say(self):
        self.assertGreaterEqual(len(OPERATOR_VECTORS["read"]), 20)
        for case in OPERATOR_VECTORS["read"]:
            with self.subTest(case["case"]):
                self.assertEqual(x.operator_list_read(case["tags"], case["created_at"], case["now"]), case["list"])

    def test_the_newer_list_is_the_one_the_vectors_say(self):
        for case in OPERATOR_VECTORS["order"]:
            with self.subTest(case["case"]):
                at = lambda side: (case[side]["created_at"], case[side]["id"])
                self.assertEqual(x.newer(at("list"), at("than")), case["newer"])

    def test_an_event_holds_only_as_it_was_signed(self):
        event = x.build_event(OPERATOR_KEY, [["d", x.OPERATOR_LIST_D], ["name", "Ex\u00e4mple"]], 1_800_000_000)
        self.assertTrue(x.event_holds(event))
        for field, value in (("tags", [["d", x.OPERATOR_LIST_D]]), ("created_at", 1_800_000_001), ("content", "x"),
                             ("pubkey", x.schnorr_pubkey(KEY).hex()), ("sig", "00" * 64), ("id", "00" * 32),
                             ("kind", "30078"), ("tags", [["d", 1]]), ("created_at", -1)):
            with self.subTest(field=field, value=value):
                self.assertFalse(x.event_holds(dict(event, **{field: value})))
        self.assertFalse(x.event_holds({}))
        self.assertFalse(x.event_holds([]))
        # Half a surrogate pair, which JSON lets through and UTF-8 cannot
        # write: never signed, and no reason to stop.
        self.assertFalse(x.event_holds(dict(event, tags=[["d", "\ud800"]])))
        self.assertFalse(x.event_holds(dict(event, content="\udfff")))

    def test_what_a_relay_sent_before_it_stopped_answering_is_kept(self):
        event = x.build_event(OPERATOR_KEY, [["d", x.OPERATOR_LIST_D]], 1_800_000_000)
        asked = []
        relay = Relay(lambda sub: asked.append(sub) or [["EVENT", sub, event]], queries=True)  # and no EOSE
        self.addCleanup(relay.close)
        self.assertEqual(x.fetch({"kinds": [x.KIND]}, relay.url, timeout=1), [event])
        (req, sub, question), = relay.seen
        self.assertEqual((req, question), ("REQ", {"kinds": [x.KIND], "limit": 20}))
        silent = Relay(lambda sub: [], queries=True)
        self.addCleanup(silent.close)
        with self.assertRaises(x.AdvertError):
            x.fetch({"kinds": [x.KIND]}, silent.url, timeout=1)


class PayPort(unittest.TestCase):
    """PAY_PORT as the payment service takes it: ASCII digits, 1024 to 65535."""

    def test_a_port_is_read_as_the_service_reads_it(self):
        self.assertEqual(x.pay_port({}), 5170)
        self.assertEqual(x.pay_port({"PAY_PORT": "6000"}), 6000)
        self.assertEqual(x.pay_port({"PAY_PORT": "65535"}), 65535)
        for bad in ("80", "1023", "65536", "05170", "+6000", "6000 ", "\u00b2", "\uff15\uff11\uff17\uff10", "http"):
            self.assertIsNone(x.pay_port({"PAY_PORT": bad}, strict=False), repr(bad))
            with self.assertRaises(SystemExit):
                x.pay_port({"PAY_PORT": bad})

    def test_the_service_is_the_process_systemd_says(self):
        saved = x.run
        self.addCleanup(lambda: setattr(x, "run", saved))
        for said, pid in (("1234\n", 1234), ("0\n", 0), ("\n", 0), ("-1\n", 0), ("12 34\n", 0)):
            x.run = lambda *argv, check=True, stdin=None, said=said: unittest.mock.Mock(returncode=0, stdout=said)
            self.assertEqual(x.payd_pid(), pid, repr(said))

        def no_systemctl(*argv, check=True, stdin=None):
            raise FileNotFoundError(argv[0])
        x.run = no_systemctl
        self.assertEqual(x.payd_pid(), 0)

    def test_the_port_is_the_services_only_where_its_process_holds_the_socket(self):
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        saved = x.payd_pid
        self.addCleanup(lambda: setattr(x, "payd_pid", saved))
        # Not listening yet, then listening: in this process.
        x.payd_pid = os.getpid
        self.assertFalse(x.payd_listens(port, wait=0))
        listener.listen(1)
        self.assertTrue(x.payd_listens(port, wait=0))
        # Another process, whatever it is called, is not the service; and
        # where systemd says no process is, nothing is asked.
        other = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(30)"])
        self.addCleanup(lambda: (other.kill(), other.wait()))
        x.payd_pid = lambda: other.pid
        self.assertFalse(x.payd_listens(port, wait=0))
        x.payd_pid = lambda: 0
        self.assertFalse(x.payd_listens(port, wait=0))


class Event(unittest.TestCase):
    TAGS = [["d", "fips-exit"], ["v", "1"], ["access", "allow-list"], ["name", "Zürich ☕"],
            ["country", "CH"], ["expiration", "1800010800"]]

    def test_id_and_signature_are_nip_01s(self):
        e = x.build_event(KEY, self.TAGS, 1_800_000_000, aux=ZERO)
        self.assertEqual((e["kind"], e["content"], e["created_at"]), (30078, "", 1_800_000_000))
        self.assertEqual(e["pubkey"], x.schnorr_pubkey(KEY).hex())
        self.assertEqual(e["tags"], self.TAGS)
        # The id is the hash of this exact serialisation: no spaces, and
        # characters outside ASCII as themselves, not escaped.
        body = '[0,"%s",1800000000,30078,%s,""]' % (
            e["pubkey"], json.dumps(self.TAGS, separators=(",", ":"), ensure_ascii=False))
        self.assertIn("Zürich ☕", body)
        self.assertEqual(e["id"], hashlib.sha256(body.encode()).hexdigest())
        self.assertTrue(x.schnorr_verify(bytes.fromhex(e["id"]), bytes.fromhex(e["pubkey"]), bytes.fromhex(e["sig"])))
        # The same event again is the same event, but for the signature's randomness.
        again = x.build_event(KEY, self.TAGS, 1_800_000_000)
        self.assertEqual(again["id"], e["id"])
        self.assertNotEqual(again["sig"], e["sig"])


class LocalNetwork(unittest.TestCase):
    """The advert announced on the local network (ADVERT_MDNS=on), held to
    the vector fips-exit-pay find is held to."""

    with open(os.path.join(HERE, "..", "payd", "proto", "vectors", "mdns.json")) as file:
        VECTOR = json.load(file)

    def test_the_txt_record_is_the_vectors(self):
        event = self.VECTOR["event"]
        again = x.build_event(KEY, event["tags"], event["created_at"], aux=ZERO)
        self.assertEqual(again, event, "the vector's event is the script's")
        txt = x.mdns_txt(event)
        self.assertEqual(txt, self.VECTOR["txt"])
        self.assertEqual(txt[:2], ["v=1", "npub=" + bech32("npub", bytes.fromhex(event["pubkey"]))])
        # Each string fits one of TXT's (255 bytes), in ASCII; the pieces,
        # in order, are the event.
        self.assertTrue(all(len(t.encode()) <= 255 and t.isascii() for t in txt))
        pieces = [t.split("=", 1) for t in txt[2:]]
        self.assertEqual([k for k, _ in pieces], [f"e{i}" for i in range(len(pieces))])
        self.assertGreater(len(pieces), 1)
        self.assertEqual(json.loads("".join(v for _, v in pieces)), event)

    def test_npub_is_what_is_read_back(self):
        for key in (bytes(32), bytes(range(32)), b"\xff" * 32, KEY):
            self.assertEqual(x.npub_of(key), bech32("npub", key))
            self.assertEqual(x.bech32_key(x.npub_of(key), "npub"), key)

    def test_avahis_file(self):
        import xml.dom.minidom
        txt = self.VECTOR["txt"]
        text = x.avahi_service('An "exit" <&> here', txt)
        doc = xml.dom.minidom.parseString(text)
        self.assertEqual(doc.getElementsByTagName("name")[0].firstChild.data, 'An "exit" <&> here')
        self.assertEqual(doc.getElementsByTagName("type")[0].firstChild.data, "_fips-exit._udp")
        self.assertEqual(doc.getElementsByTagName("port")[0].firstChild.data, "0")
        self.assertEqual([r.firstChild.data for r in doc.getElementsByTagName("txt-record")], txt)

    def test_the_name_fits_a_label(self):
        npub = x.npub_of(KEY)
        self.assertEqual(x.mdns_name("", npub), "fips exit " + npub[:16])
        self.assertEqual(x.mdns_name("Zürich ☕", npub), "Zürich ☕")
        long = x.mdns_name("ü" * 40, npub)
        self.assertLessEqual(len(long.encode()), 63)
        self.assertTrue(long.startswith("ü" * 31))

    def test_the_machines_own_file_is_not_a_tests(self):
        # Every file call stood in: were the refusal broken, nothing of the
        # machine's would be touched all the same.
        calls = unittest.mock.Mock()
        with unittest.mock.patch.object(x, "AVAHI_SERVICE", x.MACHINES_AVAHI_SERVICE), \
                unittest.mock.patch.object(x.os, "remove", calls.remove), \
                unittest.mock.patch.object(x.os, "replace", calls.replace), \
                unittest.mock.patch.object(x.os.path, "isdir", calls.isdir), \
                unittest.mock.patch("builtins.open", calls.open):
            with self.assertRaisesRegex(RuntimeError, "is the machine's"):
                x.mdns_withdraw()
            with self.assertRaisesRegex(RuntimeError, "is the machine's"):
                x.mdns_announce({}, self.VECTOR["event"])
        self.assertEqual(calls.mock_calls, [])
        self.assertEqual(x.MACHINES_AVAHI_SERVICE, "/etc/avahi/services/fips-exit.service")
        self.assertNotEqual(x.AVAHI_SERVICE, x.MACHINES_AVAHI_SERVICE, "and no test has it")

    def test_announced_and_taken_back(self):
        with tempfile.TemporaryDirectory() as directory:
            service = os.path.join(directory, "services", "fips-exit.service")
            config = {"ADVERT_NAME": "Here"}
            with unittest.mock.patch.object(x, "AVAHI_SERVICE", service):
                # No Avahi: nothing written, and said.
                written, why = x.mdns_announce(config, self.VECTOR["event"])
                self.assertFalse(written)
                self.assertIn("no Avahi here", why)
                os.mkdir(os.path.dirname(service))
                with unittest.mock.patch.object(x.subprocess, "run") as run:
                    run.return_value.returncode = 0
                    self.assertEqual(x.mdns_announce(config, self.VECTOR["event"]), (True, None))
                    with open(service) as file:
                        self.assertIn("<txt-record>e0=", file.read())
                    self.assertEqual(oct(os.stat(service).st_mode & 0o777), "0o644")
                    run.return_value.returncode = 3
                    written, why = x.mdns_announce(config, self.VECTOR["event"])
                    self.assertTrue(written)
                    self.assertIn("avahi-daemon is not running", why)
                self.assertEqual(os.listdir(os.path.dirname(service)), ["fips-exit.service"], "no file left half")
                # No systemctl to ask: written, and said.
                with unittest.mock.patch.object(x.subprocess, "run", side_effect=FileNotFoundError("systemctl")):
                    written, why = x.mdns_announce(config, self.VECTOR["event"])
                    self.assertTrue(written)
                    self.assertIn("systemctl could not say", why)
                self.assertTrue(x.mdns_withdraw())
                self.assertFalse(x.mdns_withdraw())
                # Not writable: nothing written, nothing left, and said; no exception.
                if os.geteuid() != 0:
                    os.chmod(os.path.dirname(service), 0o500)
                    try:
                        written, why = x.mdns_announce(config, self.VECTOR["event"])
                        self.assertFalse(written)
                        self.assertIn("not on the local network", why)
                        self.assertEqual(os.listdir(os.path.dirname(service)), [])
                    finally:
                        os.chmod(os.path.dirname(service), 0o700)


class Relays(unittest.TestCase):
    NPUB = bech32("npub", x.schnorr_pubkey(KEY))

    def test_urls(self):
        self.assertEqual(x.parse_relay("wss://relay.example.org"), (True, "relay.example.org", 443, "/"))
        self.assertEqual(x.parse_relay("ws://10.0.0.5:7777/nostr"), (False, "10.0.0.5", 7777, "/nostr"))
        self.assertEqual(x.parse_relay(f"ws://{self.NPUB}.fips:7777"), (False, f"{self.NPUB}.fips", 7777, "/"))

    def test_bad_urls_are_refused(self):
        for bad in ("relay.example.org", "http://relay.example.org", "wss://relay.example.org:99999",
                    "wss://relay.example.org:0", "ws://home.fips", f"wss://{self.NPUB}.fips", "wss://exa mple.org",
                    "wss://x/ y", "ws://[fd00::1]:80", "",
                    # Names the resolver would refuse with an error of its own.
                    "wss://relay..example.org", "wss://.example.org", "wss://example.org.", "wss://-a.example",
                    "wss://a-.example", "wss://" + "a" * 64 + ".example", "wss://" + "a." * 127 + "example"):
            with self.assertRaises(x.AdvertError, msg=bad):
                x.parse_relay(bad)

    def test_the_list_needs_one_relay_and_has_a_ceiling(self):
        self.assertEqual(x.parse_relays("wss://a.example, ws://b.example"), ["wss://a.example", "ws://b.example"])
        self.assertEqual(len(x.parse_relays(" ".join(f"wss://r{i}.example" for i in range(x.MAX_RELAYS)))), x.MAX_RELAYS)
        for bad in ("", " , ", " ".join(f"wss://r{i}.example" for i in range(x.MAX_RELAYS + 1)),
                    "wss://a.example nonsense"):
            with self.assertRaises(x.AdvertError, msg=bad):
                x.parse_relays(bad)

    def test_default_is_the_list_in_its_place_and_each_relay_once(self):
        self.assertEqual(x.parse_relays("default"), x.DEFAULT_RELAYS)
        self.assertEqual(x.parse_relays("wss://mine.example default wss://nos.lol"),
                         ["wss://mine.example", *x.DEFAULT_RELAYS])
        self.assertEqual(x.parse_relays("default, default"), x.DEFAULT_RELAYS)
        # The same relay written another way is the same relay.
        self.assertEqual(x.parse_relays("default wss://NOS.LOL/ wss://relay.primal.net:443"), x.DEFAULT_RELAYS)
        # The mesh relay first, every one of them a relay, and room for more.
        self.assertTrue(x.DEFAULT_RELAYS[0].startswith("ws://npub1") and x.DEFAULT_RELAYS[0].endswith(".fips"))
        for url in x.DEFAULT_RELAYS:
            x.parse_relay(url)
        self.assertLess(len(x.DEFAULT_RELAYS), x.MAX_RELAYS)
        self.assertEqual(len(set(x.DEFAULT_RELAYS)), len(x.DEFAULT_RELAYS))


def frame(opcode, payload, last=True):
    """One frame as a server sends it: not masked."""
    head = bytes([(0x80 if last else 0) | opcode])
    n = len(payload)
    if n < 126:
        head += bytes([n])
    elif n < 65536:
        head += bytes([126]) + struct.pack(">H", n)
    else:
        head += bytes([127]) + struct.pack(">Q", n)
    return head + payload


class Relay:
    """A Nostr relay as far as an EVENT goes: on loopback, for one test.
    `answer` makes its reply to an event out of the event; `seen` is what
    it was sent. Asked for anything, it holds nothing; with `queries`,
    `answer` answers a REQ too, out of its subscription."""

    def __init__(self, answer, queries=False):
        self.answer, self.seen, self.queries = answer, [], queries
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.url = "ws://127.0.0.1:%d/" % self.listener.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                peer, _ = self.listener.accept()
            except OSError:
                return
            with peer:
                try:
                    self.talk(peer)
                except (OSError, ValueError, x.AdvertError):
                    pass

    def talk(self, peer):
        peer.settimeout(5)
        head = b""
        while b"\r\n\r\n" not in head:
            head += peer.recv(1)
        key = [line.split(b": ", 1)[1] for line in head.split(b"\r\n")
               if line.lower().startswith(b"sec-websocket-key")][0]
        accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        peer.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        # A client's frames are masked, which the script's own reader takes too.
        message = json.loads(x._receive_message(peer, time.monotonic() + 5))
        if message[0] == "REQ" and not self.queries:
            # It holds nothing: asked for the certificates, it says so.
            peer.sendall(frame(0x1, json.dumps(["EOSE", message[1]]).encode()))
            peer.recv(64)
            return
        self.seen.append(message)
        for reply in self.answer(message[1]):
            if callable(reply):
                reply(peer)  # whatever it does with the connection
                continue
            payload = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
            peer.sendall(frame(0x9 if reply == b"ping" else 0x1, payload))
        peer.recv(64)  # until the client hangs up

    def close(self):
        self.listener.close()


class Publish(unittest.TestCase):
    def event(self):
        return x.build_event(KEY, Event.TAGS, 1_800_000_000)

    def relay(self, answer):
        relay = Relay(answer)
        self.addCleanup(relay.close)
        return relay

    def test_an_accepted_event_is_the_one_that_was_made(self):
        relay = self.relay(lambda e: [["OK", e["id"], True, ""]])
        event = self.event()
        self.assertEqual(x.publish(event, relay.url), "")
        self.assertEqual(relay.seen, [["EVENT", event]])

    def test_a_relay_may_say_other_things_first_and_ping(self):
        relay = self.relay(lambda e: [["NOTICE", "hello"], b"not json", b"ping", ["OK", "another id", True, ""],
                                      ["OK", e["id"], True, "duplicate: already have this event"]])
        self.assertEqual(x.publish(self.event(), relay.url), "duplicate: already have this event")

    def test_a_rejection_is_said_with_the_relays_reason(self):
        relay = self.relay(lambda e: [["OK", e["id"], False, "blocked: not on the list " + "x" * 500]])
        with self.assertRaises(x.AdvertError) as refused:
            x.publish(self.event(), relay.url)
        self.assertIn("blocked: not on the list", str(refused.exception))
        self.assertLess(len(str(refused.exception)), 200, "a relay's words are cut")

    def test_a_relays_words_cannot_do_anything_to_the_terminal(self):
        relay = self.relay(lambda e: [["OK", e["id"], True, "fine\x1b[2J\x07\nfips-exit: all is lost"]])
        self.assertEqual(x.publish(self.event(), relay.url), "fine?[2J??fips-exit: all is lost")

    def test_a_relay_that_says_nothing_is_not_waited_for_for_ever(self):
        relay = self.relay(lambda e: [])
        with self.assertRaises((x.AdvertError, OSError)):
            x.publish(self.event(), relay.url, timeout=0.5)

    def test_an_oversized_frame_ends_it(self):
        relay = self.relay(lambda e: [lambda peer: peer.sendall(bytes([0x81, 127]) + struct.pack(">Q", 1 << 40))])
        with self.assertRaises(x.AdvertError) as refused:
            x.publish(self.event(), relay.url, timeout=2)
        self.assertIn("oversized", str(refused.exception))
        # And one that is within the limit frame by frame, and not as a whole.
        def three_parts(peer):
            for part in range(3):
                peer.sendall(frame(0x1 if part == 0 else 0x0, b"x" * 60000, last=False))
        relay = self.relay(lambda e: [three_parts])
        with self.assertRaises(x.AdvertError) as refused:
            x.publish(self.event(), relay.url, timeout=2)
        self.assertIn("oversized", str(refused.exception))

    def test_an_answer_in_several_frames_is_one_answer(self):
        def in_parts(e):
            answer = json.dumps(["OK", e["id"], True, "stored"]).encode()
            return [lambda peer: peer.sendall(frame(0x1, answer[:10], last=False) + frame(0x9, b"still there?")
                                              + frame(0x0, answer[10:30], last=False) + frame(0x0, answer[30:]))]
        self.assertEqual(x.publish(self.event(), self.relay(in_parts).url), "stored")
        # A binary message, whole or in parts, is not an answer; the text after it is.
        def binary_first(e):
            return [lambda peer: peer.sendall(frame(0x2, b"\x00\x01", last=False) + frame(0x0, b"\x02")),
                    ["OK", e["id"], True, ""]]
        self.assertEqual(x.publish(self.event(), self.relay(binary_first).url), "")

    def test_a_relay_that_keeps_sending_is_not_waited_for_any_longer(self):
        """The time is for the whole answer: a ping now and then, or a byte
        now and then, does not buy more of it."""
        def pings(peer):
            for _ in range(40):
                peer.sendall(frame(0x9, b"ping"))
                time.sleep(0.2)

        def drips(peer):
            peer.sendall(bytes([0x81, 126]) + struct.pack(">H", 65535))
            for _ in range(20):
                peer.sendall(b"x")
                time.sleep(0.4)

        for behaviour in (pings, drips):
            relay = self.relay(lambda e, behaviour=behaviour: [behaviour])
            started = time.monotonic()
            with self.assertRaises(x.AdvertError) as refused:
                x.publish(self.event(), relay.url, timeout=1)
            self.assertIn("in time", str(refused.exception))
            self.assertLess(time.monotonic() - started, 3, behaviour.__name__)

    def test_an_answer_nested_deeper_than_python_follows_is_not_an_answer(self):
        relay = self.relay(lambda e: [b"[" * 60000, ["OK", e["id"], True, "after it"]])
        self.assertEqual(x.publish(self.event(), relay.url), "after it")

    def test_what_is_not_a_relay_is_said(self):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def http():
            peer, _ = listener.accept()
            with peer:
                peer.recv(4096)
                peer.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        threading.Thread(target=http, daemon=True).start()
        with self.assertRaises(x.AdvertError) as refused:
            x.publish(self.event(), "ws://127.0.0.1:%d" % listener.getsockname()[1], timeout=2)
        self.assertIn("404", str(refused.exception))


class AdvertCommand(unittest.TestCase):
    """`fips-exit advert`, with the node's address and the daemon's device
    stood in for: everything else is the command as it runs. The tests are
    its subclasses'."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.key = os.path.join(self.dir.name, "fips.key")
        with open(self.key, "w") as f:
            f.write(bech32("nsec", KEY) + "\n")
        self.config = os.path.join(self.dir.name, "config")
        self.saved = (x.CONFIG, x.mesh_address, x.tun_present, x.PAYD_ADMIN, x.OPERATOR_LEFT, x.ADVERT_STATE,
                      x.AVAHI_SERVICE, x.CERTIFICATES, x.UP_RECORD)
        x.CERTIFICATES = os.path.join(self.dir.name, "certificates")
        x.UP_RECORD = os.path.join(self.dir.name, "state", "up.json")
        x.CONFIG = self.config
        x.ADVERT_STATE = os.path.join(self.dir.name, "state", "advert.json")
        # Avahi's, of this test alone, and not there until a test makes it.
        x.AVAHI_SERVICE = os.path.join(self.dir.name, "avahi", "services", "fips-exit.service")
        x.OPERATOR_LEFT = os.path.join(self.dir.name, "operator.json")
        # No payment service, unless a test stands one in.
        x.PAYD_ADMIN = os.path.join(self.dir.name, "admin.sock")
        x.mesh_address = lambda config: x.key_address(x.schnorr_pubkey(KEY))
        x.tun_present = lambda config: True
        self.addCleanup(self.restore)

    def restore(self):
        (x.CONFIG, x.mesh_address, x.tun_present, x.PAYD_ADMIN, x.OPERATOR_LEFT, x.ADVERT_STATE,
         x.AVAHI_SERVICE, x.CERTIFICATES, x.UP_RECORD) = self.saved

    def advert_state(self):
        with open(x.ADVERT_STATE) as file:
            return json.load(file)

    def service(self, answers):
        """A payment service's socket for the operator: `answers` by command."""
        server = socket.socket(socket.AF_UNIX)
        server.bind(x.PAYD_ADMIN)
        server.listen(4)
        self.addCleanup(server.close)

        def serve():
            while True:
                try:
                    peer, _ = server.accept()
                except OSError:
                    return
                with peer:
                    asked = peer.makefile().readline().strip()
                    peer.sendall(answers.get(asked, "err command\n").encode())

        threading.Thread(target=serve, daemon=True).start()

    def configure(self, **settings):
        settings.setdefault("FIPS_KEY", self.key)
        with open(self.config, "w") as f:
            f.write("# an exit\n" + "".join(f"{k}={v}\n" for k, v in settings.items()))

    def run_advert(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            try:
                x.cmd_advert(*args)
                status = 0
            except SystemExit as stopped:
                status = stopped.code
        return status, out.getvalue()


class Command(AdvertCommand):
    def test_nothing_is_said_without_a_relay(self):
        self.configure(COUNTRY="DE")
        self.assertEqual(
            self.run_advert(),
            (0, f"fips-exit: no advert: neither ADVERT_RELAYS nor ADVERT_MDNS=on is set in {self.config}\n"))

    def test_the_operator_left_from_0_8_0_is_said_until_it_is_gone(self):
        self.configure(COUNTRY="DE")
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            self.assertEqual(self.run_advert()[0], 0)
        self.assertEqual(said.getvalue(), "")
        with open(x.OPERATOR_LEFT, "w") as file:
            file.write("{}\n")
        for what in ("publish", "show"):
            said = io.StringIO()
            with contextlib.redirect_stderr(said):
                self.run_advert(what)
            self.assertEqual(said.getvalue(), f"fips-exit: {x.OPERATOR_LEFT} is left from 0.8.0, which named the "
                             f"operator it holds in each advert; nothing reads it now: delete it "
                             f"(sudo rm {x.OPERATOR_LEFT})\n")

    def test_on_the_local_network_alone_and_taken_back(self):
        services = os.path.join(self.dir.name, "services")
        os.mkdir(services)
        service = os.path.join(services, "fips-exit.service")
        saved = (x.AVAHI_SERVICE, x.subprocess.run)
        self.addCleanup(lambda: (setattr(x, "AVAHI_SERVICE", saved[0]), setattr(x.subprocess, "run", saved[1])))
        x.AVAHI_SERVICE = service
        x.subprocess.run = lambda *a, **k: unittest.mock.Mock(returncode=0)
        # No relay named: the advert goes to the local network only.
        self.configure(ADVERT_MDNS="on", ADVERT_NAME="Here", COUNTRY="DE")
        status, out = self.run_advert()
        # Its certificates are signed, and kept, once it is announced.
        signed = [f"certificate of period {period} signed: no token keys\n"
                  for period in x.token_periods(int(time.time()))]
        self.assertEqual((status, out), (0, "local network: announced (_fips-exit._udp, through Avahi)\n" + "".join(signed)))
        self.assertEqual((self.advert_state()["lan"], self.advert_state()["advertised"]), ("announced", True))
        with open(service) as file:
            text = file.read()
        self.assertIn("<name>Here</name>", text)
        # What it carries is an advert, signed, that says what the config says.
        import xml.dom.minidom
        txt = [r.firstChild.data for r in xml.dom.minidom.parseString(text).getElementsByTagName("txt-record")]
        event = json.loads("".join(t.split("=", 1)[1] for t in txt[2:]))
        self.assertEqual(event["pubkey"], x.schnorr_pubkey(KEY).hex())
        self.assertIn(["country", "DE"], event["tags"])
        self.assertTrue(x.schnorr_verify(bytes.fromhex(event["id"]), bytes.fromhex(event["pubkey"]),
                                         bytes.fromhex(event["sig"])))
        # Written, but Avahi does not run: not announced, and the state says why.
        x.subprocess.run = lambda *a, **k: unittest.mock.Mock(returncode=3)
        self.run_advert()
        self.assertFalse(self.advert_state()["advertised"])
        self.assertIn("avahi-daemon is not running", self.advert_state()["lan"])
        x.subprocess.run = lambda *a, **k: unittest.mock.Mock(returncode=0)
        # The exit stopped: taken back.
        x.tun_present = lambda config: False
        self.assertEqual(self.run_advert()[1], "fips-exit: no longer on the local network\n"
                         "fips-exit: no advert: the exit is not running\n")
        self.assertFalse(os.path.exists(service))
        # Turned off: taken back too.
        x.tun_present = lambda config: True
        self.run_advert()
        self.assertTrue(os.path.exists(service))
        self.configure(ADVERT_MDNS="off")
        self.assertIn("no longer on the local network (ADVERT_MDNS is off)", self.run_advert()[1])
        self.assertFalse(os.path.exists(service))
        # Neither on nor off.
        self.configure(ADVERT_MDNS="yes")
        self.assertEqual(self.run_advert()[0], "fips-exit: ADVERT_MDNS is on or off, not yes")

    def test_the_advert_says_what_the_config_says(self):
        relay = Relay(lambda e: [["OK", e["id"], True, ""]])
        self.addCleanup(relay.close)
        self.configure(ADVERT_RELAYS=f"{relay.url}", ADVERT_NAME='"An   exit"', ADVERT_ABOUT="In a rack   # not this",
                       COUNTRY="DE", ACCESS="paid")
        status, out = self.run_advert()
        self.assertEqual((status, out), (0, f"{relay.url}: accepted\n"))
        (_, event), = relay.seen
        self.assertEqual(event["pubkey"], x.schnorr_pubkey(KEY).hex())
        self.assertTrue(x.schnorr_verify(bytes.fromhex(event["id"]), bytes.fromhex(event["pubkey"]),
                                         bytes.fromhex(event["sig"])))
        expires = event["created_at"] + 3 * 3600
        # Its payment service does not run, so nothing is sold: an exit with ACCESS=paid says allow-list.
        self.assertEqual(event["tags"], [["d", "fips-exit"], ["v", "1"], ["access", "allow-list"],
                                         ["name", "An exit"], ["about", "In a rack"], ["country", "DE"],
                                         ["expiration", str(expires)]])

    TERMS = {"price_msat_per_gb": 2000000, "methods": ["cashu"], "port": 5170, "mints": ["https://mint.example.org"],
             "packages": [{"id": "1gb", "bytes": 10**9, "sat": 1500, "days": 30}]}

    def test_an_exit_that_sells_says_paid_and_what_its_service_says_it_costs(self):
        self.configure(COUNTRY="DE", ACCESS="paid")
        self.service({"terms": f"terms {json.dumps(self.TERMS)}\nok\n"})
        status, out = self.run_advert("show")
        self.assertEqual(status, 0, out)
        event = json.loads(out)
        expires = event["created_at"] + 3 * 3600
        self.assertEqual(event["tags"], [["d", "fips-exit"], ["v", "1"], ["access", "paid"], ["country", "DE"],
                                         ["price", "2000000"], ["pay", "cashu"], ["port", "5170"],
                                         ["mint", "https://mint.example.org"],
                                         ["package", "1gb", "1000000000", "1500", "30"],
                                         ["expiration", str(expires)]])
        # Not for sale without ACCESS=paid, whatever a service says.
        self.configure(COUNTRY="DE")
        self.assertIn(["access", "allow-list"], json.loads(self.run_advert("show")[1])["tags"])

    def test_an_exit_that_sells_says_its_live_packages_by_band(self):
        self.configure(ACCESS="paid")
        terms = f"terms {json.dumps(self.TERMS)}\nok\n"
        for count, said in (("0", None), ("4", None), ("5", "5"), ("9", "5"), ("24", "10"), ("10000", "10000"),
                            ("99999", "10000"), ("-3", None), ("lots", None)):
            with self.subTest(count):
                os.unlink(x.PAYD_ADMIN) if os.path.exists(x.PAYD_ADMIN) else None
                self.service({"terms": terms, "active": f"ok {count}\n"})
                tags = json.loads(self.run_advert("show")[1])["tags"]
                self.assertEqual([tag for tag in tags if tag[0] == "active"], [["active", said]] if said else [])
                if said:
                    self.assertEqual(tags[tags.index(["active", said]) + 1][0], "price")
        # A run keeps what it said, for fips-ui.
        relay = Relay(lambda e: [["OK", e["id"], True, ""]])
        self.addCleanup(relay.close)
        self.configure(ACCESS="paid", ADVERT_RELAYS=relay.url)
        os.unlink(x.PAYD_ADMIN)
        self.service({"terms": terms, "active": "ok 30\n"})
        self.assertEqual(self.run_advert()[0], 0)
        self.assertEqual(self.advert_state()["event"]["says"]["active_packages"], 25)
        self.configure(ACCESS="paid")
        # A service from before `active`: nothing said, and the advert as before.
        os.unlink(x.PAYD_ADMIN)
        self.service({"terms": terms})
        self.assertNotIn("active", [tag[0] for tag in json.loads(self.run_advert("show")[1])["tags"]])
        # Not a paid exit: not asked.
        self.configure()
        self.assertNotIn("active", [tag[0] for tag in json.loads(self.run_advert("show")[1])["tags"]])

    def test_a_service_that_sells_nothing_is_not_a_paid_exit(self):
        self.configure(ACCESS="paid")
        not_selling = dict(self.TERMS, methods=[])
        for said in (f"terms {json.dumps(not_selling)}\nok\n", "err command\n", "ok\n", "terms {\nok\n",
                     "terms [1, 2]\nok\n", f"terms {json.dumps(dict(self.TERMS, mints='x'))}\nok\n",
                     f"terms {json.dumps(dict(self.TERMS, packages=[['1gb']]))}\nok\n",
                     f"terms {json.dumps(dict(self.TERMS, methods=[1]))}\nok\n",
                     "terms " + "[" * 100000 + "\nok\n"):
            os.path.exists(x.PAYD_ADMIN) and os.unlink(x.PAYD_ADMIN)
            self.service({"terms": said})
            status, out = self.run_advert("show")
            self.assertEqual(status, 0, said[:60])
            self.assertIn(["access", "allow-list"], json.loads(out)["tags"], said[:60])

    def test_what_a_service_says_is_held_to_the_adverts_bounds(self):
        self.configure(ACCESS="paid")
        for wrong in (dict(self.TERMS, price_msat_per_gb=0), dict(self.TERMS, price_msat_per_gb="2000000"),
                      dict(self.TERMS, port=70000), dict(self.TERMS, methods=["cashu", "barter"]),
                      dict(self.TERMS, mints=["ftp://mint.example.org"]),
                      dict(self.TERMS, mints=["https://mint.example.org/\x1b[2J"]),
                      dict(self.TERMS, packages=[{"id": "1 gb", "bytes": 1, "sat": 1, "days": 1}]),
                      dict(self.TERMS, packages=[{"id": "1gb", "bytes": True, "sat": 1, "days": 1}]),
                      dict(self.TERMS, packages=[{"id": "1gb", "bytes": 1, "sat": 1.5, "days": 1}])):
            os.path.exists(x.PAYD_ADMIN) and os.unlink(x.PAYD_ADMIN)
            self.service({"terms": f"terms {json.dumps(wrong)}\nok\n"})
            status, out = self.run_advert("show")
            self.assertNotEqual(status, 0, wrong)
            self.assertEqual(out, "", "nothing is written that is not in order")

    def run_command(self, command):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            try:
                command()
                status = 0
            except SystemExit as stopped:
                status = stopped.code
        return status, out.getvalue()

    def test_the_wallet_and_the_orders_are_shown_as_the_service_says_them(self):
        self.service({
            "wallet": "mint https://mint.example.org reached 1564 0 2064 invoices 500 room onchain\n"
                      "mint https://b.example away 0 64 0 tokens 0 full offchain\nok 2 500000 me@example.org 20000\n",
            "orders": "order o0123456789abcdef paid 1800000000 fd77::7 1gb 1500 1500 1 p0123456789abcdef "
                      "https://mint.example.org cashu\norder o1123456789abcdef open 1800000060 npub1abc small 64 0 0 - "
                      "https://mint.example.org bolt11\norder o2123456789abcdef ended 1800000120 npub1abc small 64 0 0 - "
                      "https://mint.example.org bolt11\norder o3123456789abcdef more 1800000180 npub1abc small 64 32 0 "
                      "p1123456789abcdef https://mint.example.org onchain\nok 4\n"})
        status, out = self.run_command(x.cmd_wallet)
        self.assertEqual(status, 0)
        rows = out.splitlines()
        self.assertEqual(rows[1].split(), ["1564", "sat", "0", "sat", "2064", "sat", "500", "sat", "reached", "yes",
                                           "yes", "https://mint.example.org"])
        self.assertEqual(rows[2].split()[:12],
                         ["0", "sat", "64", "sat", "0", "sat", "0", "sat", "away", "no", "no", "https://b.example"])
        self.assertIn("FULL: nothing is sold here", rows[2])
        self.assertNotIn("FULL", rows[1])
        self.assertIn("It may hold 500000 sat at a mint", out)
        self.assertIn("Above 20000 sat at a mint it is sent on to me@example.org", out)
        self.assertIn("its seed", out)
        status, out = self.run_command(x.cmd_orders)
        self.assertEqual(status, 0)
        rows = out.splitlines()
        self.assertEqual(rows[1].split()[:3] + rows[1].split()[5:],
                         ["o0123456789abcdef", "paid", "token", "1500", "sat", "1500", "sat", "1", "1gb",
                          "p0123456789abcdef", "fd77::7"])
        self.assertEqual(rows[2].split()[:3] + rows[2].split()[-3:],
                         ["o1123456789abcdef", "open", "invoice", "small", "-", "npub1abc"])
        self.assertEqual(rows[3].split()[:3], ["o2123456789abcdef", "ended", "invoice"])
        self.assertEqual(rows[4].split()[:3], ["o3123456789abcdef", "more", "chain"])

    def test_pause_and_resume_say_when_and_how_long(self):
        self.service({"pause": "ok 1800000000\n", "resume": "ok 600\n"})
        status, out = self.run_command(x.cmd_pause)
        self.assertEqual(status, 0, out)
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(1800000000))
        self.assertTrue(out.startswith(f"paused since {when}: nothing is sold"), out)
        status, out = self.run_command(x.cmd_resume)
        self.assertEqual(status, 0, out)
        self.assertEqual(out, "resumed after 10 min: each package paused ends that much later\n")

    def test_resume_says_when_there_was_no_pause(self):
        self.service({"resume": "ok -\n"})
        status, out = self.run_command(x.cmd_resume)
        self.assertEqual((status, out), (0, "not paused\n"))

    def test_the_wallet_orders_and_packages_say_the_same_as_json(self):
        self.service({
            "wallet": "mint https://mint.example.org reached 1564 0 2064 invoices 500 room onchain\n"
                      "mint https://b.example away 0 64 0 tokens 0 full offchain\n"
                      "mint https://old.example reached 7 0 7 invoices 0 room\nok 3 500000 me@example.org 20000\n",
            "orders": "order o0123456789abcdef paid 1800000000 fd77::7 1gb 1500 1500 1 p0123456789abcdef "
                      "https://mint.example.org cashu\norder o1123456789abcdef open 1800000060 npub1abc small 64 0 0 - "
                      "https://mint.example.org bolt11\nok 2\n",
            "packages": "package p0123456789abcdef paid 1000000000 300 200 1800086400 fd77::7,fd77::8 a gift\n"
                        "package p1123456789abcdef given 5000 0 0 0 -\nok 2\n"})
        status, out = self.run_command(lambda: x.cmd_wallet(as_json=True))
        self.assertEqual(status, 0, out)
        self.assertEqual(json.loads(out), {
            "mints": [{"url": "https://mint.example.org", "state": "reached", "holds": 1564, "under_way": 0,
                       "sold": 2064, "paid_out": 500, "invoices": True, "chain": True, "full": False},
                      {"url": "https://b.example", "state": "away", "holds": 0, "under_way": 64, "sold": 0,
                       "paid_out": 0, "invoices": False, "chain": False, "full": True},
                      {"url": "https://old.example", "state": "reached", "holds": 7, "under_way": 0, "sold": 7,
                       "paid_out": 0, "invoices": True, "chain": None, "full": False}],
            "cap": 500000, "sweep_to": "me@example.org", "sweep_above": 20000})
        status, out = self.run_command(lambda: x.cmd_orders(as_json=True))
        self.assertEqual(status, 0, out)
        self.assertEqual(json.loads(out), {"orders": [
            {"order": "o0123456789abcdef", "state": "paid", "created": 1800000000, "buyer": "fd77::7", "offer": "1gb",
             "sat": 1500, "paid_sat": 1500, "fee_sat": 1, "package": "p0123456789abcdef",
             "mint": "https://mint.example.org", "method": "cashu"},
            {"order": "o1123456789abcdef", "state": "open", "created": 1800000060, "buyer": "npub1abc",
             "offer": "small", "sat": 64, "paid_sat": 0, "fee_sat": 0, "package": None,
             "mint": "https://mint.example.org", "method": "bolt11"}]})
        status, out = self.run_command(lambda: x.cmd_packages(as_json=True))
        self.assertEqual(status, 0, out)
        self.assertEqual(json.loads(out), {"packages": [
            {"package": "p0123456789abcdef", "standing": "paid", "granted": 1000000000, "used_in": 300,
             "used_out": 200, "until": 1800086400, "members": ["fd77::7", "fd77::8"], "label": "a gift"},
            {"package": "p1123456789abcdef", "standing": "given", "granted": 5000, "used_in": 0, "used_out": 0,
             "until": None, "members": [], "label": ""}]})
        self.assertEqual(len(out.splitlines()), 1, "one line")

    def test_json_is_said_only_by_the_commands_that_take_it_and_alone(self):
        for argv in (["list", "--json"], ["wallet", "out", "--json"], ["wallet", "--json", "--json"],
                     ["advert", "--json"], ["status", "--json", "x"]):
            with self.assertRaises(SystemExit) as stopped:
                x.main(["fips-exit"] + argv)
            self.assertEqual(stopped.exception.code, x.__doc__, argv)
        # Elsewhere --json is a word like any other: a package's label, say.
        with unittest.mock.patch.object(x, "cmd_grant") as grant:
            x.main(["fips-exit", "grant", "1gb", "30", "fd77::7", "--json", "label"])
        grant.assert_called_once_with("1gb", "30", "fd77::7", "--json", "label")
        # And what goes wrong in a command is not taken for a mistyped one.
        with unittest.mock.patch.object(x, "cmd_wallet", side_effect=TypeError("a bug")):
            with self.assertRaises(TypeError):
                x.main(["fips-exit", "wallet", "--json"])

    def test_a_run_stopped_by_systemd_or_anything_else_keeps_why(self):
        self.configure(ADVERT_RELAYS="ws://127.0.0.1:9")
        before = signal.getsignal(signal.SIGTERM)
        with unittest.mock.patch.object(x, "advert", side_effect=lambda what, state: os.kill(os.getpid(), signal.SIGTERM)):
            status, _ = self.run_advert()
        self.assertEqual(status, "fips-exit: stopped: the run took too long (SIGTERM)")
        self.assertEqual(self.advert_state()["why"], "stopped: the run took too long (SIGTERM)")
        self.assertIs(signal.getsignal(signal.SIGTERM), before, "put back")
        with unittest.mock.patch.object(x, "advert", side_effect=OSError("disk gone")):
            with self.assertRaises(OSError):
                self.run_advert()
        self.assertEqual(self.advert_state()["why"], "stopped: OSError: disk gone")

    def test_the_accounts_and_the_status_as_json(self):
        self.configure(ACCESS="paid", CLIENT_COUNTS="on", TUN="fipsexit0", PAY_PORT="5170")
        answers = {"usage": ["account p0123456789abcdef 1000 300 100 1800000000", "account fd77::9 50 0 0 0", "ok 2"],
                   "clients": ["client fd77::7 1200 3400", "client fd77::8 0 0", "ok 2"]}
        saved = (x.control, x.daemon_stat, x.run, x.load_clients, x.payd_listens)
        self.addCleanup(lambda: setattr(x, "control", saved[0]) or setattr(x, "daemon_stat", saved[1])
                        or setattr(x, "run", saved[2]) or setattr(x, "load_clients", saved[3])
                        or setattr(x, "payd_listens", saved[4]))
        x.control = lambda line, wait=0: answers[line]
        x.daemon_stat = lambda wait=0: {"counts": "1", "accounts": "2"}
        x.load_clients = lambda: [(ipaddress.IPv6Address("fd77::7"), "phone"), (ipaddress.IPv6Address("fd77::8"), "")]
        x.payd_listens = lambda port, wait=0: True
        here = x.key_address(x.schnorr_pubkey(KEY))
        saved_pub = (x.FIPS_PUB, x.mesh_addresses)
        self.addCleanup(lambda: (setattr(x, "FIPS_PUB", saved_pub[0]), setattr(x, "mesh_addresses", saved_pub[1])))
        x.FIPS_PUB = os.path.join(self.dir.name, "fips.pub")
        with open(x.FIPS_PUB, "w") as file:
            file.write(bech32("npub", x.schnorr_pubkey(KEY)) + "\n")
        x.mesh_addresses = lambda config: [here]
        link = {"stats64": {"rx": {"packets": 10, "bytes": 1000}, "tx": {"packets": 20, "bytes": 3000}}}
        x.run = lambda *argv, check=True, stdin=None: unittest.mock.Mock(
            returncode=0, stdout=json.dumps([link]) if argv[:2] == ("ip", "-j") else "")
        status, out = self.run_command(lambda: x.cmd_accounts(as_json=True))
        self.assertEqual(status, 0, out)
        self.assertEqual(json.loads(out), {"accounts": [
            {"account": "p0123456789abcdef", "granted": 1000, "used_in": 300, "used_out": 100, "until": 1800000000},
            {"account": "fd77::9", "granted": 50, "used_in": 0, "used_out": 0, "until": None}]})
        status, out = self.run_command(lambda: x.cmd_status(as_json=True))
        self.assertEqual(status, 0, out)
        self.assertEqual(json.loads(out), {
            "daemon": True, "table": True, "clients": 2, "counts_wanted": True, "counting": True,
            "tun": {"device": "fipsexit0", "from_clients": {"packets": 10, "bytes": 1000},
                    "to_clients": {"packets": 20, "bytes": 3000}},
            "counts": [{"address": "fd77::7", "name": "phone", "from_client": 1200, "to_client": 3400},
                       {"address": "fd77::8", "name": None, "from_client": 0, "to_client": 0}],
            "access": "paid", "paid": {"accounts": 2, "port": 5170, "answering": True,
                                       "page": f"http://{bech32('npub', x.schnorr_pubkey(KEY))}.fips:5170/", "why": None}})
        # A fips.pub of another node: the service will not start, and the JSON says so.
        x.mesh_addresses = lambda config: []
        paid = json.loads(self.run_command(lambda: x.cmd_status(as_json=True))[1])["paid"]
        self.assertEqual(paid["page"], None)
        self.assertIn("is not this node: the service will not start", paid["why"])

    def test_the_channels_are_shown_as_the_service_says_them(self):
        channel = "ab" * 32
        self.service({
            "channels": "channel-mint https://mint.example.org 12 tested 2026-11-28: channels are taken\n"
                        f"channel {channel} open 1800000000 npub1abc 12 1000 6000000 1800020000 1800010000 0 "
                        "p0123456789abcdef https://mint.example.org\n"
                        f"channel {'cd' * 32} collected 1700000000 fd77::7 40 64 20000000 1700020000 1700010000 40 - "
                        "https://mint.example.org\nok 2\n"})
        status, out = self.run_command(x.cmd_channels)
        self.assertEqual(status, 0)
        rows = out.splitlines()
        self.assertEqual(rows[0], "https://mint.example.org: tested 2026-11-28: channels are taken")
        self.assertIn("12 sat are this exit's in channels there", rows[1])
        self.assertEqual(rows[3].split()[:2], ["abababababab", "open"])
        self.assertEqual(rows[3].split()[4:10], ["12", "sat", "1000", "sat", "0", "sat"])
        self.assertEqual(rows[3].split()[-2:], ["p0123456789abcdef", "npub1abc"])
        self.assertEqual(rows[4].split()[:2] + rows[4].split()[-2:], ["cdcdcdcdcdcd", "collected", "-", "fd77::7"])

    def test_what_is_not_a_channel_is_said(self):
        self.service({"channels": "channel x open now npub1abc 1 2 3 4 5 6 - m\nok 1\n"})
        status, _ = self.run_command(x.cmd_channels)
        self.assertIn("not a channel", str(status))

    def test_what_a_service_says_of_a_mints_channels_does_nothing_to_the_terminal(self):
        self.service({"channels": "channel-mint https://m.example 0 not\x1b[2Jtested\nok 0\n"})
        status, out = self.run_command(x.cmd_channels)
        self.assertEqual(status, 0)
        self.assertNotIn("\x1b", out)
        self.assertIn("(none)", out)

    def test_the_token_keys_are_shown_and_renewed_as_the_service_says_them(self):
        keys = " ".join(f"{sat}:AAAA" for sat in (1, 10, 100, 1000, 10000))
        self.service({
            "token-keys": f"period 693 0 {'ab' * 32} {keys}\nperiod 694 0 {'cd' * 32} {keys}\nok 2\n",
            "token-keys renew": f"period 693 1 {'ef' * 32} {keys}\nok 1\n",
            "token-keys renew 4": f"period 693 4 {'12' * 32} {keys}\nok 1\n"})
        status, out = self.run_command(x.cmd_token_keys)
        self.assertEqual(status, 0)
        self.assertEqual(out.splitlines(), [
            f"period 693 (2026-12-03 to 2027-01-02): key set {'ab' * 32}, generation 0, 5 keys",
            f"period 694 (2027-01-02 to 2027-02-01): key set {'cd' * 32}, generation 0, 5 keys"])
        status, out = self.run_command(lambda: x.cmd_token_keys("renew"))
        self.assertEqual(status, 0)
        self.assertIn("generation 1, 5 keys", out)
        self.assertIn("of generation 1 now. Write that down beside the wallet's seed", out)
        status, out = self.run_command(lambda: x.cmd_token_keys("renew", "4"))
        self.assertIn("of generation 4 now", out)
        for wrong in (("renew", "four"), ("renew", "-1"), ("again",), ("renew", "1", "2")):
            status, _ = self.run_command(lambda: x.cmd_token_keys(*wrong))
            self.assertNotEqual(status, 0, wrong)

    def test_a_service_that_sells_nothing_has_no_token_keys(self):
        self.service({"token-keys": "ok 0\n", "token-keys renew": "err nothing is sold here, and there are no "
                      "token keys\n"})
        status, out = self.run_command(x.cmd_token_keys)
        self.assertEqual(status, 0)
        self.assertIn("there are no token keys", out)
        status, _ = self.run_command(lambda: x.cmd_token_keys("renew"))
        self.assertIn("nothing is sold here", str(status))

    def test_what_is_not_a_key_set_is_said_and_does_nothing_to_the_terminal(self):
        self.service({"token-keys": "period x\x1b[2J 0 ab\nok 1\n"})
        status, out = self.run_command(x.cmd_token_keys)
        self.assertIn("not a key set", str(status))
        self.assertNotIn("\x1b", str(status) + out)

    def test_a_service_that_takes_no_channels_says_so(self):
        self.service({"channels": "err command\n"})
        status, _ = self.run_command(x.cmd_channels)
        self.assertIn("takes no payment channels", str(status))

    def test_a_service_from_before_the_chain_is_still_read(self):
        # The script is installed before the service is started again: what
        # the older one says of a mint has no word about the chain.
        self.service({"wallet": "mint https://mint.example.org reached 1564 0 2064 invoices 500 room\n"
                                "ok 1 500000 - 20000\n"})
        status, out = self.run_command(x.cmd_wallet)
        self.assertEqual(status, 0)
        self.assertEqual(out.splitlines()[1].split(), ["1564", "sat", "0", "sat", "2064", "sat", "500", "sat",
                                                       "reached", "yes", "?", "https://mint.example.org"])

    def test_a_mint_said_with_too_many_words_is_not_one(self):
        self.service({"wallet": "mint https://mint.example.org reached 1564 0 2064 invoices 500 room onchain more\n"
                                "ok 1 500000 - 20000\n"})
        with contextlib.redirect_stderr(io.StringIO()):
            status, _ = self.run_command(x.cmd_wallet)
        self.assertNotEqual(status, 0)

    def test_what_is_not_a_mint_or_an_order_is_said_and_does_nothing_to_the_terminal(self):
        self.service({"wallet": "mint https://m.example reached lots 0 0 invoices 0 room onchain\nok 1 0 - 20000\n",
                      "orders": "order o1 paid when\x1b[2J fd77::7 1gb 1 1 0 p1 https://m.example cashu\nok 1\n"})
        for command in (x.cmd_wallet, x.cmd_orders):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                status, _ = self.run_command(command)
            self.assertNotEqual(status, 0)
            self.assertNotIn("\x1b", str(status) + err.getvalue())

    def run_wallet(self, *args, stdin=""):
        """`fips-exit wallet …`: its status, what it printed, and what it said beside."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                unittest.mock.patch.object(sys, "stdin", io.StringIO(stdin)):
            try:
                x.cmd_wallet(*args)
                status = 0
            except SystemExit as stopped:
                status = stopped.code
        return status, out.getvalue(), err.getvalue()

    def test_what_leaves_the_wallet_is_asked_for_and_said(self):
        invoice = "lnbc5u1p0example"
        self.service({
            "wallet": "ok 0 0 - 20000\n",
            "token 1000": "token w0123456789abcdef 1003 cashuBtokentext\nok\n",
            "token 5 https://b.example": "err the wallet holds 0 sat at https://b.example\n",
            "tokens": "token 01a2-name https://mint.example.org cashuBtokentext asked\n"
                      "token 02b3-name https://b.example cashuBothertext unasked\nok 2\n",
            "take-back 01a2-name": "back 1000\nok\n",
            f"quote {invoice} -": "quote q-1 500 10 1800000000 https://mint.example.org\nok\n",
            "quote lno1exampleoffer - 300": "quote q-3 300 10 1800000000 https://mint.example.org\nok\n",
            "pay q-3 https://mint.example.org": "paid w6123456789abcdef 300 1 -\nok\n",
            "pay q-1 https://mint.example.org": "paid w1123456789abcdef 500 1 -\nok\n",
            "sweep": "paid w2123456789abcdef 900 2 -\nnothing https://b.example\nok\n",
            "sweep https://c.example": "paid w3123456789abcdef 900 2 -\nerror https://c.example is not reached\nok\n",
            "sweep https://d.example": "pending w4123456789abcdef\nok\n",
            "quote lnbc7fails -": "quote q-7 500 10 1800000000 https://mint.example.org\nok\n",
            "pay q-7 https://mint.example.org": "failed w5123456789abcdef no way to the payee\nok\n",
            "withdrawals": "withdrawal w1123456789abcdef done 1800000000 invoice 500 501 https://mint.example.org "
                           + invoice + "x" * 60 + "\nwithdrawal w0123456789abcdef back 1800000000 token 1000 0 "
                           "https://mint.example.org -\nok 2\n"})
        # A token: its text alone is what is printed, so that it can be piped.
        status, out, err = self.run_wallet("token", "1000")
        self.assertEqual((status, out), (0, "cashuBtokentext\n"))
        self.assertIn("took 1003 sat out of the wallet", err)
        status, _, _ = self.run_wallet("token", "5", "https://b.example")
        self.assertIn("the wallet holds 0 sat", str(status))
        for not_sat in ("0", "-5", "5.5", "many", "٥"):
            self.assertIn("a number of sat", str(self.run_wallet("token", not_sat)[0]))
        listed = self.run_wallet("tokens")[1]
        self.assertIn("01a2-name  of https://mint.example.org\n  cashuBtokentext", listed)
        # One whose mint could not be asked is listed all the same: its text is what was lost.
        self.assertIn("02b3-name  of https://b.example  (its mint could not be asked", listed)
        self.assertIn("  cashuBothertext", listed)
        self.assertIn("1000 sat are the wallet's again", self.run_wallet("take-back", "01a2-name")[1])
        # An invoice is paid when the operator says so, and not when asked through a pipe.
        status, out, _ = self.run_wallet("pay", invoice, "--yes")
        self.assertEqual(status, 0)
        self.assertIn("This pays 500 sat out of the wallet at https://mint.example.org", out)
        self.assertIn("up to 10 sat", out)
        self.assertIn("paid: 500 sat, for a fee of 1 sat", out)
        status, out, _ = self.run_wallet("pay", "lightning:" + invoice)
        self.assertIn("--yes", str(status))
        self.assertNotIn("paid:", out)
        self.assertIn("not an invoice", str(self.run_wallet("pay", "lnbc1 pay q-2", "--yes")[0]))
        # An offer that names no amount is paid what --sat says; --sat is a number, and has one.
        status, out, _ = self.run_wallet("pay", "lno1exampleoffer", "--sat", "300", "--yes")
        self.assertEqual(status, 0)
        self.assertIn("This pays 300 sat out of the wallet", out)
        self.assertIn("paid: 300 sat", out)
        for not_sat in ("0", "-5", "many", "٥"):
            self.assertIn("a number of sat", str(self.run_wallet("pay", "lno1exampleoffer", "--sat", not_sat)[0]))
        with self.assertRaises(TypeError):  # the usage, which the command's top level prints
            self.run_wallet("pay", "lno1exampleoffer", "--sat")
        status, out, _ = self.run_wallet("sweep")
        self.assertEqual(status, 0)
        self.assertIn("paid: 900 sat", out)
        self.assertIn("nothing to send on at https://b.example", out)
        # What a caller goes by: paid is 0; not paid is 1, with what was paid said all the same; not
        # known yet is 3.
        status, out, _ = self.run_wallet("sweep", "https://c.example")
        self.assertEqual(status, 1)
        self.assertIn("paid: 900 sat", out)
        self.assertIn("not sent on from https://c.example: is not reached", out)
        status, out, _ = self.run_wallet("sweep", "https://d.example")
        self.assertEqual(status, 3)
        self.assertIn("under way", out)
        status, out, _ = self.run_wallet("pay", "lnbc7fails", "--yes")
        self.assertEqual(status, 1)
        self.assertIn("not paid, and nothing left the wallet: no way to the payee", out)
        rows = self.run_wallet("out")[1].splitlines()
        self.assertEqual(rows[1].split()[:8], ["w1123456789abcdef", "done", rows[1].split()[2], rows[1].split()[3],
                                               "invoice", "500", "sat", "501"])
        self.assertIn("…", rows[1])
        self.assertLess(len(rows[1]), 160)
        self.assertEqual(rows[2].split()[:2], ["w0123456789abcdef", "back"])
        # No answer to a command that pays is not "not paid": the service was asked, and may pay yet.
        with unittest.mock.patch.object(x, "payd", wraps=x.payd) as asked:
            quiet = socket.socket(socket.AF_UNIX)
            path = x.PAYD_ADMIN + ".quiet"
            quiet.bind(path)
            quiet.listen(1)
            self.addCleanup(quiet.close)
            with unittest.mock.patch.object(x, "PAYD_ADMIN", path):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as stopped:
                    x.payd("sweep", wait=0.3, pays=True)
                self.assertEqual(stopped.exception.code, 3)
                self.assertIn("may pay yet", err.getvalue())
                # One that pays nothing just failed.
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stopped:
                    x.payd("wallet", wait=0.3)
                self.assertNotEqual(stopped.exception.code, 3)
            self.assertTrue(asked.called)
        # A word that is no command of the wallet's is the usage, not a line to the service.
        with self.assertRaises(TypeError):
            x.cmd_wallet("empty")

    def test_a_term_in_seconds_is_taken_from_the_service_and_tagged_apart(self):
        line = ('terms {"price_msat_per_gb": 2000000, "methods": ["cashu"], "port": 5170, "mints": [], '
                '"packages": [{"id": "1gb", "bytes": 1000000000, "sat": 1500, "days": 30}, '
                '{"id": "3h", "bytes": 1000000000, "sat": 100, "seconds": 10800}]}')
        with unittest.mock.patch.object(x, "payd", return_value=[line, "ok"]):
            terms = x.offered()
        self.assertEqual(terms["packages"], [{"id": "1gb", "bytes": 1000000000, "sat": 1500, "days": 30},
                                             {"id": "3h", "bytes": 1000000000, "sat": 100, "seconds": 10800}])
        advert = {"access": "paid", "name": "", "about": "", "expires": 1_800_010_800, "terms": terms}
        tags = x.advert_tags(advert, 1_800_000_000)
        self.assertIn(["package", "1gb", "1000000000", "1500", "30"], tags)
        self.assertIn(["package-seconds", "3h", "1000000000", "100", "10800"], tags)
        # A package with both, or neither, is not one the service says.
        for term in ('"days": 1, "seconds": 3600', '"bits": 1'):
            odd = line.replace('"seconds": 10800', term)
            with unittest.mock.patch.object(x, "payd", return_value=[odd, "ok"]):
                self.assertIsNone(x.offered(), odd)

    def test_no_service_is_said(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status, _ = self.run_command(x.cmd_wallet)
        self.assertIn("is it running?", str(status) + err.getvalue())
        self.assertIsNone(x.payd("terms", fatal=False))
        self.assertIsNone(x.offered())

    def test_show_prints_the_event_and_sends_nothing(self):
        self.configure(COUNTRY="IS")
        status, out = self.run_advert("show")
        self.assertEqual(status, 0)
        event = json.loads(out)
        self.assertIn(["country", "IS"], event["tags"])
        self.assertNotIn("name", [t[0] for t in event["tags"]])

    def test_a_relay_on_the_mesh_gets_the_advert_at_its_npubs_address_only(self):
        npub = x.DEFAULT_RELAYS[0][len("ws://"):-len(".fips")]
        its = str(x.key_address(x.bech32_key(npub, "npub")))
        connected = []

        def connect(address, timeout=None):
            connected.append(address)
            raise OSError("not here")

        def resolving(*addresses):
            return lambda host, port, **_: [(socket.AF_INET6, socket.SOCK_STREAM, 0, "", (a, port, 0, 0))
                                            for a in addresses]
        with unittest.mock.patch.object(x.socket, "create_connection", connect):
            # Said to be somebody else's: not connected to at all.
            with unittest.mock.patch.object(x.socket, "getaddrinfo", resolving("2001:db8::1")):
                with self.assertRaisesRegex(x.AdvertError, "not the npub's address"):
                    x.publish({}, x.DEFAULT_RELAYS[0])
            self.assertEqual(connected, [])
            # Not known: said so.
            with unittest.mock.patch.object(x.socket, "getaddrinfo", side_effect=socket.gaierror("no name")):
                with self.assertRaisesRegex(x.AdvertError, "is not known on this node"):
                    x.publish({}, x.DEFAULT_RELAYS[0])
            # The npub's address among others: that one, and only that one.
            with unittest.mock.patch.object(x.socket, "getaddrinfo", resolving("2001:db8::1", its)):
                with self.assertRaises(OSError):
                    x.publish({}, x.DEFAULT_RELAYS[0])
            self.assertEqual(connected, [(its, 80)])

    def test_a_run_that_takes_too_long_tries_no_more_relays(self):
        relay = Relay(lambda e: [["OK", e["id"], True, ""]])
        self.addCleanup(relay.close)
        self.configure(ADVERT_RELAYS=relay.url)
        with unittest.mock.patch.object(x, "RUN_BUDGET", -1):
            status, out = self.run_advert()
        self.assertNotEqual(status, 0)
        self.assertIn(f"{relay.url}: not tried, the run took too long", out)

    def test_one_relay_down_is_said_and_the_other_counts(self):
        relay = Relay(lambda e: [["OK", e["id"], True, ""]])
        self.addCleanup(relay.close)
        dead = socket.create_server(("127.0.0.1", 0))
        gone = "ws://127.0.0.1:%d" % dead.getsockname()[1]
        dead.close()
        self.configure(ADVERT_RELAYS=f"{gone} {relay.url}")
        status, out = self.run_advert()
        self.assertEqual(status, 0)
        self.assertIn(f"{relay.url}: accepted", out)
        self.assertIn(f"{gone}: ", out)
        self.configure(ADVERT_RELAYS=gone)
        self.assertNotEqual(self.run_advert()[0], 0, "no relay took it: that is a failure")

    def test_a_hash_in_a_quoted_name_is_part_of_the_name(self):
        self.configure(COUNTRY="DE", ADVERT_NAME='"Exit #2"', ADVERT_ABOUT='"a # b"  # a comment',
                       WAN="eth0 # the uplink", TUN='"tun9"', MESH_IF="fips0#x")
        with open(self.config, "a") as f:
            f.write("#ACCESS=paid\n  # WAN=other\nnothing here\n")
        config = x.load_config()
        self.assertEqual((config["ADVERT_NAME"], config["ADVERT_ABOUT"]), ("Exit #2", "a # b"))
        self.assertEqual((config["WAN"], config["TUN"], config["MESH_IF"], config["ACCESS"]),
                         ("eth0", "tun9", "fips0", "allow-list"))
        status, out = self.run_advert("show")
        self.assertEqual(status, 0)
        self.assertIn(["name", "Exit #2"], json.loads(out)["tags"])

    def test_what_is_wrong_stops_it_before_anything_is_sent(self):
        relay = Relay(lambda e: [["OK", e["id"], True, ""]])
        self.addCleanup(relay.close)
        for settings in (dict(COUNTRY="de"), dict(COUNTRY="Germany"), dict(ADVERT_NAME="x" * 41),
                         dict(ADVERT_RELAYS="relay.example.org"), dict(FIPS_KEY="/nonexistent/fips.key")):
            settings.setdefault("ADVERT_RELAYS", relay.url)
            self.configure(**settings)
            status, _ = self.run_advert()
            self.assertNotIn(status, (0, None), settings)
        self.assertEqual(relay.seen, [])

    def test_a_key_that_is_not_this_nodes_is_not_signed_with(self):
        relay = Relay(lambda e: [["OK", e["id"], True, ""]])
        self.addCleanup(relay.close)
        self.configure(ADVERT_RELAYS=relay.url)
        x.mesh_address = lambda config: x.key_address(x.schnorr_pubkey(bytes(31) + b"\x05"))
        status, _ = self.run_advert()
        self.assertIn("is not this node's", str(status))
        self.assertEqual(relay.seen, [])

    def test_nothing_is_said_for_an_exit_that_is_not_running(self):
        relay = Relay(lambda e: [["OK", e["id"], True, ""]])
        self.addCleanup(relay.close)
        # With fips itself stopped there is no mesh interface to ask, and
        # perhaps no key: none of that is looked at, and the timer's unit
        # does not fail every hour.
        self.configure(ADVERT_RELAYS=relay.url, FIPS_KEY="/nonexistent/fips.key")
        x.tun_present = lambda config: False
        x.mesh_address = lambda config: x.die("no interface fips0: is fips running?")
        self.assertEqual(self.run_advert(), (0, "fips-exit: no advert: the exit is not running\n"))
        self.assertEqual(relay.seen, [])

    def test_one_relay_that_breaks_the_client_does_not_stop_the_next(self):
        relay = Relay(lambda e: [["OK", e["id"], True, ""]])
        self.addCleanup(relay.close)
        self.configure(ADVERT_RELAYS=f"ws://first.example {relay.url}")
        real = x.publish

        def publish(event, url):
            if "first" in url:
                raise RuntimeError("something nobody expected\x1b[2J")
            return real(event, url)
        x.publish = publish
        self.addCleanup(setattr, x, "publish", real)
        status, out = self.run_advert()
        self.assertEqual(status, 0)
        self.assertIn("ws://first.example: something nobody expected?[2J\n", out)
        self.assertIn(f"{relay.url}: accepted", out)


def matches(event, question):
    """Does `event` match the filter `question`, as NIP-01 has it?"""
    if any(name in question and event.get(field) not in question[name]
           for name, field in (("ids", "id"), ("authors", "pubkey"), ("kinds", "kind"))):
        return False
    if event.get("created_at", 0) < question.get("since", 0) or event.get("created_at", 0) > question.get("until", 2**63):
        return False
    return all(any(tag[:1] == [name[1:]] and len(tag) > 1 and tag[1] in values for tag in event.get("tags", []))
               for name, values in question.items() if name.startswith("#"))


class StoreRelay:
    """A Nostr relay that keeps what it is sent: it answers REQ with what it
    holds of the filter (NIP-01), the newest first and as many as its
    `limit`, takes EVENT and keeps the newest of each author and `d`, on
    loopback, for one test. `sent` is every event it was sent, `asked`
    every filter; `refuse`, given an event, says why it is refused, or
    None."""

    def __init__(self, held=(), refuse=None):
        self.held, self.sent, self.asked, self.refuse = list(held), [], [], refuse or (lambda event: None)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.url = "ws://127.0.0.1:%d/" % self.listener.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                peer, _ = self.listener.accept()
            except OSError:
                return
            with peer:
                try:
                    self.talk(peer)
                except (OSError, ValueError, x.AdvertError):
                    pass

    def talk(self, peer):
        peer.settimeout(5)
        head = b""
        while b"\r\n\r\n" not in head:
            head += peer.recv(1)
        key = [line.split(b": ", 1)[1] for line in head.split(b"\r\n")
               if line.lower().startswith(b"sec-websocket-key")][0]
        accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        peer.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        while True:
            message = json.loads(x._receive_message(peer, time.monotonic() + 5))
            if message[0] == "REQ":
                question = message[2]
                self.asked.append(question)
                found = sorted((event for event in self.held if matches(event, question)),
                               key=lambda event: -event.get("created_at", 0))
                for event in found[:question.get("limit", len(found))]:
                    peer.sendall(frame(0x1, json.dumps(["EVENT", message[1], event]).encode()))
                peer.sendall(frame(0x1, json.dumps(["EOSE", message[1]]).encode()))
            elif message[0] == "EVENT":
                event = message[1]
                self.sent.append(event)
                why = self.refuse(event)
                if why is not None:
                    peer.sendall(frame(0x1, json.dumps(["OK", event["id"], False, why]).encode()))
                    continue
                d = lambda e: next((tag[1] for tag in e["tags"] if tag[:1] == ["d"]), None)
                # Replaced by author and `d` only where it is addressable (NIP-01).
                same = [e for e in self.held if e["pubkey"] == event["pubkey"] and (
                    d(e) == d(event) if 30000 <= event["kind"] < 40000 else e["id"] == event["id"])]
                if all(x.newer((event["created_at"], event["id"]), (e["created_at"], e["id"])) for e in same):
                    self.held = [e for e in self.held if e not in same] + [event]
                peer.sendall(frame(0x1, json.dumps(["OK", event["id"], True, ""]).encode()))

    def close(self):
        self.listener.close()


class Operator(AdvertCommand):
    """`fips-exit advert` for an exit that names the organization that runs
    it: the tag, and the organization's list carried to the relays that lack
    it."""

    EXIT = x.schnorr_pubkey(KEY).hex()
    OPERATOR = x.schnorr_pubkey(OPERATOR_KEY).hex()

    def relay(self, *held):
        relay = StoreRelay(held)
        self.addCleanup(relay.close)
        return relay

    def a_list(self, created_at, *exits, key=OPERATOR_KEY, d=x.OPERATOR_LIST_D):
        return x.build_event(key, [["d", d], ["name", "Example Networks"]] + [["p", e] for e in exits], created_at)

    def lists(self, relay):
        return [e for e in relay.held if e["tags"][0] == ["d", x.OPERATOR_LIST_D]]

    def configure_with(self, *relays, operator=None):
        self.configure(ADVERT_RELAYS=" ".join(r.url for r in relays),
                       OPERATOR=operator or bech32("npub", x.schnorr_pubkey(OPERATOR_KEY)))

    def test_the_record_is_readable_whatever_the_umask(self):
        # A hardened host's root runs with umask 077: the directory fips-exit
        # makes for the record is still 0755, and the record 0644.
        x.ADVERT_STATE = os.path.join(self.dir.name, "new", "state", "advert.json")
        old = os.umask(0o077)
        try:
            x.write_advert_state({"at": 1})
        finally:
            os.umask(old)
        self.assertEqual(os.stat(os.path.dirname(x.ADVERT_STATE)).st_mode & 0o777, 0o755)
        self.assertEqual(os.stat(x.ADVERT_STATE).st_mode & 0o777, 0o644)
        # A directory that is there keeps the mode it has: that is its owner's.
        os.chmod(os.path.dirname(x.ADVERT_STATE), 0o750)
        x.write_advert_state({"at": 2})
        self.assertEqual(os.stat(os.path.dirname(x.ADVERT_STATE)).st_mode & 0o777, 0o750)

    def test_the_certificates_made_first_leave_the_record_readable_too(self):
        # On a fresh host the certificates' directory is made before the
        # record's, under the same new one: each directory made is 0755.
        x.ADVERT_STATE = os.path.join(self.dir.name, "new", "state", "advert.json")
        x.CERTIFICATES = os.path.join(self.dir.name, "new", "state", "certificates")
        old = os.umask(0o077)
        try:
            event = x.build_event(KEY, x.certificate_tags(700, []), x.certificate_dated(700))
            self.assertTrue(x.keep_certificate(event, "700-none.json"))
            x.write_advert_state({"at": 1})
        finally:
            os.umask(old)
        for directory in ("new", "new/state", "new/state/certificates"):
            self.assertEqual(os.stat(os.path.join(self.dir.name, directory)).st_mode & 0o777, 0o755, directory)
        self.assertEqual(os.stat(x.ADVERT_STATE).st_mode & 0o777, 0o644)

    def test_each_run_keeps_what_it_did_for_anyone_to_read(self):
        relay = self.relay()
        self.configure(ADVERT_RELAYS=relay.url)
        status, out = self.run_advert()
        self.assertEqual(status, 0, out)
        state = self.advert_state()
        advert = [e for e in relay.sent if e["tags"][0] == ["d", "fips-exit"]][0]
        self.assertEqual(state["event"]["id"], advert["id"])
        self.assertEqual(state["event"]["npub"], x.npub_of(bytes.fromhex(advert["pubkey"])))
        self.assertEqual(state["event"]["access"], "allow-list")
        self.assertEqual(state["event"]["says"], {"uplink_mbit": None, "up_permille": None, "active_packages": None})
        self.assertEqual(state["event"]["expires"] - state["event"]["created_at"], x.ADVERT_TTL)
        self.assertEqual(state["relays"], {relay.url: "accepted"})
        self.assertEqual((state["advertised"], state["why"], state["lan"], state["operator"]), (True, None, None, None))
        self.assertLessEqual(abs(state["at"] - time.time()), 60)
        self.assertEqual(os.stat(x.ADVERT_STATE).st_mode & 0o777, 0o644)
        # A run that cannot advertise says why; `show` keeps nothing.
        self.configure(COUNTRY="DE")
        self.run_advert()
        self.assertEqual((self.advert_state()["advertised"], self.advert_state()["why"]),
                         (False, "neither ADVERT_RELAYS nor ADVERT_MDNS=on is set"))
        os.unlink(x.ADVERT_STATE)
        self.configure(ADVERT_RELAYS=relay.url)
        self.run_advert("show")
        self.assertFalse(os.path.exists(x.ADVERT_STATE))

    def test_a_run_that_fails_keeps_why(self):
        relay = self.relay()
        self.configure(ADVERT_RELAYS=relay.url)
        x.mesh_address = lambda config: ipaddress.IPv6Address("fd00::1")
        status, _ = self.run_advert()
        self.assertNotEqual(status, 0)
        state = self.advert_state()
        self.assertFalse(state["advertised"])
        self.assertIn("is not this node's", state["why"])
        self.assertEqual((state["event"], state["relays"]), (None, {}))

    def test_the_advert_names_the_operator_and_its_list_is_carried_where_it_is_not(self):
        now = int(time.time())
        newest = self.a_list(now - 60, self.EXIT)
        older = self.a_list(now - 3600, self.EXIT, "0c" * 32)
        has, has_older, has_none = self.relay(newest), self.relay(older), self.relay()
        self.configure_with(has, has_older, has_none)
        status, out = self.run_advert()
        self.assertEqual(status, 0, out)
        adverts = [e for e in has_none.sent if e["tags"][0] == ["d", "fips-exit"]]
        self.assertIn(["operator", self.OPERATOR], adverts[0]["tags"])
        # The newest list, as the operator signed it, where it was not.
        self.assertEqual(self.lists(has_older), [newest])
        self.assertEqual(self.lists(has_none), [newest])
        self.assertEqual([e for e in has.sent if e["id"] == newest["id"]], [])
        npub = x.npub_of(bytes.fromhex(self.OPERATOR))
        when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now - 60))
        self.assertIn(f"operator {npub}: its list of {when} names this exit\n", out)
        self.assertIn(f"{has_older.url}: the operator's list carried\n", out)
        self.assertIn(f"{has_none.url}: the operator's list carried\n", out)
        self.assertNotIn(f"{has.url}: the operator's list carried", out)
        self.assertEqual(self.advert_state()["operator"], {
            "npub": npub, "answered": True, "relays": {has.url: "has it", has_older.url: "carried", has_none.url: "carried"},
            "list": {"name": "Example Networks", "about": "", "list_at": now - 60, "id": newest["id"],
                     "exits": [x.npub_of(bytes.fromhex(self.EXIT))], "names_this_exit": True}})
        # The next run finds it everywhere, and carries nothing.
        status, out = self.run_advert()
        self.assertNotIn("carried", out)
        self.assertEqual(set(self.advert_state()["operator"]["relays"].values()), {"has it"})

    def test_a_list_that_takes_the_exit_off_is_carried_too_and_said(self):
        now = int(time.time())
        off = self.a_list(now - 60, "0c" * 32)
        has, has_none = self.relay(off, self.a_list(now - 7200, self.EXIT)), self.relay(self.a_list(now - 7200, self.EXIT))
        self.configure_with(has, has_none)
        out = self.run_advert()[1]
        self.assertIn("does not name this exit: clients show it as run by nobody", out)
        self.assertEqual(self.lists(has_none), [off])

    def test_what_does_not_hold_is_not_carried(self):
        now = int(time.time())
        forged = dict(self.a_list(now - 60, self.EXIT), sig="00" * 64)
        ahead = self.a_list(now + 3600, self.EXIT)
        someone_elses = self.a_list(now - 60, self.EXIT, key=KEY)
        out_of_form = x.build_event(OPERATOR_KEY, [["d", x.OPERATOR_LIST_D], ["p", self.EXIT], ["t", "x"]], now - 60)
        has, has_none = self.relay(forged, ahead, someone_elses, out_of_form), self.relay()
        self.configure_with(has, has_none)
        out = self.run_advert()[1]
        npub = x.npub_of(bytes.fromhex(self.OPERATOR))
        self.assertIn(f"operator {npub}: no relay has a list of its: it has to sign one and publish it, with "
                      "fips-exit-pay operator or any Nostr tool (docs/being-found.md, Run by an organization)\n", out)
        self.assertEqual(self.lists(has_none), [])

    def test_an_event_that_was_never_signed_does_not_stop_the_run(self):
        now = int(time.time())
        newest = self.a_list(now - 60, self.EXIT)
        broken = dict(self.a_list(now - 30, self.EXIT), tags=[["d", "\ud800"]])
        has, has_none = self.relay(broken, newest), self.relay()
        self.configure_with(has, has_none)
        status, out = self.run_advert()
        self.assertEqual(status, 0, out)
        self.assertEqual(self.lists(has_none), [newest])

    def test_a_relay_that_cannot_be_asked_does_not_stop_the_others(self):
        now = int(time.time())
        newest = self.a_list(now - 60, self.EXIT)
        listener = socket.create_server(("127.0.0.1", 0))
        gone = "ws://127.0.0.1:%d/" % listener.getsockname()[1]
        listener.close()
        has, has_none = self.relay(newest), self.relay()
        self.configure(ADVERT_RELAYS=f"{gone} {has.url} {has_none.url}",
                       OPERATOR=bech32("npub", x.schnorr_pubkey(OPERATOR_KEY)))
        status, out = self.run_advert()
        self.assertEqual(status, 0, out)
        self.assertIn(f"{gone}: the operator's list not asked for: ", out)
        self.assertEqual(self.lists(has_none), [newest])

    def test_show_says_whether_the_list_names_the_exit_and_sends_nothing(self):
        now = int(time.time())
        has, has_none = self.relay(self.a_list(now - 60, self.EXIT)), self.relay()
        self.configure_with(has, has_none)
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            status, out = self.run_advert("show")
        self.assertEqual(status, 0)
        self.assertIn(["operator", self.OPERATOR], json.loads(out)["tags"])
        self.assertIn("names this exit", said.getvalue())
        self.assertEqual((has.sent, has_none.sent), ([], []))
        # Without a relay to look on, it says so.
        self.configure(OPERATOR=bech32("npub", x.schnorr_pubkey(OPERATOR_KEY)))
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            self.run_advert("show")
        self.assertIn("no relay in ADVERT_RELAYS to look for the operator's list on", said.getvalue())

    def test_show_prints_the_advert_whatever_the_relays_are(self):
        for operator in ({}, {"OPERATOR": bech32("npub", x.schnorr_pubkey(OPERATOR_KEY))}):
            with self.subTest(operator=bool(operator)):
                self.configure(ADVERT_RELAYS="not-a-relay", **operator)
                said = io.StringIO()
                with contextlib.redirect_stderr(said):
                    status, out = self.run_advert("show")
                self.assertEqual(status, 0)
                self.assertEqual(json.loads(out)["pubkey"], self.EXIT)
                if operator:
                    self.assertIn("fips-exit: the operator's list not looked for: ", said.getvalue())
                else:
                    self.assertEqual(said.getvalue(), "")

    def test_an_operator_that_is_not_an_npub_is_said(self):
        relay = self.relay()
        for wrong in ("npub1notreally", bech32("nsec", OPERATOR_KEY), self.OPERATOR):
            with self.subTest(wrong):
                self.configure_with(relay, operator=wrong)
                status, _ = self.run_advert()
                self.assertTrue(str(status).startswith(
                    "fips-exit: OPERATOR is the npub of the organization that runs this exit"), status)
        self.assertEqual(relay.sent, [])


if __name__ == "__main__":
    unittest.main()


class CertificateForm(unittest.TestCase):
    """The certificate of the token keys, held to payd/proto/vectors/tokens.json."""

    def test_written_as_the_vectors_say(self):
        for case in TOKEN_VECTORS["certificates"]["write"]:
            ders = [base64.b64decode(key) for key in case["keys"]]
            self.assertEqual(x.certificate_tags(case["period"], ders), case.get("tags"), case["case"])
            if "tags" in case:
                self.assertEqual(x.certificate_dated(case["period"]), case["created_at"], case["case"])

    def test_read_as_the_vectors_say(self):
        for case in TOKEN_VECTORS["certificates"]["read"]:
            read = x.certificate_read(case["tags"], case["created_at"])
            got = None if read is None else (read[0], x.key_set_id(read[1]))
            want = None if case["key_set"] is None else (case["period"], case["key_set"])
            self.assertEqual(got, want, case["case"])

    def test_keys_and_their_ids_are_the_vectors(self):
        ders = [base64.b64decode(key["der"]) for key in TOKEN_VECTORS["keys"]]
        self.assertTrue(all(x.token_key(der) for der in ders))
        self.assertEqual([hashlib.sha256(der).hexdigest() for der in ders], [k["id"] for k in TOKEN_VECTORS["keys"]])
        self.assertEqual(x.key_set_id(ders), TOKEN_VECTORS["key_set"])
        self.assertEqual(x.key_set_id([]), "none")
        for case in TOKEN_VECTORS["not_keys"]:
            self.assertFalse(x.token_key(base64.b64decode(case["der"])), case["case"])
        self.assertIsNone(x.from_base64(TOKEN_VECTORS["keys"][0]["der"] + "\n"))
        self.assertIsNone(x.from_base64(TOKEN_VECTORS["keys"][0]["der"][:-1]))
        # Bits after the last byte that are not zero: another way to write it.
        self.assertIsNone(x.from_base64("AB=="))
        self.assertEqual(x.from_base64("AA=="), b"\x00")

    def test_the_periods_are_the_current_one_and_the_next_once_its_keys_are_due(self):
        begins = 700 * x.TOKEN_PERIOD
        self.assertEqual(x.token_periods(begins), [700])
        self.assertEqual(x.token_periods(begins + x.TOKEN_PERIOD - 7 * 86400 - 1), [700])
        self.assertEqual(x.token_periods(begins + x.TOKEN_PERIOD - 7 * 86400), [700, 701])


class Certificates(AdvertCommand):
    """`fips-exit advert` signs the certificates of the token keys, keeps
    them, and sends them to its relays that lack them."""

    EXIT = x.schnorr_pubkey(KEY).hex()
    KEYS = [base64.b64decode(key["der"]) for key in TOKEN_VECTORS["keys"]]
    SPARE = base64.b64decode(TOKEN_VECTORS["spare_key"])
    # Ten days into period 700, and five days before period 701 begins.
    MID = 700 * x.TOKEN_PERIOD + 10 * 86400
    LATE = 701 * x.TOKEN_PERIOD - 5 * 86400

    def setUp(self):
        super().setUp()
        self.relay = StoreRelay()
        self.addCleanup(self.relay.close)

    def at(self, now):
        patch = unittest.mock.patch.object(x.time, "time", return_value=float(now))
        patch.start()
        self.addCleanup(patch.stop)

    def listed(self, *sets):
        """The payment service's answer to `token-keys`: (period, keys) each."""
        lines = [f"period {period} 0 {x.key_set_id(keys)} " + " ".join(
            f"{sat}:{base64.b64encode(der).decode()}" for sat, der in zip(x.TOKEN_DENOMINATIONS, keys))
            for period, keys in sets]
        return "".join(line + "\n" for line in lines) + f"ok {len(sets)}\n"

    def selling(self, answer):
        if os.path.exists(x.PAYD_ADMIN):
            os.unlink(x.PAYD_ADMIN)
        self.service({"terms": f"terms {json.dumps(Command.TERMS)}\nok\n", "token-keys": answer})

    def kept(self):
        return {(period, keys): event for (period, keys), event in x.kept_certificates(self.EXIT).items()}

    def certificates(self, relay):
        return sorted((e for e in relay.held if e["tags"][0][1].startswith("fips-exit-tokens:")),
                      key=lambda e: e["created_at"])

    def run_quietly(self):
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            status, out = self.run_advert()
        return status, out, said.getvalue()

    def test_an_exit_that_sells_nothing_signs_one_without_keys_once(self):
        self.at(self.MID)
        self.configure(ADVERT_RELAYS=self.relay.url)
        status, out, _ = self.run_quietly()
        self.assertEqual(status, 0)
        self.assertIn("certificate of period 700 signed: no token keys\n", out)
        (event,) = self.certificates(self.relay)
        self.assertEqual(event["tags"], [["d", "fips-exit-tokens:700:none"], ["t", "fips-exit-tokens"],
                                         ["period", "700"]])
        self.assertEqual((event["created_at"], event["pubkey"]), (700 * x.TOKEN_PERIOD - 7 * 86400, self.EXIT))
        self.assertTrue(x.event_holds(event))
        self.assertEqual(list(self.kept()), [(700, "none")])
        with open(os.path.join(x.CERTIFICATES, "700-none.json")) as file:
            self.assertEqual(json.load(file)["id"], event["id"])
        self.assertEqual(os.stat(x.CERTIFICATES).st_mode & 0o777, 0o755)
        self.assertEqual(self.advert_state()["certificates"],
                         {"signed": [{"period": 700, "keys": "none"}], "why": None, "stamps": {"700-none": "not sent"},
                          "relays": {self.relay.url: "given 1 of 1"}})
        # Signed once, and sent where it is not: not again.
        sent = len(self.relay.sent)
        status, out, _ = self.run_quietly()
        self.assertNotIn("signed", out)
        self.assertEqual(len(self.relay.sent), sent + 1)  # the advert alone
        self.assertEqual(self.advert_state()["certificates"]["relays"], {self.relay.url: "has them"})
        # Lost from the relay: given again, the same event.
        self.relay.held = [e for e in self.relay.held if e["id"] != event["id"]]
        self.run_quietly()
        self.assertEqual([e["id"] for e in self.certificates(self.relay)], [event["id"]])

    def test_the_next_period_once_its_keys_are_due(self):
        self.at(self.LATE)
        self.configure(ADVERT_RELAYS=self.relay.url)
        self.run_quietly()
        self.assertEqual([e["tags"][2] for e in self.certificates(self.relay)], [["period", "700"], ["period", "701"]])

    def test_a_selling_exit_signs_the_key_sets_its_payment_service_names(self):
        self.at(self.LATE)
        self.configure(ADVERT_RELAYS=self.relay.url, ACCESS="paid")
        next_keys = self.KEYS[1:] + [self.SPARE]
        self.selling(self.listed((700, self.KEYS), (701, next_keys), (699, self.KEYS)))
        status, out, said = self.run_quietly()
        self.assertEqual(status, 0, said)
        signed = self.certificates(self.relay)
        self.assertEqual([e["tags"] for e in signed], [x.certificate_tags(700, self.KEYS), x.certificate_tags(701, next_keys)])
        self.assertEqual(signed[0]["tags"][0], ["d", f"fips-exit-tokens:700:{TOKEN_VECTORS['key_set']}"])
        self.assertEqual(sorted(self.kept()), [(700, x.key_set_id(self.KEYS)), (701, x.key_set_id(next_keys))])
        # It says it sells nothing: no certificate without keys where there
        # are keys.
        self.selling("ok 0\n")
        status, out, said = self.run_quietly()
        self.assertNotIn("signed", out)
        self.assertEqual(len(self.kept()), 2)
        # Not reached, or not a key set: nothing signed.
        os.unlink(x.PAYD_ADMIN)
        status, out, said = self.run_quietly()
        self.assertIn("no certificate signed: the payment service did not name its token keys", said)
        self.assertEqual(self.advert_state()["certificates"]["why"], "the payment service did not name its token keys")
        for bad in (self.listed((700, self.KEYS[:4] + [self.KEYS[0]])), self.listed((700, self.KEYS)).replace("1:", "2:"),
                    "period 700 0 none\nok 1\n", self.listed((700, self.KEYS)).replace(" 0 ", " 0 ab"),
                    "err the store\n"):
            self.selling(bad)
            status, out, said = self.run_quietly()
            self.assertNotIn("signed", out, bad[:80])
        self.assertEqual(len(self.kept()), 2)
        # Renewed: another key set for the period, signed, and said.
        renewed = [self.SPARE] + self.KEYS[1:]
        self.selling(self.listed((700, renewed)))
        status, out, said = self.run_quietly()
        self.assertIn(f"certificate of period 700 signed: key set {x.key_set_id(renewed)}", out)
        self.assertIn("period 700 has another key set already", said)
        self.assertEqual(len(self.certificates(self.relay)), 3)

    def test_an_exit_that_starts_selling_signs_its_keys_once_and_is_not_said_to_change_them(self):
        self.at(self.MID)
        self.configure(ADVERT_RELAYS=self.relay.url)
        self.run_quietly()
        self.configure(ADVERT_RELAYS=self.relay.url, ACCESS="paid")
        self.selling(self.listed((700, self.KEYS)))
        status, out, said = self.run_quietly()
        self.assertIn(f"certificate of period 700 signed: key set {TOKEN_VECTORS['key_set']}", out)
        self.assertNotIn("another key set", said)
        self.assertEqual(sorted(self.kept()), [(700, TOKEN_VECTORS["key_set"]), (700, "none")])

    def test_kept_for_good_and_every_one_sent(self):
        self.at(self.MID)
        os.makedirs(x.CERTIFICATES)
        for period in (695, 697):
            event = x.build_event(KEY, x.certificate_tags(period, []), x.certificate_dated(period))
            x.keep_certificate(event, f"{period}-none.json")
        # What does not hold, or is another key's, is not one of its own.
        other = x.build_event(OPERATOR_KEY, x.certificate_tags(698, []), x.certificate_dated(698))
        x.keep_certificate(other, "698-none.json")
        forged = dict(x.build_event(KEY, x.certificate_tags(696, []), x.certificate_dated(696)), created_at=1)
        x.keep_certificate(forged, "696-none.json")
        with open(os.path.join(x.CERTIFICATES, "694-none.json"), "w") as file:
            file.write("{")
        self.configure(ADVERT_RELAYS=self.relay.url)
        self.run_quietly()
        self.assertEqual(sorted(self.kept()), [(695, "none"), (697, "none"), (700, "none")])
        self.assertEqual([e["tags"][2][1] for e in self.certificates(self.relay)], ["695", "697", "700"])

    def test_the_advert_goes_out_first_and_whatever_the_certificates_meet_stops_nothing(self):
        self.at(self.MID)
        self.configure(ADVERT_RELAYS=self.relay.url, ACCESS="paid")
        # A digit Python counts as one, and int() does not take.
        self.selling(self.listed((700, self.KEYS)).replace("period 700", "period \u00b97"))
        status, out, said = self.run_quietly()
        self.assertEqual(status, 0, said)
        self.assertIn(f"{self.relay.url}: accepted", out)
        self.assertIn("not a key set", said)
        # Anything at all, said and kept, and the advert went out before it.
        with unittest.mock.patch.object(x, "certify", side_effect=RuntimeError("boom")):
            status, out, said = self.run_quietly()
        self.assertEqual(status, 0)
        self.assertEqual(out.splitlines()[0], f"{self.relay.url}: accepted")
        self.assertEqual(self.advert_state()["certificates"]["why"], "stopped: RuntimeError: boom")
        self.assertTrue(self.advert_state()["advertised"])
        # Past the run's budget, the payment service is not asked.
        with unittest.mock.patch.object(x, "RUN_BUDGET", 0), unittest.mock.patch.object(x, "key_sets") as asked:
            self.run_quietly()
        asked.assert_not_called()
        self.assertEqual(self.advert_state()["certificates"]["why"], "the run took too long")

    def test_a_line_whose_keys_do_not_read_is_not_a_set_without_keys(self):
        self.at(self.MID)
        self.configure(ADVERT_RELAYS=self.relay.url, ACCESS="paid")
        self.selling("period 700 0 none 1:!! 10:!! 100:!! 1000:!! 10000:!!\nok 1\n")
        status, out, said = self.run_quietly()
        self.assertIn("not a key set", said)
        self.assertEqual(self.kept(), {})

    def test_a_service_still_making_its_keys_is_said_to_be(self):
        self.at(self.MID)
        self.configure(ACCESS="paid")
        server = socket.socket(socket.AF_UNIX)
        server.bind(x.PAYD_ADMIN)
        server.listen(4)  # and never answers
        self.addCleanup(server.close)
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            self.assertEqual(x.key_sets(x.load_config(), self.MID, wait=1)[0], None)
        self.assertIn("within 1 seconds; it is likely still making them", said.getvalue())

    def test_a_directory_that_cannot_be_read_signs_nothing(self):
        self.at(self.MID)
        with open(x.CERTIFICATES, "w") as file:
            file.write("not a directory\n")
        self.configure(ADVERT_RELAYS=self.relay.url)
        status, out, said = self.run_quietly()
        self.assertEqual(status, 0)
        self.assertIn("no certificate signed", said)
        self.assertEqual(self.certificates(self.relay), [])


# The calendars each aggregator's reply waits on, as OpenTimestamps's are named.
CALENDARS = ("https://alice.btc.calendar.opentimestamps.org", "https://bob.btc.calendar.opentimestamps.org",
             "https://finney.calendar.eternitywall.com", "https://btc.calendar.catallaxy.com")


def mined_header(root, when, bits=0x207FFFFF):
    """A block header with the merkle root `root`, dated `when`, within the
    easiest target there is."""
    for nonce in range(10_000):
        header = struct.pack("<I", 0x20000000) + bytes(32) + root + struct.pack("<III", when, bits, nonce)
        if int(x.block_hash(header), 16) <= 0x7FFFFF << 8 * (0x20 - 3):
            return header
    raise AssertionError("not mined")


class Calendars:
    """OpenTimestamps's aggregators and calendars, and the block explorers,
    as x.http asks them. Each aggregator replies with a stamp that waits on
    its calendar (`uris` names another, `replies` replaces a reply); after
    `mine`, each calendar has a block of its own for each message waiting on
    it, and the explorers have its header (`lies` gives one of them headers
    of its own, and `swaps` one header for any hash). `asked` is every URL
    asked, and a URL that starts with one in `down` is not reached."""

    def __init__(self):
        self.asked, self.down, self.uris, self.replies, self.lies, self.swaps = [], set(), {}, {}, {}, {}
        self.waiting, self.proven, self.blocks, self.height, self.ends = {}, {}, {}, 900_000, []

    def __call__(self, url, data=None, accept=None, most=10_000, ends=None):
        self.asked.append(url)
        self.ends.append(ends)
        if any(url.startswith(down) for down in self.down):
            raise OSError("not reached")
        if data is not None:
            i = x.OTS_AGGREGATORS.index(url[:-len("/digest")])
            if i in self.replies:
                return 200, self.replies[i]
            stamp = x.Stamp(data)
            salted = stamp.ops[(x.OTS_APPEND, b"aggregator %d" % i)] = x.Stamp(data + b"aggregator %d" % i)
            waiting = salted.ops[(x.OTS_SHA256, b"")] = x.Stamp(hashlib.sha256(salted.msg).digest())
            uri = self.uris.get(i, CALENDARS[i])
            waiting.attested.add((x.OTS_PENDING, x._varbytes(uri.encode())))
            self.waiting[waiting.msg] = uri
            return 200, x.ots_write(stamp)
        for source in x.BLOCK_SOURCES:
            headers = {**self.blocks, **self.lies.get(source, {})}
            if url.startswith(f"{source}/block-height/"):
                header = headers.get(int(url.rsplit("/", 1)[1]))
                return (200, x.block_hash(header).encode() + b"\n") if header else (404, b"")
            if url.startswith(f"{source}/block/") and source in self.swaps:
                return 200, self.swaps[source].hex().encode()
            if url.startswith(f"{source}/block/"):
                found = [h for h in headers.values() if x.block_hash(h) == url.split("/")[-2]]
                return (200, found[0].hex().encode()) if found else (404, b"")
        for msg, uri in self.waiting.items():
            if url == f"{uri}/timestamp/{msg.hex()}":
                return (200, self.proven[msg]) if msg in self.proven else (404, b"")
        raise AssertionError(f"not a URL asked for a stamp: {url}")

    def mine(self, when, holds=True):
        """A block for each message waiting on a calendar, dated `when`;
        with `holds` false, one whose merkle root is not what it says."""
        for msg in sorted(self.waiting):
            if msg in self.proven:
                continue
            self.height += 1
            stamp = node = x.Stamp(msg)
            for op in ((x.OTS_PREPEND, b"a transaction's start"), (x.OTS_APPEND, b"its end"),
                       (x.OTS_SHA256, b""), (x.OTS_SHA256, b"")):
                node.ops[op] = x.Stamp(x.ots_op(*op, node.msg))
                node = node.ops[op]
            node.attested.add((x.OTS_BITCOIN, x._varuint(self.height)))
            self.blocks[self.height] = mined_header(node.msg if holds else bytes(32), when)
            self.proven[msg] = x.ots_write(stamp)

    def digests(self):
        return [url for url in self.asked if url.endswith("/digest")]


class Stamps(AdvertCommand):
    """`fips-exit advert` stamps the certificates of the current period and
    the next with OpenTimestamps, keeps the proof once a Bitcoin block holds
    one, checked against the block's header as two explorers give it, and
    sends it beside the certificate, as NIP-03 writes one."""

    EXIT = x.schnorr_pubkey(KEY).hex()
    MID = 700 * x.TOKEN_PERIOD + 10 * 86400
    # A day after period 700: the last a block counts for its certificate.
    LATE = 701 * x.TOKEN_PERIOD + x.STAMP_LATE

    def setUp(self):
        super().setUp()
        self.relay = StoreRelay()
        self.addCleanup(self.relay.close)
        self.calendars = Calendars()
        # Blocks mined here, at the easiest target there is.
        for patch in (unittest.mock.patch.object(x, "http", self.calendars),
                      unittest.mock.patch.object(x, "MOST_TARGET", 2**256)):
            patch.start()
            self.addCleanup(patch.stop)
        self.configure(ADVERT_RELAYS=self.relay.url)

    def run_at(self, now):
        said = io.StringIO()
        with unittest.mock.patch.object(x.time, "time", return_value=float(now)), contextlib.redirect_stderr(said):
            status, out = self.run_advert()
        self.assertEqual(status, 0, said.getvalue())
        return out, said.getvalue()

    def stamps(self):
        return self.advert_state()["certificates"]["stamps"]

    def proofs(self):
        return [event for event in self.relay.held if event["kind"] == x.STAMP_KIND]

    def certificate(self, period=700):
        return x.kept_certificates(self.EXIT)[(period, "none")]

    def test_sent_to_be_stamped_then_proven_kept_and_sent(self):
        out, _ = self.run_at(self.MID)
        self.assertIn("certificate of period 700 sent to be stamped: 4 of 4 aggregators have it\n", out)
        self.assertEqual(self.stamps(), {"700-none": "waiting"})
        self.assertTrue(os.path.exists(os.path.join(x.CERTIFICATES, "700-none.pending")))
        self.assertEqual(self.proofs(), [])
        # Sent once: each later run asks the calendars alone.
        asked = len(self.calendars.asked)
        self.run_at(self.MID + 3600)
        self.assertEqual(sorted(self.calendars.asked[asked:]), sorted(
            f"{uri}/timestamp/{msg.hex()}" for msg, uri in self.calendars.waiting.items()))
        self.assertEqual(self.stamps(), {"700-none": "waiting"})
        # In a block: the proof of the lowest, kept and sent.
        self.calendars.mine(self.MID + 7200)
        out, said = self.run_at(self.MID + 3 * 3600)
        self.assertIn("certificate of period 700 stamped: Bitcoin block 900001 of 2027-07-11\n", out)
        self.assertEqual(self.stamps(), {"700-none": "stamped: block 900001"})
        certificate = self.certificate()
        (proof,) = self.proofs()
        self.assertTrue(x.event_holds(proof))
        self.assertEqual((proof["pubkey"], proof["kind"], proof["created_at"], proof["tags"]),
                         (self.EXIT, 1040, self.MID + 7200, [["e", certificate["id"]], ["k", "30078"]]))
        stamp = x.ots_file_read(base64.b64decode(proof["content"], validate=True))
        self.assertEqual(stamp.msg.hex(), certificate["id"])
        # One path, to one Bitcoin attestation, and nothing waiting.
        nodes = list(stamp.nodes())
        self.assertTrue(all(len(node.ops) <= 1 for node in nodes))
        self.assertEqual([attestation for node in nodes for attestation in node.attested],
                         [(x.OTS_BITCOIN, x._varuint(900001))])
        ((height, node, _),) = stamp.bitcoin()
        self.assertEqual(node.msg, self.calendars.blocks[height][36:68])
        self.assertFalse(os.path.exists(os.path.join(x.CERTIFICATES, "700-none.pending")))
        with open(os.path.join(x.CERTIFICATES, "700-none.stamp")) as file:
            self.assertEqual(json.load(file), proof)
        self.assertEqual(os.stat(os.path.join(x.CERTIFICATES, "700-none.stamp")).st_mode & 0o777, 0o644)
        # Done: nothing is asked of anyone again, and the relay has both.
        asked = len(self.calendars.asked)
        self.run_at(self.MID + 4 * 3600)
        self.assertEqual(self.calendars.asked[asked:], [])
        self.assertEqual(self.stamps(), {})
        self.assertEqual(self.advert_state()["certificates"]["relays"], {self.relay.url: "has them"})
        # Lost from the relay, with its certificate: given again, the same
        # events, the certificate first: a relay may take a proof only of
        # one it has.
        self.relay.held = [event for event in self.relay.held if event["id"] not in (proof["id"], certificate["id"])]
        sent = len(self.relay.sent)
        self.run_at(self.MID + 5 * 3600)
        self.assertEqual(self.proofs(), [proof])
        self.assertEqual([event["id"] for event in self.relay.sent[sent:] if event["kind"] == x.STAMP_KIND
                          or event["id"] == certificate["id"]], [certificate["id"], proof["id"]])

    def test_sent_again_to_the_others_until_two_aggregators_have_it(self):
        self.calendars.down = set(x.OTS_AGGREGATORS[1:])
        out, said = self.run_at(self.MID)
        self.assertIn("sent to be stamped: 1 of 4 aggregators have it\n", out)
        self.assertIn(f"fips-exit: {x.OTS_AGGREGATORS[1]}: not stamped: not reached\n", said)
        self.calendars.down = set()
        asked = len(self.calendars.asked)
        out, _ = self.run_at(self.MID + 3600)
        self.assertIn("sent to be stamped: 4 of 4 aggregators have it\n", out)
        self.assertEqual(self.calendars.digests()[-3:], [f"{url}/digest" for url in x.OTS_AGGREGATORS[1:]])
        # The same digest to each: one nonce, kept.
        self.assertEqual(len({msg for msg in self.calendars.waiting}), 4)
        asked = len(self.calendars.digests())
        self.run_at(self.MID + 7200)
        self.assertEqual(len(self.calendars.digests()), asked)

    def test_no_aggregator_reached_is_tried_again_at_the_next_run(self):
        self.calendars.down = set(x.OTS_AGGREGATORS)
        out, said = self.run_at(self.MID)
        self.assertIn("fips-exit: certificate of period 700 not stamped: no aggregator took it (the next run tries "
                      "again)\n", said)
        self.assertEqual(self.stamps(), {"700-none": "not sent"})
        self.assertEqual(os.listdir(x.CERTIFICATES), ["700-none.json"])
        self.calendars.down = set()
        out, _ = self.run_at(self.MID + 3600)
        self.assertIn("sent to be stamped: 4 of 4", out)

    def test_the_block_is_checked_with_both_explorers_and_their_headers(self):
        self.run_at(self.MID)
        self.calendars.mine(self.MID + 600)
        mempool, blockstream = x.BLOCK_SOURCES
        self.calendars.down = {blockstream}
        out, said = self.run_at(self.MID + 3600)
        self.assertIn(f"fips-exit: certificate of period 700: Bitcoin block 900001 not checked: {blockstream}: "
                      "not reached\n", said)
        self.assertEqual((self.stamps(), self.proofs()), ({"700-none": "waiting"}, []))
        self.calendars.down = set()
        other = mined_header(self.calendars.blocks[900001][36:68], self.MID + 601)
        self.calendars.lies = {blockstream: {900001: other}}
        out, said = self.run_at(self.MID + 7200)
        self.assertIn(f"Bitcoin block 900001 not checked: {mempool} and {blockstream} differ on block 900001\n", said)
        # A header whose hash is not within the target it names.
        bad = bytearray(self.calendars.blocks[900001])
        bad[72:76] = struct.pack("<I", 0x1D00FFFF)  # a target its hash is not within
        self.calendars.lies = {mempool: {900001: bytes(bad)}}
        out, said = self.run_at(self.MID + 3 * 3600)
        self.assertIn(f"not checked: {mempool}: not the header of block 900001\n", said)
        # A header, of work enough, that is not of the hash named.
        self.calendars.lies = {}
        self.calendars.swaps = {blockstream: mined_header(bytes(32), self.MID)}
        out, said = self.run_at(self.MID + 3 * 3600 + 60)
        self.assertIn(f"not checked: {blockstream}: not the header of block 900001\n", said)
        self.assertEqual(self.proofs(), [])
        self.calendars.swaps = {}
        out, _ = self.run_at(self.MID + 4 * 3600)
        self.assertIn("stamped: Bitcoin block 900001", out)
        self.assertEqual(len(self.proofs()), 1)

    def test_a_block_that_does_not_hold_it_is_neither_kept_nor_asked_of_again(self):
        self.calendars.down = set(x.OTS_AGGREGATORS[1:])
        self.run_at(self.MID)
        self.calendars.down = set(x.OTS_AGGREGATORS[2:])
        self.calendars.mine(self.MID + 600, holds=False)
        out, said = self.run_at(self.MID + 3600)
        self.assertIn("fips-exit: certificate of period 700: a calendar says block 900001 holds it, and it does not\n",
                      said)
        self.assertEqual((self.stamps(), self.proofs()), ({"700-none": "waiting"}, []))
        asked = len(self.calendars.asked)
        out, said = self.run_at(self.MID + 7200)
        self.assertNotIn("block 900001", said)
        later = self.calendars.asked[asked:]
        self.assertFalse(any("900001" in url or CALENDARS[0] in url for url in later), later)
        # Another calendar's that holds is kept.
        self.calendars.mine(self.MID + 9000)
        out, said = self.run_at(self.MID + 3 * 3600)
        self.assertIn("stamped: Bitcoin block 900002", out)

    def test_only_this_and_the_next_period_are_stamped_and_one_waiting_too_long_is_given_up(self):
        os.makedirs(x.CERTIFICATES)
        old = x.build_event(KEY, x.certificate_tags(699, []), x.certificate_dated(699))
        x.keep_certificate(old, "699-none.json")
        self.calendars.down = set(x.OTS_AGGREGATORS[1:])
        self.run_at(self.MID)
        self.assertEqual(self.stamps(), {"700-none": "waiting"})
        with open(os.path.join(x.CERTIFICATES, "700-none.pending")) as file:
            self.assertEqual(json.load(file)["took"], [x.OTS_AGGREGATORS[0]])
        # The next period's, once it is signed, with a nonce of its own.
        self.run_at(701 * x.TOKEN_PERIOD - 86400)
        self.assertEqual(self.stamps(), {"700-none": "waiting", "701-none": "waiting"})
        nonces = [x.kept_pending(f"{period}-none", self.certificate(period)["id"])["nonce"] for period in (700, 701)]
        self.assertEqual([len(nonce) for nonce in nonces], [16, 16])
        self.assertNotEqual(*nonces)
        # Past the day after its period, it is not sent again, where 701's
        # is; and STAMP_GIVE_UP later it is given up.
        self.calendars.down = set()
        asked = len(self.calendars.digests())
        self.run_at(self.LATE + 1)
        self.assertEqual(len(self.calendars.digests()), asked + 3)
        self.run_at(self.LATE + x.STAMP_GIVE_UP)
        self.assertEqual(self.stamps(), {"700-none": "waiting", "701-none": "waiting"})
        out, said = self.run_at(self.LATE + x.STAMP_GIVE_UP + 1)
        self.assertIn("fips-exit: certificate of period 700 not stamped: no Bitcoin block of a day after its period "
                      "holds it\n", said)
        self.assertEqual(self.stamps(), {"700-none": "given up", "701-none": "waiting"})
        self.assertFalse(os.path.exists(os.path.join(x.CERTIFICATES, "700-none.pending")))
        self.run_at(self.LATE + x.STAMP_GIVE_UP + 3600)
        self.assertEqual(self.stamps(), {"701-none": "waiting"})

    def test_one_not_sent_in_its_period_is_sent_in_the_day_after_it_and_not_later(self):
        self.calendars.down = set(x.OTS_AGGREGATORS)
        self.run_at(701 * x.TOKEN_PERIOD - 3600)
        self.calendars.down = set()
        out, _ = self.run_at(self.LATE - 3600)
        self.assertIn("certificate of period 700 sent to be stamped", out)
        os.unlink(os.path.join(x.CERTIFICATES, "700-none.pending"))
        out, _ = self.run_at(self.LATE + 1)
        self.assertNotIn("certificate of period 700 sent", out)
        self.assertNotIn("700-none", self.stamps())

    def test_whatever_one_stamp_meets_stops_neither_the_others_nor_the_certificates(self):
        self.run_at(701 * x.TOKEN_PERIOD - 86400)
        self.calendars.mine(701 * x.TOKEN_PERIOD - 80000)
        # 700's waiting is kept with a refusal not as the script writes one.
        path = os.path.join(x.CERTIFICATES, "700-none.pending")
        with open(path) as file:
            pending = json.load(file)
        with open(path, "w") as file:
            json.dump(dict(pending, refused=[["ab" * 32, "5"], ["ab" * 32, 5]]), file)
        self.assertEqual(x.kept_pending("700-none", self.certificate(700)["id"])["refused"], {(bytes.fromhex("ab" * 32), 5)})
        real, broken = x.ots_upgrade, self.certificate(700)["id"]

        def upgrade(root, ends, say):
            if root.msg.hex() == broken:
                raise RuntimeError("boom")
            real(root, ends, say)

        certificates = lambda: [event for event in self.relay.held if "fips-exit-tokens" in str(event)]
        self.relay.held = [event for event in self.relay.held if event not in certificates()]
        with unittest.mock.patch.object(x, "ots_upgrade", upgrade):
            out, said = self.run_at(701 * x.TOKEN_PERIOD - 3600)
        self.assertIn("fips-exit: certificate of period 700 not stamped: RuntimeError: boom\n", said)
        self.assertEqual(self.stamps()["700-none"], "stopped: boom")
        self.assertRegex(self.stamps()["701-none"], r"^stamped: block 90000[1-8]$")
        self.assertEqual(len(certificates()), 2)
        self.assertEqual(len(self.proofs()), 1)
        # Every request it made had the run's end to keep to.
        self.assertNotIn(None, self.calendars.ends)

    def test_the_stamps_have_a_budget_of_their_own_after_everything_else(self):
        with unittest.mock.patch.object(x, "STAMP_BUDGET", 0):
            out, said = self.run_at(self.MID)
        self.assertIn("fips-exit: no certificate stamped: the run took too long (the next one stamps them)\n", said)
        self.assertEqual(self.calendars.asked, [])
        self.assertEqual(self.advert_state()["certificates"]["relays"], {self.relay.url: "given 1 of 1"})

    def test_a_block_later_than_a_day_after_the_period_is_kept_and_said_not_to_count(self):
        self.run_at(self.LATE - 2 * 86400)
        self.calendars.mine(self.LATE + 60)
        out, _ = self.run_at(self.LATE + 3600)
        # Its block's height is the nonces' to decide: 701's waits on the same calendars.
        self.assertRegex(out, r"certificate of period 700 stamped: Bitcoin block 90000[1-8] of 2027-08-01, later "
                              r"than a day after its period: it does not count\n")

    def test_only_the_calendars_the_client_trusts_are_asked_and_only_what_they_write_is_read(self):
        self.calendars.uris = {0: "https://calendar.example.org",
                               1: "https://alice.btc.calendar.opentimestamps.org.example"}
        # An operation the calendars do not write (RIPEMD-160).
        self.calendars.replies = {2: b"\x03\x00" + x.OTS_PENDING + x._varbytes(x._varbytes(CALENDARS[2].encode()))}
        out, said = self.run_at(self.MID)
        self.assertIn(f"fips-exit: {x.OTS_AGGREGATORS[2]}: not stamped: an operation not read here (0x03)\n", said)
        self.assertIn("3 of 4 aggregators have it", out)
        self.run_at(self.MID + 3600)
        self.assertFalse(any(url.startswith(("https://calendar.example.org", "https://alice.btc.calendar."
                                             "opentimestamps.org.example")) for url in self.calendars.asked))

    def test_a_reply_that_names_many_calendars_gets_no_more_of_the_run(self):
        asked = []

        def http(url, data=None, accept=None, most=10_000, ends=None):
            if data is None:
                asked.append(url)
                return 404, b""
            # Each aggregator's reply waits on twenty calendars it trusts.
            stamp = x.Stamp(data)
            for i in range(20):
                node = stamp.ops[(x.OTS_APPEND, bytes([i + 1]))] = x.Stamp(data + bytes([i + 1]))
                node.attested.add((x.OTS_PENDING, x._varbytes(f"https://c{i}.calendar.opentimestamps.org".encode())))
            return 200, x.ots_write(stamp)

        with unittest.mock.patch.object(x, "http", http):
            self.run_at(self.MID)
        self.assertEqual(len(asked), x.OTS_ASKED)

    def test_an_exit_on_no_relay_stamps_nothing(self):
        self.configure(ADVERT_MDNS="on")
        os.makedirs(os.path.dirname(x.AVAHI_SERVICE))
        self.run_at(self.MID)
        self.assertEqual(self.calendars.asked, [])
        self.assertEqual(self.advert_state()["certificates"]["stamps"], {})

    def test_a_relay_that_refuses_the_certificates_is_given_the_proofs(self):
        self.relay.refuse = lambda event: "blocked: not here" if event["kind"] == x.KIND and \
            event["tags"][0][1].startswith("fips-exit-tokens:") else None
        self.run_at(self.MID)
        self.calendars.mine(self.MID + 600)
        out, _ = self.run_at(self.MID + 3600)
        self.assertIn(f"{self.relay.url}: 1 of 2 certificates and stamps given (refused as: blocked: not here)\n", out)
        self.assertEqual(self.advert_state()["certificates"]["relays"],
                         {self.relay.url: "given 1 of 2: refused as: blocked: not here"})
        self.assertEqual(len(self.proofs()), 1)

    def test_a_kept_proof_that_does_not_hold_is_not_sent(self):
        self.run_at(self.MID)
        self.calendars.mine(self.MID + 600)
        self.run_at(self.MID + 3600)
        path = os.path.join(x.CERTIFICATES, "700-none.stamp")
        with open(path) as file:
            proof = json.load(file)
        for bad in (dict(proof, created_at=proof["created_at"] + 1),
                    x.build_event(OPERATOR_KEY, proof["tags"], proof["created_at"], kind=1040,
                                  content=proof["content"]),
                    x.build_event(KEY, [["e", "00" * 32], ["k", "30078"]], proof["created_at"], kind=1040,
                                  content=proof["content"]),
                    x.build_event(KEY, proof["tags"], proof["created_at"], content=proof["content"])):
            with open(path, "w") as file:
                json.dump(bad, file)
            self.assertIsNone(x.kept_proof("700-none", self.EXIT, self.certificate()["id"]))


class StampForm(unittest.TestCase):
    """OpenTimestamps's format, as the script reads and writes it, and
    Bitcoin's block headers."""

    # Block 358391's header, as mempool.space and blockstream.info give it.
    HEADER = bytes.fromhex(
        "02000000b96394585a281b7e5f438fd1c9ed492645a1fd61cb3802040000000000000000007ee445d23ad061af4a36b809"
        "501fab1ac4f2d7e7a739817dd0cbb7ec661b8a1e376755f58616186272def6")

    def test_numbers_as_opentimestamps_writes_them(self):
        for n, written in ((0, "00"), (1, "01"), (127, "7f"), (128, "8001"), (300, "ac02"), (2**32 - 1, "ffffffff0f")):
            self.assertEqual(x._varuint(n).hex(), written)
            self.assertEqual(x._Bytes(bytes.fromhex(written)).varuint(), n)
        with self.assertRaises(ValueError):
            x._Bytes(b"\x80" * 9 + b"\x01").varuint()

    def test_written_and_read_back(self):
        root = x.Stamp(bytes(32))
        a = root.ops[(x.OTS_APPEND, b"\x01")] = x.Stamp(bytes(32) + b"\x01")
        b = a.ops[(x.OTS_SHA256, b"")] = x.Stamp(hashlib.sha256(a.msg).digest())
        b.attested.add((x.OTS_PENDING, x._varbytes(CALENDARS[0].encode())))
        b.attested.add((x.OTS_BITCOIN, x._varuint(800_000)))
        c = root.ops[(x.OTS_PREPEND, b"\x02")] = x.Stamp(b"\x02" + bytes(32))
        c.attested.add((bytes(8), b"anything"))
        data = x.ots_file(root)
        magic = bytes.fromhex("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e892940108")
        self.assertTrue(data.startswith(magic + bytes(32)))
        again = x.ots_file_read(data)
        self.assertEqual(x.ots_file(again), data)
        self.assertEqual([(h, n.msg) for h, n, _ in again.bitcoin()], [(800_000, b.msg)])
        cut = x.ots_path(again, again.bitcoin()[0][1], again.bitcoin()[0][2])
        self.assertEqual(x.ots_write(cut), bytes([x.OTS_APPEND]) + b"\x01\x01" + bytes([x.OTS_SHA256])
                         + b"\x00" + x.OTS_BITCOIN + x._varbytes(x._varuint(800_000)))

    def test_what_is_not_read(self):
        digest = bytes(32)
        pending = b"\x00" + x.OTS_PENDING + x._varbytes(x._varbytes(CALENDARS[0].encode()))
        for bad in (b"\x03" + pending,                                   # RIPEMD-160
                    b"\x67" + pending,                                   # Keccak-256
                    b"\xf2" + pending,                                   # reverse
                    b"\xf0\x00" + pending,                               # an empty argument
                    b"\xf0" + x._varbytes(bytes(4065)) + pending,        # a message of more than 4096 bytes
                    b"\xff\x08" + pending + b"\x08" + pending,           # one operation twice
                    pending + b"\x00",                                   # more after its end
                    pending[:-1],                                        # cut short
                    b"\x00" + x.OTS_PENDING + x._varbytes(x._varbytes(b"https://a.example/?x")),
                    b"\x00" + x.OTS_PENDING + x._varbytes(x._varbytes(b"https://a.example") + b"\x00"),
                    b"\x00" + x.OTS_BITCOIN + x._varbytes(x._varuint(2**32)),
                    b"\xf0\x01\x01" * 257 + pending):                    # nested more than 256 deep
            with self.assertRaises(ValueError, msg=bad[:20].hex()):
                x.ots_reply(bad, digest)
        x.ots_reply(b"\xf0\x01\x01" * 256 + pending, digest)
        for bad in (x.OTS_MAGIC + b"\x02\x08" + digest + pending, x.OTS_MAGIC + b"\x01\x02" + bytes(20) + pending,
                    b"\x01" + x.OTS_MAGIC[1:] + b"\x01\x08" + digest + pending):
            with self.assertRaises(ValueError):
                x.ots_file_read(bad)

    def test_headers_are_checked_as_the_vectors_say(self):
        # As payd/proto checks them, and so the clients.
        for case in STAMP_VECTORS["headers"]:
            with self.subTest(case["case"]):
                header = bytes.fromhex(case["header"])
                self.assertEqual(x.block_hash(header), case["hash"])
                self.assertEqual(int.from_bytes(header[68:72], "little"), case["time"])
                with unittest.mock.patch.object(x, "MOST_TARGET", int(case["most_target"], 16)):
                    self.assertEqual(x.proof_of_work(header), case["work"])
        self.assertIn(hex(x.MOST_TARGET)[2:].rjust(64, "0"), [case["most_target"] for case in STAMP_VECTORS["headers"]])
        # And a proof read as the relay and the clients read one: kept by the
        # script as it keeps its own, its message the one they find.
        for case in [case for case in STAMP_VECTORS["read"] if case["attested"]]:
            with self.subTest(case["case"]):
                digest = bytes.fromhex(case["attested"]["digest"])
                stamp = x.ots_file_read(base64.b64decode(case["ots"]))
                self.assertEqual(stamp.msg, digest)
                (height, node, _), = stamp.bitcoin()
                self.assertEqual((height, node.msg.hex()), (case["attested"]["height"], case["attested"]["message"]))

    def test_a_block_header_its_hash_and_its_work(self):
        self.assertEqual(x.block_hash(self.HEADER), "000000000000000003e892881a8cdcdc117c06d444057c98b6f04a9ee75a2319")
        # A block of 2015, of a target easier than MOST_TARGET: it would not
        # be taken now; and one of the easiest target, made up, neither.
        self.assertFalse(x.proof_of_work(self.HEADER))
        self.assertFalse(x.proof_of_work(mined_header(bytes(32), 0)))
        with unittest.mock.patch.object(x, "MOST_TARGET", 2**256):
            self.assertTrue(x.proof_of_work(self.HEADER))
            self.assertFalse(x.proof_of_work(self.HEADER[:-1] + b"\x00"))
            # A negative target, or none.
            for bits in (0x1D80FFFF, 0x1D000000):
                self.assertFalse(x.proof_of_work(self.HEADER[:72] + struct.pack("<I", bits) + self.HEADER[76:]))


class Figures(AdvertCommand):
    """The exit's own figures in its advert: the uplink the operator says
    (UPLINK_MBIT), and `up`, measured by the advert's own runs."""

    NOW = 1_800_000_000
    HOUR = 3600
    DAY = 86400

    def setUp(self):
        super().setUp()
        self.relay = StoreRelay()
        self.addCleanup(self.relay.close)

    def run_at(self, now, *args):
        said = io.StringIO()
        with unittest.mock.patch.object(x.time, "time", return_value=float(now)), contextlib.redirect_stderr(said):
            status, out = self.run_advert(*args)
        return status, out, said.getvalue()

    def advert(self):
        return [event for event in self.relay.held if event["tags"][0] == ["d", "fips-exit"]][-1]

    def hourly(self, days, end=None, running=1, every=3600):
        end = self.NOW if end is None else end
        return [[t, running] for t in range(end - days * self.DAY, end, every)]

    def keep(self, runs):
        os.makedirs(os.path.dirname(x.UP_RECORD), exist_ok=True)
        with open(x.UP_RECORD, "w") as file:
            json.dump({"runs": runs}, file)

    def test_the_uplink_is_the_operators_word_in_mbit(self):
        self.configure(ADVERT_RELAYS=self.relay.url, UPLINK_MBIT="250")
        status, _, said = self.run_at(self.NOW)
        self.assertEqual(status, 0, said)
        self.assertIn(["uplink", "250"], self.advert()["tags"])
        self.assertEqual(self.advert_state()["event"]["says"]["uplink_mbit"], 250)
        for wrong in ("0", "0100", "100001", "fast", "1e3", "-5", "1 000"):
            self.configure(ADVERT_RELAYS=self.relay.url, UPLINK_MBIT=f'"{wrong}"')
            status, _, said = self.run_at(self.NOW + 60)
            self.assertNotEqual(status, 0, wrong)
            self.assertIn("UPLINK_MBIT is the uplink's speed in Mbit/s, 1 to 100000", str(status), wrong)
        # A run stopped by a setting found the exit running all the same.
        self.assertEqual(x.read_up_record(), [[self.NOW, 1], [self.NOW + 60, 1]])
        self.configure(ADVERT_RELAYS=self.relay.url)
        self.run_at(self.NOW + 120)
        self.assertNotIn("uplink", [tag[0] for tag in self.advert()["tags"]])

    def test_up_is_said_once_a_week_of_runs_is_kept(self):
        self.configure(ADVERT_RELAYS=self.relay.url)
        self.keep(self.hourly(7)[1:])
        self.run_at(self.NOW)
        self.assertNotIn("up", [tag[0] for tag in self.advert()["tags"]])
        self.keep(self.hourly(7))
        self.run_at(self.NOW + 60)
        self.assertIn(["up", "1000"], self.advert()["tags"])
        # This run is kept; `show` keeps none, and says what a run would.
        self.assertEqual(x.read_up_record()[-1], [self.NOW + 60, 1])
        before = x.read_up_record()
        out = io.StringIO()
        with unittest.mock.patch.object(x.time, "time", return_value=float(self.NOW + 3600)), \
                contextlib.redirect_stdout(out):
            x.cmd_advert("show")
        self.assertIn(["up", "1000"], json.loads(out.getvalue().splitlines()[0])["tags"])
        self.assertEqual(x.read_up_record(), before)
        self.assertEqual(os.stat(x.UP_RECORD).st_mode & 0o777, 0o644)

    def test_a_run_that_finds_the_exit_stopped_is_kept_too(self):
        self.configure(ADVERT_RELAYS=self.relay.url)
        x.tun_present = lambda config: False
        status, out, _ = self.run_at(self.NOW)
        self.assertIn("no advert: the exit is not running", out)
        self.assertEqual(x.read_up_record(), [[self.NOW, 0]])

    def test_what_counts_as_up(self):
        up = x.up_permille
        # Every hour for 40 days: the last 30 count, all of them.
        self.assertEqual(up(self.hourly(40) + [[self.NOW, 1]], self.NOW), 1000)
        # A timer that runs a minute late each time loses nothing.
        self.assertEqual(up(self.hourly(40, every=3660) + [[self.NOW, 1]], self.NOW), 1000)
        # Three runs missed: the four hours between the runs around them are
        # not up, whatever the exit was.
        gap = (self.NOW - 10 * self.DAY, self.NOW - 10 * self.DAY + 4 * self.HOUR)
        runs = [run for run in self.hourly(40) if not gap[0] < run[0] < gap[1]]
        self.assertEqual(up(runs + [[self.NOW, 1]], self.NOW), round(1000 * (1 - 4 / 720)))
        # A run that found it stopped: neither hour around it.
        runs = self.hourly(40) + [[self.NOW, 1]]
        runs[-100][1] = 0
        self.assertEqual(up(runs, self.NOW), round(1000 * (1 - 2 / 720)))
        # Runs on the half hour: of the stretch the window starts in, only
        # its part in the window counts.
        runs = self.hourly(40, end=self.NOW - 1800) + [[self.NOW, 1]]
        runs[-100][1] = 0
        self.assertEqual(up(runs, self.NOW), round(1000 * (1 - 2 / 720)))
        # A young exit: of the time since its first run.
        self.assertEqual(up(self.hourly(8) + [[self.NOW, 1]], self.NOW), 1000)
        self.assertEqual(up(self.hourly(8, running=0) + [[self.NOW, 1]], self.NOW), 0)
        self.assertIsNone(up(self.hourly(7)[1:] + [[self.NOW, 1]], self.NOW))
        self.assertIsNone(up([], self.NOW))

    def test_a_clock_set_back_loses_no_run(self):
        # Ten days of runs, one of which found the exit stopped.
        kept = self.hourly(10)
        kept[24][1] = 0
        self.keep(kept)
        # Two days back: its run among the others, which all stay, and those
        # after it count for nothing.
        back = self.NOW - 2 * self.DAY + 1800
        runs = x.keep_up_record(back, True)
        self.assertEqual(len(runs), 10 * 24 + 1)
        self.assertEqual(x.up_permille(runs, back), round(1000 * (1 - 7200 / (back - kept[0][0]))))
        # Booted in 1970, before NTP: kept, and says nothing.
        runs = x.keep_up_record(1000, True)
        self.assertEqual(len(runs), 10 * 24 + 2)
        self.assertIsNone(x.up_permille(runs, 1000))
        # The clock right again: every hour counted, and 1970 let go.
        runs = x.keep_up_record(self.NOW, True)
        self.assertEqual(runs[0], kept[0])
        self.assertEqual(len(runs), 10 * 24 + 2)
        self.assertEqual(x.up_permille(runs, self.NOW), round(1000 * (1 - 2 / 240)))

    def test_the_record_keeps_the_last_30_days_and_reads_only_what_it_wrote(self):
        self.keep(self.hourly(40) + [[self.NOW + 99, 1]])
        runs = x.keep_up_record(self.NOW, True)
        # The last 30 days, and the hour before them; and one after this
        # run, of a clock set back, which counts for nothing yet.
        self.assertEqual(runs[0], self.hourly(40)[-30 * 24 - 1])
        self.assertEqual(runs[-2:], [[self.NOW, 1], [self.NOW + 99, 1]])
        self.assertEqual(len(runs), 30 * 24 + 3)
        self.assertEqual(x.up_permille(runs, self.NOW), 1000)
        # The same second twice is one run.
        self.assertEqual(len(x.keep_up_record(self.NOW, False)), 30 * 24 + 3)
        self.assertEqual(x.read_up_record()[-2], [self.NOW, 0])
        for bad in ('{"runs": [[1, 2]]}', '{"runs": [["1", 1]]}', '{"runs": 5}', "[", '{"other": []}'):
            with open(x.UP_RECORD, "w") as file:
                file.write(bad)
            self.assertEqual(x.read_up_record(), [], bad)


class ReportForm(unittest.TestCase):
    """Reports and names read, and their tokens and proofs checked, as
    payd/proto/vectors/reports.json says."""

    KEYS = [base64.b64decode(key["der"]) for key in TOKEN_VECTORS["keys"]]

    def test_reports_are_read_as_the_vectors_say(self):
        for case in REPORT_VECTORS["read"] + REPORT_VECTORS["write"]:
            if case.get("tags") is None:
                continue
            read = x.report_read(case["tags"], case["created_at"], REPORT_VECTORS["now"])
            want = case.get("report", True)
            if want is None:
                self.assertIsNone(read, case["case"])
            else:
                self.assertIsNotNone(read, case["case"])
                if isinstance(want, dict):
                    self.assertEqual((read["exit"], read["problem"]), (want["exit"], want["problem"]), case["case"])
                    self.assertEqual([(key, nonce, base64.b64encode(sig).decode()) for key, nonce, sig in read["tokens"]],
                                     [(t["key"], t["nonce"], t["signature"]) for t in want["tokens"]], case["case"])

    def test_a_report_weighs_what_the_vectors_say(self):
        keys = x.certificate_keys(self.KEYS)
        for case in REPORT_VECTORS["weight"]:
            expires = int(next(tag[1] for tag in case["tags"] if tag[0] == "expiration"))
            read = x.report_read(case["tags"], expires - REPORT_VECTORS["lifetime"], REPORT_VECTORS["now"])
            weight, used = x.report_weight(read, case["author"], keys if case["certified"] else {})
            self.assertEqual(weight, case["weight"], case["case"])
            self.assertEqual(bool(used), bool(weight), case["case"])

    def test_tokens_check_as_the_vectors_say(self):
        keys = x.certificate_keys(self.KEYS)
        for case in TOKEN_VECTORS["tokens"]:
            der = self.KEYS[x.TOKEN_DENOMINATIONS.index(case["sat"])]
            n = keys[hashlib.sha256(der).hexdigest()][1]
            self.assertEqual(x.token_checks(n, base64.b64decode(case["token"]), bytes.fromhex(case["message"])),
                             case["valid"], case["case"])
        message = TOKEN_VECTORS["message"]
        self.assertEqual(x.token_message(message["exit"], message["report"], message["nonce"]).hex(), message["message"])

    def test_names_and_their_proofs_are_read_as_the_vectors_say(self):
        names = REPORT_VECTORS["names"]
        for case in names["read"]:
            want = case["name"]
            self.assertEqual(x.name_read(case["tags"]),
                             None if want is None else {key: want[key] for key in ("report", "exit", "proof")},
                             case["case"])
        for case in names["proofs"]:
            name = {"report": case["report"], "exit": case["exit"], "proof": case["proof"]}
            self.assertEqual(x.name_proof_checks(name, case["reporter"]), case["valid"], case["case"])


class Carry(unittest.TestCase):
    """Buyers' reports carried by `fips-exit advert` from the public relays
    to a relay on the mesh: those whose tokens check, with the certificates
    they need first and their names last, and nothing it has."""

    EXIT = x.schnorr_pubkey(KEY).hex()
    OTHER_EXIT = bytes(31) + b"\x0b"

    def setUp(self):
        self.now = int(time.time())
        self.day = self.now - self.now % 86400
        self.period = self.now // x.TOKEN_PERIOD
        self.public, self.mesh = StoreRelay(), StoreRelay()
        self.addCleanup(self.public.close)
        self.addCleanup(self.mesh.close)
        self.certificate = signed.certificate(x, KEY, self.period)

    def secret(self, n):
        return bytes(30) + bytes([1, n])

    def carry(self, public=None, mesh=None):
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            found = x.carry([self.public.url] if public is None else public,
                            [self.mesh.url] if mesh is None else mesh, self.now, time.monotonic())
        return found, said.getvalue()

    def sent(self):
        return [event["id"] for event in self.mesh.sent]

    def test_reports_whose_tokens_check_go_with_their_certificate_first_and_names_last(self):
        report = signed.report(x, self.secret(1), self.EXIT, self.day)
        name = signed.name(x, self.secret(2), self.secret(1), self.EXIT, self.now - 60)
        old_key = signed.token_key(2)
        old = signed.certificate(x, KEY, self.period - x.CERTIFICATES_SENT, signed.certificate_keys(old_key))
        other_exit = x.schnorr_pubkey(self.OTHER_EXIT).hex()
        refused = [
            signed.report(x, self.secret(3), self.EXIT, self.day, signed_for="ab" * 32),   # another report key's
            signed.report(x, self.secret(4), other_exit, self.day),                         # no certificate of its exit
            signed.report(x, self.secret(5), self.EXIT, self.day, key=old_key),            # of a period not kept
            signed.report(x, self.secret(6), self.EXIT, self.day - 31 * 86400),             # older than 30 days
            signed.name(x, self.secret(7), self.secret(1), self.EXIT, self.now, proof_exit=other_exit),
            signed.name(x, self.secret(8), self.secret(3), self.EXIT, self.now),            # to a report not carried
        ]
        unsigned = dict(signed.report(x, self.secret(9), self.EXIT, self.day), sig="00" * 64)
        self.public.held = [self.certificate, old, report, name, unsigned] + refused
        found, said = self.carry()
        self.assertEqual(self.sent(), [self.certificate["id"], report["id"], name["id"]])
        self.assertEqual(found["found"], {"reports": 1, "names": 1})
        self.assertEqual(found["relays"][self.mesh.url], {"reports": 1, "names": 1, "certificates": 1, "refused": 0})
        self.assertIsNone(found["why"])
        self.assertIn("carried 1 report(s), 1 name(s) and 1 certificate(s)", said)

    def test_nothing_it_has_is_sent_again_and_a_report_replaced_goes(self):
        report = signed.report(x, self.secret(1), self.EXIT, self.day - 86400)
        name = signed.name(x, self.secret(2), self.secret(1), self.EXIT, self.now - 60)
        self.public.held = [self.certificate, report, name]
        self.carry()
        self.mesh.sent.clear()
        found, said = self.carry()
        self.assertEqual(self.sent(), [])
        self.assertEqual(found["relays"][self.mesh.url], {"reports": 0, "names": 0, "certificates": 0, "refused": 0})
        self.assertEqual(said, "")
        # Replaced by its report key: the newer goes, alone; the older,
        # which a public relay still has, does not.
        newer = signed.report(x, self.secret(1), self.EXIT, self.day, problem="broken")
        self.public.held.append(newer)
        other = StoreRelay([report])
        self.addCleanup(other.close)
        self.carry(public=[self.public.url, other.url])
        self.assertEqual(self.sent(), [newer["id"]])

    def test_the_newest_go_first_and_no_more_than_a_runs_worth(self):
        reports = [signed.report(x, self.secret(n), self.EXIT, self.day - n * 86400) for n in range(1, 4)]
        self.public.held = [self.certificate] + reports
        with unittest.mock.patch.object(x, "CARRY_MOST", 2):
            self.carry()
            self.assertEqual(self.sent(), [self.certificate["id"], reports[0]["id"], reports[1]["id"]])
            self.mesh.sent.clear()
            self.carry()
        self.assertEqual(self.sent(), [reports[2]["id"]])

    def test_what_the_relay_on_the_mesh_refuses_is_said_and_its_names_wait(self):
        report = signed.report(x, self.secret(1), self.EXIT, self.day)
        name = signed.name(x, self.secret(2), self.secret(1), self.EXIT, self.now - 60)
        self.public.held = [self.certificate, report, name]
        self.mesh.refuse = lambda event: "blocked: not now" if event["id"] == report["id"] else None
        found, said = self.carry()
        self.assertEqual(self.sent(), [self.certificate["id"], report["id"]])
        self.assertEqual(found["relays"][self.mesh.url], {"reports": 0, "names": 0, "certificates": 1, "refused": 1})
        self.assertIn("1 of 1 reports refused, the first as: blocked: not now", said)

    def test_a_relay_that_cannot_be_asked_or_given_stops_nothing(self):
        report = signed.report(x, self.secret(1), self.EXIT, self.day)
        self.public.held = [self.certificate, report]
        gone = socket.create_server(("127.0.0.1", 0))
        nowhere = "ws://127.0.0.1:%d/" % gone.getsockname()[1]
        gone.close()
        found, said = self.carry(public=[nowhere, self.public.url], mesh=[nowhere, self.mesh.url])
        self.assertEqual(self.sent(), [self.certificate["id"], report["id"]])
        self.assertTrue(found["asked"][nowhere].startswith("not asked: "))
        self.assertEqual(found["asked"][self.public.url], "asked")
        self.assertTrue(found["relays"][nowhere].startswith("not carried: "))
        self.assertIn(f"{nowhere}: no report carried", said)

    def test_a_relay_that_sends_more_than_it_is_asked_for_at_once_is_asked_again_until(self):
        reports = [signed.report(x, self.secret(n), self.EXIT, self.day - n * 86400) for n in range(1, 4)]
        self.public.held = [self.certificate] + reports
        real = x.fetch
        with unittest.mock.patch.object(x, "fetch", lambda question, url, most=20: real(question, url, most=min(most, 2))):
            found, _ = self.carry()
        self.assertEqual(found["found"]["reports"], 3)
        self.assertEqual(sorted(self.sent()[1:]), sorted(report["id"] for report in reports))
        untils = [question.get("until") for question in self.public.asked if question.get("#t") == ["fips-exit-report"]]
        self.assertEqual(untils[:2], [None, self.day - 2 * 86400])

    def test_a_relay_that_stops_after_its_first_pages_keeps_what_they_brought(self):
        reports = [signed.report(x, self.secret(n), self.EXIT, self.day - n * 86400) for n in range(1, 4)]
        self.public.held = [self.certificate] + reports
        real, pages = x.fetch, []

        def fetch(question, url, most=20):
            if question.get("#t") == ["fips-exit-report"]:
                pages.append(question)
                if len(pages) > 1:
                    raise x.AdvertError("the relay would not say: rate-limited")
            return real(question, url, most=min(most, 2))

        with unittest.mock.patch.object(x, "fetch", fetch):
            found, said = self.carry()
        self.assertEqual(found["found"]["reports"], 2)
        self.assertEqual(found["asked"][self.public.url], "asked")
        self.assertEqual(self.sent()[1:], [reports[0]["id"], reports[1]["id"]])

    def test_a_relay_on_the_mesh_that_has_a_newer_version_is_not_sent_the_older_and_gets_its_names(self):
        older = signed.report(x, self.secret(1), self.EXIT, self.day - 86400)
        newer = signed.report(x, self.secret(1), self.EXIT, self.day, problem="broken")
        name = signed.name(x, self.secret(2), self.secret(1), self.EXIT, self.now - 60)
        self.public.held = [self.certificate, older, name]
        self.mesh.held = [self.certificate, newer]
        found, said = self.carry()
        self.assertEqual(self.sent(), [name["id"]])
        self.assertEqual(found["relays"][self.mesh.url], {"reports": 0, "names": 1, "certificates": 0, "refused": 0})
        # A newer name than the public relays have, likewise.
        self.mesh.sent.clear()
        self.mesh.held[-1:] = []
        renamed = signed.name(x, self.secret(2), self.secret(1), self.EXIT, self.now)
        self.mesh.held += [newer, renamed]
        self.carry()
        self.assertEqual(self.sent(), [])

    def test_an_advert_run_carries_only_between_relays_on_the_mesh_and_public_ones(self):
        state = {"reports": None}
        calls = []
        with unittest.mock.patch.object(x, "carry", lambda *args: calls.append(args) or {"why": None}):
            x.carry_reports(["wss://relay.example", "wss://other.example"], self.now, time.monotonic(), state)
            self.assertEqual((calls, state["reports"]), ([], None))
            mesh = "ws://" + bech32("npub", x.schnorr_pubkey(OPERATOR_KEY)) + ".fips"
            x.carry_reports([mesh], self.now, time.monotonic(), state)
            self.assertEqual(calls, [])
            x.carry_reports([mesh, "wss://relay.example"], self.now, time.monotonic(), state)
        self.assertEqual([call[:2] for call in calls], [(["wss://relay.example"], [mesh])])
        self.assertEqual(state["reports"], {"why": None})
