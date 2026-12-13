"""The relay on the mesh's write policy and its pruning job (relay/,
docs/relay-on-the-mesh.md), run as strfry runs them: the policy as a program
that answers a JSON line for each event, the job against a stand-in for the
`strfry` command."""

import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
RELAY = os.path.join(HERE, "..", "relay")
POLICY = os.path.join(RELAY, "write-policy.py")
PRUNE = os.path.join(RELAY, "prune-operator-lists")

EXIT, OPERATOR, OTHER = "0a" * 32, "0b" * 32, "0c" * 32

with open(os.path.join(HERE, "..", "payd", "proto", "vectors", "tokens.json")) as _file:
    TOKEN_VECTORS = json.load(_file)
KEYS = [base64.b64decode(key["der"]) for key in TOKEN_VECTORS["keys"]]
SPARE = base64.b64decode(TOKEN_VECTORS["spare_key"])
PERIOD, AHEAD = 2_592_000, 7 * 86400
PERIODS_KEPT = 4

_loader = importlib.machinery.SourceFileLoader("write_policy", POLICY)
policy = importlib.util.module_from_spec(importlib.util.spec_from_loader("write_policy", _loader))
_loader.exec_module(policy)
# The fips-exit script, for real signatures: reports and names are checked
# against their keys.
_loader = importlib.machinery.SourceFileLoader("fips_exit", os.path.join(HERE, "..", "fips-exit"))
x = importlib.util.module_from_spec(importlib.util.spec_from_loader("fips_exit", _loader))
_loader.exec_module(x)
sys.path.insert(0, HERE)
import reports_signed as signed  # noqa: E402  (beside this file)

with open(os.path.join(HERE, "..", "payd", "proto", "vectors", "reports.json")) as _file:
    REPORT_VECTORS = json.load(_file)
with open(os.path.join(HERE, "..", "payd", "proto", "vectors", "stamps.json")) as _file:
    STAMP_VECTORS = json.load(_file)

# strfry, as far as `scan` and `delete` go: its events in a JSON file, matched
# as NIP-01 matches a filter. With SCAN_FAILS, a scan by `t` fails.
STAND_IN = r'''
import json, os, sys
db = sys.argv[1]
events = json.load(open(db))
def matches(e, want):
    if any(k in want and e.get(f) not in want[k] for k, f in (("ids", "id"), ("authors", "pubkey"), ("kinds", "kind"))):
        return False
    return all(any(t[:1] == [k[1:]] and len(t) > 1 and t[1] in v for t in e["tags"]) for k, v in want.items() if k[0] == "#")
if sys.argv[2] == "scan":
    want = json.loads(sys.argv[3])
    if "#t" in want and os.environ.get("SCAN_FAILS"):
        sys.exit("strfry: not now")
    for e in events:
        if matches(e, want):
            print(json.dumps(e))
elif sys.argv[2] == "delete":
    ids = json.loads(sys.argv[3].split("=", 1)[1])["ids"]
    json.dump([e for e in events if e["id"] not in ids], open(db, "w"))
'''


def certificate(period=None, keys=KEYS, pubkey=EXIT, more=(), created_at=None, **kw):
    """An exit's certificate of `period` (the current one by default), as
    fips-exit advert signs it."""
    period = int(time.time()) // PERIOD if period is None else period
    ids = b"".join(hashlib.sha256(der).digest() for der in keys)
    key_set = hashlib.sha256(ids).hexdigest() if keys else "none"
    tags = [["d", f"fips-exit-tokens:{period}:{key_set}"], ["t", "fips-exit-tokens"], ["period", str(period)]]
    tags += [["key", str(sat), base64.b64encode(der).decode()] for sat, der in zip((1, 10, 100, 1000, 10000), keys)]
    return event(pubkey, tags + list(more), period * PERIOD - AHEAD if created_at is None else created_at, **kw)


def event(pubkey, tags, created_at=None, content="", kind=30078, id=None):
    created_at = int(time.time()) - 60 if created_at is None else created_at
    return {"id": id or f"{abs(hash((pubkey, json.dumps(tags), created_at))):064x}"[-64:], "pubkey": pubkey,
            "created_at": created_at, "kind": kind, "tags": tags, "content": content, "sig": "00" * 64}


def advert(pubkey=EXIT, operator=None, expires_in=3 * 3600, created_at=None, **more):
    tags = [["d", "fips-exit"], ["v", "1"], ["access", "open"], ["name", "An exit"],
            ["expiration", str(int(time.time()) + expires_in)]]
    if operator:
        tags.append(["operator", operator])
    return event(pubkey, tags, created_at, **more)


def operator_list(pubkey=OPERATOR, exits=(EXIT,), name="Example Networks", created_at=None, **more):
    tags = [["d", "fips-exit-operator-list"]] + ([["name", name]] if name else [])
    tags += [["p", exit] for exit in exits]
    return event(pubkey, tags, created_at, **more)


def read(path):
    with open(path) as file:
        return file.read()


class Policy(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.pruned = os.path.join(self.dir.name, "operator-lists-pruned")
        self.strfry = os.path.join(self.dir.name, "strfry.py")
        with open(self.strfry, "w") as file:
            file.write(STAND_IN)

    def tearDown(self):
        self.dir.cleanup()

    def answers(self, *requests, authors=None, held=(), strfry=None):
        """What the policy answers for `requests` (events, or whole requests),
        with the keys `authors` in its file of them, and strfry holding
        `held` (or run as `strfry`)."""
        with open(os.path.join(self.dir.name, "authors"), "w") as file:
            file.write("# the host's own\n" + "".join(f"{key}  # one of them\n" for key in authors or []))
        db = os.path.join(self.dir.name, "db.json")
        with open(db, "w") as file:
            json.dump(list(held), file)
        lines = [json.dumps(r if "type" in r else {"type": "new", "event": r, "receivedAt": 0,
                                                   "sourceType": "IP4", "sourceInfo": "192.0.2.1"})
                 for r in requests]
        done = subprocess.run([sys.executable, "-I", POLICY], input="\n".join(lines) + "\n", text=True,
                              capture_output=True, timeout=20, check=True,
                              env={**os.environ, "OPERATOR_LISTS_PRUNED": self.pruned,
                                   "RELAY_AUTHORS": os.path.join(self.dir.name, "authors"),
                                   "RELAY_STRFRY": strfry or f"{sys.executable} -I {self.strfry} {db}"})
        return [json.loads(line) for line in done.stdout.splitlines()]

    def verdicts(self, *events, **kw):
        return [answer["action"] for answer in self.answers(*events, **kw)]

    def test_an_exits_advert_is_taken_as_clients_read_one(self):
        good = advert(operator=OPERATOR)
        self.assertEqual(self.answers(good), [{"id": good["id"], "action": "accept"}])
        too_many = advert()
        too_many["tags"] += [["t", str(n)] for n in range(30)]
        refused = [advert(expires_in=-60), advert(expires_in=32 * 86400), advert(content="hello"),
                   advert(created_at=int(time.time()) + 3600), too_many]
        no_expiration = advert()
        no_expiration["tags"] = [t for t in no_expiration["tags"] if t[0] != "expiration"]
        refused.append(no_expiration)
        answers = self.answers(*refused)
        self.assertEqual([a["action"] for a in answers], ["reject"] * len(refused))
        self.assertTrue(all(a["msg"].startswith("blocked: ") for a in answers), answers)

    def test_an_operators_list_is_taken_in_its_form(self):
        # A name or a note too long is cut by clients, so taken here.
        long_about = operator_list()
        long_about["tags"].append(["about", "é" * 201])
        self.assertEqual(self.verdicts(operator_list(), operator_list(name="x" * 41, exits=[EXIT, OTHER]),
                                       operator_list(name="", exits=[]), long_about,
                                       operator_list(exits=["%064x" % n for n in range(100)])),
                         ["accept"] * 5)
        two_d = operator_list()
        two_d["tags"].append(["d", "fips-exit-operator-list"])
        other_tag = operator_list()
        other_tag["tags"].append(["t", "x"])
        three_words = operator_list()
        three_words["tags"].append(["p", EXIT, "wss://relay.example"])
        two_names = operator_list()
        two_names["tags"].append(["name", "Another"])
        refused = [two_names, operator_list(exits=["0A" * 32]),
                   operator_list(exits=["%064x" % n for n in range(101)]), operator_list(content="hello"),
                   operator_list(created_at=int(time.time()) + 3600), two_d, other_tag, three_words]
        self.assertEqual(self.verdicts(*refused), ["reject"] * len(refused))

    def test_a_list_older_than_one_pruned_is_refused_and_that_one_taken_again(self):
        at = int(time.time()) - 3600
        with open(self.pruned, "w") as record:
            record.write(f"{OPERATOR} {at} {'55' * 32}\njunk\n{OTHER} {at - 10} {'66' * 32}\n"
                         f"{OPERATOR} {at - 100} {'77' * 32}\n")
        answers = self.answers(operator_list(created_at=at - 1), operator_list(created_at=at, id="66" * 32),
                               operator_list(created_at=at, id="55" * 32), operator_list(created_at=at, id="44" * 32),
                               operator_list(created_at=at + 1), operator_list(pubkey=OTHER, created_at=at - 5))
        self.assertEqual([a["action"] for a in answers], ["reject", "reject", "accept", "accept", "accept", "accept"])
        self.assertEqual(answers[0]["msg"], "blocked: an operator's list older than one pruned here")

    def test_a_certificate_is_read_as_the_vectors_say(self):
        for case in TOKEN_VECTORS["certificates"]["read"]:
            read = policy.certificate_read(case["tags"], case["created_at"])
            got = None if read is None else (read[0], policy.key_set_id(read[1]))
            want = None if case["key_set"] is None else (case["period"], case["key_set"])
            self.assertEqual(got, want, case["case"])
        for case in TOKEN_VECTORS["not_keys"]:
            self.assertFalse(policy.token_key(base64.b64decode(case["der"])), case["case"])
        self.assertEqual(policy.key_set_id(KEYS), TOKEN_VECTORS["key_set"])

    def test_an_exits_certificate_is_taken_in_its_form_of_period_693_or_later(self):
        now = int(time.time())
        current = now // PERIOD
        taken = [certificate(), certificate(keys=[]), certificate(policy.FIRST_PERIOD, pubkey=OPERATOR),
                 certificate(pubkey=OTHER)]
        # The next period's, once it is dated: a week before it begins.
        if now >= (current + 1) * PERIOD - AHEAD:
            taken.append(certificate(current + 1))
        self.assertEqual(self.verdicts(*taken), ["accept"] * len(taken))
        refused = [
            certificate(policy.FIRST_PERIOD - 1),                       # before any exit signed one
            certificate(current + 2),                                   # dated ahead
            certificate(more=[["expiration", str(now + 86400)]]),        # never to go away
            certificate(more=[["name", "x"]]),                          # nothing else
            certificate(keys=KEYS[:4]),
            certificate(keys=KEYS[:4] + KEYS[:1]),
            certificate(created_at=current * PERIOD),                   # not dated as its period's
            certificate(content="hello"),
            certificate(more=[["t", "fips-exit-tokens"]] * 3),          # more than 8 tags
        ]
        answers = self.answers(*refused)
        self.assertEqual([a["action"] for a in answers], ["reject"] * len(refused))
        self.assertTrue(all(a["msg"].startswith("blocked: ") for a in answers))
        self.assertIn("a certificate of period 693, the first exits signed, or later", answers[0]["msg"])

    def test_one_key_gives_three_key_sets_of_a_period_at_most(self):
        policy._sets.clear()
        sets = [KEYS, [], KEYS[:4] + [SPARE], [SPARE] + KEYS[1:]]
        now = 700 * PERIOD + 86400
        answers = [policy.decide({"type": "new", "event": event, "sourceType": "IP4"}, now) for event in
                   [certificate(700, keys=keys) for keys in sets]
                   + [certificate(700, keys=sets[0]),                     # one it has, again
                      certificate(700, keys=sets[3], pubkey=OTHER),       # another key's
                      certificate(699, keys=sets[3])]]                    # another period's
        self.assertEqual([action for action, _ in answers], ["accept"] * 3 + ["reject"] + ["accept"] * 3)
        self.assertIn("3 certificates of a period at most", answers[3][1])

    def test_the_next_periods_certificate_is_taken_from_a_week_before_it(self):
        policy._sets.clear()
        period = 700
        starts = (period + 1) * PERIOD - AHEAD      # the next one's certificate is dated so
        for now, want in [(starts - policy.AHEAD - 1, "reject"), (starts - policy.AHEAD, "accept"),
                          ((period + 1) * PERIOD - 1, "accept")]:
            request = {"type": "new", "event": certificate(period + 1), "sourceType": "IP4"}
            self.assertEqual(policy.decide(request, now)[0], want, now - starts)
        # The current one and every one before it, back to the first exits signed.
        now = period * PERIOD
        for back, want in [(0, "accept"), (3, "accept"), (4, "accept"), (7, "accept"), (8, "reject")]:
            request = {"type": "new", "event": certificate(period - back), "sourceType": "IP4"}
            self.assertEqual(policy.decide(request, now)[0], want, back)

    def test_anything_else_only_from_the_hosts_authors_or_strfry_itself(self):
        note = event(OTHER, [], kind=1, content="hello")
        self.assertEqual(self.verdicts(note, event(OTHER, [["d", "something else"]])), ["reject", "reject"])
        self.assertEqual(self.verdicts(note, authors=[OTHER]), ["accept"])
        imported = {"type": "new", "event": note, "receivedAt": 0, "sourceType": "Import", "sourceInfo": ""}
        self.assertEqual(self.verdicts(imported), ["accept"])

    def test_the_authors_file_is_read_again_when_it_changes(self):
        authors = os.path.join(self.dir.name, "authors")
        policy = subprocess.Popen([sys.executable, "-I", POLICY], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  text=True, env={**os.environ, "RELAY_AUTHORS": authors,
                                                  "OPERATOR_LISTS_PRUNED": self.pruned})
        try:
            def ask(e):
                policy.stdin.write(json.dumps({"type": "new", "event": e, "sourceType": "IP6"}) + "\n")
                policy.stdin.flush()
                return json.loads(policy.stdout.readline())["action"]
            note = event(OTHER, [], kind=1, content="hello")
            self.assertEqual(ask(note), "reject", "no file: nobody's")
            with open(authors, "w") as file:
                file.write(OTHER + "\n")
            self.assertEqual(ask(note), "accept")
            with open(authors, "w") as file:
                file.write("")
            os.utime(authors, (time.time() + 5, time.time() + 5))
            self.assertEqual(ask(note), "reject")
        finally:
            policy.stdin.close()
            policy.wait(timeout=20)
            policy.stdout.close()

    def test_every_new_event_is_answered_and_nothing_else(self):
        broken = advert()
        broken["tags"] = "not a list"
        lookback = {"type": "lookback", "event": advert()}
        answers = self.answers(lookback, broken, advert(created_at="soon"), advert())
        self.assertEqual([a["action"] for a in answers], ["reject", "reject", "accept"])


class Reports(Policy):
    """Buyers' reports, and the names put to them: taken where a token checks
    against a certificate of the exit the relay keeps, and where the report
    named is there."""

    EXIT_SECRET = bytes(31) + b"\x03"
    EXIT = x.schnorr_pubkey(EXIT_SECRET).hex()

    def setUp(self):
        super().setUp()
        self.now = int(time.time())
        self.day = self.now - self.now % 86400
        self.period = self.now // PERIOD
        self.certificate = signed.certificate(x, self.EXIT_SECRET, self.period)
        for table in (policy._keys, policy._taken, policy._reporters, policy._reports, policy._names,
                      policy._certified, policy._proofs, *policy._scans.values()):
            table.clear()
        policy._held_certificates[:] = [None, {}]

    def secret(self, n):
        return bytes(30) + bytes([2, n])

    def report(self, n, **kw):
        return signed.report(x, self.secret(n), self.EXIT, self.day, **kw)

    def test_reports_names_tokens_and_proofs_are_read_as_the_vectors_say(self):
        now = REPORT_VECTORS["now"]
        for case in REPORT_VECTORS["read"]:
            read = policy.report_read(case["tags"], case["created_at"], now)
            self.assertEqual(read is None, case["report"] is None, case["case"])
        keys = policy.certificate_keys(KEYS)
        for case in REPORT_VECTORS["weight"]:
            expires = int(next(tag[1] for tag in case["tags"] if tag[0] == "expiration"))
            read = policy.report_read(case["tags"], expires - REPORT_VECTORS["lifetime"], now)
            checks = any(key in keys and case["certified"] and policy.token_checks(
                keys[key][1], signature, policy.token_message(read["exit"], case["author"], nonce))
                for key, nonce, signature in read["tokens"])
            self.assertEqual(checks, case["weight"] > 0, case["case"])
        for case in REPORT_VECTORS["names"]["read"]:
            want = case["name"]
            self.assertEqual(policy.name_read(case["tags"]),
                             None if want is None else {key: want[key] for key in ("report", "exit", "proof")},
                             case["case"])
        for case in REPORT_VECTORS["names"]["proofs"]:
            name = {"report": case["report"], "exit": case["exit"], "proof": case["proof"]}
            self.assertEqual(policy.name_proof_checks(name, case["reporter"]), case["valid"], case["case"])

    def test_a_report_is_taken_where_a_token_checks_against_a_certificate_the_relay_keeps(self):
        old_key = signed.token_key(2)
        old = signed.certificate(x, self.EXIT_SECRET, self.period - PERIODS_KEPT, signed.certificate_keys(old_key))
        other = x.schnorr_pubkey(bytes(31) + b"\x0b").hex()
        good, two = self.report(1), self.report(2, tokens=2)
        refused = [
            self.report(3, signed_for="ab" * 32),                         # another report key's tokens
            signed.report(x, self.secret(4), other, self.day),            # an exit it has no certificate of
            self.report(5, key=old_key),                                  # a certificate of a period it keeps no more
            dict(self.report(6), content="hello"),
            self.report(7, more=[["name", "x"]]),                         # a tag a report has not
        ]
        answers = self.answers(good, two, *refused, held=[self.certificate, old])
        self.assertEqual([a["action"] for a in answers], ["accept", "accept"] + ["reject"] * len(refused))
        self.assertTrue(all(a["msg"].startswith("blocked: ") for a in answers[2:]), answers)
        self.assertIn("none of whose tokens checks", answers[2]["msg"])
        self.assertIn("none of whose tokens checks", answers[4]["msg"])

    def test_a_certificate_taken_checks_the_report_that_follows_it(self):
        self.assertEqual(self.verdicts(self.report(1))[0], "reject")
        self.assertEqual(self.verdicts(self.certificate, self.report(1)), ["accept", "accept"])

    def test_a_name_is_taken_to_a_report_the_relay_has(self):
        report = self.report(1)
        name = signed.name(x, self.secret(9), self.secret(1), self.EXIT, self.now - 60)
        other = x.schnorr_pubkey(bytes(31) + b"\x0b").hex()
        moved = signed.name(x, self.secret(10), self.secret(1), self.EXIT, self.now - 60, proof_exit=other)
        alone = signed.name(x, self.secret(11), self.secret(2), self.EXIT, self.now - 60)
        ahead = signed.name(x, self.secret(12), self.secret(1), self.EXIT, self.now + 3600)
        answers = self.answers(name, moved, alone, ahead, held=[self.certificate, report])
        self.assertEqual([a["action"] for a in answers], ["accept", "reject", "reject", "reject"])
        self.assertIn("proof", answers[1]["msg"])
        self.assertIn("a report this relay does not have", answers[2]["msg"])
        # A report taken by this policy, which strfry may not have written
        # yet: its name follows it.
        self.assertEqual(self.verdicts(self.certificate, report, name), ["accept"] * 3)

    def proof(self, certificate=None, path=None, by=None, tags=None, created_at=None, attested=None, fork=False):
        """The proof of a certificate's stamp, as fips-exit advert keeps one,
        or with another `path` or attestations, another `by`, `tags`."""
        certificate = certificate or self.certificate
        root = node = x.Stamp(bytes.fromhex(certificate["id"]))
        for op in path or [(x.OTS_APPEND, b"a nonce"), (x.OTS_SHA256, b""), (x.OTS_PREPEND, b"a transaction"),
                           (x.OTS_SHA256, b"")]:
            node.ops[op] = x.Stamp(x.ots_op(*op, node.msg))
            node = node.ops[op]
        node.attested |= attested or {(x.OTS_BITCOIN, x._varuint(900_000))}
        if fork:
            root.ops[(x.OTS_PREPEND, b"another")] = other = x.Stamp(b"another" + root.msg)
            other.attested.add((x.OTS_BITCOIN, x._varuint(900_001)))
        return x.build_event(by or self.EXIT_SECRET, tags or [["e", certificate["id"]], ["k", "30078"]],
                             created_at or self.now - 60, kind=1040, content=base64.b64encode(x.ots_file(root)).decode())

    def test_a_proof_is_taken_of_a_certificate_of_its_author_the_relay_keeps(self):
        self.assertEqual(self.verdicts(self.proof(), held=[self.certificate]), ["accept"])
        # One taken here a moment ago, before strfry has written it.
        self.assertEqual(self.verdicts(self.certificate, self.proof()), ["accept", "accept"])
        answers = self.answers(self.proof())
        self.assertEqual(answers[0]["action"], "reject")
        self.assertIn("a proof of a certificate of its author this relay does not have", answers[0]["msg"])
        self.assertEqual(self.verdicts(self.proof(by=self.secret(1)), held=[self.certificate]), ["reject"])
        # Nor by another key after a certificate taken here.
        self.assertEqual(self.verdicts(self.certificate, self.proof(by=self.secret(1))), ["accept", "reject"])
        # Only a certificate: another event of that id is none.
        advert_ = dict(advert(pubkey=self.EXIT), id=self.certificate["id"])
        self.assertEqual(self.verdicts(self.proof(), held=[advert_]), ["reject"])

    def test_a_proof_is_read_as_fips_exit_advert_keeps_one(self):
        id_ = self.certificate["id"]
        other = signed.certificate(x, self.EXIT_SECRET, self.period, ders=[])
        pending = (x.OTS_PENDING, x._varbytes(b"https://alice.btc.calendar.opentimestamps.org"))
        ripemd = dict(self.proof(), content=base64.b64encode(
            x.OTS_MAGIC + b"\x01\x08" + bytes.fromhex(id_) + b"\x03\x00" + x.OTS_BITCOIN + b"\x01\x01").decode())
        long_path = [(x.OTS_APPEND, bytes(31)), (x.OTS_SHA256, b"")] * 130
        refused = {
            "another tag": self.proof(tags=[["e", id_], ["k", "30078"], ["t", "x"]]),
            "no k": self.proof(tags=[["e", id_], ["x", "30078"]]),
            "another k": self.proof(tags=[["e", id_], ["k", "1"]]),
            "a relay in e": self.proof(tags=[["e", id_, "wss://relay.example"], ["k", "30078"]]),
            "no e": self.proof(tags=[["k", "30078"], ["k", "30078"]]),
            "not base64 one way": dict(self.proof(), content=self.proof()["content"].rstrip("=") + "\n"),
            "of another certificate": self.proof(certificate=other, tags=[["e", id_], ["k", "30078"]]),
            "two paths": self.proof(fork=True),
            "waiting on a calendar": self.proof(attested={pending}),
            "two attestations": self.proof(attested={(x.OTS_BITCOIN, x._varuint(1)), (x.OTS_BITCOIN, x._varuint(2))}),
            "RIPEMD-160": ripemd,
            "of another chain": self.proof(attested={(bytes.fromhex("06869a0d73d71b45"), x._varuint(900_000))}),
            "more after its end": dict(self.proof(), content=base64.b64encode(
                base64.b64decode(self.proof()["content"]) + b"\x00").decode()),
            "more than 4096 bytes": self.proof(path=long_path),
            "dated ahead": self.proof(created_at=self.now + 3600),
        }
        self.assertGreater(len(base64.b64decode(refused["more than 4096 bytes"]["content"])), 4096)
        self.assertLess(len(base64.b64decode(self.proof(path=long_path[:200])["content"])), 4096)
        answers = self.answers(*refused.values(), held=[self.certificate, other])
        tags, form = "its id as e, and k = 30078, nothing else", "one path to one Bitcoin attestation"
        why = dict.fromkeys(("another tag", "no k", "another k", "a relay in e", "no e"), tags)
        why.update(dict.fromkeys(("not base64 one way", "of another certificate", "two paths", "waiting on a calendar",
                                  "two attestations", "RIPEMD-160", "of another chain", "more after its end",
                                  "more than 4096 bytes"), form))
        why["dated ahead"] = "dated ahead"
        for (case, _), answer in zip(refused.items(), answers):
            self.assertEqual(answer["action"], "reject", case)
            self.assertIn(why[case], answer["msg"], case)
        self.assertEqual(self.verdicts(self.proof(path=long_path[:200]), held=[self.certificate]), ["accept"])

    def test_proofs_of_certificates_the_relay_does_not_have_cost_an_exits_proof_nothing(self):
        # A stranger's proofs, each of a certificate of its own key that
        # nobody has: strfry's certificates are read once for all of them,
        # and an exit's proof of one strfry holds is taken all the same.
        asked = []
        certificates = [self.certificate]

        def held(question, of):
            asked.append((question, of))
            return list(certificates)

        clock = [1000.0]
        with unittest.mock.patch.object(policy, "held", held), \
                unittest.mock.patch.object(policy.time, "monotonic", lambda: clock[0]):
            for n in range(50):
                stranger, made_up = self.secret(n + 3), {"id": "%064x" % (n + 1)}
                self.assertEqual(self.decide(self.proof(certificate=made_up, by=stranger))[0], "reject")
            self.assertEqual(self.decide(self.proof())[0], "accept")
            self.assertEqual(asked, [({"kinds": [30078], "#t": ["fips-exit-tokens"]}, "proofs")])
            # What strfry holds under that `t` that is no certificate is none.
            not_one = x.build_event(self.secret(1), [["d", "something else"], ["t", "fips-exit-tokens"]], self.now)
            certificates.append(not_one)
            clock[0] += policy.CERTIFICATES_AGAIN
            self.assertEqual(self.decide(self.proof(certificate=not_one, by=self.secret(1)))[0], "reject")
            self.assertEqual(self.decide(self.proof())[0], "accept")
            asked.pop()
            # One strfry took since, of another exit: read again, ten minutes
            # on, and not before.
            later = signed.certificate(x, self.secret(1), self.period)
            certificates.append(later)
            self.assertEqual(self.decide(self.proof(certificate=later, by=self.secret(1)))[0], "reject")
            clock[0] += policy.CERTIFICATES_AGAIN
            self.assertEqual(self.decide(self.proof(certificate=later, by=self.secret(1)))[0], "accept")
            self.assertEqual(len(asked), 2)
            # A certificate taken here is known without a read; and one taken
            # a moment before strfry's are read again, which strfry may not
            # have written yet, after it too.
            third = signed.certificate(x, self.secret(2), self.period)
            clock[0] += policy.CERTIFICATES_AGAIN - 30
            self.assertEqual(self.decide(third)[0], "accept")
            self.assertEqual(self.decide(self.proof(certificate=third, by=self.secret(2)))[0], "accept")
            self.assertEqual(len(asked), 2)
            clock[0] += 30
            self.assertEqual(self.decide(self.proof(certificate=made_up, by=stranger))[0], "reject")
            self.assertEqual(len(asked), 3)
            self.assertEqual(self.decide(self.proof(certificate=third, by=self.secret(2)))[0], "accept")
            self.assertEqual(self.decide(self.proof(certificate=third, by=self.secret(1)))[0], "reject")
            self.assertEqual(len(asked), 3)

    def test_an_ots_file_is_read_as_the_vectors_say(self):
        # As payd/proto reads it, and so the clients: what the relay takes
        # is what they count.
        self.assertGreaterEqual(len(STAMP_VECTORS["read"]), 25)
        for case in STAMP_VECTORS["read"]:
            with self.subTest(case["case"]):
                read = policy.stamp_read(base64.b64decode(case["ots"]))
                attested = case["attested"]
                self.assertEqual(read, None if attested is None
                                 else (bytes.fromhex(attested["digest"]), attested["height"]))

    def test_three_proofs_of_one_certificate_at_most(self):
        proofs = [self.proof(path=[(x.OTS_APPEND, bytes([n])), (x.OTS_SHA256, b"")]) for n in range(1, 5)]
        answers = self.answers(*proofs, proofs[0], held=[self.certificate])
        self.assertEqual([a["action"] for a in answers], ["accept"] * 3 + ["reject", "accept"])
        self.assertIn("3 proofs of one certificate at most", answers[3]["msg"])

    def test_strfry_not_saying_refuses_and_says_why(self):
        name = signed.name(x, self.secret(9), self.secret(1), self.EXIT, self.now - 60)
        answers = self.answers(self.report(1), name, strfry="false")
        self.assertEqual([a["action"] for a in answers], ["reject", "reject"])
        self.assertIn("cannot look up its certificates now", answers[0]["msg"])
        self.assertIn("cannot look up the report now", answers[1]["msg"])
        answers = self.answers(self.proof(), strfry="false")
        self.assertIn("this relay cannot look up the certificate now: try again later", answers[0]["msg"])

    def decide(self, event, now=None):
        return policy.decide({"type": "new", "event": event, "sourceType": "IP6"}, now or self.now)

    def test_report_keys_of_one_exit_a_day_and_names_to_one_report_are_bounded(self):
        held = lambda question, of: [self.certificate] if question.get("#t") else []
        with unittest.mock.patch.object(policy, "held", held), unittest.mock.patch.object(policy, "REPORTERS_A_DAY", 2), \
                unittest.mock.patch.object(policy, "NAMES_A_REPORT", 2):
            verdicts = [self.decide(self.report(n))[0] for n in (1, 2, 3)]
            self.assertEqual(verdicts, ["accept", "accept", "reject"])
            self.assertIn("2 report keys' reports of one exit a day at most", self.decide(self.report(3))[1])
            # A report key taken already: its report replaced; the next day,
            # another.
            self.assertEqual(self.decide(signed.report(x, self.secret(1), self.EXIT, self.day + 1))[0], "accept")
            self.assertEqual(self.decide(self.report(3), self.now + 86400)[0], "accept")
            names = [signed.name(x, self.secret(20 + n), self.secret(1), self.EXIT, self.now) for n in range(3)]
            self.assertEqual([self.decide(name)[0] for name in names], ["accept", "accept", "reject"])
            self.assertEqual(self.decide(names[0])[0], "accept")

    def test_an_exits_certificates_are_read_from_strfry_only_now_and_then(self):
        asked = []
        other_secret = bytes(31) + b"\x0b"
        other = signed.certificate(x, other_secret, self.period)
        held = lambda question, of: asked.append((question["authors"], of)) or \
            [e for e in (self.certificate, other) if e["pubkey"] in question["authors"]]
        clock = [1000.0]
        with unittest.mock.patch.object(policy.time, "monotonic", lambda: clock[0]), \
                unittest.mock.patch.object(policy, "held", held):
            self.assertEqual(self.decide(self.report(1))[0], "accept")
            self.assertEqual(self.decide(self.report(2))[0], "accept")
            self.assertEqual(asked, [([self.EXIT], "reports")], "one exit's, once")
            # Another exit's: its own.
            self.assertEqual(self.decide(signed.report(x, self.secret(3), other["pubkey"], self.day))[0], "accept")
            self.assertEqual(len(asked), 2)
            # A key it does not know: asked again, but not twice in KEYS_SOONEST.
            stranger = self.report(4, key=signed.token_key(2))
            clock[0] += policy.KEYS_SOONEST
            self.assertEqual(self.decide(stranger)[0], "reject")
            self.assertEqual(self.decide(stranger)[0], "reject")
            self.assertEqual(len(asked), 3)
            clock[0] += policy.KEYS_AGAIN
            self.assertEqual(self.decide(self.report(5))[0], "accept")
            self.assertEqual(len(asked), 4)

    def test_a_certificate_taken_here_counts_only_until_strfry_has_written_it(self):
        clock = [1000.0]
        with unittest.mock.patch.object(policy.time, "monotonic", lambda: clock[0]), \
                unittest.mock.patch.object(policy, "held", lambda question, of: []):
            self.assertEqual(self.decide(self.certificate)[0], "accept")
            self.assertEqual(self.decide(self.report(1))[0], "accept")
            clock[0] += policy.WRITTEN
            self.assertEqual(self.decide(self.report(2))[0], "reject", "strfry no longer has it")

    def test_strfry_is_asked_so_many_times_a_minute_at_most_for_reports_and_for_names_each(self):
        with unittest.mock.patch.object(policy, "SCANS_A_MINUTE", 2), \
                unittest.mock.patch.object(policy, "STRFRY", [sys.executable, "-c", "print('{}')"]):
            self.assertEqual([policy.held({}, "names") for _ in range(3)], [[{}], [{}], None])
            self.assertEqual(policy.held({}, "reports"), [{}], "names cost reports nothing")


class Prune(unittest.TestCase):
    """The job against a stand-in for strfry: a program that keeps its events
    in a JSON file, scans them by a filter, and deletes by id."""

    STAND_IN = STAND_IN

    def test_lists_no_current_advert_names_go_and_are_noted(self):
        now = int(time.time())
        named, stale, expired, none = ("%064x" % n for n in range(1, 5))
        events = [
            advert(pubkey="a1" * 32, operator=named),
            advert(pubkey="a2" * 32, operator=stale, created_at=now - 2 * 86400, expires_in=3600),
            advert(pubkey="a3" * 32, operator=expired, expires_in=-60),
            advert(pubkey="a4" * 32, operator="not a key"),
        ] + [operator_list(pubkey=key) for key in (named, stale, expired, none)]
        with tempfile.TemporaryDirectory() as dir:
            db, stand_in, pruned = (os.path.join(dir, name) for name in ("db.json", "strfry.py", "pruned"))
            with open(db, "w") as file:
                json.dump(events, file)
            with open(stand_in, "w") as file:
                file.write(self.STAND_IN)
            strfry = f"{sys.executable} -I {stand_in} {db}"
            env = {**os.environ, "STRFRY": strfry, "PRUNED": pruned}
            subprocess.run([sys.executable, "-I", PRUNE], env=env, check=True, capture_output=True, timeout=20)
            left = json.loads(read(db))
            lists = {e["pubkey"] for e in left if e["tags"][0][1] == "fips-exit-operator-list"}
            self.assertEqual(lists, {named})
            self.assertEqual(len([e for e in left if e["tags"][0][1] == "fips-exit"]), 4, "adverts stay")
            # Each noted as "<author> <created_at> <id>", which the policy reads.
            lists = {e["pubkey"]: e for e in events if e["tags"][0][1] == "fips-exit-operator-list"}
            noted = sorted(line.split() for line in read(pruned).splitlines())
            self.assertEqual(noted, sorted([key, str(lists[key]["created_at"]), lists[key]["id"]]
                                           for key in (stale, expired, none)))
            # Nothing more to prune: nothing more noted.
            subprocess.run([sys.executable, "-I", PRUNE], env=env, check=True, capture_output=True, timeout=20)
            self.assertEqual(len(read(pruned).splitlines()), 3)

    def prune(self, events, **env):
        """The job run against a stand-in holding `events`: (what it said,
        how it ended, the events left, the lines it noted)."""
        with tempfile.TemporaryDirectory() as dir:
            db, stand_in, pruned = (os.path.join(dir, name) for name in ("db.json", "strfry.py", "pruned"))
            with open(db, "w") as file:
                json.dump(events, file)
            with open(stand_in, "w") as file:
                file.write(self.STAND_IN)
            env = {**os.environ, "STRFRY": f"{sys.executable} -I {stand_in} {db}", "PRUNED": pruned, **env}
            done = subprocess.run([sys.executable, "-I", PRUNE], env=env, capture_output=True, text=True,
                                  timeout=20)
            noted = read(pruned).splitlines() if os.path.exists(pruned) else []
            return done.stderr, done.returncode, json.loads(read(db)), noted

    def test_certificates_older_than_the_last_four_periods_go_where_their_exit_is_gone_and_their_proofs_too(self):
        current = int(time.time()) // PERIOD
        # EXIT has a current advert; OTHER and OPERATOR have none.
        certificates = {(n, key): certificate(current - n, pubkey=key) for n in (0, 3, 4, 9) for key in (EXIT, OTHER)}
        events = list(certificates.values())
        # The host's own, under the same `t`, is no certificate: it stays.
        events.append(event(OPERATOR, [["d", "something else"], ["t", "fips-exit-tokens"], ["period", "1"]]))
        events.append(advert())
        proof = lambda of, by=None: event(by or of["pubkey"], [["e", of["id"]], ["k", "30078"]], kind=1040,
                                         content="AA==")
        proofs = {"kept": proof(certificates[(9, EXIT)]), "recent": proof(certificates[(0, OTHER)]),
                  "gone": proof(certificates[(4, OTHER)]), "another's": proof(certificates[(0, EXIT)], OTHER),
                  "of nothing": proof({"id": "ab" * 32, "pubkey": EXIT})}
        # The host's own proof of something else stays.
        own = event(OPERATOR, [["e", "cd" * 32], ["k", "1"]], kind=1040, content="AA==")
        said, ended, left, noted = self.prune(events + list(proofs.values()) + [own])
        self.assertEqual(ended, 0, said)
        self.assertEqual(noted, [], "nothing is noted of certificates")
        self.assertIn("pruned 2 certificate(s)", said)
        self.assertIn("pruned 3 proof(s) of a certificate the relay does not have", said)
        periods = sorted((int(e["tags"][2][1]), e["pubkey"]) for e in left
                         if e["tags"][0][1].startswith("fips-exit-tokens:"))
        self.assertEqual(periods, sorted([(current - n, EXIT) for n in (0, 3, 4, 9)]
                                         + [(current - n, OTHER) for n in (0, 3)]))
        self.assertEqual(sorted(e["id"] for e in left if e["kind"] == 1040),
                         sorted([proofs["kept"]["id"], proofs["recent"]["id"], own["id"]]))

    def test_three_certificates_of_one_key_and_period_at_most_those_with_a_proof_first(self):
        current = int(time.time()) // PERIOD
        # Five key sets of one old period, by an exit with a current advert:
        # more than the policy takes, but it counts in memory alone.
        sets = sorted((certificate(current - 9, keys=[der], pubkey=EXIT) for der in KEYS[:5]), key=lambda e: e["id"])
        # Four with a proof: the three of them with the lowest ids stay, and
        # the one without, of the lowest id of all, goes.
        proofs = [event(EXIT, [["e", e["id"]], ["k", "30078"]], kind=1040, content="AA==") for e in sets[1:]]
        # Three of OTHER's and one of EXIT's of the current period: three of
        # a key, not of a period.
        three = [certificate(current, keys=[der], pubkey=OTHER) for der in KEYS[:3]]
        three.append(certificate(current, keys=[KEYS[3]], pubkey=EXIT))
        said, ended, left, _ = self.prune(sets + three + [advert()] + proofs)
        self.assertEqual(ended, 0, said)
        self.assertIn("pruned 2 certificate(s)", said)
        self.assertIn("pruned 1 proof(s)", said)
        ids = {e["id"] for e in left}
        self.assertEqual({e["id"] for e in sets} & ids, {e["id"] for e in sets[1:4]})
        self.assertLessEqual({e["id"] for e in three + proofs[:3]}, ids)
        self.assertNotIn(proofs[3]["id"], ids)

    def test_expired_reports_and_names_to_no_report_go(self):
        now = int(time.time())
        day = now - now % 86400
        exit = x.schnorr_pubkey(bytes(31) + b"\x03").hex()
        secret = lambda n: bytes(30) + bytes([3, n])
        held = signed.report(x, secret(1), exit, day)
        expired = signed.report(x, secret(2), exit, day - 91 * 86400)
        names = [signed.name(x, secret(10 + n), secret(n), exit, now) for n in (1, 2, 3)]
        own = event(OPERATOR, [["d", "something else"], ["t", "fips-exit-report"], ["expiration", "1"]])
        said, ended, left, noted = self.prune([held, expired, own] + names)
        self.assertEqual(ended, 0, said)
        self.assertIn("pruned 1 expired report(s) and 2 name(s) to no report", said)
        self.assertEqual({e["id"] for e in left}, {held["id"], own["id"], names[0]["id"]})
        self.assertEqual(noted, [])

    def test_one_step_failing_leaves_the_other_to_be_done(self):
        events = [certificate(int(time.time()) // PERIOD - 9), operator_list()]
        said, ended, left, noted = self.prune(events, SCAN_FAILS="1")
        self.assertEqual(ended, 1)
        self.assertEqual(len(noted), 1)
        self.assertIn("certificates:", said)
        self.assertIn("pruned 1 operator list(s)", said)
        self.assertEqual([e["tags"][0][1][:16] for e in left], ["fips-exit-tokens"])


if __name__ == "__main__":
    unittest.main()
