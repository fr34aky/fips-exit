"""The relay on the mesh's write policy and its pruning job (relay/,
docs/relay-on-the-mesh.md), run as strfry runs them: the policy as a program
that answers a JSON line for each event, the job against a stand-in for the
`strfry` command."""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
RELAY = os.path.join(HERE, "..", "relay")
POLICY = os.path.join(RELAY, "write-policy.py")
PRUNE = os.path.join(RELAY, "prune-operator-lists")

EXIT, OPERATOR, OTHER = "0a" * 32, "0b" * 32, "0c" * 32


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

    def tearDown(self):
        self.dir.cleanup()

    def answers(self, *requests, authors=None):
        """What the policy answers for `requests` (events, or whole requests),
        with the keys `authors` in its file of them."""
        with open(os.path.join(self.dir.name, "authors"), "w") as file:
            file.write("# the host's own\n" + "".join(f"{key}  # one of them\n" for key in authors or []))
        lines = [json.dumps(r if "type" in r else {"type": "new", "event": r, "receivedAt": 0,
                                                   "sourceType": "IP4", "sourceInfo": "192.0.2.1"})
                 for r in requests]
        done = subprocess.run([sys.executable, "-I", POLICY], input="\n".join(lines) + "\n", text=True,
                              capture_output=True, timeout=20, check=True,
                              env={**os.environ, "OPERATOR_LISTS_PRUNED": self.pruned,
                                   "RELAY_AUTHORS": os.path.join(self.dir.name, "authors")})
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


class Prune(unittest.TestCase):
    """The job against a stand-in for strfry: a program that keeps its events
    in a JSON file, scans them by kind and `d`, and deletes by id."""

    STAND_IN = r'''
import json, sys
db = sys.argv[1]
events = json.load(open(db))
if sys.argv[2] == "scan":
    want = json.loads(sys.argv[3])
    for e in events:
        if e["kind"] in want["kinds"] and any(t[0] == "d" and t[1] in want["#d"] for t in e["tags"]):
            print(json.dumps(e))
elif sys.argv[2] == "delete":
    ids = json.loads(sys.argv[3].split("=", 1)[1])["ids"]
    json.dump([e for e in events if e["id"] not in ids], open(db, "w"))
'''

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


if __name__ == "__main__":
    unittest.main()
