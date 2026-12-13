#!/usr/bin/env python3
"""strfry's write policy for a relay on the fips mesh (docs/relay-on-the-mesh.md).

strfry hands every event it is sent to this program, one JSON line each,
and publishes it only if the answer says so. This takes what fips-exit's
exits and clients need, and nothing else from strangers:

- An exit's advert: kind 30078, `d` = `fips-exit`, from any key; its
  content empty, a NIP-40 expiration ahead and within 31 days, not dated
  more than ten minutes ahead, at most 30 tags and 8 KiB of them.
- An operator's list of its exits: kind 30078, `d` =
  `fips-exit-operator-list`, from any key; its content empty, not dated
  more than ten minutes ahead, one `d`, at most one `name` and one `about`
  (which clients cut to 40 and 200 characters), at most 100 exits as `p`
  tags of 64 lowercase hex digits, no other tag, at most 110 tags and
  16 KiB of them; and not older than a list of the same author that
  prune-operator-lists deleted (that list itself is taken again: its exits
  carry it once they are back).
- An exit's certificate of its token keys (docs/reputation.md, *The
  certificate*): kind 30078, `d` = `fips-exit-tokens:<period>:<key set>`,
  from any key; its content empty, not dated more than ten minutes ahead,
  at most 8 tags and 4 KiB of them, exactly as payd/proto's
  `Certificate::read` reads one (five token keys or none, dated by its
  period, no expiration: it is never meant to go away), and of period 693,
  the first exits signed, or later: those older than the last four periods
  are pruned where their exit has no current advert here. At most three
  key sets of a period from one key, since the policy started: an exit has
  one, or none and then one, and the `d` of each is its own, so that one
  key could otherwise fill the relay with certificates kept for months.
- The proof of a certificate's stamp (docs/reputation.md, *Stamps*): kind
  1040 (NIP-03), from the author of a certificate this relay keeps, its
  tags that certificate's id as `e` and `k` = 30078, nothing else, not
  dated more than ten minutes ahead, its content an .ots file in base64
  of at most 4096 bytes, as fips-exit advert keeps one: of that id, one
  path of SHA-256, append and prepend to one Bitcoin attestation, and
  nothing else. Its block is not checked: the relay has no internet, and
  a client checks it. At most three proofs of one certificate, since the
  policy started. Pruned once the relay no longer has its certificate.
- A buyer's report of a problem with an exit (docs/reputation.md, *The
  report*): kind 30078, `d` = `fips-exit-report:<exit>`, from any key (the
  report key of a purchase); its content empty, at most 56 tags and 32 KiB
  of them, exactly as payd/proto's `Report::read` reads one (one to 50
  tokens, an expiration 90 days after its date and still ahead, not dated
  more than ten minutes ahead), and at least one of its tokens a signature
  of that report key and exit by a token key of a certificate of that exit
  this relay keeps. At most 1000 report keys' reports of one exit a day,
  since the policy started: only an exit can make tokens of its own keys
  without paying, and it could otherwise fill the relay with reports of
  itself.
- A name put to a report (*A name to a report*): kind 30078, `d` =
  `fips-exit-named:<report key>`, from any key (the reporter's); its
  content empty, exactly as payd/proto's `Name::read` reads one, not dated
  more than ten minutes ahead, its proof the report key's signature of its
  author and its exit, and that report on this relay. At most three names
  to one report, since the policy started.

Besides those, what the host chooses: every event of the keys in the file
`authors` beside this one (hex, one a line), and what strfry itself brings
in (`strfry import`, `stream`, `router` and `sync`). Everything else is
refused, with a reason.

The checks are fips-exit's own (payd/proto: `Advert::read`, `operator`,
`tokens`, `report`, and fips-exit's stamps), as loose as a client's where a client would cut
instead of refuse; strfry has checked each event's id and signature before
it gets here. What this relay holds, a report's certificates and a name's
report, and a proof's certificate, it asks strfry (`strfry scan`,
RELAY_STRFRY), at most 120 times a minute for reports and as many for
names, and for proofs: an exit's certificates' keys,
again after ten minutes, or sooner, but not within five seconds, where a
report's are not among them; a report, for a name to a report not taken
here since the policy started.
"""

import base64
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# Hex keys whose events this relay takes, whatever they are, one a line (`#`
# begins a comment): the host's own, for instance. No file: none.
AUTHORS = os.environ.get("RELAY_AUTHORS", os.path.join(HERE, "authors"))
# What strfry brings in itself, on the host's command, rather than a client.
OWN_SOURCES = {"Import", "Stream", "Sync"}

# How this asks strfry what it holds: its `scan`, in strfry's own container,
# where strfry runs this.
STRFRY = shlex.split(os.environ.get("RELAY_STRFRY", "/app/strfry"))
SCAN_WAIT = 10              # seconds a scan may take
SCANS_A_MINUTE = 120        # at most, for reports and for names each, in each policy strfry runs

# Written by prune-operator-lists: a line for each list it deleted,
# "<author> <created_at> <id>". Beside this file: `start` mounts the folder
# that holds both into the container.
PRUNED = os.environ.get("OPERATOR_LISTS_PRUNED", os.path.join(HERE, "operator-lists-pruned"))

KIND = 30078
ADVERT = "fips-exit"
LIST = "fips-exit-operator-list"
AHEAD = 600                # a reader's clock may be this far behind, in seconds
LIFETIME = 31 * 86400      # an advert's expiration at most this far ahead
HEX64 = re.compile(r"[0-9a-f]{64}")

# The certificate of an exit's token keys, as payd/proto/src/tokens.rs
# writes it, and fips-exit advert signs it; payd/proto/vectors/tokens.json
# holds this to it.
TOKENS = "fips-exit-tokens"
PERIOD = 2_592_000          # a period of the token keys, in seconds
TOKEN_AHEAD = 7 * 86400     # a certificate is dated this long before its period
PERIODS_KEPT = 4            # certificates of this many periods, the current one among them, for reports
FIRST_PERIOD = 693          # the first period exits signed certificates of (fips-exit 0.15.0)
DENOMINATIONS = (1, 10, 100, 1000, 10000)
# A token key: a SubjectPublicKeyInfo as RFC 9578 writes it (RSASSA-PSS,
# SHA-384), of a modulus of exactly 2048 bits and the exponent 65537, and so
# always these bytes around the modulus.
KEY_HEAD = bytes.fromhex(
    "30820152303d06092a864886f70d01010a3030a00d300b0609608648016503040202a11a301806092a864886f70d010108300b06"
    "09608648016503040202a2030201300382010f003082010a0282010100")
KEY_TAIL = bytes.fromhex("0203010001")
KEY_LEN = len(KEY_HEAD) + 256 + len(KEY_TAIL)
# At most this many key sets of one period from one key. Counted in memory,
# since the policy started, by each policy strfry runs: bounded, not exact.
SETS_A_PERIOD = 3
_sets = {}                  # (author, period): the `d` of each certificate taken
_sets_now = None            # the period in which the old periods' were last let go

# A buyer's report, and the name put to one, as payd/proto/src/report.rs
# writes them; payd/proto/vectors/reports.json holds this to them.
REPORT = "fips-exit-report"
NAMED = "fips-exit-named"
REPORT_LIFETIME = 90 * 86400
REPORT_TOKENS = 50
PROBLEMS = ("unreachable", "not-served", "broken", "advert-wrong")
TOKEN_PREFIX = b"fips-exit-token-v1"
PROOF_PREFIX = b"fips-exit-named-v1"
TOKEN_SIZE = 256
REPORTERS_A_DAY = 1000      # report keys whose reports of one exit are taken in a day
NAMES_A_REPORT = 3
KEYS_AGAIN = 600            # an exit's certificates' keys read from strfry again this often, in seconds,
KEYS_SOONEST = 5            # and sooner where a report's are not among them, but not this soon
WRITTEN = 60                # strfry has written what this took by then, in seconds
REMEMBERED = 100_000        # reports and names remembered at most, then forgotten
EXITS_REMEMBERED = 10_000   # exits whose keys are remembered at most, then forgotten
_keys = {}                  # exit: (when read, {key id: (sat, modulus)}), of the certificates strfry held
_taken = {}                 # exit: (when taken, {key id: (sat, modulus)}), of the certificates taken here
_reporters = {}             # (exit, day): the report keys whose reports of it were taken that day
_reports = {}               # (report key, exit): of the reports taken
_names = {}                 # report key: the authors of the names to its reports taken
_scans = {"reports": [], "names": [], "proofs": []}  # when (time.monotonic) each scan of the last minute was

# The proof of a certificate's stamp, as fips-exit advert keeps one
# (OpenTimestamps's .ots file, one path to one Bitcoin attestation), in an
# event as NIP-03 writes one.
STAMP_KIND = 1040
STAMP_MOST = 4096
OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_BITCOIN = bytes.fromhex("0588960d73d71901")
PROOFS_A_CERTIFICATE = 3
CERTIFICATES_AGAIN = 600    # the certificates strfry holds read again for a proof at most this often, in seconds
_certified = {}             # certificate id: (when taken, its author), of the certificates taken here
_held_certificates = [None, {}]  # [when read, {certificate id: its author}], of the certificates strfry held
_proofs = {}                # certificate id: the ids of the proofs of it taken


def newer(a, b):
    """(created_at, id) a replaces b: later, or the same second and a lower
    id (NIP-01)."""
    return a[0] > b[0] or (a[0] == b[0] and a[1] < b[1])


_read = {}


def read(path, parse):
    """`parse` of the file's lines, read again whenever the file changes;
    `parse` of none while there is no file."""
    try:
        mtime = os.stat(path).st_mtime
    except OSError:
        return parse([])
    if path not in _read or _read[path][0] != mtime:
        with open(path) as file:
            _read[path] = (mtime, parse(file))
    return _read[path][1]


def pruned_of(lines):
    """author -> (created_at, id) of the newest of its lists that was pruned."""
    table = {}
    for line in lines:
        words = line.split()
        try:
            author, gone = words[0], (int(words[1]), words[2])
        except (IndexError, ValueError):
            continue
        if author not in table or newer(gone, table[author]):
            table[author] = gone
    return table


def authors_of(lines):
    return {key for line in lines for key in line.split("#", 1)[0].split() if HEX64.fullmatch(key)}


def marked(event):
    """The event's `d`, if it is of fips-exit's kind and has one."""
    if event.get("kind") != KIND:
        return None
    for tag in event.get("tags") or []:
        if isinstance(tag, list) and tag and tag[0] == "d":
            return tag[1] if len(tag) > 1 else None
    return None


def advert(event, now):
    """Why an exit's advert is refused, or None."""
    tags = event["tags"]
    expiration = next((t for t in tags if isinstance(t, list) and t and t[0] == "expiration"), None)
    try:
        expires = int(expiration[1])
    except (TypeError, IndexError, ValueError):
        return "an exit's advert needs an expiration"
    if event.get("content") != "":
        return "an exit's advert says nothing in its content"
    if not now < expires <= now + LIFETIME:
        return "an exit's advert expires within 31 days, and not in the past"
    if event["created_at"] > now + AHEAD:
        return "dated ahead"
    if len(tags) > 30 or len(json.dumps(tags)) > 8192:
        return "an exit's advert is smaller"
    return None


def operator_list(event, now):
    """Why an operator's list is refused, or None."""
    tags = event["tags"]
    if event.get("content") != "":
        return "an operator's list says nothing in its content"
    if event["created_at"] > now + AHEAD:
        return "dated ahead"
    if len(tags) > 110 or len(json.dumps(tags)) > 16384:
        return "an operator's list is smaller"
    count = {"d": 0, "name": 0, "about": 0, "p": 0}
    for tag in tags:
        if not (isinstance(tag, list) and len(tag) == 2 and all(isinstance(word, str) for word in tag)
                and tag[0] in count):
            return "an operator's list has d, name, about and p tags alone, each with one value"
        count[tag[0]] += 1
        name, value = tag
        if (name == "d" and value != LIST) or (name == "p" and not HEX64.fullmatch(value)):
            return f"an operator's list: its {name} is not as it is to be"
    if count["d"] != 1 or count["name"] > 1 or count["about"] > 1 or count["p"] > 100:
        return "an operator's list: one d, a name and an about at most, 100 exits at most"
    gone = read(PRUNED, pruned_of).get(event["pubkey"])
    if gone is not None and newer(gone, (event["created_at"], event["id"])):
        return "an operator's list older than one pruned here"
    return None


def token_key(der):
    """Is `der` a token key, written as payd/proto writes one?"""
    # A modulus of 2048 bits, and odd, as every RSA modulus is: the rsa
    # crate proto reads keys with refuses an even one.
    return (len(der) == KEY_LEN and der.startswith(KEY_HEAD) and der.endswith(KEY_TAIL)
            and der[len(KEY_HEAD)] & 0x80 and der[-len(KEY_TAIL) - 1] & 1)


def from_base64(text):
    """The bytes `text` is, in base64 written one way, or None."""
    try:
        data = base64.b64decode(text, validate=True)
    except (ValueError, TypeError):
        return None
    return data if base64.b64encode(data).decode() == text else None


def key_set_id(ders):
    """The SHA-256 of the keys' ids (each the SHA-256 of the key), hex;
    "none" for no keys."""
    if not ders:
        return "none"
    return hashlib.sha256(b"".join(hashlib.sha256(der).digest() for der in ders)).hexdigest()


def dated(period):
    """A certificate's date, as proto's `made`: in u64, which saturates."""
    return max(min(period * PERIOD, 2**64 - 1) - TOKEN_AHEAD, 0)


def certificate_read(tags, created_at):
    """(period, keys) of a certificate's tags, dated `created_at`, as
    payd/proto's Certificate::read reads them; None where it would not read
    them: a tag it does not take, a key out of its place or not a key, one
    twice, neither five nor none, the `d` not of its period and keys, or a
    date not its period's."""
    d = period = None
    t = False
    ders = []
    for tag in tags:
        if not (isinstance(tag, list) and all(isinstance(word, str) for word in tag)):
            return None
        if len(tag) == 2 and tag[0] == "d" and d is None:
            d = tag[1]
        elif tag == ["t", TOKENS] and not t:
            t = True
        elif len(tag) == 2 and tag[0] == "period" and period is None:
            if not (re.fullmatch(r"0|[1-9][0-9]{0,19}", tag[1]) and int(tag[1]) < 2**64):
                return None
            period = int(tag[1])
        elif len(tag) == 3 and tag[0] == "key" and len(ders) < len(DENOMINATIONS):
            der = from_base64(tag[2])
            if tag[1] != str(DENOMINATIONS[len(ders)]) or der is None:
                return None
            ders.append(der)
        else:
            return None
    if period is None or not t or created_at != dated(period):
        return None
    if len(ders) not in (0, len(DENOMINATIONS)) or len(set(ders)) != len(ders) or not all(map(token_key, ders)):
        return None
    return (period, ders) if d == f"{TOKENS}:{period}:{key_set_id(ders)}" else None


def certificate(event, now):
    """Why an exit's certificate of its token keys is refused, or None."""
    tags = event["tags"]
    if event.get("content") != "":
        return "a certificate says nothing in its content"
    if event["created_at"] > now + AHEAD:
        return "dated ahead"
    if len(tags) > 8 or len(json.dumps(tags)) > 4096:
        return "a certificate is smaller"
    read = certificate_read(tags, event["created_at"])
    if read is None:
        return "a certificate as payd/proto writes one: five token keys or none, dated by its period, nothing else"
    period = read[0]
    if period < FIRST_PERIOD:
        return f"a certificate of period {FIRST_PERIOD}, the first exits signed, or later"
    global _sets_now
    if _sets_now != now // PERIOD:
        for old in [key for key in _sets if key[1] <= now // PERIOD - PERIODS_KEPT]:
            del _sets[old]
        _sets_now = now // PERIOD
    taken = _sets.setdefault((event["pubkey"], period), set())
    d = marked(event)
    if d not in taken and len(taken) >= SETS_A_PERIOD:
        return f"from one key, {SETS_A_PERIOD} certificates of a period at most"
    taken.add(d)
    # Its keys, for the reports that come with it before strfry has written
    # it, which a scan would not find yet.
    at = time.monotonic()
    for exit in [exit for exit, (when, _) in _taken.items() if when <= at - WRITTEN]:
        del _taken[exit]
    keys = {**_taken[event["pubkey"]][1]} if event["pubkey"] in _taken else {}
    _taken[event["pubkey"]] = (at, {**keys, **certificate_keys(read[1])})
    # And its author, for the proofs of its stamp that follow it, until
    # strfry's certificates are read again after it has written it.
    if len(_certified) >= REMEMBERED:
        _certified.clear()
    _certified[event["id"]] = (at, event["pubkey"])
    return None


def held(question, of):
    """The events strfry holds of `question` (a filter), as its `scan` says;
    None where it does not say, or this has asked SCANS_A_MINUTE times in
    the last minute `of` reports, of names, or of proofs: a stranger's
    names, however many, cost no report its check."""
    now = time.monotonic()
    scans = _scans[of]
    scans[:] = [at for at in scans if at > now - 60]
    if len(scans) >= SCANS_A_MINUTE:
        return None
    scans.append(now)
    try:
        done = subprocess.run(STRFRY + ["scan", json.dumps(question, separators=(",", ":"))], capture_output=True,
                              text=True, timeout=SCAN_WAIT, check=True, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as error:
        print(f"write policy: strfry scan: {error}", file=sys.stderr, flush=True)
        return None
    events = []
    for line in done.stdout.splitlines():
        try:
            event = json.loads(line) if line.startswith("{") else None
        except ValueError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def certificate_keys(ders):
    """The token keys of a certificate, {key id: (sat, modulus)}."""
    return {hashlib.sha256(der).hexdigest(): (sat, int.from_bytes(der[len(KEY_HEAD):-len(KEY_TAIL)], "big"))
            for sat, der in zip(DENOMINATIONS, ders)}


def read_keys(exit, now):
    """The keys of the certificates of `exit` strfry holds, of the periods
    kept, {key id: (sat, modulus)}; None where strfry does not say."""
    events = held({"kinds": [KIND], "authors": [exit], "#t": [TOKENS]}, "reports")
    if events is None:
        return None
    keys = {}
    for event in events:
        try:
            read = certificate_read(event["tags"], event["created_at"])
            if (read is None or event["pubkey"] != exit or event["kind"] != KIND or event.get("content") != ""
                    or read[0] <= now // PERIOD - PERIODS_KEPT):
                continue
        except (KeyError, TypeError):
            continue
        keys.update(certificate_keys(read[1]))
    return keys


def exit_keys(exit, wanted, now):
    """The token keys of the certificates of `exit` this relay keeps, {key
    id: (sat, modulus)}: those read from strfry, again where they are old,
    or lack every key of `wanted` and were not read just now, and those of
    the certificates taken here a moment ago. None where they were never
    read and strfry does not say."""
    at = time.monotonic()
    taken = _taken[exit][1] if exit in _taken and _taken[exit][0] > at - WRITTEN else {}
    when, keys = _keys.get(exit, (None, {}))
    if (when is None or at - when >= KEYS_AGAIN
            or (not wanted & (set(keys) | set(taken)) and at - when >= KEYS_SOONEST)):
        read = read_keys(exit, now)
        if read is not None:
            if exit not in _keys and len(_keys) >= EXITS_REMEMBERED:
                _keys.clear()
            _keys[exit] = (at, read)
            when, keys = at, read
        elif when is None and not wanted & set(taken):
            return None
    return {**keys, **taken}


def report_read(tags, created_at, now):
    """The report in an event's tags, dated `created_at`, as payd/proto's
    Report::read reads it at `now`: {"exit", "problem", "tokens"}, each
    token (key id, nonce, signature); None for anything else: a tag it does
    not take or one twice, a word it does not know, a token not written as
    one or shown twice, none or more than REPORT_TOKENS, an expiration not
    its date's or past, a `d` not its exit's, or dated ahead."""
    if created_at > now + AHEAD:
        return None
    d = exit = problem = expires = None
    t = False
    tokens = []
    for tag in tags:
        if not (isinstance(tag, list) and all(isinstance(word, str) for word in tag)):
            return None
        name = tag[0] if tag else None
        if len(tag) == 2 and name == "d" and d is None:
            d = tag[1]
        elif len(tag) == 2 and name == "p" and exit is None:
            if not HEX64.fullmatch(tag[1]):
                return None
            exit = tag[1]
        elif tag == ["t", REPORT] and not t:
            t = True
        elif len(tag) == 2 and name == "problem" and problem is None:
            if tag[1] not in PROBLEMS:
                return None
            problem = tag[1]
        elif len(tag) == 4 and name == "token" and len(tokens) < REPORT_TOKENS:
            signature = from_base64(tag[3])
            if not (HEX64.fullmatch(tag[1]) and HEX64.fullmatch(tag[2]) and signature is not None
                    and len(signature) == TOKEN_SIZE):
                return None
            tokens.append((tag[1], tag[2], signature))
        elif len(tag) == 2 and name == "expiration" and expires is None:
            if not (re.fullmatch(r"0|[1-9][0-9]{0,19}", tag[1]) and int(tag[1]) < 2**64):
                return None
            expires = int(tag[1])
        else:
            return None
    if exit is None or problem is None or not t or expires is None:
        return None
    if expires != created_at + REPORT_LIFETIME or expires <= now or d != f"{REPORT}:{exit}":
        return None
    if not tokens or len({(key, nonce) for key, nonce, _ in tokens}) != len(tokens):
        return None
    return {"exit": exit, "problem": problem, "tokens": tokens}


def _mgf1(seed, length):
    out = b""
    for counter in range((length + 47) // 48):
        out += hashlib.sha384(seed + counter.to_bytes(4, "big")).digest()
    return out[:length]


def token_checks(n, signature, message):
    """Is `signature` a token of `message`: the key's RSASSA-PSS signature
    of it (RFC 8017; SHA-384, MGF1 with SHA-384, a salt of 48 bytes), as
    RFC 9474's RSABSSA-SHA384-PSS-Deterministic makes one, by the token key
    whose modulus is `n` (2048 bits) and exponent 65537?"""
    if len(signature) != TOKEN_SIZE:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, 65537, n).to_bytes(TOKEN_SIZE, "big")
    # emBits is 2047: the encoded message's first bit is not used.
    masked, h = em[:TOKEN_SIZE - 49], em[TOKEN_SIZE - 49:-1]
    if em[-1] != 0xBC or masked[0] & 0x80:
        return False
    db = bytes(a ^ b for a, b in zip(masked, _mgf1(h, len(masked))))
    db = bytes([db[0] & 0x7F]) + db[1:]
    padding = TOKEN_SIZE - 48 - 48 - 2
    if db[:padding] != bytes(padding) or db[padding] != 1:
        return False
    salt = db[padding + 1:]
    return hashlib.sha384(bytes(8) + hashlib.sha384(message).digest() + salt).digest() == h


def token_message(exit, report, nonce):
    """What a token signs (payd/proto's tokens::message): for the exit, the
    report key and one nonce, each 64 hex digits."""
    return TOKEN_PREFIX + bytes.fromhex(exit) + bytes.fromhex(report) + bytes.fromhex(nonce)


def forgotten(table):
    """Let a table of what was taken go, all of it, once it holds REMEMBERED."""
    if len(table) >= REMEMBERED:
        table.clear()


def report(event, now):
    """Why a buyer's report is refused, or None."""
    tags = event["tags"]
    if event.get("content") != "":
        return "a report says nothing in its content"
    if len(tags) > 56 or len(json.dumps(tags)) > 32768:
        return "a report is smaller"
    read = report_read(tags, event["created_at"], now)
    if read is None:
        return "a report as payd/proto writes one: one to 50 tokens, an expiration 90 days after its date, nothing else"
    exit, author, day = read["exit"], event["pubkey"], now // 86400
    for old in [key for key in _reporters if key[1] < day]:
        del _reporters[old]
    reporters = _reporters.get((exit, day), set())
    if author not in reporters and len(reporters) >= REPORTERS_A_DAY:
        return f"{REPORTERS_A_DAY} report keys' reports of one exit a day at most"
    keys = exit_keys(exit, {key for key, _, _ in read["tokens"]}, now)
    if keys is None:
        return "this relay cannot look up its certificates now: try again later"
    if not any(key in keys and token_checks(keys[key][1], signature, token_message(exit, author, nonce))
               for key, nonce, signature in read["tokens"]):
        return "a report none of whose tokens checks against a certificate of its exit that this relay keeps"
    _reporters.setdefault((exit, day), set()).add(author)
    forgotten(_reports)
    _reports[(author, exit)] = True
    return None


def name_read(tags):
    """The name in an event's tags, as payd/proto's Name::read reads it:
    {"report", "exit", "proof"}, or None. Its proof is checked apart."""
    d = exit = a = proof = None
    t = False
    for tag in tags:
        if not (isinstance(tag, list) and all(isinstance(word, str) for word in tag)):
            return None
        name = tag[0] if tag else None
        if len(tag) == 2 and name == "d" and d is None:
            d = tag[1]
        elif len(tag) == 2 and name == "p" and exit is None:
            if not HEX64.fullmatch(tag[1]):
                return None
            exit = tag[1]
        elif tag == ["t", NAMED] and not t:
            t = True
        elif len(tag) == 2 and name == "a" and a is None:
            a = tag[1]
        elif len(tag) == 2 and name == "proof" and proof is None:
            if not re.fullmatch(r"[0-9a-f]{128}", tag[1]):
                return None
            proof = tag[1]
        else:
            return None
    if d is None or exit is None or not t or a is None or proof is None or not d.startswith(NAMED + ":"):
        return None
    report = d[len(NAMED) + 1:]
    if not HEX64.fullmatch(report) or a != f"{KIND}:{report}:{REPORT}:{exit}":
        return None
    return {"report": report, "exit": exit, "proof": proof}


# BIP-340 signatures over secp256k1, as fips-exit checks them (its
# schnorr_verify), for a name's proof: strfry checks the events' own.
SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
          0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _double(point):
    if point is None or point[1] == 0:
        return None
    x, y, z = point
    yy = y * y % SECP_P
    s = 4 * x * yy % SECP_P
    m = 3 * x * x % SECP_P
    x3 = (m * m - 2 * s) % SECP_P
    return x3, (m * (s - x3) - 8 * yy * yy) % SECP_P, 2 * y * z % SECP_P


def _add(a, b):
    """a + b, in Jacobian coordinates (X, Y, Z: x = X/Z², y = Y/Z³), or None."""
    if a is None:
        return b
    if b is None:
        return a
    (x1, y1, z1), (x2, y2, z2) = a, b
    z1z1, z2z2 = z1 * z1 % SECP_P, z2 * z2 % SECP_P
    u1, u2 = x1 * z2z2 % SECP_P, x2 * z1z1 % SECP_P
    s1, s2 = y1 * z2 * z2z2 % SECP_P, y2 * z1 * z1z1 % SECP_P
    if u1 == u2:
        return _double(a) if s1 == s2 else None
    h, r = (u2 - u1) % SECP_P, (s2 - s1) % SECP_P
    hh = h * h % SECP_P
    hhh, v = h * hh % SECP_P, u1 * hh % SECP_P
    x3 = (r * r - hhh - 2 * v) % SECP_P
    return x3, (r * (v - x3) - s1 * hhh) % SECP_P, h * z1 * z2 % SECP_P


def schnorr_verify(message, pub, sig):
    """Is `sig` (64 bytes) `pub`'s (32, x only) BIP-340 signature of the
    32-byte `message`?"""
    if len(message) != 32 or len(pub) != 32 or len(sig) != 64:
        return False
    x = int.from_bytes(pub, "big")
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if x >= SECP_P or r >= SECP_P or s >= SECP_N:
        return False
    c = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(c, (SECP_P + 1) // 4, SECP_P)
    if y * y % SECP_P != c:
        return False
    point = (x, y if y % 2 == 0 else SECP_P - y, 1)
    tag = hashlib.sha256(b"BIP0340/challenge").digest()
    e = int.from_bytes(hashlib.sha256(tag + tag + sig[:32] + pub + message).digest(), "big") % SECP_N
    g, k, j = (SECP_G[0], SECP_G[1], 1), s, SECP_N - e
    both, out = _add(g, point), None
    for at in range(max(k.bit_length(), j.bit_length()) - 1, -1, -1):
        out = _double(out)
        bits = (k >> at & 1, j >> at & 1)
        if bits != (0, 0):
            out = _add(out, both if bits == (1, 1) else g if bits[0] else point)
    if out is None:
        return False
    inverse = pow(out[2], -1, SECP_P)
    square = inverse * inverse % SECP_P
    return out[0] * square % SECP_P == r and out[1] * square * inverse % SECP_P % 2 == 0


def name_proof_checks(name, author):
    """Does the name's proof hold: the report key's BIP-340 signature of
    the SHA-256 of PROOF_PREFIX, the name's author and the exit?"""
    digest = hashlib.sha256(PROOF_PREFIX + bytes.fromhex(author) + bytes.fromhex(name["exit"])).digest()
    return schnorr_verify(digest, bytes.fromhex(name["report"]), bytes.fromhex(name["proof"]))


def report_held(report, exit, now):
    """Does this relay have a report of `exit` by the report key `report`,
    not expired: one taken here, or one strfry holds? None where strfry
    does not say."""
    if (report, exit) in _reports:
        return True
    events = held({"kinds": [KIND], "authors": [report], "#d": [f"{REPORT}:{exit}"]}, "names")
    if events is None:
        return None
    for event in events:
        try:
            if (event["pubkey"] == report and event["kind"] == KIND
                    and report_read(event["tags"], event["created_at"], now) is not None):
                return True
        except (KeyError, TypeError):
            continue
    return False


def name(event, now):
    """Why a name put to a report is refused, or None."""
    tags = event["tags"]
    if event.get("content") != "":
        return "a name says nothing in its content"
    if event["created_at"] > now + AHEAD:
        return "dated ahead"
    read = name_read(tags) if len(tags) <= 6 else None
    if read is None:
        return "a name as payd/proto writes one: d, p, t, a and proof, nothing else"
    authors = _names.get(read["report"], set())
    if event["pubkey"] not in authors and len(authors) >= NAMES_A_REPORT:
        return f"{NAMES_A_REPORT} names to one report at most"
    if not name_proof_checks(read, event["pubkey"]):
        return "a name whose proof is not its report key's signature of its author and exit"
    has = report_held(read["report"], read["exit"], now)
    if has is None:
        return "this relay cannot look up the report now: try again later"
    if not has:
        return "a name to a report this relay does not have"
    if read["report"] not in _names:
        forgotten(_names)
    _names.setdefault(read["report"], set()).add(event["pubkey"])
    return None


def _varuint(data, at):
    """(the number OpenTimestamps writes at `at` in `data`, where it ends);
    ValueError where there is none, or one of more than nine bytes."""
    value = 0
    for shift in range(0, 63, 7):
        if at >= len(data):
            raise ValueError("cut short")
        value |= (data[at] & 0x7F) << shift
        at += 1
        if not data[at - 1] & 0x80:
            return value, at
    raise ValueError("a number of more than 9 bytes")


def stamp_read(data):
    """(the digest, the block's height) of an .ots file as fips-exit advert
    keeps one: of a SHA-256 digest, one path of SHA-256, append and prepend
    to one Bitcoin attestation, nothing after it; None for anything else."""
    head = OTS_MAGIC + b"\x01\x08"
    if not data.startswith(head) or len(data) < len(head) + 32:
        return None
    at = len(head) + 32
    digest = msg = data[len(head):at]
    try:
        while at < len(data):
            tag = data[at]
            at += 1
            if tag == 0x00:
                if data[at:at + 8] != OTS_BITCOIN:
                    return None
                n, at = _varuint(data, at + 8)
                payload = data[at:at + n]
                height, used = _varuint(payload, 0)
                if len(payload) != n or used != n or height > 2**32 - 1 or at + n != len(data):
                    return None
                return digest, height
            if tag == 0x08:
                msg = hashlib.sha256(msg).digest()
            elif tag in (0xF0, 0xF1):
                n, at = _varuint(data, at)
                arg = data[at:at + n]
                if not 1 <= n <= 4096 or len(arg) != n:
                    return None
                at += n
                msg = msg + arg if tag == 0xF0 else arg + msg
            else:
                return None
            if len(msg) > 4096:
                return None
    except ValueError:
        return None
    return None


def certified_by(certificate, author):
    """Does this relay keep the certificate `certificate` (an id) by
    `author`: one taken here, or one strfry held when its certificates were
    last read? They are read again where it is neither, but not within
    CERTIFICATES_AGAIN of the last time: proofs of certificates the relay
    does not have, however many, cost no exit's proof its check. None where
    they were not read then and strfry does not say."""
    taken = _certified.get(certificate)
    if taken is not None:
        return taken[1] == author
    at = time.monotonic()
    when, ids = _held_certificates
    if certificate in ids or (when is not None and at - when < CERTIFICATES_AGAIN):
        return ids.get(certificate) == author
    events = held({"kinds": [KIND], "#t": [TOKENS]}, "proofs")
    if events is None:
        return None
    ids = {}
    for event in events:
        try:
            if (event["kind"] == KIND and event.get("content") == ""
                    and certificate_read(event["tags"], event["created_at"])):
                ids[event["id"]] = event["pubkey"]
        except (KeyError, TypeError):
            continue
    _held_certificates[:] = [at, ids]
    # Those taken here that strfry had written by then are among them.
    for id_ in [id_ for id_, (when, _) in _certified.items() if when <= at - WRITTEN]:
        del _certified[id_]
    return ids.get(certificate) == author


def proof(event, now):
    """Why the proof of a certificate's stamp is refused, or None."""
    tags = event["tags"]
    if event["created_at"] > now + AHEAD:
        return "dated ahead"
    certificate = next((tag[1] for tag in tags if isinstance(tag, list) and len(tag) == 2 and tag[0] == "e"), None)
    if (len(tags) != 2 or ["k", str(KIND)] not in tags or not isinstance(certificate, str)
            or not HEX64.fullmatch(certificate)):
        return "the proof of a certificate's stamp: its id as e, and k = 30078, nothing else"
    data = from_base64(event.get("content")) if isinstance(event.get("content"), str) else None
    read = stamp_read(data) if data is not None and len(data) <= STAMP_MOST else None
    if read is None or read[0].hex() != certificate:
        return (f"a proof as fips-exit advert keeps one: an .ots file of the certificate's id, of at most "
                f"{STAMP_MOST} bytes, one path to one Bitcoin attestation")
    proofs = _proofs.get(certificate, set())
    if event["id"] not in proofs and len(proofs) >= PROOFS_A_CERTIFICATE:
        return f"{PROOFS_A_CERTIFICATE} proofs of one certificate at most"
    has = certified_by(certificate, event["pubkey"])
    if has is None:
        return "this relay cannot look up the certificate now: try again later"
    if not has:
        return "a proof of a certificate of its author this relay does not have"
    if certificate not in _proofs:
        forgotten(_proofs)
    _proofs.setdefault(certificate, set()).add(event["id"])
    return None


def decide(request, now):
    """("accept" or "reject", the reason) for a new event."""
    event = request["event"]
    if request.get("sourceType") in OWN_SOURCES or event["pubkey"] in read(AUTHORS, authors_of):
        return "accept", ""
    d = marked(event)
    if event.get("kind") == STAMP_KIND:
        why = proof(event, now)
    elif d == ADVERT:
        why = advert(event, now)
    elif d == LIST:
        why = operator_list(event, now)
    elif isinstance(d, str) and d.startswith(TOKENS + ":"):
        why = certificate(event, now)
    elif isinstance(d, str) and d.startswith(REPORT + ":"):
        why = report(event, now)
    elif isinstance(d, str) and d.startswith(NAMED + ":"):
        why = name(event, now)
    else:
        why = ("this relay on the mesh takes fips-exit's adverts, operators' lists, exits' certificates and the "
               "proofs of their stamps, and buyers' reports and the names put to them")
    return ("reject", f"blocked: {why}") if why else ("accept", "")


def main():
    for line in sys.stdin:
        try:
            request = json.loads(line)
        except ValueError:
            print("write policy: a line that is not JSON", file=sys.stderr, flush=True)
            continue
        if request.get("type") != "new":
            continue  # "lookback" and whatever else: nothing to answer
        event = request.get("event") or {}
        try:
            action, msg = decide(request, int(time.time()))
        except (KeyError, IndexError, TypeError, ValueError, AttributeError):
            action, msg = "reject", "blocked: an event not as it is to be"
        answer = {"id": event.get("id"), "action": action}
        if msg:
            answer["msg"] = msg
        print(json.dumps(answer, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
