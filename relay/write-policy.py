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
  period, no expiration: it is never meant to go away), and of one of the
  last four periods, or the next: older ones are pruned. At most three key
  sets of a period from one key, since the policy started: an exit has one,
  or none and then one, and the `d` of each is its own, so that one key
  could otherwise fill the relay with certificates kept for months.

Besides those, what the host chooses: every event of the keys in the file
`authors` beside this one (hex, one a line), and what strfry itself brings
in (`strfry import`, `stream`, `router` and `sync`). Everything else is
refused, with a reason.

The checks are fips-exit's own (payd/proto: `Advert::read`, `operator`,
`tokens`), as loose as a client's where a client would cut instead of
refuse; strfry has checked each event's id and signature before it gets
here.
"""

import base64
import hashlib
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# Hex keys whose events this relay takes, whatever they are, one a line (`#`
# begins a comment): the host's own, for instance. No file: none.
AUTHORS = os.environ.get("RELAY_AUTHORS", os.path.join(HERE, "authors"))
# What strfry brings in itself, on the host's command, rather than a client.
OWN_SOURCES = {"Import", "Stream", "Sync"}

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
PERIODS_KEPT = 4            # certificates of this many periods, the current one among them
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
    if period <= now // PERIOD - PERIODS_KEPT:
        return "a certificate of a period this relay keeps no more"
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
    return None


def decide(request, now):
    """("accept" or "reject", the reason) for a new event."""
    event = request["event"]
    if request.get("sourceType") in OWN_SOURCES or event["pubkey"] in read(AUTHORS, authors_of):
        return "accept", ""
    d = marked(event)
    if d == ADVERT:
        why = advert(event, now)
    elif d == LIST:
        why = operator_list(event, now)
    elif isinstance(d, str) and d.startswith(TOKENS + ":"):
        why = certificate(event, now)
    else:
        why = "this relay on the mesh takes fips-exit's adverts, operators' lists and exits' certificates"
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
