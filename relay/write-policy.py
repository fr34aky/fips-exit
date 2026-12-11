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

Besides those, what the host chooses: every event of the keys in the file
`authors` beside this one (hex, one a line), and what strfry itself brings
in (`strfry import`, `stream`, `router` and `sync`). Everything else is
refused, with a reason.

The checks are fips-exit's own (payd/proto: `Advert::read`, `operator`),
as loose as a client's where a client would cut instead of refuse; strfry
has checked each event's id and signature before it gets here.
"""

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


def decide(request, now):
    """("accept" or "reject", the reason) for a new event."""
    event = request["event"]
    if request.get("sourceType") in OWN_SOURCES or event["pubkey"] in read(AUTHORS, authors_of):
        return "accept", ""
    d = marked(event)
    why = advert(event, now) if d == ADVERT else operator_list(event, now) if d == LIST else (
        "this relay on the mesh takes fips-exit's adverts and operators' lists")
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
