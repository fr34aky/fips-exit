# Reputation of exits: design

**Status: phase 1 built (2026-12-11); the rest proposed.** Decided with
the user that day: what a client measures, states rather than a score, no
weighting by payment, and no probing. Phase 1, *worked for you* from the
client's own history, is built in fips-exit and released in 0.10.0: the
daemon keeps the history, `fips-exit-pay find` shows it. Where it differs from what
was proposed, this says what was built. What is marked *to be tried* is
what the design rests on and nobody has run yet.

## What this is for

An exit's advert proves one thing: that its author is the exit ([Being
found](being-found.md)). Whether it works, and whether it gives what was
paid for, a user learns by using it, and forgets. This design keeps what
a client learns of each exit it used, and shows it where exits are found:
`fips-exit-pay find`, and fips2go's list.

It is tied to the exit's fips key and to nothing else. No person's Nostr
identity is in it: not the operator's (the [Web of Trust](web-of-trust.md)
was withdrawn for that), and not the user's. The exit a client uses sees
that client's fips npub, as any fips node does whose packets it answers;
nothing published for reputation carries it.

The goal beyond phase 1 is that a new user, who has used no exit yet, can
choose one that others found reliable, before buying there. What can be
published for that without a person's identity, and without the exit
faking it, is in *Later* below; phase 1 publishes nothing.

What it cannot show is whether an exit logs or changes what it carries.

## Decisions

- **The client's own history first.** What a client measured of an exit
  it used is kept on the client and shown there. It is the user's own
  experience, so nothing in it needs to be believed, and it tells nobody
  anything.
- **States, not a score.** An exit is shown as *worked for you*, as
  *avoid*, or with nothing; the details are a line under it (`find`) or a
  balloon behind the state (fips2go). One number would hide what went
  wrong, and invite gaming.
- **No probing.** A client learns from what it uses. Buying from an exit
  that is down fails and costs nothing; probing in advance would cost
  traffic, and tell exits who is looking.
- **No weighting by payment** (for the reports of *Later*): one purchase,
  one token, one report, whatever it cost.
- **What is published can only warn** (*Later*). The exit would sign the
  tokens that make a report count, so it could make any number for
  itself, and with them any number of good reports. It will not report
  itself, and a competitor has to buy from it for each report.

## What is already there

- **The daemon's counts.** `fips-exit-client` writes its status file
  (`/run/fips-exit-client/status`) every few seconds: the exit, by address
  and npub where it is named by one; packets and bytes each way; when a
  packet last came from the exit and last went to it; DNS questions
  relayed to the exit's resolver and answers. They are counts of one run,
  gone when it stops; and of the run, not of the exit: `fips-exit-client
  use` changes the exit (SIGHUP) and keeps the counts and times, so the
  status file shows the old exit's bytes under the new one's name. Phase 1
  splits them where the exit changes.
- **The DNS relay**, with `DNS=exit`, sends programs' questions to the
  exit's resolver straight over the mesh, not through the tunnel, and
  notes when each was sent (`client/src/relay.rs`), so the time to its
  answer can be had for nothing. With another `DNS`, there is no relay.
- **`fips-exit-pay`'s keeping** (`payd/client/src/kept.rs`), per exit: the
  orders it made and the keys of the packages it bought, in the user's
  state directory. `fips-exit-pay package <exit>` asks the exit what is
  left of a package, until when, and who is in it.
- **Choosing an exit is root's** (`fips-exit-client use`), and never by
  what `fips-exit-pay` keeps for a user (`client/src/choose.rs`). The
  history below keeps to that: the daemon writes it, `find` only reads it.

## What a client measures (phase 1)

`fips-exit-client`'s daemon keeps a history of sessions, by the exit's
fips address. A session is the daemon carrying traffic to one exit: from
its start, or from the exit being changed, to its stop, or the next
change. It ends too, the exit unchanged, when the exit has not answered
for ten minutes while this node sent to it (a drop that long), and when
nothing came back from it by the end of the day (UTC) this node first sent
to it, ten minutes after that at least; the next session begins there, and
the status's counts go on. A router's daemon that runs for months then
has sessions that did not reach an exit which still advertises and no
longer carries (its own uplink down, the mesh's way from this node to it
broken), as *avoid* needs. An exit that stops altogether leaves `find`'s
list by itself within three hours: its advert is valid for three
([Being found](being-found.md)). What the relay sends to the exit is traffic of the session, as
what goes through the tunnel is: with `DNS=exit`, a dead exit fails the
names first, and programs then send almost nothing into the tunnel. A
session in which this node sent nothing either way is not kept.

| What | How |
| --- | --- |
| Reached | A packet came back from the exit, or an answer from its resolver, at any time in the session; how long that took is the connect time. A session that sent and got nothing back is *not reached*. (Proposed: within 30 s. Built without the limit: an exit that answers late answered, and its connect time says how late.) |
| Connect time | From the first packet or question to the exit to the first back. |
| Latency | The lowest tenth of the times the exit's resolver took to answer through the relay, in ms: mostly its cache, so mostly the way there and back. Only with `DNS=exit`, the relay's; none when nothing was asked. |
| Speed | The most bytes that came from the exit in about 10 s (the daemon looks every 3 s, over 9 to 12 s), in Mbit/s: what it gave when much was asked of it. None when none of those held more than 1 MB. |
| Drops | Times when packets went to the exit for 20 s and none came back, after some had, and in that time a question to its resolver went unanswered or 20 packets did: one connection to a host that is down sends a few, and is not the exit's. Not across a sleep of the machine's (its wall clock jumped), after which the mesh comes back. What this node's own network lost counts too: the daemon cannot tell it apart. |
| Length | How long the session carried traffic, and the bytes each way. |

- The fips address follows from the npub, so `find` matches an exit it
  found to its history either way, and an exit named in the config by its
  address alone has one too.
- A packet or a question counts as sent to the exit when the daemon tried
  to send it: a session whose sends all failed, the exit gone from the
  mesh, did not reach it.
- **Where:** `/var/lib/fips-exit-client/history`, written by the daemon
  when a session ends (a change of exit, SIGTERM), and every hour of a long
  one, whole and renamed into place. One session a line of `key=value`
  words, so that the daemon, whose one dependency is libc, writes it
  without a JSON library; a word a reader does not know is passed over
  (`payd/proto/src/history.rs`, held to `payd/proto/vectors/history.json`).
  It is as readable as the status file, which names the exit of the moment
  already: anyone on the machine learns which exits it used. On OpenWrt
  `/var` is in memory and gone at a reboot, so the file is
  `/etc/fips-exit/client-history`, which an upgrade keeps (as `keep.d`
  keeps `/etc/fips-exit/`); that is flash, so it is written seldom, at the
  end of a session and every six hours of a long one, and what a power cut
  takes is at most those hours. `HISTORY=` in the client's config, empty to
  keep none; `HISTORY_EVERY=` the seconds between writes of a long one.
- **How much:** the newest 50 sessions of each exit, for 200 exits, the
  exits used longest ago dropped first; nothing older than a year.
- **Known since:** `find` notes, in `fips-exit-pay`'s state directory
  (`seen`), when it first listed each exit and when last; of 1000 exits at
  most, those listed longest ago dropped first, so that an exit known long
  and still listed keeps its date. It says how long the exit has been
  around for this client, which for a new user is nothing yet, and is not
  shown on the day it was first listed.
- **Served as paid** (phase 1b): whether the exit stopped carrying this
  node while the package it bought still had bytes and time, by the exit's
  own account: the exit answering its payment service (`fips-exit-pay
  package`: bytes left, its date not past, this node still a member), and
  for a minute carrying nothing through the tunnel, is *not served as
  paid*. Which program notices is phase 1b's to settle: the daemon sees
  the tunnel stop answering, and only `fips-exit-pay` holds the package's
  key to ask.
  A package sold by time is a great many bytes with a date, so it is over
  at its date with most of them left, and is not counted then; and one
  shared by several nodes is over when the others used it, which the
  exit's account says and this node's count cannot. Whether the exit
  billed more than it carried is not asked: this node counts fewer bytes
  than the exit bills, by what the mesh lost and what the daemon refused
  (`from_exit_blocked_*`, `from_exit_not_to_us`, `from_exit_malformed`,
  `tun_write_failed`), and the first of these it cannot know. *To be
  tried:* how far the two counts part in use, before that is asked.

## The states

Decided on the last 90 days of the client's own history:

- ***Avoid***: the newest three sessions did not reach the exit, and they
  were on two days at least; or, from phase 1b, it did not serve as paid.
- ***Worked for you***: some session reached it, and it is not *avoid*.
- **Nothing**: neither, as with no session in 90 days, or one or two
  that did not reach it. Most exits, for most users, at first.

`find` lists *worked for you* first, then exits with nothing, then
*avoid*; within each, as now.

## What it shows

`fips-exit-pay find`, under each exit it lists, as a line of its own:

```text
An exit, said to be in DE: paid, 1.5 sat a GB
  npub1…
  worked for you: 12 sessions, last 3 days ago; reached 11 of 12, 42 ms, 18 Mbit/s, no drops
  known since 2026-10-02
```

```text
  avoid: the last 3 sessions did not reach it (last 2026-12-09); reached 4 of 7
  used: 2 sessions, last within a day; none reached it
```

*Used* is an exit with sessions and neither state. Below the list, when
any line was shown, a line says these are this node's own sessions.

With `--json`, each exit has `history` (`state`, `sessions`, `reached`,
`last`, `connect_ms`, `latency_ms`, `mbit_s`, `drops`, `hours`,
`bytes_to`, `bytes_from`, and from phase 1b `served_as_paid`) and
`known_since`. The line and fips2go's balloon show what is there of the
same: one set of facts.
`--history <file>` reads another daemon's file; none there, no lines.

fips2go, in its list of exits, a chip after each exit with a state, and
nothing after one without:

```text
An exit · DE · 1.5 sat/MB      [✓ Worked for you]
Third exit · FR · 1 sat/MB     [✕ Avoid]
Fourth exit · SE · 1 sat/MB
```

Tapping the chip opens a balloon (`InfoTips.kt`, as Settings' (i) do)
with the details, a short line each:

```text
12 sessions, last 3 days ago
Reached 11 of 12 · 42 ms · 18 Mbit/s
No drops · served as paid
Known since 2 Oct
```

fips2go keeps its history in the app's own storage, of its own tunnel, by
the same rules.

## Later: what others can see

Phase 1 publishes nothing, so a new user sees nothing of other users'
experience. Two things can be published without anyone's identity, and
are to be designed in full when phase 1 has been used:

**Problem reports from buyers.** With each purchase the payment service
gives a token, blind-signed with an RSA key of the exit's (RFC 9474, as
Privacy Pass's publicly verifiable tokens): the client can later show that
whoever holds it bought from this exit, and the exit cannot tell which
purchase it was. The token is bound to a key the client makes for the
report alone, so a token copied out of a report is of no use under
another. A report says one of a few problems (*unreachable*, *paid but
not served*, *broken*, *advert wrong*), as a Nostr event signed with that
key; it goes out hours later, at random, and not over the mesh's relay,
where the sending node's npub is known. The exit certifies its token key
with its fips key, for one fixed period of 30 days (counted from 1970, so
every exit's periods are the same), and names it in its adverts of that
period: a different key per customer would tell them apart. Two keys of
one exit certified for the same period are proof that it tried; an old
period's key on a relay beside the new one is not, nor a report made
later with an old period's token. Cashu's own blind signatures do not fit: checking
one in public gives the exit what it needs to match it to the purchase.

- They can only warn. The exit signs the tokens, so a good report could be
  its own; a bad one, it would not write.
- An exit that names no token key, or sells without giving a token, could
  not be reported. The client notes a purchase without a token in its own
  history, and `find` says *gives no tokens* of an exit whose advert names
  none, so that refusing them is not cheaper than serving well.
- A false report costs a competitor the exit's cheapest package. Whether
  reports alone can make an exit *avoid* (two *paid but not served* of
  different tokens in 30 days, as first proposed), or only show *N
  reports* with what they say, is open: the second costs a smear as much
  and gains it less.

**Something a new user can trust before buying.** The open part. What an
exit cannot fake about itself is little:

- *How long it has been there*, with timestamps a third party anchors
  (OpenTimestamps on Bitcoin): its key's first advert, and that it went on
  advertising. Weak: keys can be made now and used in a year.
- *How many people bought from it*, without who: a count of tokens spent
  in a public way would be the exit's own to inflate, as above.
- *Others' measurements*: monitors that measure exits and publish it,
  whom the user chooses to believe. That is trust in the monitors again,
  but in a machine's key, not a person.

None of these is decided.

## Phases

| | What | Where |
| --- | --- | --- |
| 1 | The daemon's history, its counts split where the exit changes; `find` shows it, *worked for you* and *avoid*, sorts by it, and notes *known since* (built) | fips-exit |
| 1b | *Served as paid*, and *avoid* for it | fips-exit |
| 2 | The same in fips2go: its own history, the chip and the balloon | fips2go |
| 3 | Tokens at purchase, the exit's token key in its advert; reports, and *N reports* | fips-exit, then fips2go |
| 4 | Something a new user can trust before buying | open |

## Open questions

Each has the answer this design assumes until someone says otherwise.

- **Who reads the history.** The daemon's file names the exits the machine
  used, to whoever can read it. Assumed: as readable as the status file.
- **How long counts.** 90 days for the states, a year kept. Assumed.
- **What makes *avoid*.** Three sessions in a row not reached, on two
  days at least, so that a machine whose own connection was down for an
  afternoon does not blame the exit for it. The daemon cannot tell that
  from an exit that is down. Assumed.
- **Speed without asking.** Measured only when the user asked for much.
  An exit used for messages only shows none. Assumed: none is shown, not a
  low number.
- **Reports alone and *avoid*** (phase 3): see *Later*.
- **The RSA library** (phase 3): `blind-rsa-signatures` 0.19, on `rsa`
  0.10, which moved to constant-time arithmetic. Whether that closes
  RUSTSEC-2023-0071 (Marvin) is to be checked before an exit signs with
  it: the exit signs whatever blinded message a buyer sends, so a timing
  leak in its private key's use is open to every buyer.

## Sources

- RFC 9474, RSA Blind Signatures; RFC 9578, Privacy Pass Issuance
  Protocols (its token type 2, publicly verifiable, blind RSA).
- NUT-12 (Cashu): offline signature validation, and why it gives the
  mint the blinded message.
- nostr-vpn's exit ratings (`mmalmi/nostr-vpn`,
  `crates/nostr-vpn-core/src/paid_route_ratings.rs`): signed with the
  rating device's key, which is its fips identity, and counted from the
  user's follows.
