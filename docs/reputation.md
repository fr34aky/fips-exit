# Reputation of exits: design

**Status: phase 1 released in 0.10.0; phase 5 released in 0.11.0 (the
exit, `find` and `fips-exit-pay operator`) and in place on the relay on the
mesh; phase 1b released in 0.13.0, phase 1c in 0.14.0; phase 2 released in
fips2go 0.20.0; phases 3 and 4 designed, proposed (2026-12-11); how phase 3
is to be built, decided with the user (2026-12-12); phase 3a, the exits'
side, released in 0.15.0; 3b, the buyers' side, released in 0.16.0,
fips2go's part built (fips2go #180 to #184, 2026-12-13), not released yet;
how phase 4 is to be built, decided with the user (2026-12-13); 3c, the
reports shown, with 4a, the stamps, the relay on the mesh's part and the
exit's own figures, and 4b, the age in `find`, released in 0.17.0; 4c,
fips2go's and fips-ui's, built, not released yet.**
Decided with the user that day: what a client measures, states rather than a
score, and no probing; for what is published, reports weighted by what was
paid, anonymous unless the reporter puts their name to one, never the
client's fips npub, the exit's age proven with OpenTimestamps, and no bond;
an operator known by a list it signs, if it wants to be. Phase 1, *worked
for you* from the client's own history, is built in fips-exit: the daemon
keeps the history, `fips-exit-pay find` shows it. Where it differs from what
was proposed, this says what was built. What is marked *to be tried* is what
the design rests on and nobody has run yet.

## What this is for

An exit's advert proves one thing: that its author is the exit ([Being
found](being-found.md)). Whether it works, and whether it gives what was
paid for, a user learns by using it, and forgets. This design keeps what
a client learns of each exit it used, and shows it where exits are found:
`fips-exit-pay find`, and fips2go's list.

It is tied to the exit's fips key. No person's Nostr identity is in it
unless they put it there: not the operator's (the [Web of
Trust](web-of-trust.md) was withdrawn for that), unless an organization
that wants to be known lists its exits (phase 5), and not the user's,
unless they choose to put their name to a report. The exit a client uses sees
that client's fips npub, as any fips node does whose packets it answers;
nothing published for reputation carries it.

The goal beyond phase 1 is that a new user, who has used no exit yet, can
choose one that others found reliable, before buying there. What can be
published for that without a person's identity, and without the exit
faking it, is in *What others can see* below; phase 1 publishes
nothing.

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
- **Reports weigh what was paid** (phase 3), in sats, rounded down to a
  power of ten unless the reporter chooses less. Proposed first as one
  purchase, one token, one report, whatever it cost; changed the same day,
  since tokens that cannot be tied to a person let money buy weight either
  way (*Reports* below).
- **Anonymous unless named.** A report carries no client's fips npub, ever;
  the reporter may put their own Nostr name to it, by their choice alone.
- **What is published can only warn** (phase 3). The exit would sign the
  tokens that make a report count, so it could make any number for
  itself, and with them any number of good reports. It will not report
  itself, and a competitor has to buy from it for each report, at the
  weight it wants.
- **For a new user: age, not a bond** (phase 4). How long the exit's key has
  provably been there, by OpenTimestamps, beside what the exit says of
  itself; no bitcoin locked as a pledge (*Decided against* below).
- **An operator known only by its choice** (phase 5): a company signs, with
  its Nostr npub, one list of the exits it runs, and each exit names it;
  shown as *run by* where both agree. Brought back the same day for
  organizations, whose name is their reputation, as a list rather than
  0.8.0's signature for each exit, and by an npub rather than a domain
  (*Operators that want to be known* below).

## What is already there

- **The daemon's counts.** `fips-exit-client` writes its status file
  (`/run/fips-exit-client/status`) every few seconds: the exit, by address
  and npub where it is named by one; packets and bytes each way; when a
  packet last came from the exit and last went to it; DNS questions
  relayed to the exit's resolver and answers. They are counts of one run,
  gone when it stops; and of the run, not of the exit: before 0.10.0,
  `fips-exit-client use` changed the exit (SIGHUP) and kept the counts and
  times, so the status file showed the old exit's bytes under the new
  one's name. Phase 1 splits them where the exit changes.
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
([Being found](being-found.md)). What the relay sends to the exit is
traffic of the session, as what goes through the tunnel is: with
`DNS=exit`, a dead exit fails the names first, and programs then send
almost nothing into the tunnel. A session in which this node sent nothing
either way is not kept.

| What | How |
| --- | --- |
| Reached | A packet came back from the exit, or an answer from its resolver, at any time in the session; how long that took is the connect time. A session that sent and got nothing back is *not reached*. (Proposed: within 30 s. Built without the limit: an exit that answers late answered, and its connect time says how late.) |
| Connect time | From the first packet or question to the exit to the first back. |
| Latency | The lowest tenth of the times the exit's resolver took to answer through the relay, in ms: mostly its cache, so mostly the way there and back. Only with `DNS=exit`, the relay's; none when nothing was asked. |
| Speed | The most bytes that came from the exit in about 10 s (the daemon looks every 3 s, over 9 to 12 s), in Mbit/s: what it gave when much was asked of it. None when none of those held more than 1 MB. |
| Drops | Times when packets went to the exit for 20 s and none came back through the tunnel, after some had (an answer of its resolver does not say the tunnel carries), and in that time a question to its resolver went unanswered (the exit sent none within 5 s) or 20 packets did: one connection to a host that is down sends a few, and is not the exit's. Not across a sleep of the machine's (its wall clock jumped), after which the mesh comes back. What this node's own network lost counts too: the daemon cannot tell it apart. |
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
  own account: the exit answering its payment service that this node's
  package is live (bytes left, its date not past, this node still a
  member), and for a minute carrying nothing through the tunnel, is *not
  served as paid*. The daemon notices, and asks, with no key: the exit's
  terms (`GET /v1/terms`, which anyone on the mesh may read) say of the
  address that asks its own package (`you.package`, its `standing`), and
  the daemon asks from this node's fips address, by the mesh interface,
  which fips vouches for (`client/src/served.rs`). The key is
  `fips-exit-pay`'s, in the buyer's home, where the daemon, root's, does
  not look. It asks once a session is reached, and the session is `paid`
  where the exit says the package is live; and once in each time the
  tunnel has carried nothing back for a minute (60 s, this node sending as
  a drop counts it, 20 packets or a question to the exit's resolver
  unanswered, and still sending in the last 20 s), an exit that never
  answered included. Anything back through the tunnel ends such a time, a
  packet the daemon refuses too; an answer of the exit's resolver does not
  once packets went unanswered in it. Where the exit then says the package
  is live, the daemon pings `CHECK_TO` (1.1.1.1 unless the config says)
  through the tunnel itself, and only where nothing at all comes back from
  the exit within five seconds is the session `unserved`, at that moment:
  a program sending to a host that is down, or that the exit's lists
  refuse, is not the exit's. Where the exit carries this node over IPv6 alone (another of
  its clients derives the same inner IPv4 address, `ipv4` false in its
  terms), IPv4 unanswered is no sign, and an IPv4 `CHECK_TO` is not
  pinged: such a session is never `unserved`. One question at a time, in
  a thread of its own; one that got no answer is asked again a minute
  later, then two, four, up to an hour while none is answered (an exit
  with no payment service, as an open one is, is not asked every minute);
  the answer is read as a stranger's, 64 KiB at most within ten seconds in
  all, and anything not as it should be is no answer. What the
  exit said goes into the session it was asked in, and not into the next.
  It asks only an exit the config names by its npub: the payment service
  answers only to its name (`<npub>.fips:5170`), and an address does not
  give the npub. An exit whose payment service does not answer, a free
  one or one that is down altogether, is neither: down is what *reached*
  and drops say.
  A package sold by time is a great many bytes with a date, so it is over
  at its date with most of them left, and is not counted then; and one
  shared by several nodes is over when the others used it, which the
  exit's account says and this node's count cannot. Whether the exit
  billed more than it carried is not asked: this node counts fewer bytes
  than the exit bills, by what the mesh lost and what the daemon refused
  (`from_exit_blocked_*`, `from_exit_not_to_us`, `from_exit_malformed`,
  `tun_write_failed`), and the first of these it cannot know. *To be
  tried:* how far the two counts part in use, before that is asked.
- **By package** (phase 1c): served as paid is said of a package, once it
  is over, and not of a session. The exit's terms name the package
  (`id`, `p` and 16 hex digits) and its date (`until`); the session notes
  them (`package`, `until`), and `over` where the exit said later in it
  that the package was not live any more (spent, past its date, this node
  taken out); a package named after another ends the session there, so
  that each has its own time. The daemon asks in each time the tunnel
  carried nothing back for a minute, not only the first of a session, and
  again each minute it goes on; each time it finds unserved counts whole,
  from its start until something comes back, as `seconds` counts time
  (`unserved_seconds`), and stops counting where the exit says the package
  is not live any more, or its date is past: nothing is owed then. A
  package is over where its newest session says so (a later one that
  finds it live again, as after a top-up, says it is not), its date is
  past, or a later session names another; then it is judged: *not served
  as paid* where more than a tenth of its time in use (its sessions'
  `seconds`) went unserved, served otherwise. One that was never in use is
  not judged. A package still in use is not judged: what of it went
  unserved so far is shown, and nothing more. Of an exit's packages in the 90 days that are
  over, each weighs what this node paid for it: `fips-exit-pay` keeps the
  sat paid into each package beside its keys (`bought`, each purchase once
  by its order or channel, a channel's as its balance grows), and fips2go
  its own; one it does not know weighs the middle of those it does, and
  each weighs the same where it knows none. The history holds no amounts.
  Why a package and not a session: a stall of a minute in a package used
  for days says little, and the mesh between a node and its exit fails at
  times in ways that asking the exit and pinging through it do not all
  sift out (on 2026-12-12 a route that lost large packets went on for an
  hour); a package that went unserved for much of its time says that what
  was paid for was not given. A paid session that names no package, as of
  an exit that names none or a line of 0.13.0, is a package of its own,
  over once a later session of the exit comes: an exit is judged by what
  it says, whether it names its packages or not, and leaving the name out
  of its terms does not take it out of the judgement. A session said
  `unserved` counts a minute of it unserved at least (`UNSERVED_AFTER`),
  the least that time was when it was asked, as a line of 0.13.0 says no
  more: a stall of a minute in an hour is served, in five minutes not.

## The states

Decided on the last 90 days of the client's own history:

- ***Avoid***: the newest three sessions did not reach the exit, and they
  were on two days at least; or, from phase 1c, of its packages in the 90
  days that are over, those not served as paid weigh more, in sat, than
  those served: a paid exit that stops carrying while it says the package
  is live is the one thing a buyer cannot tell from an honest fault, and it
  is said as what happened, not as why. (In phase 1b, any session not
  served as paid was enough, whatever came after it; that said *avoid* of
  an exit for a stall of a minute.)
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
  avoid: it stopped carrying while it said this node's package was live, in 2 of 3 packages (last 2026-12-09); reached 9 of 9
  used: 2 sessions, last within a day; none reached it
```

Where both reasons hold, the second is said. Of an exit that worked, a
paid one says at the end of its line how its packages that are over were
served (*…, no drops, served as paid (2 packages)*, or *…, 1 of 3
packages not served as paid* where those weigh less than the rest), and
of the package in use what of it went unserved so far, where any did
(*…, the package in use: 5 min of 3.0 h unserved so far*).

*Used* is an exit with sessions and neither state. Below the list, when
any line was shown, a line says these are this node's own sessions.

With `--json`, each exit has `history` (`state`, `sessions`, `reached`,
`last`, `connect_ms`, `latency_ms`, `mbit_s`, `drops`, `hours`,
`bytes_to`, `bytes_from`, and from phase 1b `served_as_paid`, true where
every package that is over was served, false where those not served weigh
more, null otherwise, and `unserved`, when it last was not; from phase 1c
`packages_served`, `packages_unserved`, and `running`, the package in use,
its `seconds` and `unserved_seconds`, or null) and `known_since`. The line and fips2go's balloon show what is there of the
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
No drops · served as paid (2 packages)
Known since 2 Oct
```

fips2go keeps its history in the app's own storage, of its own tunnel, by
the same rules.

## What others can see (phases 3 and 4)

Phase 1 publishes nothing, so a new user sees nothing of other users'
experience. Two things are published, and neither carries a client's fips
npub: problems reported by buyers (phase 3), and how long the exit's key
has provably been there, beside what the exit says of itself (phase 4).
Nothing published says that an exit is good: the exit could say that of
itself as often as it liked.

### Tokens at purchase (phase 3)

With each purchase the payment service gives tokens, blind-signed with
RSA keys of the exit's (RFC 9474, as Privacy Pass's publicly verifiable
tokens, RFC 9578's type 2): proof that whoever holds them paid this exit,
without the exit knowing which purchase they came from.

- **Denominations.** There is a key for each amount: 1, 10, 100, 1000 and
  10000 sat. A purchase gets tokens that sum to its price, as few as
  possible: 350 sat is three of 100 and five of 10. Every buyer's tokens
  are signed with the same keys, and which ones follow from the price
  alone.
- **Bound to the buyer.** The client makes a key for each purchase, its
  *report key*, and each token's message is that key and a random nonce.
  A token is of use only to whoever holds the report key: one copied out of
  a report cannot be put into another.
- **Kept** with the package's key, in `fips-exit-pay`'s state directory,
  for 90 days, sent or not, as a report can be replaced.
- **Checked when given.** The client checks that its tokens were signed
  with the keys of the period's certificate as the relays have it, not as
  the payment service says: an exit could otherwise sign each buyer's
  tokens with a key of its own, shown to that buyer alone, and know whose
  every report is. Tokens signed with any other key count as none given.
- **A payment channel is one purchase.** One report key for the channel;
  tokens are given as payments come, for every 100 sat or more paid since
  the last ones and at the close (*Payment channels* below); the default
  weight (below) rounds down what the channel paid in all.
- Cashu's own blind signatures do not fit: checking one in public gives
  the exit what it needs to match it to the purchase.

### The period certificate (phases 3 and 4)

Time is cut into periods of 30 days, counted from 1970 (period *n* is
unix time divided by 2 592 000), the same for every exit.

- For each period the exit signs, with its fips key, one **certificate**:
  the period's number, and its token keys of that period, one for each
  denomination. An exit that sells nothing signs one too, with no keys:
  certificates are what its age is proven by (phase 4).
- It is published on Nostr with the adverts, and the exit keeps all of
  its certificates and publishes the old ones again.
- **One set of keys per period.** A different set for each customer would
  tell them apart. A certificate without keys may be followed, once, by one
  with keys: a free exit that starts selling. Any other second certificate
  for the same period is shown, by every client that sees both, as *changed
  its token keys in this period*: it may be honest (keys lost, or replaced
  after a leak), or an exit giving some buyers keys of their own, and a
  buyer's report then hides only among those whose tokens were signed with
  the same keys. An exit makes its token keys from its wallet's seed, so
  that it does not lose them (*Token keys* below; proposed first as kept
  with its fips key, which the payment service never reads). A key of an
  earlier period on a relay beside the current one is no such change, nor a
  report made later with an earlier period's tokens.
- **No tokens.** An exit that sells and names no token keys, or sells
  without giving tokens, cannot be reported. The client notes a purchase
  without tokens in its own history, and `find` says *gives no tokens* of
  a paid exit whose certificate names none, so that refusing them is not
  cheaper than serving well. A free exit sells nothing, and is not marked
  so.

### Reports (phase 3)

- **What a report says:** one of a few problems:
  - *unreachable*: it took the payment and could not be reached;
  - *paid but not served*: it stopped carrying while the package had bytes
    and time left;
  - *broken*: reached, but nothing went through it, or names were not
    answered;
  - *advert wrong*: what it says of itself is not so, its country or its
    speed.

  Nothing more: no time but the day (the event's `created_at` is the start
  of the day, UTC, that the problem was on), no measurements, nothing of
  the client's. What makes a report count is its tokens, and details would
  tell the exit whose it is.
- **One purchase each.** A report carries the exit's npub, the problem, and
  tokens of one purchase, and is a Nostr event signed with that purchase's
  report key. One report per report key: a later one replaces the earlier (a
  replaceable event), so that one purchase cannot pass for several buyers by
  spreading its tokens over several reports. Never the client's fips npub:
  it would cost an attacker nothing (fips keys are free to make), cost an
  honest reporter their privacy, and tell the exit who reported.
- **Its weight is the sats its tokens are worth.** By default the client
  puts in tokens worth the largest power of ten not over the purchase's
  price (a purchase of 350 sat reports with 100; one of 5000, with 1000),
  so that it looks like other buyers' reports; the user may put in less,
  never more than was bought. A token counts once: where two reports carry
  the same one, they are shown as one.
- **Named, if the user wants.** An event of the user's own Nostr key that
  points to the report, with a signature of the report key over the user's
  npub: only whoever made the report can put a name to it. It tells
  everyone that this person bought from that exit. Its weight is the
  report's; readers who follow the person see their name with it. Never
  by default, and never with the node's own fips key, which is a Nostr key
  too: the client refuses it, as the exit knows that npub.
- **Sent later.** Between 2 and 26 hours after it is made, at random, to
  the relays exits publish to; not over the mesh's relay, where the
  sending node's npub is known, and not through the exit it is about. A
  client that goes through that exit with the whole machine sends it once
  it goes through another, or directly. The relay learns the client's IP
  address; Tor is the user's to add.
- **How anonymous.** The exit knows who bought what, and when. A report
  narrows it down to the buyers of at least its weight in that period: at
  an exit with few buyers, to few. Rounding down to a power of ten is what
  helps; it cannot help where one buyer alone paid that much.

Why by weight: tokens cannot be tied to a person, so a buyer with ten
tokens could send ten reports that look like ten people's. Money buys
weight whatever the rules say; saying it in sats is honest, and makes a
smear cost what it weighs, paid to the exit it smears.

`find` shows them under the exit, those of the last 30 days, and nothing
good:

```text
  3 reports in 30 days, backed by 1,200 sat: 2 paid but not served, 1 unreachable
  1 of them by npub1… (you follow them)
```

With `--json`, `reports` (`sat`, `count`, `by_problem`, `named`).

- They can only warn. The exit signs the tokens, so a good report could be
  its own; a bad one, it would not write.
- Whether reports alone can make an exit *avoid* (*paid but not served*
  backed by enough sat, of more than one purchase), or only show what
  they say, is open: the second costs a smear as much and gains it less.

### Age (phase 4)

- **Stamped.** When the exit signs a period's certificate, its script
  sends the certificate's id to OpenTimestamps's public calendars, which
  costs nothing; once a Bitcoin block holds it, hours later, it fetches the
  proof and publishes it beside the certificate (NIP-03). The proof shows
  that the certificate, signed with the exit's key, existed no later than
  that block: nobody, the exit included, can make it older.
- **Counted only in its period.** The period's number in a certificate is
  the exit's to write, so a key made today could sign certificates for
  years past and have them stamped today. A certificate counts only if the
  block that proves it is no later than the end of the period it names
  (a day more, for the calendars to reach a block).
- **Shown.** The day of the block that proves the first certificate that
  counts, and how many periods since have one:

  ```text
    on Nostr since 2026-03-14 (proven), certified 9 of the 10 periods since
  ```

- **What it stops:** an exit that sells and vanishes, and comes back under
  a new key, starts at nothing each time.
- **What it does not:** stamping costs nothing, so keys can be made now,
  certified every period without ever serving anyone, and used in a year.
  Age raises the bar from "now" to "planned a year ahead". That the exit
  was offering service all along, in public, would need someone else to
  have seen it: an open question. An old key can be sold or stolen, too:
  age says nothing of who runs it now.

### What the exit says of itself (phase 4)

The advert may carry the exit's own figures: its uplink's speed, and the
share of the last 30 days it was up. They are the operator's word, as its
name and country are, and are shown as such (*it says*) beside the
reports, which can contradict them (*advert wrong*).

### Decided against

- **A bond** (bitcoin locked under the exit's key): it makes many fake
  exits cost capital, but nobody can take it for bad service without a
  judge, the coins' history may lead to the operator, and it shuts out
  operators without spare bitcoin, a phone's exit among them.
- **Good reports.** Anonymous ones are the exit's to make; named ones
  tell everyone who used which exit for the exit's benefit.
- **The client's fips npub in anything published**, as above.

## Phase 3, as it is to be built

**Status: decided with the user on 2026-12-12; built in the order of
*What changes where* below. On the exits first, 3a, released in 0.15.0:
the token keys and the tokens signed at purchase and in payment channels
by fips-exit-payd, the certificate signed, kept and sent by `fips-exit
advert`, and the relay on the mesh taking certificates. The buyers' side,
3b, released in 0.16.0: tokens kept at purchase and in payment channels,
`report`, names and sending in `fips-exit-pay`, the exits carrying reports
and the relay on the mesh taking them; fips2go's part is built (fips2go
#180 to #184), not released yet. The reports shown in `find`, 3c, are
released with 4b in 0.17.0; fips2go's, with 4c, built, not released yet.**
*Reports* and *Tokens at purchase* above say what phase 3 is for. This is
how it is to be built: the token scheme, what the payment service and the
advert do, the events and their tags, what a client keeps and sends, what
`find` and fips2go show, and the relay on the mesh. What is marked *to be
tried* is what nobody has run yet.

### The token scheme

- **Blind RSA, as Privacy Pass's publicly verifiable tokens:**
  RSABSSA-SHA384-PSS-Deterministic (RFC 9474), 2048-bit keys, as RFC 9578
  uses for its token type 2. The randomness is in the message, so the
  deterministic variant is enough.
- **The message signed** is 114 bytes:

  ```text
  "fips-exit-token-v1"   18 bytes, ASCII
  the exit's key         32 bytes (its fips npub, x-only)
  the report key         32 bytes (x-only, below)
  a nonce                32 bytes, random, one for each token
  ```

  A token is of use only to whoever holds the report key, and only for this
  exit. Each one shown in a report is checked against the message made from
  the report's own author and the exit it names.
- **A key is encoded** as RFC 9578 encodes its token keys: a
  SubjectPublicKeyInfo with the id-RSASSA-PSS algorithm and its SHA-384
  parameters, in DER. Its **id** is the SHA-256 of those bytes, in hex. A
  **key set** is a period's five keys, for 1, 10, 100, 1000 and 10000 sat;
  its id is the SHA-256 of the five key ids, as 32 bytes each, in that
  order, in hex: the whole hash, as a shorter one could be made to collide
  by trying keys. A period without keys (an exit that sells nothing) has
  the key set `none`.
- **The library:** `blind-rsa-signatures` 0.19, on `rsa` 0.10 with its
  `hazmat` feature. RUSTSEC-2023-0071 (Marvin) lists `rsa` 0.10.0 and later
  as patched: the 0.10 series moved to `crypto-bigint` and to the
  constant-time mitigations of `draft-irtf-cfrg-rsa-guidance`. An exit
  signs whatever blinded message a buyer sends, so this matters on every
  exit that sells. *To be tried:* that it builds on the pinned toolchain
  (1.94.1) for each of fips2go's three ABIs, `armeabi-v7a` among them, and
  how long a signature takes on a small server.
- **Shared code** goes into `fips-exit-proto`, behind a feature (`tokens`),
  so that its default stays without dependencies: the message, key and key
  set ids, the tokens a price gets, blinding, checking, and the three
  events below, built and read. fips-exit-payd, fips-exit-pay and fips2go's
  shim use it. Vectors beside it, as for the history, make it a contract.

### Token keys

- **Made by fips-exit-payd, from the wallet's seed.** The key for a period
  and a denomination is made from a ChaCha20 stream keyed by HKDF-SHA256
  over the seed, with the info `"fips-exit token key"` ‖ the period (u64,
  big-endian) ‖ the denomination in sat (u64) ‖ a generation (u32), and kept
  in `payd.db`. An operator copies the seed once already (*Selling access*),
  so a machine restored from it has the same keys and no *changed its token
  keys*. This differs from *The period certificate* above, which kept the
  keys with the fips key: payd has the seed and never reads the fips key.
  Anyone with the seed could sign tokens; they could take the money too. *To
  be tried:* that `rsa` makes the same key from the same stream from one
  release to the next. Where it does not, a restored machine makes other
  keys: *changed its token keys* for the rest of that period, as when keys
  are lost.
- **After a leak,** `fips-exit token-keys renew` moves to the next
  generation: new keys for the current and the next period, a second key
  set, shown as *changed its token keys*, which is what it is. A leaked
  key lets its holder sign tokens, and so reports of any weight, until
  then. The generation is in `payd.db`; the operator notes it beside the
  seed, as a machine restored at generation 0 would make the leaked keys
  again. The terms name the new key set at once, and its certificate is
  on the relays from the advert's next run, within the hour: a buyer in
  between is told that the exit's keys are not those on the relays, and
  buys without tokens.
- **Made ahead.** A period's keys are made 7 days before it begins, so that
  its certificate is on the relays before any buyer needs it. A period's
  private keys are kept 6 periods, and then deleted: an order by address
  can still be paid some 100 days after it was made (two days of the
  address, a week of patience, 90 days kept for what comes late), and its
  tokens are signed then.
- **Shown to the advert, not to buyers.** A new admin command,
  `token-keys`, lists the public keys of the current and the next period
  for `fips-exit advert`, or says that payd sells nothing. payd's terms
  name only the key set it signs with now: `"tokens": {"period": n,
  "keys": "<key set id>"}` in `/v1/terms`.
  The keys themselves a client takes from the relays, never from payd.

### The certificate

Signed by `fips-exit advert`, with the fips key it signs the advert with:

```text
kind 30078 (NIP-78), by the exit's fips key
created_at  7 days before the period begins, whenever it is signed
tags        ["d", "fips-exit-tokens:<period>:<key set id>"]
            ["t", "fips-exit-tokens"]
            ["period", "<n>"]
            ["key", "<sat>", <the key, DER, base64>]   five, or none
content     ""
```

- **Its `d` names the key set,** so a second key set for one period is
  another event, which relays keep beside the first: an exit cannot swap
  its keys by replacing the certificate. Its `created_at` is fixed, so
  signing the same key set again, after `/var/lib/fips-exit` is lost, gives
  the same event and the same id, which phase 4 stamps. The `t` tag lets
  anyone ask for every exit's certificates, which the relay on the mesh
  and the exits carrying reports need.
- **It is never meant to go away.** A certificate with an `expiration` tag
  is refused by readers and by the relay on the mesh. An exit could still
  ask relays to delete a key set it gave to one buyer (NIP-09), and some
  would. So the buyer's client keeps the certificate its tokens are of and
  sends it again with its report, as it is: a key set an exit hid comes
  back with the reports made with it, and readers see the change. Before
  sending, the client looks for it on the relays; where it is gone, it
  tells the user that the exit may know whose report this is.
- **Every run of `fips-exit advert`** (hourly) asks payd for the keys of the
  current and the next period, signs a certificate for each that it has not
  signed yet, and keeps every certificate it signs in
  `/var/lib/fips-exit/certificates/`. It sends them to the advert's relays
  that do not have them, as it carries the operator's list: those of the
  last 4 periods for phase 3, all of them once phase 4 counts age.
- **An exit that sells nothing signs one too,** with no keys, where payd
  answers that it offers no package and no certificate with keys exists
  for the period. A run that cannot reach payd signs nothing, so that a
  payd restarting never gives a selling exit a second, empty key set.
  Signed from the release that brings phase 3, so that phase 4 has a record
  of the months before it.
- Some 2.5 KB for a certificate with keys, within the 4 KiB the relay on
  the mesh takes for one; nothing of it goes into the mDNS record.
- `build_event` in `fips-exit` fixes the kind and an empty content today; it
  takes the tags already, which is all a certificate needs.

### At purchase

- **The client** (`fips-exit-pay buy`, fips2go's shop) reads the exit's
  certificates from its relays, as `find` reads adverts, and takes the key
  set of the current period. It makes a report key, splits the price into
  denominations (the fewest tokens, from 10000 down), makes a nonce for each
  token, blinds each message with the key of its denomination, and keeps
  the report key, the nonces, the blinded messages and their blinding
  secrets with the order (*What the client keeps*) before it sends the
  blinded messages with it:

  ```json
  {"package": "1gb", "method": "bolt11", "tokens": {"keys": "<key set id>", "blinded": ["<base64>", "..."]}}
  ```

  Only where payd's terms name `tokens`: payd's `Asked` refuses fields it
  does not know, so an older exit is asked as it is today. A request sent
  again (a retry, or the same cashu token again) carries the same blinded
  messages, never new ones: payd answers with the signatures it made for
  the first.
- **Before paying, it compares.** If payd's terms name another key set than
  the relays' certificate for the period, or none while the certificate
  has keys, the client says so (*the exit's token keys are not those on
  the relays*), buys without tokens unless the user stops there, and notes
  the purchase as one without tokens.
- **payd keeps the blinded messages with the order** (a table `tokens`:
  order, position, blinded message, blind signature). It checks that there
  are as many for each denomination as the price asks, each of the key's
  size, for its current key set or, within a day of the boundary, the
  adjacent period's; anything else is refused before an invoice is made.
  At most 50 tokens: a price that would need more gets tokens for the
  largest part of it that 50 can carry. 50 blinded messages are some
  17 KB, within payd's 32 KiB for a request.
- **Signed once the order is paid,** not in the transaction that settles
  it (`Store::order_settle`, which is the one paid point for cashu and
  bolt11): at the first answer to the buyer after it, and kept, so that a
  slow signer never holds the database. *To be tried:* how long 50 take.
  - **Cashu:** the purchase's answer carries `"tokens": ["<base64>", ...]`
    beside the key; the same token sent again gets the same signatures.
  - **bolt11 and onchain:** `GET /v1/orders/<id>`, once the order is paid,
    and the answer to `/v1/orders/<id>/key`.
  - **Onchain** credits each amount as it arrives (`Store::order_credit`):
    the tokens are signed once the price has arrived in full. An order paid
    in part gets none.
  - **The form** (`/buy`, a browser without a program) cannot blind: no
    tokens there.
- **The client unblinds and checks** each signature against the key of the
  relays' certificate. Tokens that do not check count as none given, and
  the purchase is noted as one without tokens.
- payd drops a paid order's tokens 90 days after it is paid. The blind
  signatures it kept tell it nothing of the tokens.

### Payment channels

- **One report key for the channel,** made when it opens.
- **Given with a payment,** for what the channel paid since its last
  tokens, in denominations: a payment's request (`POST /v1/channel` with
  `channel`, `balance` and `signature`) carries the blinded messages, and
  its answer the signatures, as a payment is already one request and one
  answer (`Store::channel_pay`). The client asks once 100 sat or more were
  paid since, and with the request that closes the channel, at most 50
  tokens at a time. A channel paid in many small steps thus gets tokens
  like a purchase, not one for each step, and its reports do not stand out
  by their small tokens.
- **The same balance sent again** (an answer lost) gets the signatures of
  that payment again: payd keeps them with the channel, and today's
  `pay()` answers such a request with the channel's view alone.
- **As built:** `"tokens": {"keys", "from", "blinded"}`, for the balance
  from `from` to the request's `balance`. `from` is where the channel's
  last tokens end (`tokens_from` in the channel's view): without it, payd
  could not tell which denominations a client blinded for, where it and
  the client disagree on the amount and the count happens to match. It
  also names a request sent again: the same `from` with the same messages
  is answered with what was signed for them, whatever the channel is by
  then. The request that closes a channel names its whole `balance` too;
  less than 100 sat is given once, at the close, so that paying a sat and
  closing again does not make small tokens. Where 50 tokens cannot carry
  the amount, they carry what they can and the next ones begin there. The
  tokens are kept in the transaction that takes the payment, or refused
  with it (`channel_tokens`, and the messages in `tokens` under
  `<channel>/<where they end>`), and signed for the answer. A channel that ended with nothing that
  came to the exit (`lost`, `empty`) gets none, and so does the request
  that opens one: a channel's first tokens come with a payment after it.
  Signed on the payer's signature for the balance, as the bytes are:
  should the exit fail to close the channel in time, it signed tokens for
  sat it never had, as it carried bytes for them.
- *As built* (3b, part 3), in `fips-exit-pay`: after a payment (`channel
  pay`, `channel keep`), where the exit's view says 100 sat or more were
  paid since `tokens_from`, the client asks for their tokens **in a request
  of its own**, on the balance the exit has, which is paid already (payd
  takes that, as for a payment taken before the request). Not with the
  payment itself, as above: then a refusal of the tokens would refuse the
  payment, and a request sent again whose tokens were given is answered
  with them and takes no payment. That balance is never more than the
  payer signed over, and is one it signed: asking for tokens gives the exit
  no signature it did not have. The close carries the tokens for what is
  left, with the balance the exit has, where the payer signed it; refused,
  for any reason, the close is sent again without.
  - One entry for the channel in `reports`, under its report key, made
    with its first tokens: each batch adds its tokens, and the
    certificates they were checked with (`certificates`: a channel may
    last past a period's end). `asked`, `from` and `balance` are the batch
    it waits for, sent again as it was, first, where its answer was lost.
    A batch is kept only where the entry is still what the run read (the
    file's lock), so two runs at once never undo each other's; an answer
    is unblinded only against the batch it answers.
  - A batch is dropped only on a refusal that says it was not given (4xx,
    not 429): payd keeps a new batch before it signs and reads it back,
    so a fault of its own (5xx), or no answer, keeps it to ask again. It
    answers a batch asked again whatever the channel is: one still waiting
    at the close is asked again once the close is asked for.
  - The certificate a batch was given with serves the next while the
    terms name its keys: the relays are read once for a channel, with
    `--relays` as `buy`'s (on `channel pay`, `keep` and `close`). Where no
    relay answered, a run reads them again 10 minutes later at the
    soonest, so that `channel keep` does not wait on them with each
    payment.
  - Without tokens, by the exit's doing (no `tokens_from` and terms that
    name no token keys, keys not those on the relays, a certificate no
    relay that answered has, tokens that do not check): said, kept with
    why, and nothing more is asked for that channel. Where it may be this
    node's doing (no relay answered, another period, terms not read, no
    `tokens_from` though the terms name keys), a later payment asks again.
    A channel is one purchase in `find`'s count: one the exit stopped
    giving tokens counts as without, though those it was given are kept
    and can report.

### What the client keeps

`fips-exit-pay` keeps, in the exit's file in its state directory (0600, as
the package keys are), one entry for each purchase that asked for tokens,
written before the order is sent:

```json
"reports": [{"order": "o…", "package": "p…", "at": 1797096350, "sat": 350,
             "key": "<report key's secret, hex>",
             "asked": [{"key": "<key id>", "nonce": "<hex>", "blinded": "<base64>", "secret": "<base64>"}],
             "tokens": [{"key": "<key id>", "nonce": "<hex>", "signature": "<base64>"}],
             "certificate": {<the certificate event, as signed>},
             "sent": null}]
```

- `asked` holds what unblinds the signatures when they come, in this run or
  a later one: for bolt11 and onchain they come through `GET
  /v1/orders/<id>`, often days later. Once they are unblinded and checked,
  `asked` is emptied and `tokens` filled; where they do not check, both
  are emptied, and the purchase is one *without tokens*.
- For 90 days after `at`, sent or not, as a report can be replaced; then
  dropped. At most 100 entries. fips2go keeps the same in its shop file.
- A purchase without tokens is noted the same way, `"tokens": []` and no
  `asked`, so that the history can say *gave no tokens*.
- *As built* (3b, part 2), in `fips-exit-pay` (`client/src/tokens.rs`):
  - `buy` asks its relays (`--relays`, `find`'s by default) for every
    certificate of the period, `#t` with `since` and `until` its date, so
    that no relay learns which exit is about to be bought from. It takes
    the exit's certificate of the key set the terms name, where the terms
    name the period it is (or, within a day of a boundary, the one beside
    it, as payd takes them): keys of an older period would set the buyer
    apart.
  - Without tokens, said and noted with why: the exit names none (and has
    no certificate with keys), its keys are not those on the relays (or it
    names none while it has a certificate with keys), its terms name
    another period, or no relay has the certificate. A build without
    `find` reads no relays, and asks for no tokens.
  - An entry also keeps `report` (the report key), `keys` (the key set's
    id), `why` with `by_exit` (whether it is the exit's doing), and, for a
    purchase by token, `token`: the token's SHA-256. A cashu purchase run
    again with the same token finds its entry by that and sends what it
    sent the first time, or nothing once its tokens are had. An entry is
    kept under its report key until the order is made, then under its
    order. It is dropped where the order was refused or ended unpaid, and
    where the token is known to be untouched: nothing sent, or refused
    with no answer lost before. A refusal of the tokens themselves
    (`token-keys`, `tokens`) says so too, as payd answers a token it took
    before it looks at the tokens: the same again then asks for new ones.
  - The signatures come with a cashu purchase's answer, and for an order
    with `GET /v1/orders/<id>` once it is paid: a run that waited for the
    payment asks three times more where they are not signed yet, and
    `fips-exit-pay order <exit> <order>` asks again later.
  - `find` says *gave no tokens for N of your M purchases there*, of the
    purchases paid in the last 90 days (`"tokens": {"given", "none"}` with
    `--json`), counting only what is the exit's doing: not a purchase made
    while no relay answered, nor one whose terms named another period,
    which this node's clock may cause.
    *Gives no tokens*, of a paid exit whose certificate names none, needs
    `find` to read certificates: later.

### The report

```text
kind 30078 (NIP-78), by the report key
created_at  the start of the day (UTC) the problem was on
tags        ["d", "fips-exit-report:<the exit's key, hex>"]
            ["p", <the exit's key, hex>]
            ["t", "fips-exit-report"]
            ["problem", "unreachable" | "not-served" | "broken" | "advert-wrong"]
            ["token", <key id>, <nonce, hex>, <signature, base64>]   one or more, at most 50
            ["expiration", <created_at + 90 days>]
content     ""
```

- **Replaceable** (NIP-01): one report for each report key and exit, so
  one purchase cannot pass for several. A report replaced on the day it
  is dated takes one second more, as relays keep the newer and, of two of
  the same second, the lower id. A replacement is never dated before the
  report it replaces: the client refuses an earlier `--day`, which relays
  would drop.
- **`p` and `t`** let a reader ask for one exit's reports (`#p`) and a
  carrier for all of them (`#t`): relays match a `d` only whole, never by
  its beginning.
- **Its weight** is the sum of its tokens' denominations, each token
  counted once, and only tokens that check against a certificate of that
  exit's, of any period. The default rounds down to the largest power of
  ten not over the price, and the denominations are powers of ten, so a
  report usually carries one token; `--sat` puts in less, never more than
  was bought. 50 tokens of 10000 sat are the most a report carries: a
  purchase of more than 500,000 sat reports with 500,000.
- Under 1 KB with one token, some 25 KB with 50. *To be tried:* that the
  default public relays take an event of that size.
- *As built* (3b, part 1): fips-exit-proto writes and reads it
  (`report::Report`, behind `tokens`), held to `vectors/reports.json`. A
  reader takes the tags in any order, each once, and the tokens in the
  order shown; it refuses a token shown twice (the same key id and
  nonce), a key id or nonce not 64 lowercase hex digits, a signature not
  256 bytes in base64 written one way, a word it does not know, an
  expiration not 90 days after the report's date, and any other tag; and,
  as an advert is read, one dated more than ten minutes ahead (it would
  never go, and nothing could replace it) or expired. The report's date is
  any second of the day: the start of it, or a second more for each
  replacement. `Report::weight` counts each token once.

### A name to a report

An event of the reporter's own key, never the node's fips key:

```text
kind 30078, by the reporter's key
tags        ["d", "fips-exit-named:<the report key, hex>"]
            ["p", <the exit's key, hex>]
            ["t", "fips-exit-named"]
            ["a", "30078:<the report key, hex>:fips-exit-report:<the exit's key, hex>"]
            ["proof", <BIP-340 signature by the report key, hex>]
content     ""
```

The proof signs the SHA-256 of `"fips-exit-named-v1"`, the reporter's key
and the exit's key (32 bytes each): only whoever holds the report key can
put a name to it, and the name cannot be moved to another exit. Its
weight is the report's.

- **`fips-exit-pay` holds no Nostr key of the user's** and asks for none:
  `report --name npub1…` prints the event to be signed, with its proof, and
  `report --publish-name <file>` takes the signed one and sends it with the
  report, as `operator` does with a list. The client refuses the node's
  own fips npub. fips2go asks a NIP-55 signer (Amber) where there is one,
  and offers no name otherwise.
- *As built* (3b, part 1): `report::Name` in fips-exit-proto writes and
  reads its tags, and `Name::digest` is what the proof signs: the SHA-256
  of the prefix, the reporter's key (the name's author) and the exit's
  key, so that a name copied under another key does not check. The proof
  itself is checked where secp256k1 is (`fips-exit-pay`, the relay on the
  mesh, `fips-exit advert`). A name has exactly these five tags, no
  expiration: a reader shows a name only beside a report it holds.
- *As built* (3b, part 4), in `fips-exit-pay` (`client/src/report.rs`):
  `report <exit> --name <npub>` prints the name with its proof, dated now,
  for the purchase whose report is made (the newest, or `--order`'s), and
  `--publish-name <file>` checks the signed event as a reader does (id,
  signature, the five tags, the proof by the report key over its author
  and this exit) before it keeps it to go with the report, or alone a
  while later where the report has gone. Both refuse an npub whose fips
  address is one of this machine's (`/proc/net/if_inet6`): the node's own
  key cannot be read without root, its address can.

### Sending

- **The user's choice, every time.** A report is made by `fips-exit-pay
  report <exit> <problem>` (`--day`, `--sat`, `--order`) or fips2go's
  *Report a problem*, never by itself. Where the history judged a package
  not served (phase 1c), `find` adds the command that reports it.
- **Queued with a time,** at random between 2 and 26 hours ahead, and sent
  only by `report --send`, which a user timer runs every hour and which
  talks to no exit: it waits a fresh random time of up to an hour, and its
  connection to the relays carries the reports alone. Never by a run that
  talks to an exit (`buy`, `package`), whose request the exit would see a
  moment before the report appears. fips2go sends from a periodic job of
  its own, with the same fresh wait, never at its start or connect; until
  a relay takes a report or a name, fips2go can withdraw it, back to the
  newest a relay took.
- **With the report go** the certificate its tokens are of (*The
  certificate*) and its name, if any: the certificate first, so that a
  relay that checks tokens has its keys, and the name last.
- **Where:** the default public relays (`DEFAULT_RELAYS` without the relay
  on the mesh, where the sending node's npub is known). fips2go's own
  traffic never goes through the VPN, so never through the exit either.
  `fips-exit-pay` reads the daemon's status: while the whole machine goes
  through the exit the report is about, it waits.
- *As built* (3b, part 4), in `fips-exit-pay` (`client/src/report.rs`):
  - `report <exit> <problem>` asks nothing of the exit and needs no
    relay: it signs the report with the purchase's report key and keeps
    it in the purchase's entry (`reported`), with the time it is due
    (`due`). A purchase is the newest with tokens, or `--order`'s (an
    order, or a channel). `--day` is the problem's: not to come, not
    before the purchase, and late enough in the report's 90 days that it
    is still taken when it goes. A replacement of one that was sent
    (`sent_dated`) is dated its day or later; on the day of the one it
    replaces, sent or not (it may be going out right then), a second
    after it. `--sat` takes the tokens largest first, which comes as close
    as any choice of powers of ten.
  - `report <exit>` lists what is kept there, and what was reported.
  - `report --send` sends what is due at every exit kept here, each
    purchase's on connections of its own, one to each relay, so that no
    relay is shown two report keys together: the certificates its tokens
    are of, the report, then the name. A report or name one relay took is
    kept as sent (`sent`, `sent_id`, `name_sent_id`; `sent_dated` whatever
    replaced it meanwhile); one no relay took goes again with the next
    run. It gives up, and says so, on a report that expired, and on one
    dated no later than one that went out while it was made (relays would
    keep that): only the report it read, not one made meanwhile, which
    keeps its time. A report given up is kept so (`given_up`, its id) and
    listed as not sent; a name to it goes by itself where a report of the
    purchase went and relays still keep it (`sent_dated` within its 90
    days), and is given up with it otherwise. No name can be made where
    neither holds. An entry with something still to go is kept past its 90
    days until its report expires, and is the last the 100 at most drop.
    `--relays` names others, but never one on the mesh (`ws://`).
  - It waits a random time of up to an hour first, but with `--no-wait`;
    the user timer (`fips-exit-pay-report.timer`, `OnCalendar=hourly`,
    `RandomizedDelaySec=1h`) has systemd draw that wait afresh each hour
    and passes `--no-wait`, so that no process sleeps for an hour. A run
    that leaves something waiting ends with 3, which the unit takes as
    success.
  - *The whole machine:* the daemon's status (`STATUS` in fips-exit-client's
    config, `/run/fips-exit-client/status` by default, there while it
    runs) saying `mode=machine`, and the exit by its address (`exit=`,
    written however the config names it), which is matched to each
    exit's key. The reports of that exit wait; the others go.
  - `find` prints `report it: fips-exit-pay report <npub> not-served
    --order <id> --day <date>` under an exit, for the newest package the
    history judged not served (`Summary::unserved_packages`, each with
    when) of which a purchase kept here has tokens and no report yet, and
    that `report` would take: bought by that day, and not too long ago.

### Reading reports

- **`find`** asks its relays, beside the adverts, for the reports of the
  exits it lists (`"#p"`, `"#t": ["fips-exit-report"]`) dated in the last
  30 days, paging with `until` past a relay's limit, up to 2000 for an
  exit; their certificates (`"#t": ["fips-exit-tokens"]`, by author); and
  the names of those reports (`"#d": ["fips-exit-named:<report key>",
  ...]`). It checks every token and proof, and counts each token once:

  ```text
    3 reports in 30 days, backed by 1,200 sat: 2 paid but not served, 1 unreachable
    1 of them by npub1… (you follow them)
    gives no tokens
  ```

  *You follow them* only where the user's npub is in `client.conf`
  (`NOSTR_NPUB=`): never by default. `find` then reads its follow list from
  the public relays alone, on a connection of its own, never from the
  relay on the mesh, which would learn which fips node that npub is.
  With `--json`: `reports` (`sat`, `count`, `by_problem`, `named`) and
  `token_keys` (`given`, `none` or `changed`; `tokens` is the purchases'
  of 3b).
- *As built* (fips-exit-pay, `seen`): asked of the relays that answered
  the adverts, once the exits to list are known, on a connection of its
  own to each: the certificates and proofs of those listed, by author, and
  the reports of the paid ones, by `p`, since 30 days ago. Each question
  is asked 100 at a time (no more than relays give at a time), older and
  older, up to 2000 from one relay; where that may not be all, it is asked
  again of each exit on its own, those with the fewest first, so that one
  exit's flood (fake reports cost nothing) leaves only that exit unknown;
  a relay cut short is said. Then, on the same connections, the names of
  the reports that count, checked and weighed, by `d`, 100 report keys at
  a time and 1000 at most: a report that does not count is asked no name.
  *Gives no tokens* and *changed* only where a relay that carries the
  exit's advert answered all it was asked of that exit's certificates. A
  name counts where its proof is the report key's, for its author and the
  exit: of each report, one name shown, one the user follows first. The
  follow list is read only where a report is named, the newest three of
  each public relay asked (a message up to 1 MiB), the newest that holds
  taken; one not had is said.
- *As built* (fips-exit-proto 0.10.0): `report::Summary::of` counts an
  exit's reports (the newest of each report key, of the last 30 days, that
  weigh anything), and `tokens::Keys::of` says what its certificates of a
  period say of its keys. A report with a token that names one of the
  exit's keys and does not check weighs nothing there, and its other
  tokens are not checked: a buyer's tokens all check, and fake reports,
  which cost nothing, cost a reader one check each, not fifty. The relay
  on the mesh and the carriers still take a report where one token checks.
  Held to the `summary` cases of `vectors/reports.json` and the `keys_of`
  cases of `vectors/tokens.json`.
- **`gives no tokens`** for an exit that sells and whose certificate of the
  current period names no keys, or that has none: an exit on a release
  before phase 3 is shown so too. **`changed its token keys in this
  period`** where a period has two key sets, other than `none` followed
  once by keys.
- **fips2go** shows the same in the exit's balloon, and nothing in the
  chip: the chip is the phone's own history.
- They only warn: they never make *avoid*, as *Reports* above assumes.
- **Fake reports cost nothing** to make, and many of them can push real
  ones past what a public relay returns: the paging above and the relay on
  the mesh, which takes only reports that check, are what stands against
  that. A flood larger than the paging can hide an exit's reports on the
  public relays, not on the relay on the mesh.

### Reports on the relay on the mesh

*As built:* certificates from 3a, as below, and pruned past four periods
by the job that prunes operators' lists; reports and names from 3b, part
5, as below and in the notes after it.

Its write policy takes three more kinds of event, from any key, each of
the shape above: certificates (at most 8 tags, 4 KiB, no expiration),
reports (at most 56 tags, an expiration within 91 days, 32 KiB) and names
(at most 6 tags). It keeps the token keys of the certificates it takes,
and takes a report only if at least one of its tokens checks against them,
which RSA-PSS with SHA-384 checks in some 40 lines of Python, and a name
only if its proof checks against a report it has (BIP-340, which
`fips-exit` already has in Python). Its prune job
drops certificates older than 4 periods, and their keys; reports go at
their expiration.

**The exits carry reports there.** A phone on the mesh alone asks only the
relay on the mesh, and no report is sent there. Each run of `fips-exit
advert` asks its public relays for the reports of the last 30 days
(`"#t": ["fips-exit-report"]`), with their names and the certificates
they need, checks their tokens as the relay on the mesh does, and copies
those that check and that the relay on the mesh lacks, at most 500 a run,
as it carries its operator's list. A carrier cannot change a report or
make one. *To be tried:* that this fits in a run's 8 minutes beside the
advert's other work.

- *As built* (3b, part 5), the relay's policy (`relay/write-policy.py`):
  it reads reports and names as fips-exit-proto does, held to
  `vectors/reports.json` and `tokens.json`, and checks a token with
  RSASSA-PSS (SHA-384, MGF1-SHA-384, a salt of 48 bytes) and a proof with
  BIP-340, in Python of its own. What the relay holds it asks strfry
  (`strfry scan`, in its container; `RELAY_STRFRY` names another command),
  which is what strfry has whatever brought it, sync and import among
  them: the keys of the certificates of the last four periods of a
  report's exit, that exit's alone (an index lookup, some 25 ms), kept ten
  minutes and read again sooner where none of a report's tokens is of a
  key it knows, but not within five seconds; and, for a name, its report.
  The certificates it took itself count for a minute as well, and the
  reports it took for as long as it runs: strfry writes what it takes a
  moment later, and asks the policy about the next event from the same
  thread (its Writer), so a report sent right after its certificate, or a
  name after its report, checks without a scan. At most 120 scans a minute
  for reports and as many for names, apart, so that a stranger's names
  cost no report its check: past that, a report or name that needs one is
  refused as *cannot look up … now: try again later*. 10,000 exits' keys
  are remembered at most. Besides the shape,
  a name dated more than ten minutes ahead is refused, as other events
  are. Two bounds, counted in memory since the policy started, as the
  certificates' three key sets: 1000 report keys' reports of one exit a
  day (only the exit can make tokens of its own keys without paying, and
  could otherwise fill the relay with reports of itself), and three names
  to one report (a report key can sign a proof for any number of
  reporters). The prune job deletes reports past their expiration, which
  strfry 1.1.3 still held 150 seconds after (it was seen to), and names
  whose report the relay no longer has.
- *As built* (3b, part 5), the carrier (`fips-exit advert`, after the
  certificates): only where `ADVERT_RELAYS` names a relay on the mesh and
  a public one. It asks each public relay for the reports of the last 30
  days, up to 2000, paging with `until`; the certificates of their exits,
  by author; and the names of the same 30 days (`"#t":
  ["fips-exit-named"]`: a name is signed after its report's date, never
  before, so one query finds those of all of them). It checks each event's
  id and signature, reads it as the relay does, keeps of one report key's
  reports of an exit the newest, and keeps the reports one of whose tokens
  checks against a certificate of the last four periods, the names whose
  proof holds and whose report it keeps, and the certificates those need.
  Then for each relay on the mesh, with one connection for each step: what
  it has at the reports' addresses (author and `d`, 100 a request: a
  report it has a newer version of is not sent, where by id it would be
  sent and refused every run), the certificates it lacks of the reports it
  lacks (the newest 500 of those), those reports, and the names it lacks,
  by address again, of the reports it has now. Each batch goes at once and
  its answers are counted; a refusal is said with its reason. A public
  relay that fails after its first pages leaves what they brought. What it found
  and gave each relay is kept in the advert's state, as `reports`. BIP-340
  in `fips-exit` was moved to Jacobian coordinates for this: a check took
  some 90 ms in Python, now some 2 ms, held to BIP-340's own test vectors.
  *To be tried:* how much a run asks of the public relays once reports
  are many: every run asks for all of the last 30 days, as nothing in a
  filter says what was published since.

### What changes where, in order

| | What | Where |
| --- | --- | --- |
| 3a | Token keys, `tokens` in the terms, blinded messages in orders and channel payments, signatures in the answers, `token-keys`; the certificate signed, kept and published; the relay on the mesh takes certificates (released in 0.15.0) | fips-exit-payd, `fips-exit advert`, fips-exit-proto, the relay |
| 3b | Blinding and checking at purchase, kept tokens, *gave no tokens* in the history; `report`, sending; the exits carry reports; the relay on the mesh takes reports and names (released in 0.16.0; fips2go's part built, not released yet) | fips-exit-pay, fips2go, `fips-exit advert`, fips-exit-proto, the relay |
| 3c | Reports, names, *gives no tokens* and *changed its token keys* in `find` and fips2go's balloon (released in `find` in 0.17.0; fips2go's built, not released yet) | fips-exit-pay, fips2go, fips-ui |

3a has to be on the exits before a single token exists, so it is released
first. 3b and 3c may follow in one release.

### Decided with the user

Proposed here, and confirmed by the user on 2026-12-12:

- Token keys made from the wallet's seed, not kept with the fips key.
- A report only by the user's choice; `find` suggests it after a package
  not served.
- Exits carry all exits' reports to the relay on the mesh.
- `gives no tokens` also for a selling exit with no certificate, so an exit
  on an older release is shown so.
- Tokens for an onchain order only once its price has arrived in full;
  none through the form; at most 50 for a purchase, for a channel's tokens
  at a time, and in a report.
- A channel's tokens given for every 100 sat or more it paid, and at its
  close, rather than for each payment.
- Reports sent only from an hourly timer that talks to no exit.
- The relay on the mesh and the carriers take only reports whose tokens
  check.
- A name to a report only through a signer: the user's Nostr key never
  goes into `fips-exit-pay` or fips2go. The user rejected the other way,
  pasting a key into the app.
- Certificates without keys signed from phase 3's release on, for phase 4.

## Phase 4, as it is to be built

**Status: decided with the user on 2026-12-13; built in the order of
*What changes where* below. 4a, on the exits (the stamps, the relay on
the mesh's part and the exit's own figures), and 4b, what `find` shows,
are released in 0.17.0; 4c, fips2go's and fips-ui's, is built, not
released yet.**
*Age* and *What the exit says of itself* above say what phase 4 is for.
This is how it is to be built.

### Stamps

`fips-exit advert` stamps each certificate of the current period and of
the next, at its hourly run, on an exit with relays in `ADVERT_RELAYS`: one
on no relay could not send the proofs anywhere. One whose period ended more
than a day ago is not stamped, since it would not count. The stamps come
last in the run, after the certificates are sent and the reports carried,
with two minutes of their own: the hosts they wait on hold up nothing
else.

- **Sent.** The certificate's id, with a nonce of 16 random bytes after it,
  hashed with SHA-256, goes to the aggregators the OpenTimestamps client
  uses (`a.pool.opentimestamps.org`, `b.pool.opentimestamps.org`,
  `a.pool.eternitywall.com`, `ots.btc.catallaxy.com`: `POST /digest`), the
  same digest to each, at each run until two of them have it. The nonce
  keeps the calendars from knowing which certificate it is until its proof
  is published.
- **Waiting.** Each run asks the calendars named in the replies for what
  they have of the message waiting on them (`GET /timestamp/<hex>`, which
  says 404 until a block holds it), only those the OpenTimestamps client
  asks (`*.calendar.opentimestamps.org`, `*.calendar.eternitywall.com`,
  `*.calendar.catallaxy.com`), whatever else a reply names. What is waiting
  is kept beside the certificate, as `<period>-<key set>.pending`.
- **Checked.** A Bitcoin attestation names a block's height. The run asks
  mempool.space and blockstream.info for that block's hash and header: each
  header has to have that hash, a hash within the target it names, a target
  no easier than 2^180 (eight times Bitcoin's in December 2026, so that a
  header made up costs about a block's work), and the two have to be the
  same; and the message attested has to be the header's merkle root. An attestation that is not is refused, and its calendar not
  asked of again; one whose block the explorers cannot say is checked at
  the next run.
- **Kept and sent.** The proof, cut down to the one path from the
  certificate's id to the lowest block that holds it, as an `.ots` file of
  at most 4096 bytes, in an event as NIP-03 writes one:

  ```text
  kind 1040, by the exit's key, created_at the block's time
  ["e", <the certificate's id>]  ["k", "30078"]
  content: the .ots file, in base64
  ```

  Kept as `<period>-<key set>.stamp`, readable by anyone, and sent with the
  certificates to the relays in `ADVERT_RELAYS` that lack it, after them: a
  relay may take a proof only of a certificate it has. The exit now sends
  every certificate it keeps, not those of the last four periods: a client
  counts the exit's age from the first.
- **Read.** Only the operations the calendars write: SHA-256, append and
  prepend. A reply with another is not taken (RIPEMD-160, which the first
  proofs of 2015 used, among them).
- **Given up.** A stamp still waiting seven days after the day after its
  period. A block later than that day is kept, and said not to count.
- **NIP-03 is marked `unrecommended`**, as "vulnerable to one specific
  attack", which it does not name; the one discussed is that the proof
  covers the event's id, not its signature. For age that does not matter:
  the id holds the exit's key, so a proof shows that key existed by its
  block, and a client counts a certificate, and a proof, only signed by
  that key.

### The relay on the mesh's stamps (4a)

- It takes a kind 1040 event by the author of a certificate it keeps (or
  took a moment ago, before strfry wrote it), whose tags are that
  certificate's id as `e` and `k` = 30078 and nothing else, and whose
  content is an `.ots` file of that certificate's id, of at most 4096
  bytes, one path of SHA-256, append and prepend to one Bitcoin
  attestation, and nothing else; three of a certificate at most. It cannot
  check the block: it has no internet, and a client checks it. Which
  certificates it keeps it reads from strfry at most every ten minutes, so
  that proofs of certificates it does not have, however many, cost no
  exit's proof its check.
- It takes certificates of any period from 693, the first exits signed,
  rather than of the last four. It keeps those of the last four periods
  whatever their exit does, as before, and older ones while their exit has
  a current advert there, as it keeps an operator's list, three of a key
  and period at most, those with a proof first; and a proof while it has
  its certificate. An exit that comes back sends its own again. Its
  `strfry.conf` takes events of any age: strfry's default, three years at
  most, would refuse an exit's first certificate and its proof from 2029.
- Each exit sends its own certificates and proofs there, as to every relay
  in `ADVERT_RELAYS`.

### The exit's own figures (4a)

- `UPLINK_MBIT=` in the config, the operator's word, 1 to 100,000:
  `["uplink", "<Mbit/s>"]` in the advert, after `operator` and before the
  terms.
- *Up*, measured by the advert's own runs: each run that publishes keeps
  when it ran and whether it found the exit running, in
  `/var/lib/fips-exit/up.json`, the runs of the last 30 days. The time
  between two runs that both found it running, at most 90 minutes apart,
  was up; an hour without a run counts as down, as do the hours around a
  run that found it stopped. `["up", "<per mille>"]`, 0 to 1000, of the
  last 30 days, or of the time since the first run where that is shorter;
  not said before the first run is a week old. A run a minute late each
  hour loses nothing. A run is kept as soon as it has found whether the
  exit is running, before the settings the advert needs are read: an hour
  the exit ran was up, whatever kept its advert from being said. A clock
  set back loses no run kept already; one that was ahead leaves runs that
  count for nothing until it is that time.
- Both read by fips-exit-proto as optional (`uplink_mbit`, `up_permille`):
  a value out of bounds, or not written as the advert writes a number,
  says nothing, and the exit is listed without it, as with an operator
  that is not a key. Shown as the exit's word: *it says: 100 Mbit/s, up
  99.5% of 30 days*. The vectors in `payd/proto/vectors/advert.json` have
  the cases.

### Reading the age (4b, with 3c)

- `find` asks the relays for the exit's certificates and the proofs by its
  key (kind 1040), as it will for 3c, which reads the same certificates for
  *gives no tokens* and *changed its token keys*: 3c and 4b go together.
- A proof counts where it holds and is by the exit's key, its `e` names a
  certificate by that key that holds, its content is an `.ots` file of
  that certificate's id, read as above, with a Bitcoin attestation whose
  block's header has the message attested as its merkle root, and that
  block's time is no later than a day after the certificate's period.
- Block headers from mempool.space and blockstream.info, which have to
  agree, each header's hash within its target; kept for good, since a
  header does not change. A user's own node may come later. Where the
  headers cannot be had, the age is not shown, rather than shown unchecked.
- Shown: the day of the earliest block that proves a certificate that
  counts, and how many periods since the first that has one have one, the
  current period among them (*Age* above).
- *As built* (fips-exit-pay, `explorer` and `seen`): the proofs are asked
  with the certificates; each header is asked of both explorers by height
  (`/api/block-height/<n>`, then `/api/block/<hash>/header`), HTTP/1.0 over
  TLS, its hash the one named and its work within its target. Twelve
  blocks at most in a run, all at once, the rest the next time; a header
  is kept in `headers` in the state directory once its block is a day old,
  and checked again as it is read. A block an explorer says there is none
  of proves nothing; one that cannot be had keeps the age that needs it
  from being shown, and is said once. With `--json`: `age` (`since`,
  `first_period`, `certified`, `periods`), `age_not_shown`, and `says`
  (`uplink_mbit`, `up_permille`), the exit's own figures.
- *As built* (fips-exit-proto 0.10.0, `stamp`): `Proof::read` reads a
  proof's event as the relay on the mesh takes one, `block_hash`,
  `proof_of_work` (no target easier than 2^180) and `holds` check a header
  against it, and `age` counts the certificates that count, given the
  headers. Held to `vectors/stamps.json`, as the relay's reading of a
  proof and the script's checks of a header are.
- *As built* (fips-exit-pay's `headers` feature): `explorer` and the
  headers kept (`Kept::headers`, `keep_headers`, and `explorer::lasting`,
  which says which are a day old) without the rest of `find`, for fips2go,
  which asks its relays with a library of its own but reads and keeps
  headers as `find` does: the same explorers, the same checks, one place.

### fips2go's part (4c)

- An (i) after the name of a found exit, where there is anything of what
  others can see or of what the exit says of itself, opens a balloon
  (`InfoTips`, as Settings' do) with the same lines as `find`'s, and the
  history chip and its balloon stay the phone's own.
- *You follow them* where the user has given their npub in a field in
  Settings, as `NOSTR_NPUB` in `client.conf`: empty, no follow list is
  asked for.
- The second round of questions is asked once the list is shown, so that
  the list comes as fast as before and the balloons fill in after it.

### What changes where, in phase 4

| | What | Where |
| --- | --- | --- |
| 4a | Stamps, the relay on the mesh taking and keeping proofs, and the exit's figures in its advert (released in 0.17.0) | `fips-exit advert`, the relay, fips-exit-proto |
| 4b | Age and the exit's figures in `find`, with 3c (released in 0.17.0) | fips-exit-pay, fips-exit-proto |
| 4c | The same in fips2go's balloon; `UPLINK_MBIT` in fips2go's exit and fips-ui's exit page (built, not released yet) | fips2go, fips-ui |

4a is to be released before 2027-01-01: period 693 ends on 2027-01-02, and
its certificates count only where a block of 2027-01-03 or earlier holds
them. Released later, every exit's age would start in February.

### Decided with the user, for phase 4

Proposed, and confirmed by the user on 2026-12-13:

- The proofs in NIP-03's form, though it is marked `unrecommended`.
- A proof counted only signed by the exit's own key.
- Block headers from mempool.space and blockstream.info, which have to
  agree, with each header's proof of work checked.
- The relay on the mesh keeps an exit's certificates and proofs while it
  has a current advert of that exit, rather than four periods.
- The uplink as the operator's word; *up* measured by the exit's own
  hourly runs.
- 4a first, released before 2027-01-01; then 3c and 4b together; then
  fips2go.

And, for fips2go's part, on the same day: the balloon behind an (i) after
the exit's name, rather than lines in the list or the chip's balloon; the
user's npub from a field in Settings, rather than from the signer or not
at all.

## Operators that want to be known (phase 5)

A company that offers exits is chosen by its name, as a VPN provider is,
more than by any one exit's history: its reputation is its business, and
it wants its name on its exits. For that, and only by its choice, an
exit's operator can be known by a Nostr npub: the company's, which signs
one list of the exits it runs. Nothing here is asked of anyone else, and
nothing in it makes an exit without an operator look lesser.

What the [Web of Trust](web-of-trust.md) was withdrawn for still holds for
a person: whoever names themselves as an exit's operator ties their own
identity, in public and for good (old lists stay in relays' archives), to
whatever strangers send through it. A company has an abuse desk and
lawyers for that; a person running an exit at home does not need this,
and the docs that set it up say so first.

### The operator's list

An ordinary Nostr event, so that any signer can sign it:

```text
kind 30078 (NIP-78), by the operator's key
created_at  when it is signed
tags        ["d", "fips-exit-operator-list"]
            ["name", <up to 40 characters>]           optional, at most one
            ["about", <up to 200>]                    optional, at most one
            ["p", <an exit's key, hex>]               one for each exit, at most 100
content     ""
```

- **It says: these are our exits.** Replaceable: the operator's newest list
  is the only one that counts (of two of the same second, the one whose id
  is lower, as relays keep it, NIP-01). An exit is added by signing the list
  again with it, and taken off by signing it again without it, which counts
  as soon as a client has the newer list. No dates and nothing to renew,
  unlike 0.8.0's signature for each exit, which held until its date even
  once someone else had the exit's key.
- **Signed by the operator, never on an exit.** With whatever it signs
  Nostr events with: `nak`, a NIP-46 bunker, Amber, a browser extension.
  `fips-exit-pay operator` prints the list to be signed from the npubs
  given, dated after the newest list of the operator's that the relays
  have (a signer whose clock ran fast must not make a later list lose to
  an earlier one), and publishes a signed one to the default relays,
  checked first as a client will check it, and refused if it is not the
  newest. Any Nostr tool can do both, without that check.
- **Published where the adverts are,** to the default relays, from
  wherever the operator signs. The relay on the mesh among them, which a
  client without the internet asks, is reached only over fips:
  `fips-exit-pay operator` sends the list there too when its machine runs
  fips, as `find` asks it; otherwise the exits carry it there (*What the
  exit says*). An operator that takes an exit off, from a machine without
  fips, while none of its other exits is up, reaches clients that ask only
  the relay on the mesh once one of them is back, or once it publishes
  from a machine with fips; clients that kept the newer list are not
  fooled meanwhile.
- **The name and the note are the operator's word,** as an advert's are.
  Anyone can call a list *Example Networks*: the npub is what is checked,
  and the user judges it as any Nostr account, in their own client: what
  it posts, who follows it, its NIP-05. `find` checks none of that: it
  would ask a web server of the operator's choosing, or the user's follows.
- A list dated later than the reader's clock allows an advert's to be
  (`MAX_SKEW_SECS`, ten minutes ahead) is passed over, so that a list
  cannot be dated ahead to outlast the ones after it.

### What the exit says

```text
["operator", <the operator's key, hex>]       optional, at most one
```

Set by `OPERATOR=npub1…` in the exit's config, signed with the rest of the
advert: some 75 bytes more, in the mDNS record too, which brings a long
advert nearer to the 1500 bytes some Wi-Fi drops ([Being
found](being-found.md)). A tag of its own name,
not 0.8.0's `p` tag with `operator` in it: 0.8.0's clients would read that
as an operator's signature that does not hold, and say *operator not
confirmed*; every client passes a tag it does not know over.
`fips-exit advert show` says whether the operator's newest list names this
exit yet. fips2go's exit container and fips-ui's exit page get the same
setting.

**It carries its operator's list.** Each run of `fips-exit advert`, every
hour, asks the advert's relays for the operator's newest list, checks it
as a client does, and sends it, as it is, to those of them that do not
have it yet: the relay on the mesh above all, which the operator may not
reach. The exit cannot change the list, which the operator signed, nor
bring an older one back: a relay keeps the newest of an author's lists
(NIP-01), and a client the newest it has seen. A list that no longer names
this exit is carried too, and `fips-exit advert show` says so; so it does
when no relay has a list of the operator's at all, which the operator
then has to publish again. Nothing of it goes into the mDNS record.

### The relay on the mesh

Its write policy, `relay/write-policy.py` here with the job that prunes
(how to run a relay like it: [Running a relay on the
mesh](relay-on-the-mesh.md)), took adverts alone before phase 5 (kind
30078, `d` = `fips-exit`, an expiration within 31 days, at most 30 tags and
8 KiB). Beside them it now
takes lists, and its host prunes them (both in place since 2026-12-11):

- kind 30078, `d` = `fips-exit-operator-list`, from any key; the content
  empty; no tags but `d`, at most one `name` and one `about` (which clients
  cut to 40 and 200 characters, as the relay does not), and `p` (64
  lowercase hex digits, at most 100 of them); at most 110 tags and 16 KiB
  in all; no expiration needed.
- **Pruned.** An advert's expiration takes it off: three hours for an
  exit's, at most 31 days by the policy. A list has none, and operator keys
  cost nothing, so lists made up by the thousand would stay for good. A
  job on the host deletes, every day, each list whose operator no current
  advert on the relay names: one published in the last day whose
  expiration is still ahead, as an exit's are (strfry's `scan` and
  `delete`; strfry may hold an expired event a while). An operator whose
  exits are all down loses its list there while they are; the first run
  of one that is back carries it again.
- **Not older than what was pruned.** strfry forgets a deleted event, and
  old lists stay in archives: without more, a list taken off with an exit
  could be sent again, by that exit, once the newer one was pruned. The job
  keeps, for each list it deletes, its author, `created_at` and id (a line
  each, kept for good), and the policy refuses a list of that author that
  is older, by the order of *It says* above. The pruned list itself is
  taken again: the exits that name its operator carry it once they are
  back.
- **What it does not stop.** Exit keys cost nothing either: lists of
  made-up operators, each named by a made-up advert published every day,
  stay. Pruning makes that a cost of sending, not of storing once; a cap
  on lists, or on what one address may send, is the host's to add if it is
  seen.

Public relays keep lists, or drop them, by their own rules, as any event.

### Checking it, and what is shown

- **Both have to say it:** the exit's advert names the operator, and the
  operator's newest list names the exit. An exit that names a company
  which does not list it is shown as one that names nobody, and so is an
  exit a company lists without the exit naming it: neither can claim the
  other alone.
- **Asked after the adverts.** When an advert names an operator, `find`
  asks each relay a second question, on the same connection, for the
  lists (`d` = `fips-exit-operator-list`) of the operators that its
  adverts name, of those adverts that hold (signed, and not out of date),
  each under a subscription of its own. Not every list with the adverts,
  which would cost no second round: anyone can publish lists, and enough
  of them would crowd adverts, or a company's list, out of a relay's
  answer. Asked by author, a company's list cannot be crowded out, and the
  question says only what the adverts every client gets say. Fifty
  operators to a question, two lists each, for relays that keep older
  lists too; an operator that a full answer left out is asked again, ten
  questions at most, within the time a relay has for its adverts. Each
  list's signature is checked as an advert's is, its content has to be
  empty, and its form (at most one `name` and one `about`, at most 100
  exits; a list that breaks it is passed over), and the newest of each
  operator counts.
- **Each relay for its own adverts.** A relay is asked for the lists of
  the operators its own adverts name, not for those named on other relays,
  which would cost a round across all relays after the first. A list that
  reached a relay without the exit's advert is found there once the exit
  carries it to the relays it publishes to, within the hour, or once the
  organization publishes it to those.
- **Kept.** The client keeps the newest list it has seen of each operator
  it has shown as running an exit, beside what `find` notes as *seen*: a
  relay that still serves an older list cannot undo a taking off the
  client has already seen, and a client that reaches no relay, on a local
  network without the internet, still knows the link, as of the kept
  list's date. 100 operators are kept; when there are more, those shown
  longest ago go first, but never one that the newest advert of an exit in
  the client's own history names: the exit's word, signed with its key,
  decides, not the list's, which anyone can make name any exit, and one
  exit keeps one operator's list at most. The kept file says which exits
  name it (`runs`), and what each named, by an advert of which date
  (`named`): an older advert served again does not count, and the operator
  taking the exit off its list does not make the list one to drop while
  the exit still names it, which a relay with the older list would then
  undo. A history that cannot be read takes nothing away. Operator keys cost nothing, so made-up exits and
  operators that name each other could push out the list of an exit this
  client never used; an older list counts again then where no relay
  reached gives a newer one.
  A copy of the list in the advert was the first idea: it does not fit an
  mDNS packet once a company has more than a few exits, and a copy kept by
  an exit whose key someone else now holds would outlast the taking off.
- **Shown** under the exit, the operator's name as its word, and the npub
  in full, so that the user can look it up:

  ```text
    run by "Example Networks", npub1…
    run by "Example Networks", npub1… (its list of 2026-12-01; no relay reached)
    run by "Example Networks", npub1… (its list of 2026-12-01, kept here)
  ```

  The last two are kept lists: no relay was reached, or none gave a list
  of the operator's as new.

  With `--json`, `operator` (`npub`, `name`, `about`, `list_at`, `current`).
  `find --operator npub1…` lists only that operator's exits. The order of
  the list does not change for an operator: it is not a mark of quality,
  and an exit without one is not put after those with one.
- **Later:** what others can see, summed over an operator's exits (*12
  exits run by "Example Networks": 3 reports in 30 days*).

### Rather than

- **0.8.0's signature for each exit, with a date:** it could not be taken
  back before its date, and each exit's had to be signed again every six
  months. 0.8.0's design had decided against the list for costs this one
  answers: the mesh relay's policy is widened for it (and its lists are
  pruned every day), the exits carry the list there, the second question
  is asked only when an advert names an operator, and only for those
  named, the list is not added to the mDNS record (the advert's tag is),
  and a client without the internet uses the list it kept.
- **A domain** (a file served by the operator's web site, as NIP-05 proves
  a name): how a public domain is bound to a Nostr key is not settled
  practice yet. Decided with the user on 2026-12-11.
- **Follow distance** (the withdrawn Web of Trust's phase 2): it would
  send the user's npub and their follows to public relays. Not needed:
  the user judges the operator's npub themselves.

## Phases

| | What | Where |
| --- | --- | --- |
| 1 | The daemon's history, its counts split where the exit changes; `find` shows it, *worked for you* and *avoid*, sorts by it, and notes *known since* (released in 0.10.0) | fips-exit |
| 1b | *Served as paid*, and *avoid* for it (released in 0.13.0) | fips-exit |
| 1c | *Served as paid* of a package, once it is over, weighed in sat; the sat paid kept per package (released in 0.14.0) | fips-exit, then fips2go |
| 2 | The same in fips2go: its own history, the chip and the balloon (released in fips2go 0.20.0) | fips2go |
| 3 | Tokens at purchase in denominations, the period certificate with the token keys; reports, anonymous or named, weighed in sats, and *N reports* in `find` (how, in steps 3a to 3c: *Phase 3, as it is to be built*; 3a released in 0.15.0, 3b in 0.16.0, 3c in `find` in 0.17.0) | fips-exit, then fips2go |
| 4 | Age: period certificates stamped with OpenTimestamps and shown; the exit's own figures in its advert, shown as its word (how, in steps 4a to 4c: *Phase 4, as it is to be built*; 4a, the exits' side, and 4b, `find`, released in 0.17.0) | fips-exit, then fips2go |
| 5 | Operators that want to be known: the operator's list, `OPERATOR` and its tag, the second question, the kept lists, *run by* in `find`; each exit carrying its operator's list; the relay on the mesh's policy and its daily pruning. It does not wait for 3 or 4 (released in fips-exit 0.11.0, and in place on the mesh relay's host) | fips-exit and the mesh relay's host, then fips2go and fips-ui |

## Open questions

Each has the answer this design assumes until someone says otherwise.

- **Who reads the history.** The daemon's file names the exits the machine
  used, to whoever can read it. Assumed: as readable as the status file.
- **How long counts.** 90 days for the states, a year kept. Assumed.
- **What makes *avoid*.** Three sessions in a row not reached, on two
  days at least, so that a machine whose own connection was down for an
  afternoon does not blame the exit for it. The daemon cannot tell that
  from an exit that is down. Assumed.
- **What makes a package not served as paid.** More than a tenth of its
  time in use unserved, judged once it is over; *avoid* where those weigh
  more, in sat, than the packages served. Assumed.
- **Speed without asking.** Measured only when the user asked for much.
  An exit used for messages only shows none. Assumed: none is shown, not a
  low number.
- **Reports alone and *avoid*** (phase 3): see *Reports*. Assumed: they
  only warn.
- **Free exits** (phase 3): they sell nothing, so they give no tokens and
  cannot be reported; a token given for using one would cost a smear
  nothing. Assumed: a free exit has its age and the user's own history,
  and nothing else.
- **Few buyers** (phase 3): a report at an exit with few buyers in a period
  narrows to few. Assumed: the client says so when the user is about to
  send one at an exit it knows little of, and leaves it to them.
- **Witnesses for age** (phase 4): stamping costs nothing, so age shows
  that a key existed, not that it was offered in public. Others who stamp
  what they see on the relays could show the second, and would have to be
  trusted not to stamp what was never there. Assumed: none, until age is
  seen to be gamed.
- **Block headers** (phase 4): checking an OpenTimestamps proof needs
  Bitcoin's block headers. Settled: from mempool.space and blockstream.info,
  which have to agree (decided 2026-12-13); the user's own node may come
  later.
- **Larger operators** (phase 5): a list holds 100 exits. Assumed: an
  operator with more waits until one does. More lists of one operator
  would need their own rule for which of them counts, a question that asks
  for all of them, and the relay on the mesh's policy changed again.
- **The default public relays** (phase 5): *to be tried*, that they take a
  list of 100 `p` tags.
- **The RSA library** (phase 3): settled. `blind-rsa-signatures` 0.19 is
  on `rsa` 0.10, and RUSTSEC-2023-0071 (Marvin) lists `rsa` 0.10.0 and
  later as patched (checked 2026-12-12; *The token scheme* above). Still
  to be tried: how long a signature takes on a small server.

## Sources

- RFC 9474, RSA Blind Signatures; RFC 9578, Privacy Pass Issuance
  Protocols (its token type 2, publicly verifiable, blind RSA).
- OpenTimestamps (opentimestamps.org): timestamps anchored in Bitcoin
  blocks through public calendars; NIP-03, OpenTimestamps attestations for
  Nostr events.
- NIP-01's addressable events (replaceable by author and `d`), NIP-78
  (application data, the advert's and the list's kind).
- NUT-12 (Cashu): offline signature validation, and why it gives the
  mint the blinded message.
- nostr-vpn's exit ratings (`mmalmi/nostr-vpn`,
  `crates/nostr-vpn-core/src/paid_route_ratings.rs`): signed with the
  rating device's key, which is its fips identity, and counted from the
  user's follows.
