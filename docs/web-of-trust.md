# Web of Trust for exits: design

**Status: proposed (2026-12-05); the link between an exit and its operator,
and how many follows are counted, decided on 2026-12-11. Phase 1, the
link, is built in this repository (the script, `fips-exit-proto` and
`find`), in fips2go and in fips-ui. Phase 2, follow distance, is built in
this repository (`fips-exit-proto` and `find --from`); fips2go is to
follow.** This document says what Nostr
already has for trust, what of it fits an exit, and in which order it could
be built. What is marked *to be tried* is what the design rests on and
nobody has run yet.

## What this is for

An exit's advert proves one thing: that its author is the exit ([Being
found](being-found.md)). Everything else in it is the operator's word, and
the operator is nobody in particular: a fips key is made in a second, and
its advert can carry any name. `fips-exit-pay find` says as much ("What
each says is its operator's word"), and a user choosing between exits has
nothing else to go on. Yet the user trusts the exit with everything that
leaves through it and is not encrypted end to end, as with any VPN server.

This design lets a client show two things beside each exit:

1. **Who runs it:** the Nostr identity of a person (or a group) that says
   so, confirmed by both sides.
2. **Whether the user's own people know them:** the user follows the
   operator, or so many of the people the user follows do. Later, perhaps,
   whether those people vouched for the exit or warned about it.

What it cannot show is whether an exit logs or changes what it carries.
Nothing on Nostr can: a Web of Trust says who answers for an exit, not
what they do. A well-known operator can still log, be made to, or be
broken into.

## What Nostr has for this

Nearly every Web of Trust on Nostr starts from the follow graph: contact
lists (kind 3, NIP-02) say who follows whom, and trust is distance from the
user. What differs is where the reckoning is done and how it is published.
All the NIPs below are draft and optional.

| | What it is |
|---|---|
| Follow distance, reckoned by the client | Hops from the user's npub to someone, from kind 3 lists. Coracle ([`welshman`](https://welshman.coracle.social/app/wot.html)), Iris ([`nostr-social-graph`](https://socket.dev/npm/package/nostr-social-graph)), [wot-relay](https://github.com/bitvora/wot-relay) (a relay that keeps only its owner's Web of Trust), [nostr-wot](https://github.com/nostr-wot) (an extension, a TypeScript SDK and a Rust oracle for distances). |
| [NIP-85](https://github.com/nostr-protocol/nips/blob/master/85.md) Trusted Assertions | Providers reckon scores and publish them, signed: kind 30382 about a pubkey (`rank` 0–100, `followers`, `reports_cnt_recd`, …), 30383 to 30385 about events and other things. A user names the providers they trust in kind 10040, in public or encrypted. Providers: [Brainstorm](https://github.com/wds4/brainstorm) (GrapeRank), [Relatr](https://github.com/contextvm/relatr). Amethyst reads them. |
| [Vertex](https://vertexlab.io/docs/) | A service: personalized PageRank from a `source` pubkey, asked by a signed request on its relay, answered signed by its own key. Not NIP-85, on purpose. Zapstore uses it. |
| [NIP-87](https://github.com/nostr-protocol/nips/blob/master/87.md) mint discovery | Mints announce themselves (kinds 38172, 38173), as an exit does with its advert; users recommend a mint with kind 38000, its content a review; a wallet asks for the recommendations of the people its user follows. The nearest thing to what an exit needs. |
| [NIP-32](https://github.com/nostr-protocol/nips/blob/master/32.md) labels | Kind 1985: a label (`l`) in a namespace (`L`) on a pubkey, an event or an address. No convention for ratings. |
| [NIP-56](https://github.com/nostr-protocol/nips/blob/master/56.md) reports | Kind 1984 against a pubkey or an event: `spam`, `impersonation`, `illegal`, `other`, …; meant to be counted only from people the user trusts. |
| [NIP-66](https://github.com/nostr-protocol/nips/blob/master/66.md) relay monitors | Monitors probe relays and publish what they saw (kind 30166: `rtt-open`, …), and announce themselves (10166). No monitor is to be trusted alone; they are chosen by Web of Trust. |
| [NIP-53](https://github.com/nostr-protocol/nips/blob/master/53.md) participants | A `p` tag with a role and a proof: the participant's signature over the event's address, so that nobody is named a host without agreeing. |
| [NIP-45](https://github.com/nostr-protocol/nips/blob/master/45.md) COUNT | A relay answers with how many events match a filter, instead of the events: a number on the relay's word, nothing signed. |
| [nostr-vpn](https://github.com/mmalmi/nostr-vpn)'s exit ratings | nostr-vpn sells exits over fips too, with a tunnel of its own ([Paid exits](paid-exit.md), *Decided against*), and its clients rate them: kind 7368 (the Rating of `nostr-social-memory`), scope `vpn.exit`, a score from −100 to 100 of the exit's key, given by hand after using it or by the client after a probe, at most 30 days old, carried by its pubsub on the mesh. Counted only from the user and the people they follow, less those they muted; an exit's rating of itself is not counted. |

Attestation drafts that nobody but their authors uses (NIP-VA's kind
31000, attestr) are left out.

## What is already there

- **The advert:** kind 30078 (NIP-78), `d` = `fips-exit`, signed with the
  exit's fips key, valid for three hours and published every hour. Its
  tags are `fips-exit-proto`'s (`payd/proto`), which the exit's script,
  `fips-exit-pay find` and fips2go all use, held to
  `payd/proto/vectors/advert.json`. `fips-exit-proto` has no dependencies:
  it reads tags that its caller has taken out of the JSON. NIP-78's kind
  is for an application's own data: any application may use it, and each
  keeps to its own `d`, so that an event replaces only one of the same
  author and `d`. The advert has it from fips2go's exit advert, which came
  before this repository published one.
- **`Advert::read` passes over tags it does not know.** A tag added to the
  advert does not hide the exit from clients that are older than the tag.
- **`fips-exit-pay find`** checks each event's id and signature
  (`secp256k1`, `sha2`), keeps the newest of each author, and reads the
  same signed advert from mDNS (`ADVERT_MDNS=on`). fips2go fetches adverts
  in its shim (`shim/src/exitfind.rs`, with `nostr-sdk`) and reads them
  with `fips-exit-proto`. The exit's script checks signatures too
  (`schnorr_verify`).
- **The relay on the mesh** takes kind 30078 with `d` = `fips-exit` and
  nothing else, of at most 30 tags and 8 KiB. Its write policy lives on its
  host, not in this repository.
- **Neither client knows its user's Nostr identity.** A fips node's npub
  is a Nostr key, but a machine's: it follows nobody and nobody follows it.
  The same goes for every exit.

## Decisions

The link and the count of follows are decided; the rest is proposed.

| Question | Answer |
|---|---|
| Whose trust | The operator's: their personal npub. Not the exit's key, which has no graph and costs nothing to replace. |
| The link (decided) | Both sides say it, in the advert. The operator signs an event that says they run this exit, until a date six months ahead; the exit carries that signature in its advert. The exit ends the link by leaving it out, the operator by letting it run out. |
| The operator's key (decided) | Never on the exit. The operator signs with their own signer, every six months. |
| The signal | Follow distance from the user's npub, reckoned by the client: the user follows the operator, or *n* of the people the user follows do. Nothing past two hops. Shown as counts, never as "trusted". |
| How it is asked (decided) | Not by crawling the graph: the user's contact list, then the contact lists of the people in it that name a confirmed operator (`#p`), at most five per operator, one relay after another. Shown as a count up to four, then "5 or more". |
| Vouches and warnings | Later: NIP-32 labels in a namespace `fips-exit`, and NIP-56 reports, counted only from the user and the people they follow, less those the user muted: each author's newest about an exit, for 90 days. |
| Scores from a service | Later, if at all: NIP-85 `rank` from providers the user named in their own kind 10040. None by default. |
| Consent | A client asks nothing new unless its user gives an npub. Without one, it shows the link and nothing more. |
| Where the logic is | `fips-exit-proto`: the new tag, the operator's event as the text whose hash is signed, the rules, and the reckoning, as functions of events already checked, with no dependencies, held to cases. Each client keeps its own relay client and its own signature check. |

### Decided against

- **Trust in the exit's own key.** It has no follows and no followers, and
  a new one is free. A score of it measures nothing.
- **A link that the advert alone makes** (a `p` tag without the operator's
  agreement): any exit could name a well-known operator.
- **A list of exits that the operator publishes and replaces** (what this
  design proposed first). The operator could take a link back at once by
  publishing the list without it; but only where the newer list arrives
  (not on a local network without internet), and that matters only once
  someone else holds the exit's key. Against it: a second event per
  operator, the relay on the mesh's write policy widened for it, a second
  question on every search, and a second event in the mDNS record.
  Decided on 2026-12-11.
- **NIP-53's proof as it is:** the operator's bare signature over the
  advert's address, `30078:<exit>:fips-exit`. Signers make no such thing:
  browser extensions (NIP-07), bunkers (NIP-46) and signer apps (NIP-55)
  sign events and nothing else. And a signature over a fixed string holds
  for ever. Decided on 2026-12-11.
- **The operator's signed event as JSON in a tag:** JSON inside JSON, twice
  the bytes of its fields, and `fips-exit-proto` reads no JSON.
- **Kind 38000 (NIP-87's recommendation)** for vouches. The NIPs call it
  "Mint Recommendation"; a pull request to make it a general
  recommendation ([#2024](https://github.com/nostr-protocol/nips/pull/2024))
  has been open since August 2025, and the maintainers who answered it
  asked for a new kind instead.
- **A hosted service by default** (Vertex, or one NIP-85 provider). It
  would learn which exits every client looks at, from where and for whom;
  and its outage would hide the signal everywhere at once, as a few public
  relays' limits once hid the adverts.
- **Every follow counted** (every matching contact list fetched, in
  pieces of 100 authors): megabytes on every search when the operator is
  well known (*What the relays did*), to tell 40 from 50, which says no
  more than "5 or more" does. Decided on 2026-12-11.
- **COUNT (NIP-45) for the follows:** a few bytes, but a number on the
  relay's word that does not say who, from two of the six default relays.
  Decided on 2026-12-11.
- **The whole graph on the device:** the contact list of every account
  followed, often 10 to 100 KB each, for hundreds of accounts, on a phone's
  data or a router's flash. The reverse question (who of those I follow
  names this operator) gives the same answer for the operators at hand.
- **A score of fips-exit's own** (a number, a green tick): it would claim
  to know more than follows say.
- **The attestation drafts** (NIP-VA's kind 31000, attestr): nobody else
  uses them.

## The link between an exit and its operator

### What the operator signs

An ordinary Nostr event, so that any signer can sign it:

```text
kind 30078 (NIP-78), by the operator's key
created_at  when it is signed
tags        ["d", "fips-exit-operator"]
            ["p", <the exit's key, hex>]
            ["expiration", <unix seconds>]        NIP-40
content     ""
```

It says: I run this exit, until then. `created_at` is no later than the
reader's clock allows an advert's to be (`MAX_SKEW_SECS`, ten minutes
ahead), and `expiration` is ahead of the clock and at most 366 days after
`created_at`: so no event holds for more than a year from the time it is
read. `fips-exit operator` writes 182 days (six months). Nobody
needs to publish it: the exit's advert carries it, and only there does it
count.

### What the advert carries

```text
["p", <the operator's key, hex>, "", "operator", <created_at>, <expiration>, <signature, hex>]
                                                                 optional, at most one
```

A `p` tag, so that relays index it and a client can ask for the exits that
name an operator; the role in fourth place, as NIP-53 puts it. Only that
place is NIP-53's: what follows is not its proof, but what a reader needs
to rebuild the operator's event and check its signature. The event's id
is the hash of

```text
[0,"<operator>",<created_at>,30078,[["d","fips-exit-operator"],["p","<exit>"],["expiration","<expiration>"]],""]
```

where `<exit>` is the advert's author. All of it is hex, digits and fixed
words, so there is one way to write it. The tag makes the advert some 250
bytes longer.

The tag comes after `country`, in the one order every publisher writes.
Only a `p` tag whose fourth element is `operator` is the operator's tag,
and of those the first counts, as of every tag that may be there once;
other `p` tags are passed over.

### Signing it

The operator's secret key does not go onto the exit. Instead:

1. `fips-exit operator` prints the event to be signed, unsigned, as JSON:
   this exit's key, and an expiration 182 days ahead (`--days` from 1 to
   366).
2. The operator signs it with whatever they sign Nostr events with: `nak`,
   a NIP-46 bunker, a browser extension, or Amber on a phone, through the
   QR code `fips-exit-pay sign` draws.
3. `fips-exit operator <file>` (or `-` for standard input) takes the signed
   event back and checks it as a client will: the tags and content as
   printed, this exit's key, the dates (*What the operator signs*), the id
   and the signature. It keeps it in `/etc/fips-exit/operator.json`, and
   says whose npub signed it and until when.

No setting names the operator: the signed event says who they are.

Each run of `fips-exit advert` then writes the tag, when `operator.json`
holds an event for this exit that runs past the advert's own three hours;
otherwise the advert names no operator. `fips-exit advert show` shows the
operator and the date, and from 30 days before it warns, there and in the
journal. Signing again replaces the file, and nothing else changes. To end
the link, the operator deletes the file or lets it run out; the last
advert that names them runs out within three hours.

Nothing changes for relays: the advert is still one kind 30078 event, well
under the relay on the mesh's 30 tags and 8 KiB, and the mDNS record gets a
piece or two more (*to be tried*: that the default public relays take a
`p` tag of seven elements).

fips2go's exit container (`exit-node/advert.py`) and fips-ui's exit page
get the same: a place for the signed event, the date, and the warning.

### Checking it

A client, reading an advert with the tag:

- rebuilds the operator's event from it and checks its signature as it
  checks the advert's: `fips-exit-proto` gives the text to hash and the
  rules, and the client hashes and checks with what it already uses;
- takes the operator as the exit's when the signature holds, the dates
  are within their bounds (*What the operator signs*), and the key is not
  the exit's own: "run by
  <npub>, confirmed until <date>". Otherwise, or when the tag's fields are
  not a key, two numbers and a signature, it lists the exit as one that
  names no operator, with "operator not confirmed" beside it and without
  the npub: any exit can write any npub there, and showing it would make
  the link that the advert alone makes (*Decided against*);
- asks for the confirmed operators' profiles (kind 0), in one question
  after the adverts, and shows the name beside the npub, as the operator's
  word. NIP-05 is not checked: that would send a question to a web server
  of the operator's choosing.

An exit found only on the local network is checked the same way: the
advert in its TXT record carries the tag. Without internet, the name is
missing; the npub and the date are not.

## Follow distance

### What the user gives

Their npub, and only that: nothing is signed. `fips-exit-pay find --from
npub1…`, remembered per user beside what `fips-exit-pay` keeps
(`~/.local/state/fips-exit-pay/find.json`; `--from none` forgets it); in
fips2go, a setting under *Find exit nodes*.

### What the client asks

After the adverts, and only for confirmed operators (an exit can name
anyone, so the follows of an operator it merely names say nothing):

1. The user's contact list (kind 3) and relay list (kind 10002, NIP-65):
   `authors [me]`. Asked at once of the public relays that answered for
   the adverts, then of the user's own relays (the public ones of their
   newest relay list, for reading or writing, six at most); not of the
   relay on the mesh, which holds neither.
2. The contact lists of the people the user follows that name a
   confirmed operator, one relay at a time, the user's own first (they
   hold whom the user follows already): a filter for each operator not
   yet at five, `kinds [3]`, `authors` the people followed less those of
   whom a list that names that operator is at hand already (counted, or
   with a newer list that does not name them: a relay that keeps older
   lists would give that one again), in pieces of up to 1000, `#p` the
   operator, `limit` as many as are still to be counted. As many filters
   go into one question as hold 1000 authors in all, and ten at most; the
   questions of one relay go over one connection. A relay is asked again
   while it gives someone new for an operator still short of five, since
   five lists can be fewer authors (snort keeps several of one); then the
   next relay, until every operator has five or no relay is left. Each
   relay has the ten seconds `find` gives it for the adverts, and the
   round thirty in all; one that runs out of them, or refuses, counts as
   not asked. A user who is the operator is that, and nothing more is
   asked about them. The operators of the first 100 exits are asked about,
   and how many more there were is said.

Of each author, only the newest contact list counts. Every match is that
author's whole contact list, so the cap is what keeps a search for a
well-known operator from costing megabytes (*What the relays did*): at
most five lists per operator for each thousand people the user follows,
some 200 KB, and fewer where a relay gives one author's lists twice.

### What it shows

- **You** follow the operator (distance 1), or are the operator.
- **n you follow** follow the operator (distance 2), with n from 1 to 4,
  or **5 or more**.
- Nothing past that.

`find` shows it under the operator's line (`you follow them, and so do 3
you follow`; `5 or more you follow follow them`; `that is you`), and in
`--json` as `operator` (only when confirmed), `operator_name`,
`operator_confirmed`, `operator_until`, `followed_by_you` and
`followed_by_your_follows` (5 meaning five or more; both null where it is
not known). Exits whose operator is at distance 1 or 2 come first;
`--known` lists only those. fips2go shows the same under each exit.

### What it means, and what not

- A follow says interest, not trust. People follow thousands; distance 2
  through such a person says little. So the count is shown, not a word
  like *trusted*, and distance 1 is shown apart.
- It can miss, not invent: a contact list on a relay that was not asked is
  not counted, and a relay can hold events back but cannot forge them.
- Almost: a relay that keeps older contact lists (snort does) can answer
  with one that names the operator, when the newer one, which does not, is
  not asked for. An unfollow can then still count.
- A user with no Nostr identity, or one that follows nobody, gets the link
  and the operator's npub, which they can look up themselves.

### What the relays did (2026-12-11)

The default public relays, asked from the user's network for the people a
well-known account follows (202, and 1392 with two more such lists) who
follow another well-known account:

| Relay | `#p` on contact lists | Events per filter, at most | COUNT |
|---|---|---|---|
| nos.lol | no answer: the connection timed out | | |
| offchain.pub | refused the connection | | |
| relay.snort.social | complete | not reached (48) | unknown to it |
| relay.nostr.net | uneven: no end within 25 s for 202 or 250 authors, then 22 s for 500 and 5 s for 1392 | 100, without saying so | no answer |
| nostr.bitcoiner.social | complete | not reached (180) | answered |
| relay.primal.net | complete | 500, without saying so | answered |

*Complete* means the same authors as when every list was fetched and
looked through; relay.nostr.net's answers were cut at 100, so they could
not be checked so. The four that answered took 1392 authors in one filter.
Every match is a whole contact list, of 15 to 55 KB (36 on average at
primal): 0.6 to 3.3 MB per relay for 202 authors, and 2.7 to 23 MB for
1392. snort kept several lists of some authors (49 for 30). Where COUNT
was answered, its numbers were the same as the events'.

## Vouches and warnings (later)

- **A vouch:** kind 1985 (NIP-32), `["L", "fips-exit"]`, `["l", "vouch",
  "fips-exit"]`, `["p", <the exit>]`, a few words in the content. It says
  that the exit did what its advert says, for its author.
- **A warning:** kind 1984 (NIP-56), `["p", <the exit or the operator>,
  "other" | "spam" | "illegal" | "impersonation"]`, the reason in the
  content.
- Counted only from the user and the people they follow, less those the
  user muted (kind 10000, NIP-51, asked with their contact list): "vouched
  for by 2 you follow", "reported by 1 you follow".
- Of each author, only the newest vouch or warning about an exit counts,
  of either kind: a warning after a vouch takes its place, and a vouch
  after a warning.
- Not counted: those older than 90 days, since an exit changes; and those
  by the exit itself or by its operator.
- These rules are nostr-vpn's for its exit ratings (*What Nostr has*), with
  90 days for its 30.
- Writing them needs a signer: fips2go through a signer app (NIP-55,
  Amber); `fips-exit-pay vouch` and `report` print an unsigned event for
  any signer, as `fips-exit operator` does. The relay on the mesh would
  take kind 1985 in the namespace `fips-exit`, and kind 1984 that names an
  exit.
- **A vouch says in public that its author used the exit.** For something
  people use to keep their traffic to themselves, that is a real cost, and
  it is said before each one is signed.

## Monitors (perhaps)

As NIP-66 does for relays: a node runs `fips-exit-client check` against
exits now and then, and publishes, signed, what it found: answered over the
mesh, carried a packet, answered a name, and when. Its results count as far
as its operator is followed. It can check only the exits that carry it:
open ones, those whose list it is on, and paid ones only with a package.
Not designed further here.

## Scores from a provider (perhaps)

For a device that should not ask for contact lists (a router, a phone on a
metered network): the user's kind 10040 names providers of `30382:rank`;
the client asks those providers' kind 30382 with `d` = the operator, and
shows "rank 87 from <provider>". No provider by default, only those the
user named. Vertex answers questions instead of publishing, and would be a
second way in; not planned.

## Who risks what

- **A user who gives their npub** tells the relays it asks (public ones:
  the relay on the mesh holds no contact lists) that this address belongs
  to that Nostr identity, and which operators it looked at. The authors it
  asks about are the people it follows, which name it as well as its npub
  does. That ties a person's Nostr identity to where their node is, which
  nothing did before. Hence opt-in, and said where the npub is given.
  The second round is asked of one relay at a time, so a relay that is
  not needed for it is not told whom the user follows; the first is asked
  of all of them.
- **An operator** says in public that they run this exit, at this fips
  address, for as long as the exit publishes and their event holds.
  Complaints about the exit's traffic reach whoever pays for its address
  anyway; the link adds their Nostr identity. Hence optional.
- **An operator who loses the exit's key** (a machine sold without wiping
  it, a leaked backup, an exit broken into): whoever has the key can go on
  publishing adverts that carry the operator's signed event, confirmed
  until it runs out: six months by default, a year at most. The operator
  cannot end it sooner. That is the price of one event instead of two
  (*Decided against*).
- **A voucher** says in public that they used the exit.
- **An exit that names an operator who did not sign** is shown as one
  whose operator is not confirmed, without the npub it wrote, and with no
  distance. A confirmed operator's kind 0 name can be anything, so the
  npub is shown beside it.
- **Someone the user follows who follows carelessly** puts an impostor at
  distance 2. Hence counts, and distance 1 shown apart.
- **An operator's stolen key** confirms any exit, as with any Nostr
  identity.

## Known gaps

- None of it says whether an exit logs or changes what it carries.
- A link cannot be taken back before the operator's event runs out.
- On a local network with no internet, the link is checked (the advert
  carries it), and the distance is not, since no contact list is at hand
  (unless cached: *Open questions*).
- The user's contact list, and up to five more per operator, cost a phone
  data on every search.
- Contact lists on relays the client does not ask are not counted.

## Phases

| # | What |
|---|---|
| 1 | **The link.** `fips-exit-proto`: the operator's tag in the advert, the text whose hash the operator signs, the rules, and their cases in `vectors/advert.json`, which the script is held to as well. The script: `fips-exit operator` (print, take back, check), `operator.json`, the tag in each advert, the warning before it runs out. `find`: the operator, confirmed or not, until when, and their name. Then fips2go (its pin, its list of exits, its exit container) and fips-ui. Nothing for the relays. |
| 2 | **Follow distance.** `fips-exit-proto`: the reckoning, from contact lists already checked, and its cases (`follows`, `vectors/follows.json`). `find --from`, the second round, `--known`, the JSON fields. fips2go: the setting, the round in `exitfind.rs`, the lines under each exit. |
| 3 | **Vouches and warnings.** Reading them (from phase 2's people only); writing them as unsigned events for any signer; fips2go through a NIP-55 signer. |
| 4 | **Scores from providers**, if wanted: NIP-85 `rank` from the providers in the user's kind 10040. |
| 5 | **Monitors**, if wanted. |

Phases 1 and 2 are each worth having alone, and phase 1 needs nothing of
the user.

## Open questions

Each has the answer this design assumes until someone says otherwise.

- **The longest an operator's event may hold.** Long enough that signing
  is not a chore, short enough that a lost exit key does not carry the
  name for long. Assumed: 366 days at most, 182 written unless asked.
- **`p`, or a tag of its own, for the operator.** `p` is indexed; some
  clients notify the pubkey a `p` tag names, though few show kind 30078,
  and any exit can name anyone, a fake one too. Assumed: `p`, with the
  role `operator` and the three fields after it.
- **Signing from the exit.** `fips-exit operator` could ask a NIP-46
  bunker itself, which needs NIP-44 encryption in the script. Decided:
  printed, and signed elsewhere; `fips-exit-pay sign` asks a signer on a
  phone for it, over Nostr Connect, with NIP-44 in Rust.
- **The user's npub on the phone.** Typed, or taken from a signer app
  (NIP-55), which phase 3 needs anyway. Assumed: typed, in phase 2.
- **How far.** Two hops, or a third through the counts? Assumed: two.
- **Marked or filtered.** Assumed: marked and sorted first; `--known`, and
  a switch in fips2go, filter.
- **A cache** of contact lists, for a local network without internet and
  to spare data. Assumed: none at first.
- **The form of vouches and warnings.** NIP-32 labels and NIP-56 reports,
  or nostr-vpn's kind 7368 ratings with a scope of fips-exit's own.
  Assumed: NIP-32 and NIP-56, to be settled before phase 3. Kind 7368 is
  the *Fact Events* draft in its author's own repository
  (`mmalmi/nostr-social-graph`), with no pull request to the NIPs, used by
  that author's projects alone; NIP-32 and NIP-56 are in the NIPs, and
  common clients show NIP-56 reports, so a warning about an exit reaches
  people who never use one. Sharing the form would gain little: nostr-vpn
  rates its own exits, which ours cannot use, and carries its ratings on
  its pubsub on the mesh, which our clients do not read. Its ratings are a
  score from −100 to 100, averaged, where this design shows counts; and
  its operation links and snapshots are more to read than a few tags.
  To be asked again should Fact Events become a NIP, or a client list both
  projects' exits.
- **What a vouch names:** the exit (and so its author's use of it), or the
  operator (which a follow already does). Assumed: the exit, with the
  warning.
- **Kind 38000,** should NIP-87's pull request #2024 make it a general
  recommendation: vouches could be those instead. Assumed: not until it is
  merged.
