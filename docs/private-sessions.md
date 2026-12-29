# Private sessions

**Status: phase 1 is built,** in fips2go 0.23.0 (2026-12-29), but for two
things: the operator's guide names no small package yet, and the app does
not keep a session off the exit the last one used (*The exit changes with
it*). The rest is a design, and its last phase builds on fips v2 (*With fips
v2*). Written 2026-12-28.

Today an exit knows its buyer by one lasting npub: the one that bought, the
one that is carried, and the one its contacts know. This design takes these
apart. A *private session* uses the internet through an exit under a key
made for that session, paid for so that the exit cannot tell which earlier
buyer it is.

## What it is for

| Who | Learns today | In a private session |
|---|---|---|
| The exit | the user's npub, every session, every purchase | a new npub, one session, one small purchase |
| Nodes on the way | which two node addresses talk, always the same two | the same, but the user's is new each time |
| The mint | that the exit redeemed some coins | the same |
| Websites | the exit's address | the same; behind Mullvad, Mullvad's (*The exit's uplink*) |
| Direct peers | the user's IP address and npub | the IP address, and a new npub: **they can tell** |

It does not hide:

- **From direct peers.** An npub that goes and one that comes at the same IP
  address are the same user. A peer that is also the exit, or works with
  it, undoes everything here. So a private session is never linked
  directly to its exit.
- **From whoever sees both ends,** by time and amount. fips is not an
  anonymity network, and says so. Who needs one needs Tor.
- **What the apps say.** A login or a cookie names the user whatever the
  npub is.
- **Among few.** At an exit with two buyers, the new one is one of the two.

## The parts that are there

- **Packages open with a key, not an npub.** Whoever has it can put its own
  device in ([Selling access](selling-access.md), *Packages given away*).
  So buying and using are apart already, but not unlinked: one key names
  one package, and the exit sees every npub that joins it. The buyer's
  address is put in it too.
- **Ecash is blind.** The mint does not know which coins it signed for whom.
- **Blind signatures of the exit's own** are given at purchase, for reports
  ([Reputation](reputation.md), *Tokens at purchase*).
- **fips starts with a new key** if told to: an ephemeral identity is its
  default. fips2go gives its node the key it runs with
  (`Node::with_identity`), so it can give it another.

## A session

One session is one key, one exit and one purchase, and all three end
together.

1. Make a key. It is kept sealed until the session is over, as an order is
   answered only to the address that made it: with the key lost while the
   mint is slow, the money and the package would be too.
2. Join the mesh with it, through a peer that is not the exit.
3. Read the exit's terms.
4. Buy a small package with ecash, from this address. Where another client
   derives the same inner IPv4 address, the purchase is refused (`no-ipv4`)
   and nothing is paid: swap the coins at the mint, as the exit has seen
   them, and begin again with another key. The terms do not say so before.
5. Use it. Buy another when it runs low, or end the session.
6. End: the package's key and the session's are forgotten, once no order is
   undecided. Until then the session is ending, and not over.

**The key changes between sessions, never during one.** A change drops every
connection, and an app that reconnects at once under the new npub to the
same places shows the exit that the two are one.

**Nor does the lasting key use the session's exit around it.** The same apps
reconnecting to the same places, first under one npub and then under the
other, give the user away at the start and at the end. So the lasting
identity is not carried by that exit for six hours before and after, and
the app does not pick for a session the exit it uses otherwise.

**The exit changes with it,** picked at random from exits the user has
chosen, not from all there are. Anyone can run an exit, and more of them
means a greater chance of a bad one. fips2go 0.23.0 picks at random, or lets
the user pick, and does not look at which exit the last session had: whoever
has one free exit gets it again, and it can match the two by the places
their apps go back to.

## Paying: ecash first

The first version needs no change to fips-exit. The operator offers a small
package:

```sh
PACKAGES="100mb-3h:100MB:200:3h 1gb:1GB:1500:30 5gb:5GB:6000:90"
```

The price is the operator's. Older clients do not see a package sold by the
hour.

The exit cannot tell from the coins that two purchases are one buyer's,
**if the wallet keeps to these**:

- **No DLEQ proofs in the token.** With one, a coin carries its blinding
  factor (NUT-12). An exit that passed the mint's signatures on as change
  ([Paying with no internet](paying-offline.md)) could then recognise those
  very coins when they come back in a later session. `fips-exit-pay` drops
  them when it makes a token of change. fips2go's wallet did not: a coin
  that was change was matched to the purchase it came from (tried
  2026-12-28 on 0.22.0). From 0.22.1 on it takes them off every token it
  sends to an exit, a pasted one too.
- **Coins an exit has seen are not shown again under another key.** It
  refuses many orders with the token untouched (busy, paused, the mint
  away), and has read the coins by then. They are swapped at the mint before
  they pay for anything in another session. Where the mint cannot be
  reached, they wait.
- **The exact price, with no change,** where the coins allow it. Coins are
  split at the mint beforehand, not in the minute before the purchase.
- **No payment channel.** A channel is one buyer over its whole life.
- **No Lightning or on-chain order from the session.** Its payer can be
  known elsewhere. Such money becomes ecash first, at the mint.

What it costs:

- **The mint is asked for each purchase.** The service takes 10 tokens in a
  burst and then one every six seconds, for all buyers together. That is
  enough for a small exit, and not for a busy one whose buyers all come back
  each session.
- **The mint's fee,** and what is left in a package when the session ends.
- **No price for quantity,** as each purchase is small.

Tickets answer all three.

## Tickets

A buyer pays once for a large package and gets it as *tickets*: blind-signed
notes, each good for a fixed number of bytes at this exit, for whoever
brings it. The exit can check a ticket, and that it is new, but not which
purchase it is from.

### The ticket

The scheme is the report tokens' (RSABSSA-SHA384-PSS-Deterministic, 2048
bits), with the code that is there in `fips-exit-proto`. **The keys are not
the same ones.** A report token is worth nothing at the exit, and a ticket
is worth money: with shared keys, one could be passed off as the other.

```text
"fips-exit-ticket-v1"   ASCII
the exit's key          32 bytes (its fips npub, x-only)
a nonce                 32 bytes, random
```

- **No report key in it.** It belongs to whoever holds it.
- **One size, 100 MB, at first.** Sizes tell buyers apart; with one size all
  tickets of a period look alike. At most 50 are signed in one purchase, as
  with tokens, so a purchase is up to 5 GB.
- **A key for each period of 30 days,** from the wallet's seed under an info
  string of its own. A ticket is good in its period and the two after it. It
  shows in which period it was bought, and no more. That is 60 to 90 days,
  which can be less than the package's own term: the client shows the day
  the tickets end before it pays.
- **The keys are published,** in a certificate of their own on the relays
  (`d` = `fips-exit-tickets:<period>:<key id>`), and the client checks its
  tickets against that one, not against what the service says. Otherwise an
  exit could sign one buyer's tickets with a key only that buyer gets, and
  know them again. This is the reports' rule, for the same reason.
- **Two certificates in one period: no tickets are bought there** until the
  next one. The exit could name one key to one buyer and the other to
  everybody else. An honest exit that had to change its keys sells none
  until then either.

### Buying

```text
POST /v1/orders  {"package": "5gb", "token": "cashuB…", "tickets": {"key": "<id>", "blinded": ["<base64>", …]}}
```

- No package is made and nobody is put in one. The answer has the signatures.
- Ecash and Lightning will do: the exit may know the buyer, as it cannot
  know the tickets again. Not the chain: what arrives there may be a part of
  the price, which buys a part of a package today, and there would be no
  package to put it in.
- The blinded messages are kept with the order and signed once it is paid,
  as tokens are. The same request again gets the same signatures.
- Tokens for a report are given beside them, for the same price.
- `/v1/terms` says that tickets are sold, their size and their key. An older
  service refuses fields it does not know, so it is not asked.

### Using

```text
POST /v1/tickets  {"tickets": [{"key": "<id>", "nonce": "…", "signature": "…"}], "key": "<package key>"}
```

- Without `key`, a package is made for the address that asks, over after 24
  hours. With it, the bytes are added to that package, and its end moves to
  24 hours from then, also where it was over already. A session brings one
  ticket at a time, as it needs them: ten brought at once say that they had
  one buyer.
- **It is looked at as a purchase is,** before the nonce is written down:
  that the exit runs and is not paused, that it can carry this address, over
  IPv4 too, and that the package can take more. Refused for one of these,
  the ticket is still good. The exit has seen it, though: it is used in this
  session or not at all, but for `no-ipv4`, after which it is brought once
  more under the next key.
- **A ticket is good once.** Its nonce's hash is written down in the same
  transaction that gives the bytes. Brought again by the same address, it is
  answered with the same package, as its first answer may have been lost.
  Brought by another, it is refused.
- The mint is not asked, so it works while the mint is away.
- Wrong signatures cost a check each, which is cheap beside signing: to be
  measured. An address that sends them is slowed down. There is no limit for
  the service as a whole on them: one node could use it up, and shut out
  everybody who has paid.

### Traps

- **A machine restored from its seed has lost the list of used tickets.** It
  would make the same keys and take every old ticket again. So a service
  that starts with a seed but no `payd.db` must not take tickets under those
  keys: it moves to the next generation, and the tickets not yet used are
  lost to their buyers unless the operator makes good. That is worse than
  what a restore costs today, and the operator must be told when setting up.
- **The generation is lost with the same file.** A second restore would
  count from the start again and make keys that were used before. So the
  certificate says its generation, and a service without `payd.db` takes and
  sells no tickets until it has read its own certificates from the relays,
  or the operator has said the generation (noted beside the seed, as for the
  report keys).
- **An old copy of `payd.db` put back has an old list,** and nothing shows
  it. The operator moves the generation on after every restore of it, and
  the guide says so at the place where it says what to back up. *Open:*
  whether the service can notice by itself.
- **Tickets are the buyer's money, kept by the client.** fips2go keeps them
  sealed, as its wallet's seed. For a new phone to have them again, the
  nonces and the blinding secrets are both made from that seed
  (`tokens::blind` draws the second at random today, and needs a variant).
  It then makes the same blinded messages, and the service answers whoever
  sends them with the signatures it kept, from whatever address: without the
  secrets they are worth nothing.
- **They are paid ahead.** An exit that disappears takes the unused ones
  with it. Small packages risk one session's worth.

## The identity

### One node, another key (first)

fips2go stops its node and starts it with the session's key; ending the
session starts it with the lasting one again. While it lasts:

- **The user is not there under their lasting npub.** Contacts do not reach
  the phone, and it cannot sell. The app says so before it starts.
- **Nothing publishes the session's npub.** The node runs with Nostr off
  altogether, and mDNS and Bluetooth too. Its advert off alone is not
  enough: fips still publishes the list of its inbox relays (kind 10050)
  under the npub at start, and asks relays for messages to it. So fips2go
  has a setting of its own for a session (`private_session`).
- **It joins by a static peer alone.** A node with a new key, Nostr off and
  one peer that did not know it linked to it and took its place in the
  tree (tried 2026-12-28, two nodes on one machine). It dials out, so a NAT
  does not matter: on a phone, on mobile data alone, it was linked within
  seconds and stayed so over a change to Wi-Fi and back (the same day; an
  exit was tried over Wi-Fi only). fips2go joins by two public servers. Without
  Nostr, a peer that moved to another address is not found again, nor is
  one behind a NAT.
- **Peers that know the user by npub are not used.** An allow-list would
  refuse the new one. The user's own box at home would let the exit know
  them (next section).
- **Nothing of an earlier session is asked for:** no old package's key, no
  old order, no report from this node. The exit's history on the phone is
  kept as before, but what it asks an exit about is this session's package
  alone.

### With fips v2: many npubs at once

fips v2 brings ephemeral keys: a node makes a new one at any time, without
relying on one it has, as fips's developer has confirmed. One npub at a time
is then no limit any more, and phase 3 goes as far as that allows:

- **Several npubs at the same time,** the lasting one among them. Contacts
  and `.fips` stay with it, and the user is reached under it, while others
  carry the internet.
- **Several exits at the same time,** each under npubs of its own.
- **An npub and a payment of its own to each site.** Neither the npub nor
  the payment then says that two sites were opened by one user, at one exit
  or at several.
- **One exit to a site.** The DNS request for its name and the connections
  to it take the same route: the same npub, the same exit. With the name
  asked at one exit and the page fetched through another, two would know the
  site; so only one does. A site is all the names under one registered
  domain: `www.example.com` and `static.example.com` go together.

```text
        ┌─ npub 1, its payment ── exit 1 ── site A: DNS, then web
phone ──┼─ npub 2, its payment ── exit 2 ── site B: DNS, then web
        └─ npub 3, its payment ── exit 3 ── site C: DNS, then web
```

**The unit is then the site, and no longer the session.** A key still never
changes in use. It begins with the first DNS request for the site and ends
when the site has been quiet for some time, whether it was connected to or
only looked up. It does not end with the last connection: browsers close
those while a page is being read, and a new npub at the next click would
hide nothing.

**A site opened again later gets a new npub, at the same exit as before.**
With another exit each time, all of them would come to know it. This takes
the place of *The exit changes with it* above, and has its price: the one
exit can match the visits. The lasting npub is not carried by an exit that
the others use, then as now.

What it takes, and is still to be worked out:

- **Payments without a wait.** A purchase today is a trip to the exit, and
  one from there to the mint, for far more bytes than most sites need.
  Exact coins save only the split beforehand. Tickets (above) save the trip
  to the mint, but are of 100 MB, for 24 hours: this needs much smaller
  ones, and with that an answer to why there was to be one size.
- **What an exit takes.** Its service takes 10 tokens in a burst and then one
  every six seconds, for all buyers together, and one page can bring in more
  sites than that. Its daemon holds 16384 accounts, each till its package is
  over: here they have to end with the npub. Names a browser looks up in
  advance, and never opens, must not cost a purchase each.
- **Which site a connection is for.** The app sees an address, not a name. It
  has to remember which name an address was the answer to. An app can keep an
  answer for longer than the npub lasts that asked: its connection then gets
  a new one, at the site's exit. Two sites can be at one address. And a
  browser that asks a DNS server of its own, encrypted, shows fips2go no name
  at all: that server is then a site as any other, and its exit is not the
  one the page comes through.
- **Which exit a site has.** A list of sites and exits on the phone would be
  a history of all that was opened. The choice could come from a secret and
  the site's name instead, with nothing written down. When the secret
  changes, and what happens when a site's exit is away or taken off the
  list, is open: a second exit then learns of the site, or it does not open.
- **What still links.** The exit of a site can match the visits to it by
  time and habit, whatever the npub. A page brings in others, for pictures,
  scripts and counting: they are sites of their own, opened at one moment,
  and belong together to exits of one operator. A login that goes over two
  sites comes from two addresses, and some refuse that.
- **Links.** The peers see the user's IP address, and all the npubs behind
  it. Links of its own for each npub are too many and take too long; links
  they share must not show in the coordinates (next). How v2's keys do that
  is the first question for fips.

**Trap: the session's node must not sit behind the lasting one.** A node's
place in fips is its *coordinates*, the list of node addresses from itself
up to the root of the tree. They are sent in the clear when a session is set
up, and both the exit and every node on the way read them:

```text
session's node ── lasting node ── peer ── … ── root

what the exit reads:  [session, lasting, peer, …, root]
```

A second node on the phone whose only peer is the first would look
separate, and hand the exit the lasting node's address with each session. A
node address is a hash of the npub: anyone who has the npub can check it.

Two nodes with links of their own avoid that, at the cost of a second set of
links and their battery. That will do for one npub beside the lasting one,
and not for one to each site.

### The peer above

The same list names the session's peer, in the first version too. Through
the same peer every time, sessions have that in common.

- A peer with many nodes below it says little. The user's own box at home,
  or a friend's, says who it is.
- A new peer each time shows the user's IP address to more people. One good
  peer kept for long shows it to one: this is why Tor keeps its guards.

So: a few public peers with many nodes, kept for long, and never the exit or
a node of the user's own.

## The exit's uplink

With its clients' traffic leaving through Mullvad, websites see Mullvad's
address, and Mullvad sees the exit's, not the user's:

```text
phone ── peer ── mesh ── exit ── Mullvad ── website
```

- It is the operator's configuration, and works with any session.
- **`WAN=<the Mullvad interface>` alone is not enough.** It says by which
  interface clients may leave, and drops what goes out by another; it adds
  no route. The host also needs a rule that sends the tunnel's traffic there,
  while fips's own links stay on the normal uplink. Where the clients' names
  are looked up needs the same thought. *To be tried* before a guide says
  how.
- The exit's operator still sees where the traffic goes.
- **It is for free exits.** Mullvad's terms forbid offering a similar
  service through it. An exit that sells needs a provider that allows it. *To
  be checked with the provider before anyone sells this way.*

Whether an exit is behind such a provider could be said in its advert. It
would be the operator's word, as its country is.

## What the operator keeps

`FORGET_BUYERS=on` already takes a buyer's address off a package a week
after it was last live. For private sessions it should be on, though a buyer
cannot check that it is. That is why the parts above do not count on it: what
the exit cannot link, it need not be trusted to forget.

## Phases

1. **Private sessions in fips2go, paid with ecash.** One node with another
   key; the rules for tokens, peers and publishing. fips-exit is unchanged,
   but for a small package named in the operator's guide.
2. **Tickets,** if phase 1 shows the need: `fips-exit-proto`, the payment
   service, the certificate, then `fips-exit-pay` and fips2go.
3. **Many npubs at once, with fips v2:** the lasting one beside others,
   several exits, and an npub, a payment and one exit to each site
   (*With fips v2*). It needs tickets smaller than those of phase 2.

## Tests

- Two sessions against one service that keeps everything it is sent: no npub,
  address, package key, order, coin secret or blinding factor is in both. One
  buys with coins that were change in the other.
- The coordinates in a session's setup hold neither the lasting node's
  address nor one of the user's own nodes.
- While a session runs, the relays and the local network are told of neither
  npub.
- A purchase cut off by a kill of the app is found again under the
  session's key. A token refused untouched is swapped before another session
  pays with its coins.
- Tickets: one brought twice, by the same address and by another; two at the
  same moment; one refused for `no-ipv4` and brought again; one added to a
  package that is over; a stop between writing the nonce down and answering;
  one of another exit, of a period gone by, signed with a report token's key;
  a restore from the seed alone, twice; an old copy of `payd.db`, with the
  generation moved on; the tickets found again on a new phone.

## Questions for fips

1. v2's ephemeral keys, several at once in one process: do they share
   links, and what do the coordinates of each show of the others?
2. Can a node use relays to find peers without its npub being published
   there? With `advertise: false` its inbox relay list still is.
3. Must a session's setup show the exit the whole path to the root?

## Decided with the user (2026-12-28)

1. **Out of reach during a private session, in phase 1.** The lasting npub is
   not on the mesh meanwhile, and the app says so plainly before it starts.
   Both at once is phase 3.
2. **Tickets only if small packages prove too dear or too slow.** They are the
   larger part of the work, and bring money that a restored exit cannot
   honour.
3. **A session ends when the user ends it, or when its package is over and
   they do not buy again.** Never by a timer in the middle of use.
4. **With fips v2, an npub and a payment to each site** (2026-12-29):
   several npubs at the same time, to several exits. A site's DNS and web
   requests take the same route, so that only one exit knows it.

## Sources

In this repository: [Selling access](selling-access.md),
[Reputation](reputation.md), [Paying with no internet](paying-offline.md),
`payd/payd/src/orders.rs`. In fips, branch `next`:
`docs/design/fips-spanning-tree.md` (*Coordinate Computation*),
`docs/design/fips-session-layer.md` (*Self-Bootstrapping*),
`docs/reference/wire-formats.md` (*SessionSetup*),
`docs/design/fips-concepts.md` (non-goals). Cashu NUT-12 (DLEQ), RFC 9474
(blind RSA).
