# Paid public exits: design

**Status: all ten phases are implemented**, the tenth (payment channels)
in builds that ask for it. The pages in `docs/` say what the exit does
now: [Accounts and paid mode](accounts.md), [Being found](being-found.md),
[Selling access](selling-access.md), [Paying as it goes](channels.md) and
[Buying from a Linux node](buying-from-linux.md). The phone's side is in
fips2go 0.14.0: it finds paid exits and buys access at one, paid from a
wallet of the user's; an in-app wallet and paying by channel are there
behind build features. This document says what was to be built, in which
order, and what was decided against. Each phase arrived as its own pull
request and moved the parts it implemented from here into the README, its
pages in `docs/` and `SECURITY-REVIEW.md`; where building a phase changed
the design, the text here was changed with it.

## What this is for

Today an exit serves the clients its operator lists by hand
(`/etc/fips-exit/clients`). This design adds an **optional** second mode: a
public, paid exit.

- The exit announces itself on nostr, with its price and its country.
- Anyone on the mesh can buy access: a prepaid data package (1 GB, 5 GB, …)
  paid with Lightning, on-chain bitcoin or a Cashu token, or pay-as-you-go
  with a Cashu Spilman payment channel.
- The buyer of a package names the fips npubs that share it.
- The exit meters what each buyer uses and stops carrying when it is used up.

An exit that does not turn the mode on behaves exactly as it does now.

## Decisions

| Question | Decision |
|---|---|
| Where the shop lives | In this repository, self-contained: one node, SQLite, no separate backend. |
| The advert | fips2go's existing exit advert, extended: kind 30078, `d=fips-exit`, a new access word `paid`, and tags for price, payment methods, packages and country. |
| Lightning and on-chain | Through a Cashu mint the operator chooses. The exit runs no Lightning node and no bitcoind. |
| Pay-as-you-go | Cashu Spilman channels, including a payer in fips2go. Built last, behind a build feature that is off by default. |
| Buying on a phone | A native screen in fips2go and a web page served by the exit. Both use one API. |

### Decided against

- **Reusing fips-exit-gate as the shop.** It already sells packages (portal,
  BTCPay, phoenixd, guest npubs), but for SOCKS and WireGuard exits and with a
  Go backend and Postgres beside each exit. A public exit should be one
  install. Its data model, its idempotent settlement and its rule *never
  implement minting or blind signatures ourselves* are kept.
- **nostr-vpn's offer format** (kind 37196, `fips/paid-route-offer`).
  nostr-vpn sells exits over fips too, with nostr offers and Spilman channels,
  but its tunnel and its payment protocol are its own: its clients could list
  our exits and not use them. Its vocabulary is borrowed (price in msat per
  GB, a free allowance and a grace allowance, collect at 12 h and refund at
  24 h).
- **The fips service-record draft** (kind 37196 as a placeholder). It is not
  implemented, and nostr-vpn already uses that kind number for something else.
- **An own Lightning node on the exit** (phoenixd, BTCPay). Every paid exit
  would need that infrastructure. The mint gives an invoice instead; the
  price is that the mint holds the money until the exit sweeps it out.
- **A JSON control protocol for the daemon.** `fips-exitd` runs as root with
  one dependency; a hand-written JSON parser there is a larger surface than a
  strict line of words.
- **Channels first.** The channel specification is a draft that changed
  incompatibly in autumn 2026, and its two Rust implementations do not speak
  to each other (see *Channels*). Packages need none of it.

## What is already there

- **The payer is authenticated by the mesh.** fips rebuilds a packet's source
  address from the session's key, and the daemon already keys on that
  (`src/main.rs`, `Clients::admits`; `SECURITY-REVIEW.md`, *Untrusted input*).
  A TCP connection to the exit's mesh address therefore proves the caller's
  npub, with no login.
- **An exit advert exists, in fips2go.** `exit-node/advert.py` there publishes
  kind 30078 with `d=fips-exit`, `v=1`, `access=open|allow-list`, `name`,
  `about` and a NIP-40 `expiration`, signed with the node's fips key by a
  standard-library BIP-340 signer and WebSocket client. The phone reads it in
  `shim/src/exitfind.rs` and drops an advert whose access word it does not
  know. This repository published no advert yet ([Being
  found](being-found.md) has it now).
- **The daemon sees every packet with its client's address**
  (`from_mesh`, `from_tun`), which is where metering belongs. It counted
  packets for the whole exit then, not bytes per client (`Counters`); an
  account's bytes are metered since phase 4.
- **fips-ui drives this repository's script.** Its helper runs
  `fips-exit add <fd-address> [name]` and `fips-exit remove <fd-address>` and
  uses their exit status; its server reads `/etc/fips-exit/clients` itself
  and expects both programs under `/usr/local/sbin`. None of that may change.

## Architecture

```text
 client (fips2go / Linux)                      exit node
 ─────────────────────────                     ──────────────────────────────────────────────
 tunnel packets ───────────── mesh ──────────▶ fips-exitd   (root, libc only)
                                                 tunnel + DNS; new: accounts = byte meter + gate
                                                 new: control socket /run/fips-exit/control.sock
                                                        ▲ grant / members / usage
 HTTP to [exit fd…]:PORT ──── mesh ──────────▶ fips-exit-payd  (new, unprivileged)
   terms, orders, members,                       packages and orders (SQLite), Cashu wallet,
   channel updates, shop page                    mint quotes; later: channels
                                                        │ HTTPS
                                                        ▼
                                                 Cashu mint(s)
 nostr relays ◀── advert, signed with fips.key ─ fips-exit advert  (root script, on a timer)
```

Three rules hold it together.

1. **The root daemon stays small and knows nothing about money.** It learns
   only "this address belongs to account A, which may use N bytes".
2. **Every way of paying ends as the same thing:** bytes granted to an
   account. A package, a channel update and an operator's manual grant all go
   through one interface.
3. **The advert is a hint; the exit is the authority.** A client reads price
   and country from nostr, then asks the exit itself for its terms over the
   mesh before it pays. Nothing but the npub is trusted from an advert.

One configuration file, `/etc/fips-exit/config`, holds the mode, the country,
the prices, the packages, the mints and the relays. The advert and the terms
are both made from it, so they cannot disagree. The names of the settings are
fixed by the pull requests that add them.

## Metering and admission

### Accounts

Besides the static client list, which stays as it is and stays unmetered, the
daemon holds **accounts**. An account has three numbers: bytes granted, bytes
used towards the internet, bytes used towards the clients. An address is a
member of at most one account; several addresses may share one, which is how
a package serves several npubs.

- A member's packet is carried while `used_in + used_out < granted`. The
  counters only grow and nothing is ever subtracted, so no arithmetic can
  wrap round to "unlimited". The packet that crosses the line is still
  carried: the overdraft is one packet per thread.
- A packet is counted after it was written to the TUN, or sent to the client,
  successfully. A packet the daemon could not pass on is not billed.
- A static client always wins over a member with the same address or the same
  inner IPv4 address.
- A reload of the static list (SIGHUP, which every `add` and `remove` sends)
  rebuilds only the static part. The reload then replaced the whole table;
  it leaves the accounts in place since phase 4 (`State::reload`).
- Accounts live in memory. After a restart the table is empty and nobody but
  the static clients is carried, until the payment service has pushed its
  state again.

**Fixed before any of this:** `Clients::admits` accepted an IPv4 packet when
its inner source equalled `inner_ipv4(src)`, without checking that `src` was
the address that owns that inner address. It could not be used then,
because a second client with a clashing inner address was never on the
list; but a member admitted for IPv6 only (below) is exactly such a client,
and could have sent as the address's real holder. It checks that now.

### What is billed

The length of the inner IP packet, in both directions, for every packet the
daemon passed on.

- The daemon counts before the kernel's firewall decides. A packet to a
  destination the exit refuses (`BLOCKED_V4`, `BLOCKED_V6`, port 25) is
  billed and then dropped. The docs have to say so. One to a network the
  exit's host is on the daemon drops itself, unbilled.
- Nothing arrives for a client that it did not ask for: `to_client` in the
  script's table carries only established and related traffic.
- DNS through the daemon's resolver is answered for static clients and for
  members of an account that still has bytes, and is not billed. A client
  has 64 queries in flight at most, of 256 for the exit. Before, the 64 were
  for the whole exit, so one member could have used them all.
- A gigabyte is 10⁹ bytes. The amount due for `n` bytes at a price of `p`
  millisatoshi per gigabyte is `ceil(n × p / 10⁹)` millisatoshi.

### The control socket

A Unix stream socket, `/run/fips-exit/control.sock`, made by the daemon.
One command per line, words separated by spaces, one line in reply. Every
command carries totals, never differences, so that a command sent twice
because its reply was lost changes nothing.

| Command | Does |
|---|---|
| `put <account> <granted> <used_in> <used_out> <address,…> [until]` | Makes the account or brings it up to these values: each number is raised to the given one, never lowered; the members are replaced. The last word is its end, set when the account is made and afterwards only moved later. |
| `grant <account> <granted>` | Raises the grant to this total. |
| `until <account> <unix seconds>` | Sets when the account ends, whatever is left of its bytes, later or earlier; 0 for no end. |
| `members <account> <address,…>` | Replaces the members. |
| `drop <account>` | Removes the account and its members. |
| `usage [account]` | One line per account: granted, used in, used out, and its end. |
| `clients` | One line per client on the operator's list, if the operator has them counted (`CLIENT_COUNTS=on`): the bytes from it and to it. |
| `check <address>` | Says whether this address could be a member here, and whether it would get its inner IPv4 address. |
| `stat` | The daemon's start time as an epoch, the number of accounts, whether the resolver runs, whether listed clients are counted. |

- The epoch is how the payment service notices a restart: a new epoch means
  an empty table, and it pushes everything again, each account's end with
  its `put`: an account put without one has none, and one sold as time
  would be carried again until an `until` followed. A restart is routine, since
  the unit requires `fips.service` and restarts with it.
- Bytes used between the payment service's last `usage` and a restart of the
  daemon are forgiven. That is a few seconds of traffic, in the client's
  favour.
- Limits: a line is at most 4096 bytes; an account name is 1 to 64 of
  `[A-Za-z0-9._-]`; a number is digits only and at most a quarter of what a
  u64 holds, so that adding real traffic to it cannot wrap; an account has
  at most 32 members; there are at most 16384 accounts; four connections at
  once, each with a five-second timeout.
- A line the daemon cannot use gets `err <reason>` and the connection goes
  on. A line that is too long closes it. A socket that cannot be made is
  said loudly and the tunnel keeps running, as for the resolver today.
- The socket belongs to root in the first phase. The group that lets the
  payment service in arrives with that service.

What a peer on this socket can do: admit any fips address and give it any
number of bytes, read everyone's usage, drop accounts. What it cannot do:
touch or shadow a static client, name a file or a command, change a route or
a firewall rule. The payment service is therefore part of what decides
admission; if it is taken over, the exit is open.

### The inner IPv4 address

A client's inner IPv4 address has 22 bits of its fips address. Two addresses
that clash can be found in seconds, so on a public exit a clash is something
to expect and something an attacker can arrange.

- The first holder keeps the address. A later member with the same inner
  address is admitted for IPv6 only.
- `check` lets the shop tell a buyer before any money moves. fips2go sends
  IPv4 only, so for a phone "IPv6 only" means "not on this exit".
- A member holds its address only while its account exists, so the payment
  service must drop accounts that have run out or expired; otherwise the
  smallest purchase keeps an address for ever.
- An address that was given up is not handed to a different node at once:
  replies are routed by their destination alone (`Clients::route`), and the
  new holder would receive what was still on its way to the old one. It is
  kept for five minutes, and a member that waited for it has it within a
  minute after. A client put on the operator's list does not wait.

The real remedy is a wider inner address, or one the exit assigns, in a
second version of the contract with fips2go. That is outside this design and
is listed under *Known gaps*.

## Paid mode in the script

The script builds its routes, its nftables sets and the openings in the two
firewalls from the client list (`cmd_up`, `ruleset`, `fips_firewall`, `ufw`).
Members are not known in advance, and a root script should not run for every
purchase. In paid mode those per-client entries become static rules, and the
daemon is the only place where admission is decided.

- **The firewall stops being a second lock.** Today a packet from an unlisted
  node is dropped by fips's firewall before the daemon sees it. In paid mode
  tunnel packets (next header 4, 41 and 44) from any mesh node reach the
  daemon, and fragments from any node reach the kernel's reassembly.
- **IPv4 route.** `100.64.0.0/10` goes to the TUN as one route. That would
  also take the host's own traffic to that range, so `up` refuses to start on
  a host that has an address or a route in it (an uplink behind carrier-grade
  NAT, Tailscale). Before this, the README only advised against such
  hosts; `docs/how-it-works.md` still does, for an exit that is not paid.
- **IPv6 route.** One route for all of `fd00::/8` in table 5170, looked at
  only for packets of connections that came out of the tunnel. Those are
  marked there (one bit of the connection mark), and the routing rule reads
  the mark. The default mode's rule (`not iif lo`) would, with one broad
  route, capture every forwarded packet to any unique-local address; a rule
  for everything arriving on the uplink, which was the first design, still
  captured what a fips gateway forwards from its LAN into the mesh.
- **`add` and `remove` tell the daemon first.** In this mode `up` can stop
  at more things than before, and a removed client must be gone from the
  daemon's table even then.
- **Rules that need care in both modes:** the loop in `cmd_up` that removes
  stale routes must not remove the broad one; `fips_firewall` removes the
  drop-in when there are no static clients, which in paid mode would shut
  every member out; the `output` chain drops the kernel's port-unreachable
  answers only towards listed clients, and has to recognise them by the
  packet they quote instead.
- **DNS.** UDP port 53 is opened to the mesh only towards the exit's own
  address, and only while the daemon says its resolver runs. Otherwise
  whatever else listens on port 53 of the host would be exposed.
- **Mail.** TCP port 25 is refused to members, as fips2go's open exit does.
- `fips-exit accounts` shows the accounts and their usage. A command to
  grant bytes by hand comes with the payment service, which is what keeps
  usage across restarts.

## The advert

Kind 30078, `d=fips-exit`, `v=1`. The tunnel's contract does not change, so
the version does not either. A phone without the update drops an advert
whose access word is `paid`, which is right: it could not pay.

| Tag | Meaning | Limit |
|---|---|---|
| `["access","paid"]` | The new access word. | one |
| `["country","DE"]` | ISO 3166-1 alpha-2. The operator's claim. Allowed on `open` and `allow-list` exits too. | one, two capital letters |
| `["price","2000000"]` | Millisatoshi per gigabyte. | one, digits only, 1 to 10¹² |
| `["pay","bolt11","onchain","cashu","channel"]` | The ways of paying on offer. Unknown words are ignored. | one, eight words |
| `["port","5170"]` | The payment service's TCP port on the exit's mesh address. | one |
| `["mint","https://…"]` | Mints accepted. For filtering; a client never adopts a mint from an advert. | four |
| `["package",id,bytes,sat,days]` | The packages, so that a list can show a "from" price. | eight |
| `["package-seconds",id,bytes,sat,seconds]` | A package whose term is in seconds (600 and up): an exit that serves for hours, as a phone does. A reader from before it passes it over, and so is never sold one. | eight, with the others |

`name`, `about` and `expiration` stay as they are. An advert that says `paid`
and lacks a price, a port or a known way of paying is not shown. A number
is written one way: digits, no sign, no zero in front. A mint is compared
by its bytes, so one mint written in two ways is two.

`fips-exit advert` publishes it on a timer. It is a port of fips2go's
`advert.py`: root reads `/etc/fips/fips.key`, so the node's key never comes
near the payment service. Building and checking the tags is a small Rust
crate in this repository, `fips-exit-proto` (`payd/proto`), with its cases
in one JSON file. The Python publisher is tested against that file, and the
payment service and fips2go's shim are to be, as the three implementations
of `inner_ipv4` are held to one set of vectors today.

The tags of a paid exit are specified and tested on both sides, and the
script writes them while the payment service sells; until then, and with
`ACCESS=paid` too, the advert says `allow-list`, with the name, the note
and the country.

The country is what the operator says. A client can compare it with where
the exit's address is seen from once it is connected; nothing here does that
for it.

## The payment service

`fips-exit-payd`: Rust with tokio, in a Cargo workspace of its own under
`payd/`, with its own lockfile. `fips-exitd` keeps its one dependency and
its release profile. It runs as a fixed unprivileged user under a sandboxed
unit and listens on the exit's mesh address only.

### As a library

The service is a library (`fips_exit_payd`), and `fips-exit-payd` is the
daemon on top of it: an app that is an exit of its own, a phone that sells
its internet (fips2go's `docs/selling-internet.md`), links the same code.
What ties it to this exit is one interface, `Carrier`: the epoch, the
usage, `put`, `drop` and `check` of the control socket above, typed.
`ControlSocket` is the daemon's, a connection for each command so that
the operator's tools find one of the four free; an app gives its own
forwarding's. `Service::start` opens the store and the wallet in a
directory and starts the background (the carrier kept as the store says,
the wallet, the token keys, what an earlier run left open);
`Service::connection` answers one connection over any stream, from the
peer address the mesh vouches for; `Service::command` answers one of the
operator's commands as the operator's socket does. A service dropped
stops its background. A phone keeps no more of its buyers than it needs:
`FORGET_BUYERS=on` takes their addresses off what stopped a week ago
([Selling access](selling-access.md), *What is kept of a buyer*). Paying
a BIP-353 name is the `bip353` feature, on by default: a build without it
(and without its DNSSEC prover) refuses a `₿` name in `SWEEP_TO` when it
reads the config.

A carrier that serves for a while only, and up to so many bytes (a phone
selling for a session, until a time and within its mobile data), says so:
`Carrier::room` gives a `Room`, when it stops carrying anybody and how many
bytes it may still carry; the daemon's has none. Under a room:

- **Only what fits is offered.** A package is in the terms, the advert's
  terms and the buy form only where it would end by the room's end though
  granted 5 minutes after it is ordered, and its bytes fit with all that
  is owed: what every live package may still use, and what every order not
  yet paid is for. One added to a package is judged by that package's end,
  and with what is left of it where its time is over (a top-up brings that
  back): so the form on a package's page offers what fits on it. An order
  is checked again in the transaction that writes it down, so two at once
  cannot both take the last of it. One that does not fit is refused as
  `no-such-package`, its token untouched.
- **Nothing ends past the room**, however late it is decided: a package
  whose order is settled late (its mint slow), or whose address is paid
  into late, ends with the room.
- **No invoice and no address.** Each could be paid into after the
  carrier stops: a token pays, or a channel.
- **A channel ends by the room's end.** One is offered while it can have
  its two hours before then, with 20 minutes for its payer to choose
  within: the terms' `life_most` is what is left of the room, less 5
  minutes, and `capacity_most` no more than the bytes not owed yet cost.
  One that would expire after the room's end is refused, and so is one
  that is to pay into a package that ends later (`until`, in the channel's
  terms, says when the room ends). The channel's view says
  up to where it can be paid now (`balance_most`); a payment past that is
  refused with `no-room`, the balance as it was, and the client's next
  payment goes on from there. A channel is taken to the mint half an hour
  before it expires at the latest, as any, so before the room's end.
- **Where the carrier stops sooner**, the app has them all closed first,
  while the mints can be reached: from `Service::close_channels` on, no
  channel is opened and no payment on one taken, and it says how many that
  were paid into are not in the wallet when its time is over (what is on
  its way into the wallet then has 5 seconds more). Those are
  tried again by the next run, until a day past their expiry; from the
  expiry on their payer can take everything back.
- **A pause gives back no time past the room's end**: what it took past
  it is lost to the buyer, as with any exit that stops.

### What a client asks it

- `GET /v1/terms`: the price, the mints, the packages, the ways of paying
  that work right now, and for the caller: whether its address can be served
  here, its packages and what is left of them. Packages whose term is in
  seconds are listed apart, in `packages_seconds` (`{"id", "bytes", "sat",
  "seconds"}`), where an older client does not look; an order of one says
  `seconds` in place of `days`.
- `POST /v1/orders` and `GET /v1/orders/{id}`: buy a package. The answer is a
  Lightning invoice, an on-chain address, or a request for a token.
- The members of a package: added and removed by whoever holds the package's
  key, which the buyer receives with the order: in the answer to a token,
  and for an invoice by asking for it once that is paid
  (`POST /v1/orders/{id}/key`).
- `POST /v1/channel`, in a build that takes channels: open a channel, send
  an update, ask for it to be closed; `GET /v1/channel/<id>`: what it is.

While the exit is paused (*Pauses*, below), `/v1/terms` says `"paused":
true` and names no way of paying, the caller's package says the standing
`paused`, and a channel's view says `"paused": true`.

The same service renders the shop page: plain HTML made on the server, no
JavaScript, no fonts or scripts from elsewhere, the invoice as a QR code
drawn as SVG.

### Packages and members

A package has a size, a price, a lifetime and a key. The key is what manages
it. The source address alone is not enough for that: any app on a phone can
reach the exit from the phone's address, and so can any web page open in a
browser that is routed into the mesh.

An address is a member of one package at a time. So that nobody can be shut
out by being added to a stranger's empty package, an npub that connects from
its own address can always remove itself, or move itself to a package whose
key it has.

A package is not refunded. What is left when it expires is gone.

### Pauses

An exit can pause (`fips-exit pause`, and `resume`): a phone that sells
for a few hours does on low battery, off its Wi-Fi, or with no uplink.
Paused, it carries no package and sells nothing: an order, a channel
opened or funded, or a payment on one is refused with `exit-down`, which
clients from before pauses take as a refusal before anything reached the
mint. Each package that was live then is *paused* (its standing in
`/v1/terms`), and so is one that comes to life in the pause (given,
topped up, or paid for on the chain): when the exit goes on, each one's
end moves later by the time it was held, from the pause's start or from
when it came to life. Time added in a pause counts from then too.
Buyers' clients count that time apart, neither served nor unserved, and
show how often an exit paused (docs/reputation.md, *By package*).

### Money in

All of it arrives as ecash in the exit's own wallet, at a mint the operator
chose.

- **Lightning.** The service asks the mint for a quote (NUT-23) and shows the
  invoice, once it has read it and found it to be for the price exactly.
  When the mint says it is paid, the service mints the ecash and only then
  grants the bytes. What is paid after the invoice has ended is lost to
  the payer, so the page shows the end where it cannot be missed.
- **On-chain.** The same with an on-chain quote (NUT-30), offered only when
  the mint offers it. Deposits are credited as the mint confirms them. A
  deposit that arrives after the quote has expired is lost to the buyer, so
  the page shows the expiry where it cannot be missed. An address names no
  amount and what is sent to it cannot be refused, so the price is not a
  condition here: what arrives buys at the package's rate, whatever part
  or multiple of the price it is, and what arrives later at the same
  address is added to the same package. An order ends when the mint's
  quote does, and two days after it was made at the most.
- **A token.** Accepted only from the operator's mints. Its value after the
  mint's fee is checked against the price before it is swapped; a token that
  is too small is given back untouched, and so is one worth over a tenth
  more than the price, since nothing is given back afterwards.

A way of paying is offered only when the mint's own description
(`/v1/info`) says it can do it.

### Money out

`fips-exit wallet` shows the balance, hands out a token, or pays a Lightning
invoice from the wallet. The service can sweep the wallet to a Lightning
address of the operator's above a threshold, and stops selling above a cap.
A wallet on a server is protected by holding little. Encrypting it with a
key on the same disk would protect nothing.

Nothing reached from the mesh takes anything out. What leaves does so on
the operator's word, over the service's own socket, or by the operator's
config (`SWEEP_TO`, `SWEEP_ABOVE`); `WALLET_CAP` is the most a mint's wallet
may hold before nothing more is sold there, half a million sat unless the
config says otherwise. Each withdrawal is written down before the mint is
asked, with the most it may cost: a token under the name the wallet keeps
it by, a payment under the mint's quote. So after a stop it can be said of
each whether it happened; one whose end is not known counts as gone, and
the mint is asked until it says. What the wallet holds at a mint is what
was sold there less what left it, and that sum is what tells, after an
answer of the mint's was lost, whether the wallet has to count again from
its seed. A token that is out is kept in the service's store, with its
text and its proofs: the wallet's file forgets one when the wallet puts
itself right, and what is out must be listed, asked about, taken back and
kept from the wallet's own whatever that file remembers. For sending on,
the address's host is asked for an invoice (the only thing asked of anyone
but a mint), the library checks it against the amount, and a mint that
wants more than a twentieth and 20 sat for paying it is not paid by
itself.

### State, and what a crash may not break

Two SQLite files, the wallet's and the service's. Nothing assumes that a
change to both happens at once.

- `orders`: one per quote at a mint, or per token.
- `credits`: one row for every receipt that was realised, with a key that
  can exist once: the quote, the hash of a token's proofs, or a channel and
  its balance.
- `packages`, `members`, later `channels`, `withdrawals`.

There is one place where an order is settled, a reconciler. It grants only
what is in the wallet. If the process dies after an invoice was paid and
before the ecash was minted, the next start mints it and grants it. The
service is the truth about accounts, and pushes them to the daemon whenever
the daemon's epoch has changed.

For a token, "in the wallet" has two grounds and no third. Either the wallet
took the token without a hitch; or, after an answer of the mint's was lost,
the mint says both that it signed what this wallet asked for in exchange
(NUT-09) and that the token's proofs are spent (NUT-07): one exchange does
both at once. Neither alone will do. Spent and not signed is a token its
sender spent elsewhere first, which is all the wallet library can find
after a lost answer, and why its conclusion is not gone by. Signed and not
spent is a wallet whose file is behind its seed's use, asking for what the
mint signed before. So an order is written down before its token goes to
the mint, what the wallet asked the mint to sign is kept before the wallet
is let to finish anything, and a mint is accepted only if it offers NUT-07
and NUT-09. An order that is neither signed nor spent is asked about for
ten minutes, and for as long after that as the wallet may still be asking
the mint itself, and then forgotten.

What leaves the wallet can be cut off too. A sum it has no proofs for is
exchanged at the mint first, and always as a thing of its own, before the
token or the payment it is for is begun. Inside those, the wallet library
(cdk 0.18.3) would hold the proofs in their name: after a lost answer it
finishes the exchange, gives up the token or the payment, and with that
gives back the proofs the mint took. By itself, an exchange that was cut
off holds only its own proofs back, until the mint says what became of it:
the same request is sent again, and where that is refused, the mint is
asked which of the proofs are spent (NUT-07) and what it signed for them
(NUT-09). It is undone on the mint's own word, or where the mint knows
nothing of it an hour after it was last asked for: a request that was not
answered may still arrive. `payd/coins` does that, and picks what is spent;
what the mint took for such an exchange is a withdrawal of its own. After
each start, and after the library may have given something up, the mint is
asked which of the wallet's proofs are spent, and those are struck off:
before something leaves the wallet, or else by itself, a few seconds each
minute, so that no buyer waits for it for long. A mint that does not say is
asked again a quarter of an hour later.

For an invoice there are two grounds as well. Either the mint said the
invoice is paid and the wallet then minted for its quote without a hitch;
or the mint says the quote is minted, which it does only for the wallet
that knows the quote and holds the key it is locked to (NUT-20), so what
was minted is this wallet's and is found again from the seed. An order is
written down before its invoice is shown to anyone, with the quote and its
key, so that the order alone is enough to claim what is paid whatever
becomes of the wallet's file. It is given up only when the mint, asked ten
minutes after the invoice has ended, says it is not paid; until then it
waits, across restarts and while its mint is away. An invoice is shown to
its buyer only while it can be paid: not one that ends within a minute, and
not once it has ended. The mint is asked about one invoice at a time, at
most every three seconds: about one whose buyer is asking, every other time
about whichever was not asked about for longest, and more seldom about one
the older it is. The package an
invoice buys has a key nobody was shown: its buyer, from the address that
ordered, asks for one, and each key asked for replaces the one before.

The wallet's seed is 24 words (BIP-39) in a file of the service's own. What
the wallet asks a mint to sign follows from the seed and a counter in the
wallet's file, so the two belong together: a start that finds the seed and
no wallet file counts again at the mints what the seed has there (NUT-13;
and looks further on than that afterwards, a few hundred each minute, for
what 0.18.0 or an earlier version may have put there: `further-…` beside
the wallet's file, until it is done),
a wallet's file with no seed is not started on, and a wallet's next requests
are asked about at a mint before anything is sold there, in case its file
is an old one.

### What it has to hold against

- The `Host` header must be the exit's name, `<npub>.fips:<port>`: not its
  bare address, which is reached only by way of the name. Requests that change
  something must be JSON, or come from the page itself (`Origin`,
  `Sec-Fetch-Site`). The source address is ambient authority, like a cookie.
- Limits on headers and bodies, on connections for the whole service and per
  source, and a rate limit. Limits per address stop nobody who can make new
  npubs; the limits for the whole service do the work.
- If the service is taken over, the attacker has an open exit and the
  wallet. They do not have root, the node's key, or the static client list.

### Channels

A Spilman channel lets a client pay as it goes. It locks ecash at a mint so
that it can be spent by client and exit together, or by the client alone
after an expiry. The client then signs, again and again, a larger share for
the exit: a channel id, a balance and a signature, a few hundred bytes. The
exit checks each update without asking the mint and redeems the last one
before the expiry.

It is built last, for these reasons, all as of 2026-11-27.

- The specification is a draft (cashubtc/nuts pull request 296), last changed
  on 2026-11-06, and it has changed incompatibly: the way a channel id is
  derived was replaced with no migration.
- There are two Rust implementations and they do not speak to each other.
  Upstream (`SatsAndSports/cashu_spilman_channels`) needs its author's fork of
  the Cashu library, pinned by commit. nostr-vpn's (`nvpn-cdk-spilman`) pins
  an older `cashu` than the wallet library needs, and says of itself that it
  is not an upstream release.
- Whether a mint handles the locks a channel needs (both signatures before
  the expiry, the client alone after it) cannot be read from the mint's
  description. Mints have had bugs there.
- **A channel protects the payer only when the mint is not the operator's.**
  With the operator's own mint the operator can keep the money either way.

So: the code sits behind a build feature that is off by default. It is
pinned to one exact revision, which the terms name, and a client that has a
different one does not open a channel. That revision is the draft's own:
the commit of pull request 296 of 2026-11-06 (`0b8830630f61`), in its
ordinary way to commit, which asks nothing new of a mint. Its other way
("rerandomized") needs a mint extension that is itself a proposal (pull
request 463), and is refused.

**The draft is implemented here, in `payd/channel`, and neither of the two
libraries is used.** Upstream's is 34 000 lines that say of themselves that
they are early alpha, and it is built on its author's fork of the Cashu
library, pinned by commit: every build of the payment service would fetch
that fork, with the feature on or off, and a service that holds a wallet
would have two Cashu libraries in it. nostr-vpn's is a revision behind.
What a channel needs of both ends is small beside that (how its name, its
outputs and its keys follow from its parameters, what is signed, what is
checked), and the draft comes with vectors for every step of it, to the
hash of what a closing swap's signatures are of. `payd/channel` is that,
some 600 lines on the Cashu library the wallet is of: the blind signature's
arithmetic and its proofs (NUT-12) stay that library's. Its tests are the
draft's vectors, and a real mint, which is asked what it says to each of a
channel's swaps. Upstream's source was read where the draft leaves
something open: a key whose point is odd is negated before it is hidden, as
a BIP-340 signature does, and a fee of a whole unit or more for an input,
at which the draft's least funding can be too little, is not something
upstream takes at all; here the next amount that covers the capacity is
locked, up to a fee of ten units for an input, beyond which no channel is
opened. A channel is also refused where a share of what is locked could
need more than 128 outputs: there would be balances nobody could sign.

What that mint says, as of the Cashu library 0.18.3: before the expiry it
lets neither end spend what is locked alone, nor the payer's key for
afterwards; it takes the closing swap with both signatures, once; after the
expiry the payer alone takes everything back. **After the expiry it still
takes the closing swap too**, while what is locked is unspent: a payee that
is late is in a race, not locked out, and is not to count on it.

The exit offers channels only for
mints it does not run, and only after it has opened and closed a channel of a
few satoshi with itself at that mint, both ways out, for that version of the
mint. It begins collecting at half the channel's lifetime, twelve hours at
most, and writes down the exact request before it sends it to the mint.

## The phone

fips2go changes in its own repository, in this order. The first six need no
wallet in the phone.

1. Its HTTP client for the mesh learns POST (`shim/src/meshhttp.rs` is GET
   only).
2. The container's advert gains `country`.
3. **The phone reassembles fragments of the outer packet.** This exit sends
   an inner packet of 1241 to 1280 bytes as two fragments (`docs/how-it-works.md`, *Packet
   sizes*); the phone takes next header 4 only and drops the rest. Today that
   is lost QUIC. With metering it would be lost QUIC that was paid for.
4. `shim/src/exitfind.rs` takes adverts that say `paid`, with a limit per
   tag, and filters by country before it cuts the list to its hundred. The
   list shows country and price, marked as the operator's claim.
5. A purchase screen that talks to the exit's API: the terms, an invoice as a
   QR code and a `lightning:` link, a pasted token, the members. The browser
   is not the way: the phone's tunnel is per app, and a browser that is not a
   mesh app has no route into the mesh.
6. Its own byte counters beside the exit's figure, so that a difference
   shows.
7. A trial: the Cashu wallet library on all three Android ABIs, its size,
   its licences.
8. A wallet, behind a build feature, with a cap.
9. A channel payer.

## Who risks what

- **The buyer of a package** trusts the exit with what is not yet used.
  There is no refund. Small packages keep that small.
- **The payer in a channel** risks what it has paid ahead, and has ecash locked
  until the expiry if the exit disappears. This holds with a mint that is not
  the operator's.
- **The operator** trusts the mint with what is in the wallet, until it is
  swept out.
- **The operator's address** carries strangers' traffic. Port 25 is closed,
  `BLOCK_CIDRS` adds destinations, and that is all: what a stranger does
  through the exit comes back to its operator. The docs will say this
  first, not last.
- **What the exit learns**, beyond what any VPN endpoint learns: which npubs
  share a package. **What the mint learns:** the amounts of the invoices,
  and a client's address if the client talks to the mint itself.

## Known gaps

- The inner IPv4 address: 22 bits, clashes and squatting (above).
- Fragments from any mesh node reach the kernel's reassembly in paid mode.
- The exit host itself can send to a member's inner address, and that is
  counted against the member.
- Paid mode uses one bit of the packet and connection marks. Other software
  on the host that sets or clears that bit breaks IPv6 for the members.
- No limit on a client's bandwidth, only on its bytes.
- The country is a claim.
- Channels rest on a draft.

## Phases

Each is a small pull request with its tests and its changes to the docs
and `SECURITY-REVIEW.md`.

| # | What |
|---|---|
| 1 | **Done.** The daemon's accounts and the control socket. Then paid mode in the script. |
| 2 | **Done.** `fips-exit-proto` and its vectors; `fips-exit advert` and its timer. Free exits gain an advert and a country by this alone. |
| 3 | **Done.** The payment service's frame: configuration, terms, the page, the unit, a CI job. The schema waits for phase 4, which is the first to keep anything. |
| 4 | **Done.** Accounts without money: the service on the socket, a grant by hand, members, usage, pushing again after a restart, and a package's members managed with its key over the mesh. |
| 5 | **Done.** The wallet, and payment by token: a package of its own or added to one by its key, once for a token, and granted only when its price has arrived. Nothing pays out yet: until phase 7 the way to what was paid is the seed. |
| 6 | **Done.** Lightning: an invoice of the mint's for a package's price, in an order that is its buyer's alone; granted when the wallet has minted for it, and given up only on the mint's word after the invoice's end. |
| 7 | **Done.** Paying out and sweeping: a token or a paid invoice on the operator's word, the wallet sent on to the operator's Lightning address above a threshold, a cap from which nothing is sold, and everything that leaves written down first. Later: a BOLT12 offer paid, and the wallet sent on to an offer or a BIP-353 name too (NUT-25). |
| 8 | **Done.** On-chain: an address of the mint's in an order that is its buyer's alone; what is confirmed there buys at the package's rate as it arrives, until the order's end, which the page shows beside the address. |
| 9 | **Done.** `fips-exit-pay`, a command line for a Linux node that buys: the terms, a package by token, invoice or on the chain, its order and its key, and who is in it. It holds no money, keeps the orders it made and the key in a file of its user's, and shows nothing to be paid that the exit's own terms do not name. Not in it then: finding exits (`find`, since 0.2.0), and the tunnel (`fips-exit-client`, [the client's design](client.md)). |
| 10 | Channels, in three steps. **Done:** what both ends of a channel compute (`payd/channel`), by the draft's vectors and against a real mint. **Done:** the exit takes payment by channel, in a build that asks for it (`--features channels`): at the mints named in `CHANNEL_MINTS`, each after the exit's own test of it; an update is checked without the mint and buys bytes for a package; the channel is closed at half its life, and its request written down before it is sent. **Done:** a Linux node pays by one, in a build of `fips-exit-pay` that asks for it: `channel open` locks a token at its mint and offers the channel, `pay` and `keep` sign over more of it, `close` brings home what is left as a token, and after the expiry all of it without the exit. That build holds money (a key and proofs, in the file of what it keeps) and asks the mint from the node's own address. |

The tests for the payment phases run against a real Cashu mint started
inside the test, with a Lightning backend that pays itself
(`payd/test-mint`), reached by a way on which a request or an answer can be
lost. fips-exit-gate's fake mint is a stub a real wallet cannot talk to.

## Open questions

Each has the answer this design assumes until someone says otherwise.

- **A free allowance** before a client must pay, to try an exit: none. And
  none in a channel either, where 256 KiB of grace were assumed at first:
  the exit carries nothing that is not paid for, and a channel's payer
  pays ahead, as little at a time as it likes. What it risks is that step.
- **The mint for a phone.** A phone's wallet reaches the mint over the
  phone's own connection, so the mint sees the phone's address, and a phone
  with no other connection cannot pay. Assumed: the exit passes requests on
  to its accepted mints for its clients, from the wallet stage on.
- **The phone wallet's seed:** separate from the nsec, so that a new
  identity does not strand money. Releases are built without the wallet until
  it has proven itself.
- **The wallet's store.** The wallet library's SQLite store pins a version of
  `rusqlite` with an open advisory (RUSTSEC-2026-0459, a crafted WAL file
  read by a local attacker). Assumed: accepted and written down, since a
  local attacker who can write the wallet's files has the wallet.
- **A shop on the clearnet.** Not now. Off the mesh a buyer has no address
  that proves who it is.
- **Which channel revision:** decided, see *Channels*. The draft's commit
  of 2026-11-06, implemented here against its vectors.

## Sources

Read on 2026-11-27. Nothing was compiled against them.

- Spilman channels: <https://github.com/cashubtc/nuts/pull/296>,
  <https://github.com/SatsAndSports/cashu_spilman_channels>. Read again on
  2026-11-28, both unchanged since 2026-11-06: the draft at `0b8830630f61`,
  whose vectors `payd/channel` is tested by, and upstream at `78f71cba84`,
  read and not built.
- nostr-vpn's paid exits: <https://github.com/mmalmi/nostr-vpn>
  (`docs/protocol.md`, `crates/nostr-vpn-core/src/paid_routes/`)
- The wallet library: <https://github.com/cashubtc/cdk> (0.18.3)
- Mint quotes: NUT-23 (bolt11) and NUT-30 (on-chain),
  <https://github.com/cashubtc/nuts>
- TollGate, for comparison: <https://github.com/OpenTollGate/tollgate>
