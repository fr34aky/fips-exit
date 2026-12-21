# Buying from a Linux node

`fips-exit-pay` buys and manages packages at somebody's paid exit, from a
Linux fips node.

## Set up

```sh
./install.sh client                              # fips-exit-pay, and the client
fips-exit-pay find --paid                        # paid exits on Nostr and on this network, with their npubs
fips-exit-pay terms npub1…                       # what the exit costs
fips-exit-pay buy npub1… 1gb --invoice           # a Lightning invoice, with a QR code
sudo fips-exit-client use npub1…                 # go through it
```

The tunnel itself is `fips-exit-client`, which `./install.sh client`
installs too: programs started through it go out at the exit
([Using an exit from Linux](using-an-exit.md)). Once it goes through an
exit, the npub can be left out: `fips-exit-pay terms`, `package` or `buy
5gb --invoice` ask the exit the client goes through.

## In detail

`fips-exit-pay` is the other side of the payment service: a command for a
Linux node that wants to use somebody's paid exit. It asks the exit's
service over the mesh what the exit's page asks it, as the node it runs on.
It needs no root and holds no money: a token is yours, from a wallet of
your own, and an invoice or an address is paid from one. (A build that
pays by channel does hold money: *Paying by channel*, below.)

```sh
./install.sh client      # fips-exit-pay, and fips-exit-client with its unit and client.conf (built first in a checkout)
```

```sh
fips-exit-pay terms npub1…                       # what the exit costs, and what this node has there
fips-exit-pay buy npub1… 1gb --invoice           # a Lightning invoice, shown with a QR code; waits until it is paid
fips-exit-pay buy npub1… 1gb --onchain           # an address on the chain, the same way
fips-exit-pay buy npub1… 1gb --token-file t.txt  # a Cashu token of a mint the exit takes (- : from standard input)
fips-exit-pay buy npub1… 1gb --invoice --add     # added to the package whose key is kept, not a new one
fips-exit-pay order npub1… --wait                # what became of the last order made here (or of one that is named)
fips-exit-pay package npub1…                     # the package: what is left, until when, who is in it
fips-exit-pay key npub1…                         # its key, to give to another device of yours
fips-exit-pay join npub1… --key-file key.txt     # on that device: put it into the package the key opens
fips-exit-pay remove npub1… npub1other…          # take a member out
fips-exit-pay leave npub1…                       # take this node out of the package it is in
```

- **Left out, the exit is the client's**: the one `EXIT` names in
  `/etc/fips-exit/client.conf`, by its npub (`remove` always names it,
  since its members are npubs too). The config is root's and only read
  here; the client does not, the other way round, take its exit from what
  this command keeps, which is the user's. After a purchase or a `join`,
  it says `sudo fips-exit-client use <npub>` where the client goes
  elsewhere.
- **The exit is named by its npub**, which is its name on the mesh
  (`<npub>.fips`) and the way to it. The command resolves that name as
  anything on the node does, through fips, and asks only if it comes out as
  the address that follows from the npub: the mesh carries a connection
  to that address to the holder of that key and to nobody else. So there
  is no TLS, and none is missing. `--connect <address>:<port>` names the
  address by hand instead, and then nothing but you says who answers
  there.
- **What it checks before it shows you something to pay**, when it is
  bought and whenever `order` shows it again: that the terms are of the
  kind it knows; that who answers says it is the exit you named; that the
  order is for the price that was written down when it was made (the
  price the exit's terms named then); that an invoice asks for exactly
  that many sat (it reads the amount out of the invoice); and that an
  address is written as one. If one of them does not hold, nothing is
  shown. An order that has ended by this node's clock while the exit says
  it can be paid is shown with a warning: one of the two clocks is wrong.
  It cannot check whom an invoice or an address pays: that is the exit's
  word, and its mint's.
- **A token is read from a file or from standard input**, not from the
  command line, which other users of the machine can read. The same token
  sent again is the same purchase, so when an answer is lost the command
  sends it again by itself; if it still does not know, it ends with 3 and
  running the same again is safe.
- **What it keeps**: `~/.local/state/fips-exit-pay/<npub>.json` (or under
  `$XDG_STATE_HOME`; `--state <dir>` for another place), a file that is
  yours alone, with the orders made at that exit and the keys of the
  packages bought or used there. An order paid by invoice or on the chain
  is found again by its name only, and a package is managed by its key
  only: the exit tells neither to a node that has lost it. Whoever reads
  the file manages the packages. A key is printed when it is first had,
  too. The package last bought or used is the one the commands mean;
  `--package <id>` means another whose key is kept. A file there that the
  command cannot read as its own is left as it is, and said.
- A package's key is asked for by itself when the command has waited for
  an invoice or an address and sees it paid: nobody was shown that key.
  Asked about later, an order's key is not asked for by itself, since a
  key that is asked for replaces the one before, which another device of
  yours may hold: `key --new` does it when you say so.
- Waiting ends by itself, with 3, when the exit has not answered sixty
  times in a row, or an order is still not decided an hour after its end.
  The order stays, and `order` asks again.
- For a program: `--json` prints the exit's own answers, a line each. The
  command ends with 0 when it is done, 1 when the exit refused or it
  failed, 3 when it is not decided yet (an order that waits, a token whose
  end is not known), 2 when it was asked wrongly.
- Whatever an exit says is shown as plain words on one line: an exit's
  name cannot move the cursor or hide what is next to it.
- **Finding exits:** `fips-exit-pay find [--country CC] [--free | --paid]
  [--operator <npub>] [--relays "<url> ..."] [--no-lan] [--history <file>]
  [--json]` lists the exits that
  advertise on Nostr, asked of the relays exits publish to by default (a
  relay on the mesh, and five public ones; [Being found](being-found.md)) or
  of the relays named (`wss://`, or `ws://<npub>.fips` on the mesh;
  `default` among them stands for that list), only when it is run.
  Meanwhile it listens for three seconds on the local network, but with
  `--no-lan`, for exits that announce themselves there
  ([On the local network](being-found.md#on-the-local-network)); those are
  marked *announced on this network*, and are listed even when no relay
  answers. An advert counts only if its author signed it, and its author
  is the exit, wherever it was heard; everything else in it is the
  operator's word. The mark says where it was heard, not where the exit is:
  anyone on the network can announce a copy of an exit's advert. A paid
  exit is asked for its own terms before anything is paid. It and
  `operator` (below) are the commands that go beyond the mesh, to relays
  over TLS and to the local network (and `channel`, to a mint, in a build
  that pays by channel); a build without `find` (`--no-default-features`)
  has neither, and names exits by their npubs alone.
- **What worked for you.** Under each exit `find` says what this node's own
  sessions through it were, from `fips-exit-client`'s history
  ([Reputation of exits](reputation.md)), and lists those first that
  worked, and last those to avoid:

  ```text
  An exit, said to be in DE: paid, 1.5 sat a GB
    npub1…
    worked for you: 12 sessions, last 3 days ago; reached 11 of 12, 42 ms, 18 Mbit/s, no drops
    known since 2026-10-02
  ```

  *Worked for you*: some session in the last 90 days reached it, and it is
  not to be avoided. *Avoid*: its last three sessions did not reach it, on
  two days at least; or, of its packages that are over (spent, past their
  date, or a later session names another), those it did not serve as paid
  weigh more than those it did, each weighing the sat this program paid for
  it (*it stopped carrying while it said this node's package was live, in 1
  package*). A package is not served as paid where, for more than a tenth of
  the time it was in use, the tunnel carried nothing back while the exit's
  payment service said the package was live: the client's daemon asks it in
  each minute with nothing back, and once each session is reached, where the
  config names the exit by its npub, as `fips-exit-client use` does. A
  package still in use is not judged. A paid exit that served
  every package says *served as paid*. *Used*: sessions that did not reach it,
  too few for *avoid*. The ms are its resolver's answers (the lowest tenth), the Mbit/s
  the most that came from it in about ten seconds, when much was asked of
  it. *Known since*: the day `find` first listed it here. Nobody else's
  sessions count, and nothing of it is published. With `--json`, `history`
  and `known_since` say the same. The history is where `HISTORY` in
  `/etc/fips-exit/client.conf` says, or `--history <file>`.
- **Run by.** An exit that names the organization running it, and that
  the organization's own signed list of its exits names too ([Run by an
  organization](being-found.md#run-by-an-organization)), is shown so:

  ```text
    run by "Example Networks", npub1…
    run by "Example Networks", npub1… (its list of 2026-12-01; no relay reached)
    run by "Example Networks", npub1… (its list of 2026-12-01, kept here)
  ```

  The last two are lists kept here: no relay was reached, or none had a
  list of the organization's as new.

  The name is the organization's word, as an exit's name is; the npub is
  what was checked, and the account behind it is for you to judge, in any
  Nostr client. Either one alone shows nothing. The newest list of each
  organization shown is kept here (`operators` in the state directory, 100
  at most, beside every one that the newest advert of an exit this node
  used names), so that a
  relay with an older list cannot undo an exit's taking off, and the link is
  known without a relay, as of the list's date. `--operator <npub>` lists
  that organization's exits alone; the order does not change for it. With
  `--json`, `operator` (`npub`, `name`, `about`, `list_at`, `current`:
  whether a relay gave the list now).
- **What others can see.** Asked again of the relays that answered, once
  the exits to list are known: the reports of the paid ones of the last 30
  days, and the names put to them; their certificates, for what they say of
  the exit's token keys; and the proofs of those certificates' stamps, for
  how long its key has provably been there ([Reputation of
  exits](reputation.md), *Reading reports* and *Reading the age*):

  ```text
    3 reports in 30 days, backed by 1,200 sat: 2 paid but not served, 1 unreachable
    1 of them by npub1… (you follow them)
    gives no tokens
    it says: 100 Mbit/s, up 99.5% of 30 days
    on Nostr since 2026-03-14 (proven), certified 9 of the 10 periods since
  ```

  Every report is checked, its tokens against the exit's certificates,
  and weighs the sat they are worth; one exit's flood of reports, which
  cost nothing to make, leaves only that exit's line unsaid; *gives no tokens* (an exit that sells
  and names no token keys in this period) and *changed its token keys in
  this period* only where a relay that carries the exit's advert answered.
  *You follow them* only where `NOSTR_NPUB=` in
  `/etc/fips-exit/client.conf` gives your npub: then, and only where a
  report is named, your follow list is read from the public relays among
  those asked, never from a relay on the mesh. *It says* is the exit's own
  word. The age counts a certificate only where a Bitcoin block no later
  than a day after its period proves it: the blocks' headers come from
  mempool.space and blockstream.info, which have to agree (they learn which
  blocks, and this node's address), and are kept in `headers` in the state
  directory once a day old; where they cannot be had, the age is not shown.
  With `--json`: `reports` (`count`, `sat`, `by_problem`, `named`: each
  `npub` and `follow`), `token_keys` (`given`, `none` or `changed`), `age`
  (`since`, `first_period`, `certified`, `periods`), `age_not_shown`, and
  `says` (`uplink_mbit`, `up_permille`, `active_packages`: the lower bound
  of the band the exit says its live packages are in).
- **For an organization:** `fips-exit-pay operator` shows its newest list
  of its exits, prints a new one to be signed elsewhere, and checks and
  publishes a signed one ([The organization's
  list](being-found.md#the-organizations-list)).
- Not in it: the tunnel itself, which is `fips-exit-client`'s.

### Reporting a problem with an exit

Where an exit signs tokens, a purchase from it (and a channel's payments)
is given some, which are kept here beside its order: blind-signed by the
exit, so that the exit cannot tell whose they are when they come back. They
are what lets a buyer report a problem, and what a report weighs: the sat
they are worth, paid to the exit it is about ([Reputation of
exits](reputation.md), *Reports*). `find` says *gave no tokens* of an exit
whose purchases had none, and, where this node's own history judged a
package not served, the command that reports it.

```sh
fips-exit-pay report npub1…                         # what was bought there and kept, and what was reported
fips-exit-pay report npub1… not-served              # report a problem, with the newest purchase's tokens
fips-exit-pay report npub1… unreachable --order o…  # with that purchase's (or a channel's), on that day:
          --day 2026-12-10 --sat 10                 #   tokens worth that much, of what was paid
fips-exit-pay report npub1… --name npub1me…         # the event that puts your Nostr name to it, to be signed
fips-exit-pay report npub1… --publish-name signed.json   # the signed one: it goes with the report
systemctl --user enable --now fips-exit-pay-report.timer # sends what is due, every hour
```

- **The problem** is one of `unreachable` (it took the payment and could not
  be reached), `not-served` (it stopped carrying while the package had bytes
  and time left), `broken` (reached, but nothing went through, or names were
  not answered) and `advert-wrong` (what it says of itself is not so).
  Nothing more goes in it: no time but the day, nothing measured, nothing of
  this node's.
- **One report for each purchase**, signed with a key of that purchase's
  own, never with this node's fips key: a later one replaces it, so `report`
  again changes what it says. By default it carries tokens worth the
  largest power of ten in the price (100 of a purchase of 350 sat), so that
  it looks like other buyers' reports; `--sat` puts in less.
- **It goes out later**, at a time drawn between 2 and 26 hours after it is
  made, and only by `fips-exit-pay report --send`, which talks to no exit
  and which the user timer runs every hour (`./install.sh client` installs
  it; a user timer runs while you are logged in, or always after `loginctl
  enable-linger`). It goes to the public relays, never to the relay on the
  mesh, which knows this node's npub, and not while the whole machine goes
  through the exit it is about (`MODE=machine`), which would see it go. The
  relays see this node's IP address, as any Nostr client's.
- **A name** is your own Nostr key's, never the node's: `--name` prints the
  event, with the report key's proof in it, for any Nostr signer (nak, a
  NIP-46 bunker, Amber), and `--publish-name` takes it back signed. It tells
  everyone that this npub bought from that exit; readers who follow you see
  it. `fips-exit-pay` holds no Nostr key of yours.
- **How anonymous:** the exit knows who bought what, and when. A report
  narrows it down to the buyers of at least its weight there; at an exit
  with few buyers, to few.

### Paying by channel

At an exit that takes payment channels ([Paying as it goes](channels.md)) a
node can pay for what it uses while it uses it. It rests on a draft, so
only a build that asks for it does:

```sh
./install.sh client channels   # fips-exit-pay, built to pay by channel too
```

```sh
fips-exit-pay channel npub1… open --token-file t.txt   # lock the token's ecash in a channel to the exit
fips-exit-pay channel npub1… pay 20                    # pay 20 sat more through it: it buys bytes
fips-exit-pay channel npub1… keep                      # pay as it is used, a little ahead, until it is used up
fips-exit-pay channel npub1…                           # where the channel is
fips-exit-pay channel npub1… close                     # end it: what is left comes home, as a token
```

- **`open` locks a token at its mint** so that the exit and this node can
  spend it only together until the channel expires, and offers the
  channel to the exit. Where the exit gives change (`"change": true` in
  its terms), the exit locks it: this node sends the token with outputs
  for what the channel does not lock, and the exit swaps it at the mint,
  in the keyset it passes on (`GET /v1/mints/keys`). This node checks what
  is locked and the change by the mint's DLEQ proofs, and asks no mint
  ([Paying with no internet](paying-offline.md)). Where the exit gives no
  change, or for a token worth more than 10 times what the channel locks,
  this node locks it at the mint itself. The token is of a mint the exit takes channels at
  (`terms` says which). The channel can pay what the token is worth less
  the mint's fees, or `--sat <n>` at the most; it lasts 24 hours, or
  `--hours <n>`. The exit closes a channel at half its life, twelve hours
  at the most, so a day is the least that is open that long. `--add` has
  what it pays buy bytes for the package whose key is kept; without it the
  first payment makes a package, whose key is kept as `buy` keeps one.
- **`pay` signs over that much more** of the channel to the exit, and the
  exit gives bytes for it at its price. Nothing goes to the mint. `keep`
  does the same by itself: whenever the package has less left than is to
  be paid ahead (50 MB, or `--ahead <MB>`), or has run out of time, it
  pays up to twice that, once every few seconds at the most, and it ends
  when the channel is used up or the exit has closed it. What is left is
  the exit's count, as with any package: `keep` checks that each payment
  bought what the exit's price says and stops where it did not, but an
  exit that counts more used than was used is paid for it, a step at a
  time.
- **`close` brings home what was not paid.** It asks the exit to take the
  channel to the mint, waits for that, and swaps this node's share for
  ecash like any other: a token, in a file beside what is kept
  (`<npub>.<channel>.cashu`), which any Cashu wallet takes and which
  `open` takes for the next channel. If the exit is gone, `close` says
  when the channel expires; after that it takes back all of it without
  the exit.
- **This build holds money.** The channel's key and the proofs of what is
  locked are in the file of what is kept for the exit, and so is the
  token that came home of each of the last eight channels (one whose
  token is in no file of its own is never dropped from there). Whoever
  reads that file has them; if it is lost while a channel is under way, what the
  channel had locked is lost with it. Everything is written there before
  anything is sent, and everything that is not kept follows from the key:
  when an answer of the mint's is lost, the same command again asks the
  mint what it signed and goes on from there.
- **The mint is asked from this node's own address** (to lock a channel
  the exit does not lock, to close one, and to find what an answer that
  was lost would have said), over the internet and over HTTPS, not over
  the mesh: it sees where a payer is, as it sees
  any wallet. (A mint on this machine may be asked over plain HTTP: that
  is for the tests.)
- **What can be lost:** what was paid ahead and not used, if the exit
  stops serving; and the use of what is locked until the channel expires,
  if the exit never closes it. A channel the exit refuses after it was
  locked (it takes two for an address) is in that second case: it is
  said, with the time from which `close` takes it back. All of this holds
  at a mint that is not the exit's own and that keeps a channel's locks,
  which the payer cannot check: the exit says it tested the mint.
- **What it checks:** that the exit takes channels as the same revision of
  the draft has them; that the mint's keys are the keyset's they are said
  to be; that the mint's signatures on what is locked prove themselves,
  before the channel is offered; and, of what the exit says the mint
  signed when it closed the channel, that the mint's key signed it. What
  the exit says and cannot prove is asked of the mint instead.
- `channel forget` sets aside what is kept of a channel that cannot be
  ended (a token that turns out to be spent elsewhere, say), so that
  another can be opened. It deletes nothing: the channel's key and proofs
  stay in the file, under `channels`, however many channels end after it.
  The command sets a channel aside by itself, in the same way, when the
  mint says that nothing of it was ever locked.

### Change for a larger token

The same build takes change for a token worth more than the price
([Paying with no internet](paying-offline.md)). Where the exit's terms
say `"change": true`, `buy … --token-file` with a token worth more than
the price asks for the rest back. The token may be worth up to 10 times the
price. No mint is asked: the exit swaps the token and gives back the
mint's signatures on outputs this node made. The change comes home as a
token in a file beside what is kept (`<npub>.change-<token>.cashu`), which
any Cashu wallet takes.

- **The keys are the exit's word.** They come from `GET /v1/mints/keys`,
  and are taken only if they are the keys their id names (NUT-02). Each
  signature is checked against them by its DLEQ proof (NUT-12). Whether
  they are the mint's keys only the mint can tell. A wallet that takes the
  token asks it, so the change is what is at risk, never the purchase.
- **What unblinds the change is kept before the order goes out**, in the
  file of what is kept for the exit, with the token it came home as.
  Whoever reads that file has them. The same command again, with the same
  token, sends the same outputs and unblinds the answer the exit gives
  again (for 7 days), whatever the terms say by then. What is kept of
  change still to come is never dropped; where the exit turned the order
  away and nothing can have been swapped, it is let go, and the same
  token asks anew.
- **No change is asked for** where the token is of an older keyset of its
  mint than the one the exit passes on (its fee is not known here), or
  where the exit gives none at the token's mint: the purchase is then as
  before, and the command says why.
