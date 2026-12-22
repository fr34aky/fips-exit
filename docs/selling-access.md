# Selling access

A paid exit sells data packages to anyone on the mesh, for Cashu tokens,
Lightning or bitcoin on the chain, through the payment service
`fips-exit-payd`. It runs no Lightning or Bitcoin node: the mints you name
do that part.

## Set up

1. Install the exit as in [Running an exit](running-an-exit.md).
2. In `/etc/fips-exit/config`, switch to paid mode, and name a price,
   packages and at least one Cashu mint you trust:

   ```sh
   ACCESS=paid
   PRICE_MSAT_PER_GB=2000000
   PACKAGES="1gb:1GB:1500:30 5gb:5GB:6000:90"
   MINTS="https://mint.example.org"
   ```

   A mint's address is the whole of it, as a wallet shows it: some have a
   path (Minibits' is `https://mint.minibits.cash/Bitcoin`). Name up to
   four, separated by spaces; *Which mints*, below, says what to weigh.

3. Restart the exit (it opens its socket for the payment service only when
   it starts in paid mode) and start the payment service:

   ```sh
   sudo systemctl restart fips-exit
   sudo systemctl enable --now fips-exit-payd
   sudo fips-exit status
   sudo journalctl -u fips-exit-payd -n 20   # "<mint>: reached, tokens of this mint are taken"
   ```

   A mint that is never reached sells nothing, and the advert names it
   nowhere; nor one that has been away for more than a week. A `Permission denied` on `/run/fips-exit/control.sock`
   means the exit was started before the config said paid, or was
   installed by an older `install.sh`: run it again and restart both.

4. **Copy the wallet's seed somewhere safe, once:** the 24 words in
   `/var/lib/fips-exit-payd/seed` (see *The wallet is money on this
   machine*, below).
5. Optionally, [be found](being-found.md): with `ACCESS=paid` the advert
   says `paid`, with the price and the packages, on the relays clients ask:

   ```sh
   ADVERT_RELAYS=default
   ```

   ```sh
   sudo fips-exit advert show        # ["access","paid"], and the ways to pay
   sudo systemctl enable --now fips-exit-advert.timer
   ```

Buyers then open `http://<the exit's npub>.fips:5170/` on the mesh, or use
fips2go (*Buy access at the selected exit*) or
[`fips-exit-pay`](buying-from-linux.md).

## The payment service

`fips-exit-payd` runs beside the exit, as a user of its own with no
privilege, and answers at `http://<npub>.fips:5170/`, the exit's npub being
its name on the mesh. It says what the exit costs, sells packages for Cashu
tokens of the mints you name, for Lightning invoices those mints give and
for bitcoin on the chain where they take it, and keeps the packages you
give away:

```sh
ACCESS=paid
PRICE_MSAT_PER_GB=2000000                   # millisatoshi a GB of 10^9 bytes: 2000 sat
PACKAGES="1gb:1GB:1500:30 5gb:5GB:6000:90"  # optional: id:size:sat:term, sizes in bytes, MB, GB or TB; the term in days,
                                            # or in hours, minutes or seconds with h, m or s after it (1gb-3h:1GB:150:3h),
                                            # 10 minutes and up, which older clients do not see
MINTS="https://mint.example.org"            # optional: the Cashu mints whose tokens are taken, up to four, separated by spaces; none, nothing is sold
PAY_PORT=5170                               # optional, the default
WALLET_CAP=500000                           # optional, the default: the most the wallet may hold at a mint, in sat (0: any amount)
SWEEP_TO="you@example.org"                  # optional: where the wallet is sent on: a Lightning address of yours,
                                            # a BOLT12 offer (lno1…) or a BIP-353 name (₿you@example.org)
SWEEP_ABOVE=20000                           # optional, the default: above how many sat at a mint it is sent on
FORGET_BUYERS=off                           # optional, the default: on takes a buyer's address off a package a week after
                                            # it was last live (*What is kept of a buyer*)
```

```sh
sudo systemctl enable --now fips-exit-payd
```

- `http://<npub>.fips:5170/v1/terms` is the exit's terms as JSON, and `/`
  the same as a page for a browser on the mesh: price, packages, mints, name
  and country, and who is asking, with its package if it is in one. A caller
  is known by the address its connection comes from, which fips
  authenticates. `methods` says how one can pay right now: `cashu` while a
  mint named in `MINTS` is reached, `bolt11` and `onchain` where that mint
  gives invoices or takes the chain, and `channel` in a build that takes
  channels ([Paying as it goes](channels.md)); nothing otherwise.
- The npub is the only way to the exit: a node reaches a fips address only
  once it has resolved the npub it belongs to. The service answers requests
  for `<npub>.fips:5170` and for nothing else, not the bare address, and
  does not start without the node's npub (`/etc/fips/fips.pub`) or with one
  that is not this node's.
- In paid mode `fips-exit up` opens that port in fips's firewall and in ufw,
  to this node's address, for the whole mesh, while the service listens
  there, and only then: nothing else that listens on the port is to be
  reached. The service is the process systemd runs for its unit (its
  `MainPID`), whatever another process calls itself; without systemd the
  port stays closed. The service's unit runs `up` when it starts and
  stops, so the port follows it. `status` says whether it answers.
- The service reads the config when it starts: restart it after a change.
  With `ACCESS` other than `paid` it says so and stops.
- Only so much at a time: 64 connections, 8 from one address, a header of
  16 KiB within 5 seconds (and a connection that sends nothing, after an
  answer too, is closed then), the whole request with a body of 32 KiB
  within 15, a minute for a connection. When all 64 are taken, one that
  has sent nothing for a second is closed for a newcomer.

### Which mints

No mint is named unless you name one, on purpose: what is paid is kept at
the mints in `MINTS`, up to `WALLET_CAP` at each (0: no limit), so name
mints you trust with that (*The wallet is money on this machine*, below).
Up to four, separated by spaces. An invoice or an address on the chain is
asked of the first that is reached, has room under `WALLET_CAP` and gives
one for that price, unless the buyer names another. A fifth, or the same
address twice, and the service does not start.

- **A token has to be of one of them.** One of any other mint is refused,
  untouched. An invoice or an address on the chain is one of your mints'
  own: where one of them gives invoices or takes payments on the chain
  (`fips-exit wallet` says which), a buyer pays from any wallet, at any
  mint, and needs no mint in common with the exit.
- **Routers running TollGate.** A TollGate router that resells access
  through this exit and pays with its customers' tokens as they are
  (proposed for TollGate, not in it yet) can pay only with tokens of the
  mints it takes. TollGate's defaults are seven mints, priced in sat
  ([`config_manager_config.go`](https://github.com/OpenTollGate/tollgate-module-basic-go/blob/959280dbc00f13237540a45e265a1a71e8c791dd/src/config_manager/config_manager_config.go#L337-L410),
  as of `959280d`, 2026-11-18):

  ```text
  https://mint.coinos.io
  https://mint.minibits.cash/Bitcoin
  https://mint.lnserver.com
  https://mint.macadamia.cash
  https://mint.westernbtc.com
  https://kashu.me
  https://mint.cubabitcoin.org
  ```

  To sell to such routers, name one of them that you trust, beside your
  own choice. A router's operator can change its list, so a router may
  take others. A token handed on also has to be worth one of your
  packages' prices, after its mint's fee and up to a tenth more (*A
  package for a token*, below), and TollGate prices its customers by its
  own steps. A router that pays by invoice (where one of your mints gives
  them), or from a wallet of its own at one of your mints, needs none of
  its customers' mints to be yours.

### A package for a token

On the exit's page a buyer picks a package and pastes a Cashu token; a
program sends the same as JSON:

```text
POST /v1/orders  {"package": "1gb", "token": "cashuB…"}                the package, and its key
POST /v1/orders  {"package": "1gb", "token": "cashuB…", "key": "…"}    added to the package that key opens
```

A program may send blinded messages with any purchase, to be signed as its
tokens ([Reputation](reputation.md), *At purchase*):
`"tokens": {"keys": "<key set id>", "blinded": ["<base64>", …]}`, one for
each token the price is given, for the key set the terms name. They are
checked before the mint is asked anything (`400`, code `tokens`, where they
are not as the price is given; `409`, `token-keys`, where they are of other
keys) and signed once the order is paid, on the chain once its whole price
has arrived. The answer carries the signatures, `"tokens": [...]`, in the
order sent: a purchase by token at once, and again when the same token is
sent again; an order by invoice or on the chain in what it says of the order
(`GET /v1/orders/<order>`, `null` until they are signed) and with its key.
An entry is `null` where its message could not be signed (its key was
gone by the time the order was paid). An order's tokens are those it was
first asked with: a token sent again is answered with the signatures of the
messages first sent with it, and an invoice or an address asked for again
is that order only with the same messages, or none as before, and else a
new one. The page's form gives none.

A program may pay with a token worth more than the price and get the rest
back, as a buyer with no internet must ([Paying with no
internet](paying-offline.md)): `"change": {"outputs": [{"amount", "id",
"B_"}, …]}`, blinded messages (NUT-00) for the rest, after the mint's fee
for redeeming the token, in the keyset its mint signs sat with now. Each
amount is a power of two, at most 64 of them, and a token worth more than
10 times the price is not taken this way (`400`, code `change`, where any
of that is not so, the token untouched). The exit sends the mint one swap,
its own outputs for the price and the buyer's for the change, and the
answer carries `"change": {"outputs", "signatures"}`: the outputs as they
were sent, and the mint's signatures on them with their DLEQ proofs, in the
same order. The same token sent again, or `GET /v1/orders/<order>`, gives
the same for 7 days after the order was paid; then it is forgotten. Change
is given only at a mint that proves its signatures (NUT-12), as the buyer
checks its change by those proofs; the terms say `"change": true` where a
token is taken at such a mint. The page's form gives no change.
`GET /v1/mints/keys` gives the keyset each of those mints signs sat with,
as the mint gives it (NUT-01) and said when it was last reached (every 15
minutes): a buyer with no internet whose wallet saw older keys makes its
change outputs with these. Change is taken in that keyset too.

- The token is of a mint in `MINTS`, in sat, and worth the package's price
  after the fee its mint takes for redeeming it. One that is worth less, or
  over a tenth more, is refused, and so is one of any other mint: such a
  token is not touched, and the answer says so. What a token is worth over
  the price, up to that tenth, is kept. Nothing is given back. (A tenth of
  a price under 10 sat is nothing: such a package takes its price exactly.)
- What is bought is a package of its own, with the device that asked in it
  and its key in the answer, shown once. With the `key` of a package there
  already is, the bytes and the days are added to that one, and nobody is
  put in or taken out.
- A token is one purchase. Sent again by the device that bought with it, it
  is answered with that purchase again, and with a new key for the package
  if it made one: the answer that carried the first key may not have
  arrived. The key before it then opens nothing. Sent by anyone else, it is
  refused.
- A package is granted when its price has arrived in the wallet, and not
  before. If the mint's answer was lost, the mint is asked two things, at
  once and then every twenty seconds: what it signed for this wallet, and
  whether the token is spent. Signed and spent, the order is paid. Spent
  and not signed, someone else spent the token, and nothing is granted.
  Neither, the order stays open (`202`, and the code `not-yet`) for as long
  as the wallet's request may still arrive, ten minutes at least. Sending
  the same token again asks what became of it and takes nothing twice; a
  token that could not be taken to the mint at all is answered `503`,
  `try-again`, and is not touched.
- Not sold to: a device on the exit's own list, which is carried as it is;
  a device that another client's inner IPv4 address clashes with ([Accounts](accounts.md)), which would be carried over IPv6 only; anyone while
  the exit's daemon is not running. Their tokens are not touched either.
- A mint is taken only if it says what it has signed (NUT-07 and NUT-09):
  that is what is gone by after a lost answer.
- At most 10 tokens in a burst and one more every six seconds are taken to
  a mint, for all buyers together, 8 at once and one at a time for an
  address. Past that the answer is `429`, and the token is not touched.
  (The wallet library itself asks a mint no more than 20 things at once
  and one every three seconds after that.)

### A package for a Lightning invoice

Where a mint in `MINTS` gives invoices (it says so of itself: NUT-04, for
`bolt11` in sat), the page has a second button, "Pay with Lightning", and a
program asks the same way, without a token:

```text
POST /v1/orders              {"package": "1gb", "method": "bolt11"}               201: the order, with its invoice
POST /v1/orders              {"package": "1gb", "method": "bolt11", "key": "…"}   to be added to the package that key opens
GET  /v1/orders/<order>                                                         what became of it: waiting, checking, paid, expired
POST /v1/orders/<order>/key  {}                                                 a key for the package it made
```

- The exit runs no Lightning node. The invoice is the mint's (a quote,
  NUT-23), for the package's price exactly; it is read here before anyone
  sees it, and one that is not for that price is not shown. When it is paid
  the wallet mints ecash for it, so what is paid arrives in the wallet as a
  token's worth does. The package is granted then, and not before.
- An order is its buyer's. The device that asked sees it, by its name;
  nobody else is told that it is there. Its page shows the invoice as text,
  as a `lightning:` link and as a QR code (drawn by the service: no script,
  nothing fetched), and looks again by itself every few seconds. The same
  asked again within a minute (a form sent twice) is the same order.
- The package is there once the payment has arrived, with the device that
  asked in it, whether or not anyone is looking at the page. Nobody was
  shown its key. Its buyer asks for one (the last line above, or "Show a
  key for it" on the order's page), and each key asked for takes the place
  of the one before, so a key that did not arrive is no loss. With the
  `key` of a package there already is, the bytes and the days are added to
  that one instead.
- **What is paid after an invoice has ended is lost to whoever paid it.**
  The page says when that is, and an invoice is shown only while it can be
  paid: one that would end within a minute is not given to anyone, and once
  it has ended the order says `checking`, with nothing to pay, until the
  mint has said what became of it. The mint is asked about one invoice at a
  time, at most every three seconds: about an order whose buyer is asking,
  and every other time about whichever was not asked about for longest, so
  that those who ask do not keep the others waiting; more seldom the older
  an order is. An order is given up (`expired`) only when the mint, asked
  ten minutes after the invoice has ended, says it is not paid. One paid
  while the service was not running is found when it starts again. An
  order that was given up can be asked about for a day.
- Leave a mint in `MINTS` while `fips-exit orders` shows an invoice of it
  open. With the mint taken out, such an order cannot be asked about: it
  says `checking`, the log says so, and what is paid for it meanwhile is
  at that mint, granted only once the mint is named again.
- If the mint minted and its answer did not arrive, the mint says so of the
  quote, and that is the payment: a quote is minted for the wallet that
  knows it and holds its key (NUT-20, where the mint has it), and what was
  minted is found again from the seed. If the wallet's file is lost while
  an invoice waits, the order is enough to claim what is paid: the quote
  and its key are kept with it.
- Not sold to: whoever a token would not buy for either (above). At most 3
  invoices wait to be paid for one address. An invoice is asked of a mint
  from the same budget as a token is taken there, 10 in a burst and one
  more every six seconds for everyone together. Past either the answer is
  `429`.
- The mint asked is the first in `MINTS` that is reached and gives an
  invoice for that price. A program may name another of them
  (`"mint": "https://…"`).

### A package for bitcoin on the chain

Where a mint in `MINTS` takes payments on the chain (it says so of itself:
NUT-04, for `onchain` in sat; NUT-30), the page has a button "Pay on the
chain", and a program asks the same way:

```
POST /v1/orders              {"package": "1gb", "method": "onchain"}               201: the order, with its address
POST /v1/orders              {"package": "1gb", "method": "onchain", "key": "…"}   to be added to the package that key opens
GET  /v1/orders/<order>      what became of it: "waiting", "paid" (with "paid_sat": what has arrived), "checking", "expired"
POST /v1/orders/<order>/key  {}                                                    a key for the package it made
```

- The exit runs no Bitcoin node. The address is the mint's (a quote, as
  for an invoice), and what arrives there is ecash in the exit's wallet
  once the mint has seen it confirmed as often as it wants. Nothing is
  granted before that: an unconfirmed payment buys nothing yet.
- **What arrives buys at the package's rate, whatever it is.** An address
  names no amount and a payment on the chain cannot be refused, so the
  price is not a condition: half the price buys half the bytes and half the
  days, twice the price twice as much, and a few sat less (a wallet that
  takes its fee out of what it sends) a little less. The first payment
  that arrives makes the package, with the device that ordered in it (or
  goes to the package whose key was sent); what arrives at the same
  address after that is added to the same package. Nothing is given back.
- **What is confirmed after the order's end is lost to whoever sent it.**
  The end is the mint's for its address, and two days after the order at
  the most. The page says when that is, beside the address, and shows the
  address only until then; so does `"expires"` for a program. A payment
  sent with a fee too small to be confirmed by then is lost the same way.
- The page shows the address as text, as a `bitcoin:` link that names the
  price and as a QR code of that link, and what the mint says of how often
  it wants a payment confirmed and how little or much it takes at once.
  It looks again every half minute. Once something has arrived it says
  what that bought, and goes on showing the address until the order ends.
- The mint is asked about an address more seldom than about an invoice:
  every half minute while its buyer is asking, and otherwise more seldom
  the older the order is, every quarter of an hour at the most (every ten
  minutes once something has arrived). So a payment nobody is waiting for
  is credited up to a quarter of an hour after the mint counts it.
- At most 3 addresses nothing has arrived at wait for one buyer, and 64 in
  all: counted apart from the invoices, so that neither keeps the other
  from being given. The same asked again is the same address, for as long
  as nothing has arrived at it, it is good for another day, and the
  package costs what it did.
- As with an invoice, the order is its buyer's alone, its package's key is
  asked for by its buyer, the order is enough to claim what arrives if the
  wallet's file is lost, and a mint has to stay in `MINTS` while
  `fips-exit orders` shows an order of it `open`, or `more`: that is an
  address something has arrived at, which is good for more until its end,
  up to two days after it was given.
- An order at whose address nothing arrived is kept for ninety days after
  its end, with the quote and the key that claim what is confirmed there
  after all: the service does not look there any more, and whoever wants
  to make a late payer whole can, by hand. One whose mint does not say
  what arrived, or will not mint for it, is asked about for a week after
  its end, and then ended and kept, with a line in the log.
- `WALLET_CAP` keeps new addresses from being given, and does not bound
  what arrives at one that was: what is sent is the sender's to choose.
  Set `SWEEP_TO` if that matters.

```sh
sudo fips-exit wallet    # what the wallet holds at each mint, what was sold there, whether it gives invoices and takes payments on the chain
sudo fips-exit orders    # what was paid, with a token, by invoice or on the chain, by whom, for which package
```

Both take `--json`, as `packages` does: the same, as one line of JSON, for
programs such as fips-ui.

**The wallet is money on this machine.** What is paid is ecash in a wallet
the service keeps in `/var/lib/fips-exit-payd` (`wallet.db`), and whoever
has its seed, 24 words in the file `seed` beside it, has all of it. Copy the
seed somewhere safe, once: with it the wallet's contents are found again at
the mints if the machine is lost, here (a start with the seed and no
`wallet.db` counts again) or in any Cashu wallet that restores from a seed.
The two belong together: the service does not start with a `wallet.db` and
no seed, and a `wallet.db` that is older than its seed's use (an old copy
put back) is found out when a mint is reached, and counts again before
anything is sold. One wallet for a seed, ever: a second one running on a
copy of it makes each ask the mint for what it signed for the other.
Ecash is the mint's promise and nothing more: a mint that goes away takes
what the wallet holds there with it, so name mints you would trust with
that, or your own.

**The seed makes the token keys too.** A purchase is to come with tokens
that let its buyer back a report about this exit, blind-signed with keys
of the exit's ([Reputation](reputation.md), phase 3): one for each amount,
for each period of 30 days. The service makes them from the seed, a week
before their period begins, and keeps them in `payd.db`; a machine
restored from the seed makes the same ones, so that buyers see no change
of keys. Whoever has the seed or `payd.db` can sign tokens, as they could
take the money. After a leak of either, renew the keys to a new
generation, and note the generation beside the seed, as a machine restored
at generation 0 makes the leaked keys again:

```sh
sudo fips-exit token-keys            # the current period's key set, and the next one's once it is made
sudo fips-exit token-keys renew      # new keys, after a leak: shows the generation to note
```

Buyers take the keys from the certificate that `fips-exit advert` signs
with the exit's key and publishes ([Being found](being-found.md)), never
from the service: so that an exit cannot give one buyer keys of its own.
The advert's next run, within the hour, signs a renewed key set; a buyer
in between buys without tokens.

### Taking what was paid out of the wallet

A wallet on a server is protected by holding little. Nothing a buyer does
takes anything out of it; you do, or your config does:

```sh
sudo fips-exit wallet token 5000                 # a Cashu token of 5000 sat: its text is the money
sudo fips-exit wallet tokens                     # the tokens handed out that nobody has redeemed, with their text
sudo fips-exit wallet take-back <name>           # one of those, back into the wallet
sudo fips-exit wallet pay lnbc…                  # pay a Lightning invoice out of it: says what it takes, then asks
sudo fips-exit wallet pay lno1… --sat 5000       # pay a BOLT12 offer (--sat where it names no amount)
sudo fips-exit wallet sweep                      # send on to SWEEP_TO now, whatever is held
sudo fips-exit wallet out                        # what left the wallet, and what each cost
```

- **A token** is ecash for whoever has its text: redeem it in a wallet of
  your own, at the same mint. It is worth what you asked for to whoever
  redeems it, as near as the mint's fee for that lets it be, and that fee
  is taken out of the exit's wallet with it. The command prints the text
  alone, so that it can be piped; what else it says goes to standard error.
  Until somebody redeems it the service keeps its text (`wallet tokens`,
  also while its mint cannot be asked), and it can be taken back by the
  name it is listed under, which makes that text worthless. A token that
  is out stays its holder's when the wallet counts again from its seed.
- **An invoice** is paid by the mint with what the wallet holds (a melt,
  NUT-05). The mint is asked what it takes first: the amount, and the most
  the mint may keep on top for the payment's fee (what it does not use
  comes back). It is paid when you say so: `--yes` for a script, which can
  go by how the command ends: 0 when it is paid, 1 when it is not, 3 when
  that is not known yet (the mint has not said, or the service did not
  answer in time and goes on with it: `wallet out` says what became of
  it). An invoice is paid once: one that a
  withdrawal paid, or is paying, is not quoted again. If the mint has not
  said after a minute what became of a payment, it is written down as
  begun, counts as gone, and the mint is asked about it every minute until
  it says.
- **A BOLT12 offer** (`lno1…`) is paid the same way, at a mint that says
  it pays them (NUT-25; `wallet pay` says so where the mint does not). An
  offer that names no amount is paid what `--sat` says; one that does is
  paid that, and not another amount. An offer is made to be paid again and
  again, so it is not held to being paid once; each quote for it is.
- **`SWEEP_TO`** is where the wallet is sent on: a Lightning address of
  yours (`name@host`), a BOLT12 offer that names no amount (`lno1…`, from
  a wallet of yours that gives offers), or a BIP-353 name
  (`₿name@domain`), whose offer is in a TXT record of the domain's signed
  by DNSSEC. Once a minute each mint's holdings are looked at, and what is
  over `SWEEP_ABOVE` starts a payment of all that is held there, less a
  fiftieth and 4 sat left for the mint's fee:
  - to a Lightning address, its host is asked for an invoice of that
    much, the wallet library checks that the invoice is for that much (and
    for nothing else: who an invoice pays is its host's word), and the
    mint pays it;
  - to an offer, the mint pays the offer that much, and nobody else is
    asked anything;
  - to a BIP-353 name, the library asks Google's public resolvers
    (8.8.8.8, 8.8.4.4) for the name's TXT record with its DNSSEC proof,
    checks the proof, and the mint pays the offer it names that much.

  An offer, or a name, needs a mint that pays offers (NUT-25); one that
  does not is not sent on from, and the log says so. A mint that asks for more
  than a twentieth and 20 sat for it is not paid by itself. After a failure
  nothing is sent on from that mint for a quarter of an hour, and while a
  payment is under way there, nothing else is. The service then talks to
  that host (or, for a name, to those resolvers) as well as to its mints,
  and to nobody else.
- **`WALLET_CAP`** is the most the wallet may hold at one mint: from there
  on nothing is sold at that mint, by token, by invoice or on the chain
  (`503`, the code `wallet-full`), until something has left it. Half a
  million sat when the config says nothing; 0 for any amount. Invoices and
  addresses given before it was reached are still honoured, so it can end
  over: a little for an invoice, and by whatever is sent for an address.
  With `SWEEP_TO`, `SWEEP_ABOVE` has to be under it.
- **Everything that leaves is written down** before the mint is asked
  (`wallet out`), with the most it may cost, and then with what it did
  cost, or that it came to nothing. `fips-exit wallet` shows for each mint
  what it holds, what was sold there and what was paid out: the first is
  the second less the third.

The seed is still the way to everything the wallet holds, and the way of
last resort: restored in another wallet, with the service stopped for good
(two wallets on one seed get in each other's way).

### Packages given away

Packages the operator gives away, for nothing:

```sh
sudo fips-exit grant 5GB 30 npub1…,npub1… a friend   # 5 GB for 30 days (0: no end), for these devices
sudo fips-exit packages                               # each package: what is left, until when, who is in it
sudo fips-exit top-up <package> 1GB 7                 # more bytes, and more days
sudo fips-exit members <package> npub1…               # who shares it, in place of who did
sudo fips-exit revoke <package>                       # taken back
```

- A package is an account in the daemon, kept as the service says: its
  members are carried until its bytes are used up or its time is over, and
  carried again when it is topped up. A device is in one package at a time.
- `grant` prints the package's key once, and the service keeps only its
  hash. Whoever has the key manages the package: on the exit's page
  (*A package of yours*), or as JSON:

  ```text
  POST /v1/package          {"key": "…"}                                  the package, and who is in it
  POST /v1/package/members  {"key": "…", "add": ["npub1…"], "remove": []}   the same, changed
  POST /v1/leave            {}                                            this device out of its package
  ```

  The key holder sees who is in the package and can take them out. A
  device is put in by nobody but itself: it asks, from its own address,
  with the key (the page's *Add this device*), and is moved out of
  whatever package it was in. To add a phone, give the key to the phone.
  A device can always take itself out, with no key at all. So a key holder
  cannot keep a stranger's device in its package, take one out of the
  package it paid for, or learn whether one has a package here. Members
  are shown by the npub they were named by. The operator's `grant` and
  `members` can put any device in.
- A request that changes something is JSON, or a form from the exit's own
  page (its `Origin`): a page on another site cannot make a device leave
  its package.
- The service keeps its packages in `/var/lib/fips-exit-payd`, and what the
  daemon counts is written there every two seconds: a restart of the daemon
  or of the service loses at most those seconds, in the members' favour.
- The service is in the group `fips-exit`, which `install.sh` makes; the
  daemon opens its control socket to that group in paid mode. The operator's
  commands go to the service's own socket, `/run/fips-exit-payd/admin.sock`,
  which only root and the service can open.

### Pauses

An exit that is to stop for a while, and go on, pauses: the buyers lose
nothing by it.

```sh
sudo fips-exit pause     # nothing is sold, and nobody in a package is carried
sudo fips-exit resume    # sold and carried again; each package paused ends later by the pause
```

- Paused, the service tells the daemon to carry no package, sells nothing
  (`/v1/terms` names no way of paying and says `"paused": true`; an order,
  a channel opened or funded, or a payment on one is refused with
  `exit-down`, the token untouched), and says each package that was live
  is *paused*, not live: a buyer's client counts that time neither as
  served nor as unserved (docs/reputation.md, *By package*).
- Resumed, each package that was live when the pause began ends later by
  the time the pause lasted; one that came to life in it (given, topped
  up, paid for), by the time since then. One used up, over or taken back
  and left so is left as it was. Days added in a pause count from the
  package's end, or from when it was held where that has passed.
- A pause outlasts a restart of the service: it is kept in its store until
  `resume`.

### What is kept of a buyer

A package is bound to its buyers' fips addresses (its members; the
address that ordered it, or opened the channel that pays into it), and an
address to the npub it was named by. So while those are kept, a package's
times and bytes can be linked to whoever had it, though never to where
its traffic went: the service sees no destination.

By default all of it is kept. With `FORGET_BUYERS=on` the service keeps it
only as long as it needs: a week (the time a buyer may ask for its change
again) after a package was last live, it takes the members off it, the
buyer off each order it was paid with, and the npubs of addresses named
nowhere else; and the buyer off each channel a week after it ended. A
package that something may still pay into (a channel not ended, an order
not yet paid, an address on the chain still looked at) keeps its members
until that ends. What is left are the sums: the package's bytes, used and
granted, its end, and what was paid. It looks once an hour; since when a
package is not live is what it finds then (its end, for one that ran out
of time), kept in its store, and counted again from when it is next
topped up or paid into.
