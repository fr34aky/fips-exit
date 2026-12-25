# Paying with no internet

A buyer on a network with no internet can't pay an exit today. Its ecash
is fine. But to hand over a token worth the price it usually has to swap
its coins at the mint first, and opening a payment channel means locking
coins at the mint. Both need the internet, which is what it is trying to
buy. This design lets the exit do that swap for the buyer, with the
buyer's change going back to it.

Phase 1, this repository's part, is built and in fips-exit 0.19.0; phases
2 and 3 are fips2go's, and built there for its next release (*Phases*). The
decisions in it were made with the user on 2026-12-21 (*Decided with the
user*, at the end).

## What it is for

A local Wi-Fi with no internet of its own: a `!FIPS` network, or any other
network whose peers find each other by mDNS. On it, an exit with its own
internet announces its advert by mDNS ([Being found](being-found.md),
`ADVERT_MDNS=on`). That exit can be a fips-exit box with a second
interface, and later a fips2go phone with mobile data. Buyers on the
network find it with `fips-exit-pay find` or fips2go, pay, and are carried.

The buyer:

- has no internet before it has paid;
- already holds ecash at a mint the exit accepts, from earlier, when it
  was online;
- may hold it in coins of any size: wallets keep powers of two, so the
  coins seldom add up to a price.

A phone exit is announced only on its local network, never on Nostr, so
it is not shown to the whole world. That is fips2go's part, and it is
designed separately.

## How it works

The buyer hands the exit coins worth more than the price, together with
blinded outputs for its change. The exit sends the mint one ordinary swap
(NUT-03): the buyer's coins in; out, outputs of the exit's own for the
price and the buyer's outputs for the change. It keeps its share and
returns the mint's signatures on the change. The buyer unblinds them into
coins of its own, with no internet.

```text
buyer (no internet)            exit                          mint
  coins + change outputs  -->  checks them
                               swap: coins in,
                               its outputs + the change  -->  signs
                          <--  change signatures (DLEQ)  <--
  unblinds the change
```

The mint sees one swap, as from any wallet. Nothing new is asked of it.

## Buying a package

`POST /v1/orders` takes one new field beside `token`:

```json
{
  "package": "1gb",
  "token": "cashuB…",
  "change": {
    "outputs": [{"amount": 8, "id": "00ab…", "B_": "02…"}, …]
  }
}
```

- `outputs` are blinded messages as the mint takes them (NUT-00), all of
  one keyset of the token's mint.
- The buyer's wallet makes them from its seed, with the next numbers of
  its counter (NUT-13), and puts the coins it hands over aside as pending.
  The mint can give their signatures again later (NUT-09), which is what
  makes withheld change recoverable.

The exit checks, before anything goes to the mint:

1. The token is of a mint it accepts, as now.
2. The outputs' keyset is that mint's current keyset.
3. The change adds up exactly: the token's value, less the mint's fee for
   redeeming it, less the price, is the sum of the outputs' amounts.
4. Each amount is a power of two, and there are at most 64 outputs.
5. The token is worth at most 10 times the price (*Limits*).

An order that fails a check is refused with the reason, and the token is
left untouched, as now. Then the order is written down, with the outputs,
before the swap is sent, so that a crash loses nothing (*State*). The
exit's own outputs follow from the wallet's seed and the order, as the
wallet's own follow from its seed and a counter, so that what the mint
signed of them is found again after a lost answer. Once the swap is
signed, their proofs go into the wallet as they are: their secrets are the
wallet's alone, and swapping them again would cost a second fee. (Built:
`wallet_change.rs`.)

The answer is the order's answer now (the package's key, and report tokens
where they were asked for), and `change`: the mint's signatures, in the
outputs' order, each with its DLEQ proof (NUT-12). The buyer checks each
proof against the mint's key for its amount, and unblinds the signature
into a coin.

A lost answer is asked for again, either way a client does it now:

- `GET /v1/orders/{id}` gives the same answer again for 7 days.
- `POST /v1/orders` with the same token (what a client does when it does
  not know the order's id) is answered as the first time, `change`
  included. The answer then also names the outputs the signatures are of
  (`change.outputs`, as the first order carried them). The outputs in the
  second request are not looked at: they may be other ones, made after
  the wallet's counter moved on. A wallet finds the first ones again by
  its counter (NUT-13).

Without `change`, an order is taken as now: a token worth the price, up to
a tenth more, and nothing given back.

## Opening a channel

A channel opened this way takes two requests. The payer's signature on a
balance is over the funding coins as the mint signed them (`sig_all`,
NUT-11, each input's `C` among what is signed). So the payer can only sign
once it has the funding signatures, which come out of the swap.

**1. Funding.** `POST /v1/channel` with `fund` in place of `funding`, and
no balance or signature:

```json
{"params": {…}, "fund": {"token": "cashuB…", "change": {"outputs": […]}}, "key": "…"}
```

Both ends compute a channel's funding outputs from its parameters and the
secret they share, blinding factors included (`fips-exit-channel`). So the
exit makes the funding outputs itself, and the buyer sends only its coins
and its change. The checks are an order's, with the amount the channel
locks in place of a price: `funding_token_amount` in the parameters (the
capacity, with the fees of paying it out and of closing). So in check 3
the change is the token's value, less the mint's fee, less that amount; and
the 10 times of check 5 are of that amount too.

The channel is written down, *funding*, with the token's proofs and the
buyer's change outputs, before the swap goes to the mint (*State*). The
swap is: the coins in; the funding outputs and the change out. The answer
is the channel as `GET /v1/channel/<id>` gives it, with `funding`, the
proofs of what is locked (the exit unblinds them: both ends know the
blinding), and `change`, the mint's signatures on the change, each with its
DLEQ proof. The payer checks the funding as a payee checks what is locked
(`check_funding`). The channel is now open, with nothing signed to close it
with, as a channel opened at a balance of nothing is now.

**2. Opening.** The payer signs balance 0 and sends what it sends now to
pay: `{"channel", "balance": 0, "signature"}`. The exit checks the
signature against the funding and keeps it. Or the payer pays at once.
From then on it is as any channel. (Built: `channels.rs`, `fund`.)

A funded channel that is never signed is carried for nothing, since
nothing was paid on it. The exit cannot close it either, as it has no
signature of the payer's; the payer takes its coins back at the expiry, as
with any channel. The exit keeps it, and its signatures, until then.

`GET /v1/channel/<id>` gives the funding and change signatures again, for
7 days, and the funding signatures for as long as the channel is kept. A
second request with the same parameters is answered as the first, as an
order's is.

## When the mint's keys changed

A wallet makes outputs with the keys it saw when it last reached the mint.
If the mint has rotated its keyset since, the outputs are refused. So the
exit, which is online, passes on the current keys of its mints:

```text
GET /v1/mints/keys      {"<mint url>": {"id": "01ab…", "unit": "sat", "keys": {…}, "input_fee_ppk": n, "final_expiry"?: t}, …}
```

Each is the keyset the mint signs sat with, as the mint gives it (NUT-01),
for each mint that gives change: as the mint said when the exit last
reached it, every 15 minutes (sooner while it fails). Nothing is asked of a
mint for this request, which anyone on the mesh can send. The buyer checks that the keys
give their keyset id (NUT-02: an id of version 2 is of the unit, the fee
and the expiry too, so they are passed on as well). It cannot
check offline that the keyset is the mint's: an exit that gave keys of its
own could sign change that is worth nothing. That risk is the change's
alone. The wallet checks those coins with the mint the next time it is
online, and reports the exit if they are not the mint's.

This replaces a *payment lane*: no internet at all, however brief, for a
buyer who has not paid.

## What `/v1/terms` says

`"change": true` where the exit swaps for buyers. A client that sees it
may send `change`. One that does not, or an exit from before, does what
is done now: an exact token, made at the mint.

## Limits

- **10 times the price.** The coins handed over may be worth at most 10
  times the package's price, or the amount the channel locks. That covers a buyer
  who holds one larger coin, and keeps an exit from being a free swap
  service for anyone who wants coins split.
- **64 outputs**, and amounts that are powers of two: a wallet's own.
- **7 days.** The exit keeps the change signatures for a week, to give them
  again if the answer was lost. After that the buyer asks the mint for
  them (NUT-09).
- The rest of an order's limits are as now: how much may be ordered at
  once, and from which address.

## State

An order is written down with the buyer's outputs before the swap goes to
the mint, and so is a channel being funded, with its funding outputs. What
then happens is found out as for an order now, by asking the mint whether
it signed the exit's outputs (an order's share, or a channel's funding)
and whether the token is spent (`signed_each`, `spent_each`):

```text
signed                    paid: the order is granted, or the channel funded, and
                          the change signatures are kept with it
not signed, and spent     someone else spent the token: nothing is granted
not signed, not spent     it may yet arrive: asked again, for a while
```

A restart asks again for each order left open. The buyer's outputs are
asked about with the exit's own, in the same restore.

## Who risks what

- **The exit** takes no more than it is handed, and grants nothing before
  the mint signed its share. A token spent twice is the buyer's loss.
- **The buyer** risks its change, and only its change:
  - *Withheld* (the exit swapped as asked but did not answer, or answered
    with something else): the wallet gets the signatures from the mint,
    by its counter, the next time it is online.
  - *Not asked for* (the exit swapped the coins to outputs of its own):
    the change is lost. The wallet can tell, since the mint knows nothing
    of its outputs, and has the order to report.
  - *Fake keys* (*When the mint's keys changed*): found out at the next
    connection, as above.
  - *A channel's funding withheld* (the exit funded it but did not answer
    with the signatures): the payer computes the funding outputs itself,
    as the exit does, so it asks the mint for their signatures (NUT-09)
    the next time it is online, and takes its coins back at the expiry.
    Until then it is carried for nothing, and pays nothing.
- **Keeping the change small** is the wallet's: it picks the coins that go
  least over the price.

What a buyer can report of an exit that kept its change is an open
question (*Open questions*).

## Phases

1. fips-exit: `change` in orders and channels in the payment service,
   `GET /v1/mints/keys`, and `"change"` in the terms. The fields in
   `fips-exit-proto`, with vectors. `fips-exit-pay buy` and its channels
   with `change` where the exit offers it. (Built: the rules in
   `fips_exit_proto::change`, held to `vectors/change.json`; `fips-exit-pay
   buy` in a build with channels, `client/src/change.rs`; `channel open`
   has the exit lock the channel with `fund` where it gives change,
   `client/src/payer.rs`, `plan_by_exit` and `funded`.)
2. fips2go: the wallet makes change outputs and pays offline, and gets its
   change back from the mint when it is online.
3. fips2go as an exit, on its local network only, using the same code.

## Open questions

- **Reporting kept change.** The four problems a buyer can report
  ([Reputation](reputation.md), *The report*) do not name it. Assumed: a
  fifth, later, once wallets can tell.
- **Fees.** The mint's fee for the swap is counted on the buyer's coins,
  as for a token now. The exit's own outputs pay no second fee until it
  takes them in, which is its own cost, as with a channel's.
- **Coins of two mints.** A token is of one mint. A buyer whose coins are
  at two mints the exit accepts pays from one. Assumed: enough.

## Decided with the user

- **2026-12-21:** the use case: paid internet on a local network with no
  internet, the exit found by mDNS only, and a phone exit never announced
  on Nostr. The buyer holds ecash already. The exit swaps for it and gives
  the change back, rather than a lane to the mints before paying, or
  taking a token as it is and granting what is over. Coins worth at most
  10 times the price. The exit passes on its mints' current keys. Change
  signatures kept 7 days.

## Sources

- Cashu NUTs: NUT-00 (blinded messages), NUT-02 (keysets and their ids,
  fees), NUT-03 (swap), NUT-09 (restore), NUT-12 (DLEQ proofs), NUT-13
  (deterministic secrets).
- [Paying as it goes](channels.md), and `fips-exit-channel`: what both ends
  of a channel compute.
- [Design of paid exits](paid-exit.md): orders, the wallet, and what is
  written down before a mint is asked.
