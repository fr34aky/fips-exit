# Paying as it goes: channels

A client pays for what it uses while it uses it, through a Cashu payment
channel. Off unless you build it in, and it rests on a draft.

## Set up

1. Set up [selling access](selling-access.md) first.
2. Install the payment service built to take channels, from a checkout
   (a release is built without them: `git clone --branch v<version>
   https://github.com/fr34aky/fips-exit`, and a Rust toolchain), and name
   the mints of `MINTS` that are not your own:

   ```sh
   ./install.sh channels
   # in /etc/fips-exit/config:
   CHANNEL_MINTS="https://mint.example.org"
   ```

3. Restart the service, and see what the exit's own test of each mint
   found. It needs the wallet to hold 64 sat at that mint:

   ```sh
   sudo systemctl restart fips-exit-payd
   sudo fips-exit channels
   ```

## In detail

A payment channel lets a client pay for what it uses while it uses it,
without a package's price up front. The client locks ecash at a mint, for
this exit and itself together, and from then on a payment is a number and
a signature: so many sat of it are the exit's now. The exit checks each
without asking the mint, and what it adds buys bytes at
`PRICE_MSAT_PER_GB`. If the exit disappears, the client takes everything
back when the channel has expired.

**It is off unless you build it in, and it rests on a draft**
([`docs/paid-exit.md`](paid-exit.md), *Channels*): the two ends compute a channel by one
revision of a proposal for Cashu that has changed before and will again.
A client of another revision opens no channel here, and is told which
this exit has.

```sh
./install.sh channels                       # the payment service, built to take channels (from a checkout)
# in /etc/fips-exit/config:
CHANNEL_MINTS="https://mint.example.org"    # of the mints in MINTS, those that are not your own
sudo fips-exit channels                     # what was found of each mint, and the channels
```

- **Name only mints you do not run.** A channel protects its payer because
  the mint lets nobody spend what is locked alone before the expiry. At
  your own mint you could, and a client has no reason to believe otherwise.
  Nothing here can check whose a mint is: it is your word, in the config.
- **The exit tests each mint itself before it takes a channel there.** It
  opens two channels of a few sat with itself, from its own wallet, and
  tries what must not work (spending what is locked with one signature,
  taking it back early) and what must (closing with both signatures,
  taking it back after the expiry). That takes two to three minutes, costs
  what the mint takes in fees, and needs the wallet to hold 64 sat at that
  mint: until it does, `fips-exit channels` says so and no channel is
  taken. Only what the mint itself says counts: a test during which the
  mint was not heard, or that took too long, is not made, and made again
  within the hour. A mint that passed is tested again when it calls itself
  another version; one that failed, a day later. The exit's advert and its terms
  say `channel` only where a mint has passed.
- **A channel lasts two hours at the least and a week at the most**, by
  its payer's choice. The exit takes it to the mint at half its life,
  twelve hours after it was opened at the most, when it is used up, or
  when its payer asks. Only then is the money in the wallet, and only then
  does `fips-exit wallet` count it as sold; until then `fips-exit channels`
  says how much is the exit's in channels at each mint.
- **Nothing is carried that is not paid for.** A client pays ahead, as
  little at a time as it likes; what is paid buys bytes for a package as
  anything else that is paid does: the client's own, with a key that is
  said once, or the package whose key it sent. The package lasts as long
  as the channel at the least.
- **What it costs this machine:** an update is a few milliseconds of
  computing and no request to the mint. One address has two channels at
  the most, and all together 256.
- **What can be lost:** a channel that could not be closed before its
  payer took everything back after the expiry (the mint was away for
  hours, or this machine was) is written to the journal as `LOST`, with
  what was the exit's share. The bytes it bought were carried.
- **Channels that are open are money, whatever the config says now.**
  Taking a mint out of `CHANNEL_MINTS` opens no new channel there, and
  those that are open are still taken to the mint. A payment service
  installed without channels (`./install.sh`) cannot do that: it says so
  in capitals when it starts and finds any, and what is the exit's in them
  is lost at their expiry unless the build that takes channels is put
  back.

A client talks to it with JSON, from the address it is carried at:

```text
GET  /v1/terms          "methods" names "channel", and "channel" says the revision of the draft, the
                        key a channel is opened to, the mints, and how long and how large one may be
POST /v1/channel        {"params", "funding", "balance", "signature", "key"?}    open one
                        {"params", "fund": {"token", "change"}, "key"?}         or have the exit fund it
                        {"channel", "balance", "signature", "tokens"?}           pay more
                        {"channel", "close": true, "balance"?, "tokens"?}        ask for it to be closed
GET  /v1/channel/<id>   what it is now; once it is closed, what the mint signed, of which the payer
                        makes its own share
```

A payer with ecash and no internet cannot lock a channel itself: it
sends a token and outputs for its change instead (`fund`), and the exit
swaps it for what the channel locks and the change ([Paying with no
internet](paying-offline.md), *Opening a channel*). The answer is the
channel as `GET` gives it, with `funding`, the proofs of what is locked,
and `change`, the mint's signatures on the change (7 days). The channel is
open, with nothing signed to close it with: the payer checks what is
locked, signs a balance of 0 and sends it as a payment, or pays.

A payment, or the request that closes the channel, may ask for tokens
([Reputation](reputation.md), *Payment channels*) for what the channel
paid since its last ones: `"tokens": {"keys": "<key set id>", "from":
<sat>, "blinded": ["<base64>", …]}`. They are for its balance from `from`,
which must be where its last tokens end (`tokens_from` in what the channel
is now, 0 at first), to the request's `balance`: with a payment, 100 sat
or more; with the close, which then names the channel's whole balance,
whatever is left, and less than 100 sat only once. One blinded message for
each token that amount is given, for the key set the terms name; where
that would be more than 50, the 50 that carry the most, and the rest is
for the next ones (`tokens_from` says where they begin). They are checked
before the payment is taken (`400`, code `tokens`, or `409`,
`token-keys`, and nothing is taken or asked), kept with the payment, and
the answer carries their signatures, `"tokens": [...]`, in the order sent.
Sent again from the same `from` with the same messages, a request gets
the same, whatever the channel is by then; with other messages, it is
refused. Tokens for a balance paid before are given on its signature,
checked again. A channel that ended with nothing that came to the exit
(`lost`, `empty`) gets none, and the request that opens a channel asks
for none.

`fips-exit-pay` pays by channel in a build that asks for it: see *Paying
by channel* in [Buying from a Linux node](buying-from-linux.md#paying-by-channel).
