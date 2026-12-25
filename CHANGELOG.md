# Changelog

What changed in each release of fips-exit. The newest is at the top; what is
on `main` and not released yet is under [Unreleased]. A release moves it under
its version, and that section becomes the release's notes
(`.github/workflows/release.yml`).

## [Unreleased]

## [0.19.0] - 2026-12-25

Paying with no internet, and what a phone needs to sell its own. An exit
that takes tokens now gives change: a buyer whose wallet cannot reach its
mint hands over a token worth more than the price, and the exit has the
mint swap it and gives the rest back, for a package or for a channel the
exit locks ([Paying with no
internet](https://github.com/fr34aky/fips-exit/blob/v0.19.0/docs/paying-offline.md)).
Packages may last hours or minutes as well as days, and `fips-exit pause`
stops an exit selling and carrying for a while without costing its buyers
the time. The payment service is a library as well as a daemon, with a
carrier's *room* for an exit that sells for a session only: fips2go's
selling runs it, from fips2go's next release. And the payment service's
wallet no longer counts as its own what it gave away when a mint's answer
was lost, and finds again from its seed all it made.

`fips-exit-pay` (0.14.0), `fips-exit-proto` (0.12.0), the payment service
(`fips-exit-payd`), the client's daemon (`fips-exit-client`, which counts
an exit's pauses apart) and the `fips-exit` script changed; the exit's
daemon (`fips-exitd`) and `relay/` did not, and the daemons' versions move
with the release. On an exit that sells access: install 0.19.0, or update
it from fips-ui (an exit whose payment service takes channels runs
`./install.sh channels` from a checkout of `v0.19.0` instead, as an
archive's is built without them), then `sudo systemctl restart
fips-exit-payd`: until it runs again, the payment service that ran before
gives no change and knows no pause. Nothing needs setting: change is given
wherever tokens are taken, a package in hours is offered once `PACKAGES`
names one, and `FORGET_BUYERS` is off unless it is set. An exit that sells
nothing need not be updated. On a Linux machine that buys: install 0.19.0
and `sudo systemctl restart fips-exit-client` to buy packages in hours and
to count an exit's pauses apart; change is asked for only by a
`fips-exit-pay` built with channels (`./install.sh channels`). A client from
before passes packages in hours over, and pays as it did.

Paying with no internet, phase 1, part one: orders that give change
([Paying with no internet](https://github.com/fr34aky/fips-exit/blob/v0.19.0/docs/paying-offline.md)). The payment service
takes a token worth more than a package's price, up to 10 times it, with
blinded messages for the rest (`"change": {"outputs"}` in `POST
/v1/orders`), sends the mint one swap of its own outputs for the price and
the buyer's for the change, and answers with the mint's signatures on the
change. A lost answer is found again as an order's is now; the change is
given again for 7 days. The terms say `"change": true`. Nothing changes for
a purchase without `change`.

Part two: channels funded with change, in a build that takes channels. A
payer sends its channel's parameters, a token and outputs for its change
(`"fund"` in `POST /v1/channel`) in place of what it locked; the exit swaps
the token for the channel's funding and the change, and answers with the
proofs of what is locked and the change. The payer then signs its first
balance and pays as with any channel.

Part three: `GET /v1/mints/keys`, the keyset each mint that gives change
signs sat with now, as the mint gives it (NUT-01), for a buyer with no
internet whose wallet saw older keys.

Part four, the client side: `fips-exit-pay buy --token-file`, in a build
with channels, asks for change where the exit gives it and the token is
worth more than the price. The rest comes back as a token in a file of
its own, unblinded from the mint's signatures, each checked by its DLEQ
proof against the keys the exit passes on, which are checked to be of
their id. What unblinds the change is kept before the order goes out, so
the same command again gets the same change. The change rules both ends
compute alike (the mint's fee, what is due, the amounts, the 10 times
and the 64 outputs) are in `fips_exit_proto::change`, held to
`vectors/change.json`.

Part five: `fips-exit-pay channel open`, where the exit gives change, has
the exit lock the channel (`fund`): the token goes to the exit with outputs
for what the channel does not lock, in the keyset the exit passes on, and
what is locked and the change are checked by the mint's DLEQ proofs. No
mint is asked to open a channel. An answer that was lost is found at the
mint, as for a channel this node locked. Elsewhere, or for a token worth
more than 10 times what the channel locks, this node locks it at the mint
as before.

Selling internet on a local network (fips2go's `docs/selling-internet.md`),
phase 1: package terms in seconds. A package's term in `PACKAGES` may be
hours, minutes or seconds (`1gb-3h:1GB:150:3h`; 10 minutes and up) as
well as days. Such packages are said apart from the others, so that a
client from before them, which would read them as of no term, passes them
over: a `package-seconds` tag in the advert (`vectors/advert.json`, which
`fips-exit advert` is held to as well), and `packages_seconds` in `GET
/v1/terms`; an order of one says `seconds` for `days`. The store keeps the
term in seconds beside the days it reaches into, which a payment service
from before reads. `fips-exit-pay` lists and buys them, and shows terms as
`1 day`, `3 h`, `1 h 30 min`.

Then pauses ([Selling access](https://github.com/fr34aky/fips-exit/blob/v0.19.0/docs/selling-access.md), *Pauses*). `fips-exit
pause` stops the exit selling and carrying for a while, and `fips-exit
resume` goes on: each package that was live ends later by the time the
pause lasted, and one that came to life in it by the time since. Paused, `/v1/terms` says `"paused": true` and names no way of
paying, a package's standing is `paused`, and an order, a channel opened
or funded, or a payment on one is refused with `exit-down` (as a client
from before knows it). `fips-exit-client` counts a time with nothing back
that the exit says is paused apart (`pauses`, `paused_seconds` in the
history), neither served nor unserved, and the package not over for it;
a package is judged by its time in use less that, and a session that
did not reach the exit while it was paused does not make it one to avoid
([Reputation](https://github.com/fr34aky/fips-exit/blob/v0.19.0/docs/reputation.md), *By package*); `fips-exit-pay find`
shows how often an exit paused. `fips-exit-pay channel keep` pays
nothing while the exit is paused, and its `terms` say so.

The payment service as a library ([Paid exits](https://github.com/fr34aky/fips-exit/blob/v0.19.0/docs/paid-exit.md), *As a
library*), for a phone that sells its internet: `fips-exit-payd` is now
the daemon on top of `fips_exit_payd`, which keeps its accounts through a
`Carrier` (the daemon's control socket, or an app's own forwarding),
answers a connection over any stream, and takes the operator's commands
as lines. The daemon behaves as before, but for a connection to the
control socket for each command, and `pause` and `resume` telling the
daemon at once. Paying a BIP-353 name is a feature, `bip353`, on by
default. And `FORGET_BUYERS=on` ([Selling access](https://github.com/fr34aky/fips-exit/blob/v0.19.0/docs/selling-access.md),
*What is kept of a buyer*): a week after a package was last live its
buyers' addresses are taken off it, off the orders it was paid with and
off channels that ended as long ago, and npubs named nowhere else are
forgotten; the sums are kept. Off by default.

A carrier's room ([Paid exits](https://github.com/fr34aky/fips-exit/blob/v0.19.0/docs/paid-exit.md), *As a library*), for a
phone that sells for a session: `Carrier::room` says until when it carries
and how many bytes it may still carry. Under one, only packages that end
by then and fit with what is owed (what live packages may still use, and
open orders) are offered, advertised and sold, a top-up judged by its
package's end and what is left of it, checked again in the transaction
that writes the order; a package settled late ends with the room all the
same; a token alone pays; and `resume` moves no end past the room's. A
carrier without one, as the daemon's, changes nothing.

A wallet's first seed is made where links are refused, as in an Android
app: it was given its name with a hard link, which Android's SELinux
refuses to every app, so the library could not start on a phone. On
Android it is renamed there instead, after a look that no seed is there
yet; elsewhere nothing changes.

The wallet does not count spent proofs as its own after a lost answer. For
a token (`wallet token`) or an invoice (`wallet pay`, and what is sent on
by itself) whose sum it has no proofs for, it has the mint exchange some
first. The wallet library (cdk 0.18.3) did that inside the token or the
payment, and where the mint's answer to it was lost, kept both what it got
and what it gave: `wallet` said more than there was, and a token with such
a proof in it was refused whole. The exchange is a thing of its own now,
before the token or the payment: where it is cut off, the mint is asked
what became of it, and it is finished or undone by that. Until the mint
says, what was exchanged is held back (`wallet` says it is under way), and
the rest can be spent. What the mint took for it is among the withdrawals
(`wallet out`), as an `exchange`. Proofs an earlier version left behind are
struck off once the service has started.

A wallet that counted again what its seed has at a mint goes on from where
it was. The wallet library (cdk 0.18.3) counted on by as far as it had come,
each time: what a wallet of more than three hundred outputs made after that
was too far on to be found, had its file been lost and only the seed been
left. After a start with the seed alone, such proofs are looked for too: a
few hundred outputs each minute, once the mint is reached and tokens of it
are taken.

Payment channels at an exit that serves for a while (a phone's session,
`Carrier::room`), in a build that takes them: offered while one can live
its two hours before the end, ending by it, and paid into up to the bytes
the exit may still carry. `Service::close_channels` takes them all to the
mint before such an exit stops
([Paid exits](https://github.com/fr34aky/fips-exit/blob/v0.19.0/docs/paid-exit.md), *As a library*).

## [0.18.0] - 2026-12-21

How busy an exit is, among its own figures: phase 4d of the [reputation of
exits](https://github.com/fr34aky/fips-exit/blob/v0.18.0/docs/reputation.md).
A paid exit's advert now says how many packages bought there are live, by
band (5+, 10+, 25+ …, never the number and nothing under 5, so that one
purchase does not show in the next hourly advert), and `fips-exit-pay
find` shows it beside the uplink and *up*. Each run of the advert also
keeps what it said of the exit in its state, which fips-ui's *Last advert*
card shows. fips2go shows active packages from its next release.

`fips-exit-pay` (0.13.0), `fips-exit-proto` (0.11.0), the payment service
(`fips-exit-payd`, which counts them) and the `fips-exit` script changed;
the exit's daemon (`fips-exitd`), the client's (`fips-exit-client`) and
`relay/` did not, and the daemons' versions move with the release. On an
exit that sells access: install 0.18.0, or update it from fips-ui (an exit
whose payment service takes channels runs `./install.sh channels` from a
checkout of `v0.18.0` instead, as an archive's is built without them),
then `sudo systemctl restart fips-exit-payd`: until it runs again, the
payment service that ran before does not know `active`, and the adverts
say no active packages, with nothing to warn of it. Nothing needs
setting: the next hourly run of the advert after the restart asks the
payment service for the count. An exit that sells nothing need not be
updated. On a Linux machine that buys: install 0.18.0 to see them in
`find`; clients before this list an updated exit as before, without them.

### Added

- *Active packages* among the exit's own figures (phase 4d of the
  reputation of exits, *The exit's own figures*): a paid exit's advert says
  how many packages bought there are live, `["active", "25"]`, by the lower
  bound of a band (5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000),
  never the number and nothing under 5, so that one purchase does not show
  in the next hourly advert. The payment service counts them for it with
  a new `active` on its socket for the operator: live packages paid into by
  an order or a payment channel, not those given away. `fips-exit-pay find`
  shows it after the uplink and *up* (`it says: …, 25+ active packages`),
  and `--json` as `says.active_packages`. fips-exit-proto reads it as
  optional: an `active` that is not a band, or at an exit that does not
  sell, says nothing. Clients before this list the exit as before.
- The advert's run state (`/var/lib/fips-exit/advert.json`) keeps what
  the advert said of the exit, under `event.says`: `uplink_mbit`,
  `up_permille` and `active_packages`, as `find --json` has them, each
  null where not said. fips-ui shows it on the *Last advert* card.

## [0.17.0] - 2026-12-14

The exit's age and its own figures, and what others can see of an exit in
`find`: phases 4a, 4b and 3c of the [reputation of
exits](https://github.com/fr34aky/fips-exit/blob/v0.17.0/docs/reputation.md).
Each hourly run of `fips-exit advert` now has the certificates of the
exit's token keys stamped with OpenTimestamps and sends the proofs with
them, so that a client can count from Bitcoin's blocks how long the exit
has been on Nostr; the advert also says the exit's uplink, where the
operator sets `UPLINK_MBIT`, and how much of the last 30 days it was up.
`fips-exit-pay find` shows, beside each exit it lists, the buyers' reports
of the last 30 days and the names put to them, what its certificates say of
its tokens, what it says of itself, and its age. fips2go shows the same
from its next release.

`fips-exit-pay` (0.12.0), the `fips-exit` script, `fips-exit-proto`
(0.10.0) and `relay/` changed; the exit's daemon (`fips-exitd`), the
client's (`fips-exit-client`) and the payment service (`fips-exit-payd`)
did not, and the daemons' versions move with the release. On a relay on the
mesh, first: the files of `relay/` from `v0.17.0`, `strfry.conf` among
them, as [Keeping it up to
date](https://github.com/fr34aky/fips-exit/blob/v0.17.0/docs/relay-on-the-mesh.md#keeping-it-up-to-date)
says; until then it refuses the proofs and the older certificates its
exits send. On an exit: install 0.17.0, or update it from fips-ui (an exit
whose payment service takes channels runs `./install.sh channels` from a
checkout of `v0.17.0` instead, as an archive's is built without them), and
set `UPLINK_MBIT=` in `/etc/fips-exit/config` if its uplink is to be said
(fips-ui 0.22.0 has the field). Nothing needs restarting: the next hourly
run stamps the certificates, and a later one sends the proof once a block
holds it. Update before 2027-01-02, so that the certificate of period 693,
the current one, is stamped in time to count. On a Linux machine that
buys: install 0.17.0. An exit not updated is listed as before, with no age
and no figures of its own; clients before this release list an updated
exit as before, and show none of it.

### Added

- `fips-exit advert` stamps the certificates of the token keys with
  OpenTimestamps (phase 4 of the reputation of exits, *Stamps*): each of
  the current period and the next goes, hashed with a nonce, to
  OpenTimestamps's public aggregators; later runs ask their calendars until
  a Bitcoin block holds it, check that block's header with mempool.space
  and blockstream.info, keep the proof beside the certificate, and send it
  with the certificates, as a NIP-03 event (kind 1040) by the exit's key.
  The run's state says where each stamp is (`stamps`). Clients will count
  an exit's age from these proofs: a certificate counts only where a block
  no later than a day after its period holds it, so period 693's, the
  current one, has to be stamped by 2027-01-03.
- The exit's own figures in its advert (*The exit's own figures*):
  `UPLINK_MBIT=` in the config says the uplink's speed (`["uplink",
  "100"]`), and `["up", "995"]` how much of the last 30 days the exit was
  up, in per mille, as the advert's hourly runs found it, kept in
  `/var/lib/fips-exit/up.json`; said once that record is a week old. Both
  the operator's word. `fips-exit-proto` 0.10.0 reads them, as optional
  (`Advert::uplink_mbit`, `Advert::up_permille`), and passes over one out
  of bounds rather than the advert; its vectors have the cases.
- `fips-exit-pay find` shows what others can see of the exits it lists
  (phases 3c and 4b of the reputation of exits): asked again of the relays
  that answered, the reports of the paid ones of the last 30 days, checked
  and weighed (*3 reports in 30 days, backed by 1,200 sat: 2 paid but not
  served, 1 unreachable*) and the names put to them (*1 of them by npub1…
  (you follow them)*, where `NOSTR_NPUB=` in `client.conf` gives your npub;
  the follow list then read from the public relays alone); *gives no
  tokens* or *changed its token keys in this period*, from the exit's
  certificates; what the exit says of itself (*it says: 100 Mbit/s, up
  99.5% of 30 days*); and its age (*on Nostr since 2026-03-14 (proven),
  certified 9 of the 10 periods since*), from the proofs of its
  certificates' stamps and the headers of their blocks, which mempool.space
  and blockstream.info give and have to agree on, kept in `headers` in the
  state directory. With `--json`: `reports`, `token_keys`, `age`,
  `age_not_shown` and `says`.
- `fips-exit-pay`'s feature `headers`: the block headers of the age
  (`explorer`) and where they are kept (`Kept::headers`), without the rest
  of `find`, for fips2go, which reads the age with the same explorers and
  checks.
- `fips-exit-proto` 0.10.0, behind the feature `tokens`, reads what
  clients are to show of an exit (phases 3c and 4b): `report::Summary`
  counts its reports and what they weigh, `tokens::Keys` says whether its
  certificates give tokens or changed their keys in a period, and the
  module `stamp` reads the proofs of the certificates' stamps, checks a
  block's header and counts the exit's age. New vectors,
  `vectors/stamps.json`, which the relay on the mesh and the script are
  held to as well; among them a real certificate's stamp, by
  OpenTimestamps's calendars in Bitcoin block 980002, from the `.ots`
  file to its age.

### Changed

- `fips-exit advert` sends every certificate it keeps to its relays, not
  those of the last four periods: a client counts the exit's age from the
  first.
- The relay on the mesh (`relay/`) takes the proofs of the certificates'
  stamps (kind 1040, by the certificate's author, one path to one Bitcoin
  attestation), and certificates of any period from 693 on. Its daily
  prune keeps those of the last four periods as before, older ones while
  their exit has a current advert there, three of a key and period at
  most, and a proof while its certificate is there. Its `strfry.conf`
  takes events of any age, as an exit's first certificate grows old.
  Update a relay on the mesh with the files of `relay/` from this release,
  `strfry.conf` among them, before its exits update, or it refuses what
  they send until it is.
- `offchain.pub` is no longer among the default relays (`ADVERT_RELAYS=default`,
  `fips-exit-pay find` and `report`): it has refused adverts from keys
  outside its web of trust since December 2026, an exit's among them. The
  relay on the mesh and five public relays remain.

## [0.16.0] - 2026-12-13

The buyers' side of reports, in fips-exit: phase 3b of the [reputation of
exits](https://github.com/fr34aky/fips-exit/blob/v0.16.0/docs/reputation.md).
A purchase from an exit that signs tokens (one that sells, from 0.15.0)
now asks for them, checks them and keeps them; `fips-exit-pay report`
reports a problem with that exit, weighed by the tokens it carries and
signed by a key of that purchase alone, and an hourly user timer sends it
to public relays, never to the relay on the mesh. Each exit then carries
the reports it finds there to the relay on the mesh, which takes those
that check, so that a phone on the mesh alone can read them. Nobody is
shown a report yet: that is 3c, in `find` and fips2go, and fips2go's own
tokens and reports come with its next release.

`fips-exit-pay` (0.11.0), the `fips-exit` script, `fips-exit-proto`
(0.9.0) and `relay/` changed; the exit's daemon (`fips-exitd`), the
client's (`fips-exit-client`) and the payment service (`fips-exit-payd`)
did not, and the daemons' versions move with the release. On a Linux
machine that buys: install 0.16.0, then, as each user who buys, `systemctl
--user enable --now fips-exit-pay-report.timer`, which sends reports once
they are due. A router's package is built without `find`: it reads no
relays, so it asks for no tokens and has none to report with. On an exit:
install 0.16.0, or update it from fips-ui (an exit whose payment service
takes channels runs `./install.sh channels` from a checkout of `v0.16.0`
instead, as an archive's is built without them). Nothing needs
restarting: the next hourly run of `fips-exit advert` carries reports,
where `ADVERT_RELAYS` names a relay on the mesh and a public one, as
`default` does. An exit not updated carries none and sells as before. On
a relay on the mesh: the files of `relay/` from `v0.16.0`, as [Keeping it
up to
date](https://github.com/fr34aky/fips-exit/blob/v0.16.0/docs/relay-on-the-mesh.md#keeping-it-up-to-date)
says; its policy now asks strfry what it holds with `strfry scan`, so
where strfry is not `/app/strfry` with its config found by default, set
`RELAY_STRFRY` ([What it
takes](https://github.com/fr34aky/fips-exit/blob/v0.16.0/docs/relay-on-the-mesh.md#what-it-takes)).

### Added

- Tokens at purchase: where the exit's terms name a key set, `fips-exit-pay
  buy` asks the relays (`--relays`, or `find`'s) for every certificate of
  the period, not for this exit's, and takes the exit's; makes a report
  key for the purchase, splits the price into denominations and blinds one
  message for each token; keeps what unblinds them beside the order before
  the order is sent; and unblinds and checks the signatures when they come,
  with a purchase by token or once an invoice or an address is paid (`order`
  asks again later). The same token again sends the same messages. A
  purchase without tokens says why and keeps it.
- Tokens in payment channels: after `channel pay`, or a payment in
  `channel keep`, where the exit says 100 sat or more were paid since the
  channel's last tokens, and at the close for what is left. They are asked
  for after the payment, on what the exit already holds, so a refused batch
  never refuses a payment; a channel is one entry under one report key,
  and its relays are read once. `channel pay`, `keep` and `close` take
  `--relays`.
- `fips-exit-pay report <exit> <problem>`: `unreachable`, `not-served`,
  `broken` or `advert-wrong`, with the tokens of the newest purchase that
  has them or of `--order` (an order or a channel), on `--day`, carrying by
  default tokens worth the largest power of ten in the price (`--sat`
  puts in less), signed with the purchase's report key and due at a time
  drawn 2 to 26 hours later. Reporting the same purchase again replaces the
  report. `report <exit>` lists what was bought there and kept, and what was
  reported ([Reporting a problem with an
  exit](https://github.com/fr34aky/fips-exit/blob/v0.16.0/docs/buying-from-linux.md#reporting-a-problem-with-an-exit)).
- A name to a report: `report <exit> --name <npub>` prints the event, with
  the report key's proof in it, for any Nostr signer, and `--publish-name
  <file>` checks the signed one as a reader would and sends it with the
  report. Neither takes an npub that is this machine's fips key.
- Sending: `report --send` sends what is due, at every exit, to the public
  relays, each purchase on a connection of its own carrying the
  certificates its tokens are of, then the report, then the name. It never
  sends to a relay on the mesh, which knows this node's npub, nor while the
  whole machine goes through the exit a report is about. The user timer
  `fips-exit-pay-report.timer` runs it every hour; `install.sh` installs it
  and the release archives hold it.
- `find` says *gave no tokens* of an exit whose purchases had none, and,
  where this node's own history judged a package not served and its
  purchase has tokens and no report yet, prints the `report` command for
  it.
- Reports carried to the relay on the mesh: each run of `fips-exit advert`,
  where `ADVERT_RELAYS` names a relay on the mesh and a public one, asks the
  public relays for the reports of the last 30 days, the certificates of
  their exits and the names of the same days; checks them as the relay
  does; gives each relay on the mesh what it lacks, at most 500 reports a
  run, newest first; and says what it did in `advert.json` (`reports`)
  ([Being
  found](https://github.com/fr34aky/fips-exit/blob/v0.16.0/docs/being-found.md)).
- `fips-exit-proto` 0.9.0, behind the feature `tokens`: the report and the
  name written and read (`report::Report`, with its weight against the
  exit's certificates, and `report::Name`, with what its proof signs),
  random nonces and report keys, and `unserved_packages` in the history's
  summary, held to `vectors/reports.json`.

### Changed

- The relay on the mesh takes buyers' reports, read as `fips-exit-proto`
  reads them, where at least one token checks against a certificate of
  that exit it keeps, at most 1000 report keys' reports of one exit a day;
  and names whose proof holds and whose report it holds, three to a report.
  It asks strfry what it holds (`strfry scan`, `RELAY_STRFRY`). Its daily
  prune job also deletes reports past their expiration, and names whose
  report has gone ([Running a relay on the
  mesh](https://github.com/fr34aky/fips-exit/blob/v0.16.0/docs/relay-on-the-mesh.md)).
- The `fips-exit` script's BIP-340 works in Jacobian coordinates: a check
  takes about 2 ms instead of 90, held to the BIP's 15 test vectors.

## [0.15.0] - 2026-12-13

The exit's side of buyers' reports. A buyer's report of a problem with an
exit is to weigh what the buyer paid there, without saying who they are:
the exit signs blind tokens at each purchase, one for each part of the
price, and publishes the keys they are checked with. This release is that
side, phase 3a of the [reputation of
exits](https://github.com/fr34aky/fips-exit/blob/v0.15.0/docs/reputation.md).
An exit that sells makes token keys from its wallet's seed and signs the
blinded messages a purchase or a channel payment sends, and `fips-exit
advert` signs and publishes the certificate of those keys; the relay on
the mesh takes certificates. The buyers' side, which blinds, keeps the
tokens and sends reports, is phase 3b, and the reports shown in `find`
and fips2go are 3c: until then no client sends anything to sign, and
nothing a buyer sees changes.

The payment service (`fips-exit-payd`), the `fips-exit` script,
`fips-exit-proto` (0.8.0, with the feature `tokens` and its vectors) and
`relay/` changed; the exit's daemon (`fips-exitd`), the client's
(`fips-exit-client`) and `fips-exit-pay` did not, and the daemons'
versions move with the release. On an exit that sells access: install
0.15.0, or update it from fips-ui (an exit whose payment service takes
channels runs `./install.sh channels` from a checkout of `v0.15.0`
instead, as an archive's is built without them), then `sudo systemctl
restart fips-exit-payd`. The payment service makes its token keys in the
background once it starts again, and the next hourly run of `fips-exit
advert` after that signs and sends their certificate. An exit that sells
nothing need not be updated; updated, it signs a certificate without
keys, which says it gives no tokens. A client need not be updated. On a
relay on the mesh: the files of `relay/` from `v0.15.0`, as [Keeping it
up to
date](https://github.com/fr34aky/fips-exit/blob/v0.15.0/docs/relay-on-the-mesh.md#keeping-it-up-to-date)
says.

### Added

- Token keys: `fips-exit-payd` makes five RSA-2048 keys, for 1, 10, 100,
  1000 and 10000 sat, for each 30-day period, from the wallet's seed, a
  week before the period begins and in the background, so that a machine
  restored from its seed makes the same keys; it keeps them in `payd.db`
  for six periods. `/v1/terms` names the key set (`"tokens": {"period",
  "keys"}`) where something is sold and its keys exist. `fips-exit
  token-keys` lists the current period's public keys, and the next one's
  from a week before it begins. `fips-exit token-keys renew
  [<generation>]` moves to new keys after a leak, and never back: note the
  generation it shows beside the seed, as a machine restored at generation
  0 makes the leaked keys again ([Selling access](https://github.com/fr34aky/fips-exit/blob/v0.15.0/docs/selling-access.md)).
- Tokens at purchase: `POST /v1/orders` takes `"tokens": {"keys",
  "blinded"}` with a purchase by token, by invoice or on the chain, one
  blinded message for each token the price is split into (at most 50).
  They are checked before the mint is asked anything (`400 tokens`, `409
  token-keys`, and the token is left untouched), kept with the order, and
  signed once it is paid: in the answer to a purchase by token, and for an
  invoice or an address in `GET /v1/orders/<order>` and with its key. A
  purchase's messages are forgotten with its order, and after 190 days at
  the most.
- Tokens in payment channels: a channel's payment, or its close, takes
  `"tokens": {"keys", "from", "blinded"}` for what the channel paid since
  its last ones (at least 100 sat with a payment, what is left at the
  close), kept in the payment's own transaction; the same request again
  gets the same signatures, and the channel's view says where its next
  tokens begin (`tokens_from`) ([Payment
  channels](https://github.com/fr34aky/fips-exit/blob/v0.15.0/docs/channels.md)).
- The certificate of the token keys: each run of `fips-exit advert` signs
  the certificate of the payment service's keys (kind 30078, `d` =
  `fips-exit-tokens:<period>:<key set>`) for the current period and, a
  week before it, the next, or one without keys for an exit that sells
  nothing; keeps every one in `/var/lib/fips-exit/certificates/`; and
  sends those of the last four periods to the advert's relays that lack
  them. They come after the advert, and nothing in them stops it;
  `advert.json` says what was signed and sent (`certificates`) ([Being
  found](https://github.com/fr34aky/fips-exit/blob/v0.15.0/docs/being-found.md)).
- `fips-exit-proto` 0.8.0, behind the feature `tokens` (its default still
  has no dependencies): the message a token signs, the split of a price,
  token keys and their ids, blinding, signing and checking
  (RSABSSA-SHA384-PSS-Deterministic, on `blind-rsa-signatures` 0.19 and
  `rsa` 0.10), and the certificate written and read, held to
  `vectors/tokens.json`.

### Changed

- The relay on the mesh takes exits' certificates of their token keys, in
  the form `fips-exit advert` signs them, of the last four periods or the
  next, and at most three of a period from one key since its policy last
  started; its daily prune job
  deletes older ones. Reports, and the names put to them, come with phase
  3b ([Running a relay on the mesh](https://github.com/fr34aky/fips-exit/blob/v0.15.0/docs/relay-on-the-mesh.md)).

### Fixed

- An order asked with no time left to answer in could still be made where
  the mint answered at once: `fips-exit-payd` had an invoice made for an
  answer nobody would be given. A deadline already passed is now answered
  `try-again` before the mint is asked or anything counted, and so is a
  request whose deadline passes while it waits behind another of the same
  address, which was answered `under-way`.

## [0.14.0] - 2026-12-12

Served as paid, judged by package. In 0.13.0 a single minute with nothing
back, while an exit's payment service said the package was live, made
`fips-exit-pay find` say *avoid* of the exit for 90 days, whatever the rest
of the package did; a fault of the mesh between a node and its exit could
do that to a good exit. Now each package is judged once it is over, by
what share of its time went unserved, and an exit is *avoid* only where
the packages it did not serve weigh more, in what this node paid, than
those it did. Phase 1c of the [reputation of
exits](https://github.com/fr34aky/fips-exit/blob/v0.14.0/docs/reputation.md).

The client's daemon (`fips-exit-client`), `fips-exit-pay` (0.10.0) and
`fips-exit-proto` (0.7.0) changed; the exit's daemon, the script and the
payment service did not, and an exit need not be updated. On a client:
install 0.14.0 (a node installed with payment channels runs `./install.sh
client channels` from a checkout of `v0.14.0`), or its OpenWrt package,
and `sudo systemctl restart fips-exit-client` (on OpenWrt
`/etc/init.d/fips-exit-client restart`).

### Changed

- Served as paid is said of a package, once it is over, and no longer of a
  session: `fips-exit-pay find` said *avoid* of a paid exit for a single
  minute with nothing back while its payment service said the package was
  live, whatever the rest of the package did. Now each package is judged
  once it is over (spent, past its date, or a later session names another):
  *not served as paid* where, for more than a tenth of the time it was in
  use, the tunnel carried nothing back while the exit said the package was
  live. An exit is *avoid* where its packages not served weigh more than
  those it served, each weighing the sat this node paid for it (*it stopped
  carrying while it said this node's package was live, in 1 of 3 packages*);
  of one that worked, the line says how its packages were served, and what
  of the package in use went unserved so far. Phase 1c of the [reputation of
  exits](https://github.com/fr34aky/fips-exit/blob/v0.14.0/docs/reputation.md).
  `fips-exit-client`'s daemon asks the exit's terms in each minute with
  nothing back, not only the first of a session, counts each such time it
  finds unserved whole, until the exit says the package is not live any more
  or its date is past, ends the session where the exit names another
  package, and writes the package the exit named with it (`package=`,
  `until=`, `over=1`, `unserved_seconds=`; an older `fips-exit-pay` passes
  over the words it does not know). `fips-exit-pay` keeps the sat paid into
  each package beside its keys (`bought`), from token, invoice, chain and
  channel purchases; `--json`'s `history` has `packages_served`,
  `packages_unserved` and `running`. `fips-exit-proto`:
  `history::summary_weighed`, `InUse`, `UNSERVED_PART` and `is_package_id`,
  and the new words, held to `vectors/history.json`. A paid session that
  names no package, as of an exit that names none or a line 0.13.0 wrote, is
  a package of its own, and a session said unserved counts a minute of it
  unserved at least: a stall of a minute in an hour is served as paid, in
  five minutes not. Restart `fips-exit-client` after installing.

## [0.13.0] - 2026-12-12

Safer for exits and their clients, and served as paid. A review of what
strangers can make fips-exit do found ways in, and closes them: a client
reached the hosts on the exit's own networks whose addresses are public
(at home the LAN's IPv6, on a server the provider's other customers); a
neighbour on the exit's or the client's LAN could send as a client, or as
the exit, to its fips address; any user of a client machine could take it
off the internet by naming a program `fips`; any user of an exit could take
its payment service's port; a relay or a peer that sends slowly held `find` or the payment
service up; and anyone could fill `find`'s kept lists with made-up
operators. And phase 1b of the [reputation of
exits](https://github.com/fr34aky/fips-exit/blob/v0.13.0/docs/reputation.md):
`find` says *avoid* of a paid exit that stopped carrying while it said this
node's package was live, and *served as paid* of one that did not.

Every part changed: the exit's daemon (`fips-exitd`), the `fips-exit`
script, the client's daemon (`fips-exit-client`), the payment service
(`fips-exit-payd`), `fips-exit-pay` (0.9.0) and `fips-exit-proto` (0.6.0).
Update exits and clients. On an exit: install 0.13.0, or update it from
fips-ui (an exit whose payment service takes channels runs `./install.sh
channels` from a checkout of `v0.13.0` instead, as an archive's is built
without them), then `sudo systemctl restart fips-exit`, and on one that
sells access `sudo systemctl restart fips-exit-payd` too. On a client:
install 0.13.0 (a node installed with payment channels runs `./install.sh
client channels` from a checkout of `v0.13.0`), or its OpenWrt package,
and `sudo systemctl restart fips-exit-client` (on OpenWrt
`/etc/init.d/fips-exit-client restart`).

### Added

- Served as paid: `fips-exit-pay find` says *avoid* of a paid exit that
  stopped carrying this node for a minute while its payment service said
  this node's package was live (bytes left, its date not past, this node in
  it): *it stopped carrying on <day> while it said this node's package was
  live*; and of one that worked, and served every paid session, *served as
  paid*. Phase 1b of the [reputation of
  exits](https://github.com/fr34aky/fips-exit/blob/v0.13.0/docs/reputation.md).
  `fips-exit-client`'s daemon asks the exit's terms over the mesh, from the
  node's fips address, once each session is reached and once in each
  minute with nothing back while it sends, and where they say the package
  is live then, pings `CHECK_TO` through the tunnel: only where nothing at
  all comes back from the exit is the session not served as paid. It
  writes what it found in the history (`paid=1`, `unserved=<unix>`); it
  needs no key, as the terms say of the address that asks its own package,
  and asks only an exit `EXIT` names by its npub (as `fips-exit-client
  use` writes it). One that got no answer is asked again a minute later,
  then two, four, up to an hour while none is answered, so that an exit
  with no payment service, as an open one is, is not asked every minute. A
  node the exit carries over IPv6 alone is not judged by IPv4. `--json`'s `history`
  has `served_as_paid` and `unserved`. `fips-exit-proto` 0.6.0: the two
  words, `Summary::served_as_paid` and `unserved`, held to
  `vectors/history.json`. Restart `fips-exit-client` after installing.

### Changed

- A drop, in the history, ends with anything back through the tunnel: a
  packet the client refused (an ICMP error the lists hold, one not to this
  node) was taken for nothing back. An answer of the exit's resolver no
  longer ends one in which packets went unanswered, and a question counts
  towards one only where the exit left it unanswered: not one answered
  late, nor one the client dropped itself. The status's DNS answers are
  the exit's, the asker still there to take them or not.
- The payment service gives a request 15 seconds in all, its header and
  body together, where the body alone had 15 after the header's 5. When its
  64 connections are all taken, the one that has waited longest, and sent
  nothing for a second since it was made or last answered, is closed to let
  the newcomer in, where the newcomer was turned away: peers that open
  connections and say nothing no longer keep everyone else out. A request
  being answered, or one sent while the answer before it is, is never cut
  short for it.

### Fixed

- `fips-exit-pay find` kept for good the list of any operator whose list
  named an exit of this node's history, from the list's word alone: anyone
  could make up operators whose lists name such an exit, have them shown
  with made-up exits of theirs, and so push out every other list kept,
  without end, the file growing with each search. And an operator that
  took such an exit off its list made its newer list one to drop, after
  which a relay with the older list showed the exit as run by it again.
  What decides now is the exit's own newest advert, signed with its key: a
  list is kept for good while an exit of this node's history names its
  operator there, one operator for each exit at most, and the kept file
  says which (`runs`) and what each exit named, by an advert of which date
  (`named`, as fips2go keeps it), so that an older advert served again
  does not count; nor does a history that cannot be read take anything
  away. A list kept by an older version is kept like any other until the
  next search says.
- A client reached the hosts on the exit's own networks whose addresses
  are public, which no list holds: at home the LAN's IPv6, a global prefix
  of the ISP's (the router, a NAS, a printer, which take the exit for one
  of theirs), and on a server the provider's other customers on its
  network. The exit's daemon (`fips-exitd`) now refuses every network its
  host is directly on, and the host's own addresses, as the kernel has
  them: the interfaces' addresses and the routes the kernel or a router
  made without a gateway, read again whenever the kernel says something
  changed, so that a new prefix or a new lease is refused at once, with
  nothing to set. Of a global IPv6 network it refuses the /56 around it,
  a home's other networks (guest Wi-Fi, cameras) with it. It does not
  start, and stops, when it cannot read them. A website on the exit's own
  network is out of reach through it now. The public address of a NAT
  router in front of the exit, and a router's own IPv6 address on the
  ISP's side, are still not blocked, nor a site's beyond its /56
  (`BLOCK_CIDRS`, [Running an
  exit](https://github.com/fr34aky/fips-exit/blob/v0.13.0/docs/running-an-exit.md)).
  After installing, `sudo systemctl restart fips-exit`.
- Azure's WireServer, `168.63.129.16`, is refused as a destination: Azure
  keeps it from a host's own users by rules on what the host sends itself,
  which what the exit forwards never passes. `fips-exit-client` refuses
  what comes from it, as from everything in the lists.
- The exit took tunnel packets and DNS queries at its fips address by any
  interface, its LAN's too: Linux takes a packet for a local address
  wherever it arrives, and IPv6 has no reverse-path check, so a neighbour
  on the uplink's network could send there from any client's address
  (which fips vouches for over the mesh alone) and be carried as that
  client, on a member's bytes too. `fips-exitd`'s two raw sockets and its
  resolver are bound to the mesh interface (`MESH_IF`) now, and to the new
  one when fips makes it again, and `fips-exit up` adds a rule to its table
  that drops whatever reaches the fips address by another interface than
  the mesh's and `lo`: the payment service's port there with it. `up`
  refuses while the mesh interface has no fips address. On an exit: `sudo
  systemctl restart fips-exit`, which runs `up`.
- The client the same, on a network of strangers: its raw sockets took a
  packet from its LAN as the exit's, and its DNS relay took an answer from
  there for whichever query waited with its ID, which it counted up from
  one, on one port for the daemon's life. The raw sockets are bound to the
  mesh interface, as the exit's are; the relay asks each question from a
  socket of its own, bound to the fips address and the mesh interface, on
  a port the kernel picks, with a random ID, and takes only the exit's
  answer to that question. On a client: `sudo systemctl restart
  fips-exit-client` (on OpenWrt `/etc/init.d/fips-exit-client restart`).
- The whole machine's mode took any process called `fips` outside fips's
  unit for a fips whose sockets are not marked: any user of the machine
  could start one (`cp /bin/sleep ~/fips; ~/fips 1d`), and after two
  checks the routes into the tunnel were taken away, which with the kill
  switch took the machine off the internet and without it sent its
  traffic around the exit. Such a process counts now only where it runs
  a file whose name starts with `fips` with root's privilege or the
  network's (its effective user root, or CAP_NET_ADMIN or CAP_NET_RAW),
  which no user can give a program of their own; without them it cannot
  open a TUN or set a route, and its traffic goes through the tunnel as
  any program's does. Restart `fips-exit-client` after installing.
- `fips-exit up` opened the payment service's port to the mesh for any
  process called `fips-exit-payd` that listened there: a user of the exit
  who bound the port while the service was stopped, or before it had
  bound, had it opened to the whole mesh and could take buyers' tokens.
  The service is now the process systemd runs for `fips-exit-payd.service`
  (its `MainPID`), and the port is opened only while that process holds
  the listening socket; without systemd it stays closed.
- `fips-exit-pay find` and `operator` give a relay ten seconds in all, as
  they say: one that sent its answer, or its WebSocket handshake, a byte
  every few seconds held them up for as long as it liked, since each read
  had ten seconds of its own and a frame is read on until it is whole.
- `fips-exit add` refuses a name with a `#`, a control character or a space
  other than the plain one in it: a newline in a name made the rest of it
  a line of its own in the list, and so a client nobody added. A line of
  the list that is not a client (written by hand) is skipped and said, as
  the daemon skips it, where the script stopped with a Python traceback;
  `add` and `remove` say which line it is and leave the list as it is.
  The script ended a line of the list at a lone carriage return, where the
  daemon does not: an address after one in a line written by hand was a
  client to the script's routes, and became a line of its own, a client to
  the daemon too, at the next `add` or `remove`. It reads the list as the
  daemon does now.
- The payment service writes a new wallet's seed whole before it is the
  seed: a first start that stopped (a crash, power lost) just after making
  the file could leave it empty, and every start after it then stopped at
  a seed that is "not a seed of words". Such an empty seed, beside no
  wallet's file, is made again now.

## [0.12.0] - 2026-12-11

For fips-ui: what an exit does, said for a program to read. Each run of the
advert keeps what it did in a file anyone can read: where the advert went,
and with `OPERATOR` whether the organization's list names the exit. The
read commands say what they show as one line of JSON: `status` for any
exit, `accounts`, `wallet`, `orders` and `packages` for one that sells
access. fips-ui does not show either yet: its exit page reads the file from
its next release on, and a view of an exit's sales, from the JSON, is to
follow.

Only the `fips-exit` script changed. The exit's and the client's daemons
(`fips-exitd`, `fips-exit-client`) do what they did, and their versions move
with the release; the payment service, `fips-exit-pay` (0.8.0) and
`fips-exit-proto` (0.5.0) are as they were, so a client need not update. On
an exit: install 0.12.0, or update it from fips-ui (an exit whose payment
service takes channels runs `./install.sh channels` from a checkout of
`v0.12.0` instead, as an archive's is built without them).

### Added

- `fips-exit status`, `accounts`, `wallet`, `orders` and `packages` take
  `--json`: what each shows, as one line of JSON, for programs such as
  fips-ui; the payment channels `status` lists are in none of them
  ([Counting](https://github.com/fr34aky/fips-exit/blob/v0.12.0/docs/running-an-exit.md#counting)).
- Each run of `fips-exit advert` keeps what it did in
  `/var/lib/fips-exit/advert.json`, readable by anyone, as all of it is
  public: the advert and the exit's npub, what each relay said, the local
  network, why there was no advert, and with `OPERATOR` whether the
  organization's newest list names the exit and where it was carried
  ([Being found](https://github.com/fr34aky/fips-exit/blob/v0.12.0/docs/being-found.md)).
  The directory it makes for it, `/var/lib/fips-exit`, is 0755 whatever
  root's umask.

## [0.11.0] - 2026-12-11

Run by an organization: an exit can name the organization that runs it, and
`fips-exit-pay find` (0.8.0) shows the exit as *run by* it where the
organization's own signed list of its exits names the exit too. Phase 5 of
the [reputation of
exits](https://github.com/fr34aky/fips-exit/blob/v0.11.0/docs/reputation.md),
for organizations that want to be known: an exit that names nobody is
listed as before. fips2go does not show it yet.

To name one, on the exit: install 0.11.0, or update it from fips-ui (an
exit whose payment service takes channels runs `./install.sh channels` from
a checkout of `v0.11.0` instead, as an archive's is built without them); set
`OPERATOR=npub1…` in `/etc/fips-exit/config`, and have the organization
publish its list of exits with `fips-exit-pay operator`, from any machine
([Run by an
organization](https://github.com/fr34aky/fips-exit/blob/v0.11.0/docs/being-found.md#run-by-an-organization)).
To see it, on a client: install 0.11.0 (a node installed with payment
channels runs `./install.sh client channels` from a checkout of `v0.11.0`),
or its OpenWrt package; `find` asks for the lists each time it runs.

The exit's daemon (`fips-exitd`), the client's (`fips-exit-client`) and the
payment service (`fips-exit-payd`) do what they did; the exit's and the
client's daemons' versions move with the release. What changed is the
`fips-exit` script, `fips-exit-pay` and `fips-exit-proto` (0.5.0, with the
operator's list and its vectors). New beside them, and not in the release's
archives: `relay/`, what a relay on the mesh runs, and [how to run
one](https://github.com/fr34aky/fips-exit/blob/v0.11.0/docs/relay-on-the-mesh.md).

### Added

- An exit can name the organization that runs it: `OPERATOR=npub1…` in
  `/etc/fips-exit/config` puts `["operator", <hex>]` in its advert, and each
  run of `fips-exit advert` carries the organization's newest list of its
  exits to the advert's relays that lack it, the relay on the mesh above
  all; `fips-exit advert show` says whether that list names the exit. For
  organizations that want to be known ([Being
  found](https://github.com/fr34aky/fips-exit/blob/v0.11.0/docs/being-found.md#run-by-an-organization),
  phase 5 of the [reputation of
  exits](https://github.com/fr34aky/fips-exit/blob/v0.11.0/docs/reputation.md)).
  `fips-exit-proto` 0.5.0: `Advert::operator`, and the `operator` module,
  the list's rules, held to `vectors/operator.json`.
- `fips-exit-pay find` shows who runs an exit, `run by "<name>", npub1…`,
  where its advert names the organization and the organization's newest
  list names the exit too; it asks each relay for those lists on the same
  connection, by author, and keeps the newest of each organization it has
  shown (`operators` in its state directory). `--operator <npub>` lists one
  organization's exits; `--json` has `operator`. fips2go does not show it
  yet.
- `fips-exit-pay operator`, for the organization, on any machine: its
  newest list on the relays; with `--exits`, a new list to be signed in any
  Nostr signer, dated after the newest; with `--publish`, a signed list
  checked as clients check one, refused where its name or note is longer
  than clients show (40 and 200 characters) or a relay has a newer one, and
  published ([The organization's
  list](https://github.com/fr34aky/fips-exit/blob/v0.11.0/docs/being-found.md#the-organizations-list)).
- A relay on the mesh of one's own: [Running a relay on the
  mesh](https://github.com/fr34aky/fips-exit/blob/v0.11.0/docs/relay-on-the-mesh.md), a how-to, and `relay/`, what it runs:
  strfry in Docker at port 80 of the node's fips address alone, its write
  policy for exits' adverts and operators' lists, the daily pruning of
  lists, and their systemd units.

## [0.10.0] - 2026-12-11

Worked for you: under each exit `fips-exit-pay find` (0.7.0) lists, what
this node's own sessions through it were, those that worked first and
those to avoid last. Phase 1 of the [reputation of
exits](https://github.com/fr34aky/fips-exit/blob/v0.10.0/docs/reputation.md),
from the client's own history alone: nothing of it is published, and an
exit this node never used shows nothing. fips2go does not show it yet.

To have it, on a client: install 0.10.0 (a node installed with payment
channels runs `./install.sh client channels` from a checkout of
`v0.10.0`), or its OpenWrt package, and restart the client (`sudo
systemctl restart fips-exit-client`; on OpenWrt
`/etc/init.d/fips-exit-client restart`). Its history starts then: `find`
says something of an exit once this node has had a session through it.
[What worked for
you](https://github.com/fr34aky/fips-exit/blob/v0.10.0/docs/buying-from-linux.md#in-detail).

The exit (`fips-exitd`, the `fips-exit` script) and the payment service
(`fips-exit-payd`) do what they did; the exit daemon's version moves with
the release. What changed is `fips-exit-client`, `fips-exit-pay` and
`fips-exit-proto` (0.4.0, with the history's reader and its vectors).

### Added

- `fips-exit-pay find` says, under each exit, what this node's own sessions
  through it were: *worked for you* (some session in the last 90 days
  reached it), *avoid* (its last three did not, on two days at least) or
  *used*, with how often, how soon its resolver answered, how fast it was,
  its drops, and when `find` first listed it (*known since*). It lists those
  that worked first and those to avoid last. `--json` gives the same as
  `history` and `known_since`; `--history <file>` reads another history.
  Nothing of it is published: it is the first phase of the reputation of
  exits (docs/reputation.md).
- `fips-exit-client`'s daemon keeps that history: a line for each session
  with an exit, written when the session ends (the exit changes, the daemon
  stops, the exit has not answered for ten minutes, or a day ends in which
  nothing came back from it) and every hour of a long session (six on
  OpenWrt), in
  `/var/lib/fips-exit-client/history` (on OpenWrt
  `/etc/fips-exit/client-history`, which an upgrade keeps). `HISTORY=` in
  the client's config moves it, or empty keeps none; `HISTORY_EVERY=` says
  how often a long session is written, in seconds. It names the exits this
  machine used, to anyone on it, as the status file names the exit of the
  moment. The systemd unit gains `StateDirectory=fips-exit-client`; under
  an older unit the daemon makes the directory itself.
- The daemon ends its session and writes the history when it is stopped
  (SIGTERM, SIGINT), and exits with 0 then.

### Fixed

- After another exit was chosen (`fips-exit-client use`, or a reload),
  `fips-exit-client status` showed the old exit's bytes and packets under
  the new exit's name: the counts start again with each exit now.

## [0.9.0] - 2026-12-11

Who runs an exit is taken out again. 0.8.0 let an operator name
themselves, with their own Nostr key, in each advert of their exit. That
ties a person's own identity, in public and for as long as anyone keeps
copies of the adverts, to a machine that carries strangers' traffic. A
reputation built on the exit's fips key alone, from anonymous but
verifiable reports of clients that used the exit, is to replace it.

If you signed on an exit: install 0.9.0 there as you installed 0.8.0 (an
exit whose payment service takes channels runs `./install.sh channels`
from a checkout of `v0.9.0`), and delete `/etc/fips-exit/operator.json`,
which nothing reads any more; until it is gone, each advert run says so.
The last advert that names you runs out within three hours. Only the exit
itself can end it that soon: whoever else holds the exit's key (a leaked
backup, a machine sold unwiped) can go on sending your signature, which a
client on 0.8.0 shows, until the date you signed for. Copies of the
adverts before it, kept by a relay or by anyone else, stay. Clients from
0.9.0 on pass over the tag, as those before 0.8.0 did; a client on 0.8.0
still shows it, of an exit that still sends it.

The daemons (`fips-exitd`, `fips-exit-client`) and the payment service
(`fips-exit-payd`) do what they did; the daemons' versions move with the
release. What changed is the `fips-exit` script and `fips-exit-pay`
(0.6.0).

### Removed

- **Who runs an exit** (0.8.0): `fips-exit operator`, `operator.json` and
  the operator's tag in each advert, with the warning before it ran out
  (`fips-exit advert` now says, while `operator.json` is there, to delete
  it);
  in `fips-exit-pay find`, the *run by* line and the `--json` fields
  `operator`, `operator_name`, `operator_until` and `operator_confirmed`;
  the tag's rules and cases in `fips-exit-proto` (0.3.0).
- **`fips-exit-pay sign`** (0.8.0), which signed the operator's event with
  Amber over Nostr Connect, and the `sign` feature it was built with.

## [0.8.0] - 2026-12-11

Who runs an exit: the operator signs, with their own Nostr key, that they
run the exit until a date, and each advert carries their signature.
`fips-exit-pay find` (0.5.0) shows the exit as *run by* them,
*confirmed until* that date; fips2go does not show it yet. Phase 1 of the [Web of
Trust](https://github.com/fr34aky/fips-exit/blob/v0.8.0/docs/web-of-trust.md).

To name yourself, on the exit: install 0.8.0 (an exit whose payment
service takes channels runs `./install.sh channels` from a checkout of
`v0.8.0`, since the release's has none). Then `sudo fips-exit operator >
event.json`, sign it with your own key, and `sudo fips-exit operator
signed.json`. To sign with Amber: `fips-exit-pay sign event.json >
signed.json` draws a QR code to scan. `./install.sh` on an exit does not
install `fips-exit-pay`: run it from the unpacked release
(`./fips-exit-pay sign …`), install it with `./install.sh client`, or
copy `event.json` to a computer that has `fips-exit-pay` 0.5.0. nak, a
NIP-46 bunker or a browser extension sign it as well. The
exit must be advertised (`ADVERT_RELAYS` or `ADVERT_MDNS`, with its
timer): the next advert names you. Sign again before the date; from 30
days before it, each advert run says so. [Who runs
it](https://github.com/fr34aky/fips-exit/blob/v0.8.0/docs/being-found.md#who-runs-it).

To see it, on a client: install 0.8.0 (a node installed with payment
channels runs `./install.sh client channels` from a checkout of
`v0.8.0`), or its OpenWrt package. Older clients pass over the tag.

The daemons (`fips-exitd`, `fips-exit-client`) and the payment service
(`fips-exit-payd`, 0.1.0 of its own) do what they did; the daemons'
versions move with the release. What changed is the `fips-exit` script
and `fips-exit-pay`.

### Added

- **Who runs an exit.** The operator signs, with their own Nostr key and
  any signer, that they run the exit until a date six months ahead
  (`--days` up to 366): `fips-exit operator` prints the event to sign, and
  `fips-exit operator <file>` takes it back signed, checks it and keeps
  it in `/etc/fips-exit/operator.json`. Each advert then carries its
  fields in a `p` tag with the role `operator`, and from 30 days before it
  runs out each advert run says so. `fips-exit-pay find` checks the
  signature and shows *run by* the operator, *confirmed until* the date,
  with the name from their profile; an advert whose tag does not hold
  shows *operator not confirmed*, without the key it names. `--json`
  gives `operator`, `operator_name`, `operator_until` and
  `operator_confirmed`. Older clients pass over the tag. Phase 1 of the
  [Web of Trust](https://github.com/fr34aky/fips-exit/blob/v0.8.0/docs/web-of-trust.md).
  [Who runs
  it](https://github.com/fr34aky/fips-exit/blob/v0.8.0/docs/being-found.md#who-runs-it).
- **Signing it with Amber.** `fips-exit-pay sign <file>`, given the
  event `fips-exit operator` printed, draws a `nostrconnect://` link as a
  QR code in the terminal: Amber, or another signer on a phone that reads
  such links (NIP-46), scans it and names its key, and is then asked to
  sign the event; the signed event is written out, checked, for
  `sudo fips-exit operator <file>`. The two meet at relay.primal.net and
  relay.snort.social (`--relays` names others), encrypted to each other
  (NIP-44).

## [0.7.0] - 2026-11-30

Exits on the local network: an exit with `ADVERT_MDNS=on` announces its
signed advert there by mDNS, through Avahi, and `fips-exit-pay find`
(0.4.0) lists it, with no relay and no internet needed.

To announce, on the exit: install 0.7.0 (an exit whose payment service
takes channels runs `./install.sh channels` from a checkout of `v0.7.0`,
since the release's has none), set `ADVERT_MDNS=on` in
`/etc/fips-exit/config`, have Avahi running, and enable the hourly
timer, which keeps the advert fresh: `sudo systemctl enable --now
fips-exit-advert.timer` (an advert is valid for three hours, so one run
alone drops out then). [Being
found](https://github.com/fr34aky/fips-exit/blob/v0.7.0/docs/being-found.md#on-the-local-network).
`ADVERT_MDNS` is `on` or `off`; anything else stops `fips-exit advert`.

To find, on a client: install 0.7.0 (on OpenWrt, its package; a node
installed with payment channels runs `./install.sh client channels` from
a checkout of `v0.7.0`, since the release's `fips-exit-pay` has none).
`find` then listens to the local network by itself, for three seconds of
each run: that says on the network that something here looks for exits,
and `--no-lan` leaves it out.

### Added

- **Exits on the local network.** With `ADVERT_MDNS=on`, `fips-exit
  advert` also announces the exit's signed advert by mDNS, through Avahi
  (`_fips-exit._udp`), so that a client on the same network finds it
  with no relay and no internet. `fips-exit-pay find` listens for three
  seconds to the network it is on, checks what is announced as it checks
  a relay's adverts, and marks those exits *announced on this network* (`--no-lan`
  leaves the network out). [Being
  found](https://github.com/fr34aky/fips-exit/blob/v0.7.0/docs/being-found.md#on-the-local-network).

## [0.6.0] - 2026-11-30

The client on OpenWrt routers: a package of its own, beside the tarballs,
that sends what the router forwards from the interfaces in `NETWORK_IF`
through an exit. On a router that runs fips's own OpenWrt package, install
the `.ipk` (24.10) or `.apk` (25.12) for its architecture, set the exit and
`NETWORK_IF` in `/etc/fips-exit/client.conf`, then
`/etc/init.d/fips-exit-client start` ([On
OpenWrt](https://github.com/fr34aky/fips-exit/blob/v0.6.0/docs/using-an-exit.md#on-openwrt)).
Its `fips-exit-pay` is built without payment channels, as the tarballs'
is. On a Linux node, 0.6.0 adds only `daemon --up`, which its unit does
not use: nothing to do there. An exit (`fips-exitd`, the payment service)
is unchanged.

### Added

- **OpenWrt**: the client as a package for OpenWrt routers, an `.ipk` for
  24.10 and an `.apk` for 25.12, for `x86_64` and `aarch64_cortex-a53`
  routers, in each release beside the tarballs, with `fips-exit-pay`. A
  network's mode, as on a Linux router: `up` also gives the TUN a zone of
  fw4's, lets the zones of `NETWORK_IF`'s devices forward into it and
  reach the relay, and lets the exit's tunnel in, in sections of its own
  in `/etc/config/firewall` that `down` takes away. A procd service runs
  it. [On
  OpenWrt](https://github.com/fr34aky/fips-exit/blob/v0.6.0/docs/using-an-exit.md#on-openwrt).
- `fips-exit-client daemon --up`: `up` too, once the TUN is there, and
  again until it works, for a service manager without `ExecStartPost=`
  (OpenWrt's procd).

### Changed

- What the client says to run names the system's own commands: on
  OpenWrt `/etc/init.d/fips-exit-client`, `logread` and no `sudo`.

## [0.5.0] - 2026-11-30

A network behind a router: with `MODE=network`, a Linux router that runs
fips sends what it forwards from the interfaces in `NETWORK_IF` through
the exit, and its own traffic by its own connection. To upgrade a client,
install 0.5.0 (`./install.sh client`, which installs the new unit too; a
node installed with payment channels runs `./install.sh client channels`
from a checkout of `v0.5.0` again, since the release's `fips-exit-pay` has
none) and restart the client (`sudo systemctl restart fips-exit-client`).
The apps' and the whole machine's modes change only as Changed and Fixed
say. An exit (`fips-exitd`, the payment service) is unchanged: nothing to
do there.

### Added

- **A network behind a router** (`MODE=network`, `NETWORK_IF=`): a Linux
  router that runs fips sends what it forwards from chosen interfaces (a
  guest Wi-Fi, a VLAN, the whole LAN) through the exit; its own traffic,
  fips's included, keeps its connection. The devices' traffic is routed
  into the tunnel by their interface and translated to this node's inner
  addresses; their DNS, to whatever server, is sent to the relay and on to
  the exit's resolver. They reach the router's other networks only
  where `LAN_ACCESS` says so, and, with the kill switch, nothing while the
  tunnel is down. [Using an exit from
  Linux](https://github.com/fr34aky/fips-exit/blob/v0.5.0/docs/using-an-exit.md#a-network-behind-a-router).
  OpenWrt's package comes next.

### Changed

- The client's rules are written down as they are added, and only the
  client's own are taken away: those written down, and the whole
  machine's as 0.4 made them (written down nowhere), which a rule of
  someone else's can only match by being the same rule. A different rule
  at the same priority stays.
- The unit runs `fips-exit-client stopped` when it stops
  (`ExecStopPost=`): it changes something only for a network with
  `KILL_SWITCH=off`, whose DNS then goes to the servers the devices ask.
  `./install.sh client` installs the new unit.

### Fixed

- After `systemctl reload` with a changed `KILL_SWITCH`, the whole
  machine's daemon put back what the old config said within seconds: it
  now keeps what `up` set up last.

## [0.4.1] - 2026-11-30

The whole machine's kill switch no longer keeps fips from its peers while
the tunnel is down. On a node in that mode, install 0.4.1 and restart the
client (`sudo systemctl restart fips-exit-client`): `up` takes away the
blackhole 0.4.0 left in the tunnel's table.

### Fixed

- The whole machine's mode kept fips from its peers while the tunnel was
  down: the blackhole behind the tunnel's routes was where the kernel's
  reverse-path check looked up the source of every reply, and it dropped
  the replies to fips, the one thing that carries the tunnel back. Behind
  the tunnel's routes is now a route into the client's dummy link, which
  discards what it is given and which the check passes. A connection a
  program begins while the tunnel is down now goes on once it is back
  (it is from the inner address), and the kill switch holds without the
  firewall, which an nftables reload with the daemon stopped could take
  away. `up` takes away a blackhole 0.4.0 left there first, and `status`
  says when, with the daemon stopped, the route behind the tunnel's is
  gone.

### Changed

- With the kill switch on, the client's dummy link (`fipsexitdns0`) is
  there whatever `DNS` and `RESOLVER` say, and carries the node's inner
  addresses besides the relay's: the route behind the tunnel's goes into
  it.

## [0.4.0] - 2026-11-30

The whole machine through an exit: with `MODE=machine`, a Linux node sends
everything it sends to the internet through the exit, not only the
programs `run` starts. fips's own traffic keeps the machine's connection,
which it needs to carry the tunnel, and so do the private networks, which
no exit carries. With the kill switch (on unless `KILL_SWITCH=off`),
nothing else leaves while the tunnel is down but multicast and broadcast
on the LAN, which neighbour discovery and DHCP need.

### Added

- **The whole machine through an exit** (`MODE=machine` in
  `client.conf`; [Using an exit from Linux](https://github.com/fr34aky/fips-exit/blob/v0.4.0/docs/using-an-exit.md#the-whole-machine)).
  fips's own sockets carry a mark from their creation, put there by a BPF
  program that `fips-exit-client mark-fips` attaches from a drop-in on
  `fips.service` (fips does not start without it), and keep the
  machine's connection; so do the private networks (`10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fc00::/7` with
  the mesh in it, `fe80::/10`). Everything else, the public internet, is
  routed into the tunnel, never by routes a DHCP server hands out
  (TunnelVision). With the kill switch, a blackhole is behind the
  tunnel's routes and a firewall drops what would leave around the exit,
  DNS to the LAN's resolver too; with `KILL_SWITCH=off`, the machine's own
  connection is used while the tunnel is down or fips's sockets are not
  marked. systemd-resolved sends every name to the relay, through a
  delegate (systemd 258 and later) or the relay's own dummy interface;
  `DNS=<address>` is for the apps' mode, unless `RESOLVER=none` leaves
  the machine's resolver to you. Strict reverse-path checks on the
  uplinks are loosened (replies to fips come in unmarked), and put back
  by `down`. The daemon puts back what someone else takes away (an
  nftables reload's flush, a rule, the blackhole), and takes the routes
  into the tunnel away while fips's sockets are not marked. Refused at a
  node that is an exit, where fips could come up only by a name, and
  while firewalld checks IPv6's reverse paths strictly
  (`IPv6_rpfilter=loose` lets it). `status` and `check` say what they
  find in this mode.
- New settings: `KILL_SWITCH`, `FIPS_UNIT`, `FIPS_CONFIG`, `RESOLVER`.

### Changed

- `fips-exit-client down` takes away what either mode set up, so that a
  mode changed in the config does not leave the other's behind. Going
  from one mode to the other is: stop the service, `down`, start it
  again; `up` refuses while the other mode is set up.
- `status` and `down` know at once that the daemon has stopped (the
  process its status file names is gone), not ten seconds later.

## [0.3.0] - 2026-11-29

Exits are found where clients look, and clients look where exits publish:
`ADVERT_RELAYS=default` names one list, a relay on the mesh first and six
public relays after it, which `fips-exit-pay find` asks too, and fips2go
from its release after 0.14.0. A client with no internet of its own, or on
a network that public relays refuse, finds an exit through the relay on
the mesh.

### Added

- `ADVERT_RELAYS=default`, the relays clients ask, which change with
  releases: first a relay on the mesh (`ws://npub1lx2m….fips`), which a
  client reaches without the internet and which no public relay's limits on
  a network can keep from it, then six public relays. Relays may be named
  beside it, twelve in all. `fips-exit-pay find` asks the same list unless
  `--relays` names others, and takes `default` in it too.

### Changed

- `fips-exit advert` sends to a relay on the mesh only at the address that
  follows from its npub, as `fips-exit-pay find` asks one: plain `ws://`
  goes to nobody else. A relay written two ways is published to once.
- `fips-exit-pay find` asks that list by default, which leaves out
  `relay.damus.io` (it refused every WebSocket when the list was made):
  an exit that publishes only there is not found by it any more. Exits
  that followed the 0.2.0 docs (`relay.damus.io nos.lol offchain.pub`) are
  still found on the other two; `ADVERT_RELAYS=default` is what to switch
  to. `--relays` takes twelve relays instead of eight, and asks a relay
  written two ways once.
- The advert's unit gives a run ten minutes, for twelve relays one after
  the other, and the script starts no relay after eight.

## [0.2.0] - 2026-11-29

A client for a Linux fips node, `fips-exit-client`, in the same release as
the exit: the programs you choose go out through an exit, and the rest keep
the machine's own connection ([Using an exit from
Linux](https://github.com/fr34aky/fips-exit/blob/v0.2.0/docs/using-an-exit.md)).
Exits are found on Nostr and chosen by their npub. This is phases 1 to 3 of
the client's design (`docs/client.md`); the whole machine, a network behind
a router, and FreeBSD and macOS come later.

### Added

- The repository is mirrored on Nostr (ngit), and `mirror-ngit-prs.sh`
  brings pull requests opened there to a GitHub fork, so CI runs on them
  (`docs/nostr-mirror.md`).
- `fips-exit-client daemon`, the client's end of the tunnel for a Linux
  node (phase 1 of `docs/client.md`): two raw sockets and a TUN, carrying
  what the kernel's `ip6tnl` cannot (a 1280-byte IPv6 packet, as two outer
  fragments). It takes from the exit only packets from public addresses to
  its own inner address, and nothing from other nodes, and sends only from
  its own addresses and never from fips's port. It keeps no connection
  state: letting in only replies is the firewall's, which phase 2 sets up
  with `fips-exit-client up`, as it sets the routes. Its counts are in a
  status file; SIGHUP reads the exit from its config again.
- Programs through an exit from a Linux node (phase 2 of `docs/client.md`,
  `docs/using-an-exit.md`): `fips-exit-client up` makes a network namespace
  whose only way out is the daemon's TUN, with a firewall that lets in only
  replies and a resolver that is the daemon's relay to the exit's;
  `fips-exit-client run -- <program>` starts a program there, as yourself;
  `status` and `down`. The service `fips-exit-client`, `./install.sh client`
  installs it, and releases carry it.
- Finding and choosing an exit (phase 3 of `docs/client.md`):
  `fips-exit-pay find [--country CC] [--free | --paid]` lists the exits that
  advertise on Nostr, each advert's signature checked, asked of public
  relays (or `--relays`) only when it is run; the client's `EXIT` takes an
  npub, whose fips address it works out itself; `sudo fips-exit-client use
  <npub>` writes the exit into the config and tells the daemon;
  `fips-exit-client check` says what of the way through the exit works (the
  exit over the mesh, small and large packets through it, a name) and what
  it means when something does not. `fips-exit-pay` with the exit left out
  asks the exit the client goes through, and after a purchase says how to
  go through it; the client never takes its exit from a user's wallet.
- `fips-exit-client --version`, the release it came with, held to the tag
  as `fips-exitd --version` is; and `fips-exit-pay --version`, its own
  (0.2.0, with `find`).

## [0.1.0] - 2026-11-29

The first release. What fips-exit does is in the
[README](https://github.com/fr34aky/fips-exit#readme); this is what came with
releasing it.

### Added

- Releases: a tag `vX.Y.Z` on `main` publishes the exit built for Linux on
  x86_64 and aarch64, `fips-exit-<version>-<target>.tar.gz` with a
  `SHA256SUMS`. Unpacked, its `install.sh` installs it without Rust.
- `fips-exitd --version`, so that what is installed can be told from what a
  release has.

[Unreleased]: https://github.com/fr34aky/fips-exit/compare/v0.19.0...HEAD
[0.19.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.19.0
[0.18.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.18.0
[0.17.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.17.0
[0.16.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.16.0
[0.15.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.15.0
[0.14.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.14.0
[0.13.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.13.0
[0.12.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.12.0
[0.11.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.11.0
[0.10.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.10.0
[0.9.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.9.0
[0.8.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.8.0
[0.7.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.7.0
[0.6.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.6.0
[0.5.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.5.0
[0.4.1]: https://github.com/fr34aky/fips-exit/releases/tag/v0.4.1
[0.4.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.4.0
[0.3.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.3.0
[0.2.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.2.0
[0.1.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.1.0
