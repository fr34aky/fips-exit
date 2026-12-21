# Being found

An exit can say on Nostr that it is one, so that a fips2go phone's *Find
exit nodes* lists it; and on its local network, so that `fips-exit-pay
find` there lists it with no relay and no internet ([On the local
network](#on-the-local-network)).

## Set up

1. Name relays, and optionally a name, a note and a country, in
   `/etc/fips-exit/config`:

   ```sh
   ADVERT_RELAYS=default
   ADVERT_NAME="An exit"
   COUNTRY=DE
   ```

2. Look at what would be published, then publish it every hour:

   ```sh
   sudo fips-exit advert show
   sudo systemctl enable --now fips-exit-advert.timer
   ```

## In detail

An exit says nothing about itself unless it is told to. With relays named
in the config it publishes an advert on Nostr, signed with the node's fips
key, which is what a fips2go phone's *Find exit nodes* reads:

```sh
ADVERT_RELAYS="default wss://relay.example.org"   # where to say it: default, and any others
ADVERT_NAME="An exit"                    # optional, up to 40 characters
ADVERT_ABOUT="In a rack in Frankfurt"    # optional, up to 200
COUNTRY=DE                               # optional: where the exit is, ISO 3166-1 alpha-2
UPLINK_MBIT=100                          # optional: the uplink's speed in Mbit/s, 1 to 100000
```

A value in double quotes is taken as it is, a `#` included; outside quotes
a `#` begins a comment.

```sh
sudo fips-exit advert show                           # the event, sent nowhere
sudo fips-exit advert                                # publish it now
sudo systemctl enable --now fips-exit-advert.timer   # and every hour
```

- Each run of `fips-exit advert` keeps what it did in
  `/var/lib/fips-exit/advert.json`, readable by anyone, as all of it is
  public: when it ran, whether the advert went anywhere, its id, the
  exit's npub (the advert's key), `access` and expiry, what it says of
  itself (`says`: `uplink_mbit`, `up_permille`, `active_packages`, each
  null where not said), what each relay said, whether it was announced on the local
  network or what keeps it from being seen there, and `why`: why there was
  no advert, or what stopped the run (no relay took it, say, or systemd
  stopping a run that took too long). With `OPERATOR`, the organization's
  newest list too: its name, note, date and exits, whether it names this
  exit, and what each relay had or was given. The certificates of the
  token keys too (below): which the run signed, why it signed none, where
  their stamps are (`stamps`: `waiting` for a block, say), and what each
  relay had or was given; and the buyers' reports it carried
  (below), as `reports`. fips-ui shows it. `advert show` keeps nothing.
- **Each run signs the certificate of the token keys** for the current
  30-day period, and for the next once its keys are made a week ahead
  ([Reputation](reputation.md), *The certificate*): an event by the exit's
  key that names the keys its payment service signs buyers' tokens with,
  or none, for an exit that sells nothing. It keeps every one it signs in
  `/var/lib/fips-exit/certificates/`, readable by anyone, and sends every
  one, with the proofs of their stamps (below), to the relays in
  `ADVERT_RELAYS` that do not have them. A certificate is dated by its
  period, so a lost directory signs the same ones again; the older ones,
  and their proofs, are the exit's record of its months (phase 4 counts
  them), worth a copy beside the seed: a lost proof cannot be made again
  once its period is over. A run that
  cannot reach a selling exit's payment service signs none, and an exit
  whose service says for a while that it sells nothing signs no
  certificate without keys where it has one with keys: either would show
  buyers a second key set for the period, *changed its token keys*. So
  does `fips-exit token-keys renew`, which is what it is.
- **Each run stamps the certificates** of the current period and the next
  with OpenTimestamps ([Reputation](reputation.md), *Stamps*), on an exit
  with relays in `ADVERT_RELAYS`, last in the run and for two minutes at
  most: it sends a hash of each, once, to
  OpenTimestamps's public aggregators, which put it in a Bitcoin block
  within hours, for nothing; later runs ask their calendars until a block
  holds it, check that block's header with mempool.space and
  blockstream.info, and keep the proof beside the certificate, as
  `<period>-<key set>.stamp`, an event by the exit's key that is sent with
  the certificates. Clients will count the exit's age from it: a
  certificate counts only where a block no later than a day after its
  period holds it. Those are the hosts the run reaches over HTTPS, besides
  the relays: what they learn is that this machine stamps something.
- **Each run carries buyers' reports** of every exit to the relays on the
  mesh in `ADVERT_RELAYS`, from the public ones there (`default` has
  both): a buyer sends a report of a problem with an exit to public relays
  alone, and a phone on the mesh alone asks only the relay on the mesh
  ([Reputation](reputation.md), *The relay on the mesh*). It
  asks the public relays for the reports of the last 30 days, checks
  each as the relay on the mesh does (signed by its report key, and a
  token of it signed by a key of a certificate of its exit), and gives
  the relay on the mesh those it lacks, at most 500 a run, the newest
  first, with the certificates they need and the names put to them. It
  cannot make a report, nor change one. Nothing is carried where
  `ADVERT_RELAYS` has no relay on the mesh, or no public one.
- The advert says that this npub is an exit, the name and the note, the
  country, and `allow-list`: that it serves whom its operator put on its
  list. An exit that sells (`ACCESS=paid`, its payment service running, a
  mint named) says `paid` instead, with what the service says it costs: the
  price, the packages, the mints, the port. Anyone can read it. The country
  is your claim; nobody checks it.
- **The exit's own figures**, said in the advert as its word
  ([Reputation](reputation.md), *The exit's own figures*): the uplink's
  speed `UPLINK_MBIT` names (`["uplink", "100"]`), and how much of the last
  30 days the exit was up, in per mille (`["up", "995"]`), as these runs
  found it. Each run that publishes keeps when it ran, and whether it found
  the exit running, in `/var/lib/fips-exit/up.json`, readable by anyone,
  before it reads the advert's settings: a mistake in them stops the
  advert, not the record. The time between two runs at most 90 minutes
  apart that both found the exit running was time it was up; an hour with
  no run, the timer stopped or the machine off, was not. Said once the first run kept is a week old; of
  an exit younger than 30 days, the share of the time since then. An exit
  that sells also says how many packages bought there are live, by band
  (`["active", "25"]`: 25 to 49), never under 5. `advert
  show` says what a run would, and keeps nothing.
- fips2go lists exits that say `open`, `allow-list` or `paid` (`paid`
  since 0.14.0, with their price and country), and can search for exits
  in one country.
- It is valid for three hours and published again every hour. An exit that
  stops drops out of the lists within three hours; nothing takes the advert
  back sooner.
- **`default`** is the list clients ask: `fips-exit-pay find`, and fips2go
  from 0.15.0, unless its user changed it. It changes with releases, so
  an exit that says `default` publishes where the clients of its time look.
  Today it is a relay on the mesh,
  `ws://npub1lx2m36mtzpvae7caw6tphqzhuyufg82y63p8lvd8n6nvkdkw0thq08hdpz.fips`,
  which a phone reaches without the internet and which no public relay's
  limits on a network can keep from it, and five public ones: `nos.lol`,
  `relay.snort.social`, `relay.nostr.net`, `nostr.bitcoiner.social` and
  `relay.primal.net`, which took an advert when the list was made
  (`relay.damus.io` refused every WebSocket then; `offchain.pub`, in the
  list until 0.16.0, has refused adverts from keys outside its web of trust
  since December 2026). Relays
  may be named beside it (`default wss://relay.example.org`), twelve in all;
  each is published to once.
- A relay on the internet (`wss://`) also learns this host's address, as
  with any connection; one on the mesh (`ws://<npub>.fips`) learns this
  node's npub, which the advert names anyway. Publish to more than one: a
  relay that is down, or that a phone's network does not reach, hides an
  exit that is only there. Any fips node can run a relay on the mesh:
  [Running a relay on the mesh](relay-on-the-mesh.md).
- With `ACCESS=paid` and a payment service that sells nothing (it does
  not run, or no mint in `MINTS` was ever reached), the advert says
  `allow-list`, and `fips-exit advert` says so.
- The key is read from `/etc/fips/fips.key` (`FIPS_KEY=` in the config if it
  is elsewhere), so this runs as root, like the rest. A node that keeps no
  identity on disk cannot advertise: its npub is another one after every
  start.
- What the tags are is specified in `payd/proto`; the script and that crate
  are held to the same file of cases.

## Run by an organization

For a company, or another organization, that offers exits and wants its
name on them, as a VPN provider has its name on its servers ([Reputation
of exits](reputation.md#operators-that-want-to-be-known-phase-5)). A
person running an exit at home does not need it, and should not put their
own npub there: it would tie them, in public and for good, to whatever
strangers send through the exit. An exit without it is listed as before.

```sh
OPERATOR=npub1…        # the organization's npub, in /etc/fips-exit/config
```

- The advert then names the organization (`["operator", <its key, hex>]`).
  That alone proves nothing: any exit can name any npub. A client shows an
  exit as run by the organization only where the organization's own list
  of its exits, signed with its key, names the exit too.
- The organization signs that list itself, with its own Nostr signer,
  never on an exit; the format is in [the
  design](reputation.md#the-operators-list). `fips-exit-pay operator`,
  on any machine, prints the list to be signed and publishes the signed
  one (below); any Nostr tool can do both, without its checks. An exit is
  taken off by signing the list again without it.
- Each run of `fips-exit advert` asks the advert's relays for the
  organization's newest list, checks it as a client does, and sends it, as
  it is, to those of them that lack it: the relay on the mesh above all,
  which only fips reaches and the organization may not. It cannot change
  the list, nor bring an older one back. Its journal says whether the
  newest list names this exit, and where it was carried.
- `sudo fips-exit advert show` says it too, on standard error, after the
  advert: whether the newest list names this exit, or that no relay has one
  yet. It sends nothing.

### The organization's list

With `fips-exit-pay` (`./install.sh client`; [Buying from
Linux](buying-from-linux.md)), on any machine: it holds no key.

```sh
fips-exit-pay operator npub1…org          # its newest list, and which relays have it
fips-exit-pay operator npub1…org --exits "npub1…exit1 npub1…exit2" \
    --name "Example Networks" --about "Exits in DE and IE" > list.json
# sign list.json with the organization's key, in any Nostr signer (nak, a
# NIP-46 bunker, Amber, ...), keeping its date, to signed.json; then
fips-exit-pay operator --publish signed.json
```

- `--exits` names every exit the list is to name, not only new ones: the
  list replaces the one before. It says on standard error which exits
  that adds and which it takes off, and dates the list now, or a second
  after the newest on the relays, if that is later: a list that loses to an
  earlier one by its date would count nowhere. Where no relay answers, it
  is dated now, and `--publish` checks it.
- `--publish` checks the signed list as a client will (signature, form,
  date) and refuses it if a relay has a newer one of the organization's,
  or if no relay answers; then sends it to the relays that answered (`-`
  reads it from standard input).
- The relays are those exits publish to (`--relays` names others,
  `default` among them standing for those). The relay on the mesh among
  them is reached only from a machine on fips; from one without, the
  organization's exits carry the list there, each hour.

## On the local network

An exit can also announce itself by mDNS, to the network it is on: a
client there finds it without a relay, and without the internet.

```sh
ADVERT_MDNS=on                        # in /etc/fips-exit/config; ADVERT_RELAYS may be left out
sudo apt install avahi-daemon         # where Avahi is not there yet
sudo fips-exit advert                 # now
sudo systemctl enable --now fips-exit-advert.timer   # and every hour: an advert is valid for three
```

`fips-exit-pay find` on the same network then lists it, marked *announced
on this network*, beside what the relays have (`--no-lan` leaves the
network out). So does fips2go from 0.16.0 on, on the phone's Wi-Fi (or
Ethernet), marked *Announced on this network*.

- The announcement is a DNS-SD service of its own, `_fips-exit._udp`,
  which Avahi answers for: each run of `fips-exit advert` writes
  `/etc/avahi/services/fips-exit.service` with the same signed advert as
  for Nostr, in its TXT record; a run that finds `ADVERT_MDNS` off, the
  exit not running or no advert to be made takes the file away. An exit
  that stops between two runs is announced until the next one, or until
  its advert expires, as on Nostr. Its name is `ADVERT_NAME`, or the start
  of the npub.
- A client believes nothing but the signed advert in it: the signature
  is checked as for a relay's, and so is its expiry. Anyone on the network
  can announce anything; a false announcement names at most an exit that
  signed that advert. Nor does the mark prove that the exit is here: a
  copy of a distant exit's current advert, announced here, is marked too.
- Everyone on the network can see it: that an exit is here, its npub and
  what the advert says.
- mDNS does not cross a router: a guest Wi-Fi or another VLAN does not
  hear it, unless the router repeats mDNS between them (Avahi's
  reflector, for one), and Wi-Fi that keeps its clients apart keeps it
  from them too.
- Avahi runs already on Raspberry Pi OS and most desktops. Where it is not
  installed, or not running, `fips-exit advert` says so. A very long
  advert (four mints and a long note) makes an mDNS packet over 1500
  bytes, which some Wi-Fi drops.
