# Being found

An exit can say on Nostr that it is one, so that a fips2go phone's *Find
exit nodes* lists it; and on its local network, so that `fips-exit-pay
find` there lists it with no relay and no internet ([On the local
network](#on-the-local-network)). Its operator can sign that they run it,
with their own Nostr key ([Who runs it](#who-runs-it)).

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
```

A value in double quotes is taken as it is, a `#` included; outside quotes
a `#` begins a comment.

```sh
sudo fips-exit advert show                           # the event, sent nowhere
sudo fips-exit advert                                # publish it now
sudo systemctl enable --now fips-exit-advert.timer   # and every hour
```

- The advert says that this npub is an exit, the name and the note, the
  country, and `allow-list`: that it serves whom its operator put on its
  list. An exit that sells (`ACCESS=paid`, its payment service running, a
  mint named) says `paid` instead, with what the service says it costs: the
  price, the packages, the mints, the port. Anyone can read it. The country
  is your claim; nobody checks it. Who runs the exit is the one thing a
  client can check, where you signed it ([Who runs it](#who-runs-it)).
- fips2go lists exits that say `open`, `allow-list` or `paid` (`paid`
  since 0.14.0, with their price and country), and can search for exits
  in one country.
- It is valid for three hours and published again every hour. An exit that
  stops drops out of the lists within three hours; nothing takes the advert
  back sooner.
- **`default`** is the list clients ask: `fips-exit-pay find`, and fips2go
  from its release after 0.14.0, unless its user changed it. It changes with releases, so an exit that
  says `default` publishes where the clients of its time look. Today it is
  a relay on the mesh,
  `ws://npub1lx2m36mtzpvae7caw6tphqzhuyufg82y63p8lvd8n6nvkdkw0thq08hdpz.fips`,
  which a phone reaches without the internet and which no public relay's
  limits on a network can keep from it, and six public ones:
  `nos.lol`, `offchain.pub`, `relay.snort.social`, `relay.nostr.net`,
  `nostr.bitcoiner.social` and `relay.primal.net`, which took an advert
  when the list was made (`relay.damus.io` refused every WebSocket then). Relays may be named beside
  it (`default wss://relay.example.org`), twelve in all; each is published
  to once.
- A relay on the internet (`wss://`) also learns this host's address, as
  with any connection; one on the mesh (`ws://<npub>.fips`) learns this
  node's npub, which the advert names anyway. Publish to more than one: a
  relay that is down, or that a phone's network does not reach, hides an
  exit that is only there.
- With `ACCESS=paid` and a payment service that sells nothing (it does
  not run, or no mint in `MINTS` was ever reached), the advert says
  `allow-list`, and `fips-exit advert` says so.
- The key is read from `/etc/fips/fips.key` (`FIPS_KEY=` in the config if it
  is elsewhere), so this runs as root, like the rest. A node that keeps no
  identity on disk cannot advertise: its npub is another one after every
  start.
- What the tags are is specified in `payd/proto`; the script and that crate
  are held to the same file of cases.

## Who runs it

An advert can say who runs the exit: you, as your own Nostr identity, not
the exit's key. You sign that you run this exit, with whatever you sign
Nostr events with; the exit carries your signature in each advert; and
`fips-exit-pay find` shows it under the exit, as `run by Alice (npub1…),
confirmed until 2027-06-10 12:00 UTC`. Your secret key never goes on the
exit. Someone who gives `find` their own npub (`--from`) sees, under
your name, whether they follow you, and how many of the people they
follow do ([Follow distance](web-of-trust.md#follow-distance)).

```sh
sudo fips-exit operator > event.json         # the event to sign: this exit's key, for six months (--days 1 to 366)
fips-exit-pay sign event.json > signed.json  # with Amber on a phone: scan the QR code it draws, and approve
# or sign event.json with nak, a NIP-46 bunker or a browser extension, and bring the signed event here
sudo fips-exit operator signed.json          # or: sudo fips-exit operator -   and paste it
sudo fips-exit advert show                   # the advert with your tag, and until when
```

- What you sign is an ordinary Nostr event: kind 30078, `d` =
  `fips-exit-operator`, this exit's key in a `p` tag, and an `expiration`
  (NIP-40) six months ahead. Nobody needs to publish it; the advert
  carries its fields, `["p", <you>, "", "operator", <signed at>, <until>,
  <signature>]`, from which a client rebuilds the event and checks the
  signature.
- `fips-exit operator` takes back only the event it printed, signed for
  this exit, not with the exit's own key, and in date; it keeps it in
  `/etc/fips-exit/operator.json`. Each advert run checks it again.
- `fips-exit-pay sign` (`./install.sh client`, or the release's binary)
  draws a `nostrconnect://` link as a QR code, in the terminal, so it
  works over SSH as well; on another computer, copy `event.json` there.
  Amber, or another signer that reads such links (NIP-46), scans it,
  names the key it signs with, and signs the event when you approve it.
  The phone and the computer meet at two public relays, relay.primal.net
  and relay.snort.social (`--relays "<url> ..."` names others), and need
  not reach each other; what they say is encrypted to the two of them
  (NIP-44), so a relay learns that two keys spoke, from where, and when.
  The link's key is made for the one run and forgotten after it, so the
  connection Amber lists afterwards can do nothing more. What comes back
  is taken only if it is the event as printed, signed by the key the
  signer named, and holds as a client checks it; it waits ten minutes
  for the scan, and five for each answer.
- It runs out, on purpose. From 30 days before, each advert run says so
  (`advert show`, and the journal of `fips-exit-advert`): sign again
  before then. Once it has run out, or when what is left is shorter than
  an advert's three hours, the adverts name nobody until you sign again.
- To end the link, delete `/etc/fips-exit/operator.json`: the last advert
  that names you runs out within three hours. Someone who has the exit's
  key (a machine sold without wiping it, a leaked backup) can go on
  publishing your signature until it runs out, and you cannot stop it
  sooner. That is why it runs out, and why a year is the longest.
- Your npub stands beside the exit's, for anyone who reads the advert, on
  Nostr and on the local network.
- A client shows an advert whose tag does not hold as *operator not
  confirmed*, without the key it names: any exit can write any key there.
  Clients from before the tag pass over it. fips2go does not show it yet.
- [Web of Trust](web-of-trust.md) has the design, and what comes next:
  whether the people a user follows follow you.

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
  bytes, which some Wi-Fi drops. The operator's tag ([Who runs
  it](#who-runs-it)) adds some 250 bytes: a paid exit with three mints,
  three packages and a short note comes to some 1150 bytes of TXT record
  with it, before the rest of the packet.
