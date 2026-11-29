# Being found

An exit can say on Nostr that it is one, so that a fips2go phone's *Find
exit nodes* lists it.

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
  is your claim; nobody checks it.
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
