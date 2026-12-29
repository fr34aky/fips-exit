# fips-exit

Turns a Linux [fips](https://github.com/jmcorgan/fips) node into an **exit
node**: devices on the mesh send it their internet traffic, IPv4 and IPv6,
and it forwards that traffic to the internet from its own addresses. Like a
VPN server, with the mesh as the tunnel.

The client is [fips2go](https://github.com/fr34aky/fips2go) on a phone
(Overview → *Internet route*; IPv4 only for now), or a Linux fips node or
OpenWrt router with `fips-exit-client` ([Using an exit from
Linux](docs/using-an-exit.md)).

## What it does

- **Serves the devices you list**, and nothing else: they reach the public
  internet, not this host or its networks.
- **Can be found**: an advert on Nostr, with a name, a note and a country,
  and on its local network by mDNS.
- **Can sell access**: data packages for Cashu tokens, Lightning or bitcoin
  on the chain, through mints you name. You run no Lightning or Bitcoin
  node.
- **Can be paid as it goes**, through Cashu payment channels, in a build
  that asks for it.
- **Finds and buys from other exits** from a Linux node's command line,
  `fips-exit-pay`: the exits that advertise on Nostr or announce
  themselves on the local network, and packages at the paid ones.
- **Uses an exit from a Linux node**: the programs you start through it go
  out there, `fips-exit-client`, and the rest keep the machine's own
  connection; or the whole machine does, with a kill switch; or, on a
  router, the devices behind chosen interfaces, on OpenWrt too, as a
  package of its own.

## Quick start

On a Linux machine running fips (with its TUN, `fips0`), Python 3,
iproute2 and nftables, from a
[release](https://github.com/fr34aky/fips-exit/releases) (x86_64 or
aarch64; check it against the release's `SHA256SUMS`):

```sh
tar xzf fips-exit-<version>-x86_64-unknown-linux-gnu.tar.gz
cd fips-exit-<version>-x86_64-unknown-linux-gnu
./install.sh                              # asks for sudo
sudo systemctl enable --now fips-exit
sudo fips-exit add npub1…  my-phone       # a device that may use the exit
cat /etc/fips/fips.pub                    # this exit's npub
```

Or from a checkout, with a Rust toolchain: `git clone
https://github.com/fr34aky/fips-exit && cd fips-exit && ./install.sh`, the
same `install.sh`, which then builds first. [fips-ui](https://github.com/fr34aky/fips-ui)
installs and updates the exit from its *Exit node* page, from the releases.

On the phone, in fips2go: Overview → *Internet route* → add the exit's npub
and select it.

```sh
sudo fips-exit list                       # who may use it
sudo fips-exit remove my-phone
sudo fips-exit status                     # whether it runs, and what it carried
```

**To sell access**, put this in `/etc/fips-exit/config`, with a mint you
trust, then restart the exit and start the payment service:

```sh
ACCESS=paid
PRICE_MSAT_PER_GB=2000000
PACKAGES="1gb:1GB:1500:30"
MINTS="https://mint.example.org"
```

```sh
sudo systemctl restart fips-exit
sudo systemctl enable --now fips-exit-payd
```

To be found by fips2go, add relays to the config and start the advert:

```sh
ADVERT_RELAYS=default      # the relays clients ask: one on the mesh, and public ones
```

```sh
sudo systemctl enable --now fips-exit-advert.timer
```

Then copy the wallet's seed (`/var/lib/fips-exit-payd/seed`) somewhere
safe: it is the money the exit takes. [Selling access](docs/selling-access.md)
has the rest.

## Documentation

| | |
|---|---|
| [Running an exit](docs/running-an-exit.md) | clients, settings, counting, and what the operator and the client should know |
| [Being found](docs/being-found.md) | the advert, on Nostr and on the local network; an organization's name on its exits (`OPERATOR`, its signed list) |
| [Running a relay on the mesh](docs/relay-on-the-mesh.md) | a how-to: a Nostr relay of your own that fips nodes reach over fips alone, for exits' adverts |
| [Selling access](docs/selling-access.md) | the payment service: packages for tokens, Lightning and bitcoin, the wallet, packages given away |
| [Paying as it goes](docs/channels.md) | payment channels, on the exit's side |
| [Paying with no internet](docs/paying-offline.md) | design, not built yet: the exit swaps a buyer's ecash and gives the change back, for exits on a local network with no internet |
| [Private sessions](docs/private-sessions.md) | built in fips2go 0.23.0, tickets and many npubs at once (fips v2) still a design: the internet through an exit under a key made for one session, paid for so that the exit cannot tell which buyer it is |
| [Using an exit from Linux](docs/using-an-exit.md) | `fips-exit-client`: programs, the whole machine, or a network behind a router through an exit; their names, what gets in |
| [Buying from a Linux node](docs/buying-from-linux.md) | `fips-exit-pay`, by package and by channel |
| [Accounts and paid mode](docs/accounts.md) | the daemon's accounts and control socket, and what paid mode changes on the machine |
| [How it works](docs/how-it-works.md) | the tunnel, the addresses, and packet sizes |
| [Testing](docs/testing.md) | what the tests check, and what they need |
| [Design of paid exits](docs/paid-exit.md) | the design, its phases and its open questions |
| [Design of the client](docs/client.md) | a client for Linux, OpenWrt, FreeBSD and macOS: chosen programs, the whole machine, or a network behind a router; the design and its phases |
| [Reputation of exits](docs/reputation.md) | what a client learns of each exit it used, and shows where exits are found; what others can see: buyers' reports of problems, the exit's proven age, how busy it is, and the operator, for organizations that want to be known (every phase released, in fips-exit 0.10.0 to 0.18.0, fips2go 0.20.0 and 0.21.0, and fips-ui 0.21.0 and 0.22.0; which where, in its status table) |
| [Design of the Web of Trust](docs/web-of-trust.md) | withdrawn: who runs an exit, and whether the user's own people know them; the reputation of exits replaces it |
| [Security review](SECURITY-REVIEW.md) | trust boundaries, known gaps, deliberate choices |
| [The Nostr mirror](docs/nostr-mirror.md) | the repository on ngit, keeping it in step, pull requests opened there |

The phone's side of paid exits is in fips2go 0.14.0: it finds paid exits
and buys access at one, paid from a wallet of yours. An in-app wallet and
paying by channel are there behind build features, not in its releases.
From 0.16.0 on it also finds the exits announced on its Wi-Fi.

## Test

```sh
cargo test --workspace                         # the daemon's admission and routing rules, and the client's
cargo build --release --workspace && unshare -Urnm test/netns.sh
cargo test --manifest-path payd/Cargo.toml     # the advert's tags, the price, the payment service, find
python3 -I -m unittest discover -s test        # the script's advert, on Nostr and on the local network
```

The namespace test needs the payment service, the tests' mint and
`fips-exit-pay` built, `nsenter` and `avahi-daemon`; the `payd/` tests and
the tests' mint need `protoc`. Two more run in CI: `test/machine-root.sh`
as root under systemd, and `test/openwrt.sh` in OpenWrt's root filesystems
in docker. [Testing](docs/testing.md) has what each needs and checks.

## Contributing

Changes come as pull requests against `main`. The `checks` job has to pass:
it runs the four commands above, the `payd/` workspace's in its builds
with and without channels among them. The jobs `openwrt` and `as-root`
run the other two beside it. Read
[`PR-REVIEW.md`](PR-REVIEW.md) first — it is the checklist a PR is reviewed
against — and [`SECURITY-REVIEW.md`](SECURITY-REVIEW.md) for where the trust
boundaries are, what is known to be missing, and which design choices are
deliberate. Say in the PR how the change was verified, and what was not.

A change worth a line in the notes adds it under `[Unreleased]` in
[`CHANGELOG.md`](CHANGELOG.md). A release is a PR that sets `version` in
`Cargo.toml` (and `cargo update -p fips-exitd --offline` for `Cargo.lock`)
and moves `[Unreleased]` under `## [X.Y.Z] - <date>`, then a tag on the
merged commit: `git tag -a vX.Y.Z -m "fips-exit X.Y.Z" <commit> && git push
origin vX.Y.Z`. `release.yml` runs the checks on it, builds, and publishes
the release with that section as its notes. Then bring the Nostr mirror up
to it with `ngit sync`.

The repository is mirrored on Nostr, where pull requests can be opened too:
[The Nostr mirror](docs/nostr-mirror.md).
