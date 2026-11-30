# Changelog

What changed in each release of fips-exit. The newest is at the top; what is
on `main` and not released yet is under [Unreleased]. A release moves it under
its version, and that section becomes the release's notes
(`.github/workflows/release.yml`).

## [Unreleased]

### Added

- **The whole machine through an exit** (`MODE=machine` in
  `client.conf`): everything the machine sends to the internet, not only
  the programs `run` starts. fips's own sockets carry a mark from their
  creation, put there by a BPF program that `fips-exit-client mark-fips`
  attaches from a drop-in on `fips.service` (fips does not start without
  it), and keep the machine's connection; so do the private networks
  (RFC 1918, link-local, unique-local with the mesh), which no exit
  carries. Everything else, the public internet, is routed into the
  tunnel, never by routes a DHCP server hands out (TunnelVision), with a
  blackhole behind it and a firewall that drops what would leave around
  the exit, DNS to the LAN too: nothing leaves while the tunnel is down (`KILL_SWITCH=off` for
  the machine's own connection meanwhile). systemd-resolved sends every
  name to the relay, through a delegate (systemd 258 and later) or the
  relay's own dummy interface. Refused at a node that is an exit, and
  where fips could come up only by a name. `status` and `check` say what
  they find in this mode; `down` takes either mode away.
- New settings: `KILL_SWITCH`, `FIPS_UNIT`, `FIPS_CONFIG`, `RESOLVER`.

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

[Unreleased]: https://github.com/fr34aky/fips-exit/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.3.0
[0.2.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.2.0
[0.1.0]: https://github.com/fr34aky/fips-exit/releases/tag/v0.1.0
