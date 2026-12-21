# A client for Linux, OpenWrt, FreeBSD and macOS: design

**Status: phases 1 to 5 of eight are implemented**: the daemon, the apps'
mode, finding and choosing an exit, the whole machine, and a network
behind a Linux router, and on OpenWrt as a package of its own
(`fips-exit-client`, in `client/`, with what it shares with the exit's
daemon in `net/`, `fips-exit-pay find`, and `openwrt/`; [Using an exit
from Linux](using-an-exit.md) is its page). This document says what is to
be built, in which order, and what was decided against. Each phase will arrive
as its own pull request, and move what it implements from here into the
README, a page in `docs/` and `SECURITY-REVIEW.md`; where building a phase
changes the design, the text here changes with it. What is marked *to be
tried* is what the design rests on and nobody has run yet: its phase tries
it first.

## What this is for

When this design began, a phone with fips2go could send its apps' internet
traffic through an exit, and find one on Nostr. A Linux fips node could buy
at a paid exit (`fips-exit-pay`), but the tunnel was left to it: the
kernel's `ip6tnl`, set up by hand from the commands in `test/netns.sh`,
with no DNS, no filter on what the exit sends back, and the packets that
`ip6tnl` cannot carry lost (see *What is already there*). Elsewhere there
was nothing.

This design adds a client for the systems fips runs on besides Android and
Windows: Linux first, then OpenWrt, FreeBSD and macOS. It has three modes:

1. **Apps:** the programs you start through the exit, and only those, reach
   the internet through it. The others keep the machine's own connection.
   This is what fips2go does on a phone.
2. **The whole machine:** everything the machine sends to the internet
   leaves through the exit, like a VPN, except fips's own traffic to its
   peers, which carries the tunnel.
3. **A network:** a router sends the internet traffic of the devices behind
   one of its interfaces (a guest Wi-Fi, a VLAN, the whole LAN) through the
   exit. The router's own traffic, fips's included, is not touched. This is
   what a router is for, and the mode OpenWrt gets.

| | Apps | The whole machine | A network |
|---|---|---|---|
| **Linux** | a network namespace | policy routing; fips's sockets marked by a BPF program on its service's cgroup | policy routing by the incoming interface, NAT to the inner address |
| **OpenWrt** | — | — | as Linux, with a zone and rules of fw4's, and procd |
| **FreeBSD** | a VNET jail | fips started in a FIB of its own | the LAN interface's FIB |
| **macOS** | a SOCKS5 proxy whose connections leave through the tunnel | routes into the tunnel; fips's UDP bound to the uplink | — |

Linux comes first, apps before the whole machine; then a network (Linux
routers and OpenWrt), FreeBSD, macOS. pfSense, whose firewall is its own,
and NixOS, which declares its network, come later or not at all (*Open
questions*). A node that does not turn the client on is not changed by it.

## Decisions

| Question | Decision |
|---|---|
| The data plane | A daemon of its own: raw sockets for next-header 4 and 41 on the mesh side, a TUN on the other. What `fips-exitd` is on the exit, for one exit. |
| What it is written in | Rust, with libc only, like `fips-exitd`. One binary, `fips-exit-client`: the daemon (`fips-exit-client daemon`) and the commands (`up`, `down`, `run`, `status`, `use`, `check`), which call each system's own tools. Not Python, as the exit's script is: there is no Python on a router, nor in macOS's or FreeBSD's base system. |
| The portable part and the rest | The daemon (sockets, packets, filters, counts, the DNS relay, the SOCKS5 proxy) is the same everywhere but for opening the TUN. Each system has a backend for the rest: where programs run, routes, the firewall, DNS, and its service manager. |
| When the tunnel is down | Nothing leaks. By construction where the only way out is the tunnel (a namespace, a jail, the proxy); elsewhere by a firewall rule that drops what would leave around it. |
| DNS | The exit's resolver, port 53 on its fips address, through a relay in the daemon, as fips2go does. |
| What the exit may send | Replies to what the client opened, from public addresses only. The exit cannot open connections to the client, nor send in packets that pass for the mesh or the LAN. |
| Families | IPv4 and IPv6. The inner IPv6 source is the client's fips address, as the exit expects. |
| Finding and paying | In `fips-exit-pay`: `find` beside `terms` and `buy`. `fips-exit-client use <npub>` chooses, as root; the client never takes an exit from what `fips-exit-pay` keeps for a user. |
| Where it lives | This repository: a crate of its own, the pieces it shares with `fips-exitd` in a small crate both use, and a package per system. |

### Decided against

- **The kernel's `ip6tnl`** as the data plane. It does not fragment the
  outer packet, so a non-TCP IPv6 packet of 1241 to 1280 bytes (QUIC,
  mostly) is lost on the way to the exit. That is why the exit has a daemon
  ([How it works](how-it-works.md), *Packet sizes*); the client needs it
  for the same reason, in the other direction.
- **A tunnel of its own**, with its own keys (WireGuard over the mesh, say).
  fips already encrypts and authenticates every packet end to end, and the
  exit already speaks plain IP-in-IPv6. A second layer would cost bytes in
  a 1280-byte packet and be a second protocol for every exit.
- **Marking fips's packets in the firewall** (nftables' `socket cgroupv2`
  in an output chain), which the first draft of this design had. The
  kernel picks a packet's source address in the route lookup, before an
  output chain can mark the packet: fips's packets would leave the uplink
  with the tunnel's source address. The replies would come in unmarked and
  fail a strict reverse-path check. And the rule holds the cgroup's id from
  when it was loaded, which a restart of fips changes. The mark has to be on
  the socket before the first lookup, as WireGuard's is.
- **Keeping fips's traffic out by its port.** A routing rule on fips's UDP
  port catches its listen socket and the per-peer sockets that share that
  port, but not STUN, which fips asks from an ephemeral socket. STUN through
  the tunnel would tell fips that its public address is the exit's, and
  fips would advertise that to its peers. Nor its TCP transport, whose link
  to a peer inside the tunnel it carries would take the tunnel down.
- **Keeping fips's traffic out by routes to its peers** (what VPN clients
  do for their server). fips's peers change, Nostr discovery adds new ones,
  and a new peer's first packets would go into the tunnel before its route
  exists.
- **Apps by cgroup on Linux** instead of a namespace: open by default. What
  a program asks the host to do for it (a lookup through systemd-resolved,
  above all) leaves through the host's network.
- **A SOCKS or HTTP proxy on Linux and FreeBSD.** Only programs that are
  told to use it would, and only for what they send through it. On macOS it
  is the one way without Apple's NetworkExtension (*Apps*, below).
- **NetworkExtension on macOS** (a per-app VPN as Apple means it): an app
  signed with entitlements Apple grants, distributed as an app. Not now.

## What is already there

- **The tunnel's contract**, which the exit, fips2go and its exit container
  share ([How it works](how-it-works.md)): the client's packet is the
  payload of a mesh packet to the exit, next-header 4 or 41. The inner IPv6
  source is the client's fips address; the inner IPv4 source is derived from
  it (`inner_ipv4` in `src/main.rs` and in fips2go's `shim/src/exit.rs`).
  Nothing is negotiated, so a client can start sending at once.
- **The exit knows its clients by their fips address**, which fips rebuilds
  from the session's key, and the client can know its exit the same way:
  the exit's address follows from its npub, and a packet from that address
  comes from the holder of its key.
- **The data plane's pieces**, now in `fips-exit-net` (`net/src/lib.rs`),
  which `fips-exitd` and the client share: `raw_socket` (bound to this
  node's fips address and to the mesh interface; the kernel fragments what
  it sends and reassembles what it receives), `mesh_address`,
  `inner_ipv4`, `open_tun` for Linux, and the exit's blocked lists. A client is the exit's two loops with one peer
  and no accounts. The exit's TUN has no address of its own, so what the
  exit host sends itself (an ICMP error) comes from its uplink's address:
  public where the exit is on the internet itself, private where it sits
  behind a router, and then refused by the client (*Known gaps*).
- **fips on the other systems.** fips's own TUN code (`src/ipv6tun/tun.rs`
  in fips) opens `utunN` on macOS and `tunN` on FreeBSD, both with a 4-byte
  address-family header in front of each packet (`TUNSIFHEAD` on FreeBSD),
  and fips packages itself for OpenWrt (ipk and apk), FreeBSD (pkg and an rc
  script run under `daemon(8)`), macOS (pkg and a LaunchDaemon) and pfSense.
- **Where fips puts `.fips` names:** systemd-resolved, dnsmasq or unbound
  on Linux (`fips-dns-setup`); dnsmasq on OpenWrt; `local_unbound`,
  `unbound` or `dnsmasq` on FreeBSD; `/etc/resolver/fips` on macOS. The
  daemon answers them on `[::1]:5354`.
- **fips's firewall** accepts `established,related` on `fips0` and takes
  drop-ins under `fips.d/` for the rest; the exit writes one for its
  clients' tunnel packets (`fips_firewall` in the script). On OpenWrt
  `fips0` is in an fw4 zone of its own that rejects all but replies.
- **fips can bind its UDP transport to an interface** (`udp.interface`):
  the listen socket and the per-peer connected sockets, with
  `SO_BINDTODEVICE` on Linux and `IP_BOUND_IF` on macOS, where it binds
  only what leaves; on FreeBSD the setting is an error. Several UDP
  instances, one per interface, are allowed. fips's STUN does not go
  through it: it asks from an ephemeral socket of its own.
- **DNS at the exit.** `fips-exitd` answers UDP queries on port 53 of its
  fips address for a listed client and for a member of an account with
  bytes left (`resolves_for`), forwarded to the exit host's resolvers. An
  answer too large for one mesh packet comes back truncated, and there is
  no TCP.
- **The advert reader**, `fips_exit_proto::Advert::read`, and its vectors in
  `payd/proto/vectors/advert.json` (`read` cases among them).
- **Buying**, `fips-exit-pay` (phase 9 of [the paid exit's
  design](paid-exit.md)): terms, packages, keys, members, and channels in a
  build that asks for them. Its own words for what it lacked then: finding
  exits (`find` has done that since), and the tunnel (this design's).
- **A test bed.** `test/netns.sh` stands a bridge in for the mesh and
  namespaces in for the clients, the exit and the internet, without root
  (`unshare -Urnm`). Its clients were `ip6tnl` then; `fips-exit-client`
  is a third one now.

## Architecture

```text
 this node                                                         exit node
 ──────────────────────────────────────────────────────────        ─────────────
 where the carried programs are: a namespace, a jail, the
 SOCKS5 proxy, the whole machine, or the devices of a network
            │  default routes into the TUN (MTU 1280), or the proxy's sockets
            │  firewall: only replies in; DNS only to the relay
            ▼
 fips-exit-client daemon  (root, libc only)
   from the TUN: only packets from this node's own inner
     addresses, wrapped and sent to the exit ──────────────── mesh ─▶ fips-exitd
   from the mesh: only from the exit's address, only to
     this node's inner addresses, only from public
     addresses, into the TUN ◀─────────────────────────────── mesh ── (NAT, internet)
   DNS relay: queries to [exit]:53 ───────────────────────── mesh ─▶ its resolver
   counts bytes both ways
 fips-exit-client up | down | run | status | use | check  (root): the
   system's backend: namespace or jail, routes, firewall, DNS, service
```

Four rules hold it together.

1. **Closed when anything is missing.** No daemon, no TUN, no exit
   answering: then what is carried reaches nothing beyond the LAN and the
   mesh. Never the internet around the exit, and never a name either.
2. **The daemon trusts the mesh's word for who sent a packet, and nothing
   else.** It carries a packet from the exit only if it comes from the
   exit's address, is addressed to this node's inner address, and is from a
   public address; the firewall then lets through only replies.
3. **fips's own traffic stays outside the tunnel from its first route
   lookup**, by a mark or a FIB on its sockets, or by binding them to the
   uplink. Never by rewriting packets after the fact.
4. **The exit is chosen by its npub.** Everything else an advert says is a
   hint, as for the phone.

One configuration file holds the exit, the mode, what a network's mode
carries, the DNS choice: `/etc/fips-exit/client.conf` on Linux,
`/usr/local/etc/fips-exit/client.conf` on FreeBSD and macOS. On OpenWrt
too, the same file, as fips keeps its own there (`/etc/fips/fips.yaml`):
not a UCI section, which `use`, `check`, `status` and `down` would have to
be taught, for a LuCI page that does not exist yet. The names of the
settings, of the namespace and jail, of the TUN, and the numbers of the
routing table and the mark are fixed by the pull requests that add them.

## The daemon

The same on every system, except where said.

- **Two raw sockets**, next-header 4 and 41, bound to this node's fips
  address and to fips's interface, as on the exit: Linux takes a packet for
  a local address on any interface, and fips vouches for its source only
  over the mesh, so a neighbour on the LAN could otherwise send as the
  exit. When fips makes its interface again they are bound to the new one
  within a second. A datagram from any address but the exit's is dropped
  and counted. One from the exit is written to the TUN if its inner
  packet is of the family its outer header names, whole, addressed to this
  node's inner address for that family, and from an address that the exit
  itself refuses to send to: the exit's two lists (`BLOCKED_V4`,
  `BLOCKED_V6` in `fips-exit`: private, carrier-grade NAT, link-local,
  loopback, multicast and reserved ranges, Azure's WireServer
  (`168.63.129.16`), unique-local `fc00::/7` with the
  mesh in it, and the IPv6 ranges that carry an IPv4 address, NAT64's
  `64:ff9b::/96` and 6to4's `2002::/16` among them). No reply of the
  internet's has such a source; one that does is the exit, or someone who
  has it, making a packet pass for a mesh node or a LAN host, which
  connection tracking alone would let through, since it does not tell
  interfaces apart. The lists move into the crate both binaries use, and
  the exit's script is held to them by a test, as to the advert's vectors.
- **fips's own traffic is never carried.** A packet read from the TUN whose
  UDP or TCP source port is one of fips's transports' (read from fips's
  configuration) is dropped and counted: if something sends fips into the
  tunnel by mistake, the tunnel does not then carry the mesh that carries
  it.
- **The TUN.** Linux and OpenWrt: `/dev/net/tun`, as `fips-exitd` opens it.
  FreeBSD: a `tun` device with `TUNSIFHEAD`; macOS: a `utun` control
  socket; both with the 4-byte family header, as fips's own TUN code does
  it. MTU 1280. What the daemon reads goes to the exit only if its inner
  source is this node's own (its inner IPv4 address, its fips address):
  anything else is dropped and counted, so a program that picks another
  source address reaches nothing.
- **Packet sizes** are the exit's: an inner packet of 1241 to 1280 bytes
  goes as two fragments of the outer packet, which the kernel makes on the
  raw socket and puts back together the same way. That the BSDs' and
  macOS's raw IPv6 sockets fragment and reassemble as Linux's do, and
  receive next-header 4 and 41 while their own `gif` and `stf` drivers are
  loaded, is *to be tried* in their phases. The exit clamps TCP's MSS in
  both directions; the client clamps it too, so that it does not rest on
  the exit.
- **The DNS relay.** Each query goes to port 53 of the exit's fips address
  from a socket of its own in the host's namespace, bound to the fips
  address and to fips's interface, on a port the kernel picks, with a
  random ID of the relay's; an answer is taken only from the exit, with
  that ID and the query's question, and goes back to the asker with its
  own ID. Where the asker is in a namespace, a thread of the daemon
  enters it (`setns`, which on Linux a thread can do alone) and listens on
  `127.0.0.1:53` there, entering it again when it is made again; a jail is
  entered by a process, so on FreeBSD a child of the daemon will listen
  there and hand the queries over a socket pair. The relay parses nothing but the
  header and the question, holds a bounded number of queries at once, and
  answers none itself. `DNS=<address>` in the config sends the queries
  through the tunnel to a resolver of the user's choice instead, as
  ordinary traffic.
- **The SOCKS5 proxy** (macOS's apps): on `127.0.0.1`, its outgoing
  connections from sockets bound to the TUN (`IP_BOUND_IF`), and its names
  resolved through the relay (`socks5h`).
- **Counts**: bytes and packets in each direction, what was dropped and
  why, and when the exit last sent anything, in a file under `/run`
  (`/var/run`) rewritten every few seconds. (The exit writes its counters to
  the journal once a minute; a count that is to stand beside an exit's needs
  to be sooner than that.) For a paid exit they stand beside what the exit
  says the package used, as on the phone.
  The counts are the exit's of the moment: a change of exit starts them
  again from nothing.
- **The history** of this node's sessions through exits, which `fips-exit-pay
  find` shows ([Reputation of exits](reputation.md)): a session is the
  daemon carrying traffic to one exit, from its start or a change of exit
  to its stop or the next change, or, the exit unchanged, to ten minutes
  without an answer from it or the end of a day (UTC) in which nothing came
  back, and is written, one line of `key=value`
  words, when it ends, and every `HISTORY_EVERY` of a long one meanwhile
  (`client/src/history.rs`; the line is held to
  `payd/proto/vectors/history.json`, whose reader is `fips-exit-pay`'s).
  It holds whether the exit answered, how soon, its resolver's answer
  times, the most that came from it in about ten seconds, its drops, and
  the time and bytes the session carried; nothing that went through it.
  Of a paid exit, too, whether its payment service said this node's
  package was live (`paid`), and when it said so while the tunnel had
  carried nothing back for a minute (`unserved`): the daemon asks the
  exit's terms over the mesh, from the node's fips address, once a session
  is reached and once in each such time, again each minute it goes on,
  where `EXIT` is an npub, and then pings `CHECK_TO` through the tunnel,
  `unserved` only where nothing comes back (`client/src/served.rs`). With
  it the package the exit named (`package`, and its date, `until`; one
  named after another ends the session there), `over` where the exit said
  later that the package was not live any more, and the seconds that went
  unserved (`unserved_seconds`), each such time whole, none after the
  package was not live any more or past its date: what each package is
  judged by once it is over. Where the exit says the package is *paused*
  (it paused, and the package's end moves later by the pause), such a time
  is the pause's: counted apart (`pauses`, `paused_seconds`), neither
  served nor unserved, and the package not over for it.
  `/var/lib/fips-exit-client/history` (`StateDirectory=` in the unit), or
  `HISTORY` in the config, empty to keep none.
- **Signals**: SIGHUP reads the exit from the config again, so another exit
  can be chosen without taking the TUN down. SIGTERM and SIGINT end the
  session under way, into the history, and stop the daemon, also while it
  still waits for fips at its start.

It runs as root, with libc as its only dependency, as `fips-exitd` does:
it needs raw sockets and a TUN, and moves nothing but packets.

## Apps

### Linux: a network namespace

`fips-exit-client up` with `MODE=apps` (the default on Linux):

- makes the namespace, and moves the daemon's TUN into it. The TUN gets the
  inner IPv4 address and the fips address, and no link-local one
  (`addrgenmode none`), and the namespace a default route for each family
  through it, and `lo`. Nothing else: no veth, no route to the host, no way
  to the mesh. (A kernel with tunnel modules loaded puts their fallback
  devices, `ip6tnl0` and the like, in every new namespace, down and with
  no address.)
- loads an nftables table in the namespace: from the TUN, `established`
  and `related` only; TCP's MSS clamped both ways.
- writes `/etc/netns/<namespace>/resolv.conf` (the relay) and
  `/etc/netns/<namespace>/nsswitch.conf` (`NETNS_ETC` names another place
  than `/etc/netns`), which `run` mounts over their places in `/etc`, as `ip
  netns exec` does for what it starts. The second is a copy of the
  host's with one line changed, `hosts: files dns`: a host's `hosts:` line
  names `resolve` (systemd-resolved, asked through a socket that is a file
  and so reachable from the namespace) and often `mdns`, and either would
  send the name out through the host's network. The rest of the file
  (users, groups) stays as it is.
- writes the drop-in for fips's firewall: tunnel packets and their
  fragments (next-header 4, 41, 44) from the exit's address. And an output
  rule that drops ICMPv6 *destination unreachable* to the exit over
  `fips0`, as the exit's script has: a host that has the kernel's tunnel
  module loaded (from an `ip6tnl` set up by hand before) would otherwise
  answer each of the exit's packets with one.

`fips-exit-client run -- <program> [args]`, run as the user, starts a
program in the namespace as that user. It takes what a desktop program
needs from the caller's environment (`WAYLAND_DISPLAY`, `DISPLAY`,
`XAUTHORITY`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, and `TERM`,
`COLORTERM`, `LANG`, `LC_ALL`, `PATH`) and hands only those to its
privileged half, which it runs through sudo: sudo would drop them. The
privileged half looks the user up and takes on its groups while the host's
directory can still be asked, enters the namespace and a mount namespace of
its own, covers the sockets through which a name could still be looked up
on the host (`/run/nscd` always, which glibc asks before it reads
`nsswitch.conf`, made first where nscd is not running; systemd-resolved's
and Avahi's where they are), mounts the namespace's two files over
`/etc`'s (where `/etc/resolv.conf` leads into a covered directory, the file
is made inside the cover), and starts the program as the user who called
sudo (or doas, or pkexec; root itself names one with `--user`). Under such
a tool every command reads the default config only, so that a user cannot
name a namespace or files of their own; and the program cannot gain
privileges (`PR_SET_NO_NEW_PRIVS`), so that no setuid program inside reads
those files with root's rights. The
Wayland socket, the session bus and the X11 socket under `/tmp/.X11-unix`
are files, and reach the desktop from a namespace; X11's abstract socket
and a session bus at an abstract address do not.

When the daemon stops, its TUN goes, and with it the namespace's routes:
what runs there reaches nothing until it is back. `fips-exit-client up`
runs again when the daemon starts (from its unit), and puts the TUN back
into the namespace. A program inside keeps running through the gap; its
connections may not. So the unit has no `ExecStopPost=down`: the namespace
outlives the daemon, and `down` is run by hand once the service is stopped
(it refuses while the daemon's status file is fresh).

What it does not do: carry the mesh into the namespace. A program in it
reaches the internet through the exit and nothing else, not `.fips` names
(*Open questions*).

### FreeBSD: a VNET jail

The same, with a jail that has a network stack of its own (`vnet`) and the
host's files (`path=/`): the daemon's TUN is moved into it (`ifconfig tunN
vnet <jail>`), with the addresses and default routes inside, and a `pf` of
the jail's own lets in only replies and clamps the MSS. The jail reads the
host's files, `/etc/resolv.conf` among them, and `pf`'s `rdr` does not see
what the jail's own programs send, so the jail gets a `resolv.conf` of its
own naming the relay, mounted over the host's for the jail only (a
`nullfs` mount of the one file), with `route-to lo0` and `rdr on lo0` as the
way where that cannot be done. `run` is `jexec -U <user>`. That a TUN device
keeps working for the daemon once it is in a jail, and which of the two
ways DNS takes, are *to be tried*.

### macOS: a SOCKS5 proxy

macOS has neither namespaces nor jails, and a per-app VPN there is an app of
Apple's NetworkExtension (*Decided against*). What it has is a socket option
that sends a socket's packets out of one interface, `IP_BOUND_IF`, with a
route that only such sockets see (`route add -ifscope utunN default
-interface utunN`). So the daemon serves SOCKS5 on `127.0.0.1`, and its
connections leave through the tunnel, and only its connections: the
machine's routes are not changed. A program that is told to use the proxy
is carried, with its names resolved through the relay, and a program that
is not is not. Browsers, `curl` and most command-line tools can be told;
macOS's system-wide proxy setting tells those that read it. Its IPv6
sockets are bound to the fips address as well as to the `utun`, since the
kernel would otherwise give them the uplink's. That the scoped route
carries the bound sockets as described, and that a socket may take the
address of fips's `utun` while bound to another, are *to be tried*.

### OpenWrt

None: a router carries devices, not programs (*A network*).

## The whole machine

The TUN stays in the host's namespace, and routing sends the host's traffic
into it, the way `wg-quick` does. What differs between systems is how fips's
own traffic is kept out, which must hold from fips's first route lookup:
by then the kernel has chosen the source address.

### Linux

Built in phase 4 (`client/src/machine.rs`, `client/src/bpf.rs`;
`MODE=machine`).

- **fips's sockets carry a mark from their creation.** A BPF program of the
  kind `cgroup/sock_create` (four instructions: it sets the socket's mark,
  `0x10000000`, and lets it be created) is attached to `fips.service`'s
  cgroup by a drop-in on that unit that `up` writes,
  `ExecStartPre=+fips-exit-client mark-fips fips.service` (`+`: with full
  privileges, whatever user and sandbox the unit gives fips), which runs
  in the service's cgroup (or its `.control`, for a unit that delegates)
  before fips does and attaches it there
  (`BPF_F_ALLOW_MULTI`, beside what systemd attaches itself; tried in CI
  beside `IPAccounting=` and `IPAddressAllow=`). `mark-fips` refuses to
  mark any cgroup but that unit's own, and reads no config, so that a
  config that does not read cannot keep fips from starting. Every socket
  fips makes is marked before it sends anything: its UDP sockets, its TCP
  transport, its Nostr relays, STUN. The drop-in has no `-`: an unmarked
  fips would send its traffic into the tunnel it carries, so it is not
  started at all. `up` refuses while fips runs without the program on its
  cgroup (started before the drop-in: restarting it once, with this
  service, is enough) or a fips runs outside its unit in the machine's
  network namespace (a process called `fips` that runs a file whose name
  starts with `fips`, with root's effective user or CAP_NET_ADMIN or
  CAP_NET_RAW: a program a user calls `fips` is not one), and the daemon
  checks the same every
  five seconds: when it does not hold twice in a row, the default routes
  into the TUN are taken away, and what would leave around the exit goes
  to nothing (below), so that nothing leaks and nothing loops. `down` removes the drop-in, by its header,
  also after a boot has cleared what `up` wrote down in `/run`. It needs cgroup v2 and a kernel with BPF for cgroups, which
  the distributions' kernels have. `FIPS_UNIT=` (empty) is for a fips that
  marks its sockets itself (*Without the mark from fips itself*), and for
  the namespace tests' stand-in.
- **A routing table of its own**, 5171 (the exit's is 5170), holds a
  default route for each family into the TUN (IPv6 with the fips address
  as source), and, with the kill switch, a default route behind them
  (a higher metric) into the client's dummy link, `fipsexitdns0`, which
  sends nothing anywhere. While the tunnel is down, what would leave
  around the exit goes there, from this node's inner addresses (on that
  link too): a connection begun then goes on when the tunnel is back,
  with the source the exit carries. Not a blackhole: the kernel's
  reverse-path check looks the source of what comes in up in this table
  as well, and a blackhole there makes it drop the replies to fips while
  the tunnel is down, fips which carries the tunnel back (0.4.0 had one,
  and fips lost its peers so until the tunnel was back). A route to a
  link it passes, loose, as it passes the TUN's; and it holds without the
  firewall, which an nftables reload can take away.
- **The rules**, in order, at priorities 32700 to 32702: what carries the
  mark, to the main table (fips, and replies to it); the private networks,
  to the main table; everything else, to the table of its own. The private
  networks are IPv4's RFC 1918 ranges and its link-local addresses
  (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`) and
  IPv6's unique-local and link-local ones (`fc00::/7`, with the mesh's
  `fd00::/8` in it, and `fe80::/10`): an exit carries only the public
  internet, and refuses them, so that through the tunnel they would reach
  nothing. They go by the machine's own connection, whatever its routes
  to them are: the LAN, a network behind the router, a container's. A
  public destination never follows the main table's routes (not
  `suppress_prefixlength 0`, as `wg-quick` has it), which a hostile DHCP
  server can fill with routes that pull internet traffic out of the
  tunnel (TunnelVision, CVE-2024-3661). The rules are changed by adding
  what is missing before removing what is no longer wanted, so that no
  moment is without them.
- **Replies to fips** come in unmarked, and a strict reverse-path check
  would look their source up in the table of the tunnel and drop them:
  RHEL's `rp_filter=1`, and firewalld's IPv6 check, which runs before
  connection tracking and so before any mark could be restored from the
  connection. So the check has to be loose while the mode is on: `up` sets
  `rp_filter` to 2 on the uplinks where it is strict (the daemon too, for
  an uplink that comes later; `down` puts back what was there), and
  refuses while firewalld's IPv6 check is strict (`IPv6_rpfilter=loose` in
  its configuration). Loose, a source is valid if any route leads to it,
  which the tunnel's default does.
- **The firewall**, the client's table: from the TUN, replies only; to and
  from the TUN, TCP's MSS clamped. And the guarantee behind the routes,
  with the kill switch: what leaves by any interface but the TUN, `lo`,
  `fips0` and the relay's link is dropped unless it carries fips's mark or
  goes to a private network (or to multicast and IPv4's limited
  broadcast, which neighbour discovery and DHCP need), and DNS (UDP and
  TCP 53, and 853) does not leave by those interfaces at all, not to the
  LAN's resolver either. A
  route that someone else adds does not open a way around the exit; it
  makes a destination unreachable. The relay's address answers this
  machine alone: what comes for it by any interface but `lo` is dropped,
  since Linux would otherwise answer a LAN neighbour that routes to it.
  The daemon loads the table again when it is gone (an nftables reload
  flushes it), and puts back a rule, or the route into the dummy link,
  someone took away.
- **When the tunnel is down** (the daemon stopped, the TUN gone), the
  route into the dummy link is what the table holds, and the firewall
  drops what would leave around the exit besides: nothing does but fips's
  own traffic, which keeps its peers, and the private networks'.
  `fips-exit-client down` takes all of it away. `KILL_SWITCH=off` leaves
  out that route and the guarantee, for those who prefer the machine's
  connection to none.
- **DNS**: the relay listens on `169.254.53.53`, on a dummy link of the
  client's (`fipsexitdns0`), and systemd-resolved gets a scope that sends
  every name there: a delegate of the client's (`dns-delegate.d`, systemd
  258 and later, `DNS=169.254.53.53`, `Domains=~.`, `DefaultRoute=yes`)
  or, before 258, the dummy link's own DNS settings, with `~.` and the
  default route for DNS, which the daemon sets again when a restart of
  resolved has forgotten them; the other links' default route for DNS is
  turned off, and again when their manager turns it on. Not the global
  scope: before 258, fips's own resolver is there
  (`resolved.conf.d/fips.conf`, `Domains=~fips`), and resolved routes a
  name between scopes by their domains, not between the servers of one
  scope. So `.fips` goes to fips's scope and everything else to the
  relay's. A name that another link's longer domain claims (a company's
  search domain) would go to that link's server: the firewall drops it,
  so such names stop resolving while the mode is on, rather than leaking.
  A server in resolved's global scope is asked too (*Known gaps*). That
  resolved reaches the relay through the dummy link's settings is tried
  in CI, on the runner's systemd 255; the delegate was tried by hand, on
  a fips node with systemd 262 and NetworkManager (0.4.0 and 0.4.1):
  `resolvectl query` had the machine's names answered by the relay
  (`-- link: fipsexitdns0`), beside fips's own delegate for `.fips` and a
  resolver of the global scope with `~.` of its own, which resolved asked
  too. `test/machine-root.sh` has not run on 258 or later: CI's runner has
  255. `RESOLVER=none` leaves resolved alone, for a machine whose resolver
  is pointed at the relay otherwise.
- **The names fips itself needs.** fips looks up its peers' host names, its
  Nostr relays and its STUN servers through the system's resolver, which
  in this mode asks the exit, through the tunnel that fips carries: before
  the tunnel is up, none resolves. So the tunnel has to come up without a
  name, over a peer that fips reaches by address (a static peer given as
  an address over UDP or TCP, an Ethernet or Bluetooth peer, or LAN
  rendezvous); the relays and STUN servers resolve once it is up. `up`
  reads fips's configuration and refuses while it has none of these
  (`FIPS_CONFIG=`, empty, leaves that to whoever runs it).

It needs systemd and systemd-resolved, and nftables. A node that is also an
exit (`fips-exit` is up) is refused this mode: its clients' packets would be
routed into this client's tunnel.

### FreeBSD

fips's rc script is started in a FIB of its own (`fips_fib=1` in
`rc.conf`, which `rc.subr` turns into `setfib`), in which the client keeps
the uplink's default route and connected routes. Every socket fips opens is
in that FIB from the start, its TCP transport, relays and STUN included. FIB
0, everyone else's, gets the default route into the TUN, the mesh's route
(`fd00::/8` on fips's `tunN`, which fips, now in FIB 1, adds there only),
and the blackhole. (On Linux a blackhole the reverse-path check could
reach kept fips from its peers while the tunnel was down, until 0.4.1:
whether uRPF here reaches FIB 0's, for what comes in to fips in FIB 1, is
*to be tried* in this phase.) IPv6 from FIB 0 into the TUN would take the uplink's
global address as its source (FreeBSD's routes name no source), so `pf`
translates it to the fips address on the way in (`nat on <tun> inet6`).

`pf` cannot match the FIB a packet was routed in, and `setfib(1)` needs no
privilege: any local user can run a program in FIB 1, whose default route
is the uplink. So the guarantee here is narrower than on Linux. It drops
DNS to anything but the relay and fips's resolver, and what leaves by the
uplink unless it is root's (`user root`, which fips is) or goes to the
LAN; a program a user starts under `setfib 1`, or a root process, can still
leave around the tunnel (*Known gaps*).

DNS goes to the relay through `local_unbound`: the forward zone for `.`
that `local-unbound-setup` wrote in `/var/unbound/forward.conf` is replaced
while the mode is on and put back after, since unbound keeps the first of
two zones of one name; fips's own drop-in already lets unbound ask a
loopback address (`do-not-query-localhost: no`). fips's `fips.` zone stays.
The names fips needs itself are as on Linux: a peer by address first.

That `rc.subr` starts fips under `daemon(8)` in that FIB, that routes added
by a process in FIB 1 land in FIB 1, and that the client can keep FIB 1's
default route in step with DHCP, are *to be tried*.

### macOS

- **fips's UDP is bound to the uplink** with its own setting
  (`udp.interface`, one UDP instance for each interface that may carry it),
  which macOS applies with `IP_BOUND_IF` to what leaves: those packets take
  the interface's own route, and its source address, whatever the main
  table says.
- **The routes:** `0.0.0.0/1` and `128.0.0.0/1` (and `::/1`, `8000::/1`)
  into the `utun`, which win over the default without removing it, so that
  the bound sockets' interface routes stay.
- **What `udp.interface` does not cover:** STUN, from an ephemeral socket,
  is kept out by host routes to the STUN servers fips is configured with,
  through the uplink's gateway (or fips is given its public address, its
  `external_addr`, and asks none); the Nostr relays go through the tunnel,
  which carries nothing fips's links depend on. Two things would carry
  fips's links inside the tunnel, and make the client refuse the mode:
  NAT traversal, whose socket fips binds for the punch and then keeps as
  the link's (`bind_traversal`, `adopt_established_traversal` in fips), with
  no interface on it; and a TCP transport, whose dialled connections and
  whose replies on accepted ones are not bound either.
- **The source address of IPv6** into the `utun` would be the uplink's
  global one (macOS's routes name no source), so `pf` translates it to the
  fips address on the way in.
- **The guarantee** is a `pf` anchor, as fips-ui loads its own below
  Apple's (`com.apple/*`). `IP_BOUND_IF` needs no privilege and `pf` cannot
  see it, so the rule names what fips's packets are instead: what leaves by
  the uplink is dropped unless it is root's UDP from fips's port (its
  listen socket and the per-peer sockets share it), root's to a STUN
  server's route, or goes to the LAN; DNS to anything but the relay and
  fips's resolver likewise. DNS goes to the relay through the
  SystemConfiguration store (`scutil`), as VPN apps set it, and `.fips`
  keeps `/etc/resolver/fips`. The names fips needs itself are as on Linux.

All of macOS's part is *to be tried*: that a bound socket keeps its
interface's route under the two `/1` routes, above all.

### Without the mark from fips itself

fips has no setting that marks, puts in a FIB, or binds all of its
sockets; it has `udp.interface`, for its UDP transport on Linux and macOS,
which leaves out STUN's socket, NAT traversal's and the TCP transport's.
One that covered all of them (`SO_MARK` on Linux, `SO_SETFIB` on FreeBSD,
`IP_BOUND_IF` on macOS) would replace the BPF program, the FIB of fips's
own and the STUN routes, lift macOS's refusals, and work under any service
manager. It is worth asking upstream for (*Open questions*).

## A network

A router (OpenWrt, or Linux or FreeBSD acting as one) sends what it forwards
from chosen interfaces into the tunnel. Its own traffic stays as it is, so
nothing of fips's needs marking.

Built for Linux in phase 5's first half (`client/src/network.rs`,
`MODE=network`, `NETWORK_IF=`, `LAN_ACCESS=`); OpenWrt's package is its
second.

- **Routing:** a rule per chosen interface (`iif`) takes what comes in
  there to the table of the tunnel, with the route into the client's dummy
  link behind its routes (with the kill switch), as for the whole machine;
  what goes to the router itself is delivered locally before any rule.
  The reverse-path check's lookups do not match a rule on an incoming
  interface, so they never reach that table. One more rule routes what
  carries a probe mark into the tunnel, for `check`'s probes: not a rule
  by the router's inner addresses, since its fips address is one, and
  what fips and the daemon send from it over the mesh must stay there.
  Traffic from those devices to the router's other networks goes into the
  tunnel too, and the exit refuses it, unless `LAN_ACCESS` lets it through
  first: a guest network is cut off from the LAN by default. Every rule
  the client adds is written down, so that a changed `NETWORK_IF` or
  `LAN_ACCESS`, and `down`, take away exactly the client's own; the daemon
  keeps what `up` set up last, reading the config again (a reload runs
  `up`), not what it started with.
- **NAT:** the exit carries only this node's inner addresses, so what the
  devices send is translated to them on its way into the TUN, by naming
  the address (`snat`, `pf`'s `nat ... -> <address>`): IPv4 to the inner
  IPv4 address, IPv6 to the fips address. Not by masquerading, which picks
  an address of the TUN's, and fw4's `masq` is for IPv4 alone.
- **The firewall:** replies only, from the TUN; MSS clamped on what is
  forwarded into it, since the devices think in 1500 bytes. With the kill
  switch the devices reach nothing but the TUN and `LAN_ACCESS`. The
  router's own firewall has to let them forward to the TUN, as it lets
  them forward to its uplink (OpenWrt: the TUN's fw4 zone).
- **Reverse path:** a reply that comes in on the TUN has a source the main
  table routes by the WAN, so a strict check drops it. `rp_filter` is set
  loose (2) for the TUN, which is enough on Linux, where the larger of the
  interface's value and `all`'s is used; and the mode is refused while
  firewalld's IPv6 check is strict, as for the whole machine.
- **DNS:** the devices' queries on UDP port 53, to whatever address, are
  sent (`dnat`) to the relay at addresses of its own on the client's dummy
  link, `169.254.53.53` and `fc00::53`, port 5370, beside the router's own
  resolver. One socket for each: an answer comes from the address the
  question was sent to, so that it is translated back, whatever addresses
  the devices' interface has (a `redirect` sends to the interface's first
  one, which a reply from a socket bound to all of them may not come
  from). Nothing listens before `up` has made the link and loaded the
  firewall, which lets the chosen interfaces and `lo` reach that port,
  nothing else. TCP to the router's own port 53 is refused, since the
  router's resolver would answer by its uplink; TCP to any other resolver,
  and DNS over TLS or HTTPS, goes through the tunnel like the rest. Local
  names the router's resolver knows do not resolve for the carried
  devices. With `KILL_SWITCH=off` the unit's `ExecStopPost=`
  (`fips-exit-client stopped`) takes the redirect and the refusal away,
  so that the devices ask their own servers by the router's connection
  while there is no relay; `up` puts them back.
- **OpenWrt** (built in phase 5's second half: `client/src/openwrt.rs`,
  `openwrt/`): what Linux does, and what fw4 has to be told. fw4 owns the
  router's firewall: its forward chain drops what goes to an interface in
  no zone, and a guest zone rejects the router's ports, which the
  client's table cannot overrule (a packet has to pass every table's
  chains). So `up` writes sections of its own into `/etc/config/firewall`,
  named `fips_exit…`, and reloads fw4 only when they changed: a zone
  `fips_exit` for the TUN (replies only, as the client's table); for the
  zone fw4 says holds each `NETWORK_IF` device (`fw4 -q device`), a
  forwarding into it and a rule for the relay's port; and a rule that lets
  the exit's tunnel packets (protocols 4 and 41, from the exit's address)
  in from fips's zone, which on Linux is the drop-in in fips's firewall.
  `down` takes them away. The rest is Linux's code, unchanged: the rules
  and the client's table, which fw4's reload leaves alone (it flushes its
  own table only) and the daemon puts back when netifd or anyone else
  takes them; the NAT and the redirect in that table, not as fw4's
  `masq` or an include. Not netifd's `config rule`s either: the daemon
  keeps the rules as it does on any Linux router, and the kill switch
  holds while it does. A procd service runs the daemon with `--up`
  (procd has no `ExecStartPost=`), `reload` as `systemctl reload` does,
  `stopped` after a stop, and `up` again when an interface comes up, for
  a network whose zone fw4 knew only then. The packages, an `.ipk` and an
  `.apk`, for `x86_64` and `aarch64_cortex-a53` as fips's, with
  `fips-exit-pay` (and `find`: its TLS builds for both), built with musl
  and without OpenWrt's SDK, as fips builds its own (`openwrt/build.sh`,
  `openwrt/dist.sh`). Only a network's mode: `up` refuses the others
  there.
- **FreeBSD:** the chosen interface's FIB (`ifconfig <if> fib 1`) holds the
  default route into the TUN; `pf` does the NAT, the filter and the
  redirect.

A paid exit counts what all of them use against this node's package.

## Finding and choosing

- **An exit is named by its npub.** `EXIT=npub1…` in the config: the
  client works out its fips address itself (`fd` and the first 15 bytes of
  the SHA-256 of the key, as fips does; `net/src/identity.rs`, with a
  SHA-256 of its own, so that the client still needs no crate beyond
  libc). A fips address (`fd…`) still does. The npub is what adverts,
  fips2go and `fips-exit-pay` name an exit by, and what `status` shows.
- `fips-exit-pay find [--country CC] [--free | --paid] [--operator <npub>]
  [--relays "<url> ..."] [--no-lan] [--history <file>] [--json]` asks
  relays for adverts: those named, or the list an exit publishes to
  when its `ADVERT_RELAYS` says `default`, which fips2go asks
  too (a relay on the mesh, then five public ones; `default` among those
  named stands for it). Running it is the consent: it asks only then, and a
  relay that is asked learns that this address looked for an exit (one on
  the mesh: this node's npub). Each
  event counts only if its id is the hash of what it says and its
  signature is its author's (BIP-340, through the `secp256k1` crate); of
  each author only the newest counts, and only as `Advert::read` reads it.
  It lists name, country, access, price, packages and npub, or a line of
  JSON for each with `--json`; 100 at most, and how many more there were.
  A relay on the mesh is asked only at the address that follows from its
  npub, as `fips-exit-pay` asks an exit. Meanwhile it listens for three
  seconds to the local network, but with `--no-lan`: an exit with
  `ADVERT_MDNS=on` announces a DNS-SD service there, `_fips-exit._udp`,
  through Avahi, whose TXT record carries the same signed advert in pieces
  (`payd/proto/vectors/mdns.json`); what it carries counts as a relay's
  events do, and such an exit is marked *announced on this network*, which
  proves nothing of where it is. Only interfaces that broadcast are
  listened on, not fips's or a tunnel. Browsing is
  `mdns-sd`'s, the crate fips finds its own LAN peers with. Its WebSocket client (`tungstenite`) and
  TLS (`rustls` with ring, and the Mozilla roots built in) are
  `fips-exit-pay`'s first dependencies beyond plain HTTP over the mesh,
  behind a feature (`find`, on by default) that a build for a router can
  leave out. A relay on the mesh (`ws://<npub>.fips`) needs no TLS.
  Under each exit it lists what the daemon's history says of it (`HISTORY`
  in `/etc/fips-exit/client.conf`, or `--history`), *worked for you*
  first and *avoid* last, and when `find` first listed it, which it notes
  in its state directory (`seen`); see [Reputation of exits](reputation.md).
  Where adverts name an operator (`["operator", <key>]`), each relay is
  asked, on the same connection, a second question for those operators'
  lists, by author, of the adverts that hold (fifty to a question, an
  operator a full answer left out asked again); a list counts as an advert
  does, by its signature and as `operator::List::read` reads it, its content
  empty, and the newest of each operator, from a relay now or kept in the
  state directory (`operators`), decides *run by*: only where the operator's
  list names the exit too. `--operator <npub>` keeps one operator's exits.
  `fips-exit-pay operator` is the organization's side: its list shown, a new
  one printed to be signed elsewhere, a signed one checked and published.
- `fips-exit-client use <npub>` (root) writes `EXIT=` into the config,
  leaving the rest of the file as it was, tells a running daemon (SIGHUP,
  its process known from the status file and checked by its command line),
  and does again what `up` puts the exit's address into. It does not ask
  the exit's terms: that is `fips-exit-pay terms`, which asks the exit the
  client goes through when no npub is named.
- **Never from the wallet.** `fips-exit-pay` keeps orders and keys per user
  (`~/.local/state/fips-exit-pay`), and the daemon runs as root for every
  user, so it does not take its exit from there: any user could then choose
  the exit for the others' programs, and with the whole machine's mode for
  all of its traffic, and the exit sees what it carries. A purchase is not
  a choice either: packages at two exits, a top-up at one not used, and a
  free exit leaves nothing behind. The other way round is safe:
  `/etc/fips-exit/client.conf` is root's and readable by everyone, so
  `fips-exit-pay` with the exit left out asks the exit the client goes
  through, and after a purchase or a `join` it says `sudo fips-exit-client
  use <npub>` where the client goes elsewhere.
- `fips-exit-client check` (root) asks five things, twice at most and two
  seconds each, of the exit the daemon goes through (its status file's,
  said beside the config's if they differ): from this node over the mesh,
  whether the exit answers a
  ping and one of 1280 bytes; from inside the namespace, through the
  tunnel, whether `CHECK_TO` (a public address, `1.1.1.1` by default)
  answers a ping and one of 1278 bytes, which goes as two fragments on the
  mesh; and whether a name is answered, by the exit's resolver through the
  relay or by `DNS`. It ends with one line that says what that means, what
  came through the exit counting before what answered over the mesh (an
  exit may drop pings): the exit not reached, large packets lost on the way (which fips2go shows as
  *the exit answers but large packets are lost*), an exit that answers and
  carries nothing for this node (not added, or no package: `fips-exit-pay
  terms` says), fragments lost, or names not answered.
- `status` says so when the exit has sent nothing since programs last sent
  to it, and points at `check`.

## Packages and tests

Each system gets the client as fips gets itself there, built in this
repository's release workflow beside the exit's tarballs:

| | Package | Service | Tested in CI |
|---|---|---|---|
| Linux | the release tarball, `./install.sh client` | systemd | network namespaces without root (`test/netns.sh`); the BPF mark and resolved's scope in a job that runs as root under systemd, with a stand-in service in place of fips (`test/machine-root.sh`) |
| OpenWrt | ipk and apk, musl, for `x86_64` and `aarch64_cortex-a53` | procd | the packages installed in OpenWrt's x86-64 root filesystems (24.10's `.ipk`, 25.12's `.apk`) with their dependencies, and a router there: what `up` tells fw4, against fw4's ruleset and a device's packets in both families, the kill switch, the daemon started as the service starts it, `down` and the removal (`test/openwrt.sh`) |
| FreeBSD | pkg | rc.d | a FreeBSD VM, as fips-ui's CI has one, with VNET jails standing in for the namespaces |
| macOS | pkg | launchd | a macOS runner, as root: the proxy and the routes against a stand-in exit |

## Who risks what

- **The user** trusts the exit's operator with the traffic, as with any VPN
  server: what is not encrypted end to end can be read and changed there.
  The DNS answers too, unless `DNS=` names another resolver.
- **The exit** cannot open connections to the client, or reach anything on
  it: only replies get in, and only from public addresses.
- **Other nodes of the mesh** cannot use the tunnel: the daemon takes
  packets from the exit's address only, and fips vouches for it.
- **The LAN** is not reached through the exit (the exit refuses private
  destinations). In the whole machine's mode every private network stays
  reachable directly;
  in a network's mode, the devices carried reach it only if `LAN_ACCESS`
  says so.
- **The devices behind a router** in a network's mode are carried under the
  router's identity: the exit sees one client, and a paid package pays for
  all of them.

## Known gaps

- A program that hands its work to an instance already running outside the
  namespace or jail escapes it: a browser started with `run` while the same
  browser runs on the desktop opens a window of that one. Such programs need
  a profile of their own (`firefox --new-instance -P exit`, say).
- A program that asks systemd-resolved or Avahi over D-Bus itself, rather
  than through glibc, resolves on the host's network. The system bus is not
  covered, since too much needs it.
- The exit's resolver is UDP only, and a truncated answer cannot be asked
  again over TCP.
- An ICMP error from a private address is refused like anything else from
  one, and counted apart (`from_exit_blocked_icmp_error`): the errors of an
  exit behind a home router, which come from its LAN address, and of hops
  inside a provider's private or carrier-grade NAT network. Traceroute loses
  those hops. Path MTU is not hurt: an inner packet is at most 1280 bytes,
  which every IPv6 path and nearly every IPv4 one carries, and TCP's MSS is
  clamped.
- The kernel's own IPv6 on the TUN (its link-local address, router
  solicitations, MLD) is dropped by the daemon and counted apart
  (`tun_link_local`).
- The whole machine's mode on Linux uses one bit of the packet mark
  (`0x10000000`). Other software that sets or clears it breaks the split.
- The whole machine's mode begins when the service starts: after a boot,
  until then, the machine uses its own connection.
- A server in systemd-resolved's global scope (`DNS=` in `resolved.conf`,
  or one another program puts there) is asked beside the relay. Its
  queries go through the exit, or are dropped by the firewall where they
  would leave around it; with `KILL_SWITCH=off` and the tunnel down, they
  leave. One on this machine that asks over the mesh (fips-pub-domains,
  for the names published there) sends those questions by fips's
  interface, which the firewall lets out as it lets fips's own traffic.
- With `KILL_SWITCH=off` and the daemon stopped, the whole machine's
  names fail: resolved still sends them to the relay (its delegate, or
  the dummy link as the only default route), which is not there. Putting
  resolved back on every stop, and again on every start, is not done yet.
- fips started outside its service (by hand, or under another init) has no
  mark on its sockets: the whole machine's mode is then refused, or its
  routes into the tunnel are taken away when that is found later, and
  `status` says so.
- On FreeBSD and macOS the whole machine's guarantee lets out by the uplink
  what root sends there (FreeBSD) or root's UDP from fips's port (macOS),
  since `pf` cannot tell fips's sockets by their FIB or their binding.
  There, a local user can leave around the tunnel with `setfib 1`
  (FreeBSD), and a root process can on both.
- The whole machine's mode needs a peer that fips reaches by address: with
  host names only, neither fips nor the tunnel comes up.
- On macOS the whole machine's mode is refused while fips uses NAT
  traversal or a TCP transport, until fips binds those sockets too.
- An exit and a client on the same node: in the apps' mode both see each
  other's tunnel packets on their raw sockets and drop them, counted as
  refused. The whole machine's mode is refused there.
- OpenWrt's packages are tried in OpenWrt's root filesystems, without
  procd: the service's start, `reload`, its trigger on an interface coming
  up and `stopped` are not run there (the daemon's `--up` is), and no real
  router has run them yet. Tried on 24.10 and 25.12; 22.03 and 23.05 have
  fw4 too and are not tried; before 22.03 there is no fw4, and the package
  does not install. No MIPS routers, as fips has none; and of aarch64's
  targets only `aarch64_cortex-a53`, as fips's: the Raspberry Pi 4 and 5
  (`-a72`, `-a76`) would run the same binaries, under a package of their
  architecture's that is not built yet.
- On OpenWrt, a device of `NETWORK_IF` whose interface was down when fw4
  last loaded is in no zone fw4 knows: no forwarding for it until the
  interface comes up and the service runs `up` again. Where fw4 is not
  running at all, `up` leaves the firewall's sections as they were.
- fw4's reload flushes its own table's rules and leaves chains that no
  zone has any more: after `down`, the `fips_exit` zone's chains stay,
  empty and jumped to by nothing, until fw4 restarts. `down` does not
  restart it, which would leave the router without a firewall for a
  moment.

## Phases

Each is a small pull request with its tests and its changes to the docs and
`SECURITY-REVIEW.md`.

| # | What |
|---|---|
| 1 | **Done.** **The daemon, on Linux.** The crate, with what it shares with `fips-exitd` in a small crate both use, and the TUN behind one function per system from the start (Linux's only, at first); `cargo check` for macOS and FreeBSD in CI from here on. The two loops for one exit, the checks on inner source and destination, the counts, SIGHUP. In `test/netns.sh` a client of the daemon beside the `ip6tnl` ones, carrying what they cannot (a 1278-byte UDP packet over IPv6, both ways), and refusing a packet from the exit with a mesh or LAN source. |
| 2 | **Done.** **Apps, on Linux.** `up`, `down`, `run` and `status`: the namespace, its table, `/etc/netns/`, the relay, the drop-in for fips's firewall, the unit, `./install.sh client`. Tested in namespaces: a program in the client's namespace reaches the internet stand-in through the exit and nothing else; its names are answered by the exit; with the daemon stopped it reaches nothing; the exit cannot open a connection to it. |
| 3 | **Done.** **Finding and choosing.** `EXIT` by npub; `fips-exit-pay find`, and the exit left out of `fips-exit-pay` the client's; `use` and `check`. Tests: an advert signed by the exit's own publisher, every field of it changed, the newest of each exit, the relay's address; `use` and `check` in `test/netns.sh`, at the exit and at a node that carries nothing. Later (0.7.0), `find` also lists the exits announced on the local network (`ADVERT_MDNS=on`), but with `--no-lan`; tested against `payd/proto/vectors/mdns.json`, a stand-in for the network, and an exit announced by an `avahi-daemon` in `test/netns.sh`. |
| 4 | **Done.** **The whole machine, on Linux.** The BPF mark and its drop-in (failing closed), the table, the rules, the private networks, the firewall's guarantee, loose reverse paths, resolved's scope of its own, the check for a peer by address. Tested in namespaces for the routing, the guarantee, fips's replies with the tunnel down, private networks reached directly (one the machine has no address in among them), a route a DHCP server pushes and a rule of someone else's (a stand-in for fips that marks its socket itself); as root in CI, the BPF program on a stand-in unit beside systemd's own programs, the unit not started without it, the daemon's check of it, and resolved on systemd 255; by hand, on a fips node with systemd 262 and NetworkManager, the whole mode through a paid exit, resolved's delegate, and, with 0.4.1 and the kill switch on, fips keeping its peer while the client was stopped. |
| 5 | **Done.** **A network: Linux routers and OpenWrt.** A Linux router (`MODE=network`): the rules, the NAT, the redirect, the kill switch, `LAN_ACCESS`; tested in namespaces with a router, a device behind it and a second network. OpenWrt's packages (`.ipk` and `.apk`, `x86_64` and `aarch64`): fw4's zone and rules, procd, the daemon's `--up`; tested in OpenWrt 24.10's and 25.12's root filesystems. Not yet tried on a real router. |
| 6 | **FreeBSD.** Its TUN; apps by VNET jail; a network by FIB; the whole machine with fips in a FIB of its own. |
| 7 | **macOS.** Its `utun`; apps by the SOCKS5 proxy; the whole machine with `udp.interface` and the two `/1` routes. |
| 8 | **fips-ui** (in that repository): the client on the Exit node page of a node that is not an exit, on the systems fips-ui runs on. |

## Open questions

Each has the answer this design assumes until someone says otherwise.

- **A mark, FIB or binding for all of fips's sockets, from fips.** See
  *Without the mark from fips itself*. Assumed: asked for upstream, and
  used where it comes; the workarounds stay until then.
- **The mesh inside the namespace or jail.** Should a program started there
  reach `.fips` names too, as an app chosen in fips2go reaches both?
  Assumed: no, internet only. Carrying the mesh in would need a second way
  out, and one more thing to keep closed.
- **Starting programs without a password.** `run` asks sudo for its
  privileged half. Decided: a sudoers rule that lets one group run that
  half and nothing else, as [Using an exit](using-an-exit.md) shows;
  through sudo every command reads the default config only.
- **The daemon's privileges.** Assumed: root, as `fips-exitd`. A TUN made
  ahead and owned by a user of its own, and the right to raw sockets, would
  do for the apps' mode, at the price of a daemon that cannot make its TUN
  again by itself.
- **TLS on routers.** `fips-exit-pay find` needs TLS for public relays, and
  the usual Rust TLS stacks do not build for every OpenWrt target (MIPS
  among them). It builds for the two the packages are made for, as fips's
  are, so `find` is in them. Assumed for others, if they come: there,
  `fips-exit-pay` is built without `find`, and an exit is chosen by its
  npub, found from another device.
- **Relays that cannot be reached.** An exit is found only on a relay it
  published to, and a network may not reach a given public relay (some
  refuse a whole address that many nodes ask from). Decided: a relay on the
  mesh first in the default list, which exits publish to and clients ask
  over fips alone, and five public relays after it; the list is
  `DEFAULT_RELAYS` in `payd/proto/src/lib.rs`, whose test holds the
  `fips-exit` script's equal to it, and fips2go asks the same from
  0.15.0. An exit with `ADVERT_MDNS=on` is also found on its
  local network, with no relay at all (from 0.7.0; fips2go from 0.16.0).
- **pfSense and NixOS.** pfSense owns `pf` and rewrites its rules; a
  network's mode there would be pfSense's own gateway and policy routing,
  driven through its configuration. NixOS declares its network; a module,
  as fips-ui has one, would declare the client's. Assumed: later, if asked
  for.
- **IPv6 through the exit on the phone.** fips2go sends IPv4 only and
  refuses IPv6 while an exit is selected. This client carries both; the
  phone may follow, in fips2go.
- **Several exits** (one per program, or a second as a fallback). Assumed:
  one at a time.
