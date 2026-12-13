# Using an exit from Linux

`fips-exit-client` sends the internet traffic of the programs you choose
through an exit on the mesh, as fips2go does on a phone; the other programs
keep the machine's own connection. Or that of the whole machine ([The whole
machine](#the-whole-machine)), or, on a router, that of the devices behind
chosen interfaces ([A network behind a router](#a-network-behind-a-router)).
It is the other side of `fips-exitd`, for a Linux fips node, and for an
OpenWrt router as a package of its own ([On OpenWrt](#on-openwrt)); the
other systems fips runs on come later ([the client's design](client.md)).

## Set up

1. **An exit that carries this node.** Exits that say so on Nostr, or on
   this local network, are listed by

   ```sh
   fips-exit-pay find                  # --country IE, --free or --paid to narrow it
   ```

   with each one's npub, those announced on this network marked so. At an open exit nothing more is needed; at one
   with an allow-list its operator adds this node's npub (`sudo fips-exit
   add npub1…` there); at a paid one this node buys a package ([Buying from
   a Linux node](buying-from-linux.md)).
2. **Install**, from a release or a checkout, on a node that runs fips:

   ```sh
   ./install.sh client
   ```

   It installs `fips-exit-client` (and `fips-exit-pay`) in `/usr/local/bin`,
   the service `fips-exit-client`, and `/etc/fips-exit/client.conf` if
   there is none.
3. **Choose the exit**, by its npub:

   ```sh
   sudo fips-exit-client use npub1…
   ```

   It writes `EXIT=npub1…` into `/etc/fips-exit/client.conf` (which can be
   edited by hand as well), and later, with the service running, tells the
   daemon too.
4. **Start it, and see that it works:**

   ```sh
   sudo systemctl enable --now fips-exit-client
   sudo fips-exit-client check
   ```

   `check` pings the exit over the mesh, pings a public address through the
   exit (a small packet and a large one), asks for a name, and says what
   does not work and why ([In detail](#in-detail)).

5. **Run a program through the exit**, as yourself:

   ```sh
   fips-exit-client run -- firefox --new-instance -P exit
   fips-exit-client run -- curl https://ifconfig.me
   ```

   It asks sudo for its privileged half. The program runs as you. To let a
   group of users do this without a password, and nothing else as root:

   ```sh
   # /etc/sudoers.d/fips-exit-client (visudo -f)
   %fips-exit-users ALL=(root) NOPASSWD: /usr/local/bin/fips-exit-client run *
   ```

   Through sudo every command reads the default config only, so such a rule
   gives no more than `run`.

## The whole machine

With `MODE=machine` in `/etc/fips-exit/client.conf`, everything the machine
sends to the internet goes through the exit, not only what `run` starts:
its programs, its updates, its containers. fips's own traffic keeps the
machine's connection (it carries the tunnel), and so do the private
networks: the LAN, and any other network in `10.0.0.0/8`, `172.16.0.0/12`,
`192.168.0.0/16`, `169.254.0.0/16`, `fc00::/7` (the mesh among them) or
`fe80::/10`. An exit carries only the public internet.

```sh
sudo fips-exit-client use npub1…          # as before
sudo sed -i 's/^#\?MODE=.*/MODE=machine/' /etc/fips-exit/client.conf
sudo systemctl restart fips-exit-client    # writes fips's drop-in, and says fips is to restart
sudo systemctl restart fips fips-exit-client   # once: see below
sudo fips-exit-client check
```

What it needs, and `up` says so where it is missing:

- **fips as its systemd service** (`fips.service`; `FIPS_UNIT` names
  another). `up` adds a drop-in to it, so that every socket fips makes is
  marked from the moment it is made, and the mark keeps it out of the
  tunnel. A fips that was already running has unmarked sockets: restart it
  once, with this service. From then on fips does not start without the
  mark, rather than send its traffic into the tunnel it carries; `down`
  removes the drop-in (also after a reboot).
- **A peer fips reaches without a name**: a static peer by its IP address,
  an Ethernet peer, or LAN rendezvous. Names resolve through the exit, so
  through fips: a fips that knows its peers only by name never comes up.
  `up` reads `/etc/fips/fips.yaml` for one (`FIPS_CONFIG`).
- **systemd-resolved**, with `/etc/resolv.conf` leading to it, and
  nftables. Not a node that is an exit itself, and firewalld only with
  `IPv6_rpfilter=loose`.

**What happens.** The daemon's TUN stays in the machine's own namespace,
with a routing table of its own: a default route for each family into the
TUN, and behind them one into a dummy interface of the client's
(`fipsexitdns0`), where what would leave while the tunnel is down goes to
nothing. Rules send fips's marked traffic and the
private networks to the main table, wherever its routes to them lead (the
LAN, a network behind the router, a container's), and everything else to
that table: a public address never follows the main table's routes, which a
DHCP server could otherwise fill to pull traffic out of the tunnel. A
firewall lets in from the TUN only replies, and, behind the routes, drops
what would leave by any other interface unless it is fips's or goes to a
private network, and DNS that would leave by them at all, to the LAN's
resolver too. A strict reverse-path check on the
uplinks is made loose, since replies to fips come in unmarked; `down` puts
it back.

**Names.** The daemon's relay listens on `169.254.53.53`, on a small dummy
interface of its own (`fipsexitdns0`), for this machine alone (the firewall
drops what comes for it from anywhere else), and systemd-resolved sends
every name there, through a delegate (systemd 258 and later) or that interface's own
settings (before); the other interfaces stop being asked. `.fips` names stay
with fips's own resolver. `RESOLVER=none` leaves resolved alone, for a
machine whose resolver you point at the relay yourself (then `DNS=<address>`
is allowed too).

**When the tunnel is down** (the daemon stopped), nothing leaves the
machine around the exit but fips's own traffic and the private networks': no internet,
no names, until it is back or `sudo fips-exit-client down` takes it all
away. `KILL_SWITCH=off` lets the machine use its own connection meanwhile,
but not for names: resolved still sends them to the relay, which is not
there until the daemon is back (or `down`).
The same holds while fips's sockets are not marked: the daemon looks every
five seconds, and after two looks in a row takes the routes into the tunnel
away until they are. What someone else takes away meanwhile, the daemon puts
back: the firewall after an nftables reload, a rule, the route into the
dummy interface. A connection a program begins while the tunnel is down
goes on once it is back.

**Status** says that the whole machine goes through the exit, whether fips's
traffic is marked, and which networks go directly; **`check`** pings through the exit
from the machine itself, and asks a name of the relay and of resolved.

**Taking it away**, as for programs:

```sh
sudo systemctl disable --now fips-exit-client
sudo fips-exit-client down
```

`down` removes the routes, the rules, the firewall, the relay's interface,
resolved's settings and fips's drop-in, and puts back what they changed.
fips keeps the mark on its sockets until it restarts, which changes
nothing.

## A network behind a router

On a Linux router that runs fips, `MODE=network` sends what the router
forwards from chosen interfaces (a guest Wi-Fi, a VLAN, the whole LAN)
through the exit. The router's own traffic, fips's included, keeps its
connection; nothing on the devices changes.

```sh
# /etc/fips-exit/client.conf
EXIT=npub1…
MODE=network
NETWORK_IF=br-guest          # one or more interfaces, by name
#LAN_ACCESS=192.168.1.0/24   # networks the devices may still reach directly

sudo systemctl restart fips-exit-client
sudo fips-exit-client check
```

**What happens.** A rule per chosen interface routes what comes in there
into the tunnel's table: the TUN, and, with the kill switch, a route into
a dummy interface behind it, where it goes to nothing while the tunnel is
down. On its way into the TUN it is translated to this node's inner
addresses (the inner IPv4 address, the fips address for IPv6), the only
ones an exit carries. From the TUN only replies come back, and TCP's MSS
is clamped, since the devices send 1500-byte packets. Everything the
devices send goes in, private destinations too, which the exit refuses: a
guest network is cut off from the LAN, unless `LAN_ACCESS` names what it
may reach directly. What they send to the router itself (DHCP, its web
page) stays on the router.

**Names.** The devices' DNS questions (UDP port 53, to whatever address)
are sent to the client's relay, on addresses of its own (`169.254.53.53`
and `fc00::53`, port 5370, on its dummy link `fipsexitdns0`), and on to
the exit's resolver. TCP to the router's own port 53 is refused, since the
router's resolver would answer by its uplink; so local names the router's
resolver knows (`printer.lan`) do not resolve for the carried devices.

**What it needs.** The router forwards (`net.ipv4.ip_forward=1`; IPv6
only where `net.ipv6.conf.all.forwarding=1`), and its own firewall lets
the chosen interfaces forward to `fipsexitc0`, as it lets them forward to
its uplink (on OpenWrt the package tells fw4 so: [On
OpenWrt](#on-openwrt)). Nothing of fips's is changed: no drop-in, no mark.

**When the tunnel is down**, the devices reach nothing but the router
itself and `LAN_ACCESS`; `KILL_SWITCH=off` lets them use the router's own
connection meanwhile, for their names too: the service's stop
(`fips-exit-client stopped`) sends their DNS to the servers they ask
again, until the daemon is back. `status` says which interfaces are carried; `check`
pings through the exit from the router's inner addresses and asks the
relay a name. `down` takes it all away, as for the other modes.

## On OpenWrt

A router that runs fips's OpenWrt package gets the client as a package of
its own, in each release beside the tarballs: an `.ipk` for OpenWrt 24.10
and an `.apk` for 25.12, for `x86_64` and `aarch64_cortex-a53` routers
(GL.iNet's MT3000 and MT6000, the Raspberry Pi 3, and others), as fips is
packaged. Other aarch64 targets, the Raspberry Pi 4 and 5 among them
(`aarch64_cortex-a72`, `-a76`), have no package yet: opkg and apk refuse
another architecture's. It holds `fips-exit-client` and `fips-exit-pay`, and does
a network's mode only: a router carries devices, not programs.

```sh
opkg update && opkg install /tmp/fips-exit-client_<version>_aarch64_cortex-a53.ipk                   # 24.10
apk update && apk add --allow-untrusted /tmp/fips-exit-client_<version>_aarch64_cortex-a53.apk       # 25.12

fips-exit-client use npub1…              # the exit
vi /etc/fips-exit/client.conf            # NETWORK_IF=br-guest; MODE=network is set
/etc/init.d/fips-exit-client start
fips-exit-client check
```

The packages come unsigned, as fips's own do; `ip-full`, `kmod-tun` and
`kmod-dummy` come with them from OpenWrt's feeds. The settings are those
above, in the same file, `/etc/fips-exit/client.conf`, as fips keeps its
own in `/etc/fips/fips.yaml`.

**fw4.** OpenWrt's firewall drops what goes to an interface in no zone,
and a guest network's zone rejects the router's ports. So `up` writes
sections of its own into `/etc/config/firewall`, all named `fips_exit…`,
and reloads fw4 when they change:

- a zone `fips_exit` for `fipsexitc0`, which takes in nothing but replies;
- for the zone of each device in `NETWORK_IF`, a forwarding into it, and a
  rule that lets those devices reach the relay's port, 5370;
- a rule that lets the exit's tunnel packets in from fips's zone.

They show in LuCI's firewall pages; `down`, and removing the package, take
them away (where `down` does not work, the removal stops and says why, so
that the client is still there to take away what holds the devices). Each device in `NETWORK_IF` has to be in a zone (its network in
one): `up` says which is not. The router's own forwardings (guest to wan)
stay as they are; with the kill switch, the client's table keeps the
devices from them while the tunnel is down. IPv6 for the devices needs
what IPv6 on that network needs anyway: the router forwarding it, and a
guest zone that lets neighbour discovery in.

**The service** (procd) starts once `EXIT` and `NETWORK_IF` are set. Its
daemon runs `up` by itself once its TUN is there, and again until that
works (`fips-exit-client daemon --up`). `/etc/init.d/fips-exit-client
reload` reads `EXIT` again and runs `up`, as `use` does by itself; an
interface that comes up runs it too, so that a network that was down gets
its forwarding. The daemon's messages: `logread -e fips-exit-client`. A
sysupgrade keeps `/etc/fips-exit/` and what `fips-exit-pay` keeps of the
packages bought (`/root/.local/state/fips-exit-pay/`).

## In detail

**Where the programs run.** The service runs the daemon, which carries
packets between the exit and a TUN device, and then `fips-exit-client up`,
which makes a network namespace (`fips-exit`) and moves the TUN into it.
That TUN is the namespace's only way out: a program there reaches the
internet through the exit, and nothing else, not the LAN and not the mesh.
It sends from this node's inner addresses: its fips address for IPv6, and
the IPv4 address derived from it ([How it works](how-it-works.md)), which
the exit translates to its own.

**What gets in.** Replies to what the programs sent, and nothing else: a
firewall in the namespace lets no new connection in. Before that, the
daemon takes tunnel packets from the exit's address only, over the mesh
(fips vouches for it there: what claims to be the exit on your LAN or Wi-Fi
is not heard), addressed to this node's inner address, and from an address
a reply of the internet's could have: never a private, mesh or reserved
one, which would be the exit passing a packet off as a host on your LAN or
the mesh.

**Names.** A program in the namespace asks `127.0.0.1`, where the daemon
listens and passes the question to the exit's resolver over the mesh: no
name leaves through your own network. `DNS=<address>` in the config names a
public resolver instead, reached through the exit. The namespace has a
`resolv.conf` and an `nsswitch.conf` of its own (`hosts: files dns`, with
`myhostname` where the host has it, which asks nobody; the rest as the
host's), kept in `/etc/netns/fips-exit/`.

**`run`.** Run as yourself, it keeps from your environment what a program on
the desktop needs (`WAYLAND_DISPLAY`, `DISPLAY`, `XAUTHORITY`,
`XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `TERM`, `COLORTERM`, `LANG`,
`LC_ALL`, `PATH`) and nothing else, and runs its privileged half through
sudo. That half looks up the user and takes on the user's groups first,
while the host's own directory can still be asked; then it enters the
namespace and a mount namespace of its own, covers the sockets through
which a name could still be looked up on the host (nscd's always, made
first if nscd is not running, since the C library asks nscd before
anything else; systemd-resolved's and Avahi's where they are), mounts the
namespace's `resolv.conf` and `nsswitch.conf` over `/etc`'s, and starts the
program as the user who called sudo (or doas, or pkexec: whoever they say
called). Root calling it itself names the user: `--user <name>`. Through
sudo it reads the default config only, and the program cannot gain
privileges: `sudo` and other setuid programs do not work inside it.

**When the daemon stops**, its TUN goes, and the namespace reaches nothing
at all until it is back: nothing leaves around the exit. The service starts
it again, `up` puts the new TUN into the same namespace, and the programs
there are carried again; their connections may not survive the gap.

**Another exit:** `sudo fips-exit-client use <its npub>`. The daemon takes
it without taking the TUN down. (By hand: change `EXIT`, then `sudo
systemctl reload fips-exit-client`.) The exit is never taken from what
`fips-exit-pay` keeps for a user: the exit sees what it carries, so it is
root who chooses it, for every user of the machine.

**Taking it away:**

```sh
sudo systemctl disable --now fips-exit-client
sudo fips-exit-client down
```

`down` refuses while the daemon runs. It removes the namespace, its files,
its firewall and the drop-in in fips's firewall; a program still running in
the namespace keeps running, with no way out at all.

**Status.** `fips-exit-client status` says which exit, how much went each
way, when the exit last sent anything, how many names it asked, and what was
dropped and why; when the exit has sent nothing since the programs last sent
to it, it says to run `check`. The daemon writes its counts to
`/run/fips-exit-client/status` every few seconds. At a paid exit, its bytes
can be held against what the exit says the package used (`fips-exit-pay
package`: with no npub named, `fips-exit-pay` asks the exit the client goes
through). A change of exit starts the counts again.

**History.** The daemon keeps a history of this node's sessions through
each exit, in `/var/lib/fips-exit-client/history`: whether the exit
answered, how soon, how fast, its drops, and how long and how much each
session carried, nothing of what went through it. `fips-exit-pay find`
shows it under each exit it lists, *worked for you* first and *avoid* (its
last three sessions did not reach it, on two days at least) last
([Reputation of exits](reputation.md)), and, where an organization runs
the exit and says so on both sides, *run by* it ([Buying from
Linux](buying-from-linux.md)). It is written when a session ends
(another exit, the daemon stopped, ten minutes without an answer from the
exit, or a day without one) and every hour of a long one, and is
as readable as the status file, which names the exit of the moment
already: anyone on the machine can see which exits it used. `HISTORY=` in
the config, empty, keeps none.

**`check`** asks, as root: does the exit answer a ping over the mesh, and
one of 1280 bytes; through the exit, from inside the namespace, does
`CHECK_TO` answer a ping, and one of 1278 bytes (two fragments on the
mesh); and is a name answered. Its last line says what that means:

| What it finds | What it says |
|---|---|
| everything answers | all of it works |
| nothing, not even the exit over the mesh | the exit is not reached: is it up, and does fips have a way to it? |
| the exit answers over the mesh, nothing goes through it | it carries nothing for this node: not added, or no package (`fips-exit-pay terms`) |
| the small ping to the exit only | large packets are lost on the way to the exit: names resolve, pages do not load |
| the small ping through it only | fragments are lost, between here and the exit or beyond |
| pings, and no name | the resolver does not answer: `DNS=` names another (the apps' mode, or the whole machine's with `RESOLVER=none`) |

## Settings

In `/etc/fips-exit/client.conf`; restart the service after changing
anything but `EXIT`.

| Setting | Default | |
|---|---|---|
| `EXIT` | — | The exit's npub (`fips-exit-client use` writes it), or its fips address. |
| `MODE` | `apps` | `apps`: programs started with `run`. `machine`: the whole machine ([The whole machine](#the-whole-machine)). `network`: the devices behind chosen interfaces of a router ([A network behind a router](#a-network-behind-a-router)). |
| `NETWORK_IF` | — | A network: the interfaces whose devices go through the exit. |
| `LAN_ACCESS` | none | A network: the networks those devices may still reach directly, not through the exit. |
| `KILL_SWITCH` | `on` | The whole machine and a network: `on`, nothing leaves around the exit while the tunnel is down; `off`, the machine's (the router's) own connection meanwhile. |
| `FIPS_UNIT` | `fips.service` | The whole machine: fips's systemd unit, whose sockets are marked. Empty for a fips that marks its sockets itself. |
| `FIPS_CONFIG` | `/etc/fips/fips.yaml` | The whole machine: read for a peer fips reaches without a name. Empty to leave that to you. |
| `RESOLVER` | `resolved` | The whole machine: `resolved` sends its names to the relay; `none` leaves the machine's resolver to you. |
| `DNS` | `exit` | The exit's resolver, or the address of a public resolver reached through the exit. |
| `FIPS_PORTS` | `2121` | fips's own UDP ports. A packet from one of them is never carried: fips's traffic inside the tunnel it carries would take the tunnel down. |
| `NETNS` | `fips-exit` | The namespace's name. |
| `MESH_IF` | `fips0` | fips's interface. |
| `TUN` | `fipsexitc0` | The daemon's TUN. |
| `FIPS_FIREWALL` | `/etc/fips/fips.nft` | fips's own firewall; the drop-in goes into `fips.d/` beside it. Empty for none. |
| `NETNS_ETC` | `/etc/netns` | Where the namespace's `resolv.conf` and `nsswitch.conf` are kept. |
| `STATUS` | `/run/fips-exit-client/status` | Where the daemon writes its counts. |
| `HISTORY` | `/var/lib/fips-exit-client/history` (OpenWrt: `/etc/fips-exit/client-history`) | Where the daemon keeps its history of sessions through exits, which `fips-exit-pay find` shows. Empty to keep none. |
| `HISTORY_EVERY` | `3600` (OpenWrt: `21600`) | How often, in seconds, a long session is written meanwhile (60 to 86400). On OpenWrt the history is on flash. |
| `CHECK_TO` | `1.1.1.1` | What `check` pings through the exit: a public address. |

## What to know

- **An exit is found only where it published.** `fips-exit-pay find` asks
  the relays exits publish to by default (one on the mesh, which needs no
  internet, and five public ones), or those named with `--relays`, and
  listens for three seconds to this network, where an exit with
  `ADVERT_MDNS=on` announces itself ([Being found](being-found.md#on-the-local-network));
  an exit that published elsewhere, or a relay this network does not
  reach, is not listed. Its npub, from its operator or another device,
  does as well. Listening says on this network that something here looks
  for exits; `--no-lan` leaves it out.
- **The exit sees your traffic**, as any VPN server does: what is not
  encrypted end to end can be read and changed there, and so can the names
  you look up, unless `DNS` names another resolver.
- **A program that hands its work to one already running** outside the
  namespace escapes it: a browser started with `run` while the same browser
  is open on the desktop opens a window of that one. Give such programs a
  profile of their own (`firefox --new-instance -P exit`).
- **A program that asks systemd-resolved or Avahi over D-Bus** itself, rather
  than through the C library, resolves on the host's network.
- **The exit's resolver is UDP only**: an answer too large for one mesh
  packet comes back truncated, and cannot be asked again over TCP.
- **No mesh in the namespace**: `.fips` names and mesh nodes are not reached
  from it, only the internet. In the whole machine's mode the mesh stays
  reached directly, as the LAN does.
- **The whole machine's mode begins when the service starts**: after a
  boot, until then, the machine uses its own connection. Connections open
  when `up` runs are cut, as with any VPN: they were made from the
  machine's own address.
- **A resolver in systemd-resolved's global scope** (`DNS=` in
  `resolved.conf`) is asked beside the relay in the whole machine's mode,
  and its queries go through the exit (or are dropped, where they would
  leave around it).
- **An exit behind a home router** sends its own ICMP errors from its LAN
  address, which the client refuses like anything else from a private
  address: traceroute loses that hop.
