# Using an exit from Linux

`fips-exit-client` sends the internet traffic of the programs you choose
through an exit on the mesh, as fips2go does on a phone. The other programs
keep the machine's own connection. It is the other side of `fips-exitd`, for
a Linux fips node; the whole machine, a network behind a router, and the
other systems fips runs on come later ([the client's design](client.md)).

## Set up

1. **An exit that carries this node.** Its operator adds this node's npub
   (`sudo fips-exit add npub1…` there), or this node buys a package at a
   paid exit ([Buying from a Linux node](buying-from-linux.md)).
2. **Install**, from a release or a checkout, on a node that runs fips:

   ```sh
   ./install.sh client
   ```

   It installs `fips-exit-client` (and `fips-exit-pay`) in `/usr/local/bin`,
   the service `fips-exit-client`, and `/etc/fips-exit/client.conf` if
   there is none.
3. **Name the exit** in `/etc/fips-exit/client.conf`, by its fips address:

   ```sh
   fipsctl address npub1…        # the exit's npub: prints its fips address
   ```

   ```sh
   EXIT=fd…
   ```

4. **Start it:**

   ```sh
   sudo systemctl enable --now fips-exit-client
   fips-exit-client status
   ```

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
daemon takes tunnel packets from the exit's address only (fips vouches for
it), addressed to this node's inner address, and from an address a reply of
the internet's could have: never a private, mesh or reserved one, which
would be the exit passing a packet off as a host on your LAN or the mesh.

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

**Another exit:** change `EXIT`, then `sudo systemctl reload
fips-exit-client`. The daemon takes it without taking the TUN down.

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
dropped and why. The daemon writes its counts to
`/run/fips-exit-client/status` every few seconds. At a paid exit, its bytes
can be held against what the exit says the package used (`fips-exit-pay
package <the exit's npub>`).

## Settings

In `/etc/fips-exit/client.conf`; restart the service after changing
anything but `EXIT`.

| Setting | Default | |
|---|---|---|
| `EXIT` | — | The exit's fips address (`fipsctl address <its npub>`). |
| `MODE` | `apps` | Programs started with `run`. The others come later. |
| `DNS` | `exit` | The exit's resolver, or the address of a public resolver reached through the exit. |
| `FIPS_PORTS` | `2121` | fips's own UDP ports. A packet from one of them is never carried: fips's traffic inside the tunnel it carries would take the tunnel down. |
| `NETNS` | `fips-exit` | The namespace's name. |
| `MESH_IF` | `fips0` | fips's interface. |
| `TUN` | `fipsexitc0` | The daemon's TUN. |
| `FIPS_FIREWALL` | `/etc/fips/fips.nft` | fips's own firewall; the drop-in goes into `fips.d/` beside it. Empty for none. |
| `NETNS_ETC` | `/etc/netns` | Where the namespace's `resolv.conf` and `nsswitch.conf` are kept. |
| `STATUS` | `/run/fips-exit-client/status` | Where the daemon writes its counts. |

## What to know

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
  from it, only the internet.
- **An exit behind a home router** sends its own ICMP errors from its LAN
  address, which the client refuses like anything else from a private
  address: traceroute loses that hop.
