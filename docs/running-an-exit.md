# Running an exit

An exit for the devices you list: they send it their internet traffic over
the mesh, and it forwards it from its own addresses.

## Set up

1. Have fips running on the machine, with its TUN (`fips0`), and Python 3,
   iproute2 and nftables.
2. Install and start the exit, from an unpacked
   [release](https://github.com/fr34aky/fips-exit/releases) or from a
   checkout (which needs a Rust toolchain: `install.sh` builds first there):

   ```sh
   ./install.sh
   sudo systemctl enable --now fips-exit
   ```

   [fips-ui](https://github.com/fr34aky/fips-ui) does this from its *Exit
   node* page, and updates the exit to a newer release there too.

3. Allow a device, by its npub (or its `fd…` address):

   ```sh
   sudo fips-exit add npub1…  alice-phone
   ```

4. On the device, enter the exit's npub as its exit node: in fips2go,
   Overview → *Internet route*. The exit's npub is in `/etc/fips/fips.pub`.

## Clients and settings

```sh
sudo fips-exit add npub1…  alice-phone   # allow a client (npub or fd… address)
sudo fips-exit list
sudo fips-exit remove alice-phone
sudo fips-exit status
```

Changes apply at once; the daemon re-reads the list on SIGHUP, which the
script sends. The list is `/etc/fips-exit/clients`, a client to a line
(its `fd…` address and a name; `#` begins a comment): a line that is not
a client is skipped, and said, and `add` refuses a name with a `#` or a
control character in it. `/etc/fips-exit/config`
takes `WAN=<interface>` (default: the interface of the default route),
`MESH_IF=<interface>` (default `fips0`) and `TUN=<name>` (default
`fipsexit0`), for the script: `fips-exitd` takes them as `--mesh-if` and
`--tun`, so other names go into a drop-in for `fips-exit.service` too, its
`ExecStart` and the `fipsexit0` its `ExecStartPost` waits for;
`BLOCK_CIDRS=<networks>` (IPv4 or IPv6, space separated: further
destinations no client may reach), `DNS_UPSTREAMS=<addresses>` (the
resolvers the clients' lookups are forwarded to; default: the host's
`/etc/resolv.conf`; `off` for no DNS at all) and `ACCESS=paid` (see
[Accounts](accounts.md) and [Selling access](selling-access.md); default `allow-list`, the list alone). The daemon reads
the last two when it starts: `sudo systemctl restart fips-exit` after
changing them. The advert's settings, `ADVERT_RELAYS` for Nostr and
`ADVERT_MDNS` for the local network among them, are in [Being
found](being-found.md).

On the client, enter this node's npub as the exit node. A direct fips link
between client and exit (add the exit as a peer) keeps latency down; it is
not required.

## Counting

`sudo fips-exit status` says how many packets and bytes the exit has carried
since it started, for all clients together. Whose they were is not kept.

With `CLIENT_COUNTS=on` in the config (and a restart, since the daemon reads
it when it starts) the daemon also counts each client on the list: the bytes
carried from it and to it. `status` then shows a line for each.

- The counts are two numbers for a client, in the daemon's memory. They are
  not written anywhere, hold no times and no destinations, and are read over
  the daemon's socket, which is root's.
- A client's count starts when it is put on the list or the daemon starts,
  and is gone when the client is removed or the daemon stops.
- `status --json` says it as one line of JSON, for programs such as
  fips-ui: the daemon, the TUN's counts, each client's where they are kept,
  and with `ACCESS=paid` the accounts and the payment service, its page or
  why it will not start (the mints are in `wallet --json`; the payment
  channels `status` lists are in no `--json`). `accounts`, `wallet`,
  `orders` and `packages` take `--json` too.
- The daemon counts or not as the config said when it started. `status` asks
  the daemon, and says so when the config has changed since.
- It is off unless you turn it on. An operator who counts should say so to
  the people whose devices are on the list.

## What the operator and the client should know

- **The exit answers its clients' DNS.** A fips2go phone sends every lookup
  to UDP port 53 on its exit's fips address, over the mesh, so that no name
  leaves through the phone's own network. The daemon forwards a listed
  client's query to the host's resolvers and returns the answer. Only listed
  clients are answered, and in paid mode the members of an account with
  bytes left ([Accounts](accounts.md)), so it is not an open resolver for
  the mesh. It caches
  nothing and validates nothing: it is as good as the resolver behind it,
  which also sees the names (from the exit, not from the client). An answer
  too large for one mesh packet is returned truncated; UDP only. At most 64
  of one client's queries are being forwarded at a time, of 256 in all; one
  more is dropped, and the client's resolver asks again.

- **A client reaches the public internet and nothing else.** Not this host,
  not another client, and not the uplink's own network: private and
  unique-local ranges, link-local, carrier-grade NAT space, multicast and
  the documentation ranges are refused as destinations in both families,
  whatever interface they would leave by. On a home network the uplink is
  also the LAN, so without this a client could open the router's admin page.
  `BLOCK_CIDRS` adds to the list; nothing takes away from it. And every
  network this host is directly on, and its own addresses, whatever they
  are: a home LAN's IPv6 is a global prefix of the ISP's, and a server
  shares a public network with its provider's other customers. The daemon
  has them from the kernel (the interfaces' addresses, and the routes the
  kernel or a router's advertisement made without a gateway) and follows
  them as they change, a new prefix or a new lease at once, with nothing to
  set; a website on the same network as the exit is out of reach through it
  too. Of a global IPv6 network (a /64, not an address alone) it also
  refuses the /56 around it, which is what a home router is usually
  delegated and splits among its networks: a guest Wi-Fi or a cameras'
  network beside the LAN is refused too. A site delegated a /48 needs it
  in `BLOCK_CIDRS`, and so does a network on the uplink that only a route
  added by hand says is there. What is NOT blocked yet is the public
  address of a NAT router in front of the exit, nor a home router's own
  IPv6 address on the ISP's side: they are on no link of the exit's, and
  from inside they are the router. If that matters, put them in
  `BLOCK_CIDRS`. An uplink that is a VPN, which sends the whole internet
  out of its interface without a gateway, is no network of the host's: its
  clients are carried as before.

- The exit sees its clients' internet traffic as any VPN endpoint does, and
  the internet sees the exit's address. Its operator may also count the
  bytes each client moves (`CLIENT_COUNTS=on`, under *Counting* above); by default
  that is not kept.
- `fips-exit` adds its own nftables table and opens two firewalls it knows:
  fips's own (a drop-in `fips.d/fips-exit.nft` admitting next-header 4, 41
  and 44, and DNS queries on UDP port 53 while the daemon's resolver runs,
  from the clients' addresses (in paid mode from any node, to this node's
  own address), and the payment service's port while it listens;
  `FIPS_FIREWALL=` in the config to leave it alone) and ufw (runtime rules
  in its before-chains, tagged `fips-exit`; `ufw reload` drops them and
  `fips-exit up` restores them). Any other host firewall that drops by
  default must allow that input on the mesh interface and forwarding for the
  TUN device itself.
- The table also drops whatever reaches this node's fips address by an
  interface other than the mesh's (and `lo`, the host's own). Linux takes a
  packet for a local address on any interface, and fips vouches for the
  sender of what comes over the mesh alone: a neighbour on the LAN could
  otherwise send to that address as any node, as one of the clients. The
  daemon's own sockets, the tunnel's and the resolver's, are bound to the
  mesh interface besides, and to the new one within a second when fips
  makes it again. `up` refuses while the mesh interface has no fips
  address, rather than put in a table without the rule.
- `up` turns on IPv4 and IPv6 forwarding, and sets `accept_ra=2` on the
  uplink if it was 1, so an SLAAC uplink keeps its default route. `down`
  leaves forwarding as it is.
- Run a recent fips on the exit. A route through older nodes carries less
  than 1280 bytes; the exit's fips then has to split its packets for that
  route, which older versions do not do.
- fips2go also ships an exit node of its own, a Docker container
  (`exit-node/` there). It speaks the same contract and needs none of this
  repository; the two differ in what they offer, not in what a client sends.
- Other Linux fips nodes are clients with `fips-exit-client`
  ([Using an exit from Linux](using-an-exit.md)). The kernel's `ip6tnl`
  speaks the same contract too (`mode any`, `encaplimit none`, remote = the
  exit's fips address; the commands are in `test/netns.sh`), but cannot send
  a non-TCP IPv6 packet over 1240 bytes, for the reason in
  [How it works](how-it-works.md#packet-sizes), and filters nothing the
  exit sends.
