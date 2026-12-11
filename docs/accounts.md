# Accounts and paid mode

What the daemon does with `ACCESS=paid`: accounts, their control socket,
and what the mode changes on the machine. This is the layer under
[Selling access](selling-access.md).

## Set up

Paid mode is switched on with the payment service ([Selling
access](selling-access.md), *Set up*). On its own:

1. In `/etc/fips-exit/config`, `ACCESS=paid`. The host must have no
   address, route or resolver in `100.64.0.0/10` (a carrier-grade NAT
   uplink, Tailscale): `up` refuses to start on one.
2. `sudo systemctl restart fips-exit`
3. `sudo fips-exit accounts` shows the accounts and what each has used.

## In detail

With `ACCESS=paid` in the config the exit also carries addresses that are
not on the list, for a number of bytes: the *members of an account*. The
payment service makes them ([Selling access](selling-access.md)); whatever
makes one does it over the daemon's socket, below.

- An account has bytes granted and bytes used. Its members share them.
- A member's packet is counted once it has been passed on: the length of the
  inner packet, in both directions. That is before the firewall decides, so
  a packet to a destination the exit refuses is counted and then dropped;
  but not one to a network this host is on, which the daemon itself does
  not pass on.
- When the count reaches the grant, the members are not carried any
  further. The packet that crosses the line still is.
- An account may have an end as well: a time from which its members are not
  carried, whatever is left of its bytes. That is how time is sold: a grant
  too large to use up, and an end. The time is this machine's clock.
- DNS is answered for a member while its account has bytes and is not over,
  and not counted.
- A client on the list is never counted, and wins over a member with the
  same address or the same derived IPv4 address, at once. A member whose
  derived IPv4 address is another client's is carried for IPv6 only, and
  gets the address within a minute of its becoming free, which is five
  minutes after its holder gave it up.
- Accounts are kept in memory. After a restart there are none.

Accounts are made over a Unix socket, `/run/fips-exit/control.sock`, which
the daemon opens only with `ACCESS=paid` or `CLIENT_COUNTS=on` (or
`--control <path>`). With `ACCESS=paid`, at its default place, it is
opened to the group `fips-exit` (mode 0660; its directory stays root's, 0711), which the
payment service is in: whoever is in that group can make accounts.
Otherwise, or with `--control`, it is root's alone. Opened for the counts
alone it takes no accounts. One command a line; every answer ends in a line that begins `ok` or
`err`; every number is a total, so that a command sent twice changes
nothing.

```text
put <account> <granted> <used_in> <used_out> <address,…|-> [until]
                                                              make it, or raise its numbers; replace its members
grant <account> <granted>                                     raise what it may use, in all
until <account> <unix seconds|0>                              when it ends; 0 for no end
                                                              (put moves an end later only; this sets it)
members <account> <address,…|->                               replace its members
drop <account>
usage [account]                                               account <name> <granted> <used_in> <used_out> <until>
clients                                                       client <address> <bytes from it> <bytes to it>, with CLIENT_COUNTS=on
check <address>                                               static | member <account> v4|no4 | free v4|no4
stat                                                          epoch=<start> accounts=<n> resolver=<0|1> counts=<0|1>
```

Whoever can write to that socket decides who uses the exit and for how much.
`sudo fips-exit accounts` shows the accounts and what each has used
(`--json`: as one line of JSON, for programs).

What `ACCESS=paid` changes on the machine, beyond what the list alone does:

- **The firewalls are opened to the whole mesh, not to the listed clients.**
  The members are not known to the script, so fips's firewall and ufw admit
  tunnel packets (next header 4, 41 and 44) from any node of the mesh to this
  node's fips address, and DNS queries while the daemon's resolver runs. The
  daemon is then the only place where it is decided who is carried.
- **All of `100.64.0.0/10` is routed to the tunnel.** `up` refuses to start
  on a host that has an address, a route or a resolver in that range itself:
  the route would take the host's own traffic.
- **IPv6 replies are found by a mark.** A connection that comes out of the
  tunnel is marked (one bit, `0x8000000`, of the connection mark and of the
  packet mark), and only packets of such connections are routed to the
  tunnel for `fd00::/8`. Whatever else the host forwards to unique-local
  addresses goes where it went before. Other software that uses those marks
  keeps its bits, as long as it leaves this one alone.
- **A member cannot connect to TCP port 25.** A client on the list can.
- Leaving paid mode again (`ACCESS=allow-list`, restart) puts back the
  routes and openings for the listed clients alone.
