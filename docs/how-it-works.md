# How fips-exit works

What a client sends, what runs on the exit, and why there is a daemon at
all. The [README](../README.md) has the short version.

## The tunnel

Transport only. A client's packet becomes the payload of a mesh packet to
the exit, with next-header 4 (IPv4) or 41 (IPv6) — plain IP-in-IPv6,
RFC 2473. There is no tunnel header and no second encryption: fips already
encrypts and authenticates every packet end to end, and the outer source
address *is* the client's identity.

Two parts run on the exit:

- **`fips-exitd`**, a small daemon (Rust, one dependency): raw sockets for
  the two next-header values on the mesh side, bound to the mesh interface
  so that only what came over the mesh reaches them, one TUN device
  (`fipsexit0`) on the other. It admits a packet only from a listed client,
  or in paid mode a member of an account with bytes left
  ([Accounts](accounts.md)), and only when its inner source is that
  client's own address, and sends a reply to the client its destination
  belongs to. The client list is the allow-list: no entry, no traffic. It
  passes on nothing for a network this host is on, nor for this host,
  whatever their addresses, nor for the /56 around a global IPv6 one: it
  follows them as the kernel has them.
- **`fips-exit`**, a script: the client list, the routes to the TUN, NAT
  (masquerade) to the uplink for both families, and an nftables table that
  lets clients reach the internet only — not this host, its other networks,
  or each other — and clamps the TCP MSS.

Addresses inside the tunnel need no negotiation. A client's IPv6 source is
its fips address (`fd…`). Its IPv4 source is in `100.64.0.0/10`: that
prefix with the low 22 bits of the three bytes after the `fd` of the fips
address (`0x64400000 | ((a[1] << 16 | a[2] << 8 | a[3]) & 0x3fffff)`). Both
sides derive it, it is the same formula fips2go and its exit container use,
and `add` refuses a client whose derived address clashes with an existing
one. The range is carrier-grade NAT space, so that a client's address does
not fall inside a LAN; an exit whose own uplink is behind carrier-grade NAT,
or that also runs an overlay using the range (Tailscale does), can hold a
client's address itself and should not be used as an exit.

## Packet sizes

A mesh packet is at most 1280 bytes at fips's default transport MTU, so 1240
bytes are left for the inner packet, while the tunnel's own MTU is 1280 —
the least IPv6 allows.

- TCP is kept to one mesh packet by its MSS, clamped in both directions
  (1200 for IPv4, 1180 for IPv6).
- Anything else between 1241 and 1280 bytes (QUIC, mostly) travels as two
  fragments of the *outer* packet, in both directions and both families:
  RFC 2473 section 7.1. The kernel does the fragmenting and the reassembly
  on the daemon's sockets.

This is why there is a daemon at all: Linux's own `ip6tnl` does not
fragment the outer packet, so a kernel-only exit loses exactly those IPv6
packets, and QUIC over IPv6 stalls. Raising fips's transport MTU to about
1400 on both ends of a direct link avoids the fragments altogether; that is
an optimisation, not a requirement.
