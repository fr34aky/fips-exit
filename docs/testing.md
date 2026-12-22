# Testing

What the tests are, what they need, and what each checks. The
[README](../README.md) has the commands.

```sh
cargo test --workspace          # the daemon's admission and routing rules, and the client's
cargo build --release --workspace && unshare -Urnm test/netns.sh
cargo test --manifest-path payd/Cargo.toml   # the advert's tags, the price, the payment service, find
python3 -I -m unittest discover -s test      # the script's advert, on Nostr and on the local network; the relay on the mesh
```

The namespace test runs the payment service too, a mint for it and a
client's command line, so it needs the three built:
`cargo build --release --manifest-path payd/Cargo.toml -p fips-exit-payd` and
`cargo build --manifest-path payd/Cargo.toml -p fips-exit-test-mint -p fips-exit-pay`.
It also needs `nsenter` (util-linux) and `avahi-daemon` installed (the
package of that name): the test starts an `avahi-daemon` of its own, and
one that runs on the machine is neither needed nor touched.

The tests in `payd/` and that mint need `protoc` to be built (the package
`protobuf-compiler`, or `protobuf`): the wallet library's mint side wants
it. The payment service itself does not, and neither does `install.sh`.

Two more tests need what the four above do without: `test/machine-root.sh`
runs as root on a machine with systemd, and `test/openwrt.sh` runs
OpenWrt's root filesystems in docker. CI runs both; they are the fifth and
the sixth below.

The first is the Rust tests of the exit's daemon, of the client and of
what both share (`cargo test --workspace`). Of the daemon: which client
may send as which address and where a reply goes, accounts and their
bytes, the control socket's lines, and its DNS forwarding. Of the client,
what needs no kernel: which packets it lets through to and from the exit,
its config, the rules, rulesets and fw4 sections it would set up, its BPF
program, its DNS relay, choosing and checking an exit, and its history of
sessions: the line it writes (`payd/proto/vectors/history.json`), what it
keeps, its measures, a drop counted once, that a session ends where the
exit changes, and a minute with nothing back, still sending, as the time to
ask the exit's terms, ended by anything from the exit; an answer noted in
its own session only; and the terms (`served.rs`): the standing of this
node's package and its IPv4 seat, by the exit's name, from a local server,
read as far as their length says, and an answer that is not a 200, comes in
chunks, is too large, too slow in all or not JSON as it should be, as no
answer; and the pings through the tunnel, their checksums whole.

The second runs the daemon and the script against the real kernel, without
root and without fips: network namespaces stand in for two clients, the
exit and the internet, and a 1280-byte link stands in for the mesh. It
checks both families, NAT, full-size packets in both directions, TCP, the
binding of a client to its addresses, isolation (the uplink's own networks
among it, where their addresses are public: a LAN on a global IPv6 prefix
and another network of its /56, a public IPv4 network beside the exit, a
prefix the link has by its route alone, and one the uplink gets and gives
up while the exit runs; and an uplink that is a VPN, with the internet
routed out of it without a gateway, still carries), that the exit's fips
address hears the mesh and the host alone (a neighbour on the uplink that
sends there as a client is neither carried, answered nor heard, with the
exit's table and by the daemon alone, and `up` without the address leaves
the table as it was), removal and teardown. A
third client is `fips-exit-client`: its daemon in the node's namespace and
`up` making the namespace its programs run in. It checks that only the
tunnel is there, both families, full-size packets both ways (IPv6 from the
client among them, which `ip6tnl` cannot send), that nothing goes from
another address or fips's port, names through the relay for a program
started with `run`, that packets made by the exit to pass for a LAN host or
a mesh node are refused and that nothing unasked reaches a program, that
the node's LAN cannot send as the exit, that the tunnel and names work
again when fips0 is made again at the exit and at the node, SIGHUP,
`status`, `use` (by address and by npub, and refusing this node itself),
`check` at the exit and at a node that carries nothing, that a change of
exit ends a session in the history, reached or not, and that the session
under way is written as the daemon stops, that the namespace reaches
nothing while the daemon is stopped, and `down`. The same client in
the whole machine's mode (`MODE=machine`), at a node whose own uplink
leads straight to the internet stand-in: refused at an exit and where fips
needs a name to come up; both families and TCP through the exit, while
fips's marked socket and the LAN go directly; routes a DHCP server pushes
change nothing; the firewall drops what would leave around the exit, DNS to
the LAN too; nothing unasked comes in; private networks are reached
directly, one the machine has no address in too; a flushed firewall and a
deleted rule are put back; `use` moves the machine to another exit and
back; with the daemon stopped nothing leaves but fips and the LAN, and
fips still hears its peers; with `KILL_SWITCH=off` the machine's own
connection is used meanwhile; and `down`. A stand-in for fips marks its own
socket here: the BPF program that marks fips's is `test/machine-root.sh`'s.
Then in a network's mode (`MODE=network`), at a router with an uplink of
its own, a device on its LAN and a second network behind it: the device
goes through the exit in both families and TCP at 1500 bytes, and the
router's own traffic does not; the device's names go to the exit's
resolver, whatever it asks; it reaches no other network of the router's,
and nothing unasked comes in; with the daemon stopped nothing of its
leaves; `LAN_ACCESS`, set by a reload, lets it reach the second network;
with `KILL_SWITCH=off` it uses the router's own connection meanwhile; and
`down` leaves a rule of someone else's. Then
the same exit with `ACCESS=paid`, behind a stand-in for fips's firewall: no
node without an account is carried, the payment service's port is opened
for the process systemd says is the service (a stand-in for `systemctl`
says it) and not for one that only calls itself so, two members share an account counted to
the byte and are cut off at the grant, a member reaches the internet and
neither the uplink's LAN nor port 25, the payment service tells a node that
is no client what the exit costs and who it is, a node that is nobody's buys
a package with a token of a mint that runs in the test and is carried,
another pays an invoice of that mint for one, a token and an invoice leave
the wallet again on the operator's word, a full wallet sells nothing, half
a package's price and then the rest arrive at an address of that mint and
buy half of it and then the whole, a node buys from its command line by
token and by invoice and another puts itself into that package with the
key, and
leaving the mode removes what it made, the opening for the payment service
with it. Last, an exit announced on the local network (`ADVERT_MDNS=on`):
the script's Avahi service file for a fresh advert, served by the test's
own `avahi-daemon` in a namespace of its own, and `fips-exit-pay find` in
another, with no relay it can reach. The exit is listed and marked
*announced on this network*; beside it, an announcement whose advert was
changed after it was signed is not listed; and `--no-lan` finds nothing.

The third is `payd/`, a workspace with a lockfile of its own, so that the
daemon keeps its one dependency. `payd/proto` is a crate with no
dependencies that the exit and its clients share: what an exit's advert on
Nostr says (who it serves, where it is, and for a paid exit what it costs)
and what a number of bytes costs at a price; an operator's list of its
exits; and the client's history of sessions. It is checked against
`payd/proto/vectors/advert.json`, `operator.json` and `history.json`, and
so is every other implementation of the same.
`payd/payd` is the payment service: its config, its terms and
page, its HTTP server's limits over a real socket, its packages, and what
is paid. `payd/test-mint` is a Cashu mint for the tests, in memory, with a
Lightning backend that pays its own invoices (at once, or when a test says
so), addresses on the chain at which what arrives is what a test says, and
a way to it on which a request or an answer can be lost: the payments are
tested against it, a token spent twice, one spent elsewhere, an invoice
paid late or never, a part of a price and more than a price arriving on
the chain, an answer that never arrived and a service that died between a
payment and its package among them. It is not
installed, and nothing it gives out is worth anything. `payd/client` is
`fips-exit-pay`, with four dependencies, five more for `find` (on by
default), and the wallet's only in a build with channels: what it
does with an answer that is not an exit's, an invoice that asks for another
amount than the price, text that would write to the terminal, and a lost
answer is tested against a stand-in, and what it buys is tested against the
payment service itself and that mint, in the service's own tests. Its
`find` is tested against an advert that the exit's own publisher signed
(every field of it changed, and it is not its author's any more), the
newest advert of each exit, and the relay's address; the exit left out is
tested against a client's config. What is announced on the local network
is read back as `payd/proto/vectors/mdns.json` says (a signed advert and
the TXT strings that carry it), and not with a piece missing or changed, of
another version, or beyond the size limit; and `find` lists and marks what
a stand-in for the network announces while no relay answers, in its text
and with `--json`, but not an announcement changed after it was signed;
what is announced and not listed (another country than asked for, or
anything with `--no-lan`) is no answer. What this node's own sessions
say of each exit is shown under it, *worked for you* first and *avoid*
last, and when `find` first listed it is noted (`seen`).
*Run by* is tested with a stand-in
relay asked the second question, for the lists of the operators its adverts
name, on the same connection, and with a kept list: shown only where the
advert and the list both say it, and kept newest first, never dropped
while the newest advert of an exit in the history (`--history`) names its
operator, nor for a history that cannot be read, and not kept for good
for a stranger's list that names such an exit. `fips-exit-pay operator` is tested against
stand-in relays that keep what they are sent: a new list dated after the
newest, and a signed one sent only where it holds, is in its form and is
the newest.
`payd/coins` picks and exchanges what leaves a wallet, and is tested on a
way to that mint that breaks: the answer to an exchange lost, with the mint
there or away after it, an error from something in front of the mint in
place of the answer, a request that never arrived, and proofs somebody
else had spent. After each, nothing the wallet counts may be spent, and
nothing may be held back; and a token that is out stays out when the wallet
is found again from its seed. What a wallet makes after it was found again
is found from the seed too, by another that has nothing else, and so is
what the library's own search put too far on.
`payd/channel` is what the two ends of a payment channel compute alike, by
one revision of the draft ([`docs/paid-exit.md`](paid-exit.md), *Channels*): it is tested
by the draft's own vectors, to the hash of what a closing swap's signatures
are of, and against that mint, which is asked what it says to each of a
channel's swaps: that it lets nobody spend alone what is locked before the
expiry, takes the closing swap with both signatures once, gives each end
its share for that end's key only, and gives the payer everything back
after the expiry. The payment service's own tests of channels run only in
a build that takes them (`cargo test --manifest-path payd/Cargo.toml -p
fips-exit-payd --features channels`): a payer locks a channel at that mint
and opens it, pays into it, and has it closed; what is not this exit's to
take is refused; a closing swap whose answer is lost is asked about; and
the exit's own test of a mint is made, with everything it locked back in
the wallet afterwards. In that build the service's tests also run
`fips-exit-pay` as it is built to pay by channel, against the service and
that mint: a token locked and opened, paid out of by hand and by `keep`,
closed, and what is left brought home and locked again; a mint that takes
fees; answers of the mint's that are lost; and a channel the exit refuses
after it was locked. The command's own tests (`-p fips-exit-pay --features
channels`) are of what needs no exit: a channel that expires and comes
back whole, a payer's share found at whatever balance the channel was
closed, and what an exit says the mint signed taken only where it proves
itself.

The fourth is the script's side of the advert: the signature against the
vectors of BIP-340, the tags against the same file of cases, and the
publishing against a relay that runs inside the test. Nothing in the tests
talks to a relay on the internet. On the local network (`ADVERT_MDNS=on`):
the TXT record is exactly `mdns.json`'s strings, the npub is what is read
back, Avahi's service file is XML that carries them, and a name is cut to
fit a DNS label; the advert is announced with no relay named, and taken
back when the exit stops or the setting is turned off; and no Avahi, no
`systemctl` to ask, a daemon that does not run or a directory that cannot
be written to are said, without stopping the advert on Nostr. With
`OPERATOR`: the advert names the operator as a key, the organization's
newest list is read against `operator.json`, said to name the exit or not,
and carried to the relays that lack it or have an older one, never one
that does not hold; a relay that cannot be reached, `advert show`, and an
`OPERATOR` that is no npub are said; and what 0.8.0's operator setting
left is said until it is gone. What each run did is kept in its
`advert.json`, readable by anyone, a failing run's reason too, and `show`
keeps nothing; `status`, `accounts`, `wallet`, `orders` and `packages` say
with `--json` what their tables say, and only they take it. Beside it, `test/test_relay.py` runs the
relay on the mesh's write policy as strfry runs it, a line of JSON in and
out for each event: adverts and lists taken in their form and refused out
of it, with a reason; a list older than one pruned refused, and that one
itself taken; anything else taken only from the keys in `authors` or from
strfry itself. And the
prune job against a stand-in for strfry: the lists no current advert
names deleted and noted, the adverts left.

The fifth, `test/machine-root.sh`, is what the namespace test cannot try
without root, run as root in CI on a machine with systemd, cgroup v2 and
systemd-resolved, and with no fips of its own: the BPF program that
`fips-exit-client mark-fips` attaches to fips's unit marks every socket of
a stand-in unit from its creation, beside systemd's own programs and again
after a restart, and no other unit's; the whole machine's check finds the
mark there, and finds a fips outside its unit with root's privilege or
the network's (run as root, setuid, with capabilities), but not what a
user can start called fips (a copy of another program, a setuid program
by a link of that name, a copy in a user namespace of its own) nor
another program root calls so; without the mark the unit
does not start; and systemd-resolved sends the machine's names to the
relay as `up` sets it up, its settings put back afterwards.

```sh
cargo build --release -p fips-exit-client
sudo test/machine-root.sh "$(cargo test -p fips-exit-client --no-run --message-format=json | \
  python3 -c 'import json,sys; print([m["executable"] for m in map(json.loads, sys.stdin) if m.get("executable")][-1])')"
```

The sixth, `test/openwrt.sh`, takes the client's packages for OpenWrt
(`openwrt/dist.sh x86_64 <dir>`, which builds them on an x86_64 machine
with rustup, musl-gcc, GNU tar and docker) into OpenWrt's own x86-64 root
filesystems, pinned: the `.ipk` into 24.10, the `.apk` into 25.12, each in
a privileged container (fw4's table, a network namespace and sysctls are
the container's own). It needs docker and the network: ip-full and the
kernel modules' packages come from OpenWrt's feeds, and fips, which is not
in them, is an empty stand-in package. There, a router with a guest
network that fw4 forwards to wan by itself: the package installs with what
it depends on and its service waits for `EXIT` and `NETWORK_IF`; `up`
refuses another mode, gives the TUN a zone of fw4's, the guest zone a way
into it and to the relay, and the exit's tunnel a way in; through fw4 the
device's packets go into the TUN as this node's and none by wan, and its
DNS reaches the relay, in both families; fw4's reload leaves the client's
table, and `up` again leaves fw4's config as it was; with the TUN gone
nothing of the device's leaves by wan; another exit's tunnel is let in, the
last one's no longer; the daemon, started as the service starts it, sets
up by itself and carries the device's packets; `down` takes fw4's sections,
the table and the rules away and leaves the router's own; and removing the
package takes away what `up` set up.

```sh
openwrt/dist.sh x86_64 dist && test/openwrt.sh dist
```
