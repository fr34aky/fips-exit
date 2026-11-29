# Testing

What the tests are, what they need, and what each checks. The
[README](../README.md) has the commands.

```sh
cargo test --workspace          # the daemon's admission and routing rules, and the client's
cargo build --release --workspace && unshare -Urnm test/netns.sh
cargo test --manifest-path payd/Cargo.toml   # the advert's tags, the price, the payment service
python3 -I -m unittest discover -s test      # the script's advert
```

The namespace test runs the payment service too, a mint for it and a
client's command line, so it needs the three built:
`cargo build --release --manifest-path payd/Cargo.toml -p fips-exit-payd` and
`cargo build --manifest-path payd/Cargo.toml -p fips-exit-test-mint -p fips-exit-pay`.

The tests in `payd/` and that mint need `protoc` to be built (the package
`protobuf-compiler`, or `protobuf`): the wallet library's mint side wants
it. The payment service itself does not, and neither does `install.sh`.

The second runs the daemon and the script against the real kernel, without
root and without fips: network namespaces stand in for two clients, the
exit and the internet, and a 1280-byte link stands in for the mesh. It
checks both families, NAT, full-size packets in both directions, TCP, the
binding of a client to its addresses, isolation, removal and teardown. A
third client is `fips-exit-client`: its daemon in the node's namespace and
`up` making the namespace its programs run in. It checks that only the
tunnel is there, both families, full-size packets both ways (IPv6 from the
client among them, which `ip6tnl` cannot send), that nothing goes from
another address or fips's port, names through the relay for a program
started with `run`, that packets made by the exit to pass for a LAN host or
a mesh node are refused and that nothing unasked reaches a program, SIGHUP,
`status`, `use` (by address and by npub, and refusing this node itself),
`check` at the exit and at a node that carries nothing, that the namespace
reaches nothing while the daemon is stopped, and `down`. It needs `nsenter` (util-linux). Then
the same exit with `ACCESS=paid`, behind a stand-in for fips's firewall: no
node without an account is carried, two members share an account counted to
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
with it.

The third is `payd/`, a workspace with a lockfile of its own, so that the
daemon keeps its one dependency. `payd/proto` is a crate with no
dependencies that the exit and its clients share: what an exit's advert on
Nostr says (who it serves, where it is, and for a paid exit what it costs)
and what a number of bytes costs at a price. It is checked against
`payd/proto/vectors/advert.json`, and so is every other implementation of
the same. `payd/payd` is the payment service: its config, its terms and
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
`fips-exit-pay`, with four dependencies and none of the wallet's: what it
does with an answer that is not an exit's, an invoice that asks for another
amount than the price, text that would write to the terminal, and a lost
answer is tested against a stand-in, and what it buys is tested against the
payment service itself and that mint, in the service's own tests. Its
`find` is tested against an advert that the exit's own publisher signed
(every field of it changed, and it is not its author's any more), the
newest advert of each exit, and the relay's address; the exit left out is
tested against a client's config.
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
talks to a relay on the internet.
