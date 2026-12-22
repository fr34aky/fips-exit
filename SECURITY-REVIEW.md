# Security review context for fips-exit

Security review here is done by hand, as part of the PR review in
`PR-REVIEW.md`. This file is the context that review needs: where this
codebase's trust boundaries are, what would be serious, which design choices
are deliberate and so not findings, and which gaps are known.

## What this is

Two programs that turn a Linux fips node into an exit node, both running as
root:

- `fips-exitd` (`src/main.rs`): the data plane. Raw sockets for IP protocols
  4 and 41, bound to the fips address and to the mesh interface, one TUN
  device, and the rule for who may
  use the tunnel and as whom: the clients on the operator's list, and the
  members of *accounts*, each for the bytes its account was granted. Accounts
  are made by another program over a control socket, which exists only when
  the config says `ACCESS=paid`, or `CLIENT_COUNTS=on` (then for the counts
  of the listed clients, and it takes no accounts), or the daemon is started
  with `--control`. And where no client goes: a network this host is on, or
  this host (`Networks`), as the kernel says them now, and the /56 around a
  global IPv6 one. It reads them when it starts (the interfaces' addresses,
  and the routes without a gateway that the kernel made or a router
  announced, asked of the kernel over netlink) and again whenever a
  netlink socket says an address, a route or a link changed, and once a
  minute; it does not start, and stops, when it cannot.
- `fips-exit` (a Python script): everything around it. The client list, the
  TUN's routes, NAT to the uplink, an nftables table of its own, and the
  openings it makes in two firewalls it knows (fips's own, and ufw). And,
  when the operator names relays, the exit's advert on Nostr: for that it
  reads the node's secret key and signs one event an hour with it.
- `fips-exit-payd` (`payd/payd`, Rust with tokio, hyper and SQLite): the
  payment service, for `ACCESS=paid`. Not root: a user made for it by
  systemd, with no capability and little of the machine, in the group
  `fips-exit` to which the daemon opens its control socket. It answers HTTP
  at the node's npub on the mesh, says what the exit costs, and keeps the
  packages: those the operator gives away and those it sells, for Cashu
  tokens of the mints the operator names. It makes the daemon's accounts
  for them. What is paid arrives in a wallet of its own, kept beside its
  store: it holds money, and asks those mints over the internet. The wallet
  is a library's (`cdk` 0.18.3, pinned exactly), which brings some 270
  crates into this one program, a TLS stack among them.

- `fips-exit-pay` (`payd/client`, Rust, blocking, four dependencies and
  none of the wallet's, and four more for `find`): not part of an exit. It
  is a command for a Linux node that buys from somebody else's exit: it
  asks that exit's payment service over the mesh, as its user, and keeps
  the orders it made and the key of the package it bought in a file of
  that user's. It holds no money and runs with no privilege. Its adversary
  is the exit it talks to. `find` (a default feature: `tungstenite`,
  `rustls` with ring and the Mozilla roots, `secp256k1`) asks public
  relays for exits' adverts over WebSocket and TLS, or relays on the mesh
  without TLS, only when it is run: there its adversaries are those relays
  and whoever publishes an advert (item 22). Where the exit is left out it
  reads `EXIT` from `/etc/fips-exit/client.conf`, root's, and nothing else
  of it.
  **Built with `--features channels`** (`./install.sh client channels`),
  which no install does unless it is asked to, it is another program in
  two ways: it holds money (the key of a payment channel, the proofs of
  what is locked in it, and the tokens that came home, all in that same
  file), and it opens connections that do not go over the mesh, to a
  mint, over HTTPS (`ureq` with `rustls`, and the Cashu library's types).
  Its adversaries are then the exit, the mint, and whoever reads the file.
  Its library is linked into fips2go's phone app too, in a build of that
  app that pays by channel: the same adversaries, and the file in the
  app's own directory (item 14).
- `fips-exit-channel` (`payd/channel`, a library): what the two ends of a
  Cashu Spilman payment channel compute, by one revision of a draft
  (`docs/paid-exit.md`, *Channels*). **In the payment service only when it
  is built with `--features channels`** (`./install.sh channels`), which no
  install does unless it is asked to; in nothing else. It opens no
  connection, keeps nothing and holds no key of its own. What the payment
  service gives it is a stranger's: a channel's
  parameters as JSON, proofs said to be locked, a number and a signature.
  The crate answers whether those hold together and whether the keys it is
  handed signed them, with the Cashu library's arithmetic; it does not
  know which mint, unit, amount or expiry is wanted, nor whether a keyset
  it is handed is the mint's. Those are its caller's to decide and to
  vouch for.
- `fips-exit-coins` (`payd/coins`, a library, in the payment service and
  made for fips2go's own wallet too): which of a wallet's proofs a token or
  a payment is made of, the exchange at the mint where none fit, and what
  became of one that was cut off. It works on the wallet's file through the
  Cashu library, is given the wallet's seed, and strikes proofs off on the
  mint's word that they are spent. Its adversary is that mint, which holds
  the money anyway: what it signs is taken only where it is of the amount
  and the keyset asked for, and where a proof that its key made it, if it
  sends one, holds.

- `fips-exit-client` (`client/`, Rust, libc only): not part of an exit
  either. It is the other end of the tunnel, for a node that sends its
  programs' traffic through somebody's exit (`docs/client.md`, phases 1 to
  3; `docs/using-an-exit.md`). Its daemon runs as root, with two raw sockets
  for protocols 4 and 41 bound to the node's fips address and to the mesh
  interface, and a TUN, decides
  what passes between them, and relays DNS from the carried programs to the
  exit's resolver. `up` and `down` (root, run by the service) make the
  network namespace those programs run in, with `ip` and `nft`. `run` starts
  a program there: as the user, and through sudo for its privileged half,
  which enters the namespace, mounts two files over `/etc` in a mount
  namespace of its own, and becomes that user again. `use` (root) writes
  another exit into the config and tells the daemon; `check` (root) pings
  through the exit from inside the namespace. Its adversaries are the
  exit, every other node of the mesh, what runs on the node and writes to
  its TUN or asks its relay, and a user who may run `run` through sudo. What it shares
  with `fips-exitd` (the sockets, the TUN, the inner address, the lists of
  blocked addresses) is in `fips-exit-net` (`net/`), which `fips-exitd`
  uses unchanged.

Clients are fips2go phones and other fips nodes. The wire contract is shared
with fips2go (`shim/src/exit.rs`) and its exit container
(`exit-node/exitctl.py`): plain IP-in-IPv6, next header 4 or 41, and an inner
IPv4 address derived from the client's fips address.

## Untrusted input, in rough order of exposure

1. **Packets from the mesh.** Any node on a public mesh can send IP protocol
   4, 41 or 44 to this node. The kernel reassembles outer fragments; the
   daemon then reads the inner packet's version, length and source address
   (`Clients::admits`), and its destination (`Networks::holds`), before
   anything is written to the TUN. What fips guarantees is the outer
   source: it is the session's authenticated peer. Everything inside is the
   sender's. That holds for what came over the mesh only. Linux takes a
   packet for a local address on any interface, and IPv6 has no
   reverse-path check, so a neighbour on the uplink's LAN can send to the
   fips address from any source, a client's among them: the daemon's
   sockets (the two raw ones and the resolver's) are bound to the mesh
   interface as well as to that address (`bind_to_device`), and to the new
   one within a second when fips makes it again (`follow_interface`: the
   binding is to an index), and the exit's table drops what arrives at the
   address by any interface but the mesh's and `lo` (`up` puts in no table
   without that rule). With `ACCESS=paid` the firewalls in front of the
   daemon admit these packets from every node, so the daemon sees all of
   them, and the kernel reassembles fragments from anyone.
2. **Packets from the internet**, arriving on the TUN after NAT, routed back
   to a client by their destination (`Clients::route`).
3. **DNS queries from clients, and answers from the upstream resolvers.**
   The daemon's resolver (`serve_dns`) takes a datagram on port 53 of the
   fips address, over the mesh, from a listed client and forwards it as it
   is. It looks inside a query in one place only, `question_end`, to build
   an empty answer (SERVFAIL, or truncated) when there is no usable one. An
   upstream's answer is matched on its id and response bit, on a connected
   socket, and otherwise passed through unread; one over 1232 bytes is
   replaced by a truncated answer.
4. **The client list**, `/etc/fips-exit/clients`. Root-owned, but written by
   hand as well as by `add`: the daemon skips a line it cannot use rather
   than stopping, and must not be led by one into admitting someone else.
   The script reads it as the daemon does (a line ends at a newline only)
   and skips such a line too, but will not write the list back over one
   (`add`, `remove`); `add` takes no name that could end a line or begin a
   comment in it (`#`, a control character, a space other than the plain
   one), which would make a client of an address nobody added.
5. **Lines on the control socket**, when there is one. It is a Unix socket
   with mode 0600, so its peer is root today; it is meant for a payment
   service that is not. `parse_command` reads each line as bytes: one of
   nine commands with exactly its arguments, a name of 1 to 64 safe
   characters, numbers of digits only up to a quarter of a u64, fips
   addresses. Anything else is answered with an error and changes nothing. A
   line is at most 4096 bytes and has five seconds to arrive, an account has
   at most 32 members, there are at most 16384 accounts and four connections.
6. **Operator input to the script**: an npub, an address or a name on the
   command line, and `WAN`, `MESH_IF`, `TUN` and `FIPS_FIREWALL` in
   `/etc/fips-exit/config`. These end up in nftables scripts and in
   arguments of `ip` and `sysctl`. Not hostile, but a typo there runs as
   root. `ACCESS` is one of two words or the script stops: a word that is
   neither must not quietly mean the open one.

7. **What a relay answers** to `fips-exit advert`. The script is the client:
   it reads an HTTP status line and WebSocket frames from whoever is at the
   address the operator named. The header is at most 8192 bytes and a
   message 65536, in one frame or in several. A relay has ten seconds to be
   reached and ten for all of its answer, however it spaces it out; the unit
   has five minutes for all relays. What is acted on is an `OK` for the
   event just sent and, with `OPERATOR` set, the operator's lists a relay
   gives back to a question for them by author (20 at most): each is
   checked as a client checks one (its id, its BIP-340 signature, its
   author, kind, empty content and form, not dated ahead; a lone surrogate
   makes it not hold), the newest is said in the journal, and that one is
   sent on, unchanged, to the relays that lack it or have an older one. The
   exit can neither change a list nor bring an older one back, since a
   relay keeps the newest of an author's. What is not JSON, or JSON too
   deep to read, is passed over. What a relay says in words is printed, cut
   and with nothing but printable characters. Whatever one relay does, the
   next is still tried. A `wss://` relay's certificate is checked as Python
   checks any. With `ADVERT_MDNS=on` the same signed advert goes to the
   local network too: the script writes Avahi's service file,
   `/etc/avahi/services/fips-exit.service` (0644, written whole and renamed
   into place, its text XML-escaped), which Avahi announces; nothing is read
   back. It takes the file away when the setting is off or the exit is not
   running, and writes nothing else there. Each publishing run keeps what it
   did in `/var/lib/fips-exit/advert.json` (0644, written whole and renamed
   into place): the advert's id, `access` and expiry, each relay's answer
   (cut, as printed), the operator's newest list's name, note, date and
   whether it names the exit. Each also keeps when it ran, and whether it
   found the exit running, in `/var/lib/fips-exit/up.json` (0644, written
   whole and renamed into place, the last 30 days of runs), from which the
   advert's `up` is counted; read back only as a list of pairs of a whole
   number and 0 or 1, anything else read as no runs. All of it is public already; a relay's words
   in it are data, for a program that shows them to escape.
8. **Requests to the payment service.** Anyone on the mesh may connect to
   `PAY_PORT` in paid mode; the firewalls are opened for that. A peer whose
   address is not a fips address is closed at once. A request must name
   this exit in `Host`, `<npub>.fips:port` and nothing else, or it is
   answered 421: a page elsewhere must not be able to read what this one
   says to a browser on the mesh. Three paths are `GET`/`HEAD` (the terms,
   the page, its stylesheet) and eight are `POST` (a package by its key, its
   members, leave, a purchase; each as JSON and as a form). A header has 5
   seconds and 16 KiB, and a connection that sends nothing is closed then,
   after an answer too; the whole request, its body of 32 KiB at most
   with it, has 15 seconds from when it is waited for; a connection has a
   minute. There are 64 connections at once and 8 from one address. When
   all 64 are taken, the one that has waited longest, and has sent nothing
   for a second since it was made or its last answer was written, is
   closed to let a newcomer in (hyper's graceful shutdown, which closes
   only such a connection at once; one in the middle of a request, or of
   its answer, would be closed after it). What comes while an answer is
   given counts as sent; in the second, hyper reads what is on its way.
   A request that starts after it can meet a connection that is closing,
   as at any idle timeout. Where there is none, the newcomer is closed.
   What changes something is JSON (`application/json`, from a program or
   this page, never with another site's `Origin` or `Sec-Fetch-Site`), or a
   form from this exit's own page: its `Origin`, or the browser's own
   `Sec-Fetch-Site: same-origin` where it hides the origin. A key that is
   not 64 hex digits is not looked for; one that is no package's is told
   nothing but that. What a member is told of its package is its own: what
   is left, until when, how many share it; not the key, and not who the
   others are. The operator's text is escaped on the pages, which have no
   script and load nothing from elsewhere.
9. **The operator's commands to the payment service**, on its socket in
   `/run/fips-exit-payd`, which only the service's user and root can open.
   Lines of words, each checked: a size, a number of days up to 3660,
   npubs or fips addresses, a label of one printable line. Not hostile, but
   a package made there carries whoever is in it. The same socket takes
   what leaves the wallet: a number of sat for a token, an invoice to pay
   (one word, read by the wallet library and quoted by the mint before
   anything is paid), a token's name to take back, a mint's name. Whoever
   can write there can empty the wallet, which is why nobody but root and
   the service can; a token's text is printed to root's terminal.
10. **A token, from anyone on the mesh.** Text of up to 24 KiB, read by the
    wallet library (base64, then CBOR or JSON) before anything else is known
    of it. Of it the service takes, without asking a mint: which mint it
    names, which must be one of `MINTS` by its whole address; its unit; its
    proofs, 64 at most, none twice, of keys that mint has; what they add up
    to, and the mint's fee for them. Only then is a mint asked anything, and
    only the one the operator named: a token cannot make the service talk
    to an address of its sender's choosing.

    **Blinded messages**, sent with a purchase of any kind (`"tokens"`,
    docs/reputation.md, *At purchase*), or with a channel's payment or its
    close, for what it paid since its last tokens (*Payment channels*:
    from where those end, 100 sat or more but once at the close, kept in
    the payment's transaction, and the channel paid as far on a signature
    that checks). A key set's id, matched whole against the key set
    the terms name, or within a day of a period's end the other period's;
    as many messages as the amount is given tokens (50 at most); each
    base64 written one way, 256 bytes, and less than its key's modulus.
    Anything else is refused before a mint is asked anything, or a
    channel's payment taken, the token untouched. What is in a message the
    exit cannot know, and is not to: it signs whatever fits, a raw RSA
    private operation (`rsa` 0.10, its constant-time path,
    RUSTSEC-2023-0071 patched), and only for an order that is paid, in full
    on the chain, or for what a channel paid, so that the signatures anyone
    can have cost a purchase each. Signed off the service's threads, kept,
    and given to the order's buyer or the channel's payer alone, the same
    each time. An order made before `token-keys renew` and paid after it is
    signed with the keys it was asked for, of the generation left behind:
    they are in a certificate that was published, and a buyer's tokens are
    not lost to a renewal, which says that keys changed in any case.
11. **What a mint answers.** The operator chose it and trusts it with what
    the wallet holds, so it is not an adversary for money. Its answers are
    parsed by the wallet library all the same, and one of them decides a
    grant: what it says it has signed (NUT-09), of which only the outputs
    this wallet asked about are counted.
12. **A request for an invoice, from anyone on the mesh.** It costs its
    asker nothing, and makes the service ask a mint (for a quote) and keep
    an order until the invoice has ended. Taken from it: a package on
    offer, optionally a key and the name of a mint, which must be one of
    `MINTS` as the config writes it. Bounds: 3 invoices waiting for one
    address, 512 in all, and the budget a token is taken from; the same
    asked again within a minute is the order there is already. The invoice
    comes from the mint and is read before it is shown: a BOLT11 request
    for the price exactly that lasts a minute at least, or nothing is
    shown; and it is shown only until it ends. It goes into the order's
    page escaped, as text, as a `lightning:` link and as a QR code that is
    SVG written here (rectangles, no script, no link). An order is named by
    64 random bits and shown to the address that made it only, so asking
    for one that is another's says nothing but "no such order". Asking
    about an order changes nothing but when the mint is next asked, which
    has a bound of its own (one invoice every three seconds). The one
    request there that changes something, a new key for the package an
    order made, is a POST held to the same rules as every other change.
    **A request for an address on the chain** is the same request with
    another word, and makes the same kind of order, of a mint that says it
    takes such payments (NUT-30). What differs: the order lasts until the
    mint's quote ends and two days at the most, and is asked about at its
    mint for as long, whether or not anything has arrived; so the bounds
    are its own and smaller (3 addresses nothing has arrived at for one
    buyer, 64 in all, counted apart from the invoices; the same asked again
    is the same address), and it is asked about more seldom (every half
    minute for its buyer, else every quarter of an hour at the most). The
    address is the mint's and is read before it is shown: it must parse as
    a Bitcoin address (the `bitcoin` crate, which the wallet library
    brings), or nothing is shown. It goes into the page escaped, as text,
    in a `bitcoin:` link with the price and in a QR code of that link.
    What is credited is a number the mint gives, held to a rule here (see
    below); no amount comes from the buyer.
13. **What the payment service tells the script.** `fips-exit wallet`,
    `orders`, `status` and `advert` ask the service over its socket, and
    root prints or signs what comes back: the service is another program,
    without privilege, and its word is taken as that. What is printed is
    held to numbers and cut of anything a terminal would act on; the terms
    that go into the advert are checked for their shape, then held to the
    advert's own bounds, and an advert that is out of them is not written.
    The token keys the advert signs a certificate of with the exit's key
    (`token-keys`) are each held to the one way a key of 2048 bits is
    written, their key set's id computed again and matched with the
    service's, and only of the current period or the next; anything else,
    or no answer, and nothing is signed. A service that is taken over
    could name keys of its own, which it could sign tokens with anyway: it
    holds the real ones. The certificates kept in
    `/var/lib/fips-exit/certificates/` are read back only where they hold,
    by the exit's key, in a certificate's form, and only those are sent.

14. **What an exit answers `fips-exit-pay`.** Here the exit is the
    untrusted side: somebody else's machine, chosen by its npub. The
    command connects only to the address that follows from that npub
    (SHA-256 of the key; the same derivation the service uses, from the
    same source file), which the name `<npub>.fips` must resolve to, so
    that fips's own authentication says who answers; `--connect` names an
    address by hand and says on standard error when it is not that one. An
    answer is read with a deadline, 256 KiB at the most, and is one JSON
    object with its length or it is nothing; a body in pieces is refused.
    Of it, text reaches the terminal only through one function (one line,
    no control or hidden character, a length), and JSON (`--json`) only
    written again here, with every character that is not plain ASCII as
    an escape.
    Nothing in it names a file: the state file's name is the npub the user
    typed, checked as an npub, and an order's name goes into a path only
    if it is `o` and 16 hex digits. Before an invoice or an address is
    shown to be paid, when it is ordered and each time `order` shows it:
    the terms' version, the exit's npub in its own terms, the order's
    price against the one written down here when it was made (the terms'
    then; the terms' now for an order this node did not write down), the
    amount written in the invoice against that price, and the form of an
    address. No key is asked for unless the user says so or the command
    itself has just seen the payment arrive: asking replaces the key
    before. The state file is written whole, under a lock, to a new file
    of mode 0600 in a directory of mode 0700, and renamed; one that is
    there and is not this program's is not written over. The lock is the
    directory's lock file (flock), which keeps threads apart as it keeps
    processes apart. On Android, where Rust's std has no file lock, it is a
    lock of the process's own: the crate is linked there into fips2go's app
    (paying by channel, its `channels` build), which keeps in a directory
    of its own that no other app can write, from its one process. A
    channel that is over is not kept as under way again by a call that
    read it before it ended.

15. **`/v1/channel`, in a build that takes channels.** From any node of
    the mesh, like the rest of the service, and JSON only. To open one a
    stranger sends parameters, up to 32 proofs and a signature, in a body
    of 32 KiB at the most. Before anything is computed the parameters are
    held to what this exit takes (a mint named in `CHANNEL_MINTS` that
    passed the exit's own test, sat, the exit's key, no limit on outputs,
    an expiry two hours to a week away by this machine's clock, a capacity
    within the wallet's limit); then the channel crate says whether the
    proofs are the channel's and the mint's keys signed them, and whether
    the first balance is signed. Only then is anything kept or asked of
    the mint, from the same budget as a token (ten at once, one every six
    seconds), with two channels for an address and 256 in all. An update
    is checked without the mint and costs a few milliseconds: one is taken
    for a channel every 100 ms at the most, and only from the address that
    opened it. A channel's name goes into a query only if it is 64 hex
    digits. What a client reads back is its own channel and nobody else's.

16. **What a mint and an exit answer a payer** (`fips-exit-pay` built with
    channels: `payd/client/src/mint.rs`, `payer.rs`, `channel.rs`). The
    mint is the token's own, and only if the exit's terms name it for
    channels; its address is `https://` and a host, or plain HTTP to this
    machine only. No redirect is followed. An answer is read with a
    deadline, 1 MiB at the most, and is JSON of the shape the Cashu
    library reads or it is nothing; a keyset is taken only if its name is
    the hash of its keys. A refusal counts as one (nothing was done) only
    with a status in the 400s and a code a NUT gives a refusal; anything
    else leaves it open, and the mint is asked what it signed and what is
    spent before anything is decided. What the mint says in refusing
    reaches the terminal through the one function that makes plain words
    of it. From the exit the payer takes: the terms (the draft's revision,
    the exit's key, the mints, the bounds), each checked before anything
    is locked; a view of the channel, shown as plain words and numbers;
    and, once the channel is closed, what the exit says the mint signed,
    which is used only where each signature proves that the mint's key
    made it (NUT-12) on the outputs that balance has. The payer's key for
    a channel is made for it, is in the state file and nowhere else, and
    is never sent or printed; a token that came home is written to a file
    of mode 0600 and to the state file, and is not printed, with `--json`
    either.

17. **Tunnel packets at a client** (`fips-exit-client`). Any node can send
    protocol 4, 41 or 44 to a client's fips address, and the exit can send
    anything inside. The daemon carries a datagram only from the exit's
    address, which fips vouches for over the mesh: the raw sockets are bound
    to the mesh interface (and to the new one when fips makes it again), so
    that a neighbour on the node's LAN (a Wi-Fi of strangers) cannot send as
    the exit. It carries one only if its inner packet is of the family the
    outer header names, whole, addressed to the node's inner address, and
    from an address outside the exit's own blocked lists
    (`fips_exit_net::BLOCKED_V4`, `_V6`, held equal to the script's by a
    test). No reply of the internet's has such a source; one that does is a
    packet made to pass for a mesh node or a LAN host, which connection
    tracking would not tell from a real one, since it does not look at the
    interface.
18. **Packets from the client's TUN**, from the node's own programs. Sent to
    the exit only from the node's own inner addresses, and never from one
    of fips's own transports' ports (`FIPS_PORTS`, by default 2121), so that
    fips's traffic routed into the tunnel by mistake is not carried inside
    the mesh that carries it. A port is read only from a TCP or UDP header
    that is there: in IPv4 the first fragment's, in IPv6 behind up to eight
    extension headers (a fragment header only with offset 0). IPv6 from a
    link-local or the unspecified address, which the kernel sends on the TUN
    itself, is dropped and counted apart. The daemon keeps no connection
    state: that only replies reach the node's programs is the firewall's in
    front of the TUN, which `fips-exit-client up` loads in the namespace
    (input: `lo`, and `established,related`; nothing else).

19. **`run`'s privileged half**, as root through sudo, from a user, maybe
    one whom a sudoers rule allows `fips-exit-client run *` and nothing
    else. It runs the program as the user the tool names (`SUDO_UID`, which
    run0 sets too; `DOAS_USER`; `PKEXEC_UID`); `--user` is refused then,
    and required when root calls it itself. Every command refuses
    `--config` under such a tool: the default config is read, which root
    wrote, since a config names a namespace, files that are written (the
    status file) and rulesets that are loaded (fips's firewall). The user
    and the user's groups are looked up once, before the namespace is
    entered, and a user who is not found, or whose groups cannot be set,
    gets nothing run. It takes from the caller's environment only the names
    in `PASSED` (no `LD_*`), as arguments it checks (bytes, not
    necessarily text), and sets `HOME`, `USER`, `LOGNAME` and `SHELL` from
    the password database. The program gets `PR_SET_NO_NEW_PRIVS`: a setuid
    program inside the mount namespace, where `/etc/resolv.conf` and
    `/etc/nsswitch.conf` are the namespace's, cannot gain root. The mounts
    are made in that mount namespace alone (slave to the host's); the covers
    are `tmpfs` of mode 0755, nscd's always (its directory made first,
    empty, if nscd is not running: the one thing written to the host); and
    a file is created only inside a cover.
20. **DNS at the client's relay**, from any program in the namespace, and
    the exit's answers. The relay reads only a message's header and its
    question: a query (response bit clear, exactly one question, read with
    bounds) gets a random ID of the relay's own and a socket of its own,
    bound to the node's fips address and to the mesh interface, on a port
    the kernel picks, connected to port 53 of the current exit's address;
    at most 256 wait at once, each for five seconds. An answer is taken only
    on that socket, from the exit's address, with that ID and the query's
    question (the name compared without regard to case, its type and class
    exactly), and goes back to whoever asked, with the asker's ID put back.
21. **`client.conf`**, root's, read by the daemon, `up`, `down`, `status`,
    `run`, `use` and `check`, and for `EXIT` alone by `fips-exit-pay`.
    Names that end up in `ip`, `nft` and paths (the namespace, the
    interfaces) are held to the characters such a name may have, paths
    must be absolute without `..`, `DNS` and `CHECK_TO` may not name an
    address the exit refuses to send to, and `EXIT` is an npub (its
    checksum checked; the address worked out here) or a fips address.
    `use` writes it: as root, never through the sudoers rule for `run`,
    and with `--config` refused under sudo as every command refuses it. It
    replaces the `EXIT` lines, keeps every other line as it was, checks
    that the result reads and names that exit, refuses this node's own
    address, and writes a new file with the old one's mode and renames it.
    The daemon it signals is the process the status file names, if that
    file is fresh and that process's command line is `fips-exit-client
    daemon`. `fips-exit-pay` takes from the file only an `EXIT` that is an
    npub, which is then the exit named on its command line would be; the
    client takes nothing from `fips-exit-pay`'s files, which are a user's
    (`docs/client.md`, *Never from the wallet*).
22. **What a relay answers `fips-exit-pay find`**, and every advert's
    author. A relay is named `wss://` (TLS, with the Mozilla roots built
    in) or `ws://<npub>.fips` on the mesh, as the exit's publisher names
    them: its host is one of the characters of a name, it is resolved on
    this side, and at most 12 are asked. One on the mesh, which has no TLS,
    is asked only at the address that follows from its npub, as `reach`
    asks an exit: a resolver that says it is elsewhere (fips not running,
    a search domain) gets it left out, not asked in clear. Each has ten
    seconds from its connection for all of it, the WebSocket and every
    answer, however it spaces them out (each read waits only for what is
    left; a frame, or a TLS record, is read on until it is whole), in
    messages of 128 KiB at most, of which 500 events are read. An event
    counts only if its id is the SHA-256 of NIP-01's serialization of what
    it says and its signature is its author's (BIP-340, `secp256k1`), then
    only the newest of each author, and that only as `Advert::read` reads
    it (the vectors in `payd/proto`); 100 exits are listed at most, and how
    many more there were is said, as is a relay that gave all 500: anyone
    can publish adverts by the hundred, under names that sort first. What
    is listed reaches the terminal as one tidy line each, through `plain`,
    and `--json` as ASCII. A relay can leave an exit out or show an old
    advert of it, and a publisher can say anything in an advert's tags: its
    npub is the one thing it proves, and nothing is used from it until the
    user names that npub, to `use` or to `terms`. **The local network**
    (but with `--no-lan`) is listened to for three seconds by mDNS
    (`mdns-sd`, as fips does for its peers), for the service
    `_fips-exit._udp`: anyone on it can announce. From an announcement
    only its TXT record is read, and from that only `v=1` and the pieces
    `e0`, `e1`, ... of one JSON event, 64 pieces and 8 KiB at most, and 500
    announcements; the event then counts as a relay's does, by the same
    checks, and its exit, if listed, is marked *announced on this network*
    (`announced_on_this_network` in `--json`). A false announcement can
    name at most an exit that signed that advert, as a relay can; an
    advert changed after signing is not listed (the namespace test
    announces one). The mark proves nothing of where the exit is: a copy
    of a distant exit's current advert, announced here, is marked too.
    Only interfaces that broadcast are listened on (Linux's
    `/sys/class/net`): not fips's, not a tunnel, not loopback, so the
    question does not go over the mesh or into an exit. **Run by:** on the
    same connection, within the same ten seconds, a relay is asked for the
    lists of the operators that its adverts that hold name, by author, 50
    to a question and 10 questions at most, each a subscription of its own;
    a list counts only by the same checks as an advert, with its content
    empty, as `operator::List::read` reads it, and only where the exit's
    advert names the operator too. The newest list of each operator shown
    is kept in the state directory (`operators`, 0600, written whole and
    renamed, under the lock `seen` takes, and read back as a relay's list
    is read): 100 at most, besides those of exits in the history, so a
    flood of made-up operators can push out at most the lists of exits this
    node never used. The name in a list is shown as an advert's is, through
    `plain`. `fips-exit-pay operator` asks the same relays for one
    operator's lists, holds no key, and sends a list only once it holds,
    by those checks and the relay on the mesh's limits, and no relay that
    answered has a newer one.
23. **`check`**, root, raw ICMP sockets: a ping to the exit the daemon
    goes through (the status file's, said beside the config's where they
    differ) over the mesh
    from the node's fips address, then, in the namespace (entered on its one
    thread), a ping to `CHECK_TO` and a DNS question. A reply counts only
    from the address asked, as an echo reply with this process's ID and the
    probe's sequence number, whole; it is read into a buffer of 2 KiB and
    nothing of it is printed. In the whole machine's mode the same from
    the machine itself, the relay asked at its own address, and resolved's
    stub (`127.0.0.53`) asked once more.
24. **`mark-fips <unit>`**, root, from fips's unit's `ExecStartPre=`, in
    the drop-in `up` writes (`/etc/systemd/system/<unit>.d/`). A socket
    with the mark leaves around the exit, so the mark is put on the cgroup
    the command runs in only if that cgroup's path ends in `/<unit>`: run
    anywhere else (a shell, another unit) it marks nothing. The unit's name
    comes from the command line, held to a service's characters; no config
    is read, so that a config that does not read cannot keep fips from
    starting. It runs with `+`, with full privileges whatever user,
    capabilities and system-call filter fips's unit gives fips, and still
    in its cgroup; for a unit that delegates its cgroup, systemd runs it
    in `.control` below, and the program goes on the unit's own. The program is fixed, four instructions (`bpf::program`,
    whose bytes a test holds), of the kind `cgroup/sock_create`; it writes
    the socket's mark and allows the socket. It is attached with
    `BPF_F_ALLOW_MULTI`, once (a program of its name already there is
    left), and goes with the cgroup. The drop-in has no `-`: if the mark
    cannot be set, fips does not start, rather than sending its traffic
    into the tunnel it carries. Everything is `bpf(2)` with the kernel's
    own structures; what the kernel's verifier says on a refusal is read
    from a 4 KiB buffer up to its first zero.
25. **The whole machine's routes and firewall** (`machine.rs`), set up by
    `up` as root. The rules: the mark, to `main`; the private networks
    (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`,
    `fc00::/7`, `fe80::/10`, which no exit carries), to `main`; everything
    else, to table 5171, whose default routes go into the TUN with a
    one behind them (with `KILL_SWITCH`) into the client's dummy link,
    which discards what it is given, from this node's inner addresses. Not
    a blackhole: there, the kernel's reverse-path check found it for the
    source of a reply to fips while the tunnel was down, and dropped the
    reply (0.4.0). A route to a link it passes, loose. A public destination never
    follows the main table's routes, which a DHCP server can fill
    (TunnelVision); a private one does, wherever they lead. Rules
    are made what they should be by adding first and removing after,
    compared as `ip rule show` prints them, so that no moment is without
    them. The firewall's guarantee, at `postrouting`: by any interface but
    the TUN, `lo`, fips's and the relay's link, DNS (TCP and UDP 53, 853)
    is dropped, then what carries the mark passes, then what goes to a
    private network, to multicast or to IPv4's limited broadcast, and the
    rest is dropped. From the TUN, `input` and
    `forward`, replies only; to the relay's address, from `lo` only. Only
    the client's own rules are ever removed (at its priorities, as it
    writes them). Every five seconds the daemon loads the table again if
    it is gone, puts back missing rules and the route into the dummy
    link, and checks
    fips's mark (`fips_marked`: the unit's cgroup from systemd, the program
    on it by name, and no fips in this network namespace outside that
    cgroup and those below it); after two failed checks in a row it takes
    the routes into the TUN away until the mark is back. A fips there is a
    process called `fips` that runs a file whose name starts with `fips`
    with root's privilege or the network's (`a_fips`): root's effective
    user (by hand, with sudo, a container in this network namespace, a
    setuid fips), or CAP_NET_ADMIN or CAP_NET_RAW, permitted, in the
    machine's user namespace (file capabilities, or ambient ones that root
    gave it), whoever started it and wherever its file is. Not its name
    alone: any user can start a program called `fips`, and up to 0.12.0
    that made the check fail, which took the machine off the internet
    with the kill switch and sent it around the exit without. A user
    cannot make that privilege and that name meet in a program of their
    own: a copy loses setuid bits and file capabilities, a hard link to
    another's file is refused (`fs.protected_hardlinks`, which systemd
    sets), a symbolic link leads `/proc/<pid>/exe` to the file itself (su
    by a link called `fips` is su), and the capabilities of a user
    namespace of one's own count for none of the machine's network.
    Without that privilege a process cannot open a TUN or set a route
    here, and what it sends goes into the tunnel as every program's does.
    `up` writes down that it has begun before its first change, so that
    what a failed `up` leaves is kept and taken away like the rest. Uplinks whose
    reverse-path check is strict (`rp_filter` 1, the larger of `all`'s
    and the interface's) are set to 2, and what each was is written to
    `/run/fips-exit-client.machine` for `down`. Refused: at a node that is
    an exit (its TUN, or its table), while the apps' namespace is there,
    while firewalld checks IPv6's reverse paths strictly, and while fips
    could come up only by a name.
26. **DNS in the whole machine's mode.** The relay listens on
    `169.254.53.53:53`, on a dummy link of the client's (`fipsexitdns0`),
    and is otherwise the relay of item 20. systemd-resolved is pointed at
    it: a delegate (`/etc/systemd/dns-delegate.d/`, systemd 258 and later)
    or that link's own settings (before), which the daemon sets again when
    resolved has forgotten them; other links' DNS default route is turned
    off, and the daemon turns it off again when their manager turns it on.
    `up` refuses where `/etc/resolv.conf` does not lead to resolved
    (unless `RESOLVER=none`). `down` removes the delegate and the link and
    turns on again the default routes it turned off, as written down; the
    delegate and fips's drop-in it removes wherever they carry the client's
    header, since `/run` does not outlive a boot and they do. The relay
    answers the machine alone (item 25): it reads no more than in item 20,
    and what it relays is counted as the machine's at the exit.
27. **fips's configuration**, read by `up` as root (`FIPS_CONFIG`, by
    default `/etc/fips/fips.yaml`, which holds no key: fips keeps that in
    `fips.key`), line by line, for one peer reached without a name (UDP or
    TCP to an IP address, Ethernet, Bluetooth) or LAN rendezvous turned
    on. What it reads decides only whether `up` goes on; nothing of it is
    printed, written or passed on.

28. **A network's mode** (`network.rs`), set up by `up` as root on a
    router. A rule per `NETWORK_IF` interface (`iif`) sends what the router
    forwards from there into table 5171 (the TUN's routes, and with the
    kill switch the route into the dummy link behind them); rules before
    them send `LAN_ACCESS` to `main`; one sends what carries the probe mark
    (`0x20000000`, which `check` sets on its probes, as root) into the
    tunnel. Not a rule by the router's inner addresses: its fips address
    is one, and the mesh traffic from it must stay on the mesh. The router's own
    traffic is not touched. Each rule the client adds is written down in
    the state file, and only those are ever taken away, whatever the
    config says by then (`rules.rs`, which compares rules by what they
    say, not by how `ip` prints them). The firewall: from the TUN, replies
    only; with the kill switch, the devices reach nothing but the TUN and
    `LAN_ACCESS`; what they send into the TUN is translated (`snat`) to
    this node's inner addresses, the only ones the exit carries; their UDP
    to port 53, to any address, is sent (`dnat`) to the relay at its own
    addresses on the client's dummy link (`169.254.53.53`, `fc00::53`,
    port 5370), one socket each, which the firewall lets only the chosen
    interfaces and `lo` reach, and which are bound only once `up` has made
    the link and loaded that firewall; TCP to the router's own port 53 is
    refused. The relay is item 20's; what it relays is counted as this
    node's at the exit, which is what carrying the devices means. With
    `KILL_SWITCH=off`, the unit's `ExecStopPost=` (`stopped`) deletes the
    two DNS chains, so that the devices' names go by the router's own
    connection as the rest does; with the kill switch it changes nothing,
    and if it fails, the redirect stays (closed). The
    TUN's reverse-path check is set loose (the daemon's own interface,
    made again when it starts). Interface names are held to an
    interface's characters, and not `lo` or the client's dummy link
    (`iif lo` would take the router's own traffic, fips's too);
    `LAN_ACCESS` to networks, not `/0`, each once. The daemon keeps the
    rules and the table by the config as it is now (a reload runs `up`
    with it); a config that no longer reads, or names another mode, is
    not followed. Adding a rule that is there already (`up` and the daemon
    at once) counts as done. The mode is refused while firewalld checks
    IPv6's reverse paths strictly, which would drop the devices' replies.
29. **OpenWrt** (`openwrt.rs`, `openwrt/`): the packages' maintainer
    scripts, its procd service, and what `up` writes into
    `/etc/config/firewall`, as root. `up` runs `uci` and `fw4` with fixed
    arguments and a `uci batch` script built from fixed text, the TUN's
    and the zones' names (from `fw4 -q device`, UCI's names) and the
    exit's address; no value holds a quote. Only sections named
    `fips_exit…` are the client's: `up` deletes and writes exactly those,
    only when they differ from what they should be, and reloads fw4 then,
    or when fw4's loaded table lacks them (a reload that failed after the
    config was written); `down` deletes them. Both hold a lock
    (`/var/lock/fips-exit-client.lock`), since `up` can run twice at once.
    The user's own sections are not read for anything but fw4's zone of a
    device; two zones whose names UCI's would make one get sections of
    their own. They are: the TUN's zone (input and forward
    rejected: replies only, as the client's table besides); a forwarding
    from each zone of `NETWORK_IF`'s devices into it; for each such zone
    UDP to port 5370 accepted, which only the relay listens on, on its
    own addresses, and the client's table drops from any other interface;
    and from fips's zone (any, where fips's interface is in none) IPv6
    from the exit's address with protocol 4 or 41 accepted, which is what
    the Linux drop-in in fips's firewall lets in, and which the daemon
    takes as the tunnel only from the exit. `up` refuses the apps' and
    the whole machine's modes there. The service runs the daemon with
    `--up`, which runs `fips-exit-client up --config <the same file>` as a
    process of its own until it succeeds; `reload` sends SIGHUP and runs
    `up`; a trigger runs `reload` when an interface comes up. The removal
    runs `down` where something is set up, again while the daemon ends,
    and stops, the package kept, when it still fails: what it set up would
    otherwise hold the devices with nothing left to take it away. An
    upgrade restarts the service (opkg runs no prerm of the old package's,
    and procd ignores a start of what runs) and does not run `down`, so
    that the kill switch holds until the new daemon runs. An image build
    only enables the service. A sysupgrade keeps the config and
    `fips-exit-pay`'s state.
30. **What an exit's terms say to the client's daemon** (`served.rs`,
    served as paid, docs/reputation.md phases 1b and 1c). The daemon, root,
    asks `GET /v1/terms` of the exit it goes through, once a session is
    reached and once in each minute the tunnel carries nothing back (again
    each minute it goes on, the unanswered asked less and less often): over TCP from
    the node's fips address, bound to the mesh interface (item 20's
    reasons), to port 5170 of the exit's address, with `Host` the npub
    `EXIT` names (no question where `EXIT` is an address). One at a time,
    in a thread of its own; ten seconds in all for the connection and the
    answer, counted from the start, not from each read; 64 KiB at most,
    beyond which nothing of it counts; a `200` whose length is said or that
    ends with the connection, never one in chunks; and JSON read by a reader
    of its own, strictly (nesting at most 32 deep, strings as UTF-8, no
    trailing text), of which only `you.package.standing` is used, as one of
    two words in the history (`paid`, `unserved`), with `you.package.ipv4`;
    and the package's `id`, only where it is `p` and 16 lowercase hex
    digits, and `until`, only a number that fits in 64 bits, kept in the
    history as `package` and `until` (the history's own reader takes no
    other). It is the exit's word about itself: an exit can always say a
    package is not live and keep the word off its record, and saying it is
    live while not carrying counts only against it. Leaving the name out
    does not take it out of the judgement: such a session is a package of
    its own (`payd/proto/src/history.rs`). A name the exit makes up, or
    changes at each answer, ends the session at each change and splits its
    packages with it: like saying a package is not live, a way for an exit
    to shape its own record (the history keeps so many sessions of each
    exit), never another's. Nothing else of the answer is
    printed or kept. Before `unserved`, the daemon sends one packet of its
    own making into the tunnel: an ICMP echo request from the node's inner
    address (`own4`, or the fips address for IPv6) to `CHECK_TO`, which the
    config holds to a public address, sent to the exit on the tunnel's own
    raw sockets as any carried packet is; what comes back is carried or
    refused as any packet from the exit, and only counted.
31. **What OpenTimestamps's aggregators and calendars, and two block
    explorers, answer `fips-exit advert`** (docs/reputation.md, *Stamps*),
    on an exit with relays in `ADVERT_RELAYS`. The script is the client,
    over HTTPS (Python's `urllib`, its certificates checked as Python
    checks any, no redirect followed, ten seconds for each step of a
    connection). The stamps come last in a run, after the certificates are
    sent and the reports carried, with two minutes of their own within the
    run's eight, and no step of a request gets more than is left of them:
    a host that does not answer holds up nothing else. It asks only
    hosts it names itself: the four aggregators, mempool.space and
    blockstream.info, and the calendars a reply names only where they are
    those the OpenTimestamps client asks (`https://` and a name under
    `calendar.opentimestamps.org`, `calendar.eternitywall.com` or
    `calendar.catallaxy.com`, nothing after it), so a reply cannot make the
    exit ask anything else. A calendar's answer is read only as `200`, of
    10 000 bytes at most, by a reader of its own: only SHA-256, append and
    prepend, an argument of 1 to 4096 bytes, no message longer than 4096,
    nesting at most 256 deep, the same operation not twice in one place,
    an attestation's payload at most 8192 bytes, a calendar's URI at most
    1000 characters of `[A-Za-z0-9._/:-]`, a block height that fits in 32
    bits, numbers of at most nine bytes, and nothing after the end; one
    that does not read is not taken, and neither is anything in it. A
    calendar can withhold a proof, or say a block holds what it does not:
    a block's header is asked of both explorers by height (a hash of 64
    hex digits, a header of 160, nothing else), each header has to be of
    the hash named and within the target it names, a target no easier than
    2^180 (eight times Bitcoin's in December 2026, so that a header made up
    costs about a block's work), the two have to be the same, and the
    message attested has to be its merkle root. An
    attestation that is not is refused and its calendar not asked of
    again. Both explorers lying together could make the exit publish a
    proof that does not hold; clients check proofs themselves (phase 4b),
    so that would cost the exit that period, and gain nobody anything.
    What the run writes is public: `<period>-<key set>.pending` and
    `.stamp` beside the certificates (0644, written whole and renamed into
    place), read back only as they were written (a proof that does not
    hold, by the exit's key, of that certificate, is not sent); whatever
    one certificate's stamp meets stops neither the others' nor the
    certificates being sent. What the
    hosts learn is the machine's address and that it stamps something: a
    hash of the certificate's id with a nonce, which links to the
    certificate only once the proof is published.

## Things that would be serious in this codebase

- **Admission bypass.** A packet reaching the TUN from a node that is
  neither a listed client nor a member of an account with bytes left, or
  with an inner source that is not the sender's own address. Either lets a
  stranger use the exit, or lets one client send as another. For IPv4 "its
  own" means two things: the address derived from the sender's, and held by
  the sender. A member admitted for IPv6 only derives the address of the
  client that holds it.
- **`run` letting a user act as someone else**: a program run as another
  user than the one sudo named, or as root; a user choosing the namespace,
  the config or the files mounted over `/etc`; an environment variable
  outside `PASSED` reaching the program; or a program in the namespace able
  to gain privileges.
- **A carried program reaching around the exit**: a way out of the client's
  namespace other than its TUN, a name looked up through the host's own
  resolver from there, or the namespace reaching the internet while the
  daemon is stopped.
- **The exit chosen by someone other than root**: the client's `EXIT` taken
  from a user's file, or written by `use` through the sudoers rule for
  `run`, or `fips-exit-pay find` adopting an exit by itself.
- **A client letting the exit in.** `fips-exit-client` writing to its TUN a
  packet that came from another node than its exit, that is not addressed
  to its own inner address, or whose source is in the blocked lists; or
  sending to the exit a packet from another source than its own, or from
  fips's own port.
- **Carried and not counted, or counted wrong.** A member's packet passed on
  without being added to its account, counted twice, or counted when it was
  not passed on; a member carried after its account's count has reached the
  grant, beyond the one packet per thread that crosses the line; a member
  carried at or after its account's end; any arithmetic on the three numbers
  that could wrap. The counts only grow and nothing is subtracted, for that
  reason.
- **The control socket reaching further than accounts.** A command that
  changes the operator's list or takes a listed client's place or inner
  address, that names a file or runs something, or a line that makes the
  daemon panic or stop carrying. Also: the socket readable or writable by
  anyone but its owner.
- **What a client moved, kept without being asked for or for longer than
  said.** The clients on the list are counted only with `CLIENT_COUNTS=on`:
  two numbers each, in memory. Counting them by default, keeping the count
  of a client that was removed, writing counts to a file or the journal, or
  adding times or destinations to them, would each make a record of people
  that `docs/running-an-exit.md` says is not kept. The socket they are read over is root's.
- **A reload losing the accounts.** `fips-exit add` and `remove` make the
  daemon read the list again; the accounts must be as they were afterwards.
- **Misrouted replies.** A packet from the TUN delivered to a client other
  than the one its destination belongs to. Two clients that derive one inner
  IPv4 address (22 bits) are exactly this; the list must never hold both.
- **The address contract drifting.** `inner_ipv4` exists in the daemon, in
  the script, and in fips2go. If they disagree the exit silently refuses
  every client, or routes replies to nobody. CI checks the daemon and the
  script against the same vectors fips2go tests.
- **Paid mode opening more than the tunnel.** With `ACCESS=paid` the
  script's openings in fips's firewall and in ufw are no longer for listed
  addresses but for every node of the mesh. They must stay what they are:
  next header 4, 41 and 44, and UDP port 53 only while the daemon's resolver
  runs, to this node's own fips address, and nothing else. In that mode the
  daemon is the only lock; a member must get no more through the tunnel than
  a listed client does, and not TCP port 25. And the mode must be the
  operator's choice: nothing but `ACCESS=paid` may turn it on, and leaving it
  must close what it opened.
- **Firewall leaks.** A client reaching this host, another client, or
  anything that is not the public internet — the uplink interface is usually
  the LAN too. Two things keep a client off it: the destination lists
  (`BLOCKED_V4`, `BLOCKED_V6` in the script, the same as fips2go's
  container plus IPv6), and a change that shortens them needs a reason; and
  the daemon's refusal of every network this host is directly on and of its
  own addresses (`Networks`), whatever the addresses are, which is what
  keeps a client off a LAN on the ISP's global IPv6 prefix or a server's
  public neighbours. A network of the host's left out of what the daemon
  reads, or the daemon carrying on when it cannot read them, is a leak. Or
  the internet opening a connection to a client. Also: rules left behind
  after `down`, and rules of someone else's (fips's table, ufw's chains)
  changed beyond the tagged ones this script adds.
- **Injection into root's commands.** Anything from the list, the config or
  the command line reaching an nftables script or a command line without
  being parsed into an address or checked as an interface name first.
  Commands are run as argument lists, never through a shell.
- **An open resolver.** The daemon answering DNS for a node that is not a
  listed client, or answering something that is not a query. Either makes
  the exit a resolver, and a reflector, for the whole mesh.
- **The payment service reaching further than its port.** It runs without
  privilege and must stay so: a change that gives it a capability, a
  writable path outside its own, the control socket (before that is meant,
  with accounts), or the node's key. And its port must be opened in paid
  mode only, to this node's address only, and only while the service
  itself listens there: `up` asks systemd which process the service is
  (its unit's `MainPID`), and the kernel whether that process holds a
  socket that listens there, never a process's name, which any user can
  give a program that binds the port first. Leaving paid mode, or the
  service stopping, closes it; without systemd it is not opened.
- **The payment service naming another node.** It answers to
  `<npub>.fips`, and starts at all, only when that npub's fips address is
  one this node has; a stale key file is not believed.
- **The daemon's socket given away further than meant.** In paid mode the
  daemon gives the socket to the group `fips-exit`. Only that socket at its
  own place: one put anywhere else with `--control` stays root's. Its
  directory, which systemd makes, stays root's and is passable by anyone
  (0711), so nothing in it can be listed and the socket's own mode decides.
  It is not given to the group: systemd puts a runtime directory whose
  owner was changed back to the unit's, with everything in it, the next
  time it starts one of the unit's commands, which took the socket back
  from the group a moment after it was given.
- **The payment service making accounts it should not.** It is in the
  daemon's admission now: whatever it puts is carried. It must put a
  package's members, for the package's bytes and end, only while the
  package is live, and drop it when it is used up, over or revoked, or
  when its store does not know it; never touch an account that is not its
  own (`p` and 16 hex digits); never let one package the daemon refuses
  hold up the others (what is to be dropped is dropped first); and never
  lose what the daemon counted, which it folds into its store before it
  decides anything. A package's key is kept only as its hash.
- **An address in two packages, or held in one.** A device is in one
  package at a time, and is put in a package by nobody but itself (from
  its own address, with the key) or the operator. A key holder may take
  members out of its package and put only its own device in. Anything that
  lets a stranger put a device in a package (keeping it from the one it
  paid for, or from a grant), take it out of its own, or learn whether it
  has one, is serious.
- **A package's key going anywhere.** It is shown once, to the operator or
  to the device that bought the package, and kept as its hash. A key holder
  sees the package and its members' npubs; nothing in the terms or on the
  page of a member shows the key. A buyer that sends its token again gets a
  new key, and the one before opens nothing: that must stay with the address
  that bought, and nobody else may learn from a token whose package it paid
  for.
- **Granting what did not arrive.** The one thing the payment service is
  for. A package is made in one place (`Store::order_settle`), for an order
  written down before its token went to the mint, and only on one of two
  grounds: the wallet took the token without a hitch, or the mint says both
  that it signed what this wallet asked for in exchange (NUT-09) and that
  the token's proofs are spent (NUT-07), which one exchange does at once.
  Never on one of the two alone. Spent and not signed is a token its sender
  spent elsewhere first, which is what the wallet library's own conclusion
  after a lost answer cannot tell from a payment. Signed and not spent is
  a wallet whose file is behind its seed's use, asking for what the mint
  signed before: so the wallet's next requests are asked about at a mint
  before anything is sold there, a mint's "signed before" ends the order
  and the selling until the wallet has counted again, and an order the mint
  said that of is never paid on what is found signed later. Serious: a
  package for a token that was spent by someone else, refused by the mint,
  of another mint, worth less than the price, or counted twice (a credit's
  key can exist once); and the wallet let to finish what it began before
  what it asked the mint to sign was kept for every open order, since
  afterwards nothing can be asked.
  For an invoice the grounds are two as well: the wallet minted for the
  quote without a hitch, after the mint said the invoice is paid; or the
  mint says the quote is minted, which it does for the wallet that knows
  the quote and holds the key it is locked to. Serious: a package for an
  invoice that is not paid, for another order's quote, or twice for one
  quote (an order is one quote of one mint, and a credit's key can exist
  once); and an order given up while its invoice could still be paid, or
  without the mint's word.
  For an address the ground is one number: how much the mint has minted
  for the order's quote, which it does only for what it counts as
  confirmed there and only for the wallet that holds the quote's key,
  either just now to this wallet or as it says it did before. An order
  keeps how much of that it has credited, and only what is over it is new,
  in one transaction with a credit whose key names the total and can exist
  once. What is new buys at the rate of what was ordered: the bytes and
  the seconds of the whole that has arrived, less those of what was
  credited, so that parts add up to what the whole buys and rounding gives
  nothing away. Serious: anything granted for what the mint has not
  minted (a payment seen and not confirmed, an amount the buyer names);
  the same sat credited twice (a lost answer, a restart between minting
  and crediting, two looks at once); more bytes for an amount in parts
  than at once; and an order that is ended, or whose address stops being
  looked at, while the page still shows it as good, or while something
  that arrived there is not credited yet. An order is ended without the
  mint's word in one case: a week after its end, when the mint still does
  not say what arrived or will not mint for it; it is kept, and the log
  says so loudly.
- **An invoice paid, and nothing granted.** An order is written down before
  its invoice is shown to anyone; it is given up only when the mint, asked
  after the invoice's end and a while more, says it is not paid; and
  neither a restart, a lost answer, a mint that is away nor a wallet's file
  that was lost may end it otherwise (the quote and its key are kept with
  the order). A mint that refuses to mint for a paid quote as signed
  before makes the wallet count again, once for an order, and is asked
  again after. What is paid after an invoice's end is lost to the payer,
  and the page says when that is: serious would be showing an invoice
  whose end has passed, or a wrong end; and an order that waits forever
  because those who ask about theirs are always looked at first (every
  other look goes to whichever waited longest).
- **A token taken, and nothing granted.** The other way round: whatever the
  service refuses, it must refuse before the token is taken to the mint, and
  say that the token was not touched; an order whose token did reach the
  mint must stay open until the mint has said what became of it, across a
  restart, a lost answer and a closed connection. An order is forgotten only
  when the mint says the token is spent and not for this wallet; or when it
  says neither signed nor spent, ten minutes have passed, and the wallet has
  nothing of it left that it could still be asking the mint for (while it
  has, or could not finish, a request of its own may be on its way). And a
  token sent again is answered with what became of it before anything that
  is asked only of a new purchase: none of those may say "not touched" of a
  token that was taken.
- **The wallet's seed going anywhere.** The file `seed` in the state
  directory, for the service's user alone. It is what the wallet holds. It
  must never be logged, printed, put in an answer or an error, or sent; a
  seed file that holds something else is not replaced, and its contents not
  repeated; and none is made beside a wallet's file that has lost its own,
  where it would be taken for the one that is gone. A new one is written
  whole, 0600 from the start, to `seed.new` and the disk, and only then
  linked as `seed` (a link fails where a seed is there), so a start that
  stops leaves the whole seed or none; an empty `seed`, which a start
  before this could leave, is made again only where no wallet's file is.
  The same for the tokens: one is not written to the log.
- **A token key going anywhere, or a key set the buyers do not all
  share.** The keys a purchase's tokens are signed with
  (docs/reputation.md, *Token keys*) follow from the wallet's seed and are
  kept in `payd.db`. Whoever has one signs tokens, and so backs reports of
  any weight against this exit: a private key must never be logged,
  printed, put in an answer or an error, or sent; `token-keys` shows the
  public keys alone. One key set for each period and generation, the same
  for every buyer: the terms name the current one, which nothing the
  caller sends changes; a second one for a period comes only from the
  operator's `token-keys renew`, and the generation never goes back to
  keys left behind for a leak.
- **The service asking anyone but its mints.** It has the internet now, to
  reach the mints in `MINTS`, and the host of the Lightning address in
  `SWEEP_TO` when the wallet is sent on; both come from root's config.
  With a BIP-353 name in `SWEEP_TO`, Google's public resolvers (8.8.8.8
  and 8.8.4.4, port 53) too, which the wallet library asks for the name's
  DNSSEC proof: fixed in the library, and asked only when the wallet is
  sent on.
  Anything that makes it open a connection to an address from a request, a
  token or a page is serious.
- **Anything leaving the wallet that the operator did not say.** Nothing
  reached from the mesh takes anything out of it. What leaves does so by a
  command on the operator's socket, or to `SWEEP_TO` above `SWEEP_ABOVE`.
  Serious: a way from an HTTP request to a withdrawal; the wallet sent on
  to anything but the address in the config, or for a fee the operator did
  not agree to (a mint that asks more than a twentieth and 20 sat is not
  paid by itself); an invoice paid twice; a token's text written anywhere
  but to the operator (it is kept in the wallet's file while it is out,
  and not in the log); and a withdrawal that happened and is not written
  down, or is written down as failed when the money left (each is written
  before the mint is asked, and one whose end is not known counts as
  gone: a token whose making was interrupted, a payment whose answer was
  lost, a token taken back whose exchange was not heard of). And the
  wallet taking for its own again, when it counts from its seed, a token
  it handed out that nobody has redeemed: the mint calls that unspent, and
  it is its holder's.
- **A page on another site changing a package.** Through a browser on the
  mesh it could reach the exit; it must not be able to send a form the
  service takes (`Origin`), nor JSON (which a browser sends elsewhere only
  after asking, and the service does not answer that). A purchase comes in
  by the same two ways and no third: a page elsewhere must not be able to
  spend a token in a visitor's name.
- **The node's key going anywhere.** `fips-exit advert` reads the fips
  identity's secret key. It must never be printed, logged, put in an error
  message or sent: only the signature leaves. That includes a key file that
  holds something else, whose contents are not repeated either. Whoever has
  the key is the node, on the mesh and on Nostr.
- **An advert that is not this exit's, or says more than the exit does.**
  Signed with a key that is not the node's own (it is compared with the
  mesh interface's address first); naming an access the exit does not give;
  or tags that are not what `payd/proto` specifies, which clients would
  pass over or, worse, read differently. A paid exit's terms in the advert
  are what its payment service says of itself, so that the two cannot
  differ: the script, which holds the key, must hold them to the advert's
  bounds and sign nothing that is out of them. And an advert sent anywhere the
  operator did not name: publishing is by `ADVERT_RELAYS` alone (`default`
  in it stands for the list in the script, which a release can change; an
  operator who wants no other relays names them instead), and the timer is
  not enabled by the installer.
- **Parsing the inner packet.** Out-of-bounds reads and length arithmetic in
  the three places that look inside a packet (`Clients::admits`,
  `Clients::route`, `Networks::holds`). A panic here is a remote denial of
  service for every client.

- **The command-line client doing more for an exit than paying it.** An
  exit, or whoever answers in its place, making `fips-exit-pay` show
  something to pay that is not what the exit's own terms name (an invoice
  for more, a price raised between the terms and the order, an order paid
  another way); a token sent to anyone before the terms said who answers
  and that tokens are taken; text of an exit's that reaches the terminal
  as anything but words (an escape sequence in a name, an error or a
  package's id); an answer that makes the command read without end, write
  outside its state directory, or ask for a path of the exit's choosing;
  a key or a token on a command line, where another user reads it; a
  state file that another user can read; a key of a package replaced at
  the exit, or dropped from the state file, without the user having asked
  for that; and a command that waits for an exit without end.

- **In the channel crate, once something links it:** a channel taken for
  funded whose proofs the mint's keys did not sign, or that are locked
  otherwise than the channel locks (a secret, a tag or an order that
  differs by a byte), or of another unit or keyset than its parameters
  say; a balance taken for signed that the payer did not sign, or signed
  for other proofs; two ends that compute a different name, output or
  key from the same parameters (the draft's vectors are the tests for
  that); a share paid out taken without the proof that the mint's key
  signed it; parameters, of a stranger's choosing, that make whoever
  checks them compute without bound (outputs by the million, a fee that
  is searched across) or panic; and the secret the two ends share written
  to a log.

- **Bytes for a channel that is not money.** An update taken that the
  channel's payer did not sign, or for a channel whose proofs are not
  locked as the exit believes (other keys, another expiry, another mint
  or unit, proofs the mint's keys did not sign, or proofs already spent);
  a channel taken at a mint that was not tested, or that is not named for
  channels; bytes granted twice for one balance, or a balance taken back;
  a channel opened twice under one name; a channel's row forgotten before
  its expiry, so that it could be opened again; one address reading or
  paying into another's channel.
- **A channel the exit does not collect.** One left open past its time
  (the exit closes at half its life, twelve hours at the most, and well
  before the expiry); a closing swap sent that was not written down
  first; an answer that was lost taken for a refusal, or for a success,
  where the mint was not asked what it signed; the exit's share counted
  as sold before it is in the wallet, or twice; the exit's key for
  channels, which follows from the wallet's seed, written anywhere.
- **The exit's test of a mint saying more than it found.** A mint written
  down as passed that took a closing swap with one signature, or gave a
  payer back what is locked before the expiry, or did not after it; a
  test that could not be made taken for one that passed; the wallet's
  ecash that a test locked not taken home, beyond what `Known gaps` says.
- **A payer's ecash lost by the payer's own program.** Anything sent to a
  mint or an exit before what brings it back was written down (the key
  before the swap that locks; a balance before its signature leaves); a
  channel's key thrown away while something of it may be locked, or may
  yet be (a refusal taken for "nothing was done" where the mint did not
  say so; a swap that was sent and not answered; a record written over by
  another channel's; a channel set aside and later dropped from the
  file); a token that came home dropped
  with the channel before it was written; a signature for a higher
  balance than the user asked for, or for a channel to another key than
  the exit's own terms name; a channel locked that the terms already say
  the exit will refuse (another revision, another mint, a life or an
  amount out of its bounds); a key, proofs or a token on the terminal,
  in `--json`, or in a file another user can read; and a mint reached
  without TLS anywhere but on this machine.

## Known gaps — real, not yet fixed

- **Channels rest on a draft, and on the mint.** The revision is pinned and
  said in the terms, and the exit tests a mint before it takes a channel
  there, for the version the mint calls itself: a mint that changes what
  it does without calling itself another version is not tested again. A
  mint that says no version is tested once.
- **A channel can be lost to its payer's expiry.** If the mint or this
  machine is away from the time the exit would close until the expiry, the
  payer takes everything back, and what the channel bought was carried.
  The exit closes at half the channel's life to make that hours of being
  away; it is said in the journal as `LOST`.
- **Whose a mint is cannot be checked.** `CHANNEL_MINTS` is the operator's
  word that those mints are not the operator's own. At one that is, a
  channel protects its payer from nothing.
- **A few sat of a mint's test can be stranded.** Everything a test locks
  is found again from the wallet's seed and a number written down first,
  and taken home when it can be. Between the mint signing a swap of the
  test's and the wallet having taken the result in, a stop of the service
  is put right at the next look; a wallet file that is then put back from
  an older copy is not.
- **A payer's state file is its money.** `fips-exit-pay` built with
  channels keeps a channel's key and proofs, and the tokens that came
  home, in the clear in the file of what it keeps for the exit. Whoever
  reads the file takes what came home, and with the key takes back what
  is locked once it has expired; if the file is lost while a channel is
  under way, what the channel locked is lost. There is no backup and no
  seed: a key is made for each channel.
- **A payer cannot check the mint, and locks before the exit agrees.**
  That the mint keeps a channel's locks is the exit's word (it says it
  tested the mint) and the mint's. And the exit sees a channel only once
  it is locked: one it then refuses, though its terms did not say so (it
  takes two for an address, and none while its daemon is down), stays
  locked until it expires. The command says so and takes it back then.
- **`channel keep` pays by the exit's count.** It pays when the exit says
  the package has little left. That each payment buys what the exit's
  price says is checked, and paying stops where it does not; that the
  bytes were used is the exit's word, as for any package. An exit that
  lies about it is paid twice what was to be paid ahead every few
  seconds, until the channel is used up: `--sat` at `open` is the limit.
- **A payer's mint sees the payer.** The mint is asked from the node's own
  address, at locking and at the end. Nothing goes through the exit or
  the mesh.
- **What a payer finds again depends on the mint answering NUT-09 with its
  proofs.** After a lost answer the payer asks the mint what it signed,
  and takes what was locked or came back only with the signatures'
  proofs (NUT-12). A mint that restores signatures without them leaves a
  channel whose locking answer was lost to be found by hand, with the key
  in the state file. The mint of the wallet library the exit uses does
  restore them.
- **An update's cost is the caller's to impose.** Checking one is a few
  milliseconds of computing for anyone who has opened a channel, ten times
  a second for each channel; opening one needs ecash locked at a mint, and
  an address has two.
- **The public address of a NAT router in front of the exit is not
  blocked.** It is on no interface of this host, so the daemon does not see
  it. From inside, that address is the router: its admin page and, through
  NAT loopback, every port it forwards. fips2go's exit container asks
  public services for it and keeps it blocked as it changes; here the
  operator has to put it in `BLOCK_CIDRS`. A public address that is on the
  uplink itself, as on a server, is refused.
- **Nor the router's address on its own uplink, in IPv6.** A home router
  has one beside the prefix it was delegated, out of the ISP's network,
  and answers on it as on the LAN. The exit does not see it: it is not on
  any link of the exit's, and not in the /56 around the LAN.
- **A site larger than a /56 is not refused whole.** The daemon refuses
  the /56 around each global IPv6 network of the host's (a /64 or wider,
  not an address alone), the usual home delegation: a site delegated a /48
  has its other /56s reachable, and needs the /48 in `BLOCK_CIDRS`. An
  exit that has only a /128 of the site, with no route to the /64 it is
  in (DHCPv6, and a router that does not announce the prefix on the link),
  knows no network of it, and so no site.
- **A network is on a link only if the kernel or a router said so.** The
  daemon takes a route without a gateway that the kernel made for an
  address (`proto kernel`) or that came from a router's advertisement
  (`proto ra`). One that an operator or a program added (`ip route add
  192.0.2.0/24 dev eth0`, `proto boot` or `static`) is not taken, since a
  VPN adds the whole internet so. A network on the uplink known only by
  such a route needs `BLOCK_CIDRS`. A rogue router advertisement can make
  the exit refuse what it announces; it can do worse to the exit's own
  traffic anyway.
- **A network of this host's is refused from the moment the daemon has read
  it.** The kernel says a change at once, and the daemon reads everything
  again then: until it has (a few milliseconds), a prefix that has just
  come is not refused yet.
- **The fips address is kept from the LAN by the exit's table while the
  exit is up.** The daemon's sockets are bound to the mesh interface
  whenever they exist. The drop of everything else that reaches the fips
  address by another interface is in the exit's own table, which `down`
  takes away: the payment service, which runs on its own, then hears its
  port there from the uplink's LAN too, unless another firewall of the
  host's stops it (fips's own looks at its interface alone).
- **No limit on clients, bandwidth or destinations** beyond the list itself.
  An account limits its members' bytes, not their rate.
- **Two members that derive one inner IPv4 address.** 22 bits of the fips
  address, so a clash can be found in seconds, on purpose. The first holder
  keeps the address and the other is carried for IPv6 only; an address that
  was given up is kept from others for five minutes, and whoever waited for
  it has it within a minute after that. Whoever makes accounts
  can ask first (`check`), and has to drop accounts that are finished, or
  the smallest one holds an address for ever. The remedy is a wider inner
  address, which is a change to the contract with fips2go.
- **An advert is not taken back.** An exit that stops is listed until its
  last advert expires, three hours at most.
- **The payment service's store is SQLite from `rusqlite` 0.31**, which has
  an open advisory, RUSTSEC-2026-0459: memory disclosure on a crafted WAL
  file. Only the service's user and root can write its state directory,
  and either already holds everything in it. 0.31 because the Cashu wallet
  library pins it, and there can be one SQLite in a build.
- **What the wallet holds is there to be taken by whoever takes the
  service.** A wallet on a server is protected by holding little: there is
  a limit (`WALLET_CAP`, half a million sat unless the config says
  otherwise) and a way to send it on by itself (`SWEEP_TO`), and whoever
  takes the service over, or reads its state directory, has what is held
  at that moment, with the seed. The limit is not exact: invoices given
  before it was reached are honoured after, and so is whatever arrives at
  an address on the chain that was given before.
- **Sending on to a Lightning address trusts that address's host**, as
  paying one always does: it gives the invoice. The wallet library checks
  the invoice against the amount asked, and nothing else of it: not who is
  paid by it, and (in the version used here) not that it carries the
  address's own description, which it only remarks on. That step is the one part of paying out that
  the tests here do not reach: the library takes only a public host over
  HTTPS, so the tests send the wallet on to invoices of their own making.
- **Sending on to a BOLT12 offer trusts the offer**: whoever made it is
  paid, and nothing here can say who that is. It is the operator's, in
  root's config. A BIP-353 name stands for an offer by a TXT record of its
  domain's, which the wallet library takes only with a DNSSEC proof that
  it checks itself (the resolvers' answer is not trusted, their proof is):
  so the name's domain, and the DNS zones above it, say whom it pays. The
  offer is paid exactly what was asked: the library checks the mint's
  quote for that amount, and the offer the name stood for is written down
  with each payment (`₿name@domain:lno1…`).
  **Known gap:** the proof is fetched over plain DNS, and a signed record
  is good for as long as its signature is (days or weeks, as the zone
  sets it). Someone on the way to those resolvers can answer with a
  record the domain has since replaced, until that signature expires: an
  operator who replaces a name's offer because the old one is lost should
  change `SWEEP_TO` to the new offer itself for that time. The tests send the wallet on to an offer of their
  own; a BIP-353 name is not looked up in them (they reach no resolver).
- **A token that was handed out and lost** can be taken back only while
  nobody has redeemed it, and its text is in the service's store until
  then (and in the wallet's file while the wallet remembers it): whoever
  reads those has it, as they have the seed. The store, and not the
  wallet's file, is what says which tokens are out: the wallet library
  forgets one when it puts itself right or counts again, and would then
  take its proofs for the wallet's own.
- **Two wallets on one seed.** A copy of the seed in a second service, or
  in another wallet while this one runs, makes each ask the mint for what
  it signed for the other. That is found out (the mint refuses, selling
  stops, the wallet counts again) and it is not safe all the same: between
  one count and the next, with an answer of the mint's lost and a sender
  who spends the token elsewhere in that moment, what the mint signed for
  the other wallet would pass for a payment. `docs/selling-access.md` says one wallet
  for a seed.
- **Anyone can keep others from paying.** The mint is asked for every token
  that passes the checks made here, and a token that will be refused there
  costs its sender nothing to make; nor does asking for an invoice. So
  there is a budget for the whole service, 10 of either and one more every
  six seconds, and someone who uses it up keeps everyone from buying for as
  long as they go on. Invoices that nobody pays also take the mint's
  attention from those that are paid: each is asked about until it has
  ended, one every three seconds in all, so with many waiting a payment is
  seen later (half the looks go to orders whose buyers ask, half to
  whichever waited longest). Members are carried all the same.
  Addresses on the chain last two days where an invoice lasts minutes, so
  the ones nobody pays are counted apart and are few (64): they keep no
  invoice from being given, and at their slowest pace take about a fifth
  of the looks. But 64 of them, asked for from as many addresses on the
  mesh, keep everyone else from paying on the chain here for two days
  after whoever did it has stopped; tokens and invoices go on.
- **A mint taken out of `MINTS` strands its open invoices.** The service
  keeps a wallet only for the mints it names, so an invoice of a mint that
  was removed cannot be asked about: it is not shown to be paid any more,
  the log says so, and the order is kept with what claims it. One paid in
  between is granted only when the mint is named again. The same holds for
  an address on the chain, for longer: its order is open for up to two
  days, paid or not. A token need not carry the proof (NUT-12) that
  would let the service refuse a made-up one without asking: wallets in
  use leave it out.
- **A mint is trusted for what it holds, and for the truth.** It can keep
  what the wallet has there, and it decides what was paid: a mint that says
  it signed when it did not is believed, and so is one that says an invoice
  is paid. The invoice is the mint's too: its amount is checked here, and
  who it pays is not, so a mint could have a buyer pay someone else. An
  address on the chain is the mint's in the same way: that it is an
  address is checked here, and whose it is, on which network, and what
  the mint counts of what arrives there are the mint's word. That is what
  choosing a mint means.
- **What is paid after an invoice has ended is lost.** To the payer, at the
  mint; the exit does not know of it, having given the order up on the
  mint's word ten minutes after the end. A Lightning wallet does not pay an
  invoice that has ended, so this takes a payment that was under way for
  longer than that.
- **On the chain that is easier to do, and nothing stops it.** A Bitcoin
  wallet sends to an address whenever it is told to, and when a payment is
  confirmed is for the miners: one sent in time with too small a fee, or
  sent to an address read off an old page, is confirmed after the order's
  end and is at the mint, under a quote this exit has stopped asking
  about (it is asked a last time between ten and twenty-five minutes
  after the end, and what is there then still counts). The page says the
  end beside the address and shows the address only until then; more
  cannot be done from here. The quote and its key stay with the order in
  the service's store, for ninety days after its end where nothing
  arrived and for good where something did, so an operator who wants to
  make such a buyer whole still can, by hand.
- **On the chain the price is a rate, and the operator's limits are
  looser.** What arrives is not held to the price, so a buyer who sends a
  hundred times the price is granted a hundred times the package and the
  wallet holds that much: `WALLET_CAP` keeps new addresses from being
  given and bounds nothing that arrives at one. What the mint says it
  takes at once, at least and at most, is shown on the page and is the
  mint's to enforce: what it does with a payment outside that is not known
  here.
- **Paying on the chain ties a node to a transaction.** The exit knows
  which address on the mesh asked for which Bitcoin address, the mint knows
  the Bitcoin address and that the exit asked, and the chain shows the
  payment to everyone: a buyer who pays this way has told the operator
  which coins were theirs. A token says nothing of the kind.
- **The wallet library is most of the program.** Some 270 crates, pinned by
  the lockfile and by `cdk`'s exact version, none of them read here beyond
  what the service calls. Nothing in CI looks for advisories against them.
  One is known: `jsonwebtoken` 9.3.1 (CVE-2026-25537, a token's claims
  passing a check they should fail), which the wallet library uses to check
  a login token for a mint that asks its users to log in (NUT-21). This
  service gives its wallet no such token, so that check is never made here;
  the crate cannot be raised past what `cdk` 0.18.3 asks for, and goes with
  the next `cdk` that takes a fixed one.
- **A mint named by an IPv6 address in brackets is not reached**: the
  library's HTTP client does not take one. A name, or an IPv4 address.
- **An account's end is by this machine's clock.** A machine that starts
  with its clock in the past (no battery, no time yet from the network)
  carries the members of an account whose time is over, until the clock is
  right. An account that has ended is not removed: it keeps its members'
  places until whoever made it drops it.
- **Paid mode's check of the host looks at the main routing table only.**
  `up` refuses a host with an address, a route or a resolver in
  `100.64.0.0/10`. A route there that sits in another table, behind a policy
  rule, is not seen (an address on an interface is, which is how Tailscale is
  caught).
- **This host can send to a member's inner address, and it is counted.** The
  route to the tunnel is the host's too, as it is for a listed client. A
  process on the exit that sends there is carried to the member on the
  member's bytes.
- **The config's interface names are not checked.** `WAN`, `MESH_IF` and
  `TUN` from `/etc/fips-exit/config` are placed in the nftables script as
  written. The file is root's, so this is a typo running as root rather than
  an attack, but criterion 9 of `PR-REVIEW.md` is not yet true of them.

- **`fips-exit-pay` trusts the node it runs on for who the exit is.** The
  check is that `<npub>.fips` resolves to the address derived from the
  npub; that a connection to that address reaches the holder of the key is
  fips's doing, on this node. Where the address is named by hand
  (`--connect`), nothing checks it. And whom an invoice or an address
  pays cannot be checked by a buyer at all: an exit can show one that
  pays somebody else, and then grants nothing. What a buyer risks at an
  exit is what they pay it, as with the page.
- **The key of a package is in a file of its buyer's** (`fips-exit-pay`'s
  state), in the clear, as long as the file is there: whoever reads it
  manages the package, though they cannot take what was paid. It is also
  printed to the terminal when it is first had.
- **The amount of an invoice is read from its first part only.** That part
  is under the invoice's signature, which the command does not verify: it
  has no signature code. A wallet that pays the invoice does verify it,
  and shows the amount again.
- **The whole machine's mode leaves at boot.** Its rules, routes and
  firewall are the kernel's, made by `up` when the service starts after
  fips: until then, after a boot, the machine uses its own connection.
- **Names can reach a resolver of resolved's global scope.** A server
  named in `resolved.conf` (`DNS=`, or one a program such as
  fips-pub-domains puts there) is asked beside the relay. Its queries
  are routed like any other traffic: through the exit, or, to a private
  network or from a marked socket, dropped by the firewall; with `KILL_SWITCH=off`
  and the tunnel down, around it. A resolver on this machine that asks
  over the mesh (fips-pub-domains, for the names published there) sends
  those questions by fips's interface, which the firewall lets out as it
  lets fips's own traffic: to the mesh, not to the exit.
- **The mark is one bit of the packet mark** (`0x10000000`), set by fips's
  sockets and tested by the rules and the firewall. Other software that
  sets that bit on its own sockets sends them around the exit.
- **A network's devices depend on the router's own firewall** to forward
  to the TUN at all: the client adds its own table, which cannot accept
  what another table drops. On OpenWrt the package's fw4 zone does it.
- **A network's devices lose the router's local names**: their DNS goes to
  the exit's resolver, which does not know `printer.lan`.
- **fips's mark is checked every five seconds, and acted on after two
  checks.** Between a fips started outside its unit and the daemon
  noticing, up to ten seconds, fips's own packets go into the tunnel,
  where the daemon drops what comes from fips's ports; they do not leave
  around it. A fips not counted as one (item 25: by its privilege and its
  file's name) is not noticed at all: one that root runs from a file
  whose name does not start with `fips` (a link called `fips` to it), or
  one that gives up root's privilege and the network's capabilities after
  opening its sockets. Its packets go the same way for as long as it runs.
- **What someone else takes away is put back within five seconds.** Until
  then, after an nftables reload, the guarantee is gone; the rules and
  the route into the dummy link, if left, still hold. With the daemon
  stopped nothing puts the firewall back: the route holds alone, and
  `status` says when it is gone.

## Deliberate design choices — not findings

- No encryption or authentication of its own: fips encrypts end to end and
  authenticates the outer source, and the daemon keys on that.
- The daemon skips a bad line in the client list instead of refusing to
  start: a typo in one line must not cut off every other client.
- `up` turns on IPv4 and IPv6 forwarding and leaves them on after `down`;
  it sets `accept_ra=2` on an uplink that had 1. Both are stated in
  `docs/running-an-exit.md`.
- The script's own nftables chains have policy accept. They only see traffic
  to and from the TUN, and each ends in an explicit verdict.
- With `ACCESS=paid` the firewall is not a second lock in front of the
  daemon: it cannot know the members, so it admits the tunnel from the whole
  mesh and `Clients::admits` decides alone. The clients' whole ranges are
  routed to the TUN for the same reason, and the daemon drops what it finds
  no client for. `docs/accounts.md` says what the mode opens.
- In paid mode the IPv6 route to the tunnel is for all of `fd00::/8`, and is
  looked at only for packets of connections that came out of the tunnel:
  those are marked there, with one bit of the connection mark. Looked at
  for everything forwarded, as the per-client routes of the default mode
  are, it would take every forwarded packet to a unique-local address; for
  everything from the uplink, a fips gateway's LAN traffic too. Something
  else on the host that sets or clears that bit breaks IPv6 for the members,
  or sends its own traffic to the tunnel, where it is dropped as nobody's.
- TCP port 25 is closed to members and open to listed clients, who are the
  operator's own.
- A token is taken to the mint whether or not it carries the mint's proof of
  its signature (NUT-12): what carries one is checked by the library, and
  what does not is the mint's to refuse.
- "Spent", said by the mint, is not taken as the end of an order by itself:
  the wallet's own request may be what spent the token. The mint is asked
  what it signed for this wallet, and that is the end of it either way.
- What a token is worth over the price, up to a tenth, is kept; more than
  that and it is not taken at all, so that a slip of a finger costs nobody
  a large token.
- A purchase is answered while its connection lives (a minute), with "not
  yet" if need be, and goes on by itself: a token half taken is not left
  because a connection closed.
- One thing at a time at a mint: a token taken, or what was interrupted put
  right, never both. Sales at one mint wait for each other.
- The service says "reached" of a mint only when the mint itself answered,
  not from what the wallet remembers of it; a mint that is away sells
  nothing, and its tokens are not touched.
- The exit's operator sees its clients' traffic, as any VPN endpoint does.
- The resolver forwards and nothing more: no cache, no DNSSEC validation,
  no filtering of private addresses in answers (a client could not reach
  one through the exit anyway), UDP only. It is as trustworthy as the
  host's resolver, which the operator chose.
- A resolver that cannot start (port 53 taken, no upstream) is logged and
  the daemon keeps running: the tunnel is still of use to a client that
  brings its own names.
- The advert's signature is BIP-340 as the BIP writes it, in Python, and not
  constant-time. It signs one public event an hour on the machine the key
  lives on; there is nobody to time it.
- The advert says `allow-list`, also with `ACCESS=paid`, until the payment
  service sells: who is served is who the operator put there. The country
  in it is the operator's claim and is checked only for being a country.
- The advert tells the world that this npub is an exit, and tells each
  internet relay this host's address. That is its purpose, and it is the
  operator's choice: nothing is published unless `ADVERT_RELAYS` names where.
- Accounts are kept in memory and are gone after a restart, when nobody but
  the listed clients is carried until they are made again. What was used
  between the last `usage` and the restart is forgotten: the program that
  makes the accounts keeps the books, and this errs in the client's favour.
- Whoever can write to the control socket decides who uses the exit and for
  how many bytes. That is what the socket is for. It cannot touch the list.
- A client put on the list takes its place, and its inner IPv4 address, from
  a member that had either, at once and without the five minutes. The list
  is the operator's word, and what was still on its way to the member then
  reaches a client of the operator's own.
- The control socket is listened on for as long as the daemon runs. A peer
  that cannot be taken is logged once and the next one is waited for; the
  daemon does not stop, since a restart would empty the accounts.
- The control socket speaks lines of words, not JSON: a JSON parser written
  by hand has no place in a root daemon with one dependency.
- A member is counted before the firewall decides, so a packet to a
  destination the exit refuses is counted and then dropped. `docs/accounts.md`
  says so. One to a network of this host's the daemon drops itself, before
  it is passed on, and it is not counted.
- A client reaches nothing on a network this host is directly on, public or
  not, nor in the /56 around a global IPv6 one: a server's neighbours in a
  data centre are neighbours, so a website on one of them is out of reach
  through this exit. The daemon reads the
  networks of every interface but its TUN, not of the uplink alone: what
  would leave by another one the script's table drops anyway, and so the
  daemon need not know which interface is the uplink.
- An account's end is set, where its three numbers are only raised: it is a
  time somebody sold, and may be moved either way by whoever may write to the
  socket. The same command sent twice still changes nothing. A clock that
  cannot be read ends every account that has an end.
- The bytes the exit carries, for all clients together, are what the TUN
  device has counted since it was made: `status` reads them there. They are
  not in the daemon's line in the journal, which has packets: with one
  client on the list, bytes by the minute would be that client's. Per client
  bytes are counted only when the operator turns it on, and then
  `CLIENT_COUNTS=on` opens the control socket too, on an exit that sells
  nothing. That socket takes no accounts: where nothing is sold nobody is
  carried for one, and none of their lookups answered.
- The daemon reads its client list again as soon as it is told to (SIGHUP),
  in a thread that waits for that, and no longer when the next packet
  comes: a removed client is cut off then, and its count is gone before it
  can be put back.
- DNS for a member is not counted. It is answered only while the account has
  bytes, and each client has a limit on queries in flight: 64, which is what
  the whole exit had before, of 256.
- A control socket that cannot be made is logged and the daemon keeps
  running, like the resolver.
