#!/bin/sh
# End-to-end test of fips-exit against the real kernel, without fips and
# without root: network namespaces stand in for a client, the exit and the
# internet, and a 1280-byte veth stands in for the mesh (fips0).
#
#   client c1 ─┐
#              ├─ bridge "fips0" (exit, fd00::/8, MTU 1280) ── exit ── "wan" ── inet
#   client c2 ─┘
#
# "inet" is the exit's gateway, the internet beyond it, and the LAN on the
# uplink's own link.
#
# The clients use the kernel's own ip6tnl, i.e. the same wire format the
# phone speaks. Needs the daemon built (cargo build --release).
# First the exit as it is by default, for the clients on its list; then the
# same exit with ACCESS=paid, where it also carries the members of accounts.
# Run as: unshare -Urnm test/netns.sh
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
export FIPS_EXIT_DIR=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$FIPS_EXIT_DIR"' EXIT
mount -t tmpfs tmpfs /run

# The exit is a node with a key: its npub is its name on the mesh, and its
# address is the one fips derives from it (fd and SHA-256 of the key).
NPUB=$(python3 -c '
import hashlib
key = hashlib.sha256(b"fips-exit test exit").digest()
A = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def polymod(values):
    c = 1
    for v in values:
        top = c >> 25; c = (c & 0x1ffffff) << 5 ^ v
        for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            c ^= g if top >> i & 1 else 0
    return c
acc = bits = 0; data = []
for b in key:
    acc, bits = acc << 8 | b, bits + 8
    while bits >= 5: bits -= 5; data.append(acc >> bits & 31)
if bits: data.append(acc << (5 - bits) & 31)
hrp = [ord(c) >> 5 for c in "npub"] + [0] + [ord(c) & 31 for c in "npub"]
check = polymod(hrp + data + [0] * 6) ^ 1
print("npub1" + "".join(A[v] for v in data + [check >> 5 * (5 - i) & 31 for i in range(6)]))')
E=$(python3 -c '
import hashlib, ipaddress
print(ipaddress.IPv6Address(b"\xfd" + hashlib.sha256(hashlib.sha256(b"fips-exit test exit").digest()).digest()[:15]))')
C1=fd11:2233:4455:6677::1 C2=fd99:8877:6655:4433::2 C3=fd55:aaaa:bbbb:cccc::3
C1V4=100.81.34.51 C2V4=100.89.136.119 C3V4=100.85.170.170
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok: $*"; }

ip link set lo up
ip link add fips0 type bridge
# Its own address, set before any client is attached. Left alone, a bridge
# takes the lowest address among its ports, so it changes as clients are
# added, after an earlier client has learned it: that client then sends to
# an address the exit no longer answers to, for the eight seconds its
# neighbour entry takes to notice.
ip link set fips0 address 02:00:00:00:0e:01
ip link set fips0 mtu 1280 up
ip -6 addr add $E/128 dev fips0 nodad
ip -6 route add fd00::/8 dev fips0
ip link add wan type veth peer name eth0
ip link set wan up
# The exit's own addresses on its uplink, and the internet beyond a gateway,
# as a real exit has it: what is on a network of the uplink's own is not
# reached through the exit, however public its addresses.
ip addr add 8.8.8.1/32 dev wan
ip -6 addr add 2001:4860:1::1/128 dev wan nodad
ip route add default via 8.8.8.2 dev wan onlink
ip -6 route add default via 2001:4860:1::2 dev wan onlink
# The uplink is also the operator's LAN, as on most home networks: private
# addresses, and in IPv6 a global prefix of the ISP's, which no list holds.
# A public network beside it, as a server has its provider's other
# customers there. And a prefix that is on the link by its route alone, as
# where DHCPv6 gives the exit a /128 and the router announces the /64.
ip addr add 192.168.77.1/24 dev wan
ip -6 addr add fc00:77::1/64 dev wan nodad
ip -6 addr add 2a02:8100:1::1/64 dev wan nodad
ip addr add 5.6.7.1/24 dev wan
ip -6 addr add 2a02:8100:3::1/128 dev wan nodad
ip -6 route add 2a02:8100:3::/64 dev wan proto ra

ip netns add inet
ip link set eth0 netns inet
ip -n inet link set lo up
ip -n inet link set eth0 up
ip -n inet addr add 8.8.8.2/24 dev eth0
ip -n inet -6 addr add 2001:4860:1::2/64 dev eth0 nodad
ip -n inet addr add 192.168.77.2/24 dev eth0
ip -n inet -6 addr add fc00:77::2/64 dev eth0 nodad
ip -n inet -6 addr add 2a02:8100:1::50/64 dev eth0 nodad
ip -n inet addr add 5.6.7.50/24 dev eth0
ip -n inet -6 addr add 2a02:8100:3::50/64 dev eth0 nodad
# A public network the operator chose to block (BLOCK_CIDRS), and one that
# becomes the uplink's while the exit runs: both beyond the gateway.
ip -n inet addr add 9.9.9.2/24 dev eth0
ip -n inet -6 addr add 2a02:8100:2::50/64 dev eth0 nodad
# No route back to anything but the exit's own uplink addresses: a reply
# only arrives if the exit masqueraded.

# Turn off transmit checksum offload on a device. Between namespaces a veth
# leaves checksums unfilled, which nothing notices while the kernel carries
# the packet end to end; here the daemon receives the tunnelled packet as
# bytes, as it does from a real mesh, and those bytes must be complete.
no_offload() { # netns device...
  ns=$1; shift
  ip netns exec "$ns" python3 -c '
import array, fcntl, socket, struct, sys
s = socket.socket()
for dev in sys.argv[1:]:
    for command in (0x17, 0x19, 0x1f):  # ETHTOOL_STXCSUM, _SSG, _STSO
        value = array.array("B", struct.pack("II", command, 0))
        try: fcntl.ioctl(s, 0x8946, struct.pack("16sP", dev.encode(), value.buffer_info()[0]))
        except OSError: pass' "$@"
}

client() { # name address ipv4
  ip netns add "$1"
  ip link add "v$1" type veth peer name fips0 netns "$1"
  ip link set "v$1" mtu 1280 master fips0 up
  ip -n "$1" link set lo up
  ip -n "$1" link set fips0 mtu 1280 up
  ip -n "$1" -6 addr add "$2/128" dev fips0 nodad
  ip -n "$1" -6 route add fd00::/8 dev fips0
  ip -n "$1" link add tun0 type ip6tnl mode any local "$2" remote $E encaplimit none
  ip -n "$1" link set tun0 mtu 1280 up
  ip -n "$1" addr add "$3/32" dev tun0
  ip -n "$1" route add default dev tun0
  ip -n "$1" -6 route add default dev tun0 src "$2"
  no_offload "$1" fips0 tun0
}
client c1 $C1 $C1V4
client c2 $C2 $C2V4
client c3 $C3 $C3V4
printf "WAN=wan\nFIPS_FIREWALL=\nBLOCK_CIDRS=9.9.9.0/24\n" > "$FIPS_EXIT_DIR/config"
daemon="$here/target/release/fips-exitd"
payd="$here/payd/target/release/fips-exit-payd"
[ -x "$payd" ] || fail "build the payment service first: cargo build --release --manifest-path payd/Cargo.toml"
[ -x "$daemon" ] || fail "build the daemon first: cargo build --release"
client="$here/target/release/fips-exit-client"
[ -x "$client" ] || fail "build the client first: cargo build --release -p fips-exit-client"

# --- without the daemon, the script says so and applies nothing ----------------
"$here/fips-exit" up 2>&1 | grep -q "fips-exitd is not running" || fail "up without the daemon"
ok "up without the daemon is refused"
sock="$FIPS_EXIT_DIR/control.sock"
# CLIENT_COUNTS=on: the clients on the list are counted, which an exit does
# only when its operator asks for it. The second half runs without.
CLIENT_COUNTS=on DNS_UPSTREAMS=8.8.8.2 "$daemon" --clients "$FIPS_EXIT_DIR/clients" --mesh-if fips0 --tun fipsexit0 --control "$sock" 2>"$FIPS_EXIT_DIR/daemon.log" &
daemon_pid=$!
for i in 1 2 3 4 5 6 7 8 9 10; do ip link show fipsexit0 >/dev/null 2>&1 && [ -S "$sock" ] && break; sleep 0.2; done
ip link show fipsexit0 >/dev/null 2>&1 || fail "the daemon did not create its TUN: $(cat "$FIPS_EXIT_DIR/daemon.log")"

# --- the control socket: root's alone, and no peer on it stops anything ---------
# Accounts are made over it (in the second half, ACCESS=paid). It is there
# through this half too, with a peer that says nothing and after one that
# sent no command.
ctl() { # bytes to send, as Python would write them -> the daemon's answer
  python3 -c '
import ast, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(8); s.connect(sys.argv[1])
s.sendall(ast.literal_eval("b\"" + sys.argv[2] + "\\n\"")); s.shutdown(socket.SHUT_WR)
answer = b""
while True:
    data = s.recv(65536)
    if not data: break
    answer += data
sys.stdout.write(answer.decode())' "$sock" "$1"
}
[ -S "$sock" ] || fail "no control socket: $(cat "$FIPS_EXIT_DIR/daemon.log")"
[ "$(stat -c %a "$sock")" = 600 ] || fail "the control socket has mode $(stat -c %a "$sock")"
case "$(ctl stat)" in "ok epoch="*" accounts=0 resolver="?" counts=1") ;; *) fail "stat: $(ctl stat)" ;; esac
python3 -c '
import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(600)' "$sock" &
# Bytes that are no text, then a line with no end within the limit: an error
# each, and what follows the second is not read as a command.
[ "$(ctl '\xff\xfe\x00 put\n'"$(printf 'x%.0s' $(seq 5000))"'\nput pkg 999999 0 0 '$C1)" = "$(printf 'err syntax\nerr line')" ] \
  || fail "what is not a command was not refused"
[ "$(ctl usage)" = "ok 0" ] || fail "an account came out of what was not a command: $(ctl usage)"
ok "the control socket is root's, and answers what is not a command with an error"

# A server that answers a request "<n>" with n bytes, DF set on IPv4: what a
# QUIC server does to a client that sent a small packet.
cat > "$FIPS_EXIT_DIR/server.py" <<'PY'
import socket, sys, select
s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s4.bind(("0.0.0.0", 4444))
s4.setsockopt(socket.IPPROTO_IP, 10, 2)  # IP_MTU_DISCOVER = IP_PMTUDISC_DO
s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1); s6.bind(("::", 4444))
log = open(sys.argv[1], "w")
while True:
    for s in select.select([s4, s6], [], [])[0]:
        data, peer = s.recvfrom(4096)
        log.write(peer[0] + "\n"); log.flush()
        try: s.sendto(b"x" * int(data), peer)
        except OSError as e: log.write("send failed: %s\n" % e); log.flush()
PY
ip netns exec inet python3 "$FIPS_EXIT_DIR/server.py" "$FIPS_EXIT_DIR/peers" &
ask() { # netns family address size -> prints bytes received
  ip netns exec "$1" python3 -c '
import socket, sys
fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(2)
for _ in range(3):
    s.sendto(sys.argv[3].encode(), (sys.argv[2], 4444))
    try: print(len(s.recv(4096))); break
    except socket.timeout: pass
else: print("timeout")' "$2" "$3" "$4"
}

# The upstream resolver the daemon forwards its clients' DNS to: answers any
# question with one A record, and a name starting "big" with far more than
# fits one mesh packet.
cat > "$FIPS_EXIT_DIR/dns.py" <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("8.8.8.2", 53))
while True:
    q, peer = s.recvfrom(4096)
    head = q[:2] + b"\x81\x80" + b"\x00\x01\x00\x01\x00\x00\x00\x00"
    end = 12
    while q[end]: end += 1 + q[end]
    question = q[12:end + 5]
    answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04"
    if question[1:4] == b"big": answer += b"\x00" * 1500
    s.sendto(head + question + answer, peer)
PY
ip netns exec inet python3 "$FIPS_EXIT_DIR/dns.py" &
dns_pid=$!
resolve() { # netns name -> "answers=<n> rcode=<n> tc=<0|1>" or "timeout"
  ip netns exec "$1" python3 -c '
import socket, sys
me, exit_, name = sys.argv[1:4]
q = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
for label in name.split("."): q += bytes([len(label)]) + label.encode()
q += b"\x00\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind((me, 0)); s.settimeout(5)
s.sendto(q, (exit_, 53))
try: r = s.recv(4096)
except socket.timeout: print("timeout"); sys.exit()
assert r[:2] == q[:2] and r[2] & 0x80
print("answers=%d rcode=%d tc=%d size=%d" % (int.from_bytes(r[6:8], "big"), r[3] & 15, (r[2] >> 1) & 1, len(r)))' "$2" $E "$3"
}

# --- what a version before the daemon left behind is cleared away ---------------
# One ip6tnl device per client, named fx…. The script lists them by type,
# and on a host where the ip6_tunnel module is not loaded (any host that
# never ran that version) the kernel cannot filter by a type it does not
# know: ip filters instead and prints an empty object for each link it
# drops. Here the module is loaded, the clients use it, so a stand-in ip
# adds the empty objects.
legacy() { ip link add "$1" type ip6tnl mode any local $E remote "$2" encaplimit none; }
mkdir "$FIPS_EXIT_DIR/bin"
cat > "$FIPS_EXIT_DIR/bin/ip" <<IP
#!/bin/sh
if [ "\$*" = "-j link show type ip6tnl" ]; then
  $(command -v ip) "\$@" | sed 's/^\[/[{},/; s/\]\$/,{}]/'
else
  exec $(command -v ip) "\$@"
fi
IP
chmod +x "$FIPS_EXIT_DIR/bin/ip"
legacy fx11223344 $C1

# --- before any client is added: nothing passes -------------------------------
PATH="$FIPS_EXIT_DIR/bin:$PATH" "$here/fips-exit" up >/dev/null || fail "up with empty objects in ip's list of links"
ip link show fx11223344 >/dev/null 2>&1 && fail "up left an old fx tunnel device"
ok "up removes a tunnel device of the version before the daemon"
[ "$(ask c1 4 8.8.8.2 100)" = timeout ] || fail "traffic passed without a client entry"
[ "$(resolve c1 $C1 example.com)" = timeout ] || fail "DNS answered without a client entry"
ok "no client entry, no traffic and no DNS"

"$here/fips-exit" add $C1 phone-one >/dev/null
"$here/fips-exit" list | grep -q "$C1  $C1V4  phone-one" || fail "list: $("$here/fips-exit" list)"
ok "client added: $("$here/fips-exit" list)"

# --- both families, masqueraded -----------------------------------------------
[ "$(ask c1 4 8.8.8.2 100)" = 100 ] || fail "IPv4 through the exit"
[ "$(ask c1 6 2001:4860:1::2 100)" = 100 ] || fail "IPv6 through the exit"
grep -qx 8.8.8.1 "$FIPS_EXIT_DIR/peers" || fail "IPv4 not masqueraded: $(cat "$FIPS_EXIT_DIR/peers")"
grep -qx 2001:4860:1::1 "$FIPS_EXIT_DIR/peers" || fail "IPv6 not masqueraded: $(cat "$FIPS_EXIT_DIR/peers")"
ok "IPv4 and IPv6 reach the internet from the exit's addresses"

# --- the count of a client on the list, since the operator asked for it ---------
# One exchange, sent once (ask sends again when an answer is slow, and what
# is sent twice is counted twice): 31 bytes from the client (20 + 8 + "100")
# and 128 to it, on top of whatever it had.
count() { ctl clients | awk -v c="$1" '$2 == c { print $3, $4 }'; }
before=$(count $C1)
ip netns exec c1 python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(8)
s.sendto(b"100", ("8.8.8.2", 4444)); print(len(s.recv(4096)))' | grep -qx 100 || fail "the one exchange to be counted"
after=$(count $C1)
[ "$(( ${after% *} - ${before% *} )) $(( ${after#* } - ${before#* } ))" = "31 128" ] \
  || fail "the count of a listed client went from '$before' to '$after'"
# `status` shows it, and says so when the config and the daemon differ.
status() { FIPS_EXIT_CONTROL="$sock" "$here/fips-exit" status; }
conf1() { printf "WAN=wan\nFIPS_FIREWALL=\nBLOCK_CIDRS=9.9.9.0/24\n$1" > "$FIPS_EXIT_DIR/config"; }
conf1 "CLIENT_COUNTS='on'\n"
status | grep -Eq "^  $C1 phone-one +${after% *} bytes from it, +${after#* } to it$" || fail "status: $(status)"
status | grep -q "STILL COUNTING" && fail "status complained though the config asks for the count"
conf1 ""
status | grep -q "THE DAEMON IS STILL COUNTING" || fail "status did not say that the daemon counts unasked: $(status)"
conf1 "CLIENT_COUNTS=yes\n"
"$here/fips-exit" up >/dev/null 2>&1 && fail "up accepted a CLIENT_COUNTS that is neither word"
conf1 ""
"$here/fips-exit" up >/dev/null
ok "a client on the list is counted to the byte when the operator asks, and status says what the daemon does"

# --- full-size packets towards the client --------------------------------------
# 1280 bytes is the tunnel's MTU: IPv4 payload 1252 (DF set, as QUIC does),
# IPv6 payload 1232. Neither fits one mesh packet beside the outer header, so
# the exit sends two fragments of the outer packet and the client reassembles.
[ "$(ask c1 4 8.8.8.2 1252)" = 1252 ] || fail "1280-byte IPv4 packet (DF) towards the client"
[ "$(ask c1 6 2001:4860:1::2 1232)" = 1232 ] || fail "1280-byte IPv6 packet towards the client"
ok "1280-byte packets arrive in both families (outer fragments)"

# --- a 1280-byte IPv6 packet from the client ----------------------------------
# The phone sends it as two fragments of the OUTER packet; the exit's kernel
# must reassemble them before the tunnel sees the packet.
ip netns exec c1 python3 -c '
import socket, struct, sys, ipaddress
src, exit_, dst = (ipaddress.IPv6Address(a).packed for a in sys.argv[1:4])
payload = b"100".ljust(1232)
udp = struct.pack("!HHHH", 5555, 4444, 8 + len(payload), 0) + payload
pseudo = src + dst + struct.pack("!IHBB", len(udp), 0, 0, 17)
total = sum(struct.unpack("!%dH" % ((len(pseudo) + len(udp)) // 2), pseudo + udp))
while total >> 16: total = (total & 0xffff) + (total >> 16)
udp = udp[:6] + struct.pack("!H", ~total & 0xffff) + udp[8:]
inner = struct.pack("!IHBB", 0x60000000, len(udp), 17, 64) + src + dst + udp
assert len(inner) == 1280
reply = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); reply.bind((sys.argv[1], 5555)); reply.settimeout(3)
raw = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
for offset in (0, 1232):
    data = inner[offset:offset + 1232]
    frag = struct.pack("!BBHI", 41, 0, offset | (offset + len(data) < len(inner)), 0xf1b5) + data
    raw.sendto(struct.pack("!IHBB", 0x60000000, len(frag), 44, 64) + src + exit_ + frag, (sys.argv[2], 0))
print(len(reply.recv(4096)))' $C1 $E 2001:4860:1::2 | grep -qx 100 || fail "fragmented 1280-byte IPv6 packet from the client"
ok "a 1280-byte IPv6 packet sent as two outer fragments is reassembled by the exit"

# --- TCP MSS ------------------------------------------------------------------
for port in 4445 25; do   # 25 for the second half: mail is not for members
  ip netns exec inet python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.bind(("::", int(sys.argv[1]))); s.listen(4)
while True:
    c, _ = s.accept(); c.sendall(b"y" * 200000); c.close()' $port &
done
sleep 0.5
fetch() { # netns address [port] -> bytes received, or nothing
  ip netns exec "$1" python3 -c '
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5); n = 0
while True:
    d = s.recv(65536)
    if not d: break
    n += len(d)
print(n)' "$2" "${3:-4445}" 2>/dev/null || true; }
[ "$(fetch c1 8.8.8.2)" = 200000 ] || fail "TCP over IPv4"
[ "$(fetch c1 2001:4860:1::2)" = 200000 ] || fail "TCP over IPv6"
ok "TCP transfers complete in both families"

# --- DNS for the clients, and only for them ------------------------------------
# A phone sends its lookups to port 53 on the exit's fips address, over the
# mesh and outside the tunnel.
r=$(resolve c1 $C1 example.com)
[ "${r% size=*}" = "answers=1 rcode=0 tc=0" ] || fail "a client's DNS query: $r"
[ "$(resolve c2 $C2 example.com)" = timeout ] || fail "A NODE THAT IS NOT A CLIENT GOT DNS"
# An answer too large for one mesh packet comes back truncated, not in
# fragments.
r=$(resolve c1 $C1 big.example.com)
[ "${r% size=*}" = "answers=0 rcode=0 tc=1" ] || fail "an oversized DNS answer: $r"
[ "${r#*size=}" -le 1232 ] || fail "an oversized DNS answer was sent whole: $r"
ok "a client resolves names through the exit, a stranger does not, and a large answer is truncated"

# --- a client is bound to its own addresses -----------------------------------
"$here/fips-exit" add $C2 phone-two >/dev/null
[ "$(ask c2 4 8.8.8.2 100)" = 100 ] || fail "second client"
ip -n c2 addr add $C1V4/32 dev tun0
ip netns exec c2 python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("'$C1V4'", 0)); s.settimeout(1.5)
s.sendto(b"100", ("8.8.8.2", 4444))
try: s.recv(4096); print("SPOOFED")
except socket.timeout: print("dropped")' | grep -qx dropped || fail "client two sent as client one"
ok "a client cannot send from another client's address"

# --- clients do not reach the exit host or each other -------------------------
ip netns exec c1 ping -c 1 -W 1 -q 8.8.8.1 >/dev/null 2>&1 && fail "client reached the exit host through the tunnel"
ip netns exec c1 ping -c 1 -W 1 -q $C2V4 >/dev/null 2>&1 && fail "client reached another client"
ok "the exit host and other clients are not reachable through the tunnel"

# --- the internet only: not the uplink's own LAN -------------------------------
# The host on the LAN answers the exit itself, so it is up; a client's packet
# to it would leave by the uplink interface like any other. The destination
# is what stops it.
ip netns exec inet ping -c 1 -W 1 -q 192.168.77.1 >/dev/null 2>&1 || fail "test setup: the LAN host does not reach the exit"
[ "$(ask c1 4 192.168.77.2 100)" = timeout ] || fail "CLIENT REACHED A PRIVATE ADDRESS ON THE UPLINK'S LAN"
[ "$(ask c1 6 fc00:77::2 100)" = timeout ] || fail "CLIENT REACHED A UNIQUE-LOCAL ADDRESS ON THE UPLINK'S LAN"
[ "$(ask c1 4 9.9.9.2 100)" = timeout ] || fail "CLIENT REACHED A NETWORK IN BLOCK_CIDRS"
[ "$(ask c1 4 8.8.8.2 100)" = 100 ] || fail "the blocks broke the internet"
ok "private, unique-local and BLOCK_CIDRS destinations are not reachable through the tunnel"

# Nor the uplink's networks whose addresses are public, which no list
# holds: the LAN's global prefix, a server's neighbours, and a prefix the
# link has by its route alone. The daemon refuses what the kernel says is
# on a network of this host's, and follows it as it changes.
ping -6 -c 1 -W 1 -q 2a02:8100:1::50 >/dev/null 2>&1 || fail "test setup: the exit does not reach the LAN's global prefix"
ping -c 1 -W 1 -q 5.6.7.50 >/dev/null 2>&1 || fail "test setup: the exit does not reach its public network"
[ "$(ask c1 6 2a02:8100:1::50 100)" = timeout ] || fail "CLIENT REACHED A HOST ON THE UPLINK'S GLOBAL IPV6 PREFIX"
[ "$(ask c1 4 5.6.7.50 100)" = timeout ] || fail "CLIENT REACHED A NEIGHBOUR ON THE UPLINK'S PUBLIC NETWORK"
[ "$(ask c1 6 2a02:8100:3::50 100)" = timeout ] || fail "CLIENT REACHED A PREFIX THE UPLINK HAS BY ITS ROUTE"
ok "the uplink's own networks are not reachable through the tunnel, public addresses or not"
# A prefix the uplink gets while the exit runs (a new delegated prefix, a
# lease) is refused from then on, and one it gives up is the internet again.
# Over TCP, which answers from the address it was asked at, whichever of
# the exit's the connection comes from.
[ "$(fetch c1 2a02:8100:2::50)" = 200000 ] || fail "a network beyond the gateway, before it is the uplink's"
ip -6 addr add 2a02:8100:2::1/64 dev wan nodad
sleep 0.5
[ -z "$(fetch c1 2a02:8100:2::50)" ] \
  || fail "CLIENT REACHED A PREFIX THE UPLINK GOT WHILE THE EXIT RAN: $(grep "host's networks" "$FIPS_EXIT_DIR/daemon.log" | tail -1)"
ip -6 addr del 2a02:8100:2::1/64 dev wan
sleep 0.5
[ "$(fetch c1 2a02:8100:2::50)" = 200000 ] || fail "a prefix the uplink gave up is still refused"
ok "a prefix the uplink gets while the exit runs is refused at once, and one it gives up is not"

# The networks that are refused are those on a link, not every route
# without a gateway: an exit whose uplink is a VPN has the whole internet
# out of the VPN's interface without one, as wg-quick puts it (0.0.0.0/1,
# 128.0.0.0/1, ::/1, 8000::/1) and OpenVPN (::/3, 2000::/4, 3000::/4), and
# carries its clients as before. And a global prefix's site: a NAS on the
# router's guest network, beside the LAN's /64 in the same /56.
ip -n inet -6 addr add 2a02:8100:1:1::50/64 dev eth0 nodad
[ -z "$(fetch c1 2a02:8100:1:1::50)" ] || fail "CLIENT REACHED A HOST ON ANOTHER NETWORK OF THE LAN'S SITE"
ip link add vpn type ip6tnl mode any local 2001:4860:1::1 remote 2001:4860:1::2 encaplimit none
ip -n inet link add vpn type ip6tnl mode any local 2001:4860:1::2 remote 2001:4860:1::1 encaplimit none
ip link set vpn up
ip -n inet link set vpn up
ip addr add 10.99.0.2/32 dev vpn
ip -6 addr add fd99::2/128 dev vpn nodad
ip -n inet route add 10.99.0.2/32 dev vpn
ip -n inet -6 route add fd99::2/128 dev vpn
ip -6 route add 2001:4860:1::2/128 dev wan  # the VPN's server, out of the uplink as before
for net in 0.0.0.0/1 128.0.0.0/1; do ip route add $net dev vpn; done
for net in ::/1 8000::/1 ::/3 2000::/4 3000::/4; do ip -6 route add $net dev vpn; done
printf "WAN=vpn\nFIPS_FIREWALL=\nBLOCK_CIDRS=9.9.9.0/24\n" > "$FIPS_EXIT_DIR/config"
"$here/fips-exit" up >/dev/null
sleep 0.5
[ "$(fetch c1 8.8.8.2)" = 200000 ] \
  || fail "A VPN UPLINK CARRIED NOTHING OVER IPV4: $(grep "host's networks" "$FIPS_EXIT_DIR/daemon.log" | tail -1)"
[ "$(fetch c1 2a02:8100:2::50)" = 200000 ] \
  || fail "A VPN UPLINK CARRIED NOTHING OVER IPV6: $(grep "host's networks" "$FIPS_EXIT_DIR/daemon.log" | tail -1)"
for net in 0.0.0.0/1 128.0.0.0/1; do ip route del $net dev vpn; done
for net in ::/1 8000::/1 ::/3 2000::/4 3000::/4; do ip -6 route del $net dev vpn; done
ip -6 route del 2001:4860:1::2/128 dev wan
ip link del vpn
ip -n inet link del vpn
ip -n inet -6 addr del 2a02:8100:1:1::50/64 dev eth0
printf "WAN=wan\nFIPS_FIREWALL=\nBLOCK_CIDRS=9.9.9.0/24\n" > "$FIPS_EXIT_DIR/config"
"$here/fips-exit" up >/dev/null
[ "$(ask c1 4 8.8.8.2 100)" = 100 ] || fail "the uplink again, after the VPN"
ok "the networks of the uplink's site are refused, and a VPN's routes to the internet are not taken for any"

# A BLOCK_CIDRS entry that is not a network stops the script.
printf "WAN=wan\nFIPS_FIREWALL=\nBLOCK_CIDRS=not-a-network\n" > "$FIPS_EXIT_DIR/config"
"$here/fips-exit" up >/dev/null 2>&1 && fail "up accepted a bad BLOCK_CIDRS"
printf "WAN=wan\nFIPS_FIREWALL=\nBLOCK_CIDRS=9.9.9.0/24\n" > "$FIPS_EXIT_DIR/config"
"$here/fips-exit" up >/dev/null
ok "a bad BLOCK_CIDRS entry is refused"

# --- the exit's fips address, by the mesh alone ----------------------------------
# Linux takes a packet for a local address on any interface. A neighbour on
# the uplink's LAN that sends to the exit's fips address, with a client's
# address as the source, must reach neither the daemon (its sockets are bound
# to the mesh interface) nor anything else that listens there (the exit's
# table drops it). fips vouches for the source of what comes over the mesh
# alone. The exit itself reaches its own address, by lo.
cat > "$FIPS_EXIT_DIR/spoof.py" <<'PY'
# One IPv6 packet from any source, sent as it is: what a neighbour can send.
#   spoof.py <source> <destination> udp <port> <text>
#   spoof.py <source> <destination> dns                    (a query, from port 5555)
#   spoof.py <source> <destination> tunnel <inner source> <inner destination> <port> <text>
import ipaddress, socket, struct, sys
def csum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16: total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff
def udp(src, dst, port, data):
    u = struct.pack("!HHHH", 5555, port, 8 + len(data), 0) + data
    if src.version == 6:
        u = u[:6] + struct.pack("!H", csum(src.packed + dst.packed + struct.pack("!IHBB", len(u), 0, 0, 17) + u) or 0xffff) + u[8:]
    return u
def ip6(src, dst, nh, payload):
    return struct.pack("!IHBB", 0x60000000, len(payload), nh, 64) + src.packed + dst.packed + payload
a = sys.argv[1:]
src, dst = ipaddress.ip_address(a[0]), ipaddress.ip_address(a[1])
if a[2] == "udp":
    packet = ip6(src, dst, 17, udp(src, dst, int(a[3]), a[4].encode()))
elif a[2] == "dns":
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    packet = ip6(src, dst, 17, udp(src, dst, 53, query))
else:
    isrc, idst = ipaddress.ip_address(a[3]), ipaddress.ip_address(a[4])
    u = udp(isrc, idst, int(a[5]), a[6].encode())
    if isrc.version == 4:
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 0, 0, 64, 17, 0, isrc.packed, idst.packed)
        packet = ip6(src, dst, 4, head[:10] + struct.pack("!H", csum(head)) + head[12:] + u)
    else:
        packet = ip6(src, dst, 41, ip6(isrc, idst, 17, u))
socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW).sendto(packet, (a[1], 0))
PY
listen() { # address port file: what arrives there, one line each, until killed
  exec python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2]))); log = open(sys.argv[3], "w")
while True:
    data, peer = s.recvfrom(4096); log.write(data.decode(errors="replace") + " " + peer[0] + "\n"); log.flush()' "$@"
}
ip -n inet -6 route add $E/128 via 2001:4860:1::1
lan_round() { # name: the neighbour's packets and the mesh's, and what of them arrived
  : > "$FIPS_EXIT_DIR/$1.carried"; : > "$FIPS_EXIT_DIR/$1.heard"
  ip netns exec inet python3 -c '
import select, socket, sys
s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s4.bind(("8.8.8.2", 4447))
s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s6.bind(("2001:4860:1::2", 4447))
log = open(sys.argv[1], "w")
while True:
    for s in select.select([s4, s6], [], [])[0]:
        log.write(s.recv(4096).decode() + "\n"); log.flush()' "$FIPS_EXIT_DIR/$1.carried" &
  carried_pid=$!
  listen $E 7778 "$FIPS_EXIT_DIR/$1.heard" &
  heard_pid=$!
  ip netns exec c1 python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind((sys.argv[1], 5555)); s.settimeout(3)
try: s.recv(4096); print("answered")
except socket.timeout: print("none")' $C1 > "$FIPS_EXIT_DIR/$1.answer" &
  answer_pid=$!
  sleep 0.5
  ip netns exec inet python3 "$FIPS_EXIT_DIR/spoof.py" $C1 $E tunnel $C1V4 8.8.8.2 4447 lan4
  ip netns exec inet python3 "$FIPS_EXIT_DIR/spoof.py" $C1 $E tunnel $C1 2001:4860:1::2 4447 lan6
  ip netns exec inet python3 "$FIPS_EXIT_DIR/spoof.py" $C1 $E dns
  ip netns exec inet python3 "$FIPS_EXIT_DIR/spoof.py" $C2 $E udp 7778 lan
  # The same over the mesh, from the clients themselves; and from the exit.
  ip netns exec c1 python3 "$FIPS_EXIT_DIR/spoof.py" $C1 $E tunnel $C1V4 8.8.8.2 4447 mesh4
  ip netns exec c2 python3 "$FIPS_EXIT_DIR/spoof.py" $C2 $E udp 7778 mesh
  python3 -c 'import socket, sys; socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).sendto(b"self", (sys.argv[1], 7778))' $E
  wait $answer_pid
  kill $carried_pid $heard_pid
}
lan_round lan
[ "$(cat "$FIPS_EXIT_DIR/lan.carried")" = mesh4 ] || fail "THE EXIT CARRIED A CLIENT'S PACKET THAT CAME FROM THE LAN: $(cat "$FIPS_EXIT_DIR/lan.carried")"
[ "$(cat "$FIPS_EXIT_DIR/lan.answer")" = none ] || fail "THE EXIT'S RESOLVER ANSWERED A QUERY THAT CAME FROM THE LAN"
[ "$(sort "$FIPS_EXIT_DIR/lan.heard" | tr '\n' ' ')" = "mesh $C2 self $E " ] || fail "what reached the exit's fips address: $(cat "$FIPS_EXIT_DIR/lan.heard")"
# The daemon by itself, without the table's rule.
nft flush chain inet fips_exit input
lan_round bare
"$here/fips-exit" up >/dev/null
[ "$(cat "$FIPS_EXIT_DIR/bare.carried")" = mesh4 ] || fail "THE DAEMON TOOK A CLIENT'S PACKET FROM THE LAN: $(cat "$FIPS_EXIT_DIR/bare.carried")"
[ "$(cat "$FIPS_EXIT_DIR/bare.answer")" = none ] || fail "THE DAEMON'S RESOLVER TOOK A QUERY FROM THE LAN"
grep -q "^lan $C2$" "$FIPS_EXIT_DIR/bare.heard" || fail "test setup: without the table's rule the LAN does not reach the fips address"
ip -n inet -6 route del $E/128 via 2001:4860:1::1
ok "the exit's fips address is reached by the mesh and the host alone: from the LAN, as a client, nothing is carried, answered or heard"
# Without the fips address there is no such rule to make: `up` refuses,
# and leaves the table it had, rather than put one in that keeps nothing
# from the LAN.
# The rule as nft lists it: the words, not their spacing or the order of
# the set, which differ between nft versions.
mesh_only() {
  nft list chain inet fips_exit input | grep -F 'ip6 daddr' | grep -F '"fips0"' | grep -F '"lo"' | grep -qw drop
}
mesh_only || fail "test setup: no rule for the fips address: $(nft list chain inet fips_exit input)"
ip -6 addr del $E/128 dev fips0
r=$("$here/fips-exit" up 2>&1) && fail "up without a fips address put its table in"
echo "$r" | grep -q "fips0 has no fips address" || fail "up without a fips address said: $r"
mesh_only || fail "UP WITHOUT A FIPS ADDRESS TOOK AWAY THE RULE THAT KEEPS IT FROM THE LAN: $(nft list chain inet fips_exit input)"
ip -6 addr add $E/128 dev fips0 nodad
"$here/fips-exit" up >/dev/null || fail "up with the fips address back"
ok "up refuses to put in a table without the fips address, and leaves the one that keeps it from the LAN"

# --- no upstream answers: the client is told at once ---------------------------
kill $dns_pid
r=$(resolve c2 $C2 example.com)
[ "${r% size=*}" = "answers=0 rcode=2 tc=0" ] || fail "DNS with the upstream down: $r"
ok "with no upstream answering, a client gets SERVFAIL instead of silence"

# --- the client (fips-exit-client) -------------------------------------------
# A Linux client of this repository's own in place of ip6tnl (docs/client.md,
# docs/using-an-exit.md): its daemon in the node c4, and `up` making the
# namespace c4apps that the carried programs run in. `up` runs in c4's
# network namespace and this test's mount namespace (nsenter), so that the
# namespace it makes is one this test can enter too.
C4=fd44:5566:7788:99aa::4 C4V4=100.68.85.102
ip netns add c4
ip link add vc4 type veth peer name fips0 netns c4
ip link set vc4 mtu 1280 master fips0 up
ip -n c4 link set lo up
ip -n c4 link set fips0 mtu 1280 up
ip -n c4 -6 addr add $C4/128 dev fips0 nodad
ip -n c4 -6 route add fd00::/8 dev fips0
no_offload c4 fips0
cconf="$FIPS_EXIT_DIR/client.conf"
mkdir -p "$FIPS_EXIT_DIR/netns-etc"
printf '# the client\nEXIT=%s\nNETNS=c4apps\nSTATUS=%s\nHISTORY=%s\nNETNS_ETC=%s\nFIPS_FIREWALL=\nCHECK_TO=8.8.8.2\n' \
  $E "$FIPS_EXIT_DIR/c4.status" "$FIPS_EXIT_DIR/c4.history" "$FIPS_EXIT_DIR/netns-etc" > "$cconf"
start_client() {
  ip netns exec c4 "$client" daemon --config "$cconf" 2>>"$FIPS_EXIT_DIR/client.log" &
  client_pid=$!
  nsenter --net=/run/netns/c4 "$client" up --config "$cconf" >/dev/null 2>>"$FIPS_EXIT_DIR/client.log" \
    || fail "up: $(cat "$FIPS_EXIT_DIR/client.log")"
}
c4count() { sed -n "s/^$1=//p" "$FIPS_EXIT_DIR/c4.status"; }
# The upstream resolver went away in the section before: back, for the
# client's names.
ip netns exec inet python3 "$FIPS_EXIT_DIR/dns.py" &
dns_pid=$!
"$here/fips-exit" add $C4 laptop >/dev/null
start_client
# Up: the tunnel and lo, nothing else. (A kernel with its tunnel modules
# loaded puts their fallback devices, ip6tnl0 and the like, in every new
# namespace: down, with no address and no route.)
[ "$(ip -n c4apps -o link show up | awk -F': ' '{print $2}' | sort | tr '\n' ' ')" = "fipsexitc0 lo " ] \
  || fail "the client's namespace has more up than the tunnel and lo: $(ip -n c4apps -o link show up)"
[ "$( (ip -n c4apps route; ip -n c4apps -6 route) | grep -v ' dev fipsexitc0 ' | grep -c .)" = 0 ] \
  || fail "a route in the client's namespace that is not the tunnel: $(ip -n c4apps route; ip -n c4apps -6 route)"
ip -n c4 link show fipsexitc0 >/dev/null 2>&1 && fail "the TUN stayed in the node's own namespace"
[ "$(ask c4apps 4 8.8.8.2 100)" = 100 ] || fail "IPv4 from the client's namespace: $(cat "$FIPS_EXIT_DIR/client.log")"
[ "$(ask c4apps 6 2001:4860:1::2 100)" = 100 ] || fail "IPv6 from the client's namespace"
[ "$(fetch c4apps 8.8.8.2)" = 200000 ] || fail "TCP over IPv4 from the client's namespace"
[ "$(fetch c4apps 2001:4860:1::2)" = 200000 ] || fail "TCP over IPv6 from the client's namespace"
ok "a program in the client's namespace reaches the internet through the exit: both families, UDP and TCP, and nothing but the tunnel is there"

# Full-size packets both ways. From the client, a 1280-byte IPv6 packet is
# what the kernel's ip6tnl cannot send (it does not fragment the outer
# packet); the daemon's raw socket does.
[ "$(ask c4apps 4 8.8.8.2 1252)" = 1252 ] || fail "1280-byte IPv4 packet towards the client"
[ "$(ask c4apps 6 2001:4860:1::2 1232)" = 1232 ] || fail "1280-byte IPv6 packet towards the client"
ip netns exec c4apps python3 -c '
import socket
for fam, to, size in ((socket.AF_INET6, "2001:4860:1::2", 1232), (socket.AF_INET, "8.8.8.2", 1252)):
    s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(2)
    for _ in range(3):
        s.sendto(b"100".ljust(size), (to, 4444))
        try: print(len(s.recv(4096))); break
        except socket.timeout: pass
    else: print("timeout")' | tr '\n' ' ' | grep -qx "100 100 " || fail "1280-byte packets from the client"
ok "1280-byte packets go both ways through the client, IPv6 from it among them"

# Only from its own addresses, and never from fips's own port. The exit
# would refuse the first too, so what proves it is the daemon's own count,
# one packet each.
sleep 3.5
not_ours=$(c4count tun_not_ours) fips_port=$(c4count tun_fips_port)
ip -n c4apps addr add 100.64.9.9/32 dev fipsexitc0
ip netns exec c4apps python3 -c '
import socket
for source in (("100.64.9.9", 0), ("0.0.0.0", 2121)):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(source); s.settimeout(1.5)
    s.sendto(b"100", ("8.8.8.2", 4444))
    try: s.recv(4096); print("CARRIED")
    except socket.timeout: print("dropped")' | tr '\n' ' ' | grep -qx "dropped dropped " \
  || fail "the client carried a packet from another address, or from fips's port"
ip -n c4apps addr del 100.64.9.9/32 dev fipsexitc0
sleep 3.5
[ "$(c4count tun_not_ours)" = $((not_ours + 1)) ] || fail "tun_not_ours went from $not_ours to $(c4count tun_not_ours)"
[ "$(c4count tun_fips_port)" = $((fips_port + 1)) ] || fail "tun_fips_port went from $fips_port to $(c4count tun_fips_port)"
ok "the client carries only its own addresses, and never fips's port"

# Names, through the relay to the exit's resolver, for a program started
# with `run`: its resolv.conf and nsswitch.conf are the namespace's. Here
# /etc/resolv.conf leads into /run/systemd/resolve, as on the machines this
# runs on, and the test's own /run has none: made here, as resolved would.
real_resolv=$(readlink -m /etc/resolv.conf)
case "$real_resolv" in /run/*) mkdir -p "$(dirname "$real_resolv")"; touch "$real_resolv" ;; esac
r=$("$client" run --config "$cconf" --user root -- getent hosts example.com 2>&1) || fail "run getent: $r"
[ "$(echo "$r" | awk '{print $1}')" = 1.2.3.4 ] || fail "a name looked up in the client's namespace: $r"
"$client" run --config "$cconf" --user root -- cat /etc/resolv.conf | grep -qx "nameserver 127.0.0.1" || fail "run sees another resolv.conf"
"$client" run --config "$cconf" --user root -- grep -Eqx "hosts: files (myhostname )?dns" /etc/nsswitch.conf || fail "run sees another nsswitch.conf"
sleep 3.5
[ "$(c4count relay_answers)" -ge 1 ] || fail "the relay answered nothing: $(cat "$FIPS_EXIT_DIR/c4.status")"
ok "a program started with run looks names up through the relay, at the exit's resolver"
# Whom it runs as, and whose config: root itself names the user; through
# sudo nobody does, and no command takes a config of the caller's.
"$client" run --config "$cconf" -- true 2>/dev/null && fail "run as root named nobody to run as"
SUDO_UID=0 "$client" run --config "$cconf" -- true 2>/dev/null && fail "run took a config through sudo"
SUDO_UID=0 "$client" run --user root -- true 2>/dev/null && fail "run took --user through sudo"
SUDO_UID=0 "$client" status --config "$cconf" >/dev/null 2>&1 && fail "status took a config through sudo"
DOAS_USER=root "$client" daemon --config "$cconf" 2>/dev/null && fail "the daemon took a config through doas"
ok "run needs the user named by root or by sudo, and no command takes a caller's config through sudo"

# What it takes from the mesh. The daemon: from the exit only, to its own
# address only, and only from an address a reply of the internet's could
# have. And the namespace's firewall: nothing in but replies, so not even
# a packet the daemon carries reaches a program that did not ask for it.
ip netns exec c4apps python3 -c '
import select, socket, sys
s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s4.bind(("0.0.0.0", 7777))
s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1); s6.bind(("::", 7777))
log = open(sys.argv[1], "w")
while True:
    for s in select.select([s4, s6], [], [])[0]:
        log.write(s.recvfrom(4096)[1][0] + "\n"); log.flush()' "$FIPS_EXIT_DIR/c4.heard" &
heard_pid=$!
cat > "$FIPS_EXIT_DIR/inject.py" <<'PY'
# inner-source inner-destination outer-destination: one UDP packet to port
# 7777, tunnelled to the outer destination from this namespace's fips address.
import ipaddress, socket, struct, sys
src, dst = (ipaddress.ip_address(a) for a in sys.argv[1:3])
def csum(data):
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16: total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff
udp = struct.pack("!HHHH", 5555, 7777, 12, 0) + b"hiya"
if src.version == 4:
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 32, 0, 0, 64, 17, 0, src.packed, dst.packed)
    inner, proto = head[:10] + struct.pack("!H", csum(head)) + head[12:] + udp, 4
else:
    c = csum(src.packed + dst.packed + struct.pack("!IHBB", len(udp), 0, 0, 17) + udp)
    udp = udp[:6] + struct.pack("!H", c) + udp[8:]
    inner, proto = struct.pack("!IHBB", 0x60000000, len(udp), 17, 64) + src.packed + dst.packed + udp, 41
socket.socket(socket.AF_INET6, socket.SOCK_RAW, proto).sendto(inner, (sys.argv[3], 0))
PY
sleep 3.5
carried=$(c4count from_exit_packets)
python3 "$FIPS_EXIT_DIR/inject.py" 8.8.8.2 $C4V4 $C4          # unasked, from the internet
python3 "$FIPS_EXIT_DIR/inject.py" 2001:4860:1::2 $C4 $C4     # the same in IPv6
python3 "$FIPS_EXIT_DIR/inject.py" 192.168.77.2 $C4V4 $C4     # passing for a LAN host
python3 "$FIPS_EXIT_DIR/inject.py" $C2 $C4 $C4                # passing for a mesh node
python3 "$FIPS_EXIT_DIR/inject.py" 8.8.8.2 100.64.0.7 $C4     # for another inner address
ip netns exec c1 python3 "$FIPS_EXIT_DIR/inject.py" 8.8.8.2 $C4V4 $C4   # from a node that is not the exit
sleep 3.5
[ -s "$FIPS_EXIT_DIR/c4.heard" ] && fail "A PACKET NOBODY ASKED FOR REACHED A PROGRAM IN THE NAMESPACE: $(cat "$FIPS_EXIT_DIR/c4.heard")"
[ "$(c4count from_exit_packets)" = $((carried + 2)) ] || fail "the daemon carried $(( $(c4count from_exit_packets) - carried )) of the two public ones"
[ "$(c4count from_exit_blocked_source)" = 2 ] || fail "status: $(cat "$FIPS_EXIT_DIR/c4.status")"
[ "$(c4count from_exit_not_to_us)" = 1 ] || fail "status: $(cat "$FIPS_EXIT_DIR/c4.status")"
[ "$(c4count not_from_exit)" -ge 1 ] || fail "status: $(cat "$FIPS_EXIT_DIR/c4.status")"
kill $heard_pid
ok "the exit can open nothing to a program in the namespace, nor pass a packet off as a LAN host or a mesh node, and other nodes get nothing in"
# The same from the node's LAN, as the exit: a neighbour there who knows
# the exit's address (adverts name it) sends to the node's fips address, by
# its LAN interface. The daemon's sockets are bound to the mesh interface,
# and hear none of it.
ip link add c4lan netns inet type veth peer name lan0 netns c4
ip -n inet link set c4lan up; ip -n c4 link set lan0 up
ip -n inet -6 addr add 2001:4860:4::1/64 dev c4lan nodad; ip -n c4 -6 addr add 2001:4860:4::4/64 dev lan0 nodad
ip -n inet -6 route add $C4/128 via 2001:4860:4::4
ip netns exec inet ping -6 -c 1 -W 1 -q 2001:4860:4::4 >/dev/null 2>&1 || fail "test setup: the node's LAN"
sleep 3.5
carried=$(c4count from_exit_packets) others=$(c4count not_from_exit)
ip netns exec inet python3 "$FIPS_EXIT_DIR/spoof.py" $E $C4 tunnel 8.8.8.2 $C4V4 7777 hiya
ip netns exec inet python3 "$FIPS_EXIT_DIR/spoof.py" $E $C4 tunnel 2001:4860:1::2 $C4 7777 hiya
ip netns exec inet python3 "$FIPS_EXIT_DIR/spoof.py" 2001:4860:4::1 $C4 tunnel 8.8.8.2 $C4V4 7777 hiya
sleep 3.5
[ "$(c4count from_exit_packets)" = "$carried" ] || fail "THE CLIENT TOOK A PACKET FROM ITS LAN FOR THE EXIT'S: $(cat "$FIPS_EXIT_DIR/c4.status")"
[ "$(c4count not_from_exit)" = "$others" ] || fail "the client's raw sockets heard its LAN: $(cat "$FIPS_EXIT_DIR/c4.status")"
ip -n inet link del c4lan
[ "$(ask c4apps 4 8.8.8.2 100)" = 100 ] || fail "the client after its LAN was gone"
ok "the client hears the exit over the mesh alone: what its LAN sends as the exit reaches nothing"

# fips makes its interface again when it starts again (a crash; procd, or
# systemd, starting fips again without the daemons), with a new index, and
# the daemons' sockets are bound to an index: they follow the name. First
# the exit's interface, then the client's node's; after each, the
# tunnel and names go through again.
ports=$(ip -o link show master fips0 | awk -F': ' '{print $2}' | cut -d@ -f1)
old=$(ip -o link show fips0 | cut -d: -f1)
ip link del fips0
ip link add fips0 type bridge
ip link set fips0 address 02:00:00:00:0e:01
ip link set fips0 mtu 1280 up
ip -6 addr add $E/128 dev fips0 nodad
ip -6 route add fd00::/8 dev fips0
for p in $ports; do ip link set "$p" master fips0; done
[ "$(ip -o link show fips0 | cut -d: -f1)" != "$old" ] || fail "test setup: the exit's fips0 has the index it had"
sleep 2
[ "$(ask c4apps 4 8.8.8.2 100)" = 100 ] || fail "IPv4 after the exit's fips0 was made again: $(cat "$FIPS_EXIT_DIR/daemon.log")"
[ "$(ask c4apps 6 2001:4860:1::2 100)" = 100 ] || fail "IPv6 after the exit's fips0 was made again"
r=$("$client" run --config "$cconf" --user root -- getent hosts example.com 2>&1) || fail "a name after the exit's fips0 was made again: $r"
[ "$(echo "$r" | awk '{print $1}')" = 1.2.3.4 ] || fail "a name after the exit's fips0 was made again: $r"
grep -q "fips0 was made again" "$FIPS_EXIT_DIR/daemon.log" || fail "the exit's daemon did not say: $(cat "$FIPS_EXIT_DIR/daemon.log")"
old=$(ip -n c4 -o link show fips0 | cut -d: -f1)
ip link del vc4
ip link add vc4 type veth peer name fips0 netns c4
ip link set vc4 mtu 1280 master fips0 up
ip -n c4 link set fips0 mtu 1280 up
ip -n c4 -6 addr add $C4/128 dev fips0 nodad
ip -n c4 -6 route add fd00::/8 dev fips0
no_offload c4 fips0
[ "$(ip -n c4 -o link show fips0 | cut -d: -f1)" != "$old" ] || fail "test setup: the node's fips0 has the index it had"
sleep 2
[ "$(ask c4apps 4 8.8.8.2 100)" = 100 ] || fail "IPv4 after the node's fips0 was made again: $(cat "$FIPS_EXIT_DIR/client.log")"
[ "$(ask c4apps 6 2001:4860:1::2 100)" = 100 ] || fail "IPv6 after the node's fips0 was made again"
r=$("$client" run --config "$cconf" --user root -- getent hosts example.com 2>&1) || fail "a name after the node's fips0 was made again: $r"
[ "$(echo "$r" | awk '{print $1}')" = 1.2.3.4 ] || fail "a name after the node's fips0 was made again: $r"
grep -q "fips0 was made again" "$FIPS_EXIT_DIR/client.log" || fail "the client's daemon did not say: $(cat "$FIPS_EXIT_DIR/client.log")"
ok "fips0 made again, at the exit and at the client's node: the daemons' sockets follow it, and the tunnel and names work again"

# SIGHUP: another exit from the config, without taking the TUN down.
sed -i "s/^EXIT=.*/EXIT=$C1/" "$cconf"
kill -HUP $client_pid; sleep 0.3
[ "$(ask c4apps 4 8.8.8.2 100)" = timeout ] || fail "the client kept sending to the old exit after SIGHUP"
sed -i "s/^EXIT=.*/EXIT=$E/" "$cconf"
kill -HUP $client_pid; sleep 0.3
[ "$(ask c4apps 4 8.8.8.2 100)" = 100 ] || fail "the client did not come back to the exit after SIGHUP"
sleep 3.5
"$client" status --config "$cconf" | grep -q "^Through the exit $E, as $C4V4 and $C4\." \
  || fail "status: $("$client" status --config "$cconf")"
ok "SIGHUP moves the client to the exit its config names, and status says where it is"

# The history (docs/reputation.md): each change of exit ended a session, the
# exit's reached and the node's that is no exit not; and the counts started
# again with the new exit's.
history="$FIPS_EXIT_DIR/c4.history"
grep -q "^start=[0-9]* end=[0-9]* exit=$E reached=1 .*bytes_from=[1-9]" "$history" \
  || fail "the session with the exit is not in the history: $(cat "$history" 2>&1)"
grep -q "^start=[0-9]* end=[0-9]* exit=$C1 reached=0 " "$history" \
  || fail "the session with a node that is no exit is not in the history as not reached: $(cat "$history" 2>&1)"
[ "$(c4count from_exit_packets)" -le 4 ] || fail "the counts did not start again with the exit: $(cat "$FIPS_EXIT_DIR/c4.status")"
ok "a change of exit ends a session in the history, reached or not, and the status counts the new exit's alone"

# use: another exit, written into the config (by its npub where it is named
# by one) and told to the daemon; the rest of the config as it was.
cuse() { nsenter --net=/run/netns/c4 "$client" use "$@" --config "$cconf"; }
cuse $C1 >/dev/null 2>>"$FIPS_EXIT_DIR/client.log" || fail "use: $(cat "$FIPS_EXIT_DIR/client.log")"
[ "$(grep -c '^EXIT=' "$cconf")" = 1 ] && grep -qx "EXIT=$C1" "$cconf" && grep -qx "NETNS=c4apps" "$cconf" \
  && head -1 "$cconf" | grep -qx "# the client" || fail "use wrote the config as: $(cat "$cconf")"
[ "$(c4count exit)" = $C1 ] || fail "the daemon was not told: $(cat "$FIPS_EXIT_DIR/c4.status")"
[ "$(ask c4apps 4 8.8.8.2 100)" = timeout ] || fail "the client kept sending to the old exit after use"
NODE=npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl   # fd14:af5b:b52d:a042:618:847d:f4e1:32dc
cuse $NODE >/dev/null || fail "use by npub"
grep -qx "EXIT=$NODE" "$cconf" || fail "use did not write the npub: $(cat "$cconf")"
[ "$(c4count exit)" = fd14:af5b:b52d:a042:618:847d:f4e1:32dc ] && [ "$(c4count exit_npub)" = $NODE ] \
  || fail "the daemon did not take the npub's address: $(cat "$FIPS_EXIT_DIR/c4.status")"
"$client" status --config "$cconf" | grep -q "^Through the exit $NODE (fd14:af5b:b52d:a042:618:847d:f4e1:32dc)," \
  || fail "status: $("$client" status --config "$cconf")"
cuse $C4 >/dev/null 2>&1 && fail "use took this node itself for its exit"
cuse 2001:db8::1 >/dev/null 2>&1 && fail "use took what is no fips address"
cuse $E >/dev/null || fail "use, back"
[ "$(ask c4apps 4 8.8.8.2 100)" = 100 ] || fail "the client did not come back to the exit after use"
ok "use moves the client to another exit and back, by its address or its npub, and leaves the rest of the config"

# check: what of the way through works. All of it here; then, at a node that
# answers on the mesh and is no exit, the way through is said to be shut.
r=$(nsenter --net=/run/netns/c4 "$client" check --config "$cconf" 2>&1) || fail "check: $r"
echo "$r" | grep -q "^All of it works\.$" || fail "check: $r"
echo "$r" | grep -q "a large packet (1278 bytes, two fragments on the mesh): answers" || fail "check: $r"
cuse $C1 >/dev/null || fail "use"
r=$(nsenter --net=/run/netns/c4 "$client" check --config "$cconf" 2>&1) && fail "check said all is well at no exit: $r"
echo "$r" | grep -q "carries nothing for this node" || fail "check, at no exit: $r"
cuse $E >/dev/null || fail "use, back"
ok "check says what works through the exit, and that a node that carries nothing does not"

# The daemon stopped: the namespace stays, and reaches nothing at all. Back,
# it is carried again. The session under way is written as it stops.
[ "$(ask c4apps 4 8.8.8.2 100)" = 100 ] || fail "the exit does not carry the namespace before the daemon stops"
sessions=$(grep -c "^start=" "$history")
kill $client_pid; wait $client_pid 2>/dev/null || true
[ "$(grep -c "^start=" "$history")" = $((sessions + 1)) ] && tail -1 "$history" | grep -q " exit=$E reached=1 " \
  || fail "the session under way was not written as the daemon stopped: $(cat "$history")"
ip -n c4apps link show fipsexitc0 >/dev/null 2>&1 && fail "the TUN outlived the daemon"
[ -e /run/netns/c4apps ] || fail "the namespace went with the daemon"
# No route at all now: the send fails at once, or times out; never answered.
r=$(ask c4apps 4 8.8.8.2 100 2>/dev/null || true)
[ "$r" = 100 ] && fail "THE NAMESPACE REACHED THE INTERNET WITHOUT THE DAEMON"
start_client
# At once, as the service's start returns: names too, through a relay that
# has entered the namespace by then.
r=$(nsenter --net=/run/netns/c4 "$client" check --config "$cconf" 2>&1) || fail "check, just started: $r"
[ "$(ask c4apps 4 8.8.8.2 100)" = 100 ] || fail "the namespace is not carried again once the daemon is back"
ok "with the daemon stopped the namespace reaches nothing; started again, it is carried again, names at once"

# down: refused while the daemon runs; then everything goes.
nsenter --net=/run/netns/c4 "$client" down --config "$cconf" >/dev/null 2>&1 && fail "down while the daemon runs"
kill $client_pid; wait $client_pid 2>/dev/null || true
sleep 10.5   # the status file's age is how down knows the daemon is gone
nsenter --net=/run/netns/c4 "$client" down --config "$cconf" >/dev/null || fail "down"
[ -e /run/netns/c4apps ] && fail "down left the namespace"
[ -e "$FIPS_EXIT_DIR/netns-etc/c4apps" ] && fail "down left the namespace's resolv.conf"
ip netns exec c4 nft list table inet fips_exit_client >/dev/null 2>&1 && fail "down left the node's table"
ok "down refuses while the daemon runs, and then takes the namespace, its files and the table away"
kill $dns_pid
"$here/fips-exit" remove laptop >/dev/null

# --- the whole machine (MODE=machine) --------------------------------------------
# A node c5 whose own uplink goes straight to the "internet": its LAN,
# 192.168.88.0/24, and a public IPv6 network. What leaves around the exit
# would arrive there too, and the server below says from where it came.
# fips here is a stand-in that marks its own socket (FIPS_UNIT= : the BPF
# program that marks fips's is tried as root in CI), and the names are the
# relay's, without systemd-resolved (RESOLVER=none).
C5=fd55:6677:8899:aabb::5
C5V4=$(python3 -c '
import ipaddress, sys
a = ipaddress.IPv6Address(sys.argv[1]).packed
print(ipaddress.IPv4Address(0x64400000 | ((a[1] << 16 | a[2] << 8 | a[3]) & 0x3fffff)))' $C5)
ip netns add c5
ip link add vc5 type veth peer name fips0 netns c5
ip link set vc5 mtu 1280 master fips0 up
ip -n c5 link set lo up
ip -n c5 link set fips0 mtu 1280 up
ip -n c5 -6 addr add $C5/128 dev fips0 nodad
ip -n c5 -6 route add fd00::/8 dev fips0
ip link add lan5 netns c5 type veth peer name lan5 netns inet
ip -n c5 link set lan5 up
ip -n inet link set lan5 up
ip -n c5 addr add 192.168.88.5/24 dev lan5
ip -n inet addr add 192.168.88.1/24 dev lan5
ip -n c5 -6 addr add 2001:db8:88::5/64 dev lan5 nodad
ip -n inet -6 addr add 2001:db8:88::1/64 dev lan5 nodad
ip -n c5 route add default via 192.168.88.1
ip -n c5 -6 route add default via 2001:db8:88::1
# And a public network on the same link, with one of fips's peers on it:
# what reaches fips from there is looked up by the kernel's reverse-path
# check in the tunnel's table, with the tunnel up or down.
ip -n c5 addr add 203.0.113.5/24 dev lan5
ip -n inet addr add 203.0.113.1/24 dev lan5
no_offload c5 fips0 lan5
# A strict reverse-path check on the uplink, as RHEL has it: up loosens it.
ip netns exec c5 sh -c 'echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 1 > /proc/sys/net/ipv4/conf/lan5/rp_filter'
cat > "$FIPS_EXIT_DIR/whoami.py" <<'PY'
# Answers each datagram with the address it came from.
import select, socket, sys
sockets = []
for host in sys.argv[2:]:
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    if ":" in host: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((host, int(sys.argv[1]))); sockets.append(s)
while True:
    for s in select.select(sockets, [], [])[0]:
        data, peer = s.recvfrom(4096)
        s.sendto(peer[0].encode(), peer)
PY
ip netns exec inet python3 "$FIPS_EXIT_DIR/whoami.py" 4446 0.0.0.0 :: &
whoami_pid=$!
ip netns exec inet python3 "$FIPS_EXIT_DIR/whoami.py" 53 192.168.88.1 &
lan_dns_pid=$!
ip netns exec inet python3 "$FIPS_EXIT_DIR/dns.py" &
dns_pid=$!
seen() { # netns address [port] [mark] -> the source the other end saw, "timeout", or "unreachable"
  ip netns exec "$1" python3 -c '
import socket, sys
to, port, mark = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET6 if ":" in to else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5)
if mark: s.setsockopt(socket.SOL_SOCKET, 36, mark)  # SO_MARK, as fips'"'"'s sockets carry it
try:
    for _ in range(2):
        s.sendto(b"?", (to, port))
        try: print(s.recv(4096).decode()); break
        except socket.timeout: pass
    else: print("timeout")
except OSError: print("unreachable")' "$2" "${3:-4446}" "${4:-0}"
}
ask_name() { # netns server [port] -> "answered", "timeout" or "unreachable": a DNS question
  ip netns exec "$1" python3 -c '
import socket, sys
q = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
try:
    s.sendto(q, (sys.argv[1], int(sys.argv[2]))); s.recv(4096); print("answered")
except socket.timeout: print("timeout")
except OSError: print("unreachable")' "$2" "${3:-53}"
}
FIPSMARK=$((0x10000000))
[ "$(seen c5 8.8.8.2)" = 192.168.88.5 ] && [ "$(seen c5 2001:4860:1::2)" = 2001:db8:88::5 ] \
  && [ "$(seen c5 192.168.88.1 53)" = 192.168.88.5 ] \
  || fail "the stand-in internet or LAN resolver does not see c5 directly: $(seen c5 8.8.8.2) $(seen c5 2001:4860:1::2)"
"$here/fips-exit" add $C5 desk >/dev/null
cconf5="$FIPS_EXIT_DIR/client5.conf"
printf 'peers:\n  - npub: npub1x\n    addresses:\n      - transport: udp\n        addr: "198.51.100.7:2121"\n' > "$FIPS_EXIT_DIR/fips.yaml"
printf 'peers:\n  - npub: npub1x\n    addresses:\n      - transport: udp\n        addr: "peer.example:2121"\n' > "$FIPS_EXIT_DIR/fips-names.yaml"
c5conf() { # the config, with what differs
  printf 'EXIT=%s\nMODE=machine\nSTATUS=%s\nHISTORY=%s\nFIPS_FIREWALL=\nFIPS_UNIT=\nFIPS_CONFIG=%s\nRESOLVER=none\nCHECK_TO=8.8.8.2\n%b' \
    $E "$FIPS_EXIT_DIR/c5.status" "$FIPS_EXIT_DIR/c5.history" "$FIPS_EXIT_DIR/fips.yaml" "${1:-}" > "$cconf5"
}
c5conf
c5() { nsenter --net=/run/netns/c5 "$client" "$@"; }
start_c5() {
  ip netns exec c5 "$client" daemon --config "$cconf5" 2>>"$FIPS_EXIT_DIR/client5.log" &
  client5_pid=$!
  c5 up --config "$cconf5" >/dev/null 2>>"$FIPS_EXIT_DIR/client5.log" || fail "up: $(cat "$FIPS_EXIT_DIR/client5.log")"
}

# Refused, before anything is changed: at a node that is an exit, and where
# fips would need a name to come up at all.
r=$("$client" up --config "$cconf5" 2>&1) && fail "up in the whole machine's mode at the exit itself"
echo "$r" | grep -q "this node is an exit" || fail "up at the exit: $r"
c5conf "FIPS_CONFIG=$FIPS_EXIT_DIR/fips-names.yaml\n"
r=$(c5 up --config "$cconf5" 2>&1) && fail "up with every fips peer by a host name"
echo "$r" | grep -q "reached by a host name" || fail "up with fips's peers by name: $r"
ip -n c5 rule | grep -q "lookup 5171" && fail "a refused up left a rule behind"
c5conf
ok "the whole machine's mode is refused at an exit, and where fips needs a name to come up"

start_c5
[ "$(seen c5 8.8.8.2)" = 8.8.8.1 ] || fail "IPv4 from the machine did not go through the exit: $(seen c5 8.8.8.2)"
[ "$(seen c5 2001:4860:1::2)" = 2001:4860:1::1 ] || fail "IPv6 from the machine did not go through the exit: $(seen c5 2001:4860:1::2)"
[ "$(fetch c5 8.8.8.2)" = 200000 ] || fail "TCP from the machine through the exit"
[ "$(seen c5 8.8.8.2 4446 $FIPSMARK)" = 192.168.88.5 ] || fail "fips's marked socket did not go around the exit"
[ "$(seen c5 2001:4860:1::2 4446 $FIPSMARK)" = 2001:db8:88::5 ] || fail "fips's marked IPv6 socket did not go around the exit"
[ "$(seen c5 203.0.113.1 4446 $FIPSMARK)" = 203.0.113.5 ] || fail "fips's peer on a public network of the link is not answered"
[ "$(seen c5 192.168.88.1)" = 192.168.88.5 ] || fail "the LAN is not reached directly: $(seen c5 192.168.88.1)"
r=$(c5 check --config "$cconf5" 2>&1) || fail "check: $r"
echo "$r" | grep -q "^All of it works\.$" || fail "check: $r"
"$client" status --config "$cconf5" | grep -q "^The whole machine: through the exit, and nothing else" \
  || fail "status: $("$client" status --config "$cconf5")"
[ "$(ip netns exec c5 cat /proc/sys/net/ipv4/conf/lan5/rp_filter)" = 2 ] || fail "the uplink's reverse-path check is still strict"
ok "the whole machine goes through the exit, both families; fips's marked sockets and the LAN go directly; check and status say so"

# What a hostile DHCP server can push (TunnelVision): a route in the main
# table changes nothing, since everything but fips and the LAN is routed
# by the table of the client's own. And a rule of someone else's that
# routes past it: the firewall drops what would leave around the exit.
ip -n c5 route add 8.8.8.0/25 via 192.168.88.1
[ "$(seen c5 8.8.8.2)" = 8.8.8.1 ] || fail "A ROUTE IN THE MAIN TABLE PULLED TRAFFIC OUT OF THE TUNNEL: $(seen c5 8.8.8.2)"
ip -n c5 route del 8.8.8.0/25 via 192.168.88.1
ip -n c5 rule add pref 100 to 8.8.8.2 lookup main
r=$(seen c5 8.8.8.2)
ip -n c5 rule del pref 100 to 8.8.8.2 lookup main
[ "$r" = 192.168.88.5 ] && fail "TRAFFIC LEFT AROUND THE EXIT BY A RULE OF SOMEONE ELSE'S"
# (A packet the firewall drops on its way out fails its send at once:
# "unreachable" here.)
[ "$(seen c5 192.168.88.1 53)" = 192.168.88.5 ] && fail "DNS REACHED THE LAN'S RESOLVER AROUND THE EXIT"
ok "routes a DHCP server pushes change nothing, and the firewall drops what leaves around the exit, DNS to the LAN too"

# Nothing comes in through the tunnel unasked.
ip netns exec c5 python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 7777)); s.settimeout(3)
try: s.recvfrom(4096); print("HEARD")
except socket.timeout: print("quiet")' > "$FIPS_EXIT_DIR/c5.heard" &
heard_pid=$!
sleep 0.5
python3 "$FIPS_EXIT_DIR/inject.py" 8.8.8.2 $C5V4 $C5
wait $heard_pid
[ "$(cat "$FIPS_EXIT_DIR/c5.heard")" = quiet ] || fail "A PACKET NOBODY ASKED FOR REACHED THE MACHINE THROUGH THE TUNNEL"
ok "nothing comes in through the tunnel that was not asked for"

# Private networks go directly, wherever the machine's routes to them
# lead, since no exit carries them: one it has no address in, behind the
# LAN's router, and one reached by the default route. (A public network
# behind the same router does not: the TunnelVision test above.)
ip -n inet addr add 10.20.0.1/16 dev lan5
ip -n inet addr add 172.31.0.1/24 dev lan5
ip -n c5 route add 10.20.0.0/16 via 192.168.88.1
[ "$(seen c5 10.20.0.1)" = 192.168.88.5 ] || fail "a private network behind the LAN's router is not reached directly: $(seen c5 10.20.0.1)"
[ "$(seen c5 172.31.0.1)" = 192.168.88.5 ] || fail "a private network by the default route is not reached directly: $(seen c5 172.31.0.1)"
ip -n c5 route del 10.20.0.0/16 via 192.168.88.1
ok "private networks go directly, those the machine has no address in too"

# What someone else takes away is put back: the firewall, by an nftables
# reload's flush; a rule, deleted. And the relay answers this machine
# alone: a LAN neighbour that routes to its address gets nothing.
ip netns exec c5 nft flush ruleset
ip -n c5 rule del pref 32702 lookup 5171
for _ in $(seq 30); do
  ip netns exec c5 nft list chain inet fips_exit_client guard >/dev/null 2>&1 && ip -n c5 rule | grep -q "^32702:.*lookup 5171" && break
  sleep 0.5
done
ip netns exec c5 nft list chain inet fips_exit_client guard >/dev/null 2>&1 || fail "the firewall was not put back after a flush"
ip -n c5 rule | grep -q "^32702:.*lookup 5171" || fail "a deleted rule was not put back: $(ip -n c5 rule)"
[ "$(seen c5 8.8.8.2)" = 8.8.8.1 ] || fail "not through the exit once the rules were put back"
[ "$(ask_name c5 169.254.53.53)" = answered ] || fail "the relay does not answer the machine itself"
ip -n inet route add 169.254.53.53/32 dev lan5
r=$(ask_name inet 169.254.53.53)
ip -n inet route del 169.254.53.53/32 dev lan5
[ "$r" = answered ] && fail "THE RELAY ANSWERED A LAN NEIGHBOUR, THROUGH THE EXIT"
ok "a flushed firewall and a deleted rule are put back, and the relay answers this machine alone"

# use: another exit, the routes as they are; and apps' up is refused while
# the whole machine's mode is set up.
c5 use $C1 --config "$cconf5" >/dev/null 2>>"$FIPS_EXIT_DIR/client5.log" || fail "use: $(cat "$FIPS_EXIT_DIR/client5.log")"
[ "$(seen c5 8.8.8.2)" = timeout ] || fail "the machine kept going through the old exit after use"
c5 use $E --config "$cconf5" >/dev/null || fail "use, back"
[ "$(seen c5 8.8.8.2)" = 8.8.8.1 ] || fail "the machine did not come back to the exit after use"
sed 's/^MODE=machine$/MODE=apps/' "$cconf5" > "$cconf5.apps"
r=$(c5 up --config "$cconf5.apps" 2>&1) && fail "apps' up while the whole machine's mode is set up"
echo "$r" | grep -q "whole machine's mode is still set up" || fail "apps' up: $r"
ok "use moves the whole machine to another exit and back, and the apps' mode waits for down"

# The tunnel down: what would leave around the exit goes to nothing, and
# only fips and the LAN go out. fips's replies come in too, from a peer on
# a public network of the link as well: nothing in the tunnel's table makes
# the reverse-path check drop them (0.4.0's blackhole did, and fips lost
# its peers until the tunnel was back, which it carries).
rpdrops() { ip netns exec c5 nstat -asz TcpExtIPReversePathFilter | awk '/ReversePath/ {print $2 + 0; found = 1} END {if (!found) print "none"}'; }
kill $client5_pid; wait $client5_pid 2>/dev/null || true
before=$(rpdrops)
[ "$before" != none ] || fail "nstat has no count of what the reverse-path check dropped"
r=$(seen c5 8.8.8.2)
[ "$r" = 192.168.88.5 ] && fail "THE MACHINE REACHED THE INTERNET AROUND THE EXIT WITH THE TUNNEL DOWN"
[ "$(seen c5 8.8.8.2 4446 $FIPSMARK)" = 192.168.88.5 ] || fail "fips's socket did not get out with the tunnel down"
[ "$(seen c5 203.0.113.1 4446 $FIPSMARK)" = 203.0.113.5 ] || fail "FIPS'S PEER WAS NOT ANSWERED WITH THE TUNNEL DOWN: the reverse-path check dropped its replies"
[ "$(rpdrops)" = "$before" ] || fail "the reverse-path check dropped $(( $(rpdrops) - before )) packets with the tunnel down"
[ "$(seen c5 192.168.88.1)" = 192.168.88.5 ] || fail "the LAN went with the tunnel"
# (In c5's namespace: status looks at the routes there.)
c5 status --config "$cconf5" 2>/dev/null | grep -q "^Nothing leaves this machine around the exit" \
  || fail "status with the tunnel down: $(c5 status --config "$cconf5" 2>&1)"
# An nftables reload with the daemon stopped, which nothing puts back until
# it starts: the route behind the tunnel's holds by itself.
ip netns exec c5 nft flush ruleset
[ "$(seen c5 8.8.8.2)" = 192.168.88.5 ] && fail "THE MACHINE REACHED THE INTERNET AROUND THE EXIT AFTER A FLUSH, THE DAEMON STOPPED"
# A connection begun with the tunnel down is from the inner address, and
# goes on once the tunnel is back.
ip netns exec c5 python3 -c '
import socket
s = socket.create_connection(("8.8.8.2", 4445), timeout=25); n = 0
while True:
    d = s.recv(65536)
    if not d: break
    n += len(d)
print(n)' > "$FIPS_EXIT_DIR/c5.pending" 2>&1 &
pending=$!
sleep 1
start_c5
wait $pending || true
[ "$(cat "$FIPS_EXIT_DIR/c5.pending")" = 200000 ] || fail "a connection begun with the tunnel down did not go on when it was back: $(cat "$FIPS_EXIT_DIR/c5.pending")"
[ "$(seen c5 8.8.8.2)" = 8.8.8.1 ] || fail "the machine is not carried again once the daemon is back"
ok "with the daemon stopped nothing leaves around the exit but fips and the LAN, a flush of the firewall too; fips hears its peers; started again, it is carried again, and what began meanwhile goes on"

# KILL_SWITCH=off: the machine's own connection, while the tunnel is down.
kill $client5_pid; wait $client5_pid 2>/dev/null || true
c5conf "KILL_SWITCH=off\n"
start_c5
[ "$(seen c5 8.8.8.2)" = 8.8.8.1 ] || fail "KILL_SWITCH=off: not through the exit while it is up"
kill $client5_pid; wait $client5_pid 2>/dev/null || true
[ "$(seen c5 8.8.8.2)" = 192.168.88.5 ] || fail "KILL_SWITCH=off: the machine's own connection with the tunnel down"
ok "with KILL_SWITCH=off the machine uses its own connection while the tunnel is down"

# down: everything goes, and what up changed is back. At once: the status
# file names the daemon's process, which is gone.
c5 down --config "$cconf5" >/dev/null || fail "down"
ip -n c5 rule | grep -Eq "^327(00|01|02|03):" && fail "down left a rule: $(ip -n c5 rule)"
ip -n c5 -6 rule | grep -Eq "^327(00|01|02|03):" && fail "down left an IPv6 rule: $(ip -n c5 -6 rule)"
ip -n c5 route show table 5171 | grep -q . && fail "down left routes in the table"
ip -n c5 link show fipsexitdns0 >/dev/null 2>&1 && fail "down left the relay's link"
ip netns exec c5 nft list table inet fips_exit_client >/dev/null 2>&1 && fail "down left the firewall"
[ -e /run/fips-exit-client.machine ] && fail "down left its state"
[ "$(ip netns exec c5 cat /proc/sys/net/ipv4/conf/lan5/rp_filter)" = 1 ] || fail "down did not put the reverse-path check back"
[ "$(seen c5 8.8.8.2)" = 192.168.88.5 ] || fail "after down the machine does not use its own connection"
ok "down takes the routes, rules, firewall and relay's link away, and puts the reverse-path check back"
kill $whoami_pid $lan_dns_pid $dns_pid
"$here/fips-exit" remove desk >/dev/null

# --- a network behind a router (MODE=network) ------------------------------------
# A router r7, a fips node with an uplink of its own to the "internet"
# (172.30.7.0/24, and IPv6), which it masquerades its LAN behind, as routers
# do; a device d7 on its LAN (lan7, 192.168.70.0/24); and a second network
# behind it, h7 (192.168.71.0/24). What d7 sends to the internet goes
# through the exit; what the router sends itself does not; the server says
# from where each came.
C7=fd77:7777:7777:7777::7
C7V4=$(python3 -c '
import ipaddress, sys
a = ipaddress.IPv6Address(sys.argv[1]).packed
print(ipaddress.IPv4Address(0x64400000 | ((a[1] << 16 | a[2] << 8 | a[3]) & 0x3fffff)))' $C7)
ip netns add r7; ip netns add d7; ip netns add h7
ip link add vr7 type veth peer name fips0 netns r7
ip link set vr7 mtu 1280 master fips0 up
ip -n r7 link set lo up
ip -n r7 link set fips0 mtu 1280 up
ip -n r7 -6 addr add $C7/128 dev fips0 nodad
ip -n r7 -6 route add fd00::/8 dev fips0
ip link add wan7 netns r7 type veth peer name wan7 netns inet
ip -n r7 link set wan7 up; ip -n inet link set wan7 up
ip -n r7 addr add 172.30.7.7/24 dev wan7; ip -n inet addr add 172.30.7.1/24 dev wan7
ip -n r7 -6 addr add 2001:db8:7::7/64 dev wan7 nodad; ip -n inet -6 addr add 2001:db8:7::1/64 dev wan7 nodad
ip -n r7 route add default via 172.30.7.1
ip -n r7 -6 route add default via 2001:db8:7::1
ip link add lan7 netns r7 type veth peer name eth0 netns d7
ip -n r7 link set lan7 up; ip -n d7 link set lo up; ip -n d7 link set eth0 up
ip -n r7 addr add 192.168.70.1/24 dev lan7; ip -n d7 addr add 192.168.70.7/24 dev eth0
ip -n r7 -6 addr add 2001:db8:70::1/64 dev lan7 nodad; ip -n d7 -6 addr add 2001:db8:70::7/64 dev eth0 nodad
# A second prefix on the devices' interface, listed before theirs (as a ULA
# beside a public one): the relay's answer still has to come from the
# address the question was sent to.
ip -n r7 -6 addr add 2001:db8:72::1/64 dev lan7 nodad
ip -n d7 route add default via 192.168.70.1
ip -n d7 -6 route add default via 2001:db8:70::1
ip link add home7 netns r7 type veth peer name eth0 netns h7
ip -n r7 link set home7 up; ip -n h7 link set lo up; ip -n h7 link set eth0 up
ip -n r7 addr add 192.168.71.1/24 dev home7; ip -n h7 addr add 192.168.71.7/24 dev eth0
ip -n h7 route add default via 192.168.71.1
no_offload r7 fips0 wan7 lan7 home7
no_offload d7 eth0
ip netns exec r7 sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
# The router's own NAT, by its uplink: its LAN behind its address.
ip netns exec r7 nft -f - <<NFT
table inet router {
    chain nat { type nat hook postrouting priority srcnat; policy accept; oifname "wan7" masquerade; }
}
NFT
# Bound to the addresses it is asked at, as a server on the internet
# answers: one that answers from whatever address its route picks
# (172.30.7.1 to the router) would not be matched to the router's NAT.
ip netns exec inet python3 "$FIPS_EXIT_DIR/whoami.py" 4446 8.8.8.2 2001:4860:1::2 &
whoami_pid=$!
ip netns exec h7 python3 "$FIPS_EXIT_DIR/whoami.py" 4446 0.0.0.0 &
home_pid=$!
ip netns exec inet python3 "$FIPS_EXIT_DIR/dns.py" &
dns_pid=$!
[ "$(seen d7 8.8.8.2)" = 172.30.7.7 ] && [ "$(seen r7 8.8.8.2)" = 172.30.7.7 ] && [ "$(seen d7 192.168.71.7)" = 192.168.70.7 ] \
  || fail "the router does not carry its LAN by itself: $(seen d7 8.8.8.2) $(seen r7 8.8.8.2) $(seen d7 192.168.71.7)"
"$here/fips-exit" add $C7 router >/dev/null
cconf7="$FIPS_EXIT_DIR/client7.conf"
r7conf() {
  printf 'EXIT=%s\nMODE=network\nNETWORK_IF=lan7\nSTATUS=%s\nHISTORY=%s\nFIPS_FIREWALL=\nCHECK_TO=8.8.8.2\n%b' \
    $E "$FIPS_EXIT_DIR/r7.status" "$FIPS_EXIT_DIR/r7.history" "${1:-}" > "$cconf7"
}
r7conf
r7() { nsenter --net=/run/netns/r7 "$client" "$@"; }
start_r7() {
  ip netns exec r7 "$client" daemon --config "$cconf7" 2>>"$FIPS_EXIT_DIR/client7.log" &
  client7_pid=$!
  r7 up --config "$cconf7" >/dev/null 2>>"$FIPS_EXIT_DIR/client7.log" || fail "up: $(cat "$FIPS_EXIT_DIR/client7.log")"
}
stop_r7() { kill $client7_pid; wait $client7_pid 2>/dev/null || true; }
# Someone else's rule, at a priority the client uses: left alone.
ip -n r7 rule add pref 32701 to 10.99.0.0/16 lookup main
start_r7
[ "$(seen d7 8.8.8.2)" = 8.8.8.1 ] || fail "the device's IPv4 did not go through the exit: $(seen d7 8.8.8.2)"
[ "$(seen d7 2001:4860:1::2)" = 2001:4860:1::1 ] || fail "the device's IPv6 did not go through the exit: $(seen d7 2001:4860:1::2)"
[ "$(fetch d7 8.8.8.2)" = 200000 ] || fail "TCP from the device (MTU 1500) through the exit"
[ "$(seen r7 8.8.8.2)" = 172.30.7.7 ] || fail "the router's own traffic was carried: $(seen r7 8.8.8.2)"
r=$(r7 check --config "$cconf7" 2>&1) || fail "check: $r"
echo "$r" | grep -q "^All of it works\.$" || fail "check: $r"
r7 status --config "$cconf7" | grep -q "^A network: what lan7 forwards goes through the exit, and nothing else of theirs" \
  || fail "status: $(r7 status --config "$cconf7")"
ok "a network's devices go through the exit, both families and TCP at 1500 bytes; the router's own traffic does not; check and status say so"

# Names: the devices' questions go to the relay, whatever server they ask
# (9.9.9.9 is a network the exit refuses: answered, it was the relay);
# TCP to the router's own resolver is refused, not answered by the uplink.
[ "$(ask_name d7 9.9.9.9)" = answered ] || fail "the device's DNS was not redirected to the relay"
[ "$(ask_name d7 192.168.70.1)" = answered ] || fail "the device's DNS to the router was not redirected to the relay"
ip netns exec d7 python3 -c '
import socket
try: socket.create_connection(("192.168.70.1", 53), timeout=3); print("open")
except ConnectionRefusedError: print("refused")
except OSError as e: print(e)' | grep -qx refused || fail "TCP 53 to the router was not refused"
[ "$(ask_name h7 192.168.71.1)" = answered ] && fail "a network that is not carried had its DNS redirected"
[ "$(ask_name d7 2001:4860:4860::8888)" = answered ] || fail "the device's IPv6 DNS was not answered by the relay"
[ "$(ask_name h7 169.254.53.53 5370)" = answered ] && fail "THE RELAY ANSWERED A NETWORK THAT IS NOT CARRIED"
[ "$(ask_name d7 169.254.53.53 5370)" = answered ] || fail "the relay does not answer the devices at its address"
ok "the devices' names go to the exit's resolver, whatever they ask, in both families, and only theirs"

# The router's other network: not reached by the devices (it is private,
# into the tunnel, where the exit refuses it), and not changed itself.
[ "$(seen d7 192.168.71.7)" = 192.168.70.7 ] && fail "THE DEVICE REACHED THE ROUTER'S OTHER NETWORK WITHOUT LAN_ACCESS"
[ "$(seen h7 8.8.8.2)" = 172.30.7.7 ] || fail "the router's other network was changed: $(seen h7 8.8.8.2)"
# Nothing in from the tunnel unasked.
ip netns exec r7 python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 7777)); s.settimeout(3)
try: s.recvfrom(4096); print("HEARD")
except socket.timeout: print("quiet")' > "$FIPS_EXIT_DIR/r7.heard" &
heard_pid=$!
sleep 0.5
python3 "$FIPS_EXIT_DIR/inject.py" 8.8.8.2 $C7V4 $C7
wait $heard_pid
[ "$(cat "$FIPS_EXIT_DIR/r7.heard")" = quiet ] || fail "A PACKET NOBODY ASKED FOR CAME IN THROUGH THE TUNNEL"
ok "the devices reach no other network of the router's, which is not changed, and nothing comes in unasked"

# The tunnel down: nothing of the devices' leaves, not by the router's own
# NAT either; the router's own traffic goes on.
stop_r7
# What the unit's ExecStopPost= runs: nothing changes with the kill switch.
r7 stopped --config "$cconf7" || fail "stopped"
ip netns exec r7 nft list chain inet fips_exit_client dns >/dev/null 2>&1 \
  || fail "stopped took the devices' DNS redirect away with the kill switch on"
r=$(seen d7 8.8.8.2)
[ "$r" = 172.30.7.7 ] && fail "THE DEVICE REACHED THE INTERNET AROUND THE EXIT WITH THE TUNNEL DOWN"
[ "$(seen r7 8.8.8.2)" = 172.30.7.7 ] || fail "the router's own traffic stopped with the tunnel"
r7 status --config "$cconf7" 2>/dev/null | grep -q "^Nothing of the devices' leaves around the exit until it is back" \
  || fail "status with the tunnel down: $(r7 status --config "$cconf7" 2>&1)"
start_r7
[ "$(seen d7 8.8.8.2)" = 8.8.8.1 ] || fail "the devices are not carried again once the daemon is back"
ok "with the daemon stopped nothing of the devices' leaves; started again, they are carried again"

# LAN_ACCESS: the router's other network, directly; and KILL_SWITCH=off. Set
# by a reload, as systemctl reload does it (SIGHUP, then up), which the
# daemon keeps: not the rules it started with.
r7conf "LAN_ACCESS=192.168.71.0/24\nKILL_SWITCH=off\n"
kill -HUP $client7_pid
r7 up --config "$cconf7" >/dev/null 2>>"$FIPS_EXIT_DIR/client7.log" || fail "up on a reload: $(cat "$FIPS_EXIT_DIR/client7.log")"
sleep 6 # past a round of the daemon's keeping
[ "$(seen d7 192.168.71.7)" = 192.168.70.7 ] || fail "LAN_ACCESS: not reached directly after a reload: $(seen d7 192.168.71.7) $(ip -n r7 rule)"
[ "$(seen d7 8.8.8.2)" = 8.8.8.1 ] || fail "LAN_ACCESS: the internet not through the exit"
stop_r7
[ "$(seen d7 8.8.8.2)" = 172.30.7.7 ] || fail "KILL_SWITCH=off: the devices did not use the router's own connection with the tunnel down"
# Their names: sent to a relay that is not there until the unit's
# ExecStopPost= takes that away, then by the router's own connection.
[ "$(ask_name d7 8.8.8.2)" = answered ] && fail "the devices' DNS was answered with the daemon stopped before stopped ran"
r7 stopped --config "$cconf7" || fail "stopped"
[ "$(ask_name d7 8.8.8.2)" = answered ] || fail "KILL_SWITCH=off: the devices' names did not go by the router's own connection with the daemon stopped"
r7 status --config "$cconf7" 2>/dev/null | grep -q "^With KILL_SWITCH=off, the devices' traffic, their names too, goes by the router's own connection" \
  || fail "status with KILL_SWITCH=off and the daemon stopped: $(r7 status --config "$cconf7" 2>&1)"
ok "LAN_ACCESS, set by a reload, lets the devices reach the router's other network; with KILL_SWITCH=off they use its own connection, and resolvers, while the daemon is stopped"

# down: the client's own, gone; someone else's rule, kept.
r7 down --config "$cconf7" >/dev/null || fail "down"
ip -n r7 rule | grep -E "^327(00|01|02):" | grep -v "to 10.99.0.0/16" | grep -q . && fail "down left a rule: $(ip -n r7 rule)"
ip -n r7 rule | grep -q "to 10.99.0.0/16" || fail "down took away someone else's rule"
ip -n r7 route show table 5171 | grep -q . && fail "down left routes in the table"
ip netns exec r7 nft list table inet fips_exit_client >/dev/null 2>&1 && fail "down left the firewall"
ip -n r7 link show fipsexitdns0 >/dev/null 2>&1 && fail "down left the relay's link"
[ -e /run/fips-exit-client.machine ] && fail "down left its state"
[ "$(seen d7 8.8.8.2)" = 172.30.7.7 ] || fail "after down the router does not carry its LAN by itself"
ok "down takes a network's routes, rules and firewall away, and leaves someone else's rule"
kill $whoami_pid $home_pid $dns_pid
"$here/fips-exit" remove router >/dev/null

# --- removal and teardown -----------------------------------------------------
"$here/fips-exit" remove phone-one >/dev/null
[ "$(ask c1 4 8.8.8.2 100)" = timeout ] || fail "removed client still passes"
[ "$(ask c2 4 8.8.8.2 100)" = 100 ] || fail "remaining client broke on removal"
ok "removing a client cuts it off and leaves the others"
# Its count went with it; the other client's is still there. And a client
# that is removed and put back at once starts at nothing: the daemon reads
# the list when it changes, not when the next packet comes.
ctl clients | grep -q "^client $C1 " && fail "A REMOVED CLIENT'S COUNT WAS KEPT: $(ctl clients)"
ctl clients | grep -q "^client $C2 [1-9]" || fail "the remaining client's count: $(ctl clients)"
"$here/fips-exit" remove phone-two >/dev/null
"$here/fips-exit" add $C2 phone-two >/dev/null
[ "$(ctl clients)" = "$(printf 'client %s 0 0\nok 1' $C2)" ] || fail "A CLIENT PUT BACK KEPT ITS OLD COUNT: $(ctl clients)"
legacy fx55667788 $C2
PATH="$FIPS_EXIT_DIR/bin:$PATH" "$here/fips-exit" down >/dev/null || fail "down with empty objects in ip's list of links"
ip link show fx55667788 >/dev/null 2>&1 && fail "down left an old fx tunnel device"
ip route show dev fipsexit0 | grep -q . && fail "routes left after down"
ip -6 rule show | grep -q "lookup 5170" && fail "rule left after down"
nft list table inet fips_exit >/dev/null 2>&1 && fail "table left after down"
ok "down removes everything"

# ================================ ACCESS=paid ==================================
# The same exit as a paid one: besides the clients on the list it carries the
# members of accounts, each for the bytes its account was granted. Nothing
# here sells anything; the accounts are made over the socket as a payment
# service would make them.
#
# This half also has fips's own firewall in front of the daemon, as fips
# ships it (packaging/common/fips.nft): what arrives on the mesh interface is
# dropped unless a drop-in admits it. A stand-in with the same rules, and
# neighbour discovery let through, because this "mesh" is a bridge. The
# script writes its drop-in beside it. The first half has no firewall at
# all, so that what is refused there is refused by the daemon.
fw="$FIPS_EXIT_DIR/fips"
mkdir -p "$fw/fips.d"
cat > "$fw/fips.nft" <<NFT
add table inet fips
flush table inet fips
table inet fips {
    chain inbound {
        type filter hook input priority 0; policy accept;
        iifname != "fips0" return
        ct state established,related accept
        meta nfproto ipv6 icmpv6 type { echo-request, nd-neighbor-solicit, nd-neighbor-advert } accept
        include "$fw/fips.d/*.nft"
        counter drop
    }
}
NFT
nft -f "$fw/fips.nft"
conf() { printf "WAN=wan\nFIPS_FIREWALL=$fw/fips.nft\nBLOCK_CIDRS=9.9.9.0/24\n$1" > "$FIPS_EXIT_DIR/config"; }
conf "ACCESS=nonsense\n"
"$here/fips-exit" up >/dev/null 2>&1 && fail "up accepted an ACCESS that is neither word"
"$here/fips-exit" down >/dev/null || fail "down was stopped by a config that up refuses"
conf "ACCESS=paid\n"
# The daemon reads ACCESS when it starts. This one was started without it and
# has no socket where the script looks: nothing may be opened for it.
out=$("$here/fips-exit" up 2>&1) && fail "up in paid mode went ahead without the daemon's socket"
case "$out" in *"does not answer on /run/fips-exit/control.sock"*) ;; *) fail "up without the socket said: $out" ;; esac
nft list table inet fips_exit >/dev/null 2>&1 && fail "a table was made for a daemon without a socket"
ok "paid mode is refused while the daemon was not started for it"

# As the unit starts it: the config as its environment, the socket in /run.
kill $daemon_pid
for i in 1 2 3 4 5 6 7 8 9 10; do ip link show fipsexit0 >/dev/null 2>&1 || break; sleep 0.2; done
mkdir -m 711 /run/fips-exit
sock=/run/fips-exit/control.sock
ACCESS=paid DNS_UPSTREAMS=8.8.8.2 "$daemon" --clients "$FIPS_EXIT_DIR/clients" --mesh-if fips0 --tun fipsexit0 2>>"$FIPS_EXIT_DIR/daemon.log" &
daemon_pid=$!
for i in 1 2 3 4 5 6 7 8 9 10; do ip link show fipsexit0 >/dev/null 2>&1 && break; sleep 0.2; done
ip netns exec inet python3 "$FIPS_EXIT_DIR/dns.py" &

# A host that is in the clients' range itself cannot route all of it to them.
ip addr add 100.70.0.1/24 dev wan
out=$("$here/fips-exit" up 2>&1) && fail "up in paid mode on a host inside 100.64.0.0/10"
case "$out" in *"100.70.0.1 on wan"*) ;; *) fail "up on such a host said: $out" ;; esac
ip addr del 100.70.0.1/24 dev wan
"$here/fips-exit" up >/dev/null
ip route show dev fipsexit0 | grep -q "^100.64.0.0/10 " || fail "routes in paid mode: $(ip route show dev fipsexit0)"
ip -6 rule show | grep "lookup 5170" | grep -q "fwmark 0x8000000/0x8000000" || fail "rule in paid mode: $(ip -6 rule show | grep 5170)"
case "$(ctl stat)" in "ok epoch="*" accounts=0 resolver=1 counts=0") ;; *) fail "stat: $(ctl stat)" ;; esac
[ "$(ctl clients)" = "ok 0" ] || fail "clients were counted without CLIENT_COUNTS: $(ctl clients)"
# What it opened in fips's firewall: the tunnel and the resolver, to this
# node's own address, from anyone. Admission is the daemon's alone now.
grep -qx "ip6 daddr $E ip6 nexthdr { 4, 41, 44 } accept" "$fw/fips.d/fips-exit.nft" || fail "drop-in: $(cat "$fw/fips.d/fips-exit.nft")"
grep -qx "ip6 daddr $E udp dport 53 accept" "$fw/fips.d/fips-exit.nft" || fail "drop-in: $(cat "$fw/fips.d/fips-exit.nft")"
ok "paid mode starts where the clients' range is free, and not where the host uses it"

# --- nobody is carried for being on the mesh ------------------------------------
[ "$(ask c3 4 8.8.8.2 100)" = timeout ] || fail "A NODE WITHOUT AN ACCOUNT WAS CARRIED"
[ "$(resolve c3 $C3 example.com)" = timeout ] || fail "a node without an account got DNS"
[ "$(ask c2 4 8.8.8.2 100)" = 100 ] || fail "a client on the list, in paid mode"
# A member of an account with nothing granted is known, and not carried.
[ "$(ctl "put empty 0 0 0 $C3")" = "ok $C3=v4" ] || fail "put: $(ctl "check $C3")"
[ "$(ask c3 4 8.8.8.2 100)" = timeout ] || fail "A MEMBER WAS CARRIED WITHOUT A GRANT"
[ "$(ctl "drop empty")" = ok ] || fail "drop"
[ "$(ctl "check $C3")" = "ok free v4" ] || fail "after drop: $(ctl "check $C3")"
ok "paid mode carries the clients on the list, and no node that has no account or no grant"

# --- the payment service: what the exit costs, for anyone on the mesh -----------
# It reads the same config, finds the exit's fips address itself, and answers
# there; the script has opened its port in fips's firewall, to that address.
# A node that is no client at all asks, and is told who it is.
http_get() { # netns path [Host header] -> status, then the body
  ip netns exec "$1" python3 -c '
import http.client, sys
c = http.client.HTTPConnection(sys.argv[1], 5170, timeout=4)
try:
    c.request("GET", sys.argv[2], headers={"Host": sys.argv[3]})
    r = c.getresponse(); print(r.status); sys.stdout.write(r.read().decode())
except OSError: print("unreachable")' $E "$2" "${3:-$NPUB.fips:5170}"
}
conf "ACCESS=nonsense\n"
"$payd" --config "$FIPS_EXIT_DIR/config" 2>&1 | grep -q "nothing to sell" || fail "the payment service on an exit that sells nothing"
conf "ACCESS=paid\nPRICE_MSAT_PER_GB=2000000\nPACKAGES=\"1gb:1GB:1500:30 5gb:5GB:6000:90\"\nCOUNTRY=CH\nADVERT_NAME=\"An exit\"\n"
# Which process is the payment service, systemd says (the unit's MainPID).
# Here a stand-in for systemctl says it: the service this test started
# (payd.pid), and none while it is stopped. Anything else it is asked goes
# to the real one.
mkdir "$FIPS_EXIT_DIR/systemd"
cat > "$FIPS_EXIT_DIR/systemd/systemctl" <<SH
#!/bin/sh
if [ "\$*" = "show -p MainPID --value fips-exit-payd.service" ]; then
  cat "$FIPS_EXIT_DIR/payd.pid" 2>/dev/null || echo 0
else
  exec $(command -v systemctl || echo false) "\$@"
fi
SH
chmod +x "$FIPS_EXIT_DIR/systemd/systemctl"
PATH="$FIPS_EXIT_DIR/systemd:$PATH"
# Nothing listens on the port yet, so it is not opened: whatever else might
# listen there is not for the mesh.
grep -q "dport 5170" "$fw/fips.d/fips-exit.nft" && fail "THE PAYMENT PORT WAS OPENED WITH NO SERVICE BEHIND IT"
nc_listener() { # [name]: a process that listens on the port, called that
  python3 -c '
import ctypes, socket, sys, time
if sys.argv[1:]: ctypes.CDLL(None).prctl(15, sys.argv[1].encode(), 0, 0, 0)
s = socket.socket(socket.AF_INET6); s.bind(("::", 5170)); s.listen(1); time.sleep(30)' "$@" &
}
nc_listener; other=$!
sleep 0.3
"$here/fips-exit" up >/dev/null
grep -q "dport 5170" "$fw/fips.d/fips-exit.nft" && fail "THE PAYMENT PORT WAS OPENED FOR SOMETHING THAT IS NOT THE SERVICE"
kill $other; wait $other 2>/dev/null || true
# Nor for a process that calls itself the service, while the service is
# stopped, or runs and has not bound yet (anyone can bind the port first,
# and the service then fails): what the service is, systemd says.
nc_listener fips-exit-payd; other=$!
sleep 0.3
grep -q fips-exit-payd /proc/$other/comm || fail "test setup: the impostor's name is $(cat /proc/$other/comm)"
"$here/fips-exit" up >/dev/null
grep -q "dport 5170" "$fw/fips.d/fips-exit.nft" && fail "THE PAYMENT PORT WAS OPENED FOR A PROCESS THAT CALLS ITSELF THE SERVICE"
sleep 60 & unbound=$!
echo $unbound > "$FIPS_EXIT_DIR/payd.pid"
"$here/fips-exit" up >/dev/null
grep -q "dport 5170" "$fw/fips.d/fips-exit.nft" && fail "THE PAYMENT PORT WAS OPENED TO ANOTHER PROCESS WHILE THE SERVICE HAD NOT BOUND"
kill $other $unbound; wait $other $unbound 2>/dev/null || true
rm "$FIPS_EXIT_DIR/payd.pid"
ok "the payment port is opened for the service alone, not for whatever calls itself that"
mkdir -p /run/fips-exit-payd "$FIPS_EXIT_DIR/state"
echo $NPUB > "$FIPS_EXIT_DIR/fips.pub"
# Without the node's npub, or with another node's, the service does not start:
# the npub is the way to it.
"$payd" --config "$FIPS_EXIT_DIR/config" --pub "$FIPS_EXIT_DIR/none.pub" --state "$FIPS_EXIT_DIR/state" 2>&1 \
  | grep -q "has no npub" || fail "the payment service started without the node's npub"
echo npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl > "$FIPS_EXIT_DIR/other.pub"
"$payd" --config "$FIPS_EXIT_DIR/config" --pub "$FIPS_EXIT_DIR/other.pub" --state "$FIPS_EXIT_DIR/state" 2>&1 \
  | grep -q "is not this node" || fail "the payment service started with another node's npub"
start_payd() {
  "$payd" --config "$FIPS_EXIT_DIR/config" --pub "$FIPS_EXIT_DIR/fips.pub" --state "$FIPS_EXIT_DIR/state" \
    2>>"$FIPS_EXIT_DIR/payd.log" &
  payd_pid=$!
  echo $payd_pid > "$FIPS_EXIT_DIR/payd.pid"
}
start_payd
# As the service's unit does when it has started: `up`, which waits for it to listen.
"$here/fips-exit" up >/dev/null
grep -qx "ip6 daddr $E tcp dport 5170 accept" "$fw/fips.d/fips-exit.nft" || fail "the payment port in fips's firewall: $(cat "$fw/fips.d/fips-exit.nft")"
"$here/fips-exit" status | grep -q "payment service fips-exit-payd: answering on port 5170" || fail "status: $("$here/fips-exit" status)"
r=$(http_get c3 /v1/terms)
[ "${r%%
*}" = 200 ] || fail "the terms from the mesh: $r $(cat "$FIPS_EXIT_DIR/payd.log")"
printf '%s' "${r#*
}" | python3 -c '
import json, sys
t = json.load(sys.stdin)
assert t["version"] == 1, t
assert t["you"] == {"address": sys.argv[1], "package": None}, t["you"]
assert t["exit"] == {"npub": sys.argv[3], "address": sys.argv[2], "name": "An exit", "about": "", "country": "CH"}, t["exit"]
assert t["price_msat_per_gb"] == 2000000 and t["methods"] == [] and t["mints"] == [], t
assert [p["id"] for p in t["packages"]] == ["1gb", "5gb"] and t["packages"][1]["bytes"] == 5000000000, t' $C3 $E $NPUB \
  || fail "the terms said: ${r#*
}"
r=$(http_get c3 /)
case "$r" in "200
"*"<title>An exit</title>"*"5 GB"*"You are <code>$C3</code>"*) ;; *) fail "the page: $r" ;; esac
[ "$(http_get c3 /v1/terms "evil.example")" = "421
not this exit's name" ] || fail "a request for another name: $(http_get c3 /v1/terms evil.example)"
# Nor its bare address: that is reached only by way of the npub.
[ "$(http_get c3 /v1/terms "[$E]:5170" | head -1)" = 421 ] || fail "a request by the bare address was answered"
ok "the payment service tells any node on the mesh what the exit costs, and who it is"

# --- a package the operator gives away, kept by the payment service -------------
# The service keeps it, and keeps the daemon's account for it as it says:
# the member is carried, counted, cut off when it is used up, carried again
# when it is topped up, and nothing is lost when the daemon or the service
# starts again.
account_of() { ctl usage | awk -v p="$1" '$2 == p { print $3, $4, $5 }'; }
wait_for() { # a shell condition, for up to ten seconds
  for i in $(seq 40); do eval "$1" && return 0; sleep 0.25; done; return 1
}
out=$("$here/fips-exit" grant 400 0 $C3 a test package) || fail "grant: $out"
package=$(printf '%s\n' "$out" | awk '$1 == "package" { print $2 }')
key=$(printf '%s\n' "$out" | awk '$1 == "key" { print $2 }')
[ ${#key} = 64 ] || fail "grant said: $out"
wait_for '[ -n "$(account_of $package)" ]' || fail "the package was not put in the daemon: $(ctl usage) $(tail -3 "$FIPS_EXIT_DIR/payd.log")"
for i in 1 2 3; do
  [ "$(ask c3 4 8.8.8.2 100)" = 100 ] || fail "exchange $i of a package's member"
done
[ "$(ask c3 4 8.8.8.2 100)" = timeout ] || fail "A PACKAGE'S MEMBER WAS CARRIED PAST ITS BYTES"
wait_for '"$here/fips-exit" packages | grep -q "^$package  *used-up"' || fail "packages: $("$here/fips-exit" packages)"
wait_for '[ -z "$(account_of $package)" ]' || fail "a used-up package was not dropped from the daemon"
r=$(http_get c3 /v1/terms)
printf '%s' "${r#*
}" | python3 -c '
import json, sys
p = json.load(sys.stdin)["you"]["package"]
assert p["id"] == sys.argv[1] and p["standing"] == "used-up" and p["bytes_left"] == 0 and p["members"] == 1, p' $package \
  || fail "the terms for a member: ${r#*
}"
"$here/fips-exit" top-up $package 10000 >/dev/null || fail "top-up"
wait_for '[ -n "$(account_of $package)" ]' || fail "a topped-up package was not put again"
[ "$(ask c3 4 8.8.8.2 100)" = 100 ] || fail "a member after a top-up"
ok "a package given away is carried, counted, cut off when used up, and carried again when topped up"

# The daemon starts again, empty: the service puts the package back, with
# what it had used when it last asked, every two seconds. (What was used
# after that and before the daemon stopped is forgiven: a few seconds.)
sleep 3
used_before=$(account_of $package | awk '{ print $2 + $3 }')
kill $daemon_pid; wait $daemon_pid 2>/dev/null || true
for i in 1 2 3 4 5 6 7 8 9 10; do ip link show fipsexit0 >/dev/null 2>&1 || break; sleep 0.2; done
ACCESS=paid DNS_UPSTREAMS=8.8.8.2 "$daemon" --clients "$FIPS_EXIT_DIR/clients" --mesh-if fips0 --tun fipsexit0 2>>"$FIPS_EXIT_DIR/daemon.log" &
daemon_pid=$!
for i in 1 2 3 4 5 6 7 8 9 10; do ip link show fipsexit0 >/dev/null 2>&1 && break; sleep 0.2; done
"$here/fips-exit" up >/dev/null
wait_for '[ -n "$(account_of $package)" ]' || fail "THE PACKAGE WAS NOT PUT BACK AFTER THE DAEMON STARTED AGAIN"
used_after=$(account_of $package | awk '{ print $2 + $3 }')
[ "$used_after" -ge "$used_before" ] || fail "what the package had used was lost: $used_before, then $used_after"
[ "$(ask c3 4 8.8.8.2 100)" = 100 ] || fail "a member after the daemon started again"
# The service starts again: its packages are kept.
kill $payd_pid; wait $payd_pid 2>/dev/null || true
start_payd
"$here/fips-exit" up >/dev/null
wait_for '"$here/fips-exit" packages 2>/dev/null | grep -q "^$package  *live .*a test package"' \
  || fail "the package after the service started again: $("$here/fips-exit" packages 2>&1)"
ok "nothing is lost when the daemon or the payment service starts again"

# --- a package managed with its key, over the mesh --------------------------------
# Whoever holds the key sees the package and takes members out of it; a
# device is put in by itself alone, with the key, and can always take itself
# out.
http_post() { # netns path json -> status, then the body
  # Each step may wait 90 s, as fips-exit-pay's own purchases do: an order
  # waits for the mint's turn, which the service's background work (paying
  # out, invoices it watches, open orders) holds for seconds at a time, on
  # a busy runner longer than 4 s, and longer still just after a start.
  # Every use here expects an answer, so the wait costs nothing when it
  # comes.
  ip netns exec "$1" python3 -c '
import http.client, sys
c = http.client.HTTPConnection(sys.argv[1], 5170, timeout=90)
try:
    c.request("POST", sys.argv[2], body=sys.argv[3], headers={"Host": sys.argv[4], "Content-Type": "application/json"})
    r = c.getresponse(); print(r.status); sys.stdout.write(r.read().decode())
except OSError: print("unreachable")' $E "$2" "$3" "$NPUB.fips:5170"
}
status_of() { printf '%s\n' "$1" | head -1; }
r=$(http_post c1 /v1/package "{\"key\": \"$key\"}")
[ "$(status_of "$r")" = 200 ] || fail "the package by its key: $r"
printf '%s' "$r" | tail -n +2 | grep -q "\"name\":\"$C3\"" || fail "the package's members: $r"
[ "$(status_of "$(http_post c1 /v1/package "{\"key\": \"$(printf '0%.0s' $(seq 64))\"}")")" = 403 ] || fail "a wrong key was not refused"
# c1, which is nobody's, puts itself in with the key: carried.
r=$(http_post c1 /v1/package/members "{\"key\": \"$key\", \"add\": [\"$C1\"]}")
[ "$(status_of "$r")" = 200 ] || fail "c1 adding itself: $r"
wait_for '[ "$(ask c1 4 8.8.8.2 100)" = 100 ]' || fail "a member added with the key is not carried"
# Another package, whose holder would put c1 in it: refused, since only c1
# puts itself anywhere; c1 itself, with that key, moves.
out=$("$here/fips-exit" grant 1MB 0 $C2 another) || fail "grant: $out"
other_key=$(printf '%s\n' "$out" | awk '$1 == "key" { print $2 }')
other_package=$(printf '%s\n' "$out" | awk '$1 == "package" { print $2 }')
r=$(http_post c2 /v1/package/members "{\"key\": \"$other_key\", \"add\": [\"$C1\"]}")
[ "$(status_of "$r")" = 403 ] || fail "A KEY HOLDER PUT ANOTHER DEVICE IN ITS PACKAGE: $r"
r=$(http_post c1 /v1/package/members "{\"key\": \"$other_key\", \"add\": [\"$C1\"]}")
[ "$(status_of "$r")" = 200 ] || fail "c1 moving itself: $r"
# And out, with no key at all: not carried.
r=$(http_post c1 /v1/leave "{}")
[ "$(status_of "$r")" = 200 ] && printf '%s' "$r" | grep -q '"left":"p' || fail "leave: $r"
wait_for '[ "$(ctl "check $C1")" = "ok free v4" ]' || fail "after leave: $(ctl "check $C1")"
[ "$(ask c1 4 8.8.8.2 100)" = timeout ] || fail "A DEVICE THAT LEFT ITS PACKAGE WAS CARRIED"
# What another site's page would send: refused.
ip netns exec c1 python3 -c '
import http.client, sys
c = http.client.HTTPConnection(sys.argv[1], 5170, timeout=4)
c.request("POST", "/leave", body="", headers={"Host": sys.argv[2], "Content-Type": "application/x-www-form-urlencoded", "Origin": "http://evil.example"})
print(c.getresponse().status)' $E "$NPUB.fips:5170" | grep -qx 403 || fail "a form from another site was taken"
"$here/fips-exit" revoke $other_package >/dev/null || fail "revoke the other package"
ok "a package's key shows who is in it; a device puts itself in, or leaves, and nobody else moves it"

"$here/fips-exit" revoke $package >/dev/null || fail "revoke"
wait_for '[ -z "$(account_of $package)" ]' || fail "a revoked package was not dropped"
[ "$(ask c3 4 8.8.8.2 100)" = timeout ] || fail "A REVOKED PACKAGE'S MEMBER WAS CARRIED"
[ "$(ctl "check $C3")" = "ok free v4" ] || fail "after revoke: $(ctl "check $C3")"
"$here/fips-exit" grant 1GB 0 2001:db8::1 >/dev/null 2>&1 && fail "a package for an address that is not a fips address"
ok "a revoked package's member is not carried"

# --- a package bought with a token, over the mesh -----------------------------------
# A real Cashu mint in the exit's namespace, with a Lightning backend that
# pays itself. The exit names it, and tokens of it arrive in the service's
# wallet: a node that is nobody's pays, and is carried.
mint="$here/payd/target/debug/fips-exit-test-mint"
[ -x "$mint" ] || fail "build the test mint first: cargo build --manifest-path payd/Cargo.toml -p fips-exit-test-mint"
MINT=http://127.0.0.1:3338
"$mint" serve 127.0.0.1:3338 > "$FIPS_EXIT_DIR/mint.out" 2>"$FIPS_EXIT_DIR/mint.log" &
mint_pid=$!
wait_for 'grep -qx "$MINT" "$FIPS_EXIT_DIR/mint.out"' || fail "the test mint did not start: $(cat "$FIPS_EXIT_DIR/mint.log")"
token() { "$mint" token $MINT "$1" || fail "no token of $1 sat from the test mint"; }
sells() { conf "ACCESS=paid\nPRICE_MSAT_PER_GB=2000000\nPACKAGES=\"$1\"\nCOUNTRY=CH\nADVERT_NAME=\"An exit\"\n$2"; }
# What the advert would say of the exit's terms: what the script is told by
# the service, written as the advert's tags. (The advert itself is signed
# with the node's key, which this exit of a test has none of.)
advert_terms() {
  python3 -I -c '
import importlib.machinery, importlib.util, json, sys
loader = importlib.machinery.SourceFileLoader("fips_exit", sys.argv[1])
x = importlib.util.module_from_spec(importlib.util.spec_from_loader("fips_exit", loader))
loader.exec_module(x)
terms = x.offered()
advert = {"access": "paid" if terms else "allow-list", "name": "", "about": "", "expires": 1003600, "terms": terms}
print(json.dumps(x.advert_tags(advert, 1000000)))' "$here/fips-exit"
}
restart_payd() { kill $payd_pid; wait $payd_pid 2>/dev/null || true; start_payd; "$here/fips-exit" up >/dev/null; }
# Without a mint named, nothing is sold, and the advert does not say paid.
advert_terms | grep -q '\["access", "allow-list"\]' || fail "the advert of an exit that sells nothing: $(advert_terms)"
r=$(http_post c1 /v1/orders '{"package": "1gb", "token": "cashuBabc"}')
[ "$(status_of "$r")" = 503 ] || fail "an order on an exit that names no mint: $r"
sells "tiny:30000:8:1 1gb:1GB:1500:30" "MINTS=$MINT\n"
restart_payd
wait_for 'http_get c1 /v1/terms | grep -q "\"methods\":\[\"cashu\",\"bolt11\",\"onchain\"\]"' \
  || fail "the service does not take tokens, invoices and the chain: $(http_get c1 /v1/terms) $(tail -5 "$FIPS_EXIT_DIR/payd.log")"
http_get c1 / | grep -q '<form method="post" action="/buy">' || fail "the page does not sell"
[ "$(ask c1 4 8.8.8.2 100)" = timeout ] || fail "c1 was carried before it paid"
t=$(token 8)
r=$(http_post c1 /v1/orders "{\"package\": \"tiny\", \"token\": \"$t\"}")
[ "$(status_of "$r")" = 200 ] || fail "buying with a token: $r $(tail -5 "$FIPS_EXIT_DIR/payd.log")"
bought=$(printf '%s' "$r" | tail -n +2 | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["paid_sat"] == 8 and d["again"] is False and d["added"] is False, d
assert d["package"]["you"] is True and d["package"]["bytes_left"] == 30000 and len(d["key"]) == 64, d
print(d["package"]["id"], d["key"])') || fail "what was bought: $r"
bought_key=${bought#* }; bought=${bought% *}
wait_for '[ "$(ask c1 4 8.8.8.2 100)" = 100 ]' || fail "A NODE THAT PAID IS NOT CARRIED: $(ctl usage) $(tail -5 "$FIPS_EXIT_DIR/payd.log")"
# The token is one purchase: not a second for someone else, and for its buyer
# the same again, with a new key for the package.
[ "$(status_of "$(http_post c3 /v1/orders "{\"package\": \"tiny\", \"token\": \"$t\"}")")" = 409 ] || fail "A TOKEN WAS TAKEN TWICE"
r=$(http_post c1 /v1/orders "{\"package\": \"tiny\", \"token\": \"$t\"}")
[ "$(status_of "$r")" = 200 ] && printf '%s' "$r" | grep -q '"again":true' || fail "the same token from its buyer: $r"
[ "$(status_of "$(http_post c1 /v1/package "{\"key\": \"$bought_key\"}")")" = 403 ] || fail "the key before the new one still opened the package"
# A token worth less than the price is not taken, and buys nothing.
[ "$(status_of "$(http_post c3 /v1/orders "{\"package\": \"tiny\", \"token\": \"$(token 7)\"}")")" = 402 ] || fail "a token of 7 sat for 8"
[ "$(ask c3 4 8.8.8.2 100)" = timeout ] || fail "A NODE THAT DID NOT PAY WAS CARRIED"
# A client on the operator's list is carried as it is, and is sold nothing:
# the daemon says who it is. Its token is not touched, and buys for another.
t=$(token 8)
r=$(http_post c2 /v1/orders "{\"package\": \"tiny\", \"token\": \"$t\"}")
[ "$(status_of "$r")" = 409 ] && printf '%s' "$r" | grep -q '"code":"listed"' || fail "a client on the list was sold a package: $r"
r=$(http_post c3 /v1/orders "{\"package\": \"tiny\", \"token\": \"$t\"}")
[ "$(status_of "$r")" = 200 ] || fail "a token that was refused untouched did not buy afterwards: $r"
also=$(printf '%s' "$r" | tail -n +2 | python3 -c 'import json, sys; print(json.load(sys.stdin)["package"]["id"])')
wait_for '[ "$(ask c3 4 8.8.8.2 100)" = 100 ]' || fail "the second node that paid is not carried"
# What the operator sees of it, and what the advert says now.
"$here/fips-exit" wallet | grep -Eq "^ +16 sat +0 sat +16 sat +0 sat +reached +yes +yes +$MINT\$" || fail "wallet: $("$here/fips-exit" wallet)"
"$here/fips-exit" orders | grep -Eq "^o[0-9a-f]{16} +paid .* 8 sat +8 sat +0 +tiny +$bought +$C1\$" || fail "orders: $("$here/fips-exit" orders)"
[ "$("$here/fips-exit" orders | grep -c " paid ")" = 2 ] || fail "orders: $("$here/fips-exit" orders)"
"$here/fips-exit" packages | grep -q "^$bought  *live .*bought: tiny" || fail "packages: $("$here/fips-exit" packages)"
"$here/fips-exit" status | grep -q "tokens of $MINT: reached, holds 16 sat, and gives Lightning invoices, and takes payments on the chain" || fail "status: $("$here/fips-exit" status)"
advert_terms | python3 -c '
import json, sys
tags = json.load(sys.stdin)
for tag in (["access", "paid"], ["price", "2000000"], ["pay", "cashu", "bolt11", "onchain"], ["port", "5170"], ["mint", sys.argv[1]],
            ["package", "tiny", "30000", "8", "1"], ["package", "1gb", "1000000000", "1500", "30"]):
    assert tag in tags, (tag, tags)' $MINT || fail "the advert of an exit that sells: $(advert_terms)"
ok "a token of the exit's mint buys a package over the mesh: once, for its price, and its buyer is carried"

# --- a package bought with Lightning, over the mesh ----------------------------------
# The mint gives the invoice, and from here on it is paid when this test says
# so. c3, which is in the package it bought with a token, asks for another.
"$mint" hold $MINT || fail "the test mint does not hold its invoices"
http_get c3 / | grep -q '<button>Pay with Lightning</button>' || fail "the page does not sell for an invoice"
r=$(http_post c3 /v1/orders '{"package": "tiny", "method": "bolt11"}')
[ "$(status_of "$r")" = 201 ] || fail "asking for an invoice: $r $(tail -5 "$FIPS_EXIT_DIR/payd.log")"
order=$(printf '%s' "$r" | tail -n +2 | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["state"] == "waiting" and d["method"] == "bolt11" and d["sat"] == 8 and d["request"].startswith("lnbc80n1"), d
assert "key" not in d and "package" not in d, d
print(d["order"], d["request"])') || fail "the order: $r"
invoice=${order#* }; order=${order% *}
# The order is its buyer's, and it waits: nothing is granted for an invoice.
[ "$(status_of "$(http_get c1 /v1/orders/$order)")" = 404 ] || fail "ANOTHER NODE SAW AN ORDER THAT IS NOT ITS OWN"
http_get c3 /v1/orders/$order | grep -q '"state":"waiting"' || fail "the order while it waits: $(http_get c3 /v1/orders/$order)"
http_get c3 /order/$order | grep -q '<svg class="qr"' || fail "the order's page shows no code to pay by"
[ "$(status_of "$(http_post c3 /v1/orders/$order/key '{}')")" = 409 ] || fail "a key was given for an order that is not paid"
"$here/fips-exit" orders | grep -Eq "^$order +open +invoice " || fail "orders: $("$here/fips-exit" orders)"
[ "$(ctl "check $C3")" = "ok member $also v4" ] || fail "c3 before it paid the invoice: $(ctl "check $C3")"
# Somebody pays it: the mint is asked, the wallet mints, the package is there.
"$mint" pay $MINT "$invoice" || fail "the test mint did not take the payment"
wait_for 'http_get c3 /v1/orders/$order | grep -q "\"state\":\"paid\""' \
  || fail "AN INVOICE THAT WAS PAID BOUGHT NOTHING: $(http_get c3 /v1/orders/$order) $(tail -5 "$FIPS_EXIT_DIR/payd.log")"
via=$(http_get c3 /v1/orders/$order | tail -n +2 | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["paid_sat"] == 8 and d["added"] is False and "request" not in d, d
print(d["package"]["id"])') || fail "the order once it is paid: $(http_get c3 /v1/orders/$order)"
wait_for '[ "$(ctl "check $C3")" = "ok member $via v4" ]' || fail "who paid an invoice is not in its package: $(ctl "check $C3")"
[ "$(ask c3 4 8.8.8.2 100)" = 100 ] || fail "A NODE THAT PAID AN INVOICE IS NOT CARRIED"
http_get c3 /order/$order | grep -q "Paid: 8 sat arrived, and tiny is package $via" || fail "the order's page once it is paid"
# Nobody was shown the package's key: its buyer asks for one, and nobody else.
[ "$(status_of "$(http_post c1 /v1/orders/$order/key '{}')")" = 404 ] || fail "ANOTHER NODE WAS GIVEN A KEY"
r=$(http_post c3 /v1/orders/$order/key '{}')
[ "$(status_of "$r")" = 200 ] || fail "a key for what an invoice bought: $r"
via_key=$(printf '%s' "$r" | tail -n +2 | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["package"]["id"] == sys.argv[1] and d["package"]["you"] is True and len(d["key"]) == 64, d
print(d["key"])' $via) || fail "the key: $r"
[ "$(status_of "$(http_post c1 /v1/package "{\"key\": \"$via_key\"}")")" = 200 ] || fail "the key that was given opens nothing"
# As the page's form asks: on to the order's page. And not from another site.
ip netns exec c1 python3 -c '
import http.client, sys
def post(origin):
    # As http_post: an invoice waits for the turn of the mint.
    c = http.client.HTTPConnection(sys.argv[1], 5170, timeout=90)
    c.request("POST", "/buy", body="package=tiny&method=bolt11",
              headers={"Host": sys.argv[2], "Content-Type": "application/x-www-form-urlencoded", "Origin": origin})
    r = c.getresponse()
    return r.status, r.getheader("Location") or ""
status, at = post("http://" + sys.argv[2])
assert status == 303 and at.startswith("/order/o"), (status, at)
assert post("http://evil.example")[0] == 403' $E "$NPUB.fips:5170" || fail "the page's form for an invoice"
"$here/fips-exit" orders | grep -Eq "^$order +paid +invoice .* 8 sat +8 sat +0 +tiny +$via +$C3\$" || fail "orders: $("$here/fips-exit" orders)"
"$here/fips-exit" wallet | grep -Eq "^ +24 sat +0 sat +24 sat +0 sat +reached +yes +yes +$MINT\$" || fail "wallet: $("$here/fips-exit" wallet)"
ok "an invoice of the exit's mint buys a package over the mesh: when it is paid, for its buyer alone"

# --- what leaves the wallet, on the operator's word ---------------------------------
# A token out of the wallet is ecash like any other. Its text alone is printed.
out=$("$here/fips-exit" wallet token 8 2>/dev/null) || fail "a token out of the wallet: $("$here/fips-exit" wallet token 8 2>&1)"
case "$out" in cashu*) ;; *) fail "what was handed out is not a token: $out";; esac
"$here/fips-exit" wallet tokens | grep -qF "$out" || fail "the token handed out is not among those that are out: $("$here/fips-exit" wallet tokens)"
"$here/fips-exit" wallet | grep -Eq "^ +16 sat +0 sat +24 sat +8 sat +reached +yes +yes +$MINT\$" || fail "the wallet after a token left it: $("$here/fips-exit" wallet)"
# Whoever has it redeems it: here it buys c1 another package of this exit.
r=$(http_post c1 /v1/orders "{\"package\": \"tiny\", \"token\": \"$out\"}")
[ "$(status_of "$r")" = 200 ] || fail "a token out of the wallet did not buy: $r"
more=$(printf '%s' "$r" | tail -n +2 | python3 -c 'import json, sys; print(json.load(sys.stdin)["package"]["id"])')
"$here/fips-exit" wallet tokens | grep -q "^(none" || fail "a token that was redeemed is still out: $("$here/fips-exit" wallet tokens)"
# One that nobody has yet is taken back, and is worth nothing after.
lost=$("$here/fips-exit" wallet token 4 2>/dev/null) || fail "a second token"
name=$("$here/fips-exit" wallet tokens | awk 'NR == 1 { print $1 }')
"$here/fips-exit" wallet take-back "$name" | grep -q "^4 sat are the wallet's again" || fail "taking a token back"
r=$(status_of "$(http_post c3 /v1/orders "{\"package\": \"tiny\", \"token\": \"$lost\"}")")
[ "$r" = 200 ] && fail "A TOKEN THAT WAS TAKEN BACK BOUGHT SOMETHING"
[ "$r" = unreachable ] && fail "a token that was taken back: the service did not answer"
# An invoice is paid out of the wallet, once, and what it cost is written down.
invoice=$("$mint" invoice 5) || fail "no invoice to pay"
"$here/fips-exit" wallet pay "$invoice" --yes > "$FIPS_EXIT_DIR/pay.out" 2>&1 || fail "paying an invoice out of the wallet: $(cat "$FIPS_EXIT_DIR/pay.out")"
grep -q "^This pays 5 sat out of the wallet at $MINT" "$FIPS_EXIT_DIR/pay.out" && grep -q "^paid: 5 sat, for a fee of 1 sat" "$FIPS_EXIT_DIR/pay.out" \
  || fail "what paying said: $(cat "$FIPS_EXIT_DIR/pay.out")"
"$here/fips-exit" wallet pay "$invoice" --yes >/dev/null 2>&1 && fail "AN INVOICE WAS PAID TWICE"
"$here/fips-exit" wallet pay "$("$mint" invoice 5)" < /dev/null >/dev/null 2>&1 && fail "AN INVOICE WAS PAID WITHOUT THE OPERATOR SAYING SO"
"$here/fips-exit" wallet pay "$("$mint" invoice 5000)" --yes >/dev/null 2>&1 && fail "MORE THAN THE WALLET HOLDS WAS PAID"
# A BOLT12 offer that names no amount is paid what is said, and again: an
# offer is made to be paid again.
offer=$("$mint" offer) || fail "no offer to pay"
"$here/fips-exit" wallet pay "$offer" --yes >/dev/null 2>&1 && fail "AN OFFER WAS PAID WITHOUT AN AMOUNT"
"$here/fips-exit" wallet pay "$offer" --sat 2 --yes > "$FIPS_EXIT_DIR/offer.out" 2>&1 || fail "paying an offer out of the wallet: $(cat "$FIPS_EXIT_DIR/offer.out")"
grep -q "^This pays 2 sat out of the wallet at $MINT" "$FIPS_EXIT_DIR/offer.out" && grep -q "^paid: 2 sat" "$FIPS_EXIT_DIR/offer.out" \
  || fail "what paying an offer said: $(cat "$FIPS_EXIT_DIR/offer.out")"
"$here/fips-exit" wallet pay "$offer" --sat 1 --yes >/dev/null 2>&1 || fail "AN OFFER WAS NOT PAID AGAIN"
"$here/fips-exit" wallet out > "$FIPS_EXIT_DIR/out.out"
grep -Eq "^w[0-9a-f]{16} +done +.* invoice +5 sat +6 sat +lnbc" "$FIPS_EXIT_DIR/out.out" \
  && grep -Eq "^w[0-9a-f]{16} +done +.* token +8 sat +8 sat " "$FIPS_EXIT_DIR/out.out" \
  && grep -Eq "^w[0-9a-f]{16} +back +.* token +4 sat +0 sat " "$FIPS_EXIT_DIR/out.out" \
  && grep -Eq "^w[0-9a-f]{16} +done +.* invoice +2 sat +3 sat +lno1" "$FIPS_EXIT_DIR/out.out" \
  && grep -Eq "^w[0-9a-f]{16} +done +.* invoice +1 sat +2 sat +lno1" "$FIPS_EXIT_DIR/out.out" \
  && [ "$(grep -Ec '^w[0-9a-f]{16} ' "$FIPS_EXIT_DIR/out.out")" = 5 ] || fail "what left the wallet: $(cat "$FIPS_EXIT_DIR/out.out")"
# What it holds is what was sold, less what left it.
"$here/fips-exit" wallet | grep -Eq "^ +13 sat +0 sat +32 sat +19 sat +reached +yes +yes +$MINT\$" || fail "the wallet after all that: $("$here/fips-exit" wallet)"
"$here/fips-exit" wallet sweep 2>&1 | grep -q "SWEEP_TO is not set" || fail "sending on with nowhere to send to: $("$here/fips-exit" wallet sweep 2>&1)"
# A wallet that holds as much as it may sells nothing more.
sells "tiny:30000:8:1 1gb:1GB:1500:30" "MINTS=$MINT\nWALLET_CAP=10\n"
restart_payd
# Reached, and full: the terms name no way to pay before the mint is reached
# either.
wait_for '"$here/fips-exit" wallet | grep -q "reached .*FULL: nothing is sold here"' || fail "the wallet is not full, or not reached: $("$here/fips-exit" wallet)"
http_get c1 /v1/terms | grep -q '"methods":\[\]' || fail "a full wallet goes on selling: $(http_get c1 /v1/terms)"
r=$(http_post c3 /v1/orders "{\"package\": \"tiny\", \"token\": \"$(token 8)\"}")
[ "$(status_of "$r")" = 503 ] && printf '%s' "$r" | grep -q '"code":"wallet-full"' || fail "a token for a full wallet: $r $(tail -8 "$FIPS_EXIT_DIR/payd.log")"
r=$(http_post c3 /v1/orders '{"package": "tiny", "method": "bolt11"}')
[ "$(status_of "$r")" = 503 ] && printf '%s' "$r" | grep -q '"code":"wallet-full"' || fail "an invoice for a full wallet: $r"
"$here/fips-exit" wallet | grep -q "FULL: nothing is sold here" && "$here/fips-exit" wallet | grep -q "It may hold 10 sat at a mint" \
  || fail "the wallet does not say that it is full: $("$here/fips-exit" wallet)"
"$here/fips-exit" status | grep -q "FULL (WALLET_CAP)" || fail "status does not say that the wallet is full: $("$here/fips-exit" status)"
sells "tiny:30000:8:1 1gb:1GB:1500:30" "MINTS=$MINT\n"
restart_payd
wait_for 'http_get c1 /v1/terms | grep -q "\"methods\":\[\"cashu\",\"bolt11\",\"onchain\"\]"' || fail "the wallet with room again does not sell"
ok "a token and an invoice leave the wallet on the operator's word, are written down, and a full wallet sells nothing"

# --- a package bought with bitcoin on the chain, over the mesh ------------------------
# The mint gives an address, and what arrives there is what this test says.
# It buys at the package's rate as it arrives: half the price, half of it.
wait_slowly() { # a shell condition, for up to fifty seconds: the chain is asked about seldom
  for i in $(seq 100); do eval "$1" && return 0; sleep 0.5; done; return 1
}
http_get c1 / | grep -q '<button>Pay on the chain</button>' || fail "the page does not sell for bitcoin on the chain"
were=$("$here/fips-exit" packages | grep -c "bought: tiny")
r=$(http_post c1 /v1/orders '{"package": "tiny", "method": "onchain"}')
[ "$(status_of "$r")" = 201 ] || fail "asking for an address: $r $(tail -5 "$FIPS_EXIT_DIR/payd.log")"
chain=$(printf '%s' "$r" | tail -n +2 | python3 -c '
import json, sys, time
d = json.load(sys.stdin)
assert d["state"] == "waiting" and d["method"] == "onchain" and d["sat"] == 8 and d["request"].startswith("bcrt1"), d
assert 172000 < d["expires"] - time.time() <= 172800 and "key" not in d and "package" not in d, d
print(d["order"], d["request"])') || fail "the order: $r"
address=${chain#* }; chain=${chain% *}
[ "$(status_of "$(http_get c3 /v1/orders/$chain)")" = 404 ] || fail "ANOTHER NODE SAW AN ORDER THAT IS NOT ITS OWN"
http_get c1 /order/$chain > "$FIPS_EXIT_DIR/chain.out"
grep -q '<svg class="qr"' "$FIPS_EXIT_DIR/chain.out" && grep -q "<a href=\"bitcoin:$address?amount=0.00000008\">" "$FIPS_EXIT_DIR/chain.out" \
  && grep -q "<code>$address</code>" "$FIPS_EXIT_DIR/chain.out" && grep -q "is lost: do not send it late" "$FIPS_EXIT_DIR/chain.out" \
  || fail "the page of an order paid on the chain: $(cat "$FIPS_EXIT_DIR/chain.out")"
"$here/fips-exit" orders | grep -Eq "^$chain +open +chain " || fail "orders: $("$here/fips-exit" orders)"
# Nothing is granted for an address: c1 is where it was.
was=$(ctl "check $C1")
sleep 1
[ "$(ctl "check $C1")" = "$was" ] && [ "$("$here/fips-exit" packages | grep -c "bought: tiny")" = "$were" ] \
  || fail "AN ADDRESS NOBODY PAID TO BOUGHT SOMETHING: $(ctl "check $C1") $("$here/fips-exit" packages)"
# Half the price arrives: half the bytes, for half the time, and c1 is in it.
"$mint" deposit $MINT "$address" 4 || fail "the test mint did not take the deposit"
wait_slowly 'http_get c1 /v1/orders/$chain | grep -q "\"paid_sat\":4"' \
  || fail "WHAT ARRIVED ON THE CHAIN BOUGHT NOTHING: $(http_get c1 /v1/orders/$chain) $(tail -5 "$FIPS_EXIT_DIR/payd.log")"
onchain=$(http_get c1 /v1/orders/$chain | tail -n +2 | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["state"] == "paid" and d["added"] is False and d["request"] == sys.argv[1], d
print(d["package"]["id"])' "$address") || fail "the order once something arrived: $(http_get c1 /v1/orders/$chain)"
wait_for '[ "$(ctl "check $C1")" = "ok member $onchain v4" ]' || fail "who paid on the chain is not in its package: $(ctl "check $C1")"
"$here/fips-exit" packages | grep -Eq "^$onchain +live +15\.0 kB +0 B " || fail "half the price did not buy half: $("$here/fips-exit" packages)"
http_get c1 /order/$chain | grep -q "Paid: 4 sat arrived, of the 8 sat that tiny costs" || fail "the order's page once something arrived"
# The rest arrives at the same address: it is added to the same package.
"$mint" deposit $MINT "$address" 4 || fail "the test mint did not take the second deposit"
wait_slowly 'http_get c1 /v1/orders/$chain | grep -q "\"paid_sat\":8"' \
  || fail "WHAT ARRIVED LATER ON THE CHAIN WAS NOT ADDED: $(http_get c1 /v1/orders/$chain) $(tail -5 "$FIPS_EXIT_DIR/payd.log")"
"$here/fips-exit" packages | grep -Eq "^$onchain +live +30\.0 kB +0 B " || fail "the whole price did not buy the whole: $("$here/fips-exit" packages)"
[ "$("$here/fips-exit" packages | grep -c "bought: tiny")" = $((were + 1)) ] || fail "what arrived later made another package: $("$here/fips-exit" packages)"
[ "$(ask c1 4 8.8.8.2 100)" = 100 ] || fail "A NODE THAT PAID ON THE CHAIN IS NOT CARRIED"
r=$(http_post c1 /v1/orders/$chain/key '{}')
[ "$(status_of "$r")" = 200 ] && printf '%s' "$r" | grep -q "\"id\":\"$onchain\"" || fail "a key for what was bought on the chain: $r"
# Paid, and open for more until its end: the operator sees that it is.
"$here/fips-exit" orders | grep -Eq "^$chain +more +chain .* 8 sat +8 sat +0 +tiny +$onchain +$C1\$" || fail "orders: $("$here/fips-exit" orders)"
"$here/fips-exit" wallet | grep -Eq "^ +21 sat +0 sat +40 sat +19 sat +reached +yes +yes +$MINT\$" || fail "wallet: $("$here/fips-exit" wallet)"
ok "bitcoin on the chain buys at a package's rate over the mesh: as it arrives at the mint's address, for its buyer alone"

# --- the same from a Linux node's command line ----------------------------------------
# fips-exit-pay asks the service what the page asks it, as the node it runs
# on. (By the exit's address, named by hand: no fips answers for names here.)
pay="$here/payd/target/debug/fips-exit-pay"
[ -x "$pay" ] || fail "build the client first: cargo build --manifest-path payd/Cargo.toml -p fips-exit-pay"
cli() { # netns, then what is asked: with a state directory of that node's own
  ns=$1; shift
  ip netns exec "$ns" "$pay" "$@" --connect "[$E]:5170" --state "$FIPS_EXIT_DIR/pay-$ns" 2>"$FIPS_EXIT_DIR/pay.err"
}
cli c3 terms $NPUB > "$FIPS_EXIT_DIR/pay.out" || fail "the terms from the command line: $(cat "$FIPS_EXIT_DIR/pay.err")"
grep -q "price: 2000 sat for a GB" "$FIPS_EXIT_DIR/pay.out" && grep -Eq "^  tiny +30 kB +1 days +8 sat" "$FIPS_EXIT_DIR/pay.out" \
  && grep -Eq "this node \($C3\): in package p[0-9a-f]{16}\$" "$FIPS_EXIT_DIR/pay.out" || fail "the terms from the command line: $(cat "$FIPS_EXIT_DIR/pay.out")"
# A token buys a package of its own; its key is kept by the node that bought.
token 8 > "$FIPS_EXIT_DIR/token"
cli c3 buy $NPUB tiny --token-file "$FIPS_EXIT_DIR/token" > "$FIPS_EXIT_DIR/pay.out" \
  || fail "a token from the command line: $(cat "$FIPS_EXIT_DIR/pay.out" "$FIPS_EXIT_DIR/pay.err")"
grep -q "paid: 8 sat arrived" "$FIPS_EXIT_DIR/pay.out" && grep -q "this node is in it" "$FIPS_EXIT_DIR/pay.out" \
  || fail "what a token bought from the command line: $(cat "$FIPS_EXIT_DIR/pay.out")"
cmdline=$(sed -n 's/^package \(p[0-9a-f]\{16\}\)$/\1/p' "$FIPS_EXIT_DIR/pay.out")
cmdkey=$(sed -n 's/^its key: \([0-9a-f]\{64\}\)$/\1/p' "$FIPS_EXIT_DIR/pay.out")
[ -n "$cmdline" ] && [ ${#cmdkey} = 64 ] || fail "the package and its key from the command line: $(cat "$FIPS_EXIT_DIR/pay.out")"
[ "$(stat -c %a "$FIPS_EXIT_DIR/pay-c3/$NPUB.json")" = 600 ] && grep -q "$cmdkey" "$FIPS_EXIT_DIR/pay-c3/$NPUB.json" \
  || fail "the key is not kept as its owner's alone"
wait_for '[ "$(ctl "check $C3")" = "ok member $cmdline v4" ]' || fail "who bought from the command line is not in its package: $(ctl "check $C3")"
[ "$(ask c3 4 8.8.8.2 100)" = 100 ] || fail "A NODE THAT BOUGHT FROM THE COMMAND LINE IS NOT CARRIED"
# Another node is given the key, and puts itself in; the buyer takes it out.
printf '%s\n' "$cmdkey" > "$FIPS_EXIT_DIR/key"
cli c1 join $NPUB --key-file "$FIPS_EXIT_DIR/key" > "$FIPS_EXIT_DIR/pay.out" || fail "join: $(cat "$FIPS_EXIT_DIR/pay.err")"
grep -q "this node is in it" "$FIPS_EXIT_DIR/pay.out" || fail "join: $(cat "$FIPS_EXIT_DIR/pay.out")"
wait_for '[ "$(ctl "check $C1")" = "ok member $cmdline v4" ]' || fail "a node that joined from the command line: $(ctl "check $C1")"
cli c3 package $NPUB > "$FIPS_EXIT_DIR/pay.out" || fail "package: $(cat "$FIPS_EXIT_DIR/pay.err")"
[ "$(grep -c "^  in it: " "$FIPS_EXIT_DIR/pay.out")" = 2 ] || fail "the package from the command line: $(cat "$FIPS_EXIT_DIR/pay.out")"
cli c3 remove $NPUB $C1 > "$FIPS_EXIT_DIR/pay.out" || fail "remove: $(cat "$FIPS_EXIT_DIR/pay.err")"
[ "$(grep -c "^  in it: " "$FIPS_EXIT_DIR/pay.out")" = 1 ] || fail "after remove: $(cat "$FIPS_EXIT_DIR/pay.out")"
wait_for '[ "$(ctl "check $C1")" = "ok free v4" ]' || fail "a node taken out from the command line: $(ctl "check $C1")"
# An invoice, added to that package with its key: shown, paid, and waited for.
cli c3 buy $NPUB tiny --invoice --add --no-wait --json > "$FIPS_EXIT_DIR/pay.out" || fail "an invoice from the command line: $(cat "$FIPS_EXIT_DIR/pay.err")"
invoice=$(python3 -c '
import json, sys
d = json.loads(sys.stdin.readline())
assert d["state"] == "waiting" and d["method"] == "bolt11" and d["sat"] == 8, d
print(d["request"])' < "$FIPS_EXIT_DIR/pay.out") || fail "the order from the command line: $(cat "$FIPS_EXIT_DIR/pay.out")"
rc=0; cli c3 order $NPUB > "$FIPS_EXIT_DIR/pay.out" || rc=$?
[ $rc = 3 ] && grep -qF "$invoice" "$FIPS_EXIT_DIR/pay.out" \
  || fail "an order that waits, from the command line: $(cat "$FIPS_EXIT_DIR/pay.out" "$FIPS_EXIT_DIR/pay.err")"
"$mint" pay $MINT "$invoice" || fail "the test mint did not take the payment"
cli c3 order $NPUB --wait > "$FIPS_EXIT_DIR/pay.out" || fail "waiting for an invoice from the command line: $(cat "$FIPS_EXIT_DIR/pay.out" "$FIPS_EXIT_DIR/pay.err")"
grep -q "paid: 8 sat arrived" "$FIPS_EXIT_DIR/pay.out" && grep -q "added to package $cmdline" "$FIPS_EXIT_DIR/pay.out" \
  || fail "what an invoice bought from the command line: $(cat "$FIPS_EXIT_DIR/pay.out")"
"$here/fips-exit" packages | grep -Eq "^$cmdline +live +[0-9.]+ kB " || fail "the package bought from the command line: $("$here/fips-exit" packages)"
# Another node asks about that order, and is told nothing; c1, in no package, leaves nothing.
rc=0; cli c1 order $NPUB "$(sed -n 's/.*"order": *"\(o[0-9a-f]*\)".*/\1/p' "$FIPS_EXIT_DIR/pay-c3/$NPUB.json" | tail -1)" > /dev/null || rc=$?
[ $rc = 1 ] && grep -q "no-such-order" "$FIPS_EXIT_DIR/pay.err" || fail "ANOTHER NODE WAS TOLD OF AN ORDER FROM THE COMMAND LINE: $(cat "$FIPS_EXIT_DIR/pay.err")"
cli c1 leave $NPUB | grep -q "this node was in no package here" || fail "leave from the command line: $(cat "$FIPS_EXIT_DIR/pay.err")"
# And c1 is put back in, with the key it kept when it joined: it is carried from here on.
cli c1 join $NPUB > /dev/null || fail "join with the key that was kept: $(cat "$FIPS_EXIT_DIR/pay.err")"
wait_for '[ "$(ctl "check $C1")" = "ok member $cmdline v4" ]' || fail "a node that joined again: $(ctl "check $C1")"
"$here/fips-exit" wallet | grep -Eq "^ +37 sat +0 sat +56 sat +19 sat +reached +yes +yes +$MINT\$" || fail "wallet: $("$here/fips-exit" wallet)"
ok "a Linux node buys from its command line, by token and by invoice, keeps the key, and manages who is in the package"

# The wallet and what was sold are kept when the service starts again, with
# its mint away: nothing is sold then, and who paid is carried all the same.
# (That the mint gives invoices is remembered, for what the advert says.)
fresh=$(token 8)
kill $mint_pid; wait $mint_pid 2>/dev/null || true
restart_payd
wait_for '"$here/fips-exit" wallet 2>/dev/null | grep -Eq "^ +37 sat +0 sat +56 sat +19 sat +away +yes +yes +$MINT\$"' \
  || fail "the wallet after the service started again: $("$here/fips-exit" wallet 2>&1)"
r=$(http_post c3 /v1/orders "{\"package\": \"tiny\", \"token\": \"$fresh\"}")
[ "$(status_of "$r")" = 503 ] && printf '%s' "$r" | grep -q '"code":"mint-away"' || fail "an order while the mint is away: $r"
r=$(http_post c1 /v1/orders '{"package": "tiny", "method": "bolt11"}')
[ "$(status_of "$r")" = 503 ] && printf '%s' "$r" | grep -q '"code":"mint-away"' || fail "an invoice while the mint is away: $r"
# The invoice c1 asked for by the form was not paid: it waits for its mint,
# and is not given up while that cannot be asked.
"$here/fips-exit" orders | grep -Eq "^o[0-9a-f]{16} +open +invoice " || fail "an invoice that waits, after a restart: $("$here/fips-exit" orders)"
# A token that did buy is still answered with what became of it.
r=$(http_post c3 /v1/orders "{\"package\": \"tiny\", \"token\": \"$t\"}")
[ "$(status_of "$r")" = 200 ] && printf '%s' "$r" | grep -q '"again":true' || fail "a token that bought, sent again while the mint is away: $r"
wait_for '[ "$(ask c1 4 8.8.8.2 100)" = 100 ]' || fail "who paid is not carried after the service started again"
[ "$(stat -c %a "$FIPS_EXIT_DIR/state/seed")" = 600 ] && [ "$(wc -w < "$FIPS_EXIT_DIR/state/seed")" = 24 ] || fail "the wallet's seed"
"$here/fips-exit" revoke $bought >/dev/null && "$here/fips-exit" revoke $also >/dev/null \
  && "$here/fips-exit" revoke $via >/dev/null && "$here/fips-exit" revoke $more >/dev/null \
  && "$here/fips-exit" revoke $onchain >/dev/null && "$here/fips-exit" revoke $cmdline >/dev/null || fail "revoke what was bought"
wait_for '[ "$(ctl "check $C1") $(ctl "check $C3")" = "ok free v4 ok free v4" ]' || fail "after revoking what was bought: $(ctl "check $C1") $(ctl "check $C3")"
sells "1gb:1GB:1500:30 5gb:5GB:6000:90" ""
restart_payd
ok "the wallet and who paid outlive the service, and nothing is sold while its mint is away"

# --- a removed client is cut off, even when `up` then stops -------------------------
# `remove` saves the list and applies it. If applying stops at something (here:
# the host has moved into the clients' range), the client must still be gone
# from the daemon, which is what carries it.
ip addr add 100.70.0.1/24 dev wan
"$here/fips-exit" remove phone-two >/dev/null 2>&1 && fail "remove went through on a host inside 100.64.0.0/10"
[ "$(ask c2 4 8.8.8.2 100)" = timeout ] || fail "A REMOVED CLIENT WAS STILL CARRIED BECAUSE up COULD NOT RUN"
ip addr del 100.70.0.1/24 dev wan
"$here/fips-exit" add $C2 phone-two >/dev/null
[ "$(ask c2 4 8.8.8.2 100)" = 100 ] || fail "a client put back on the list"
ok "a removed client is cut off by the daemon even when the rest of up cannot run"

# --- two members share an account, to the byte -------------------------------------
# 400 bytes. A request is 31 (20 + 8 + "100") and its answer 128: two
# exchanges fit, the third crosses the line with its answer, and that was the
# last, for both members. A name is answered and not counted.
[ "$(ctl "check $C3")" = "ok free v4" ] || fail "check: $(ctl "check $C3")"
[ "$(ctl "put pkg 400 0 0 $C3,$C1,$C2")" = "ok $C3=v4 $C1=v4 $C2=static" ] || fail "put: $(ctl "check $C3")"
r=$(resolve c3 $C3 example.com)
[ "${r% size=*}" = "answers=1 rcode=0 tc=0" ] || fail "a member's DNS query: $r"
[ "$(ask c3 4 8.8.8.2 100)" = 100 ] || fail "a member's first exchange"
[ "$(ask c1 4 8.8.8.2 100)" = 100 ] || fail "the other member's exchange"
[ "$(ask c3 4 8.8.8.2 100)" = 100 ] || fail "the exchange that crosses the line"
[ "$(ask c1 4 8.8.8.2 100)" = timeout ] || fail "A MEMBER WAS CARRIED PAST ITS ACCOUNT'S GRANT"
[ "$(resolve c3 $C3 example.com)" = timeout ] || fail "a member without bytes left got DNS"
[ "$(ask c2 4 8.8.8.2 100)" = 100 ] || fail "a client on the list, also a member"
[ "$(ctl "usage pkg")" = "$(printf 'account pkg 400 93 384 0\nok 1')" ] || fail "usage: $(ctl usage)"
# The same put again, as after a lost answer, takes nothing back.
[ "$(ctl "put pkg 400 0 0 $C3,$C1,$C2")" = "ok $C3=v4 $C1=v4 $C2=static" ] || fail "put again"
[ "$(ctl "usage pkg")" = "$(printf 'account pkg 400 93 384 0\nok 1')" ] || fail "a repeated put changed the count: $(ctl usage)"
ok "members share their account's bytes, counted exactly, and are carried no further"

# --- what a member gets, and what it does not ---------------------------------------
[ "$(ctl "grant pkg 1000000")" = ok ] || fail "grant"
[ "$(ask c3 6 2001:4860:1::2 100)" = 100 ] || fail "a member over IPv6"
[ "$(ask c3 4 8.8.8.2 1252)" = 1252 ] || fail "a 1280-byte packet towards a member"
[ "$(fetch c3 8.8.8.2)" = 200000 ] || fail "TCP for a member"
[ "$(fetch c3 2001:4860:1::2)" = 200000 ] || fail "TCP over IPv6 for a member"
# The internet only, as for any client; and no mail between servers, which
# the clients on the list may send.
[ "$(ask c3 4 192.168.77.2 100)" = timeout ] || fail "A MEMBER REACHED A PRIVATE ADDRESS ON THE UPLINK'S LAN"
[ "$(ask c3 6 2a02:8100:1::50 100)" = timeout ] || fail "A MEMBER REACHED A HOST ON THE UPLINK'S GLOBAL IPV6 PREFIX"
ip netns exec c3 ping -c 1 -W 1 -q $C2V4 >/dev/null 2>&1 && fail "a member reached another client"
[ -z "$(fetch c3 8.8.8.2 25)" ] || fail "A MEMBER REACHED PORT 25"
[ "$(fetch c2 8.8.8.2 25)" = 200000 ] || fail "a client on the list and port 25"
"$here/fips-exit" accounts | grep -Eq "^pkg +1000000 +[0-9]+ +[0-9]+ +[0-9]+ +-$" || fail "accounts: $("$here/fips-exit" accounts)"
ok "a member reaches the internet in both families and nothing else, and not port 25"

# --- an account may have an end ------------------------------------------------------
# Whatever is left of its bytes: from that second on its members are not
# carried. A later end, or none, carries them again.
end=$(($(date +%s) + 8))
[ "$(ctl "until pkg $end")" = ok ] || fail "until"
[ "$(ask c3 4 8.8.8.2 100)" = 100 ] || fail "a member before its account's end"
while [ "$(date +%s)" -lt "$end" ]; do sleep 0.5; done
[ "$(ask c3 4 8.8.8.2 100)" = timeout ] || fail "A MEMBER WAS CARRIED AFTER ITS ACCOUNT'S END"
[ "$(resolve c3 $C3 example.com)" = timeout ] || fail "a member got DNS after its account's end"
"$here/fips-exit" accounts | grep -Eq "^pkg .* \(over\)$" || fail "accounts after the end: $("$here/fips-exit" accounts)"
[ "$(ctl "until pkg 0")" = ok ] || fail "until 0"
[ "$(ask c3 4 8.8.8.2 100)" = 100 ] || fail "a member whose account has no end any more"
ok "an account that has an end carries its members until then, and not after"

# --- only replies go to the tunnel -----------------------------------------------------
# All of fd00::/8 is routed to the tunnel in this mode, for the members. That
# must be for the connections that came out of the tunnel and for nothing
# else: a host that also forwards into the mesh from its uplink (a fips
# gateway for its LAN, a published port) must go on doing so. Here the
# "internet" sends to a mesh node through the exit, as such a LAN would.
ip -n inet -6 route add fd00::/8 via 2001:4860:1::1
ip netns exec c1 python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind((sys.argv[1], 7777)); s.settimeout(4)
try: s.recv(100); print("arrived")
except socket.timeout: print("lost")' $C1 > "$FIPS_EXIT_DIR/forwarded" &
listener=$!
sleep 0.5
ip netns exec inet python3 -c '
import socket, sys, time
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
for _ in range(3): s.sendto(b"hello", (sys.argv[1], 7777)); time.sleep(0.3)' $C1
wait $listener
ip -n inet -6 route del fd00::/8 via 2001:4860:1::1
[ "$(cat "$FIPS_EXIT_DIR/forwarded")" = arrived ] || fail "WHAT THE UPLINK SENT TO THE MESH WENT INTO THE TUNNEL INSTEAD"
ok "only the replies to what came out of the tunnel are sent to it"

# --- the list changes, the accounts stay --------------------------------------------
before=$(ctl "usage pkg")
"$here/fips-exit" add $C1 phone-one >/dev/null
[ "$(ctl "usage pkg")" = "$before" ] || fail "THE ACCOUNT CHANGED AT A RELOAD: $(ctl usage)"
[ "$(ctl "check $C1")" = "ok static" ] || fail "check: $(ctl "check $C1")"
[ "$(ask c1 4 8.8.8.2 100)" = 100 ] || fail "a member that was put on the list"
[ "$(ctl "usage pkg")" = "$before" ] || fail "a client on the list was counted: $(ctl usage)"
[ "$(ask c3 4 8.8.8.2 100)" = 100 ] || fail "a member after the list was read again"
ok "an account outlives a reload of the list, and a client on the list is not counted"

# --- back to the list alone, and away -------------------------------------------------
conf ""
"$here/fips-exit" up >/dev/null
ip route show dev fipsexit0 | grep -q "100.64.0.0/10" && fail "the clients' whole range is still routed after paid mode"
ip -6 rule show | grep "lookup 5170" | grep -q fwmark && fail "paid mode's rule is still there"
nft list chain inet fips_exit replies >/dev/null 2>&1 && fail "paid mode's marking of connections is still there"
grep -q "daddr" "$fw/fips.d/fips-exit.nft" && fail "fips's firewall is still open to the mesh: $(cat "$fw/fips.d/fips-exit.nft")"
# The payment service still runs, and the mesh no longer reaches it.
[ "$(http_get c3 /v1/terms)" = unreachable ] || fail "THE PAYMENT SERVICE WAS REACHABLE WITHOUT PAID MODE"
# In paid mode again, and the service stops: as its unit does then, `up`, and
# the port is closed.
conf "ACCESS=paid\n"
"$here/fips-exit" up >/dev/null
grep -q "dport 5170" "$fw/fips.d/fips-exit.nft" || fail "the payment port after paid mode came back"
kill $payd_pid; wait $payd_pid 2>/dev/null || true
echo 0 > "$FIPS_EXIT_DIR/payd.pid"
"$here/fips-exit" up >/dev/null
grep -q "dport 5170" "$fw/fips.d/fips-exit.nft" && fail "THE PAYMENT PORT STAYED OPEN AFTER THE SERVICE STOPPED"
conf ""
"$here/fips-exit" up >/dev/null
[ "$(ask c3 4 8.8.8.2 100)" = timeout ] || fail "a member was served without paid mode"
# The daemon would still answer this member, whose account has bytes: here it
# is fips's firewall alone that keeps its query out.
[ "$(resolve c3 $C3 example.com)" = timeout ] || fail "fips's firewall let a member's query through without paid mode"
[ "$(ask c1 4 8.8.8.2 100)" = 100 ] || fail "a client on the list after paid mode, through fips's firewall"
r=$(resolve c1 $C1 example.com)
[ "${r% size=*}" = "answers=1 rcode=0 tc=0" ] || fail "a listed client's DNS through fips's firewall: $r"
conf "ACCESS=paid\n"
"$here/fips-exit" up >/dev/null
[ "$(ask c3 4 8.8.8.2 100)" = 100 ] || fail "a member after paid mode came back"
"$here/fips-exit" down >/dev/null
ip route show dev fipsexit0 | grep -q . && fail "routes left after down in paid mode"
ip -6 rule show | grep -q "lookup 5170" && fail "rule left after down in paid mode"
ip -6 route show table 5170 2>/dev/null | grep -q . && fail "IPv6 routes left after down in paid mode"
nft list table inet fips_exit >/dev/null 2>&1 && fail "table left after down in paid mode"
[ -e "$fw/fips.d/fips-exit.nft" ] && fail "the drop-in in fips's firewall was left after down"
ok "leaving paid mode, and down, remove what it made"

# --- without a resolver, port 53 stays shut --------------------------------------
# Whatever else listened there would otherwise be open to the whole mesh.
kill $daemon_pid
for i in 1 2 3 4 5 6 7 8 9 10; do ip link show fipsexit0 >/dev/null 2>&1 || break; sleep 0.2; done
ACCESS=paid DNS_UPSTREAMS=off "$daemon" --clients "$FIPS_EXIT_DIR/clients" --mesh-if fips0 --tun fipsexit0 2>>"$FIPS_EXIT_DIR/daemon.log" &
for i in 1 2 3 4 5 6 7 8 9 10; do ip link show fipsexit0 >/dev/null 2>&1 && break; sleep 0.2; done
"$here/fips-exit" up >/dev/null
case "$(ctl stat)" in "ok epoch="*" accounts=0 resolver=0 counts=0") ;; *) fail "stat without a resolver: $(ctl stat)" ;; esac
grep -q "nexthdr { 4, 41, 44 } accept" "$fw/fips.d/fips-exit.nft" || fail "drop-in: $(cat "$fw/fips.d/fips-exit.nft")"
grep -q "dport 53" "$fw/fips.d/fips-exit.nft" && fail "PORT 53 WAS OPENED TO THE MESH WITH NO RESOLVER BEHIND IT"
"$here/fips-exit" down >/dev/null
ok "port 53 is opened to the mesh only while the daemon's resolver runs"

# --- an exit announced on the local network (ADVERT_MDNS=on) ---------------------
# The script's Avahi service file for a fresh advert, served by an
# avahi-daemon of its own in a namespace lx, and fips-exit-pay find in lc
# beside it, with no relay it can reach: what it lists, it heard there and
# checked. Beside it, an announcement changed after it was signed (its
# country), which must not be listed. avahi wants its runtime directory to
# be its user's: in a mount namespace of its own, that user is this
# namespace's root, and /run a directory of its own.
command -v avahi-daemon >/dev/null || fail "this needs avahi-daemon (apt install avahi-daemon)"
lan="$FIPS_EXIT_DIR/lan"
mkdir -p "$lan/services"
ip netns add lx; ip netns add lc
ip link add lan0 netns lx type veth peer name lan0 netns lc
for n in lx lc; do ip -n $n link set lo up; ip -n $n link set lan0 up; done
ip -n lx addr add 192.168.60.1/24 dev lan0; ip -n lc addr add 192.168.60.2/24 dev lan0
python3 -I - "$here/fips-exit" "$lan/services" <<'PY2'
import importlib.machinery, importlib.util, sys, time
loader = importlib.machinery.SourceFileLoader("fips_exit", sys.argv[1])
spec = importlib.util.spec_from_loader("fips_exit", loader)
x = importlib.util.module_from_spec(spec)
loader.exec_module(x)
now = int(time.time())
def announce(key, name, file, forged=False):
    tags = x.advert_tags({"access": "allow-list", "name": name, "about": "", "country": "AT",
                          "expires": now + 3600, "terms": None}, now)
    event = x.build_event(key, tags, now)
    if forged:
        event["tags"] = [["country", "DE"] if tag[0] == "country" else tag for tag in event["tags"]]
    with open(f"{sys.argv[2]}/{file}", "w") as out:
        out.write(x.avahi_service(x.mdns_name(name, x.npub_of(bytes.fromhex(event["pubkey"]))), x.mdns_txt(event)))
announce(bytes(31) + b"\x05", "Kellerausgang \u2615", "fips-exit.service")
announce(bytes(31) + b"\x06", "forged", "forged.service", forged=True)
PY2
printf '[server]\nuse-ipv4=yes\nuse-ipv6=yes\nallow-interfaces=lan0\nenable-dbus=no\n[wide-area]\nenable-wide-area=no\n[publish]\npublish-hinfo=no\npublish-workstation=no\n' \
  > "$lan/avahi.conf"
sed 's/^avahi:\([^:]*\):[0-9]*:[0-9]*:/avahi:\1:0:0:/' /etc/passwd > "$lan/passwd"
sed 's/^avahi:\([^:]*\):[0-9]*:/avahi:\1:0:/' /etc/group > "$lan/group"
unshare -m sh -c '
  exec 3</run/netns/lx
  mount --bind "$1/passwd" /etc/passwd && mount --bind "$1/group" /etc/group &&
    mount --bind "$1/services" /etc/avahi/services && mount -t tmpfs none /run && mkdir /run/avahi-daemon &&
    exec nsenter --net=/proc/self/fd/3 avahi-daemon -f "$1/avahi.conf" --no-drop-root --no-chroot --no-rlimits' \
  sh "$lan" >"$lan/avahi.log" 2>&1 &
avahi_pid=$!
for i in $(seq 1 50); do
  [ "$(grep -c "successfully established" "$lan/avahi.log")" = 2 ] && break
  sleep 0.2
done
[ "$(grep -c "successfully established" "$lan/avahi.log")" = 2 ] || fail "avahi did not announce: $(cat "$lan/avahi.log")"
relay="ws://npub19gvc005p4zwlf6qldnd8yvpumyqcn4xkhedjwrfqs43udk27gkmqu9p3yl.fips"
r=$(ip netns exec lc "$pay" find --relays "$relay" 2>&1) || fail "find on the local network: $r"
echo "$r" | grep -q "^1 exit(s), from 0 of 1 relay(s), 1 announced on this network$" || fail "find: $r"
echo "$r" | grep -q "^Kellerausgang ☕, said to be in AT: for the nodes its operator adds$" || fail "find: $r"
echo "$r" | grep -q " (announced on this network)$" || fail "find: $r"
echo "$r" | grep -q "forged\|in DE" && fail "A FORGED ANNOUNCEMENT WAS LISTED: $r"
r=$(ip netns exec lc "$pay" find --relays "$relay" --no-lan 2>&1) && fail "find --no-lan listed: $r"
echo "$r" | grep -q "no relay answered$" || fail "find --no-lan: $r"
kill $avahi_pid; wait $avahi_pid 2>/dev/null || true
ip netns del lx; ip netns del lc
ok "an exit announced on the local network, as the script writes it for Avahi, is found there and checked; a forged one is not"
echo PASS
