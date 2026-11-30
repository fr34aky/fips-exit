#!/bin/sh
# Run by test/openwrt.sh inside an OpenWrt root filesystem (ash, its uci,
# fw4, nft and opkg or apk): fips-exit-client's package installed, and what
# its `up` tells fw4, against fw4's own ruleset and packets.
#
#   test/openwrt-in.sh ipk|apk
#
# /dist holds the package, /stub a stand-in for fips's (fips is not in
# OpenWrt's feeds). The router: a device d behind guest0, in a zone of its
# own that rejects input, as a guest network's does (but for IPv6's
# neighbour discovery, which a guest network with IPv6 lets in); fips's zone on fips0
# (a dummy with a fips address); the wan zone on wan0, with the guest zone
# allowed to forward there, so that only the client keeps the device from
# it. A dummy named fipsexitc0 stands in for the daemon's TUN: what is
# routed there is counted, not carried. No daemon runs: `up` is run alone.

set -u
format=$1
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok: $*"; }
conf=/tmp/client.conf
exit_a=fd12:3456::1
own6=fd77:7777:7777:7777::7

# As OpenWrt's boot makes them.
mkdir -p /var/run /var/lock /tmp/run
[ -e /run ] || ln -s /var/run /run

# --- the package, with what it depends on from OpenWrt's feeds -------------
pkg=$(ls /dist/fips-exit-client_*_x86_64."$format")
# OpenWrt's download server fails a feed now and then, a different one each
# time: the lists and the install tried again, a few times.
install_it() {
	if [ "$format" = ipk ]; then
		opkg update && opkg install /stub/fips_0.0.0_all.ipk "$pkg"
	else
		apk update && apk add --allow-untrusted /stub/fips-0.0.0-r0.apk "$pkg"
	fi
}
tries=0
until install_it >/tmp/pm.log 2>&1; do
	tries=$((tries + 1))
	[ $tries -lt 4 ] || { cat /tmp/pm.log; fail "the $format with its dependencies did not install"; }
	sleep $((tries * 10))
done
for f in /usr/bin/fips-exit-client /usr/bin/fips-exit-pay /etc/init.d/fips-exit-client /etc/fips-exit/client.conf \
	/lib/upgrade/keep.d/fips-exit-client; do
	[ -e "$f" ] || fail "not installed: $f"
done
ip -V 2>&1 | grep -q iproute2 || fail "ip is not ip-full's: $(ls -l /sbin/ip)"
/usr/bin/fips-exit-client --version | grep -q '^fips-exit-client [0-9]' || fail "the client does not run here"
/usr/bin/fips-exit-pay --version | grep -q '^fips-exit-pay [0-9]' || fail "fips-exit-pay does not run here"
/etc/init.d/fips-exit-client enabled || fail "the service was not enabled"
grep -q "fips-exit-pay" /lib/upgrade/keep.d/fips-exit-client || fail "sysupgrade would lose fips-exit-pay's state"
# Not configured: the service says so, and does not start.
r=$(/etc/init.d/fips-exit-client start 2>&1)
echo "$r" | grep -q "set EXIT and NETWORK_IF" || fail "start, not configured: $r"
# Configured, as the client reads it: spaces around the key and the value.
(
	. /etc/init.d/fips-exit-client
	CONFIG=/tmp/spaced.conf
	printf '  EXIT = npub1x\nNETWORK_IF= br-guest\n' > $CONFIG
	configured || fail "the service does not read EXIT and NETWORK_IF as the client does"
	printf 'EXIT=\n#NETWORK_IF=br-guest\n' > $CONFIG
	! configured || fail "the service takes an empty EXIT for one"
) || exit 1
# An image build: the service enabled in the image's root, nothing run.
if [ "$format" = ipk ]; then
	img=/tmp/image
	mkdir -p $img/etc/init.d $img/etc/rc.d $img/lib $img/usr/share $img/var/lock
	cp /etc/rc.common $img/etc/ && cp /etc/init.d/fips-exit-client $img/etc/init.d/
	cp -a /lib/functions.sh /lib/functions $img/lib/ && cp -a /usr/share/libubox $img/usr/share/
	IPKG_INSTROOT=$img sh /usr/lib/opkg/info/fips-exit-client.postinst || fail "postinst in an image build"
	ls $img/etc/rc.d | grep -q "^S96fips-exit-client$" || fail "an image build does not enable the service: $(ls $img/etc/rc.d)"
	image=" (in an image build too)"
fi
ok "the $format installs with its dependencies; the service is enabled${image:-}, and waits for EXIT and NETWORK_IF"

# --- the router -------------------------------------------------------------
echo 1 > /proc/sys/net/ipv4/ip_forward
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
ip link add fips0 type dummy && ip link set fips0 up
ip -6 addr add $own6/64 dev fips0 nodad
ip -6 route add fd00::/8 dev fips0
ip link add fipsexitc0 type dummy
ip link add wan0 type dummy && ip link set wan0 up
ip addr add 172.30.0.2/24 dev wan0
# In place of the container's own way out, needed only for the feeds.
ip route replace default via 172.30.0.1 dev wan0 onlink
ip -6 addr add 2001:db8:30::2/64 dev wan0 nodad
ip -6 route replace default via 2001:db8:30::1 dev wan0 onlink
ip netns add d
ip link add guest0 type veth peer name eth0 netns d
ip link set guest0 up
ip addr add 192.168.70.1/24 dev guest0
ip -6 addr add 2001:db8:70::1/64 dev guest0 nodad
ip -n d link set lo up && ip -n d link set eth0 up
ip -n d addr add 192.168.70.7/24 dev eth0
ip -n d -6 addr add 2001:db8:70::7/64 dev eth0 nodad
ip -n d route add default via 192.168.70.1
ip -n d -6 route add default via 2001:db8:70::1
ip link add other0 type dummy

uci batch <<EOF
set firewall.guest=zone
set firewall.guest.name='guest'
add_list firewall.guest.device='guest0'
set firewall.guest.input='REJECT'
set firewall.guest.output='ACCEPT'
set firewall.guest.forward='REJECT'
set firewall.guest_ndp=rule
set firewall.guest_ndp.name='Allow-NDP-guest'
set firewall.guest_ndp.src='guest'
set firewall.guest_ndp.proto='icmp'
set firewall.guest_ndp.family='ipv6'
add_list firewall.guest_ndp.icmp_type='neighbour-solicitation'
add_list firewall.guest_ndp.icmp_type='neighbour-advertisement'
add_list firewall.guest_ndp.icmp_type='router-solicitation'
set firewall.guest_ndp.target='ACCEPT'
set firewall.guest_wan=forwarding
set firewall.guest_wan.src='guest'
set firewall.guest_wan.dest='wan'
set firewall.fips=zone
set firewall.fips.name='fips'
add_list firewall.fips.device='fips0'
set firewall.fips.input='REJECT'
set firewall.fips.output='ACCEPT'
set firewall.fips.forward='REJECT'
add_list firewall.@zone[1].device='wan0'
commit firewall
EOF
fw4 -q start || fail "fw4 does not start"

# Counted after fw4's chains (priority 0) and the NAT (100): what fw4 let
# through, as it leaves (by wan masqueraded, so known by where it came in).
nft -f - <<'EOF'
table inet probe {
	counter tun4 {}
	counter tun6 {}
	counter wan4 {}
	counter wan6 {}
	counter relay4 {}
	counter relay6 {}
	chain post {
		type filter hook postrouting priority 200; policy accept;
		oifname "fipsexitc0" ip saddr 100.64.0.0/10 counter name tun4
		oifname "fipsexitc0" ip6 saddr fd77:7777:7777:7777::7 counter name tun6
		iifname "guest0" oifname "wan0" meta nfproto ipv4 counter name wan4
		iifname "guest0" oifname "wan0" meta nfproto ipv6 counter name wan6
	}
	chain input {
		type filter hook input priority 10; policy accept;
		ip daddr 169.254.53.53 udp dport 5370 counter name relay4
		ip6 daddr fc00::53 udp dport 5370 counter name relay6
	}
}
EOF
count() { nft list counter inet probe "$1" | sed -n 's/.*packets \([0-9]*\).*/\1/p'; }
reset() { nft reset counters table inet probe >/dev/null; }
send() { # what d sends: pings out, and a question to a resolver of each family
	ip netns exec d ping -c 1 -W 1 8.8.8.8 >/dev/null 2>&1
	ip netns exec d ping6 -c 1 -W 1 2001:4860:4860::8888 >/dev/null 2>&1
	ip netns exec d nslookup example.com 9.9.9.9 >/dev/null 2>&1
	ip netns exec d nslookup example.com 2620:fe::fe >/dev/null 2>&1
}
send
[ "$(count wan4)" -gt 0 ] && [ "$(count wan6)" -gt 0 ] || fail "the stand-in router does not forward the guest network to wan: $(nft list table inet probe)"
ok "the router forwards its guest network to wan by itself, both families"

# --- up -----------------------------------------------------------------------
printf 'EXIT=%s\nMODE=apps\nSTATUS=/tmp/client.status\n' $exit_a > $conf
r=$(fips-exit-client up --config $conf 2>&1) && fail "MODE=apps was set up: $r"
echo "$r" | grep -q "only a network's mode" || fail "MODE=apps: $r"
printf 'EXIT=%s\nMODE=network\nNETWORK_IF=guest0 other0\nSTATUS=/tmp/client.status\n' $exit_a > $conf
r=$(fips-exit-client up --config $conf 2>&1) || fail "up: $r"
echo "$r" | grep -q "other0 is in no firewall zone" || fail "up said nothing of other0: $r"
echo "$r" | grep -q "fw4: guest forwards to the zone fips_exit" || fail "up: $r"
[ "$(fw4 -q device fipsexitc0)" = fips_exit ] || fail "the TUN is in no zone: $(uci show firewall | grep fips_exit)"
for line in "firewall.fips_exit_from_guest.dest='fips_exit'" "firewall.fips_exit_relay_guest.dest_port='5370'" \
	"firewall.fips_exit_tunnel.src='fips'" "firewall.fips_exit_tunnel.src_ip='$exit_a'" \
	"firewall.fips_exit_tunnel.proto='4' '41'"; do
	uci show firewall | grep -qxF "$line" || fail "not in the firewall's config: $line"
done
uci show firewall | grep -q "fips_exit_from_other0" && fail "a forwarding for a device in no zone"
nft list chain inet fw4 forward_guest | grep -q "jump accept_to_fips_exit" || fail "fw4 does not forward guest to the TUN"
nft list chain inet fw4 input_fips | grep -q "ip6 saddr $exit_a" || fail "fw4 does not let the exit's tunnel in"
ok "up refuses another mode here, and gives the TUN a zone, the devices' zone a way into it and to the relay, and the exit's tunnel a way in"

reset
send
[ "$(count tun4)" -gt 0 ] && [ "$(count tun6)" -gt 0 ] || fail "the device's packets did not reach the TUN, translated: $(nft list table inet probe)"
[ "$(count wan4)" = 0 ] && [ "$(count wan6)" = 0 ] || fail "THE DEVICE'S PACKETS LEFT BY WAN: $(nft list table inet probe)"
[ "$(count relay4)" -gt 0 ] && [ "$(count relay6)" -gt 0 ] || fail "the device's DNS did not reach the relay past fw4: $(nft list table inet probe)"
ok "through fw4: the device's packets go into the TUN as this node's, none by wan, and its DNS reaches the relay in both families"

# fw4 reloads (an interface, a change of the firewall's): the client's table
# stays; up again changes nothing.
sum=$(md5sum /etc/config/firewall)
fw4 -q reload || fail "fw4 reload"
nft list table inet fips_exit_client >/dev/null 2>&1 || fail "fw4's reload took the client's table"
r=$(fips-exit-client up --config $conf 2>&1) || fail "up again: $r"
[ "$(md5sum /etc/config/firewall)" = "$sum" ] || fail "up again changed the firewall's config"
# fw4's table without the client's rules, its config as it should be (a
# reload that failed after the config was written): up reloads it.
nft flush chain inet fw4 forward_guest
fips-exit-client up --config $conf >/dev/null 2>&1 || fail "up with fw4's table behind its config"
nft list chain inet fw4 forward_guest | grep -q "jump accept_to_fips_exit" || fail "up did not reload fw4 behind its config"
reset
send
[ "$(count tun4)" -gt 0 ] || fail "after fw4's reload the device's packets do not reach the TUN"
ok "fw4's reload leaves the client's table; up again leaves fw4's config as it was, and reloads fw4 where its table is behind it"

# The tunnel down (the TUN gone with the daemon): nothing by wan.
ip link del fipsexitc0
reset
send
[ "$(count wan4)" = 0 ] && [ "$(count wan6)" = 0 ] || fail "THE DEVICE REACHED WAN WITH THE TUNNEL DOWN: $(nft list table inet probe)"
ip link add fipsexitc0 type dummy
fips-exit-client up --config $conf >/dev/null 2>&1 || fail "up after the TUN came back"
ok "with the TUN gone, nothing of the device's leaves by wan, though fw4 would let it"

# Another exit: the tunnel's rule follows.
printf 'EXIT=fd12:3456::2\nMODE=network\nNETWORK_IF=guest0\nSTATUS=/tmp/client.status\n' > $conf
fips-exit-client up --config $conf >/dev/null 2>&1 || fail "up with another exit"
nft list chain inet fw4 input_fips | grep -q "ip6 saddr fd12:3456::2" || fail "the tunnel's rule did not follow the exit"
nft list chain inet fw4 input_fips | grep -q "ip6 saddr $exit_a" && fail "the old exit's tunnel is still let in"
ok "another exit: fw4 lets its tunnel in, and no longer the last one's"

# --- the daemon, as the service starts it --------------------------------------
# Its own TUN in place of the dummy, and `up` run by itself (--up). What the
# device sends goes into the TUN and to the exit over fips0, where it is
# dropped: counted by the daemon, not answered.
fips-exit-client down --config $conf >/dev/null || fail "down before the daemon"
ip link del fipsexitc0
fips-exit-client daemon --up --config $conf >/tmp/daemon.log 2>&1 &
daemon=$!
i=0
until fips-exit-client status --config $conf 2>/dev/null | grep -q "^A network: what guest0 forwards goes through the exit, and nothing else"; do
	i=$((i + 1))
	[ $i -lt 40 ] || fail "the daemon did not set up by itself: $(cat /tmp/daemon.log)"
	sleep 1
done
[ "$(fw4 -q device fipsexitc0)" = fips_exit ] || fail "the daemon's up gave the TUN no zone"
r=$(fips-exit-client down --config $conf 2>&1) && fail "down while the daemon runs"
echo "$r" | grep -q "/etc/init.d/fips-exit-client stop" || fail "down's advice is not OpenWrt's: $r"
send
i=0
until fips-exit-client status --config $conf | grep -q "^Sent to the exit .* in [1-9][0-9]* packets"; do
	i=$((i + 1))
	[ $i -lt 10 ] || fail "the daemon carried nothing to the exit: $(fips-exit-client status --config $conf)"
	sleep 1
done
kill $daemon
wait $daemon 2>/dev/null
ip link add fipsexitc0 type dummy
fips-exit-client up --config $conf >/dev/null 2>&1 || fail "up after the daemon"
ok "the daemon, started as the service starts it, sets up by itself and carries the device's packets to the exit; down says how to stop it here"

# --- down, and the package removed ----------------------------------------
fips-exit-client down --config $conf >/dev/null || fail "down"
uci show firewall | grep -q "fips_exit" && fail "down left the firewall's sections: $(uci show firewall | grep fips_exit)"
# fw4's reload flushes its table's rules and leaves a zone's chains that are
# gone, empty and jumped to by nothing, until it restarts: only rules count.
r=$(nft list table inet fw4 | grep fips_exit | grep -v '^[[:space:]]*chain [a-z_]*fips_exit {$') && fail "down left fw4's rules for the client: $r"
nft list table inet fips_exit_client >/dev/null 2>&1 && fail "down left the client's table"
ip rule | grep -q "lookup 5171" && fail "down left a rule: $(ip rule)"
uci show firewall | grep -q "firewall.guest_wan=forwarding" || fail "down took the router's own forwarding"
ok "down takes fw4's sections, the table and the rules away, and leaves the router's own"

fips-exit-client up --config $conf >/dev/null 2>&1 || fail "up before the removal"
cp $conf /etc/fips-exit/client.conf
if [ "$format" = ipk ]; then
	opkg remove fips-exit-client >/tmp/pm.log 2>&1 || { cat /tmp/pm.log; fail "opkg remove"; }
else
	apk del fips-exit-client >/tmp/pm.log 2>&1 || { cat /tmp/pm.log; fail "apk del"; }
fi
[ -e /usr/bin/fips-exit-client ] && fail "the removal left the client"
uci show firewall | grep -q "fips_exit" && fail "the removal left the firewall's sections"
nft list table inet fips_exit_client >/dev/null 2>&1 && fail "the removal left the client's table"
ok "removing the package takes away what up set up"
echo PASS
