#!/bin/sh
# What test/netns.sh cannot try without root (docs/client.md, Phases, 4),
# on a machine with systemd, cgroup v2 and systemd-resolved:
#
# - fips's sockets marked by the BPF program that `fips-exit-client
#   mark-fips` attaches from a unit's ExecStartPre=, beside systemd's own
#   programs on that cgroup; the unit not started when that fails; and the
#   check the whole machine's mode makes of it (`fips_marked`);
# - systemd-resolved sending the machine's names to the relay's address,
#   as `up` sets it up (a delegate from systemd 258 on, the dummy link's
#   own settings before).
#
# A stand-in takes fips's place: a unit of its own, whose sockets say their
# mark. Nothing of fips's, and no route, is touched; resolved's settings
# are put back.
#
#   cargo build --release -p fips-exit-client
#   sudo test/machine-root.sh "$(cargo test -p fips-exit-client --no-run --message-format=json | \
#     python3 -c 'import json,sys; print([m["executable"] for m in map(json.loads, sys.stdin) if m.get("executable")][-1])')"
set -eu
[ "$(id -u)" = 0 ] || { echo "as root"; exit 1; }
[ $# = 1 ] && [ -x "$1" ] || { echo "usage: $0 <the client's test binary>"; exit 1; }
# A fips of the machine's own would be a fips outside the stand-in's unit.
pgrep -x fips >/dev/null && { echo "fips runs here: try this where it does not (CI does)"; exit 1; }
tests=$1
here=$(cd "$(dirname "$0")/.." && pwd)
client="$here/target/release/fips-exit-client"
[ -x "$client" ] || { echo "build the client first: cargo build --release -p fips-exit-client"; exit 1; }
dir=$(mktemp -d)
chmod 777 "$dir"   # the stand-in runs as nobody
unit=fips-exit-test-standin.service
cleanup() {
  systemctl stop "$unit" 2>/dev/null || true
  rm -rf "/etc/systemd/system/$unit" "/etc/systemd/system/$unit.d"
  systemctl daemon-reload
  kill $(jobs -p) 2>/dev/null || true
  rm -rf "$dir"
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok: $*"; }

# The stand-in: one socket of each kind, their marks written down; called
# "fips", as fips's process is.
cat > "$dir/standin.py" <<'PY'
import ctypes, socket, sys, time
ctypes.CDLL(None).prctl(15, b"fips", 0, 0, 0)
marks = []
for family in (socket.AF_INET, socket.AF_INET6):
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        marks.append(hex(socket.socket(family, kind).getsockopt(socket.SOL_SOCKET, 36)))
open(sys.argv[1] + ".tmp", "w").write(" ".join(marks) + "\n")
import os; os.rename(sys.argv[1] + ".tmp", sys.argv[1])
time.sleep(600)
PY
cat > "/etc/systemd/system/$unit" <<UNIT
[Unit]
Description=fips-exit test: a stand-in for fips, whose sockets say their mark
[Service]
# systemd's own programs on the same cgroup, beside the client's.
IPAccounting=yes
IPAddressAllow=any
# Sandboxed as a hardened fips would be, which mark-fips (+) is not: as
# nobody, no capabilities, and no bpf() in its system calls.
User=nobody
NoNewPrivileges=yes
CapabilityBoundingSet=
SystemCallFilter=@system-service
ExecStart=/usr/bin/python3 $dir/standin.py $dir/marks
UNIT
mkdir -p "/etc/systemd/system/$unit.d"
# The drop-in as up writes it (machine.rs, dropin_text).
dropin() { printf '[Service]\nExecStartPre=+%s mark-fips %s\n' "$client" "$1" > "/etc/systemd/system/$unit.d/fips-exit-client.conf"; systemctl daemon-reload; }
wait_marks() { for _ in $(seq 50); do [ -s "$dir/marks" ] && return 0; sleep 0.1; done; return 1; }
want="0x10000000 0x10000000 0x10000000 0x10000000"

dropin "$unit"
systemctl start "$unit"
wait_marks || fail "the stand-in did not start: $(systemctl status "$unit" --no-pager 2>&1 | tail -5)"
[ "$(cat "$dir/marks")" = "$want" ] || fail "its sockets: $(cat "$dir/marks")"
[ "$(python3 -c 'import socket; print(hex(socket.socket().getsockopt(socket.SOL_SOCKET, 36)))')" = 0x0 ] \
  || fail "a socket outside the unit was marked too"
rm "$dir/marks"
systemctl restart "$unit"
wait_marks && [ "$(cat "$dir/marks")" = "$want" ] || fail "after a restart: $(cat "$dir/marks" 2>/dev/null)"
ok "every socket of a sandboxed unit carries the mark from its creation, beside systemd's own programs, again after a restart; others do not"

marked() { FIPS_EXIT_TEST_UNIT=$unit "$tests" --ignored --exact "machine::tests::$1" --test-threads=1 >/dev/null; }
why() { FIPS_EXIT_TEST_UNIT=$unit "$tests" --ignored --exact "machine::tests::$1" --test-threads=1 2>&1 | tail -20; }
marked root_fips_marked || fail "fips_marked: $(why root_fips_marked)"
# Not a fips, though called so (machine.rs, a_fips): what any user can
# start, a copy of another program, a program that names itself, a setuid
# program by a link called fips (its real user that user, its effective
# root, as setpriv makes it), and, where users may make one, a copy in a
# user namespace of its own, with every capability there; and what root
# starts called fips from another file. The mark still holds.
cp /bin/sleep "$dir/fips"
mkdir "$dir/link" && ln -s /bin/sleep "$dir/link/fips"
as_user() { setpriv --reuid=65533 --regid=65533 --clear-groups "$@"; }
as_user "$dir/fips" 60 &
impostors=$!
as_user python3 -c 'import ctypes, time; ctypes.CDLL(None).prctl(15, b"fips", 0, 0, 0); time.sleep(60)' &
impostors="$impostors $!"
setpriv --ruid=65533 --euid=0 "$dir/link/fips" 60 &
impostors="$impostors $!"
python3 -c 'import ctypes, time; ctypes.CDLL(None).prctl(15, b"fips", 0, 0, 0); time.sleep(60)' &
impostors="$impostors $!"
called=5   # with the stand-in
if as_user unshare -Ur true 2>/dev/null; then
  as_user unshare -Ur "$dir/fips" 60 &
  impostors="$impostors $!"
  called=6
fi
sleep 0.3
[ "$(pgrep -cx fips)" -ge $called ] || fail "test setup: the processes called fips: $(pgrep -ax fips)"
marked root_fips_marked || fail "A PROCESS THAT ONLY CALLS ITSELF FIPS WAS TAKEN FOR ONE: $(why root_fips_marked)"
kill $impostors
wait $impostors 2>/dev/null || true
# A fips: a file called so run as root, by a user with root's effective
# user (setuid), or with the network's capabilities (file or ambient ones).
for how in "" "setpriv --ruid=65533 --euid=0" \
  "setpriv --reuid=65533 --regid=65533 --clear-groups --inh-caps=+net_admin --ambient-caps=+net_admin" \
  "setpriv --reuid=65533 --regid=65533 --clear-groups --inh-caps=+net_raw --ambient-caps=+net_raw"; do
  $how "$dir/fips" 60 &
  outside=$!
  sleep 0.3
  [ "$(cat /proc/$outside/comm 2>/dev/null)" = fips ] || fail "test setup: ${how:-as root}"
  marked root_fips_outside_its_unit || fail "a fips outside its unit was not noticed: ${how:-as root}"
  kill $outside
  wait $outside 2>/dev/null || true
done
ok "the whole machine's check finds the mark on the unit, not on others, and a privileged fips outside its unit, not what only calls itself fips"

r=$("$client" mark-fips "$unit" 2>&1) && fail "mark-fips marked the cgroup it was run from: $r"
echo "$r" | grep -q "not in $unit's cgroup" || fail "mark-fips from a shell: $r"
rm -f "$dir/marks"
dropin fips-exit-another.service
systemctl restart "$unit" 2>/dev/null && fail "the unit started though its sockets could not be marked"
[ -e "$dir/marks" ] && fail "the stand-in ran without its mark"
ok "without the mark the unit does not start, and mark-fips marks nothing but its own unit"

"$tests" --ignored --exact machine::tests::root_resolved_sends_every_name_to_the_relay --test-threads=1 \
  || fail "systemd-resolved and the relay"
ok "systemd-resolved $(systemctl --version | head -1 | cut -d' ' -f2) sends the machine's names to the relay, and its settings are put back"
