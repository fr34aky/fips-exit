#!/bin/sh
# Build the daemon and install it, the control script and the service.
#   ./install.sh            (asks sudo for the install step)
#   ./install.sh client     on a node that only uses exits: fips-exit-client,
#                           which runs programs through one (and its service),
#                           and fips-exit-pay, to buy and manage packages there
#   ./install.sh client channels
#                           the same, with a fips-exit-pay that pays by payment
#                           channel too: that one holds money, and asks a mint
#                           over the internet
#   ./install.sh channels   the same as none, with a payment service that
#                           takes payment channels too (docs/paid-exit.md,
#                           *Channels*: they rest on a draft)
# In an unpacked release (fips-exit-<version>-<target>.tar.gz) the programs
# are already built and lie beside this script: it installs them as they are,
# and needs no Rust. A release is built without channels; those are built
# from a checkout.
set -eu
cd "$(dirname "$0")"
release=false
if [ ! -f ./Cargo.toml ]; then
  release=true
  for program in fips-exitd fips-exit-payd fips-exit-pay fips-exit-client fips-exit; do
    [ -f "./$program" ] && [ -x "./$program" ] || {
      echo "./$program is missing or not executable: unpack the whole release with tar xzf" >&2
      exit 1
    }
  done
fi
no_channels() {
  version=$(./fips-exitd --version 2>/dev/null | cut -d' ' -f2)
  echo "this release is built without payment channels: build from a checkout of the same version," >&2
  echo "  git clone --branch v$version https://github.com/fr34aky/fips-exit" >&2
  echo "(https://github.com/fr34aky/fips-exit/blob/main/docs/channels.md)" >&2
  exit 2
}
if [ "${1:-}" = client ]; then
  features=""
  case "${2:-}" in
    "") ;;
    channels) features="--features channels" ;;
    *) echo "usage: ./install.sh [client [channels]|channels]" >&2; exit 2 ;;
  esac
  [ $# -le 2 ] || { echo "usage: ./install.sh [client [channels]|channels]" >&2; exit 2; }
  pay=payd/target/release/fips-exit-pay client=target/release/fips-exit-client
  if $release; then
    [ -z "$features" ] || no_channels
    pay=./fips-exit-pay client=./fips-exit-client
  else
    # shellcheck disable=SC2086  # one flag and its value, or nothing
    cargo build --release --manifest-path payd/Cargo.toml -p fips-exit-pay $features
    cargo build --release -p fips-exit-client
  fi
  sudo install -m 755 "$pay" /usr/local/bin/fips-exit-pay
  sudo install -m 755 "$client" /usr/local/bin/fips-exit-client
  sudo install -m 644 fips-exit-client.service /etc/systemd/system/fips-exit-client.service
  # Reports of exits go out from a timer of the user's own: they are kept
  # in the user's state directory.
  sudo install -d -m 755 /etc/systemd/user
  sudo install -m 644 fips-exit-pay-report.service fips-exit-pay-report.timer /etc/systemd/user/
  sudo install -d -m 755 /etc/fips-exit
  # A config of one's own is kept: the example only where there is none.
  [ -e /etc/fips-exit/client.conf ] || sudo install -m 644 client.conf.example /etc/fips-exit/client.conf
  sudo systemctl daemon-reload
  echo "installed. Choose an exit (fips-exit-pay find lists those that advertise), then start it:"
  echo "  sudo fips-exit-client use <the exit's npub>"
  echo "  sudo systemctl enable --now fips-exit-client"
  echo "  sudo fips-exit-client check"
  echo "  fips-exit-client run -- <program>"
  # The page by its address: a release's tarball has no docs/.
  echo "Or the whole machine: MODE=machine in /etc/fips-exit/client.conf; or, on a router, a network"
  echo "behind it: MODE=network and NETWORK_IF= (https://github.com/fr34aky/fips-exit/blob/main/docs/using-an-exit.md)"
  echo "What an exit costs: fips-exit-pay terms <the exit's npub>"
  echo "Reports of exits you make (fips-exit-pay report) go out from a timer of your own:"
  echo "  systemctl --user enable --now fips-exit-pay-report.timer"
  [ -z "$features" ] || echo "Paying by channel: fips-exit-pay channel <the exit's npub> open --token-file <file>"
  exit 0
fi
features=""
case "${1:-}" in
  "") ;;
  channels) features="--features channels" ;;
  *) echo "usage: ./install.sh [client [channels]|channels]" >&2; exit 2 ;;
esac
[ $# -le 1 ] || { echo "usage: ./install.sh [client [channels]|channels]" >&2; exit 2; }
daemon=target/release/fips-exitd payd=payd/target/release/fips-exit-payd
if $release; then
  [ -z "$features" ] || no_channels
  daemon=./fips-exitd payd=./fips-exit-payd
else
  cargo build --release
  # shellcheck disable=SC2086  # one flag and its value, or nothing
  cargo build --release --manifest-path payd/Cargo.toml -p fips-exit-payd $features
fi
# The group the payment service is in, to which the daemon opens its socket.
getent group fips-exit >/dev/null || sudo groupadd --system fips-exit
sudo install -m 755 "$daemon" /usr/local/sbin/fips-exitd
sudo install -m 755 "$payd" /usr/local/sbin/fips-exit-payd
sudo install -m 755 fips-exit /usr/local/sbin/fips-exit
sudo install -m 644 fips-exit.service /etc/systemd/system/fips-exit.service
sudo install -m 644 fips-exit-advert.service /etc/systemd/system/fips-exit-advert.service
sudo install -m 644 fips-exit-advert.timer /etc/systemd/system/fips-exit-advert.timer
sudo install -m 644 fips-exit-payd.service /etc/systemd/system/fips-exit-payd.service
sudo systemctl daemon-reload
echo "installed. Start with: sudo systemctl enable --now fips-exit"
echo "To be found on Nostr, or on the local network: ADVERT_RELAYS=default, or ADVERT_MDNS=on"
echo "(with Avahi running), in /etc/fips-exit/config, then"
echo "  sudo systemctl enable --now fips-exit-advert.timer"
echo "To sell access (ACCESS=paid and PRICE_MSAT_PER_GB in the config):"
echo "  sudo systemctl enable --now fips-exit-payd"
[ -z "$features" ] || echo "Payment channels are taken at the mints in CHANNEL_MINTS, once each was tested: sudo fips-exit channels"
