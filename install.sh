#!/bin/sh
# Build the daemon and install it, the control script and the service.
#   ./install.sh            (asks sudo for the install step)
#   ./install.sh client     on a node that only uses exits: fips-exit-pay,
#                           to buy and manage packages there, and nothing else
#   ./install.sh client channels
#                           the same, with a fips-exit-pay that pays by payment
#                           channel too: that one holds money, and asks a mint
#                           over the internet
#   ./install.sh channels   the same as none, with a payment service that
#                           takes payment channels too (docs/paid-exit.md,
#                           *Channels*: they rest on a draft)
set -eu
cd "$(dirname "$0")"
if [ "${1:-}" = client ]; then
  features=""
  case "${2:-}" in
    "") ;;
    channels) features="--features channels" ;;
    *) echo "usage: ./install.sh [client [channels]|channels]" >&2; exit 2 ;;
  esac
  [ $# -le 2 ] || { echo "usage: ./install.sh [client [channels]|channels]" >&2; exit 2; }
  # shellcheck disable=SC2086  # one flag and its value, or nothing
  cargo build --release --manifest-path payd/Cargo.toml -p fips-exit-pay $features
  sudo install -m 755 payd/target/release/fips-exit-pay /usr/local/bin/fips-exit-pay
  echo "installed. What an exit costs: fips-exit-pay terms <the exit's npub>"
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
cargo build --release
# shellcheck disable=SC2086  # one flag and its value, or nothing
cargo build --release --manifest-path payd/Cargo.toml -p fips-exit-payd $features
# The group the payment service is in, to which the daemon opens its socket.
getent group fips-exit >/dev/null || sudo groupadd --system fips-exit
sudo install -m 755 target/release/fips-exitd /usr/local/sbin/fips-exitd
sudo install -m 755 payd/target/release/fips-exit-payd /usr/local/sbin/fips-exit-payd
sudo install -m 755 fips-exit /usr/local/sbin/fips-exit
sudo install -m 644 fips-exit.service /etc/systemd/system/fips-exit.service
sudo install -m 644 fips-exit-advert.service /etc/systemd/system/fips-exit-advert.service
sudo install -m 644 fips-exit-advert.timer /etc/systemd/system/fips-exit-advert.timer
sudo install -m 644 fips-exit-payd.service /etc/systemd/system/fips-exit-payd.service
sudo systemctl daemon-reload
echo "installed. Start with: sudo systemctl enable --now fips-exit"
echo "To be found on Nostr: ADVERT_RELAYS in /etc/fips-exit/config, then"
echo "  sudo systemctl enable --now fips-exit-advert.timer"
echo "To sell access (ACCESS=paid and PRICE_MSAT_PER_GB in the config):"
echo "  sudo systemctl enable --now fips-exit-payd"
[ -z "$features" ] || echo "Payment channels are taken at the mints in CHANNEL_MINTS, once each was tested: sudo fips-exit channels"
