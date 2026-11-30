#!/bin/bash
# The OpenWrt packages for one architecture, from source: fips-exit-client
# and fips-exit-pay built for musl, as fips's own are, then openwrt/build.sh
# for the .ipk here and for the .apk in Alpine's image (openwrt/mkpkg-image),
# whose apk-tools has mkpkg, which OpenWrt's own apk is built without.
#
#   openwrt/dist.sh x86_64|aarch64 <out-dir>
#
# On a machine of that architecture: nothing is cross-compiled. Needs
# rustup (it adds the musl target to rust-toolchain.toml's toolchain),
# musl-gcc (Debian's musl-tools) for the C in fips-exit-pay's crates, GNU
# tar and docker.

set -euo pipefail
[ $# = 2 ] || { echo "usage: openwrt/dist.sh x86_64|aarch64 <out-dir>" >&2; exit 2; }
arch=$1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
target=$arch-unknown-linux-musl

cd "$root"
rustup target add "$target"
export CARGO_PROFILE_RELEASE_STRIP=symbols
# musl-tools' compiler for the C in the crates: by its name, which cc-rs
# would not look for on its own for aarch64.
export "CC_${target//-/_}=musl-gcc"
cargo build --release --locked --target "$target" -p fips-exit-client
cargo build --release --locked --target "$target" --manifest-path payd/Cargo.toml -p fips-exit-pay

bins=$(mktemp -d)
trap 'rm -rf "$bins"' EXIT
cp "target/$target/release/fips-exit-client" "payd/target/$target/release/fips-exit-pay" "$bins/"
version=$("$bins/fips-exit-client" --version | cut -d' ' -f2)
"$here/build.sh" --format ipk --arch "$arch" --bin-dir "$bins" --version "$version" --out "$out"
# As root in there, so that the packaged files are root's.
docker run --rm --network none -v "$here:/openwrt:ro" -v "$bins:/bins:ro" -v "$out:/out" \
  "$(cat "$here/mkpkg-image")" /bin/sh /openwrt/build.sh --format apk --arch "$arch" --bin-dir /bins \
  --version "$version" --out /out
