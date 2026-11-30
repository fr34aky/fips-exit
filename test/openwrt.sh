#!/bin/bash
# fips-exit-client's packages for OpenWrt, installed in OpenWrt's own root
# filesystems (docker) and tried against their uci, fw4 and nft:
#
#   test/openwrt.sh <dir>
#
# <dir> holds the x86_64 packages (openwrt/dist.sh). The .ipk is tried in
# OpenWrt 24.10, the .apk in 25.12, each by test/openwrt-in.sh in a
# privileged container (fw4's table, a network namespace and sysctls, all
# the container's own), with the network: ip-full and the kernel modules'
# packages come from OpenWrt's feeds. fips is not in those, so a stand-in
# package of that name, empty, is made here.

set -euo pipefail
[ $# = 1 ] || { echo "usage: test/openwrt.sh <dir with the x86_64 .ipk and .apk>" >&2; exit 2; }
dist=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
# Pinned, as fips pins the same images for its own package's tests.
IMAGES=(
  "openwrt/rootfs:x86-64-25.12.5@sha256:c5d5f05bab4ce06a4e840b3573671a06ec8ae9842273188ffc53f7021836b8e2|apk"
  "openwrt/rootfs:x86-64-24.10.8@sha256:9972a4b4747cd136abd597475d7b88c51a49fd849d0d53f069a2f4bf446061b9|ipk"
)
# apk-tools v3 with mkpkg, for the stand-in .apk, as for the packages.
ALPINE=$(cat "$here/../openwrt/mkpkg-image")

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stub="$work/stub"
mkdir -p "$stub" "$work/ipk/control" "$work/ipk/data" "$work/ipk/out"
printf 'Package: fips\nVersion: 0.0.0\nArchitecture: all\nMaintainer: test\nDescription: a stand-in for fips, for the tests\n' \
  > "$work/ipk/control/control"
echo 2.0 > "$work/ipk/out/debian-binary"
tar --format=gnu --numeric-owner --owner=0 --group=0 -czf "$work/ipk/out/control.tar.gz" -C "$work/ipk/control" .
tar --format=gnu --numeric-owner --owner=0 --group=0 -czf "$work/ipk/out/data.tar.gz" -C "$work/ipk/data" .
tar --format=gnu --numeric-owner --owner=0 --group=0 -czf "$stub/fips_0.0.0_all.ipk" -C "$work/ipk/out" \
  ./debian-binary ./control.tar.gz ./data.tar.gz
docker run --rm --network none -v "$stub:/stub" "$ALPINE" sh -c \
  'mkdir -p /empty && apk mkpkg --info name:fips --info version:0.0.0-r0 --info arch:noarch \
     --info "description:a stand-in for fips, for the tests" --files /empty --output /stub/fips-0.0.0-r0.apk'

failed=0
for spec in "${IMAGES[@]}"; do
  image=${spec%|*} format=${spec#*|}
  echo "== ${image%@*} ($format)"
  if ! docker run --rm --privileged -v "$dist:/dist:ro" -v "$stub:/stub:ro" -v "$here:/test:ro" \
      "$image" /bin/sh /test/openwrt-in.sh "$format"; then
    failed=1
  fi
done
exit $failed
