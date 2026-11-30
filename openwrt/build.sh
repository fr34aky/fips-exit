#!/bin/sh
# fips-exit-client's packages for OpenWrt, .ipk (opkg, up to 24.10) and .apk
# (apk-tools v3, 25.12 and later), built without OpenWrt's SDK, as fips
# builds its own (its packaging/openwrt-ipk and -apk).
#
#   openwrt/build.sh --format ipk|apk --arch x86_64|aarch64 --bin-dir DIR \
#       --version X.Y.Z[-rc.N] [--out DIR]
#
# DIR holds fips-exit-client and fips-exit-pay, built for
# <arch>-unknown-linux-musl (openwrt/dist.sh builds them, and runs this).
# The .ipk needs GNU tar; the .apk needs apk-tools v3's `apk mkpkg` (APK=
# <path>, or `apk` on PATH), which Alpine's image has (openwrt/mkpkg-image)
# and OpenWrt's own apk is built without: openwrt/dist.sh runs that half
# there, which is why this is sh and not bash. Out: DIR (default dist/)
# holds fips-exit-client_<version>_<openwrt-arch>.<format>.

set -eu

format="" arch="" bins="" version="" out=""
while [ $# -gt 0 ]; do
	case "$1" in
	--format) format="$2"; shift 2 ;;
	--arch) arch="$2"; shift 2 ;;
	--bin-dir) bins="$2"; shift 2 ;;
	--version) version="$2"; shift 2 ;;
	--out) out="$2"; shift 2 ;;
	*) echo "openwrt/build.sh: unknown argument $1" >&2; exit 2 ;;
	esac
done
[ -n "$format" ] && [ -n "$arch" ] && [ -n "$bins" ] && [ -n "$version" ] || {
	echo "usage: openwrt/build.sh --format ipk|apk --arch x86_64|aarch64 --bin-dir DIR --version X.Y.Z [--out DIR]" >&2
	exit 2
}

# The architectures fips is packaged for (its MIPS builds are off: no 64-bit
# atomics there).
case "$arch" in
x86_64) openwrt_arch=x86_64 ;;
aarch64) openwrt_arch=aarch64_cortex-a53 ;;
*) echo "openwrt/build.sh: --arch is x86_64 or aarch64" >&2; exit 2 ;;
esac

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
out=${out:-$root/dist}
mkdir -p "$out"
out=$(cd "$out" && pwd)
name=fips-exit-client
description="The client's side of a fips exit: what this router forwards from chosen interfaces goes through an exit on the mesh, with its DNS."
url=https://github.com/fr34aky/fips-exit

for bin in fips-exit-client fips-exit-pay; do
	[ -f "$bins/$bin" ] || { echo "openwrt/build.sh: no $bins/$bin" >&2; exit 1; }
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage="$work/stage"

# A file put in place with its mode (OpenWrt's busybox has no install).
put() { # mode src dst
	mkdir -p "$(dirname "$3")"
	cp "$2" "$3"
	chmod "$1" "$3"
}

# What is installed: the same tree for both formats.
put 0755 "$bins/fips-exit-client" "$stage/usr/bin/fips-exit-client"
put 0755 "$bins/fips-exit-pay" "$stage/usr/bin/fips-exit-pay"
put 0755 "$here/files/etc/init.d/fips-exit-client" "$stage/etc/init.d/fips-exit-client"
put 0644 "$here/files/etc/fips-exit/client.conf" "$stage/etc/fips-exit/client.conf"
put 0644 "$here/files/lib/upgrade/keep.d/fips-exit-client" "$stage/lib/upgrade/keep.d/fips-exit-client"

# A script with one line put after its #!, for apk, which runs other
# scripts than opkg does and with other arguments (fips does the same).
wrap() { # header src dst
	[ "$(head -n 1 "$2")" = "#!/bin/sh" ] || { echo "openwrt/build.sh: $2 does not start with #!/bin/sh" >&2; exit 1; }
	{ echo "#!/bin/sh"; echo "$1"; tail -n +2 "$2"; } > "$3"
	chmod 0755 "$3"
}

case "$format" in
ipk)
	# opkg orders X.Y.Z~rc.N before X.Y.Z, and X.Y.Z-rc.N after it.
	ipk_version=$(echo "$version" | sed 's/-/~/')
	control="$work/control"
	mkdir -p "$control" "$work/ipk"
	# In bytes, as opkg reads it (ipkg-build writes it so).
	size=$(du -sb "$stage" | cut -f1)
	cat > "$control/control" <<-EOF
	Package: $name
	Version: $ipk_version
	Architecture: $openwrt_arch
	Maintainer: fips-exit
	License: MIT
	Section: net
	Priority: optional
	Depends: fips, ip-full, firewall4, kmod-tun, kmod-dummy
	Source: $url
	Description: $description
	Installed-Size: $size
	EOF
	echo /etc/fips-exit/client.conf > "$control/conffiles"
	put 0755 "$here/scripts/postinst" "$control/postinst"
	put 0755 "$here/scripts/prerm" "$control/prerm"
	echo 2.0 > "$work/ipk/debian-binary"
	tar --version 2>/dev/null | grep -q 'GNU tar' || { echo "openwrt/build.sh: the .ipk needs GNU tar" >&2; exit 1; }
	# As ipkg-build makes them: root's, GNU format, and a gzipped tar
	# outside, not an ar archive.
	pack() { # out dir paths...
		o=$1 d=$2
		shift 2
		tar --format=gnu --numeric-owner --owner=0 --group=0 --sort=name \
			${SOURCE_DATE_EPOCH:+--mtime=@$SOURCE_DATE_EPOCH} -czf "$o" -C "$d" "$@"
	}
	pack "$work/ipk/control.tar.gz" "$control" .
	pack "$work/ipk/data.tar.gz" "$stage" .
	file="$out/${name}_${version}_${openwrt_arch}.ipk"
	pack "$file" "$work/ipk" ./debian-binary ./control.tar.gz ./data.tar.gz
	;;
apk)
	# apk's versions: X.Y.Z-r0, a pre-release X.Y.Z_rcN-r0 (alpha, beta,
	# pre and rc are the suffixes apk knows).
	core=${version%%-*}
	case "$version" in
	*-alpha* | *-beta* | *-pre* | *-rc*) pre=$(echo "${version#*-}" | tr -d .); apk_version="${core}_${pre}-r0" ;;
	*-*) echo "openwrt/build.sh: apk has no version for $version (alpha, beta, pre or rc)" >&2; exit 1 ;;
	*) apk_version="$core-r0" ;;
	esac
	apk=${APK:-apk}
	# Kept on an upgrade where it was changed (as OpenWrt's own packages do).
	mkdir -p "$stage/lib/apk/packages"
	echo /etc/fips-exit/client.conf > "$stage/lib/apk/packages/$name.conffiles"
	scripts="$work/scripts"
	mkdir -p "$scripts"
	cp "$here/scripts/postinst" "$scripts/post-install"
	cp "$here/scripts/prerm" "$scripts/pre-deinstall"
	wrap 'set -- upgrade "$1"' "$here/scripts/prerm" "$scripts/pre-upgrade"
	wrap 'export PKG_UPGRADE=1' "$here/scripts/postinst" "$scripts/post-upgrade"
	file="$out/${name}_${version}_${openwrt_arch}.apk"
	"$apk" mkpkg \
		--info "name:$name" \
		--info "version:$apk_version" \
		--info "description:$description" \
		--info "arch:$openwrt_arch" \
		--info "license:MIT" \
		--info "origin:$name" \
		--info "url:$url" \
		--info "maintainer:fips-exit" \
		--info "depends:fips ip-full firewall4 kmod-tun kmod-dummy" \
		--script "post-install:$scripts/post-install" \
		--script "pre-upgrade:$scripts/pre-upgrade" \
		--script "post-upgrade:$scripts/post-upgrade" \
		--script "pre-deinstall:$scripts/pre-deinstall" \
		--files "$stage" \
		--output "$file"
	;;
*)
	echo "openwrt/build.sh: --format is ipk or apk" >&2
	exit 2
	;;
esac
echo "$file"
