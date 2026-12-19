#!/bin/bash
# Build the Debian binary package amtctl from a prebuilt static binary.
#
#   build-deb.sh <binary> <debian-arch> <version> <out-dir>
#
# <version> without a leading "v" (e.g. 0.1.0). The package installs
# /usr/sbin/amtctl and the AMT clock sync timer (not enabled).
set -euo pipefail
BIN=$1 ARCH=$2 VERSION=${3#v} OUT=$4
HERE=$(cd "$(dirname "$0")/.." && pwd)
umask 022
ROOT=$(mktemp -d); trap 'rm -rf "$ROOT"' EXIT
chmod 0755 "$ROOT"

install -D -m 0755 "$BIN" "$ROOT/usr/sbin/amtctl"
for f in amt-time-sync.service amt-time-sync.timer; do
	sed 's|/usr/local/sbin/amtctl|/usr/sbin/amtctl|' "$HERE/contrib/systemd/$f" > "$ROOT/$f"
	install -D -m 0644 "$ROOT/$f" "$ROOT/usr/lib/systemd/system/$f"
	rm "$ROOT/$f"
done
install -D -m 0644 "$HERE/README.md" "$ROOT/usr/share/doc/amtctl/README.md"
cat > "$ROOT/usr/share/doc/amtctl/copyright" <<COPY
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: amtctl
Source: https://github.com/ddimension/intel-amt

Files: *
Copyright: ddimension
License: GPL-3.0
 On Debian systems, the full text of the GNU General Public License
 version 3 can be found in /usr/share/common-licenses/GPL-3.
COPY
{
	echo "amtctl ($VERSION) unstable; urgency=medium"
	echo
	echo "  * Release $VERSION, see https://github.com/ddimension/intel-amt/releases"
	echo
	echo " -- ddimension <ddimension@users.noreply.github.com>  $(date -R -d "@${SOURCE_DATE_EPOCH:-$(date +%s)}")"
} | gzip -9n > "$ROOT/usr/share/doc/amtctl/changelog.gz"

mkdir -p "$ROOT/DEBIAN"
size=$(du -sk --exclude=DEBIAN "$ROOT" | cut -f1)
cat > "$ROOT/DEBIAN/control" <<CTRL
Package: amtctl
Version: $VERSION
Architecture: $ARCH
Maintainer: ddimension <ddimension@users.noreply.github.com>
Installed-Size: $size
Section: admin
Priority: optional
Homepage: https://github.com/ddimension/intel-amt
Description: ipmitool-style command line client for Intel AMT
 amtctl talks to Intel AMT locally through /dev/mei0 (AMTHI and WS-MAN over
 LME, no LMS needed) or over the network (WS-MAN on 16992/16993): power and
 boot control, Serial-over-LAN, IDE-R/USB-R, KVM proxy for VNC viewers,
 network settings, event log, users and clock sync.
 .
 Static binary. The timer amt-time-sync.timer (keeps the AMT clock in sync
 with the host) is installed but not enabled.
CTRL

mkdir -p "$OUT"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT/amtctl_${VERSION}_${ARCH}.deb" >/dev/null
echo "$OUT/amtctl_${VERSION}_${ARCH}.deb"
