#!/usr/bin/env bash
# Build the ammonite-ssh-config Debian package without root.
# Usage: ./build-deb.sh [outdir]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
PKG=ammonite-ssh-config
APP_ID=com.webaugur.AmmoniteSshConfig
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
[ -n "$VERSION" ] || { echo "cannot read version from Cargo.toml" >&2; exit 1; }
DEBVER="$VERSION-1"
ARCH="$(dpkg --print-architecture)"
OUT="$(readlink -f -m "${1:-$ROOT/packaging/out}")"
RUN_BUILD="${RUN_BUILD:-/home/user/Documents/IndianaDell/bin/run-build}"

if [ -x "$RUN_BUILD" ]; then
  "$RUN_BUILD" -- cargo build --release --locked --offline
else
  cargo build --release --locked --offline -j2
fi
BIN="$ROOT/target/release/$PKG"
[ -x "$BIN" ] || { echo "missing $BIN" >&2; exit 1; }

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
D="$STAGE/root"
install -d -m 755 "$D/DEBIAN" "$D/usr/bin" "$D/usr/share/applications" "$D/usr/share/icons/hicolor/scalable/apps" "$D/usr/share/doc/$PKG"
install -m 755 "$BIN" "$D/usr/bin/$PKG"
strip --strip-unneeded "$D/usr/bin/$PKG" 2>/dev/null || true
install -m 644 "data/$APP_ID.desktop" "$D/usr/share/applications/$APP_ID.desktop"
install -m 644 "data/$APP_ID.svg" "$D/usr/share/icons/hicolor/scalable/apps/$APP_ID.svg"
install -D -m 644 data/ammonite-ssh.service "$D/etc/avahi/services/ammonite-ssh.service"
echo /etc/avahi/services/ammonite-ssh.service > "$D/DEBIAN/conffiles"
install -m 644 README.md "$D/usr/share/doc/$PKG/README.md"
install -m 644 LICENSE "$D/usr/share/doc/$PKG/copyright"
cat > "$D/usr/share/doc/$PKG/changelog.Debian" <<EOF
$PKG ($DEBVER) stable; urgency=medium

  * Wake sleeping hosts and store MAC addresses in SSH config.
  * Fix crash when selecting or deselecting a host on the Hosts tab.
  * Add Hosts tab with Avahi discovery, manual network scan, and key distribution.
  * Create, import, list, rotate, and remove SSH keys and
    manage the local user's authorized_keys.

 -- David L Norris <dave@webaugur.com>  $(date -R)
EOF
gzip -9n -f "$D/usr/share/doc/$PKG/changelog.Debian"

mkdir -p "$STAGE/debian"
cat > "$STAGE/debian/control" <<EOF
Source: $PKG

Package: $PKG
Architecture: $ARCH
Description: placeholder
EOF
SHLIBS="$(cd "$STAGE" && dpkg-shlibdeps -O -e"$D/usr/bin/$PKG" 2>/dev/null | sed -n 's/^shlibs:Depends=//p')"
[ -n "$SHLIBS" ] || { echo "dpkg-shlibdeps produced no Depends" >&2; exit 1; }

find "$D/usr" -type d -exec chmod 755 {} +
find "$D/usr/share" -type f -exec chmod 644 {} +
( cd "$D" && find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum > DEBIAN/md5sums )
SIZE="$(du -ks "$D/usr" | cut -f1)"
cat > "$D/DEBIAN/control" <<EOF
Package: $PKG
Version: $DEBVER
Architecture: $ARCH
Maintainer: David L Norris <dave@webaugur.com>
Installed-Size: $SIZE
Depends: $SHLIBS, openssh-client, adwaita-icon-theme, avahi-utils, iproute2
Recommends: avahi-daemon
Section: utils
Priority: optional
Homepage: https://github.com/webaugur/ammonite-ssh-config
Description: SSH key manager for the Ammonite desktop
 Create, import, list, rotate, and remove SSH keys, and manage which public
 keys are authorized to sign in to the local user's account.
EOF
chmod 644 "$D/DEBIAN/control"
mkdir -p "$OUT"
DEB="$OUT/$PKG"_"$DEBVER"_"$ARCH".deb
SOURCE_DATE_EPOCH="$(git -C "$ROOT" log -1 --format=%ct)" dpkg-deb --root-owner-group -Zxz --build "$D" "$DEB" >/dev/null
echo "Built: $DEB"
