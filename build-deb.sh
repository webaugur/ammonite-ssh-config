#!/usr/bin/env bash
# Build the ammonite-link and transitional ammonite-ssh-config packages without root.
# Usage: ./build-deb.sh [outdir]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
PKG=ammonite-link
OLD=ammonite-ssh-config
APP_ID=com.webaugur.AmmoniteLink
UUID=ammonite-link@webaugur.com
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
BIN="$ROOT/target/release/$OLD"
DAEMON="$ROOT/target/release/ammonite-linkd"
[ -x "$DAEMON" ] || { echo "missing $DAEMON" >&2; exit 1; }
[ -x "$BIN" ] || { echo "missing $BIN" >&2; exit 1; }

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
D="$STAGE/root"
install -d -m 755 "$D/DEBIAN" "$D/usr/bin" "$D/usr/share/applications" "$D/usr/share/icons/hicolor/scalable/apps" "$D/usr/share/doc/$PKG"
install -m 755 "$BIN" "$D/usr/bin/$PKG"
strip --strip-unneeded "$D/usr/bin/$PKG" 2>/dev/null || true
ln -s "$PKG" "$D/usr/bin/$OLD"
install -m 755 "$DAEMON" "$D/usr/bin/ammonite-linkd"
install -m 644 "data/$APP_ID.desktop" "$D/usr/share/applications/$APP_ID.desktop"
install -m 644 "data/com.webaugur.AmmoniteSshConfig.svg" "$D/usr/share/icons/hicolor/scalable/apps/$APP_ID.svg"
install -D -m 644 data/ammonite-linkd.service "$D/usr/lib/systemd/user/ammonite-linkd.service"
for t in default.target graphical-session.target; do
  install -d "$D/usr/lib/systemd/user/$t.wants"
  ln -s ../ammonite-linkd.service "$D/usr/lib/systemd/user/$t.wants/ammonite-linkd.service"
done
install -m 755 data/postinst "$D/DEBIAN/postinst"
install -D -m 644 "data/$APP_ID.Daemon.service" "$D/usr/share/dbus-1/services/$APP_ID.Daemon.service"
install -d "$D/usr/share/gnome-shell/extensions"
cp -r "extension/$UUID" "$D/usr/share/gnome-shell/extensions/$UUID"
glib-compile-schemas --strict "$D/usr/share/gnome-shell/extensions/$UUID/schemas"
install -D -m 755 "$ROOT/target/release/ammonite-link-powerkey" "$D/usr/libexec/ammonite-link-powerkey"
install -D -m 644 data/ammonite-link-powerkey.service "$D/usr/lib/systemd/system/ammonite-link-powerkey.service"
install -m 644 data/ammonite-link-input.service "$D/usr/lib/systemd/user/ammonite-link-input.service"
install -D -m 644 "data/$APP_ID.PowerKey.service" "$D/usr/share/dbus-1/system-services/$APP_ID.PowerKey.service"
install -D -m 644 "data/$APP_ID.PowerKey.conf" "$D/usr/share/dbus-1/system.d/$APP_ID.PowerKey.conf"
install -D -m 644 data/com.webaugur.ammonite-link.policy "$D/usr/share/polkit-1/actions/com.webaugur.ammonite-link.policy"
install -d "$D/usr/lib/systemd/system/multi-user.target.wants"
for u in ammonite-link-keygen.service ammonite-link-provision.service; do
  install -m 644 "data/$u" "$D/usr/lib/systemd/system/$u"
  ln -s "../$u" "$D/usr/lib/systemd/system/multi-user.target.wants/$u"
done
for u in ssh.service sshd@.service; do
  install -D -m 644 data/ssh-ammonite-link.conf "$D/usr/lib/systemd/system/$u.d/ammonite-link.conf"
done
install -d -m 755 "$D/etc/ssh/sshd_config.d"
install -D -m 755 data/ssh-wrapper "$D/usr/lib/ammonite-link/bin/ssh"
install -D -m 755 data/waypipe-ssh "$D/usr/lib/ammonite-link/waypipe-ssh"
install -D -m 755 data/dbus-daemon-quiet "$D/usr/lib/ammonite-link/dbus-daemon-quiet"
ln -s waypipe-ssh "$D/usr/lib/ammonite-link/waypipe-session"
install -D -m 644 data/ammonite-link-waypipe.sh "$D/etc/profile.d/ammonite-link-waypipe.sh"
install -D -m 644 data/80-ammonite-link-waypipe.conf "$D/usr/lib/environment.d/80-ammonite-link-waypipe.conf"
install -D -m 644 data/ammonite-link-waypipe.fish "$D/usr/share/fish/vendor_conf.d/ammonite-link-waypipe.fish"
install -D -m 644 data/headless.conf "$D/etc/ammonite-link/headless.conf"
install -D -m 644 data/doclog-source.toml "$D/usr/share/doclog/sources.d/ammonite-link.toml"
install -m 644 docs/DESIGN.md "$D/usr/share/doc/$PKG/DESIGN.md"
install -D -m 644 data/ammonite-ssh.service "$D/etc/avahi/services/ammonite-ssh.service"
printf '%s\n' /etc/avahi/services/ammonite-ssh.service /etc/ammonite-link/headless.conf /etc/profile.d/ammonite-link-waypipe.sh > "$D/DEBIAN/conffiles"
install -m 644 README.md "$D/usr/share/doc/$PKG/README.md"
install -m 644 LICENSE "$D/usr/share/doc/$PKG/copyright"
cat > "$D/usr/share/doc/$PKG/changelog.Debian" <<EOF
$PKG ($DEBVER) stable; urgency=medium

  * Chain Link menu: show it as the first item of the Ammonite power menu, above Settings, instead of a separate panel indicator; add an icon-only terminal button next to Wake on paired machines that opens Ptyxis with that machine's Chain Link profile; show a paired machine by name when its stored host name is an IP address (webaugur/ammonite#141).
  * Clipboard sharing: enable the Chain Link shell extension once per user when it is installed but not enabled, because only the extension can read and set the clipboard on GNOME Wayland; apply a clip received while the extension was not running once it starts; add ammonite-link ctl clipboard HOST [on|off] (webaugur/ammonite#140).
  * Share PipeWire audio with a paired machine: turn it on per machine to get "🔗 <machine> Speakers" and "🔗 <machine> Microphone" devices that play and record through the other machine over the Chain Link certificate SSH connection; off by default, reconnects with backoff, removed when turned off or unpaired; the tunnel never becomes the default sink or source; set with ammonite-link ctl audio HOST on|off or the Audio switch on the computer's page in Chain Link (webaugur/ammonite#83).
  * Share the Public folder, the Documents folder, both or neither with each paired machine (default Public); show the folders a paired machine shares as file manager bookmarks such as "🔗 Thumper Public", opened over SFTP with the Chain Link certificate; set with ammonite-link ctl share HOST public|documents|both|none or in the Chain Link app.
  * Keep one Lan Mouse and one portal input-capture session per login: wait for a slow start instead of restarting it, wait for the desktop before starting in control mode, and deactivate rather than remove a refusing peer's client (webaugur/ammonite#130).
  * Tag managed Lan Mouse clients with the Chain Link peer id and accept both ids in hooks (webaugur/ammonite#130).
  * Quiet forwarded waypipe sessions: private bus and activated services log to \$XDG_RUNTIME_DIR/ammonite-link/waypipe-<pid>.log, GTK_A11Y=none, GIO_USE_VFS=local, EGL_LOG_LEVEL=fatal (webaugur/ammonite#128).
  * Forward Wayland windows for interactive ssh <paired host> <command> as well as login shells; run waypipe with --no-gpu to avoid a waypipe crash in the NVIDIA driver (webaugur/ammonite#128).
  * Automatically forward Wayland windows over interactive SSH to paired machines with waypipe; disable with ammonite-link ctl waypipe off (webaugur/ammonite#128).
  * Add and remove Terminal (Ptyxis) profiles for paired machines; disable with ammonite-link ctl ptyxis off (webaugur/ammonite#126).
  * Remove the ssh.socket ordering that stopped SSH from starting at boot; order Chain Link key generation before sshd itself (webaugur/ammonite#123).
  * Reload SSH only when the SSH server is active.
  * Keep host certificate principals, SSH config aliases and certificate-authority known_hosts entries synchronized (webaugur/ammonite#124).
  * Show one entry per machine in ammonite-link ctl hosts (webaugur/ammonite#115).
  * Rename the app to Chain Link and add a Chain Link top-panel menu to wake and power down machines (webaugur/ammonite#120).
  * Highlight power-button pairing prompts with a red border.
  * Allow the root helper to write the SSH CA and sshd configuration; roll back failed pairings on both computers.
  * Show every pairing prompt on the desktop, text consoles, GDM login screen and lock screen; retry attaching the GNOME extension.
  * Hold all power-button devices through repeated press events and report failed grabs.
  * Log incoming pairing requests, drops, confirmation helper results and notification failures (webaugur/ammonite#119).
  * Treat IPv4-mapped IPv6 addresses as their IPv4 addresses in LAN checks.
  * Short-lived SSH certificates (per-machine user/host CAs, automatic 24h renewal, KRL revocation, verified password-auth disable, optional per-host IP restriction).
  * Non-blocking Wake-on-LAN with exponential backoff, Cancel button and desktop notifications (webaugur/ammonite#114).
  * Assume headless: run from boot on every install and accept input without a desktop.
  * Pause an edge whose peer refuses input and say so.
  * Rename ammonite-ssh-config to ammonite-link.
  * Add the unified host store, ammonite-linkd and local clipboard history.
  * Add Avahi discovery, power-button pairing, clipboard sync and sharing controls.
  * Export hosts for doclog search.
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
SHLIBS="$(cd "$STAGE" && dpkg-shlibdeps -O -e"$D/usr/bin/$PKG" -e"$D/usr/bin/ammonite-linkd" 2>/dev/null | sed -n 's/^shlibs:Depends=//p')"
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
Depends: $SHLIBS, openssh-client, adwaita-icon-theme, avahi-utils, iproute2, lan-mouse (>= 0.12.0-2), avahi-daemon, pipewire-bin, polkitd, dbus, dbus-daemon, python3, waypipe
Recommends: freerdp3-sdl, gnome-remote-desktop, ammonite-doclog
Provides: $OLD (= $DEBVER)
Breaks: $OLD (<< $DEBVER)
Replaces: $OLD (<< $DEBVER)
Section: utils
Priority: optional
Homepage: https://github.com/webaugur/ammonite-ssh-config
Description: Chain Link host sharing, clipboard history and SSH key manager
 Includes the ammonite-linkd user daemon and a GNOME Shell clipboard extension.
 Create, import, list, rotate, and remove SSH keys, and manage which public
 keys are authorized to sign in to the local user's account.
EOF
chmod 644 "$D/DEBIAN/control"
mkdir -p "$OUT"
DEB="$OUT/$PKG"_"$DEBVER"_"$ARCH".deb
SOURCE_DATE_EPOCH="$(git -C "$ROOT" log -1 --format=%ct)" dpkg-deb --root-owner-group -Zxz --build "$D" "$DEB" >/dev/null
echo "Built: $DEB"

T="$STAGE/trans"
install -d -m 755 "$T/DEBIAN" "$T/usr/share/doc/$OLD"
install -m 644 LICENSE "$T/usr/share/doc/$OLD/copyright"
install -m 644 "$D/usr/share/doc/$PKG/changelog.Debian.gz" "$T/usr/share/doc/$OLD/changelog.Debian.gz"
find "$T/usr" -type d -exec chmod 755 {} +
( cd "$T" && find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum > DEBIAN/md5sums )
cat > "$T/DEBIAN/control" <<EOF
Package: $OLD
Version: $DEBVER
Architecture: all
Maintainer: David L Norris <dave@webaugur.com>
Installed-Size: $(du -ks "$T/usr" | cut -f1)
Depends: $PKG (>= $DEBVER)
Section: oldlibs
Priority: optional
Homepage: https://github.com/webaugur/ammonite-ssh-config
Description: transitional package for ammonite-link
 ammonite-ssh-config has been renamed to ammonite-link. This package pulls in
 the new name and can be removed afterwards.
EOF
chmod 644 "$T/DEBIAN/control"
TDEB="$OUT/$OLD"_"$DEBVER"_all.deb
SOURCE_DATE_EPOCH="$(git -C "$ROOT" log -1 --format=%ct)" dpkg-deb --root-owner-group -Zxz --build "$T" "$TDEB" >/dev/null
echo "Built: $TDEB"
