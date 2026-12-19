#!/usr/bin/env bash
# build-deb.sh — assemble the FAT deb for iphone-toolbox.
# Bundles the libimobiledevice/irecovery/usbmuxd binaries + shared libs so the
# only dependency left is python3. Reuses the prebuilt tree from
# /opt/ios-pwn-kit when present, else falls back to ~/.local.
set -euo pipefail
cd "$(dirname "$0")/.."
# Version single-sourcing: the VERSION file drives deb filename + control Version.
if [ -f VERSION ]; then VERSION=$(cat VERSION); else VERSION=$(git describe --tags 2>/dev/null | sed 's/^v//' || echo 1.0.22); fi
STAGE=packaging/deb
PKG=usr/lib/iphone-toolbox

rm -rf "$STAGE/$PKG/bin" "$STAGE/$PKG/lib"
mkdir -p "$STAGE/$PKG/bin" "$STAGE/$PKG/lib" "$STAGE/usr/bin" dist

# --- vendor device binaries + shared libs ---
if [ -d /opt/ios-pwn-kit/bin ] && [ -d /opt/ios-pwn-kit/lib ]; then
    cp -a /opt/ios-pwn-kit/bin/. "$STAGE/$PKG/bin/"
    cp -a /opt/ios-pwn-kit/lib/. "$STAGE/$PKG/lib/"
else
    # CI/no-fat-tree path: vendor from the local system (workflow installs these)
    for src in "$HOME"/.local/bin /usr/bin /usr/sbin; do
        cp -a "$src"/idevice* "$STAGE/$PKG/bin/" 2>/dev/null || true
        cp -a "$src"/irecovery "$STAGE/$PKG/bin/" 2>/dev/null || true
        cp -a "$src"/usbmuxd "$STAGE/$PKG/bin/" 2>/dev/null || true
    done
    for src in "$HOME"/.local/lib /usr/lib/x86_64-linux-gnu; do
        cp -a "$src"/libimobiledevice* "$STAGE/$PKG/lib/" 2>/dev/null || true
        cp -a "$src"/libusbmuxd* "$STAGE/$PKG/lib/" 2>/dev/null || true
        cp -a "$src"/libirecovery* "$STAGE/$PKG/lib/" 2>/dev/null || true
        cp -a "$src"/libplist* "$STAGE/$PKG/lib/" 2>/dev/null || true
        cp -a "$src"/libusb* "$STAGE/$PKG/lib/" 2>/dev/null || true
    done
fi
[ -n "$(ls -A "$STAGE/$PKG/bin" 2>/dev/null)" ] || { echo "WARNING: no device binaries found — deb will need libimobiledevice installed"; }

# --- ship the toolbox code ---
rm -rf "$STAGE/$PKG/toolbox"
cp -r toolbox "$STAGE/$PKG/toolbox"
cp requirements.txt "$STAGE/$PKG/" 2>/dev/null || true

# --- launcher: prefer vendored binaries/libs ---
cat > "$STAGE/usr/bin/iphone-toolbox" <<LAUNCH
#!/bin/sh
PKGDIR=/usr/lib/iphone-toolbox
export LD_LIBRARY_PATH="\$PKGDIR/lib\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
export PATH="\$PKGDIR/bin:\$PATH"
exec python3 "\$PKGDIR/toolbox/gui_server.py" "\$@"
LAUNCH
chmod +x "$STAGE/usr/bin/iphone-toolbox"

# --- control: single dependency ---
cat > "$STAGE/DEBIAN/control" <<CTRL
Package: iphone-toolbox
Version: $VERSION
Section: utils
Priority: optional
Architecture: amd64
Depends: python3
Maintainer: R316N-BD <29131556+R316N-BD@users.noreply.github.com>
Description: Simple app to check, trust, activate and rescue iPhones and iPads
 Plug in an iPhone or iPad and use big plain-language buttons to check the
 device, trust this computer, fix activation, download firmware and more.
 FAT build: libimobiledevice/irecovery/usbmuxd binaries and libraries are
 bundled — only python3 is required.
CTRL

dpkg-deb --build --root-owner-group "$STAGE" "dist/iphone-toolbox_${VERSION}_amd64.deb"
echo "built: dist/iphone-toolbox_${VERSION}_amd64.deb"
