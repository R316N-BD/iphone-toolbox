#!/usr/bin/env bash
# Build the .deb for iphone-toolbox. Requires: dpkg-deb, python3.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(git describe --tags 2>/dev/null || echo 0.1.0)
VER="${VERSION#v}"
STAGE=packaging/deb
rm -rf "$STAGE/usr/lib/iphone-toolbox"
mkdir -p "$STAGE/usr/lib/iphone-toolbox" "$STAGE/usr/bin"
cp -r toolbox "$STAGE/usr/lib/iphone-toolbox/toolbox"
cp requirements.txt "$STAGE/usr/lib/iphone-toolbox/" 2>/dev/null || true
cat > "$STAGE/usr/bin/iphone-toolbox" <<LAUNCH
#!/bin/sh
exec python3 /usr/lib/iphone-toolbox/toolbox/gui_server.py "\$@"
LAUNCH
chmod +x "$STAGE/usr/bin/iphone-toolbox"
cat > "$STAGE/DEBIAN/control" <<CTRL
Package: iphone-toolbox
Version: $VER
Section: utils
Priority: optional
Architecture: all
Depends: python3, usbmuxd
Maintainer: R316N-BD <r316n-bd@users.noreply.github.com>
Description: Simple app to check, trust, activate and rescue iPhones and iPads
 Plug in an iPhone or iPad and use big plain-language buttons to check the
 device, trust this computer, fix activation, download firmware and more.
CTRL
mkdir -p dist
dpkg-deb --build --root-owner-group "$STAGE" "dist/iphone-toolbox_${VER}_all.deb"
echo "built: dist/iphone-toolbox_${VER}_all.deb"
