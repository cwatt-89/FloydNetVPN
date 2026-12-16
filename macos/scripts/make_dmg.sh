#!/bin/bash
# Builds dist/FloydNetVPN.dmg: the app, an Applications shortcut and the third-party notice.
# No Apple developer account: the app is ad-hoc signed, so first launch needs
# System Settings → Privacy & Security → Open Anyway.
set -euo pipefail
cd "$(dirname "$0")/.."
./scripts/build.sh >/dev/null
OUT=../dist/FloydNetVPN.dmg
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
cp -R build/FloydNetVPN.app "$STAGE/"
ln -s /Applications "$STAGE/Applications"
cp Resources/THIRD_PARTY.txt "$STAGE/Third-party licenses.txt"
mkdir -p ../dist
rm -f "$OUT"
hdiutil create -quiet -volname "FloydNet VPN" -srcfolder "$STAGE" -fs HFS+ -format UDZO -ov "$OUT"
echo "Built $(cd ../dist; pwd)/FloydNetVPN.dmg"
