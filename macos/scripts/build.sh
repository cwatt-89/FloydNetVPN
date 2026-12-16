#!/bin/bash
# Builds FloydNetVPN.app into ./build (and installs it to /Applications with --install).
# Bundles the root helper plus wireguard-go and wg (from Homebrew) under Contents/Resources/helper.
set -euo pipefail
cd "$(dirname "$0")/.."

# The Command Line Tools' newest SDK needs SwiftUI macro plugins that only ship with full Xcode.
if [ -z "${SDKROOT:-}" ] && [ -d /Library/Developer/CommandLineTools/SDKs/MacOSX26.sdk ] && ! xcode-select -p | grep -q Xcode.app; then
  export SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX26.sdk
fi

WG_GO=$(command -v wireguard-go || true); WG=$(command -v wg || true)
[ -n "$WG_GO" ] && [ -n "$WG" ] || { echo "need: brew install wireguard-go wireguard-tools" >&2; exit 1; }

swift build -c release
BIN=$(swift build -c release --show-bin-path)

NAME="FloydNetVPN"
APP="build/$NAME.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/helper"
cp "$BIN/FloydNetVPN" "$APP/Contents/MacOS/FloydNetVPN"
cp Resources/Info.plist "$APP/Contents/Info.plist"
# ATS refuses a self-signed cert for a public name before our pin check runs; exempt only the
# registration host(s) from clients/server.json. The app still accepts nothing but the pinned cert.
PB=/usr/libexec/PlistBuddy
$PB -c "Add :NSAppTransportSecurity:NSExceptionDomains dict" "$APP/Contents/Info.plist"
for host in $(python3 -I -c 'import json,sys,urllib.parse as u;print("\n".join(sorted({u.urlsplit(x).hostname for x in json.load(open(sys.argv[1]))["register_urls"]})))' ../clients/server.json); do
  $PB -c "Add :NSAppTransportSecurity:NSExceptionDomains:$host dict" \
      -c "Add :NSAppTransportSecurity:NSExceptionDomains:$host:NSExceptionAllowsInsecureHTTPLoads bool true" "$APP/Contents/Info.plist"
done
cp ../clients/server.json "$APP/Contents/Resources/server.json"   # built-in server details (no secrets)
cp Resources/THIRD_PARTY.txt "$APP/Contents/Resources/THIRD_PARTY.txt"
cp "$BIN/fnvpn-helper" "$APP/Contents/Resources/helper/fnvpn-helper"
cp "$(readlink -f "$WG_GO")" "$APP/Contents/Resources/helper/wireguard-go"
cp "$(readlink -f "$WG")" "$APP/Contents/Resources/helper/wg"
cp Resources/install-helper.sh "$APP/Contents/Resources/helper/install-helper.sh"
chmod 0755 "$APP/Contents/Resources/helper/"*

if [ ! -f Resources/AppIcon.icns ]; then
  TMP=$(mktemp -d)
  swift scripts/make_icon.swift "$TMP/icon_1024.png"
  ICONSET="$TMP/AppIcon.iconset"
  mkdir -p "$ICONSET"
  for s in 16 32 128 256 512; do
    sips -z $s $s "$TMP/icon_1024.png" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
    sips -z $((s*2)) $((s*2)) "$TMP/icon_1024.png" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET" -o Resources/AppIcon.icns
  rm -rf "$TMP"
fi
cp Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"

# Ad-hoc sign with a stable designated requirement so Keychain "Always Allow" survives rebuilds.
for f in "$APP/Contents/Resources/helper/"{fnvpn-helper,wireguard-go,wg}; do codesign --force --sign - "$f"; done
codesign --force --sign - -r='designated => identifier "com.carterwatt.FloydNetVPN"' "$APP"
echo "Built $APP"

if [ "${1:-}" = "--install" ]; then
  rm -rf "/Applications/$NAME.app"
  cp -R "$APP" "/Applications/$NAME.app"
  echo "Installed to /Applications/$NAME.app"
fi
