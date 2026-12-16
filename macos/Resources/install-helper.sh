#!/bin/bash
# Installs the FloydNet VPN helper LaunchDaemon. Run as root by the app (admin prompt):
#   install-helper.sh <dir with fnvpn-helper, wireguard-go, wg> <uid allowed to use it>
#   install-helper.sh --uninstall
set -euo pipefail
LABEL=com.carterwatt.fnvpn.helper
DEST=/Library/PrivilegedHelperTools/com.carterwatt.fnvpn
PLIST=/Library/LaunchDaemons/$LABEL.plist
SUPPORT="/Library/Application Support/FloydNetVPN"

[ "$(id -u)" = 0 ] || { echo "must run as root" >&2; exit 1; }
launchctl bootout "system/$LABEL" 2>/dev/null || true

if [ "${1:-}" = "--uninstall" ]; then
  rm -rf "$DEST" "$PLIST" "$SUPPORT" /var/run/com.carterwatt.fnvpn.sock
  for f in /etc/resolver/*; do grep -q 'managed by FloydNet VPN' "$f" 2>/dev/null && rm -f "$f"; done
  echo "uninstalled"; exit 0
fi

SRC=$1; OWNER=$2
[[ "$OWNER" =~ ^[0-9]+$ ]] || { echo "bad uid" >&2; exit 2; }
for f in fnvpn-helper wireguard-go wg; do [ -f "$SRC/$f" ] || { echo "missing $f" >&2; exit 2; }; done

install -d -o root -g wheel -m 0755 "$DEST"
for f in fnvpn-helper wireguard-go wg; do install -o root -g wheel -m 0755 "$SRC/$f" "$DEST/$f"; done
install -d -o root -g wheel -m 0755 "$SUPPORT"
echo "$OWNER" > "$SUPPORT/owner"; chown root:wheel "$SUPPORT/owner"; chmod 0644 "$SUPPORT/owner"

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>$DEST/fnvpn-helper</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/var/log/fnvpn-helper.log</string>
</dict>
</plist>
EOF
chown root:wheel "$PLIST"; chmod 0644 "$PLIST"
launchctl bootstrap system "$PLIST"
echo "installed"
