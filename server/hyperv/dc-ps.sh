#!/bin/bash
# Run a PowerShell script (file arg or stdin) on FloydDC over Kerberos SSH, as one unit.
# Piping into `powershell -Command -` silently drops multi-line statements (it waits for a
# blank line that never comes), so the script is sent as -EncodedCommand instead.
set -euo pipefail
DC=${FNVPN_DC:-floyddc.ad.floydnetgroup.com}
DC_USER=${FNVPN_DC_USER:-cwatt-da@ad.floydnetgroup.com}
body=$(cat "${1:-/dev/stdin}")
script='$ProgressPreference = "SilentlyContinue"'$'\n'"$body"
enc=$(printf '%s' "$script" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')
exec ssh -o BatchMode=yes -o GSSAPIAuthentication=yes -o User="$DC_USER" "$DC" \
  "powershell -NoProfile -NonInteractive -EncodedCommand $enc"
