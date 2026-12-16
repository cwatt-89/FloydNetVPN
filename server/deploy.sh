#!/bin/bash
# Push the server code to the FloydVPN VM and (re)install it.
#   server/deploy.sh [VM_IP]        then: server/deploy.sh --selftest
set -euo pipefail
cd "$(dirname "$0")"
VM=${FNVPN_VM:-192.168.0.160}
KEY=$HOME/.ssh/floydvpn_ed25519
# Off the LAN, set FNVPN_VIA=<user>@<host> to hop through it (e.g. FloydDC with a Kerberos ticket).
PROXY=()
[ -n "${FNVPN_VIA:-}" ] && PROXY=(-o "ProxyCommand=ssh -o BatchMode=yes -o GSSAPIAuthentication=yes -W %h:%p $FNVPN_VIA")
SSH=(ssh -i "$KEY" -o BatchMode=yes "${PROXY[@]}" fnadmin@"$VM")

if [ "${1:-}" = "--selftest" ]; then
  "${SSH[@]}" 'sudo python3 -I /usr/local/lib/fnvpn/selftest.py'
  exit
fi
[ -n "${1:-}" ] && VM=$1 && SSH=(ssh -i "$KEY" -o BatchMode=yes "${PROXY[@]}" fnadmin@"$VM")

tar --exclude __pycache__ --exclude tests -czf - fnvpn setup selftest.py \
  | "${SSH[@]}" 'rm -rf ~/fnvpn-src && mkdir ~/fnvpn-src && tar -xzf - -C ~/fnvpn-src'
"${SSH[@]}" 'sudo ~/fnvpn-src/setup/install.sh && sudo install -m 0644 ~/fnvpn-src/selftest.py /usr/local/lib/fnvpn/selftest.py'
