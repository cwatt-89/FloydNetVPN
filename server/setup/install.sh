#!/bin/bash
# Install / upgrade the FloydNet VPN server on Debian 12/13. Run as root from the
# copied repo:  sudo ./server/setup/install.sh
# Safe to re-run: keys, devices and MFA enrolments are kept.
set -euo pipefail
cd "$(dirname "$0")/.."            # -> server/
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q wireguard-tools nftables python3 python3-cryptography \
    krb5-user ldap-utils libsasl2-modules-gssapi-mit systemd-timesyncd >/dev/null

id fnvpn >/dev/null 2>&1 || useradd --system --home-dir /var/lib/fnvpn --shell /usr/sbin/nologin fnvpn
install -d -o root -g fnvpn -m 0750 /etc/fnvpn
install -d -o fnvpn -g fnvpn -m 0750 /var/lib/fnvpn
install -d -m 0700 /etc/wireguard

# Code
rm -rf /usr/local/lib/fnvpn
install -d /usr/local/lib/fnvpn/fnvpn
install -m 0644 fnvpn/*.py /usr/local/lib/fnvpn/fnvpn/
cat > /usr/local/lib/fnvpn/run-auth.py <<'EOF'
import sys; sys.path.insert(0, "/usr/local/lib/fnvpn")
from fnvpn.server import main; main()
EOF
cat > /usr/local/sbin/fnvpn-admin <<'EOF'
#!/usr/bin/python3 -I
import sys; sys.path.insert(0, "/usr/local/lib/fnvpn")
from fnvpn.admin import main; main()
EOF
chmod 0755 /usr/local/sbin/fnvpn-admin

# Config (only if missing)
if [ ! -f /etc/fnvpn/config.json ]; then
  install -o root -g fnvpn -m 0640 setup/config.example.json /etc/fnvpn/config.json
fi
cfg() { python3 -c "import json,sys;print(json.load(open('/etc/fnvpn/config.json')).get(sys.argv[1],sys.argv[2]))" "$@"; }
REALM=$(cfg realm AD.FLOYDNETGROUP.COM)
DC=$(cfg dc_host floyddc.ad.floydnetgroup.com)
DNS=$(cfg dns_server 192.168.0.150)
TUNNEL=$(cfg tunnel_cidr 10.99.0.0/24)
WG_PORT=$(cfg listen_port 51820)
AUTH_PORT=$(cfg auth_port 8080)
REG_PORT=$(cfg register_port 443)
LAN=$(python3 -c "import json;print(', '.join(json.load(open('/etc/fnvpn/config.json')).get('lan_cidrs',['192.168.0.0/24'])))")
SERVER_IP=$(python3 -c "import ipaddress,sys;print(next(ipaddress.ip_network(sys.argv[1]).hosts()))" "$TUNNEL")
LAN_IF=$(ip -4 route show default | awk '{print $5; exit}')
[ -n "$LAN_IF" ] || { echo "no default route; is the network up?" >&2; exit 1; }

# Kerberos: talk to FloydDC directly, no DNS SRV / reverse lookups.
cat > /etc/krb5.conf <<EOF
[libdefaults]
    default_realm = $REALM
    dns_lookup_kdc = false
    dns_lookup_realm = false
    rdns = false
    dns_canonicalize_hostname = false
    forwardable = false
[realms]
    $REALM = {
        kdc = $DC
        admin_server = $DC
    }
[domain_realm]
    .$(echo "$REALM" | tr 'A-Z' 'a-z') = $REALM
EOF

# Kerberos breaks with >5 min clock skew: sync from the DC.
mkdir -p /etc/systemd/timesyncd.conf.d
printf '[Time]\nNTP=%s\n' "$DC" > /etc/systemd/timesyncd.conf.d/fnvpn.conf
systemctl enable --now systemd-timesyncd >/dev/null 2>&1 || true
systemctl restart systemd-timesyncd || true

# Routing
echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/90-fnvpn.conf
sysctl -q -p /etc/sysctl.d/90-fnvpn.conf

# Firewall
mkdir -p /etc/nftables.d
sed -e "s|@LAN_IF@|$LAN_IF|g" -e "s|@WG_IF@|wg0|g" -e "s|@TUNNEL@|$TUNNEL|g" \
    -e "s|@SERVER_IP@|$SERVER_IP|g" -e "s|@LAN@|$LAN|g" -e "s|@WG_PORT@|$WG_PORT|g" \
    -e "s|@AUTH_PORT@|$AUTH_PORT|g" -e "s|@REG_PORT@|$REG_PORT|g" setup/fnvpn.nft.in > /etc/nftables.d/fnvpn.nft
grep -q 'nftables.d' /etc/nftables.conf || echo 'include "/etc/nftables.d/*.nft"' >> /etc/nftables.conf
nft -c -f /etc/nftables.d/fnvpn.nft
systemctl enable nftables >/dev/null
systemctl restart nftables

# WireGuard + keys
/usr/local/sbin/fnvpn-admin init
chown root:fnvpn /etc/fnvpn/mfa.key; chmod 0640 /etc/fnvpn/mfa.key
chown root:fnvpn /etc/fnvpn/register.key; chmod 0640 /etc/fnvpn/register.key
# Self-registered devices live in peers.json (written by the service); rebuild wg0.conf
# from it before every start so they survive a reboot.
mkdir -p /etc/systemd/system/wg-quick@wg0.service.d
printf '[Service]\nExecStartPre=/usr/local/sbin/fnvpn-admin render\n' > /etc/systemd/system/wg-quick@wg0.service.d/fnvpn.conf
systemctl daemon-reload
systemctl enable wg-quick@wg0 >/dev/null
systemctl restart wg-quick@wg0

# Dynamic DNS (Cloudflare). Idle until /etc/fnvpn/cloudflare.token exists.
install -m 0644 setup/fnvpn-ddns.py /usr/local/lib/fnvpn/fnvpn-ddns.py
[ -f /etc/fnvpn/ddns.json ] || printf '{"zone": "floydnetgroup.org", "record": "vpn.floydnetgroup.org"}\n' > /etc/fnvpn/ddns.json
install -m 0644 setup/fnvpn-ddns.service setup/fnvpn-ddns.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now fnvpn-ddns.timer >/dev/null

# Login service
install -m 0644 setup/fnvpn-auth.service /etc/systemd/system/fnvpn-auth.service
systemctl daemon-reload
systemctl enable fnvpn-auth >/dev/null
systemctl restart fnvpn-auth
sleep 1
systemctl --no-pager --lines=5 status fnvpn-auth | sed -n '1,8p'
echo
echo "Done. LAN interface $LAN_IF, tunnel $TUNNEL, login service $SERVER_IP:$AUTH_PORT."
echo "Registration: https://<public name>:$REG_PORT (forward TCP $REG_PORT on the router)."
echo "New user: fnvpn-admin allow-enroll <aduser>, then they install the app and sign in."
