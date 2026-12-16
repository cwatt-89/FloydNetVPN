#!/bin/bash
# Build the FloydVPN VM on FloydDC's Hyper-V from this Mac.
#   server/hyperv/build-vm.sh [VM_IP]          (default 192.168.0.160)
# Needs: a Kerberos ticket for a DC admin (kinit cwatt-da@AD.FLOYDNETGROUP.COM),
#        qemu-img, hdiutil. Downloads the official Debian 13 cloud image (checksum-verified).
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
VM_IP=${1:-192.168.0.160}
GATEWAY=192.168.0.1
DNS=192.168.0.150
DC=floyddc.ad.floydnetgroup.com
DC_USER=${FNVPN_DC_USER:-cwatt-da@ad.floydnetgroup.com}
IMG_URL=https://cloud.debian.org/images/cloud/trixie/latest
IMG=debian-13-generic-amd64.qcow2
BUILD=$ROOT/build/vm
KEY=$HOME/.ssh/floydvpn_ed25519

mkdir -p "$BUILD"
[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C fnadmin@floydvpn -f "$KEY"

echo "== image"
curl -fsSL -o "$BUILD/SHA512SUMS" "$IMG_URL/SHA512SUMS"
if ! (cd "$BUILD" && grep " $IMG\$" SHA512SUMS | shasum -a 512 -c - >/dev/null 2>&1); then
  curl -fL -C - --progress-bar -o "$BUILD/$IMG" "$IMG_URL/$IMG"
  (cd "$BUILD" && grep " $IMG\$" SHA512SUMS | shasum -a 512 -c -)
fi
rm -f "$BUILD/floydvpn.vhdx"
qemu-img convert -p -O vhdx -o subformat=dynamic "$BUILD/$IMG" "$BUILD/floydvpn.vhdx"

echo "== cloud-init seed"
SEED=$BUILD/seed; rm -rf "$SEED" "$BUILD/seed.iso"; mkdir -p "$SEED"
sed "s|@SSH_KEY@|$(cat "$KEY.pub")|" user-data.in > "$SEED/user-data"
sed -e "s|@VM_IP@|$VM_IP|" -e "s|@GATEWAY@|$GATEWAY|" -e "s|@DNS@|$DNS|" network-config.in > "$SEED/network-config"
printf 'instance-id: floydvpn-%s\nlocal-hostname: floydvpn\n' "$(date +%s)" > "$SEED/meta-data"
hdiutil makehybrid -quiet -iso -joliet -default-volume-name cidata -o "$BUILD/seed.iso" "$SEED"

echo "== copy to FloydDC"
./dc-ps.sh <<'EOF'
$ErrorActionPreference = 'Stop'
if (Get-VM -Name FloydVPN -ErrorAction SilentlyContinue) { throw 'VM FloydVPN already exists' }
New-Item -ItemType Directory -Force -Path 'C:\Hyper-V\FloydVPN' | Out-Null
EOF
scp -O -o BatchMode=yes -o GSSAPIAuthentication=yes -o User="$DC_USER" \
    "$BUILD/floydvpn.vhdx" "$BUILD/seed.iso" "$DC:C:/Hyper-V/FloydVPN/"

echo "== create VM"
./dc-ps.sh new-vm.ps1

echo "== waiting for SSH on $VM_IP"
for i in $(seq 1 60); do
  if ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=accept-new \
         fnadmin@"$VM_IP" 'cloud-init status --wait >/dev/null; echo ready' 2>/dev/null; then
    echo "VM is up: ssh -i $KEY fnadmin@$VM_IP"; exit 0
  fi
  sleep 10
done
echo "VM did not come up within 10 min; check its console in Hyper-V Manager" >&2; exit 1
