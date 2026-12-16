"""End-to-end self test, run on the VPN VM as root:  sudo python3 -I selftest.py

Builds a throw-away WireGuard client in a network namespace, registers it as a device,
and checks the gate really works: signed-out the client reaches only the login service;
once its tunnel IP is authorized it reaches FloydDC; after revoke it's cut off again.
Uses a non-existent AD user, so no real account can be locked out. Cleans up after itself.
"""
import json
import os
import socket
import ssl  # noqa: F401  (import check only)
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, "/usr/local/lib/fnvpn")
from fnvpn.config import Config          # noqa: E402
from fnvpn.store import Store            # noqa: E402

NS = "fntest"
DEV = "fnvpn-selftest"
results = []


def sh(cmd, check=True, input=None):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, input=input)
    if check and r.returncode != 0:
        raise RuntimeError(f"{cmd}: {r.stderr.strip()}")
    return r.stdout.strip()


def check(name, ok, detail=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not ok else ""))


def ns(cmd, check=False):
    return subprocess.run(f"ip netns exec {NS} {cmd}", shell=True, capture_output=True, text=True)


def http(method, path, body=None, timeout=20):
    data = json.dumps(body).encode() if body is not None else None
    code = f"""
import json,urllib.request,urllib.error
req=urllib.request.Request('http://{cfg.server_ip}:{cfg.auth_port}{path}',data={data!r},method='{method}',headers={{'Content-Type':'application/json'}})
try:
    r=urllib.request.urlopen(req,timeout={timeout}); print(r.status); print(r.read().decode())
except urllib.error.HTTPError as e:
    print(e.code); print(e.read().decode())
"""
    r = subprocess.run(["ip", "netns", "exec", NS, "python3", "-I", "-c", code],
                       capture_output=True, text=True, timeout=timeout + 5)
    lines = r.stdout.splitlines()
    if not lines:
        return 0, {"stderr": r.stderr.strip()[-200:]}
    return int(lines[0]), json.loads(lines[1]) if len(lines) > 1 else {}


def cleanup():
    sh(f"ip netns del {NS}", check=False)
    sh("ip link del fnt-h", check=False)
    peers = store.peers()
    if DEV in peers:
        ip = peers[DEV]["ip"]
        del peers[DEV]
        store.save_peers(peers)
        sh(["/usr/local/sbin/fnvpn-admin", "list"], check=False)
        # re-render wg0 without the test peer
        from fnvpn import admin
        admin.render_wg_conf(cfg, store)
        sh(f"nft delete element inet fnvpn authorized {{ {ip} }}", check=False)


cfg = Config.load()
store = Store(cfg)

# --- static checks
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
k = AESGCM.generate_key(256)
check("AES-GCM available", AESGCM(k).decrypt(b"0" * 12, AESGCM(k).encrypt(b"0" * 12, b"x", b"a"), b"a") == b"x")
check("ip_forward on", sh("sysctl -n net.ipv4.ip_forward") == "1")
check("nft table + set loaded", "authorized" in sh("nft list table inet fnvpn", check=False))
wg = sh("wg show wg0", check=False)
check("wg0 up", "listening port" in wg, wg[:100])
check("login service active", sh("systemctl is-active fnvpn-auth", check=False) == "active")
check("mfa.key 32 bytes, not world-readable",
      os.path.getsize(cfg.key_path) == 32 and not os.stat(cfg.key_path).st_mode & 0o007)
ts = sh("timedatectl show -p NTPSynchronized --value", check=False)
check("clock NTP-synchronized", ts == "yes", ts)
s = socket.socket(); s.settimeout(3)
check("FloydDC Kerberos port reachable", s.connect_ex((cfg.dc_host, 88)) == 0); s.close()

# --- end to end through a real tunnel
cleanup()
try:
    priv = sh("wg genkey"); pub = sh("wg pubkey", input=priv)
    sh(["/usr/local/sbin/fnvpn-admin", "add-device", DEV, "--owner", "fnvpn-selftest",
        "--public-key", pub, "-o", "/dev/null"])
    peer = store.peers()[DEV]
    srv_pub = sh("wg show wg0 public-key")
    sh(f"ip netns add {NS}")
    sh(f"ip link add fnt-h type veth peer name fnt-n")
    sh(f"ip link set fnt-n netns {NS}")
    sh("ip addr add 172.31.255.1/30 dev fnt-h && ip link set fnt-h up")
    sh(f"ip netns exec {NS} sh -c 'ip addr add 172.31.255.2/30 dev fnt-n && ip link set fnt-n up && ip link set lo up'")
    sh(f"ip netns exec {NS} ip link add wgt type wireguard")
    keyfile = f"/run/{NS}.key"
    with open(os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(priv)
    allowed = ",".join([f"{cfg.server_ip}/32"] + cfg.lan_cidrs)
    sh(f"ip netns exec {NS} wg set wgt private-key {keyfile} peer {srv_pub} "
       f"endpoint 172.31.255.1:{cfg.listen_port} allowed-ips {allowed} persistent-keepalive 5")
    os.unlink(keyfile)
    sh(f"ip netns exec {NS} sh -c 'ip addr add {peer['ip']}/32 dev wgt && ip link set wgt up'")
    for c in [f"{cfg.server_ip}/32"] + cfg.lan_cidrs:
        sh(f"ip netns exec {NS} ip route add {c} dev wgt")

    st, body = http("GET", "/v1/status")
    check("signed-out: login service reachable through tunnel", st == 200 and body.get("authorized") is False, f"{st} {body}")
    check("signed-out: FloydDC blocked", ns(f"ping -c1 -W2 {cfg.dns_server}").returncode != 0)

    st, body = http("POST", "/v1/login", {"username": "fnvpn-selftest", "password": "not-a-password", "code": "123456"})
    check("bad AD login -> 401 (KDC answered, not 503)", st == 401, f"{st} {body}")
    st, body = http("POST", "/v1/login", {"username": "cwatt-da", "password": "x", "code": "1"})
    check("someone else's username on this device -> 401", st == 401, f"{st} {body}")
    check("still blocked after failed logins", ns(f"ping -c1 -W2 {cfg.dns_server}").returncode != 0)

    # simulate a successful sign-in (the gate's only effect on the network)
    sh(f"nft add element inet fnvpn authorized {{ {peer['ip']} timeout 60s }}")
    r = ns(f"ping -c1 -W3 {cfg.dns_server}")
    check("signed-in: FloydDC reachable", r.returncode == 0, r.stdout[-120:])
    r = ns(f"python3 -I -c \"import socket;s=socket.create_connection(('{cfg.dns_server}',88),3);print('ok')\"")
    check("signed-in: TCP to FloydDC works", "ok" in r.stdout, r.stderr[-120:])

    sh(f"nft delete element inet fnvpn authorized {{ {peer['ip']} }}")
    check("signed-out again: blocked", ns(f"ping -c1 -W2 {cfg.dns_server}").returncode != 0)
    r = ns(f"ping -c1 -W2 8.8.8.8")
    check("internet via VPN not allowed", r.returncode != 0)
finally:
    cleanup()

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
