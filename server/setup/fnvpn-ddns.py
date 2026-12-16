"""Keep vpn.<zone> pointed at FloydNet's public IP (Cloudflare DNS, DNS-only record).

Runs from fnvpn-ddns.timer every 5 minutes. Reads /etc/fnvpn/ddns.json:
  {"zone": "floydnetgroup.org", "record": "vpn.floydnetgroup.org"}
and the API token from /etc/fnvpn/cloudflare.token (root-only). The token should be a
Cloudflare "Edit zone DNS" token limited to that one zone.

The record must stay DNS-only (grey cloud): Cloudflare's proxy doesn't carry WireGuard UDP.
Exit codes: 0 ok/unchanged, 1 error, 2 not configured yet.
"""
import json
import os
import sys
import urllib.error
import urllib.request

API = "https://api.cloudflare.com/client/v4"
CONF = "/etc/fnvpn/ddns.json"
TOKEN = "/etc/fnvpn/cloudflare.token"
STATE = "/var/lib/fnvpn/ddns-last-ip"


def ipv4(s):
    parts = s.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 and str(int(p)) == p for p in parts)


def public_ip():
    """Ask Cloudflare's own trace endpoint (no third party), then fall back to ifconfig.co."""
    for url, parse in (
        ("https://1.1.1.1/cdn-cgi/trace", lambda t: dict(l.split("=", 1) for l in t.splitlines() if "=" in l).get("ip", "")),
        ("https://ifconfig.co/ip", lambda t: t.strip()),
    ):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "fnvpn-ddns"}), timeout=10) as r:
                ip = parse(r.read().decode())
            if ipv4(ip):
                return ip
        except Exception as e:
            print(f"public IP via {url} failed: {e}", file=sys.stderr)
    raise RuntimeError("couldn't determine the public IP")


def cf(token, method, path, body=None):
    req = urllib.request.Request(API + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token}",
                                          "Content-Type": "application/json", "User-Agent": "fnvpn-ddns"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.load(r)
    except urllib.error.HTTPError as e:
        data = json.loads(e.read() or b"{}")
    if not data.get("success"):
        errs = "; ".join(e.get("message", "?") for e in data.get("errors", [])) or "unknown error"
        raise RuntimeError(f"Cloudflare {method} {path.split('?')[0]}: {errs}")
    return data["result"]


def main():
    if not (os.path.exists(CONF) and os.path.exists(TOKEN)):
        print("not configured: need /etc/fnvpn/ddns.json and /etc/fnvpn/cloudflare.token", file=sys.stderr)
        return 2
    with open(CONF) as f:
        conf = json.load(f)
    with open(TOKEN) as f:
        token = f.read().strip()
    zone_name, record = conf["zone"], conf["record"]
    force = "--force" in sys.argv

    ip = public_ip()
    try:
        last = open(STATE).read().strip()
    except FileNotFoundError:
        last = ""
    if ip == last and not force:
        return 0

    zone_id = conf.get("zone_id")
    if not zone_id:
        zones = cf(token, "GET", f"/zones?name={zone_name}")
        if not zones:
            raise RuntimeError(f"token can't see zone {zone_name}")
        zone_id = zones[0]["id"]
    recs = cf(token, "GET", f"/zones/{zone_id}/dns_records?type=A&name={record}")
    body = {"type": "A", "name": record, "content": ip, "ttl": 120, "proxied": False,
            "comment": "FloydNet VPN — updated by fnvpn-ddns on the FloydVPN VM"}
    if recs:
        rec = recs[0]
        if rec["content"] != ip or rec.get("proxied"):
            cf(token, "PATCH", f"/zones/{zone_id}/dns_records/{rec['id']}", body)
            print(f"{record}: {rec['content']} -> {ip}")
        else:
            print(f"{record}: already {ip}")
    else:
        cf(token, "POST", f"/zones/{zone_id}/dns_records", body)
        print(f"{record}: created -> {ip}")
    with open(STATE, "w") as f:
        f.write(ip)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
