"""The gate: an nftables set of tunnel IPs allowed past the VPN server.

Rules live in /etc/nftables.d/fnvpn.nft (see setup/). A peer not in @authorized can
only reach the login service on the server's tunnel IP; everything else is dropped.
Set elements carry a timeout, so sessions end even if this service dies.
"""
import ipaddress
import subprocess

TABLE = ("inet", "fnvpn")
SET = "authorized"


class Firewall:
    def __init__(self, runner=None):
        self.run = runner or self._nft

    @staticmethod
    def _nft(args):
        r = subprocess.run(["nft"] + args, capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            raise RuntimeError(f"nft {' '.join(args)}: {r.stderr.strip()}")
        return r.stdout

    @staticmethod
    def _ip(ip):
        return str(ipaddress.IPv4Address(ip))  # validates; raises on junk

    def allow(self, ip, seconds):
        ip = self._ip(ip)
        # delete first so a re-login resets the timeout
        self.revoke(ip)
        self.run(["add", "element", *TABLE, SET, "{", f"{ip} timeout {int(seconds)}s", "}"])

    def revoke(self, ip):
        ip = self._ip(ip)
        try:
            self.run(["delete", "element", *TABLE, SET, "{", ip, "}"])
        except RuntimeError:
            pass  # not present

    def flush(self):
        """Forget every session (used at service start: in-memory state was lost)."""
        self.run(["flush", "set", *TABLE, SET])

    def active(self):
        """{ip: seconds_left} for everything currently authorized."""
        import json
        out = self.run(["-j", "list", "set", *TABLE, SET])
        res = {}
        for item in json.loads(out).get("nftables", []):
            s = item.get("set")
            if not s:
                continue
            for el in s.get("elem", []):
                e = el.get("elem", el) if isinstance(el, dict) else el
                if isinstance(e, dict):
                    res[e.get("val")] = e.get("expires", e.get("timeout", 0))
                else:
                    res[e] = 0
        return res
