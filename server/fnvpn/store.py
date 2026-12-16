"""On-disk state: peers (devices) and MFA enrolments.

peers.json  {name: {public_key, ip, owner, created, revoked}}
mfa.json    {user: {secret: <AES-GCM blob, b64>, last_step, enrolled}}
grants.json {user: expires_epoch}   one-shot permission to enrol MFA

TOTP secrets are encrypted with a 256-bit key in /etc/fnvpn/mfa.key (root:fnvpn 0640),
so a copy of /var/lib/fnvpn alone (e.g. a backup) does not leak them.
"""
import base64
import contextlib
import fcntl
import ipaddress
import json
import os
import re
import secrets
import tempfile
import threading
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_lock = threading.RLock()

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")


class StoreError(Exception):
    pass


def clean_device_name(raw):
    """A computer name → a device name: letters, digits, . _ - only, max 32."""
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", str(raw or "")).strip("-._")[:32]
    return s if NAME_RE.match(s) else "device"


def make_profile(cfg, server_pub, name, owner, ip):
    return {
        "format": "fnvpn-profile/1",
        "name": "FloydNet",
        "device": name,
        "owner": owner,
        "endpoint": cfg.endpoint,
        "server_public_key": server_pub,
        "address": f"{ip}/32",
        "auth_url": f"http://{cfg.server_ip}:{cfg.auth_port}",
        "routes": [f"{cfg.server_ip}/32"] + cfg.lan_cidrs,
        "dns": cfg.dns_server,
        "dns_domains": cfg.dns_domains,
        "lan_cidrs": cfg.lan_cidrs,
    }


def _read(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def _write(path, data, mode=0o640):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        if os.geteuid() == 0:  # fnvpn-admin runs as root; keep files owned like the dir
            st = os.stat(d)
            os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def create_key(path):
    if os.path.exists(path):
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    with os.fdopen(fd, "wb") as f:
        f.write(secrets.token_bytes(32))


class Store:
    def __init__(self, cfg):
        self.cfg = cfg
        self.dir = cfg.state_dir
        os.makedirs(self.dir, exist_ok=True)

    # --- paths
    def _p(self, name):
        return os.path.join(self.dir, name)

    # --- encryption
    def _aead(self):
        with open(self.cfg.key_path, "rb") as f:
            key = f.read()
        if len(key) != 32:
            raise RuntimeError("mfa.key must be 32 bytes")
        return AESGCM(key)

    def _seal(self, user, plaintext):
        nonce = secrets.token_bytes(12)
        ct = self._aead().encrypt(nonce, plaintext.encode(), user.lower().encode())
        return base64.b64encode(nonce + ct).decode()

    def _open(self, user, blob):
        raw = base64.b64decode(blob)
        return self._aead().decrypt(raw[:12], raw[12:], user.lower().encode()).decode()

    # --- peers
    @contextlib.contextmanager
    def _peer_lock(self):
        """Cross-process lock: fnvpn-admin (root) and the service (fnvpn) both edit peers.json."""
        path = self._p("peers.lock")
        try:
            fd = os.open(path, os.O_RDONLY | os.O_CREAT, 0o644)
        except PermissionError:
            fd = os.open(path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with _lock:
                yield
        finally:
            os.close(fd)

    def _next_ip(self, peers):
        used = {p["ip"] for p in peers.values() if not p.get("revoked")} | {self.cfg.server_ip}
        for host in self.cfg.network.hosts():
            if str(host) not in used:
                return str(host)
        raise StoreError("tunnel network is full")

    def add_peer(self, name, owner, pub):
        """Admin add: fails if an active device has that name."""
        if not NAME_RE.match(name):
            raise StoreError("device name: letters, digits, . _ - (max 32)")
        if not KEY_RE.match(pub):
            raise StoreError("bad public key")
        with self._peer_lock():
            peers = self.peers()
            if name in peers and not peers[name].get("revoked"):
                raise StoreError(f"device {name} already exists")
            if any(p["public_key"] == pub and not p.get("revoked") for p in peers.values()):
                raise StoreError("that public key is already registered")
            ip = self._next_ip(peers)
            peers[name] = {"public_key": pub, "ip": ip, "owner": owner, "created": int(time.time())}
            self.save_peers(peers)
            return ip

    def register_device(self, owner, wanted, pub, max_devices):
        """Self-service add. Returns (name, ip, old_public_key_or_None).
        Same key again → the existing device. Same owner + same name → new key, same IP
        (an app reinstall). Name owned by someone else → name-2, name-3…"""
        if not KEY_RE.match(pub):
            raise StoreError("bad public key")
        owner = owner.lower()
        name = clean_device_name(wanted)
        with self._peer_lock():
            peers = self.peers()
            active = {n: p for n, p in peers.items() if not p.get("revoked")}
            for n, p in active.items():
                if p["public_key"] == pub:
                    if (p.get("owner") or "").lower() != owner:
                        raise StoreError("that key belongs to another user's device")
                    return n, p["ip"], None
            mine = active.get(name)
            if mine and (mine.get("owner") or "").lower() == owner:
                old = mine["public_key"]
                mine["public_key"] = pub
                mine["rekeyed"] = int(time.time())
                self.save_peers(peers)
                return name, mine["ip"], old
            if sum(1 for p in active.values() if (p.get("owner") or "").lower() == owner) >= max_devices:
                raise StoreError(f"You already have {max_devices} devices. Ask the FloydNet admin to remove an old one.")
            base, i = name, 2
            while name in peers:   # never reuse a name, even a revoked one
                suffix = f"-{i}"
                name = base[:32 - len(suffix)] + suffix
                i += 1
            ip = self._next_ip(peers)
            peers[name] = {"public_key": pub, "ip": ip, "owner": owner,
                           "created": int(time.time()), "self_registered": True}
            self.save_peers(peers)
            return name, ip, None

    def peers(self):
        with _lock:
            return _read(self._p("peers.json"), {})

    def save_peers(self, peers):
        with _lock:
            _write(self._p("peers.json"), peers)

    def peer_by_ip(self, ip):
        for name, p in self.peers().items():
            if p.get("ip") == ip and not p.get("revoked"):
                return name, p
        return None, None

    # --- MFA
    def mfa(self, user):
        with _lock:
            rec = _read(self._p("mfa.json"), {}).get(user.lower())
        if not rec:
            return None
        return {"secret": self._open(user, rec["secret"]),
                "last_step": rec.get("last_step", -1), "enrolled": rec.get("enrolled")}

    def set_mfa(self, user, secret, last_step):
        with _lock:
            data = _read(self._p("mfa.json"), {})
            data[user.lower()] = {"secret": self._seal(user, secret),
                                  "last_step": last_step, "enrolled": int(time.time())}
            _write(self._p("mfa.json"), data)

    def touch_mfa(self, user, step):
        """Record the last accepted step so a code can't be replayed."""
        with _lock:
            data = _read(self._p("mfa.json"), {})
            rec = data.get(user.lower())
            if rec is not None and step > rec.get("last_step", -1):
                rec["last_step"] = step
                _write(self._p("mfa.json"), data)

    def reset_mfa(self, user):
        with _lock:
            data = _read(self._p("mfa.json"), {})
            existed = data.pop(user.lower(), None) is not None
            _write(self._p("mfa.json"), data)
            return existed

    def mfa_users(self):
        with _lock:
            return sorted(_read(self._p("mfa.json"), {}).keys())

    # --- enrolment grants
    def grant_enroll(self, user, hours=24):
        with _lock:
            data = _read(self._p("grants.json"), {})
            data[user.lower()] = int(time.time() + hours * 3600)
            _write(self._p("grants.json"), data)

    def may_enroll(self, user):
        with _lock:
            return _read(self._p("grants.json"), {}).get(user.lower(), 0) > time.time()

    def consume_grant(self, user):
        with _lock:
            data = _read(self._p("grants.json"), {})
            data.pop(user.lower(), None)
            _write(self._p("grants.json"), data)
