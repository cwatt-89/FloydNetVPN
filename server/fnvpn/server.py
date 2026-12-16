"""Login service. Listens only on the server's tunnel IP (10.99.0.1:8080), so it can be
reached only by a device whose WireGuard key we already trust. WireGuard guarantees the
source IP of a tunnel packet belongs to that peer, so the IP identifies the device.

POST /v1/login   {username, password, code}  -> 200 session | 401 | 403 | 428 enrol | 429 | 503
POST /v1/enroll  {token, code}               -> 200 session | 401
GET  /v1/status                              -> {authorized, user, expires, device}
POST /v1/logout                              -> 200

Public self-service registration, HTTPS on :443 (self-signed cert pinned by the apps):
POST /v1/register        {username, password, code, public_key, device_name}
                         -> 200 {profile, session} | 401 | 403 | 428 enrol | 429 | 503
POST /v1/register/enroll {token, code}       -> 200 {profile, session} | 401
A device's first sign-in registers its own WireGuard key (generated on the device; the
private key never leaves it) and starts its session at once. Same checks as /v1/login:
code before AD, lockouts, group membership; a user's first authenticator still needs
`fnvpn-admin allow-enroll`.
"""
import json
import logging
import secrets
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import ad, totp
from .config import Config
from .firewall import Firewall
from .store import KEY_RE, Store, StoreError, make_profile

log = logging.getLogger("fnvpn")
GENERIC = "Username, password or code is incorrect."


class Reply(Exception):
    def __init__(self, status, body):
        super().__init__(body.get("error", ""))
        self.status, self.body = status, body


def wg_apply(cfg, add_pub, ip, remove_pub=None):
    """Add/replace a peer on the live interface (the service has CAP_NET_ADMIN).
    wg0.conf is rewritten from peers.json by `fnvpn-admin render` before wg-quick starts."""
    if remove_pub:
        subprocess.run(["wg", "set", cfg.wg_interface, "peer", remove_pub, "remove"],
                       capture_output=True, check=False)
    subprocess.run(["wg", "set", cfg.wg_interface, "peer", add_pub, "allowed-ips", f"{ip}/32"],
                   capture_output=True, check=True)


class Gate:
    def __init__(self, cfg, store, firewall, verify_ad=None, clock=time.time, apply_peer=None, server_pub=None):
        self.cfg, self.store, self.fw = cfg, store, firewall
        self.verify_ad = verify_ad or (lambda u, p: ad.verify(cfg, u, p))
        self.apply_peer = apply_peer or (lambda pub, ip, old: wg_apply(cfg, pub, ip, old))
        self._server_pub = server_pub
        self.clock = clock
        self.lock = threading.Lock()
        self.failures = {}   # key -> [timestamps]
        self.sessions = {}   # ip -> {user, expires}
        self.pending = {}    # token -> {user, secret, ip, expires}

    # --- throttling
    def _locked_out(self, *keys):
        now = self.clock()
        win = self.cfg.lockout_minutes * 60
        with self.lock:
            for k in keys:
                recent = [t for t in self.failures.get(k, []) if now - t < win]
                self.failures[k] = recent
                if len(recent) >= self.cfg.max_failures:
                    return int(win - (now - recent[0])) + 1
        return 0

    def _fail(self, *keys):
        now = self.clock()
        with self.lock:
            for k in keys:
                self.failures.setdefault(k, []).append(now)

    def _clear(self, *keys):
        with self.lock:
            for k in keys:
                self.failures.pop(k, None)

    # --- helpers
    def _device(self, ip):
        name, peer = self.store.peer_by_ip(ip)
        if not peer:
            raise Reply(403, {"error": "This device is not registered."})
        return name, peer

    def _start(self, ip, user, device):
        secs = int(self.cfg.session_hours * 3600)
        self.fw.allow(ip, secs)
        exp = int(self.clock() + secs)
        with self.lock:
            self.sessions[ip] = {"user": user, "expires": exp, "device": device}
        log.info("login ok user=%s device=%s ip=%s", user, device, ip)
        return {"authorized": True, "user": user, "device": device, "expires": exp,
                "routes": self.cfg.lan_cidrs, "dns": self.cfg.dns_server,
                "dns_domains": self.cfg.dns_domains}

    # --- API
    def login(self, ip, body):
        device, peer = self._device(ip)
        user = ad.normalize(body.get("username"))
        password = body.get("password") or ""
        code = str(body.get("code") or "")
        if not user:
            raise Reply(401, {"error": GENERIC})
        owner = (peer.get("owner") or "").lower()
        if owner and owner != user:
            log.warning("login refused: user=%s is not owner of device=%s", user, device)
            self._fail("ip:" + ip)
            raise Reply(401, {"error": GENERIC})
        wait = self._locked_out("user:" + user, "ip:" + ip)
        if wait:
            raise Reply(429, {"error": f"Too many attempts. Try again in {wait // 60 + 1} min.",
                              "retry_after": wait})

        mfa = self.store.mfa(user)
        step = None
        if mfa:
            # Check the code before touching AD, so guessing can't lock the AD account.
            step = totp.verify(mfa["secret"], code, mfa["last_step"], now=self.clock())
            if step is None:
                self._fail("user:" + user, "ip:" + ip)
                log.warning("bad code user=%s device=%s", user, device)
                raise Reply(401, {"error": GENERIC})

        try:
            self.verify_ad(user, password)
        except ad.ADError as e:
            if e.kind == "unavailable":
                log.error("AD unavailable: %s", e)
                raise Reply(503, {"error": "FloydNet's domain controller isn't answering. Try again shortly."})
            self._fail("user:" + user, "ip:" + ip)
            log.warning("AD refused user=%s device=%s: %s", user, device, e)
            raise Reply(401, {"error": GENERIC})

        if not mfa:
            if not self.store.may_enroll(user):
                raise Reply(403, {"error": "Two-factor sign-in isn't set up for this account. "
                                           "Ask the FloydNet admin to allow enrolment."})
            secret = totp.new_secret()
            token = secrets.token_urlsafe(24)
            with self.lock:
                self.pending[token] = {"user": user, "secret": secret, "ip": ip,
                                       "device": device, "expires": self.clock() + 600}
            log.info("enrolment started user=%s device=%s", user, device)
            raise Reply(428, {"error": "Set up your authenticator to finish signing in.",
                              "enroll": {"token": token, "secret": secret,
                                         "uri": totp.uri(secret, user, self.cfg.totp_issuer)}})

        self.store.touch_mfa(user, step)
        self._clear("user:" + user, "ip:" + ip)
        return self._start(ip, user, device)

    def enroll(self, ip, body):
        token = str(body.get("token") or "")
        with self.lock:
            p = self.pending.get(token)
            if p and (p["ip"] != ip or p["expires"] < self.clock() or "register" in p):
                p = None
        if not p:
            raise Reply(401, {"error": "Enrolment expired. Sign in again."})
        wait = self._locked_out("ip:" + ip)
        if wait:
            raise Reply(429, {"error": "Too many attempts.", "retry_after": wait})
        step = totp.verify(p["secret"], str(body.get("code") or ""), now=self.clock())
        if step is None:
            self._fail("ip:" + ip)
            raise Reply(401, {"error": "That code didn't match. Check the authenticator's clock."})
        with self.lock:
            self.pending.pop(token, None)
        self.store.set_mfa(p["user"], p["secret"], step)
        self.store.consume_grant(p["user"])
        log.info("enrolment done user=%s device=%s", p["user"], p["device"])
        return self._start(ip, p["user"], p["device"])

    # --- public self-service registration
    def server_pub(self):
        if self._server_pub is None:
            with open(self.cfg.server_pub) as f:
                self._server_pub = f.read().strip()
        return self._server_pub

    def register(self, src, body):
        pub = str(body.get("public_key") or "")
        if not KEY_RE.match(pub):
            raise Reply(400, {"error": "bad public key"})
        wanted = str(body.get("device_name") or "")[:64]
        user = ad.normalize(body.get("username"))
        password = body.get("password") or ""
        code = str(body.get("code") or "")
        if not user:
            log.warning("register refused from %s: no username", src)
            raise Reply(401, {"error": GENERIC})
        keys = ("user:" + user, "reg:" + src)
        wait = self._locked_out(*keys)
        if wait:
            raise Reply(429, {"error": f"Too many attempts. Try again in {wait // 60 + 1} min.",
                              "retry_after": wait})
        mfa = self.store.mfa(user)
        step = None
        if mfa:
            step = totp.verify(mfa["secret"], code, mfa["last_step"], now=self.clock())
            if step is None:
                self._fail(*keys)
                log.warning("register: bad code user=%s from %s", user, src)
                raise Reply(401, {"error": GENERIC})
        elif not self.store.may_enroll(user):
            # Never reaches AD: without an authenticator or a grant there's nothing to try.
            self._fail(*keys)
            log.warning("register: user=%s has no authenticator and no grant (from %s)", user, src)
            raise Reply(403, {"error": "Two-factor sign-in isn't set up for this account yet. "
                                       "Ask the FloydNet admin to allow it, then sign in again."})
        try:
            self.verify_ad(user, password)
        except ad.ADError as e:
            if e.kind == "unavailable":
                log.error("AD unavailable: %s", e)
                raise Reply(503, {"error": "FloydNet's domain controller isn't answering. Try again shortly."})
            self._fail(*keys)
            log.warning("register: AD refused user=%s from %s: %s", user, src, e)
            raise Reply(401, {"error": GENERIC})

        if not mfa:
            secret = totp.new_secret()
            token = secrets.token_urlsafe(24)
            with self.lock:
                self.pending[token] = {"user": user, "secret": secret, "ip": src, "expires": self.clock() + 600,
                                       "register": {"public_key": pub, "device_name": wanted}}
            log.info("register: enrolment started user=%s from %s", user, src)
            raise Reply(428, {"error": "Set up your authenticator to finish signing in.",
                              "enroll": {"token": token, "secret": secret,
                                         "uri": totp.uri(secret, user, self.cfg.totp_issuer)}})
        self.store.touch_mfa(user, step)
        self._clear(*keys)
        return self._register_device(user, pub, wanted, src)

    def register_enroll(self, src, body):
        token = str(body.get("token") or "")
        with self.lock:
            p = self.pending.get(token)
            if p and (p["ip"] != src or p["expires"] < self.clock() or "register" not in p):
                p = None
        if not p:
            raise Reply(401, {"error": "Enrolment expired. Sign in again."})
        wait = self._locked_out("reg:" + src)
        if wait:
            raise Reply(429, {"error": "Too many attempts.", "retry_after": wait})
        step = totp.verify(p["secret"], str(body.get("code") or ""), now=self.clock())
        if step is None:
            self._fail("reg:" + src)
            raise Reply(401, {"error": "That code didn't match. Check the authenticator's clock."})
        with self.lock:
            self.pending.pop(token, None)
        self.store.set_mfa(p["user"], p["secret"], step)
        self.store.consume_grant(p["user"])
        log.info("register: enrolment done user=%s", p["user"])
        r = p["register"]
        return self._register_device(p["user"], r["public_key"], r["device_name"], src)

    def _register_device(self, user, pub, wanted, src):
        try:
            name, ip, old = self.store.register_device(user, wanted, pub, self.cfg.max_devices_per_user)
        except StoreError as e:
            log.warning("register refused user=%s from %s: %s", user, src, e)
            raise Reply(409, {"error": str(e)})
        try:
            self.apply_peer(pub, ip, old)
        except Exception as e:
            log.error("register: wg set failed for %s: %s", name, e)
            raise Reply(500, {"error": "The VPN server couldn't add this device. Try again."})
        log.info("register ok user=%s device=%s ip=%s from %s%s", user, name, ip, src,
                 " (new key)" if old else "")
        return {"profile": make_profile(self.cfg, self.server_pub(), name, user, ip),
                "session": self._start(ip, user, name)}

    def status(self, ip):
        device, _ = self._device(ip)
        with self.lock:
            s = self.sessions.get(ip)
            if s and s["expires"] <= self.clock():
                self.sessions.pop(ip, None)
                s = None
        if not s:
            return {"authorized": False, "device": device}
        return {"authorized": True, "device": device, "user": s["user"], "expires": s["expires"]}

    def logout(self, ip):
        self.fw.revoke(ip)
        with self.lock:
            s = self.sessions.pop(ip, None)
        if s:
            log.info("logout user=%s ip=%s", s["user"], ip)
        return {"authorized": False}

    def end_sessions_for(self, ips):
        for ip in ips:
            self.logout(ip)


def make_handler(gate, public=False):
    class Handler(BaseHTTPRequestHandler):
        server_version = "fnvpn"
        sys_version = ""
        timeout = 15   # slow or idle clients get dropped

        def setup(self):
            super().setup()
            if public:
                self.connection.do_handshake()   # TLS in this worker thread, under the timeout

        def log_message(self, fmt, *args):
            log.debug("%s " + fmt, self.client_address[0], *args)

        def _send(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _body(self):
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                raise Reply(411, {"error": "Content-Length required"})
            n = int(self.headers.get("Content-Length") or 0)
            if n > 4096:
                raise Reply(413, {"error": "too large"})
            try:
                return json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                raise Reply(400, {"error": "bad json"})

        def _dispatch(self, fn):
            ip = self.client_address[0]
            try:
                self._send(200, fn(ip))
            except Reply as r:
                self._send(r.status, r.body)
            except Exception:
                log.exception("internal error")
                self._send(500, {"error": "internal error"})

        def do_GET(self):
            if not public and self.path == "/v1/status":
                self._dispatch(gate.status)
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            if public:
                routes = {"/v1/register": lambda ip: gate.register(ip, self._body()),
                          "/v1/register/enroll": lambda ip: gate.register_enroll(ip, self._body())}
            else:
                routes = {"/v1/login": lambda ip: gate.login(ip, self._body()),
                          "/v1/enroll": lambda ip: gate.enroll(ip, self._body()),
                          "/v1/logout": gate.logout}
            fn = routes.get(self.path)
            if fn:
                self._dispatch(fn)
            else:
                self._send(404, {"error": "not found"})

    return Handler


class BoundedServer(ThreadingHTTPServer):
    """At most `limit` requests in flight; extra connections are closed at once."""
    daemon_threads = True

    def __init__(self, addr, handler, limit=32, tls=None):
        super().__init__(addr, handler)
        self._slots = threading.BoundedSemaphore(limit)
        if tls is not None:
            self.socket = tls.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):
        log.debug("connection error from %s", client_address[0])


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    cfg = Config.load()
    fw = Firewall()
    fw.flush()  # sessions live in memory; after a restart everyone signs in again
    gate = Gate(cfg, Store(cfg), fw)
    srv = BoundedServer((cfg.server_ip, cfg.auth_port), make_handler(gate))
    log.info("fnvpn-auth listening on %s:%d", cfg.server_ip, cfg.auth_port)
    if cfg.register_port:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(cfg.register_cert, cfg.register_key)
        reg = BoundedServer(("0.0.0.0", cfg.register_port), make_handler(gate, public=True), tls=tls)
        threading.Thread(target=reg.serve_forever, daemon=True).start()
        log.info("fnvpn-register listening on :%d (https)", cfg.register_port)
    srv.serve_forever()


if __name__ == "__main__":
    main()
