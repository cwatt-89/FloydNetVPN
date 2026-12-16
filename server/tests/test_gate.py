"""Unit tests for the login gate. Run: python3 -m unittest discover -s server/tests"""
import os
import sys
import tempfile
import types
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))

# The VM has python3-cryptography; on a dev Mac without it, stand in a toy AEAD so the
# gate logic can be tested. (Real AES-GCM is exercised by the selftest on the VM.)
try:
    import cryptography  # noqa: F401
except ImportError:
    class _ToyAEAD:
        def __init__(self, key): self.key = key
        def encrypt(self, nonce, data, aad): return bytes(b ^ 0x5A for b in data) + b"T" + aad
        def decrypt(self, nonce, ct, aad):
            body, tag = ct[:-(len(aad) + 1)], ct[-(len(aad) + 1):]
            if tag != b"T" + aad: raise ValueError("auth")
            return bytes(b ^ 0x5A for b in body)
    m = types.ModuleType("aead"); m.AESGCM = _ToyAEAD
    for n in ("cryptography", "cryptography.hazmat", "cryptography.hazmat.primitives",
              "cryptography.hazmat.primitives.ciphers"):
        sys.modules.setdefault(n, types.ModuleType(n))
    sys.modules["cryptography.hazmat.primitives.ciphers.aead"] = m

from fnvpn import ad, totp                       # noqa: E402
from fnvpn.config import Config                  # noqa: E402
from fnvpn.server import Gate, Reply             # noqa: E402
from fnvpn.store import Store, create_key        # noqa: E402

PW = {"carter": "right-horse", "tobin": "battery"}


def fake_ad(user, password):
    if user == "down":
        raise ad.ADError("no kdc", "unavailable")
    if PW.get(user) != password:
        raise ad.ADError("bad")


class FakeFW:
    def __init__(self): self.allowed = {}
    def allow(self, ip, secs): self.allowed[ip] = secs
    def revoke(self, ip): self.allowed.pop(ip, None)


class Clock:
    def __init__(self, t=1_800_000_000.0): self.t = t
    def __call__(self): return self.t


class GateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.cfg = Config(state_dir=os.path.join(d, "state"), key_path=os.path.join(d, "k"))
        create_key(self.cfg.key_path)
        self.store = Store(self.cfg)
        self.store.save_peers({
            "carter-mbp": {"public_key": "x", "ip": "10.99.0.2", "owner": "carter"},
            "old": {"public_key": "y", "ip": "10.99.0.9", "owner": "carter", "revoked": 1},
        })
        self.fw = FakeFW()
        self.clock = Clock()
        self.applied = []
        self.ad_calls = []

        def ad_spy(u, pw):
            self.ad_calls.append(u)
            fake_ad(u, pw)
        self.gate = Gate(self.cfg, self.store, self.fw, verify_ad=ad_spy, clock=self.clock,
                         apply_peer=lambda pub, ip, old: self.applied.append((pub, ip, old)),
                         server_pub="SERVERPUB")

    def tearDown(self):
        self.tmp.cleanup()

    def expect(self, status, fn, *a):
        with self.assertRaises(Reply) as cm:
            fn(*a)
        self.assertEqual(cm.exception.status, status, cm.exception.body)
        return cm.exception.body

    def enrol(self):
        self.store.grant_enroll("carter")
        body = self.expect(428, self.gate.login, "10.99.0.2",
                           {"username": "carter", "password": "right-horse"})
        secret = body["enroll"]["secret"]
        code = totp.code_at(secret, int(self.clock() // 30))
        res = self.gate.enroll("10.99.0.2", {"token": body["enroll"]["token"], "code": code})
        self.assertTrue(res["authorized"])
        return secret

    def code(self, secret, offset=0):
        return totp.code_at(secret, int(self.clock() // 30) + offset)

    # --- TOTP
    def test_totp_rfc6238_vector(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890"
        self.assertEqual(totp.code_at(secret, 59 // 30), "287082")
        self.assertEqual(totp.code_at(secret, 1111111109 // 30), "081804")

    def test_totp_window_and_replay(self):
        s = totp.new_secret()
        now = 1_000_000_000
        step = now // 30
        self.assertEqual(totp.verify(s, totp.code_at(s, step - 1), now=now), step - 1)
        self.assertIsNone(totp.verify(s, totp.code_at(s, step - 2), now=now))
        self.assertIsNone(totp.verify(s, totp.code_at(s, step), last_step=step, now=now))
        self.assertIsNone(totp.verify(s, "12a456", now=now))

    def test_totp_uri_encodes_spaces_as_percent20(self):
        u = totp.uri("ABC", "cwatt-da", "FloydNet VPN")
        self.assertIn("issuer=FloydNet%20VPN", u)
        self.assertNotIn("+", u)

    # --- usernames
    def test_normalize(self):
        self.assertEqual(ad.normalize("FLOYDNET\\Carter"), "carter")
        self.assertEqual(ad.normalize("carter@ad.floydnetgroup.com"), "carter")
        for bad in ["", "a*b", "x)(cn=*", "../etc", "a" * 30, None]:
            self.assertIsNone(ad.normalize(bad), bad)

    # --- device checks
    def test_unknown_and_revoked_device(self):
        self.expect(403, self.gate.login, "10.99.0.50", {"username": "carter"})
        self.expect(403, self.gate.login, "10.99.0.9", {"username": "carter"})

    def test_device_owner_enforced(self):
        self.expect(401, self.gate.login, "10.99.0.2", {"username": "tobin", "password": "battery"})
        self.assertEqual(self.fw.allowed, {})

    # --- enrolment
    def test_no_mfa_and_no_grant_is_refused(self):
        b = self.expect(403, self.gate.login, "10.99.0.2",
                        {"username": "carter", "password": "right-horse"})
        self.assertIn("admin", b["error"])

    def test_enrolment_requires_password(self):
        self.store.grant_enroll("carter")
        self.expect(401, self.gate.login, "10.99.0.2", {"username": "carter", "password": "nope"})

    def test_enrolment_flow_and_grant_is_one_shot(self):
        self.enrol()
        self.assertIn("10.99.0.2", self.fw.allowed)
        self.assertFalse(self.store.may_enroll("carter"))
        self.assertIsNotNone(self.store.mfa("carter"))

    def test_enrol_token_bound_to_device_and_expires(self):
        self.store.save_peers({**self.store.peers(),
                               "other": {"public_key": "z", "ip": "10.99.0.3", "owner": "carter"}})
        self.store.grant_enroll("carter")
        b = self.expect(428, self.gate.login, "10.99.0.2",
                        {"username": "carter", "password": "right-horse"})
        tok, sec = b["enroll"]["token"], b["enroll"]["secret"]
        self.expect(401, self.gate.enroll, "10.99.0.3", {"token": tok, "code": self.code(sec)})
        self.clock.t += 601
        self.expect(401, self.gate.enroll, "10.99.0.2", {"token": tok, "code": self.code(sec)})

    # --- login
    def test_login_needs_password_and_code(self):
        s = self.enrol()
        self.gate.logout("10.99.0.2")
        self.clock.t += 60
        self.expect(401, self.gate.login, "10.99.0.2",
                    {"username": "carter", "password": "wrong", "code": self.code(s)})
        self.clock.t += 30
        self.expect(401, self.gate.login, "10.99.0.2",
                    {"username": "carter", "password": "right-horse", "code": "000000"})
        self.assertNotIn("10.99.0.2", self.fw.allowed)
        res = self.gate.login("10.99.0.2", {"username": "Carter", "password": "right-horse",
                                            "code": self.code(s)})
        self.assertEqual(res["user"], "carter")
        self.assertEqual(self.fw.allowed["10.99.0.2"], 12 * 3600)

    def test_code_cannot_be_replayed(self):
        s = self.enrol()
        self.clock.t += 60
        c = self.code(s)
        creds = {"username": "carter", "password": "right-horse", "code": c}
        self.gate.login("10.99.0.2", creds)
        self.expect(401, self.gate.login, "10.99.0.2", creds)

    def test_wrong_code_does_not_reach_ad(self):
        s = self.enrol()
        calls = []
        self.gate.verify_ad = lambda u, p: calls.append(u)
        self.expect(401, self.gate.login, "10.99.0.2",
                    {"username": "carter", "password": "x", "code": "000000"})
        self.assertEqual(calls, [])

    def test_lockout_after_failures(self):
        s = self.enrol()
        for _ in range(5):
            self.expect(401, self.gate.login, "10.99.0.2",
                        {"username": "carter", "password": "right-horse", "code": "000000"})
        self.clock.t += 30
        b = self.expect(429, self.gate.login, "10.99.0.2",
                        {"username": "carter", "password": "right-horse", "code": self.code(s)})
        self.assertGreater(b["retry_after"], 0)
        self.clock.t += 15 * 60
        self.gate.login("10.99.0.2", {"username": "carter", "password": "right-horse",
                                      "code": self.code(s)})

    def test_ad_down_is_503_not_counted(self):
        self.store.save_peers({**self.store.peers(),
                               "d": {"public_key": "q", "ip": "10.99.0.4", "owner": "down"}})
        for _ in range(6):
            self.store.grant_enroll("down")
            self.expect(503, self.gate.login, "10.99.0.4", {"username": "down", "password": "p"})

    # --- status / logout / expiry
    def test_status_logout_and_expiry(self):
        self.enrol()
        self.assertTrue(self.gate.status("10.99.0.2")["authorized"])
        self.gate.logout("10.99.0.2")
        self.assertFalse(self.gate.status("10.99.0.2")["authorized"])
        self.assertNotIn("10.99.0.2", self.fw.allowed)

    def test_session_expires(self):
        self.enrol()
        self.clock.t += 12 * 3600 + 1
        self.assertFalse(self.gate.status("10.99.0.2")["authorized"])

    # --- storage
    def test_mfa_secret_not_stored_in_clear(self):
        s = self.enrol()
        with open(os.path.join(self.cfg.state_dir, "mfa.json")) as f:
            self.assertNotIn(s, f.read())

    def test_mfa_blob_bound_to_user(self):
        import json
        self.enrol()
        p = os.path.join(self.cfg.state_dir, "mfa.json")
        data = json.load(open(p))
        data["tobin"] = data["carter"]
        json.dump(data, open(p, "w"))
        with self.assertRaises(Exception):
            self.store.mfa("tobin")


    # --- public self-service registration
    @staticmethod
    def key():
        import base64
        return base64.b64encode(os.urandom(32)).decode()

    def reg(self, user="carter", pw="right-horse", code="", pub=None, name="Carter's PC", src="203.0.113.5"):
        return self.gate.register(src, {"username": user, "password": pw, "code": code,
                                        "public_key": pub or self.key(), "device_name": name})

    def test_register_enrolled_user(self):
        s = self.enrol()
        self.clock.t += 30
        pub = self.key()
        res = self.reg(code=self.code(s), pub=pub)
        prof = res["profile"]
        self.assertEqual(prof["device"], "Carter-s-PC")
        self.assertEqual(prof["address"], "10.99.0.3/32")
        self.assertEqual(prof["server_public_key"], "SERVERPUB")
        self.assertNotIn("private_key", prof)
        self.assertTrue(res["session"]["authorized"])
        self.assertIn("10.99.0.3", self.fw.allowed)
        self.assertEqual(self.applied, [(pub, "10.99.0.3", None)])
        self.assertEqual(self.store.peers()["Carter-s-PC"]["public_key"], pub)
        # Same key again: same device, nothing new.
        self.clock.t += 30
        again = self.reg(code=self.code(s), pub=pub)
        self.assertEqual(again["profile"]["address"], "10.99.0.3/32")
        self.assertEqual(len(self.store.peers()), 3)
        # Reinstall (new key, same name): same IP, old key removed.
        self.clock.t += 30
        pub2 = self.key()
        self.reg(code=self.code(s), pub=pub2)
        self.assertEqual(self.applied[-1], (pub2, "10.99.0.3", pub))

    def test_register_code_checked_before_ad_and_locks_out(self):
        s = self.enrol()
        self.ad_calls.clear()
        for _ in range(5):
            self.expect(401, self.reg, "carter", "right-horse", "000000")
        self.assertEqual(self.ad_calls, [])
        self.expect(429, self.reg, "carter", "right-horse", self.code(s))
        self.assertEqual(self.store.peers().keys(), {"carter-mbp", "old"})

    def test_register_without_authenticator_or_grant_never_reaches_ad(self):
        self.expect(403, self.reg, "tobin", "battery")
        self.assertEqual(self.ad_calls, [])

    def test_register_wrong_password(self):
        s = self.enrol()
        self.clock.t += 30
        self.expect(401, self.reg, "carter", "wrong", self.code(s))
        self.assertEqual(len(self.store.peers()), 2)

    def test_register_first_authenticator_and_name_clash(self):
        s = self.enrol()
        self.clock.t += 30
        self.reg(code=self.code(s), name="shared")
        self.store.grant_enroll("tobin")
        body = self.expect(428, self.reg, "tobin", "battery", "", None, "shared", "198.51.100.7")
        tok, sec = body["enroll"]["token"], body["enroll"]["secret"]
        self.expect(401, self.gate.register_enroll, "198.51.100.99", {"token": tok, "code": self.code(sec)})
        self.expect(401, self.gate.enroll, "198.51.100.7", {"token": tok, "code": self.code(sec)})
        res = self.gate.register_enroll("198.51.100.7", {"token": tok, "code": self.code(sec)})
        self.assertEqual(res["profile"]["device"], "shared-2")
        self.assertEqual(res["profile"]["owner"], "tobin")
        self.assertIsNotNone(self.store.mfa("tobin"))
        self.assertFalse(self.store.may_enroll("tobin"))

    def test_register_device_limit(self):
        s = self.enrol()
        for i in range(19):   # carter-mbp is the first of 20
            self.clock.t += 30
            self.reg(code=self.code(s), name=f"pc{i}")
        self.clock.t += 30
        body = self.expect(409, self.reg, "carter", "right-horse", self.code(s), None, "one-too-many")
        self.assertIn("20 devices", body["error"])

    def test_register_key_of_other_user_refused(self):
        s = self.enrol()
        self.clock.t += 30
        pub = self.key()
        self.reg(code=self.code(s), pub=pub)
        self.store.grant_enroll("tobin")
        body = self.expect(428, self.reg, "tobin", "battery", "", pub)
        tok, sec = body["enroll"]["token"], body["enroll"]["secret"]
        self.expect(409, self.gate.register_enroll, "203.0.113.5", {"token": tok, "code": self.code(sec)})

    def test_register_rejects_bad_key(self):
        self.expect(400, self.reg, "carter", "right-horse", "", "not-a-key")


if __name__ == "__main__":
    unittest.main()
