"""RFC 6238 TOTP (SHA-1, 30 s, 6 digits) — what every authenticator app speaks."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse

STEP = 30
DIGITS = 6


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret):
    s = secret.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def code_at(secret, step):
    mac = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    n = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(n % 10 ** DIGITS).zfill(DIGITS)


def verify(secret, code, last_step=-1, now=None, window=1):
    """Return the matched time step, or None. Steps <= last_step are refused (no replay)."""
    code = (code or "").strip().replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    cur = int((now if now is not None else time.time()) // STEP)
    for step in range(cur - window, cur + window + 1):
        if step <= last_step:
            continue
        if hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def uri(secret, account, issuer):
    label = urllib.parse.quote(f"{issuer}:{account}")
    q = urllib.parse.urlencode({"secret": secret, "issuer": issuer,
                                "algorithm": "SHA1", "digits": DIGITS, "period": STEP},
                               quote_via=urllib.parse.quote)  # %20, not "+": apps show "+" literally
    return f"otpauth://totp/{label}?{q}"
