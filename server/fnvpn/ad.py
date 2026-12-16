"""Check an AD password and VPN-group membership with Kerberos — the password never
crosses the network in the clear, and no LDAPS certificate is needed on the DC.

1. kinit user@REALM into a throw-away credential cache (password on stdin).
2. ldapsearch -Y GSSAPI as that user against the DC. GSSAPI mutual auth proves the DC
   (and therefore the KDC that issued our ticket) is genuine, so a spoofed KDC can't
   answer "yes" to any password.
3. The search uses the in-chain matching rule, so nested groups count.
"""
import os
import re
import shutil
import subprocess
import tempfile

USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$")


class ADError(Exception):
    """Wrong password, disabled account, not in the group, or DC unreachable."""

    def __init__(self, msg, kind="denied"):
        super().__init__(msg)
        self.kind = kind  # "denied" | "unavailable"


def normalize(username):
    """'FLOYDNET\\carter', 'carter@ad.floydnetgroup.com', 'Carter' -> 'carter' (or None)."""
    u = (username or "").strip()
    if "\\" in u:
        u = u.split("\\", 1)[1]
    if "@" in u:
        u = u.split("@", 1)[0]
    return u.lower() if USER_RE.match(u) else None


def _ldap_escape(v):
    out = []
    for ch in v:
        if ch in '*()\\\0':
            out.append("\\%02x" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def verify(cfg, user, password, timeout=15):
    """Raise ADError unless user/password is valid and user is in the VPN group."""
    if not USER_RE.match(user or "") or not password or "\n" in password:
        raise ADError("bad username or password")
    tmp = tempfile.mkdtemp(prefix="fnvpn-krb-")
    try:
        env = dict(os.environ, KRB5CCNAME=f"FILE:{tmp}/cc", LANG="C")
        principal = f"{user}@{cfg.realm}"
        try:
            r = subprocess.run(["kinit", principal],
                               input=password + "\n", env=env, capture_output=True,
                               text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise ADError("domain controller timed out", "unavailable")
        if r.returncode != 0:
            err = (r.stderr or "").lower()
            if "cannot contact any kdc" in err or "cannot resolve" in err or "clock skew" in err:
                raise ADError(f"kerberos: {r.stderr.strip()}", "unavailable")
            raise ADError("bad username or password")

        filt = ("(&(objectCategory=person)(sAMAccountName=%s)"
                "(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
                "(memberOf:1.2.840.113556.1.4.1941:=%s))"
                % (_ldap_escape(user), _ldap_escape(cfg.vpn_group_dn)))
        try:
            r = subprocess.run(
                ["ldapsearch", "-LLL", "-Q", "-N", "-Y", "GSSAPI",
                 "-O", "minssf=56",
                 "-H", f"ldap://{cfg.dc_host}", "-b", cfg.ldap_base, filt, "sAMAccountName"],
                env=env, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise ADError("LDAP timed out", "unavailable")
        if r.returncode != 0:
            raise ADError(f"ldap: {r.stderr.strip()[:200]}", "unavailable")
        if not re.search(r"^sAMAccountName:\s*%s\s*$" % re.escape(user), r.stdout,
                         re.IGNORECASE | re.MULTILINE):
            raise ADError("not a member of the VPN group")
    finally:
        subprocess.run(["kdestroy"], env=dict(os.environ, KRB5CCNAME=f"FILE:{tmp}/cc"),
                       capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)
