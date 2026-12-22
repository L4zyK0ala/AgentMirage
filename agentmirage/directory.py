"""Sign-in against a company directory: LDAP (Active Directory, OpenLDAP) and TACACS+.

Both answer one question: is this the right password, and what groups or attributes does this person have? The permission groups
of accounts.py turn the answer into rights; someone who matches none of them does not get in.

* **LDAP**: over TLS only (LDAPS or STARTTLS) with a checked certificate. A service account looks the user up, then the user's own
  name and password are tried. Nested groups count in Active Directory.
* **TACACS+** (RFC 8907): a PAP login, then an authorisation request for ``service=shell``; the attributes that come back, such as
  ``priv-lvl=15``, decide. The protocol hides the password with MD5 and a shared secret, which is weak by today's
  standards: keep it on a management network.

Everything here blocks, so call it in a thread. Reasons are for the administrator; the sign-in page never shows them.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import socket
import ssl
import struct
from dataclasses import dataclass, field
from typing import Any

from . import env
from .i18n import t

log = logging.getLogger("agentmirage.directory")
TIMEOUT = 5


@dataclass
class Answer:
    ok: bool
    reason: str = ""                # why not, or "" for a wrong name or password
    name: str = ""                  # the name as the directory writes it
    full: str = ""
    groups: list[str] = field(default_factory=list)      # LDAP: group DNs; TACACS+: name=value pairs


def ldap_password(cfg: dict[str, Any]) -> str:
    return env("LDAP_PASSWORD") or cfg["password"]


def tacacs_secret(cfg: dict[str, Any]) -> str:
    return env("TACACS_SECRET") or cfg["secret"]


# ---------------------------------------------------------------------------------------------- LDAP

KINDS = {   # filter for the user, attribute with the name, filter for the groups of a DN
    "ad": ("(&(objectCategory=person)(objectClass=user)(|(sAMAccountName={name})(userPrincipalName={name})))", "sAMAccountName",
           "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={dn}))"),
    "openldap": ("(&(|(objectClass=inetOrgPerson)(objectClass=posixAccount))(uid={name}))", "uid", "(|(member={dn})(uniqueMember={dn})(memberUid={name}))"),
}


def same_dn(a: str, b: str) -> bool:
    return norm_dn(a) == norm_dn(b)


def norm_dn(dn: str) -> str:
    from ldap3.core.exceptions import LDAPInvalidDnError
    from ldap3.utils.dn import parse_dn
    try:
        return ",".join(f"{k.strip().casefold()}={v.strip().casefold()}" for k, v, _ in parse_dn(dn))
    except LDAPInvalidDnError:
        return dn.strip().casefold()


def _tls(ldap3: Any, ca: str) -> Any:
    """TLS as Python itself does it. ldap3's own check knows no IP address in a certificate and sends no server name."""
    class Tls(ldap3.Tls):
        problem = ""

        def wrap_socket(self, connection: Any, do_handshake: bool = False) -> None:
            ctx = ssl.create_default_context(cadata=ca or None)
            ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT        # on since Python 3.13; many company CAs lack the extensions it asks for
            plain = connection.socket
            try:
                connection.socket = ctx.wrap_socket(plain, server_hostname=connection.server.host)
            except (OSError, ValueError) as exc:
                self.problem = getattr(exc, "verify_message", "")
                plain.close()
                raise
    return Tls(validate=ssl.CERT_REQUIRED)


def ldap_login(cfg: dict[str, Any], name: str, password: str) -> Answer:
    if not password:                 # an LDAP server takes an empty password for an anonymous login and says yes
        return Answer(False)
    try:
        import ldap3
        from ldap3.core.exceptions import LDAPException
        from ldap3.utils.conv import escape_filter_chars
    except ImportError:
        return Answer(False, t("the Python package ldap3 is missing", "Python paketi ldap3 kurulu değil"))
    find, name_attr, find_groups = KINDS[cfg["kind"]]
    reason = t("no server is set", "sunucu ayarlanmamış")
    for host in cfg["hosts"]:
        tls = _tls(ldap3, cfg["ca"])

        def connect(user: str | None, pw: str | None, host: str = host, tls: Any = tls):
            server = ldap3.Server(host, port=cfg["port"], use_ssl=cfg["security"] == "ldaps", tls=tls, connect_timeout=TIMEOUT, get_info=ldap3.NONE,
                                  allowed_referral_hosts=[])
            c = ldap3.Connection(server, user=user, password=pw, auto_referrals=False, receive_timeout=TIMEOUT, raise_exceptions=False, read_only=True)
            c.open()
            if cfg["security"] == "starttls" and not c.start_tls():
                raise OSError("STARTTLS refused")
            return c, c.bind()
        c = own = None
        try:
            c, ok = connect(cfg["bind"] or None, ldap_password(cfg) or None)
            if not ok:
                return Answer(False, t("the service account was refused", "servis hesabı reddedildi"))
            c.search(cfg["base"], find.replace("{name}", escape_filter_chars(name)), ldap3.SUBTREE, attributes=[name_attr, "displayName", "cn", "memberOf"], size_limit=2)
            if c.result["result"] not in (0, 4):
                return Answer(False, t(f"the search failed ({c.result['description']})", f"arama başarısız ({c.result['description']})"))
            found = [e for e in c.response or [] if e.get("type") == "searchResEntry"]
            if len(found) != 1:
                return Answer(False, t("the name is not unique", "ad birden çok kişiye uyuyor") if found else "")
            dn, attrs = found[0]["dn"], {k.casefold(): v for k, v in found[0]["attributes"].items()}
            own, ok = connect(dn, password)
            if not ok:
                return Answer(False)

            def first(key: str) -> str:
                v = attrs.get(key.casefold())
                v = v[0] if isinstance(v, (list, tuple)) and v else v
                return v if isinstance(v, str) else ""
            real = first(name_attr) or name
            groups = [str(x) for x in attrs.get("memberof") or []]
            c.search(cfg["base"], find_groups.replace("{dn}", escape_filter_chars(dn)).replace("{name}", escape_filter_chars(real)), ldap3.SUBTREE, attributes=["cn"], size_limit=1000)
            groups += [e["dn"] for e in c.response or [] if e.get("type") == "searchResEntry"]
            return Answer(True, "", real, first("displayName") or first("cn"), list(dict.fromkeys(groups)))
        except (LDAPException, OSError, ValueError) as exc:           # this server is unreachable: ask the next one
            reason = t(f"no secure connection to {host}", f"{host} ile güvenli bağlantı kurulamadı") + f" ({tls.problem or type(exc).__name__})"
            log.warning("LDAP %s: %s", host, tls.problem or type(exc).__name__)
        finally:
            for x in (own, c):
                try:
                    if x is not None:
                        x.unbind()
                except (LDAPException, OSError):
                    pass
    return Answer(False, reason)


# ---------------------------------------------------------------------------------------------- TACACS+

AUTHEN, AUTHOR = 1, 2


class _Refused(Exception):
    pass


def _pad(body: bytes, session: bytes, secret: bytes, version: int, seq: int) -> bytes:
    """RFC 8907, 4.5: the body XORed with a chain of MD5 sums. The same call hides and reveals."""
    out, last = b"", b""
    seed = session + secret + bytes((version, seq))
    while len(out) < len(body):
        last = hashlib.md5(seed + last, usedforsecurity=False).digest()
        out += last
    return bytes(a ^ b for a, b in zip(body, out, strict=False))


def _exactly(s: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        part = s.recv(n - len(out))
        if not part:
            raise _Refused("connection closed")
        out += part
    return out


def _ask(host: str, port: int, secret: bytes, kind: int, version: int, body: bytes) -> bytes:
    """One request, one reply, on a connection of its own."""
    session = secrets.token_bytes(4)
    with socket.create_connection((host, port), timeout=TIMEOUT) as s:
        s.settimeout(TIMEOUT)
        s.sendall(struct.pack("!BBBB4sI", version, kind, 1, 0, session, len(body)) + _pad(body, session, secret, version, 1))
        r_version, r_kind, seq, flags, r_session, size = struct.unpack("!BBBB4sI", _exactly(s, 12))
        if r_kind != kind or seq != 2 or not hmac.compare_digest(r_session, session) or r_version >> 4 != 0xC or size > 65536:
            raise _Refused("unexpected reply")
        if flags & 1:                                  # the server answered in the clear: not with our secret
            raise _Refused("reply without the shared secret")
        return _pad(_exactly(s, size), session, secret, r_version, 2)


def _login_body(name: bytes, password: bytes, peer: bytes) -> bytes:
    port = b"console"
    return bytes((1, 1, 2, 1, len(name), len(port), len(peer), len(password))) + name + port + peer + password      # login, priv 1, PAP, service login


def _rights_body(name: bytes, peer: bytes) -> bytes:
    port, args = b"console", (b"service=shell", b"cmd=")
    return (bytes((6, 1, 2, 1, len(name), len(port), len(peer), len(args), *(len(a) for a in args))) + name + port + peer + b"".join(args))


def _login_reply(b: bytes) -> bool:
    if len(b) < 6 or len(b) != 6 + sum(struct.unpack("!HH", b[2:6])) or b[0] not in (1, 2, 3, 4, 5, 6, 7, 0x21):
        raise _Refused("unreadable reply")             # nearly always a different secret on the two sides
    if b[0] == 7:
        raise _Refused("server error")
    return b[0] == 1


def _rights_reply(b: bytes) -> list[str]:
    if len(b) < 6 or b[0] not in (1, 2, 0x10, 0x11, 0x21):
        raise _Refused("unreadable reply")
    if b[0] not in (1, 2):
        return []
    n = b[1]
    msg, data = struct.unpack("!HH", b[2:6])
    sizes, at = b[6:6 + n], 6 + n + msg + data
    if len(b) != at + sum(sizes):
        raise _Refused("unreadable reply")
    out = []
    for size in sizes:
        pair = b[at:at + size].decode("utf-8", "replace")
        at += size
        # "name*value" is the same as "name=value", only optional
        cut = min((i for i in (pair.find("="), pair.find("*")) if i > 0), default=0)
        if cut:
            out.append(f"{pair[:cut]}={pair[cut + 1:]}")
    return out


def tacacs_login(cfg: dict[str, Any], name: str, password: str, peer: str = "") -> Answer:
    user, pw, ip, secret = name.encode(), password.encode(), peer.encode()[:255], tacacs_secret(cfg).encode()
    name = name.casefold()           # many servers take "Bob" for "bob"; switched off here has to mean both
    if not password or len(user) > 255 or len(pw) > 255:
        return Answer(False)
    if not secret:
        return Answer(False, t("no shared secret is set", "ortak anahtar ayarlanmamış"))
    reason = t("no server is set", "sunucu ayarlanmamış")
    for host in cfg["hosts"]:
        try:
            if not _login_reply(_ask(host, cfg["port"], secret, AUTHEN, 0xC1, _login_body(user, pw, ip))):
                return Answer(False)
            return Answer(True, "", name, "", _rights_reply(_ask(host, cfg["port"], secret, AUTHOR, 0xC0, _rights_body(user, ip))))
        except _Refused as exc:
            reason = t(f"{host}: no usable reply; check the shared secret, and that the server knows this console as a client",
                       f"{host}: anlaşılır bir yanıt gelmedi; ortak anahtarı ve sunucuda bu konsolun istemci olarak tanımlı olduğunu kontrol edin")
            log.warning("TACACS+ %s: %s", host, exc)
        except (OSError, struct.error) as exc:
            reason = t(f"no connection to {host}", f"{host} ile bağlantı kurulamadı") + f" ({type(exc).__name__})"
            log.warning("TACACS+ %s: %s", host, type(exc).__name__)
    return Answer(False, reason)


# ---------------------------------------------------------------------------------------------- both

def login(source: str, d: dict[str, Any], name: str, password: str, peer: str = "") -> Answer:
    return ldap_login(d["ldap"], name, password) if source == "ldap" else tacacs_login(d["tacacs"], name, password, peer)


def groups_for(source: str, d: dict[str, Any], a: Answer) -> list[str]:
    """The permission groups that name one of the person's directory groups or attributes."""
    if source == "ldap":
        have = {norm_dn(x) for x in a.groups}
        return [g["id"] for g in d["groups"] if any(norm_dn(x) in have for x in g["ldap"])]
    have = set(a.groups)
    return [g["id"] for g in d["groups"] if any(x in have for x in g["tacacs"])]
