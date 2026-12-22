"""Sign-in, permission groups, LDAP, TACACS+ and the console's access log."""

import contextlib
import csv
import hashlib
import io
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from aiohttp.test_utils import AioHTTPTestCase

from agentmirage import access, accounts, admin, directory, gate, pages, settings, syslog_out
from agentmirage.__main__ import main as command
from agentmirage.store import connect

HOST = "192.0.2.10:8140"
PW, PW2 = "correct horse battery", "another long passphrase"


# ---------------------------------------------------------------------------------------------- a small LDAP server

PEOPLE = {
    "uid=mira,ou=people,dc=example,dc=com": ({"objectClass": ["person", "user", "inetOrgPerson"], "objectCategory": ["person"], "uid": ["mira"], "sAMAccountName": ["mira"],
                                              "displayName": ["Mira Örnek"], "cn": ["Mira"], "memberOf": ["CN=Direct,DC=example,DC=com"]}, "mira-pass-word"),
    "uid=star,ou=people,dc=example,dc=com": ({"objectClass": ["person", "user", "inetOrgPerson"], "objectCategory": ["person"], "uid": ["star"], "sAMAccountName": ["star"], "cn": ["Star"]}, "star-pass"),
    "cn=reader,dc=example,dc=com": ({"objectClass": ["organizationalRole"], "cn": ["reader"]}, "service-pw"),
    "cn=soc,ou=groups,dc=example,dc=com": ({"objectClass": ["group", "groupOfNames"], "cn": ["soc"], "member": ["uid=mira,ou=people,dc=example,dc=com"]}, None),
}


def _tlv(b):
    """The BER elements in ``b``: (tag, content) pairs. IndexError when the last one is not complete yet."""
    out, i = [], 0
    while i < len(b):
        tag, n, i = b[i], b[i + 1], i + 2
        if n & 0x80:
            k = n & 0x7F
            n, i = int.from_bytes(b[i:i + k]), i + k
        if i + n > len(b):
            raise IndexError
        out.append((tag, b[i:i + n]))
        i += n
    return out


def _holds(tag, body, attrs):
    """Whether an LDAP filter fits: and, or, equalityMatch, extensibleMatch."""
    low = {k.casefold(): [x.casefold() for x in vs] for k, vs in attrs.items()}
    if tag in (0xA0, 0xA1):
        return (all if tag == 0xA0 else any)([_holds(*x, attrs) for x in _tlv(body)])
    parts = {k: v.decode().casefold() for k, v in _tlv(body)} if tag == 0xA9 else [v.decode().casefold() for _, v in _tlv(body)]
    if tag == 0xA3:
        return parts[1] in low.get(parts[0], [])
    assert tag == 0xA9 and parts[0x81] == "1.2.840.113556.1.4.1941", hex(tag)
    return parts[0x83] in low.get(parts[0x82], [])


class LdapServer:
    def __init__(self, tls=None, start=None):
        """``tls``: from the first byte (LDAPS); ``start``: after STARTTLS."""
        self.tls, self.start, self.sock, self.binds = tls, start, socket.create_server(("127.0.0.1", 0)), []
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c):
        try:
            self._serve(c)
        finally:
            c.close()

    def _serve(self, c):
        from ldap3.protocol import rfc4511 as L
        from pyasn1.codec.ber import encoder
        with contextlib.suppress(OSError, ssl.SSLError):
            if self.tls:
                with self.tls.wrap_socket(c, server_side=True) as c:
                    return self._talk(c, L, encoder)
            self._talk(c, L, encoder)

    def _talk(self, c, L, encoder):
        with contextlib.suppress(OSError, ssl.SSLError):
            buf = b""
            while True:
                try:
                    messages, buf = _tlv(buf), b""
                except IndexError:
                    messages = []
                for _, body in messages:
                    (_, number), (op, req), *_ = _tlv(body)

                    def send(name, value, number=number):
                        out = L.LDAPMessage()
                        out["messageID"] = int.from_bytes(number)
                        out["protocolOp"] = L.ProtocolOp().setComponentByName(name, value)
                        c.sendall(encoder.encode(out))

                    def result(cls, code):
                        r = cls()
                        r["resultCode"], r["matchedDN"], r["diagnosticMessage"] = code, "", ""
                        return r
                    if op == 0x60:                         # bind
                        dn, pw = (v.decode() for _, v in _tlv(req)[1:3])
                        self.binds.append((dn, pw, isinstance(c, ssl.SSLSocket)))
                        # like the real ones: an empty password is an anonymous login, and it "works"
                        send("bindResponse", result(L.BindResponse, 0 if not pw or (dn in PEOPLE and PEOPLE[dn][1] == pw) else 49))
                    elif op == 0x63:                       # search
                        for dn, (attrs, _) in PEOPLE.items():
                            if _holds(*_tlv(req)[6], attrs):
                                e, lst = L.SearchResultEntry(), L.PartialAttributeList()
                                for i, (k, vs) in enumerate(attrs.items()):
                                    a, vals = L.PartialAttribute(), L.Vals()
                                    for n, x in enumerate(vs):
                                        vals[n] = x.encode()
                                    a["type"], a["vals"] = k, vals
                                    lst[i] = a
                                e["object"], e["attributes"] = dn, lst
                                send("searchResEntry", e)
                        send("searchResDone", result(L.SearchResultDone, 0))
                    elif op == 0x77 and self.start:        # extended: STARTTLS
                        assert b"1.3.6.1.4.1.1466.20037" in req
                        send("extendedResp", result(L.ExtendedResponse, 0))
                        with self.start.wrap_socket(c, server_side=True) as c:
                            return self._talk(c, L, encoder)
                    elif op == 0x42:                       # unbind
                        return
                part = c.recv(65536)
                if not part:
                    return
                buf += part

    def close(self):
        self.sock.close()


@unittest.skipUnless(shutil.which("openssl"), "needs openssl for the test certificates")
class Ldap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.d = Path(cls.tmp.name)

        def run(*a):
            subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=d)
        run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=Test CA",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        for name, alt in (("good", "DNS:localhost,IP:127.0.0.1"), ("bad", "DNS:other.example")):
            (d / f"{name}.ext").write_text(f"subjectAltName={alt}\nauthorityKeyIdentifier=keyid\n")
            run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}")
            run("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", f"{name}.ext", "-out", f"{name}.pem")

        def server(name):
            ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            ctx.load_cert_chain(d / f"{name}.pem", d / f"{name}.key")
            return LdapServer(ctx)
        cls.good, cls.bad, cls.plain = server("good"), server("bad"), LdapServer()
        cls.starts = LdapServer(start=server("good").tls)
        cls.cfg = {"kind": "openldap", "hosts": ["127.0.0.1"], "port": cls.good.port, "security": "ldaps", "ca": (d / "ca.pem").read_text(),
                   "base": "dc=example,dc=com", "bind": "cn=reader,dc=example,dc=com", "password": "service-pw"}

    @classmethod
    def tearDownClass(cls):
        for s in (cls.good, cls.bad, cls.plain, cls.starts):
            s.close()
        cls.tmp.cleanup()

    def setUp(self):
        short = mock.patch("agentmirage.directory.TIMEOUT", 1)
        short.start()
        self.addCleanup(short.stop)

    def go(self, name="mira", pw="mira-pass-word", **k):
        with self.assertLogs("agentmirage.directory") if k.pop("logs", False) else contextlib.nullcontext():
            return directory.ldap_login({**self.cfg, **k}, name, pw)

    def test_right_password_brings_name_and_groups(self):
        for kind in ("openldap", "ad"):
            for host in ("127.0.0.1", "localhost"):
                a = self.go(kind=kind, hosts=[host])
                self.assertEqual((a.ok, a.name, a.full), (True, "mira", "Mira Örnek"), (kind, host, a))
                self.assertEqual(a.groups, ["CN=Direct,DC=example,DC=com", "cn=soc,ou=groups,dc=example,dc=com"])
        self.assertTrue(self.go(name="MIRA").ok)
        self.assertTrue(self.go(port=self.starts.port, security="starttls").ok)
        self.assertEqual([tls for _, _, tls in self.starts.binds], [True, True])       # both passwords went encrypted

    def test_refused(self):
        for name, pw in (("mira", "wrong"), ("nobody", "x"), ("*", "mira-pass-word"), ("mira)(uid=*", "mira-pass-word"), ("star", "mira-pass-word")):
            a = self.go(name, pw)
            self.assertEqual((a.ok, a.reason), (False, ""), name)
        n = len(self.good.binds)
        self.assertFalse(self.go(pw="").ok)
        self.assertEqual(len(self.good.binds), n)           # an empty password never reaches the server
        self.assertIn("service account", self.go(password="no").reason)

    def test_only_a_checked_certificate_will_do(self):
        n = len(self.bad.binds)
        self.assertIn("not valid for '127.0.0.1'", self.go(port=self.bad.port, logs=True).reason)       # another name in the certificate
        self.assertIn("mismatch", self.go(hosts=["localhost"], port=self.bad.port, logs=True).reason)
        self.assertIn("unable to get local issuer", self.go(ca="", logs=True).reason)                   # an unknown CA
        self.assertIn("no secure connection", self.go(port=self.plain.port, logs=True).reason)     # no TLS at all
        self.assertIn("no secure connection", self.go(port=self.plain.port, security="starttls", logs=True).reason)
        self.assertEqual((len(self.bad.binds), self.plain.binds), (n, []))                           # no password was sent to any of them

    def test_the_next_server_is_asked(self):
        self.assertTrue(self.go(hosts=["localhost.invalid", "127.0.0.1"], logs=True).ok)


# ---------------------------------------------------------------------------------------------- a small TACACS+ server

class TacacsServer:
    """Written from RFC 8907 apart from the client, so that both have to be right."""
    USERS = {"mira": ("mira-pass-word", ["priv-lvl=15", "team*soc"]), "low": ("low-pass-word", ["priv-lvl=1"])}

    def __init__(self, secret=b"shared"):
        self.secret, self.sock, self.seen = secret, socket.create_server(("127.0.0.1", 0)), []
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def crypt(self, head, body):
        pad, prev = b"", b""
        while len(pad) < len(body):
            prev = hashlib.md5(head[4:8] + self.secret + head[0:1] + head[2:3] + prev).digest()
            pad += prev
        return bytes(x ^ y for x, y in zip(body, pad))

    def _accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with c, contextlib.suppress(Exception):
                head = c.recv(12, socket.MSG_WAITALL)
                body = self.crypt(head, c.recv(struct.unpack("!I", head[8:])[0], socket.MSG_WAITALL))
                reply = self.login(head, body) if head[1] == 1 else self.rights(body)
                back = head[:2] + b"\x02\x00" + head[4:8] + struct.pack("!I", len(reply))
                c.sendall(back + self.crypt(back, reply))

    def login(self, head, b):
        action, _, kind, service, ul, pl, rl, dl = b[:8]
        user, pw = b[8:8 + ul].decode(), b[8 + ul + pl + rl:8 + ul + pl + rl + dl].decode()
        assert (head[0], action, kind, service) == (0xC1, 1, 2, 1) and len(b) == 8 + ul + pl + rl + dl
        self.seen.append((user, b[8 + ul + pl:8 + ul + pl + rl].decode()))
        return bytes((1 if self.USERS.get(user, ("",))[0] == pw else 2, 0, 0, 0, 0, 0))

    def rights(self, b):
        ul, pl, rl, n = b[4:8]
        user, at = b[8 + n:8 + n + ul].decode(), 8 + n + ul + pl + rl
        assert b[at:] == b"service=shellcmd=" and list(b[8:8 + n]) == [13, 4]
        args = [a.encode() for a in self.USERS[user][1]]
        return bytes((1, len(args))) + struct.pack("!HH", 2, 3) + bytes(map(len, args)) + b"hi" + b"xyz" + b"".join(args)

    def close(self):
        self.sock.close()


class Tacacs(unittest.TestCase):
    def setUp(self):
        self.srv = TacacsServer()
        self.addCleanup(self.srv.close)

    def go(self, name="mira", pw="mira-pass-word", **k):
        return directory.tacacs_login({"hosts": ["127.0.0.1"], "port": self.srv.port, "secret": "shared", **k}, name, pw, "192.0.2.77")

    def test_login_and_attributes(self):
        a = self.go()
        self.assertEqual((a.ok, a.groups), (True, ["priv-lvl=15", "team=soc"]))
        self.assertEqual(self.srv.seen, [("mira", "192.0.2.77")])
        self.assertEqual((self.go(pw="no").ok, self.go(pw="no").reason), (False, ""))
        self.assertFalse(self.go("nobody").ok)
        self.assertFalse(self.go(pw="").ok)

    def test_wrong_secret_and_dead_server(self):
        with self.assertLogs("agentmirage.directory"):
            self.assertIn("shared secret", self.go(secret="other").reason)
        dead = socket.create_server(("127.0.0.1", 0))
        port = dead.getsockname()[1]
        dead.close()
        with self.assertLogs("agentmirage.directory"):
            self.assertIn("no connection", self.go(port=port).reason)
        self.assertFalse(self.go(secret="").ok)

    def test_nonsense_replies(self):
        for raw in (b"", b"\x01", b"\x01\x00\x00\xff\x00\x00", b"\x63" + b"\0" * 5):
            with self.assertRaises(directory._Refused):
                directory._login_reply(raw)
        for raw in (b"", b"\x01\x02\x00\x00\x00\x00\x05\x05ab", b"\x77" + b"\0" * 5):
            with self.assertRaises(directory._Refused):
                directory._rights_reply(raw)


# ---------------------------------------------------------------------------------------------- accounts without the web

class Accounts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)
        self.store = accounts.Store(self.d / accounts.FILE_NAME)

    def test_passwords(self):
        h = accounts.hash_password(PW)
        self.assertNotIn(PW, h)
        self.assertNotEqual(h, accounts.hash_password(PW))
        self.assertTrue(accounts.check_password(PW, h))
        for pw, stored in ((PW + " ", h), ("", h), (PW, ""), ("x", ""), (PW, "junk"), (PW, "scrypt$14$8$5$zz$zz")):
            self.assertFalse(accounts.check_password(pw, stored))
        for weak in ("short", "aaaaaaaaaaaaaaaa", "mira-is-the-best", "agentmirage-2026", "123456789012", "x" * 201):
            with self.assertRaises(ValueError, msg=weak):
                accounts.good_password(weak, "mira")
        accounts.good_password(PW, "mira")

    def test_every_action_of_the_console_has_a_page(self):
        """A form whose action nobody assigned would be refused for everybody but administrators."""
        src = "".join(p.read_text(encoding="utf-8") for p in Path(pages.__file__).parent.glob("*page*.py"))
        used = set(re.findall(r'(?:form|toggle|choice|guarded|_open)\(ctx, [\'"](\w+)[\'"]', src)) | set(re.findall(r'_hidden\(ctx, "(\w+)"', src))
        self.assertGreater(len(used), 35)
        self.assertEqual(used - set(accounts.ACTIONS) - {"first_admin"}, set())
        self.assertEqual(set(gate.OWN_ACTIONS) - set(accounts.ACTIONS), {"first_admin"})
        self.assertEqual({k for k, _, _ in pages.nav()}, set(accounts.PAGES))
        self.assertTrue(all(p in accounts.PAGES and p not in accounts.VIEW_ONLY for ps in accounts.ACTIONS.values() for p in ps))

    def test_every_route_has_a_page(self):
        db = self.d / "a.sqlite3"
        connect(str(db)).close()
        app = admin.make_app(str(db), "observe", None, background=False)
        for r in app.router.resources():
            path = r.canonical
            if path in gate.OPEN or path.startswith("/feed/") or path in ("/login", "/logout", "/account", "/action"):
                continue
            self.assertIn(path.split("/")[1], gate.PAGE_OF, path)

    def test_highest_right_of_all_groups(self):
        d = self.store.load()
        admin_, p = accounts.rights(d, ["readers", "analysts"])
        self.assertEqual((admin_, p["clients"], p["report"], p.get("users", 0)), (False, 2, 1, 0))
        self.assertEqual(accounts.rights(d, ["admins", "readers"]), (True, {}))
        self.assertEqual(accounts.rights(d, ["gone"]), (False, {}))
        w = accounts.Who("x", "local", pages=p)
        self.assertTrue(w.may("block") and w.may("pass") and not w.may("mode") and not w.may("user_save") and not w.may("new_thing"))

    def test_file(self):
        self.store.change(lambda d: d.update(login=True))
        self.assertEqual((self.d / accounts.FILE_NAME).stat().st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError):
            self.store.change(lambda d: (d.update(login=False), int("x")))
        self.assertTrue(self.store.load()["login"])
        (self.d / accounts.FILE_NAME).write_text("{broken")
        for s in (self.store, accounts.Store(self.d / accounts.FILE_NAME)):
            with self.assertRaises(accounts.Broken):
                s.load()
        (self.d / accounts.FILE_NAME).unlink()
        with self.assertRaises(accounts.Broken):           # gone while running: locked, not open
            self.store.load()

    def test_throttle(self):
        th = accounts.Throttle()
        for _ in range(5):
            self.assertFalse(th.blocked("a", "Mira", 100))
            th.failed("a", "mira", 100)
        self.assertTrue(th.blocked("a", "MIRA", 101))
        self.assertFalse(th.blocked("b", "mira", 101))
        self.assertFalse(th.blocked("a", "mira", 100 + accounts.WINDOW + 1))
        for i in range(25):
            th.failed(f"ip{i}", "mira", 101)
        self.assertTrue(th.blocked("new", "mira", 102))    # one name from many addresses
        for i in range(50):
            th.failed("c", f"n{i}", 101)
        self.assertTrue(th.blocked("c", "fresh", 102))     # many names from one address
        th = accounts.Throttle()
        for _ in range(200):                               # signing in properly is never held against anybody
            th.failed("a", "mira", 100)
            th.worked("a", "mira")
        self.assertEqual(th._fails, {})

    def test_sessions(self):
        self.store.change(lambda d: (d.update(login=True), accounts.new_user(d, "mira", "", "h", ["readers"], False, 5)))
        d, s = self.store.load(), accounts.Sessions()
        c = s.start("mira", "local", [], "ip", 5, 1000)
        self.assertEqual(s.who(c, d, 1000).name, "mira")
        self.assertIsNone(s.who(c + "x", d, 1000))
        self.assertIsNotNone(s.who(c, d, 1000 + 29 * 60, touch=False))
        self.assertIsNone(s.who(c, d, 1000 + 31 * 60))                      # nobody clicked since 1000
        c = s.start("mira", "local", [], "ip", 5, 1000)
        for m in range(0, 12 * 60, 20):
            self.assertIsNotNone(s.who(c, d, 1000 + m * 60))
        self.assertIsNone(s.who(c, d, 1000 + accounts.SESSION_MAX + 1))
        for change in ({"on": False}, {"changed": 6}):
            c = s.start("mira", "local", [], "ip", 5, 1000)
            self.assertIsNone(s.who(c, {**d, "users": [{**d["users"][0], **change}]}, 1001))

    def test_command_line(self):
        db = str(self.d / "x.sqlite3")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(accounts.command(db, "passwd", "boss", lambda _: PW), 0)
            self.assertEqual(accounts.command(db, "passwd", "boss", lambda _: "short"), 1)
            self.assertEqual(accounts.command(db, "passwd", "", lambda _: PW), 2)
            self.store.change(lambda d: d.update(login=True))
            self.assertEqual(command(["users", "--db", db, "list"]), 0)
            with mock.patch("sys.stdin", io.StringIO(f"{PW2}\n{PW2}\n")):
                self.assertEqual(command(["users", "--db", db, "passwd", "boss"]), 0)
            self.assertEqual(command(["users", "--db", db, "login-off"]), 0)
        self.assertIn("boss\ton\tadmins", out.getvalue())
        self.assertNotIn(PW2, out.getvalue())
        d = self.store.load()
        self.assertFalse(d["login"])
        self.assertTrue(accounts.check_password(PW2, d["users"][0]["hash"]))


class Formats(unittest.TestCase):
    REC = {"ts": 1_800_000_000.5, "user": 'mi|ra="x"]\n<14>1 forged', "source": "local", "ip": "192.0.2.7", "kind": "change", "what": "block", "detail": "value=1.2.3.4", "ok": True}

    def test_syslog(self):
        for fmt in syslog_out.FORMATS:
            for ok, pri in ((True, 134), (False, 132)):
                m = syslog_out.format_audit({**self.REC, "ok": ok}, syslog_out.SyslogConfig(host="x", fmt=fmt), "am").decode()
                self.assertTrue(m.startswith(f"<{pri}>1 2027-01-15T08:00:00.500Z am agentmirage - console"), m)
                self.assertNotIn("\n", m)
                self.assertIn("success" if ok else "failure", m)
        cef = syslog_out.format_audit(self.REC, syslog_out.SyslogConfig(host="x"), "am").decode()
        self.assertIn('suser=mi|ra\\="x"]', cef)
        self.assertIn("|console.change|Console change|3|src=192.0.2.7 ", cef)
        self.assertIn('user="mi|ra=\\"x\\"\\]', syslog_out.format_audit(self.REC, syslog_out.SyslogConfig(host="x", fmt="rfc5424"), "am").decode())
        body = syslog_out.format_audit(self.REC, syslog_out.SyslogConfig(host="x", fmt="json"), "am").decode()
        self.assertEqual(json.loads(body[body.index("{"):])["event"], "change")

    def test_csv_runs_no_formula(self):
        rows = list(csv.reader(io.StringIO(access.as_csv([{**self.REC, "id": 1, "user": "=cmd()", "ok": 1}]))))
        self.assertEqual(rows[1][1], "'=cmd()")

    def test_safe_next(self):
        for good in ("/", "/events?hours=24&q=x", "/access-log"):
            self.assertEqual(gate.safe_next(good), good)
        for bad in ("//evil.example", "/\\evil.example", "https://evil.example", "", "/a\nb", "javascript:x", "/a\\b"):
            self.assertEqual(gate.safe_next(bad), "/", bad)


# ---------------------------------------------------------------------------------------------- the console

class Site(AioHTTPTestCase):
    """A console with a few helpers; ``begin`` switches sign-in on."""

    async def get_application(self):
        quick = mock.patch("agentmirage.accounts.COST", (4, 8, 1))       # the real cost is tested in Accounts
        quick.start()
        self.addCleanup(quick.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        db = connect(str(self.d / "am.sqlite3"))
        db.execute("INSERT INTO clients (ip, first_seen, last_seen, sites, points, max_level, category, frameworks, last_ua, country) "
                   "VALUES ('198.51.100.7', ?, ?, 'cat', 70, 'suspect', 'scanner', '[]', 'curl/8', 'TR')", (time.time() - 60, time.time() - 60))
        db.commit()
        db.close()
        cfg = self.d / "am.yaml"
        cfg.write_text('sites:\n  cat: {hosts: [cat.test], upstream: "http://127.0.0.1:1"}\n')
        with mock.patch.dict(os.environ, self.environ()):
            return admin.make_app(str(self.d / "am.sqlite3"), "observe", str(cfg), background=False)

    def environ(self):
        return {}

    async def asyncTearDown(self):
        await super().asyncTearDown()
        self.tmp.cleanup()

    async def get(self, path, cookie="", **headers):
        return await self.client.get(path, headers={"Host": HOST, "Accept": "text/html,*/*", **({"Cookie": f"am_session={cookie}"} if cookie else {}), **headers}, allow_redirects=False)

    async def post(self, path, data, cookie="", origin=f"http://{HOST}", **headers):
        self.client.session.cookie_jar.clear()
        r = await self.client.post(path, data=data, headers={"Host": HOST, "Origin": origin, **({"Cookie": f"am_session={cookie}"} if cookie else {}), **headers}, allow_redirects=False)
        self.client.session.cookie_jar.clear()
        return r

    async def do(self, do, cookie="", **fields):
        return await self.post("/action", {"do": do, "token": self.tok, "back": "/users", **fields}, cookie)

    async def login(self, name, pw, **headers):
        r = await self.post("/login", {"name": name, "password": pw}, **headers)
        return r.cookies["am_session"].value if "am_session" in r.cookies else None

    def data(self):
        return json.loads((self.d / accounts.FILE_NAME).read_text())

    def rows(self):
        db = connect(str(self.d / access.FILE_NAME), readonly=True)
        try:
            return [dict(r) for r in db.execute("SELECT * FROM access ORDER BY id")]
        finally:
            db.close()

    async def begin(self):
        """Create the first administrator; returns the session."""
        page = await (await self.get("/users")).text()
        self.tok = re.search(r'name="token" value="([^"]+)"', page).group(1)
        r = await self.do("first_admin", name="boss", password=PW, again=PW)
        self.assertEqual(r.status, 303)
        return r.cookies["am_session"].value

    async def add(self, boss, name, group, must=False, pw=PW2):
        r = await self.do("user_save", boss, name=name, password=pw, group=group, **({"must": "1"} if must else {}))
        self.assertNotIn("msg=!", r.headers["Location"])


class Door(Site):
    async def test_open_until_the_first_administrator(self):
        self.assertEqual((await self.get("/")).status, 200)
        page = await (await self.get("/users")).text()
        self.assertIn("Switch sign-in on", page)
        self.tok = re.search(r'name="token" value="([^"]+)"', page).group(1)
        self.assertEqual((await self.do("user_save", name="sly", password=PW, group="admins")).status, 403)      # no accounts prepared behind the owner's back
        for fields in ({"name": "boss", "password": PW, "again": "x"}, {"name": "bo ss", "password": PW, "again": PW}, {"name": "boss", "password": "short", "again": "short"}):
            self.assertIn("msg=!", (await self.do("first_admin", **fields)).headers["Location"])
        self.assertEqual((await self.get("/")).status, 200)
        r = await self.do("first_admin", name="boss", password=PW, again=PW)
        c = r.cookies["am_session"]
        self.assertTrue(c["httponly"] and c["samesite"] == "Lax" and not c["secure"])
        self.assertEqual((await self.get("/", c.value)).status, 200)
        self.assertNotIn(PW, (self.d / accounts.FILE_NAME).read_text())
        # and now nothing without a session, except what machines read with tokens of their own
        for path in ("/", "/events", "/events/export.csv", "/api/summary", "/users", "/access-log", "/access-log/export.csv", "/report/print", "/account", "/kb"):
            r = await self.get(path)
            self.assertEqual((r.status, r.headers["Location"].split("?")[0]), (303, "/login"), path)
        self.assertEqual((await self.get("/api/summary", Accept="*/*")).status, 401)
        self.assertEqual((await self.do("mode", value="block")).headers["Location"], "/login")
        self.assertFalse((self.d / settings.FILE_NAME).exists() and json.loads((self.d / settings.FILE_NAME).read_text()).get("mode") == "block")
        self.assertEqual([(await self.get(p)).status for p in ("/healthz", "/metrics", "/feed/blocked.txt")], [200, 200, 200])
        self.assertIn("msg=!", (await self.do("first_admin", c.value, name="two", password=PW, again=PW)).headers["Location"])

    async def test_sign_in_and_out(self):
        await self.begin()
        page = await self.get("/login?next=/events")
        self.assertIn('name="next" value="/events"', await page.text())
        self.assertIn("frame-ancestors 'none'", page.headers["Content-Security-Policy"])
        r = await self.post("/login", {"name": "BOSS", "password": PW, "next": "/events"})
        self.assertEqual((r.status, r.headers["Location"]), (303, "/events"))
        r = await self.post("/login", {"name": "boss", "password": PW, "next": "//evil.example"}, **{"X-Forwarded-Proto": "https"})
        self.assertEqual((r.headers["Location"], r.cookies["am_session"]["secure"]), ("/", True))
        c = r.cookies["am_session"].value
        self.assertEqual((await self.post("/login", {"name": "boss", "password": PW}, origin="http://evil.example")).status, 403)
        wrong, nobody = await self.post("/login", {"name": "boss", "password": "x"}), await self.post("/login", {"name": "nobody", "password": "x"})
        self.assertEqual((wrong.status, nobody.status), (401, 401))
        self.assertEqual((await wrong.text()).replace("boss", "?"), (await nobody.text()).replace("nobody", "?"))      # does not say which names exist
        self.assertEqual((await self.get("/", c)).status, 200)
        await self.post("/logout", {}, c)
        self.assertEqual((await self.get("/", c)).status, 303)

    async def test_five_wrong_passwords(self):
        await self.begin()
        for _ in range(5):
            self.assertIsNone(await self.login("boss", "wrong"))
        self.assertEqual((await self.post("/login", {"name": "boss", "password": PW})).status, 429)
        self.assertEqual([(r["kind"], r["ok"], r["detail"]) for r in self.rows()][-6:], [("login", 0, "wrong password")] * 5 + [("login", 0, "too many tries")])

    async def test_first_sign_in_changes_the_password(self):
        boss = await self.begin()
        await self.add(boss, "mira", "analysts", must=True)
        c = await self.login("mira", PW2)
        self.assertEqual((await self.get("/events", c)).headers["Location"], "/account")
        self.assertEqual((await self.do("block", c, value="198.51.100.7")).headers["Location"], "/account")
        for fields in ({"password": "x", "new": PW, "again": PW}, {"password": PW2, "new": PW, "again": "y"}, {"password": PW2, "new": PW2, "again": PW2}, {"password": PW2, "new": "short", "again": "short"}):
            self.assertIn("msg=!", (await self.post("/account", fields, c)).headers["Location"], fields)
        r = await self.post("/account", {"password": PW2, "new": PW, "again": PW}, c)
        new = r.cookies["am_session"].value
        self.assertEqual(((await self.get("/events", c)).status, (await self.get("/events", new)).status), (303, 200))       # the old session is gone
        self.assertEqual((await self.login("mira", PW2), bool(await self.login("mira", PW))), (None, True))

    async def test_groups_decide_pages_and_changes(self):
        boss = await self.begin()
        await self.add(boss, "mira", "analysts")
        await self.add(boss, "chief", "readers")
        mira, chief = await self.login("mira", PW2), await self.login("chief", PW2)
        page = await (await self.get("/clients", mira)).text()
        self.assertNotIn('href="/settings"', page)
        self.assertNotIn('href="/users"', page)
        for path, want in (("/clients", 200), ("/rules", 200), ("/settings", 403), ("/users", 403), ("/access-log", 403), ("/access-log/export.csv", 403)):
            self.assertEqual((await self.get(path, mira)).status, want, path)
        for path, want in (("/", 200), ("/report", 200), ("/report/print", 200), ("/events", 403), ("/events/export.csv", 403), ("/client?ip=198.51.100.7", 403), ("/clients", 403), ("/notifications", 403)):
            self.assertEqual((await self.get(path, chief)).status, want, path)
        # a page somebody may only look at has no working buttons
        self.assertNotIn('action="/action"', re.sub(r"<fieldset class=\"locked\" disabled.*?</fieldset>", "", await (await self.get("/rules", mira)).text(), flags=re.S))
        self.assertNotIn('action="/action"', await (await self.get("/", chief)).text())
        self.assertNotRegex(await (await self.get("/", chief)).text(), r'href="/(events|clients?|campaigns|settings)\b')
        self.assertNotIn("msg=!", (await self.do("block", mira, value="198.51.100.7", hours="24")).headers["Location"])
        for do, who in (("mode", mira), ("rule", mira), ("user_save", mira), ("login_off", mira), ("access_log", mira), ("nonsense", mira), ("block", chief), ("report_now", chief), ("session_end", chief)):
            self.assertEqual((await self.do(do, who, value="block")).status, 403, do)
        st = json.loads((self.d / settings.FILE_NAME).read_text())
        self.assertIn("198.51.100.7", st["blocks"])
        self.assertTrue(st["history"][0]["who"].startswith("mira ("))
        # rights apply at once, without a new sign-in
        await self.do("user_save", boss, old="mira", group="readers")
        self.assertEqual((await self.get("/rules", mira)).status, 403)
        await self.do("user_switch", boss, old="mira", value="off")
        self.assertEqual((await self.get("/", mira)).status, 303)
        self.assertIsNone(await self.login("mira", PW2))

    async def test_a_start_page_for_everybody(self):
        boss = await self.begin()
        r = await self.do("group_save", boss, name="Only report", p_report="1", p_events="0", p_kb="2")
        self.assertIn("view=groups", r.headers["Location"])
        g = self.data()["groups"][-1]
        self.assertEqual(g["pages"], {"report": 1, "kb": 1})             # nothing to manage on the knowledge base
        await self.add(boss, "chief", g["id"])
        c = await self.login("chief", PW2)
        self.assertEqual((await self.get("/", c)).headers["Location"], "/report")
        self.assertIn("msg=!", (await self.do("group_delete", boss, id=g["id"])).headers["Location"])       # still in use
        self.assertIn("msg=!", (await self.do("group_delete", boss, id="admins")).headers["Location"])
        self.assertIn("msg=!", (await self.do("group_save", boss, name="Empty")).headers["Location"])
        await self.do("group_save", boss, id="admins", name="Bosses", p_report="1")
        self.assertEqual((await self.get("/users", boss)).status, 200)       # the administrators keep every right

    async def test_the_last_administrator_stays(self):
        boss = await self.begin()
        for do, fields in (("user_switch", {"value": "off"}), ("user_delete", {}), ("user_save", {"group": "readers"})):
            self.assertIn("msg=!", (await self.do(do, boss, old="boss", **fields)).headers["Location"], do)
        self.assertEqual((self.data()["users"][0]["on"], self.data()["users"][0]["groups"]), (True, ["admins"]))
        await self.do("login_off", boss)
        self.assertEqual((await self.get("/")).status, 200)

    async def test_the_reload_of_a_page_keeps_nobody_signed_in(self):
        boss = await self.begin()
        self.assertIn('content="30;url=/?auto=1"', await (await self.get("/", boss)).text())
        now = time.time()
        with mock.patch("agentmirage.gate.time.time", lambda: now + 20 * 60):
            self.assertEqual((await self.get("/?auto=1", boss)).status, 200)
        with mock.patch("agentmirage.gate.time.time", lambda: now + 40 * 60):
            self.assertEqual((await self.get("/?auto=1", boss)).status, 303)

    async def test_ending_a_session(self):
        boss = await self.begin()
        other = await self.login("boss", PW)
        sid = accounts.Sessions._key(other)[:12]
        self.assertIn(sid, await (await self.get("/users", boss)).text())
        self.assertNotIn(other, await (await self.get("/users", boss)).text())
        await self.do("session_end", boss, sid=sid)
        self.assertEqual(((await self.get("/", other)).status, (await self.get("/", boss)).status), (303, 200))

    async def test_access_log(self):
        boss = await self.begin()
        await self.add(boss, "mira", "readers")
        mira = await self.login("mira", PW2)
        for _ in range(3):
            await self.get("/report", mira)
        await self.get("/report/download", mira)
        await self.get("/settings", mira)
        await self.do("mode", mira, value="block")
        await self.do("mode", boss, value="nonsense")
        got = [(r["user"], r["kind"], r["what"], r["ok"]) for r in self.rows()]
        self.assertEqual(got[0], ("boss", "login", "login", 1))
        self.assertEqual(got[-6:], [("mira", "login", "login", 1), ("mira", "view", "/report", 1), ("mira", "export", "/report/download", 1), ("mira", "denied", "/settings", 0),
                                    ("mira", "denied", "mode", 0), ("boss", "change", "mode", 0)])
        text = json.dumps(self.rows())
        self.assertNotIn(PW2, text)
        self.assertNotIn(self.tok, text)
        page = await (await self.get("/access-log?user=mira&kind=denied", boss)).text()
        self.assertIn("2 entries", page)
        self.assertIn("/settings", page)
        r = await self.get("/access-log/export.jsonl?user=mira&ok=0", boss)
        self.assertEqual([json.loads(x)["what"] for x in (await r.text()).splitlines()], ["mode", "/settings"])
        self.assertIn("ts,user,source", await (await self.get("/access-log/export.csv", boss)).text())
        self.assertIn("0 entries", await (await self.get("/access-log?q=%25", boss)).text())
        self.assertEqual((self.d / access.FILE_NAME).stat().st_mode & 0o777, 0o600)

    async def test_secrets_of_a_form_are_not_logged(self):
        boss = await self.begin()
        await self.do("webhook", boss, value="save", url="https://hook.example/T0KEN", secret="s3cret-value")
        await self.do("tacacs_save", boss, on="1", hosts="127.0.0.1", port="49", secret="s3cret-value")
        await self.do("ldap_save", boss, hosts="dc1.example.com", port="636", kind="ad", security="ldaps", base="DC=example,DC=com", bind="CN=x", password="s3cret-value")
        d = self.data()
        self.assertEqual((d["tacacs"]["secret"], d["ldap"]["password"]), ("s3cret-value",) * 2)
        self.assertNotRegex(json.dumps(self.rows()), "s3cret|T0KEN")
        self.assertNotIn("s3cret", json.dumps(json.loads((self.d / settings.FILE_NAME).read_text())["history"]))
        for path in ("/users?view=ldap", "/users?view=tacacs", "/access-log", "/settings"):
            self.assertNotIn("s3cret", await (await self.get(path, boss)).text())
        # a stored secret does not follow to a server somebody else enters
        await self.do("tacacs_save", boss, hosts="evil.example", port="49")
        await self.do("ldap_save", boss, hosts="evil.example", port="636", kind="ad", security="ldaps", base="DC=example,DC=com", bind="CN=x")
        self.assertEqual((self.data()["tacacs"]["secret"], self.data()["ldap"]["password"]), ("", ""))

    async def test_entries_go_to_the_siem(self):
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(rx.close)
        rx.bind(("127.0.0.1", 0))
        rx.settimeout(0.3)

        def got():
            out = []
            with contextlib.suppress(TimeoutError):
                while True:
                    out.append(rx.recv(9000).decode())
            return out
        boss = await self.begin()
        await self.do("syslog", boss, value="save", host="127.0.0.1", port=str(rx.getsockname()[1]), proto="udp", fmt="cef", min_level="block")
        self.assertEqual(got(), [])                                   # off until asked for
        await self.do("access_log", boss, siem="changes", keep="90")
        await self.get("/events", boss)
        await self.login("boss", "wrong")
        lines = got()
        self.assertEqual([re.search(r"\|console\.(\w+)\|", x).group(1) for x in lines], ["change", "login"])
        self.assertIn("suser=boss act=login outcome=failure", lines[1])
        await self.do("access_log", boss, siem="all", keep="90")
        await self.get("/clients", boss)
        self.assertIn("console.view", got()[-1])
        self.assertIn("Test+entry", (await self.do("access_test", boss)).headers["Location"])
        self.assertEqual(self.data()["keep"], 90)
        got()
        await self.do("access_log", boss, siem="off", keep="90")
        await self.do("block", boss, value="198.51.100.7", hours="24")
        self.assertEqual([re.search(r"act=(\w+)", x).group(1) for x in got()], ["access_log"])        # its end is the last thing the SIEM hears

    async def test_tacacs_user_gets_the_group_of_the_attribute(self):
        srv = TacacsServer()
        self.addCleanup(srv.close)
        boss = await self.begin()
        await self.do("tacacs_save", boss, on="1", hosts="127.0.0.1", port=str(srv.port), secret="shared")
        self.assertIn("nobody gets in yet", await (await self.get("/users?view=tacacs", boss)).text())
        r = await self.post("/login", {"name": "mira", "password": "mira-pass-word"})
        self.assertEqual(r.status, 403)                                # right password, no group
        await self.do("directory_test", boss, source="tacacs", name="mira", password="mira-pass-word")
        self.assertIn("priv-lvl=15", await (await self.get("/users?view=tacacs", boss)).text())
        await self.do("group_save", boss, id="analysts", name="Analysts", p_clients="2", p_overview="1", tacacs="priv-lvl=15")
        c = await self.login("Mira", "mira-pass-word") or await self.login("mira", "mira-pass-word")
        self.assertEqual(((await self.get("/clients", c)).status, (await self.get("/rules", c)).status), (200, 403))
        self.assertIsNone(await self.login("low", "low-pass-word"))
        self.assertIsNone(await self.login("mira", "wrong"))
        self.assertIn("tacacs:mira", self.data()["outside"])
        self.assertNotIn("mira-pass-word", json.dumps(self.data()) + json.dumps(self.rows()))
        self.assertIn("managed", (await self.post("/account", {"password": "x", "new": PW, "again": PW}, c)).headers["Location"])
        await self.do("user_switch", boss, old="mira", source="tacacs", value="off")
        self.assertEqual((await self.get("/clients", c)).status, 303)
        self.assertIsNone(await self.login("mira", "mira-pass-word"))
        self.assertIn("msg=!", (await self.do("user_delete", boss, old="mira", source="tacacs")).headers["Location"])     # would let them in again
        srv.close()
        self.assertTrue(await self.login("boss", PW))                  # local accounts do not need the server

    async def test_a_local_name_is_never_asked_elsewhere(self):
        boss = await self.begin()
        await self.do("tacacs_save", boss, on="1", hosts="127.0.0.1", port="9", secret="x")
        with mock.patch("agentmirage.directory.login") as ask:
            self.assertIsNone(await self.login("boss", "wrong"))
        ask.assert_not_called()

    async def test_unreadable_accounts_lock_the_console(self):
        boss = await self.begin()
        (self.d / accounts.FILE_NAME).write_text("{")
        with self.assertLogs("agentmirage.gate", "ERROR"):
            self.assertEqual((await self.get("/", boss)).status, 503)
            self.assertEqual((await self.get("/")).status, 503)
        self.assertEqual((await self.get("/healthz")).status, 200)

    async def test_names_are_escaped(self):
        boss = await self.begin()
        await self.do("group_save", boss, name="<script>g</script>", p_report="1")
        await self.do("user_save", boss, name="mira", full="<script>u</script>", password=PW2, group="readers")
        await self.post("/login", {"name": "<script>x</script>", "password": "x"})
        for path in ("/users", "/users?view=groups", "/users?edit=mira", "/access-log"):
            page = await (await self.get(path, boss)).text()
            self.assertNotIn("<script", page, path)
            self.assertIn("&lt;script&gt;", page, path)

    async def test_every_view_in_turkish(self):
        boss = await self.begin()
        with mock.patch("agentmirage.i18n._lang", "tr"):
            for path in ("/users", "/users?edit=new", "/users?edit=boss", "/users?view=groups&edit=new", "/users?view=groups&edit=admins", "/users?view=ldap", "/users?view=tacacs",
                         "/users?view=rules", "/access-log", "/account", "/login"):
                r = await self.get(path, boss if path != "/login" else "")
                page = re.sub(r"<style>.*?</style>", "", await r.text(), flags=re.S)
                self.assertEqual(r.status, 200, path)
                for word in ("Sign ", "Password", "Permission", "Save<", "Access log", "Users<"):
                    self.assertNotIn(word, page, path)


class TokenAndSignIn(Site):
    """AGENTMIRAGE_ADMIN_TOKEN beside accounts."""

    def environ(self):
        return {"AGENTMIRAGE_ADMIN_TOKEN": "tok-123"}

    async def get(self, path, cookie="", **headers):
        if getattr(self, "open_", True) and not (self.d / accounts.FILE_NAME).exists():
            headers.setdefault("Authorization", "Bearer tok-123")
        return await super().get(path, cookie, **headers)

    async def post(self, path, data, cookie="", origin=f"http://{HOST}", **headers):
        if not (self.d / accounts.FILE_NAME).exists() or not self.data()["login"]:
            headers.setdefault("Authorization", "Bearer tok-123")
        return await super().post(path, data, cookie, origin, **headers)

    async def test_switched_off_again(self):
        boss = await self.begin()
        await self.do("login_off", boss)
        self.assertEqual((await self.get("/")).status, 401)            # back to the token, not to nothing

    async def test_token(self):
        self.open_ = False
        self.assertEqual((await self.get("/users")).status, 401)
        self.open_ = True
        await self.begin()
        self.assertEqual((await self.get("/users", Authorization="Bearer tok-123")).status, 200)
        self.assertEqual((await self.get("/users", Authorization="Bearer nope")).status, 303)
        self.assertEqual(self.rows()[-1]["user"], "token")


if __name__ == "__main__":
    unittest.main()
