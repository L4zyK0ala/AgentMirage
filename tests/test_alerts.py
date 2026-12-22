import asyncio
import base64
import datetime as dt
import email
import email.policy
import http.server
import json
import os
import re
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import unquote_plus

from multidict import MultiDict

from agentmirage import alerts, i18n, notify, report, settings
from agentmirage.console import TRT
from agentmirage.store import Store, connect, day_of
from tests.test_console import Console

DAY = dt.date(2026, 12, 20)          # a Sunday


def at(day, hour, minute=0):
    return dt.datetime(day.year, day.month, day.day, hour, minute, tzinfo=TRT).timestamp()


def channel(kind="webhook", **k):
    return alerts._channel({"id": kind, "kind": kind, "name": kind, "url": "https://hooks.example.com/secret-path", "to": ["soc@example.com"],
                            "events": ["attack"], "gap": 60, "scope": "all", **k})


class Base(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = str(self.dir / "am.sqlite3")
        self.store = Store(self.db)
        self.addCleanup(self.store.close)
        self.addCleanup(i18n.set_lang, None)
        i18n.set_lang("en")
        self.sent, self.ok, self.st = [], True, settings.Settings()
        patch = mock.patch.object(alerts, "deliver", self.deliver)
        patch.start()
        self.addCleanup(patch.stop)

    def deliver(self, c, mail, m):
        self.sent.append((c["id"], m))
        return self.ok, "HTTP 200" if self.ok else "HTTP 500"

    def channels(self, *channels, every="off"):
        alerts.save(self.dir / alerts.FILE_NAME, {**alerts.load(self.dir / alerts.FILE_NAME), "channels": list(channels), "report": {"every": every, "name": "Example Ltd"}})

    def event(self, ip, ts, category="attacker", level="block", site="shop", status=403, fw=()):
        self.store.db.execute(
            "INSERT INTO events (ts, site, ip, method, path, status, ua, country, hits, scored, points, level, category, frameworks) "
            "VALUES (?, ?, ?, 'GET', '/', ?, 'x', 'NL', '[]', '[\"probe.x\"]', 100, ?, ?, ?)", (int(ts), site, ip, status, level, category, json.dumps(list(fw))))
        self.store.db.commit()

    async def tick(self, now, mode="block"):
        await alerts.tick(self.db, mode, now, self.st)


class Due(Base):
    async def test_a_wave_is_one_message(self):
        now = at(DAY, 14)
        self.channels(channel())
        self.event("203.0.113.1", now - 500)
        await self.tick(now)                                    # the first round only takes note of what is there
        self.assertEqual(self.sent, [])
        for i in range(2, 9):
            self.event(f"203.0.113.{i}", now + 30, fw=["artex"])
            self.event(f"203.0.113.{i}", now + 31)
        self.event("203.0.113.1", now + 30)                     # known since before
        self.event("203.0.113.50", now + 30, "bot")
        self.event("203.0.113.51", now + 30, level="suspect")
        await self.tick(now + 60)
        self.assertEqual(len(self.sent), 1)
        m = self.sent[0][1]
        self.assertEqual((m.data["addresses"], m.data["blocked"], m.data["sites"], m.data["frameworks"]), (7, True, {"shop": 7}, {"artex": 7}))
        self.assertIn("7 addresses blocked", alerts.as_text(m))
        self.assertIn("ARTEX", alerts.as_text(m))
        self.event("203.0.113.90", now + 90)
        await self.tick(now + 120)                              # within the hour: waits
        self.assertEqual(len(self.sent), 1)
        await self.tick(now + 3700, mode="observe")
        self.assertEqual(self.sent[1][1].data["ips"], ["203.0.113.90"])
        self.assertIn("not blocked", self.sent[1][1].lines[0])
        await self.tick(now + 9000)
        self.assertEqual(len(self.sent), 2)

    async def test_only_serious_attacks(self):
        now = at(DAY, 14)
        self.channels(channel(scope="serious"))
        await self.tick(now)
        self.event("203.0.113.1", now + 1, "scanner")
        await self.tick(now + 60)
        self.assertEqual(self.sent, [])
        self.event("203.0.113.1", now + 61, "ai_framework")     # the same address becomes serious later
        await self.tick(now + 120)
        self.assertEqual(self.sent[0][1].data["categories"], {"ai_framework": 1})

    async def test_a_failure_is_tried_again_and_nothing_is_lost(self):
        now = at(DAY, 14)
        self.channels(channel(), channel("slack"))
        await self.tick(now)
        self.event("203.0.113.1", now + 1)
        self.ok = False
        with self.assertLogs("agentmirage.alerts", "WARNING") as logs:
            await self.tick(now + 60)
            await self.tick(now + 120)
            await self.tick(now + 700)
        self.assertEqual(len(self.sent), 4)                     # two channels, two tries
        self.assertNotIn("secret-path", "".join(logs.output))
        state = alerts.load_state(self.dir / alerts.STATE_NAME)
        self.assertEqual([x.get("n") for x in state["log"]], [2, 2])
        self.ok = True
        self.event("203.0.113.2", now + 701)
        await self.tick(now + 1400)
        self.assertEqual(self.sent[-1][1].data["addresses"], 2)
        self.assertEqual(alerts.load_state(self.dir / alerts.STATE_NAME)["channels"]["slack"]["failed"], 0)

    async def test_channels_that_are_off_are_quiet(self):
        now = at(DAY, 14)
        self.channels(channel(on=False))
        await self.tick(now)
        self.event("203.0.113.1", now + 1)
        await self.tick(now + 60)
        self.assertEqual(self.sent, [])

    async def test_a_daily_cap(self):
        now = at(DAY, 1)
        self.channels(channel(gap=15))
        await self.tick(now)
        for i in range(1, 60):
            self.event(f"203.0.113.{i}", now + i * 901 - 10)
            await self.tick(now + i * 901)
        self.assertEqual(len(self.sent), alerts.DAY_MAX)

    def pace(self, now, sure, endpoint="/api/prices"):
        self.store.db.execute("INSERT OR REPLACE INTO pace_daily (day, site, endpoint, signature, ua, first, last, ips, calls, marked, refused, pace, low, high, others, sure) "
                              "VALUES (?, 'shop', ?, 'abcdef012345', 'Mozilla', ?, ?, 40, 900, 800, 0, 10, 9, 11, 60, ?)", (day_of(now), endpoint, now - 600, now - 5, sure))
        self.store.db.commit()

    async def test_collectors_and_decisions(self):
        now = at(DAY, 14)
        self.channels(channel(events=["campaign", "decision"]))
        self.pace(now, 1, "/api/old")                           # already running when the channel is added
        await self.tick(now)
        self.pace(now, 1)
        self.pace(now, 0, "/api/<x>")
        self.store.db.execute("INSERT INTO refusals (code, site, ip, first, last, n, reason, hits, method, path, loaded) "
                              "VALUES ('AB12-CD34', 'shop', '203.0.113.9', ?, ?, 3, 'score', '[]', 'GET', '/', 1)", (now - 60, now - 60))
        self.store.db.commit()
        await self.tick(now + 60)
        got = {m.event: m for _, m in self.sent}
        self.assertEqual(set(got), {"campaign", "decision"})
        self.assertIn("campaign defence is off", got["campaign"].lines[0])
        self.assertEqual({x["type"] for x in got["decision"].data["findings"]}, {"same_pace", "possible_mistake"})
        for minutes in (2, 70, 140):                            # it goes on: no news
            self.pace(now + minutes * 60, 1)
            await self.tick(now + minutes * 60 + 5)
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(alerts.waiting(self.store.db, self.dir, self.st, now + 60), 1)
        self.st.paces[settings.pace_key("shop", "/api/<x>", "abcdef012345")] = {"says": "ignore", "until": now + 9e5}
        self.assertEqual(alerts.waiting(self.store.db, self.dir, self.st, now + 60), 0)

    async def test_daily_summary_and_reports(self):
        self.channels(channel(events=["daily", "report"]), channel("email", events=["report"], ips=False), every="both")
        start = at(dt.date(2026, 12, 30), 14)                   # a Wednesday
        await self.tick(start)                                  # a new channel gets nothing from before
        self.assertEqual(self.sent, [])
        new_year = dt.date(2027, 1, 1)                          # a Friday, and the first of the month
        await self.tick(at(new_year, 8, 59))
        self.assertEqual(self.sent, [])
        await self.tick(at(new_year, 9, 1))
        self.assertEqual(sorted((c, m.event) for c, m in self.sent), [("email", "report"), ("webhook", "daily"), ("webhook", "report")])
        m = next(m for c, m in self.sent if c == "email")
        self.assertEqual((m.data["first"], m.data["last"]), ("2026-12-01", "2026-12-31"))
        self.assertIn("Example Ltd", m.title)
        self.assertEqual(m.attachment[0], "agentmirage-2026-12-01_2026-12-31.html")
        self.sent.clear()
        await self.tick(at(new_year, 9, 2))
        self.assertEqual(self.sent, [])
        await self.tick(at(dt.date(2027, 1, 4), 9))             # Monday
        self.assertEqual({m.data["first"] for _, m in self.sent if m.event == "report"}, {"2026-12-28"})

    async def test_telegram_gets_the_other_messages_too(self):
        now = at(DAY, 14)
        self.channels(alerts._channel({**alerts.telegram(), "events": ["attack", "daily", "game"], "scope": "all"}))
        with mock.patch.dict("os.environ", {"TELEGRAM_BOT_TOKEN": "1:x", "TELEGRAM_CHAT_ID": "1"}), \
                mock.patch.object(notify, "send", mock.AsyncMock(return_value=True)) as send:
            await self.tick(now)
            self.event("203.0.113.1", now + 1)
            await self.tick(now + 60)                           # the daily summary is notify.tick's
            send.assert_awaited_once()
            self.assertIn("203.0.113.1", send.await_args.args[0])
            await notify.tick(self.db, "block", at(DAY, 9, 5), events=["game"])
            send.assert_awaited_once()

    async def test_game_players(self):
        now = at(DAY, 14)
        self.channels(channel(events=["game"]))
        await self.tick(now)
        for i in range(9):
            self.store.game_save({"id": f"g{i}", "site": "shop", "ip": f"203.0.113.{i}", "started": now, "last": now + 50, "moves": 9, "score": 5, "status": "over", "board": "." * 64,
                                  "crate": None, "pace": 3.0, "sent": 1, "test": 0, "log": "[]", "ua": "evil https://x.example", "family": "curl", "country": "NL"})
        with mock.patch.dict("os.environ", {"AGENTMIRAGE_CONSOLE_URL": "http://192.0.2.10:8140"}):
            await self.tick(now + 60)
            await self.tick(now + 120)
        self.assertEqual(len(self.sent), notify.PLAYER_MAX)
        m = self.sent[0][1]
        self.assertEqual(m.link, "http://192.0.2.10:8140/game")
        self.assertEqual(alerts.as_text(m).count("192.0.2.10"), 1)
        self.assertNotIn("https://x", alerts.as_text(m))


class Wire(unittest.TestCase):
    """What really goes over the line, against small servers on this machine."""

    def setUp(self):
        self.addCleanup(i18n.set_lang, None)
        i18n.set_lang("en")
        self.got = got = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                got.append((self.path, dict(self.headers), self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response({"/gone": 404, "/moved": 302}.get(self.path, 202))
                self.send_header("Location", "/ok")
                self.end_headers()

            def do_GET(self):
                got.append(("GET", {}, b""))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass
        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        self.base = f"http://127.0.0.1:{self.http.server_port}"
        self.m = alerts.Message("attack", "Attack on <!channel> & co", ["from 203.0.113.7 and 2001:db8:1::5 at 12:30:45 [x](http://bad.example)"],
                                [("Address", "203.0.113.7")], "http://192.0.2.10:8140/client?ip=203.0.113.7", {"ips": ["203.0.113.7"]})

    def test_slack(self):
        self.assertEqual(alerts.deliver(channel("slack", url=self.base + "/ok"), {}, self.m), (True, "HTTP 202"))
        d = json.loads(self.got[0][2])
        self.assertEqual(d["text"], "Attack on &lt;!channel&gt; &amp; co")
        self.assertEqual([b["text"]["type"] for b in d["blocks"]], ["plain_text", "plain_text", "mrkdwn"])
        self.assertNotIn("bad.example", d["blocks"][2]["text"]["text"])

    def test_teams(self):
        self.assertTrue(alerts.deliver(channel("teams", url=self.base + "/ok"), {}, self.m)[0])
        d = json.loads(self.got[0][2])
        self.assertEqual((d["type"], d["attachments"][0]["contentType"]), ("message", "application/vnd.microsoft.card.adaptive"))
        card = d["attachments"][0]["content"]
        self.assertEqual({b["type"] for b in card["body"]}, {"RichTextBlock"})     # no Markdown is read in these
        self.assertEqual(card["actions"][0]["url"], self.m.link)
        big = alerts.Message("daily", "x" * 200, ["y" * 120] * 200)
        self.assertLess(len(alerts.teams_body(big)), 28_000)

    def test_webhook_is_signed_and_addresses_can_be_hidden(self):
        self.assertTrue(alerts.deliver(channel(url=self.base + "/ok", secret="k", ips=False), {}, self.m)[0])
        _, headers, body = self.got[0]
        self.assertEqual(headers["X-Agentmirage-Signature"], alerts.webhook.sign(body, "k"))
        d = json.loads(body)
        self.assertEqual((d["event"], d["data"]), ("alert.attack", {"ips": ["203.0.x.x"]}))
        self.assertNotIn("113.7", body.decode())
        self.assertIn("2001:0db8:x at 12:30:45", d["text"])

    def test_errors_do_not_name_the_address(self):
        ok, detail = alerts.deliver(channel(url=self.base + "/gone"), {}, self.m)
        self.assertEqual((ok, detail), (False, "HTTP 404, the address no longer exists"))
        self.assertFalse(alerts.deliver(channel(url=self.base + "/moved"), {}, self.m)[0])
        self.assertNotIn("GET", [p for p, _, _ in self.got])                       # not followed
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        ok, detail = alerts.deliver(channel(url=f"http://127.0.0.1:{port}/secret-path"), {}, self.m)
        self.assertFalse(ok)
        self.assertNotIn("secret-path", detail)
        self.assertEqual(alerts.deliver(channel(url="file:///etc/passwd"), {}, self.m), (False, "no address"))

    def smtp(self, auth=False):
        srv, box = socket.create_server(("127.0.0.1", 0)), []
        self.addCleanup(srv.close)

        def serve():
            conn, _ = srv.accept()
            with conn, conn.makefile("rwb") as f:
                def say(x):
                    f.write(x.encode() + b"\r\n")
                    f.flush()
                say("220 hello")
                while line := f.readline().decode().strip():
                    word = line.split()[0].upper()
                    if word == "EHLO":
                        say("250 test")
                    elif word == "DATA":
                        say("354 go")
                        data = b""
                        while (x := f.readline()) != b".\r\n":
                            data += x
                        box.append(data)
                        say("250 ok")
                    elif word == "QUIT":
                        say("221 bye")
                        return
                    else:
                        box.append(line)
                        say("250 ok")
        threading.Thread(target=serve, daemon=True).start()
        return srv.getsockname()[1], box

    def test_mail(self):
        port, box = self.smtp()
        mail = {"host": "127.0.0.1", "port": port, "security": "none", "user": "", "password": "", "sender": "am@example.com"}
        self.m.attachment = ("report.html", "<p>ş</p>")
        ok, detail = alerts.deliver(channel("email", to=["a@example.com", "b@example.com"]), mail, self.m)
        self.assertTrue(ok, detail)
        self.assertEqual(sum(isinstance(x, str) and x.lower().startswith("rcpt") for x in box), 2)
        msg = email.message_from_bytes(box[-1], policy=email.policy.default)
        self.assertEqual(msg["Subject"], "AgentMirage: Attack on <!channel> & co")
        self.assertIn("&lt;!channel&gt;", msg.get_body(("html",)).get_content())
        self.assertIn("203.0.113.7", msg.get_body(("plain",)).get_content())
        files = list(msg.iter_attachments())
        self.assertEqual((files[0].get_filename(), files[0].get_content().strip()), ("report.html", "<p>ş</p>"))
        self.assertTrue(msg["Message-ID"].endswith("@example.com>"))               # not this machine's name

    def test_mail_errors(self):
        port, box = self.smtp()
        mail = {"host": "127.0.0.1", "port": port, "security": "starttls", "user": "u", "password": "p4ss", "sender": "am@example.com"}
        ok, detail = alerts.deliver(channel("email"), mail, self.m)                # no STARTTLS on offer: the password stays here
        self.assertEqual((ok, detail), (False, "the server does not offer this kind of encryption or login"))
        self.assertNotIn(base64.b64encode(b"\0u\0p4ss").decode(), str(box))
        self.assertEqual(alerts.deliver(channel("email"), {**mail, "host": ""}, self.m)[1], "the mail server is not set up")
        with mock.patch.dict("os.environ", {"AGENTMIRAGE_SMTP_PASSWORD": "env"}):
            self.assertEqual(alerts.mail_password(mail), "env")


class Changes(unittest.TestCase):
    def setUp(self):
        self.addCleanup(i18n.set_lang, None)
        i18n.set_lang("en")
        self.cfg, self.st = alerts.load(Path("/nonexistent")), settings.Settings()

    def do(self, do, *pairs, **k):
        return alerts.apply(do, MultiDict([*pairs, *k.items()]), self.cfg, self.st, "192.0.2.1", 1000.0)

    def save(self, **k):
        return self.do("channel_save", ("event", "attack"), ("event", "report"), **{"gap": "15", "scope": "all", "ips": "show", **k})

    def test_channels(self):
        self.assertEqual([c["id"] for c in self.cfg["channels"]], ["telegram"])
        _, cid = self.save(kind="webhook", name=" My\nSOC ", url="https://soar.example/x", secret="s1")
        c = alerts.get(self.cfg, cid)
        self.assertEqual((c["name"], c["events"], c["gap"], c["secret"]), ("My SOC", ["attack", "report"], 15, "s1"))
        self.save(id=cid, name="b")                                                # nothing typed: both are kept
        self.assertEqual((alerts.get(self.cfg, cid)["url"], alerts.get(self.cfg, cid)["secret"]), ("https://soar.example/x", "s1"))
        self.save(id=cid, url="https://other.example/x")                           # the key belongs to the old address
        self.assertEqual(alerts.get(self.cfg, cid)["secret"], "")
        self.do("channel_switch", id=cid, value="off")
        self.assertFalse(alerts.usable(alerts.get(self.cfg, cid)))
        self.do("channel_delete", id=cid)
        self.assertIsNone(alerts.get(self.cfg, cid))
        self.assertNotIn("soar.example", str(self.st.history))                     # webhook addresses are secrets
        for bad in ({"kind": "slack", "url": "http://hooks.example/x"}, {"kind": "teams", "url": ""}, {"kind": "webhook", "url": "ftp://x"}, {"kind": "webhook", "url": "https://u:p@x/"},
                    {"kind": "email", "to": ""}, {"kind": "email", "to": "a@example.com, nope"}, {"kind": "email", "to": "a@example.com\r\nBcc: x"}, {"kind": "telegram"}, {"id": "zz", "kind": "slack"}):
            with self.assertRaises(ValueError, msg=str(bad)):
                self.save(**bad)
        with self.assertRaises(ValueError):
            self.do("channel_save", kind="email", to="a@example.com")              # no message chosen
        with self.assertRaises(ValueError):
            self.do("channel_delete", id="telegram")

    def test_mail_server(self):
        ok = {"host": "smtp.example.com", "port": "587", "security": "starttls", "sender": "am@example.com", "user": "u", "password": "p"}
        self.do("mail_server", **ok)
        self.do("mail_server", **{**ok, "password": "", "port": "465", "security": "tls"})
        self.assertEqual((self.cfg["mail"]["password"], self.cfg["mail"]["port"]), ("p", 465))
        self.do("mail_server", **{**ok, "password": "", "host": "evil.example"})
        self.assertEqual(self.cfg["mail"]["password"], "")
        for bad in ({"port": "0"}, {"port": "x"}, {"security": "none"}, {"sender": "x"}, {"host": "a b"}, {"sender": "a@example.com\nBcc: b@example.com"}):
            with self.assertRaises(ValueError, msg=str(bad)):
                self.do("mail_server", **{**ok, **bad})
        self.assertNotIn("p4", str(self.st.history))
        self.do("mail_server", host="")
        self.assertEqual(self.cfg["mail"]["sender"], "")


class Report(Base):
    def fill(self, day, attacks, bots=5):
        k = day.isoformat()
        self.store.add_refused({(k, "shop", "203.0.113.1"): [attacks, "attacker", "NL"], (k, "blog", "203.0.113.2"): [1, "scanner", "DE"], (k, "shop", "198.51.100.1"): [bots, "bot", "US"]})
        self.store.db.execute("INSERT INTO traffic_daily (day, site, kind, requests, refused, limited, c1, c10, c100, c1000, c10000) VALUES (?, 'shop', 'browser', 1000, 0, 0, 0, 0, 0, 0, 0)", (k,))
        self.store.db.commit()

    def build(self, a, b, today=DAY, **k):
        return report.build(self.store.db, self.dir / report.FILE_NAME, a, b, at(today, 12), **k)

    async def test_periods(self):
        today = dt.date(2027, 3, 3)
        self.assertEqual(report.period("week", today), (dt.date(2027, 2, 22), dt.date(2027, 2, 28)))
        self.assertEqual(report.period("month", today), (dt.date(2027, 2, 1), dt.date(2027, 2, 28)))
        self.assertEqual(report.period("custom", today, "2027-03-09", "2027-03-01"), (dt.date(2027, 3, 1), today))
        self.assertEqual(report.before(dt.date(2027, 2, 1), dt.date(2027, 2, 28)), (dt.date(2027, 1, 1), dt.date(2027, 1, 31)))
        self.assertEqual(report.before(dt.date(2027, 2, 2), dt.date(2027, 2, 3)), (dt.date(2027, 1, 31), dt.date(2027, 2, 1)))
        for a, b in (("x", "2027-01-01"), ("2025-01-01", "2027-01-01"), ("2027-04-01", "2027-04-02")):
            with self.assertRaises(ValueError):
                report.period("custom", today, a, b)

    async def test_comparison_and_words(self):
        for i in range(1, 5):
            self.fill(DAY - dt.timedelta(days=i), 20 if i < 3 else 10)
        d = self.build(DAY - dt.timedelta(days=2), DAY - dt.timedelta(days=1), waiting=1, name="Example Ltd")
        self.assertEqual((d["sum"]["attacks"], d["before"]["attacks"], d["sum"]["bots"], d["sum"]["requests"]), (42, 22, 10, 2000))
        page = report.document(d)
        for part in ("42 attack requests were blocked", "91% more", "Example Ltd", "Attack attempt", "shop was the main target", "1 finding waits"):
            self.assertIn(part, page)
        self.assertIsNone(re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", page))   # no addresses
        self.assertNotIn("<script", page)
        self.assertIsNone(re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", report.mail_html(d)))
        older = self.build(DAY - dt.timedelta(days=4), DAY - dt.timedelta(days=1))
        self.assertIsNone(older["before"])                                           # no records: no comparison
        self.assertIn("No comparison", report.document(older))
        self.assertIn("no records", report.document(self.build(DAY - dt.timedelta(days=20), DAY - dt.timedelta(days=19))))

    async def test_figures_outlive_the_requests(self):
        path = self.dir / report.FILE_NAME
        self.fill(DAY - dt.timedelta(days=3), 30)
        self.assertEqual(report.keep_days(self.store.db, path, DAY), 29)
        self.assertEqual(report.keep_days(self.store.db, path, DAY), 0)
        self.assertNotIn("203.0.113", path.read_text())
        self.store.db.execute("DELETE FROM refused_daily")
        self.store.db.commit()
        later = DAY + dt.timedelta(days=100)
        report.keep_days(self.store.db, path, later)
        day = DAY - dt.timedelta(days=3)
        self.assertEqual(self.build(day, day, today=later)["sum"]["attacks"], 31)
        report.keep_days(self.store.db, path, DAY + dt.timedelta(days=report.KEEP + 5))
        self.assertNotIn(day.isoformat(), report.load_days(path))

    async def test_a_long_period_in_weeks(self):
        path = self.dir / report.FILE_NAME
        self.fill(DAY - dt.timedelta(days=1), 9)
        one = report.day_record(self.store.db, DAY - dt.timedelta(days=1))
        path.write_text(json.dumps({(DAY - dt.timedelta(days=i)).isoformat(): one for i in range(1, 300)}))
        t0 = time.time()
        page = report.document(self.build(DAY - dt.timedelta(days=200), DAY - dt.timedelta(days=1)))
        self.assertIn("per week", page)
        self.assertLess(time.time() - t0, 3)


class Pages(Console):
    async def test_report(self):
        page = await (await self.get("/report?range=30d")).text()
        self.assertIn('class="rp"', page)
        self.assertIn("aria-current=page>Last 30 days", page)
        self.assertIn("Enter two dates", await (await self.get("/report?range=custom&from=x&to=%3Cb%3E")).text())
        r = await self.get("/report/download?range=yesterday")
        self.assertRegex(r.headers["Content-Disposition"], r'^attachment; filename="agentmirage-[\d_-]+\.html"$')
        r = await self.get("/report/print?range=yesterday")
        self.assertNotIn("Content-Disposition", r.headers)
        self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
        self.assertEqual((await self.get("/report/x")).status, 404)

    async def test_channel_from_the_page(self):
        token = await self.token()
        data = MultiDict([("do", "channel_save"), ("token", token), ("back", "/notifications?new=slack"), ("id", ""), ("kind", "slack"), ("name", "<b>ops</b>"),
                          ("url", "https://hooks.slack.com/services/T/B/verysecret"), ("event", "attack"), ("gap", "60"), ("scope", "serious"), ("ips", "hide")])
        r = await self.post(data)
        self.assertTrue(r.headers["Location"].startswith("/notifications?msg="))
        folder = Path(self.db).parent
        self.assertEqual(os.stat(folder / alerts.FILE_NAME).st_mode & 0o777, 0o600)
        cid = alerts.load(folder / alerts.FILE_NAME)["channels"][-1]["id"]
        for path in ("/notifications", f"/notifications?edit={cid}", "/settings"):
            page = await (await self.get(path)).text()
            self.assertNotIn("verysecret", page)
            self.assertNotIn("<b>ops</b>", page)
        self.assertNotIn("verysecret", self.settings.read_text())
        with mock.patch.object(alerts, "deliver", return_value=(False, "HTTP 404")) as deliver:
            r = await self.post({"do": "channel_test", "token": token, "back": "/notifications", "id": cid})
            self.assertIn("!<b>ops</b>: not sent (HTTP 404)", unquote_plus(r.headers["Location"]))
            deliver.assert_called_once()
            r = await self.post({"do": "report_now", "token": token, "back": "/notifications"})
            self.assertIn("No channel gets the report", unquote_plus(r.headers["Location"]))
        self.assertIn("not delivered", await (await self.get("/notifications")).text())
        await self.post({"do": "mail_server", "token": token, "back": "/notifications", "host": "smtp.example.com", "port": "587", "security": "starttls",
                         "sender": "am@example.com", "user": "u", "password": "hunter2"})
        await self.post({"do": "report_plan", "token": token, "back": "/notifications", "every": "weekly", "name": "Example Ltd"})
        page = await (await self.get("/notifications?new=email")).text()
        self.assertNotIn("hunter2", page)
        self.assertIn("Example Ltd", await (await self.get("/report")).text())
        for kind in alerts.KINDS:
            self.assertEqual((await self.get(f"/notifications?new={kind}")).status, 200)


del Console, Base

if __name__ == "__main__":
    unittest.main()
