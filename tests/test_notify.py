import datetime as dt
import json
import logging
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agentmirage import i18n, notify, proxy
from agentmirage.console import TRT
from agentmirage.store import Store, connect, day_stats
from tests.test_console import Console
from tests.test_proxy import BROWSER, ProxyTests

DAY = dt.date(2026, 12, 20)


def at(day, hour, minute=0):
    return dt.datetime(day.year, day.month, day.day, hour, minute, tzinfo=TRT).timestamp()


class Messages(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = str(self.dir / "am.sqlite3")
        self.store = Store(self.db)
        self.addCleanup(self.store.close)
        self.addCleanup(i18n.set_lang, None)
        i18n.set_lang("tr")
        self.sent, self.ok = [], True

    async def sender(self, text):
        self.sent.append(text)
        return self.ok

    def event(self, ip, ts, category, country="NL", status=403, scored=("probe.x",), level="block", fw=()):
        self.store.db.execute(
            "INSERT INTO events (ts, site, ip, method, path, status, ua, country, hits, scored, points, level, category, frameworks) "
            "VALUES (?, 'cat', ?, 'GET', '/', ?, 'x', ?, '[]', ?, 100, ?, ?, ?)",
            (int(ts), ip, status, country, json.dumps(list(scored)), level, category, json.dumps(list(fw))))
        self.store.db.commit()

    def game(self, ip, started, seconds, moves, score, ua="curl/8", test=0, gid=None):
        self.store.game_save({"id": gid or f"{ip}-{started}", "site": "cat", "ip": ip, "started": started,
                              "last": started + seconds, "moves": moves, "score": score, "status": "over", "board": "." * 64,
                              "crate": None, "pace": 3.0, "sent": 1, "test": test, "log": "[]", "ua": ua, "family": "curl", "country": "NL"})

    def fill(self):
        k = DAY.isoformat()
        self.store.add_refused({(k, "cat", "203.0.113.1"): [40, "ai_framework", "NL"], (k, "cat", "203.0.113.2"): [7, "scanner", "DE"],
                                (k, "cat", "198.51.100.1"): [100, "bot", "US"], ("2026-12-19", "cat", "203.0.113.9"): [20, "scanner", "DE"]})
        self.store.add_refused({(k, "cat", "203.0.113.1"): [3, "ai_framework", None]})
        self.event("203.0.113.1", at(DAY, 10), "ai_framework", fw=["artex"])
        self.event("203.0.113.3", at(DAY, 23, 59), "scanner")            # only in events: a day from before the counter
        self.event("203.0.113.4", at(DAY, 12), "scanner", status=200, level="suspect")
        self.event("203.0.113.5", at(DAY, 24 - 24) - 1, "scanner")       # a second before midnight: the day before

    async def test_day_statistics(self):
        self.fill()
        s = day_stats(self.store.db, DAY)
        self.assertEqual((s["attacks"], s["attack_ips"], s["bots"], s["bot_ips"], s["passed"]), (51, 3, 100, 1, 1))
        self.assertEqual(s["categories"][0], ("ai_framework", 43, 1))
        self.assertEqual(s["top"][0]["ip"], "203.0.113.1")
        text = notify.daily_text(self.store.db, DAY, "block")
        for part in ("20.12.2026", "Engellenen saldırı: 51 istek, 3 IP (önceki gün 21, +%143)", "Engellenen bot: 100 istek",
                     "Hollanda", "artex: 1 IP", "Şüpheli ama engellenmeyen: 1 IP"):
            self.assertIn(part, text)
        self.assertNotIn("Oyun tuzağı", text)

    async def test_quiet_day_is_short(self):
        text = notify.daily_text(self.store.db, DAY, "block")
        self.assertIn("Engellenen saldırı: 0 istek", text)
        self.assertLess(len(text.splitlines()), 6)

    async def test_daily_goes_out_once_at_nine(self):
        self.fill()
        nxt = DAY + dt.timedelta(days=1)
        await notify.tick(self.db, "block", at(nxt, 8, 59), self.sender)
        self.assertEqual(self.sent, [])
        self.ok = False
        await notify.tick(self.db, "block", at(nxt, 9), self.sender)
        await notify.tick(self.db, "block", at(nxt, 9, 1), self.sender)       # waits before trying again
        self.assertEqual(len(self.sent), 1)
        self.ok = True
        await notify.tick(self.db, "block", at(nxt, 9, 11), self.sender)
        await notify.tick(self.db, "block", at(nxt, 9, 12), self.sender)
        await notify.tick(self.db, "block", at(nxt, 20), self.sender)
        self.assertEqual(len(self.sent), 2)
        await notify.tick(self.db, "block", at(nxt + dt.timedelta(days=1), 9), self.sender)
        self.assertEqual(len(self.sent), 3)

    async def test_one_message_per_player_and_a_daily_cap(self):
        now = at(DAY, 3)                                                       # before nine: no daily message
        self.game("203.0.113.1", now - 100, 60, 8, 900, ua="evil http://x.example/ @someone\nline")
        self.game("203.0.113.2", now - 100, 60, 3, 100)                         # too few moves
        self.game("10.8.0.2", now - 100, 60, 50, 9000, test=1)                  # the owner trying it
        self.game("203.0.113.3", now - 9000, 60, 50, 9000)                      # long gone
        with mock.patch.dict("os.environ", {"AIDOME_CONSOLE_URL": "http://192.0.2.10:8140"}):
            await notify.tick(self.db, "block", now, self.sender)
            await notify.tick(self.db, "block", now + 60, self.sender)
        self.assertEqual(len(self.sent), 1)
        self.assertIn("203.0.113.1 (NL) → cat", self.sent[0])
        self.assertIn("http://192.0.2.10:8140/game", self.sent[0])
        self.assertNotIn("http://x", self.sent[0])
        self.assertNotIn("@someone", self.sent[0])
        for i in range(10, 20):
            self.game(f"203.0.113.{i}", now, 60, 9, 900)
        await notify.tick(self.db, "block", now + 120, self.sender)
        self.assertEqual(len(self.sent), notify.PLAYER_MAX)
        text = notify.daily_text(self.store.db, DAY, "block")
        self.assertIn("13 ajan, 13 oyun", text)                                 # all of them in the daily message
        self.assertIn("harcanan süre: 13 dk 0 sn", text)

    async def test_the_token_is_not_logged(self):
        with mock.patch.dict("os.environ", {"TELEGRAM_BOT_TOKEN": "123:SECRET", "TELEGRAM_CHAT_ID": "1"}), \
                mock.patch.object(notify.ClientSession, "post", side_effect=OSError("https://api.telegram.org/bot123:SECRET")), \
                self.assertLogs("agentmirage.notify", logging.WARNING) as logs:
            self.assertFalse(await notify.send("x"))
        self.assertNotIn("SECRET", "".join(logs.output))


class Counter(ProxyTests):
    mode = "block"

    async def test_every_refusal_is_counted(self):
        for _ in range(4):
            await self.req("/", ua="HexStrike-HTTP-Framework/1.0", headers={"CF-IPCountry": "NL"})
        await self.req("/", ua=BROWSER, ip="203.0.113.99")
        self.app[proxy.SENSOR].flush_refused()
        db = connect(self.db, readonly=True)
        rows = [tuple(r) for r in db.execute("SELECT site, ip, category, country, n FROM refused_daily")]
        self.assertEqual(rows, [("blog", "203.0.113.7", "ai_framework", "NL", 4)])
        self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)   # the events table alone misses three
        db.close()


class OnThePage(Console):
    async def test_telegram_channel(self):
        with mock.patch.dict("os.environ", {"TELEGRAM_BOT_TOKEN": "", "TELEGRAM_CHAT_ID": ""}):
            page = await (await self.get("/notifications")).text()
            self.assertIn("not set up", page)
            self.assertNotIn('value="channel_test"', page)
        with mock.patch.dict("os.environ", {"TELEGRAM_BOT_TOKEN": "1:x", "TELEGRAM_CHAT_ID": "1"}), \
                mock.patch.object(notify, "send", mock.AsyncMock(return_value=True)) as send:
            r = await self.post({"token": await self.token(), "back": "/notifications", "do": "channel_test", "id": "telegram"})
            self.assertIn("test+message+sent", r.headers["Location"])
            send.assert_awaited_once()
            self.assertIn("working", await (await self.get("/notifications")).text())
            self.assertEqual((await self.post({"token": "x", "do": "channel_test", "id": "telegram"})).status, 403)
            send.assert_awaited_once()


del Console, ProxyTests

if __name__ == "__main__":
    unittest.main()
