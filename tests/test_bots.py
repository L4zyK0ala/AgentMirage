import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from agentmirage import bots
from agentmirage.catalog import CatalogError
from agentmirage.store import connect

POLICY = bots.Policy.load()
GPTBOT = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.4; +https://openai.com/gptbot)"
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
YANDEX = "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)"
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def range_file(*nets: str) -> bytes:
    return json.dumps({"prefixes": [{"ipv6Prefix" if ":" in n else "ipv4Prefix": n} for n in nets]}).encode()


class Classify(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / bots.FILE_NAME
        self.path.write_text(json.dumps({
            "ranges": {"google": ["66.249.64.0/19", "2001:4860:4801::/48"], "openai": ["74.7.243.0/24"]},
            "rdns": {"5.255.253.1": {"crawler": "yandex", "until": 4e9},
                     "5.255.253.2": {"crawler": "yandex", "until": 1}}}))   # expired
        self.verified = bots.Verified(self.path, check_every=0)

    def tearDown(self):
        self.tmp.cleanup()

    def kind(self, ua, ip="203.0.113.9"):
        return bots.classify(ua, ip, POLICY, self.verified)

    def test_crawlers_count_only_from_their_own_addresses(self):
        self.assertEqual(self.kind(GOOGLEBOT, "66.249.66.1"), ("crawler", "google"))
        self.assertEqual(self.kind(GOOGLEBOT, "2001:4860:4801:10::1"), ("crawler", "google"))
        self.assertEqual(self.kind(GPTBOT, "74.7.243.196"), ("ai", "GPTBot"))
        self.assertEqual(self.kind(YANDEX, "5.255.253.1"), ("crawler", "yandex"))
        self.assertEqual(self.kind(YANDEX, "5.255.253.2"), ("bot", "yandex"))
        self.assertEqual(self.kind(GOOGLEBOT, "74.7.243.196"), ("bot", "google"))   # someone else's range
        self.assertEqual(self.kind(GOOGLEBOT), ("bot", "google"))

    def test_declared_previews_and_browsers(self):
        for ua in ("curl/8.18.0", "python-requests/2.32.5", "Go-http-client/2.0", "", "  ",
                   "Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)", "Mozilla/5.0 (compatible; GoHarvest/1.0)",
                   "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", "Scrapy/2.13",
                   "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/142.0"):
            self.assertEqual(self.kind(ua), ("bot", None), ua)
        self.assertEqual(self.kind("Mozilla/5.0 (compatible; ClaudeBot/1.0)"), ("ai-claimed", "ClaudeBot"))   # no list yet
        self.assertEqual(self.kind(GPTBOT), ("bot", "GPTBot"))                                                # not on the list
        for ua in ("TelegramBot (like TwitterBot)", "WhatsApp/2.23.20.0", "facebookexternalhit/1.1",
                   "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)", "Slackbot-LinkExpanding 1.0"):
            self.assertEqual(self.kind(ua), ("preview", None), ua)
        for ua in (CHROME, "Mozilla/5.0 (Linux; Android 10; CUBOT X30) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36",
                   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Mobile/15E148 Safari/604.1"):
            self.assertEqual(self.kind(ua), (None, None), ua)

    def test_file_changes_are_picked_up_and_a_broken_file_keeps_the_last_list(self):
        self.assertEqual(self.kind(GPTBOT, "74.7.243.196")[0], "ai")
        self.path.write_text(json.dumps({"ranges": {}}))
        import os
        os.utime(self.path, (1, 1))
        self.assertEqual(self.kind(GPTBOT, "74.7.243.196")[0], "ai-claimed")
        self.path.write_text("{broken")
        os.utime(self.path, (2, 2))
        self.assertEqual(self.kind(GPTBOT, "74.7.243.196")[0], "ai-claimed")   # still the last good list
        self.assertFalse(bots.Verified(None).ok("google", "66.249.66.1"))

    def test_policy_regexes_follow_the_catalog_subset(self):
        bad = Path(self.tmp.name) / "bad.yaml"
        bad.write_text('previews: "a"\ndeclared: "(?<=x)bot"\n')
        with self.assertRaises(CatalogError):
            bots.Policy.load(bad)


class Refresh(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / bots.FILE_NAME
        self.db = str(Path(self.tmp.name) / "am.sqlite3")
        connect(self.db).close()

    def tearDown(self):
        self.tmp.cleanup()

    def event(self, ip, ua, hits, ts=None):
        ts = time.time() - 60 if ts is None else ts
        db = sqlite3.connect(self.db)
        db.execute("INSERT INTO events (ts, ip, ua, hits, scored, points, level, frameworks) VALUES (?, ?, ?, ?, '[]', 0, 'none', '[]')",
                   (ts, ip, ua, json.dumps(hits)))
        db.commit()
        db.close()

    def test_ranges_are_fetched_daily_and_kept_when_a_fetch_fails(self):
        calls = []

        def fetch(url):
            calls.append(url)
            if "openai" in url:
                return range_file("74.7.243.0/24")
            return range_file("66.249.64.0/19", "2001:4860:4801::/48") if "google" in url else range_file("1.2.3.0/24")
        data = bots.refresh(self.path, POLICY, now=1000, fetch=fetch)
        self.assertEqual(data["ranges"]["GPTBot"], ["74.7.243.0/24"])
        self.assertIn("2001:4860:4801::/48", data["ranges"]["google"])
        n = len(calls)
        bots.refresh(self.path, POLICY, now=2000, fetch=fetch)
        self.assertEqual(len(calls), n)   # not due yet

        def down(url):
            raise OSError("no route")
        data = bots.refresh(self.path, POLICY, now=1000 + bots.RANGES_EVERY + 1, fetch=down)
        self.assertEqual(data["ranges"]["GPTBot"], ["74.7.243.0/24"])   # kept
        self.assertEqual(json.loads(self.path.read_text())["ranges"]["GPTBot"], ["74.7.243.0/24"])

    def test_reverse_dns_confirms_only_names_in_the_crawlers_domains(self):
        self.event("5.255.253.1", YANDEX, [bots.RULE_ID])
        self.event("198.51.100.7", YANDEX, [bots.RULE_ID])                 # copies the UA
        self.event("198.51.100.8", "curl/8", [bots.RULE_ID])               # not a crawler claim
        self.event("198.51.100.9", YANDEX, ["probe.admin_panels"])          # not a bot hit
        names = {"5.255.253.1": "5-255-253-1.spider.yandex.com", "198.51.100.7": "evil-yandex.com.example.net"}
        asked = []

        def rdns(ip):
            asked.append(ip)
            return names.get(ip)
        no_fetch = lambda url: range_file()   # noqa: E731
        now = time.time()
        data = bots.refresh(self.path, POLICY, self.db, now=now, fetch=no_fetch, rdns=rdns)
        self.assertEqual(set(data["rdns"]), {"5.255.253.1"})
        self.assertEqual(set(data["rdns_failed"]), {"198.51.100.7"})
        self.assertEqual(sorted(asked), ["198.51.100.7", "5.255.253.1"])
        bots.refresh(self.path, POLICY, self.db, now=now + 600, fetch=no_fetch, rdns=rdns)
        self.assertEqual(len(asked), 2)   # neither is asked again: confirmed, or failed within a day
        v = bots.Verified(self.path, check_every=0)
        self.assertEqual(bots.classify(YANDEX, "5.255.253.1", POLICY, v), ("crawler", "yandex"))


if __name__ == "__main__":
    unittest.main()


class RangeFiles(unittest.TestCase):
    def test_json_and_plain_text(self):
        self.assertEqual(bots.prefixes(range_file("66.249.64.0/19", "2001:4860:4801::/48")),
                         ["66.249.64.0/19", "2001:4860:4801::/48"])
        text = b"\xef\xbb\xbf3.12.251.153\n# comment\n\n2a01:4f8:c0c:83fa::1\nnot-an-ip\n5.161.0.0/16\n"
        self.assertEqual(bots.prefixes(text), ["3.12.251.153/32", "2a01:4f8:c0c:83fa::1/128", "5.161.0.0/16"])

    def test_uptime_monitor_from_its_own_address(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / bots.FILE_NAME
        path.write_text(json.dumps({"ranges": {"uptimerobot": ["5.161.61.238/32"]}}))
        v = bots.Verified(path, check_every=0)
        ua = "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)"
        self.assertEqual(bots.classify(ua, "5.161.61.238", POLICY, v), ("crawler", "uptimerobot"))
        self.assertEqual(bots.classify(ua, "203.0.113.9", POLICY, v), ("bot", "uptimerobot"))
