import json
import tempfile
import unittest
from pathlib import Path

from agentmirage import feeds, settings
from agentmirage.feeds import marker, ua_in_patch

SIGS = [
    {"id": "hexstrike.http_ua", "field": "user_agent", "op": "contains", "value": "HexStrike-HTTP-Framework/", "ci": True},
    {"id": "hexstrike.fork_ua", "field": "user_agent", "op": "regex", "value": r"\bHexStrike/\d", "ci": True},
]

CSV = b"""match,value,type,confidence,framework,actor,source,review_by
*zorbatron-recon/1.0*,zorbatron-recon/1.0,user_agent,high,zorbatron,x,Lab A,
*cyber*,cyber,user_agent,high,cyber-harness,x,Lab B,
*HexStrike-HTTP-Framework/1.0*,HexStrike-HTTP-Framework/1.0,user_agent,high,hexstrike,x,Lab C,
*quietbot-scan/2*,quietbot-scan/2,user_agent,low,quiet,x,Lab D,
*Claude-User (claude-code/2.1.98)*,Claude-User (claude-code/2.1.98),user_agent,medium,cairn,x,Lab E,
*Mozilla/5.0 (compatible; Zorbatron-Deep/1.0)*,Mozilla/5.0 (compatible; Zorbatron-Deep/1.0),user_agent,medium,zorbatron,x,Lab A,
*Mozilla/5.0 ARTeX*,Mozilla/5.0 ARTeX,user_agent,high,artex,x,Lab F,
"""
PATCH = """@@ -1,3 +1,5 @@
 import requests
-HEADERS = {"User-Agent": "Old-Thing/1"}
+HEADERS = {"User-Agent": f"Grimlock-Agent/{VERSION} (authorized)"}
+req.Header.Set("User-Agent", "grimlock-probe/0.2")
+print("not a header")
"""


class Markers(unittest.TestCase):
    def test_name_and_version_becomes_name_slash(self):
        self.assertEqual(marker("zorbatron-recon/1.0", SIGS), ("zorbatron-recon/", ""))

    def test_generic_values_are_filtered_with_a_reason(self):
        for raw, why in (("cyber", "no distinctive word"), ("pi/0.73.0", "no distinctive word"),
                         ("0/1.0", "only browser"), ("python-requests/2.32.3", "only browser"),
                         ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                          "Chrome/124.0 Safari/537.36", "only browser"),
                         ("HexStrike-HTTP-Framework/1.0 (x)", "already covered by hexstrike.http_ua"),
                         ("Mozilla/5.0 HexStrike/7.0", "already covered by hexstrike.fork_ua"),
                         ("Claude-User (claude-code/2.1.98; +https://support.anthropic.com/)", "legitimate assistant"),
                         ("codex_cli_rs/0.0.0 (Unknown 0; unknown) unknown", "legitimate assistant")):
            value, reason = marker(raw, SIGS)
            self.assertIsNone(value, raw)
            self.assertIn(why, reason, raw)

    def test_assistant_names_match_whole_words_only(self):
        self.assertEqual(marker("PentestCopilot/1.0", SIGS)[0], "PentestCopilot/")
        self.assertIsNone(marker("Mozilla/5.0 (compatible; Copilot/1.0)", SIGS)[0])

    def test_a_short_word_in_a_browser_string_keeps_the_whole_string(self):
        self.assertEqual(marker("Mozilla/5.0 ARTeX", SIGS)[0], "Mozilla/5.0 ARTeX")

    def test_templates_are_cut(self):
        self.assertEqual(marker("Grimlock-Agent/{VERSION} (authorized)", SIGS)[0], "Grimlock-Agent/")

    def test_user_agents_are_read_from_added_lines_only(self):
        self.assertEqual([ua for _, ua in ua_in_patch(PATCH)],
                         ["Grimlock-Agent/{VERSION} (authorized)", "grimlock-probe/0.2"])


class Run(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / feeds.FILE_NAME
        self.heads = {"acme/grimlock": "a" * 40}
        self.calls = []
        self.cfg = {"ua_lists": [{"name": "td", "url": "https://example.test/ua.csv", "format": "aad_csv",
                                  "home": "https://example.test/"}],
                    "repos": [{"repo": "acme/grimlock", "framework": "grimlock"}],
                    "discover": {"min_stars": 300, "per_run": 1, "queries": ["ai pentest"]}}

    def tearDown(self):
        self.tmp.cleanup()

    def fetch(self, url):
        self.calls.append(url)
        if url.endswith("ua.csv"):
            return CSV
        if "/commits?" in url:
            return json.dumps([{"sha": self.heads["acme/grimlock"]}]).encode()
        if "/compare/" in url:
            return json.dumps({"files": [{"filename": "agent/http.py", "patch": PATCH},
                                         {"filename": "README.md", "patch": '+User-Agent: "readme-only/1"'}]}).encode()
        if "/search/repositories" in url:
            return json.dumps({"items": [{"full_name": "acme/grimlock", "stargazers_count": 900},
                                         {"full_name": "new/redbot", "stargazers_count": 500, "description": "d"},
                                         {"full_name": "new/other", "stargazers_count": 400}]}).encode()
        raise OSError("unexpected " + url)

    def run_once(self, now):
        return feeds.run(self.path, SIGS, cfg=self.cfg, fetch=self.fetch, now=now)

    def by_value(self, data):
        return {p["value"]: p for p in data["proposals"]}

    def test_first_run_proposes_filters_and_baselines(self):
        data = self.run_once(1000)
        p = self.by_value(data)
        self.assertEqual(p["zorbatron-recon/"]["status"], "pending")
        self.assertEqual(p["zorbatron-recon/"]["source"], "td (Lab A)")
        self.assertEqual(p["Mozilla/5.0 (compatible; Zorbatron-Deep/1.0)"]["status"], "pending")
        self.assertEqual(p["cyber"]["status"], "filtered")
        self.assertEqual(p["quietbot-scan/"]["status"], "filtered")          # the source says low confidence
        self.assertEqual(p["Claude-User (claude-code/2.1.98)"]["status"], "filtered")
        self.assertEqual(data["repos"]["acme/grimlock"]["sha"], "a" * 40)    # baseline only, no compare
        self.assertFalse(any("/compare/" in u for u in self.calls))
        self.assertEqual([c["repo"] for c in data["candidates"]], ["new/redbot"])   # watched one skipped, per_run 1
        self.assertEqual(data["errors"], [])
        self.assertTrue(feeds.digest_line(self.path))

    def test_new_commits_are_read_and_nothing_is_proposed_twice(self):
        self.run_once(1000)
        self.heads["acme/grimlock"] = "b" * 40
        data = self.run_once(2000)
        p = self.by_value(data)
        self.assertEqual(p["Grimlock-Agent/"]["status"], "pending")
        self.assertEqual(p["Grimlock-Agent/"]["framework"], "grimlock")
        self.assertIn("/commit/" + "b" * 40, p["Grimlock-Agent/"]["url"])
        self.assertIn("grimlock-probe/", p)
        self.assertNotIn("readme-only/", p)                                  # only code files are read
        self.assertEqual(len(data["proposals"]), len({x["id"] for x in data["proposals"]}))
        self.assertEqual(data["last_new"], 2)

    def test_a_failing_source_is_reported_and_the_rest_still_run(self):
        self.cfg["ua_lists"][0]["url"] = "https://example.test/missing"
        data = self.run_once(1000)
        self.assertTrue(data["errors"][0].startswith("td: OSError"))
        self.assertIn("acme/grimlock", data["repos"])

    def test_approve_reject_remove_and_watch(self):
        self.run_once(1000)
        st = settings.Settings()
        pid = self.by_value(feeds.load(self.path))["zorbatron-recon/"]["id"]
        feeds.decide(self.path, st, "feed_approve", {"id": pid, "value": "100"}, "10.65.75.2", now=1100)
        self.assertEqual(settings.valid_signatures(st.signatures)[0]["value"], "zorbatron-recon/")
        self.assertEqual(st.history[0]["action"], "feed_approve")
        with self.assertRaises(ValueError):
            feeds.decide(self.path, st, "feed_approve", {"id": pid, "value": "100"}, "x")   # not pending any more
        with self.assertRaises(ValueError):
            feeds.decide(self.path, st, "feed_approve", {"id": "feed.x.00000000", "value": "100"}, "x")
        other = self.by_value(feeds.load(self.path))["Mozilla/5.0 (compatible; Zorbatron-Deep/1.0)"]["id"]
        with self.assertRaises(ValueError):
            feeds.decide(self.path, st, "feed_approve", {"id": other, "value": "99"}, "x")   # unknown score
        feeds.decide(self.path, st, "feed_reject", {"id": other}, "x")
        feeds.decide(self.path, st, "feed_remove", {"id": pid}, "x")
        self.assertEqual(st.signatures, [])
        feeds.decide(self.path, st, "feed_watch", {"id": "new/redbot"}, "x")
        self.assertEqual(feeds.load(self.path)["watched"], [{"repo": "new/redbot", "framework": "redbot"}])
        # a later run proposes neither the rejected value again nor the decided candidate
        data = self.run_once(5000)
        self.assertEqual(self.by_value(data)["Mozilla/5.0 (compatible; Zorbatron-Deep/1.0)"]["status"], "rejected")
        self.assertIn("new/redbot", data["repos"])

    def test_approving_a_short_marker_sets_aside_the_longer_ones_it_covers(self):
        self.cfg["ua_lists"][0]["format"] = "lines"

        def fetch(url):
            if url.endswith("ua.csv"):
                return b"kraken-scan/1\nkraken-scan/1 (deep mode; +https://x)\n# comment\n"
            return self.fetch(url)
        feeds.run(self.path, SIGS, cfg=self.cfg, fetch=fetch, now=1)
        st = settings.Settings()
        p = self.by_value(feeds.load(self.path))
        msg = feeds.decide(self.path, st, "feed_approve", {"id": p["kraken-scan/"]["id"], "value": "60"}, "x")
        self.assertIn("1", msg)
        after = self.by_value(feeds.load(self.path))
        self.assertEqual(after["kraken-scan/1 (deep mode; +https://x)"]["status"], "filtered")
        self.assertEqual(len(st.signatures), 1)

    def test_bulk_approve_takes_high_confidence_only(self):
        self.run_once(1000)
        st = settings.Settings()
        feeds.decide(self.path, st, "feed_approve_high", {}, "x")
        values = {s["value"] for s in st.signatures}
        self.assertIn("zorbatron-recon/", values)
        self.assertIn("Mozilla/5.0 ARTeX", values)
        self.assertNotIn("Mozilla/5.0 (compatible; Zorbatron-Deep/1.0)", values)     # medium: one by one
        self.assertTrue(all(s["score"] == 100 for s in st.signatures))


class Validation(unittest.TestCase):
    def test_only_safe_user_agent_markers_survive(self):
        ok = {"id": "feed.ab.0123abcd", "framework": "ab", "field": "user_agent", "op": "contains",
              "value": "abcdef/", "score": 60}
        bad = [{**ok, "op": "regex"}, {**ok, "field": "path"}, {**ok, "value": "ab"}, {**ok, "score": 1000},
               {**ok, "id": "hexstrike.http_ua"}, {**ok, "value": "x\u0000yyyy"}, {**ok, "framework": "A B"}, "junk"]
        self.assertEqual(len(settings.valid_signatures([ok, *bad])), 1)
        self.assertEqual(settings.valid_signatures("nope"), [])


if __name__ == "__main__":
    unittest.main()
