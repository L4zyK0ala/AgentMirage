import html
import json
import os
import re
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

from aiohttp.test_utils import AioHTTPTestCase

from agentmirage import admin, settings, store
from agentmirage.store import connect

HOST = "192.0.2.10:8140"


class Console(AioHTTPTestCase):
    async def get_application(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.db = str(d / "am.sqlite3")
        db = connect(self.db)
        now = int(time.time())
        db.execute("INSERT INTO events (ts, site, ip, method, path, status, ua, country, hits, scored, points, level, "
                   "category, frameworks) VALUES (?, 'cat', '198.51.100.7', 'GET', ?, 404, '<b>ua</b>', 'TR', "
                   "'[\"probe.admin_panels\"]', '[\"probe.admin_panels\"]', 10, 'none', 'scanner', '[]')",
                   (now - 60, "/<script>alert(1)</script>"))
        db.execute("INSERT INTO clients (ip, first_seen, last_seen, sites, points, max_level, category, frameworks, "
                   "last_ua, country) VALUES ('198.51.100.7', ?, ?, 'cat', 70, 'suspect', 'scanner', '[]', 'curl/8', 'TR')",
                   (now - 60, now - 60))
        db.commit()
        db.close()
        self.settings = d / settings.FILE_NAME
        cfg = d / "am.yaml"
        cfg.write_text(textwrap.dedent("""\
            mode: observe
            allow_ips: [10.8.0.0/24]
            sites:
              cat: {hosts: [cat.test], upstream: "http://127.0.0.1:1", bots: block}
              api: {hosts: [api.test], upstream: "http://127.0.0.1:2"}
            """))
        return admin.make_app(self.db, "observe", str(cfg), background=False)

    async def asyncTearDown(self):
        await super().asyncTearDown()
        self.tmp.cleanup()

    async def get(self, path, host=HOST):
        return await self.client.get(path, headers={"Host": host})

    async def token(self):
        page = await (await self.get("/settings")).text()
        return re.search(r'name="token" value="([^"]+)"', page).group(1)

    async def post(self, data, origin=f"http://{HOST}", site="same-origin"):
        headers = {"Host": HOST}
        if origin:
            headers["Origin"] = origin
        if site:
            headers["Sec-Fetch-Site"] = site
        return await self.client.post("/action", data=data, headers=headers, allow_redirects=False)

    def stored(self):
        return json.loads(self.settings.read_text())

    async def test_every_page_renders(self):
        for path in ("/", "/events", "/clients", "/client?ip=198.51.100.7", "/client?ip=203.0.113.1", "/rules",
                     "/bots", "/settings", "/events?rule=probe.admin_panels&country=TR&page=2"):
            r = await self.get(path)
            self.assertEqual(r.status, 200, path)
            self.assertIn("form-action 'self'", r.headers["Content-Security-Policy"])
            # no-referrer makes browsers send "Origin: null" with form POSTs, which the change guard refuses
            self.assertEqual(r.headers["Referrer-Policy"], "same-origin", path)
        r = await self.get("/client?ip=not-an-ip")
        self.assertEqual(r.status, 200)   # redirected to the client list
        self.assertIn("/clients", str(r.url))

    async def test_visitor_values_are_escaped(self):
        page = await (await self.get("/events")).text()
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<b>ua</b>", page)

    async def test_other_host_names_are_refused(self):
        self.assertEqual((await self.get("/", host="evil.example:8140")).status, 421)
        self.assertEqual((await self.get("/", host="localhost:8140")).status, 200)
        self.assertEqual((await self.get("/healthz", host="anything")).status, 200)

    async def test_changes_must_come_from_the_console_page(self):
        token = await self.token()
        data = {"do": "mode", "value": "block", "token": token, "back": "/settings"}
        self.assertEqual((await self.post(data, origin=None)).status, 403)
        self.assertEqual((await self.post(data, origin="http://evil.example")).status, 403)
        self.assertEqual((await self.post(data, site="cross-site")).status, 403)
        self.assertEqual((await self.post({**data, "token": "x"})).status, 403)
        self.assertFalse(self.settings.exists())
        r = await self.post(data)
        self.assertEqual(r.status, 303)
        self.assertEqual(self.stored()["mode"], "block")
        self.assertEqual(self.stored()["history"][0]["action"], "mode")
        self.assertIn("msg=", r.headers["Location"])

    async def test_the_log_says_what_became_of_a_request(self):
        db = connect(self.db)
        for path, status, hits in (("/r1", 403, ["bot.declared"]), ("/p1", 200, ["recon.api_spec"]),
                                   ("/.env", 200, ["probe.secrets_files", "deception.decoy_env"])):
            db.execute("INSERT INTO events (ts, site, ip, method, path, status, ua, country, hits, scored, points, level, "
                       "category, frameworks) VALUES (?, 'cat', '198.51.100.9', 'GET', ?, ?, 'x', 'TR', ?, '[]', 10, 'none', "
                       "'scanner', '[]')", (int(time.time()) - 30, path, status, json.dumps(hits)))
        db.commit()
        db.close()
        page = await (await self.get("/events")).text()
        for path, cls in (("/r1", "refused"), ("/p1", "passed"), ("/.env", "trap"), ("alert(1)", "passed")):
            row = next(r for r in page.split("<tr>") if path in r and "class='res" in r)
            self.assertIn(f"class='res {cls}'", row, path)
        self.assertNotIn("<script>alert(1)", page)
        for result, want in (("refused", {"/r1"}), ("trap", {"/.env"}), ("passed", {"/p1"})):
            page = await (await self.get(f"/events?result={result}")).text()
            self.assertEqual({p for p in ("/r1", "/p1", "/.env") if f"</span> {p}</div>" in page}, want)
        self.assertEqual((await self.get("/events?result=x%27")).status, 200)
        self.assertEqual((await self.get("/client?ip=198.51.100.7")).status, 200)

    async def test_actions(self):
        token = await self.token()

        async def do(**data):
            r = await self.post({"token": token, "back": "/settings", **data})
            self.assertEqual(r.status, 303)
            return parse_qs(urlparse(r.headers["Location"]).query)["msg"][0]

        await do(do="allow_add", value="203.0.113.0/24")
        await do(do="block", value="198.51.100.7", hours="24")
        await do(do="clear", value="198.51.100.7")
        await do(do="site_bots", site="api", value="on")
        await do(do="site_bots", site="cat", value="hostile")
        await do(do="rule", site="cat", rule="probe.admin_panels", value="off")
        await do(do="crawler", name="bing", value="off")
        await do(do="previews", value="off")
        s = self.stored()
        self.assertEqual(s["allow_ips"], ["203.0.113.0/24"])
        self.assertGreater(s["blocks"]["198.51.100.7"], time.time() + 86000)
        self.assertIn("198.51.100.7", s["clears"])
        self.assertEqual((s["sites"]["api"]["bots"], s["sites"]["cat"]["bots"]), ("block", "hostile"))
        self.assertEqual(s["sites"]["cat"]["disable"], ["probe.admin_panels"])
        self.assertEqual((s["crawlers_off"], s["previews"]), (["bing"], False))
        self.assertEqual(len(s["history"]), 8)
        await do(do="pass", value="198.51.100.7")
        await do(do="pass", value="2001:db8:1:2::9")
        await do(do="site_ai", site="cat", purpose="training", value="refuse")
        await do(do="campaign_defence", value="on")
        self.assertTrue((await do(do="site_ai", site="cat", purpose="x", value="refuse")).startswith("!"))
        self.assertTrue((await do(do="pass", value="nope")).startswith("!"))
        s = self.stored()
        self.assertEqual(set(s["passes"]), {"198.51.100.7", "2001:db8:1:2::"})       # an IPv6 visitor changes the rest
        self.assertNotIn("198.51.100.7", s["blocks"])
        self.assertEqual((s["sites"]["cat"]["ai"], s["campaign_defence"]), ({"training": "refuse"}, True))
        await do(do="pass_remove", value="198.51.100.7")
        self.assertEqual(set(self.stored()["passes"]), {"2001:db8:1:2::"})
        one = {"do": "pace", "site": "cat", "endpoint": "/api/offer", "ua": "0123456789ab"}
        for bad in ({"value": "x"}, {"value": "refuse", "ua": "<b>"}, {"value": "refuse", "endpoint": "nope"}, {"value": "refuse", "site": "zzz"}):
            self.assertTrue((await do(**{**one, **bad})).startswith("!"), bad)
        await do(**one, value="refuse")
        self.assertEqual({k: v["says"] for k, v in self.stored()["paces"].items()}, {"cat 0123456789ab /api/offer": "refuse"})
        await do(**one, value="undo")
        self.assertEqual(self.stored()["paces"], {})
        for bad in ({"do": "block", "value": "nope"}, {"do": "allow_add", "value": "10.8.0.0/24"},
                    {"do": "rule", "site": "cat", "rule": "made.up", "value": "off"},
                    {"do": "site_bots", "site": "zzz", "value": "on"}, {"do": "site_bots", "site": "cat", "value": "x"}, {"do": "mode", "value": "panic"},
                    {"do": "unknown"}):
            self.assertTrue((await do(**bad)).startswith("!"), bad)
        self.assertEqual(len(self.stored()["history"]), 15)   # nothing changed

        await do(do="block", value="198.51.100.7", hours="24")
        await do(do="unblock", value="198.51.100.7")
        await do(do="allow_remove", value="203.0.113.0/24")
        s = self.stored()
        self.assertEqual((s["blocks"], s["allow_ips"]), ({}, []))

    async def test_campaign_and_visitor_pages(self):
        w = store.Store(self.db)
        for i in range(25):
            w.db.execute("""INSERT INTO events (ts, site, ip, method, path, status, ua, family, country, hits, scored, points, level,
                              category, frameworks, hfp) VALUES (?, 'cat', ?, 'GET', ?, 403, ?, 'browser', 'US', ?, '[]', 30, 'watch',
                              'fake_browser', '[]', 'fp1')""", (int(time.time()) - i, f"192.0.2.{i}", f"/domain/<b>{i}", "<i>UA", '["client.spoofed_browser"]'))
        w.add_refusals([{"code": "K7QF-2M9D", "site": "cat", "ip": "192.0.2.3", "first": time.time(), "last": time.time(), "n": 2, "reason": "rule",
                         "hits": '["client.spoofed_browser"]', "method": "GET", "path": "/<b>x", "ua": "<i>UA", "country": "US", "hfp": "fp1"}], {"K7QF-2M9D"})
        w.add_pages({("2999-01-01", "cat"): [10, 9, 25, 1]})
        w.add_paces({(store.day_of(time.time()), "cat", f"/api/<b>x{sure}", "0123456789ab"): {
            "ua": "<i>UA", "first": time.time() - 900, "last": time.time(), "ips": 30, "calls": 90, "marked": 50, "refused": 0, "pace": 13, "low": 8,
            "high": 21, "others": 66, "sure": sure} for sure in (0, 1)})
        w.close()
        for path, want in (("/", "/domain/"), ("/campaigns", "/domain/"), ("/campaigns", 'name="value" value="refuse"'), ("/campaigns?site=cat&fp=fp1", "client.spoofed_browser"),
                           ("/visitors", "192.0.2.3"), ("/visitors?code=k7qf%202m9d", "client.spoofed_browser"),
                           ("/visitors?code=%3Cb%3E", "&lt;b&gt;"), ("/visitors?code=0000-0000", "0000-0000"), ("/events?hfp=fp1", "192.0.2.24"),
                           ("/client?ip=192.0.2.3", "192.0.2.3"), ("/bots", "ClaudeBot")):
            for lg in ("en", "tr"):
                with mock.patch("agentmirage.i18n._lang", lg, create=True):
                    r = await self.get(path)
                    page = await r.text()
                    self.assertEqual(r.status, 200, path)
                    self.assertIn(want, page, path)
                    self.assertNotIn("<b>x", page, path)
                    self.assertNotIn("<i>UA", page, path)

    async def test_back_stays_on_this_console(self):
        token = await self.token()
        for back in ("//evil.example/x", "https://evil.example/", "/\\evil.example"):
            r = await self.post({"do": "previews", "value": "on", "token": token, "back": back})
            self.assertTrue(r.headers["Location"].startswith("/?msg="), back)


class Effective(unittest.TestCase):
    def test_settings_win_over_the_config(self):
        config = {"allow_ips": ["10.0.0.0/8"], "sites": {"a": {"hosts": ["a"], "bots": "block", "disable": ["x"]},
                                                         "b": {"hosts": ["b"]}}}
        s = settings.Settings(mode="block", allow_ips=["1.2.3.4"], sites={"b": {"bots": "block", "disable": []}})
        e = settings.effective("observe", config, s)
        self.assertEqual(e["mode"], "block")
        self.assertEqual(e["sites"]["a"], {"hosts": ["a"], "bots": "block", "base_bots": "block", "ai": {}, "disable": ["x"]})
        self.assertEqual(e["sites"]["b"]["bots"], "block")
        self.assertEqual(settings.effective("observe", config, settings.Settings())["mode"], "observe")
        self.assertEqual(settings.network(" 203.0.113.7/32 "), "203.0.113.7")
        with self.assertRaises(ValueError):
            settings.network("x")



class Pieces(unittest.TestCase):
    def test_timeline_labels_a_week_by_day_and_a_day_by_hour(self):
        import re
        from agentmirage import console
        start = 1_766_300_000
        def labels(n, size):
            soc = {"timeline": [{"start": start + i * size, "block": 1} for i in range(n)], "bucket_seconds": size}
            return re.findall(r'text-anchor="middle">([^<]+)</text>', console._timeline(soc))
        week, day = labels(28, 6 * 3600), labels(24, 3600)
        self.assertTrue(all(re.fullmatch(r"\d\d\.\d\d", x) for x in week), week)
        self.assertEqual(len(set(week)), len(week))           # not the same hour every day
        self.assertTrue(all(re.fullmatch(r"\d\d:\d\d", x) for x in day), day)

    def test_small_countries_are_named_and_unknown_codes_shown_once(self):
        from agentmirage import pages
        from agentmirage.i18n import set_lang
        set_lang("en")
        html = pages.country_table([{"country": "SG", "clients": 3, "events": 4, "refused": 2},
                                    {"country": "ZZ", "clients": 1, "events": 1, "refused": 0}])
        self.assertIn("Singapore", html)
        self.assertEqual(html.count(">ZZ<"), 1)

    def test_the_map_shows_one_dot_per_client_by_worst_level(self):
        from agentmirage import pages
        from agentmirage.i18n import set_lang
        set_lang("en")
        row = {"clients": 6, "events": 9, "refused": 1, "block": 3, "suspect": 1, "watch": 0, "none": 2}
        svg = pages.world_map([dict(row, country="US"), dict(row, country="SG"), dict(row, country="??")])
        self.assertIn("United States of America: 6 clients, 9 events (critical 3, high 1, low 2)", svg)
        self.assertIn("Not on the map: ?? (6).", svg)

        def dots(var):
            return sum(p.count("M") for p in re.findall(r'<path class="hit" d="([^"]*)" style="stroke:var\(--sev-' + var, svg))
        self.assertEqual([dots(v) for v in ("critical", "serious", "warning", "low")], [4, 1, 0, 2])    # Singapore has one dot
        self.assertEqual(svg, pages.world_map([dict(row, country="US"), dict(row, country="SG"), dict(row, country="??")]))
        shares = pages.share_out({"block": 1, "suspect": 90, "watch": 0, "none": 909}, 10)
        self.assertEqual(shares["block"], 1)
        self.assertLessEqual(sum(shares.values()), 10)

    def test_only_one_detection_can_be_open(self):
        from agentmirage import pages
        row = {"ts": 0, "ip": "192.0.2.1", "site": "cat", "method": "GET", "path": "/", "scored": "[]", "level": "block", "category": "bot"}
        page = pages.detections(pages.Ctx(path="/", query={}, token="t", mode="block", now=60), [row] * 3)
        self.assertEqual(page.count('<details class="det" name="det"'), 3)     # one name: the browser keeps one open
        self.assertEqual(page.count('name="det" open>'), 1)

    def test_the_overview_shows_a_trapped_request_as_trapped(self):
        import tempfile
        import time
        from agentmirage import pages, store
        from agentmirage.i18n import set_lang
        set_lang("en")
        with tempfile.TemporaryDirectory() as d:
            st = store.Store(os.path.join(d, "a.sqlite3"))
            st.record({"site": "a", "ip": "192.0.2.1", "t": time.time(), "method": "GET", "path": "/", "status": 200,
                       "ua": "x", "family": "other"},
                      {"hits": [store.TRAP_HITS[0]], "scored": [store.TRAP_HITS[0]], "points": 100, "level": "block",
                       "category": "ai_agent", "frameworks": []})
            db = store.connect(os.path.join(d, "a.sqlite3"), readonly=True)
            recent = store.summary(db, 24)["recent"]
            db.close()
            st.close()
        ctx = pages.Ctx(path="/", query={}, token="t", mode="block", now=time.time())
        self.assertIn("<span class='res trap'>Trapped</span>", pages.feed(ctx, recent, brief=True))

    def test_countries_count_each_client_once_at_its_worst_level(self):
        import tempfile
        import time
        from agentmirage import store
        with tempfile.TemporaryDirectory() as d:
            st = store.Store(os.path.join(d, "a.sqlite3"))
            base = {"hits": ["x"], "scored": ["x"], "points": 1, "category": "bot", "frameworks": []}
            for ip, level, status in (("192.0.2.1", "none", 200), ("192.0.2.1", "block", 403), ("192.0.2.2", "watch", 200)):
                st.record({"site": "a", "ip": ip, "t": time.time(), "method": "GET", "path": "/", "status": status,
                           "ua": "x", "family": "other", "country": "DE"}, dict(base, level=level))
            db = store.connect(os.path.join(d, "a.sqlite3"), readonly=True)
            got = store.countries(db, 24)
            db.close()
            st.close()
        self.assertEqual(got, [{"country": "DE", "clients": 2, "events": 3, "refused": 1, "block": 1, "suspect": 0,
                                "watch": 1, "none": 0}])


if __name__ == "__main__":
    unittest.main()


class ProposalsPage(Console):
    async def test_proposals_render_escaped_and_approve_writes_settings(self):
        from agentmirage import feeds
        path = Path(self.db).parent / feeds.FILE_NAME
        feeds.save(path, {**feeds.load(path), "last_run": time.time() - 60, "proposals": [
            {"id": "feed.zorb.0123abcd", "value": "Zorb<script>/", "raw": "Zorb<script>/1", "framework": "zorb",
             "source": "td (Lab <b>)", "url": "javascript:alert(1)", "confidence": "high", "first_seen": 1,
             "status": "pending", "reason": ""},
            {"id": "feed.zorb.11111111", "value": "cyber", "raw": "cyber", "framework": "zorb", "source": "td",
             "url": "https://example.test/", "confidence": "high", "first_seen": 1, "status": "filtered",
             "reason": "no distinctive word"}],
            "candidates": [{"repo": "new/redbot", "stars": 500, "description": "<i>d</i>", "status": "new",
                            "first_seen": 1, "pushed": "2026-12-01"}]})
        page = await (await self.get("/proposals")).text()
        self.assertIn("Zorb&lt;script&gt;/", page)
        self.assertNotIn("<script>", page)
        self.assertNotIn('href="javascript:', page)
        self.assertIn("https://github.com/new/redbot", page)
        self.assertIn("no distinctive word", page)
        r = await self.post({"do": "feed_approve", "id": "feed.zorb.0123abcd", "value": "100", "token": await self.token(),
                             "back": "/proposals"})
        self.assertEqual(r.status, 303)
        sigs = self.stored()["signatures"]
        self.assertEqual([(x["id"], x["score"]) for x in sigs], [("feed.zorb.0123abcd", 100)])
        self.assertEqual(feeds.load(path)["proposals"][0]["status"], "approved")
        r = await self.post({"do": "feed_approve", "id": "feed.zorb.11111111", "value": "100", "token": await self.token(),
                             "back": "/proposals"})
        self.assertIn("msg=!Only", r.headers["Location"])                 # a filtered finding can not be approved
        r = await self.post({"do": "feed_watch", "id": "new/redbot", "token": "wrong", "back": "/proposals"})
        self.assertEqual(r.status, 403)

    async def test_caught_requests_are_shown_and_filterable(self):
        from agentmirage import feeds
        path = Path(self.db).parent / feeds.FILE_NAME
        feeds.save(path, {**feeds.load(path), "proposals": [
            {"id": "feed.zorb.0123abcd", "value": "ZorbScan/", "framework": "zorb", "source": "td",
             "url": "https://example.test/", "confidence": "high", "first_seen": 1, "status": "approved", "score": 100},
            {"id": "feed.zorb.22222222", "value": "zorb-helper", "framework": "zorb", "source": "td",
             "url": "https://example.test/", "confidence": "medium", "first_seen": 1, "status": "pending"}]})
        db = connect(self.db)
        now = int(time.time())
        for i, ip in enumerate(["203.0.113.5", "203.0.113.5", "203.0.113.6"]):
            db.execute("INSERT INTO events (ts, site, ip, method, path, status, ua, country, hits, scored, points, "
                       "level, category, frameworks) VALUES (?, 'cat', ?, 'GET', '/x', 403, 'ZorbScan/2 zorb-helper', "
                       "'NL', '[\"feed.zorb.0123abcd\"]', '[\"feed.zorb.0123abcd\"]', 100, 'block', "
                       "'ai_framework', '[]')", (now - 30 - i, ip))
        db.commit()
        db.close()
        page = await (await self.get("/proposals")).text()
        self.assertIn("203.0.113.6", page)                                  # the caught request itself
        self.assertIn("/events?rule=feed.zorb.0123abcd", page)              # per-marker link
        self.assertIn("class='scroll box'", page)                           # tables scroll inside their panel
        self.assertRegex(page, r'Yakalanan istek</div><div class="v">3<|Caught requests</div><div class="v">3<')
        self.assertRegex(page, r"<td class='num'>2</td><td>")               # seen: 2 clients carry zorb-helper
        ev = await (await self.get("/events?rule=feed.*")).text()
        self.assertEqual(ev.count(">203.0.113.5<"), 2)
        self.assertNotIn("198.51.100.7</a>", ev)                            # the probe event is not a feed hit


class Feed(Console):
    async def get_application(self):
        app = await super().get_application()
        from agentmirage import blocklist
        doc = blocklist.collect([], {"198.51.100.9": time.time() + 3600, "2001:db8::9": time.time() + 3600},
                                ["manual"], time.time(), "block", lambda ip: False)
        blocklist.write(Path(self.db).parent / blocklist.FILE_NAME, doc)
        return app

    async def test_formats(self):
        r = await self.get("/feed/blocked.txt")
        self.assertEqual(r.status, 200)
        self.assertIn("198.51.100.9\n", await r.text())
        etag = r.headers["ETag"]
        r304 = await self.client.get("/feed/blocked.txt", headers={"Host": HOST, "If-None-Match": etag})
        self.assertEqual(r304.status, 304)

        v4 = await (await self.get("/feed/blocked-v4.txt")).text()
        self.assertIn("198.51.100.9\n", v4)
        self.assertNotIn("2001:db8::9", v4)
        v6 = await (await self.get("/feed/blocked-v6.txt")).text()
        self.assertIn("2001:db8::9\n", v6)
        self.assertNotIn("198.51.100.9", v6)
        cat_miss = await (await self.get("/feed/blocked.txt?category=ai_framework")).text()
        self.assertNotIn("198.51.100.9", cat_miss)

        self.assertIn("198.51.100.9 1;", await (await self.get("/feed/blocked.nginx")).text())
        self.assertEqual((await (await self.get("/feed/blocked.json")).json())["blocked"][0]["source"], "console")
        self.assertEqual((await self.get("/feed/blocked.xml")).status, 404)


class FeedWithToken(Feed):
    async def get_application(self):
        with mock.patch.dict(os.environ, {"AGENTMIRAGE_FEED_TOKEN": "s3cret-token"}):
            return await super().get_application()

    async def test_formats(self):
        self.assertEqual((await self.get("/feed/blocked.txt")).status, 401)
        r = await self.client.get("/feed/blocked.txt", headers={"Host": HOST, "Authorization": "Bearer s3cret-token"})
        self.assertEqual(r.status, 200)
        r = await self.client.get("/feed/blocked.txt?token=wrong", headers={"Host": HOST})
        self.assertEqual(r.status, 401)


class AdminAuth(AioHTTPTestCase):
    async def get_application(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "a.sqlite3")
        connect(self.db).close()
        with mock.patch.dict(os.environ, {"AGENTMIRAGE_ADMIN_TOKEN": "console-s3cret"}):
            return admin.make_app(self.db, "observe", background=False)

    async def tearDownAsync(self):
        await super().tearDownAsync()
        self.tmp.cleanup()

    async def test_requires_auth_for_console_but_not_healthz(self):
        import base64
        r0 = await self.client.get("/", headers={"Host": HOST})
        self.assertEqual(r0.status, 401)
        self.assertIn("Basic", r0.headers.get("WWW-Authenticate", ""))
        self.assertEqual((await self.client.get("/healthz", headers={"Host": HOST})).status, 200)
        r = await self.client.get("/", headers={"Host": HOST, "Authorization": "Bearer console-s3cret"})
        self.assertEqual(r.status, 200)
        basic = base64.b64encode(b"admin:console-s3cret").decode()
        r2 = await self.client.get("/", headers={"Host": HOST, "Authorization": f"Basic {basic}"})
        self.assertEqual(r2.status, 200)
        bad = base64.b64encode(b"admin:wrong").decode()
        self.assertEqual((await self.client.get("/", headers={"Host": HOST, "Authorization": f"Basic {bad}"})).status, 401)


class TimezoneConfig(unittest.TestCase):
    def test_configurable_tz(self):
        from agentmirage import local_tz, store, tz_label
        ts = 1700004000  # 2023-11-14 23:20:00 UTC -> 2023-11-15 in UTC+3, 2023-11-14 in UTC
        with mock.patch.dict(os.environ, {"AGENTMIRAGE_TZ": "UTC"}):
            self.assertEqual(tz_label(), "UTC")
            self.assertEqual(store.day_of(ts), "2023-11-14")
        with mock.patch.dict(os.environ, {"AGENTMIRAGE_TZ": "UTC+3"}):
            self.assertEqual(store.day_of(ts), "2023-11-15")
            self.assertIsNotNone(local_tz())


class LogSearchAndSyslogSettings(Console):
    async def test_search_export_and_syslog_settings(self):
        # Full-text search on /events
        r = await self.get("/events?q=admin_panels&status=4xx&method=GET")
        self.assertEqual(r.status, 200)
        body = await r.text()
        self.assertIn("198.51.100.7", body)
        r_miss = await self.get("/events?q=nonexistent-xyz-999")
        self.assertEqual(r_miss.status, 200)
        self.assertNotIn("198.51.100.7</a>", await r_miss.text())

        # CSV and JSONL export endpoints
        csv_r = await self.get("/events/export.csv?hours=24&q=admin_panels")
        self.assertEqual(csv_r.status, 200)
        self.assertIn("text/csv", csv_r.headers["Content-Type"])
        self.assertIn("198.51.100.7", await csv_r.text())

        jsonl_r = await self.get("/events/export.jsonl?hours=24&q=admin_panels")
        self.assertEqual(jsonl_r.status, 200)
        line = json.loads((await jsonl_r.text()).splitlines()[0])
        self.assertEqual(line["ip"], "198.51.100.7")

        # Save and disable Syslog from /settings
        tok = await self.token()
        r_save = await self.post({"do": "syslog", "host": "10.0.0.99", "port": "1514", "proto": "tcp",
                                  "fmt": "cef", "min_level": "suspect", "token": tok, "back": "/settings"})
        self.assertEqual(r_save.status, 303)
        self.assertEqual(self.stored()["syslog"]["host"], "10.0.0.99")
        self.assertEqual(self.stored()["syslog"]["port"], 1514)
        self.assertEqual(self.stored()["syslog"]["proto"], "tcp")
        self.assertIn("10.0.0.99", await (await self.get("/settings")).text())

        r_off = await self.post({"do": "syslog", "value": "off", "token": tok, "back": "/settings"})
        self.assertEqual(r_off.status, 303)
        self.assertEqual(self.stored()["syslog"]["host"], "")

        # Save and disable Webhook from /settings (secret must not be echoed in HTML)
        r_wh = await self.post({"do": "webhook", "url": "https://soar.example/hook", "secret": "wh-secret-999",
                                "token": tok, "back": "/settings"})
        self.assertEqual(r_wh.status, 303)
        self.assertEqual(self.stored()["webhook"]["url"], "https://soar.example/hook")
        self.assertEqual(self.stored()["webhook"]["secret"], "wh-secret-999")
        settings_html = await (await self.get("/settings")).text()
        self.assertIn("https://soar.example/hook", settings_html)
        self.assertNotIn("wh-secret-999", settings_html)
        r_wh_off = await self.post({"do": "webhook", "value": "off", "token": tok, "back": "/settings"})
        self.assertEqual(r_wh_off.status, 303)
        self.assertEqual(self.stored()["webhook"]["url"], "")

        # Knowledge base: the index links every guide in three categories, a guide shows the steps with this console's address
        kb = await (await self.get("/kb")).text()
        guides = set(re.findall(r'href="(/kb\?guide=[\w-]+)"', kb))
        self.assertEqual(re.findall(r"<summary>([^<]+)</summary>", kb[kb.index('class="kb-nav"'):]), ["Installation", "Integration", "Usage"])
        self.assertEqual(len(re.findall(r'<details name="kb"', kb)), 3)
        self.assertGreaterEqual(len(guides), 27)
        for href in guides:
            page = await (await self.get(href)).text()
            self.assertEqual(len(re.findall(r'<details name="kb" open>', page)), 1, href)          # only its own category is open
            self.assertEqual(page.count(f'href="{href}" aria-current=page'), 1, href)
        self.assertIn(f"http://{HOST}/feed/blocked-v4.txt", await (await self.get("/kb?guide=connect")).text())
        # the installation chapter: every page is linked, has a drawing or the stages, and no text left untranslated
        from agentmirage import kb_install
        for lg in ("en", "tr"):
            with mock.patch("agentmirage.i18n._lang", lg):
                for page_id, title in kb_install.nav():
                    self.assertIn(f'href="/kb?guide={page_id}"', kb)
                    page = await (await self.get(f"/kb?guide={page_id}")).text()
                    self.assertIn(f"aria-current=page>{title}</a>", page)
                    self.assertTrue('class="flow wide"' in page or '<ol class="road">' in page, page_id)
        # the usage chapter: every console page has a guide, is linked to it, and the sections it names exist on that page
        from agentmirage import kb_usage, pages
        source = "".join((Path(pages.__file__).parent / f).read_text(encoding="utf-8") for f in ("pages.py", "campaign_page.py", "game_page.py", "alerts_page.py", "report.py", "users_page.py"))
        not_headings = {"Last hour", "Figures at the top", "Search", "Filters", "Quick filters", "CSV and JSONL"}
        both = {}
        for lg in ("en", "tr"):
            with mock.patch("agentmirage.i18n._lang", lg):
                both[lg] = kb_usage._views()
                for key, href, name in pages.nav():
                    if key == "kb":
                        continue
                    self.assertIn(f'href="/kb?guide=use-{key}"', await (await self.get(href)).text())
                    page = await (await self.get(f"/kb?guide=use-{key}")).text()
                    self.assertIn(f"aria-current=page>{html.escape(name)}</a>", page)
                    self.assertIn(f'<a class="btn" href="{href}">', page)
        self.assertEqual(set(both["en"]), {key for key, _, _ in pages.nav()} - {"kb"})
        for key, guide in both["en"].items():
            for (_, rows, parts), (_, _, tr_parts) in zip(guide["views"], both["tr"][key]["views"], strict=True):
                drawn = [int(n) for row in rows for cell in row.split() for n in cell.split(":")[0].split("+")]
                self.assertEqual(drawn, list(range(1, len(parts) + 1)), key)
                self.assertTrue(all(sum(int(cell.split(":")[1]) for cell in row.split()) == 12 for row in rows), key)
                for en, tr in zip(parts, tr_parts, strict=True):
                    if en[0] not in not_headings:
                        self.assertIn(f't("{en[0]}", "{tr[0]}")', source, key)
                    self.assertTrue(en[0] == "Telegram" or all(a != b for a, b in zip(en, tr)), (key, en[0]))
        forti = await (await self.get("/kb?guide=fortigate")).text()
        self.assertIn(f"http://{HOST}/feed/blocked-v4.txt?token=YOUR_TOKEN", forti)
        self.assertNotIn("<script", await (await self.get("/kb?guide=%3Cscript%3E")).text())
        self.assertIn('class="kb-index"', await (await self.get("/kb?guide=nope")).text())
