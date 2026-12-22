"""Who is refused and whether that is right: page loads, reference codes, campaigns, AI bots by purpose."""

import json
import random
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from agentmirage import bots, campaigns, pace, pagecheck, proxy, refusal, settings, store
from tests.test_proxy import LANG, SEED, ProxyTests

CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
HTML = {"Accept": "text/html,*/*;q=0.8", "User-Agent": CHROME}


class Base(ProxyTests):
    """The proxy harness without repeating its own tests."""
    mode = "block"
    bots = "block"

    async def get(self, path="/", ip="203.0.113.5", host="cat.test", **headers):
        h = {**HTML, **LANG, **{k.replace("_", "-"): v for k, v in headers.items()}}
        r = await self.client.get(path, headers={"Host": host, "CF-Connecting-IP": ip, **{k: v for k, v in h.items() if v is not None}},
                                  skip_auto_headers=["User-Agent"])
        r.body = await r.text(errors="replace")
        return r

    @property
    def sensor(self):
        return self.app[proxy.SENSOR]

    def change(self, **values):
        path = Path(self.db).parent / settings.FILE_NAME
        st = settings.Settings.load(path)
        for k, v in values.items():
            setattr(st, k, v)
        st.save(path)
        self.sensor.settings._checked = 0
        self.sensor.settings._mtime = None

    def rows(self, sql, *args):
        self.sensor.flush_refused()
        db = store.connect(self.db, readonly=True)
        try:
            return [dict(r) for r in db.execute(sql, args)]
        finally:
            db.close()


for _name in [n for n in dir(ProxyTests) if n.startswith("test_")]:
    setattr(Base, _name, None)


class PageCheck(Base):
    async def test_page_names_the_picture_and_the_load_is_counted(self):
        px = pagecheck.path_for(SEED, "cat")
        r = await self.get()
        self.assertIn(pagecheck.link_header(px), r.headers.getall("Link"))
        await self.get(ip="203.0.113.6")
        p = await self.get(px)
        self.assertEqual((p.status, p.headers["Content-Type"], p.headers["Cache-Control"]), (200, "image/gif", "no-store"))
        self.assertEqual(self.rows("SELECT passed, passed_loaded, refused FROM page_daily"), [{"passed": 2, "passed_loaded": 1, "refused": 0}])
        self.assertEqual(self.rows("SELECT ip FROM events"), [])          # an ordinary visitor's address is not written

    async def test_static_site_and_exceptions(self):
        self.assertIn("Link", (await self.get(host="blog.test")).headers)
        self.assertNotIn("Link", (await self.get("/_astro/app.js", host="blog.test")).headers)
        self.assertNotIn("Link", (await self.get(Sec_Purpose="prefetch")).headers)
        self.assertNotIn("Link", (await self.get("/api/x")).headers)

    async def test_the_owner_is_not_counted(self):
        await self.get(ip="10.8.0.2")
        self.assertEqual((await self.get(pagecheck.path_for(SEED, "cat"), ip="10.8.0.2")).status, 200)
        self.assertEqual(self.rows("SELECT * FROM page_daily"), [])

    def test_picture_before_the_page_is_done(self):
        c = pagecheck.PageCheck()
        c.load("d", "s", "1.1.1.1", 100.0)
        c.view("d", "s", "1.1.1.1", CHROME, False, 100.5)
        c.view("d", "s", "1.1.1.1", CHROME, False, 101.0)
        self.assertEqual(c.take(), {("d", "s"): [1, 1, 0, 0]})

    def test_engines(self):
        ios = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/142.0 Mobile/15E148 Safari/604.1"
        self.assertEqual([pagecheck.engine(x) for x in (CHROME, ios, "Mozilla/5.0 (X11; rv:140.0) Gecko/20100101 Firefox/140.0")],
                         ["chromium", "webkit", "gecko"])


class ReferenceCode(Base):
    async def test_browser_gets_a_page_and_the_owner_undoes_it(self):
        r = await self.get(Accept_Language=None)
        self.assertEqual((r.status, r.content_type), (403, "text/html"))
        row, = self.rows("SELECT * FROM refusals")
        self.assertIn(row["code"], r.body)
        self.assertEqual((row["ip"], row["reason"], row["loaded"], json.loads(row["hits"])),
                         ("203.0.113.5", "rule", 0, ["client.spoofed_browser"]))
        await self.get(pagecheck.path_for(SEED, "cat"), Accept_Language=None)
        self.assertEqual(self.rows("SELECT loaded, n FROM refusals"), [{"loaded": 1, "n": 1}])
        await self.get(Accept_Language=None)
        self.assertEqual(self.rows("SELECT code, n FROM refusals"), [{"code": row["code"], "n": 2}])
        now = time.time()
        self.change(passes={"203.0.113.5": now + 100}, clears={"203.0.113.5": now})
        self.assertEqual((await self.get(Accept_Language=None)).status, 200)
        self.assertEqual((await self.get("/.git/config", Accept_Language=None)).status, 403)      # still no free pass for a probe
        self.assertEqual((await self.get(Accept_Language=None, User_Agent="sqlmap/1.8")).status, 403)

    async def test_a_passing_address_is_not_published_as_blocked(self):
        st = self.sensor.state("203.0.113.5")
        st.blocked_until = time.time() + 1000
        self.sensor.write_blocklist()
        doc = Path(self.db).parent / proxy.blocklist.FILE_NAME
        self.assertIn("203.0.113.5", doc.read_text())
        self.change(passes={"203.0.113.5": time.time() + 100})
        self.assertEqual((await self.get()).status, 200)
        self.sensor.write_blocklist()
        self.assertNotIn("203.0.113.5", doc.read_text())

    async def test_language_text_answer_and_escaping(self):
        self.change(blocks={"203.0.113.5": time.time() + 100})
        self.assertIn("İsteğiniz engellendi", (await self.get()).body)
        self.assertIn("Your request was blocked", (await self.get(Accept_Language="de")).body)
        r = await self.get(Accept="*/*")
        self.assertEqual(r.content_type, "text/plain")
        self.assertRegex(r.body, r"(?s)^403 Forbidden\n\nNOTICE.*Reference: [0-9A-Z]{4}-[0-9A-Z]{4}\n$")
        page = refusal.page("X", "a --> b", contact="help@site.example")
        self.assertNotIn("-->", page.split("<!-- ")[1].split(" -->")[0])
        self.assertIn('href="mailto:help@site.example"', page)
        for bad in ("javascript:alert(1)", 'https://x"onclick=1', "http://x.example", 5):
            with self.assertRaises(ValueError):
                refusal.valid_contact(bad)

    def test_codes(self):
        c = refusal.code_for("s", "2026-12-22", "cat", "1.2.3.4")
        self.assertEqual(c, refusal.code_for("s", "2026-12-22", "cat", "1.2.3.4"))
        self.assertNotEqual(c, refusal.code_for("s", "2026-12-23", "cat", "1.2.3.4"))
        self.assertEqual(refusal.normal_code(f"  {c.lower().replace('-', ' ')} "), c)
        self.assertEqual(refusal.normal_code("oooo-llll"), "0000-1111")
        self.assertIsNone(refusal.normal_code("' OR 1=1 --"))


class Campaigns(Base):
    headers = {"DNT": "1"}             # a complete browser header set: no other rule sees anything

    async def collect(self, n, first=0):
        return [(await self.get(f"/api/item-{i}", ip=f"198.51.100.{i}", **self.headers)).status for i in range(first, first + n)]

    async def people(self, n=6):
        px = pagecheck.path_for(SEED, "cat")
        for i in range(n):
            await self.get(ip=f"192.0.2.{i + 1}")
            await self.get(px, ip=f"192.0.2.{i + 1}")

    async def test_marked_then_refused_and_a_real_browser_gets_in(self):
        await self.people()
        self.assertEqual(set(await self.collect(25)), {200})
        self.sensor.find_campaigns()
        self.assertEqual(set(await self.collect(5, 30)), {200})                      # defence off: marked, not refused
        self.assertEqual(self.rows("SELECT COUNT(*) AS n FROM events WHERE hits LIKE '%client.campaign%' AND status = 200"), [{"n": 5}])
        self.assertEqual(self.rows("SELECT points, level FROM events WHERE hits LIKE '%client.campaign%' LIMIT 1"), [{"points": 0, "level": "none"}])
        self.change(campaign_defence=True)
        self.assertEqual(set(await self.collect(5, 40)), {403})
        r = await self.get("/api/item-50", ip="198.51.100.50", **self.headers)
        self.assertEqual(r.status, 403)
        self.assertIn("yenileyin", r.body)
        await self.get(pagecheck.path_for(SEED, "cat"), ip="198.51.100.50", **self.headers)
        self.assertEqual((await self.get("/api/item-50", ip="198.51.100.50", **self.headers)).status, 200)
        self.assertEqual((await self.get(ip="192.0.2.99")).status, 200)              # another fingerprint: untouched

    async def test_not_a_campaign_without_proof_that_the_check_works(self):
        await self.collect(25)
        self.sensor.find_campaigns()
        self.assertEqual(self.sensor.campaigns.active, {})

    async def test_rule_off_for_the_site(self):
        await self.people()
        self.change(sites={"cat": {"disable": ["client.campaign"]}})
        await self.collect(25)
        self.sensor.find_campaigns()
        self.assertEqual(self.sensor.campaigns.active, {})

    def evaluate(self, reqs, loaded=(), proven=True, flagged=False):
        tr = campaigns.CampaignTracker()
        for i, (ip, path) in enumerate(reqs):
            tr.record("s", "fp", ip, path, CHROME, flagged, 1000.0 + i)
        tr.evaluate(2000.0, lambda s, c: c in loaded, lambda s, ua: proven)
        return tr.is_active("s", "fp", 2000.0)

    def test_what_counts(self):
        spread = [(f"ip{i}", f"/domain/{i}") for i in range(40)]
        self.assertTrue(self.evaluate(spread))
        self.assertTrue(self.evaluate(spread, proven=False, flagged=True))
        self.assertFalse(self.evaluate(spread, proven=False))
        self.assertFalse(self.evaluate(spread, loaded={f"ip{i}" for i in range(10)}))      # search visitors with one browser
        self.assertFalse(self.evaluate(spread, loaded={f"ip{i}" for i in range(10)}, flagged=True))
        self.assertFalse(self.evaluate(spread[:15]))
        self.assertFalse(self.evaluate([(ip, "/domain/1") for ip, _ in spread]))           # one popular page
        self.assertFalse(self.evaluate([(ip, f"/{i % 7}/{i}") for i, (ip, _) in enumerate(spread)]))
        self.assertFalse(self.evaluate([("ip%d" % (i % 20), f"/domain/{i}") for i in range(200)]))

    async def test_console_queries(self):
        for i in range(30):
            await self.get(f"/domain/{i}", ip=f"198.51.100.{i}", Accept_Language=None)
        await self.get("/domain/1", ip="203.0.113.77", User_Agent="sqlmap/1.8")
        # a probe with the collector's fingerprint from a new address: not the collector's, so it stays in the lists
        await self.get("/domain/.git/config", ip="203.0.113.78", Accept_Language=None)
        self.sensor.flush_refused()
        db = store.connect(self.db, readonly=True)
        self.addCleanup(db.close)
        c, = campaigns.scraping_campaigns(db, 24)
        self.assertEqual((c["ips"], c["requests"], c["refused"], c["section"], c["active"], c["loaded"]), (30, 30, 30, "/domain/", True, 0))
        one = campaigns.one_campaign(db, c["site"], c["hfp"], 24)
        self.assertEqual((one["networks"], sum(n for _, n, _ in one["timeline"])), (1, 30))
        self.assertIsNone(campaigns.one_campaign(db, "cat", "nope", 24))
        pair = [(c["site"], c["hfp"])]
        s = store.summary(db, 24, pair)
        self.assertEqual({r["ip"] for r in s["recent"]}, {"203.0.113.77", "203.0.113.78"})
        self.assertEqual({r["ip"] for r in s["top"]}, {"203.0.113.77", "203.0.113.78"})
        self.assertGreaterEqual(store.blocked_members(db, pair, 24), 1)
        self.assertEqual(len(store.day_stats(db, store.dt.date.fromisoformat(store.day_of(time.time())))["campaigns"]), 1)


LINUX = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"


def collector(rng, n=120, calls=5, every=(11, 16), ua="linux"):
    """(time, address, signature) of a pool of addresses that share one clock."""
    out = []
    for i in range(n):
        t = i * 20.0
        for _ in range(calls):
            out.append((t, f"c{i}", ua))
            t += rng.uniform(*every)
    return out


def visitors(rng, n=60, ua="win"):
    """People: most ask once, the others again whenever they are ready."""
    out = []
    for i in range(n):
        t = rng.uniform(0, 1500)
        for _ in range(rng.choice((1, 1, 2, 3))):
            out.append((t, f"p{i}", ua))
            t += rng.lognormvariate(4.2, 0.9)
    return out


class SamePace(Base):
    def run_calls(self, calls, path="/api/offer"):
        tr, look, caught = pace.PaceTracker(), 0.0, {}
        for t, ip, ua in sorted(calls):
            if t >= look:
                tr.evaluate(t)
                look = t + 30
            name, _, headers = ua.partition("/")          # "linux/2": the same User-Agent with other headers
            if tr.record("s", path, headers, ip, name, t):
                caught[ip] = caught.get(ip, 0) + 1
        tr.evaluate(max(c[0] for c in calls))
        return tr, caught

    def test_a_pool_with_one_clock_is_found_and_people_are_not(self):
        rng = random.Random(4)
        tr, caught = self.run_calls(collector(rng) + visitors(rng))
        (key, found), = tr.active.items()
        self.assertEqual(key, ("s", "/api/offer", pace.ua_id("linux")))
        self.assertTrue(found.sure)
        self.assertTrue(11 <= found.pace <= 16 and found.others > 2 * found.pace, found)
        self.assertGreater(sum(caught.values()), 60)
        self.assertEqual({ip[0] for ip in caught}, {"c"})

    def test_a_person_with_the_collectors_browser_is_left_alone(self):
        rng = random.Random(5)
        calls = collector(rng) + visitors(rng)
        end = max(t for t, _, _ in calls)
        _, caught = self.run_calls(calls + [(end - 300, "p-linux", "linux"), (end - 200, "p-linux", "linux")])
        self.assertNotIn("p-linux", caught)

    def test_no_conclusion(self):
        rng = random.Random(6)
        polling = collector(rng, every=(15, 15.2)) + collector(rng, every=(15, 15.2), ua="win")      # the page asks by itself
        for name, calls in {"everybody polls": polling, "nobody to compare with": collector(rng), "too few": collector(rng, n=12) + visitors(rng),
                            "people only": visitors(rng, 200) + visitors(rng, 60, "linux"),
                            "one page asks twice": [(t + d, ip, ua) for t, ip, ua in visitors(rng, 60, "linux") for d in (0, 0.4)] + visitors(rng)}.items():
            self.assertEqual(self.run_calls(calls)[0].active, {}, name)

    def test_headers_that_differ_do_not_hide_it(self):
        def with_headers(calls, pick):
            seen = {}
            out = []
            for t, ip, ua in sorted(calls):
                seen[ip] = seen.get(ip, 0) + 1
                out.append((t, ip, f"{ua}/{pick(ip, seen[ip])}"))
            return out
        rng = random.Random(8)
        alone = next(iter(self.run_calls(collector(rng) + visitors(rng))[0].active.values())).others
        for name, pick in {"split by address": lambda ip, n: int(ip[1:]) % 2, "one address in ten": lambda ip, n: int(ip[1:]) % 10 == 0,
                           "new on every call": lambda ip, n: f"{ip}-{n}", "a cookie from the second call on": lambda ip, n: n > 1}.items():
            rng = random.Random(8)
            tr, caught = self.run_calls(with_headers(collector(rng), pick) + visitors(rng))
            found, = tr.active.values()
            self.assertTrue(found.sure, name)
            self.assertGreater(sum(caught.values()), 60, name)
            self.assertEqual({ip[0] for ip in caught}, {"c"}, name)
            self.assertAlmostEqual(found.others, alone, delta=1, msg=name)          # the comparison loses no visitor either
            (row,) = tr.rows.values()
            self.assertLessEqual(row["ips"], 120, name)              # nobody is counted twice

    def test_a_borrowed_common_browser_is_found_by_its_headers(self):
        rng = random.Random(9)
        people = [(t, ip, "win/person") for t, ip, _ in visitors(rng, 200)]
        tr, caught = self.run_calls([(t, ip, "win/bot") for t, ip, _ in collector(rng, n=70)] + people + visitors(rng, ua="mac"))
        found, = tr.active.values()
        self.assertEqual((found.members, {ip[0] for ip in caught}), ({"bot"}, {"c"}))

    def test_several_browsers_at_one_pace_wait_for_a_word(self):
        rng = random.Random(10)
        two = collector(rng) + [(t, "d" + ip, "android") for t, ip, _ in collector(rng)]
        page = [(t, ua + ip, ua) for ua in ("win", "mac", "android") for t, ip, _ in collector(rng, every=(14.7, 15.3))]     # refreshes itself, but
        for name, calls in {"two User-Agents": two + visitors(rng), "a page": page + visitors(rng, ua="ios")}.items():         # not on an iPhone
            tr, _ = self.run_calls(calls)
            self.assertGreaterEqual(len(tr.active), 2, name)
            self.assertFalse(any(f.sure for f in tr.active.values()), name)

    def test_endpoint_and_bounds(self):
        self.assertEqual(pace.endpoint("/api/offers/1234/3f2504e0-4f89-11d3-9a0c-0305e82c3301/x"), "/api/offers/*/*/x")
        tr = pace.PaceTracker(max_groups=10, max_clients=10)
        for i in range(100):
            tr.record("s", f"/p{i}", "x", "ip", "ua", i)
            tr.record("s", "/p", "x", f"ip{i}", "ua", i)
        for groups in (tr.by_ua, tr.by_signature):
            self.assertLessEqual(len(groups), 10)
            self.assertLessEqual(max(len(g.last) for g in groups.values()), 10)
        tr.evaluate(1e6)
        self.assertEqual((tr.by_ua, tr.by_signature), ({}, {}))

    async def test_through_the_proxy(self):
        rng = random.Random(7)
        calls = sorted(collector(rng, n=90, calls=4) + visitors(rng))
        base, last = time.time() - 4000, 0.0
        address = {ip: f"198.51.100.{i}" for i, ip in enumerate(sorted({c[1] for c in calls}))}

        async def play(ua_of, at, ip, method="POST"):
            with mock.patch.object(proxy.time, "time", return_value=base + at):
                if at - last_look[0] > 30:
                    self.sensor.find_campaigns()
                    last_look[0] = at
                r = await self.client.request(method, "/api/offer", headers={"Host": "cat.test", "CF-Connecting-IP": address[ip], "User-Agent": ua_of,
                                                                             "Accept": "application/json", **LANG})
                return r.status
        last_look = [last]
        first = [await play(LINUX if ua == "linux" else CHROME, at, ip) for at, ip, ua in calls]
        self.assertNotIn(403, first)                                                          # defence off: marked only
        self.assertEqual(len(self.sensor.paces.active), 1)
        self.change(campaign_defence=True)
        late = max(at for at, _, _ in calls) + 40
        address |= {"new": "192.0.2.200", "person": "192.0.2.201"}
        got = [await play(LINUX, late + d, "new") for d in (0, 13, 60)]
        self.assertEqual(got, [200, 403, 403])                                                # its first call passes
        self.assertEqual([await play(LINUX, late + d, "person") for d in (0, 90, 91)], [200, 200, 200])
        self.assertEqual([await play(CHROME, late + d, "person") for d in (0, 13, 26)], [200, 200, 200])
        self.assertEqual(await play(LINUX, late + 14, "new", "OPTIONS"), 200)                 # the browser's own preflight question
        row, = self.rows("SELECT * FROM pace_daily")
        self.assertEqual((row["site"], row["endpoint"], row["ips"], row["refused"]), ("cat", "/api/offer", 92, 2))
        self.assertGreater(row["marked"], row["refused"])
        db = store.connect(self.db, readonly=True)
        self.addCleanup(db.close)
        c, = store.paces(db, 24)
        self.assertEqual((c["ips"], c["requests"], c["refused"]), (row["ips"], row["calls"], 2))

    async def test_a_word_from_the_console_decides(self):
        key = ("cat", "/api/offer", pace.ua_id(LINUX))
        self.change(campaign_defence=True)
        now = [time.time()]

        def found(sure):
            self.sensor.paces.active[key] = pace.Found(LINUX, now[0] + 9999, 8, 20, 13, 0.95, 70, sure)

        async def second_call(ip):
            for _ in range(2):
                now[0] += 13
                with mock.patch.object(proxy.time, "time", return_value=now[0]):
                    status = (await self.get("/api/offer", ip=ip, User_Agent=LINUX, Accept="application/json")).status
            return status
        found(sure=False)
        self.assertEqual(await second_call("192.0.2.1"), 200)                         # marked, waits
        row, = self.rows("SELECT marked, refused, sure FROM pace_daily")
        self.assertEqual(tuple(row.values()), (1, 0, 0))
        word = settings.pace_key(*key)
        self.change(paces={word: {"says": "refuse", "until": now[0] + 9999}})
        self.assertEqual(await second_call("192.0.2.2"), 403)
        found(sure=True)
        self.change(paces={word: {"says": "ignore", "until": now[0] + 9999}})
        self.assertEqual(await second_call("192.0.2.3"), 200)
        self.assertEqual(self.rows("SELECT COUNT(*) AS n FROM events WHERE ip = '192.0.2.3'"), [{"n": 0}])
        self.change(paces={word: {"says": "ignore", "until": time.time() - 1}})       # run out
        self.assertEqual(await second_call("192.0.2.4"), 403)
        self.change(paces={word: "damaged"})
        self.assertEqual(await second_call("192.0.2.5"), 403)

    async def test_rule_off_for_the_site(self):
        self.change(sites={"cat": {"disable": ["client.same_pace"]}})
        await self.get("/api/offer")
        self.assertEqual(self.sensor.paces.by_ua, {})


GPT, CLAUDE, KEEN = ("Mozilla/5.0 (compatible; GPTBot/1.3)", "Mozilla/5.0 (compatible; ClaudeBot/1.0)", "Mozilla/5.0 (compatible; KeenableBot/1.0)")
USER = "Mozilla/5.0 (compatible; Claude-User/1.0)"


class AiBots(Base):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.sensor.bots.crawlers       # loaded
        v = self.sensor.verified
        v.reload()
        net = proxy.ipaddress.ip_network
        v.nets.update({"openai": [net("192.0.2.0/28")], "ClaudeBot": [net("192.0.2.64/28")], "Claude-User": [net("192.0.2.64/28")]})
        v.check_every = 1e9

    async def status(self, ua, ip, path="/"):
        return (await self.get(path, ip=ip, User_Agent=ua, Accept_Language=None)).status

    def choose(self, **ai):
        self.change(sites={"cat": {"ai": ai}})

    async def test_default_is_as_before(self):
        self.assertEqual(await self.status(GPT, "192.0.2.1"), 200)          # from a list fetched before the split
        self.assertEqual(await self.status(GPT, "203.0.113.1"), 403)
        self.assertEqual(await self.status(CLAUDE, "192.0.2.65"), 403)
        self.assertEqual(await self.status(KEEN, "203.0.113.2"), 403)
        self.change(crawlers_off=["openai"])
        self.assertEqual(await self.status(GPT, "192.0.2.2"), 403)

    async def test_by_purpose(self):
        self.choose(training="refuse", search="pass", user="pass")
        self.assertEqual(await self.status(CLAUDE, "192.0.2.65"), 403)
        self.assertEqual(await self.status(CLAUDE, "192.0.2.65", "/robots.txt"), 404)      # served by the site
        self.assertEqual(await self.status(USER, "192.0.2.65"), 200)                       # the same address, another purpose
        self.assertEqual(await self.status(USER, "203.0.113.3"), 403)                      # a copy of the name
        self.assertEqual(await self.status(GPT, "192.0.2.1"), 403)
        self.assertEqual(await self.status(KEEN, "203.0.113.4"), 200)                      # cannot be checked: let in ...
        self.assertEqual(await self.status(KEEN, "203.0.113.4", "/.git/config"), 403)      # ... but still watched
        got = {r["kind"]: (r["requests"], r["refused"]) for r in self.rows("SELECT kind, requests, refused FROM traffic_daily")}
        self.assertEqual((got["ai:ClaudeBot"], got["ai:Claude-User"], got["ai:KeenableBot"]), ((2, 1), (1, 0), (2, 1)))
        self.assertEqual(self.rows("SELECT DISTINCT reason FROM refusals WHERE ip = '192.0.2.65'"), [{"reason": "ai"}])
        self.assertFalse(self.sensor.state("192.0.2.65").site_blocked)

    def test_the_list(self):
        p = bots.Policy.load()
        names = [b.name for b in p.ai]
        self.assertEqual(len(names), len(set(names)))
        for b in p.ai:
            self.assertEqual(p.claimed(f"Mozilla/5.0 (compatible; {b.name}/1.0)").name, b.name)
            self.assertTrue(b.about.startswith("https://"))


class PaceTable(unittest.TestCase):
    def test_a_0_4_0_database_gets_the_new_column(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "am.sqlite3")
            store.connect(path).close()
            db = sqlite3.connect(path)
            db.execute("ALTER TABLE pace_daily DROP COLUMN sure")
            now = time.time()
            db.execute("INSERT INTO pace_daily VALUES (?, 'cat', '/a', 'x', 'UA', ?, ?, 30, 90, 50, 0, 13, 8, 20, 60)", (store.day_of(now), now - 60, now))
            db.commit()
            old = store.connect(path, readonly=True)          # the console may start before the proxy
            self.assertEqual(store.paces(old, 24)[0]["sure"], 1)
            old.close()
            w = store.Store(path)
            w.add_paces({(store.day_of(now - 86400), "cat", "/a", "x"): {"ua": "UA", "first": now - 80000, "last": now - 70000, "ips": 5, "calls": 9, "marked": 2,
                                                                         "refused": 1, "pace": 14, "low": 8, "high": 22, "others": 50, "sure": 0}})
            c, = store.paces(w.db, 168)
            self.assertEqual((c["sure"], c["ips"], c["requests"], c["refused"], c["pace"]), (1, 35, 99, 1, 13))
            w.close()
            db.close()


class OldDatabase(unittest.TestCase):
    def test_console_queries_without_the_new_tables(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "a.sqlite3"
            store.connect(path).close()
            w = sqlite3.connect(path)
            for x in ("page_daily", "refusals", "campaign_loads"):
                w.execute(f"DROP TABLE {x}")
            w.commit()
            w.close()
            db = store.connect(path, readonly=True)
            self.assertEqual((store.pages(db), store.refusal(db, "x"), store.refusals(db, 24)[0], campaigns.scraping_campaigns(db, 24)),
                             ([], None, [], []))
            db.close()


if __name__ == "__main__":
    unittest.main()
