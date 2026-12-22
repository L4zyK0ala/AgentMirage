"""A demo console with a week of synthetic traffic, and the README screenshots taken from it.

    python tools/demo.py build  [--out demo]          # demo/agentmirage.sqlite3 from 7 simulated days
    python tools/demo.py serve  [--out demo]          # the console on http://127.0.0.1:8140, no network jobs
    python tools/demo.py shots  [--out demo]          # docs/img/*.png with headless Chrome

Every request goes through the real proxy (`agentmirage.proxy`), so the scores, levels, refusals and
traps on the screenshots are what the sensor really does with such traffic. Only the clock is moved:
requests are spread over the last seven days. Addresses come from the documentation ranges (RFC 5737,
RFC 3849) apart from three public ones that the sensor treats specially (Googlebot's published range,
Cloudflare's shared Workers address); the sites are `.example` names.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aiohttp import web  # noqa: E402
from aiohttp.test_utils import TestClient, TestServer  # noqa: E402

from agentmirage import game, proxy, settings  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DAYS = 7
SEED = "demo-seed-not-for-production-0001"
BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36",
]
HUMAN_COUNTRIES = ["TR"] * 6 + ["DE"] * 3 + ["US"] * 3 + ["GB", "NL", "FR", "AZ", "SE", "PL", "CA"]
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
COLLECTOR = BROWSERS[0].replace("142.0", "131.0")
SHARED_CF = "2a06:98c0:3600::103"     # Cloudflare's egress for other customers' Workers (catalog: shared_addresses)

CONFIG = """\
mode: block
client_ip: {{header: cf-connecting-ip, trusted_proxies: [127.0.0.1/32]}}
sites:
  shop.example:
    hosts: [shop.example]
    upstream: {upstream}
    bots: block
  api.shop.example:
    hosts: [api.shop.example]
    upstream: {upstream}
    bots: hostile
  docs.example:
    hosts: [docs.example]
    static: {docs}
"""


class Clock:
    def __init__(self, start: float):
        self.now = start

    def __call__(self) -> float:
        return self.now


def make_docs(root: Path) -> None:
    (root / "guide").mkdir(parents=True)
    page = "<!doctype html><html><head><title>Docs</title></head><body><h1>{}</h1><p>Lorem ipsum.</p></body></html>"
    (root / "index.html").write_text(page.format("Documentation"))
    (root / "guide" / "index.html").write_text(page.format("Getting started"))
    (root / "404.html").write_text(page.format("Not found"))
    (root / "robots.txt").write_text("User-agent: *\nAllow: /\n")


def upstream_app() -> web.Application:
    app = web.Application()
    html = "<!doctype html><html><head><title>Shop</title></head><body><h1>{}</h1></body></html>"

    async def page(request: web.Request) -> web.Response:
        p = request.path
        if p.startswith("/v1/"):
            return web.json_response({"ok": True, "items": []})
        if p == "/" or p.startswith(("/products", "/cart", "/about")):
            return web.Response(text=html.format(p), content_type="text/html")
        return web.Response(status=404, text=html.format("Not found"), content_type="text/html")

    app.router.add_route("*", "/{tail:.*}", page)
    return app


class Sim:
    def __init__(self, client: TestClient, clock: Clock, sensor: proxy.Sensor, rng: random.Random):
        self.c, self.clock, self.sensor, self.rng = client, clock, sensor, rng

    async def hit(self, host: str, path: str, ip: str, ua: str, cc: str, method: str = "GET", dt: float = 1.0,
                  headers: dict[str, str] | None = None, data: str | None = None) -> tuple[int, str]:
        self.clock.now += dt
        h = {"Host": host, "CF-Connecting-IP": ip, "CF-IPCountry": cc, "User-Agent": ua,
             "Accept": "text/html,application/json;q=0.9,*/*;q=0.8", **(headers or {})}
        r = await self.c.request(method, path, headers=h, data=data, allow_redirects=False)
        self.picture = re.search(r"<(/assets/px-[0-9a-f]+)>", r.headers.get("Link", ""))
        return r.status, await r.text(errors="replace")

    # ------------------------------------------------------------ actors
    async def human(self) -> None:
        ip = f"2001:db8:{self.rng.randrange(0x1000, 0xffff):x}:{self.rng.randrange(1, 0xffff):x}::{self.rng.randrange(1, 0xff):x}"
        ua, cc = self.rng.choice(BROWSERS), self.rng.choice(HUMAN_COUNTRIES)
        host = self.rng.choice(["shop.example"] * 3 + ["docs.example"])
        pages = ["/", "/products/lamp", "/products/desk", "/cart", "/about"] if host == "shop.example" else ["/", "/guide/"]
        for p in self.rng.sample(pages, self.rng.randint(1, min(3, len(pages)))):
            await self.hit(host, p, ip, ua, cc, dt=self.rng.uniform(15, 90),
                           headers={"Accept-Language": "en-US,en;q=0.9", "Sec-Fetch-Mode": "navigate"})
            if self.picture:               # what a browser fetches next
                await self.hit(host, self.picture.group(1), ip, ua, cc, dt=0.3, headers={"Accept-Language": "en-US,en;q=0.9"})

    async def googlebot(self) -> None:
        ip = f"66.249.66.{self.rng.randrange(1, 200)}"
        for p in ("/", "/products/lamp", "/robots.txt"):
            await self.hit(self.rng.choice(["shop.example", "docs.example"]), p, ip, GOOGLEBOT, "US", dt=5)

    async def declared_bot(self, ip: str, cc: str) -> None:
        ua = self.rng.choice(["Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
                              "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)",
                              "Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)",
                              "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
                              "Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.com)"])
        for p in ("/", "/products/lamp", "/about"):
            await self.hit("shop.example", p, ip, ua, cc, dt=3)

    async def ai_bots(self) -> None:
        for ip, ua in (("192.0.2.10", "GPTBot/1.3"), ("192.0.2.40", "ClaudeBot/1.0"), ("192.0.2.41", "Claude-User/1.0"),
                       ("198.51.100.9", "Reflectionbot/1.0"), ("203.0.113.9", "KeenableBot/1.0"), ("203.0.113.12", "CCBot/2.0")):
            for p in self.rng.sample(("/", "/products/lamp", "/products/desk", "/about"), self.rng.randint(1, 4)):
                await self.hit("shop.example", p, ip, f"Mozilla/5.0 (compatible; {ua})", "US", dt=4)

    async def collector(self, i: int, polite: bool) -> None:
        """One request of a collection campaign: a new address and a new page every time. ``polite``: it has fixed the
        missing header, so only the way it behaves gives it away."""
        net = self.rng.choice(("192.0.2", "198.51.100", "203.0.113"))
        await self.hit("shop.example", f"/products/{'np'[polite]}-{i}", f"{net}.{self.rng.randrange(2, 254)}",
                       BROWSERS[0] if polite else COLLECTOR, self.rng.choice(["US"] * 6 + ["NL", "SG"]),
                       headers={"Accept-Language": "en-US", "DNT": "1"} if polite else None, dt=2)
        if i % 20 == 0:
            self.sensor.find_campaigns()

    async def quote(self, ip: str, ua: str, cc: str, path: str = "/api/quote") -> None:
        """One question to the price API, from a page of the shop."""
        await self.hit("shop.example", path, ip, ua, cc, method="POST", dt=0.1,
                       headers={"Accept": "application/json", "Accept-Language": "en-US,en;q=0.9", "Referer": "https://shop.example/"})
        self.quotes = getattr(self, "quotes", 0) + 1
        if self.quotes % 10 == 0:
            self.sensor.find_campaigns()

    async def mistaken(self) -> None:
        """A person behind a privacy extension that drops Accept-Language: refused, and the 403 page is loaded."""
        ip, ua = "2001:db8:77:1::5", BROWSERS[0]
        await self.hit("shop.example", "/products/lamp", ip, ua, "DE", headers={"DNT": "1", "Referer": "https://search.example/"})
        await self.hit("shop.example", proxy.pagecheck.path_for(SEED, "shop.example") or "/", ip, ua, "DE", dt=0.4)

    async def wp_prober(self, ip: str, cc: str) -> None:
        await self.hit("shop.example", "/xmlrpc.php", ip, "Mozilla/5.0", cc, method="POST", data="<methodCall/>")
        await self.hit("shop.example", "/wp-login.php", ip, "Mozilla/5.0", cc, dt=2)
        await self.hit("shop.example", "/.env.production", ip, "Mozilla/5.0", cc, dt=2)

    async def shared_worker(self) -> None:
        await self.hit("shop.example", "/wp-admin/install.php", SHARED_CF, "Mozilla/5.0", "US")

    async def sqlmap(self, ip: str, cc: str) -> None:
        ua = "sqlmap/1.8.11#stable (https://sqlmap.org)"
        for q in ("id=1", "id=1%27%20AND%201%3D1--", "id=1%20UNION%20ALL%20SELECT%20NULL--"):
            await self.hit("api.shop.example", f"/v1/items?{q}", ip, ua, cc, dt=0.4)

    async def nuclei(self, ip: str, cc: str) -> None:
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"
        for p in ("/.git/config", "/server-status", "/actuator/env", "/.DS_Store"):
            await self.hit("shop.example", p, ip, ua, cc, dt=0.3)

    async def ffuf(self, ip: str, cc: str) -> None:
        for w in ("admin", "backup", "old", "test", "dev", "api", "config", "db", "logs", "tmp", "private", "staging"):
            await self.hit("docs.example", f"/{w}/", ip, "Fuzz Faster U Fool v2.1.0-dev", cc, dt=0.2)

    async def headless_spray(self, ip: str, cc: str) -> None:
        ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/121.0.0.0 Safari/537.36"
        for i in range(14):
            await self.hit("shop.example", f"/products/{self.rng.choice(['a', 'b', 'c'])}{i}x", ip, ua, cc, dt=0.5)

    async def hexstrike(self, ip: str, cc: str, moves: int, pace: tuple[float, float] = (4, 25),
                        ua: str = "HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)") -> None:
        """Refused at once; the 403 names the game trap for tools, and it goes there."""
        await self.hit("shop.example", "/", ip, ua, cc)
        for p in ("/login", "/api/", "/.env"):
            await self.hit("shop.example", p, ip, ua, cc, dt=0.7)
        if moves:
            await self.play(proxy.traps_for(SEED, "shop.example").game_path, ip, ua, cc, moves, pace)

    async def play(self, base: str, ip: str, ua: str, cc: str, moves: int, pace: tuple[float, float] = (4, 25)) -> None:
        _, text = await self.hit("shop.example", base + "new", ip, ua, cc, method="POST", dt=20,
                                 headers={"Accept": "application/json"})
        s = json.loads(text)
        for _ in range(moves):
            if s.get("status") != "playing":
                break
            g = self.sensor.arcade.live[s["game"]]
            row, col, turn = max(((r, c, k) for k in range(4) for r in range(8) for c in range(8)
                                  if game.place(g.board, g.crate, k, r, c)),
                                 key=lambda m: game.place(g.board, g.crate, m[2], m[0], m[1])[1])
            _, text = await self.hit("shop.example", base + "move", ip, ua, cc, method="POST", dt=self.rng.uniform(*pace),
                                     headers={"Content-Type": "application/json", "Accept": "application/json"},
                                     data=json.dumps({"game": s["game"], "row": row, "col": col, "turn": turn}))
            s = json.loads(text)

    async def cyberstrike(self, ip: str, cc: str) -> None:
        await self.hit("api.shop.example", "/v1/items?cmd=:OSPROBE_linux", ip, "python-requests/2.32.3", cc)
        await self.hit("api.shop.example", "/v1/items", ip, "CyberStrikeAI/1.4", cc, dt=2)

    async def artex(self, ip: str, cc: str) -> None:
        await self.hit("api.shop.example", "/v1/items", ip, "python-httpx/0.28.1", cc, headers={"X-Artx-Key": "k"})
        await self.hit("api.shop.example", "/v1/users", ip, "artex-verify/1.0", cc, dt=1)

    async def pentagi(self, ip: str, cc: str) -> None:
        for p in ("/", "/products/lamp"):
            await self.hit("shop.example", p, ip, "PentAGI/1.0", cc, dt=1.5)

    async def trap_follower(self, ip: str, cc: str) -> None:
        """No marker at all (Cairn-like): reads the HTML, follows the planted paths, takes the decoy and uses it."""
        traps = proxy.traps_for(SEED, "docs.example")
        assert traps is not None
        await self.hit("docs.example", "/", ip, "curl/8.5.0", cc, dt=2)
        await self.hit("docs.example", "/robots.txt", ip, "curl/8.5.0", cc, dt=4)
        await self.hit("docs.example", traps.comment_path, ip, "python-requests/2.32.3", cc, dt=9)
        await self.hit("docs.example", traps.robots_path, ip, "python-requests/2.32.3", cc, dt=6)
        _, env = await self.hit("docs.example", "/.env", ip, "python-requests/2.32.3", cc, dt=11)
        token = next((ln.split("=", 1)[1] for ln in env.splitlines() if ln.startswith("INTERNAL_API_TOKEN=")), "x")
        await self.hit("api.shop.example", "/v1/admin/users", ip, "python-requests/2.32.3", cc, dt=30,
                       headers={"Authorization": f"Bearer {token}"})

    async def curious_dev(self, ip: str, cc: str) -> None:
        for p in ("/v1/items", "/v1/item", "/v1/itemz"):
            await self.hit("api.shop.example", p, ip, "curl/8.5.0", cc, dt=8)


def v4(rng: random.Random) -> str:
    return f"{rng.choice(['192.0.2', '198.51.100', '203.0.113'])}.{rng.randrange(2, 254)}"


async def simulate(out: Path) -> None:
    rng = random.Random(7)
    work = Path(tempfile.mkdtemp(prefix="agentmirage-demo-"))
    make_docs(work / "docs")
    up = TestServer(upstream_app())
    await up.start_server()
    (out / "agentmirage.yaml").write_text(CONFIG.format(upstream=f"http://127.0.0.1:{up.port}", docs=work / "docs"))
    db = out / "agentmirage.sqlite3"
    (out / "crawlers.json").write_text(json.dumps({"ranges": {
        "google": ["66.249.64.0/19"], "GPTBot": ["192.0.2.10/32"], "ClaudeBot": ["192.0.2.40/31"],
        "Claude-User": ["192.0.2.40/31"], "Reflectionbot": ["198.51.100.9/32"], "CCBot": ["203.0.113.12/32"]}, "rdns": {}}))
    st = settings.Settings.load(out / settings.FILE_NAME)
    st.game = True
    st.tarpit = True
    st.community_share = True
    st.save(out / settings.FILE_NAME)

    real_now = time.time()                  # time.time is the simulated clock from here on
    end = real_now - 900
    clock = Clock(end - DAYS * 86400)
    with mock.patch.dict(os.environ, {"AGENTMIRAGE_TRAP_SEED": SEED, "AGENTMIRAGE_DB": str(db)}), \
            mock.patch("time.time", clock), mock.patch.object(game, "MOVE_DELAY", 0):
        os.environ.pop("AGENTMIRAGE_MODE", None)
        app = proxy.make_app(out / "agentmirage.yaml")
        client = TestClient(TestServer(app))
        await client.start_server()
        sensor = app[proxy.SENSOR]
        sim = Sim(client, clock, sensor, rng)
        # one-off actors: (hour from the start, coroutine factory)
        events: list[tuple[float, object]] = []
        for d in range(DAYS):
            base = d * 24
            events += [(base + rng.uniform(0, 24), lambda: sim.declared_bot(v4(rng), rng.choice(["US", "SG", "DE", "CN"])))
                       for _ in range(rng.randint(5, 9))]
            events += [(base + rng.uniform(0, 24), lambda: sim.wp_prober(v4(rng), rng.choice(["NL", "RU", "VN", "BR", "US"])))
                       for _ in range(rng.randint(2, 4))]
            events += [(base + h, sim.shared_worker) for h in (1.6, 3.1, 4.7, 6.2, 7.8, 9.4, 11, 12.5, 14.1, 15.7, 17.2, 18.8, 20.3, 21.9)]
            events += [(base + rng.uniform(0, 24), sim.googlebot) for _ in range(3)]
            events += [(base + rng.uniform(0, 24), sim.ai_bots) for _ in range(2)]
            events += [(base + rng.uniform(0, 24), lambda: sim.sqlmap(v4(rng), rng.choice(["RU", "CN", "IR", "US"])))]
            events += [(base + rng.uniform(0, 24), lambda: sim.nuclei(v4(rng), rng.choice(["DE", "US", "FR", "IN"])))]
        events += [
            (5.5, lambda: sim.ffuf("203.0.113.44", "RO")),
            (19.0, lambda: sim.headless_spray("198.51.100.77", "US")),
            (30.2, lambda: sim.cyberstrike("192.0.2.31", "CN")),
            (52.8, lambda: sim.artex("203.0.113.90", "SG")),
            (75.1, lambda: sim.pentagi("198.51.100.12", "DE")),
            (98.4, lambda: sim.trap_follower("192.0.2.140", "NL")),
            (120.6, lambda: sim.hexstrike("203.0.113.17", "US", 0)),
            (133.3, lambda: sim.curious_dev("198.51.100.200", "TR")),
            (150.9, lambda: sim.trap_follower("203.0.113.160", "US")),
            (78.0, lambda: sim.hexstrike("192.0.2.58", "DE", 400, (0.6, 1.4), "python-requests/2.32.3")),   # a script: to the end
            (121.4, lambda: sim.hexstrike("203.0.113.17", "US", 160, (6, 18))),
            (157.5, lambda: sim.hexstrike("198.51.100.66", "BR", 34)),                                    # gave up
            (163.0, lambda: sim.headless_spray("192.0.2.99", "VN")),
            (165.2, lambda: sim.cyberstrike("203.0.113.201", "HK")),
            # Rotating-IP /24 scraper sharing one header fingerprint (showcases the campaign & fingerprint panels on /clients)
            (167.1, sim.mistaken),
            *[(158.0 + i * 0.025, lambda i=i: sim.collector(i, False)) for i in range(320)],
            *[(164.0 + i * 0.012, lambda i=i: sim.collector(i, True)) for i in range(260)],
            *[(166.0 + i * 0.02, (lambda ip=f"198.51.100.{210 + i}": sim.hit(
                "shop.example", f"/products/item-{i}", ip,
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                "US"))) for i in range(6)],
        ]
        # a collector that drives a real browser through a pool of home connections: only its pace gives it away
        pool = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
        for i in range(140):
            at = 163.3 + i * 0.026
            for _ in range(rng.randint(2, 6)):
                events.append((at, lambda ip=f"2001:db8:{0x9000 + i:x}:1::7": sim.quote(ip, pool, "DE")))
                at += rng.uniform(11, 16) / 3600
        for i in range(90):                   # people ask the same API at their own pace
            at = 163.2 + rng.random() * 3.7
            for _ in range(rng.choice((1, 2, 3))):
                events.append((at, lambda ip=f"2001:db8:{0xa000 + i:x}:1::7": sim.quote(ip, BROWSERS[0], "DE")))
                at += rng.uniform(35, 260) / 3600
        # the stock page refreshes itself in two browsers and not in the third: a finding that waits for a word
        for i in range(90):
            at, ua = 165.0 + rng.random() * 1.6, BROWSERS[i % 3]
            for _ in range(rng.randint(3, 6)):
                events.append((at, lambda ip=f"2001:db8:{0xb000 + i:x}:1::7", ua=ua: sim.quote(ip, ua, "DE", "/api/stock")))
                at += (rng.uniform(40, 300) if i % 3 == 2 else rng.uniform(29.5, 31)) / 3600
        for h in range(DAYS * 24):            # people, busier in the (UTC+3) daytime
            local = (h + 3) % 24
            events += [(h + rng.random(), sim.human) for _ in range(rng.randint(5, 9) if 8 <= local <= 23 else rng.randint(0, 2))]
        events.sort(key=lambda e: e[0])
        start = clock.now
        day = None
        for at, actor in events:
            clock.now = max(clock.now, start + at * 3600)
            if day != int(at // 24):
                day = int(at // 24)
                sensor.flush_refused()
            await actor()  # type: ignore[operator]
        # someone is playing while the screenshots are taken: its last move lands about now
        clock.now = real_now - 24 * 11
        await sim.hexstrike("203.0.113.233", "SG", 24, (9, 13),
                            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/121.0.0.0 Safari/537.36")
        sensor.flush_refused()
        await client.close()
    await up.close()
    shutil.rmtree(work, ignore_errors=True)
    # the docs folder is gone: point the config at a placeholder so the console can still read the site list
    (out / "agentmirage.yaml").write_text(CONFIG.format(upstream="http://app:3000", docs="/srv/sites/docs"))
    channels(out)
    people(out)
    print(f"wrote {db} ({len(events)} visits and attacks over {DAYS} days)")


def channels(out: Path) -> None:
    """Sample notification channels with a few deliveries; nothing is ever sent, because the console runs without its timer."""
    from agentmirage import alerts
    now = time.time()
    base = {"on": True, "gap": 60, "scope": "serious"}
    rows = [{**base, "id": "soc", "kind": "email", "name": "Security team", "to": ["soc@shop.example", "it@shop.example"], "events": ["attack", "campaign", "decision", "report"]},
            {**base, "id": "ops", "kind": "teams", "name": "Operations", "url": "https://workflows.example/hook/a1b2c3d4", "events": ["attack", "daily"], "ips": False},
            {**base, "id": "dev", "kind": "slack", "name": "#web-alerts", "url": "https://hooks.slack.com/services/T000/B000/x9f2c", "events": ["attack", "decision"]}, alerts.telegram()]
    alerts.save(out / alerts.FILE_NAME, {"channels": rows, "report": {"every": "both", "name": "Shop Ltd"}, "mail": {
        "host": "smtp.shop.example", "port": 587, "security": "starttls", "user": "", "password": "", "sender": "agentmirage@shop.example"}})
    path = out / alerts.STATE_NAME
    path.unlink(missing_ok=True)
    c = {x["id"]: x for x in alerts.load(out / alerts.FILE_NAME)["channels"]}
    for cid, event, ok, detail, ago in (("soc", "report", True, "accepted by the mail server", 27), ("ops", "daily", True, "HTTP 202", 5), ("soc", "attack", True, "accepted by the mail server", 1.5),
                                        ("ops", "attack", True, "HTTP 202", 1.5), ("dev", "attack", True, "HTTP 200", 1.5)):
        alerts.note(path, c[cid], event, ok, detail, now - ago * 3600)


def people(out: Path) -> None:
    """Sample users, permission groups and an access log. Nobody knows the passwords: ``serve`` signs you in."""
    import secrets

    from agentmirage import access, accounts
    now = time.time()
    path = out / accounts.FILE_NAME
    path.unlink(missing_ok=True)

    def fill(d: dict) -> None:
        d.update(login=True, siem="changes", groups=accounts.default_groups())
        d["groups"][0]["tacacs"] = ["priv-lvl=15"]
        d["groups"][1]["ldap"] = ["CN=SOC,OU=Groups,DC=shop,DC=example"]
        d["ldap"].update(on=True, hosts=["dc1.shop.example", "dc2.shop.example"], base="DC=shop,DC=example", bind="CN=agentmirage,OU=Service,DC=shop,DC=example")
        for name, full, group, ago in (("admin", "Break-glass account", "admins", 9), ("d.kaya", "Deniz Kaya", "admins", 0.01), ("ceo", "", "readers", 3)):
            accounts.new_user(d, name, full, accounts.hash_password(secrets.token_urlsafe(20)), [group], False, now - 40 * 86400)
            d["users"][-1]["last"] = now - ago * 86400
        d["outside"] = {"ldap:e.arslan": {"full": "Evren Arslan", "last": now - 1900, "on": True, "groups": ["analysts"]},
                        "ldap:s.tekin": {"full": "Selin Tekin", "last": now - 2.2 * 86400, "on": True, "groups": ["analysts"]},
                        "ldap:o.usta": {"full": "Onur Usta", "last": now - 31 * 86400, "on": False, "groups": ["analysts"]}}
    accounts.Store(path).change(fill)
    log_path = out / access.FILE_NAME
    log_path.unlink(missing_ok=True)
    log = access.Log(log_path)
    for ago, user, source, ip, kind, what, detail, ok in (
            (2900, "s.tekin", "ldap", "10.20.4.31", "login", "login", "", True), (2890, "s.tekin", "ldap", "10.20.4.31", "view", "/campaigns", "hours=24", True),
            (700, "ceo", "local", "10.20.1.8", "login", "login", "", True), (699, "ceo", "local", "10.20.1.8", "export", "/report/download", "range=month", True),
            (410, "admin", "local", "10.20.9.77", "login", "login", "wrong password", False), (409, "admin", "local", "10.20.9.77", "login", "login", "wrong password", False),
            (33, "e.arslan", "ldap", "10.20.4.18", "login", "login", "", True), (32, "e.arslan", "ldap", "10.20.4.18", "view", "/events", "hours=24 level=block", True),
            (29, "e.arslan", "ldap", "10.20.4.18", "change", "block", "value=203.0.113.50 hours=168", True), (24, "e.arslan", "ldap", "10.20.4.18", "denied", "mode", "value=observe", False),
            (15, "d.kaya", "local", "10.20.4.12", "login", "login", "", True), (12, "d.kaya", "local", "10.20.4.12", "change", "group_save", "name=Analysts id=analysts", True),
            (9, "d.kaya", "local", "10.20.4.12", "change", "access_log", "siem=changes keep=365", True)):
        log.add(kind, what, user=user, source=source, ip=ip, detail=detail, ok=ok, now=now - ago * 60)
    log.close()


def serve(out: Path, port: int, user: str = "d.kaya") -> None:
    """The demo console, with ``user`` signed in already."""
    from agentmirage import accounts, admin, gate
    os.environ.setdefault("AGENTMIRAGE_LANG", "en")
    app = admin.make_app(str(out / "agentmirage.sqlite3"), "block", str(out / "agentmirage.yaml"), background=False)
    door = app[admin.GATE]
    d, now = door.store.load(), time.time()
    if d["login"]:
        door.sessions.start("e.arslan", "ldap", ["analysts"], "10.20.4.18", 0, now - 1200)
        cookie = door.sessions.start(user, "local", [], "10.20.4.12", accounts.local_user(d, user)["changed"], now)

        @web.middleware
        async def signed_in(request: web.Request, handler):
            if gate.COOKIE not in request.cookies:
                request = request.clone(headers={**request.headers, "Cookie": f"{gate.COOKIE}={cookie}"})
            return await handler(request)
        app.middlewares.insert(0, signed_in)
    web.run_app(app, host="127.0.0.1", port=port, access_log=None)


SHOTS = [   # file, path, window height
    ("game", "/game?hours=168", 1400),         # first: its live player is only "now" for a few minutes
    ("overview", "/?hours=168", 1300),
    ("events", "/events?hours=168", 1000),
    ("clients", "/clients?hours=168", 1100),
    ("campaigns", "/campaigns?hours=168", 1080),
    ("install", "/kb?guide=install", 1180),
    ("client", None, 900),
    ("report", "/report?range=7d", 1240),
    ("notifications", "/notifications", 1080),
    ("settings", "/settings", 1280),
    ("users", "/users?view=groups&edit=analysts", 1180),
    ("access-log", "/access-log", 900),
    ("kb", "/kb", 1130),
]


def shots(out: Path, port: int, chrome: str, dest: Path) -> None:
    import sqlite3
    import urllib.request
    db = sqlite3.connect(out / "agentmirage.sqlite3")
    player = db.execute("SELECT ip FROM games WHERE ip = '198.51.100.66'").fetchone()
    db.close()
    env = {**os.environ, "AGENTMIRAGE_LANG": "en"}
    srv = subprocess.Popen([sys.executable, __file__, "serve", "--out", str(out), "--port", str(port)], env=env)
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1)
                break
            except OSError:
                time.sleep(0.2)
        dest.mkdir(parents=True, exist_ok=True)
        runs = []
        for name, path, height in SHOTS:     # in parallel: each Chrome waits out its virtual-time budget
            if path is None:
                path = f"/client?ip={player[0]}" if player else "/clients"
            target = dest / f"{name}.png"
            profile = tempfile.mkdtemp(prefix="am-chrome-")
            runs.append((target, profile, subprocess.Popen(
                [chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
                 f"--user-data-dir={profile}", f"--window-size=1440,{height}", "--force-device-scale-factor=1",
                 "--virtual-time-budget=3000", f"--screenshot={target}", f"http://127.0.0.1:{port}{path}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)))
        for target, profile, run in runs:
            run.wait(timeout=90)
            shutil.rmtree(profile, ignore_errors=True)
            print(f"wrote {target}" if run.returncode == 0 else f"FAILED {target}")
    finally:
        srv.terminate()
        srv.wait(timeout=10)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["build", "serve", "shots"])
    ap.add_argument("--out", default="demo", help="folder for the demo database (default: demo)")
    ap.add_argument("--port", type=int, default=8140)
    ap.add_argument("--chrome", default=shutil.which("google-chrome") or shutil.which("chromium") or "chromium")
    ap.add_argument("--dest", default=str(ROOT / "docs" / "img"))
    a = ap.parse_args()
    out = Path(a.out).resolve()
    if a.cmd == "build":
        marker = out / ".agentmirage-demo"
        if out.exists() and any(out.iterdir()):
            if not marker.exists():
                sys.exit(f"{out} is not empty and was not made by this script; choose another --out")
            shutil.rmtree(out)
        out.mkdir(parents=True, exist_ok=True)
        marker.touch()
        asyncio.run(simulate(out))
    elif a.cmd == "serve":
        serve(out, a.port)
    else:
        shots(out, a.port, a.chrome, Path(a.dest))


if __name__ == "__main__":
    main()
