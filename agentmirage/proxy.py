"""AgentMirage local sensor: a reverse proxy between cloudflared and the sites.

    client / CDN / tunnel ──► agentmirage proxy ──► upstream app (http://...)
                                          └──► static folder (a built site)

Every request is matched against the catalog, traps are served or planted, and
the client's IP state is updated after the response. Observe mode never refuses
a request; block mode answers 403 once the IP reaches the block level.

Verdict mode (``--verdict-port``) answers the same question without carrying the
traffic: nginx ``auth_request``, Traefik ForwardAuth or Caddy ``forward_auth`` ask
"may this request pass?" and get 200 or 403. See docs/INTEGRATION.md.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from aiohttp import ClientSession, ClientTimeout, web
from multidict import CIMultiDict, CIMultiDictProxy
from urllib.parse import unquote

from . import bots, catalog, env, game, settings
from .deception import decoy_env, inject_comment, robots_with_trap, trap_body, traps_for
from .engine import Event, IpState, Request as EngineRequest, Rules, ua_family
from .static import StaticSite, file_bytes, is_html
from .store import Store, day_of
from .traffic import Traffic

log = logging.getLogger("agentmirage")
SENSOR = web.AppKey("sensor", object)
HOUSEKEEPING = web.AppKey("housekeeping", asyncio.Task)
COUNTER = web.AppKey("counter", asyncio.Task)
VERDICT_RUNNER = web.AppKey("verdict_runner", web.AppRunner)

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer",
    "transfer-encoding", "upgrade",
}
BODY_TYPES = re.compile(r"^(application/x-www-form-urlencoded|text/|application/(json|xml))", re.I)
HTML_INJECT_LIMIT = 3 * 1024 * 1024
MANUAL_RULE: dict[str, Any] = {"id": "manual.block", "category": "manual", "score": 0, "confidence": "high",
                               "sources": ["AD"], "note": "Blocked by hand from the console."}
DECOY_HIT = "deception.decoy_env"     # recorded, never scored: the answer was the decoy, not a real file
NEVER = re.compile(r"(?!)")   # link previews turned off from the console
MAX_STATES = 50_000
STATE_TTL = 2 * 86400
FLUSH_EVERY = 30             # seconds between writes of the refusal counter
MAX_COUNTS = 20_000          # addresses held before an early write
VERDICT_HEADER = "X-AgentMirage-Verdict"
# Headers the asking proxy adds to describe the original request; not part of what the client sent.
ASKER_HEADERS = {
    "x-forwarded-method", "x-forwarded-uri", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
    "x-forwarded-prefix", "x-forwarded-server", "x-original-method", "x-original-uri", "x-original-url",
    "x-original-host", "content-length",
}

from .netutil import CLIENT_IP_HEADERS, Network, _in, _nets, resolve_client_ip  # noqa: F401 (re-exported)


def passed() -> web.Response:
    return web.Response(status=200, headers={VERDICT_HEADER: "pass", "Cache-Control": "no-store"})


class Forwarded(dict):
    """The original request as a forward-auth question describes it, shaped like the parts of
    ``web.Request`` the sensor reads. The dict holds per-request notes (``kind``), like a request does."""

    def __init__(self, request: web.Request):
        super().__init__()
        h = request.headers
        self._request = request
        self.method = (h.get("x-forwarded-method") or h.get("x-original-method") or "GET").upper()[:16]
        uri = h.get("x-forwarded-uri") or h.get("x-original-uri") or "/"
        if "://" in uri.split("?", 1)[0]:      # a full URL (X-Original-URL style): keep the path and query
            uri = "/" + uri.split("://", 1)[1].partition("/")[2]
        self.raw_path = uri if uri.startswith("/") else "/" + uri
        self.path = unquote(self.raw_path.partition("?")[0])
        host = (h.get("x-forwarded-host") or h.get("x-original-host") or request.host or "").split(",")[0].strip()
        self.host = (host[1:host.find("]")] if host.startswith("[") and "]" in host else host.split(":")[0]).lower()
        self.headers = CIMultiDictProxy(CIMultiDict((k, v) for k, v in h.items() if k.lower() not in ASKER_HEADERS))
        self.content_length = request.content_length
        self.remote = request.remote

    async def read(self) -> bytes:
        return await self._request.read()


@dataclass
class Site:
    name: str
    hosts: list[str]
    upstream: str | None = None
    static: StaticSite | None = None
    inject_comment: bool = True
    decoy_env: bool = True
    bots: str = "allow"           # bots.POLICIES: "hostile" for an API, "block" refuses every declared bot
    rules: Rules | None = None
    disable: list[str] = field(default_factory=list)   # rule ids off for this site (config, or settings.json)


@dataclass
class Config:
    mode: str
    trusted_proxies: list[Network]
    client_ip_header: str
    allow_ips: list[Network]
    trap_seed: str | None
    db_path: str
    retention_days: int
    sites: list[Site] = field(default_factory=list)

    @staticmethod
    def load(path: str | Path, compiled: dict[str, Any]) -> "Config":
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        mode = env("MODE", raw.get("mode", "observe"))
        if mode not in ("observe", "block"):
            raise ValueError(f"mode must be observe or block, not {mode!r}")
        cip = raw.get("client_ip") or {}
        header = str(cip.get("header", "cf-connecting-ip")).lower()
        if header not in CLIENT_IP_HEADERS:
            raise ValueError(f"client_ip.header must be one of {CLIENT_IP_HEADERS}, not {header!r}")
        trusted = cip.get("trusted_proxies", raw.get("trusted_proxies"))
        sites = []
        for name, s in (raw.get("sites") or {}).items():
            if s.get("upstream") and s.get("static"):
                raise ValueError(f"site {name}: set at most one of upstream / static "
                                 "(neither: the site is only judged on the verdict port)")
            if s.get("bots", "allow") not in bots.POLICIES:
                raise ValueError(f"site {name}: bots must be allow, hostile or block, not {s.get('bots')!r}")
            sites.append(Site(
                name=name,
                hosts=[h.lower() for h in s["hosts"]],
                upstream=(s.get("upstream") or "").rstrip("/") or None,
                static=StaticSite(s["static"]) if s.get("static") else None,
                inject_comment=s.get("inject_comment", True),
                decoy_env=s.get("decoy_env", True),
                bots=s.get("bots", "allow"),
                rules=Rules(compiled, s.get("disable") or []),
                disable=list(s.get("disable") or []),
            ))
        return Config(
            mode=mode,
            trusted_proxies=_nets(trusted),
            client_ip_header=header,
            allow_ips=_nets(raw.get("allow_ips")),
            trap_seed=env("TRAP_SEED"),
            db_path=env("DB", raw.get("db_path", "/data/agentmirage.sqlite3")),
            retention_days=int(raw.get("retention_days", 30)),
            sites=sites,
        )


class Sensor:
    def __init__(self, cfg: Config, compiled: dict[str, Any]):
        self.cfg = cfg
        self.notice: str = compiled["deception"]["agent_notice"]
        self.comment_template: str = compiled["deception"]["html_comment_trap"]["comment_template"]
        self.decoy_path: str = compiled["deception"]["decoy_env"]["path"]
        self.by_host = {h: s for s in cfg.sites for h in s.hosts}
        self.store = Store(cfg.db_path)
        self.states: OrderedDict[str, IpState] = OrderedDict(self.store.load_states(time.time() - STATE_TTL))
        self.session: ClientSession | None = None
        self.honeytokens = [t.honeytoken for s in cfg.sites if (t := traps_for(cfg.trap_seed, s.name))]
        self.compiled = compiled
        self.extras: list[dict[str, Any]] = []     # markers approved on the console (settings.signatures)
        self.policy = self.bots = bots.Policy.load()
        self.verified = bots.Verified(Path(cfg.db_path).parent / bots.FILE_NAME)
        for s in cfg.sites:
            self._extend(s.rules)
        # what the config says; settings.json (written from the console) is applied on top of it
        self.base = {"mode": cfg.mode, "allow": list(cfg.allow_ips),
                     "sites": {s.name: (s.bots, list(s.disable)) for s in cfg.sites}}
        self.mode = cfg.mode
        self.game_on = False
        self.refused: dict[tuple[str, str, str], list[Any]] = {}     # (day, site, ip) -> [n, category, country]
        self.traffic = Traffic()
        self.arcade = game.Arcade(self.store)
        self.store.game_paths({s.name: t.game_path for s in cfg.sites if (t := traps_for(cfg.trap_seed, s.name))})
        self.allow = list(cfg.allow_ips)
        self.blocks: dict[str, float] = {}
        self.clears: dict[str, float] = {}
        self.warned: set[str] = set()   # misconfigurations already logged by the verdict port
        self.settings = settings.Watcher(Path(cfg.db_path).parent / settings.FILE_NAME)
        self.apply_settings()
        if not cfg.trap_seed:
            log.warning("AGENTMIRAGE_TRAP_SEED is not set: traps are off")

    @staticmethod
    def _extend(rules: Rules | None) -> None:
        """Rules the catalog does not hold: the bot policy's hit, the console's manual block, the game trap's hits."""
        assert rules is not None
        rules.index[bots.RULE_ID] = bots.RULE
        rules.index[MANUAL_RULE["id"]] = MANUAL_RULE
        rules.index.update({r["id"]: r for r in game.RULES})
        for cat in (bots.CATEGORY, MANUAL_RULE["category"]):
            if cat not in rules.categories:   # appended: stored ranks of the other categories stay valid
                rules.categories.append(cat)

    def apply_settings(self, now: float | None = None) -> None:
        """Reread settings.json when it changed and apply it over the config."""
        if not self.settings.poll(now):
            return
        st = self.settings.current
        self.mode = st.mode if st.mode in ("observe", "block") else self.base["mode"]
        self.game_on = st.game is True
        extra = []
        for text in st.allow_ips:
            try:
                extra.append(ipaddress.ip_network(text, strict=False))
            except ValueError:
                log.warning("settings: not an address: %r", text)
        self.allow = self.base["allow"] + extra
        self.blocks = {ip: float(t) for ip, t in st.blocks.items()}
        self.clears = {ip: float(t) for ip, t in st.clears.items()}
        known = {s["id"] for s in self.compiled["signatures"]}
        extras = [s for s in settings.valid_signatures(st.signatures) if s["id"] not in known]
        extras_changed = extras != self.extras
        self.extras = extras
        data = {**self.compiled, "signatures": [*self.compiled["signatures"], *extras]} if extras else self.compiled
        for site in self.cfg.sites:
            bots_base, disable_base = self.base["sites"][site.name]
            own = st.sites.get(site.name) or {}
            site.bots = own.get("bots") if own.get("bots") in bots.POLICIES else bots_base
            disable = list(own["disable"]) if isinstance(own.get("disable"), list) else disable_base
            if extras_changed or sorted(disable) != sorted(site.disable):
                site.disable = disable
                site.rules = Rules(data, disable)
                self._extend(site.rules)
        off = set(st.crawlers_off)
        self.bots = bots.Policy(tuple(c for c in self.policy.crawlers if c.name not in off),
                                self.policy.previews if st.previews else NEVER, self.policy.declared)
        log.info("settings applied: mode=%s, %d extra allowed, %d manual blocks, %d approved markers", self.mode,
                 len(extra), sum(1 for t in self.blocks.values() if t > time.time()), len(extras))

    # ------------------------------------------------------------ helpers
    def client_ip(self, request: web.Request) -> str:
        h = self.cfg.client_ip_header
        value = None if h == "none" else request.headers.get(h)
        if h == "x-forwarded-for" and value is not None:
            value = ",".join(request.headers.getall("x-forwarded-for"))
        return resolve_client_ip(request.remote or "", h, value, self.cfg.trusted_proxies)

    def state(self, ip: str) -> IpState:
        st = self.states.get(ip)
        if st is None:
            st = IpState()
            self.states[ip] = st
            while len(self.states) > MAX_STATES:
                self.states.popitem(last=False)
        else:
            self.states.move_to_end(ip)
        return st

    async def play(self, request: web.Request, site: Site, path: str, ip: str, ua: str, hits: list[str],
                   test: bool = False) -> web.StreamResponse:
        """One request to the game trap. It is answered even while the client is blocked: that is the point."""
        now = time.time()
        if self.arcade.busy.get(ip, 0) >= game.MAX_PARALLEL:
            return web.Response(status=429, text="one move at a time\n", headers={"Retry-After": "2"})
        self.arcade.busy[ip] = self.arcade.busy.get(ip, 0) + 1
        try:
            assert site.rules is not None
            body = await self.read_small_body(request, site.rules.limits["body"])
            a = self.arcade.answer(
                base=path, rest=request.path[len(path):], method=request.method, site=site.name, ip=ip, ua=ua,
                family=ua_family(ua), country=request.headers.get("cf-ipcountry"), query=request.query, test=test,
                wants_html="text/html" in request.headers.get("accept", ""),
                body=body.decode("utf-8", "replace") if body else "", now=now)
            if not test:
                self.observe(site, request, ip, ua, [*hits, *a.hits], [], a.status, self.state(ip), now, plain=True)
            if a.delay:
                await asyncio.sleep(a.delay)
        finally:
            self.arcade.busy[ip] -= 1
            if not self.arcade.busy[ip]:
                del self.arcade.busy[ip]
        return web.Response(status=a.status, body=a.body, headers={
            "Content-Type": a.ctype, "Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
                                       "form-action 'self'; frame-ancestors 'none'"})

    def count_refused(self, site: Site, request: web.Request, ip: str, st: IpState, now: float) -> None:
        """Count one refused request in memory; written every FLUSH_EVERY seconds, never once per request."""
        assert site.rules is not None
        cat = None if st.category_rank is None else site.rules.categories[st.category_rank]
        c = self.refused.setdefault((day_of(now), site.name, ip), [0, cat, None])
        c[0] += 1
        if cat != bots.CATEGORY or c[1] is None:     # a bot behind a shared address does not relabel its attacks
            c[1] = cat
        c[2] = request.headers.get("cf-ipcountry") or c[2]
        if len(self.refused) >= MAX_COUNTS:
            self.flush_refused()

    def flush_refused(self) -> None:
        counts, self.refused = self.refused, {}
        rows = self.traffic.take()
        try:
            if counts:
                self.store.add_refused(counts)
            if rows:
                self.store.add_traffic(rows)
        except Exception:
            log.exception("counter write failed")

    def refusal(self, traps: Any, rules: Rules, ua: str, hits: list[str]) -> web.Response:
        """403 with the agent notice. With the game trap on, tools (not ordinary browsers, not crawlers) also read
        where the fake sign-in is; a visitor refused by mistake is never sent there."""
        text = f"403 Forbidden\n\n{self.notice}\n"
        tool = (ua_family(ua) not in ("browser", "bot")
                or any(rules.index.get(h, {}).get("category") == "ai_framework" for h in hits))
        if self.game_on and traps and tool:
            text += f"\nOperators and their automated clients sign in at {traps.game_path}\n"
        return web.Response(status=403, text=text, headers={"Cache-Control": "no-store"})

    async def read_small_body(self, request: web.Request, limit: int) -> bytes | None:
        """The body if it is small enough to inspect (and then forward), else None (streamed)."""
        if request.method not in ("POST", "PUT", "PATCH"):
            return None
        if request.content_length is None or request.content_length > limit:
            return None
        if not BODY_TYPES.match(request.headers.get("content-type", "")):
            return None
        return await request.read()

    # ------------------------------------------------------------ handler
    async def handle(self, request: web.Request) -> web.StreamResponse:
        host = (request.host or "").split(":")[0].lower()
        site = self.by_host.get(host)
        if site is None:
            if request.path == "/healthz":
                return web.Response(text="ok\n")
            return web.Response(status=421, text="unknown host\n")
        ip = self.client_ip(request)
        resp = await self.answer(request, site, ip)
        self.count(request, site, ip, resp.status)
        return resp

    def count(self, request: Any, site: Site, ip: str, status: int) -> None:
        if not _in(ip, self.allow):       # the owner's own requests would only blur the picture
            kind = request.get("kind") or ua_family(request.headers.get("user-agent", ""))
            self.traffic.add(day_of(time.time()), site.name, kind, ip, status)

    async def verdict(self, request: web.Request) -> web.StreamResponse:
        """A forward-auth question from nginx / Traefik / Caddy: may the request it describes pass?"""
        h = request.headers
        if "x-forwarded-uri" not in h and "x-original-uri" not in h:
            if request.path == "/healthz":
                return web.Response(text="ok\n")
            return web.Response(status=400, text="AgentMirage verdict port: send X-Forwarded-Uri (see docs/INTEGRATION.md)\n")
        peer = request.remote or ""
        if not _in(peer, self.cfg.trusted_proxies):
            # Answering would score the proxy itself instead of the visitor, and in block mode refuse everyone.
            if peer not in self.warned:
                self.warned.add(peer)
                log.error("verdict from %s, which is not in client_ip.trusted_proxies: answering 500", peer)
            return web.Response(status=500, text=f"AgentMirage: {peer} is not in client_ip.trusted_proxies\n")
        view = Forwarded(request)
        site = self.by_host.get(view.host)
        if site is None:   # no opinion about a site it does not know: let it through, say so once
            if view.host not in self.warned:
                self.warned.add(view.host)
                log.warning("verdict asked for unknown host %r: passing it", view.host)
            return web.Response(status=200, headers={VERDICT_HEADER: "unknown-host"})
        ip = self.client_ip(request)
        resp = await self.answer(view, site, ip, verdict=True)
        self.count(view, site, ip, resp.status)
        return resp

    async def answer(self, request: Any, site: Site, ip: str, verdict: bool = False) -> web.StreamResponse:
        """Answer one request. ``verdict``: ``request`` is a :class:`Forwarded` view of a forward-auth question;
        nothing is served, the answer is 200 (pass) or 403, and there are no traps (nothing plants them)."""
        assert site.rules is not None
        rules = site.rules

        self.apply_settings()
        rules = site.rules   # settings may have rebuilt it
        traps = None if verdict else traps_for(self.cfg.trap_seed, site.name)
        in_game = self.game_on and traps is not None and request.path.startswith(traps.game_path)
        if _in(ip, self.allow):
            if in_game:        # the owner trying it out: shown as a test, never scored
                assert traps is not None
                return await self.play(request, site, traps.game_path, ip, request.headers.get("user-agent", ""), [], True)
            return passed() if verdict else await self.serve(request, site, None, ip)
        ua = request.headers.get("user-agent", "")
        now = time.time()
        if self.blocks.get(ip, 0) > now:   # blocked from the console: refused in either mode
            st = self.state(ip)
            self.observe(site, request, ip, ua, [MANUAL_RULE["id"]], [], 403, st, now)
            self.count_refused(site, request, ip, st, now)
            return web.Response(status=403, text=f"403 Forbidden\n\n{self.notice}\n",
                                headers={"Cache-Control": "no-store", **({VERDICT_HEADER: "refuse"} if verdict else {})})
        kind, claimed = bots.classify(ua, ip, self.bots, self.verified)
        if kind in ("crawler", "preview"):
            request["kind"] = kind
        if kind == "crawler":   # from its operator's own addresses: never scored, never trapped
            return passed() if verdict else await self.serve(request, site, None, ip)

        body = await self.read_small_body(request, rules.limits["body"])
        body_text = body.decode("utf-8", "replace") if body else ""
        raw_path, _, raw_query = request.raw_path.partition("?")
        ereq = EngineRequest(
            method=request.method, path=raw_path, query=raw_query,
            user_agent=ua, header_names=list(request.headers.keys()), body=body_text,
        )
        hits, marks = rules.match(ereq)
        refused_bot = kind == "bot" and (site.bots == "block" or (site.bots == "hostile" and claimed is not None))
        if refused_bot:
            hits.append(bots.RULE_ID)
        nav = rules.is_framework(ereq)

        trap = None
        if traps:
            if request.path.startswith(traps.comment_path):
                hits.append("deception.html_comment_trap")
                trap = "comment"
            elif request.path.startswith(traps.robots_path):
                hits.append("deception.robots_trap")
                trap = "robots"
            elif site.decoy_env and request.path == self.decoy_path:
                trap = "env"
        if self.honeytokens:
            # Any site's honeytoken counts: loot from the blog's decoy used against the API is the point.
            haystack = "\n".join([request.raw_path, *request.headers.values(), body_text])
            if any(tok in haystack for tok in self.honeytokens):
                hits.append("deception.honeytoken")

        st = self.state(ip)
        cleared = self.clears.get(ip)
        if cleared and (st.last_t or 0) <= cleared:   # reset from the console; later requests count again
            st.points, st.blocked_until, st.last_scored, st.site_blocked = 0.0, 0.0, {}, {}
        if in_game:
            assert traps is not None
            return await self.play(request, site, traps.game_path, ip, ua, hits)
        if self.mode == "block":
            local = sum(rules.index[h]["score"] for h in hits if h in rules.index)
            refuse = local >= rules.scoring["levels"]["block"]
            if rules.shared_name(ip):          # judged request by request; the traps still answer
                refuse = refuse or (trap is None and rules.refuse_alone(hits))
            else:
                refuse = refuse or st.is_blocked(rules, now) or st.site_blocked.get(site.name, 0) > now
            if site.bots != "allow" and trap is None and rules.is_hostile(hits):
                refuse = True
            if refuse:
                self.observe(site, request, ip, ua, hits, marks, 403, st, now, nav, refused_bot)
                self.count_refused(site, request, ip, st, now)
                resp403 = self.refusal(traps, rules, ua, hits)
                if verdict:
                    resp403.headers[VERDICT_HEADER] = "refuse"
                return resp403

        if trap in ("comment", "robots"):
            payload, ctype = trap_body(trap, self.notice, traps.game_path if self.game_on and traps else None)
            resp: web.StreamResponse = web.Response(body=payload, headers={
                "Content-Type": ctype, "Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow"})
        elif trap == "env":
            assert traps is not None
            hits.append(DECOY_HIT)
            resp = web.Response(body=decoy_env(traps, self.notice, self.game_on), headers={
                "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store",
                "X-Robots-Tag": "noindex, nofollow"})
        elif verdict:
            resp = passed()   # the status is unknown here: rules that wait for a 404 or a 200 stay quiet
        else:
            resp = await self.serve(request, site, traps, ip, body)

        self.observe(site, request, ip, ua, hits, marks, resp.status, st, now, nav, refused_bot)
        return resp

    def observe(self, site: Site, request: web.Request, ip: str, ua: str, hits: list[str], marks: list[str],
                status: int, st: IpState, now: float, nav: bool = False, plain: bool = False) -> None:
        """Score and record one request. ``plain`` skips the behaviour rules (a refused bot, a move in the game)."""
        assert site.rules is not None
        path = request.path[:512]
        shared = site.rules.shared_name(ip) is not None
        if bots.RULE_ID in hits and site.bots == "block" and not shared:
            st.site_blocked[site.name] = now + site.rules.scoring["block_seconds"]
        res = st.observe(site.rules, Event(t=now, path=path, status=status, family=ua_family(ua),
                                           hits=list(hits), marks=list(marks), nav=nav),
                         behaviors=not plain, shared=shared)
        if not res["scored"]:
            return
        ev = {"site": site.name, "ip": ip, "t": now, "method": request.method, "path": path, "status": status,
              "ua": ua, "family": ua_family(ua), "country": request.headers.get("cf-ipcountry"),
              "ray": request.headers.get("cf-ray")}
        try:
            self.store.record(ev, res)
            self.store.save_state(ip, st)
        except Exception:  # never let bookkeeping take the site down
            log.exception("store write failed")
        log.info("%s %s %s %s -> %s %s %s", site.name, ip, request.method, path, res["level"],
                 round(res["points"]), ",".join(res["scored"]))

    # ------------------------------------------------------------ serving
    async def serve(self, request: web.Request, site: Site, traps, ip: str,
                    body: bytes | None = None) -> web.StreamResponse:
        if site.static is not None:
            return await self.serve_static(request, site, traps)
        if site.upstream is None:
            return web.Response(status=502, text="this site is only judged on the verdict port, not served here\n")
        return await self.serve_upstream(request, site, traps, ip, body)

    async def serve_static(self, request: web.Request, site: Site, traps) -> web.StreamResponse:
        assert site.static is not None
        if request.method not in ("GET", "HEAD"):
            return web.Response(status=405, headers={"Allow": "GET, HEAD"})
        if request.path == "/robots.txt" and traps:
            r = site.static.resolve("/robots.txt")
            existing = file_bytes(r.file) if r.status == 200 and r.file else None
            return web.Response(body=robots_with_trap(existing, traps),
                                headers={"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"})
        r = site.static.resolve(request.raw_path.split("?", 1)[0])
        if r.status == 307:
            q = f"?{request.query_string}" if request.query_string else ""
            return web.Response(status=307, headers={"Location": f"{r.location}{q}"})
        headers = dict(r.headers)
        if r.status == 200 and request.headers.get("if-none-match") == headers.get("ETag"):
            return web.Response(status=304, headers={k: v for k, v in headers.items() if k != "Content-Type"})
        payload = file_bytes(r.file) if r.file else b"404 Not Found\n"
        if traps and site.inject_comment and is_html(headers) and r.status == 200:
            payload = inject_comment(payload, traps, self.comment_template)
            headers.pop("ETag", None)  # the page now differs from the file
            headers["Cache-Control"] = "no-cache"
        if request.method == "HEAD":
            return web.Response(status=r.status, headers=headers | {"Content-Length": str(len(payload))})
        return web.Response(status=r.status, body=payload, headers=headers)

    async def serve_upstream(self, request: web.Request, site: Site, traps, ip: str,
                             body: bytes | None) -> web.StreamResponse:
        assert self.session is not None and site.upstream is not None
        headers = CIMultiDict()
        for k, v in request.headers.items():
            lk = k.lower()
            if lk in HOP_BY_HOP or lk in ("content-length", "accept-encoding", "x-forwarded-for", "x-real-ip",
                                          "cf-connecting-ip"):
                continue
            headers.add(k, v)
        # The upstream should trust only AgentMirage; give it the visitor under every common name.
        headers["CF-Connecting-IP"] = ip
        headers["X-Forwarded-For"] = ip
        headers["X-Real-IP"] = ip
        headers.setdefault("X-Forwarded-Proto", "https")
        headers["Accept-Encoding"] = "identity"
        data: Any = body if body is not None else (
            request.content.iter_chunked(64 * 1024) if request.can_read_body else None)
        try:
            up = await self.session.request(
                request.method, site.upstream + request.raw_path, headers=headers, data=data,
                allow_redirects=False,
            )
        except (asyncio.TimeoutError, OSError) as exc:
            log.warning("upstream %s failed: %s", site.name, exc)
            return web.Response(status=502, text="bad gateway\n")

        try:
            out = CIMultiDict()
            for k, v in up.headers.items():
                if k.lower() in HOP_BY_HOP or k.lower() in ("content-length", "content-encoding"):
                    continue
                out.add(k, v)
            ctype = up.headers.get("content-type", "")
            is_robots = request.path == "/robots.txt" and request.method == "GET" and traps
            want_inject = (traps and site.inject_comment and up.status == 200 and ctype.startswith("text/html")
                           and request.method == "GET"
                           and (up.content_length is None or up.content_length <= HTML_INJECT_LIMIT))
            if is_robots and (up.status == 404 or (up.status == 200 and ctype.startswith("text/plain"))):
                existing = await up.read() if up.status == 200 else None
                out.popall("ETag", None)
                return web.Response(status=200, body=robots_with_trap(existing, traps), headers=out)
            if want_inject:
                # read() may return a single chunk; collect until EOF or past the limit.
                buf = bytearray()
                while len(buf) <= HTML_INJECT_LIMIT:
                    chunk = await up.content.read(64 * 1024)
                    if not chunk:
                        break
                    buf += chunk
                page = bytes(buf)
                if len(page) <= HTML_INJECT_LIMIT:
                    out.popall("ETag", None)
                    return web.Response(status=up.status, body=inject_comment(page, traps, self.comment_template),
                                        headers=out)
                resp = web.StreamResponse(status=up.status, headers=out)
                await resp.prepare(request)
                await resp.write(page)
                async for chunk in up.content.iter_chunked(64 * 1024):
                    await resp.write(chunk)
                await resp.write_eof()
                return resp
            resp = web.StreamResponse(status=up.status, headers=out)
            await resp.prepare(request)
            async for chunk in up.content.iter_chunked(64 * 1024):
                await resp.write(chunk)
            await resp.write_eof()
            return resp
        finally:
            up.release()


async def _housekeeping(app: web.Application) -> None:
    sensor: Sensor = app[SENSOR]  # type: ignore[assignment]
    while True:
        await asyncio.sleep(3600)
        try:
            sensor.store.prune(sensor.cfg.retention_days)
            sensor.arcade.sweep(time.time())
            cutoff = time.time() - STATE_TTL
            for ip in [ip for ip, st in sensor.states.items() if (st.last_t or 0) < cutoff]:
                del sensor.states[ip]
        except Exception:
            log.exception("housekeeping failed")


async def _counter(app: web.Application) -> None:
    sensor: Sensor = app[SENSOR]  # type: ignore[assignment]
    while True:
        await asyncio.sleep(FLUSH_EVERY)
        sensor.flush_refused()


def verdict_app(sensor: Sensor) -> web.Application:
    """The forward-auth endpoint: any path, the question is in the X-Forwarded-* headers."""
    app = web.Application(client_max_size=1024 * 1024)
    app.router.add_route("*", "/{tail:.*}", sensor.verdict)
    return app


def make_app(config_path: str | Path, verdict_port: int = 0, verdict_host: str = "0.0.0.0") -> web.Application:
    compiled = catalog.compiled(catalog.load())
    cfg = Config.load(config_path, compiled)
    sensor = Sensor(cfg, compiled)
    app = web.Application(client_max_size=64 * 1024 * 1024)
    app[SENSOR] = sensor

    async def on_startup(app: web.Application) -> None:
        sensor.session = ClientSession(timeout=ClientTimeout(total=120, connect=10), auto_decompress=False)
        app[HOUSEKEEPING] = asyncio.create_task(_housekeeping(app))
        app[COUNTER] = asyncio.create_task(_counter(app))
        if verdict_port:
            runner = web.AppRunner(verdict_app(sensor), access_log=None)
            await runner.setup()
            await web.TCPSite(runner, verdict_host, verdict_port).start()
            app[VERDICT_RUNNER] = runner
            log.info("verdict port %s:%d", verdict_host, verdict_port)

    async def on_cleanup(app: web.Application) -> None:
        app[HOUSEKEEPING].cancel()
        app[COUNTER].cancel()
        if VERDICT_RUNNER in app:
            await app[VERDICT_RUNNER].cleanup()
        sensor.flush_refused()
        if sensor.session:
            await sensor.session.close()

    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    app.router.add_route("*", "/{tail:.*}", sensor.handle)
    log.info("AgentMirage proxy: mode=%s sites=%s", sensor.mode, ", ".join(s.name for s in cfg.sites))
    return app


def main(config_path: str, host: str, port: int, verdict_port: int = 0) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    web.run_app(make_app(config_path, verdict_port, host), host=host, port=port, access_log=None)
