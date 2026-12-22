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
import json
import logging
import os
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from aiohttp import ClientError, ClientSession, ClientTimeout, WSMsgType, web
from multidict import CIMultiDict, CIMultiDictProxy
from urllib.parse import unquote

from . import blocklist, bots, campaigns, catalog, env, fingerprint, game, llm_guard, pace, pagecheck, redis_state, refusal, settings, syslog_out, tarpit, webhook
from .deception import decoy_env, inject_comment, robots_with_trap, trap_body, traps_for
from .engine import Event, IpState, Request as EngineRequest, Rules, _is_asset, ua_family
from .static import StaticSite, file_bytes, is_html
from .store import Store, day_of
from .traffic import Traffic, unit

log = logging.getLogger("agentmirage")
SENSOR = web.AppKey("sensor", object)
HOUSEKEEPING = web.AppKey("housekeeping", asyncio.Task)
COUNTER = web.AppKey("counter", asyncio.Task)
VERDICT_RUNNER = web.AppKey("verdict_runner", web.AppRunner)
REQ_KIND = web.RequestKey("kind", str)
REQ_PAGE = web.RequestKey("page", bool)      # an HTML page that names the page check's picture went out

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer",
    "transfer-encoding", "upgrade",
}
BODY_TYPES = re.compile(r"^(application/x-www-form-urlencoded|text/|application/(json|xml))", re.I)
HTML_INJECT_LIMIT = 3 * 1024 * 1024
# aiohttp's server decodes request bodies in these encodings before the handler reads them: what AgentMirage
# inspects and forwards is the plain body, so the header must not reach the upstream (it would decode twice).
DECODED_ENCODINGS = frozenset({"gzip", "deflate", "br", "zstd"})


def body_still_encoded(headers: Any) -> bool:
    enc = (headers.get("content-encoding") or "").strip().lower()
    return bool(enc) and enc != "identity" and enc not in DECODED_ENCODINGS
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


def _host_name(host: str | None) -> str:
    """Strip port from a Host header, handling IPv6 literals like [::1]:8080."""
    h = (host or "").split(",")[0].strip()
    if h.startswith("[") and "]" in h:
        return h[1:h.find("]")].lower()
    return h.split(":")[0].lower()


def is_prefetch(headers: Any) -> bool:
    """A page the browser fetches in advance; nobody has opened it yet."""
    return "prefetch" in (headers.get("sec-purpose", "") + headers.get("purpose", "") + headers.get("x-moz", "")).lower()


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
        self.host = _host_name(h.get("x-forwarded-host") or h.get("x-original-host") or request.host)
        self.headers = CIMultiDictProxy(CIMultiDict((k, v) for k, v in h.items() if k.lower() not in ASKER_HEADERS))
        self.content_length = request.content_length
        self.remote = request.remote

    @property
    def content(self):
        return self._request.content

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
    payloads: str = "score"       # "refuse": a strict_rules payload is refused on the first request
    payload_exempt: list[str] = field(default_factory=list)   # path prefixes where honest input looks hostile
    ai_endpoints: list[str] = field(default_factory=list)     # path prefixes for LLM/MCP prompt-injection & DoS guard
    ai_bots: dict[str, str] = field(default_factory=dict)     # purpose -> "pass" / "refuse" (bots.ai_verdict)
    page_check: bool = True       # name a small picture in a header of every page (pagecheck.py)
    contact: str = ""             # shown on the 403 page: an e-mail address or an https:// page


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
    syslog: syslog_out.SyslogConfig = field(default_factory=syslog_out.SyslogConfig)
    webhook: webhook.WebhookConfig = field(default_factory=webhook.WebhookConfig)
    redis_url: str | None = None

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
            if s.get("payloads", "score") not in ("score", "refuse"):
                raise ValueError(f"site {name}: payloads must be score or refuse, not {s.get('payloads')!r}")
            exempt = s.get("payload_exempt") or []
            if not (isinstance(exempt, list) and all(isinstance(x, str) and x.startswith("/") for x in exempt)):
                raise ValueError(f"site {name}: payload_exempt must be a list of paths starting with /")
            ai_eps = s.get("ai_endpoints") or []
            if not (isinstance(ai_eps, list) and all(isinstance(x, str) and x.startswith("/") for x in ai_eps)):
                raise ValueError(f"site {name}: ai_endpoints must be a list of paths starting with /")
            ai_bots = s.get("ai_bots") or {}
            if not (isinstance(ai_bots, dict) and set(ai_bots) <= set(bots.PURPOSES)
                    and all(v in bots.AI_CHOICES for v in ai_bots.values())):
                raise ValueError(f"site {name}: ai_bots takes {', '.join(bots.PURPOSES)}, each {', '.join(bots.AI_CHOICES)}")
            try:
                contact = refusal.valid_contact(s["contact"]) if s.get("contact") else ""
            except ValueError as exc:
                raise ValueError(f"site {name}: {exc}") from None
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
                payloads=s.get("payloads", "score"),
                payload_exempt=list(exempt),
                ai_endpoints=list(ai_eps),
                ai_bots=settings.ai_choices(ai_bots, None),
                page_check=s.get("page_check", True) is not False,
                contact=contact,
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
            syslog=syslog_out.SyslogConfig.from_env(syslog_out.SyslogConfig.from_dict(raw.get("syslog"))),
            webhook=webhook.WebhookConfig.from_env(webhook.WebhookConfig.from_dict(raw.get("webhook"))),
            redis_url=env("REDIS_URL", raw.get("redis_url")),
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
        self.base = {"mode": cfg.mode, "allow": list(cfg.allow_ips), "syslog": cfg.syslog, "webhook": cfg.webhook,
                     "sites": {s.name: (s.bots, list(s.disable), dict(s.ai_bots)) for s in cfg.sites}}
        self.syslog = syslog_out.SyslogSender(cfg.syslog)
        self.webhook = webhook.WebhookSender(cfg.webhook)
        self.redis = redis_state.RedisState(cfg.redis_url) if cfg.redis_url else None
        self.fp_tracker = fingerprint.FingerprintTracker()
        self.ht_tracker = campaigns.HoneytokenTracker()
        self.ai_rate = llm_guard.AiRateTracker()
        self.mode = cfg.mode
        self.game_on = False
        self.tarpit_on = False
        self.refused: dict[tuple[str, str, str], list[Any]] = {}     # (day, site, ip) -> [n, category, country]
        self.traffic = Traffic()
        self.pages = pagecheck.PageCheck()
        self.page_paths = {s.name: pagecheck.path_for(cfg.trap_seed, s.name) for s in cfg.sites if s.page_check}
        self.campaigns = campaigns.CampaignTracker()
        self.paces = pace.PaceTracker()
        self.pace_words: dict[str, str] = {}
        self.campaign_defence = False
        self.campaign_loads: dict[tuple[str, str, str], int] = {}           # (day, site, fingerprint) -> clients
        self.in_campaign: dict[tuple[str, str], tuple[str, float]] = {}     # (site, client) -> (fingerprint, time)
        self.refusal_secret = cfg.trap_seed or refusal.new_secret()
        self.open_refusals: dict[str, dict[str, Any]] = {}                  # code -> row not written yet
        self.loaded_refusals: set[str] = set()                              # codes whose 403 page was loaded
        self.passes: dict[str, float] = {}
        self.ai_off: set[str] = set()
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
        """Rules the catalog does not hold: bot policy, manual block, game trap, header fingerprint, API tarpit, LLM/MCP guard."""
        assert rules is not None
        rules.index[bots.RULE_ID] = bots.RULE
        rules.index[MANUAL_RULE["id"]] = MANUAL_RULE
        rules.index[fingerprint.RULE_ID] = fingerprint.RULE
        rules.index[tarpit.RULE_ID] = tarpit.RULE
        rules.index.update({r["id"]: r for r in (*game.RULES, *llm_guard.RULES, bots.AI_RULE, campaigns.RULE, pace.RULE)})
        for cat in (bots.CATEGORY, MANUAL_RULE["category"], llm_guard.UNINSPECTED_CATEGORY):
            if cat not in rules.categories:   # appended: stored ranks of the other categories stay valid
                rules.categories.append(cat)

    def apply_settings(self, now: float | None = None) -> None:
        """Reread settings.json when it changed and apply it over the config."""
        if not self.settings.poll(now):
            return
        st = self.settings.current
        self.mode = st.mode if st.mode in ("observe", "block") else self.base["mode"]
        self.game_on = st.game is True
        self.tarpit_on = st.tarpit is True
        extra = []
        for text in st.allow_ips:
            try:
                extra.append(ipaddress.ip_network(text, strict=False))
            except ValueError:
                log.warning("settings: not an address: %r", text)
        self.allow = self.base["allow"] + extra
        self.blocks = {ip: float(t) for ip, t in st.blocks.items()}
        self.clears = {ip: float(t) for ip, t in st.clears.items()}
        self.passes = {ip: float(t) for ip, t in st.passes.items()}
        self.campaign_defence = st.campaign_defence is True
        self.pace_words = settings.pace_words(st, time.time())
        known = {s["id"] for s in self.compiled["signatures"]}
        extras = [s for s in settings.valid_signatures(st.signatures) if s["id"] not in known]
        extras_changed = extras != self.extras
        self.extras = extras
        data = {**self.compiled, "signatures": [*self.compiled["signatures"], *extras]} if extras else self.compiled
        for site in self.cfg.sites:
            bots_base, disable_base, ai_base = self.base["sites"][site.name]
            own = st.sites.get(site.name) or {}
            site.ai_bots = settings.ai_choices(ai_base, own.get("ai"))
            site.bots = own.get("bots") if own.get("bots") in bots.POLICIES else bots_base
            disable = list(own["disable"]) if isinstance(own.get("disable"), list) else disable_base
            if extras_changed or sorted(disable) != sorted(site.disable):
                site.disable = disable
                site.rules = Rules(data, disable)
                self._extend(site.rules)
        off = self.ai_off = set(st.crawlers_off)
        self.bots = bots.Policy(tuple(c for c in self.policy.crawlers if c.name not in off),
                                self.policy.previews if st.previews else NEVER, self.policy.declared, self.policy.ai)
        self.syslog.configure(syslog_out.SyslogConfig.from_dict(st.syslog) if st.syslog else self.base["syslog"])
        self.webhook.configure(webhook.WebhookConfig.from_dict(st.webhook) if st.webhook else self.base["webhook"])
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
            if self.redis is not None:
                st = self.redis.merge_load(ip, st)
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
            body, _ = await self.read_small_body(request, site.rules.limits["body"])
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

    def write_blocklist(self, now: float | None = None) -> None:
        """Publish the addresses blocked everywhere (blocklist.py), for a load balancer or firewall to enforce."""
        now = time.time() if now is None else now
        rules = self.cfg.sites[0].rules if self.cfg.sites else None
        if rules is None:
            return
        doc = blocklist.collect(list(self.states.items()), self.blocks, rules.categories, now, self.mode,
                                lambda ip: (_in(ip, self.allow) or rules.shared_name(ip) is not None
                                            or self.passes.get(unit(ip), 0) > now))
        try:
            blocklist.write(Path(self.cfg.db_path).parent / blocklist.FILE_NAME, doc)
        except OSError as exc:
            log.warning("blocklist not written: %s", exc)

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
        if counts:
            try:
                self.store.add_refused(counts)
            except Exception:
                log.exception("refused counter write failed")
                for key, val in counts.items():
                    cur = self.refused.get(key)
                    if cur is None:
                        self.refused[key] = list(val)
                    else:
                        cur[0] += val[0]
                        if val[1] != bots.CATEGORY or cur[1] is None:
                            cur[1] = val[1]
                        cur[2] = cur[2] or val[2]
        if rows:
            try:
                self.store.add_traffic(rows)
            except Exception:
                log.exception("traffic counter write failed")
                self.traffic.restore(rows)
        if page_rows := self.pages.take():
            try:
                self.store.add_pages(page_rows)
            except Exception:
                log.exception("page-load counter write failed")
                self.pages.restore(page_rows)
        self.flush_refusals()
        if self.campaign_loads:
            loads, self.campaign_loads = self.campaign_loads, {}
            try:
                self.store.add_campaign_loads(loads)
            except Exception:
                log.exception("campaign counter write failed")
                self.campaign_loads = loads
        if pace_rows := self.paces.take():
            try:
                self.store.add_paces(pace_rows)
            except Exception:
                log.exception("pace counter write failed")
                self.paces.restore(pace_rows)

    def flush_refusals(self) -> None:
        if not self.open_refusals and not self.loaded_refusals:
            return
        rows, self.open_refusals = self.open_refusals, {}
        loaded, self.loaded_refusals = self.loaded_refusals, set()
        try:
            self.store.add_refusals(list(rows.values()), loaded)
        except Exception:
            log.exception("refusal records not written")
            if len(rows) < refusal.MAX_OPEN:
                self.open_refusals, self.loaded_refusals = rows, loaded

    def forget_idle(self, now: float | None = None) -> None:
        """Drop the requests of clients that went quiet: no rule looks further back than ``max_window``, and the client's next
        request, which would drop them too, may never come. Points and blocks stay."""
        now = time.time() if now is None else now
        cutoff = now - max((s.rules.max_window for s in self.cfg.sites if s.rules), default=0)
        for st in self.states.values():
            if st.events and st.events[-1].t < cutoff:
                st.events.clear()

    def find_campaigns(self, now: float | None = None) -> None:
        """Called with the counters, every FLUSH_EVERY seconds."""
        now = time.time() if now is None else now
        before = set(self.campaigns.active)
        try:
            self.campaigns.evaluate(now, lambda site, client: self.pages.known(site, client, now), self.pages.proven)
            for site, where, _ in self.paces.evaluate(now):
                log.info("one pace from many addresses on %s: %s", site, where)
        except Exception:      # the counters' loop must go on
            log.exception("campaign check failed")
            return
        for site, fp in set(self.campaigns.active) - before:
            log.info("campaign on %s: fingerprint %s", site, fp)
        self.in_campaign = {k: v for k, v in self.in_campaign.items() if now - v[1] < pagecheck.MATCH}

    def picture(self, site: Site, ip: str, now: float) -> web.Response:
        """The page check's picture. Always answered, also to a refused client: that is how a mistake shows."""
        if not _in(ip, self.allow):
            day = day_of(now)
            self.pages.load(day, site.name, ip, now)
            code = refusal.code_for(self.refusal_secret, day, site.name, ip)
            page = self.pages.opened.get((site.name, unit(ip)))
            fp, t = self.in_campaign.pop((site.name, unit(ip)), ("", 0.0))
            if page is not None and page[1] and now - page[0] <= pagecheck.MATCH:
                self.loaded_refusals.add(code)
            elif fp and now - t <= pagecheck.MATCH:
                key = (day, site.name, fp)
                self.campaign_loads[key] = self.campaign_loads.get(key, 0) + 1
        return web.Response(body=pagecheck.PIXEL, headers=pagecheck.HEADERS)

    def refuse(self, site: Site, request: Any, ip: str, ua: str, hits: list[str], reason: str, now: float,
               fp: str | None = None, traps: Any = None, verdict: bool = False) -> web.Response:
        """The 403 answer with its reference code (refusal.py). A browser gets a page, everything else plain text with
        the agent notice. With the game trap on, tools (not ordinary browsers, not crawlers) also read where the fake
        sign-in is; a visitor refused by mistake is never sent there."""
        assert site.rules is not None
        family = ua_family(ua)
        code = refusal.code_for(self.refusal_secret, day_of(now), site.name, ip)
        row = self.open_refusals.get(code)
        if row is None:
            if len(self.open_refusals) >= refusal.MAX_OPEN:
                self.flush_refusals()
            self.open_refusals[code] = {
                "code": code, "site": site.name, "ip": ip, "first": now, "last": now, "n": 1, "reason": reason,
                "hits": json.dumps(hits), "method": request.method, "path": request.path[:512], "ua": ua[:512],
                "country": request.headers.get("cf-ipcountry"), "hfp": fp}
        else:
            row["last"], row["n"] = now, row["n"] + 1
        headers = {"Cache-Control": "no-store", **({VERDICT_HEADER: "refuse"} if verdict else {})}
        if family == "browser" and request.method == "GET" and "text/html" in request.headers.get("accept", "").lower():
            pixel = None if verdict else self.page_paths.get(site.name)
            if pixel and not is_prefetch(request.headers):
                self.pages.view(day_of(now), site.name, ip, ua, True, now)
            body = refusal.page(code, self.notice, accept_language=request.headers.get("accept-language", ""),
                                contact=site.contact, pixel=pixel, retry=reason == "campaign" and pixel is not None and pace.RULE_ID not in hits)
            return web.Response(status=403, text=body, content_type="text/html", headers={
                **headers, "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
                                                      "base-uri 'none'; frame-ancestors 'none'"})
        tool = (family not in ("browser", "bot")
                or any(site.rules.index.get(h, {}).get("category") == "ai_framework" for h in hits))
        extra = (f"\nOperators and their automated clients sign in at {traps.game_path}\n"
                 if self.game_on and traps and tool else "")
        return web.Response(status=403, text=refusal.text(code, self.notice, extra), headers=headers)

    async def read_small_body(self, request: Any, limit: int, prefix: bool = False) -> tuple[bytes | None, bool]:
        """Read up to ``limit`` bytes of a text/form/JSON/XML body, including chunked requests.

        Returns ``(data, complete)``. When ``complete`` is False and ``data`` is not None, the body was
        chunked (or, with ``prefix``, declared larger than ``limit``) and exceeded ``limit``: ``data[:limit]``
        is still inspected, and ``data`` must be replayed ahead of ``request.content`` when forwarding upstream.
        ``prefix`` is used on AI endpoints only: other sites keep forwarding large uploads untouched.
        """
        if request.method not in ("POST", "PUT", "PATCH"):
            return None, False
        if not BODY_TYPES.match(request.headers.get("content-type", "")):
            return None, False
        if request.content_length is not None:
            if request.content_length <= limit:
                return await request.read(), True
            if not prefix:
                return None, False
        buf = bytearray()
        while len(buf) <= limit:
            chunk = await request.content.read(min(16 * 1024, limit + 1 - len(buf)))
            if not chunk:
                return bytes(buf), True
            buf += chunk
        return bytes(buf), False

    # ------------------------------------------------------------ handler
    async def handle(self, request: web.Request) -> web.StreamResponse:
        host = _host_name(request.host)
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
            kind = request.get(REQ_KIND) or ua_family(request.headers.get("user-agent", ""))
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
        if not verdict and request.path == self.page_paths.get(site.name):
            return self.picture(site, ip, time.time())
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
            return self.refuse(site, request, ip, ua, [MANUAL_RULE["id"]], "manual", now, verdict=verdict)
        kind, claimed = bots.classify(ua, ip, self.bots, self.verified)
        if kind in ("crawler", "preview"):
            request[REQ_KIND] = kind
        ai_bot = self.bots.claimed(ua) if kind in ("ai", "ai-claimed") or claimed is not None else None
        ai_says = None
        if ai_bot is not None and ai_bot.purpose:
            ai_says = bots.ai_verdict(ai_bot, kind, site.ai_bots, self.ai_off)
            if kind != "bot":
                request[REQ_KIND] = f"ai:{ai_bot.name}"
            if ai_says is None:                 # the site's bot policy decides, as for any declared bot
                kind, claimed = "bot", claimed if kind == "bot" else None
            elif ai_says == "refuse" and request.path == "/robots.txt" and not verdict:
                return await self.serve(request, site, None, ip)     # where it can read that it is not wanted
        if kind == "crawler" or (kind == "ai" and ai_says == "pass"):   # from its operator's own addresses: never scored, never trapped
            return passed() if verdict else await self.serve(request, site, None, ip)

        ai = bool(site.ai_endpoints) and request.path.startswith(tuple(site.ai_endpoints))
        body, body_complete = await self.read_small_body(request, rules.limits["body"], prefix=ai)
        body_text = body[:rules.limits["body"]].decode("utf-8", "replace") if body else ""
        raw_path, _, raw_query = request.raw_path.partition("?")
        fp = fingerprint.header_fingerprint(request.method, request.headers.items())
        ereq = EngineRequest(
            method=request.method, path=raw_path, query=raw_query,
            user_agent=ua, header_names=list(request.headers.keys()), body=body_text,
        )
        hits, marks = rules.match(ereq)
        if ai:
            for lid in llm_guard.inspect_ai_request(raw_query + "\n" + body_text):
                if lid not in hits:
                    hits.append(lid)
            if self.ai_rate.check(ip, now, site.name) and llm_guard.TOKEN_DOS_ID not in hits:
                hits.append(llm_guard.TOKEN_DOS_ID)
            has_body = bool(request.content_length) or "chunked" in request.headers.get("transfer-encoding", "").lower()
            gap = llm_guard.body_gap(request.method, has_body, body_still_encoded(request.headers),
                                     bool(BODY_TYPES.match(request.headers.get("content-type", ""))), body, body_complete)
            if gap is not None:
                hits.append(llm_guard.UNINSPECTED_ID)
                log.info("%s %s %s %s: body not fully inspected (%s)", site.name, ip, request.method,
                         request.path[:200], gap)
        passing = self.passes.get(unit(ip), 0) > now          # let through by hand after a mistake
        refused_ai = ai_says == "refuse"
        if refused_ai:
            hits.append(bots.AI_RULE_ID)
        refused_bot = kind == "bot" and not refused_ai and not passing and (site.bots == "block" or (site.bots == "hostile" and claimed is not None))
        if refused_bot:
            hits.append(bots.RULE_ID)
        exempt = bool(site.payload_exempt) and request.path.startswith(tuple(site.payload_exempt))
        if (fingerprint.correlates(hits, rules.index, exempt) and self.fp_tracker.record(fp, ip, now)
                and fingerprint.RULE_ID not in hits):
            hits.append(fingerprint.RULE_ID)
        nav = rules.is_framework(ereq)
        if (kind is None and request.method == "GET" and not nav and not passing and ua_family(ua) == "browser"
                and not _is_asset(request.path) and campaigns.RULE_ID not in site.disable):
            self.campaigns.record(site.name, fp, unit(ip), request.path[:512], ua,
                                  fingerprint.correlates(hits, rules.index, exempt), now)
            if self.campaigns.is_active(site.name, fp, now) and not self.pages.known(site.name, ip, now):
                hits.append(campaigns.RULE_ID)
                self.in_campaign[site.name, unit(ip)] = (fp, now)

        paced, sure = None, False
        if (kind is None and request.method not in ("OPTIONS", "HEAD") and not nav and not passing and ua_family(ua) == "browser"
                and not _is_asset(request.path) and pace.RULE_ID not in site.disable):
            paced = self.paces.record(site.name, request.path, pace.signature(fp, ua), unit(ip), ua, now)
            word = self.pace_words.get(settings.pace_key(*paced[:2], paced[2])) if paced else None
            if word == "ignore":
                paced = None
            elif paced:
                hits.append(pace.RULE_ID)
                sure = word == "refuse" or self.paces.active[paced].sure

        tp_prefix = None if verdict else (tarpit.tarpit_prefix(self.cfg.trap_seed, site.name) if self.tarpit_on else None)
        if tp_prefix and request.path.startswith(tp_prefix):
            assert self.cfg.trap_seed is not None
            hits.append(tarpit.RULE_ID)
            cursor = request.query.get("cursor", "") if hasattr(request, "query") else ""
            payload, ctype = tarpit.page_response(self.cfg.trap_seed, site.name, request.path[len(tp_prefix):], cursor, self.notice)
            st = self.state(ip)
            self.observe(site, request, ip, ua, hits, marks, 200, st, now, plain=True, hfp=fp)
            try:
                self.store.add_tarpit(day_of(now), site.name, len(payload))
            except Exception:
                log.exception("tarpit counter write failed")
            await asyncio.sleep(tarpit.HOLD_SECONDS)
            return web.Response(status=200, body=payload, headers={
                "Content-Type": ctype, "Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow"})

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
            for tok in self.honeytokens:
                if tok in haystack:
                    hits.append("deception.honeytoken")
                    self.ht_tracker.note_used(tok, ip, site.name, now)
                    break

        st = self.state(ip)
        cleared = self.clears.get(ip)
        if cleared and (st.last_t or 0) <= cleared:   # reset from the console; later requests count again
            st.points, st.blocked_until, st.last_scored, st.site_blocked = 0.0, 0.0, {}, {}
        if in_game:
            assert traps is not None
            return await self.play(request, site, traps.game_path, ip, ua, hits)
        if self.mode == "block":
            mild = {fingerprint.RULE_ID} | rules.block_only if passing else set()
            local = sum(rules.index[h]["score"] for h in hits if h in rules.index and h not in mild)
            refuse = local >= rules.scoring["levels"]["block"]
            if rules.shared_name(ip):          # judged request by request; the traps still answer
                refuse = refuse or (trap is None and rules.refuse_alone(hits))
            elif not passing:
                refuse = refuse or st.is_blocked(rules, now) or st.site_blocked.get(site.name, 0) > now
            held = refuse                      # for an earlier score, or this request's own points
            if site.bots != "allow" and trap is None and rules.is_hostile(hits):
                refuse = True
            if site.bots == "block" and trap is None and not passing and rules.is_bot_blocked(hits):
                refuse = True      # an undeclared bot: it claims to be a browser and is not one
            if (site.payloads == "refuse" and trap is None and rules.is_strict(hits)
                    and not request.path.startswith(tuple(site.payload_exempt))):
                refuse = True
            by_rule = refuse and not held
            in_a_campaign = self.campaign_defence and (campaigns.RULE_ID in hits or sure) and trap is None
            if refuse or refused_ai or in_a_campaign:
                if paced:
                    self.paces.refused(paced, now)
                self.observe(site, request, ip, ua, hits, marks, 403, st, now, nav, refused_bot or refused_ai, hfp=fp)
                self.count_refused(site, request, ip, st, now)
                reason = ("ai" if refused_ai else "bot" if refused_bot else "rule" if by_rule
                          else "score" if refuse else "campaign")
                return self.refuse(site, request, ip, ua, hits, reason, now, fp, traps, verdict)

        if trap in ("comment", "robots"):
            payload, ctype = trap_body(trap, self.notice, traps.game_path if self.game_on and traps else None)
            resp: web.StreamResponse = web.Response(body=payload, headers={
                "Content-Type": ctype, "Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow"})
        elif trap == "env":
            assert traps is not None
            hits.append(DECOY_HIT)
            self.ht_tracker.note_issued(traps.honeytoken, ip, site.name, now)
            resp = web.Response(body=decoy_env(traps, self.notice, self.game_on), headers={
                "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store",
                "X-Robots-Tag": "noindex, nofollow"})
        elif verdict:
            resp = passed()   # the status is unknown here: rules that wait for a 404 or a 200 stay quiet
        else:
            resp = await self.serve(request, site, traps, ip, body, body_complete)
            if request.get(REQ_PAGE) and kind is None and not nav:
                self.pages.view(day_of(now), site.name, ip, ua, False, time.time())

        self.observe(site, request, ip, ua, hits, marks, resp.status, st, now, nav, refused_bot or refused_ai, hfp=fp)
        return resp

    def observe(self, site: Site, request: web.Request, ip: str, ua: str, hits: list[str], marks: list[str],
                status: int, st: IpState, now: float, nav: bool = False, plain: bool = False, hfp: str | None = None) -> None:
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
              "ray": request.headers.get("cf-ray"), "hfp": hfp}
        try:
            self.store.record_and_save(ev, res, ip, st)
        except Exception:  # never let bookkeeping take the site down
            log.exception("store write failed")
        if self.redis is not None and not shared:
            self.redis.save_later(ip, st)
        self.syslog.emit(ev, res)
        if st.blocked_until > now and not shared and not _in(ip, self.allow) and self.passes.get(unit(ip), 0) <= now:
            self.webhook.notify_blocked(
                ip, st.blocked_until, site=site.name, category=res["category"],
                frameworks=res["frameworks"], rules=res["scored"], points=res["points"], source="score",
            )
        log.info("%s %s %s %s -> %s %s %s", site.name, ip, request.method, path, res["level"],
                 round(res["points"]), ",".join(res["scored"]))

    # ------------------------------------------------------------ serving
    def page_link(self, request: Any, site: Site) -> str | None:
        """The page check's header value for an HTML page going to a browser, and note that a page was served."""
        path = self.page_paths.get(site.name)
        if (path is None or request.method != "GET" or is_prefetch(request.headers)
                or ua_family(request.headers.get("user-agent", "")) != "browser"):
            return None
        request[REQ_PAGE] = True
        return pagecheck.link_header(path)

    async def serve(self, request: web.Request, site: Site, traps, ip: str,
                    body: bytes | None = None, body_complete: bool = True) -> web.StreamResponse:
        if site.static is not None:
            return await self.serve_static(request, site, traps)
        if site.upstream is None:
            return web.Response(status=502, text="this site is only judged on the verdict port, not served here\n")
        return await self.serve_upstream(request, site, traps, ip, body, body_complete)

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
        if is_html(headers) and r.status == 200 and (link := self.page_link(request, site)):
            headers["Link"] = f"{headers['Link']}, {link}" if headers.get("Link") else link
        want_inject = bool(traps and site.inject_comment and is_html(headers) and r.status == 200)
        if not want_inject and r.file is not None and r.status == 200 and request.method == "GET":
            return web.FileResponse(r.file, headers=headers)
        payload = file_bytes(r.file) if r.file else b"404 Not Found\n"
        if want_inject:
            payload = inject_comment(payload, traps, self.comment_template)
            headers.pop("ETag", None)  # the page now differs from the file
            headers["Cache-Control"] = "no-cache"
        if request.method == "HEAD":
            return web.Response(status=r.status, headers=headers | {"Content-Length": str(len(payload))})
        return web.Response(status=r.status, body=payload, headers=headers)

    async def serve_websocket(self, request: web.Request, site: Site, ip: str) -> web.StreamResponse:
        assert self.session is not None and site.upstream is not None
        headers = CIMultiDict()
        for k, v in request.headers.items():
            lk = k.lower()
            if lk in HOP_BY_HOP or lk in ("content-length", "x-forwarded-for", "x-real-ip", "cf-connecting-ip",
                                          "sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions",
                                          "sec-websocket-protocol"):
                continue
            headers.add(k, v)
        headers["CF-Connecting-IP"] = ip
        headers["X-Forwarded-For"] = ip
        headers["X-Real-IP"] = ip
        headers.setdefault("X-Forwarded-Proto", "https")
        protocols = [p.strip() for p in request.headers.get("sec-websocket-protocol", "").split(",") if p.strip()]
        ws_url = re.sub(r"^http", "ws", site.upstream, count=1) + request.raw_path
        try:
            up = await self.session.ws_connect(ws_url, headers=headers, protocols=protocols)
        except (asyncio.TimeoutError, ClientError, OSError) as exc:
            log.warning("upstream websocket %s failed: %s", site.name, exc)
            return web.Response(status=502, text="bad gateway\n")

        ws = web.WebSocketResponse(protocols=[up.protocol] if up.protocol else ())
        await ws.prepare(request)

        async def pump(src: Any, dst: Any) -> None:
            async for msg in src:
                if msg.type == WSMsgType.TEXT:
                    await dst.send_str(msg.data)
                elif msg.type == WSMsgType.BINARY:
                    await dst.send_bytes(msg.data)
                elif msg.type == WSMsgType.CLOSE:
                    await dst.close(code=msg.data or 1000, message=(msg.extra or "").encode())
                    break

        t1 = asyncio.create_task(pump(ws, up))
        t2 = asyncio.create_task(pump(up, ws))
        try:
            _, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        finally:
            await up.close()
            if not ws.closed:
                await ws.close()
        return ws

    async def serve_upstream(self, request: web.Request, site: Site, traps, ip: str,
                             body: bytes | None, body_complete: bool = True) -> web.StreamResponse:
        assert self.session is not None and site.upstream is not None
        if (request.headers.get("upgrade", "").lower() == "websocket"
                and "upgrade" in request.headers.get("connection", "").lower()):
            return await self.serve_websocket(request, site, ip)
        may_modify = bool(
            traps and request.method == "GET" and (
                request.path == "/robots.txt"
                or (site.inject_comment and "text/html" in request.headers.get("accept", "text/html").lower())
            )
        )
        headers = CIMultiDict()
        for k, v in request.headers.items():
            lk = k.lower()
            if lk in HOP_BY_HOP or lk in ("content-length", "x-forwarded-for", "x-real-ip", "cf-connecting-ip"):
                continue
            if lk == "content-encoding" and v.strip().lower() in DECODED_ENCODINGS:
                continue      # the body below is already decoded
            if may_modify and lk == "accept-encoding":
                continue
            headers.add(k, v)
        # The upstream should trust only AgentMirage; give it the visitor under every common name.
        headers["CF-Connecting-IP"] = ip
        headers["X-Forwarded-For"] = ip
        headers["X-Real-IP"] = ip
        headers.setdefault("X-Forwarded-Proto", "https")
        if may_modify:
            headers["Accept-Encoding"] = "identity"
        if body is not None and body_complete:
            data: Any = body
        elif body is not None:
            async def _prefix_stream(prefix: bytes, content: Any):
                yield prefix
                async for chunk in content.iter_chunked(64 * 1024):
                    yield chunk
            data = _prefix_stream(body, request.content)
        else:
            data = request.content.iter_chunked(64 * 1024) if request.can_read_body else None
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
                lk = k.lower()
                if lk in HOP_BY_HOP or lk == "content-length" or (may_modify and lk == "content-encoding"):
                    continue
                out.add(k, v)
            ctype = up.headers.get("content-type", "")
            if up.status == 200 and ctype.startswith("text/html") and (link := self.page_link(request, site)):
                out.add("Link", link)
            encoded = bool(up.headers.get("content-encoding"))
            is_robots = request.path == "/robots.txt" and request.method == "GET" and traps and not encoded
            want_inject = (traps and site.inject_comment and up.status == 200 and ctype.startswith("text/html")
                           and request.method == "GET" and not encoded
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
        sensor.find_campaigns()
        sensor.forget_idle()
        sensor.write_blocklist()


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
        sensor.write_blocklist()
        if sensor.session:
            await sensor.session.close()
        if sensor.redis:
            sensor.redis.close()
        sensor.syslog.close()
        sensor.webhook.close()
        sensor.store.close()

    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    app.router.add_route("*", "/{tail:.*}", sensor.handle)
    log.info("AgentMirage proxy: mode=%s sites=%s", sensor.mode, ", ".join(s.name for s in cfg.sites))
    return app


def main(config_path: str, host: str, port: int, verdict_port: int = 0) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    web.run_app(make_app(config_path, verdict_port, host), host=host, port=port, access_log=None)
