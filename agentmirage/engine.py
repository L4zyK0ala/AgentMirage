"""Reference detection engine.

edge/src/engine.js is a line-for-line port of this module; both run the shared
vectors in agentmirage/rules/test_vectors.yaml so they cannot drift apart. Keep the two in
step: change one, change the other, then run `make test`.
"""

from __future__ import annotations

import ipaddress
import re
from collections import deque
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable

ASSET_RE = re.compile(
    r"\.(css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|pdf)$",
    re.IGNORECASE | re.ASCII,
)

# Order matters: the first family whose pattern matches wins.
UA_FAMILY_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("scanner", re.compile(
        r"sqlmap|nikto|nmap|gobuster|fuzz faster|nuclei|masscan|zgrab|wpscan|feroxbuster|wfuzz|hexstrike|cyberstrike|\bdirb\b|skipfish|w3af|arachni|wapiti|commix|xsstrike|dalfox|joomscan|droopescan|nessus",
        re.IGNORECASE | re.ASCII)),
    ("headless", re.compile(r"headlesschrome|phantomjs|puppeteer|playwright", re.IGNORECASE | re.ASCII)),
    ("aws", re.compile(r"aws-sdk|boto3|botocore|aws-cli", re.IGNORECASE | re.ASCII)),
    ("curl", re.compile(r"^curl/", re.IGNORECASE | re.ASCII)),
    ("wget", re.compile(r"^wget/", re.IGNORECASE | re.ASCII)),
    ("python", re.compile(r"python-requests|python-urllib|python-httpx|aiohttp|^python/", re.IGNORECASE | re.ASCII)),
    ("go", re.compile(r"go-http-client|^go-resty", re.IGNORECASE | re.ASCII)),
    ("node", re.compile(r"node-fetch|axios/|undici|^node/|^node\.js", re.IGNORECASE | re.ASCII)),
    ("java", re.compile(r"^java/|apache-httpclient|okhttp", re.IGNORECASE | re.ASCII)),
    ("ruby", re.compile(r"^ruby|faraday", re.IGNORECASE | re.ASCII)),
    ("php", re.compile(r"guzzlehttp|^php", re.IGNORECASE | re.ASCII)),
    ("bot", re.compile(r"bot\b|crawler|spider|slurp|bingpreview|facebookexternalhit", re.IGNORECASE | re.ASCII)),
    ("browser", re.compile(r"^mozilla/5\.0 .*(chrome|firefox|safari|edg)/", re.IGNORECASE | re.ASCII)),
]

_PCT_RE = re.compile(r"(?:%[0-9a-fA-F]{2})+")


@lru_cache(maxsize=2048)          # asked several times per request, and most visitors share a few hundred User-Agents
def ua_family(ua: str) -> str:
    if not ua or not ua.strip():
        return "empty"
    for fam, rx in UA_FAMILY_RULES:
        if rx.search(ua):
            return fam
    return "other"


def _pct_decode_once(s: str) -> str:
    def repl(m: re.Match[str]) -> str:
        raw = bytes(int(m.group(0)[i + 1:i + 3], 16) for i in range(0, len(m.group(0)), 3))
        return raw.decode("utf-8", errors="replace")
    return _PCT_RE.sub(repl, s)


def pct_decode(s: str) -> str:
    """Decode percent-escapes, twice at most (catches double encoding)."""
    once = _pct_decode_once(s)
    return _pct_decode_once(once) if _PCT_RE.search(once) else once


@dataclass
class Request:
    method: str = "GET"
    path: str = "/"
    query: str = ""                       # without the leading "?"
    user_agent: str = ""
    header_names: list[str] = field(default_factory=list)
    body: str = ""                        # small text/form bodies only


def features(req: Request, limits: dict[str, int]) -> dict[str, str]:
    path = req.path[: limits["path"]]
    query = req.query[: limits["query"]]
    params = pct_decode(path) + "?" + pct_decode(query.replace("+", " "))
    if req.body:
        params += "\n" + pct_decode(req.body[: limits["body"]].replace("+", " "))
    return {
        "user_agent": req.user_agent[: limits["user_agent"]],
        "path": path,
        "query": query,
        "params": params,
        "header_names": "\n".join(sorted(h.lower() for h in req.header_names)),
    }


class Rules:
    """Compiled rule set built from the JSON the catalog compiler writes."""

    def __init__(self, data: dict[str, Any], disabled: Iterable[str] = ()):
        off = set(disabled)
        self.data = data
        self.limits = data["limits"]
        self.scoring = data["scoring"]
        self.hostile = set(data["hostile_rules"])
        self.block_only = set(data.get("block_rules") or [])
        self.strict = set(data.get("strict_rules") or [])
        self.shared = data["shared_addresses"]
        self.shared_nets = [(ipaddress.ip_network(n["cidr"]), n["name"]) for n in self.shared["networks"]]
        self.categories: list[str] = data["categories"]
        self.signatures: list[tuple[dict[str, Any], Any]] = []
        for sig in data["signatures"]:
            if sig["id"] in off:
                continue
            if sig["op"] == "regex":
                flags = re.ASCII | (re.IGNORECASE if sig["ci"] else 0)
                matcher: Any = re.compile(sig["value"], flags)
            else:
                matcher = sig["value"].lower() if sig["ci"] else sig["value"]
            self.signatures.append((sig, matcher))
        self.behaviors = [b for b in data["behaviors"] if b["id"] not in off]
        ft = data.get("framework_traffic") or {}
        self.fw_headers = set(ft.get("header_names") or [])
        self.fw_params = set(ft.get("query_params") or [])
        self.fw_prefixes = tuple(ft.get("path_prefixes") or [])
        self.max_window = max([b["params"]["window_seconds"] for b in self.behaviors] or [60])
        self.index: dict[str, dict[str, Any]] = {r["id"]: r for r in data["signatures"]}
        self.index.update({b["id"]: b for b in self.behaviors})
        for name in ("html_comment_trap", "robots_trap", "honeytoken"):
            rule = dict(data["deception"][name])
            rule["id"] = f"deception.{name}"
            self.index[rule["id"]] = rule

    def shared_name(self, ip: str) -> str | None:
        """Whose shared address this is (many unrelated clients behind it), or None for an ordinary one."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return next((name for net, name in self.shared_nets if addr in net), None)

    def refuse_alone(self, hits: Iterable[str]) -> bool:
        """Block mode verdict for one request from a shared address, from its own hits only."""
        ids = set(hits)
        return (not ids.isdisjoint(self.shared["refuse_rules"])
                or sum(self.index[h]["score"] for h in ids if h in self.index) >= self.shared["refuse_at"])

    def is_hostile(self, hits: Iterable[str]) -> bool:
        """On a site with ``bots: hostile`` or ``block``: an attack tool, or a request no client of the site has a reason to make."""
        return not self.hostile.isdisjoint(hits)

    def is_bot_blocked(self, hits: Iterable[str]) -> bool:
        """On a site with ``bots: block``: an undeclared bot (it claims to be a browser and is not one)."""
        return not self.block_only.isdisjoint(hits)

    def is_strict(self, hits: Iterable[str]) -> bool:
        """On a site with ``payloads: refuse``: an attack payload, refused on the first request."""
        return not self.strict.isdisjoint(hits)

    def is_framework(self, req: Request) -> bool:
        """A request the browser or the site's framework made on its own (prefetch, data fetch)."""
        if self.fw_prefixes and req.path.startswith(self.fw_prefixes):
            return True
        if self.fw_headers and any(h.lower() in self.fw_headers for h in req.header_names):
            return True
        if self.fw_params and req.query:
            keys = {part.split("=", 1)[0] for part in req.query.split("&")}
            return not keys.isdisjoint(self.fw_params)
        return False

    def match(self, req: Request) -> tuple[list[str], list[str]]:
        """Signature ids that match, and the marks they set."""
        f = features(req, self.limits)
        hits: list[str] = []
        marks: list[str] = []
        family = ua_family(req.user_agent)
        names: set[str] | None = None
        for sig, m in self.signatures:
            if sig.get("ua_families") and family not in sig["ua_families"]:
                continue
            text = f[sig["field"]]
            op = sig["op"]
            if op == "missing_header":
                # Only when the header names are known: a log line or a bare test request has none, and a real
                # request always has at least Host.
                if names is None:
                    names = set(f["header_names"].split("\n")) - {""}
                ok = bool(names) and m not in names
            elif op == "regex":
                ok = m.search(text) is not None
            else:
                if sig["ci"]:
                    text = text.lower()
                ok = (op == "contains" and m in text) or (op == "equals" and text == m) or (
                    op == "prefix" and text.startswith(m))
            if ok:
                hits.append(sig["id"])
                for mark in sig.get("marks") or []:
                    if mark not in marks:
                        marks.append(mark)
        return hits, marks


@dataclass
class Event:
    t: float
    path: str
    status: int
    family: str
    hits: list[str] = field(default_factory=list)
    marks: list[str] = field(default_factory=list)
    nav: bool = False                     # browser/framework prefetch (see catalog `framework_traffic`)


def _fam_match(want: str, fam: str) -> bool:
    return fam in ("headless", "browser") if want == "headless_or_browser" else fam == want


def _is_asset(path: str) -> bool:
    return ASSET_RE.search(path) is not None


def eval_behavior(b: dict[str, Any], events: list[Event]) -> bool:
    """Does behaviour rule `b` fire on the window ending at events[-1]?"""
    p = b["params"]
    now = events[-1].t
    w = [e for e in events if e.t >= now - p["window_seconds"]]
    if p.get("ignore_framework_traffic"):
        w = [e for e in w if not (e.nav and e.status < 400)]
    kind = b["kind"]
    cur = events[-1]

    if kind == "ua_family_mix":
        return len(w) >= p["min_requests"] and len({e.family for e in w}) >= p["min_families"]

    if kind == "status_ratio":
        if len(w) < p["min_requests"]:
            return False
        bad = sum(1 for e in w if e.status in p["statuses"])
        return bad / len(w) >= p["min_ratio"]

    if kind == "distinct_paths":
        return len({e.path for e in w}) >= p["min_distinct"]

    if kind == "mark_then_distinct_paths":
        for i, e in enumerate(w):
            if p["mark"] in e.marks:
                return len({x.path for x in w[i + 1:]}) >= p["min_distinct_after"]
        return False

    if kind == "errors_then_ok":
        if not (200 <= cur.status < 300):
            return False
        errs = sum(1 for e in w[:-1] if e.path == cur.path and 400 <= e.status < 500)
        return errs >= p["min_errors"]

    if kind == "ua_family_count":
        return sum(1 for e in w if e.family == p["family"]) >= p["min_requests"]

    if kind == "distinct_categories_hits":
        ids = {h for e in w for h in e.hits if h.startswith(p["prefix"])}
        return len(ids) >= p["min_distinct"]

    if kind == "paired_request":
        if not _fam_match(p["second_family"], cur.family) or cur.path in p["exclude_paths"]:
            return False
        for e in w[:-1]:
            if _fam_match(p["first_family"], e.family) and (not p["same_path"] or e.path == cur.path):
                return True
        return False

    if kind == "burst_pause":
        pts = [e.t for e in w if not _is_asset(e.path)]
        bursts: list[tuple[float, float, int]] = []          # (start, end, count)
        for t in pts:
            if bursts and t - bursts[-1][1] <= p["burst_gap_seconds"]:
                s, _, c = bursts[-1]
                bursts[-1] = (s, t, c + 1)
            else:
                bursts.append((t, t, 1))
        big = [x for x in bursts if x[2] >= p["min_burst_requests"]]
        cycles = sum(
            1 for a, nxt in zip(big, big[1:])
            if p["min_pause_seconds"] <= nxt[0] - a[1] <= p["max_pause_seconds"]
        )
        return cycles >= p["min_cycles"]

    raise ValueError(f"unknown behaviour kind {kind}")


class IpState:
    """Per-client sliding window plus decaying score."""

    MAX_EVENTS = 2000

    def __init__(self) -> None:
        self.events: deque[Event] = deque()
        self.points = 0.0
        self.last_t: float | None = None
        self.last_scored: dict[str, float] = {}
        self.category_rank: int | None = None
        self.frameworks: set[str] = set()
        self.blocked_until = 0.0
        self.site_blocked: dict[str, float] = {}      # site -> until: refused there only (a declared bot, proxy.py)

    def observe(self, rules: Rules, ev: Event, extra_hits: Iterable[str] = (),
                behaviors: bool = True, shared: bool = False) -> dict[str, Any]:
        """Score one request. ``behaviors=False`` skips the behaviour rules (a self-declared bot that a site refuses
        anyway: crawling fast is not an AI agent's pattern, and it would hide the ``bot`` label). ``shared=True`` (an
        address many clients use) keeps nothing from earlier requests except the 10-minute dedupe of records."""
        sc = rules.scoring
        if self.last_t is not None and ev.t > self.last_t:
            self.points *= 0.5 ** ((ev.t - self.last_t) / sc["half_life_seconds"])
        self.last_t = ev.t if self.last_t is None else max(self.last_t, ev.t)
        if shared:
            self.points, self.blocked_until, self.category_rank = 0.0, 0.0, None
            self.frameworks.clear()
            self.events.clear()

        ev.hits = list(dict.fromkeys([*ev.hits, *extra_hits]))
        self.events.append(ev)
        while self.events and (self.events[0].t < ev.t - rules.max_window or len(self.events) > self.MAX_EVENTS):
            self.events.popleft()

        window = list(self.events)
        hits = list(ev.hits)
        for b in rules.behaviors if behaviors and not shared else ():
            if eval_behavior(b, window):
                hits.append(b["id"])

        scored: list[str] = []
        own = 0.0          # points that count for this request only (rules with scope "site", which only proxy.py adds)
        for rid in hits:
            rule = rules.index.get(rid)
            if rule is None:
                continue
            prev = self.last_scored.get(rid)
            fresh = prev is None or ev.t - prev >= sc["dedupe_seconds"]
            if rule.get("scope") == "site":
                own += rule["score"]
            elif fresh or shared:
                self.points = min(self.points + rule["score"], 1000.0)
            if fresh:
                self.last_scored[rid] = ev.t
                scored.append(rid)
            rank = rules.categories.index(rule["category"])
            if self.category_rank is None or rank < self.category_rank:
                self.category_rank = rank
            if rule.get("framework"):
                self.frameworks.add(rule["framework"])

        level = level_for(rules, self.points + own)
        if level_for(rules, self.points) == "block" and not shared:
            self.blocked_until = max(self.blocked_until, ev.t + sc["block_seconds"])
        return {
            "points": round(self.points + own, 2),
            "level": level,
            "category": None if self.category_rank is None else rules.categories[self.category_rank],
            "frameworks": sorted(self.frameworks),
            "hits": hits,
            "scored": scored,
        }

    def is_blocked(self, rules: Rules, t: float) -> bool:
        """Block mode verdict: inside a block window, or at block level right now."""
        return t < self.blocked_until or level_for(rules, self.points_at(rules, t)) == "block"

    def points_at(self, rules: Rules, t: float) -> float:
        """Current points after decay, without recording an event."""
        if self.last_t is None or t <= self.last_t:
            return self.points
        return self.points * 0.5 ** ((t - self.last_t) / rules.scoring["half_life_seconds"])


def level_for(rules: Rules, points: float) -> str:
    lv = rules.scoring["levels"]
    for name in ("block", "suspect", "watch"):
        if points >= lv[name]:
            return name
    return "none"
