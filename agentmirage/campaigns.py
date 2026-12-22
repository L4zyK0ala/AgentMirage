"""Cross-IP campaign correlation: honeytoken reuse chains and coordinated /24 (/48) bursts.

When an attacker rotates proxies or falls back to Tor:
* ``HoneytokenTracker`` links the IP that fetched a decoy ``/.env`` with any other IP that later
  presents that site's honeytoken.
* ``subnet_campaigns`` aggregates SQLite ``clients`` rows into /24 (IPv4) or /48 (IPv6) clusters
  so the console can highlight coordinated campaigns and offer a 1-click subnet block.
* ``CampaignTracker`` recognises one collector behind many addresses while it runs; ``scraping_campaigns`` reads the
  same thing back from the recorded requests, as one row per campaign, for the console.

A collection campaign is many addresses with one header fingerprint, each asking for a page or two, almost never the
same page twice, nearly all in one part of the site. That alone also describes honest visitors who arrive from a search
engine with the same browser, so one more sign is required: either most of the requests triggered a strong rule, or
almost none of the clients loaded the page like a browser (pagecheck.py) on a site where that check is known to work.
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import time
from collections import Counter, deque
from collections.abc import Callable
from typing import Any

RULE_ID = "client.campaign"
RULE: dict[str, Any] = {
    "id": RULE_ID, "scope": "site", "category": "fake_browser", "score": 0, "confidence": "medium", "sources": ["AD"],
    "owasp": ["OAT-011"],
    "note": "Part of a collection campaign: many addresses share one header fingerprint, ask for a page or two each and "
            "do not load the pages like a browser. Adds no points. Refused only when the campaign defence is on.",
}
# The recorded requests that count as a campaign's. A fingerprint alone is not enough: an attack tool built on the same
# HTTP library shares it, and must never disappear from the lists behind the collector.
MEMBER = """(hits LIKE '%"client.spoofed_browser"%' OR hits LIKE '%"client.campaign"%') AND hits NOT LIKE '%"probe.%'
 AND hits NOT LIKE '%"scanner.%' AND hits NOT LIKE '%"payload.%' AND hits NOT LIKE '%"deception.%' AND hits NOT LIKE '%"bot.%'"""
WINDOW = 3600.0            # seconds of requests looked at
HOLD = 6 * 3600.0          # a campaign stays known this long after it last looked like one
MIN_IPS = 20
MAX_PER_IP = 3.0           # requests per address
MIN_DISTINCT = 0.8         # distinct paths / requests
MIN_SECTION = 0.8          # share of the requests in one part of the site
MIN_FLAGGED = 0.8          # share of the requests that triggered a strong rule, or else ...
MAX_LOADED = 0.05          # ... the share of clients that loaded the page


def subnet_of(ip: str) -> str | None:
    """/24 for IPv4, /48 for IPv6."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))


class HoneytokenTracker:
    """Track which IPs received a decoy ``/.env`` and detect cross-IP token reuse."""

    def __init__(self, ttl_seconds: float = 48 * 3600):
        self.ttl = ttl_seconds
        self._issued: dict[str, list[tuple[float, str]]] = {}   # token -> [(ts, ip), ...]
        self.chains: list[dict[str, Any]] = []

    def note_issued(self, token: str, ip: str, site: str, now: float) -> None:
        lst = self._issued.setdefault(token, [])
        cutoff = now - self.ttl
        lst[:] = [(t, a) for t, a in lst if t >= cutoff]
        if not any(a == ip for _, a in lst):
            lst.append((now, ip))

    def note_used(self, token: str, ip: str, site: str, now: float) -> list[str]:
        """Return any *other* IPs that previously fetched this honeytoken (cross-IP campaign link)."""
        cutoff = now - self.ttl
        issuers = [a for t, a in self._issued.get(token, ()) if t >= cutoff and a != ip]
        if issuers:
            self.chains.insert(0, {"t": now, "site": site, "used_by": ip, "fetched_by": issuers[:5]})
            del self.chains[100:]
        return issuers


def section(path: str) -> str:
    """The part of the site a path belongs to: ``/domain/example.com`` -> ``/domain/``."""
    first = path.lstrip("/").split("/", 1)
    return f"/{first[0]}/" if len(first) == 2 else "/"


class CampaignTracker:
    """Recognise a collection campaign while it runs. Fed with page requests of clients that claim to be a browser."""

    def __init__(self, max_groups: int = 5000, max_requests: int = 3000):
        self.max_groups = max_groups
        self.max_requests = max_requests
        self.groups: dict[tuple[str, str], deque[tuple[float, str, str, bool]]] = {}   # (time, client, path, flagged)
        self.uas: dict[tuple[str, str], str] = {}
        self.active: dict[tuple[str, str], float] = {}              # (site, fingerprint) -> until

    def record(self, site: str, fp: str, client: str, path: str, ua: str, flagged: bool, now: float) -> None:
        key = (site, fp)
        dq = self.groups.pop(key, None)
        if dq is None:
            dq = deque(maxlen=self.max_requests)
            while len(self.groups) >= self.max_groups:      # the group quiet for longest goes first
                old = next(iter(self.groups))
                del self.groups[old]
                self.uas.pop(old, None)
        self.groups[key] = dq
        self.uas[key] = ua
        dq.append((now, client, path, flagged))

    def evaluate(self, now: float, known: Callable[[str, str], bool], proven: Callable[[str, str], bool]) -> None:
        """Decide which groups are campaigns. ``known(site, client)``: it loaded a page like a browser;
        ``proven(site, ua)``: that check is known to work on this site with this kind of browser."""
        self.active = {k: t for k, t in self.active.items() if t > now}
        for key in list(self.groups):
            dq = self.groups[key]
            while dq and dq[0][0] < now - WINDOW:
                dq.popleft()
            if not dq:
                del self.groups[key]
                self.uas.pop(key, None)
                continue
            clients = {c for _, c, _, _ in dq}
            n = len(dq)
            if (len(clients) < MIN_IPS or n > MAX_PER_IP * len(clients)
                    or len({p for _, _, p, _ in dq}) < MIN_DISTINCT * n
                    or Counter(section(p) for _, _, p, _ in dq).most_common(1)[0][1] < MIN_SECTION * n):
                continue
            site = key[0]
            loaded = sum(known(site, c) for c in clients)
            if loaded > MAX_LOADED * len(clients):          # people, whatever else the group looks like
                self.active.pop(key, None)
                continue
            if sum(f for *_, f in dq) >= MIN_FLAGGED * n or proven(site, self.uas[key]):
                self.active[key] = now + HOLD

    def is_active(self, site: str, fp: str, now: float) -> bool:
        return self.active.get((site, fp), 0) > now


def scraping_campaigns(db: sqlite3.Connection, hours: int, now: float | None = None,
                       min_ips: int = MIN_IPS, until: float | None = None) -> list[dict[str, Any]]:
    """Collection campaigns among the recorded requests of the range (to ``until``), the most recent first."""
    now = time.time() if now is None else now
    until = int(now + 86400 if until is None else until)
    since = int(now - hours * 3600)
    try:
        rows = db.execute(
            """SELECT site, hfp, COUNT(DISTINCT ip) AS ips, COUNT(*) AS requests, SUM(status = 403) AS refused,
                      COUNT(DISTINCT path) AS paths, MIN(ts) AS first, MAX(ts) AS last, MAX(ua) AS ua
                 FROM events WHERE ts >= ? AND ts < ? AND hfp IS NOT NULL AND hfp != '' AND """ + MEMBER + """ GROUP BY site, hfp
               HAVING COUNT(DISTINCT ip) >= ? AND COUNT(*) <= 5 * COUNT(DISTINCT ip)
                  AND COUNT(DISTINCT path) >= 0.5 * COUNT(*) ORDER BY last DESC LIMIT 20""", (since, until, min_ips)).fetchall()
    except sqlite3.OperationalError:
        return []
    out = []
    for r in rows:
        c = dict(r)
        parts = Counter()
        for p in db.execute("SELECT path, COUNT(*) AS n FROM events WHERE ts >= ? AND ts < ? AND site = ? AND hfp = ? AND " + MEMBER + " GROUP BY path",
                            (since, until, c["site"], c["hfp"])):
            parts[section(p["path"])] += p["n"]
        c["section"], top = parts.most_common(1)[0]
        c["section_share"] = top / c["requests"]
        if c["section_share"] < 0.5:
            continue
        c["active"] = now - c["last"] < 3600
        c["loaded"] = _loaded(db, c["site"], c["hfp"], since)
        out.append(c)
    return out


def _loaded(db: sqlite3.Connection, site: str, hfp: str, since: int) -> int:
    """Clients of the campaign that loaded a page like a browser, that is, probable mistakes."""
    from .store import day_of
    try:
        a = db.execute("SELECT COALESCE(SUM(n), 0) AS n FROM campaign_loads WHERE day >= ? AND site = ? AND hfp = ?",
                       (day_of(since), site, hfp)).fetchone()["n"]
        b = db.execute("SELECT COUNT(*) AS n FROM refusals WHERE last >= ? AND site = ? AND hfp = ? AND loaded = 1",
                       (since, site, hfp)).fetchone()["n"]
    except sqlite3.OperationalError:      # a database from before these tables
        return 0
    return a + b


def one_campaign(db: sqlite3.Connection, site: str, hfp: str, hours: int, now: float | None = None) -> dict[str, Any] | None:
    """A campaign's details: the figures of ``scraping_campaigns`` plus countries, networks, hours, rules and pages."""
    now = time.time() if now is None else now
    since = int(now - hours * 3600)
    args = (since, site, hfp)
    where = "ts >= ? AND site = ? AND hfp = ? AND " + MEMBER
    r = db.execute(f"""SELECT COUNT(DISTINCT ip) AS ips, COUNT(*) AS requests, SUM(status = 403) AS refused,
                              COUNT(DISTINCT path) AS paths, MIN(ts) AS first, MAX(ts) AS last, MAX(ua) AS ua
                         FROM events WHERE {where}""", args).fetchone()  # noqa: S608
    if not r["requests"]:
        return None
    c = dict(r) | {"site": site, "hfp": hfp, "active": now - r["last"] < 3600, "loaded": _loaded(db, site, hfp, since)}
    c["countries"] = [(x["country"], x["n"]) for x in db.execute(
        f"""SELECT COALESCE(NULLIF(country, ''), '??') AS country, COUNT(DISTINCT ip) AS n FROM events WHERE {where}
             GROUP BY 1 ORDER BY n DESC LIMIT 8""", args)]  # noqa: S608
    ips = [x["ip"] for x in db.execute(f"SELECT DISTINCT ip FROM events WHERE {where}", args)]  # noqa: S608
    c["networks"] = len({subnet_of(ip) for ip in ips})
    parts, sample = Counter(), []
    for x in db.execute(f"SELECT path, COUNT(*) AS n, MAX(ts) AS t FROM events WHERE {where} GROUP BY path ORDER BY t DESC", args):  # noqa: S608
        parts[section(x["path"])] += x["n"]
        if len(sample) < 12:
            sample.append(x["path"])
    c["sections"], c["sample"] = parts.most_common(5), sample
    c["section"] = c["sections"][0][0]
    rules: Counter[str] = Counter()
    for x in db.execute(f"SELECT hits, COUNT(*) AS n FROM events WHERE {where} GROUP BY hits", args):  # noqa: S608
        for h in json.loads(x["hits"] or "[]"):
            rules[h] += x["n"]
    c["rules"] = rules.most_common(8)
    step = 3600 if c["last"] - c["first"] <= 48 * 3600 else 86400
    got = {x["b"]: (x["n"], x["refused"]) for x in db.execute(
        f"SELECT ts / {step} AS b, COUNT(*) AS n, SUM(status = 403) AS refused FROM events WHERE {where} GROUP BY b", args)}  # noqa: S608
    c["step"] = step
    c["timeline"] = [(b * step, *got.get(b, (0, 0))) for b in range(c["first"] // step, c["last"] // step + 1)][-48:]
    return c


def subnet_campaigns(db: sqlite3.Connection, hours: int = 24, min_ips: int = 3,
                     now: float | None = None) -> list[dict[str, Any]]:
    """Coordinated /24 (IPv4) or /48 (IPv6) subnets with >= ``min_ips`` suspect/blocked clients."""
    since = int((time.time() if now is None else now) - hours * 3600)
    rows = db.execute(
        """SELECT ip, points, max_level, category, country, last_seen
             FROM clients WHERE last_seen >= ? AND max_level IN ('suspect', 'block')""",
        (since,),
    ).fetchall()
    groups: dict[str, dict[str, Any]] = {}
    for r in rows:
        net = subnet_of(r["ip"])
        if not net:
            continue
        g = groups.setdefault(net, {"subnet": net, "ips": [], "blocked": 0, "max_points": 0.0,
                                    "categories": set(), "countries": set(), "last_seen": 0})
        g["ips"].append(r["ip"])
        if r["max_level"] == "block":
            g["blocked"] += 1
        g["max_points"] = max(g["max_points"], float(r["points"] or 0))
        if r["category"]:
            g["categories"].add(r["category"])
        if r["country"]:
            g["countries"].add(r["country"])
        g["last_seen"] = max(g["last_seen"], int(r["last_seen"] or 0))
    out = [
        {
            "subnet": g["subnet"],
            "count": len(g["ips"]),
            "blocked": g["blocked"],
            "sample_ips": sorted(g["ips"])[:5],
            "categories": sorted(g["categories"]),
            "countries": sorted(g["countries"]),
            "last_seen": g["last_seen"],
        }
        for g in groups.values() if len(g["ips"]) >= min_ips
    ]
    return sorted(out, key=lambda x: (-x["count"], -x["blocked"], x["subnet"]))


def fingerprint_clusters(db: sqlite3.Connection, hours: int = 24, min_ips: int = 3,
                         now: float | None = None) -> list[dict[str, Any]]:
    """Header fingerprints seen across >= ``min_ips`` distinct scored IPs in the range."""
    since = int((time.time() if now is None else now) - hours * 3600)
    try:
        rows = db.execute(
            """SELECT hfp, COUNT(DISTINCT ip) AS ips, COUNT(*) AS events,
                      SUM(status = 403) AS refused, MAX(ts) AS last_seen, MAX(ua) AS sample_ua
                 FROM events WHERE ts >= ? AND hfp IS NOT NULL AND hfp != ''
                GROUP BY hfp HAVING COUNT(DISTINCT ip) >= ? ORDER BY ips DESC, events DESC LIMIT 20""",
            (since, min_ips),
        ).fetchall()
    except sqlite3.OperationalError:
        return []
    return [dict(r) for r in rows]
