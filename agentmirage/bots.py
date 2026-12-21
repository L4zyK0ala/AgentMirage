"""Self-declared bots: verified crawlers pass everywhere, the rest is refused on sites with ``bots: block``.

A client declares itself a bot through its user agent ("…bot/2.1", "python-requests", "curl/8", an empty one).
The policy is ``rules/bots.yaml``:

* A crawler (Googlebot, bingbot, …) counts only from its operator's addresses. The admin container, which can
  reach the internet, keeps ``crawlers.json`` next to the database: the ranges each operator publishes (once a
  day) and addresses confirmed by reverse DNS (every few minutes, for the crawlers that publish none). The proxy has
  no way out and only reads that file. A verified crawler is never scored or trapped.
* Link previews (Telegram, WhatsApp, …) pass on the user agent alone and stay scored by their behaviour.
* Any other declared bot, including one that copies a crawler's user agent, gets the ``bot.declared`` hit on a site
  with ``bots: block``. It scores the block level at once: refused in block mode, recorded in observe mode. The
  address is then refused for 24 h on that site only: someone who once opened the site with curl must still be able
  to use the API next to it.
* ``bots: hostile`` is for APIs, whose real clients are programs too. curl, Python and an empty user agent pass; a
  client that copies a crawler's user agent, an attack tool and a probe (``hostile_rules`` in the catalog) do not.
  ``block`` refuses those too, on top of every declared bot.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import socket
import sqlite3
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .catalog import CatalogError, check_regex

log = logging.getLogger("agentmirage.bots")

POLICY_PATH = Path(__file__).parent / "rules" / "bots.yaml"
FILE_NAME = "crawlers.json"          # next to the database, shared by the proxy and the admin container
RULE_ID = "bot.declared"
CATEGORY = "bot"
POLICIES = ("allow", "hostile", "block")
RULE: dict[str, Any] = {
    "id": RULE_ID, "scope": "site", "category": CATEGORY, "score": 100, "confidence": "high", "sources": ["AD"],
    "note": "The user agent says it is automated and it is not a verified crawler or a link preview.",
}
RANGES_EVERY = 20 * 3600             # refresh the published ranges this often
RDNS_VALID = 7 * 86400               # a confirmed address stays good this long
RDNS_RETRY = 86400                   # a failed one is not looked up again before this
RDNS_PER_RUN = 50
MAX_RANGE_FILE = 5 * 1024 * 1024


@dataclass(frozen=True)
class Crawler:
    name: str
    user_agent: re.Pattern[str]
    ranges: tuple[str, ...] = ()
    rdns: tuple[str, ...] = ()


@dataclass(frozen=True)
class Policy:
    crawlers: tuple[Crawler, ...]
    previews: re.Pattern[str]
    declared: re.Pattern[str]

    @staticmethod
    def load(path: Path = POLICY_PATH) -> "Policy":
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}

        def rx(pattern: Any, where: str) -> re.Pattern[str]:
            if not isinstance(pattern, str) or not pattern:
                raise CatalogError(f"{where}: a regex is required")
            check_regex(pattern, where)
            return re.compile(pattern, re.IGNORECASE)

        crawlers = []
        for c in raw.get("crawlers") or []:
            name = c.get("name") or ""
            if not name or not (c.get("ranges") or c.get("rdns")):
                raise CatalogError(f"crawler {name!r}: a name and ranges or rdns are required")
            crawlers.append(Crawler(name, rx(c.get("user_agent"), f"crawler {name}"),
                                    tuple(c.get("ranges") or ()), tuple(s.lower().strip(".") for s in c.get("rdns") or ())))
        return Policy(tuple(crawlers), rx(raw.get("previews"), "previews"), rx(raw.get("declared"), "declared"))

    def claimed(self, ua: str) -> Crawler | None:
        return next((c for c in self.crawlers if c.user_agent.search(ua)), None)


class Verified:
    """The crawler addresses in ``crawlers.json``, reread when the file changes."""

    def __init__(self, path: Path | None, check_every: float = 30.0):
        self.path = path
        self.check_every = check_every
        self.nets: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}
        self.ips: dict[str, str] = {}          # address -> crawler, confirmed by reverse DNS
        self._mtime: float | None = None
        self._checked = 0.0

    def reload(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        if self.path is None or now - self._checked < self.check_every:
            return
        self._checked = now
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            return
        if mtime == self._mtime:
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            log.warning("could not read %s; keeping the last crawler list", self.path)
            return
        self._mtime = mtime
        self.nets = {name: [ipaddress.ip_network(n, strict=False) for n in nets]
                     for name, nets in (data.get("ranges") or {}).items()}
        self.ips = {ip: v["crawler"] for ip, v in (data.get("rdns") or {}).items() if v.get("until", 0) > now}

    def ok(self, name: str, ip: str) -> bool:
        if self.ips.get(ip) == name:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.nets.get(name, ()))


def classify(ua: str, ip: str, policy: Policy, verified: Verified) -> tuple[str | None, str | None]:
    """("crawler", name) for a verified crawler, ("preview", None) for a link preview, ("bot", name or None) for
    any other declared bot (name: the crawler it claims to be), (None, None) for everything else."""
    crawler = policy.claimed(ua)
    if crawler is not None:
        verified.reload()
        return ("crawler", crawler.name) if verified.ok(crawler.name, ip) else ("bot", crawler.name)
    if policy.previews.search(ua):
        return "preview", None
    if not ua.strip() or policy.declared.search(ua):
        return "bot", None
    return None, None


# ---------------------------------------------------------------------------- admin side: keeping the list

def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "AgentMirage crawler-range refresh"})
    with urllib.request.urlopen(req, timeout=20) as r:  # noqa: S310 (https URLs from bots.yaml)
        return r.read(MAX_RANGE_FILE + 1)


def prefixes(body: bytes) -> list[str]:
    """The networks in an operator's range file: the JSON Google, Bing, Apple, DuckDuckGo and OpenAI share, or plain
    text with one address or network per line (UptimeRobot). A line that is not a network is skipped."""
    text = body.decode("utf-8", "replace").lstrip("\ufeff")
    if text.lstrip().startswith("{"):
        items = [p.get("ipv4Prefix") or p.get("ipv6Prefix") for p in json.loads(text).get("prefixes") or []]
    else:
        items = [line.split("#", 1)[0].strip() for line in text.splitlines()]
    out = []
    for net in items:
        if not net:
            continue
        try:
            out.append(str(ipaddress.ip_network(net, strict=False)))
        except ValueError:
            continue
    return out


def _rdns(ip: str) -> str | None:
    """The reverse-DNS name of ``ip`` if that name resolves back to ``ip``, else None."""
    try:
        host = socket.gethostbyaddr(ip)[0].lower().rstrip(".")
        back = {a[4][0] for a in socket.getaddrinfo(host, None)}
    except (OSError, UnicodeError):
        return None
    return host if ip in back else None


def candidates(db_path: str, policy: Policy, since: float) -> list[tuple[str, str]]:
    """(address, crawler) pairs recorded lately as declared bots that claim a crawler checked by reverse DNS."""
    try:
        db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return []
    try:
        rows = db.execute("SELECT DISTINCT ip, ua FROM events WHERE ts >= ? AND hits LIKE ?",
                          (since, f'%"{RULE_ID}"%')).fetchall()
    except sqlite3.Error:
        return []
    finally:
        db.close()
    out = []
    for ip, ua in rows:
        c = policy.claimed(ua or "")
        if c is not None and c.rdns and (ip, c.name) not in out:
            out.append((ip, c.name))
    return out


def refresh(path: Path, policy: Policy, db_path: str | None = None, *, now: float | None = None,
            fetch: Callable[[str], bytes] = _fetch, rdns: Callable[[str], str | None] = _rdns,
            force: bool = False) -> dict[str, Any]:
    """Update ``crawlers.json``: published ranges when they are due, reverse DNS for new claimants. A range file
    that cannot be fetched keeps that crawler's previous list. Written atomically; returns the new content."""
    now = time.time() if now is None else now
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    ranges: dict[str, list[str]] = data.get("ranges") or {}
    checked: dict[str, float] = data.get("ranges_checked") or {}
    for c in policy.crawlers:
        last = checked.get(c.name)
        if not c.ranges or (not force and last is not None and now - last < RANGES_EVERY):
            continue
        nets: list[str] = []
        try:
            for url in c.ranges:
                body = fetch(url)
                if len(body) > MAX_RANGE_FILE:
                    raise ValueError("range file too large")
                nets += prefixes(body)
        except Exception as exc:  # noqa: BLE001 (network, JSON, size: keep the old list either way)
            log.warning("crawler ranges for %s not refreshed: %s", c.name, type(exc).__name__)
            continue
        if nets:
            ranges[c.name] = sorted(set(nets))
            checked[c.name] = now

    confirmed: dict[str, dict[str, Any]] = {ip: v for ip, v in (data.get("rdns") or {}).items()
                                            if v.get("until", 0) > now}
    failed: dict[str, float] = {ip: t for ip, t in (data.get("rdns_failed") or {}).items() if t > now}
    if db_path:
        by_name = {c.name: c for c in policy.crawlers}
        todo = [(ip, n) for ip, n in candidates(db_path, policy, now - 86400)
                if ip not in confirmed and ip not in failed][:RDNS_PER_RUN]
        for ip, name in todo:
            host = rdns(ip)
            if host and any(host == s or host.endswith("." + s) for s in by_name[name].rdns):
                confirmed[ip] = {"crawler": name, "host": host, "until": now + RDNS_VALID}
            else:
                failed[ip] = now + RDNS_RETRY

    out = {"updated": now, "ranges": ranges, "ranges_checked": checked, "rdns": confirmed, "rdns_failed": failed}
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(out, indent=1, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)
    return out
