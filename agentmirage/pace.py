"""Many addresses, one pace: a collector that queries one endpoint through a pool of addresses.

Such a collector can drive a real browser from home connections, so its headers, its page loads and the reputation of its
addresses all look right. What it cannot easily hide is that one program holds the clock: every address asks the same
endpoint again after the same few seconds, while people read the answer, think, and mostly ask once.

``PaceTracker`` groups the calls of one endpoint by client signature (User-Agent plus header fingerprint) and compares the
time between two calls of the same address. A group is a collector when

* at least MIN_CLIENTS addresses called again, and
* MIN_STEADY of the gaps lie close to the group's median, and
* the other visitors of the same endpoint do NOT keep that pace. A page that polls by itself every 15 seconds makes
  everybody look steady; without enough other visitors to compare with, nothing is concluded.

A recognised collector is refused by behaviour, not as a signature: an address is caught when it calls again at the pace
(its first call passes), so another visitor with the same browser is left alone.
"""

from __future__ import annotations

import hashlib
import re
from bisect import bisect_left, bisect_right
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from statistics import median
from typing import Any

from .store import day_of

RULE_ID = "client.same_pace"
RULE: dict[str, Any] = {
    "id": RULE_ID, "scope": "site", "category": "fake_browser", "score": 0, "confidence": "medium", "sources": ["AD"],
    "owasp": ["OAT-011"],
    "note": "One of many addresses with the same browser signature that query one endpoint at the same pace, a pace the "
            "endpoint's other visitors do not have. Adds no points. Refused only when the campaign defence is on.",
}
WINDOW = 3600.0            # seconds of calls looked at
HOLD = 6 * 3600.0          # a collector stays known this long after it last looked like one
CAUGHT = 3600.0            # an address that kept the pace stays caught this long
MIN_CLIENTS = 20           # addresses that called again
MIN_STEADY = 0.8           # share of the gaps near the group's median
NEAR = (0.6, 1.6)          # what "near" means, as multiples of the median
SLOWEST, FASTEST = 180.0, 2.0      # a median outside this is not a pace: a burst belongs to one page, a long gap to nothing
MAX_GAP = 900.0            # a longer silence is a new visit
MIN_OTHERS = 20            # gaps of other visitors needed for the comparison
MAX_OTHERS = 0.4           # share of those that may lie at the same pace

_ID = re.compile(r"\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|[0-9a-fA-F]{16,}")


def endpoint(path: str) -> str:
    """The path with identifiers taken out: ``/api/offers/1234`` -> ``/api/offers/*``."""
    return "/".join("*" if _ID.fullmatch(p) else p for p in path.split("/"))[:200]


def signature(fp: str, ua: str) -> str:
    """One browser build with one set of headers."""
    return hashlib.sha256(f"{fp}|{ua}".encode()).hexdigest()[:12]


@dataclass
class Group:
    ua: str
    calls: deque[tuple[float, str, float | None]] = field(default_factory=lambda: deque(maxlen=5000))   # (time, client, gap)
    last: OrderedDict[str, float] = field(default_factory=OrderedDict)                                  # client -> last call

    def gaps(self) -> list[float]:
        return [g for _, _, g in self.calls if g is not None]


@dataclass
class Found:
    """A recognised collector."""
    ua: str
    until: float
    low: float
    high: float
    pace: float
    steady: float
    others: float              # the median gap of the endpoint's other visitors
    caught: OrderedDict[str, float] = field(default_factory=OrderedDict)      # client -> last call at the pace
    day: str = ""
    today: set[str] = field(default_factory=set)                               # clients already counted today


def _share(sorted_gaps: list[float], low: float, high: float) -> float:
    return (bisect_right(sorted_gaps, high) - bisect_left(sorted_gaps, low)) / len(sorted_gaps) if sorted_gaps else 0.0


class PaceTracker:
    """Fed with every call (not preflights, not static files) of clients that claim to be a browser."""

    def __init__(self, max_groups: int = 5000, max_clients: int = 20000):
        self.max_groups = max_groups
        self.max_clients = max_clients
        self.groups: OrderedDict[tuple[str, str, str], Group] = OrderedDict()      # (site, endpoint, signature)
        self.active: dict[tuple[str, str, str], Found] = {}
        self.rows: dict[tuple[str, str, str, str], dict[str, Any]] = {}            # (day, *key) -> figures not yet written

    def _count(self, key: tuple[str, str, str], f: Found, client: str, now: float, marked: bool) -> None:
        day = day_of(now)
        if f.day != day:
            f.day, f.today = day, set()
        row = self.rows.setdefault((day, *key), {"first": now, "last": now, "ips": 0, "calls": 0, "marked": 0, "refused": 0})
        row.update(ua=f.ua, pace=f.pace, low=f.low, high=f.high, others=f.others, first=min(row["first"], now), last=max(row["last"], now))
        if client not in f.today and len(f.today) < self.max_clients:
            f.today.add(client)
            row["ips"] += 1
        row["calls"] += 1
        row["marked"] += marked

    def refused(self, key: tuple[str, str, str], now: float) -> None:
        """The call just recorded was answered with 403."""
        if row := self.rows.get((day_of(now), *key)):
            row["refused"] += 1

    def take(self) -> dict[tuple[str, str, str, str], dict[str, Any]]:
        rows, self.rows = self.rows, {}
        return rows

    def restore(self, rows: dict[tuple[str, str, str, str], dict[str, Any]]) -> None:
        for key, r in rows.items():
            cur = self.rows.get(key)
            self.rows[key] = r if cur is None else {**cur, "first": r["first"], **{k: cur[k] + r[k] for k in ("ips", "calls", "marked", "refused")}}

    def record(self, site: str, path: str, signature: str, client: str, ua: str, now: float) -> tuple[str, str, str] | None:
        """Note one call. Returns the collector's key when this call is one of its own."""
        key = (site, endpoint(path), signature)
        g = self.groups.get(key)
        if g is None:
            g = self.groups[key] = Group(ua[:512])
            while len(self.groups) > self.max_groups:       # the group quiet for longest goes first
                self.groups.popitem(last=False)
        self.groups.move_to_end(key)
        before = g.last.pop(client, None)
        g.last[client] = now
        while len(g.last) > self.max_clients:
            g.last.popitem(last=False)
        gap = now - before if before is not None and 0 <= now - before <= MAX_GAP else None
        # two calls within a second or so are one page asking twice, not a second visit to the endpoint
        g.calls.append((now, client, gap if gap is not None and gap >= FASTEST / 2 else None))
        found = self.active.get(key)
        if found is None or found.until <= now:
            return None
        mine = gap is not None and found.low <= gap <= found.high or now - found.caught.get(client, -1e18) <= CAUGHT
        self._count(key, found, client, now, mine)
        if mine:
            found.caught[client] = now
            found.caught.move_to_end(client)
            while len(found.caught) > self.max_clients:
                found.caught.popitem(last=False)
            return key
        return None

    def evaluate(self, now: float) -> list[tuple[str, str, str]]:
        """Look at the last hour again; returns the collectors seen for the first time."""
        self.active = {k: f for k, f in self.active.items() if f.until > now}
        by_endpoint: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
        for key in list(self.groups):
            g = self.groups[key]
            while g.calls and g.calls[0][0] < now - WINDOW:
                g.calls.popleft()
            while g.last and next(iter(g.last.values())) < now - WINDOW:
                g.last.popitem(last=False)
            if g.calls:
                by_endpoint.setdefault(key[:2], []).append(key)
            else:
                del self.groups[key]
        new = []
        for keys in by_endpoint.values():
            for key in keys:
                g = self.groups[key]
                if len(g.calls) < 2 * MIN_CLIENTS:
                    continue
                gaps = sorted(g.gaps())
                if len({c for _, c, gap in g.calls if gap is not None}) < MIN_CLIENTS:
                    continue
                pace = median(gaps)
                low, high = NEAR[0] * pace, NEAR[1] * pace
                steady = _share(gaps, low, high)
                if not FASTEST <= pace <= SLOWEST or steady < MIN_STEADY:
                    continue
                others = sorted(x for k in keys if k != key for x in self.groups[k].gaps())
                if len(others) < MIN_OTHERS or _share(others, low, high) > MAX_OTHERS:
                    continue
                old = self.active.get(key)
                if old is None:
                    new.append(key)
                f = self.active[key] = Found(g.ua, now + HOLD, low, high, pace, steady, median(others))
                if old is not None:
                    f.caught, f.day, f.today = old.caught, old.day, old.today
                else:                                  # what gave it away counts too
                    for at, client, _ in g.calls:
                        self._count(key, f, client, at, False)
        return new
