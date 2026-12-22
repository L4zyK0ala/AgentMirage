"""Many addresses, one pace: a collector that queries one endpoint through a pool of addresses.

Such a collector can drive a real browser from home connections, so its headers, its page loads and the reputation of its
addresses all look right. What it cannot easily hide is that one program holds the clock: every address asks the same
endpoint again after the same few seconds, while people read the answer, think, and mostly ask once.

``PaceTracker`` groups the calls of one endpoint by User-Agent, and by User-Agent plus header fingerprint, and looks at the time
between two calls of the same address. The first grouping survives a cookie or a header that comes and goes; the second
finds a collector that borrowed a common User-Agent. A group keeps one pace when

* at least MIN_CLIENTS addresses called again, and
* MIN_STEADY of the gaps lie close to the group's median.

That alone proves nothing: a page that asks by itself every 15 seconds makes everybody look steady. So the group is compared
with the other visitors of the endpoint, of whom there must be enough:

* they do not keep that pace: a collector (``sure``).
* they do, but only because of other groups that keep one pace too: either a collector with several User-Agents, or a page
  that refreshes itself in some browsers and not in others. The numbers cannot tell, so the finding is shown and
  marked, and refused only after someone confirmed it in the console.

A collector is refused by behaviour, not as a signature: an address is caught when it calls again at the pace (its first
call passes), so another visitor with the same browser is left alone.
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


def ua_id(ua: str) -> str:
    """How a collector is named in the database and the settings: by its User-Agent."""
    return hashlib.sha256(ua[:512].encode()).hexdigest()[:12]


@dataclass
class Group:
    ua: str
    calls: deque[tuple[float, str, float | None]] = field(default_factory=lambda: deque(maxlen=5000))   # (time, client, gap)
    last: OrderedDict[str, float] = field(default_factory=OrderedDict)                                  # client -> last call

    def gaps(self) -> list[float]:
        return [g for _, _, g in self.calls if g is not None]


@dataclass
class Found:
    """A group that keeps one pace, on one endpoint."""
    ua: str
    until: float
    low: float
    high: float
    pace: float
    steady: float
    others: float                      # the median gap of the visitors it was compared with
    sure: bool = True                  # False: waits for someone's word, see the module's text
    members: set[str] | None = None    # the signatures that belong to it; None: everybody with this User-Agent
    caught: OrderedDict[str, float] = field(default_factory=OrderedDict)      # client -> last call at the pace
    day: str = ""
    today: set[str] = field(default_factory=set)                               # clients already counted today


Key = tuple[str, str, str]             # site, endpoint, ua_id


def _share(sorted_gaps: list[float], low: float, high: float) -> float:
    return (bisect_right(sorted_gaps, high) - bisect_left(sorted_gaps, low)) / len(sorted_gaps) if sorted_gaps else 0.0


def _steady(g: Group) -> tuple[float, float, float, float] | None:
    """(median, low, high, share) when the group keeps one pace."""
    if len(g.calls) < 2 * MIN_CLIENTS or len({c for _, c, gap in g.calls if gap is not None}) < MIN_CLIENTS:
        return None
    gaps = sorted(g.gaps())
    pace = median(gaps)
    low, high = NEAR[0] * pace, NEAR[1] * pace
    share = _share(gaps, low, high)
    return (pace, low, high, share) if FASTEST <= pace <= SLOWEST and share >= MIN_STEADY else None


class PaceTracker:
    """Fed with every call (not preflights, not static files) of clients that claim to be a browser."""

    def __init__(self, max_groups: int = 5000, max_clients: int = 20000):
        self.max_groups = max_groups
        self.max_clients = max_clients
        self.by_ua: OrderedDict[Key, Group] = OrderedDict()
        self.by_signature: OrderedDict[tuple[str, str, str, str], Group] = OrderedDict()      # (*Key, signature)
        self.active: dict[Key, Found] = {}
        self.rows: dict[tuple[str, str, str, str], dict[str, Any]] = {}            # (day, *Key) -> figures not yet written

    def _count(self, key: Key, f: Found, client: str, now: float, marked: bool) -> None:
        day = day_of(now)
        if f.day != day:
            f.day, f.today = day, set()
        row = self.rows.setdefault((day, *key), {"first": now, "last": now, "ips": 0, "calls": 0, "marked": 0, "refused": 0})
        row.update(ua=f.ua, pace=f.pace, low=f.low, high=f.high, others=f.others, sure=int(f.sure),
                   first=min(row["first"], now), last=max(row["last"], now))
        if client not in f.today and len(f.today) < self.max_clients:
            f.today.add(client)
            row["ips"] += 1
        row["calls"] += 1
        row["marked"] += marked

    def refused(self, key: Key, now: float) -> None:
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

    def _add(self, groups: OrderedDict[Any, Group], key: Any, client: str, ua: str, now: float) -> float | None:
        """Note one call in a group; returns the time since the client's last one there."""
        g = groups.get(key)
        if g is None:
            g = groups[key] = Group(ua[:512])
            while len(groups) > self.max_groups:       # the group quiet for longest goes first
                groups.popitem(last=False)
        groups.move_to_end(key)
        before = g.last.pop(client, None)
        g.last[client] = now
        while len(g.last) > self.max_clients:
            g.last.popitem(last=False)
        gap = now - before if before is not None and 0 <= now - before <= MAX_GAP else None
        # two calls within a second or so are one page asking twice, not a second visit to the endpoint
        g.calls.append((now, client, gap if gap is not None and gap >= FASTEST / 2 else None))
        return gap

    def record(self, site: str, path: str, sig: str, client: str, ua: str, now: float) -> Key | None:
        """Note one call. Returns the collector's key when this call is one of its own (``active[key].sure`` says how sure)."""
        key = (site, endpoint(path), ua_id(ua))
        gap = self._add(self.by_ua, key, client, ua, now)
        own_gap = self._add(self.by_signature, (*key, sig), client, ua, now)
        found = self.active.get(key)
        if found is None or found.until <= now or found.members is not None and sig not in found.members:
            return None
        if found.members is not None:
            gap = own_gap
        mine = gap is not None and found.low <= gap <= found.high or now - found.caught.get(client, -1e18) <= CAUGHT
        self._count(key, found, client, now, mine)
        if mine:
            found.caught[client] = now
            found.caught.move_to_end(client)
            while len(found.caught) > self.max_clients:
                found.caught.popitem(last=False)
            return key
        return None

    @staticmethod
    def _forget_old(groups: OrderedDict[Any, Group], now: float) -> None:
        for key in list(groups):
            g = groups[key]
            while g.calls and g.calls[0][0] < now - WINDOW:
                g.calls.popleft()
            while g.last and next(iter(g.last.values())) < now - WINDOW:
                g.last.popitem(last=False)
            if not g.calls:
                del groups[key]

    def evaluate(self, now: float) -> list[Key]:
        """Look at the last hour again; returns the collectors seen for the first time."""
        self.active = {k: f for k, f in self.active.items() if f.until > now}
        self._forget_old(self.by_ua, now)
        self._forget_old(self.by_signature, now)
        signatures: dict[Key, list[tuple[str, Group]]] = {}
        for (*ua_key, sig), g in self.by_signature.items():
            signatures.setdefault(tuple(ua_key), []).append((sig, g))
        # The parts of each endpoint: a User-Agent is one part, unless it keeps no pace and one of its signatures does.
        parts: dict[tuple[str, str], list[tuple[Key, str | None, Group, Any]]] = {}
        for key, g in self.by_ua.items():
            split = [] if (whole := _steady(g)) else [(key, sig, sg, _steady(sg)) for sig, sg in signatures.get(key, ())]
            parts.setdefault(key[:2], []).extend(split if any(p[3] for p in split) else [(key, None, g, whole)])
        new = []
        for units in parts.values():
            for key, sig, g, steady in units:
                if steady is None:
                    continue
                pace, low, high, share = steady
                for sure in (True, False):
                    others = sorted(x for _, _, o, their in units if o is not g and (sure or their is None) for x in o.gaps())
                    if len(others) >= MIN_OTHERS and _share(others, low, high) <= MAX_OTHERS:
                        if self._keep(key, sig, g, Found(g.ua, now + HOLD, low, high, pace, share, median(others), sure), now):
                            new.append(key)
                        break
        return new

    def _keep(self, key: Key, sig: str | None, g: Group, f: Found, now: float) -> bool:
        """Remember a finding; True when it is new."""
        f.members = None if sig is None else {sig}
        old = self.active.get(key)
        if old is not None:
            if old.sure and not f.sure:        # stays as it was found, until it runs out
                return False
            if old.sure == f.sure and f.members is not None:
                f.members = None if old.members is None else old.members | f.members
            f.caught, f.day, f.today = old.caught, old.day, old.today
        self.active[key] = f
        if old is None:                        # what gave it away counts too
            for at, client, _ in g.calls:
                self._count(key, f, client, at, False)
        return old is None
