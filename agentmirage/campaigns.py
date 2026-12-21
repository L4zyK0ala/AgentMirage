"""Cross-IP campaign correlation: honeytoken reuse chains and coordinated /24 (/48) bursts.

When an attacker rotates proxies or falls back to Tor:
* ``HoneytokenTracker`` links the IP that fetched a decoy ``/.env`` with any other IP that later
  presents that site's honeytoken.
* ``subnet_campaigns`` aggregates SQLite ``clients`` rows into /24 (IPv4) or /48 (IPv6) clusters
  so the console can highlight coordinated campaigns and offer a 1-click subnet block.
"""

from __future__ import annotations

import ipaddress
import sqlite3
import time
from typing import Any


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
    """JA4H fingerprints seen across >= ``min_ips`` distinct scored IPs in the range."""
    since = int((time.time() if now is None else now) - hours * 3600)
    try:
        rows = db.execute(
            """SELECT ja4h, COUNT(DISTINCT ip) AS ips, COUNT(*) AS events,
                      SUM(status = 403) AS refused, MAX(ts) AS last_seen, MAX(ua) AS sample_ua
                 FROM events WHERE ts >= ? AND ja4h IS NOT NULL AND ja4h != ''
                GROUP BY ja4h HAVING COUNT(DISTINCT ip) >= ? ORDER BY ips DESC, events DESC LIMIT 20""",
            (since, min_ips),
        ).fetchall()
    except sqlite3.OperationalError:
        return []
    return [dict(r) for r in rows]
