"""MirageNet: Privacy-preserving, opt-in community threat intelligence exchange.

Exports an anonymized JSON intelligence bundle containing ONLY:
* Approved AI framework User-Agent markers (``feed.*`` rules),
* Distributed JA4H fingerprints observed across >= 5 distinct scored IPs,
* Aggregate rule-trigger counts.

Visitor IP addresses, site hostnames, request paths, and query strings are NEVER included.
Instances can also subscribe to a community bundle URL so new AI framework markers surface
on the console's Proposals page for human approval.
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
import time
from typing import Any

from . import __version__, campaigns, settings


def export_bundle(db: sqlite3.Connection, st: settings.Settings, *, hours: int = 168,
                  now: float | None = None) -> dict[str, Any]:
    """Build an anonymized community intelligence bundle safe to share publicly."""
    now = time.time() if now is None else now
    since = int(now - hours * 3600)

    # 1. Approved custom framework markers (already vetted by the operator)
    markers = [
        {"value": s["value"], "framework": s["framework"], "confidence": "medium", "op": s["op"]}
        for s in settings.valid_signatures(st.signatures)
    ]

    # 2. Rotating-IP JA4H fingerprints (only fingerprints seen across >= 5 distinct IPs; no IPs exported!)
    fp_clusters = [
        {"ja4h": c["ja4h"], "distinct_ips": c["ips"], "events": c["events"]}
        for c in campaigns.fingerprint_clusters(db, hours=hours, min_ips=5, now=now)
    ]

    # 3. Aggregate rule counts (no IPs, no sites, no paths)
    rule_counts = {
        r["rule"]: r["n"]
        for r in db.execute(
            """SELECT value AS rule, COUNT(*) AS n FROM events, json_each(events.scored)
                WHERE ts >= ? GROUP BY value ORDER BY n DESC LIMIT 50""",
            (since,),
        )
    }

    return {
        "schema": "agentmirage.community/v1",
        "generated_at": dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "version": __version__,
        "window_hours": hours,
        "privacy": "no_ips_no_sites_no_paths",
        "markers": markers,
        "ja4h_botnets": fp_clusters,
        "rule_counts": rule_counts,
    }


def parse_community_bundle(body: bytes) -> list[dict[str, str]]:
    """Extract User-Agent marker rows from a ``agentmirage.community/v1`` JSON bundle for ``feeds.py``."""
    doc = json.loads(body.decode("utf-8", "replace"))
    if not isinstance(doc, dict):
        return []
    out: list[dict[str, str]] = []
    for m in doc.get("markers") or []:
        if not isinstance(m, dict) or not m.get("value"):
            continue
        out.append({
            "value": str(m["value"]),
            "confidence": str(m.get("confidence") or "medium").lower(),
            "framework": str(m.get("framework") or ""),
            "source": "MirageNet",
        })
    return out
