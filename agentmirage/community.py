"""MirageNet: Privacy-preserving, opt-in community threat intelligence exchange.

Exports an anonymized JSON intelligence bundle containing ONLY:
* Approved AI framework User-Agent markers (``feed.*`` rules),
* HTTP header fingerprints (``fingerprint.py``) observed across >= 5 distinct scored IPs,
* Aggregate rule-trigger counts.

Visitor IP addresses, site hostnames, request paths, and query strings are NEVER included.
Instances can also subscribe to a community bundle URL so new AI framework markers surface
on the console's Proposals page for human approval.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from . import __version__

DEFAULT_REPO = "L4zyK0ala/AgentMirage"
_FENCED_JSON = re.compile(r"```json\s*(\{.*?\})\s*```", re.S | re.I)
_FP_RE = re.compile(r"^[a-z0-9]{12}_[0-9a-f]{12}_[0-9a-f]{12}$")
LEGACY_CLUSTERS, LEGACY_FP = "ja4h_botnets", "ja4h"   # 0.2.0-0.2.1 key names, still accepted on merge
_SLUG_RE = re.compile(r"^[a-z0-9_]{1,40}$")
_RULE_RE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+)+$")


def export_bundle(db: sqlite3.Connection, st: Any, *, hours: int = 168,
                  now: float | None = None) -> dict[str, Any]:
    """Build an anonymized community intelligence bundle safe to share publicly."""
    from . import campaigns, settings
    now = time.time() if now is None else now
    since = int(now - hours * 3600)

    # 1. Approved custom framework markers (already vetted by the operator)
    markers = [
        {"value": s["value"], "framework": s["framework"], "confidence": "medium", "op": s["op"]}
        for s in settings.valid_signatures(st.signatures)
    ]

    # 2. Rotating-IP header fingerprints (only fingerprints seen across >= 5 distinct IPs; no IPs exported!)
    fp_clusters = [
        {"fingerprint": c["hfp"], "distinct_ips": c["ips"], "events": c["events"]}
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
        "fingerprint_clusters": fp_clusters,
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


MAX_ISSUE_URL_LEN = 6000     # GitHub rejects GET URLs above ~8 KB ("Your request URL is too long")


def github_issue_url(bundle: dict[str, Any], repo: str = DEFAULT_REPO) -> str:
    """Pre-filled GitHub New Issue URL carrying a guaranteed-valid, URL-safe anonymized bundle."""
    all_markers = list(bundle.get("markers") or [])
    n_fps = len(_clusters(bundle))
    title = f"[MirageNet] Community intel: {len(all_markers)} markers, {n_fps} fingerprint clusters"
    base_url = f"https://github.com/{repo}/issues/new?"

    def build_url(markers_slice: list[dict[str, Any]], truncated: bool) -> str:
        sub = {**bundle, "markers": markers_slice}
        compact = json.dumps(sub, ensure_ascii=False, separators=(",", ":"))
        note = (f"\n\n*(Showing {len(markers_slice)} of {len(all_markers)} markers to fit GitHub's URL limit; "
                "for the complete list, paste your `/feed/community.json` output here.)*" if truncated else "")
        body = (
            "Anonymized AgentMirage community intelligence submission (contains **no IPs, no site names, and no paths**).\n\n"
            "Maintainers: add the `approved-intel` label to automatically validate and merge into `community/feed.json`."
            f"{note}\n\n```json\n{compact}\n```\n"
        )
        return base_url + urlencode({"labels": "community-intel", "title": title, "body": body})

    # Fit as many complete markers as possible without ever truncating JSON mid-object or exceeding URL limits.
    url = build_url(all_markers, False)
    if len(url) <= MAX_ISSUE_URL_LEN:
        return url
    lo, hi = 0, len(all_markers)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(build_url(all_markers[:mid], True)) <= MAX_ISSUE_URL_LEN:
            lo = mid
        else:
            hi = mid - 1
    return build_url(all_markers[:lo], True)


def extract_from_markdown(text: str) -> dict[str, Any]:
    """Extract and parse the fenced ```json ... ``` bundle from a GitHub Issue body."""
    m = _FENCED_JSON.search(text)
    if not m:
        raise ValueError("No fenced ```json ... ``` block found in submission.")
    doc = json.loads(m.group(1))
    if not isinstance(doc, dict) or doc.get("schema") != "agentmirage.community/v1":
        raise ValueError("Submission must use schema 'agentmirage.community/v1'.")
    return doc


def _clusters(doc: dict[str, Any]) -> list[Any]:
    """Fingerprint clusters of a bundle, under the current key or the 0.2.0-0.2.1 one."""
    rows = doc.get("fingerprint_clusters") or doc.get(LEGACY_CLUSTERS) or []
    return [f for f in rows if isinstance(f, dict)] if isinstance(rows, list) else []


def _fp(f: dict[str, Any]) -> str:
    return str(f.get("fingerprint") or f.get(LEGACY_FP) or "").strip()


def merge_bundles(base: dict[str, Any], incoming: dict[str, Any], *, now: float | None = None) -> dict[str, Any]:
    """Validate and merge an anonymized ``incoming`` bundle into ``base`` (``community/feed.json``)."""
    if incoming.get("schema") != "agentmirage.community/v1":
        raise ValueError("Unsupported community bundle schema.")
    now = time.time() if now is None else now

    # 1. Markers (dedupe case-insensitively, keep printable 4..200 chars, valid framework slug)
    by_val: dict[str, dict[str, Any]] = {
        str(m["value"]).lower(): dict(m) for m in (base.get("markers") or []) if isinstance(m, dict) and m.get("value")
    }
    for m in incoming.get("markers") or []:
        if not isinstance(m, dict):
            continue
        val = str(m.get("value") or "").strip()
        fw = str(m.get("framework") or "").strip().lower()
        op = str(m.get("op") or "contains").lower()
        if not (4 <= len(val) <= 200 and all(32 <= ord(c) < 127 for c in val) and _SLUG_RE.fullmatch(fw) and op in ("contains", "prefix")):
            continue
        key = val.lower()
        if key in by_val:
            by_val[key]["reports"] = int(by_val[key].get("reports", 1)) + 1
        else:
            by_val[key] = {"value": val, "framework": fw, "confidence": "medium", "op": op, "reports": 1}

    # 2. Rotating-IP fingerprint clusters (strict format check, no raw IPs ever accepted)
    by_fp: dict[str, dict[str, Any]] = {
        _fp(f): {**{k: v for k, v in f.items() if k != LEGACY_FP}, "fingerprint": _fp(f)}
        for f in _clusters(base) if _fp(f)
    }
    for f in _clusters(incoming):
        if not isinstance(f, dict):
            continue
        fp = _fp(f)
        if not _FP_RE.fullmatch(fp):
            continue
        ips = max(0, min(int(f.get("distinct_ips") or 0), 1_000_000))
        evs = max(0, min(int(f.get("events") or 0), 10_000_000))
        if fp in by_fp:
            by_fp[fp]["distinct_ips"] = int(by_fp[fp].get("distinct_ips", 0)) + ips
            by_fp[fp]["events"] = int(by_fp[fp].get("events", 0)) + evs
            by_fp[fp]["reporters"] = int(by_fp[fp].get("reporters", 1)) + 1
        else:
            by_fp[fp] = {"fingerprint": fp, "distinct_ips": ips, "events": evs, "reporters": 1}

    # 3. Aggregate rule counts
    counts: dict[str, int] = {k: int(v) for k, v in (base.get("rule_counts") or {}).items() if _RULE_RE.fullmatch(k)}
    for k, v in (incoming.get("rule_counts") or {}).items():
        if isinstance(k, str) and _RULE_RE.fullmatch(k):
            counts[k] = counts.get(k, 0) + max(0, min(int(v or 0), 10_000_000))

    return {
        "schema": "agentmirage.community/v1",
        "generated_at": dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "version": __version__,
        "privacy": "no_ips_no_sites_no_paths",
        "contributors": int(base.get("contributors") or 0) + 1,
        "markers": sorted(by_val.values(), key=lambda x: (-int(x.get("reports", 1)), x["value"].lower()))[:500],
        "fingerprint_clusters": sorted(by_fp.values(), key=lambda x: (-int(x.get("reporters", 1)), -int(x.get("distinct_ips", 0))))[:200],
        "rule_counts": dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:100]),
    }


def _cli(argv: list[str]) -> int:
    if len(argv) == 4 and argv[1] == "merge":
        feed_path, sub_path = Path(argv[2]), Path(argv[3])
        base = json.loads(feed_path.read_text(encoding="utf-8")) if feed_path.exists() else {}
        raw = sub_path.read_text(encoding="utf-8")
        incoming = extract_from_markdown(raw) if "```" in raw else json.loads(raw)
        merged = merge_bundles(base, incoming)
        feed_path.write_text(json.dumps(merged, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"merged into {feed_path}: {len(merged['markers'])} markers, {len(merged['fingerprint_clusters'])} fingerprint clusters")
        return 0
    sys.stderr.write("usage: python -m agentmirage.community merge <community/feed.json> <submission.md|json>\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(_cli(sys.argv))
