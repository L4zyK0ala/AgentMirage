#!/usr/bin/env python3
"""Sync AgentMirage's /feed/blocked.json into a Cloudflare Account Custom IP List.

Zero third-party dependencies (stdlib only). Run every 1-5 minutes via cron or systemd timer:
  AGENTMIRAGE_URL=http://127.0.0.1:8140 \
  AGENTMIRAGE_FEED_TOKEN=feed-secret \
  CF_ACCOUNT_ID=... CF_LIST_ID=... CF_API_TOKEN=... \
  python3 contrib/bouncers/cloudflare-sync.py

Then create one Cloudflare WAF Custom Rule:
  (ip.src in $agentmirage_blocked) -> Block
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request

BASE = os.environ.get("AGENTMIRAGE_URL", "http://127.0.0.1:8140").rstrip("/")
FEED_TOKEN = os.environ.get("AGENTMIRAGE_FEED_TOKEN", "")
ACCOUNT_ID = os.environ["CF_ACCOUNT_ID"]
LIST_ID = os.environ["CF_LIST_ID"]
CF_TOKEN = os.environ["CF_API_TOKEN"]


def fetch_blocked() -> list[dict]:
    headers = {"Authorization": f"Bearer {FEED_TOKEN}"} if FEED_TOKEN else {}
    req = urllib.request.Request(f"{BASE}/feed/blocked.json", headers=headers)
    with urllib.request.urlopen(req, timeout=15) as r:
        doc = json.loads(r.read().decode("utf-8"))
    if doc.get("mode") != "block":
        return []
    return doc.get("blocked") or []


def replace_cf_list(entries: list[dict]) -> None:
    items = [
        {"ip": e["ip"], "comment": f"AgentMirage {e.get('category') or 'block'} until {e.get('until')}"}
        for e in entries[:10_000]
    ]
    url = f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT_ID}/rules/lists/{LIST_ID}/items"
    req = urllib.request.Request(
        url,
        data=json.dumps(items).encode("utf-8"),
        method="PUT",
        headers={"Authorization": f"Bearer {CF_TOKEN}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        res = json.loads(r.read().decode("utf-8"))
    if not res.get("success"):
        sys.exit(f"Cloudflare API error: {res}")
    print(f"synced {len(items)} IPs to Cloudflare list {LIST_ID}")


if __name__ == "__main__":
    replace_cf_list(fetch_blocked())
