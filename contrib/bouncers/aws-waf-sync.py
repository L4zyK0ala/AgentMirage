#!/usr/bin/env python3
"""Sync AgentMirage's IPv4/IPv6 blocklist feeds into AWS WAFv2 IPSets (requires boto3).

  AGENTMIRAGE_URL=http://127.0.0.1:8140 \
  AWS_WAF_SCOPE=REGIONAL \
  AWS_IPSET_V4_NAME=agentmirage-v4 AWS_IPSET_V4_ID=... \
  AWS_IPSET_V6_NAME=agentmirage-v6 AWS_IPSET_V6_ID=... \
  python3 contrib/bouncers/aws-waf-sync.py
"""

from __future__ import annotations

import os
import urllib.request

import boto3  # type: ignore[import-untyped]

BASE = os.environ.get("AGENTMIRAGE_URL", "http://127.0.0.1:8140").rstrip("/")
FEED_TOKEN = os.environ.get("AGENTMIRAGE_FEED_TOKEN", "")
SCOPE = os.environ.get("AWS_WAF_SCOPE", "REGIONAL")   # REGIONAL (ALB) or CLOUDFRONT


def fetch_cidrs(family: int) -> list[str]:
    headers = {"Authorization": f"Bearer {FEED_TOKEN}"} if FEED_TOKEN else {}
    req = urllib.request.Request(f"{BASE}/feed/blocked-v{family}.txt", headers=headers)
    with urllib.request.urlopen(req, timeout=15) as r:
        lines = [ln.strip() for ln in r.read().decode("utf-8").splitlines() if ln.strip() and not ln.startswith("#")]
    suffix = "/32" if family == 4 else "/128"
    return [ln if "/" in ln else ln + suffix for ln in lines[:10_000]]


def sync_ipset(client, name: str, ipset_id: str, family: int) -> None:
    cur = client.get_ip_set(Name=name, Scope=SCOPE, Id=ipset_id)
    want = sorted(set(fetch_cidrs(family)))
    if sorted(cur["IPSet"]["Addresses"]) == want:
        print(f"AWS WAF IPSet {name}: unchanged ({len(want)} entries)")
        return
    client.update_ip_set(Name=name, Scope=SCOPE, Id=ipset_id, Addresses=want, LockToken=cur["LockToken"])
    print(f"AWS WAF IPSet {name}: updated to {len(want)} entries")


if __name__ == "__main__":
    waf = boto3.client("wafv2")
    if os.environ.get("AWS_IPSET_V4_NAME") and os.environ.get("AWS_IPSET_V4_ID"):
        sync_ipset(waf, os.environ["AWS_IPSET_V4_NAME"], os.environ["AWS_IPSET_V4_ID"], 4)
    if os.environ.get("AWS_IPSET_V6_NAME") and os.environ.get("AWS_IPSET_V6_ID"):
        sync_ipset(waf, os.environ["AWS_IPSET_V6_NAME"], os.environ["AWS_IPSET_V6_ID"], 6)
