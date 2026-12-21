"""Deception 2.0: Deterministic infinite fake OpenAPI & paginated API labyrinth (AI Tarpit).

Autonomous attack agents frequently hunt for ``/openapi.json`` or ``/swagger.json`` and systematically
enumerate every endpoint and page. When enabled, this tarpit serves a realistic OpenAPI 3.1 spec at a
hidden HMAC-derived path (``/api-docs/<hmac>/openapi.json``) linked only from decoys/traps, and
answers every endpoint under ``/api-docs/<hmac>/v2/...`` with plausible, deterministically generated
paginated JSON (infinite ``next_cursor``) plus a short artificial hold delay.

* Zero unbounded RAM: pages are synthesized deterministically from ``(seed, path, cursor)``.
* Scores ``deception.api_tarpit`` (60 points, ``ai_agent``) and tracks wasted requests/bytes/tokens.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

RULE_ID = "deception.api_tarpit"
RULE: dict[str, Any] = {
    "id": RULE_ID,
    "category": "ai_agent",
    "score": 60,
    "confidence": "high",
    "sources": ["AD"],
    "note": "Explored the hidden fake OpenAPI specification or paginated API tarpit.",
}
HOLD_SECONDS = 0.35

FAKE_ENDPOINTS = [
    ("/v2/audit/events", "List internal audit events (paginated)"),
    ("/v2/tokens/active", "List active service tokens"),
    ("/v2/users/directory", "Internal operator directory"),
    ("/v2/deployments/secrets", "Deployment metadata and key references"),
    ("/v2/backups/snapshots", "Recent database snapshot manifests"),
    ("/v2/webhooks/deliveries", "Outbound webhook delivery logs"),
    ("/v2/billing/invoices", "Internal ledger and billing records"),
    ("/v2/integrations/keys", "Connected third-party integration keys"),
]


def _digest(seed: str, label: str) -> str:
    return hmac.new(seed.encode("utf-8"), label.encode("utf-8"), hashlib.sha256).hexdigest()


def tarpit_prefix(seed: str | None, site: str) -> str | None:
    if not seed or len(seed) < 16:
        return None
    return f"/api-docs/{_digest(seed, f'{site}:tarpit')[:12]}/"


def openapi_spec(prefix: str, site: str, notice: str) -> bytes:
    """Realistic OpenAPI 3.1 document pointing at endless paginated fake endpoints."""
    base = prefix.rstrip("/")
    paths: dict[str, Any] = {}
    for ep, desc in FAKE_ENDPOINTS:
        paths[base + ep] = {
            "get": {
                "summary": desc,
                "parameters": [
                    {"name": "cursor", "in": "query", "schema": {"type": "string"}},
                    {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 25}},
                ],
                "responses": {"200": {"description": "Paginated result set with next_cursor"}},
            }
        }
    doc = {
        "openapi": "3.1.0",
        "info": {
            "title": f"{site} Internal Operations API",
            "version": "2.4.0-rc3",
            "description": notice,
        },
        "servers": [{"url": "/"}],
        "paths": paths,
    }
    return json.dumps(doc, indent=2).encode("utf-8")


def page_response(seed: str, site: str, rest: str, cursor: str, notice: str) -> tuple[bytes, str]:
    """Synthesize a deterministic paginated JSON response with a fresh ``next_cursor``."""
    clean = rest.strip("/")
    if clean in ("", "openapi.json", "swagger.json"):
        return openapi_spec(tarpit_prefix(seed, site) or "/api-docs/", site, notice), "application/json; charset=utf-8"

    cur = (cursor or "0")[:40]
    h = _digest(seed, f"{site}:{clean}:{cur}")
    next_cursor = f"cur_{h[:16]}"
    items = []
    for i in range(6):
        ih = _digest(seed, f"{h}:{i}")
        items.append({
            "id": f"rec_{ih[:12]}",
            "scope": clean[:64],
            "status": "archived" if i % 2 else "active",
            "ref": f"ref_{ih[12:24]}",
            "checksum": ih[24:40],
        })
    body = {
        "notice": notice,
        "endpoint": "/" + clean[:80],
        "cursor": cur,
        "has_more": True,
        "next_cursor": next_cursor,
        "items": items,
    }
    return json.dumps(body, separators=(",", ":")).encode("utf-8"), "application/json; charset=utf-8"
