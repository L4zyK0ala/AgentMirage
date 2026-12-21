"""The addresses AgentMirage blocks right now, for a load balancer, WAF or firewall to enforce.

Behaviour rules and traps need per-client state, so they cannot be exported as signatures (export.py). Their
result can: the proxy writes the blocked addresses to ``blocklist.json`` next to its database every half minute,
and the console serves it at ``/feed/blocked.txt`` (one address per line: FortiGate external threat feed, Palo Alto
EDL, pfSense/OPNsense URL table, HAProxy ``-f``, ipset), ``/feed/blocked.nginx`` (an nginx ``geo`` include) and
``/feed/blocked.json`` (with the expiry and the reason, for scripts that fill an AWS WAF IP set or a Cloudflare list).

Only addresses blocked everywhere are listed: a declared bot refused on one site only, an allowed address and a
shared address (many unrelated clients behind it, never blocked) are not.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
from typing import Any, Callable, Iterable

FILE_NAME = "blocklist.json"
FORMATS = ("txt", "nginx", "json")


def _ip_version(ip: str) -> int | None:
    try:
        return ipaddress.ip_address(ip).version
    except ValueError:
        return None


def etag_for(text: str) -> str:
    return '"' + hashlib.sha256(text.encode("utf-8")).hexdigest()[:20] + '"'


def collect(states: Iterable[tuple[str, Any]], manual: dict[str, float], categories: list[str], now: float,
            mode: str, skip: Callable[[str], bool]) -> dict[str, Any]:
    """The blocklist document. ``states`` yields (ip, engine.IpState); ``manual`` is the console's ip -> until;
    ``skip(ip)`` is true for allowed and shared addresses."""
    entries: dict[str, dict[str, Any]] = {}
    for ip, st in states:
        if st.blocked_until > now and not skip(ip):
            cat = None if st.category_rank is None else categories[st.category_rank]
            entries[ip] = {"ip": ip, "until": int(st.blocked_until), "category": cat,
                           "frameworks": sorted(st.frameworks), "source": "score"}
    for ip, until in manual.items():
        if until > now and not skip(ip):
            e = entries.setdefault(ip, {"ip": ip, "until": int(until), "category": "manual", "frameworks": [],
                                        "source": "console"})
            e["until"] = max(e["until"], int(until))
    return {"mode": mode, "generated": int(now), "blocked": sorted(entries.values(), key=lambda e: e["ip"])}


def write(path: Path, doc: dict[str, Any]) -> bool:
    """Write ``doc`` atomically when the list changed (the timestamp alone is not a change). True if written."""
    try:
        old = json.loads(path.read_text(encoding="utf-8"))
        if old.get("blocked") == doc["blocked"] and old.get("mode") == doc["mode"]:
            return False
    except (OSError, ValueError):
        pass
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return True


def load(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(doc.get("blocked"), list):
            return doc
    except (OSError, ValueError):
        pass
    return {"mode": None, "generated": None, "blocked": []}


def render(doc: dict[str, Any], fmt: str, now: float, *, family: int | None = None,
           categories: Iterable[str] | None = None, source: str = "") -> str:
    """The feed in one of FORMATS. Expired entries are dropped (the file may be up to half a minute old).

    Optional filters:
    * ``family``: ``4`` (IPv4 only) or ``6`` (IPv6 only) for firewalls/WAFs that require separate lists.
    * ``categories``: limit to specific categories (e.g. ``{"ai_framework", "attacker"}``).
    * ``source``: ``"score"`` or ``"console"``.

    In observe mode the text formats list nothing: a device that enforces the feed would otherwise block what the
    sensor only watches. The JSON format always lists everything, with the mode, for scripts that decide for themselves.
    """
    cats = {c.strip() for c in categories if c.strip()} if categories else None
    live = [
        e for e in doc["blocked"]
        if e.get("until", 0) > now
        and (family is None or _ip_version(e.get("ip", "")) == family)
        and (cats is None or (e.get("category") or "") in cats)
        and (not source or e.get("source") == source)
    ]
    if fmt == "json":
        return json.dumps({**doc, "blocked": live}, indent=1) + "\n"
    scope = f", ipv{family}" if family in (4, 6) else ""
    head = f"# AgentMirage blocked addresses, mode={doc.get('mode')}{scope}, {len(live)} entries\n"
    if doc.get("mode") != "block":
        return head + "# the sensor is in observe mode: nothing to enforce\n"
    if fmt == "nginx":
        # geo $agentmirage_blocked { default 0; include /etc/nginx/agentmirage-blocked.conf; }
        return head + "".join(f"{e['ip']} 1;\n" for e in live)
    return head + "".join(f"{e['ip']}\n" for e in live)
