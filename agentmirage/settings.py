"""Settings changed from the console: ``settings.json`` next to the database.

The admin container writes the file and the proxy rereads it when it changes, so a change applies within half a
minute and nothing restarts. The YAML config stays the starting point; a value set here wins over it (and over
AGENTMIRAGE_MODE). Every change is kept in ``history`` with the time and the address it came from.

What can be changed:

* ``mode``: observe or block.
* ``allow_ips``: addresses and networks never scored, on top of the config's.
* ``blocks``: an address refused until a time, whatever its score and the mode.
* ``clears``: an address whose score and block window were reset at that time.
* ``passes``: an address let through until a time although it scored or looked like a bot (a mistake the owner undid
  from a reference code). Attack tools, hostile probes and attack payloads are still refused.
* ``sites``: per site, ``bots`` (allow / hostile / block), ``ai`` (AI bots by purpose: pass / refuse) and the rule ids
  turned off (``disable``).
* ``campaign_defence``: refuse the requests of a recognised collection campaign (campaigns.py); off unless switched on.
* ``paces``: someone's word on a collector that keeps one pace (pace.py), by site, endpoint and User-Agent: ``refuse`` (a finding
  that waited for it) or ``ignore`` (it is the site's own page), until a time.
* ``crawlers_off``: crawler names from rules/bots.yaml that no longer pass; ``previews``: whether link previews pass.
* ``game``: whether the game trap (game.py) is on; off unless someone switches it on.
* ``signatures``: User-Agent markers approved on the Proposals page (feeds.py), applied on top of the catalog.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .bots import AI_CHOICES, POLICIES, PURPOSES
from .syslog_out import SyslogConfig
from .webhook import WebhookConfig

FILE_NAME = "settings.json"
HISTORY = 200


@dataclass
class Settings:
    mode: str | None = None
    allow_ips: list[str] = field(default_factory=list)
    blocks: dict[str, float] = field(default_factory=dict)
    clears: dict[str, float] = field(default_factory=dict)
    passes: dict[str, float] = field(default_factory=dict)
    sites: dict[str, dict[str, Any]] = field(default_factory=dict)
    crawlers_off: list[str] = field(default_factory=list)
    previews: bool = True
    game: bool = False
    tarpit: bool = False
    campaign_defence: bool = False
    paces: dict[str, dict[str, Any]] = field(default_factory=dict)
    community_share: bool = False
    signatures: list[dict[str, Any]] = field(default_factory=list)
    syslog: dict[str, Any] = field(default_factory=dict)
    webhook: dict[str, Any] = field(default_factory=dict)
    history: list[dict[str, Any]] = field(default_factory=list)

    @staticmethod
    def load(path: Path) -> "Settings":
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return Settings()
        s = Settings()
        for k in asdict(s):
            if k in raw:
                setattr(s, k, raw[k])
        return s

    def save(self, path: Path) -> None:
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(asdict(self), indent=1, sort_keys=True, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)

    def site(self, name: str) -> dict[str, Any]:
        return self.sites.setdefault(name, {})

    def note(self, action: str, detail: str, who: str, now: float | None = None) -> None:
        self.history.insert(0, {"t": time.time() if now is None else now, "action": action, "detail": detail,
                                "who": who})
        del self.history[HISTORY:]


def network(text: str) -> str:
    """A single address or a network in canonical form; ValueError for anything else."""
    text = text.strip()
    if not text:
        raise ValueError("empty")
    net = ipaddress.ip_network(text, strict=False)
    return str(net.network_address) if net.num_addresses == 1 else str(net)


FEED_ID = re.compile(r"feed\.[a-z0-9_]+\.[0-9a-f]{8}")


def valid_signatures(items: Any) -> list[dict[str, Any]]:
    """The approved markers the proxy may apply: User-Agent contains/prefix matches only, checked one by one
    (a hand-edited or damaged entry is dropped, never trusted)."""
    out = []
    for s in items if isinstance(items, list) else []:
        if not isinstance(s, dict):
            continue
        v, fw = s.get("value"), s.get("framework")
        if (isinstance(s.get("id"), str) and FEED_ID.fullmatch(s["id"]) and s.get("field") == "user_agent"
                and s.get("op") in ("contains", "prefix") and isinstance(v, str) and 4 <= len(v) <= 200
                and all(32 <= ord(c) < 127 for c in v) and s.get("score") in (25, 60, 100)
                and isinstance(fw, str) and re.fullmatch(r"[a-z0-9_]{1,40}", fw)):
            out.append({"id": s["id"], "framework": fw, "category": "ai_framework", "field": "user_agent",
                        "op": s["op"], "value": v, "ci": True, "score": s["score"], "confidence": "medium"})
    return out


class Watcher:
    """The proxy's view of ``settings.json``: reread when the file changes, at most every ``check_every`` s."""

    def __init__(self, path: Path | None, check_every: float = 15.0):
        self.path = path
        self.check_every = check_every
        self.current = Settings()
        self._mtime: float | None = None
        self._checked = 0.0

    def poll(self, now: float | None = None) -> bool:
        """True when new settings were loaded."""
        now = time.time() if now is None else now
        if self.path is None or now - self._checked < self.check_every:
            return False
        self._checked = now
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            return False
        if mtime == self._mtime:
            return False
        self._mtime = mtime
        self.current = Settings.load(self.path)
        return True


PACE_WORDS = ("refuse", "ignore")


def pace_key(site: str, endpoint: str, ua_id: str) -> str:
    return f"{site} {ua_id} {endpoint}"


def pace_words(s: Settings, now: float) -> dict[str, str]:
    """The decisions about collectors that still hold, by ``pace_key``."""
    return {k: v["says"] for k, v in s.paces.items() if isinstance(v, dict) and v.get("says") in PACE_WORDS
            and isinstance(v.get("until"), (int, float)) and v["until"] > now} if isinstance(s.paces, dict) else {}


def ai_choices(base: Any, own: Any) -> dict[str, str]:
    """A site's choice per purpose, the console's over the config's. "default" (follow the bot policy) is left out."""
    out = {}
    for p in PURPOSES:
        v = next((d[p] for d in (own, base) if isinstance(d, dict) and d.get(p) in AI_CHOICES), "default")
        if v != "default":
            out[p] = v
    return out


def effective(base_mode: str, config: dict[str, Any], s: Settings) -> dict[str, Any]:
    """What the proxy applies: the config with the console's settings on top (same rules as Sensor.apply_settings)."""
    sites = {}
    for name, sc in (config.get("sites") or {}).items():
        own = s.sites.get(name) or {}
        base_bots = sc.get("bots", "allow")
        sites[name] = {
            "hosts": list(sc.get("hosts") or []),
            "bots": own.get("bots") if own.get("bots") in POLICIES else base_bots,
            "base_bots": base_bots,
            "ai": ai_choices(sc.get("ai_bots"), own.get("ai")),
            "disable": list(own["disable"]) if isinstance(own.get("disable"), list) else list(sc.get("disable") or []),
        }
    base_syslog = SyslogConfig.from_env(SyslogConfig.from_dict(config.get("syslog")))
    eff_syslog = SyslogConfig.from_dict(s.syslog) if s.syslog else base_syslog
    base_wh = WebhookConfig.from_env(WebhookConfig.from_dict(config.get("webhook")))
    eff_wh = WebhookConfig.from_dict(s.webhook) if s.webhook else base_wh
    return {"mode": s.mode if s.mode in ("observe", "block") else base_mode, "base_mode": base_mode,
            "allow_base": [str(x) for x in config.get("allow_ips") or []], "allow_extra": list(s.allow_ips),
            "sites": sites, "syslog": eff_syslog.to_dict(), "syslog_enabled": eff_syslog.enabled,
            "webhook": eff_wh.public_dict(), "webhook_cfg": eff_wh.to_dict(), "webhook_enabled": eff_wh.enabled,
            "tarpit": s.tarpit is True, "campaign_defence": s.campaign_defence is True, "community_share": s.community_share is True}
