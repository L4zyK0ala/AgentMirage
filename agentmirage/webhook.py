"""Signed outbound webhook for instant push-based blocking (Cloudflare, AWS WAF, SOAR, firewalls).

Unlike pull-based blocklist feeds (which firewalls refresh every 5-60 min), webhooks fire as soon
as an IP enters a block window (``ip.blocked``) or is manually unblocked from the console
(``ip.unblocked``). Delivery runs on a background daemon thread with a bounded queue so it never
slows down or crashes the proxy.

When ``secret`` is configured, every request carries:
  ``X-AgentMirage-Signature: sha256=<HMAC-SHA256 hex digest of raw body>``
  ``X-AgentMirage-Event: <event name>``
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import logging
import queue
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from . import __version__, env

log = logging.getLogger("agentmirage.webhook")

MAX_QUEUE = 256
TIMEOUT = 4.0


@dataclass(frozen=True)
class WebhookConfig:
    url: str = ""
    secret: str = ""

    @property
    def enabled(self) -> bool:
        return self.url.startswith(("http://", "https://"))

    @staticmethod
    def from_dict(raw: dict[str, Any] | None) -> "WebhookConfig":
        d = raw if isinstance(raw, dict) else {}
        url = str(d.get("url") or "").strip()[:512]
        if url and not url.startswith(("http://", "https://")):
            url = ""
        secret = str(d.get("secret") or "").strip()[:256]
        return WebhookConfig(url=url, secret=secret)

    @staticmethod
    def from_env(base: "WebhookConfig | None" = None) -> "WebhookConfig":
        b = base or WebhookConfig()
        return WebhookConfig.from_dict({
            "url": env("WEBHOOK_URL", b.url) or "",
            "secret": env("WEBHOOK_SECRET", b.secret) or "",
        })

    def to_dict(self) -> dict[str, Any]:
        return {"url": self.url, "secret": self.secret}

    def public_dict(self) -> dict[str, Any]:
        """Safe for rendering in the console (never echoes the secret back into HTML)."""
        return {"url": self.url, "has_secret": bool(self.secret)}


def sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def build_payload(event: str, **fields: Any) -> bytes:
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = {"event": event, "version": __version__, "ts": ts, **fields}
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def post_once(cfg: WebhookConfig, event: str, body: bytes, timeout: float = TIMEOUT) -> tuple[bool, str]:
    if not cfg.enabled:
        return False, "Webhook URL is not configured."
    headers = {
        "Content-Type": "application/json",
        "User-Agent": f"AgentMirage/{__version__}",
        "X-AgentMirage-Event": event,
    }
    if cfg.secret:
        headers["X-AgentMirage-Signature"] = sign(body, cfg.secret)
    req = urllib.request.Request(cfg.url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (validated http/https URL)
            code = getattr(resp, "status", 200)
            return (200 <= code < 300), f"HTTP {code}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


class WebhookSender:
    """Non-blocking background webhook dispatcher with per-block-window deduplication."""

    def __init__(self, cfg: WebhookConfig | None = None):
        self.cfg = cfg or WebhookConfig()
        self._lock = threading.Lock()
        self._notified: dict[str, float] = {}     # ip -> blocked_until already sent
        self._q: queue.Queue[tuple[WebhookConfig, str, bytes] | None] = queue.Queue(maxsize=MAX_QUEUE)
        self._thread: threading.Thread | None = None
        self._last_err = 0.0

    def configure(self, cfg: WebhookConfig) -> None:
        with self._lock:
            self.cfg = cfg

    def _ensure_thread(self) -> None:
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._worker, name="agentmirage-webhook", daemon=True)
            self._thread.start()

    def _worker(self) -> None:
        while True:
            item = self._q.get()
            if item is None:
                return
            cfg, event, body = item
            ok, detail = post_once(cfg, event, body)
            if not ok:
                now = time.time()
                if now - self._last_err >= 60:
                    self._last_err = now
                    log.warning("webhook %s to %s failed: %s", event, cfg.url, detail)

    def notify_blocked(self, ip: str, until: float, *, site: str = "", category: str | None = None,
                       frameworks: list[str] | None = None, rules: list[str] | None = None,
                       points: float = 0.0, source: str = "score") -> bool:
        """Enqueue an ``ip.blocked`` webhook once per block window. Returns True if queued."""
        with self._lock:
            cfg = self.cfg
            if not cfg.enabled:
                return False
            prev = self._notified.get(ip, 0.0)
            if prev >= until - 1.0:
                return False
            if len(self._notified) > 10_000:
                now = time.time()
                self._notified = {k: v for k, v in self._notified.items() if v > now}
            self._notified[ip] = until
            self._ensure_thread()
        body = build_payload(
            "ip.blocked", ip=ip, until=int(until), site=site, category=category,
            frameworks=list(frameworks or []), rules=list(rules or []),
            points=round(points, 2), source=source,
        )
        try:
            self._q.put_nowait((cfg, "ip.blocked", body))
            return True
        except queue.Full:
            return False

    def notify_unblocked(self, ip: str, *, source: str = "console") -> bool:
        with self._lock:
            cfg = self.cfg
            self._notified.pop(ip, None)
            if not cfg.enabled:
                return False
            self._ensure_thread()
        body = build_payload("ip.unblocked", ip=ip, source=source)
        try:
            self._q.put_nowait((cfg, "ip.unblocked", body))
            return True
        except queue.Full:
            return False

    def close(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                try:
                    self._q.put_nowait(None)
                except queue.Full:
                    pass

    @staticmethod
    def send_test(cfg: WebhookConfig) -> tuple[bool, str]:
        body = build_payload("webhook.test", ip="127.0.0.1", site="console", category="test",
                             frameworks=[], rules=["webhook.test"], points=0, source="console")
        ok, detail = post_once(cfg, "webhook.test", body)
        if ok:
            return True, f"Webhook test delivered ({detail})."
        return False, f"Webhook test failed ({detail})."
