"""Syslog exporter for 3rd-party SIEMs (Splunk, Wazuh, Graylog, QRadar, ELK, rsyslog).

Sends scored security events over UDP or TCP in one of three formats:
* ``cef``     – Common Event Format (ArcSight / Splunk / Wazuh / QRadar standard) inside RFC 5424
* ``rfc5424`` – RFC 5424 with structured data (``[agentmirage@55555 ...]``)
* ``json``    – JSON payload inside RFC 5424 (ideal for Logstash / Vector / Fluent Bit / Graylog)

All attacker-controlled fields (path, User-Agent, site, IP) are stripped of CR/LF and escaped per
format so a crafted request cannot inject forged syslog lines. Delivery is best-effort: a background
thread sends, so a slow or dead collector never blocks or crashes the proxy.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import queue
import socket
import threading
import time
from dataclasses import dataclass
from typing import Any

from . import __version__, env

log = logging.getLogger("agentmirage.syslog")

PROTOS = ("udp", "tcp")
FORMATS = ("cef", "rfc5424", "json")
MIN_LEVELS = ("none", "watch", "suspect", "block")
LEVEL_RANK = {"none": 0, "watch": 1, "suspect": 2, "block": 3}
# Syslog severity (RFC 5424): 3=Error (block), 4=Warning (suspect), 5=Notice (watch), 6=Info (none)
SYSLOG_SEV = {"block": 3, "suspect": 4, "watch": 5, "none": 6}
# CEF severity (0..10)
CEF_SEV = {"block": 9, "suspect": 7, "watch": 4, "none": 2}
DEFAULT_FACILITY = 16  # local0


@dataclass(frozen=True)
class SyslogConfig:
    host: str = ""
    port: int = 514
    proto: str = "udp"
    fmt: str = "cef"
    min_level: str = "none"
    facility: int = DEFAULT_FACILITY

    @property
    def enabled(self) -> bool:
        return bool(self.host and 1 <= self.port <= 65535)

    @staticmethod
    def from_dict(raw: dict[str, Any] | None) -> "SyslogConfig":
        d = raw if isinstance(raw, dict) else {}
        host = str(d.get("host") or "").strip()[:255]
        try:
            port = int(d.get("port") or 514)
        except (TypeError, ValueError):
            port = 514
        if not (1 <= port <= 65535):
            port = 514
        proto = str(d.get("proto") or "udp").lower()
        if proto not in PROTOS:
            proto = "udp"
        fmt = str(d.get("fmt") or d.get("format") or "cef").lower()
        if fmt not in FORMATS:
            fmt = "cef"
        min_level = str(d.get("min_level") or "none").lower()
        if min_level not in MIN_LEVELS:
            min_level = "none"
        try:
            facility = int(d.get("facility", DEFAULT_FACILITY))
        except (TypeError, ValueError):
            facility = DEFAULT_FACILITY
        if not (0 <= facility <= 23):
            facility = DEFAULT_FACILITY
        return SyslogConfig(host=host, port=port, proto=proto, fmt=fmt, min_level=min_level, facility=facility)

    @staticmethod
    def from_env(base: "SyslogConfig | None" = None) -> "SyslogConfig":
        b = base or SyslogConfig()
        host = env("SYSLOG_HOST", b.host) or ""
        port = env("SYSLOG_PORT", str(b.port)) or str(b.port)
        proto = env("SYSLOG_PROTO", b.proto) or b.proto
        fmt = env("SYSLOG_FORMAT", b.fmt) or b.fmt
        min_level = env("SYSLOG_MIN_LEVEL", b.min_level) or b.min_level
        return SyslogConfig.from_dict({
            "host": host, "port": port, "proto": proto, "fmt": fmt, "min_level": min_level, "facility": b.facility,
        })

    def to_dict(self) -> dict[str, Any]:
        return {"host": self.host, "port": self.port, "proto": self.proto, "fmt": self.fmt,
                "min_level": self.min_level, "facility": self.facility}


def _one_line(s: Any, limit: int = 512) -> str:
    text = "" if s is None else str(s)
    return "".join(ch if 32 <= ord(ch) < 127 or ord(ch) >= 160 else " " for ch in text)[:limit]


def _cef_hdr(s: Any, limit: int = 128) -> str:
    return _one_line(s, limit).replace("\\", "\\\\").replace("|", "\\|")


def _cef_ext(s: Any, limit: int = 512) -> str:
    return _one_line(s, limit).replace("\\", "\\\\").replace("=", "\\=")


def _sd_val(s: Any, limit: int = 256) -> str:
    return _one_line(s, limit).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def _action_of(status: int, hits: list[str]) -> str:
    if status == 403:
        return "blocked"
    if any(h.startswith("deception.") for h in hits):
        return "trapped"
    return "passed"


def format_message(ev: dict[str, Any], res: dict[str, Any], cfg: SyslogConfig, hostname: str | None = None) -> bytes:
    """Format a scored event as a single RFC 5424 syslog message (CEF, RFC 5424 SD, or JSON)."""
    level = str(res.get("level") or "none")
    pri = cfg.facility * 8 + SYSLOG_SEV.get(level, 6)
    ts = float(ev.get("t") or time.time())
    iso = dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    host = _one_line(hostname or socket.gethostname() or "agentmirage", 64).replace(" ", "_")
    scored = list(res.get("scored") or [])
    hits = list(res.get("hits") or scored)
    primary = scored[0] if scored else (hits[0] if hits else "event")
    action = _action_of(int(ev.get("status") or 0), hits)
    points = round(float(res.get("points") or 0), 2)
    category = str(res.get("category") or "unknown")
    frameworks = list(res.get("frameworks") or [])

    if cfg.fmt == "json":
        payload = json.dumps({
            "app": "agentmirage",
            "version": __version__,
            "ts": iso,
            "site": ev.get("site"),
            "ip": ev.get("ip"),
            "country": ev.get("country"),
            "method": ev.get("method"),
            "path": _one_line(ev.get("path"), 512),
            "status": ev.get("status"),
            "action": action,
            "ua": _one_line(ev.get("ua"), 512),
            "family": ev.get("family"),
            "level": level,
            "points": points,
            "category": category,
            "frameworks": frameworks,
            "scored": scored,
            "hits": hits,
            "ray": ev.get("ray"),
        }, ensure_ascii=False, separators=(",", ":"))
        return f"<{pri}>1 {iso} {host} agentmirage - - - {payload}".encode("utf-8")

    if cfg.fmt == "rfc5424":
        sd_pairs = [
            ("site", ev.get("site") or ""),
            ("ip", ev.get("ip") or ""),
            ("country", ev.get("country") or ""),
            ("method", ev.get("method") or ""),
            ("path", ev.get("path") or ""),
            ("status", str(ev.get("status") or 0)),
            ("action", action),
            ("level", level),
            ("points", str(points)),
            ("category", category),
            ("rules", ",".join(scored)),
            ("frameworks", ",".join(frameworks)),
        ]
        sd = "[agentmirage@55555 " + " ".join(f'{k}="{_sd_val(v)}"' for k, v in sd_pairs if v != "") + "]"
        msg = (f"{action} {_one_line(ev.get('ip'), 64)} {_one_line(ev.get('method'), 10)} "
               f"{_one_line(ev.get('path'), 256)} site={_one_line(ev.get('site'), 64)} "
               f"level={level} score={points} rules={','.join(scored)}")
        return f"<{pri}>1 {iso} {host} agentmirage - {_one_line(primary, 32).replace(' ', '_')} {sd} {msg}".encode("utf-8")

    # Default: CEF inside RFC 5424
    ext = [
        f"src={_cef_ext(ev.get('ip'), 64)}",
        f"dhost={_cef_ext(ev.get('site'), 128)}",
        f"request={_cef_ext(ev.get('path'), 512)}",
        f"requestMethod={_cef_ext(ev.get('method'), 16)}",
        f"outcome={int(ev.get('status') or 0)}",
        f"act={action}",
        f"cs1={_cef_ext(','.join(scored), 256)}",
        "cs1Label=Rules",
        f"cs2={_cef_ext(level, 16)}",
        "cs2Label=Level",
        f"cn1={int(round(points))}",
        "cn1Label=Score",
        f"requestClientApplication={_cef_ext(ev.get('ua'), 256)}",
    ]
    if ev.get("country"):
        ext.append(f"cs3={_cef_ext(ev['country'], 8)}")
        ext.append("cs3Label=Country")
    if frameworks:
        ext.append(f"cs4={_cef_ext(','.join(frameworks), 128)}")
        ext.append("cs4Label=Frameworks")
    cef = f"CEF:0|AgentMirage|AgentMirage|{_cef_hdr(__version__)}|{_cef_hdr(primary)}|{_cef_hdr(category)}|{CEF_SEV.get(level, 2)}|{' '.join(ext)}"
    return f"<{pri}>1 {iso} {host} agentmirage - - - {cef}".encode("utf-8")


def format_audit(rec: dict[str, Any], cfg: SyslogConfig, hostname: str | None = None) -> bytes:
    """One entry of the console's access log (access.py) in the configured format. Refused ones are warnings."""
    ok, kind, what = bool(rec.get("ok")), str(rec.get("kind") or ""), str(rec.get("what") or "")
    pri = cfg.facility * 8 + (6 if ok else 4)
    iso = dt.datetime.fromtimestamp(float(rec.get("ts") or time.time()), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    host = _one_line(hostname or socket.gethostname() or "agentmirage", 64).replace(" ", "_")
    outcome = "success" if ok else "failure"
    user, source, ip, detail = (str(rec.get(k) or "") for k in ("user", "source", "ip", "detail"))
    if cfg.fmt == "json":
        payload = json.dumps({"app": "agentmirage", "version": __version__, "type": "console", "ts": iso, "user": _one_line(user, 80), "auth": source, "ip": ip, "event": kind,
                              "what": _one_line(what, 120), "detail": _one_line(detail), "outcome": outcome}, ensure_ascii=False, separators=(",", ":"))
        return f"<{pri}>1 {iso} {host} agentmirage - console - {payload}".encode()
    if cfg.fmt == "rfc5424":
        pairs = (("user", user), ("auth", source), ("ip", ip), ("event", kind), ("what", what), ("detail", detail), ("outcome", outcome))
        sd = "[agentmirageConsole@55555 " + " ".join(f'{k}="{_sd_val(v)}"' for k, v in pairs if v) + "]"
        return f"<{pri}>1 {iso} {host} agentmirage - console.{kind} {sd} {kind} {_one_line(what, 120)} user={_one_line(user, 80) or '-'} {outcome}".encode()
    ext = [f"src={_cef_ext(ip, 64)}", f"suser={_cef_ext(user, 80)}", f"act={_cef_ext(what, 120)}", f"outcome={outcome}", f"cs1={_cef_ext(source, 16)}", "cs1Label=SignInSource",
           f"msg={_cef_ext(detail)}"]
    cef = f"CEF:0|AgentMirage|AgentMirage Console|{_cef_hdr(__version__)}|console.{_cef_hdr(kind)}|Console {_cef_hdr(kind)}|{3 if ok else 6}|{' '.join(ext)}"
    return f"<{pri}>1 {iso} {host} agentmirage - console - {cef}".encode()


class SyslogSender:
    """Best-effort UDP/TCP syslog emitter that never blocks the proxy.

    ``emit`` only formats the message and queues it; a background thread does the DNS lookup,
    the connect and the send. After a failed send the sender drops messages for ``BACKOFF``
    seconds instead of retrying on every event, so a dead collector costs nothing per request.
    """

    BACKOFF = 30.0
    MAX_QUEUE = 2000

    def __init__(self, cfg: SyslogConfig | None = None, hostname: str | None = None):
        self.cfg = cfg or SyslogConfig()
        self.hostname = hostname or socket.gethostname() or "agentmirage"
        self._lock = threading.Lock()            # guards cfg and the worker thread handle
        self._sock: socket.socket | None = None  # used only by the worker thread (and close at shutdown)
        self._target: tuple[str, int, str] | None = None
        self._last_err = 0.0
        self._down_until = 0.0
        self._q: queue.Queue[tuple[SyslogConfig, bytes] | None] = queue.Queue(maxsize=self.MAX_QUEUE)
        self._thread: threading.Thread | None = None

    def configure(self, cfg: SyslogConfig) -> None:
        with self._lock:
            if cfg != self.cfg:
                self.cfg = cfg
                self._down_until = 0.0     # a new target deserves a fresh try; the worker reconnects

    def close_unlocked(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
            self._target = None

    def close(self) -> None:
        with self._lock:
            thread = self._thread
            if thread is not None and thread.is_alive():
                try:
                    self._q.put_nowait(None)
                except queue.Full:
                    pass
        if thread is not None:
            thread.join(timeout=1.0)
        self.close_unlocked()

    def _warn(self, exc: Exception) -> None:
        now = time.time()
        if now - self._last_err >= 60:
            self._last_err = now
            log.warning("syslog send to %s:%d (%s) failed: %s", self.cfg.host, self.cfg.port, self.cfg.proto, exc)

    def _ensure_thread(self) -> None:
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._worker, name="agentmirage-syslog", daemon=True)
            self._thread.start()

    def _worker(self) -> None:
        while True:
            item = self._q.get()
            if item is None:
                return
            cfg, payload = item
            if time.time() < self._down_until:
                continue
            try:
                self._send_raw(payload, cfg)
            except Exception as exc:  # noqa: BLE001 (never let syslog affect proxying)
                self.close_unlocked()
                self._down_until = time.time() + self.BACKOFF
                self._warn(exc)

    def _send_raw(self, payload: bytes, cfg: SyslogConfig) -> bool:
        target = (cfg.host, cfg.port, cfg.proto)
        if cfg.proto == "udp":
            infos = socket.getaddrinfo(cfg.host, cfg.port, 0, socket.SOCK_DGRAM)
            if not infos:
                return False
            family, socktype, proto, _, addr = infos[0]
            if self._sock is None or self._target != target:
                self.close_unlocked()
                self._sock = socket.socket(family, socktype, proto)
                self._sock.settimeout(1.0)
                self._target = target
            self._sock.sendto(payload[:8192], addr)
            return True

        # TCP with newline framing; one retry only when an open connection had gone stale
        wire = payload + b"\n"
        reused = self._sock is not None and self._target == target
        for attempt in range(2):
            try:
                if self._sock is None or self._target != target:
                    self.close_unlocked()
                    self._sock = socket.create_connection((cfg.host, cfg.port), timeout=2.0)
                    self._sock.settimeout(2.0)
                    self._target = target
                self._sock.sendall(wire)
                return True
            except OSError:
                self.close_unlocked()
                if attempt == 1 or not reused:
                    raise
        return False

    def emit(self, ev: dict[str, Any], res: dict[str, Any]) -> bool:
        """Queue one scored event if syslog is enabled and meets ``min_level``. Never raises, never blocks."""
        with self._lock:
            cfg = self.cfg
            if not cfg.enabled:
                return False
            if LEVEL_RANK.get(str(res.get("level") or "none"), 0) < LEVEL_RANK.get(cfg.min_level, 0):
                return False
            if time.time() < self._down_until:
                return False
            try:
                payload = format_message(ev, res, cfg, self.hostname)
            except Exception as exc:  # noqa: BLE001
                self._warn(exc)
                return False
            self._ensure_thread()
        try:
            self._q.put_nowait((cfg, payload))
            return True
        except queue.Full:
            return False

    def emit_audit(self, rec: dict[str, Any]) -> bool:
        """Queue one entry of the console's access log; ``min_level`` is about attacks and does not count here."""
        with self._lock:
            cfg = self.cfg
            if not cfg.enabled or time.time() < self._down_until:
                return False
            payload = format_audit(rec, cfg, self.hostname)
            self._ensure_thread()
        try:
            self._q.put_nowait((cfg, payload))
            return True
        except queue.Full:
            return False

    def send_test(self, cfg: SyslogConfig | None = None) -> tuple[bool, str]:
        """Send a synthetic test event and return ``(ok, detail)``."""
        use = cfg or self.cfg
        if not use.enabled:
            return False, "Syslog host is not configured."
        ev = {"site": "console", "ip": "127.0.0.1", "t": time.time(), "method": "GET", "path": "/syslog-test",
              "status": 200, "ua": "AgentMirage-Syslog-Test/1.0", "family": "other", "country": None}
        res = {"points": 25.0, "level": "watch", "category": "recon", "frameworks": [],
               "hits": ["syslog.test"], "scored": ["syslog.test"]}
        try:
            payload = format_message(ev, res, use, self.hostname)
            # A short-lived socket of its own, so a test never touches the worker's connection.
            if use.proto == "udp":
                infos = socket.getaddrinfo(use.host, use.port, 0, socket.SOCK_DGRAM)
                family, socktype, proto, _, addr = infos[0]
                with socket.socket(family, socktype, proto) as s:
                    s.settimeout(2.0)
                    s.sendto(payload[:8192], addr)
            else:
                with socket.create_connection((use.host, use.port), timeout=2.5) as s:
                    s.settimeout(2.5)
                    s.sendall(payload + b"\n")
            return True, f"Sent {use.fmt.upper()} test event to {use.host}:{use.port} ({use.proto.upper()})."
        except Exception as exc:  # noqa: BLE001
            return False, f"{type(exc).__name__}: {exc}"
