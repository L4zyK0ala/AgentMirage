"""Optional Redis / Valkey shared IP state for multi-node proxy deployments.

Activated by setting ``AGENTMIRAGE_REDIS_URL`` (e.g. ``redis://:password@redis:6379/0``).
Uses a minimal zero-dependency RESP2 client over TCP so no extra Python package is required.
Every operation fails open (logging at most once per minute) so a Redis outage never takes down
a protected site; local in-memory state keeps working seamlessly.
"""

from __future__ import annotations

import logging
import socket
import threading
import time
from typing import Any
from urllib.parse import urlparse

from .engine import IpState
from .store import state_from_json, state_to_json

log = logging.getLogger("agentmirage.redis")

KEY_PREFIX = "agentmirage:ip:"
DEFAULT_TTL = 2 * 86400
SOCKET_TIMEOUT = 1.0


def _encode_cmd(*args: str) -> bytes:
    parts = [f"*{len(args)}\r\n".encode("ascii")]
    for a in args:
        b = a.encode("utf-8")
        parts.append(f"${len(b)}\r\n".encode("ascii"))
        parts.append(b + b"\r\n")
    return b"".join(parts)


class _RespReader:
    def __init__(self, sock: socket.socket):
        self._fp = sock.makefile("rb")

    def read_reply(self) -> Any:
        line = self._fp.readline()
        if not line:
            raise ConnectionError("redis connection closed")
        prefix, rest = line[:1], line[1:].rstrip(b"\r\n")
        if prefix == b"+":
            return rest.decode("utf-8", "replace")
        if prefix == b"-":
            raise RuntimeError(rest.decode("utf-8", "replace"))
        if prefix == b":":
            return int(rest)
        if prefix == b"$":
            n = int(rest)
            if n < 0:
                return None
            data = self._fp.read(n)
            self._fp.read(2)  # trailing \r\n
            return data.decode("utf-8", "replace")
        if prefix == b"*":
            n = int(rest)
            if n < 0:
                return None
            return [self.read_reply() for _ in range(n)]
        raise RuntimeError(f"unexpected RESP prefix {prefix!r}")

    def close(self) -> None:
        try:
            self._fp.close()
        except OSError:
            pass


class RedisState:
    """Thread-safe, fail-open Redis/Valkey backend for sharing ``IpState`` across proxy nodes."""

    def __init__(self, url: str, ttl: int = DEFAULT_TTL):
        p = urlparse(url)
        if p.scheme not in ("redis",):
            raise ValueError(f"unsupported Redis URL scheme {p.scheme!r} (expected redis://)")
        self.host = p.hostname or "127.0.0.1"
        self.port = p.port or 6379
        self.password = p.password or ""
        self.username = p.username or ""
        self.db = int((p.path or "/0").lstrip("/") or "0")
        self.ttl = ttl
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._reader: _RespReader | None = None
        self._last_err = 0.0

    def _close_unlocked(self) -> None:
        if self._reader is not None:
            self._reader.close()
            self._reader = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def close(self) -> None:
        with self._lock:
            self._close_unlocked()

    def _connect_unlocked(self) -> None:
        if self._sock is not None:
            return
        sock = socket.create_connection((self.host, self.port), timeout=SOCKET_TIMEOUT)
        sock.settimeout(SOCKET_TIMEOUT)
        reader = _RespReader(sock)
        self._sock, self._reader = sock, reader
        if self.password:
            if self.username:
                self._send_unlocked("AUTH", self.username, self.password)
            else:
                self._send_unlocked("AUTH", self.password)
        if self.db:
            self._send_unlocked("SELECT", str(self.db))

    def _send_unlocked(self, *args: str) -> Any:
        assert self._sock is not None and self._reader is not None
        self._sock.sendall(_encode_cmd(*args))
        return self._reader.read_reply()

    def _cmd(self, *args: str) -> Any:
        with self._lock:
            for attempt in range(2):
                try:
                    self._connect_unlocked()
                    return self._send_unlocked(*args)
                except Exception as exc:  # noqa: BLE001
                    self._close_unlocked()
                    if attempt == 1:
                        now = time.time()
                        if now - self._last_err >= 60:
                            self._last_err = now
                            log.warning("redis %s:%d failed: %s", self.host, self.port, exc)
                        return None
        return None

    def ping(self) -> bool:
        return self._cmd("PING") == "PONG"

    def load(self, ip: str) -> IpState | None:
        raw = self._cmd("GET", KEY_PREFIX + ip)
        if not raw:
            return None
        try:
            return state_from_json(raw)
        except Exception:  # noqa: BLE001
            return None

    def save(self, ip: str, st: IpState) -> bool:
        return self._cmd("SET", KEY_PREFIX + ip, state_to_json(st), "EX", str(self.ttl)) == "OK"

    def merge_load(self, ip: str, local: IpState) -> IpState:
        """Merge remote state into ``local`` if another node recorded a newer score or longer block."""
        remote = self.load(ip)
        if remote is None:
            return local
        if remote.blocked_until > local.blocked_until:
            local.blocked_until = remote.blocked_until
        if (remote.last_t or 0) > (local.last_t or 0):
            local.points = max(local.points, remote.points)
            local.last_t = remote.last_t
            local.frameworks |= remote.frameworks
            if remote.category_rank is not None and (
                local.category_rank is None or remote.category_rank < local.category_rank
            ):
                local.category_rank = remote.category_rank
            for site, until in remote.site_blocked.items():
                if until > local.site_blocked.get(site, 0):
                    local.site_blocked[site] = until
        return local
