"""Optional Redis / Valkey shared IP state for multi-node proxy deployments.

Activated by setting ``AGENTMIRAGE_REDIS_URL`` (e.g. ``redis://:password@redis:6379/0``).
Uses a minimal zero-dependency RESP2 client over TCP so no extra Python package is required.
Every operation fails open (logging at most once per minute) and backs off after a failure, so a
Redis outage never takes down a protected site; local in-memory state keeps working.
"""

from __future__ import annotations

import logging
import queue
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
SOCKET_TIMEOUT = 1.0     # the writer thread
READ_TIMEOUT = 0.25      # reads on the proxy's event loop: a healthy Redis answers in milliseconds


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


class _Conn:
    """One RESP connection. Not shared between threads: the proxy's event loop and the writer thread
    each own one, so a slow write never holds a lock the event loop waits on."""

    def __init__(self, owner: "RedisState", timeout: float):
        self.owner = owner
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self.reader: _RespReader | None = None

    def close(self) -> None:
        if self.reader is not None:
            self.reader.close()
            self.reader = None
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _connect(self) -> None:
        o = self.owner
        sock = socket.create_connection((o.host, o.port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        self.sock, self.reader = sock, _RespReader(sock)
        if o.password:
            self._send(*(("AUTH", o.username, o.password) if o.username else ("AUTH", o.password)))
        if o.db:
            self._send("SELECT", str(o.db))

    def _send(self, *args: str) -> Any:
        assert self.sock is not None and self.reader is not None
        self.sock.sendall(_encode_cmd(*args))
        return self.reader.read_reply()

    def cmd(self, *args: str) -> Any:
        o = self.owner
        if time.time() < o.down_until:
            return None          # Redis failed recently: answer locally, do not wait on a dead host
        reused = self.sock is not None
        for attempt in range(2):
            try:
                if self.sock is None:
                    self._connect()
                return self._send(*args)
            except Exception as exc:  # noqa: BLE001
                self.close()
                if attempt == 1 or not reused:   # retry only a connection that had gone stale
                    o.failed(exc)
                    return None
        return None


class RedisState:
    """Fail-open Redis/Valkey backend for sharing ``IpState`` across proxy nodes.

    Reads (``merge_load``, once per address new to this node) run on the caller's thread with a short
    timeout; writes from the proxy go through ``save_later`` to a background thread. After any failure
    every call answers locally for ``BACKOFF`` seconds, so a Redis outage costs at most one short
    timeout per window instead of one per request.
    """

    BACKOFF = 30.0
    MAX_QUEUE = 5000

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
        self.down_until = 0.0
        self._last_err = 0.0
        self._lock = threading.Lock()                       # guards the caller-side connection
        self._conn = _Conn(self, READ_TIMEOUT)
        self._writer = _Conn(self, SOCKET_TIMEOUT)          # used only by the writer thread
        self._q: queue.Queue[tuple[str, str] | None] = queue.Queue(maxsize=self.MAX_QUEUE)
        self._thread: threading.Thread | None = None
        self._thread_lock = threading.Lock()

    def failed(self, exc: Exception) -> None:
        now = time.time()
        self.down_until = now + self.BACKOFF
        if now - self._last_err >= 60:
            self._last_err = now
            log.warning("redis %s:%d failed, answering locally for %ds: %s", self.host, self.port,
                        int(self.BACKOFF), exc)

    def close(self) -> None:
        with self._thread_lock:
            thread = self._thread
            if thread is not None and thread.is_alive():
                try:
                    self._q.put_nowait(None)
                except queue.Full:
                    pass
        if thread is not None:
            thread.join(timeout=1.0)
        with self._lock:
            self._conn.close()

    def _cmd(self, *args: str) -> Any:
        with self._lock:
            return self._conn.cmd(*args)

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
        """Write now, on the caller's thread (tools and tests); the proxy uses ``save_later``."""
        return self._cmd("SET", KEY_PREFIX + ip, state_to_json(st), "EX", str(self.ttl)) == "OK"

    def save_later(self, ip: str, st: IpState) -> bool:
        """Queue a write for the background thread. Never blocks; drops the write if Redis is down or behind."""
        if time.time() < self.down_until:
            return False
        with self._thread_lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._write_loop, name="agentmirage-redis", daemon=True)
                self._thread.start()
        try:
            self._q.put_nowait((ip, state_to_json(st)))
            return True
        except queue.Full:
            return False

    def flush(self, timeout: float = 2.0) -> bool:
        """Wait until queued writes are sent (tests)."""
        end = time.time() + timeout
        while self._q.unfinished_tasks and time.time() < end:
            time.sleep(0.01)
        return not self._q.unfinished_tasks

    def _write_loop(self) -> None:
        while True:
            item = self._q.get()
            try:
                if item is None:
                    self._writer.close()
                    return
                ip, doc = item
                self._writer.cmd("SET", KEY_PREFIX + ip, doc, "EX", str(self.ttl))
            finally:
                self._q.task_done()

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
