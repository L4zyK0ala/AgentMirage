"""The console's own access log: who signed in, what they opened, what they changed, what was refused.

Kept in ``access.sqlite3`` next to the database, a file of its own that only the console writes. The same records can go to the SIEM
over the syslog target of the Settings page, as they happen. Passwords, webhook addresses and form tokens never get in: of a
change only the fields in ``SAFE`` are kept.
"""

from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any

from .i18n import t

FILE_NAME = "access.sqlite3"
KINDS = ("login", "logout", "view", "export", "change", "denied")
SAFE = ("value", "site", "ip", "rule", "name", "id", "hours", "purpose", "endpoint", "ua", "kind", "every", "event", "gap", "scope", "ips", "group", "old", "source",
        "host", "port", "proto", "fmt", "min_level", "security", "on", "idle", "siem", "keep", "sid")
VIEW_AGAIN = 600             # the same page opened by the same session within ten minutes is one entry
SQL = """
CREATE TABLE IF NOT EXISTS access (
  id     INTEGER PRIMARY KEY AUTOINCREMENT,
  ts     REAL NOT NULL,
  user   TEXT NOT NULL,           -- "" while the console has no sign-in
  source TEXT NOT NULL,           -- local, ldap, tacacs, token or ""
  ip     TEXT NOT NULL,
  kind   TEXT NOT NULL,
  what   TEXT NOT NULL,           -- the action or the page
  detail TEXT NOT NULL,
  ok     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS access_ts ON access (ts);
"""


def kind_name(kind: str) -> str:
    return {"login": t("Sign-in", "Giriş"), "logout": t("Sign-out", "Çıkış"), "view": t("Page opened", "Sayfa açma"), "export": t("Download", "İndirme"),
            "change": t("Change", "Değişiklik"), "denied": t("No permission", "Yetkisiz deneme")}.get(kind, kind)


class Log:
    """Appends and reads entries. ``forward`` is called with every entry, for the SIEM."""

    def __init__(self, path: Path, forward: Any = None):
        self.path, self.forward = path, forward
        self._db: sqlite3.Connection | None = None
        self._seen: dict[tuple[str, str], float] = {}
        self._pruned = 0.0

    def _open(self) -> sqlite3.Connection:
        if self._db is None:
            if not self.path.exists():
                os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600))
            db = sqlite3.connect(self.path, timeout=5)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SQL)
            self._db = db
        return self._db

    def add(self, kind: str, what: str, *, user: str = "", source: str = "", ip: str = "", detail: str = "", ok: bool = True, now: float | None = None) -> None:
        now = time.time() if now is None else now
        rec = {"ts": now, "user": user[:80], "source": source, "ip": ip[:64], "kind": kind, "what": what[:120], "detail": " ".join(detail.split())[:500], "ok": bool(ok)}
        db = self._open()
        db.execute("INSERT INTO access (ts, user, source, ip, kind, what, detail, ok) VALUES (:ts, :user, :source, :ip, :kind, :what, :detail, :ok)", rec)
        db.commit()
        if self.forward:
            self.forward(rec)

    def view(self, sid: str, what: str, detail: str, now: float, **who: str) -> None:
        key = (sid, what + " " + detail)
        if now - self._seen.get(key, 0) < VIEW_AGAIN:
            return
        if len(self._seen) > 5000:
            self._seen = {k: v for k, v in self._seen.items() if now - v < VIEW_AGAIN}
        self._seen[key] = now
        self.add("view", what, detail=detail, now=now, **who)

    def prune(self, days: int, now: float) -> None:
        """Called on writes and reads; does its work once an hour."""
        if now - self._pruned > 3600:
            self._pruned = now
            db = self._open()
            db.execute("DELETE FROM access WHERE ts < ?", (now - days * 86400,))
            db.commit()

    def find(self, since: float, *, user: str = "", kind: str = "", q: str = "", failed: bool = False, limit: int = 100, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        where, args = ["ts >= ?"], [since]
        if user:
            where.append("user = ? COLLATE NOCASE")
            args.append(user)
        if kind in KINDS:
            where.append("kind = ?")
            args.append(kind)
        if failed:
            where.append("ok = 0")
        if q:
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append("(user LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\' OR what LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\')")
            args += [like] * 4
        cond, db = " AND ".join(where), self._open()
        n = db.execute(f"SELECT COUNT(*) AS n FROM access WHERE {cond}", args).fetchone()["n"]  # noqa: S608
        rows = db.execute(f"SELECT * FROM access WHERE {cond} ORDER BY id DESC LIMIT ? OFFSET ?", [*args, limit, offset])  # noqa: S608
        return [dict(r) for r in rows], n

    def users(self, since: float) -> list[str]:
        return [r["user"] for r in self._open().execute("SELECT DISTINCT user FROM access WHERE ts >= ? AND user != '' ORDER BY user COLLATE NOCASE LIMIT 200", (since,))]

    def close(self) -> None:
        if self._db is not None:
            self._db.close()
            self._db = None


def as_jsonl(rows: list[dict[str, Any]]) -> str:
    return "".join(json.dumps({**r, "ok": bool(r["ok"])}, ensure_ascii=False) + "\n" for r in rows)


def as_csv(rows: list[dict[str, Any]]) -> str:
    buf, cols = io.StringIO(), ("ts", "user", "source", "ip", "kind", "what", "detail", "ok")
    w = csv.writer(buf)
    w.writerow(cols)
    for r in rows:
        # a spreadsheet must not run a cell as a formula
        w.writerow(["'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v for v in (r[c] for c in cols)])
    return buf.getvalue()


def of_form(form: Any) -> str:
    """The harmless fields of a form as text."""
    out = []
    for k in SAFE:
        v = [str(x) for x in form.getall(k, [])]
        if v and any(v):
            out.append(f"{k}={','.join(v)[:120]}")
    return " ".join(out)
