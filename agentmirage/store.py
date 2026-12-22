"""SQLite store: scored events, per-client summary, and per-IP engine state.

Same tables as edge/migrations/0001_init.sql plus `ipstate`, so a restart keeps
scores and blocks. Only requests that added points are written; the query
string is never stored.
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from . import local_tz
from .campaigns import MEMBER, scraping_campaigns
from .engine import Event, IpState
from .game import SCRIPT_BELOW
from .pagecheck import COLS as PAGE_COLS

# agentmirage/schema.sql is the same file as edge/migrations/0001_init.sql (a test keeps them equal).
SCHEMA = Path(__file__).resolve().parent / "schema.sql"
LEVEL_RANK_SQL = "(CASE {c} WHEN 'block' THEN 3 WHEN 'suspect' THEN 2 WHEN 'watch' THEN 1 ELSE 0 END)"

IPSTATE_SQL = """
CREATE TABLE IF NOT EXISTS ipstate (
  ip      TEXT PRIMARY KEY,
  last_t  REAL NOT NULL,
  state   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ipstate_last_t ON ipstate (last_t);
"""

# The game trap (game.py): one row per game, rewritten on every move, so the console sees it live.
GAMES_SQL = """
CREATE TABLE IF NOT EXISTS games (
  id      TEXT PRIMARY KEY,
  site    TEXT NOT NULL,
  ip      TEXT NOT NULL,
  ua      TEXT,
  family  TEXT,
  country TEXT,
  started REAL NOT NULL,
  last    REAL NOT NULL,          -- the latest move
  moves   INTEGER NOT NULL,
  score   INTEGER NOT NULL,
  status  TEXT NOT NULL,          -- playing, over, left
  board   TEXT NOT NULL,          -- 64 cells, "." is empty
  crate   TEXT,                   -- the crate waiting to be placed
  pace    REAL,                   -- median seconds between moves
  sent    INTEGER NOT NULL,       -- bytes of game text sent
  test    INTEGER NOT NULL,       -- played from an allow-listed address: shown, never counted
  log     TEXT NOT NULL           -- JSON [[shape, turn, row, col, seconds], ...]
);
CREATE INDEX IF NOT EXISTS games_started ON games (started);
CREATE INDEX IF NOT EXISTS games_last ON games (last);
CREATE TABLE IF NOT EXISTS game_paths (site TEXT PRIMARY KEY, path TEXT NOT NULL);
"""

# Every refused request, counted per day, site and address. `events` holds only requests that added points, so a
# blocked client that keeps knocking is mostly missing there.
REFUSED_SQL = """
CREATE TABLE IF NOT EXISTS refused_daily (
  day      TEXT NOT NULL,         -- YYYY-MM-DD in UTC+3
  site     TEXT NOT NULL,
  ip       TEXT NOT NULL,
  category TEXT,
  country  TEXT,
  n        INTEGER NOT NULL,
  PRIMARY KEY (day, site, ip)
);
"""
# All requests per kind of client (traffic.py). No addresses.
TRAFFIC_SQL = """
CREATE TABLE IF NOT EXISTS traffic_daily (
  day      TEXT NOT NULL,         -- YYYY-MM-DD in UTC+3
  site     TEXT NOT NULL,
  kind     TEXT NOT NULL,         -- a User-Agent family, "crawler" (verified) or "preview"
  requests INTEGER NOT NULL,
  refused  INTEGER NOT NULL,      -- 403
  limited  INTEGER NOT NULL,      -- 429
  c1 INTEGER NOT NULL, c10 INTEGER NOT NULL, c100 INTEGER NOT NULL, c1000 INTEGER NOT NULL,
  c10000 INTEGER NOT NULL,        -- clients that reached this many requests that day
  PRIMARY KEY (day, site, kind)
);
"""
TRAFFIC_COLS = ("requests", "refused", "limited", "c1", "c10", "c100", "c1000", "c10000")
TARPIT_SQL = """
CREATE TABLE IF NOT EXISTS tarpit_daily (
  day      TEXT NOT NULL,
  site     TEXT NOT NULL,
  requests INTEGER NOT NULL,
  bytes    INTEGER NOT NULL,
  PRIMARY KEY (day, site)
);
"""
# pagecheck.py, refusal.py and campaigns.py. Only `refusals` holds addresses, those of refused clients.
PAGES_SQL = """
CREATE TABLE IF NOT EXISTS page_daily (
  day     TEXT NOT NULL,
  site    TEXT NOT NULL,
  passed  INTEGER NOT NULL, passed_loaded  INTEGER NOT NULL,   -- clients that opened a page; those that loaded it like a browser
  refused INTEGER NOT NULL, refused_loaded INTEGER NOT NULL,
  PRIMARY KEY (day, site)
);
CREATE TABLE IF NOT EXISTS refusals (
  code    TEXT PRIMARY KEY,       -- one per day, site and address
  site    TEXT NOT NULL,
  ip      TEXT NOT NULL,
  first   REAL NOT NULL,
  last    REAL NOT NULL,
  n       INTEGER NOT NULL,       -- refused requests
  reason  TEXT NOT NULL,          -- refusal.REASONS, of the first one
  hits    TEXT NOT NULL,          -- JSON list of rule ids, of the first one
  method  TEXT NOT NULL,
  path    TEXT NOT NULL,          -- without the query string
  ua      TEXT,
  country TEXT,
  hfp     TEXT,
  loaded  INTEGER NOT NULL        -- 1: the 403 page was loaded like a browser does, so probably a person
);
CREATE INDEX IF NOT EXISTS refusals_last ON refusals (last);
CREATE INDEX IF NOT EXISTS refusals_ip ON refusals (ip);
CREATE TABLE IF NOT EXISTS campaign_loads (
  day  TEXT NOT NULL,
  site TEXT NOT NULL,
  hfp  TEXT NOT NULL,
  n    INTEGER NOT NULL,          -- clients counted into a campaign that then loaded the page: probable mistakes
  PRIMARY KEY (day, site, hfp)
);
CREATE TABLE IF NOT EXISTS pace_daily (  -- pace.py: collectors that query one endpoint at one pace; no addresses
  day       TEXT NOT NULL,
  site      TEXT NOT NULL,
  endpoint  TEXT NOT NULL,
  signature TEXT NOT NULL,
  ua        TEXT NOT NULL,
  first     REAL NOT NULL,
  last      REAL NOT NULL,
  ips       INTEGER NOT NULL,
  calls     INTEGER NOT NULL,
  marked    INTEGER NOT NULL,      -- calls that carried the rule
  refused   INTEGER NOT NULL,
  pace      REAL NOT NULL, low REAL NOT NULL, high REAL NOT NULL,   -- seconds between two calls of one address
  others    REAL NOT NULL,         -- the same for the endpoint's other visitors
  sure      INTEGER NOT NULL DEFAULT 1,     -- 0: refused only after someone confirmed it in the console
  PRIMARY KEY (day, site, endpoint, signature)
);
"""
DAY_OFFSET = 3 * 3600        # days are counted in UTC+3, like the console's clock


def day_of(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, local_tz()).date().isoformat()


def _schema_sql() -> str:
    return SCHEMA.read_text(encoding="utf-8")


def connect(path: str | Path, readonly: bool = False) -> sqlite3.Connection:
    if readonly:
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
    else:
        db = sqlite3.connect(path, timeout=5)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        db.executescript(_schema_sql() + IPSTATE_SQL + GAMES_SQL + REFUSED_SQL + TRAFFIC_SQL + TARPIT_SQL + PAGES_SQL)
        cols = {r[1] for r in db.execute("PRAGMA table_info(events)").fetchall()}
        if "ja4h" in cols and "hfp" not in cols:       # 0.2.0-0.2.1 databases: same values, new name
            db.execute("DROP INDEX IF EXISTS events_ja4h")
            db.execute("ALTER TABLE events RENAME COLUMN ja4h TO hfp")
        elif "hfp" not in cols:
            db.execute("ALTER TABLE events ADD COLUMN hfp TEXT")
        db.execute("CREATE INDEX IF NOT EXISTS events_hfp ON events (hfp)")
        if "sure" not in {r[1] for r in db.execute("PRAGMA table_info(pace_daily)").fetchall()}:       # a 0.4.0 database
            db.execute("ALTER TABLE pace_daily ADD COLUMN sure INTEGER NOT NULL DEFAULT 1")
        if db.execute("PRAGMA user_version").fetchone()[0] < 1:
            _relabel_fake_browsers(db)
            db.execute("PRAGMA user_version = 1")
            db.commit()
    db.row_factory = sqlite3.Row
    return db


# 0.2.4 split `fake_browser` (rank 5) off `scanner` (rank 3) and so moved `bot` and later classes up by one. Saved states
# keep the older numbers plus a flag: a 0.2.3 proxy (a rollback, or another node on the same Redis) still reads them.
SCANNER, FAKE_BROWSER = 3, 5
FAKE_BROWSER_RULES = {"client.spoofed_browser", "client.distributed_fingerprint"}
ONLY_FAKE = FAKE_BROWSER_RULES | {"bot.declared"}


def _is_fake_browser(rules: set[str]) -> bool:
    """These rule ids show a script posing as a browser and nothing worse."""
    return bool(rules & FAKE_BROWSER_RULES) and rules <= ONLY_FAKE


def _relabel_fake_browsers(db: sqlite3.Connection) -> None:
    """Once, for databases from before 0.2.4: move clients recorded as scanners that were only fake browsers."""
    seen: dict[str, set[str]] = {}
    for ip, hits in db.execute("""SELECT DISTINCT ip, hits FROM events
                                  WHERE ip IN (SELECT ip FROM clients WHERE category = 'scanner')"""):
        seen.setdefault(ip, set()).update(json.loads(hits))
    ips = [(ip,) for ip, rules in seen.items() if _is_fake_browser(rules)]
    for table in ("clients", "events", "refused_daily"):
        db.executemany(f"UPDATE {table} SET category = 'fake_browser' WHERE ip = ? AND category = 'scanner'", ips)  # noqa: S608


def _rank_out(rank: int | None) -> int | None:
    if rank is None or rank < FAKE_BROWSER:
        return rank
    return SCANNER if rank == FAKE_BROWSER else rank - 1


def _rank_in(o: dict[str, Any]) -> int | None:
    rank = o["category_rank"]
    if o.get("fake_browser") or (rank == SCANNER and _is_fake_browser(set(o["last_scored"]))):
        return FAKE_BROWSER
    return rank if rank is None or rank < FAKE_BROWSER else rank + 1


def state_to_json(st: IpState) -> str:
    return json.dumps({
        "events": [e.__dict__ for e in st.events],
        "points": st.points, "last_t": st.last_t, "last_scored": st.last_scored,
        "category_rank": _rank_out(st.category_rank), "fake_browser": st.category_rank == FAKE_BROWSER,
        "frameworks": sorted(st.frameworks),
        "blocked_until": st.blocked_until, "site_blocked": st.site_blocked,
    })


def state_from_json(text: str) -> IpState:
    o = json.loads(text)
    st = IpState()
    st.events.extend(Event(**e) for e in o["events"])
    st.points = o["points"]
    st.last_t = o["last_t"]
    st.last_scored = o["last_scored"]
    st.category_rank = _rank_in(o)
    st.frameworks = set(o["frameworks"])
    st.blocked_until = o.get("blocked_until", 0.0)
    st.site_blocked = o.get("site_blocked") or {}
    return st


class Store:
    def __init__(self, path: str | Path):
        self.db = connect(path)

    def close(self) -> None:
        self.db.close()

    def load_states(self, newer_than: float) -> dict[str, IpState]:
        rows = self.db.execute("SELECT ip, state FROM ipstate WHERE last_t >= ?", (newer_than,)).fetchall()
        return {r["ip"]: state_from_json(r["state"]) for r in rows}

    def save_state(self, ip: str, st: IpState, *, commit: bool = True) -> None:
        self.db.execute(
            "INSERT INTO ipstate (ip, last_t, state) VALUES (?, ?, ?) "
            "ON CONFLICT (ip) DO UPDATE SET last_t = excluded.last_t, state = excluded.state",
            (ip, st.last_t or 0, state_to_json(st)),
        )
        if commit:
            self.db.commit()

    def record(self, ev: dict[str, Any], res: dict[str, Any], *, commit: bool = True) -> None:
        ts = int(ev["t"])
        fw = json.dumps(res["frameworks"])
        self.db.execute(
            """INSERT INTO events (ts, site, ip, method, path, status, ua, family, country, asn, hits, scored,
                                   points, level, category, frameworks, ray, hfp)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (ts, ev["site"], ev["ip"], ev["method"][:10], ev["path"][:512], ev["status"], ev["ua"][:512],
             ev["family"], ev.get("country"), None, json.dumps(res["hits"]), json.dumps(res["scored"]),
             res["points"], res["level"], res["category"], fw, ev.get("ray"), ev.get("hfp")),
        )
        rank_new = LEVEL_RANK_SQL.format(c="excluded.max_level")
        rank_old = LEVEL_RANK_SQL.format(c="clients.max_level")
        self.db.execute(
            f"""INSERT INTO clients (ip, first_seen, last_seen, sites, points, max_level, category, frameworks,
                                     last_ua, country, asn)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                ON CONFLICT (ip) DO UPDATE SET
                  last_seen = excluded.last_seen,
                  sites = CASE WHEN instr(',' || clients.sites || ',', ',' || excluded.sites || ',') > 0
                               THEN clients.sites ELSE clients.sites || ',' || excluded.sites END,
                  points = excluded.points,
                  max_level = CASE WHEN {rank_new} > {rank_old} THEN excluded.max_level ELSE clients.max_level END,
                  category = excluded.category,
                  frameworks = excluded.frameworks,
                  last_ua = excluded.last_ua,
                  country = excluded.country""",
            (ev["ip"], ts, ts, ev["site"], res["points"], res["level"], res["category"], fw,
             ev["ua"][:512], ev.get("country")),
        )
        if commit:
            self.db.commit()

    def record_and_save(self, ev: dict[str, Any], res: dict[str, Any], ip: str, st: IpState) -> None:
        """Record a scored event and persist IP state in a single SQLite transaction."""
        self.record(ev, res, commit=False)
        self.save_state(ip, st, commit=False)
        self.db.commit()

    def add_refused(self, counts: dict[tuple[str, str, str], list[Any]]) -> None:
        """Add counted refusals: {(day, site, ip): [n, category, country]}."""
        self.db.executemany(
            """INSERT INTO refused_daily (day, site, ip, n, category, country) VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT (day, site, ip) DO UPDATE SET n = n + excluded.n,
                 category = CASE WHEN excluded.category = 'bot' THEN COALESCE(category, 'bot') ELSE excluded.category END,
                 country = COALESCE(excluded.country, country)""", [(*k, *v) for k, v in counts.items()])
        self.db.commit()

    def add_traffic(self, rows: dict[tuple[str, str, str], list[int]]) -> None:
        """Add request counts: {(day, site, kind): [one number per TRAFFIC_COLS]}."""
        cols = ", ".join(TRAFFIC_COLS)
        self.db.executemany(
            f"INSERT INTO traffic_daily (day, site, kind, {cols}) VALUES ({', '.join('?' * (3 + len(TRAFFIC_COLS)))}) "  # noqa: S608
            f"ON CONFLICT (day, site, kind) DO UPDATE SET {', '.join(f'{c} = {c} + excluded.{c}' for c in TRAFFIC_COLS)}",
            [(*k, *v) for k, v in rows.items()])
        self.db.commit()

    def add_pages(self, rows: dict[tuple[str, str], list[int]]) -> None:
        """Add page-load counts: {(day, site): [one number per pagecheck.COLS]}."""
        self.db.executemany(
            f"INSERT INTO page_daily (day, site, {', '.join(PAGE_COLS)}) VALUES (?, ?, ?, ?, ?, ?) "  # noqa: S608
            f"ON CONFLICT (day, site) DO UPDATE SET {', '.join(f'{c} = {c} + excluded.{c}' for c in PAGE_COLS)}",
            [(*k, *v) for k, v in rows.items()])
        self.db.commit()

    def add_refusals(self, rows: list[dict[str, Any]], loaded: set[str]) -> None:
        """Write refusal records, and mark those whose 403 page was loaded like a browser does."""
        self.db.executemany(
            """INSERT INTO refusals (code, site, ip, first, last, n, reason, hits, method, path, ua, country, hfp, loaded)
               VALUES (:code, :site, :ip, :first, :last, :n, :reason, :hits, :method, :path, :ua, :country, :hfp, 0)
               ON CONFLICT (code) DO UPDATE SET last = MAX(last, excluded.last), n = n + excluded.n""", rows)
        self.db.executemany("UPDATE refusals SET loaded = 1 WHERE code = ?", [(c,) for c in loaded])
        self.db.commit()

    def add_campaign_loads(self, rows: dict[tuple[str, str, str], int]) -> None:
        self.db.executemany("""INSERT INTO campaign_loads (day, site, hfp, n) VALUES (?, ?, ?, ?)
                               ON CONFLICT (day, site, hfp) DO UPDATE SET n = n + excluded.n""",
                            [(*k, v) for k, v in rows.items()])
        self.db.commit()

    def add_paces(self, rows: dict[tuple[str, str, str, str], dict[str, Any]]) -> None:
        self.db.executemany(
            """INSERT INTO pace_daily (day, site, endpoint, signature, ua, first, last, ips, calls, marked, refused, pace, low, high, others, sure)
               VALUES (:day, :site, :endpoint, :signature, :ua, :first, :last, :ips, :calls, :marked, :refused, :pace, :low, :high, :others, :sure)
               ON CONFLICT (day, site, endpoint, signature) DO UPDATE SET first = MIN(first, excluded.first), last = MAX(last, excluded.last),
                 ips = ips + excluded.ips, calls = calls + excluded.calls, marked = marked + excluded.marked,
                 refused = refused + excluded.refused, pace = excluded.pace, low = excluded.low, high = excluded.high,
                 others = excluded.others, sure = excluded.sure""",
            [{**r, "day": k[0], "site": k[1], "endpoint": k[2], "signature": k[3]} for k, r in rows.items()])
        self.db.commit()

    # -- the game trap
    def game_save(self, g: dict[str, Any]) -> None:
        """Insert a new game (with ua, family, country) or update the fields a move changes."""
        if "ua" in g:
            cols = ", ".join(g)
            self.db.execute(f"INSERT INTO games ({cols}) VALUES ({', '.join('?' * len(g))})",  # noqa: S608
                            list(g.values()))
        else:
            self.db.execute("UPDATE games SET last = :last, moves = :moves, score = :score, status = :status, "
                            "board = :board, crate = :crate, pace = :pace, sent = :sent, log = :log WHERE id = :id", g)
        self.db.commit()

    def games_abandon(self) -> None:
        self.db.execute("UPDATE games SET status = 'left' WHERE status = 'playing'")
        self.db.commit()

    def game_paths(self, paths: dict[str, str]) -> None:
        """Where each site's game is, for the console (only the proxy knows the trap seed)."""
        self.db.execute("DELETE FROM game_paths")
        self.db.executemany("INSERT INTO game_paths (site, path) VALUES (?, ?)", list(paths.items()))
        self.db.commit()

    def add_tarpit(self, day: str, site: str, n_bytes: int) -> None:
        self.db.execute(
            """INSERT INTO tarpit_daily (day, site, requests, bytes) VALUES (?, ?, 1, ?)
               ON CONFLICT (day, site) DO UPDATE SET requests = requests + 1, bytes = bytes + excluded.bytes""",
            (day, site, int(n_bytes)),
        )
        self.db.commit()

    def prune(self, retention_days: int, state_days: float = 2) -> None:
        now = time.time()
        cut = int(now - retention_days * 86400)
        self.db.execute("DELETE FROM events WHERE ts < ?", (cut,))
        self.db.execute("DELETE FROM clients WHERE last_seen < ?", (cut,))
        self.db.execute("DELETE FROM games WHERE last < ?", (cut,))
        self.db.execute("DELETE FROM refused_daily WHERE day < ?", (day_of(cut),))
        self.db.execute("DELETE FROM traffic_daily WHERE day < ?", (day_of(cut),))
        self.db.execute("DELETE FROM tarpit_daily WHERE day < ?", (day_of(cut),))
        self.db.execute("DELETE FROM page_daily WHERE day < ?", (day_of(cut),))
        self.db.execute("DELETE FROM campaign_loads WHERE day < ?", (day_of(cut),))
        self.db.execute("DELETE FROM pace_daily WHERE day < ?", (day_of(cut),))
        self.db.execute("DELETE FROM refusals WHERE last < ?", (cut,))
        self.db.execute("DELETE FROM ipstate WHERE last_t < ?", (now - state_days * 86400,))
        self.db.commit()


def summary(db: sqlite3.Connection, hours: int, skip: list[tuple[str, str]] | None = None) -> dict[str, Any]:
    """The overview's figures. ``skip``: campaigns, as (site, fingerprint), whose clients and requests are left out of
    the two lists (never out of the counts), so that one campaign does not hide everything else."""
    now = time.time()
    since = int(now - hours * 3600)
    member = f"FROM events WHERE ts >= ? AND site = ? AND hfp = ? AND {MEMBER}"
    no_top = "".join(f" AND ip NOT IN (SELECT ip {member})" for _ in skip or ())
    no_recent = "".join(f" AND NOT (site = ? AND COALESCE(hfp, '') = ? AND {MEMBER})" for _ in skip or ())
    top_args = [x for site, fp in skip or () for x in (since, site, fp)]
    recent_args = [x for pair in skip or () for x in pair]
    rank = LEVEL_RANK_SQL.format(c="max_level")
    levels = {r["level"]: r["n"] for r in db.execute(
        "SELECT max_level AS level, COUNT(*) AS n FROM clients WHERE last_seen >= ? GROUP BY max_level", (since,))}
    top = [dict(r) | {"frameworks": json.loads(r["frameworks"] or "[]")} for r in db.execute(
        f"""SELECT ip, sites, points, max_level, category, frameworks, last_ua, country, last_seen
              FROM clients WHERE last_seen >= ? AND max_level != 'none'{no_top}
             ORDER BY {rank} DESC, last_seen >= ? DESC, points DESC LIMIT 50""", (since, *top_args, int(now - 86400)))]
    rules = [dict(r) for r in db.execute(
        """SELECT value AS rule, COUNT(*) AS n FROM events, json_each(events.scored)
            WHERE ts >= ? GROUP BY value ORDER BY n DESC LIMIT 30""", (since,))]
    sites = [dict(r) for r in db.execute(
        "SELECT site, COUNT(DISTINCT ip) AS clients, COUNT(*) AS events FROM events WHERE ts >= ? GROUP BY site",
        (since,))]
    recent = [dict(r) for r in db.execute(
        f"""SELECT ts, site, ip, method, path, status, ua, country, hits, scored, points, level, category
             FROM events WHERE ts >= ?{no_recent} ORDER BY ts DESC, id DESC LIMIT 100""", (since, *recent_args))]  # noqa: S608
    return {
        "hours": hours,
        "levels": {k: levels.get(k, 0) for k in ("block", "suspect", "watch")},
        "top": top, "rules": rules, "sites": sites, "recent": recent,
    }


def paces(db: sqlite3.Connection, hours: int, now: float | None = None, until: float | None = None) -> list[dict[str, Any]]:
    """Collectors that keep one pace (pace.py) in the range, the most recent first. Addresses are counted once a day."""
    now = time.time() if now is None else now
    try:
        rows = db.execute("SELECT * FROM pace_daily WHERE last >= ? AND first < ? ORDER BY day",
                          (now - hours * 3600, now + 86400 if until is None else until)).fetchall()
    except sqlite3.OperationalError:       # a database from before this table
        return []
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    for r in rows:                         # the last day says how it looks now
        key = (r["site"], r["endpoint"], r["signature"])
        old = out.get(key)
        c = out[key] = {"sure": 1, **dict(r), "requests": r["calls"], "active": now - r["last"] < 3600}
        if old:
            c.update(first=min(old["first"], c["first"]), last=max(old["last"], c["last"]), **{k: old[k] + c[k] for k in ("ips", "requests", "marked", "refused")})
            c["active"] = now - c["last"] < 3600
    return sorted(out.values(), key=lambda c: -c["last"])[:20]


def blocked_members(db: sqlite3.Connection, campaigns: list[tuple[str, str]], hours: int, now: float | None = None) -> int:
    """How many clients at the block level belong to one of ``campaigns``, given as (site, fingerprint)."""
    if not campaigns:
        return 0
    since = int((time.time() if now is None else now) - hours * 3600)
    any_of = " OR ".join("(site = ? AND hfp = ?)" for _ in campaigns)
    return db.execute(f"""SELECT COUNT(*) AS n FROM clients WHERE last_seen >= ? AND max_level = 'block'
                           AND ip IN (SELECT ip FROM events WHERE ts >= ? AND ({any_of}) AND {MEMBER})""",  # noqa: S608
                      (since, since, *(x for c in campaigns for x in c))).fetchone()["n"]


def _bucket_seconds(hours: int) -> int:
    if hours <= 1:
        return 300          # 12 × 5 min
    if hours <= 24:
        return 3600         # 24 × 1 h
    if hours <= 168:
        return 6 * 3600     # 28 × 6 h
    return 86400            # 30 × 1 day


def soc(db: sqlite3.Connection, hours: int, now: float | None = None) -> dict[str, Any]:
    """Extra aggregates for the console (the JSON API keeps using `summary`)."""
    now = time.time() if now is None else now
    since = int(now - hours * 3600)
    size = _bucket_seconds(hours)
    first = since // size
    last = int(now) // size
    counts: dict[int, dict[str, int]] = {b: {} for b in range(first, last + 1)}
    for r in db.execute(
            "SELECT ts / ? AS b, level, COUNT(*) AS n FROM events WHERE ts >= ? GROUP BY b, level", (size, since)):
        if r["b"] in counts:
            counts[r["b"]][r["level"]] = r["n"]
    timeline = [{"start": b * size, "size": size, **counts[b]} for b in sorted(counts)][-30:]

    totals = db.execute(
        "SELECT COUNT(*) AS events, COUNT(DISTINCT ip) AS ips, MAX(ts) AS last_ts FROM events WHERE ts >= ?",
        (since,)).fetchone()
    last_any = db.execute("SELECT MAX(ts) AS t FROM events").fetchone()["t"]
    categories = [dict(r) for r in db.execute(
        """SELECT category, COUNT(*) AS n FROM clients
            WHERE last_seen >= ? AND category IS NOT NULL GROUP BY category ORDER BY n DESC""", (since,))]
    frameworks = {r["fw"]: {"ips": r["ips"], "last_seen": r["last_seen"]} for r in db.execute(
        """SELECT value AS fw, COUNT(*) AS ips, MAX(last_seen) AS last_seen
             FROM clients, json_each(clients.frameworks) WHERE last_seen >= ? GROUP BY value""", (since,))}
    countries = [dict(r) for r in db.execute(
        """SELECT COALESCE(country, '??') AS country, COUNT(*) AS n FROM clients
            WHERE last_seen >= ? AND max_level != 'none' GROUP BY 1 ORDER BY n DESC LIMIT 8""", (since,))]
    hot = db.execute(
        f"""SELECT ip, sites, points, max_level, category, frameworks FROM clients WHERE last_seen >= ?
             ORDER BY {LEVEL_RANK_SQL.format(c='max_level')} DESC, points DESC LIMIT 1""", (int(now - 3600),)).fetchone()
    return {
        "bucket_seconds": size,
        "timeline": timeline,
        "events": totals["events"],
        "ips": totals["ips"],
        "last_event": last_any,
        "categories": categories,
        "frameworks": frameworks,
        "countries": countries,
        "posture_1h": hot["max_level"] if hot else "none",
        "posture_lead": (dict(hot) | {"frameworks": json.loads(hot["frameworks"] or "[]")}) if hot else None,
    }


# ------------------------------------------------------------------ console pages (read-only)

def countries(db: sqlite3.Connection, hours: int, now: float | None = None) -> list[dict[str, Any]]:
    """Per country: distinct clients (also by the worst level each reached) and scored events in the range."""
    since = int((time.time() if now is None else now) - hours * 3600)
    rank = LEVEL_RANK_SQL.format(c="level")
    return [dict(r) for r in db.execute(
        f"""SELECT country, COUNT(*) AS clients, SUM(n) AS events, SUM(refused) AS refused, SUM(worst = 3) AS block,
                   SUM(worst = 2) AS suspect, SUM(worst = 1) AS watch, SUM(worst = 0) AS none
              FROM (SELECT COALESCE(NULLIF(country, ''), '??') AS country, ip, COUNT(*) AS n,
                           SUM(status = 403) AS refused, MAX({rank}) AS worst
                      FROM events WHERE ts >= ? GROUP BY 1, 2)
             GROUP BY 1 ORDER BY clients DESC, events DESC""", (since,))]  # noqa: S608


def traffic(db: sqlite3.Connection, days: int = 14, now: float | None = None) -> list[dict[str, Any]]:
    """Requests per site and kind of client over the last ``days`` days, the busiest kind first."""
    since = day_of((time.time() if now is None else now) - (days - 1) * 86400)
    sums = ", ".join(f"SUM({c}) AS {c}" for c in TRAFFIC_COLS)
    try:
        return [dict(r) for r in db.execute(
            f"SELECT site, kind, MIN(day) AS since, COUNT(*) AS days, {sums} FROM traffic_daily WHERE day >= ? "  # noqa: S608
            "GROUP BY site, kind ORDER BY site, requests DESC, kind", (since,))]
    except sqlite3.OperationalError:      # a database from before the counter
        return []


def refused(db: sqlite3.Connection, hours: int, now: float | None = None) -> dict[str, int]:
    """Refused requests (403) and the clients behind them, plus clients that declared themselves bots."""
    since = int((time.time() if now is None else now) - hours * 3600)
    r = db.execute("SELECT COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM events WHERE ts >= ? AND status = 403",
                   (since,)).fetchone()
    bots = db.execute("SELECT COUNT(DISTINCT ip) AS n FROM events WHERE ts >= ? AND hits LIKE '%\"bot.%'",
                      (since,)).fetchone()
    return {"requests": r["n"] or 0, "ips": r["ips"] or 0, "bots": bots["n"] or 0}


def pages(db: sqlite3.Connection, days: int = 14, now: float | None = None) -> list[dict[str, Any]]:
    """Per site: clients that opened a page and those that loaded it like a browser, passed and refused apart."""
    since = day_of((time.time() if now is None else now) - (days - 1) * 86400)
    try:
        return [dict(r) for r in db.execute(
            f"""SELECT site, MIN(day) AS since, {', '.join(f'SUM({c}) AS {c}' for c in PAGE_COLS)} FROM page_daily
                 WHERE day >= ? GROUP BY site ORDER BY site""", (since,))]  # noqa: S608
    except sqlite3.OperationalError:
        return []


def refusal(db: sqlite3.Connection, code: str) -> dict[str, Any] | None:
    try:
        r = db.execute("SELECT * FROM refusals WHERE code = ?", (code,)).fetchone()
    except sqlite3.OperationalError:
        return None
    return dict(r) if r else None


def refusals(db: sqlite3.Connection, hours: int, now: float | None = None, limit: int = 100) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Refused clients that loaded the 403 page like a browser, newest first, and how many clients were refused in all."""
    since = (time.time() if now is None else now) - hours * 3600
    try:
        rows = [dict(r) for r in db.execute(
            "SELECT * FROM refusals WHERE last >= ? AND loaded = 1 ORDER BY last DESC LIMIT ?", (since, limit))]
        t = db.execute("SELECT COUNT(*) AS n, COALESCE(SUM(loaded), 0) AS loaded FROM refusals WHERE last >= ?", (since,)).fetchone()
    except sqlite3.OperationalError:
        return [], {"clients": 0, "loaded": 0}
    return rows, {"clients": t["n"], "loaded": t["loaded"]}


TRAP_HITS = ("deception.html_comment_trap", "deception.robots_trap", "deception.decoy_env", "deception.game_opened",
             "deception.game_played")
_TRAPPED = f"EXISTS (SELECT 1 FROM json_each(events.hits) WHERE value IN {TRAP_HITS})"
OUTCOMES = {"refused": "status = 403", "trap": f"status != 403 AND {_TRAPPED}",
            "passed": f"status != 403 AND NOT {_TRAPPED}"}


def outcome(row: dict[str, Any]) -> str:
    """What became of a recorded request: refused, answered by a trap, or passed on to the site."""
    if row["status"] == 403:
        return "refused"
    return "trap" if set(json.loads(row.get("hits") or "[]")) & set(TRAP_HITS) else "passed"


def _like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def events(db: sqlite3.Connection, hours: int, *, site: str = "", level: str = "", ip: str = "", rule: str = "",
           country: str = "", result: str = "", q: str = "", method: str = "", status: str = "", hfp: str = "",
           limit: int = 100, offset: int = 0, now: float | None = None) -> tuple[list[dict], int]:
    """Scored requests, newest first, filtered; and how many match in total."""
    since = int((time.time() if now is None else now) - hours * 3600)
    where, args = ["ts >= ?"], [since]
    for col, val in (("site", site), ("level", level), ("ip", ip), ("country", country), ("hfp", hfp)):
        if val:
            where.append(f"{col} = ?")
            args.append(val)
    if hfp:                                      # one campaign's requests
        where.append(MEMBER)
    if method:
        where.append("method = ?")
        args.append(method.upper())
    if status:
        s = status.strip().lower()
        if s in ("2xx", "3xx", "4xx", "5xx"):
            lo = int(s[0]) * 100
            where.append("status >= ? AND status < ?")
            args.extend([lo, lo + 100])
        elif s.isdigit():
            where.append("status = ?")
            args.append(int(s))
    if q:
        pat = f"%{_like_escape(q.strip().lower())}%"
        where.append("(lower(path) LIKE ? ESCAPE '\\' OR lower(COALESCE(ua, '')) LIKE ? ESCAPE '\\' "
                     "OR lower(ip) LIKE ? ESCAPE '\\' OR lower(hits) LIKE ? ESCAPE '\\' "
                     "OR lower(COALESCE(site, '')) LIKE ? ESCAPE '\\')")
        args.extend([pat] * 5)
    if result in OUTCOMES:
        where.append(OUTCOMES[result])
    if rule.endswith(".*"):                      # a family: "feed.*" is every approved marker
        where.append("EXISTS (SELECT 1 FROM json_each(events.hits) WHERE substr(value, 1, ?) = ?)")
        args.extend([len(rule) - 1, rule[:-1]])
    elif rule:
        where.append("EXISTS (SELECT 1 FROM json_each(events.hits) WHERE value = ?)")
        args.append(rule)
    cond = " AND ".join(where)
    total = db.execute(f"SELECT COUNT(*) AS n FROM events WHERE {cond}", args).fetchone()["n"]  # noqa: S608
    rows = [dict(r) for r in db.execute(
        f"""SELECT ts, site, ip, method, path, status, ua, country, hits, scored, points, level, category
              FROM events WHERE {cond} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?""",  # noqa: S608
        [*args, limit, offset])]
    return rows, total


def client(db: sqlite3.Connection, ip: str) -> dict[str, Any] | None:
    """One client's record and its last 200 scored requests."""
    row = db.execute("SELECT * FROM clients WHERE ip = ?", (ip,)).fetchone()
    if row is None:
        return None
    out = dict(row) | {"frameworks": json.loads(row["frameworks"] or "[]")}
    out["events"] = [dict(r) for r in db.execute(
        """SELECT ts, site, method, path, status, ua, hits, scored, points, level FROM events
            WHERE ip = ? ORDER BY ts DESC, id DESC LIMIT 200""", (ip,))]
    out["rules"] = [dict(r) for r in db.execute(
        """SELECT value AS rule, COUNT(*) AS n FROM events, json_each(events.scored) WHERE ip = ?
            GROUP BY value ORDER BY n DESC""", (ip,))]
    return out


def rule_hits(db: sqlite3.Connection, hours: int, now: float | None = None) -> dict[tuple[str, str], int]:
    """(site, rule id) -> times the rule matched in the range."""
    since = int((time.time() if now is None else now) - hours * 3600)
    return {(r["site"], r["rule"]): r["n"] for r in db.execute(
        """SELECT site, value AS rule, COUNT(*) AS n FROM events, json_each(events.hits)
            WHERE ts >= ? GROUP BY site, value""", (since,))}


def feed_impact(db: sqlite3.Connection, hours: int, now: float | None = None, recent: int = 100) -> dict[str, Any]:
    """What the approved feed markers (rule ids ``feed.*``) caught in the range: totals, per marker, newest rows."""
    since = int((time.time() if now is None else now) - hours * 3600)
    per: dict[str, dict[str, Any]] = {}
    for r in db.execute(
            """SELECT j.value AS id, COUNT(*) AS n, SUM(e.status = 403) AS refused, COUNT(DISTINCT e.ip) AS ips,
                      MAX(e.ts) AS last
                 FROM events e, json_each(e.hits) j
                WHERE e.ts >= ? AND substr(j.value, 1, 5) = 'feed.' GROUP BY j.value""", (since,)):
        per[r["id"]] = dict(r)
    cond = "ts >= ? AND EXISTS (SELECT 1 FROM json_each(events.hits) WHERE substr(value, 1, 5) = 'feed.')"
    tot = db.execute(f"SELECT COUNT(*) AS n, SUM(status = 403) AS refused, COUNT(DISTINCT ip) AS ips "  # noqa: S608
                     f"FROM events WHERE {cond}", (since,)).fetchone()
    rows = [dict(r) for r in db.execute(
        f"""SELECT ts, site, ip, method, path, status, ua, country, hits, scored, points, level, category
              FROM events WHERE {cond} ORDER BY ts DESC, id DESC LIMIT ?""", (since, recent))]  # noqa: S608
    return {"requests": tot["n"] or 0, "refused": tot["refused"] or 0, "ips": tot["ips"] or 0,
            "per": per, "recent": rows}


def ua_seen(db: sqlite3.Connection, values: dict[str, str], since: float) -> dict[str, int]:
    """For each ``{id: text}``, the clients whose recorded User-Agent contains the text (case ignored).

    One read of the distinct (User-Agent, IP) pairs instead of one table scan per text."""
    by_ua: dict[str, set[str]] = {}
    for r in db.execute("SELECT DISTINCT lower(ua) AS ua, ip FROM events WHERE ts >= ? AND ua IS NOT NULL AND ua != ''",
                        (int(since),)):
        by_ua.setdefault(r["ua"], set()).add(r["ip"])
    out = {}
    for pid, text in values.items():
        needle = text.lower()
        ips: set[str] = set()
        for ua, s in by_ua.items():
            if needle in ua:
                ips |= s
        out[pid] = len(ips)
    return out


# ------------------------------------------------------------------ the game trap (read-only)

GAME_COLS = ("id, site, ip, ua, family, country, started, last, moves, score, status, board, crate, pace, sent, test")


def games(db: sqlite3.Connection, hours: int, now: float | None = None, live_for: int = 180) -> dict[str, Any]:
    """The game page's numbers: games being played now, totals and players in the range, the newest games, paths.

    A player is live while their latest move is at most ``live_for`` seconds old, with the game they touched last. Test games (allow-listed addresses) are
    listed but never counted."""
    now = time.time() if now is None else now
    since = now - hours * 3600
    try:
        live = [dict(r) for r in db.execute(
            f"""SELECT {GAME_COLS}, (SELECT COUNT(*) FROM games p WHERE p.ip = games.ip AND p.started <= games.started) AS nth
                  FROM games WHERE status = 'playing' AND last >= ? ORDER BY last DESC""", (now - live_for,))]  # noqa: S608
        live = sorted({g["ip"]: g for g in reversed(live)}.values(), key=lambda g: g["started"])
        tot = dict(db.execute(
            """SELECT COUNT(*) AS games, COUNT(DISTINCT ip) AS ips, COALESCE(SUM(moves), 0) AS moves,
                      COALESCE(SUM(last - started), 0) AS seconds, COALESCE(MAX(score), 0) AS best,
                      COALESCE(SUM(score >= 9000), 0) AS near
                 FROM games WHERE last >= ? AND test = 0""", (since,)).fetchone())
        players = [dict(r) for r in db.execute(
            """SELECT ip, MAX(country) AS country, COUNT(*) AS games, SUM(moves) AS moves, SUM(last - started) AS seconds,
                      MAX(score) AS best, MIN(started) AS first, MAX(last) AS last, AVG(pace) AS pace,
                      SUM(CASE WHEN pace >= ? THEN sent ELSE 0 END) AS sent, GROUP_CONCAT(DISTINCT site) AS sites,
                      MAX(ua) AS ua
                 FROM games WHERE last >= ? AND test = 0 GROUP BY ip ORDER BY seconds DESC LIMIT 100""", (SCRIPT_BELOW, since))]
        recent = [dict(r) for r in db.execute(
            f"SELECT {GAME_COLS} FROM games WHERE last >= ? ORDER BY started DESC LIMIT 200", (since,))]  # noqa: S608
        paths = {r["site"]: r["path"] for r in db.execute("SELECT site, path FROM game_paths")}
        sent = db.execute("SELECT COALESCE(SUM(sent), 0) AS n FROM games WHERE last >= ? AND test = 0 AND pace >= ?",
                          (since, SCRIPT_BELOW)).fetchone()["n"]
    except sqlite3.OperationalError:      # a database from before the game trap; the proxy adds the tables
        return {"live": [], "total": {"games": 0, "ips": 0, "moves": 0, "seconds": 0, "best": 0, "near": 0},
                "players": [], "recent": [], "paths": {}, "sent": 0}
    return {"live": live, "total": tot, "players": players, "recent": recent, "paths": paths, "sent": sent}


def game(db: sqlite3.Connection, gid: str) -> dict[str, Any] | None:
    """One game with its move log."""
    try:
        r = db.execute("SELECT * FROM games WHERE id = ?", (gid,)).fetchone()
    except sqlite3.OperationalError:
        return None
    return dict(r) | {"log": json.loads(r["log"])} if r else None


def players_since(db: sqlite3.Connection, since: float, min_moves: int) -> list[dict[str, Any]]:
    """Addresses that played after ``since`` and made at least ``min_moves`` moves, first come first."""
    try:
        return [dict(r) for r in db.execute(
            """SELECT ip, MAX(country) AS country, GROUP_CONCAT(DISTINCT site) AS site, SUM(moves) AS moves,
                      SUM(last - started) AS seconds, MAX(score) AS best, AVG(pace) AS pace, MAX(ua) AS ua
                 FROM games WHERE last >= ? AND test = 0 GROUP BY ip HAVING SUM(moves) >= ? ORDER BY MIN(started)""",
            (since, min_moves))]
    except sqlite3.OperationalError:
        return []


# ------------------------------------------------------------------ one day (the daily message)

def day_stats(db: sqlite3.Connection, day: dt.date) -> dict[str, Any]:
    """What was refused on one calendar day (UTC+3), attacks apart from declared bots, and who played the game.

    The refusal counter is exact; a day from before it existed falls back to the recorded requests, a lower bound."""
    tz = local_tz()
    start = int(dt.datetime(day.year, day.month, day.day, tzinfo=tz).timestamp())
    nxt = day + dt.timedelta(days=1)
    end = int(dt.datetime(nxt.year, nxt.month, nxt.day, tzinfo=tz).timestamp())
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    # with a single MAX(), SQLite takes the other columns from that newest row
    for r in db.execute("""SELECT site, ip, COUNT(*) AS n, country, category, MAX(id) AS newest FROM events
                            WHERE ts >= ? AND ts < ? AND status = 403 GROUP BY site, ip""", (start, end)):
        rows[r["site"], r["ip"]] = dict(r)
    try:
        for r in db.execute("SELECT site, ip, n, country, category FROM refused_daily WHERE day = ?", (day.isoformat(),)):
            old = rows.get((r["site"], r["ip"]))
            if old is None or r["n"] >= old["n"]:
                rows[r["site"], r["ip"]] = dict(r)
    except sqlite3.OperationalError:      # a database from before the counter
        pass

    attacks = [r for r in rows.values() if r["category"] != "bot"]
    bots = [r for r in rows.values() if r["category"] == "bot"]

    def group(key: str) -> list[tuple[Any, int, int]]:
        out: dict[Any, tuple[int, set[str]]] = {}
        for r in attacks:
            n, ips = out.get(r[key], (0, set()))
            out[r[key]] = (n + r["n"], ips | {r["ip"]})
        return sorted(((k, n, len(ips)) for k, (n, ips) in out.items()), key=lambda x: (-x[1], str(x[0])))
    by_site: dict[str, list[int]] = {}               # site -> [attacks, bots], refused requests
    for r in rows.values():
        by_site.setdefault(r["site"], [0, 0])[r["category"] == "bot"] += r["n"]
    refused_ips = {r["ip"] for r in rows.values()}
    frameworks = [(r["fw"], r["n"]) for r in db.execute(
        """SELECT j.value AS fw, COUNT(DISTINCT ip) AS n FROM events e, json_each(e.frameworks) j
            WHERE ts >= ? AND ts < ? GROUP BY j.value ORDER BY n DESC, fw""", (start, end))]
    rules = [(r["rule"], r["n"]) for r in db.execute(
        """SELECT j.value AS rule, COUNT(*) AS n FROM events e, json_each(e.scored) j
            WHERE ts >= ? AND ts < ? AND j.value NOT IN ('bot.declared', 'bot.ai_refused', 'manual.block', 'client.campaign', 'client.same_pace')
            GROUP BY j.value ORDER BY n DESC, rule LIMIT 10""", (start, end))]
    suspects = {r["ip"] for r in db.execute(
        "SELECT DISTINCT ip FROM events WHERE ts >= ? AND ts < ? AND level IN ('suspect', 'block')", (start, end))}
    played = {"games": 0, "ips": 0, "moves": 0, "seconds": 0, "best": 0, "longest": 0}
    try:
        per = db.execute("""SELECT COUNT(*) AS games, SUM(moves) AS moves, SUM(last - started) AS seconds, MAX(score) AS best
                              FROM games WHERE started >= ? AND started < ? AND test = 0 AND moves > 0 GROUP BY ip""",
                         (start, end)).fetchall()
        if per:
            played = {"ips": len(per), "games": sum(r["games"] for r in per), "moves": sum(r["moves"] for r in per),
                      "seconds": sum(r["seconds"] for r in per), "best": max(r["best"] for r in per),
                      "longest": max(r["seconds"] for r in per)}
    except sqlite3.OperationalError:
        pass
    return {"campaigns": scraping_campaigns(db, 24, end, until=end), "paces": paces(db, 24, now=end - 1, until=end),
            "attacks": sum(r["n"] for r in attacks), "attack_ips": len({r["ip"] for r in attacks}),
            "bots": sum(r["n"] for r in bots), "bot_ips": len({r["ip"] for r in bots}),
            "categories": group("category"), "countries": group("country"), "by_site": by_site,
            "top": sorted(attacks, key=lambda r: -r["n"])[:5], "frameworks": frameworks, "rules": rules,
            "passed": len(suspects - refused_ips), "game": played}
