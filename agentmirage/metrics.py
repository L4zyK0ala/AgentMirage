"""Prometheus /metrics exposition format (text/plain; version=0.0.4) from the read-only SQLite store.

Exposes request/event counters, active block counts, per-rule triggers, game trap time/tokens,
and API tarpit waste so Prometheus + Grafana can monitor AgentMirage out of the box.
"""

from __future__ import annotations

import sqlite3
import time
from typing import Any


def _esc(val: Any) -> str:
    return str(val or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render(db: sqlite3.Connection, *, mode: str = "observe", manual_blocks: int = 0,
           now: float | None = None) -> str:
    """Render Prometheus metrics text from the AgentMirage database."""
    now = time.time() if now is None else now
    since_24h = int(now - 86400)
    lines: list[str] = [
        "# HELP agentmirage_mode_block 1 when the shield is in block mode, 0 in observe mode.",
        "# TYPE agentmirage_mode_block gauge",
        f"agentmirage_mode_block {1 if mode == 'block' else 0}",
        "# HELP agentmirage_manual_blocks_active Number of currently active hand-blocked IPs.",
        "# TYPE agentmirage_manual_blocks_active gauge",
        f"agentmirage_manual_blocks_active {int(manual_blocks)}",
    ]

    # Scored events by level and category (all retained)
    lines += [
        "# HELP agentmirage_events_total Total retained scored WAF events.",
        "# TYPE agentmirage_events_total counter",
    ]
    for r in db.execute("SELECT level, COALESCE(category, 'unknown') AS cat, COUNT(*) AS n FROM events GROUP BY 1, 2"):
        lines.append(f'agentmirage_events_total{{level="{_esc(r["level"])}",category="{_esc(r["cat"])}"}} {r["n"]}')

    # Active clients by max_level in the last 24h
    lines += [
        "# HELP agentmirage_clients_24h Distinct scored clients in the last 24 hours by level.",
        "# TYPE agentmirage_clients_24h gauge",
    ]
    by_lv = {r["max_level"]: r["n"] for r in db.execute(
        "SELECT max_level, COUNT(*) AS n FROM clients WHERE last_seen >= ? GROUP BY max_level", (since_24h,))}
    for lv in ("block", "suspect", "watch", "none"):
        lines.append(f'agentmirage_clients_24h{{level="{lv}"}} {by_lv.get(lv, 0)}')

    # Refused requests total from refused_daily
    lines += [
        "# HELP agentmirage_refused_total Total refused (403) requests by site and category.",
        "# TYPE agentmirage_refused_total counter",
    ]
    try:
        for r in db.execute(
                "SELECT site, COALESCE(category, 'unknown') AS cat, SUM(n) AS n FROM refused_daily GROUP BY 1, 2"):
            lines.append(f'agentmirage_refused_total{{site="{_esc(r["site"])}",category="{_esc(r["cat"])}"}} {r["n"]}')
    except sqlite3.OperationalError:
        pass

    # Top rule hits (last 24h)
    lines += [
        "# HELP agentmirage_rule_hits_24h Rule trigger counts in the last 24 hours.",
        "# TYPE agentmirage_rule_hits_24h gauge",
    ]
    for r in db.execute(
            """SELECT value AS rule, COUNT(*) AS n FROM events, json_each(events.scored)
                WHERE ts >= ? GROUP BY value ORDER BY n DESC LIMIT 30""", (since_24h,)):
        lines.append(f'agentmirage_rule_hits_24h{{rule="{_esc(r["rule"])}"}} {r["n"]}')

    # Game trap waste (seconds, moves, estimated tokens)
    try:
        g = db.execute(
            """SELECT COUNT(*) AS games, COALESCE(SUM(moves), 0) AS moves,
                      COALESCE(SUM(last - started), 0) AS seconds, COALESCE(SUM(sent), 0) AS sent
                 FROM games WHERE test = 0"""
        ).fetchone()
        lines += [
            "# HELP agentmirage_game_trap_games_total Total non-test games played in the game trap.",
            "# TYPE agentmirage_game_trap_games_total counter",
            f"agentmirage_game_trap_games_total {g['games']}",
            "# HELP agentmirage_game_trap_moves_total Total moves made in the game trap.",
            "# TYPE agentmirage_game_trap_moves_total counter",
            f"agentmirage_game_trap_moves_total {g['moves']}",
            "# HELP agentmirage_game_trap_seconds_total Total attacker seconds wasted in the game trap.",
            "# TYPE agentmirage_game_trap_seconds_total counter",
            f"agentmirage_game_trap_seconds_total {round(float(g['seconds']), 2)}",
            "# HELP agentmirage_game_trap_tokens_est_total Estimated LLM tokens wasted in the game trap.",
            "# TYPE agentmirage_game_trap_tokens_est_total counter",
            f"agentmirage_game_trap_tokens_est_total {int(g['sent']) // 4}",
        ]
    except sqlite3.OperationalError:
        pass

    # API Tarpit waste
    try:
        tp = db.execute(
            "SELECT COALESCE(SUM(requests), 0) AS reqs, COALESCE(SUM(bytes), 0) AS bytes FROM tarpit_daily"
        ).fetchone()
        lines += [
            "# HELP agentmirage_tarpit_requests_total Total requests trapped in the infinite API tarpit.",
            "# TYPE agentmirage_tarpit_requests_total counter",
            f"agentmirage_tarpit_requests_total {tp['reqs']}",
            "# HELP agentmirage_tarpit_tokens_est_total Estimated tokens wasted in the infinite API tarpit.",
            "# TYPE agentmirage_tarpit_tokens_est_total counter",
            f"agentmirage_tarpit_tokens_est_total {int(tp['bytes']) // 4}",
        ]
    except sqlite3.OperationalError:
        pass

    return "\n".join(lines) + "\n"
