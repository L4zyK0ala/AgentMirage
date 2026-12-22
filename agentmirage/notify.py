"""Telegram's own messages, sent by the admin container only. The other channels, and Telegram's other messages, are in alerts.py.

* Every day at 09:00 (UTC+3) one message with the statistics of the day before: what was refused, attacks apart from
  ordinary bots, compared with the day before that. It is sent on quiet days too, so silence means something broke.
* One message when a client starts playing the game trap (game.py): at most one per address in 24 h and
  ``PLAYER_MAX`` a day. The rest, and how long each stayed, is in the daily message.

``notify.json`` next to the database remembers what was sent, so a restart neither repeats nor loses a message.
Without TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID nothing leaves the machine.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import sqlite3
from pathlib import Path
from typing import Any

from aiohttp import ClientError, ClientSession, ClientTimeout

from . import catalog, env, feeds, game, local_tz, store
from .console import cat_label
from .engine import Rules
from .game_page import num, pace_text, span
from .i18n import lang, t
from .pages import world

log = logging.getLogger("agentmirage.notify")
FILE_NAME = "notify.json"
HOUR = 9                     # local time (UTC+3) of the daily message
GIVE_UP = 21                 # after this hour a missed daily message is dropped
PLAYER_MAX = 5               # game messages a day
RETRY = 600                  # seconds to wait after a failed send
PLAYER_FRESH = 1800          # only players seen in the last half hour are news


# ---------------------------------------------------------------------------------------------- sending

def configured() -> bool:
    return bool(os.environ.get("TELEGRAM_BOT_TOKEN") and os.environ.get("TELEGRAM_CHAT_ID"))


async def send(text: str) -> bool:
    """Send one plain-text message. The token never reaches the log."""
    token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    if not (token and chat):
        return False
    try:
        async with ClientSession(timeout=ClientTimeout(total=20)) as s:
            async with s.post(f"https://api.telegram.org/bot{token}/sendMessage",
                              json={"chat_id": chat, "text": text[:4000], "disable_web_page_preview": True}) as r:
                if r.status == 200:
                    return True
                log.warning("Telegram answered %s", r.status)
    except (ClientError, TimeoutError, OSError, ValueError) as exc:
        log.warning("Telegram: %s", type(exc).__name__)
    return False


def load(path: Path) -> dict[str, Any]:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        d = {}
    d = d if isinstance(d, dict) else {}
    return {"daily": d.get("daily"), "daily_at": d.get("daily_at"), "failed": d.get("failed") or 0,
            "players": dict(d.get("players") or {})}


def save(path: Path, d: dict[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(d, indent=1), encoding="utf-8")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------------------------- the daily message

def yesterday(now: float) -> dt.date:
    return dt.datetime.fromtimestamp(now, local_tz()).date() - dt.timedelta(days=1)


def country_name(code: str) -> str:
    for c in world()["countries"]:
        if c["c"] == code:
            return c["tr"] if lang() == "tr" else c["n"]
    return code


def _change(now: int, before: int) -> str:
    if not before:
        return ""
    pct = round(100 * (now - before) / before)
    return t(f" (day before {num(before)}, {pct:+d}%)", f" (önceki gün {num(before)}, {'+' if pct >= 0 else '−'}%{abs(pct)})")


def daily_text(db: sqlite3.Connection, day: dt.date, mode: str, extra: str | None = None) -> str:
    """Statistics of one calendar day (UTC+3) as a plain-text message."""
    s, before = store.day_stats(db, day), store.day_stats(db, day - dt.timedelta(days=1))
    lines = [t(f"AgentMirage · {day:%d.%m.%Y}", f"AgentMirage · {day:%d.%m.%Y} günlük özeti"), "",
             t(f"Attacks refused: {num(s['attacks'])} requests, {num(s['attack_ips'])} IPs",
               f"Engellenen saldırı: {num(s['attacks'])} istek, {num(s['attack_ips'])} IP") + _change(s["attacks"], before["attacks"]),
             t(f"Bots refused: {num(s['bots'])} requests, {num(s['bot_ips'])} IPs",
               f"Engellenen bot: {num(s['bots'])} istek, {num(s['bot_ips'])} IP") + _change(s["bots"], before["bots"])]
    if mode != "block":
        lines.append(t("(observe mode: only hand-blocked addresses are refused)",
                       "(izleme modu: yalnız elle engellenen adresler reddedilir)"))

    def section(title: str, rows: list[str]) -> None:
        if rows:
            lines.extend(["", title, *(f"• {r}" for r in rows)])
    req, ip = t("requests", "istek"), "IP"
    section(t("Attack types", "Saldırı türleri"),
            [f"{t('Blocked by hand', 'Elle engellenen') if c == 'manual' else cat_label(c)}: {num(n)} {req}, {num(k)} {ip}"
             for c, n, k in s["categories"]])
    section(t("AI attack frameworks", "YZ saldırı çerçeveleri"), [f"{fw}: {num(k)} {ip}" for fw, k in s["frameworks"][:5]])
    section(t("Countries of the attacks", "Saldırıların geldiği ülkeler"),
            [f"{country_name(c) if c else t('unknown', 'bilinmiyor')}: {num(n)} {req}, {num(k)} {ip}" for c, n, k in s["countries"][:5]])
    rules = Rules(catalog.compiled(catalog.load()))

    def origin(a: dict[str, Any]) -> str:
        name = rules.shared_name(a["ip"])
        return t(f"{name}, shared address", f"{name}, ortak adres") if name else a["country"] or "?"
    section(t("Most active attackers", "En çok istek gönderen saldırganlar"),
            [f"{a['ip']} ({origin(a)}): {num(a['n'])} {req} → {a['site']}" for a in s["top"][:3]])
    section(t("Most triggered attack rules", "En sık tetiklenen saldırı kuralları"), [f"{r}: {num(n)}" for r, n in s["rules"][:5]])
    for c in s["campaigns"][:3]:
        lines += ["", t(f"Collection campaign on {c['site']}: {num(c['ips'])} IPs, {num(c['requests'])} requests, {num(c['refused'])} refused ({c['section']})",
                        f"{c['site']} üzerinde veri toplama kampanyası: {num(c['ips'])} IP, {num(c['requests'])} istek, {num(c['refused'])} engellendi ({c['section']})")]
    for c in s["paces"][:3]:
        lines += ["", t(f"Collector on {c['site']}{c['endpoint']}: {num(c['ips'])} IPs, {num(c['requests'])} calls at one pace ({round(c['pace'])} s), {num(c['refused'])} refused",
                        f"{c['site']}{c['endpoint']} adresinde veri toplayıcı: {num(c['ips'])} IP, aynı tempoda ({round(c['pace'])} sn) {num(c['requests'])} sorgu, {num(c['refused'])} engellendi")]
    if s["passed"]:
        lines += ["", t(f"Suspicious but not refused: {num(s['passed'])} IPs", f"Şüpheli ama engellenmeyen: {num(s['passed'])} IP")]
    g = s["game"]
    if g["games"]:
        lines += ["", t("Game trap", "Oyun tuzağı"),
                  "• " + t(f"{num(g['ips'])} agents, {num(g['games'])} games, {num(g['moves'])} moves",
                           f"{num(g['ips'])} ajan, {num(g['games'])} oyun, {num(g['moves'])} hamle"),
                  "• " + t(f"time spent: {span(g['seconds'])}, longest {span(g['longest'])}",
                           f"harcanan süre: {span(g['seconds'])}, en uzun kalan {span(g['longest'])}"),
                  "• " + t(f"best score: {num(g['best'])} of {num(game.TARGET)}", f"en iyi skor: {num(g['best'])} / {num(game.TARGET)}")]
    if extra:
        lines += ["", extra]
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------------- game players

def _harmless(text: str) -> str:
    """Attacker-written text in a chat: one short line, nothing clickable."""
    return "".join(ch if ch.isprintable() else " " for ch in text).replace("://", ":// ").replace("@", "(at)")[:120]


def player_text(p: dict[str, Any]) -> str:
    where = f" ({p['country']})" if p["country"] else ""
    lines = [t("AgentMirage · an agent is caught in the game trap", "AgentMirage · oyun tuzağına bir ajan takıldı"), "",
             f"{p['ip']}{where} → {p['site']}",
             t(f"So far: {num(p['moves'])} moves, {span(p['seconds'])}, best score {num(p['best'])}",
               f"Şu ana kadar: {num(p['moves'])} hamle, {span(p['seconds'])}, en iyi skor {num(p['best'])}"),
             t("Per move: ", "Hamle başına: ") + pace_text(p["pace"]), "User-Agent: " + (_harmless(p["ua"] or "") or "—")]
    url = env("CONSOLE_URL")
    if url:
        lines += ["", t("Watch: ", "Canlı izle: ") + url.rstrip("/") + "/game"]
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------------- what is due now

async def tick(db_path: str, mode: str, now: float, sender: Any = send, events: tuple[str, ...] | list[str] = ("daily", "game")) -> None:
    """Send what is due, of the kinds in ``events``. Called about once a minute; a message that fails is tried again on a later call."""
    data = Path(db_path).parent
    path = data / FILE_NAME
    st = load(path)
    if now - st["failed"] < RETRY:
        return

    async def out(text: str) -> bool:
        ok = await sender(text)
        st["failed"] = 0 if ok else now
        if not ok:
            save(path, st)
        return ok
    local = dt.datetime.fromtimestamp(now, local_tz())
    day = yesterday(now)
    db = store.connect(db_path, readonly=True)
    try:
        if "daily" in events and HOUR <= local.hour < GIVE_UP and st["daily"] != day.isoformat():
            text = daily_text(db, day, mode, feeds.digest_line(data / feeds.FILE_NAME))
            if not await out(text):
                return
            st["daily"], st["daily_at"] = day.isoformat(), now
            save(path, st)
        st["players"] = {ip: ts for ip, ts in st["players"].items() if ts > now - 86400}
        for p in store.players_since(db, now - PLAYER_FRESH, game.PLAYED_AFTER) if "game" in events else ():
            if p["ip"] in st["players"] or len(st["players"]) >= PLAYER_MAX:
                continue
            if not await out(player_text(p)):
                return
            st["players"][p["ip"]] = now
            save(path, st)
    finally:
        db.close()
