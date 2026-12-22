"""Notifications: who hears about what, by e-mail, Microsoft Teams, Slack, a webhook of your own, or Telegram.

``channels.json`` next to the database holds the channels, the mail server and the schedule of the management report (report.py).
It is a file of its own, readable by its owner only, because it holds passwords and webhook addresses, and the
internet-facing proxy has no use for them. ``alerts.json`` remembers per channel what was sent, so a restart neither
repeats nor loses a message; a failed one is tried again after ten minutes.

Messages are grouped: a wave of attacks is one message with a count, and the next one waits for the channel's interval. Text that
an attacker can write (paths, User-Agents) is made harmless and never sent as markup.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import threading
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import __version__, campaigns, env, feeds, game, local_tz, notify, report, settings, store, webhook
from .game_page import num
from .i18n import t

log = logging.getLogger("agentmirage.alerts")
FILE_NAME, STATE_NAME = "channels.json", "alerts.json"
KINDS = ("email", "teams", "slack", "webhook")          # Telegram has one fixed channel, set up in the environment
EVENTS = ("attack", "campaign", "decision", "game", "daily", "report")
GAPS = (15, 60, 240)         # minutes between two messages of one kind
SCOPES = ("serious", "all")
SERIOUS = ("ai_framework", "ai_agent", "attacker")
PLANS = ("off", "weekly", "monthly", "both")
SECURITY = ("starttls", "tls", "none")
MAX_CHANNELS = 20
DAY_MAX = 40                 # messages per channel and day, not counting the daily summary and the report
RETRY = 600
TIMEOUT = 15
SEEN = 86400                 # a campaign, a finding or a player is news once in this time
_lock = threading.Lock()
MAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.:-]{0,253}[A-Za-z0-9])?")


@dataclass
class Message:
    event: str
    title: str
    lines: list[str] = field(default_factory=list)
    facts: list[tuple[str, str]] = field(default_factory=list)
    link: str = ""
    data: dict[str, Any] = field(default_factory=dict)       # for programs, in the webhook
    page: str = ""                                           # ready HTML for an e-mail
    attachment: tuple[str, str] | None = None                # (file name, HTML)


# ---------------------------------------------------------------------------------------------- the two files

def _write(path: Path, d: dict[str, Any]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=1, ensure_ascii=False)
    os.replace(tmp, path)


def _read(path: Path) -> dict[str, Any]:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def _channel(c: Any) -> dict[str, Any] | None:
    """A stored channel with every field in place, or None when it makes no sense."""
    if not isinstance(c, dict) or not isinstance(c.get("id"), str) or c.get("kind") not in (*KINDS, "telegram"):
        return None
    return {"id": c["id"], "kind": c["kind"], "name": str(c.get("name") or "")[:60], "on": c.get("on") is not False,
            "url": str(c.get("url") or ""), "secret": str(c.get("secret") or ""), "to": [str(x) for x in c.get("to") or []],
            "events": [e for e in EVENTS if e in (c.get("events") or [])], "gap": c["gap"] if c.get("gap") in GAPS else 60,
            "scope": c["scope"] if c.get("scope") in SCOPES else "serious", "ips": c.get("ips") is not False}


def telegram() -> dict[str, Any]:
    return _channel({"id": "telegram", "kind": "telegram", "name": "Telegram", "events": ["game", "daily"]})


def load(path: Path) -> dict[str, Any]:
    d = _read(path)
    channels = [c for c in map(_channel, d.get("channels") or []) if c]
    if not any(c["id"] == "telegram" for c in channels):
        channels.append(telegram())
    mail = d.get("mail") if isinstance(d.get("mail"), dict) else {}
    plan = d.get("report") if isinstance(d.get("report"), dict) else {}
    port = mail.get("port")
    return {"channels": channels,
            "mail": {"host": str(mail.get("host") or ""), "port": port if isinstance(port, int) else 587,
                     "security": mail["security"] if mail.get("security") in SECURITY else "starttls",
                     "user": str(mail.get("user") or ""), "password": str(mail.get("password") or ""), "sender": str(mail.get("sender") or "")},
            "report": {"every": plan["every"] if plan.get("every") in PLANS else "off", "name": str(plan.get("name") or "")[:80]}}


def save(path: Path, cfg: dict[str, Any]) -> None:
    _write(path, cfg)


def get(cfg: dict[str, Any], cid: str) -> dict[str, Any] | None:
    return next((c for c in cfg["channels"] if c["id"] == cid), None)


def usable(c: dict[str, Any]) -> bool:
    return c["on"] and (c["kind"] != "telegram" or notify.configured())


def load_state(path: Path) -> dict[str, Any]:
    d = _read(path)
    return {"channels": {k: v for k, v in (d.get("channels") or {}).items() if isinstance(v, dict)},
            "log": [x for x in d.get("log") or [] if isinstance(x, dict)][:30]}


def _update(path: Path, fn: Callable[[dict[str, Any]], None]) -> None:
    """Change the state file in one go: a test from the console and the timer may both be at it."""
    with _lock:
        d = load_state(path)
        fn(d)
        _write(path, d)


def forget(path: Path, cid: str) -> None:
    """A changed channel starts afresh: nothing from before the change is sent."""
    _update(path, lambda d: d["channels"].pop(cid, None))


# ---------------------------------------------------------------------------------------------- names

def kind_name(kind: str) -> str:
    return {"email": t("E-mail", "E-posta"), "teams": "Microsoft Teams", "slack": "Slack", "webhook": "Webhook", "telegram": "Telegram"}[kind]


def event_name(event: str) -> str:
    return {"attack": t("Attack", "Saldırı"), "campaign": t("Data collection", "Veri toplama"), "decision": t("Waiting for a decision", "Karar bekleyen"),
            "game": t("Game trap", "Oyun tuzağı"), "daily": t("Daily summary", "Günlük özet"), "report": t("Management report", "Yönetici raporu"),
            "test": t("Test", "Deneme")}.get(event, event)


def target(c: dict[str, Any]) -> str:
    """Where a channel sends, without giving away a secret address."""
    if c["kind"] == "email":
        return ", ".join(c["to"])
    if c["kind"] == "telegram":
        return ""
    return (urlsplit(c["url"]).hostname or "") + "/…" + c["url"][-4:]


def console(path: str) -> str:
    base = (env("CONSOLE_URL") or "").rstrip("/")
    return base + path if base.startswith(("http://", "https://")) else ""


# ---------------------------------------------------------------------------------------------- sending

_IP4 = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}(?![\d.])")
_IP6 = re.compile(r"(?<![\w:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:])", re.I)


def _cut6(m: re.Match) -> str:
    try:
        return ":".join(ipaddress.IPv6Address(m[0]).exploded.split(":")[:2]) + ":x"
    except ValueError:                         # a time of day, for example
        return m[0]


def hide_addresses(v: Any) -> Any:
    """Every IP address in a value cut to its first half."""
    if isinstance(v, str):
        return _IP6.sub(_cut6, _IP4.sub(r"\1.x.x", v))
    if isinstance(v, dict):
        return {k: hide_addresses(x) for k, x in v.items()}
    return [hide_addresses(x) for x in v] if isinstance(v, (list, tuple)) else v


def as_text(m: Message) -> str:
    out = [m.title, ""] + m.lines + [f"{k}: {v}" for k, v in m.facts]
    return "\n".join(out + (["", m.link] if m.link else [])).strip()


def teams_body(m: Message) -> bytes:
    """An Adaptive Card. Text runs instead of text blocks: Teams reads no markup in them."""
    def run(*parts: tuple[str, bool]) -> dict[str, Any]:
        return {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": x, **({"weight": "bolder"} if b else {})} for x, b in parts if x]}
    body = [{"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": m.title, "weight": "bolder", "size": "medium"}]}]
    body += [run((x, False)) for x in m.lines[:40] if x] + [run((k + ": ", True), (v, False)) for k, v in m.facts[:20]]
    card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.2", "body": body}
    if m.link:
        card["actions"] = [{"type": "Action.OpenUrl", "title": t("Open the console", "Konsolu aç"), "url": m.link}]
    return json.dumps({"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]},
                      ensure_ascii=False).encode()


def slack_body(m: Message) -> bytes:
    """Plain-text blocks, so nothing in them is a link or a mention; the short form for the notification is escaped."""
    def esc(x: str) -> str:
        return x.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    def plain(x: str, limit: int) -> dict[str, Any]:
        return {"type": "plain_text", "text": x[:limit], "emoji": False}
    blocks: list[dict[str, Any]] = [{"type": "header", "text": plain(m.title, 150)}]
    rest = "\n".join([*m.lines, *(f"{k}: {v}" for k, v in m.facts)]).strip()
    if rest:
        blocks.append({"type": "section", "text": plain(rest, 3000)})
    if m.link:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": f"<{esc(m.link)}|{t('Open the console', 'Konsolu aç')}>"}})
    return json.dumps({"text": esc(m.title), "blocks": blocks}, ensure_ascii=False).encode()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):       # a redirected POST becomes an empty GET that looks like a success
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _post(url: str, body: bytes, headers: dict[str, str] | None = None) -> tuple[bool, str]:
    """The address is a secret, so no answer and no log line names it."""
    if not url.startswith(("https://", "http://")):
        return False, t("no address", "adres yok")
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json", "User-Agent": f"AgentMirage/{__version__}", **(headers or {})})
    try:
        with _opener.open(req, timeout=TIMEOUT) as r:
            return True, f"HTTP {r.status}"
    except urllib.error.HTTPError as exc:
        hint = {400: t("the message was not accepted", "mesaj kabul edilmedi"), 401: t("no permission", "yetki yok"), 403: t("no permission", "yetki yok"),
                404: t("the address no longer exists", "adres artık yok"), 410: t("the address no longer exists", "adres artık yok"),
                429: t("too many messages", "çok fazla mesaj")}.get(exc.code, "")
        exc.close()
        return False, f"HTTP {exc.code}" + (f", {hint}" if hint else "")
    except (OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        return False, t("no connection", "bağlantı kurulamadı") + f" ({type(reason).__name__})"


def mail_password(mail: dict[str, Any]) -> str:
    return env("SMTP_PASSWORD") or mail["password"]


def mail_message(mail: dict[str, Any], to: list[str], m: Message) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = " ".join(f"AgentMirage: {m.title}".split())[:200]
    msg["From"], msg["To"] = mail["sender"], ", ".join(to)
    msg["Date"], msg["Message-ID"] = formatdate(localtime=False), make_msgid(domain=mail["sender"].rsplit("@", 1)[-1])
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(as_text(m))
    page = m.page
    if not page:
        cell = "padding:5px 16px 5px 0;vertical-align:top;font-size:14px"
        facts = "".join(f'<tr><td style="{cell};color:#6a717c">{html.escape(k)}</td><td style="{cell}">{html.escape(v)}</td></tr>' for k, v in m.facts)
        page = (f'<!doctype html><html><head><meta charset="utf-8"></head><body style="margin:0;padding:24px;background:#ffffff;color:#1b1e23;font-family:Segoe UI,Arial,sans-serif">'
                f'<h1 style="font-size:18px;margin:0 0 12px">{html.escape(m.title)}</h1>'
                + (f'<p style="font-size:14px;line-height:1.55;margin:0 0 12px">{"<br>".join(html.escape(x) for x in m.lines)}</p>' if m.lines else "")
                + (f'<table role="presentation" cellspacing="0" cellpadding="0">{facts}</table>' if facts else "")
                + (f'<p style="margin:18px 0 0;font-size:14px"><a href="{html.escape(m.link)}" style="color:#2a62c9">{t("Open the console", "Konsolu aç")}</a></p>' if m.link else "")
                + "</body></html>")
    msg.add_alternative(page, subtype="html")
    if m.attachment:
        msg.add_attachment(m.attachment[1], subtype="html", filename=m.attachment[0])
    return msg


def _mail(mail: dict[str, Any], to: list[str], m: Message) -> tuple[bool, str]:
    if not (mail["host"] and mail["sender"]):
        return False, t("the mail server is not set up", "posta sunucusu ayarlanmamış")
    if not to:
        return False, t("no recipient", "alıcı yok")
    try:
        ctx = ssl.create_default_context()
        if mail["security"] == "tls":
            s = smtplib.SMTP_SSL(mail["host"], mail["port"], timeout=TIMEOUT, context=ctx)
        else:
            s = smtplib.SMTP(mail["host"], mail["port"], timeout=TIMEOUT)
        with s:
            if mail["security"] == "starttls":
                s.starttls(context=ctx)
            if mail["user"]:
                s.login(mail["user"], mail_password(mail))
            refused = s.send_message(mail_message(mail, to, m))
        if refused:
            return True, t(f"{len(refused)} recipients were refused", f"{len(refused)} alıcı reddedildi")
        return True, t("accepted by the mail server", "posta sunucusu kabul etti")
    except smtplib.SMTPAuthenticationError:
        return False, t("user name or password refused", "kullanıcı adı ya da parola reddedildi")
    except smtplib.SMTPNotSupportedError:
        return False, t("the server does not offer this kind of encryption or login", "sunucu bu şifreleme ya da giriş türünü desteklemiyor")
    except ssl.SSLError:
        return False, t("the certificate or the encryption setting does not match", "sertifika ya da şifreleme ayarı uymuyor")
    except smtplib.SMTPResponseException as exc:
        return False, f"SMTP {exc.smtp_code}"
    except (smtplib.SMTPException, OSError, ValueError) as exc:
        return False, t("no connection", "bağlantı kurulamadı") + f" ({type(exc).__name__})"


def deliver(c: dict[str, Any], mail: dict[str, Any], m: Message) -> tuple[bool, str]:
    """Send one message over one channel; blocks, so call it in a thread. Not for Telegram."""
    if not c["ips"]:                           # the report has none in the first place
        m = Message(m.event, *(hide_addresses(x) for x in (m.title, m.lines)), [(k, hide_addresses(v)) for k, v in m.facts],
                    console("/events?level=block") if "ip=" in m.link else m.link, hide_addresses(m.data), m.page, m.attachment)
    if c["kind"] == "email":
        return _mail(mail, c["to"], m)
    if c["kind"] == "teams":
        return _post(c["url"], teams_body(m))
    if c["kind"] == "slack":
        return _post(c["url"], slack_body(m))
    name = "alert." + m.event
    body = webhook.build_payload(name, title=m.title, text=as_text(m), link=m.link, data=m.data)
    sig = {"X-AgentMirage-Signature": webhook.sign(body, c["secret"])} if c["secret"] else {}
    return _post(c["url"], body, {"X-AgentMirage-Event": name, **sig})


async def send(c: dict[str, Any], mail: dict[str, Any], m: Message) -> tuple[bool, str]:
    if c["kind"] == "telegram":
        ok = await notify.send(as_text(m) if c["ips"] else hide_addresses(as_text(m)))
        return ok, t("accepted by Telegram", "Telegram kabul etti") if ok else t("Telegram did not take the message", "Telegram mesajı kabul etmedi")
    return await asyncio.get_running_loop().run_in_executor(None, deliver, c, mail, m)


def note(path: Path, c: dict[str, Any], event: str, ok: bool, detail: str, now: float, patch: dict[str, Any] | None = None) -> None:
    """Remember a delivery, and on success what it covered."""
    def change(d: dict[str, Any]) -> None:
        s = d["channels"].setdefault(c["id"], {})
        if ok:
            s.update(patch or {}, failed=0, error="", ok_at=now)
        else:
            s.update(failed=now, error=detail)
        last = next((x for x in d["log"] if x.get("id") == c["id"]), None)
        if not ok and last and not last.get("ok") and last.get("event") == event and last.get("detail") == detail:
            last.update(t=now, n=last.get("n", 1) + 1)          # one line for a channel that keeps failing
        else:
            d["log"].insert(0, {"t": now, "id": c["id"], "name": c["name"] or kind_name(c["kind"]), "event": event, "ok": ok, "detail": detail})
            del d["log"][30:]
    _update(path, change)


# ---------------------------------------------------------------------------------------------- the messages

def test_message() -> Message:
    return Message("test", t("Test message", "Deneme mesajı"),
                   [t("This channel works. Real messages will look like this one.", "Bu kanal çalışıyor. Gerçek mesajlar da buna benzer görünecek.")],
                   [(t("Address", "Adres"), "203.0.113.7"), ("Site", "example.org")], console("/notifications"), {"ip": "203.0.113.7", "site": "example.org"})


def attack_message(rows: list[dict[str, Any]], mode: str) -> Message:
    """One wave: the requests of addresses that reached the block level for the first time in 24 hours."""
    ips, sites, kinds, tools, places = {}, Counter(), Counter(), Counter(), Counter()
    for r in rows:
        if r["ip"] in ips:
            ips[r["ip"]] += 1
            continue
        ips[r["ip"]] = 1
        kinds[r["category"] or ""] += 1
        places[r["country"] or ""] += 1
        for fw in json.loads(r["frameworks"] or "[]"):
            tools[fw] += 1
    for site, _ in {(r["site"], r["ip"]) for r in rows}:
        sites[site] += 1
    n = len(ips)
    first = next(iter(ips))
    blocked = mode == "block"
    what = t("blocked", "engellendi") if blocked else t("recorded, not blocked (observe mode)", "kaydedildi, engellenmedi (izleme modu)")
    title = (t(f"Attack on {sites.most_common(1)[0][0]}", f"{sites.most_common(1)[0][0]} sitesine saldırı") if len(sites) == 1 else
             t(f"Attacks on {len(sites)} sites", f"{len(sites)} siteye saldırı"))
    facts = [(t("Type", "Tür"), ", ".join(report.type_name(k) + (f" ({num(v)})" if len(kinds) > 1 else "") for k, v in kinds.most_common(4)))]
    if tools:
        facts.append((t("AI attack tool", "YZ saldırı aracı"), ", ".join(report.tool_name(k) for k, _ in tools.most_common(4))))
    if len(sites) > 1:
        facts.append((t("Sites", "Siteler"), ", ".join(f"{k} ({num(v)})" for k, v in sites.most_common(5))))
    facts.append((t("Country", "Ülke"), ", ".join(report.country(k) for k, _ in places.most_common(4))))
    facts.append((t("Address", "Adres") if n == 1 else t("Addresses", "Adresler"), ", ".join(list(ips)[:5]) + (t(f" and {num(n - 5)} more", f" ve {num(n - 5)} adres daha") if n > 5 else "")))
    return Message("attack", title, [t(f"{num(n)} address{'es' if n > 1 else ''} {what}.", f"{num(n)} adres {what}.")], facts,
                   console(f"/client?ip={first}" if n == 1 else "/events?level=block"),
                   {"blocked": blocked, "addresses": n, "ips": list(ips)[:50], "sites": dict(sites), "categories": dict(kinds), "frameworks": dict(tools), "countries": dict(places)})


def attack(db: sqlite3.Connection, cursor: int, scope: str, mode: str, now: float) -> tuple[Message | None, int]:
    """The news since event ``cursor`` and the new cursor."""
    since = int(now - SEEN)
    top = db.execute("SELECT MAX(id) AS n FROM events").fetchone()["n"] or 0
    rows = [dict(r) for r in db.execute(
        "SELECT id, ip, site, country, category, frameworks FROM events WHERE id > ? AND id <= ? AND ts >= ? AND level = 'block' "
        "AND COALESCE(category, '') NOT IN ('bot', 'manual') ORDER BY id", (min(cursor, top), top, since))]
    if scope == "serious":
        rows = [r for r in rows if r["category"] in SERIOUS]
    if rows:
        want = "" if scope == "all" else " AND category IN ('" + "','".join(SERIOUS) + "')"
        old = {r["ip"] for r in db.execute("SELECT DISTINCT ip FROM events WHERE ts >= ? AND id <= ? AND level = 'block'" + want, (since, cursor))}   # noqa: S608
        rows = [r for r in rows if r["ip"] not in old]
    return (attack_message(rows, mode) if rows else None), top


def collectors(db: sqlite3.Connection, st: settings.Settings, now: float) -> tuple[list[tuple[str, Message]], list[tuple[str, str, dict[str, Any]]]]:
    """Running collectors as (key, message), and what waits for someone's word as (key, line, data)."""
    news, waiting = [], []
    words = settings.pace_words(st, now)
    refusing = st.campaign_defence is True
    act = (t("Its requests are refused.", "İstekleri engelleniyor.") if refusing else
           t("Its requests pass, because the campaign defence is off.", "Kampanya savunması kapalı olduğu için istekleri geçiyor."))
    for c in campaigns.scraping_campaigns(db, 3, now):
        if c["active"]:
            where = notify._harmless(c["section"])
            news.append((f"c {c['site']} {c['hfp']}", Message(
                "campaign", t(f"Data collection on {c['site']}", f"{c['site']} sitesinde veri toplama"),
                [t(f"{num(c['ips'])} addresses with one signature are reading {where} page by page. {act}",
                   f"Aynı imzayı taşıyan {num(c['ips'])} adres {where} bölümünü sayfa sayfa okuyor. {act}")],
                [(t("Requests in 3 hours", "3 saatteki istek"), num(c["requests"])), (t("Blocked", "Engellenen"), num(c["refused"]))], console("/campaigns"),
                {"site": c["site"], "section": c["section"], "addresses": c["ips"], "requests": c["requests"], "refused": c["refused"]})))
    for c in store.paces(db, 3, now):
        key = settings.pace_key(c["site"], c["endpoint"], c["signature"])
        says, where = words.get(key), notify._harmless(c["endpoint"])
        if not c["active"] or says == "ignore":
            continue
        data = {"site": c["site"], "endpoint": c["endpoint"], "addresses": c["ips"], "requests": c["requests"], "refused": c["refused"], "seconds": round(c["pace"], 1)}
        if c["sure"] or says == "refuse":
            news.append((f"p {key}", Message(
                "campaign", t(f"Data collection on {c['site']}", f"{c['site']} sitesinde veri toplama"),
                [t(f"{num(c['ips'])} addresses query {where} at one pace, every {round(c['pace'])} seconds. {act}",
                   f"{num(c['ips'])} adres {where} ucunu aynı tempoda, {round(c['pace'])} saniyede bir sorguluyor. {act}")],
                [(t("Requests today", "Bugünkü istek"), num(c["requests"])), (t("Blocked", "Engellenen"), num(c["refused"]))], console("/campaigns"), data)))
        else:
            waiting.append((f"p {key}", t(f"{c['site']}{where}: {num(c['ips'])} addresses keep one pace. Is this a collector or your own page?",
                                          f"{c['site']}{where}: {num(c['ips'])} adres aynı tempoda sorguluyor. Veri toplayıcı mı, kendi sayfanız mı?"), {"type": "same_pace", **data}))
    try:
        for r in db.execute("SELECT code, site, ip FROM refusals WHERE loaded = 1 AND last >= ? ORDER BY last DESC LIMIT 50", (int(now - SEEN),)):
            waiting.append((f"v {r['code']}", t(f"{r['site']}: the blocked visitor {r['ip']} behaved like a real browser. Was this a mistake? (code {r['code']})",
                                                f"{r['site']}: engellenen {r['ip']} gerçek tarayıcı gibi davrandı. Yanlış engel olabilir mi? (kod {r['code']})"),
                            {"type": "possible_mistake", "site": r["site"], "ip": r["ip"], "code": r["code"]}))
    except sqlite3.OperationalError:
        pass
    return news, waiting


def decision_message(items: list[tuple[str, str, dict[str, Any]]]) -> Message:
    n = len(items)
    more = [t(f"and {num(n - 8)} more", f"ve {num(n - 8)} tane daha")] if n > 8 else []
    return Message("decision", t(f"{num(n)} finding{'s wait' if n > 1 else ' waits'} for your decision", f"Kararınızı bekleyen {num(n)} bulgu var"), [x for _, x, _ in items[:8]] + more, [],
                   console("/campaigns" if any(d["type"] == "same_pace" for _, _, d in items) else "/visitors"), {"findings": [d for _, _, d in items[:50]]})


def report_message(d: dict[str, Any]) -> Message:
    facts = [(a, b + (f" ({c})" if c else "")) for a, b, c in report.figures(d)] if d["known"] else []
    s = d["sum"]
    return Message("report", f"{report.title(d)}, {report.period_text(d['first'], d['last'])}", [*report.sentences(d), *report.attention(d)], facts, report.console_link(d),
                   {"first": d["first"].isoformat(), "last": d["last"].isoformat(), **{k: s[k] for k in ("attacks", "attack_ips", "bots", "requests", "mistakes")},
                    "categories": {c: n for c, n, _ in s["types"]}, "sites": dict(s["sites"])}, report.mail_html(d), (report.file_name(d), report.document(d)))


def periods(every: str, today: dt.date) -> list[tuple[str, dt.date, dt.date, dt.date]]:
    """The reports of a plan as (key, first day, last day, day it is due)."""
    out = []
    if every in ("weekly", "both"):
        a, b = report.period("week", today)
        out.append((f"w{a}", a, b, b + dt.timedelta(days=1)))
    if every in ("monthly", "both"):
        a, b = report.period("month", today)
        out.append((f"m{a}", a, b, b + dt.timedelta(days=1)))
    return out


# ---------------------------------------------------------------------------------------------- what is due now

class _Facts:
    """What the channels of one round ask the database, asked once."""

    def __init__(self, db: sqlite3.Connection, data: Path, st: settings.Settings, mode: str, cfg: dict[str, Any], now: float):
        self.db, self.data, self.st, self.mode, self.cfg, self.now = db, data, st, mode, cfg, now
        self._kept: dict[Any, Any] = {}

    def once(self, key: Any, fn: Callable[[], Any]) -> Any:
        if key not in self._kept:
            self._kept[key] = fn()
        return self._kept[key]

    def collectors(self):
        return self.once("collectors", lambda: collectors(self.db, self.st, self.now))

    def report(self, first: dt.date, last: dt.date) -> Message:
        return self.once((first, last), lambda: report_message(report.build(
            self.db, self.data / report.FILE_NAME, first, last, self.now, mode=self.mode, name=self.cfg["report"]["name"],
            waiting=waiting(self.db, self.data, self.st, self.now), defence=self.st.campaign_defence is True)))


def waiting(db: sqlite3.Connection, data: Path, st: settings.Settings, now: float) -> int:
    """Decisions open in the console: collectors that need a word, and marker proposals."""
    words = settings.pace_words(st, now)
    paces = sum(1 for c in store.paces(db, 24, now) if not c["sure"] and settings.pace_key(c["site"], c["endpoint"], c["signature"]) not in words)
    return paces + sum(1 for p in feeds.load(data / feeds.FILE_NAME)["proposals"] if p["status"] == "pending")


def _start(f: _Facts, today: dt.date) -> dict[str, Any]:
    """A new channel hears only what happens from now on."""
    return {"cursor": f.db.execute("SELECT MAX(id) AS n FROM events").fetchone()["n"] or 0, "daily": (today - dt.timedelta(days=1)).isoformat(),
            "reports": [k for k, *_ in periods("both", today)], "seen": {x[0]: f.now for part in f.collectors() for x in part}, "at": {}, "failed": 0, "error": ""}


def due(c: dict[str, Any], s: dict[str, Any], f: _Facts) -> tuple[list[tuple[Message, dict[str, Any]]], dict[str, Any]]:
    """What a channel should get now, each with the state to keep once it went out, and the state to keep in any case."""
    now, out, quiet = f.now, [], {}
    local = dt.datetime.fromtimestamp(now, local_tz())
    today = local.date()
    telegram_ = c["kind"] == "telegram"
    at, seen = dict(s.get("at") or {}), {k: v for k, v in (s.get("seen") or {}).items() if v > now - SEEN}
    sent = s["sent"] if (s.get("sent") or [""])[0] == today.isoformat() else [today.isoformat(), 0]

    def add(m: Message, patch: dict[str, Any]) -> None:
        nonlocal sent
        sent = [sent[0], sent[1] + 1]
        at[m.event] = now
        out.append((m, {**patch, "sent": sent, "at": dict(at)}))

    def ready(event: str) -> bool:
        return event in c["events"] and sent[1] < DAY_MAX and now - at.get(event, 0) >= c["gap"] * 60

    if ready("attack"):
        m, cursor = attack(f.db, int(s.get("cursor") or 0), c["scope"], f.mode, now)
        if m:
            add(m, {"cursor": cursor})
        elif cursor != s.get("cursor"):
            quiet["cursor"] = cursor
    if "campaign" in c["events"]:
        for key, m in f.collectors()[0]:
            if key not in seen and sent[1] < DAY_MAX:
                seen[key] = now
                add(m, {"seen": dict(seen)})
            elif key in seen:
                seen[key] = now                    # as long as it runs it is not news again
                quiet.setdefault("seen", {})[key] = now
    if ready("decision"):
        items = [x for x in f.collectors()[1] if x[0] not in seen]
        if items:
            seen.update((x[0], now) for x in items)
            add(decision_message(items), {"seen": dict(seen)})
    if "game" in c["events"] and not telegram_:
        for p in f.once("players", lambda: store.players_since(f.db, now - notify.PLAYER_FRESH, game.PLAYED_AFTER)):
            key = f"g {p['ip']}"
            if key not in seen and sent[1] < DAY_MAX and sum(k.startswith("g ") for k in seen) < notify.PLAYER_MAX:
                seen[key] = now
                head, _, *lines = notify.player_text(p).split("\n")
                lines = lines[:4]                                    # without the link, which every message has
                add(Message("game", head.partition(" · ")[2], lines, [], console("/game"),
                            {k: p[k] for k in ("ip", "country", "site", "moves", "best", "ua")}), {"seen": dict(seen)})
    day = notify.yesterday(now)
    if "daily" in c["events"] and not telegram_ and notify.HOUR <= local.hour < notify.GIVE_UP and s.get("daily") != day.isoformat():
        def daily() -> Message:
            text = notify.daily_text(f.db, day, f.mode, feeds.digest_line(f.data / feeds.FILE_NAME)).split("\n")
            d = store.day_stats(f.db, day)
            return Message("daily", t(f"Summary of {day:%d.%m.%Y}", f"{day:%d.%m.%Y} günlük özeti"), text[2:], [], console("/"),
                           {"day": day.isoformat(), **{k: d[k] for k in ("attacks", "attack_ips", "bots", "bot_ips")}})
        out.append((f.once("daily", daily), {"daily": day.isoformat()}))
    if "report" in c["events"] and local.hour >= notify.HOUR:
        done = list(s.get("reports") or [])
        for key, first, last, when in periods(f.cfg["report"]["every"], today):
            if key not in done and (today - when).days <= 3:
                done.append(key)
                out.append((f.report(first, last), {"reports": done[-6:]}))
    return out, quiet


async def tick(db_path: str, mode: str, now: float, st: settings.Settings) -> None:
    """Send what is due, every channel on its own, so one dead address holds up nobody. Called about once a minute."""
    data = Path(db_path).parent
    path = data / STATE_NAME
    cfg = load(data / FILE_NAME)
    live = [c for c in cfg["channels"] if usable(c) and c["events"]]
    if not live:
        return
    state = load_state(path)
    today = dt.datetime.fromtimestamp(now, local_tz()).date()
    db = store.connect(db_path, readonly=True)
    try:
        f = _Facts(db, data, st, mode, cfg, now)
        work = []
        for c in live:
            s = state["channels"].get(c["id"])
            if s is None or "cursor" not in s:
                s = {**_start(f, today), **(s or {})}
                _update(path, lambda d, c=c, s=s: d["channels"].update({c["id"]: s}))
            elif now - (s.get("failed") or 0) < RETRY:
                continue
            out, quiet = due(c, s, f)
            if quiet:
                def keep(d: dict[str, Any], c=c, quiet=quiet) -> None:
                    own = d["channels"].setdefault(c["id"], {})
                    seen = {**(own.get("seen") or {}), **quiet.get("seen", {})}
                    own.update({**quiet, "seen": {k: v for k, v in seen.items() if v > now - SEEN}})
                _update(path, keep)
            work.append((c, out))
    finally:
        db.close()

    async def run(c: dict[str, Any], out: list[tuple[Message, dict[str, Any]]]) -> None:
        for m, patch in out:
            ok, detail = await send(c, cfg["mail"], m)
            note(path, c, m.event, ok, detail, now, patch)
            if not ok:
                log.warning("%s message over %s failed: %s", m.event, c["kind"], detail)
                return
    await asyncio.gather(*(run(c, out) for c, out in work))


# ---------------------------------------------------------------------------------------------- changes from the console

def _url(kind: str, text: str) -> str:
    try:
        u = urlsplit(text)
        good = bool(u.hostname) and u.scheme in (("https",) if kind != "webhook" else ("https", "http")) and u.username is None and u.port != 0
    except ValueError:
        good = False
    if not good or len(text) > 2000 or any(ch.isspace() or not ch.isprintable() for ch in text):
        raise ValueError(t("Paste the whole webhook address, starting with https://.", "Webhook adresinin tamamını, https:// ile başlayarak yapıştırın."))
    return text


def apply(do: str, form: Any, cfg: dict[str, Any], st: settings.Settings, who: str, now: float) -> tuple[str, str]:
    """Change ``cfg`` for one form of the Notifications page; returns the message and the id of the changed channel. ValueError: nothing changed."""
    def text(name: str, limit: int = 200) -> str:
        return str(form.get(name, "")).strip()[:limit]
    if do == "mail_server":
        mail = cfg["mail"]
        host, sender, user = text("host"), text("sender"), text("user")
        if not host:
            mail.update(host="", user="", password="", sender="")
            st.note("mail_server", "off", who, now)
            return t("Mail server removed.", "Posta sunucusu kaldırıldı."), ""
        try:
            port = int(text("port"))
        except ValueError:
            port = 0
        security = text("security")
        if not HOST.fullmatch(host) or not 1 <= port <= 65535 or security not in SECURITY:
            raise ValueError(t("Check the server name and the port.", "Sunucu adını ve portu kontrol edin."))
        if not MAIL.fullmatch(sender):
            raise ValueError(t("The sender must be an e-mail address.", "Gönderen bir e-posta adresi olmalı."))
        if user and security == "none":
            raise ValueError(t("A password is never sent without encryption. Choose STARTTLS or TLS, or leave the user empty.",
                               "Parola şifresiz gönderilmez. STARTTLS ya da TLS seçin ya da kullanıcıyı boş bırakın."))
        # a kept password goes only to the server it was typed for
        same = host == mail["host"] and user == mail["user"]
        password = str(form.get("password", ""))[:200] or (mail["password"] if same else "")
        mail.update(host=host, port=port, security=security, user=user, password=password if user else "", sender=sender)
        st.note("mail_server", f"{host}:{port}", who, now)
        return t("Mail server saved.", "Posta sunucusu kaydedildi."), ""
    if do == "report_plan":
        every = text("every")
        if every not in PLANS:
            raise ValueError(t("Unknown value.", "Bilinmeyen değer."))
        cfg["report"] = {"every": every, "name": " ".join(text("name", 80).split())}
        st.note("report_plan", every, who, now)
        return t("Report settings saved.", "Rapor ayarları kaydedildi."), ""
    cid = text("id", 40)
    c = get(cfg, cid)
    if do == "channel_save":
        kind = c["kind"] if c else text("kind")
        if (cid and c is None) or kind not in (*KINDS, "telegram") or (kind == "telegram" and c is None):
            raise ValueError(t("Unknown channel.", "Bilinmeyen kanal."))
        if c is None and len(cfg["channels"]) >= MAX_CHANNELS:
            raise ValueError(t("There are too many channels already.", "Zaten çok fazla kanal var."))
        new = dict(c or {"id": secrets.token_hex(4), "kind": kind, "on": True})
        new["events"] = [e for e in EVENTS if e in form.getall("event", [])]
        if not new["events"]:
            raise ValueError(t("Choose at least one kind of message.", "En az bir mesaj türü seçin."))
        try:
            gap = int(text("gap"))
        except ValueError:
            gap = 0
        new.update(name=" ".join(text("name", 60).split()) or kind_name(kind), gap=gap, scope=text("scope"), ips=text("ips") != "hide")
        if kind == "email":
            to = [x for x in re.split(r"[\s,;]+", text("to", 2000)) if x]
            bad = next((x for x in to if not MAIL.fullmatch(x)), None)
            if not to or bad or len(to) > 20:
                raise ValueError(t("Enter one to twenty e-mail addresses.", "Bir ile yirmi arasında e-posta adresi girin.") + (f" ({bad[:60]})" if bad else ""))
            new["to"] = to
        elif kind != "telegram":
            url = text("url", 2100)
            if url or not new.get("url"):
                new["url"] = _url(kind, url)
                new["secret"] = ""                 # a kept secret stays with its address
            if kind == "webhook" and text("secret"):
                new["secret"] = text("secret")
        new = _channel(new)
        cfg["channels"] = [new if x["id"] == new["id"] else x for x in cfg["channels"]] if c else [*cfg["channels"], new]
        st.note("channel", f"{new['name']}: {', '.join(new['events'])}", who, now)
        return t(f"{new['name']} saved. Send a test message to check it.", f"{new['name']} kaydedildi. Denemek için bir deneme mesajı gönderin."), new["id"]
    if c is None:
        raise ValueError(t("Unknown channel.", "Bilinmeyen kanal."))
    if do == "channel_switch":
        c["on"] = text("value") == "on"
        st.note("channel", f"{c['name']}: {'on' if c['on'] else 'off'}", who, now)
        return (t(f"{c['name']} is on.", f"{c['name']} açıldı.") if c["on"] else t(f"{c['name']} is off.", f"{c['name']} kapatıldı.")), cid
    if do == "channel_delete" and cid != "telegram":
        cfg["channels"].remove(c)
        st.note("channel", f"{c['name']}: deleted", who, now)
        return t(f"{c['name']} deleted.", f"{c['name']} silindi."), cid
    raise ValueError(t("Unknown action.", "Bilinmeyen işlem."))
