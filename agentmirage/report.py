"""The management report: what was stopped in a period, in words and figures for people who do not work with the console.

A period is made of whole calendar days. Each finished day is reduced to one small record without any address and kept in
``days.json`` next to the database for ``KEEP`` days, so a report can look further back than the 30 days of single requests, and
two months can be compared. Today, and a day not stored yet, is worked out from the database.

``article`` is the report itself (light, made for paper, all rules under ``.rp``), shown in the console, served as a page of
its own and attached to e-mails; ``mail_html`` is the short form that e-mail programs can show. No script, no address.
"""

from __future__ import annotations

import calendar
import datetime as dt
import json
import math
import os
import sqlite3
import threading
from collections import Counter
from pathlib import Path
from typing import Any

from . import __version__, env, local_tz, store
from .campaign_page import pct
from .console import _e, cat_label, watchlist
from .game_page import num, span
from .i18n import lang, t

FILE_NAME = "days.json"
KEEP = 400                   # days of figures
LONGEST = 366                # days in one report
RECORD = 1                   # version of a stored day
_lock = threading.Lock()


# ---------------------------------------------------------------------------------------------- one day

def day_record(db: sqlite3.Connection, day: dt.date) -> dict[str, Any]:
    """The figures of one calendar day. ``known`` is False when the sensor counted nothing at all that day."""
    s, key = store.day_stats(db, day), day.isoformat()
    tz = local_tz()
    start = int(dt.datetime(day.year, day.month, day.day, tzinfo=tz).timestamp())
    nxt = day + dt.timedelta(days=1)
    end = int(dt.datetime(nxt.year, nxt.month, nxt.day, tzinfo=tz).timestamp())
    sites = {name: {"requests": 0, "attacks": a, "bots": b} for name, (a, b) in s["by_site"].items()}
    try:
        for r in db.execute("SELECT site, SUM(requests) AS n FROM traffic_daily WHERE day = ? GROUP BY site", (key,)):
            sites.setdefault(r["site"], {"requests": 0, "attacks": 0, "bots": 0})["requests"] = r["n"]
        mistakes = db.execute("SELECT COUNT(*) AS n FROM refusals WHERE loaded = 1 AND first >= ? AND first < ?", (start, end)).fetchone()["n"]
    except sqlite3.OperationalError:      # a database from before these tables
        mistakes = 0
    hours = [0] * 24
    events = 0
    for r in db.execute("SELECT ts, status FROM events WHERE ts >= ? AND ts < ? AND COALESCE(category, '') != 'bot'", (start, end)):
        events += 1
        if r["status"] == 403:
            hours[dt.datetime.fromtimestamp(r["ts"], tz).hour] += 1
    return {
        "v": RECORD, "known": bool(sites or events), "attacks": s["attacks"], "attack_ips": s["attack_ips"], "bots": s["bots"], "bot_ips": s["bot_ips"],
        "sites": sites, "types": [[c or "", n, k] for c, n, k in s["categories"]], "countries": [[c or "", n, k] for c, n, k in s["countries"]],
        "frameworks": s["frameworks"], "suspects": s["passed"], "mistakes": mistakes, "hours": hours,
        "campaigns": [{k: c[k] for k in ("site", "hfp", "section", "ips", "requests", "refused")} for c in s["campaigns"]],
        "paces": [{k: c[k] for k in ("site", "endpoint", "signature", "ips", "requests", "refused", "sure")} for c in s["paces"]],
        "game": {k: s["game"][k] for k in ("ips", "games", "seconds")},
    }


def load_days(path: Path) -> dict[str, dict[str, Any]]:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in d.items() if isinstance(v, dict) and v.get("v") == RECORD} if isinstance(d, dict) else {}


def keep_days(db: sqlite3.Connection, path: Path, today: dt.date, retention: int = 30) -> int:
    """Store the finished days that are still in the database and not in the file; returns how many were added."""
    with _lock:
        days = load_days(path)
        # the oldest day in the database is already partly deleted
        missing = [d for d in (today - dt.timedelta(days=i) for i in range(1, max(2, min(retention, KEEP)))) if d.isoformat() not in days]
        for d in missing:
            days[d.isoformat()] = day_record(db, d)
        oldest = (today - dt.timedelta(days=KEEP)).isoformat()
        old = [k for k in days if k < oldest]
        for k in old:
            del days[k]
        if missing or old:
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_text(json.dumps(days, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, path)
        return len(missing)


# ---------------------------------------------------------------------------------------------- a period

def presets() -> list[tuple[str, str]]:
    return [("yesterday", t("Yesterday", "Dün")), ("7d", t("Last 7 days", "Son 7 gün")), ("30d", t("Last 30 days", "Son 30 gün")),
            ("week", t("Last week", "Geçen hafta")), ("month", t("Last month", "Geçen ay")), ("this_month", t("This month", "Bu ay"))]


def period(name: str, today: dt.date, first: str = "", last: str = "") -> tuple[dt.date, dt.date]:
    """First and last day of a preset, or of a range given as two dates. ValueError when the dates make no sense."""
    one = dt.timedelta(days=1)
    if name == "custom":
        try:
            a, b = dt.date.fromisoformat(first), dt.date.fromisoformat(last)
        except ValueError:
            raise ValueError(t("Enter two dates.", "İki tarih girin.")) from None
        if a > b:
            a, b = b, a
        b = min(b, today)
        if a > b or (b - a).days >= LONGEST:
            raise ValueError(t("Choose at most one year, up to today.", "Bugüne kadar, en çok bir yıllık aralık seçin."))
        return a, b
    if name == "yesterday":
        return today - one, today - one
    if name == "30d":
        return today - 30 * one, today - one
    if name == "week":
        monday = today - dt.timedelta(days=today.weekday() + 7)
        return monday, monday + 6 * one
    if name == "month":
        b = today.replace(day=1) - one
        return b.replace(day=1), b
    if name == "this_month":
        return today.replace(day=1), today
    return today - 7 * one, today - one


def before(first: dt.date, last: dt.date) -> tuple[dt.date, dt.date]:
    """The period to compare with: the month before a whole month, else the same number of days before."""
    end = first - dt.timedelta(days=1)
    if first.day == 1 and last.day == calendar.monthrange(last.year, last.month)[1] and (first.year, first.month) == (last.year, last.month):
        return end.replace(day=1), end
    return end - (last - first), end


def _dates(first: dt.date, last: dt.date) -> list[dt.date]:
    return [first + dt.timedelta(days=i) for i in range((last - first).days + 1)]


def _merge(days: list[dict[str, Any]]) -> dict[str, Any]:
    """Days added up. Addresses are counted once per day, so somebody who came on two days counts twice."""
    out: dict[str, Any] = {k: sum(d[k] for d in days) for k in ("attacks", "attack_ips", "bots", "bot_ips", "suspects", "mistakes")}
    sites: dict[str, Counter] = {}
    for d in days:
        for name, v in d["sites"].items():
            sites.setdefault(name, Counter()).update(v)
    out["sites"] = sorted(((n, dict(c)) for n, c in sites.items()), key=lambda x: (-x[1].get("attacks", 0), x[0]))
    out["requests"] = sum(c.get("requests", 0) for _, c in out["sites"])
    for key in ("types", "countries"):
        n, ips = Counter(), Counter()
        for d in days:
            for name, a, b in d[key]:
                n[name] += a
                ips[name] += b
        out[key] = [(name, a, ips[name]) for name, a in n.most_common()]
    fw = Counter()
    for d in days:
        fw.update({name: k for name, k in d["frameworks"]})
    out["frameworks"] = fw.most_common()
    out["hours"] = [sum(d["hours"][h] for d in days) for h in range(24)]
    for key, ids in (("campaigns", ("site", "hfp")), ("paces", ("site", "endpoint", "signature"))):
        rows: dict[tuple, dict[str, Any]] = {}
        for d in days:
            for c in d[key]:
                r = rows.setdefault(tuple(c[i] for i in ids), {**c, "ips": 0, "requests": 0, "refused": 0})
                for k in ("ips", "requests", "refused"):
                    r[k] += c[k]
        out[key] = sorted(rows.values(), key=lambda r: -r["requests"])
    out["game"] = {k: sum(d["game"][k] for d in days) for k in ("ips", "games", "seconds")}
    return out


def build(db: sqlite3.Connection, path: Path, first: dt.date, last: dt.date, now: float, *, mode: str = "block", name: str = "",
          waiting: int = 0, defence: bool = False) -> dict[str, Any]:
    """Everything the report shows about ``first`` to ``last``. ``waiting``: decisions open in the console right now."""
    stored = load_days(path)

    def get(day: dt.date) -> dict[str, Any]:
        return stored.get(day.isoformat()) or day_record(db, day)
    today = dt.datetime.fromtimestamp(now, local_tz()).date()
    dates = _dates(first, last)
    days = [(d, get(d)) for d in dates]
    p_first, p_last = before(first, last)
    # a day neither stored nor in the database any more is unknown, so the comparison is left out rather than wrong
    old = [get(d) for d in _dates(p_first, p_last)]
    known = [r for _, r in days if r["known"]]
    return {"first": first, "last": last, "now": now, "today": today, "mode": mode, "name": name, "waiting": waiting, "defence": defence,
            "days": days, "known": len(known), "sum": _merge(known), "before": _merge(old) if old and all(r["known"] for r in old) else None,
            "p_first": p_first, "p_last": p_last}


# ---------------------------------------------------------------------------------------------- words

MONTHS = ("Ocak", "Şubat", "Mart", "Nisan", "Mayıs", "Haziran", "Temmuz", "Ağustos", "Eylül", "Ekim", "Kasım", "Aralık")
DAYS = ("Pzt", "Sal", "Çar", "Per", "Cum", "Cmt", "Paz")


def date_text(d: dt.date) -> str:
    return t(f"{d.day} {calendar.month_name[d.month]} {d.year}", f"{d.day} {MONTHS[d.month - 1]} {d.year}")


def period_text(first: dt.date, last: dt.date) -> str:
    return date_text(first) if first == last else f"{date_text(first)} – {date_text(last)}"


def type_name(c: str) -> str:
    return t("Blocked by hand", "Elle engellenen") if c == "manual" else cat_label(c) if c else t("Other", "Diğer")


def type_words(c: str) -> str:
    """What an attack type means, for a reader without the background."""
    return {
        "ai_framework": t("A known tool that lets an AI model attack websites on its own.", "Bir YZ modelinin sitelere kendi başına saldırmasını sağlayan bilinen bir araç."),
        "ai_agent": t("Behaviour typical of an AI agent, such as walking into a trap people never see.", "YZ ajanına özgü davranış; örneğin insanların hiç görmediği bir tuzağa girmek."),
        "attacker": t("An attempt to break in, for example with a manipulated request.", "Siteye sızma denemesi; örneğin kurcalanmış bir istekle."),
        "scanner": t("A program looking for known weak points.", "Bilinen açıkları arayan bir program."),
        "recon": t("Exploring the site before an attack: hidden files, admin pages.", "Saldırı öncesi keşif: gizli dosyalar, yönetim sayfaları."),
        "fake_browser": t("A program that pretends to be a visitor's browser, mostly to collect data.", "Kendini ziyaretçi tarayıcısı gibi gösteren program; çoğunlukla veri toplar."),
        "manual": t("Addresses your team blocked in the console.", "Ekibinizin konsoldan engellediği adresler."),
        "uninspected": t("A request whose content could not be checked.", "İçeriği denetlenemeyen istek."),
    }.get(c, "")


def tool_name(fw: str) -> str:
    return next((name for key, name, _ in watchlist() if key == fw), fw)


def country(code: str) -> str:
    from .pages import country_name
    return country_name(code) if code and code != "??" else t("Unknown", "Bilinmiyor")


def change(now: int, old: int | None) -> str:
    """"12% less" compared with the period before, or "" when there is nothing to compare with."""
    if old is None:
        return ""
    if now == old:
        return t("unchanged", "değişmedi")
    if not old:
        return t("none before", "önceki dönemde yoktu")
    p = round(100 * abs(now - old) / old)
    if p > 999:
        return t(f"{num(round(now / old))} times as many", f"{num(round(now / old))} katı")
    return (t(f"{p}% more", f"%{p} daha çok") if now > old else t(f"{p}% less", f"%{p} daha az")) if p else t("about the same", "hemen hemen aynı")


def sentences(d: dict[str, Any]) -> list[str]:
    """The period in three or four sentences."""
    s, old = d["sum"], d["before"]
    if not d["known"]:
        return [t("There are no records of this period.", "Bu döneme ait kayıt yok.")]
    if not s["attacks"]:
        out = [t("No attack was blocked in this period.", "Bu dönemde engellenen saldırı olmadı.")]
    else:
        ch = change(s["attacks"], old["attacks"]) if old else ""
        out = [t(f"{num(s['attacks'])} attack requests were blocked", f"{num(s['attacks'])} saldırı isteği engellendi")
               + (t(f" (compared with the period before: {ch}).", f" (önceki döneme göre {ch}).") if ch else ".")]
        name, n, _ = s["types"][0]
        out.append(t(f"The most common type was “{type_name(name)}” (share: {pct(n, s['attacks'])}).",
                     f"En sık görülen tür “{type_name(name)}” oldu (payı {pct(n, s['attacks'])})."))
        site, v = s["sites"][0]
        if len(s["sites"]) > 1:
            out.append(t(f"{site} was the main target ({num(v.get('attacks', 0))} requests).", f"En çok hedef alınan site {site} oldu ({num(v.get('attacks', 0))} istek)."))
    if s["frameworks"]:
        out.append(t(f"Known AI attack tools were seen: {', '.join(tool_name(n) for n, _ in s['frameworks'][:3])}.",
                     f"Bilinen YZ saldırı araçları görüldü: {', '.join(tool_name(n) for n, _ in s['frameworks'][:3])}."))
    n = len(s["campaigns"]) + len(s["paces"])
    if n:
        out.append(t(f"{n} organised data collection{'s were' if n > 1 else ' was'} detected.", f"{n} organize veri toplama girişimi tespit edildi."))
    return out


def attention(d: dict[str, Any]) -> list[str]:
    """What needs a decision, the most urgent first."""
    s, out = d["sum"], []
    if d["mode"] != "block":
        out.append(t("Blocking is off right now: attacks are recorded but get through.", "Engelleme şu anda kapalı: saldırılar kaydediliyor ama geçiyor."))
    if s["mistakes"]:
        out.append(t(f"{num(s['mistakes'])} blocked visitors behaved like a real browser. Customers may be among them; the team should check the Blocked visitors page.",
                     f"Engellenen {num(s['mistakes'])} ziyaretçi gerçek tarayıcı gibi davrandı. Aralarında müşteri olabilir; ekip Engellenen ziyaretçiler sayfasını kontrol etmeli."))
    rows = [*s["campaigns"], *s["paces"]]
    asked, refused = sum(c["requests"] for c in rows), sum(c["refused"] for c in rows)
    if asked and refused < 0.5 * asked and not d["defence"]:
        out.append(t(f"The campaign defence is off, so most requests of the data collectors got through ({num(asked - refused)} of {num(asked)}).",
                     f"Kampanya savunması kapalı olduğu için veri toplayıcıların isteklerinin çoğu geçti ({num(asked)} istekten {num(asked - refused)})."))
    if d["waiting"]:
        out.append(t(f"{num(d['waiting'])} finding{'s wait' if d['waiting'] > 1 else ' waits'} for a decision in the console right now.", f"Konsolda şu anda karar bekleyen {num(d['waiting'])} bulgu var."))
    return out


# ---------------------------------------------------------------------------------------------- drawing

CSS = """
.rp{--ink:#1b1e23;--ink-2:#4a505a;--soft:#6a717c;--rule:#dcdfe4;--a:#2a62c9;--b:#c46a12;background:#fff;color:var(--ink);
font:14px/1.55 "Inter",system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",sans-serif;max-width:900px;margin:0 auto;padding:44px 52px 36px}
.rp *{box-sizing:border-box}
.rp header{display:flex;justify-content:space-between;gap:24px;align-items:flex-end;padding-bottom:16px;border-bottom:2px solid var(--ink)}
.rp h1{margin:0;font:600 24px/1.25 inherit;font-family:inherit}.rp header p{margin:4px 0 0;color:var(--ink-2);font-size:15px}
.rp header div:last-child{text-align:right;color:var(--soft);font-size:12.5px;white-space:nowrap}
.rp h2{margin:32px 0 10px;font-size:16px;line-height:1.35;font-weight:600;color:var(--ink);display:block;padding:0;border:0}
.rp p{margin:0 0 8px;max-width:74ch}.rp .lead{font-size:15.5px;margin-top:20px}
.rp .soft{color:var(--soft);font-size:12.5px}
.rp .figs{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin:22px 0 4px;border-top:1px solid var(--rule);border-bottom:1px solid var(--rule)}
.rp .figs>div{padding:14px 16px 13px;border-left:1px solid var(--rule)}.rp .figs>div:first-child{border-left:0;padding-left:0}
.rp .figs span{display:block;color:var(--ink-2);font-size:12.5px}.rp .figs b{display:block;font-size:25px;line-height:1.3;font-weight:600;font-variant-numeric:tabular-nums}
.rp table{width:100%;border-collapse:collapse;font-size:13.5px}
.rp th{padding:6px 12px 6px 0;text-align:left;font-weight:500;font-size:12.5px;color:var(--soft);border:0;border-bottom:1px solid var(--rule);background:none}
.rp td{padding:8px 12px 8px 0;border:0;border-bottom:1px solid var(--rule);vertical-align:top;color:var(--ink)}
.rp .n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}.rp th:last-child,.rp td:last-child{padding-right:0}
.rp tr{break-inside:avoid}.rp td small{display:block;color:var(--soft);font-size:12.5px;line-height:1.45}
.rp .two{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 40px}
.rp ul{margin:0;padding-left:20px}.rp li{margin:0 0 6px;max-width:74ch}
.rp .key{display:flex;gap:18px;font-size:12.5px;color:var(--ink-2);margin:0 0 4px}.rp .key i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px}
.rp svg{display:block;width:100%;height:auto}.rp svg text{font-size:11px;fill:var(--soft)}.rp svg line{stroke:var(--rule)}
.rp footer{display:block;margin-top:34px;padding-top:12px;border-top:1px solid var(--rule);color:var(--soft);font-size:12px}.rp footer p{max-width:none;margin:0 0 4px}
@media (max-width:700px){.rp{padding:24px 18px}.rp .figs{grid-template-columns:repeat(2,minmax(0,1fr))}.rp .two{grid-template-columns:minmax(0,1fr)}
.rp .figs>div:nth-child(odd){border-left:0;padding-left:0}.rp header{display:block}.rp header div:last-child{text-align:left;margin-top:8px}}
@media print{.rp{max-width:none;padding:0;font-size:10.5pt}.rp h2{break-after:avoid}.rp section{break-inside:avoid}.rp section.long{break-inside:auto}
.rp svg,.rp .key i{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
"""


def _bars(rows: list[tuple[str, str, list[int]]], colours: tuple[str, ...], label: str, names: tuple[str, ...], height: int = 190) -> str:
    """Stacked columns: (label below, full label, one value per colour)."""
    wide, left, foot, top = 796, 44, 20, 8
    peak = max((sum(v) for _, _, v in rows), default=0)
    step = max(1, math.ceil(peak / 3))
    mag = 10 ** max(0, len(str(step)) - 2)
    step = math.ceil(step / mag) * mag
    room, slot = height - foot - top, (wide - left) / max(1, len(rows))
    w = max(2.0, min(30.0, slot * 0.68))
    out = [f'<svg viewBox="0 0 {wide} {height}" role="img" aria-label="{_e(label)}">']
    for i in range(4):
        y = top + room * (1 - i / 3)
        out.append(f'<line x1="{left}" x2="{wide}" y1="{y:.1f}" y2="{y:.1f}"/><text x="{left - 8}" y="{y + 4:.1f}" text-anchor="end">{num(step * i)}</text>')
    every = max(1, math.ceil(len(rows) / 12))
    for i, (short, full, values) in enumerate(rows):
        x, y = left + slot * i + (slot - w) / 2, float(top + room)
        for v, colour in zip(values, colours, strict=True):
            if v:
                h = max(1.0, room * v / (3 * step))
                y -= h
                out.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{max(h - 1.5, 1):.1f}" rx="1.5" fill="var(--{colour})"/>')
        tip = " · ".join([full, *(f"{n}: {num(v)}" for n, v in zip(names, values, strict=True))])
        out.append(f'<rect x="{left + slot * i:.1f}" y="{top}" width="{slot:.1f}" height="{room}" fill="transparent"><title>{_e(tip)}</title></rect>')
        if i % every == 0:
            out.append(f'<text x="{x + w / 2:.1f}" y="{height - 5}" text-anchor="middle">{_e(short)}</text>')
    return "".join(out) + "</svg>"


def _over_time(d: dict[str, Any]) -> str:
    names = (t("Attacks", "Saldırı"), t("Bots", "Bot"))
    key = (f'<div class="key"><span><i style="background:var(--a)"></i>{names[0]}</span><span><i style="background:var(--b)"></i>{names[1]}</span></div>')
    days = d["days"]
    if len(days) == 1:
        return ""
    if len(days) <= 62:
        rows = [(f"{x:%d.%m}", date_text(x), [r["attacks"], r["bots"]]) for x, r in days]
        title = t("Blocked requests per day", "Gün gün engellenen istekler")
    else:
        rows = []
        for i in range(0, len(days), 7):
            part = days[i:i + 7]
            rows.append((f"{part[0][0]:%d.%m}", period_text(part[0][0], part[-1][0]), [sum(r["attacks"] for _, r in part), sum(r["bots"] for _, r in part)]))
        title = t("Blocked requests per week", "Hafta hafta engellenen istekler")
    return f"<section><h2>{title}</h2>{key}{_bars(rows, ('a', 'b'), title, names)}</section>"


def _hours(d: dict[str, Any]) -> str:
    h = d["sum"]["hours"]
    total = sum(h)
    if not total:
        return ""
    title = t("At what time of day", "Günün hangi saatlerinde")
    night = sum(h[:8]) + sum(h[18:])
    text = t(f"{pct(night, total)} of the attacks came outside 08:00–18:00. Based on the recorded requests; repeats within ten minutes are written once.",
             f"08.00–18.00 dışında gelen saldırıların payı: {pct(night, total)}. Kaydedilen isteklere göre; on dakika içindeki tekrarlar bir kez yazılır.")
    return (f'<section><h2>{title}</h2><p class="soft">{_e(text)}</p>'
            + _bars([(f"{i:02d}", f"{i:02d}:00–{i:02d}:59", [n]) for i, n in enumerate(h)], ("a",), title, (t("Attacks", "Saldırı"),), 150) + "</section>")


def _table(heads: list[str], rows: list[list[str]], numbers: int = 1) -> str:
    """Cells are HTML; the last ``numbers`` columns are right-aligned."""
    n = len(heads) - numbers
    cls = ["" if i < n else ' class="n"' for i in range(len(heads))]
    return ("<table><thead><tr>" + "".join(f"<th{c}>{_e(h)}</th>" for c, h in zip(cls, heads, strict=True)) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(f"<td{c}>{v}</td>" for c, v in zip(cls, r, strict=True)) + "</tr>" for r in rows) + "</tbody></table>")


def figures(d: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(label, value, change) of the key figures."""
    s, old = d["sum"], d["before"]

    def one(label: str, key: str) -> tuple[str, str, str]:
        return label, num(s[key]), change(s[key], old[key]) if old else ""
    return [one(t("Blocked attacks", "Engellenen saldırı"), "attacks"), one(t("Attacking addresses", "Saldıran adres"), "attack_ips"),
            one(t("Blocked bot requests", "Engellenen bot isteği"), "bots"), one(t("All requests checked", "Denetlenen bütün istekler"), "requests")]


def title(d: dict[str, Any]) -> str:
    return t("Web security report", "Web güvenliği raporu") + (f" · {d['name']}" if d["name"] else "")


def article(d: dict[str, Any]) -> str:
    s = d["sum"]
    head = (f'<header><div><h1>{_e(title(d))}</h1><p>{_e(period_text(d["first"], d["last"]))}</p></div>'
            f'<div>AgentMirage<br>{_e(t("created", "hazırlanma:"))} {dt.datetime.fromtimestamp(d["now"], local_tz()):%d.%m.%Y %H:%M}</div></header>')
    lead = f'<p class="lead">{_e(" ".join(sentences(d)))}</p>'
    if not d["known"]:
        return f'<article class="rp">{head}{lead}</article>'
    figs = '<div class="figs">' + "".join(f'<div><span>{_e(a)}</span><b>{_e(b)}</b>{f"<span>{_e(c)}</span>" if c else ""}</div>' for a, b, c in figures(d)) + "</div>"
    compared = (t(f"Compared with {period_text(d['p_first'], d['p_last'])}.", f"Karşılaştırılan dönem: {period_text(d['p_first'], d['p_last'])}.") if d["before"] else
                t("No comparison: there are no complete records of the period before.", "Karşılaştırma yok: önceki döneme ait tam kayıt bulunmuyor."))
    if d["known"] < len(d["days"]):
        compared += " " + t(f"Records exist for {d['known']} of {len(d['days'])} days.", f"{len(d['days'])} günün {d['known']} gününe ait kayıt var.")
    if d["last"] == d["today"]:
        compared += " " + t("Today is not over yet.", "Bugün henüz bitmedi.")
    todo = attention(d)
    parts = [head, lead, figs, f'<p class="soft">{_e(compared)}</p>',
             f'<section><h2>{t("Needs attention", "Dikkat isteyenler")}</h2>'
             + ("<ul>" + "".join(f"<li>{_e(x)}</li>" for x in todo) + "</ul>" if todo else f'<p>{t("Nothing is waiting for a decision.", "Karar bekleyen bir şey yok.")}</p>') + "</section>",
             _over_time(d)]
    if s["types"]:
        parts.append(f'<section><h2>{t("Types of attack", "Saldırı türleri")}</h2>' + _table(
            [t("Type", "Tür"), t("Share", "Pay"), t("Requests", "İstek"), t("Addresses", "Adres")],
            [[f"{_e(type_name(c))}<small>{_e(type_words(c))}</small>", pct(n, s["attacks"]), num(n), num(k)] for c, n, k in s["types"][:8]], 3) + "</section>")
    if s["sites"]:
        parts.append(f'<section><h2>{t("Sites", "Siteler")}</h2>' + _table(
            ["Site", t("All requests", "Bütün istekler"), t("Blocked attacks", "Engellenen saldırı"), t("Blocked bots", "Engellenen bot")],
            [[_e(n), num(v.get("requests", 0)), num(v.get("attacks", 0)), num(v.get("bots", 0))] for n, v in s["sites"][:20]], 3) + "</section>")
    parts.append(_hours(d))
    if s["countries"]:
        parts.append(f'<section><h2>{t("Where the attacks came from", "Saldırıların geldiği ülkeler")}</h2><p class="soft">'
                     + _e(t("The country of the connection, which is not always the country of the attacker.", "Bağlantının ülkesidir; saldırganın ülkesi olmayabilir."))
                     + "</p>" + _table([t("Country", "Ülke"), t("Share", "Pay"), t("Requests", "İstek"), t("Addresses", "Adres")],
                                       [[_e(country(c)), pct(n, s["attacks"]), num(n), num(k)] for c, n, k in s["countries"][:8]], 3) + "</section>")
    if s["campaigns"] or s["paces"]:
        rows = [(c, c["section"], t("many addresses, a page or two each", "çok sayıda adres, her biri bir iki sayfa")) for c in s["campaigns"]]
        rows += [(c, c["endpoint"], t("many addresses at one pace", "çok sayıda adres, aynı tempoda") if c["sure"] else
                  t("one pace, not confirmed yet", "aynı tempoda, henüz onaylanmadı")) for c in s["paces"]]
        rows.sort(key=lambda r: -r[0]["requests"])
        parts.append(f'<section><h2>{t("Organised data collection", "Organize veri toplama")}</h2>' + _table(
            [t("Target", "Hedef"), t("Addresses", "Adres"), t("Requests", "İstek"), t("Blocked", "Engellenen")],
            [[f"{_e(c['site'])} {_e(str(where)[:80])}<small>{_e(how)}</small>", num(c["ips"]), num(c["requests"]), pct(c["refused"], c["requests"])] for c, where, how in rows[:8]], 3)
            + "</section>")
    if s["frameworks"] or s["game"]["games"]:
        lines = [t(f"{tool_name(name)}: seen from {num(n)} addresses", f"{tool_name(name)}: {num(n)} adresten görüldü") for name, n in s["frameworks"][:8]]
        g = s["game"]
        if g["games"]:
            lines.append(t(f"The game trap kept {num(g['ips'])} agents busy for {span(g['seconds'])}.", f"Oyun tuzağı {num(g['ips'])} ajanı {span(g['seconds'])} oyaladı."))
        parts.append(f'<section><h2>{t("AI attack tools", "YZ saldırı araçları")}</h2><ul>' + "".join(f"<li>{_e(x)}</li>" for x in lines) + "</ul></section>")
    if 1 < len(d["days"]) <= 31:
        parts.append(f'<section class="long"><h2>{t("Day by day", "Gün gün")}</h2>' + _table(
            [t("Day", "Gün"), t("Blocked attacks", "Engellenen saldırı"), t("Attacking addresses", "Saldıran adres"), t("Blocked bots", "Engellenen bot")],
            [[f"{x:%d.%m.%Y} {t(f'{x:%a}', DAYS[x.weekday()])}", *((num(r["attacks"]), num(r["attack_ips"]), num(r["bots"])) if r["known"] else ("—", "—", "—"))]
             for x, r in d["days"]], 3) + "</section>")
    foot = [t("A blocked attack is a request that was refused because of its content or its sender's behaviour. Bots are programs that name themselves.",
              "Engellenen saldırı, içeriği ya da gönderenin davranışı yüzünden reddedilen istektir. Bot, kendini tanıtan programdır."),
            t("Addresses are counted once per day. This report contains no IP addresses.", "Adresler gün başına bir kez sayılır. Bu raporda IP adresi yer almaz."),
            f"AgentMirage {__version__}"]
    parts.append("<footer>" + "".join(f"<p>{_e(x)}</p>" for x in foot) + "</footer>")
    return f'<article class="rp">{"".join(parts)}</article>'


def document(d: dict[str, Any]) -> str:
    """The report as a file of its own."""
    return (f'<!doctype html><html lang="{lang()}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{_e(title(d))} · {_e(period_text(d["first"], d["last"]))}</title><style>html{{background:#fff}}body{{margin:0}}@page{{size:A4;margin:16mm 15mm}}{CSS}</style></head>'
            f"<body>{article(d)}</body></html>")


def file_name(d: dict[str, Any]) -> str:
    return f"agentmirage-{d['first']:%Y-%m-%d}_{d['last']:%Y-%m-%d}.html"


# ---------------------------------------------------------------------------------------------- short forms

def console_link(d: dict[str, Any]) -> str:
    url = (env("CONSOLE_URL") or "").rstrip("/")
    return f"{url}/report?range=custom&from={d['first']}&to={d['last']}" if url else ""


def mail_html(d: dict[str, Any]) -> str:
    """Tables and inline styles only: what Outlook and webmail show the same way."""
    cell, soft = "padding:8px 12px 8px 0;border-bottom:1px solid #dcdfe4;font-size:14px", "color:#6a717c;font-size:13px"

    def table(heads: list[str], rows: list[list[str]]) -> str:
        def row(cells: list[str], tag: str, more: str = "") -> str:
            return "<tr>" + "".join(f'<{tag} align="{"left" if i == 0 else "right"}" style="{cell}{more}">{c}</{tag}>' for i, c in enumerate(cells)) + "</tr>"
        return ('<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse;margin:0 0 22px">'
                + row([_e(h) for h in heads], "th", ";font-weight:normal;color:#6a717c") + "".join(row(r, "td") for r in rows) + "</table>")
    s, link = d["sum"], console_link(d)
    h2 = '<h2 style="font-size:16px;margin:24px 0 6px">{}</h2>'.format
    body = [f'<h1 style="font-size:21px;margin:0">{_e(title(d))}</h1><p style="margin:4px 0 18px;{soft}">{_e(period_text(d["first"], d["last"]))}</p>',
            f'<p style="font-size:15px;line-height:1.5">{_e(" ".join(sentences(d)))}</p>']
    if d["known"]:
        body.append(table([t("Key figures", "Özet sayılar"), "", t("Change", "Değişim")], [[_e(a), f"<b>{_e(b)}</b>", _e(c) or "—"] for a, b, c in figures(d)]))
        body.append(h2(t("Needs attention", "Dikkat isteyenler")) + "".join(
            f'<p style="margin:0 0 6px;font-size:14px;line-height:1.5">{_e(x)}</p>' for x in attention(d) or [t("Nothing is waiting for a decision.", "Karar bekleyen bir şey yok.")]))
        if s["types"]:
            body.append(h2(t("Types of attack", "Saldırı türleri")) + table([t("Type", "Tür"), t("Requests", "İstek"), t("Share", "Pay")],
                                                                          [[_e(type_name(c)), num(n), pct(n, s["attacks"])] for c, n, _ in s["types"][:5]]))
        if s["sites"]:
            body.append(h2(t("Sites", "Siteler")) + table(["Site", t("Blocked attacks", "Engellenen saldırı"), t("Blocked bots", "Engellenen bot")],
                                                        [[_e(n), num(v.get("attacks", 0)), num(v.get("bots", 0))] for n, v in s["sites"][:8]]))
    more = t("The full report with charts is attached. Open it in a browser; from there it can be printed or saved as PDF.",
             "Grafikli tam rapor ektedir. Tarayıcıda açabilir, oradan yazdırabilir ya da PDF olarak kaydedebilirsiniz.")
    body.append(f'<p style="{soft}">{_e(more)}</p>' + (f'<p><a href="{_e(link)}" style="color:#2a62c9">{_e(t("Open in the console", "Konsolda aç"))}</a></p>' if link else ""))
    return (f'<!doctype html><html lang="{lang()}"><head><meta charset="utf-8"></head><body style="margin:0;padding:24px;background:#ffffff;color:#1b1e23;'
            f'font-family:Segoe UI,Arial,sans-serif"><table role="presentation" width="640" cellspacing="0" cellpadding="0" style="max-width:640px"><tr><td>'
            f'{"".join(body)}</td></tr></table></body></html>')
