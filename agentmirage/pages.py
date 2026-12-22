"""Console pages (server-rendered, no JavaScript): a sidebar shell, the overview with the world map, events,
one client, rules, bots and settings. Changes go through small POST forms (admin.py checks where they come from).

Every value that may come from a visitor (IP, User-Agent, path, country) goes through ``_e``; links build their
query with ``urlencode``.
"""

from __future__ import annotations

import json
import math
import random
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from .console import (
    SEVERITY,
    _actors,
    _ago,
    _bars,
    _e,
    _empty,
    _panel,
    _posture,
    _t,
    _timeline,
    _watchlist,
    cat_label,
    kpi_strip,
    ranges,
    sev_chip,
)
from . import store, tz_label
from .accounts import Who
from .i18n import lang, t
from .theme import CSS, LOGO

WORLD = Path(__file__).parent / "data" / "world.json"
LEVELS = ("block", "suspect", "watch", "none")
BLOCK_FOR = ((1, ("1 hour", "1 saat")), (24, ("1 day", "1 gün")), (168, ("7 days", "7 gün")),
             (720, ("30 days", "30 gün")), (0, ("for good", "süresiz")))


@dataclass
class Ctx:
    """What every page needs: where it is, the form token, the mode the proxy applies, the time."""
    path: str
    query: dict[str, str]
    token: str
    mode: str
    now: float
    hours: int = 24
    flash: str = ""
    sensor_last: float | None = None
    who: Who | None = None          # the signed-in user; None while the console has no sign-in

    def may(self, do: str) -> bool:
        """Whether the user may make this change."""
        return self.who is None or self.who.may(do)

    def sees(self, page: str) -> bool:
        return self.who is None or self.who.sees(page)

    def here(self, **change: Any) -> str:
        q = {k: v for k, v in {**self.query, **{k: str(v) for k, v in change.items()}}.items() if v not in ("", None)}
        return self.path + ("?" + urlencode(q) if q else "")


def link_ip(ip: str) -> str:
    return f'<a class="ipl mono" href="/client?{urlencode({"ip": ip})}">{_e(ip)}</a>'


def form(ctx: Ctx, do: str, label: str, *, fields: dict[str, Any] | None = None, cls: str = "btn",
         title: str = "", extra: str = "") -> str:
    """One action button (a POST form), or nothing for a user who may not do it. ``extra`` is inner HTML placed before
    the button (inputs, selects)."""
    if not ctx.may(do):
        return ""
    hidden = {"do": do, "token": ctx.token, "back": ctx.here(), **(fields or {})}
    inputs = "".join(f'<input type="hidden" name="{_e(k)}" value="{_e(v)}">' for k, v in hidden.items())
    tip = f' title="{_e(title)}"' if title else ""
    return (f'<form method="post" action="/action" class="act">{inputs}{extra}'
            f'<button class="{cls}" type="submit"{tip}>{_e(label)}</button></form>')


def guarded(ctx: Ctx, do: str, inner: str) -> str:
    """A larger form as it is, or greyed out for a user who may only look."""
    if ctx.may(do):
        return inner
    return f'<fieldset class="locked" disabled title="{_e(t("Your permission group may only look at this.", "Yetki grubunuz bunu yalnız görüntüleyebilir."))}">{inner}</fieldset>'


def choice(ctx: Ctx, do: str, current: str, fields: dict[str, Any], options: list[tuple[str, str]]) -> str:
    """A segmented control with any number of states: (value, label) pairs."""
    return '<div class="segs">' + "".join(
        f'<span class="seg on" aria-current="true">{_e(label)}</span>' if value == current
        else form(ctx, do, label, fields={**fields, "value": value}, cls="seg") for value, label in options) + "</div>"


def toggle(ctx: Ctx, do: str, on: bool, fields: dict[str, Any], on_label: str, off_label: str) -> str:
    """A two-state switch drawn as a segmented control; the inactive half submits the change."""
    def half(value: bool, label: str) -> str:
        if value == on:
            return f'<span class="seg on" aria-current="true">{_e(label)}</span>'
        return form(ctx, do, label, fields={**fields, "value": "on" if value else "off"}, cls="seg")
    return f'<div class="segs">{half(True, on_label)}{half(False, off_label)}</div>'


# --------------------------------------------------------------------------------------------------- shell

ICONS = {
    "overview": '<path d="M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 9h8V3h-8z"/>',
    "events": '<path d="M4 6h16M4 12h16M4 18h10"/>',
    "clients": '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 4-6 8-6s8 2 8 6"/>',
    "campaigns": '<circle cx="12" cy="12" r="3"/><circle cx="5" cy="5" r="2"/><circle cx="19" cy="5" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><path d="M6.5 6.5l3.3 3.3M17.5 6.5l-3.3 3.3M6.5 17.5l3.3-3.3M17.5 17.5l-3.3-3.3"/>',
    "visitors": '<circle cx="10" cy="8" r="4"/><path d="M3 21c0-4 3-6 7-6 1.6 0 3 .3 4.2 1"/><path d="M16 19l2 2 4-4"/>',
    "report": '<path d="M6 3h9l4 4v14H6z"/><path d="M9.5 17v-3M12.5 17v-6M15.5 17v-4"/>',
    "notifications": '<path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z"/><path d="M10 21h4"/>',
    "rules": '<path d="M9 11l3 3 8-8"/><path d="M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h9"/>',
    "bots": '<rect x="4" y="8" width="16" height="12" rx="2"/><path d="M12 4v4M9 13h.01M15 13h.01M9 17h6"/>',
    "proposals": '<path d="M12 3v3M5.6 5.6l2.1 2.1M3 12h3M18.4 5.6l-2.1 2.1M21 12h-3"/><path d="M9 18h6M10 21h4"/><path d="M12 8a5 5 0 0 0-3 9h6a5 5 0 0 0-3-9z"/>',
    "game": '<path d="M4 4h6v6H4zM10 10h6v6h-6zM4 16h6v4H4zM16 4h4v6h-4z"/>',
    "kb": '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/><path d="M9 7h7M9 11h7M9 15h4"/>',
    "users": '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c0-3.6 3-5.5 6.5-5.5s6.5 1.9 6.5 5.5"/><path d="M16 4.8a3.5 3.5 0 0 1 0 6.4M18 14.9c2.1.7 3.5 2.4 3.5 5.1"/>',
    "access": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
    "settings": '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
}


def nav_groups() -> list[tuple[str, list[tuple[str, str, str]]]]:
    return [
        (t("Monitor", "İzleme"), [
            ("overview", "/", t("Overview", "Genel bakış")),
            ("events", "/events", t("Events & logs", "Olaylar ve loglar")),
            ("clients", "/clients", t("Clients", "İstemciler")),
            ("campaigns", "/campaigns", t("Campaigns", "Kampanyalar")),
            ("visitors", "/visitors", t("Blocked visitors", "Engellenen ziyaretçiler")),
            ("report", "/report", t("Management report", "Yönetici raporu")),
        ]),
        (t("Detection & traps", "Tespit ve tuzaklar"), [
            ("rules", "/rules", t("Rules", "Kurallar")),
            ("bots", "/bots", t("Bots & crawlers", "Botlar")),
            ("proposals", "/proposals", t("Proposals", "Öneriler")),
            ("game", "/game", t("Game trap", "Oyun tuzağı")),
        ]),
        (t("System", "Sistem"), [
            ("kb", "/kb", t("Knowledge base", "Bilgi bankası")),
            ("notifications", "/notifications", t("Notifications", "Bildirimler")),
            ("settings", "/settings", t("Settings & SIEM", "Ayarlar ve SIEM")),
            ("users", "/users", t("Users", "Kullanıcı yönetimi")),
            ("access", "/access-log", t("Access log", "Erişim günlüğü")),
        ]),
    ]


def nav() -> list[tuple[str, str, str]]:
    return [item for _, items in nav_groups() for item in items]


def _unlink(ctx: Ctx, body: str) -> str:
    """Without the links to pages the user's groups hide: text stays text, a button goes."""
    paths = {"/client": "clients", **{href: key for key, href, _ in nav()}}

    def one(m: re.Match[str]) -> str:
        page = paths.get(m[2])
        if page is None or ctx.sees(page):
            return m[0]
        rest = m[1] + m[4]
        return f'<a{rest}{" hidden" if "btn" in rest else ""}>'
    return re.sub(r'<a([^>]*?) href="(/[a-z-]*)([^"]*)"([^>]*)>', one, body)


def _account(ctx: Ctx) -> str:
    """Who is signed in, with the way to the own account and out."""
    if ctx.who is None or ctx.who.source == "token":
        return ""
    return (f'<details class="mode"><summary>{_e(ctx.who.name)}</summary><div class="drop"><p>{_e(ctx.who.full or ctx.who.name)}</p><div class="rowact">'
            f'<a class="btn" href="/account">{t("Your account", "Hesabınız")}</a>'
            f'<form method="post" action="/logout"><button class="btn" type="submit">{t("Sign out", "Çıkış yap")}</button></form></div></div></details>')


def shell(ctx: Ctx, active: str, title: str, subtitle: str, body: str, *, ranges_on: bool = True,
          refresh: int = 0) -> str:
    groups_html = []
    for grp_label, items in nav_groups():
        links = "".join(
            f'<a href="{href}"{" aria-current=page" if key == active else ""}>'
            f'<svg viewBox="0 0 24 24" aria-hidden="true">{ICONS[key]}</svg>{_e(label)}</a>'
            for key, href, label in items if ctx.sees(key))
        if not links:
            continue
        groups_html.append(f'<div class="nav-grp"><div class="nav-lbl">{_e(grp_label)}</div>{links}</div>')
    nav_html = "".join(groups_html)
    tabs = ""
    if ranges_on:
        tabs = '<nav class="tabs" aria-label="{}">{}</nav>'.format(
            t("Time range", "Zaman aralığı"),
            "".join(f'<a href="{_e(ctx.here(hours=h, page=""))}"{" aria-current=page" if h == ctx.hours else ""}>{lab}</a>'
                    for h, lab in ranges()))
    flash = ""
    if ctx.flash:
        err = ctx.flash.startswith("!")
        flash = f'<div class="flash{" err" if err else ""}" role="status">{_e(ctx.flash.lstrip("!"))}</div>'
    fresh = ctx.sensor_last and ctx.now - ctx.sensor_last < 3600
    sensor = (f'<span class="dot" style="--c:var({"--sev-good" if fresh else "--sev-low"})"></span>'
              f'{t("Last event", "Son olay")}: {_e(_ago(ctx.sensor_last, ctx.now))}')
    guide = "" if active == "kb" or not ctx.sees("kb") else f' · <a href="/kb?guide=use-{active}">{t("Guide", "Rehber")}</a>'
    # with sign-in on, a page that reloads itself says so: that is not the user at work, and the session may run out
    again = f";url={_e(ctx.here(auto=1))}" if ctx.who else ""
    meta = f'<meta http-equiv="refresh" content="{int(refresh)}{again}">' if refresh else ""
    if ctx.who and not ctx.who.admin:
        body = _unlink(ctx, body)
    return f"""<!doctype html><html lang="{lang()}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">{meta}
<title>{_e(title)} · AgentMirage</title><style>{CSS}</style></head><body><div class="app">
<aside class="side">
  <div class="brand">{LOGO}<div><b>AgentMirage</b><span>{t("AI Sensor", "YZ Sensörü")}</span></div></div>
  <nav aria-label="{t("Console", "Konsol")}">{nav_html}</nav>
  <div class="foot">{sensor}<br>{t(f"Time ({tz_label()})", f"Saat ({tz_label() if tz_label() != 'UTC+3' else 'TRT'})")}: <span class="num">{_t(ctx.now, '%d.%m %H:%M')}</span></div>
</aside>
<main class="main">
<header class="head"><h1>{_e(title)}<small>{_e(subtitle)}{guide}</small></h1>{mode_box(ctx)}{_account(ctx)}{tabs}</header>
{flash}{body}
<footer><span>{t("Only requests that scored are stored · query strings never · 30-day retention", "Yalnız puan alan istekler kaydedilir · sorgu dizgesi saklanmaz · kayıtlar 30 gün tutulur")}</span>
<span>{t("Changes apply within 15 s, nothing restarts", "Değişiklikler 15 sn içinde uygulanır, hiçbir şey yeniden başlamaz")}</span></footer>
</main></div></body></html>"""


def mode_box(ctx: Ctx) -> str:
    blocking = ctx.mode == "block"
    pill = (f'<span class="dot" style="--c:var({"--sev-good" if blocking else "--sev-warning"})"></span>'
            f'{t("Blocking", "Engelleme açık") if blocking else t("Observing only", "Yalnız izleme")}')
    if blocking:
        text = t("Observe mode scores and records every request but refuses none. Clients at the block level get "
                 "through again.", "İzleme modunda istekler puanlanır ve kaydedilir ama hiçbiri reddedilmez. Engel "
                 "düzeyindeki istemciler yeniden geçer.")
        button = form(ctx, "mode", t("Switch to observe mode", "İzleme moduna geç"), fields={"value": "observe"})
    else:
        text = t("Block mode answers 403 to a client from the moment it reaches 100 points, for 24 hours; on a site "
                 "with the bot policy, to every declared bot. Hand-blocked addresses are refused in both modes.",
                 "Engelleme modunda 100 puana ulaşan istemciye 24 saat boyunca 403 döner. Bot politikası açık sitede "
                 "User-Agent'ında bot olduğunu yazan her istemci reddedilir. Elle engellenen adresler iki modda da reddedilir.")
        button = form(ctx, "mode", t("Switch to block mode", "Engelleme moduna geç"), fields={"value": "block"},
                      cls="btn danger")
    return f'<details class="mode"><summary>{pill}</summary><div class="drop"><p>{text}</p>{button}</div></details>'


# --------------------------------------------------------------------------------------------------- map

@lru_cache(maxsize=1)
def world() -> dict[str, Any]:
    return json.loads(WORLD.read_text(encoding="utf-8"))


_RING_RE = re.compile(r"(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?)")
DOT = 7.0                             # distance between two dots of the map, in map units
# Coordinates on the 1000x430 Natural Earth projection for small countries omitted from 110m polygons.
SMALL_COORDS: dict[str, tuple[float, float]] = {
    "SG": (788.0, 272.0), "HK": (815.0, 204.0), "MO": (813.0, 205.0),
    "BH": (630.0, 193.0), "MT": (535.0, 152.0), "MC": (515.0, 129.0),
}


@lru_cache(maxsize=1)
def _dots() -> dict[str, list[tuple[float, float]]]:
    """The land as a grid of dots, per ISO country code; every country has at least one."""
    out: dict[str, list[tuple[float, float]]] = {}
    row_h = DOT * math.sqrt(3) / 2
    for c in world()["countries"]:
        rings = [[(float(x), float(y)) for x, y in _RING_RE.findall(part)] for part in c["d"].split("M") if part.strip()]
        rings = [r for r in rings if len(r) > 2]
        pts: list[tuple[float, float]] = []
        ys = [y for r in rings for _, y in r]
        for j in range(math.ceil(min(ys) / row_h), math.floor(max(ys) / row_h) + 1):
            y, shift = j * row_h, DOT / 2 * (j % 2)
            cross = sorted(x1 + (y - y1) * (x2 - x1) / (y2 - y1) for r in rings
                           for (x1, y1), (x2, y2) in zip(r, r[1:] + r[:1]) if (y1 <= y) != (y2 <= y))
            for left, right in zip(cross[::2], cross[1::2]):      # even-odd rule: inside between each pair
                pts += [(i * DOT + shift, y) for i in range(math.ceil((left - shift) / DOT), math.floor((right - shift) / DOT) + 1)]
        if not pts:
            big = max(rings, key=len)
            xs, ys = [p[0] for p in big], [p[1] for p in big]
            pts = [((min(xs) + max(xs)) / 2, (min(ys) + max(ys)) / 2)]
        out[c["c"]] = out.get(c["c"], []) + pts
    return {**{code: [xy] for code, xy in SMALL_COORDS.items()}, **out}


def _path(points: list[tuple[float, float]]) -> str:
    return "".join(f"M{x:.1f} {y:.1f}h0" for x, y in points)      # a zero-length line with round caps is a dot


@lru_cache(maxsize=1)
def _land() -> str:
    return _path([p for code, pts in _dots().items() if code not in SMALL_COORDS for p in pts])


def share_out(counts: dict[str, int], room: int) -> dict[str, int]:
    """How many dots each level gets: one per client, scaled down when the country has fewer dots than clients.
    The worst level present always keeps a dot."""
    total = sum(counts.values())
    if total <= room:
        return counts
    out, left = {}, room
    for level in LEVELS:                  # worst first
        n = counts.get(level, 0)
        out[level] = min(left, max(1, round(room * n / total))) if n else 0
        left -= out[level]
    return out


def world_map(rows: list[dict[str, Any]]) -> str:
    """A dot map: grey land, and one coloured dot per client in its country, by the worst level it reached."""
    w, dots = world(), _dots()
    by = {r["country"]: r for r in rows}
    marks: dict[str, list[tuple[float, float]]] = {lv: [] for lv in LEVELS}
    areas = []

    def tip(name: str, r: dict[str, Any]) -> str:
        lv = ", ".join(f"{SEVERITY[k]['label'].lower()} {r[k]}" for k in LEVELS if r.get(k))
        return t(f"{name}: {r['clients']} clients, {r['events']} events", f"{name}: {r['clients']} istemci, {r['events']} olay") + (
            f" ({lv})" if lv else "")
    for code, r in by.items():
        pts = dots.get(code)
        if not pts:
            continue
        got = share_out({lv: r.get(lv) or 0 for lv in LEVELS}, len(pts))
        # A fixed shuffle spreads the dots over the country and keeps them in place from one reload to the next.
        spots = iter(random.Random(code).sample(pts, len(pts)))
        for lv in LEVELS:
            marks[lv] += [next(spots) for _ in range(got.get(lv, 0))]
        if code in SMALL_COORDS:
            x, y = pts[0]
            areas.append(f'<circle class="area" cx="{x}" cy="{y}" r="9"><title>{_e(tip(country_name(code), r))}</title></circle>')
    for c in w["countries"]:
        if c["c"] in by:
            areas.insert(0, f'<path class="area" d="{c["d"]}"><title>{_e(tip(country_name(c["c"]), by[c["c"]]))}</title></path>')
    coloured = "".join(f'<path class="hit" d="{_path(marks[lv])}" style="stroke:var({SEVERITY[lv]["var"]})"/>' for lv in reversed(LEVELS) if marks[lv])
    legend = "".join(f'<span><i class="round" style="--c:var({SEVERITY[lv]["var"]})"></i>{SEVERITY[lv]["label"]}</span>' for lv in LEVELS)
    missing = [r for r in rows if r["country"] not in dots]
    extra = ""
    if missing:
        extra = t(" Not on the map: ", " Haritada yok: ") + ", ".join(f'{r["country"]} ({r["clients"]})' for r in missing[:6]) + "."
    note = t("One dot is one client, placed at random inside its country; small countries show fewer.",
             "Her nokta bir istemci; ülke içindeki yeri rastgeledir, küçük ülkelerde daha az nokta görünür.") + extra
    return (f'<div class="map"><svg viewBox="55 4 900 374" role="img" '
            f'aria-label="{_e(t("Clients by country and severity", "Ülkeye ve önem düzeyine göre istemciler"))}">'
            f'<path class="land" d="{_land()}"/>{coloured}{"".join(areas)}</svg>'
            f'<div><div class="legend">{legend}</div><div class="sub">{_e(note)}</div></div></div>')


# Too small for the 110m map, but common in traffic: named in the table all the same.
SMALL_COUNTRIES = {
    "SG": ("Singapore", "Singapur"), "HK": ("Hong Kong", "Hong Kong"), "MO": ("Macau", "Makao"),
    "BH": ("Bahrain", "Bahreyn"), "MT": ("Malta", "Malta"),
    "MC": ("Monaco", "Monako"), "LI": ("Liechtenstein", "Lihtenştayn"), "AD": ("Andorra", "Andorra"),
    "SM": ("San Marino", "San Marino"), "MV": ("Maldives", "Maldivler"), "MU": ("Mauritius", "Mauritius"),
    "SC": ("Seychelles", "Seyşeller"), "GI": ("Gibraltar", "Cebelitarık"), "IM": ("Isle of Man", "Man Adası"),
    "JE": ("Jersey", "Jersey"), "GG": ("Guernsey", "Guernsey"), "BB": ("Barbados", "Barbados"),
}


@lru_cache(maxsize=2)
def _names(tr: bool) -> dict[str, str]:
    names = {c["c"]: c["tr" if tr else "n"] for c in world()["countries"]}
    names.update({code: pair[1 if tr else 0] for code, pair in SMALL_COUNTRIES.items()})
    return names


def country_name(code: str) -> str:
    return _names(lang() == "tr").get(code, code)


def country_table(rows: list[dict[str, Any]], limit: int = 10) -> str:
    if not rows:
        return _empty(t("No country data.", "Ülke bilgisi yok."))

    def cell(code: str) -> str:           # an unknown name shows the code
        return f'<a class="ipl" href="/events?{urlencode({"country": code})}">{_e(country_name(code))}</a>'
    body = "".join(
        f'<tr><td>{cell(r["country"])}</td><td class="num">{r["clients"]}</td>'
        f'<td class="num">{r["events"]}</td><td class="num">{r["refused"] or 0}</td></tr>' for r in rows[:limit])
    heads = [t("Country", "Ülke"), t("Clients", "İstemci"), t("Events", "Olay"), t("Blocked", "Engellenen")]
    return ("<div class='scroll'><table><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads)
            + f"</tr></thead><tbody>{body}</tbody></table></div>")


# --------------------------------------------------------------------------------------------------- pages

def kpis(ctx: Ctx, s: dict[str, Any], soc: dict[str, Any], ref: dict[str, int], manual: int) -> str:
    lv = s["levels"]

    def events(**q: str) -> str:
        return "/events?" + urlencode({"hours": ctx.hours, **q})
    clients = "/clients?" + urlencode({"hours": ctx.hours})
    in_camps = ref.get("in_campaigns", 0)
    block_note = (t(f"clients, {in_camps} in campaigns", f"istemci · kampanyada {in_camps}") if in_camps
                  else t("clients, 100+ points", "istemci, 100+ puan"))
    return kpi_strip([
        (t("Block level", "Engel düzeyi"), lv["block"], block_note, clients),
        (t("Suspect", "Şüpheli"), lv["suspect"], t("clients, 60–99 points", "istemci, 60–99 puan"), clients),
        (t("Blocked", "Engellenen"), ref["requests"], t(f"requests from {ref['ips']} clients", f"istek, {ref['ips']} istemciden"), events(result="refused")),
        (t("Declared bots", "Botlar"), ref["bots"], t("clients", "istemci"), events(rule="bot.declared")),
        (t("Scored events", "Puanlanan olay"), soc["events"], t("requests that hit a rule", "kural tetikleyen istek"), events()),
        (t("Blocked by hand", "Elle engellenen"), manual, t("addresses now", "adres, şu anda"), "/settings"),
    ])


def result_name(result: str) -> str:
    return {"refused": t("Blocked", "Engellendi"), "passed": t("Passed", "Geçti"), "trap": t("Trapped", "Tuzağa düştü")}[result]


def result_chip(r: dict[str, Any]) -> str:
    """Blocked, passed or trapped in words, with what the client got underneath."""
    res, status = store.outcome(r), r["status"] or 0
    if res == "refused":
        got = t("access denied", "erişim reddedildi")
    elif res == "trap":
        got = t("fake answer", "sahte yanıt")
    elif status == 404:
        got = t("no such page", "sayfa yok")
    elif status == 429:
        got = t("rate limited", "hız sınırına takıldı")
    elif status >= 500:
        got = t("site error", "site hatası")
    elif 300 <= status < 400:
        got = t("redirect", "yönlendirme")
    elif status >= 400:
        got = t("rejected by the site", "site reddetti")
    else:
        got = t("answered", "yanıt verildi")
    return (f"<span class='res {res}'>{_e(result_name(res))}</span>"
            f"<div class='sub nowrap'>{_e(status)} · {_e(got)}</div>")


def feed(ctx: Ctx, rows: list[dict[str, Any]], limit: int = 40, brief: bool = False) -> str:
    """A table of requests; ``brief`` leaves out the site and the rules, for a panel that is not full width."""
    if not rows:
        return _empty(t("No scored requests in this range.", "Bu aralıkta puanlanan istek yok."))
    out = []
    for r in rows[:limit]:
        rules = "".join(f'<a class="tag" href="/events?{urlencode({"rule": x})}">{_e(x)}</a>'
                        for x in json.loads(r.get("scored") or "[]"))
        out.append(
            f"<tr><td class='time' title='{_e(_t(r['ts'], '%d.%m.%Y %H:%M:%S'))}'>{_e(_t(r['ts'], '%d.%m %H:%M:%S'))}</td>"
            f"<td>{result_chip(r)}</td><td>{sev_chip(r['level'])}</td><td>{link_ip(r['ip'])}"
            f"<div class='sub'>{_e(r.get('country') or '')}</div></td>"
            + ("" if brief else f"<td class='nowrap'>{_e(r['site'])}</td>")
            + f"<td><div class='path' title='{_e(r['path'])}'><span class='verb'>{_e(r['method'])}</span> {_e(r['path'])}</div>"
            f"<div class='ua one' title='{_e(r.get('ua'))}'>{_e(r.get('ua') or '')}</div></td>"
            + ("" if brief else f"<td><div class='tags'>{rules}</div></td>") + "</tr>")
    heads = [t("Time", "Zaman"), t("Result", "Sonuç"), t("Severity", "Önem"), t("Source", "Kaynak"), *([] if brief else ["Site"]),
             t("Request", "İstek"), *([] if brief else [t("Rules", "Kurallar")])]
    cls = "feed brief" if brief else "feed"
    return (f"<div class='scroll'><table class='{cls}'><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads) +
            f"</tr></thead><tbody>{''.join(out)}</tbody></table></div>")


def detections(ctx: Ctx, recent: list[dict[str, Any]], limit: int = 5) -> str:
    """The latest detections, one line each; opening one shows the target without leaving the page.
    The shared ``name`` makes the browser close the one that was open, so the panel keeps its height."""
    if not recent:
        return _empty(t("No detections in this range.", "Bu aralıkta tespit yok."))
    out = []
    for i, r in enumerate(recent[:limit]):
        rules = json.loads(r.get("scored") or "[]")
        request = f'{r["method"]} {r["path"]}'
        out.append(
            f'<details class="det" name="det"{" open" if i == 0 else ""}><summary><div style="min-width:0">'
            f'<div class="t">{_e(cat_label(r.get("category")))}</div><div class="sub">{_e(_ago(r["ts"], ctx.now))} · {_e(r["ip"])}</div></div>'
            f'{sev_chip(r["level"])}</summary><dl>'
            f'<dt>{t("Rule", "Kural")}</dt><dd class="mono">{_e(rules[0] if rules else "—")}</dd>'
            f'<dt>Site</dt><dd>{_e(r["site"])}</dd>'
            f'<dt>{t("Request", "İstek")}</dt><dd class="mono" title="{_e(request)}">{_e(request)}</dd></dl>'
            f'<a class="btn small" href="/client?{_e(urlencode({"ip": r["ip"]}))}">{t("Open client", "İstemciyi aç")}</a></details>')
    return "".join(out)


def _more(href: str, label: str = "") -> str:
    return f'<a class="btn small" href="{_e(href)}">{_e(label or t("View all", "Tümü"))}</a>'


def overview(ctx: Ctx, s: dict[str, Any], soc: dict[str, Any], countries: list[dict[str, Any]],
             ref: dict[str, int], manual: int, camps: list[dict[str, Any]] | None = None,
             paces: list[dict[str, Any]] | None = None) -> str:
    from .campaign_page import strip      # it needs this module's shell
    apart = t("without campaigns", "kampanyalar hariç") if camps else ""
    rng = dict(ranges()).get(ctx.hours, f"{ctx.hours} h")
    rules = [(r["rule"], r["n"]) for r in s["rules"][:10]]
    cats = [(cat_label(c["category"]), c["n"]) for c in soc["categories"]]
    hours = urlencode({"hours": ctx.hours})
    body = f"""{_posture(s, soc)}{strip(ctx, camps or [], paces or [])}
{kpis(ctx, s, soc, ref, manual)}
<div class="grid">
  {_panel(t("Where clients come from", "İstemciler nereden geliyor"), world_map(countries), "c8", rng)}
  {_panel(t("Latest detections", "Son tespitler"), detections(ctx, s["recent"]), "c4", apart, _more(f"/events?{hours}"))}
</div>
<div class="grid">
  {_panel(t("Events over time", "Zaman içinde olaylar"), _timeline(soc), "c8", t("scored requests by severity", "önem düzeyine göre puanlanan istekler"))}
  {_panel(t("Top countries", "En çok gelen ülkeler"), country_table(countries, 7), "c4", rng)}
</div>
<div class="grid">
  {_panel(t("Highest scores", "En yüksek puanlar"), actors(ctx, s, 10, ua=False), "c8", apart, _more(f"/clients?{hours}"))}
  <div class="c4 stack">
    {_panel(t("Client classes", "İstemci sınıfları"), _bars(cats, t("No classified clients.", "Sınıflandırılmış istemci yok.")), "", t("clients", "istemci"))}
    {_panel(t("AI attack frameworks", "YZ saldırı çerçeveleri"), _watchlist(soc, ctx.now), "", rng)}
  </div>
</div>
<div class="grid">
  {_panel(t("Latest events", "Son olaylar"), feed(ctx, s["recent"], 8, brief=True), "c8", apart, _more(f"/events?{hours}"))}
  {_panel(t("Rules that matched most", "En sık eşleşen kurallar"), _bars(rules, t("No rule triggered.", "Tetiklenen kural yok."), mono=True), "c4", t("requests", "istek"))}
</div>"""
    return shell(ctx, "overview", t("Overview", "Genel bakış"),
                 t("What reached the sites and how it was answered", "Sitelere ne geldi, nasıl yanıtlandı"),
                 body, refresh=30)


def actors(ctx: Ctx, s: dict[str, Any], limit: int = 15, ua: bool = True) -> str:
    html = _actors({**s, "top": s["top"][:limit]}, ctx.now, ua)
    for c in s["top"][:limit]:   # make the IP cells links (the values are escaped the same way in both)
        cell = f"<td class='mono'>{_e(c['ip'])}"
        html = html.replace(cell, f"<td>{link_ip(c['ip'])}", 1)
    return html


def events_page(ctx: Ctx, rows: list[dict[str, Any]], total: int, filters: dict[str, str], sites: list[str],
                page: int, per_page: int) -> str:
    def sel(name: str, options: list[tuple[str, str]], label: str) -> str:
        opts = "".join(f'<option value="{_e(v)}"{" selected" if filters.get(name) == v else ""}>{_e(lab)}</option>'
                       for v, lab in [("", label), *options])
        return f'<select name="{name}" aria-label="{_e(label)}">{opts}</select>'
    keep = f'<input type="hidden" name="hours" value="{ctx.hours}">'
    if filters.get("hfp"):               # one campaign's requests, opened from its page
        keep += f'<input type="hidden" name="hfp" value="{_e(filters["hfp"])}">'
    export_q = urlencode({k: v for k, v in {**filters, "hours": str(ctx.hours)}.items() if v})

    # Quick filters
    presets = [
        (t("Blocked (403)", "Engellendi (403)"), {"result": "refused"}, filters.get("result") == "refused"),
        (t("Trapped", "Tuzağa düşen"), {"result": "trap"}, filters.get("result") == "trap"),
        (t("Critical", "Kritik"), {"level": "block"}, filters.get("level") == "block"),
        ("POST", {"method": "POST"}, filters.get("method", "").upper() == "POST"),
        (t("4xx errors", "4xx hataları"), {"status": "4xx"}, filters.get("status", "").lower() == "4xx"),
        (t("Approved markers", "Onaylanan işaretler"), {"rule": "feed.*"}, filters.get("rule") == "feed.*"),
    ]
    qchips = (
        '<div class="qchips"><span>' + t("Quick filters", "Hızlı filtreler") + '</span>'
        + "".join(
            f'<a class="qchip{" on" if active else ""}" href="/events?{urlencode({"hours": ctx.hours, **({} if active else params)})}">{_e(lbl)}</a>'
            for lbl, params, active in presets)
        + f'<span class="spacer">'
        + f'<a class="btn small" href="/events/export.csv?{export_q}">' + t("Export CSV", "CSV indir") + '</a>'
        + f'<a class="btn small" href="/events/export.jsonl?{export_q}">' + t("Export JSONL", "JSONL indir") + '</a>'
        + '</span></div>'
    )

    search_form = (
        f'<form method="get" action="/events">{keep}'
        + '<div class="searchbar">'
        + f'<input class="q" type="search" name="q" value="{_e(filters.get("q", ""))}" '
        + f'placeholder="{_e(t("Search path, User-Agent, IP, rule, or site…", "Yol, User-Agent, IP, kural veya site ara…"))}">'
        + f'<button class="btn primary" type="submit">{t("Search", "Ara")}</button>'
        + f'<a class="btn" href="/events?hours={ctx.hours}">{t("Reset", "Sıfırla")}</a>'
        + '</div>'
        + '<div class="filters">'
        + sel("result", [(x, result_name(x)) for x in store.OUTCOMES], t("All results", "Tüm sonuçlar"))
        + sel("site", [(x, x) for x in sites], t("All sites", "Tüm siteler"))
        + sel("level", [(lv, SEVERITY[lv]["label"]) for lv in LEVELS], t("All severities", "Tüm önem düzeyleri"))
        + sel("method", [(m, m) for m in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD")], t("Method", "Metot"))
        + sel("status", [("403", "403"), ("404", "404"), ("429", "429"), ("2xx", "2xx"), ("4xx", "4xx"), ("5xx", "5xx")], t("Status", "Durum"))
        + f'<input type="text" name="ip" value="{_e(filters.get("ip", ""))}" placeholder="IP" size="15">'
        + f'<input type="text" name="rule" value="{_e(filters.get("rule", ""))}" placeholder="{_e(t("rule id", "kural kimliği"))}" size="18">'
        + f'<input type="text" name="country" value="{_e(filters.get("country", ""))}" placeholder="{_e(t("country", "ülke"))}" size="8">'
        + '</div></form>'
    )
    note = ('<p class="note">' + t(
        "Blocked: AgentMirage refused the request (403). Passed: the site answered it. Trapped: a deception trap answered. "
        "Same rule is logged once per IP every 10 min; repeats are counted in daily summaries.",
        "Engellendi: AgentMirage isteği reddetti (403). Geçti: isteği site yanıtladı. Tuzağa düştü: yanıtı tuzak verdi. "
        "Aynı kural IP başına 10 dakikada bir yazılır; tekrarlar günlük özette sayılır.") + "</p>")
    pages = max(1, math.ceil(total / per_page))
    prev = f'<a href="{_e(ctx.here(page=page - 1))}">← {t("newer", "daha yeni")}</a>' if page > 1 else ""
    nxt = f'<a href="{_e(ctx.here(page=page + 1))}">{t("older", "daha eski")} →</a>' if page < pages else ""
    pager = f'<div class="pager">{prev}<span>{t(f"page {page} of {pages} · {total} events", f"sayfa {page}/{pages} · {total} olay")}</span>{nxt}</div>'
    body = f'<div class="grid">{_panel(t("Event log", "Olay kayıtları"), search_form + qchips + note + feed(ctx, rows, per_page) + pager, "c12", t(f"{total} matching", f"{total} eşleşme"))}</div>'
    return shell(ctx, "events", t("Events & logs", "Olaylar ve loglar"),
                 t("Search, filter and export the requests that scored", "Puan alan istekleri arayın, filtreleyin ve dışa aktarın"), body)


def clients_page(ctx: Ctx, s: dict[str, Any], subnets: list[dict[str, Any]] | None = None,
                 fingerprints: list[dict[str, Any]] | None = None) -> str:
    extra = ""
    if subnets or fingerprints:
        sub_html = _empty(t("No coordinated /24 or /48 subnet bursts in this range.", "Bu aralıkta koordineli /24 veya /48 alt ağ saldırısı yok."))
        if subnets:
            srows = "".join(
                f"<tr><td class='mono'>{_e(c['subnet'])}</td><td class='num'>{c['count']}</td>"
                f"<td class='num'>{c['blocked']}</td><td>{_e(', '.join(c['countries']) or '—')}</td>"
                f"<td class='muted'>{_e(', '.join(cat_label(x) for x in c['categories']) or '—')}</td></tr>"
                for c in subnets[:10])
            sub_html = (f"<div class='scroll'><table><thead><tr><th>{t('Subnet', 'Alt ağ')}</th>"
                        f"<th>{t('IPs', 'IP')}</th><th>{t('Blocked', 'Engelli')}</th><th>{t('Countries', 'Ülkeler')}</th>"
                        f"<th>{t('Classes', 'Sınıflar')}</th></tr></thead><tbody>{srows}</tbody></table></div>")
        fp_html = _empty(t("No rotating-IP header fingerprint clusters detected.", "IP değiştirip aynı parmak izini kullanan istemci görülmedi."))
        if fingerprints:
            frows = "".join(
                f"<tr><td class='mono'>{_e(f['hfp'])}"
                f"<div class='ua one' style='max-width:300px'>{_e(f.get('sample_ua') or '')}</div></td>"
                f"<td class='num'>{f['ips']}</td><td class='num'>{f['events']}</td><td class='num'>{f['refused'] or 0}</td></tr>"
                for f in fingerprints[:10])
            fp_html = (f"<div class='scroll'><table><thead><tr><th>{t('Fingerprint', 'Parmak izi')}</th><th>{t('Distinct IPs', 'Farklı IP')}</th>"
                       f"<th>{t('Events', 'Olay')}</th><th>{t('Blocked', 'Engellenen')}</th></tr></thead><tbody>{frows}</tbody></table></div>")
        extra = (f'<div class="grid">'
                 f'{_panel(t("Coordinated subnet campaigns", "Koordineli alt ağ saldırıları"), sub_html, "c6", t("≥3 suspect/blocked IPs", "≥3 şüpheli/engelli IP"))}'
                 f'{_panel(t("Header fingerprint clusters", "Ortak HTTP parmak izleri"), fp_html, "c6", t("shared HTTP fingerprint", "aynı parmak izi, farklı IP’ler"))}'
                 f'</div>')
    body = f'{extra}<div class="grid">{_panel(t("Clients above the watch level", "İzleme düzeyinin üstündeki istemciler"), actors(ctx, s, 50), "c12", t("top 50 by score", "puana göre ilk 50"))}</div>'
    return shell(ctx, "clients", t("Clients", "İstemciler"),
                 t("Open one to see its requests and act on it", "İsteklerini görmek ve işlem yapmak için birini açın"), body)


def client_page(ctx: Ctx, ip: str, c: dict[str, Any] | None, state: dict[str, Any]) -> str:
    acts = []
    if state.get("crawler"):
        acts.append(f'<span class="chip on">{_e(t("verified crawler: ", "doğrulanmış bot: ") + state["crawler"])}</span>'
                    f'<span class="muted small">{t("its requests are not scored any more", "istekleri artık puanlanmıyor")}</span>')
    if state["allowed"]:
        acts.append(f'<span class="chip on">{t("on the allow list", "izin listesinde")}</span>')
        if state["allowed_here"]:
            acts.append(form(ctx, "allow_remove", t("Remove from allow list", "İzin listesinden çıkar"),
                             fields={"value": ip}, cls="btn"))
    else:
        acts.append(form(ctx, "allow_add", t("Allow (never score)", "İzin ver (hiç puanlama)"),
                         fields={"value": ip}, cls="btn"))
    if state["blocked_until"]:
        until = (t("for good", "süresiz") if state["blocked_until"] > ctx.now + 3e8
                 else _t(state["blocked_until"], "%d.%m.%Y %H:%M"))
        acts.append(f'<span class="chip off">{t("hand-blocked until", "elle engellendi, bitiş:")} {_e(until)}</span>')
        acts.append(form(ctx, "unblock", t("Lift the block", "Engeli kaldır"), fields={"value": ip}, cls="btn"))
    else:
        opts = "".join(f'<option value="{h}">{_e(t(*lab))}</option>' for h, lab in BLOCK_FOR)
        acts.append(form(ctx, "block", t("Block", "Engelle"), fields={"value": ip}, cls="btn danger",
                         extra=f'<select name="hours" aria-label="{_e(t("for how long", "ne kadar süre"))}">{opts}</select>'))
    if state.get("passes_until"):
        acts.append(f'<span class="chip on">{t("let through until", "geçişine izin verildi, bitiş:")} {_e(_t(state["passes_until"], "%d.%m.%Y"))}</span>')
        acts.append(form(ctx, "pass_remove", t("Remove", "Kaldır"), fields={"value": ip}, cls="btn"))
    acts.append(form(ctx, "clear", t("Reset score", "Puanı sıfırla"), fields={"value": ip}, cls="btn",
                     title=t("Points and the 24 h block window start from zero; later requests count again.",
                             "Puan ve 24 saatlik engel penceresi sıfırlanır, sonraki istekler yeniden sayılır.")))
    actions = f'<div class="body rowact">{"".join(acts)}</div>'
    if state.get("shared"):
        actions = ('<p class="note">' + t(
            f"Shared address ({_e(state['shared'])}): many unrelated clients arrive from it. Points do not add up here; "
            "in block mode each request is refused or passed on its own. Blocking it by hand locks all of them out.",
            f"Ortak adres ({_e(state['shared'])}): birbiriyle ilgisiz birçok istemci buradan gelir. Burada puan birikmez; "
            "engelleme modunda her istek tek başına reddedilir ya da geçer. Elle engellerseniz hepsini kapatırsınız.")
            + "</p>") + actions
    if c is None:
        info = _empty(t("No scored request from this address in the last 30 days.",
                        "Bu adresten son 30 günde puan alan istek yok."))
        body = f'<div class="grid">{_panel(t("Actions", "İşlemler"), actions, "c12", "")}{_panel(t("Record", "Kayıt"), info, "c12", "")}</div>'
    else:
        dl = [(t("Level", "Düzey"), sev_chip(c["max_level"])), (t("Score", "Puan"), f'<span class="num">{round(c["points"])}</span>'),
              (t("Result", "Sonuç"), _e(" · ".join(f"{result_name(k)}: {n}" for k in store.OUTCOMES
                                                  if (n := sum(store.outcome(e) == k for e in c["events"]))) or "—")),
              (t("Class", "Sınıf"), _e(cat_label(c["category"]))),
              (t("Country", "Ülke"), _e(c.get("country") or "—")), (t("Sites", "Siteler"), _e(c["sites"])),
              (t("First seen", "İlk görülme"), _e(_t(c["first_seen"], "%d.%m.%Y %H:%M"))),
              (t("Last seen", "Son görülme"), _e(_t(c["last_seen"], "%d.%m.%Y %H:%M"))),
              ("User-Agent", f'<span class="ua full">{_e(c.get("last_ua") or "")}</span>')]
        if c["frameworks"]:
            dl.insert(4, (t("Frameworks", "Çerçeveler"), "".join(f'<span class="tag fw">{_e(f)}</span>' for f in c["frameworks"])))
        kv = '<dl class="kv body">' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in dl) + "</dl>"
        rules = _bars([(r["rule"], r["n"]) for r in c["rules"]], t("No rule.", "Kural yok."), mono=True)
        rows = [dict(e, ip=ip, country=c.get("country")) for e in c["events"]]
        body = f"""<div class="grid">{_panel(t("Client", "İstemci"), kv, "c8", "")}
<div class="c4 stack">{_panel(t("Actions", "İşlemler"), actions, "", "")}{_panel(t("Rules it triggered", "Tetiklediği kurallar"), rules, "", "")}</div></div>
<div class="grid">{_panel(t("Its requests", "İstekleri"), feed(ctx, rows, 200), "c12", t("last 200", "son 200"))}</div>"""
    return shell(ctx, "clients", ip, t("One client", "Tek istemci"), body, ranges_on=False)


def rules_page(ctx: Ctx, rules: list[dict[str, Any]], sites: dict[str, dict[str, Any]], hits: dict[tuple[str, str], int]) -> str:
    names = list(sites)
    heads = ([t("Rule", "Kural"), t("Class", "Sınıf"), t("Points", "Puan")]
             + [f"{_e(n)}" for n in names])
    rows = []
    for r in rules:
        cells = []
        for n in names:
            on = r["id"] not in sites[n]["disable"]
            count = hits.get((n, r["id"]), 0)
            cells.append(f"<td><div class='rowact'>{toggle(ctx, 'rule', on, {'site': n, 'rule': r['id']}, t('on', 'açık'), t('off', 'kapalı'))}"
                         f"<span class='muted num' title='{_e(t('matches in range', 'aralıktaki eşleşme'))}'>{count}</span></div></td>")
        note = r.get("note") or ""
        rows.append(f"<tr><td><span class='mono'>{_e(r['id'])}</span><div class='sub' style='max-width:520px'>{_e(note)}</div></td>"
                    f"<td>{_e(cat_label(r['category']))}</td><td class='num'>{r['score']}</td>{''.join(cells)}</tr>")
    table = ("<div class='scroll'><table><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads) +
             f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div>")
    note = ('<p class="note">' + t("A rule turned off for a site neither scores nor shows there. The count is how often "
                                   "it matched in the chosen range.",
                                   "Bir sitede kapatılan kural orada puan vermez ve görünmez. Sayı, seçili aralıkta kaç "
                                   "kez eşleştiği.") + "</p>")
    body = f'<div class="grid">{_panel(t("Detection rules", "Tespit kuralları"), note + table, "c12", t(f"{len(rules)} rules", f"{len(rules)} kural"))}</div>'
    return shell(ctx, "rules", t("Rules", "Kurallar"), t("Turn rules on or off per site", "Kuralları site başına aç ya da kapat"), body)


def _kind_label(kind: str) -> str:
    return {"browser": t("browser (or posing as one)", "tarayıcı (ya da öyle görünen)"), "empty": t("no User-Agent", "User-Agent yok"),
            "crawler": t("verified crawler", "doğrulanmış bot"), "preview": t("link preview", "bağlantı önizlemesi"),
            "bot": t("other declared bot", "diğer bot"), "scanner": t("attack tool", "saldırı aracı"),
            "ai": t("AI company's bot", "YZ şirketi botu"), "headless": t("headless browser", "arayüzsüz tarayıcı (headless)"), "other": t("other", "diğer")}.get(kind, kind)


def _change(action: str) -> str:
    """The name of a setting in the change history; settings.json keeps the short action id."""
    return {
        "mode": t("Mode", "Mod"), "allow_add": t("Added to allow list", "İzin listesine eklendi"),
        "allow_remove": t("Removed from allow list", "İzin listesinden çıkarıldı"),
        "block": t("Blocked by hand", "Elle engellendi"), "unblock": t("Block lifted", "Engel kaldırıldı"),
        "clear": t("Score reset", "Puan sıfırlandı"), "site_bots": t("Bot policy", "Bot politikası"),
        "rule": t("Rule", "Kural"), "crawler": t("Verified crawler", "Doğrulanmış bot"),
        "pass": t("Let through after a mistake", "Yanlış engel kaldırıldı"), "pass_remove": t("Permission removed", "Geçiş izni kaldırıldı"),
        "site_ai": t("AI bots", "YZ botları"), "campaign_defence": t("Campaign defence", "Kampanya savunması"),
        "pace": t("Collector at one pace", "Aynı tempoda sorgulayan"),
        "previews": t("Link previews", "Bağlantı önizlemeleri"), "game": t("Game trap", "Oyun tuzağı"),
        "tarpit": t("Endless API trap", "Sonsuz API tuzağı"),
        "community_share": t("MirageNet community feed", "MirageNet topluluk akışı"),
        "syslog": t("Syslog export", "Syslog dışa aktarımı"), "webhook": "Webhook",
        "channel": t("Notification channel", "Bildirim kanalı"), "mail_server": t("Mail server", "Posta sunucusu"),
        "accounts": t("Users and groups", "Kullanıcı ve gruplar"), "ldap": t("LDAP settings", "LDAP ayarları"),
        "tacacs": t("TACACS+ settings", "TACACS+ ayarları"), "access_log": t("Access log settings", "Erişim günlüğü ayarları"),
        "report_plan": t("Scheduled report", "Zamanlanmış rapor"),
        "feed_approve": t("Marker approved", "İşaret onaylandı"), "feed_reject": t("Marker rejected", "İşaret reddedildi"),
        "feed_remove": t("Marker removed", "İşaret kaldırıldı"),
        "feed_approve_high": t("High-confidence markers approved", "Güven düzeyi yüksek işaretler onaylandı"),
        "feed_watch": t("Repository watched", "Depo izlemeye alındı"),
        "feed_ignore": t("Repository ignored", "Depo yok sayıldı"),
    }.get(action, action)


def _fold_ai(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The counter keeps every AI bot apart (kind ``ai:Name``); this table shows them as one kind."""
    out: list[dict[str, Any]] = []
    ai: dict[str, dict[str, Any]] = {}
    for r in rows:
        if not r["kind"].startswith("ai:"):
            out.append(r)
            continue
        if r["site"] not in ai:
            ai[r["site"]] = {**r, "kind": "ai"}
            out.append(ai[r["site"]])
            continue
        a = ai[r["site"]]
        a.update({c: a[c] + r[c] for c in store.TRAFFIC_COLS}, since=min(a["since"], r["since"]))
    return out


def purpose_name(p: str) -> str:
    return {"training": t("Model training", "Model eğitimi"), "search": t("AI search", "YZ araması"),
            "user": t("User request", "Kullanıcı isteği")}[p]


def _ai_bots(ctx: Ctx, sites: dict[str, dict[str, Any]], ai: list[dict[str, Any]], traffic: list[dict[str, Any]]) -> str:
    options = [("default", t("as bot policy", "politikaya uy")), ("pass", t("pass", "geçer")), ("refuse", t("blocked", "engellenir"))]
    hints = {"training": t("the page may be used to train a model", "sayfa model eğitiminde kullanılabilir"),
             "search": t("indexed so an AI search can cite you", "YZ araması sizi kaynak gösterebilsin diye dizine eklenir"),
             "user": t("a person asked an assistant about this page", "biri yardımcısından bu sayfaya bakmasını istedi")}
    rows = "".join(f"<tr><td class='mono'>{_e(n)}</td>" + "".join(
        f"<td>{choice(ctx, 'site_ai', v['ai'].get(p, 'default'), {'site': n, 'purpose': p}, options)}</td>" for p in hints) + "</tr>"
        for n, v in sites.items())
    head = "<th>Site</th>" + "".join(f"<th>{_e(purpose_name(p))}<div class='sub'>{_e(h)}</div></th>" for p, h in hints.items())
    note = t("“As bot policy” keeps the choice above: a site that blocks bots refuses them too. OpenAI's bots are the exception and pass "
             "from OpenAI's own addresses, as before. A refused bot can still read robots.txt.",
             "“Politikaya uy” yukarıdaki seçimi korur: botları engelleyen site bunları da reddeder. Tek istisna OpenAI'ın botlarıdır; "
             "eskiden olduğu gibi OpenAI'ın kendi adreslerinden gelince geçerler. Engellenen bot robots.txt dosyasını yine okuyabilir.")
    seen: dict[str, dict[str, int]] = {}
    for r in traffic:
        if r["kind"].startswith("ai:"):
            d = seen.setdefault(r["kind"][3:], {"requests": 0, "refused": 0, "c1": 0})
            for k in d:
                d[k] += r[k]
    order = sorted(ai, key=lambda b: (-seen.get(b["name"], {}).get("requests", 0), b["operator"], b["name"]))

    def row(b: dict[str, Any]) -> str:
        d = seen.get(b["name"])
        cells = "".join(f"<td class='num'>{d[k] if d else '—'}</td>" for k in ("requests", "refused", "c1"))
        how = (t("published addresses", "yayımlanmış adresler") if b["checked"] else t("name only", "yalnız adına bakılır"))
        return (f"<tr><td><b>{_e(b['name'])}</b><div class='sub'><a class='ipl' href='{_e(b['about'])}' rel='noreferrer noopener' target='_blank'>{_e(b['operator'])}</a></div></td>"
                f"<td>{_e(purpose_name(b['purpose']))}</td><td class='muted small'>{_e(how)}</td>{cells}</tr>")
    heads = [t("Bot", "Bot"), t("Purpose", "Amaç"), t("Verified by", "Doğrulama"), t("Requests", "İstek"), t("Blocked", "Engellenen"), t("Clients", "İstemci")]

    def table(bots_: list[dict[str, Any]]) -> str:
        return ("<div class='scroll'><table><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads)
                + f"</tr></thead><tbody>{''.join(row(b) for b in bots_)}</tbody></table></div>")
    came = [b for b in order if b["name"] in seen]
    rest = [b for b in order if b["name"] not in seen]
    lists = table(came) if came else _empty(t("None of them has come since this count started.", "Bu sayım başladığından beri hiçbiri gelmedi."))
    if rest:
        label = t(f"Known but not seen: {len(rest)}", f"Tanınan ama henüz gelmeyen: {len(rest)}")
        lists += f'<details class="more" style="padding-top:12px;border-top:1px solid var(--line)"><summary>{label}</summary>{table(rest)}</details>'
    seen_title = f"<h2 style='font-size:13px;font-weight:600;margin:0;padding:16px 16px 10px'>{t('Which ones came', 'Hangileri geldi')} <span class='muted small'>· {t('last 14 days', 'son 14 gün')}</span></h2>"
    return (f"<p class='note'>{note}</p><div class='scroll'><table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table></div>{seen_title}{lists}")


def _traffic(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return _empty(t("Nothing counted yet; the first numbers come within a minute of the first request.",
                        "Henüz sayım yok; ilk sayılar ilk istekten sonra bir dakika içinde gelir."))
    def n(v: int) -> str:
        return f"<td class='num'>{f'{v:,}'.replace(',', '.') if lang() == 'tr' else f'{v:,}'}</td>"
    cols = ("requests", "refused", "limited", "c1", "c100", "c1000", "c10000")
    heads = ["Site", t("Client type", "İstemci türü"), t("Requests", "İstek"), t("Blocked", "Engellenen"), t("Rate limited", "Hız sınırına takılan"),
             t("Clients", "İstemci"), "≥ 100", "≥ 1.000" if lang() == "tr" else "≥ 1,000", "≥ 10.000" if lang() == "tr" else "≥ 10,000"]
    body = "".join(f"<tr><td class='mono'>{_e(r['site'])}</td><td>{_e(_kind_label(r['kind']))}</td>"
                   + "".join(n(r[c]) for c in cols) + "</tr>" for r in rows)
    since = min(r["since"] for r in rows)
    since = f"{since[8:]}.{since[5:7]}.{since[:4]}"
    note = t(f"Every request since {since}, also those that scored nothing. The last four columns add up each day's "
             "clients: all, and those that made at least that many requests in one day. Addresses are not kept, and the allow list is not counted.",
             f"{since} tarihinden beri, puan almayanlar dahil bütün istekler. Son dört sütun her günün istemcilerini toplar: hepsi ve bir günde en az o "
             "kadar istek yapanlar. IP adresleri saklanmaz, izin listesindekiler sayılmaz.")
    return (f"<p class='note'>{note}</p><div class='scroll'><table><thead><tr>"
            + "".join(f"<th>{h}</th>" for h in heads) + f"</tr></thead><tbody>{body}</tbody></table></div>")


def bots_page(ctx: Ctx, sites: dict[str, dict[str, Any]], crawlers: list[dict[str, Any]], previews: bool,
              crawl_file: dict[str, Any], traffic: list[dict[str, Any]], ai: list[dict[str, Any]] | None = None) -> str:
    policies = [("block", t("block all bots", "tüm botları engelle")),
                ("hostile", t("block hostile only", "yalnız kötü niyetlileri engelle")),
                ("allow", t("allow bots", "botlara izin ver"))]
    names = dict(policies)
    site_rows = "".join(
        f"<tr><td class='mono'>{_e(n)}<div class='sub'>{_e(', '.join(v['hosts']))}</div></td>"
        f"<td>{choice(ctx, 'site_bots', v['bots'], {'site': n}, policies)}</td>"
        f"<td class='muted'>{_e(t('config: ', 'yapılandırma: ') + names[v['base_bots']])}</td></tr>" for n, v in sites.items())
    site_tbl = ("<p class='note'>" + t("On a site that blocks bots, every client whose User-Agent says it is automated is "
                                       "refused in block mode, except the crawlers and previews below, and so is every request for .env, .git or an admin panel. Use "
                                       "“block hostile only” for an API, whose real clients are programs too: curl, Python and "
                                       "an empty User-Agent pass; attack tools, copies of a crawler and requests for "
                                       ".env, .git or admin panels do not.",
                                       "Botları engelleyen bir sitede, aşağıdaki doğrulanmış botlar ve bağlantı önizlemeleri dışında, User-Agent'ında "
                                       "bot ya da program olduğunu yazan her istemci engelleme modunda reddedilir. .env, .git ya da yönetim paneli "
                                       "arayan istekler de reddedilir. API için “yalnız kötü niyetlileri engelle”yi seçin, çünkü API'nin gerçek istemcileri de programdır: "
                                       "curl, Python ve boş User-Agent geçer; saldırı araçları, doğrulanmış bir botu taklit edenler ve "
                                       ".env, .git ya da yönetim paneli arayanlar geçmez.") + "</p>"
                f"<div class='scroll'><table><thead><tr><th>Site</th><th>{t('Bot policy', 'Bot politikası')}</th><th></th></tr></thead><tbody>{site_rows}</tbody></table></div>")
    ranges_ = crawl_file.get("ranges") or {}
    checked = crawl_file.get("ranges_checked") or {}
    rdns = crawl_file.get("rdns") or {}
    crow = []
    for c in crawlers:
        count = len(ranges_.get(c["name"], []))
        confirmed = sum(1 for v in rdns.values() if v.get("crawler") == c["name"])
        how = []
        if c["ranges"]:
            how.append(t(f"{count} published ranges", f"{count} yayımlanmış aralık")
                       + (f" · {_e(_ago(checked.get(c['name']), ctx.now))}" if checked.get(c["name"]) else
                          " · " + t("not fetched yet", "henüz indirilmedi")))
        if c["rdns"]:
            how.append(t(f"reverse DNS ({', '.join(c['rdns'])}): {confirmed} confirmed",
                         f"ters DNS ({', '.join(c['rdns'])}): {confirmed} doğrulanmış"))
        crow.append(f"<tr><td><b>{_e(c['name'])}</b><div class='sub mono' style='max-width:460px;word-break:break-all'>{_e(c['user_agent'])}</div></td>"
                    f"<td class='muted small'>{'<br>'.join(_e(h) for h in how)}</td>"
                    f"<td>{toggle(ctx, 'crawler', c['on'], {'name': c['name']}, t('passes', 'geçer'), t('blocked', 'engellenir'))}</td></tr>")
    crawl_tbl = ("<p class='note'>" + t("A crawler passes only from its operator's own addresses and is never scored, on any "
                                        "site. A copy of its User-Agent from elsewhere is a declared bot.",
                                        "Doğrulanmış bir bot yalnızca kendi şirketinin adreslerinden geçer ve hiçbir sitede "
                                        "puanlanmaz. User-Agent'ını başka bir adresten kullanan, sıradan bot sayılır.") + "</p>"
                 f"<div class='scroll'><table><thead><tr><th>{t('Crawler', 'Bot')}</th><th>{t('Verified by', 'Doğrulama')}</th><th></th></tr></thead><tbody>{''.join(crow)}</tbody></table></div>")
    prev = (f"<div class='body rowact'>{toggle(ctx, 'previews', previews, {}, t('pass', 'geçer'), t('blocked', 'engellenir'))}"
            f"<span class='muted small'>{t('Telegram, WhatsApp, Slack, Discord, X, Facebook, LinkedIn, Mastodon… fetch the one page someone shared.', 'Telegram, WhatsApp, Slack, Discord, X, Facebook, LinkedIn, Mastodon… yalnızca paylaşılan sayfayı çeker.')}</span></div>")
    updated = crawl_file.get("updated")
    body = f"""<div class="grid">{_panel(t("Sites", "Siteler"), site_tbl, "c12", "")}</div>
<div class="grid">{_panel(t("AI companies' bots", "YZ şirketlerinin botları"), _ai_bots(ctx, sites, ai or [], traffic), "c12", t("by purpose, as each company states it", "amaçlarına göre, şirketlerin kendi beyanıyla"))}</div>
<div class="grid start">{_panel(t("Verified crawlers", "Doğrulanmış botlar"), crawl_tbl, "c8", t("list updated: ", "liste güncellendi: ") + _ago(updated, ctx.now))}
{_panel(t("Link previews", "Bağlantı önizlemeleri"), prev, "c4", "")}</div>
<div class="grid">{_panel(t("Traffic by kind of client", "İstemci türüne göre trafik"), _traffic(_fold_ai(traffic)), "c12", t("last 14 days", "son 14 gün"))}</div>"""
    return shell(ctx, "bots", t("Bots & crawlers", "Botlar"),
                 t("Which bots may enter the sites", "Sitelere hangi botlar girebilir"), body, ranges_on=False)


def settings_page(ctx: Ctx, eff: dict[str, Any], blocks: dict[str, float], history: list[dict[str, Any]],
                  community_submit_url: str = "") -> str:
    mode_txt = (t("Block: clients at 100 points and declared bots (where the policy is on) get 403.",
                  "Engelleme: 100 puana ulaşan istemciler ve (politikanın açık olduğu yerde) botlar 403 alır.")
                if eff["mode"] == "block" else
                t("Observe: everything is scored and recorded, nothing is refused (except hand-blocked addresses).",
                  "İzleme: her şey puanlanır ve kaydedilir, hiçbir şey reddedilmez (elle engellenenler hariç)."))
    mode = (f"<div class='body rowact'>"
            f"<div class='segs{' warn' if eff['mode'] == 'block' else ''}'>"
            + ("".join(
                f'<span class="seg on">{_e(lab)}</span>' if eff["mode"] == val else
                form(ctx, "mode", lab, fields={"value": val}, cls="seg")
                for val, lab in (("observe", t("Observe", "İzleme")), ("block", t("Block", "Engelleme")))))
            + f"</div><span class='muted small'>{_e(mode_txt)} "
            + _e(t(f"(config: {eff['base_mode']})", f"(yapılandırma: {eff['base_mode']})")) + "</span></div>")
    base_rows = "".join(f"<tr><td class='mono'>{_e(n)}</td><td class='muted'>{t('config file', 'yapılandırma dosyası')}</td><td></td></tr>"
                        for n in eff["allow_base"])
    extra_rows = "".join(
        f"<tr><td class='mono'>{_e(n)}</td><td class='muted'>{t('added here', 'buradan eklendi')}</td>"
        f"<td>{form(ctx, 'allow_remove', t('Remove', 'Çıkar'), fields={'value': n}, cls='btn small')}</td></tr>"
        for n in eff["allow_extra"])
    add = form(ctx, "allow_add", t("Add", "Ekle"), cls="btn primary",
               extra=f'<input type="text" name="value" placeholder="203.0.113.7 {t("or", "ya da")} 203.0.113.0/24" size="30" required>')
    allow = (f"<p class='note'>{t('These addresses are never scored or refused, on any site.', 'Bu adresler hiçbir sitede puanlanmaz ve reddedilmez.')}</p>"
             + (f"<div class='scroll'><table><tbody>{base_rows}{extra_rows}</tbody></table></div>" if base_rows or extra_rows else "")
             + f"<div class='body'>{add}</div>")
    live = sorted(((ip, u) for ip, u in blocks.items() if u > ctx.now), key=lambda x: x[1])
    brow = "".join(
        f"<tr><td>{link_ip(ip)}</td><td class='muted'>{_e(t('for good', 'süresiz') if u > ctx.now + 3e8 else _t(u, '%d.%m.%Y %H:%M'))}</td>"
        f"<td>{form(ctx, 'unblock', t('Lift', 'Kaldır'), fields={'value': ip}, cls='btn small')}</td></tr>" for ip, u in live)
    opts = "".join(f'<option value="{h}">{_e(t(*lab))}</option>' for h, lab in BLOCK_FOR)
    addb = form(ctx, "block", t("Block", "Engelle"), cls="btn danger",
                extra=f'<input type="text" name="value" placeholder="IP" size="22" required><select name="hours">{opts}</select>')
    blocked = (f"<p class='note'>{t('Refused in both modes until the time shown.', 'Gösterilen zamana kadar iki modda da reddedilir.')}</p>"
               + (f"<div class='scroll'><table><tbody>{brow}</tbody></table></div>" if brow else
                  _empty(t("No address is blocked by hand.", "Elle engellenen adres yok.")))
               + f"<div class='body'>{addb}</div>")
    hrows = "".join(
        f"<tr><td class='time'>{_e(_t(h['t'], '%d.%m.%Y %H:%M:%S'))}</td><td>{_e(_change(h['action']))}</td>"
        f"<td>{_e(h['detail'])}</td><td class='mono muted'>{_e(h['who'])}</td></tr>" for h in history[:50])
    hist = (f"<div class='scroll'><table class='feed'><thead><tr><th>{t('Time', 'Zaman')}</th><th>{t('Change', 'Değişiklik')}</th>"
            f"<th>{t('Detail', 'Ayrıntı')}</th><th>{t('From', 'Kaynak')}</th></tr></thead><tbody>{hrows}</tbody></table></div>"
            if hrows else _empty(t("Nothing changed from the console yet.", "Konsoldan henüz bir şey değiştirilmedi.")))
    # -- Syslog / SIEM export panel
    sl = eff.get("syslog") or {"host": "", "port": 514, "proto": "udp", "fmt": "cef", "min_level": "none"}
    sl_on = bool(eff.get("syslog_enabled"))
    sl_chip = (f"<span class='chip on'>{t('active', 'etkin')} · {_e(sl['fmt'].upper())} · {_e(sl['proto'].upper())}</span>"
               if sl_on else f"<span class='chip'>{t('off', 'kapalı')}</span>")
    proto_opts = "".join(f"<option value='{p}'{' selected' if sl['proto'] == p else ''}>{p.upper()}</option>"
                         for p in ("udp", "tcp"))
    fmt_opts = "".join(f"<option value='{f}'{' selected' if sl['fmt'] == f else ''}>{_e(lab)}</option>"
                       for f, lab in (("cef", "CEF (SIEM)"), ("rfc5424", "RFC 5424"), ("json", "JSON")))
    lv_opts = "".join(f"<option value='{lv}'{' selected' if sl['min_level'] == lv else ''}>{_e(lab)}</option>"
                      for lv, lab in (("none", t("All scored", "Tüm puanlananlar")), ("watch", t("Watch+", "İzleme+")),
                                      ("suspect", t("Suspect+", "Şüpheli+")), ("block", t("Block only", "Yalnız engel"))))
    sl_hidden = "".join(f'<input type="hidden" name="{k}" value="{_e(v)}">'
                        for k, v in (("do", "syslog"), ("token", ctx.token), ("back", ctx.here())))
    sl_form = (
        f"<div class='body rowact' style='justify-content:space-between'>{sl_chip}"
        + (f"<div class='rowact'>{form(ctx, 'syslog_test', t('Send test event', 'Test olayı gönder'), cls='btn small')}"
           f"{form(ctx, 'syslog', t('Disable', 'Kapat'), fields={'value': 'off'}, cls='btn small danger')}</div>" if sl_on else "")
        + "</div>"
        + guarded(ctx, "syslog", f"<form method='post' action='/action' class='body'>{sl_hidden}<div class='form-grid'>"
        + f"<div class='field'><label>{t('Syslog host / IP', 'Syslog sunucusu / IP')}</label>"
        + f"<input type='text' name='host' value='{_e(sl['host'])}' placeholder='{t('10.0.0.50 or siem.local', '10.0.0.50 ya da siem.local')}'></div>"
        + f"<div class='field'><label>Port</label><input type='number' name='port' min='1' max='65535' value='{_e(sl['port'])}'></div>"
        + f"<div class='field'><label>{t('Protocol', 'Protokol')}</label><select name='proto'>{proto_opts}</select></div>"
        + f"<div class='field'><label>{t('Format', 'Biçim')}</label><select name='fmt'>{fmt_opts}</select></div>"
        + f"<div class='field'><label>{t('Min severity', 'En düşük önem')}</label><select name='min_level'>{lv_opts}</select></div>"
        + f"<div class='field'><button class='btn primary' type='submit'>{t('Save', 'Kaydet')}</button></div>"
        + "</div></form>")
        + "<p class='note'>" + t(
            "Streams every scored event in real time to Splunk, Wazuh, Graylog, QRadar, ELK, or rsyslog. "
            "CEF is recommended for SIEM parsers; JSON works best for Logstash/Vector/Fluent Bit.",
            "Puanlanan her olayı gerçek zamanlı olarak Splunk, Wazuh, Graylog, QRadar, ELK veya rsyslog'a aktarır. "
            "SIEM ayrıştırıcıları için CEF; Logstash/Vector/Fluent Bit için JSON önerilir.") + "</p>"
    )

    # -- Outbound Webhook panel (push-based active blocking)
    wh = eff.get("webhook") or {"url": "", "has_secret": False}
    wh_on = bool(eff.get("webhook_enabled"))
    wh_chip = (f"<span class='chip on'>{t('active', 'etkin')}"
               + (f" · HMAC" if wh.get("has_secret") else "") + "</span>"
               if wh_on else f"<span class='chip'>{t('off', 'kapalı')}</span>")
    wh_hidden = "".join(f'<input type="hidden" name="{k}" value="{_e(v)}">'
                        for k, v in (("do", "webhook"), ("token", ctx.token), ("back", ctx.here())))
    wh_form = (
        f"<div class='body rowact' style='justify-content:space-between'>{wh_chip}"
        + (f"<div class='rowact'>{form(ctx, 'webhook_test', t('Send test webhook', 'Test webhook gönder'), cls='btn small')}"
           f"{form(ctx, 'webhook', t('Disable', 'Kapat'), fields={'value': 'off'}, cls='btn small danger')}</div>" if wh_on else "")
        + "</div>"
        + guarded(ctx, "webhook", f"<form method='post' action='/action' class='body'>{wh_hidden}<div class='form-grid'>"
        + f"<div class='field wide'><label>{t('Webhook URL', 'Webhook adresi')}</label>"
        + f"<input type='text' name='url' value='{_e(wh['url'])}' placeholder='https://soar.example/hooks/agentmirage'></div>"
        + f"<div class='field'><label>{t('HMAC secret (optional)', 'HMAC anahtarı (isteğe bağlı)')}</label>"
        + f"<input type='text' name='secret' value='' placeholder='{_e(t('kept if left empty', 'boş bırakılırsa korunur') if wh.get('has_secret') else t('signing secret', 'imza anahtarı'))}'></div>"
        + f"<div class='field'><button class='btn primary' type='submit'>{t('Save', 'Kaydet')}</button></div>"
        + "</div></form>")
        + "<p class='note'>" + t(
            "Pushes a signed JSON POST (X-AgentMirage-Signature: sha256=...) immediately on ip.blocked and ip.unblocked "
            "for instant Cloudflare, AWS WAF, firewall API, or SOAR (n8n / Shuffle) automation.",
            "Bir IP engellendiğinde (ip.blocked) veya engeli kalktığında (ip.unblocked) imzalı JSON POST gönderir "
            "(X-AgentMirage-Signature: sha256=...). Cloudflare, AWS WAF, güvenlik duvarı API'si veya SOAR (n8n / Shuffle) için.") + "</p>"
    )

    # -- API tarpit, MirageNet and metrics
    adv = (
        f"<div class='setrow'>"
        f"<div><b>{t('Endless API trap', 'Sonsuz API tuzağı')}</b>"
        f"<div class='sub'>{t('A made-up OpenAPI document with endless pages under /api-docs/, so an autonomous agent spends its budget there.', '/api-docs/ altında sayfaları bitmeyen sahte bir OpenAPI belgesi sunar; otonom ajan bütçesini orada harcar.')}</div></div>"
        f"{toggle(ctx, 'tarpit', bool(eff.get('tarpit')), {}, t('on', 'açık'), t('off', 'kapalı'))}</div>"
        f"<div class='setrow'>"
        f"<div><b>{t('MirageNet community feed (opt-in)', 'MirageNet topluluk akışı (isteğe bağlı)')}</b>"
        f"<div class='sub'>{t('Publish anonymized markers & fingerprint clusters at /feed/community.json (never IPs, sites, or paths) or share directly to the central GitHub feed.', '/feed/community.json altında anonim işaretler ve parmak izi kümelerini yayınlar (asla IP, site veya yol içermez) ya da doğrudan merkezi GitHub akışına katkı gönderir.')}</div></div>"
        f"<div class='rowact'>{toggle(ctx, 'community_share', bool(eff.get('community_share')), {}, t('on', 'açık'), t('off', 'kapalı'))}"
        + (f"<a class='btn small' href='/feed/community.json'>{t('Preview JSON', 'JSON önizle')}</a>" if eff.get("community_share") else "")
        + (f"<a class='btn small primary' href='{_e(community_submit_url)}' target='_blank' rel='noreferrer noopener'>{t('Share on GitHub', 'GitHub’a gönder')}</a>" if community_submit_url else "")
        + "</div></div>"
        f"<div class='setrow'>"
        f"<div><b>{t('Prometheus and Grafana', 'Prometheus ve Grafana')}</b>"
        f"<div class='sub'>{t('Scrape /metrics directly (optional AGENTMIRAGE_METRICS_TOKEN); import contrib/grafana/agentmirage-dashboard.json.', '/metrics ucunu Prometheus ile doğrudan çekin (isteğe bağlı AGENTMIRAGE_METRICS_TOKEN); contrib/grafana/agentmirage-dashboard.json panosunu içe aktarın.')}</div></div>"
        f"<a class='btn small' href='/metrics'>{t('Open /metrics', '/metrics aç')}</a></div>"
    )

    body = f"""<div class="grid">{_panel(t("Mode", "Mod"), mode, "c12", "")}</div>
<div class="grid">{_panel(t("Traps, sharing and metrics", "Tuzaklar, paylaşım ve ölçümler"), adv, "c12", "")}</div>
<div class="grid">{_panel(t("Syslog / SIEM export", "Syslog / SIEM dışa aktarımı"), sl_form, "c12", t("UDP/TCP · CEF / RFC 5424 / JSON", "UDP/TCP · CEF / RFC 5424 / JSON"))}</div>
<div class="grid">{_panel(t("Active response webhook", "Engel bildirimi webhook'u"), wh_form, "c12", t("HTTP POST · HMAC-SHA256", "HTTP POST · HMAC-SHA256"))}</div>
<div class="grid">{_panel(t("Allow list", "İzin listesi"), allow, "c6", "")}{_panel(t("Blocked by hand", "Elle engellenenler"), blocked, "c6", "")}</div>
<div class="grid">{_panel(t("Change history", "Değişiklik geçmişi"), hist, "c12", t("last 50", "son 50"))}</div>"""
    return shell(ctx, "settings", t("Settings & SIEM", "Ayarlar ve SIEM"),
                 t("Applied by the proxy within 15 s; the config file stays the starting point",
                   "Proxy 15 sn içinde uygular; yapılandırma dosyası başlangıç noktası olarak kalır"), body, ranges_on=False)


def _out_link(url: str, text: str) -> str:
    """A link to a source outside the console (https only); anything else is plain text."""
    if not str(url).startswith("https://"):
        return _e(text)
    return f'<a href="{_e(url)}" rel="noreferrer noopener" target="_blank">{_e(text)}</a>'


def _box(table: str) -> str:
    """A table in its own scroll box: the page stays short, the header stays visible."""
    return f"<div class='scroll box'>{table}</div>"


def proposals_page(ctx: Ctx, data: dict[str, Any], seen: dict[str, int], impact: dict[str, Any],
                   running: bool) -> str:
    props = data.get("proposals") or []
    pending = [p for p in props if p["status"] == "pending"]
    active = sorted((p for p in props if p["status"] == "approved"),
                    key=lambda p: (-impact["per"].get(p["id"], {}).get("n", 0), p["framework"], p["value"].lower()))
    filtered = sorted((p for p in props if p["status"] == "filtered"), key=lambda p: -p["first_seen"])
    cands = [c for c in data.get("candidates") or [] if c["status"] == "new"]
    watched = data.get("watched") or []
    high = sum(1 for p in pending if p["confidence"] == "high")
    rng = dict(ranges()).get(ctx.hours, f"{ctx.hours} h")
    caught_link = f"/events?{urlencode({'rule': 'feed.*', 'hours': ctx.hours})}"

    # -- summary tiles
    tiles = [
        (t("Waiting", "Karar bekleyen"), len(pending),
         t(f"confidence: {high} high, {len(pending) - high} medium", f"güven düzeyi: {high} yüksek, {len(pending) - high} orta"), ""),
        (t("Approved markers", "Onaylanan işaret"), len(active), t("applied by the proxy", "proxy uyguluyor"), ""),
        (t("Caught requests", "Yakalanan istek"), impact["requests"], t(f"recorded · {rng}", f"kayıtlı · {rng}"), ""),
        (t("Blocked", "Engellenen"), impact["refused"],
         t(f"requests from {impact['ips']} IPs", f"istek, {impact['ips']} IP'den"), ""),
        (t("Watched sources", "İzlenen kaynak"), len(data.get("repos") or {}),
         t(f"last scan {_ago(data.get('last_run'), ctx.now)}", f"son tarama {_ago(data.get('last_run'), ctx.now)}"), ""),
        (t("New candidates", "Yeni çerçeve adayı"), len(cands), t("GitHub repositories", "GitHub deposu"), ""),
    ]
    kpi = kpi_strip(tiles)

    # -- feed watcher bar
    run_btn = (f"<span class='muted'>{t('A scan is running…', 'Tarama sürüyor…')}</span>" if running else
               form(ctx, "feed_run", t("Scan now", "Şimdi tara"), cls="btn small"))
    errs = "".join(f"<li class='mono'>{_e(e)}</li>" for e in data.get("errors") or [])
    status = (f"<div class='body rowact'>{run_btn}<span class='muted small'>"
              + _e(t(f"last scan {_ago(data.get('last_run'), ctx.now)} · {data.get('last_new', 0)} new findings · "
                     f"{len(data.get('repos') or {})} repositories watched · runs about once a day",
                     f"son tarama {_ago(data.get('last_run'), ctx.now)} · {data.get('last_new', 0)} yeni bulgu · "
                     f"{len(data.get('repos') or {})} depo izleniyor · günde yaklaşık bir kez çalışır"))
              + "</span></div>"
              + (f"<div class='body'><b>{t('Sources that failed last time:', 'Son taramada okunamayan kaynaklar:')}</b><ul>{errs}</ul></div>" if errs else "")
              + "<details class='more'><summary>" + t("How this page works", "Bu sayfa nasıl çalışır?")
              + "</summary><p class='note'>" + t(
                  "Markers come from published indicator lists and from the lines new commits add to framework "
                  "repositories. They are matched with fixed patterns; nothing is applied until you approve it here. "
                  "“Block” gives a request carrying the marker 100 points, so block mode refuses it at once; "
                  "“Suspect” 60 and “Watch” 25 only add to the client's score. "
                  "“Seen” counts clients in the recorded (scored) requests of the last 30 days whose User-Agent "
                  "contains the marker: ordinary visitors are not recorded, so 0 does not prove it is harmless.",
                  "İşaretler yayımlanmış gösterge listelerinden ve çerçeve depolarına gelen yeni commit'lerin eklediği "
                  "satırlardan gelir. Sabit kalıplarla okunur; burada onaylamadan hiçbiri uygulanmaz. "
                  "“Engelle”, işareti taşıyan isteğe 100 puan verir; engelleme modunda istek hemen reddedilir. "
                  "“Şüpheli” 60, “İzle” 25 puan verir ve yalnızca istemcinin puanına eklenir. "
                  "“Görülen”, son 30 günün kayıtlı (puan alan) isteklerinde User-Agent'ı bu işareti içeren istemci "
                  "sayısıdır. Sıradan ziyaretçiler kaydedilmediği için 0, zararsız olduğunu kanıtlamaz.") + "</p></details>")

    # -- what the approved markers caught
    if impact["recent"]:
        caught = (feed(ctx, impact["recent"], limit=100).replace("<div class='scroll'>", "<div class='scroll box'>", 1)
                  + f"<div class='pager'><a href='{_e(caught_link)}'>"
                  + t("All of them on the Events page", "Hepsini Olaylar sayfasında gör") + "</a></div>")
    else:
        caught = _empty(t(f"No request carried an approved marker in the last {rng}. When one does, the request, "
                          "the IP and the answer it got (403 = refused) appear here.",
                          f"Son {rng} içinde onaylanan işaretlerden birini taşıyan istek gelmedi. Gelirse istek, "
                          "IP ve verilen yanıt (403 = reddedildi) burada görünür."))

    # -- waiting for a decision
    def src(p: dict[str, Any]) -> str:
        return _out_link(p.get("url", ""), p.get("source") or "?")

    def raw(p: dict[str, Any]) -> str:
        if p.get("raw") and p["raw"] != p["value"]:
            return f"<div class='sub mono' style='word-break:break-all'>{_e(t('from: ', 'kaynak metni: ') + p['raw'])}</div>"
        return ""

    def approve(p: dict[str, Any]) -> str:
        return "".join(form(ctx, "feed_approve", lab, fields={"id": p["id"], "value": sc}, cls=f"btn small{cls}",
                            title=tip)
                       for sc, lab, cls, tip in (
                           (100, t("Block", "Engelle"), " danger", t("100 points: refused in block mode", "100 puan: engelleme modunda reddedilir")),
                           (60, t("Suspect", "Şüpheli"), "", t("60 points", "60 puan")),
                           (25, t("Watch", "İzle"), "", t("25 points", "25 puan"))))

    prow = "".join(
        f"<tr><td class='mono' style='word-break:break-all;max-width:420px'><b>{_e(p['value'])}</b>{raw(p)}</td>"
        f"<td>{_e(p['framework'])}</td><td>{src(p)}</td><td>{_e(p['confidence'])}</td>"
        f"<td class='num'>{seen.get(p['id'], 0)}</td>"
        f"<td><div class='rowact'>{approve(p)}{form(ctx, 'feed_reject', t('Reject', 'Reddet'), fields={'id': p['id']}, cls='btn small')}</div></td></tr>"
        for p in sorted(pending, key=lambda p: (p["confidence"] != "high", p["framework"], p["value"].lower())))
    bulk = (f"<div class='body rowact'>"
            + form(ctx, "feed_approve_high", t(f"Approve all {high} high-confidence markers (Block)",
                                                f"Güven düzeyi yüksek {high} işaretin hepsini onayla (Engelle)"), cls="btn small danger")
            + f"<span class='muted small'>{t('Medium ones stay here to be decided one by one.', 'Orta düzeydekiler tek tek karar için burada kalır.')}</span></div>"
            if high else "")
    ptbl = bulk + (_box(f"<table><thead><tr><th>{t('User-Agent contains', 'User-Agent şunu içerir')}</th>"
                        f"<th>{t('Framework', 'Çerçeve')}</th><th>{t('Source', 'Kaynak')}</th><th>{t('Confidence', 'Güven düzeyi')}</th>"
                        f"<th>{t('Seen', 'Görülen')}</th><th></th></tr></thead><tbody>{prow}</tbody></table>")
                   if prow else _empty(t("Nothing waits for a decision.", "Karar bekleyen öneri yok.")))

    # -- approved markers and what each caught
    def caught_cell(p: dict[str, Any]) -> str:
        c = impact["per"].get(p["id"])
        if not c:
            return "<td class='num muted'>0</td><td class='num muted'>0</td><td class='muted'>—</td>"
        link = f"/events?{urlencode({'rule': p['id'], 'hours': ctx.hours})}"
        return (f"<td class='num'><a href='{_e(link)}'><b>{c['n']}</b></a></td><td class='num'>{c['ips']}</td>"
                f"<td class='muted nowrap'>{_e(_ago(c['last'], ctx.now))}</td>")

    arow = "".join(
        f"<tr><td class='mono' style='word-break:break-all'>{_e(p['value'])}</td><td>{_e(p['framework'])}</td>"
        f"<td class='num'>{_e(p.get('score'))}</td>{caught_cell(p)}"
        f"<td>{form(ctx, 'feed_remove', t('Remove', 'Kaldır'), fields={'id': p['id']}, cls='btn small')}</td></tr>"
        for p in active)
    atbl = (_box(f"<table><thead><tr><th>{t('Marker', 'İşaret')}</th><th>{t('Framework', 'Çerçeve')}</th>"
                 f"<th>{t('Points', 'Puan')}</th><th>{t('Caught', 'Yakalanan')}</th><th>IP</th>"
                 f"<th>{t('Last', 'Son')}</th><th></th></tr></thead><tbody>{arow}</tbody></table>") if arow else
            _empty(t("No marker approved here yet.", "Buradan henüz işaret onaylanmadı.")))

    # -- new framework candidates
    crow = "".join(
        f"<tr><td>{_out_link('https://github.com/' + c['repo'], c['repo'])}"
        f"<div class='sub' style='max-width:460px'>{_e(c.get('description'))}</div></td>"
        f"<td class='num'>{_e(c.get('stars'))}</td><td class='muted'>{_e(c.get('pushed'))}</td>"
        f"<td><div class='rowact'>{form(ctx, 'feed_watch', t('Watch repo', 'Depoyu izle'), fields={'id': c['repo']}, cls='btn small primary', title=t('Read its new commits from the next scan on', 'Bir sonraki taramadan itibaren yeni commit’lerini oku'))}"
        f"{form(ctx, 'feed_ignore', t('Ignore', 'Yok say'), fields={'id': c['repo']}, cls='btn small')}</div></td></tr>"
        for c in sorted(cands, key=lambda c: -int(c.get("stars") or 0)))
    ctbl = ("<p class='note'>" + t("GitHub repositories that look like new AI attack frameworks and are not watched "
                                   "yet. “Watch repo” adds the repository to the daily scan, so markers its new "
                                   "commits add come to this page as proposals. Nothing is blocked by it.",
                                   "Yeni bir YZ saldırı çerçevesine benzeyen ve henüz izlenmeyen GitHub depoları. "
                                   "“Depoyu izle” depoyu günlük taramaya ekler; yeni commit'lerinin eklediği işaretler "
                                   "bu sayfaya öneri olarak gelir. Bu düğme hiçbir şeyi engellemez.") + "</p>"
            + (_box(f"<table><thead><tr><th>{t('Repository', 'Depo')}</th><th>★</th>"
                    f"<th>{t('Last push', 'Son push')}</th><th></th></tr></thead><tbody>{crow}</tbody></table>")
               if crow else _empty(t("No new candidate.", "Yeni aday yok.")))
            + (f"<div class='body'><div class='sub' style='margin:0 0 6px'>"
               f"{t('Watched from here:', 'Buradan izlemeye alınanlar:')}</div><div class='tags'>"
               + "".join(f"<span class='tag'>{_e(w['repo'])}</span>" for w in watched) + "</div></div>" if watched else ""))

    # -- filtered
    frow = "".join(
        f"<tr><td class='mono' style='word-break:break-all;max-width:420px'>{_e(p['value'])}</td><td>{_e(p['framework'])}</td>"
        f"<td class='muted small'>{_e(p.get('reason'))}</td></tr>" for p in filtered[:200])
    ftbl = (f"<details class='more'><summary>{t(f'Show {len(filtered)} filtered findings', f'Elenen {len(filtered)} bulguyu göster')}</summary>"
            f"<p class='note'>{t('Too generic to be a safe marker; these cannot be approved.', 'Güvenli bir işaret olamayacak kadar genel; onaylanamazlar.')}</p>"
            + _box(f"<table><tbody>{frow}</tbody></table>") + "</details>" if frow else
            _empty(t("Nothing filtered.", "Elenen yok.")))

    body = f"""{kpi}
<div class="grid">{_panel(t("Requests caught by approved markers", "Onaylanan işaretlerin yakaladığı istekler"), caught, "c12", t(f"newest first · {rng}", f"en yenisi üstte · {rng}"))}</div>
<div class="grid">{_panel(t("Waiting for a decision", "Karar bekleyenler"), ptbl, "c12", str(len(pending)))}</div>
<div class="grid">{_panel(t("Approved markers", "Onaylanan işaretler"), atbl, "c7", t(f"caught in {rng}", f"yakalanan: {rng}"))}{_panel(t("New framework candidates", "Yeni çerçeve adayları"), ctbl, "c5", str(len(cands)))}</div>
<div class="grid">{_panel(t("Feed watcher", "Kaynak izleyici"), status, "c6", "")}{_panel(t("Filtered out", "Elenenler"), ftbl, "c6", "")}</div>"""
    return shell(ctx, "proposals", t("Proposals", "Öneriler"),
                 t("New AI attack framework markers from published sources; nothing applies until approved",
                   "Yayımlanmış kaynaklardan yeni YZ saldırı çerçevesi işaretleri; onaylanmadan uygulanmaz"),
                 body)
