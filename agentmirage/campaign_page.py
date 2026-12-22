"""Console pages about who was refused and whether that was right: collection campaigns and blocked visitors."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlencode

from .console import _ago, _bars, _e, _empty, _panel, _t, kpi_strip, ranges
from .game_page import num, span
from .i18n import t
from .pages import Ctx, country_name, form, link_ip, shell, toggle
from .settings import pace_key

PASS_HOURS = 30 * 24


def pct(part: int, whole: int) -> str:
    v = 100 * part / whole if whole else 0
    v = min(v, 99) if part < whole else v
    text = "<1" if 0 < v < 1 else str(round(v))
    return t(f"{text}%", f"%{text}")


def href(c: dict[str, Any], hours: int) -> str:
    return "/campaigns?" + urlencode({"site": c["site"], "fp": c["hfp"], "hours": hours})


def state_chip(c: dict[str, Any], now: float) -> str:
    if c["active"]:
        return f'<span class="chip off">{t("running", "sürüyor")}</span>'
    return f'<span class="chip">{t("quiet", "durdu")}</span> <span class="muted small">{_e(_ago(c["last"], now))}</span>'


def secs(v: float) -> str:
    return t(f"{round(v)} s", f"{round(v)} sn") if v < 120 else t(f"{round(v / 60)} min", f"{round(v / 60)} dk")


def strip(ctx: Ctx, camps: list[dict[str, Any]], paces: list[dict[str, Any]]) -> str:
    """One line per campaign for the top of the overview."""
    out = []
    for c in camps[:3]:
        text = t(f"Collection campaign on <b>{_e(c['site'])}</b>: {num(c['ips'])} addresses asked for {num(c['requests'])} pages, "
                 f"nearly all under <b>{_e(c['section'])}</b>; {pct(c['refused'], c['requests'])} blocked.",
                 f"<b>{_e(c['site'])}</b> üzerinde veri toplama kampanyası: {num(c['ips'])} adres {num(c['requests'])} istek yaptı, "
                 f"neredeyse hepsi <b>{_e(c['section'])}</b> altında; {pct(c['refused'], c['requests'])} engellendi.")
        out.append(f'<section class="posture">{state_chip(c, ctx.now)}<p>{text}</p>'
                   f'<a class="btn small" style="margin-left:auto" href="{_e(href(c, ctx.hours))}">{t("Open campaign", "Kampanyayı aç")}</a></section>')
    for c in paces[:2]:
        text = t(f"Collector on <b>{_e(c['site'])}</b>: {num(c['ips'])} addresses query <b>{_e(c['endpoint'])}</b> at the same pace, "
                 f"every {secs(c['pace'])}; {pct(c['refused'], c['requests'])} blocked.",
                 f"<b>{_e(c['site'])}</b> üzerinde veri toplayıcı: {num(c['ips'])} adres <b>{_e(c['endpoint'])}</b> adresini aynı tempoda, "
                 f"{secs(c['pace'])} arayla sorguluyor; {pct(c['refused'], c['requests'])} engellendi.")
        if not c["sure"]:
            text += " " + t("It waits for your word on the Campaigns page.", "Kampanyalar sayfasında onayınızı bekliyor.")
        out.append(f'<section class="posture">{state_chip(c, ctx.now)}<p>{text}</p>'
                   f'<a class="btn small" style="margin-left:auto" href="/campaigns?hours={ctx.hours}">{t("Open campaigns", "Kampanyaları aç")}</a></section>')
    return "".join(out)


def _finding(ctx: Ctx, c: dict[str, Any], words: dict[str, str]) -> str:
    """What is done with a collector, and the buttons that change it."""
    fields = {"site": c["site"], "endpoint": c["endpoint"], "ua": c["signature"]}
    word = words.get(pace_key(c["site"], c["endpoint"], c["signature"]))

    def button(value: str, label: str, title: str, cls: str = "btn small") -> str:
        return form(ctx, "pace", label, fields={**fields, "value": value}, cls=cls, title=title)
    no = button("ignore", t("Not a bot", "Bot değil"), t("The site's own page asks at this pace", "Sitenin kendi sayfası bu tempoda soruyor"))
    if word:
        label = t("confirmed", "onaylandı") if word == "refuse" else t("not a bot", "bot değil")
        return f'<span class="chip">{label}</span><div class="rowact">{button("undo", t("Undo", "Geri al"), "")}</div>'
    if c["sure"]:
        return f'<span class="chip off">{t("collector", "toplayıcı")}</span><div class="rowact">{no}</div>'
    yes = button("refuse", t("Confirm", "Onayla"), t("It is a collector: refuse it while the campaign defence is on",
                                                     "Bu bir toplayıcı: kampanya savunması açıkken reddet"), "btn primary small")
    return f'<span class="chip warn">{t("waits for you", "onay bekliyor")}</span><div class="rowact">{yes}{no}</div>'


def _paces(ctx: Ctx, rows: list[dict[str, Any]], words: dict[str, str]) -> str:
    note = ('<p class="note">' + t("Many addresses with the same browser signature that query one endpoint after the same few seconds, while its "
                                   "other visitors do not. This also finds a collector that drives a real browser from home connections. "
                                   "An address is caught when it calls again at that pace; its first call passes. “Waits for you” means that several "
                                   "browsers keep the pace: a collector with several User-Agents, or a page of yours that refreshes itself. "
                                   "Nothing is refused until you confirm it.",
                                   "Aynı tarayıcı imzasını taşıyan çok sayıda adres, tek bir uç noktayı hep aynı saniye aralığıyla sorgular; oranın "
                                   "diğer ziyaretçileri böyle davranmaz. Ev bağlantıları üzerinden gerçek tarayıcı kullanan toplayıcı da böyle "
                                   "bulunur. Adres, aynı tempoda yeniden sorgulayınca yakalanır; ilk sorgusu geçer. “Onay bekliyor”, aynı tempoyu birden çok tarayıcının tuttuğunu gösterir: ya birkaç User-Agent "
                                   "kullanan bir toplayıcıdır ya da sitenizin kendini yenileyen bir sayfası. Siz onaylamadan reddedilmez.") + "</p>")
    if not rows:
        return note + _empty(t("None in this range.", "Bu aralıkta yok."))
    body = "".join(
        f"<tr><td><b>{_e(c['site'])}</b> <span class='mono'>{_e(c['endpoint'])}</span><div class='ua one'>{_e(c['ua'])}</div></td>"
        f"<td class='num'>{num(c['ips'])}</td><td class='num'>{num(c['requests'])}</td>"
        f"<td class='num'>{num(c['refused'])} <span class='muted'>· {pct(c['refused'], c['requests'])}</span></td>"
        f"<td class='nowrap'><b>{secs(c['pace'])}</b><div class='sub'>{t('others', 'diğerleri')}: {secs(c['others'])}</div></td>"
        f"<td class='nowrap'>{_e(_t(c['first'], '%d.%m %H:%M'))}<div class='sub'>{_e(span(c['last'] - c['first']))}</div></td>"
        f"<td class='nowrap'>{state_chip(c, ctx.now)}</td><td class='nowrap'>{_finding(ctx, c, words)}</td>"
        f"<td><a class='btn small' href='{_e('/events?' + urlencode({'rule': 'client.same_pace', 'site': c['site'], 'hours': ctx.hours}))}'>{t('Events', 'Olaylar')}</a></td></tr>"
        for c in rows)
    heads = [t("Endpoint", "Uç nokta"), t("Addresses", "IP"), t("Calls", "Sorgu"), t("Blocked", "Engellenen"), t("Between calls", "Sorgu aralığı"),
             t("Since", "Başlangıç"), t("State", "Durum"), t("Finding", "Sonuç"), ""]
    return (note + "<div class='scroll'><table><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads) + f"</tr></thead><tbody>{body}</tbody></table></div>")


def _defence(ctx: Ctx, on: bool, blocking: bool) -> str:
    text = t("Off: a request that belongs to a campaign is only marked (rule client.campaign). On: it is refused in block mode, "
             "also when the collector fixes the detail that gives it away today. A client that has loaded a page like a "
             "browser is not part of a page campaign; a real visitor caught on the first page gets in after reloading it. Collectors "
             "that keep one pace (rule client.same_pace) are refused from their second call on; those that wait for you only after you confirm.",
             "Kapalıyken kampanyaya ait istek yalnız işaretlenir (client.campaign kuralı). Açıkken engelleme modunda "
             "reddedilir; toplayan taraf bugün kendini ele veren ayrıntıyı düzeltse bile. Bir sayfayı tarayıcı gibi "
             "yüklemiş istemci sayfa kampanyasından sayılmaz; ilk sayfada takılan gerçek ziyaretçi, sayfayı yenileyince girer. "
             "Aynı tempoda sorgulayanlar (client.same_pace kuralı) ikinci sorgularından itibaren reddedilir; onay bekleyenler ancak siz onaylayınca.")
    extra = "" if blocking or not on else " " + t("The console is in observe mode, so nothing is refused now.",
                                                  "Konsol izleme modunda olduğu için şu anda hiçbir şey reddedilmiyor.")
    return (f'<div class="body rowact">{toggle(ctx, "campaign_defence", on, {}, t("refuse", "reddet"), t("only mark", "yalnız işaretle"))}</div>'
            f'<p class="note">{_e(text + extra)}</p>')


def _page_loads(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return _empty(t("Nothing measured yet. The check needs AGENTMIRAGE_TRAP_SEED and a site served through the proxy.",
                        "Henüz ölçüm yok. Ölçüm için AGENTMIRAGE_TRAP_SEED ve proxy üzerinden sunulan bir site gerekir."))
    body = "".join(
        f"<tr><td class='mono'>{_e(r['site'])}</td>"
        f"<td class='num'>{num(r['passed'])}</td><td class='num'>{num(r['passed_loaded'])} <span class='muted'>· {pct(r['passed_loaded'], r['passed'])}</span></td>"
        f"<td class='num'>{num(r['refused'])}</td><td class='num'>{num(r['refused_loaded'])} <span class='muted'>· {pct(r['refused_loaded'], r['refused'])}</span></td></tr>"
        for r in rows)
    heads = ["Site", t("Got in", "Geçen"), t("of these, loaded the page", "sayfayı yükleyen"),
             t("Blocked", "Engellenen"), t("of these, loaded the page", "sayfayı yükleyen")]
    since = min(r["since"] for r in rows)
    since = f"{since[8:]}.{since[5:7]}.{since[:4]}"
    note = t(f"Clients per day since {since}, only those that say they are a browser and opened a page. A browser also fetches a tiny picture "
             "named in the page's headers; a program usually does not. A blocked client that did is probably a person.",
             f"{since} tarihinden beri, tarayıcı olduğunu söyleyip sayfa açan günlük istemciler. Tarayıcı, sayfanın başlığında adı geçen "
             "küçük bir görseli de indirir; program genellikle indirmez. Engellenip de bunu yapan, büyük olasılıkla insandır.")
    return (f"<p class='note'>{note}</p><div class='scroll'><table><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads)
            + f"</tr></thead><tbody>{body}</tbody></table></div>")


def campaigns_page(ctx: Ctx, camps: list[dict[str, Any]], pages: list[dict[str, Any]], paces: list[dict[str, Any]],
                   defence: bool, words: dict[str, str] | None = None) -> str:
    every = [*camps, *paces]
    ips, req, ref = (sum(c[k] for c in every) for k in ("ips", "requests", "refused"))
    loaded = sum(c["loaded"] for c in camps)
    strip_ = kpi_strip([
        (t("Campaigns", "Kampanya"), len(every), t(f"{sum(c['active'] for c in every)} running now", f"şu anda süren: {sum(c['active'] for c in every)}"), ""),
        (t("Addresses", "IP adresi"), num(ips), t("behind them", "bu kampanyalarda"), ""),
        (t("Requests", "İstek"), num(req), t("recorded", "kayıtlı"), ""),
        (t("Blocked", "Engellenen"), num(ref), t(f"{pct(ref, req)} of the requests", f"isteklerin içinde {pct(ref, req)}") if req else "—", ""),
        (t("Got through", "Geçen"), num(req - ref), t("requests", "istek"), ""),
        (t("Possible mistakes", "Olası yanlış"), num(loaded), t("loaded the page like a browser", "sayfayı tarayıcı gibi yükledi"), "/visitors"),
    ])
    if camps:
        rows = "".join(
            f"<tr><td><b>{_e(c['site'])}</b> <span class='mono'>{_e(c['section'])}</span><div class='ua one'>{_e(c['ua'] or '')}</div></td>"
            f"<td class='num'>{num(c['ips'])}</td><td class='num'>{num(c['requests'])}</td>"
            f"<td class='num'>{num(c['refused'])} <span class='muted'>· {pct(c['refused'], c['requests'])}</span></td>"
            f"<td class='nowrap'>{_e(_t(c['first'], '%d.%m %H:%M'))}<div class='sub'>{_e(span(c['last'] - c['first']))}</div></td>"
            f"<td class='nowrap'>{state_chip(c, ctx.now)}</td>"
            f"<td><a class='btn small' href='{_e(href(c, ctx.hours))}'>{t('Open', 'Aç')}</a></td></tr>" for c in camps)
        heads = [t("What it collects", "Topladığı yer"), t("Addresses", "IP"), t("Requests", "İstek"), t("Blocked", "Engellenen"),
                 t("Since", "Başlangıç"), t("State", "Durum"), ""]
        table = ("<div class='scroll'><table><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads)
                 + f"</tr></thead><tbody>{rows}</tbody></table></div>")
    else:
        table = _empty(t("No campaign in this range.", "Bu aralıkta kampanya yok."))
    note = ('<p class="note">' + t("Many addresses with the same HTTP fingerprint, a page or two each, nearly all in one part of the "
                                   "site. Blocking the addresses one by one helps little: most are never used again.",
                                   "Aynı HTTP parmak izini taşıyan çok sayıda adres, her biri bir iki sayfa ister ve neredeyse hepsi sitenin "
                                   "aynı bölümündedir. Adresleri tek tek engellemek pek işe yaramaz: çoğu bir daha kullanılmaz.") + "</p>")
    body = (f'{strip_}<div class="grid">{_panel(t("Collection campaigns", "Veri toplama kampanyaları"), note + table, "c12", dict(ranges()).get(ctx.hours, ""))}</div>'
            f'<div class="grid">{_panel(t("Collectors that keep one pace", "Aynı tempoda sorgulayanlar"), _paces(ctx, paces, words or {}), "c12", dict(ranges()).get(ctx.hours, ""))}</div>'
            f'<div class="grid start">{_panel(t("Who loads the page like a browser", "Sayfayı tarayıcı gibi yükleyenler"), _page_loads(pages), "c8", t("last 14 days", "son 14 gün"))}'
            f'{_panel(t("Campaign defence", "Kampanya savunması"), _defence(ctx, defence, ctx.mode == "block"), "c4")}</div>')
    return shell(ctx, "campaigns", t("Campaigns", "Kampanyalar"),
                 t("One collector behind many addresses, shown as one", "Çok sayıda adresin arkasındaki tek toplayıcı, tek satırda"), body)


def _hours_chart(c: dict[str, Any]) -> str:
    rows = c["timeline"]
    W, H, L, B, T = 760, 200, 36, 22, 8
    peak = max(n for _, n, _ in rows) or 1
    step = max(1, -(-peak // 3))
    top, ph, slot = step * 3, H - B - T, (W - L - 12) / len(rows)
    bw = max(3.0, min(22.0, slot - 4))
    out = [f'<svg class="chart" viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="{_e(t("Requests over time", "Zaman içinde istekler"))}">']
    for i in range(4):
        y = T + ph - ph * i / 3
        out.append(f'<line class="grid-l" x1="{L}" x2="{W}" y1="{y:.1f}" y2="{y:.1f}"/><text x="{L - 6}" y="{y + 3:.1f}" text-anchor="end">{num(step * i)}</text>')
    fmt = "%H:%M" if c["step"] == 3600 else "%d.%m"
    every = max(1, len(rows) // 6)
    for i, (start, n, refused) in enumerate(rows):
        x, y = L + slot * i + (slot - bw) / 2, float(T + ph)
        for v, col in ((refused, "--sev-critical"), (n - refused, "--accent")):
            if v:
                h = ph * v / top
                y -= h
                out.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bw:.1f}" height="{max(h - 1, 0.5):.1f}" rx="1" fill="var({col})"/>')
        tip = f"{_t(start, '%d.%m %H:%M')} · {t('blocked', 'engellenen')}: {num(refused)} · {t('got through', 'geçen')}: {num(n - refused)}"
        out.append(f'<rect class="hit" x="{L + slot * i:.1f}" y="{T}" width="{slot:.1f}" height="{ph}"><title>{_e(tip)}</title></rect>')
        if i % every == 0:
            out.append(f'<text x="{x + bw / 2:.1f}" y="{H - 4}" text-anchor="middle">{_t(start, fmt)}</text>')
    legend = (f'<div class="legend"><span><i style="--c:var(--sev-critical)"></i>{t("Blocked", "Engellenen")}</span>'
              f'<span><i style="--c:var(--accent)"></i>{t("Got through", "Geçen")}</span></div>')
    return f'<div class="body">{legend}{"".join(out)}</svg></div>'


def campaign_page(ctx: Ctx, c: dict[str, Any], defence: bool) -> str:
    events = "/events?" + urlencode({"hours": ctx.hours, "site": c["site"], "hfp": c["hfp"]})
    kv = [(t("State", "Durum"), state_chip(c, ctx.now)), ("Site", _e(c["site"])),
          (t("Collects", "Topladığı yer"), ", ".join(f"<span class='mono'>{_e(s)}</span> ({num(n)})" for s, n in c["sections"])),
          (t("First request", "İlk istek"), _e(_t(c["first"], "%d.%m.%Y %H:%M"))),
          (t("Last request", "Son istek"), _e(_t(c["last"], "%d.%m.%Y %H:%M"))),
          (t("Fingerprint", "Parmak izi"), f"<span class='mono'>{_e(c['hfp'])}</span>"),
          ("User-Agent", f"<span class='ua full'>{_e(c['ua'] or '')}</span>")]
    info = '<dl class="kv body">' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in kv) + "</dl>"
    tiles = kpi_strip([
        (t("Addresses", "IP adresi"), num(c["ips"]), t(f"in {num(c['networks'])} networks (/24)", f"{num(c['networks'])} ayrı ağda (/24)"), ""),
        (t("Requests", "İstek"), num(c["requests"]), t(f"{c['requests'] / c['ips']:.1f} per address", f"adres başına {c['requests'] / c['ips']:.1f}".replace(".", ",")), events),
        (t("Different pages", "Farklı sayfa"), num(c["paths"]), t("almost no repeats", "neredeyse hiç tekrar yok") if c["paths"] >= .8 * c["requests"] else t("asked for", "istendi"), ""),
        (t("Blocked", "Engellenen"), num(c["refused"]), pct(c["refused"], c["requests"]), events + "&result=refused"),
        (t("Got through", "Geçen"), num(c["requests"] - c["refused"]), t("requests", "istek"), events + "&result=passed"),
        (t("Possible mistakes", "Olası yanlış"), num(c["loaded"]), t("loaded the page like a browser", "sayfayı tarayıcı gibi yükledi"), "/visitors"),
    ])
    sample = "<ul class='bars'>" + "".join(f"<li><span class='l mono' title='{_e(p)}'>{_e(p)}</span></li>" for p in c["sample"]) + "</ul>"
    countries = _bars([(country_name(k), n) for k, n in c["countries"]], "—")
    body = f"""{tiles}
<div class="grid">{_panel(t("Requests over time", "Zaman içinde istekler"), _hours_chart(c), "c8")}
{_panel(t("Countries", "Ülkeler"), countries, "c4", t("addresses", "adres"))}</div>
<div class="grid">{_panel(t("Campaign", "Kampanya"), info, "c8", "", f'<a class="btn small" href="{_e(events)}">{t("All its requests", "Bütün istekleri")}</a>')}
{_panel(t("How it was recognised", "Neden yakalandı"), _bars(c["rules"], "—", mono=True), "c4", t("requests", "istek"))}</div>
<div class="grid start">{_panel(t("Latest pages it asked for", "Son istediği sayfalar"), sample, "c8")}
{_panel(t("Campaign defence", "Kampanya savunması"), _defence(ctx, defence, ctx.mode == "block"), "c4", t("all campaigns", "bütün kampanyalar"))}</div>"""
    return shell(ctx, "campaigns", f"{c['site']} · {c['section']}", t("One campaign", "Tek kampanya"), body)


# ------------------------------------------------------------------------------------------------ blocked visitors

def reason_text(r: dict[str, Any]) -> str:
    return {
        "manual": t("Blocked by hand from the console.", "Konsoldan elle engellenmiş."),
        "campaign": t("Its request looked like part of a collection campaign.", "İsteği bir veri toplama kampanyasının parçasına benziyordu."),
        "ai": t("An AI bot whose purpose this site refuses.", "Bu sitenin kabul etmediği amaçla gelen bir YZ botu."),
        "bot": t("Its User-Agent says it is a bot or a program.", "User-Agent'ı bot ya da program olduğunu söylüyor."),
        "rule": t("One request was enough: it matched a rule this site refuses at once.",
                  "Tek istek yetti: bu sitenin hemen reddettiği bir kuralla eşleşti."),
        "score": t("It had reached the block level with earlier requests, or did so with this one.",
                   "Önceki istekleriyle ya da bu istekle engel düzeyine ulaşmıştı."),
    }.get(r["reason"], r["reason"])


def pass_button(ctx: Ctx, ip: str) -> str:
    return form(ctx, "pass", t("Let through", "Geçişine izin ver"), fields={"value": ip}, cls="btn primary small")


def _verdict(ctx: Ctx, code: str, r: dict[str, Any] | None, passes: dict[str, float], unit: Any, shared: Any) -> str:
    if r is None:
        return _empty(t(f"No record for {code}. Codes are kept for 30 days and appear here within half a minute.",
                        f"{code} için kayıt yok. Kodlar 30 gün saklanır ve en geç yarım dakikada burada görünür."))
    hits = "".join(f'<span class="tag">{_e(h)}</span>' for h in json.loads(r["hits"] or "[]"))
    kv = [(t("Address", "Adres"), f"{link_ip(r['ip'])} {_e(country_name(r['country']) if r['country'] else '')}"),
          ("Site", _e(r["site"])), (t("Why", "Neden"), _e(reason_text(r)) + (f"<div class='tags' style='margin-top:6px'>{hits}</div>" if hits else "")),
          (t("Request", "İstek"), f"<span class='mono'>{_e(r['method'])} {_e(r['path'])}</span>"),
          (t("When", "Ne zaman"), _e(_t(r["first"], "%d.%m.%Y %H:%M")) + (t(f" · {num(r['n'])} requests that day", f" · o gün {num(r['n'])} istek") if r["n"] > 1 else "")),
          (t("Loaded the page", "Sayfayı yükledi mi"),
           f'<span class="chip on">{t("yes, probably a person", "evet, büyük olasılıkla insan")}</span>' if r["loaded"]
           else f'<span class="chip">{t("no, or not measured", "hayır ya da ölçülemedi")}</span>'),
          ("User-Agent", f"<span class='ua full'>{_e(r['ua'] or '')}</span>")]
    if passes.get(unit(r["ip"]), 0) > ctx.now:
        act = f'<span class="chip on">{t("let through", "geçişine izin verildi")}</span>'
    else:
        act = pass_button(ctx, r["ip"]) + f'<span class="muted small">{_pass_note()}</span>'
        if name := shared(r["ip"]):
            act = f'<p class="note" style="padding:0">{_e(t(f"Shared address ({name}): letting it through covers everyone behind it.", f"Ortak adres ({name}): izin, bu adresin arkasındaki herkesi kapsar."))}</p>' + act
    return ('<dl class="kv body">' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in kv) + f'</dl><div class="body rowact">{act}</div>')


def _pass_note() -> str:
    return t("For 30 days. Attack tools and attack attempts from it are still refused.",
             "30 gün geçerli. Bu adresten gelen saldırı araçları ve saldırı girişimleri yine reddedilir.")


def visitors_page(ctx: Ctx, code: str, typed: str, found: dict[str, Any] | None, rows: list[dict[str, Any]],
                  totals: dict[str, int], passes: dict[str, float], unit: Any, shared: Any) -> str:
    search = (f'<form method="get" action="/visitors" class="searchbar"><input type="hidden" name="hours" value="{ctx.hours}">'
              f'<input class="q" type="search" name="code" value="{_e(typed)}" maxlength="40" placeholder="K7QF-2M9D" '
              f'aria-label="{_e(t("Reference code", "Başvuru kodu"))}"><button class="btn primary" type="submit">{t("Find", "Bul")}</button></form>')
    if typed and not code:
        search += _empty(t("That is not a reference code. It has eight letters and digits, such as K7QF-2M9D.",
                           "Bu bir başvuru kodu değil. Kod sekiz harf ve rakamdan oluşur, örneğin K7QF-2M9D."))
    elif code:
        search += _verdict(ctx, code, found, passes, unit, shared)
    else:
        search += ('<p class="note">' + t("Every blocked visitor sees a code on the 403 page. When someone sends you one, enter it here.",
                                          "Engellenen her ziyaretçi 403 sayfasında bir kod görür. Biri size kod ilettiğinde buraya yazın.") + "</p>")
    if rows:
        done = f'<span class="chip on">{t("let through", "izin verildi")}</span>'
        body = "".join(
            f"<tr><td class='time'>{_e(_t(r['last'], '%d.%m %H:%M'))}</td><td>{link_ip(r['ip'])}<div class='sub'>{_e(r['country'] or '')}</div></td>"
            f"<td class='nowrap'>{_e(r['site'])}</td><td><div class='path'>{_e(r['path'])}</div><div class='ua one'>{_e(r['ua'] or '')}</div></td>"
            f"<td><div class='small' style='min-width:190px'>{_e(reason_text(r))}</div></td>"
            f"<td>{done if passes.get(unit(r['ip']), 0) > ctx.now else pass_button(ctx, r['ip'])}</td></tr>"
            for r in rows)
        heads = [t("Time", "Zaman"), t("Address", "Adres"), "Site", t("Request", "İstek"), t("Why", "Neden"), ""]
        table = ("<div class='scroll'><table class='feed'><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads)
                 + f"</tr></thead><tbody>{body}</tbody></table></div>")
    else:
        table = _empty(t("No blocked client loaded the 403 page like a browser in this range.",
                         "Bu aralıkta 403 sayfasını tarayıcı gibi yükleyen engellenmiş istemci yok."))
    note = ('<p class="note">' + t(f"Of {num(totals['clients'])} clients blocked in this range, these loaded the 403 page like a browser. "
                                   "Most are people or a real browser driven by a script; look before you let one through.",
                                   f"Bu aralıkta engellenen {num(totals['clients'])} istemciden 403 sayfasını tarayıcı gibi yükleyenler. "
                                   "Çoğu insan ya da bir betiğin yönettiği gerçek tarayıcıdır; izin vermeden önce bakın.") + "</p>")
    active = {k: v for k, v in passes.items() if v > ctx.now}
    plist = "".join(f"<tr><td class='mono'>{_e(k)}</td><td class='muted nowrap'>{_e(_t(v, '%d.%m.%Y'))}</td>"
                    f"<td>{form(ctx, 'pass_remove', t('Remove', 'Kaldır'), fields={'value': k}, cls='btn small')}</td></tr>"
                    for k, v in sorted(active.items(), key=lambda x: -x[1]))
    ptable = (f"<div class='scroll'><table><thead><tr><th>{t('Address', 'Adres')}</th><th>{t('Until', 'Bitiş')}</th><th></th></tr></thead><tbody>{plist}</tbody></table></div>"
              if active else _empty(t("Nobody was let through by hand.", "Elle izin verilen adres yok.")))
    page = (f'<div class="grid start">{_panel(t("Look up a reference code", "Başvuru kodu sorgula"), search, "c8")}'
            f'{_panel(t("Let through by hand", "Elle izin verilenler"), ptable, "c4", _pass_note() if active else "")}</div>'
            f'<div class="grid">{_panel(t("Possible mistakes", "Olası yanlış engellemeler"), note + table, "c12", dict(ranges()).get(ctx.hours, ""))}</div>')
    return shell(ctx, "visitors", t("Blocked visitors", "Engellenen ziyaretçiler"),
                 t("Find and undo a wrong block", "Yanlış bir engeli bul ve kaldır"), page)
