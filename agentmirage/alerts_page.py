"""The console's Management report and Notifications pages."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

from . import alerts, env, notify, report
from .console import _ago, _e, _empty, _panel, _t
from .i18n import t
from .pages import Ctx, form, guarded, shell, toggle


# ---------------------------------------------------------------------------------------------- the report

def report_page(ctx: Ctx, name: str, d: dict[str, Any], cfg: dict[str, Any]) -> str:
    tabs = "".join(f'<a href="/report?range={k}"{" aria-current=page" if k == name else ""}>{_e(lab)}</a>' for k, lab in report.presets())
    dates = (f'<form method="get" action="/report" class="rowact"><input type="hidden" name="range" value="custom">'
             f'<input type="date" name="from" value="{d["first"]}" max="{d["today"]}" aria-label="{t("First day", "İlk gün")}" required>'
             f'<input type="date" name="to" value="{d["last"]}" max="{d["today"]}" aria-label="{t("Last day", "Son gün")}" required>'
             f'<button class="btn" type="submit">{t("Show", "Göster")}</button></form>')
    q = _e(urlencode({"range": "custom", "from": d["first"].isoformat(), "to": d["last"].isoformat()}))
    save = (f'<div class="rowact"><a class="btn" href="/report/print?{q}" target="_blank" rel="noopener">{t("Open for printing", "Yazdırmak için aç")}</a>'
            f'<a class="btn primary" href="/report/download?{q}">{t("Download HTML", "HTML olarak indir")}</a></div>')
    every = cfg["report"]["every"]
    who = [c["name"] for c in cfg["channels"] if alerts.usable(c) and "report" in c["events"]]
    plan = {"weekly": t("every Monday", "her pazartesi"), "monthly": t("on the 1st of each month", "her ayın 1'inde"),
            "both": t("every Monday and on the 1st of each month", "her pazartesi ve her ayın 1'inde")}.get(every)
    sent = (t(f"Sent {plan} to: {', '.join(who)}.", f"Gönderim: {plan}, {', '.join(who)}.") if plan and who else
            t("This report can also be sent every week or month.", "Bu rapor her hafta ya da ay otomatik de gönderilebilir."))
    note = f'<p class="note rp-note">{_e(sent)} <a href="/notifications#report">{t("Change", "Ayarla")}</a></p>'
    body = (f'<style>{report.CSS}.rp-bar{{display:flex;flex-wrap:wrap;gap:10px 14px;align-items:center;margin:0 0 10px}}.rp-bar>:last-child{{margin-left:auto}}'
            f'.rp-note{{padding:0 0 14px}}.rp{{border-radius:var(--radius);margin:0}}</style>'
            f'<div class="rp-bar"><nav class="tabs" aria-label="{t("Period", "Dönem")}">{tabs}</nav>{dates}{save}</div>{note}{report.article(d)}')
    return shell(ctx, "report", t("Management report", "Yönetici raporu"), t("The period in plain words, without addresses", "Dönemin sade anlatımı; IP adresi içermez"), body, ranges_on=False)


# ---------------------------------------------------------------------------------------------- notifications

def _hidden(ctx: Ctx, do: str, **more: str) -> str:
    return "".join(f'<input type="hidden" name="{_e(k)}" value="{_e(v)}">' for k, v in {"do": do, "token": ctx.token, "back": ctx.here(), **more}.items())


def _select(name: str, now: Any, options: list[tuple[Any, str]]) -> str:
    return f'<select name="{name}" id="f-{name}">' + "".join(f'<option value="{_e(v)}"{" selected" if v == now else ""}>{_e(lab)}</option>' for v, lab in options) + "</select>"


def _field(name: str, label: str, inner: str, cls: str = "") -> str:
    return f'<div class="field{cls}"><label for="f-{name}">{_e(label)}</label>{inner}</div>'


def _input(name: str, value: Any = "", kind: str = "text", hint: str = "", more: str = "") -> str:
    return f'<input type="{kind}" name="{name}" id="f-{name}" value="{_e(value)}" placeholder="{_e(hint)}" autocomplete="off"{more}>'


def _gap(minutes: int) -> str:
    return t(f"{minutes} minutes", f"{minutes} dakika") if minutes < 60 else t(f"{minutes // 60} hour{'s' if minutes > 60 else ''}", f"{minutes // 60} saat")


def event_help() -> dict[str, str]:
    return {
        "attack": t("An address reached the block level for the first time in 24 hours.", "Bir adres 24 saat içinde ilk kez engel düzeyine ulaştı."),
        "campaign": t("Many addresses started collecting data together.", "Çok sayıda adres birlikte veri toplamaya başladı."),
        "decision": t("A finding needs your word, or a blocked visitor may have been a real person.", "Bir bulgu onayınızı bekliyor ya da engellenen bir ziyaretçi gerçek kişi olabilir."),
        "game": t("An attack agent is playing in the game trap. Five a day at most.", "Bir saldırı ajanı oyun tuzağında oynuyor. Günde en çok beş mesaj."),
        "daily": t("Every day at 09:00: the figures of the day before.", "Her gün 09.00'da bir önceki günün sayıları."),
        "report": t("Every week or month, as set below. By e-mail with the full HTML report attached.", "Aşağıda seçilen sıklıkta, her hafta ya da ay. E-postaya tam HTML rapor eklenir."),
    }


def _editor(ctx: Ctx, c: dict[str, Any] | None, kind: str) -> str:
    v = c or {"id": "", "name": "", "events": ["attack", "campaign", "decision"], "gap": 60, "scope": "serious", "ips": True, "to": [], "url": "", "secret": ""}
    parts = []
    if kind != "telegram":
        parts.append(_field("name", t("Name", "Ad"), _input("name", v["name"], hint=t("Security team", "Güvenlik ekibi"), more=' maxlength="60"')))
    if kind == "email":
        parts.append(_field("to", t("Recipients, separated by commas", "Alıcılar, virgülle ayırın"),
                            _input("to", ", ".join(v["to"]), hint="soc@example.com, it@example.com", more=" required"), " wide"))
    elif kind != "telegram":
        parts.append(_field("url", t("Webhook address", "Webhook adresi"), _input(
            "url", kind="password", hint=t("kept if left empty", "boş bırakılırsa korunur") if v["url"] else "https://…", more="" if v["url"] else " required"), " wide"))
    if kind == "webhook":
        parts.append(_field("secret", t("Signing key (optional)", "İmza anahtarı (isteğe bağlı)"), _input(
            "secret", kind="password", hint=t("kept if left empty", "boş bırakılırsa korunur") if v["secret"] else "")))
    how = {
        "email": "",
        "teams": t("In Teams, open Workflows and use the template “Send webhook alerts to a channel”. Copy the address it gives you.",
                   "Teams'te Workflows (İş akışları) uygulamasını açın, “Send webhook alerts to a channel” şablonunu kullanın ve verdiği adresi kopyalayın."),
        "slack": t("In your Slack app settings, turn on Incoming Webhooks and add one for the channel. Copy the address it gives you.",
                   "Slack uygulamanızın ayarlarında Incoming Webhooks'u açın, kanal için bir webhook ekleyin ve verilen adresi kopyalayın."),
        "webhook": t("Receives JSON with title, text, link and data. With a key, X-AgentMirage-Signature carries the HMAC-SHA256 of the body.",
                     "title, text, link ve data alanlarını taşıyan JSON gönderilir. Anahtar yazarsanız X-AgentMirage-Signature başlığında gövdenin HMAC-SHA256 imzası bulunur."),
        "telegram": "",
    }[kind]
    boxes = "".join(
        f'<label class="tick"><input type="checkbox" name="event" value="{e}"{" checked" if e in v["events"] else ""}><span><b>{_e(alerts.event_name(e))}</b><small>{_e(h)}</small></span></label>'
        for e, h in event_help().items())
    limits = (_field("scope", t("Which attacks", "Hangi saldırılar"), _select("scope", v["scope"], [
                  ("serious", t("Serious ones: AI tools and break-in attempts", "Ciddi olanlar: YZ araçları ve sızma denemeleri")), ("all", t("All, scans too", "Hepsi, taramalar dahil"))]))
              + _field("gap", t("Time between two attack messages", "İki saldırı mesajının arası en az"), _select("gap", v["gap"], [(g, _gap(g)) for g in alerts.GAPS]))
              + _field("ips", t("IP addresses", "IP adresleri"), _select("ips", "show" if v["ips"] else "hide", [
                  ("show", t("shown in full", "tam yazılsın")), ("hide", t("shortened (203.0.x.x)", "kısaltılsın (203.0.x.x)"))])))
    return guarded(ctx, "channel_save", f'<form method="post" action="/action" class="body">{_hidden(ctx, "channel_save", id=v["id"], kind=kind)}'
            + (f'<div class="form-grid">{"".join(parts)}</div>' if parts else "") + (f'<p class="muted small">{_e(how)}</p>' if how else "")
            + f'<fieldset class="ticks"><legend>{t("Messages", "Mesajlar")}</legend>{boxes}</fieldset><div class="form-grid">{limits}</div>'
            f'<div class="rowact form-end"><button class="btn primary" type="submit">{t("Save", "Kaydet")}</button><a class="btn" href="/notifications">{t("Cancel", "Vazgeç")}</a></div></form>')


def _status(c: dict[str, Any], s: dict[str, Any], tg: dict[str, Any], now: float) -> str:
    if c["kind"] == "telegram":
        if not notify.configured():
            return (f'<span class="chip">{t("not set up", "ayarlı değil")}</span><div class="sub">'
                    + t("Fill TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in the .env file and restart.", ".env dosyasında TELEGRAM_BOT_TOKEN ve TELEGRAM_CHAT_ID alanlarını doldurup yeniden başlatın.") + "</div>")
        s = {**s, "ok_at": max(s.get("ok_at") or 0, tg.get("daily_at") or 0), "failed": max(s.get("failed") or 0, tg.get("failed") or 0)}
    if not c["on"]:
        return f'<span class="chip">{t("off", "kapalı")}</span>'
    if s.get("failed"):
        return f'<span class="chip off">{t("not delivered", "iletilemedi")}</span><div class="sub">{_e(s.get("error") or "")}</div>'
    if s.get("ok_at"):
        return f'<span class="chip on">{t("working", "çalışıyor")}</span><div class="sub">{t("last message", "son mesaj")}: {_e(_ago(s["ok_at"], now))}</div>'
    return f'<span class="chip">{t("nothing sent yet", "henüz mesaj yok")}</span>'


def _channels(ctx: Ctx, cfg: dict[str, Any], state: dict[str, Any], tg: dict[str, Any]) -> str:
    rows = []
    for c in cfg["channels"]:
        ready = c["kind"] != "telegram" or notify.configured()
        buttons = ((form(ctx, "channel_test", t("Send test", "Deneme gönder"), fields={"id": c["id"]}, cls="btn small") if ready else "")
                   + f'<a class="btn small" href="/notifications?edit={_e(c["id"])}#edit">{t("Edit", "Düzenle")}</a>'
                   + (form(ctx, "channel_delete", t("Delete", "Sil"), fields={"id": c["id"]}, cls="btn small danger") if c["kind"] != "telegram" else ""))
        about = [x for x in (alerts.kind_name(c["kind"]) if c["name"] != alerts.kind_name(c["kind"]) else "", alerts.target(c)) if x]
        rows.append(f'<tr><td><b>{_e(c["name"])}</b><div class="sub">{_e(" · ".join(about))}</div></td>'
                    f'<td>{_e(", ".join(alerts.event_name(e) for e in c["events"]) or "—")}</td><td>{_status(c, state["channels"].get(c["id"]) or {}, tg, ctx.now)}</td>'
                    f'<td>{toggle(ctx, "channel_switch", c["on"], {"id": c["id"]}, t("on", "açık"), t("off", "kapalı"))}</td><td><div class="rowact ends">{buttons}</div></td></tr>')
    add = "".join(f'<a class="btn" href="/notifications?new={k}#edit">{_e(alerts.kind_name(k))}</a>' for k in alerts.KINDS)
    heads = (t("Channel", "Kanal"), t("Messages", "Mesajlar"), t("Status", "Durum"), t("On or off", "Açık/kapalı"), "")
    return (f'<div class="scroll"><table><thead><tr>{"".join(f"<th>{h}</th>" for h in heads)}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
            + (f'<div class="body rowact"><span class="muted small">{t("Add a channel:", "Kanal ekle:")}</span>{add}</div>' if ctx.may("channel_save") else ""))


def _mail(ctx: Ctx, mail: dict[str, Any]) -> str:
    fixed = bool(env("SMTP_PASSWORD"))
    pw = (t("from AGENTMIRAGE_SMTP_PASSWORD", "AGENTMIRAGE_SMTP_PASSWORD'dan alınıyor") if fixed else t("kept if left empty", "boş bırakılırsa korunur") if mail["password"] else "")
    fields = (_field("host", t("Server", "Sunucu"), _input("host", mail["host"], hint="smtp.example.com"))
              + _field("port", "Port", _input("port", mail["port"], "number", more=' min="1" max="65535"'))
              + _field("security", t("Encryption", "Şifreleme"), _select("security", mail["security"], [("starttls", "STARTTLS (587)"), ("tls", "TLS (465)"), ("none", t("none (25)", "yok (25)"))]))
              + _field("sender", t("Sender", "Gönderen"), _input("sender", mail["sender"], hint="agentmirage@example.com"))
              + _field("user", t("User (optional)", "Kullanıcı (isteğe bağlı)"), _input("user", mail["user"]))
              + _field("password", t("Password", "Parola"), _input("password", kind="password", hint=pw, more=" disabled" if fixed else ""))
              + f'<div class="field"><button class="btn primary" type="submit">{t("Save", "Kaydet")}</button></div>')
    mail_form = f'<form method="post" action="/action" class="body">{_hidden(ctx, "mail_server")}<div class="form-grid">{fields}</div></form>'
    return (guarded(ctx, "mail_server", mail_form) +
            f'<p class="note">{t("Needed for e-mail channels only. An empty server name removes the settings.", "Yalnız e-posta kanalları için gerekir. Sunucu adını boş kaydederseniz ayarlar silinir.")}</p>')


def _plan(ctx: Ctx, cfg: dict[str, Any]) -> str:
    plan = cfg["report"]
    fields = (_field("every", t("How often", "Ne sıklıkla"), _select("every", plan["every"], [
                  ("off", t("not automatically", "otomatik gönderme")), ("weekly", t("every Monday 09:00", "her pazartesi 09.00")),
                  ("monthly", t("on the 1st of the month 09:00", "ayın 1'inde 09.00")), ("both", t("both", "ikisi de"))]))
              + _field("name", t("Company name on the report", "Raporda yazacak kurum adı"), _input("name", plan["name"], more=' maxlength="80"'))
              + f'<div class="field"><button class="btn primary" type="submit">{t("Save", "Kaydet")}</button></div>')
    who = [c["name"] for c in cfg["channels"] if alerts.usable(c) and "report" in c["events"]]
    to = t("Goes to: ", "Alan kanallar: ") + ", ".join(who) if who else t("No channel has “Management report” ticked yet.", "Henüz hiçbir kanalda “Yönetici raporu” işaretli değil.")
    plan_form = f'<form method="post" action="/action" class="body">{_hidden(ctx, "report_plan")}<div class="form-grid">{fields}</div></form>'
    return (guarded(ctx, "report_plan", plan_form) +
            f'<div class="body rowact"><span class="muted small">{_e(to)}</span>'
            + (form(ctx, "report_now", t("Send last week's report now", "Geçen haftanın raporunu şimdi gönder"), cls="btn small") if who else "")
            + f'<a class="btn small" href="/report?range=week">{t("See it", "Raporu gör")}</a></div>')


def _log(state: dict[str, Any]) -> str:
    if not state["log"]:
        return _empty(t("Nothing was sent yet.", "Henüz bir şey gönderilmedi."))
    rows = "".join(
        f'<tr><td class="time">{_e(_t(x["t"], "%d.%m.%Y %H:%M"))}</td><td>{_e(x["name"])}</td><td>{_e(alerts.event_name(x["event"]))}</td>'
        f'<td><span class="chip {"on" if x["ok"] else "off"}">{t("sent", "gönderildi") if x["ok"] else t("not delivered", "iletilemedi")}</span> <span class="muted small">{_e(x["detail"])}'
        + (t(f", {x['n']} tries", f", {x['n']} deneme") if x.get("n", 1) > 1 else "") + "</span></td></tr>" for x in state["log"][:20])
    return (f'<div class="scroll box"><table><thead><tr><th>{t("Time", "Zaman")}</th><th>{t("Channel", "Kanal")}</th><th>{t("Message", "Mesaj")}</th><th>{t("Result", "Sonuç")}</th></tr></thead>'
            f"<tbody>{rows}</tbody></table></div>")


def notifications_page(ctx: Ctx, cfg: dict[str, Any], state: dict[str, Any], edit: dict[str, Any] | None, new: str, tg: dict[str, Any]) -> str:
    panels = [_panel(t("Channels", "Kanallar"), _channels(ctx, cfg, state, tg), "c12")]
    if edit or new:
        kind = edit["kind"] if edit else new
        title = t(f"Edit: {edit['name']}", f"Düzenle: {edit['name']}") if edit else t(f"New channel: {alerts.kind_name(kind)}", f"Yeni kanal: {alerts.kind_name(kind)}")
        if kind == "email" and not cfg["mail"]["host"]:
            title += " · " + t("set up the mail server below as well", "aşağıdaki posta sunucusunu da ayarlayın")
        panels.append(f'<div id="edit" class="c12">{_panel(title, _editor(ctx, edit, kind), "")}</div>')
    panels += [_panel(t("Mail server", "Posta sunucusu"), _mail(ctx, cfg["mail"]), "c12"),
               f'<div id="report" class="c12">{_panel(t("Scheduled report", "Zamanlanmış rapor"), _plan(ctx, cfg), "")}</div>',
               _panel(t("Recent deliveries", "Son gönderimler"), _log(state), "c12")]
    note = t("One message per address and block, for automation, is a different thing: the active response webhook in the settings.",
             "Otomasyon için her engelde bir mesaj isterseniz ayarlardaki engel bildirimi webhook'unu kullanın.")
    body = "".join(f'<div class="grid">{p}</div>' for p in panels) + f'<p class="muted small">{_e(note)} <a href="/settings">{t("Settings", "Ayarlar")}</a></p>'
    return shell(ctx, "notifications", t("Notifications", "Bildirimler"),
                 t("Who hears about attacks, and where", "Saldırılardan kim, nereden haberdar olsun"), body, ranges_on=False)
