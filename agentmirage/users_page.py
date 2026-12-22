"""The sign-in page, the account page, and the console's Users and Access log pages."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

from . import access, accounts, directory, env
from .accounts import ADMINS, HIDDEN, MANAGE, VIEW, Who
from .console import _ago, _e, _empty, _panel, _t
from .i18n import lang, t
from .pages import Ctx, form, guarded, nav_groups, shell, toggle
from .theme import CSS, LOGO


# ---------------------------------------------------------------------------------------------- without the console around it

def _bare(title: str, body: str) -> str:
    return (f'<!doctype html><html lang="{lang()}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{_e(title)} · AgentMirage</title><style>{CSS}</style></head><body><main class="door"><div class="brand">{LOGO}<div><b>AgentMirage</b>'
            f'<span>{t("AI Sensor", "YZ Sensörü")}</span></div></div>{body}</main></body></html>')


def _pw(name: str, label: str, fill: str = "current-password", more: str = "") -> str:
    return f'<div class="field"><label for="f-{name}">{_e(label)}</label><input type="password" id="f-{name}" name="{name}" autocomplete="{fill}" maxlength="200" required{more}></div>'


def login_page(error: str, back: str, name: str, plain: bool) -> str:
    err = f'<div class="flash err" role="alert">{_e(error)}</div>' if error else ""
    note = (f'<p class="muted small">{t("This connection is not encrypted. Use the console over HTTPS or a VPN.", "Bu bağlantı şifreli değil. Konsolu HTTPS ya da VPN üzerinden kullanın.")}</p>' if plain else "")
    focus = ("", " autofocus") if name else (" autofocus", "")
    return _bare(t("Sign in", "Giriş"), (
        f'<h1>{t("Sign in", "Giriş yap")}</h1>{err}<form method="post" action="/login"><input type="hidden" name="next" value="{_e(back)}">'
        f'<div class="field"><label for="f-name">{t("User name", "Kullanıcı adı")}</label><input type="text" id="f-name" name="name" value="{_e(name)}" autocomplete="username" '
        f'autocapitalize="none" spellcheck="false" maxlength="64" required{focus[0]}></div>{_pw("password", t("Password", "Parola"), more=focus[1])}'
        f'<button class="btn primary" type="submit">{t("Sign in", "Giriş yap")}</button></form>{note}'))


def denied_page(who: Who) -> str:
    return _bare(t("No permission", "Yetkiniz yok"), (
        f'<h1>{t("You have no permission for this", "Bunun için yetkiniz yok")}</h1>'
        f'<p>{_e(t(f"You are signed in as {who.name}. Ask an administrator if you need this page or change.", f"{who.name} olarak giriş yaptınız. Bu sayfaya ya da işleme ihtiyacınız varsa yöneticinize başvurun."))}</p>'
        f'<div class="rowact"><a class="btn" href="/">{t("Back to the console", "Konsola dön")}</a>'
        f'<form method="post" action="/logout"><button class="btn" type="submit">{t("Sign out", "Çıkış yap")}</button></form></div>'))


def source_name(source: str) -> str:
    return {"local": t("local", "yerel"), "ldap": "LDAP", "tacacs": "TACACS+", "token": t("admin token", "yönetici token'ı")}.get(source, "—")


def level_name(level: int) -> str:
    return {HIDDEN: t("hidden", "gizli"), VIEW: t("views", "görür"), MANAGE: t("manages", "yönetir")}[level]


def account_page(ctx: Ctx, who: Who, d: dict[str, Any]) -> str:
    err = f'<div class="flash{" err" if ctx.flash.startswith("!") else ""}" role="status">{_e(ctx.flash.lstrip("!"))}</div>' if ctx.flash else ""
    change = (f'<form method="post" action="/account">{_pw("password", t("Current password", "Mevcut parola"))}'
              f'{_pw("new", t(f"New password, at least {accounts.MIN_PASSWORD} characters", f"Yeni parola, en az {accounts.MIN_PASSWORD} karakter"), "new-password")}'
              f'{_pw("again", t("New password again", "Yeni parola, tekrar"), "new-password")}<button class="btn primary" type="submit">{t("Change password", "Parolayı değiştir")}</button></form>'
              if who.source == "local" else f'<p>{t("Your password is managed in the directory.", "Parolanız dizin sunucusunda yönetilir.")}</p>')
    first = f'<p>{t("Choose a password of your own before you go on.", "Devam etmeden önce kendi parolanızı belirleyin.")}</p>' if who.must else ""
    rows = "" if who.must else "".join(
        f"<tr><td>{_e(label)}</td><td>{_e(level_name(who.level(key)))}</td></tr>" for _, items in nav_groups() for key, _, label in items if who.sees(key))
    mine = f'<h2>{t("What you can use", "Kullanabildikleriniz")}</h2><table><tbody>{rows}</tbody></table>' if rows else ""
    home = "" if who.must else f'<a class="btn" href="/">{t("Back to the console", "Konsola dön")}</a>'
    return _bare(t("Your account", "Hesabınız"), (
        f'<h1>{_e(who.full or who.name)}</h1><p class="muted small">{_e(who.name)} · {_e(source_name(who.source))}</p>{err}{first}{change}{mine}'
        f'<div class="rowact">{home}<form method="post" action="/logout"><button class="btn" type="submit">{t("Sign out", "Çıkış yap")}</button></form></div>'))


# ---------------------------------------------------------------------------------------------- the Users page

VIEWS = ("users", "groups", "ldap", "tacacs", "rules")


def _open(ctx: Ctx, do: str, inner: str, end: str, **fields: str) -> str:
    """A form with its hidden fields, greyed out for somebody who may only look."""
    hidden = "".join(f'<input type="hidden" name="{_e(k)}" value="{_e(v)}">' for k, v in {"do": do, "token": ctx.token, "back": ctx.here(), **fields}.items())
    return guarded(ctx, do, f'<form method="post" action="/action" class="body" autocomplete="off">{hidden}{inner}<div class="rowact form-end">{end}</div></form>')


def _save(label: str = "") -> str:
    return f'<button class="btn primary" type="submit">{_e(label or t("Save", "Kaydet"))}</button>'


def _field(name: str, label: str, value: Any = "", kind: str = "text", hint: str = "", cls: str = "", more: str = "") -> str:
    return (f'<div class="field{cls}"><label for="f-{name}">{_e(label)}</label><input type="{kind}" id="f-{name}" name="{name}" value="{_e(value)}" placeholder="{_e(hint)}" '
            f'autocomplete="{"new-password" if kind == "password" else "off"}"{more}></div>')


def _select(name: str, label: str, now: Any, options: list[tuple[Any, str]]) -> str:
    return (f'<div class="field"><label for="f-{name}">{_e(label)}</label><select id="f-{name}" name="{name}">'
            + "".join(f'<option value="{_e(v)}"{" selected" if str(v) == str(now) else ""}>{_e(lab)}</option>' for v, lab in options) + "</select></div>")


def _area(name: str, label: str, value: str, hint: str, rows: int = 3) -> str:
    return (f'<div class="field wide"><label for="f-{name}">{_e(label)}</label><textarea id="f-{name}" name="{name}" rows="{rows}" placeholder="{_e(hint)}" spellcheck="false">{_e(value)}</textarea></div>')


def _tick(name: str, value: str, on: bool, title: str, text: str = "") -> str:
    return (f'<label class="tick"><input type="checkbox" name="{name}" value="{_e(value)}"{" checked" if on else ""}><span><b>{_e(title)}</b>'
            + (f"<small>{_e(text)}</small>" if text else "") + "</span></label>")


def _names(d: dict[str, Any], ids: list[str]) -> str:
    return ", ".join(g["name"] for g in d["groups"] if g["id"] in ids) or "—"


def _first(ctx: Ctx, plain: bool) -> str:
    text = t("Right now everybody who can reach this console may see and change everything. Create the first administrator: from then on the console asks for a user name and password, "
             "and you are signed in at once.",
             "Şu anda konsola ulaşabilen herkes her şeyi görebilir ve değiştirebilir. İlk yöneticiyi oluşturun: O andan itibaren konsol kullanıcı adı ve parola ister, siz de hemen giriş yapmış olursunuz.")
    inner = (f'<div class="form-grid">{_field("name", t("User name", "Kullanıcı adı"), more=" maxlength=64 required")}{_field("full", t("Full name (optional)", "Ad soyad (isteğe bağlı)"), more=" maxlength=80")}'
             f'{_field("password", t(f"Password, at least {accounts.MIN_PASSWORD} characters", f"Parola, en az {accounts.MIN_PASSWORD} karakter"), kind="password", more=" required")}'
             f'{_field("again", t("Password again", "Parola, tekrar"), kind="password", more=" required")}</div>')
    back = t("Locked out? On the server: agentmirage users --db PATH passwd NAME", "Giremez olursanız sunucuda: agentmirage users --db YOL passwd AD")
    return _panel(t("Switch sign-in on", "Girişi aç"), f'<p class="note">{_e(text)}</p>{_warn(plain)}'
                  + _open(ctx, "first_admin", inner, _save(t("Create administrator and switch on", "Yöneticiyi oluştur ve girişi aç"))) + f'<p class="note">{_e(back)}</p>', "c12")


def _warn(plain: bool) -> str:
    return (f'<p class="note"><span class="chip warn">{t("not encrypted", "şifresiz")}</span> '
            + t("This page came over plain HTTP, so passwords would cross the network readable. Give the console a certificate (AGENTMIRAGE_TLS_CERT and AGENTMIRAGE_TLS_KEY) or put it behind HTTPS.",
                "Bu sayfa düz HTTP ile geldi; parolalar ağdan okunabilir biçimde geçer. Konsola sertifika verin (AGENTMIRAGE_TLS_CERT ve AGENTMIRAGE_TLS_KEY) ya da HTTPS arkasına alın.") + "</p>" if plain else "")


def _people(ctx: Ctx, d: dict[str, Any]) -> str:
    rows = []
    for u in sorted(d["users"], key=lambda u: u["name"].casefold()):
        rows.append(_person(ctx, u["name"], "local", u["full"], _names(d, u["groups"]), u["last"], u["on"], u["must"]))
    for key, o in sorted(d["outside"].items()):
        source, _, name = key.partition(":")
        rows.append(_person(ctx, name, source, o["full"], _names(d, o["groups"]), o["last"], o["on"], False))
    heads = (t("User", "Kullanıcı"), t("Signs in with", "Giriş yöntemi"), t("Permission groups", "Yetki grupları"), t("Last sign-in", "Son giriş"), t("On or off", "Açık/kapalı"), "")
    add = f'<div class="body rowact"><a class="btn" href="/users?edit=new#edit">{t("Add user", "Kullanıcı ekle")}</a></div>' if ctx.may("user_save") else ""
    note = t("People from LDAP and TACACS+ appear here after their first sign-in; their groups come from the directory each time.",
             "LDAP ve TACACS+ kullanıcıları ilk girişlerinden sonra burada görünür; grupları her girişte dizinden gelir.") if d["ldap"]["on"] or d["tacacs"]["on"] else ""
    return (f'<div class="scroll"><table><thead><tr>{"".join(f"<th>{h}</th>" for h in heads)}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>{add}'
            + (f'<p class="note">{note}</p>' if note else ""))


def _person(ctx: Ctx, name: str, source: str, full: str, groups: str, last: float, on: bool, must: bool) -> str:
    f = {"old": name, "source": source}
    me = ctx.who is not None and (ctx.who.name, ctx.who.source) == (name, source)
    edit = f'<a class="btn small" href="/users?{_e(urlencode({"edit": name}))}#edit">{t("Edit", "Düzenle")}</a>' if source == "local" and ctx.may("user_save") else ""
    # a directory user who is switched off stays listed: without the entry they could sign in again
    drop = "" if me or (source != "local" and not on) else form(ctx, "user_delete", t("Delete", "Sil"), fields=f, cls="btn small danger")
    flag = f' <span class="chip">{t("you", "siz")}</span>' if me else ""
    wait = f'<div class="sub">{t("has to choose a password", "parolasını belirleyecek")}</div>' if must else ""
    switch = f'<span class="chip on">{t("on", "açık")}</span>' if me else toggle(ctx, "user_switch", on, f, t("on", "açık"), t("off", "kapalı"))
    return (f'<tr><td><b>{_e(name)}</b>{flag}<div class="sub">{_e(full)}</div></td><td>{_e(source_name(source))}</td><td>{_e(groups)}</td>'
            f'<td>{_e(_ago(last, ctx.now)) if last else "—"}{wait}</td><td>{switch}</td><td><div class="rowact ends">{edit}{drop}</div></td></tr>')


def _user_form(ctx: Ctx, d: dict[str, Any], u: dict[str, Any] | None) -> str:
    v = u or {"name": "", "full": "", "groups": [], "must": True}
    top = ((_field("name", t("User name", "Kullanıcı adı"), more=" maxlength=64 required") if u is None else "")
           + _field("full", t("Full name (optional)", "Ad soyad (isteğe bağlı)"), v["full"], more=" maxlength=80")
           + _field("password", t("First password", "İlk parola") if u is None else t("New password", "Yeni parola"), kind="password",
                    hint=t(f"at least {accounts.MIN_PASSWORD} characters", f"en az {accounts.MIN_PASSWORD} karakter") if u is None else t("kept if left empty", "boş bırakılırsa korunur"),
                    more=" required" if u is None else ""))
    boxes = "".join(_tick("group", g["id"], g["id"] in v["groups"], g["name"], _summary(g)) for g in d["groups"])
    must = _tick("must", "1", u is None or v["must"], t("Has to choose a new password at the next sign-in", "Sonraki girişte yeni parola belirlesin"),
                 "" if u is None else t("Counts together with a new password above.", "Yukarıya yeni parola yazarsanız geçerlidir."))
    return _open(ctx, "user_save", f'<div class="form-grid">{top}</div><fieldset class="ticks"><legend>{t("Permission groups", "Yetki grupları")}</legend>{boxes}</fieldset>{must}',
                 _save() + f'<a class="btn" href="/users">{t("Cancel", "Vazgeç")}</a>', old=u["name"] if u else "")


def _summary(g: dict[str, Any]) -> str:
    if g["id"] == ADMINS:
        return t("sees and changes everything", "her şeyi görür ve değiştirir")
    names = {key: label for _, items in nav_groups() for key, _, label in items}
    manages, views = ([names[p] for p, v in g["pages"].items() if v == want and p in names] for want in (MANAGE, VIEW))
    return "; ".join(x for x in (t("manages: ", "yönetir: ") + ", ".join(manages) if manages else "", t("views: ", "görür: ") + ", ".join(views) if views else "") if x) or "—"


def _sessions(ctx: Ctx, rows: list[dict[str, Any]]) -> str:
    body = "".join(
        f'<tr><td>{_e(s["name"])}</td><td>{_e(source_name(s["source"]))}</td><td class="mono">{_e(s["ip"])}</td><td>{_e(_t(s["start"], "%d.%m.%Y %H:%M"))}</td><td>{_e(_ago(s["seen"], ctx.now))}</td>'
        f'<td><div class="rowact ends">{form(ctx, "session_end", t("Sign out", "Oturumu kapat"), fields={"sid": s["sid"]}, cls="btn small")}</div></td></tr>' for s in rows[:100])
    if not body:
        return _empty(t("Nobody is signed in.", "Açık oturum yok."))
    heads = (t("User", "Kullanıcı"), t("Signs in with", "Giriş yöntemi"), "IP", t("Since", "Başlangıç"), t("Last click", "Son işlem"), "")
    return f'<div class="scroll box"><table><thead><tr>{"".join(f"<th>{h}</th>" for h in heads)}</tr></thead><tbody>{body}</tbody></table></div>'


def _group_list(ctx: Ctx, d: dict[str, Any]) -> str:
    rows = []
    for g in d["groups"]:
        n = sum(g["id"] in u["groups"] for u in d["users"])
        links = ", ".join(x for x in (f"LDAP: {len(g['ldap'])}" if g["ldap"] else "", f"TACACS+: {len(g['tacacs'])}" if g["tacacs"] else "") if x)
        acts = (f'<a class="btn small" href="/users?{_e(urlencode({"view": "groups", "edit": g["id"]}))}#edit">{t("Edit", "Düzenle")}</a>' if ctx.may("group_save") else "")
        acts += form(ctx, "group_delete", t("Delete", "Sil"), fields={"id": g["id"]}, cls="btn small danger") if g["id"] != ADMINS else ""
        rows.append(f'<tr><td><b>{_e(g["name"])}</b></td><td>{_e(_summary(g))}</td><td class="num">{n}</td><td>{_e(links or "—")}</td><td><div class="rowact ends">{acts}</div></td></tr>')
    heads = (t("Group", "Grup"), t("Rights", "Yetkiler"), t("Local users", "Yerel kullanıcı"), t("Directory links", "Dizin eşlemesi"), "")
    add = f'<div class="body rowact"><a class="btn" href="/users?view=groups&amp;edit=new#edit">{t("Add group", "Grup ekle")}</a></div>' if ctx.may("group_save") else ""
    return f'<div class="scroll"><table><thead><tr>{"".join(f"<th>{h}</th>" for h in heads)}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>{add}'


def _group_form(ctx: Ctx, g: dict[str, Any] | None) -> str:
    v = g or {"id": "", "name": "", "pages": {}, "ldap": [], "tacacs": []}
    rows = ""
    if v["id"] != ADMINS:
        for head, items in nav_groups():
            rows += f'<tr class="part"><th colspan="4">{_e(head)}</th></tr>'
            for key, _, label in items:
                now = v["pages"].get(key, HIDDEN)

                def cell(level: int, key: str = key, now: int = now, label: str = label) -> str:
                    if level == MANAGE and key in accounts.VIEW_ONLY:
                        return "<td></td>"
                    return (f'<td><label class="pick"><input type="radio" name="p_{key}" value="{level}"{" checked" if now == level else ""} aria-label="{_e(label)}: {_e(level_name(level))}">'
                            f'<span>{_e(level_name(level))}</span></label></td>')
                extra = f'<div class="sub">{t("Whoever manages users can give themselves every right.", "Kullanıcıları yöneten kişi kendine her yetkiyi verebilir.")}</div>' if key == "users" else ""
                rows += f"<tr><td>{_e(label)}{extra}</td>{cell(HIDDEN)}{cell(VIEW)}{cell(MANAGE)}</tr>"
    matrix = f'<div class="scroll matrix"><table><tbody>{rows}</tbody></table></div>' if rows else f'<p class="muted small">{t("This group always sees and changes everything.", "Bu grup her zaman her şeyi görür ve değiştirir.")}</p>'
    links = (_area("ldap", t("LDAP groups that belong here, one DN per line", "Buraya girecek LDAP grupları, her satıra bir DN"), "\n".join(v["ldap"]), "CN=SOC,OU=Groups,DC=example,DC=com")
             + _area("tacacs", t("TACACS+ attributes that belong here, one per line", "Buraya girecek TACACS+ öznitelikleri, her satıra bir tane"), "\n".join(v["tacacs"]), "priv-lvl=15"))
    return _open(ctx, "group_save", f'<div class="form-grid">{_field("name", t("Name", "Ad"), v["name"], more=" maxlength=60 required")}</div>{matrix}<div class="form-grid links">{links}</div>',
                 _save() + f'<a class="btn" href="/users?view=groups">{t("Cancel", "Vazgeç")}</a>', id=v["id"])


def _unlinked(d: dict[str, Any], source: str) -> str:
    if not d[source]["on"] or any(g[source] for g in d["groups"]):
        return ""
    return (f'<p class="note"><span class="chip warn">{t("nobody gets in yet", "henüz kimse giremez")}</span> '
            + t("No permission group names an LDAP group or TACACS+ attribute. Add them under Permission groups.",
                "Hiçbir yetki grubunda LDAP grubu ya da TACACS+ özniteliği yazmıyor. Yetki grupları bölümünden ekleyin.") + "</p>")


def _ldap(ctx: Ctx, d: dict[str, Any]) -> str:
    c, fixed = d["ldap"], bool(env("LDAP_PASSWORD"))
    pw = t("from AGENTMIRAGE_LDAP_PASSWORD", "AGENTMIRAGE_LDAP_PASSWORD'dan alınıyor") if fixed else t("kept if left empty", "boş bırakılırsa korunur") if c["password"] else ""
    inner = (_tick("on", "1", c["on"], t("People may sign in with LDAP", "LDAP ile giriş yapılabilsin")) + '<div class="form-grid first">'
             + _select("kind", t("Directory", "Dizin"), c["kind"], [("ad", "Active Directory"), ("openldap", "OpenLDAP, 389 DS, FreeIPA")])
             + _field("hosts", t("Servers, in this order", "Sunucular, deneme sırasıyla"), ", ".join(c["hosts"]), hint="dc1.example.com, dc2.example.com", cls=" wide")
             + _select("security", t("Encryption", "Şifreleme"), c["security"], [("ldaps", "LDAPS (636)"), ("starttls", "STARTTLS (389)")])
             + _field("port", "Port", c["port"], "number", more=" min=1 max=65535")
             + _field("base", t("Search base", "Arama kökü"), c["base"], hint="DC=example,DC=com", cls=" wide")
             + _field("bind", t("Service account (DN)", "Servis hesabı (DN)"), c["bind"], hint="CN=agentmirage,OU=Service,DC=example,DC=com", cls=" wide")
             + _field("password", t("Its password", "Parolası"), kind="password", hint=pw, more=" disabled" if fixed else "")
             + _area("ca", t("CA certificate (PEM), if your directory uses a private one", "CA sertifikası (PEM), dizininiz özel CA kullanıyorsa"), c["ca"], "-----BEGIN CERTIFICATE-----") + "</div>")
    return (_unlinked(d, "ldap") + _open(ctx, "ldap_save", inner, _save())
            + f'<p class="note">{t("Connections are always encrypted and the certificate is always checked. The service account only needs to read users and groups.", "Bağlantı her zaman şifrelidir ve sertifika her zaman doğrulanır. Servis hesabına kullanıcıları ve grupları okuma izni yeter.")}</p>')


def _tacacs(ctx: Ctx, d: dict[str, Any]) -> str:
    c, fixed = d["tacacs"], bool(env("TACACS_SECRET"))
    pw = t("from AGENTMIRAGE_TACACS_SECRET", "AGENTMIRAGE_TACACS_SECRET'tan alınıyor") if fixed else t("kept if left empty", "boş bırakılırsa korunur") if c["secret"] else ""
    inner = (_tick("on", "1", c["on"], t("People may sign in with TACACS+", "TACACS+ ile giriş yapılabilsin")) + '<div class="form-grid first">'
             + _field("hosts", t("Servers, in this order", "Sunucular, deneme sırasıyla"), ", ".join(c["hosts"]), hint="tacacs1.example.com, tacacs2.example.com", cls=" wide")
             + _field("port", "Port", c["port"], "number", more=" min=1 max=65535")
             + _field("secret", t("Shared secret", "Ortak anahtar"), kind="password", hint=pw, more=" disabled" if fixed else "") + "</div>")
    return (_unlinked(d, "tacacs") + _open(ctx, "tacacs_save", inner, _save())
            + f'<p class="note">{t("TACACS+ hides passwords only weakly (MD5). Use it on a management network, and prefer LDAP where you have both.", "TACACS+ parolayı yalnız zayıf bir yöntemle (MD5) gizler. Yönetim ağında kullanın; ikisi de varsa LDAP seçin.")}</p>')


def _test(ctx: Ctx, source: str, r: dict[str, Any] | None) -> str:
    inner = (f'<div class="form-grid">{_field("name", t("User name", "Kullanıcı adı"), more=" required")}{_field("password", t("Password", "Parola"), kind="password", more=" required")}</div>')
    out = ""
    if r and r["source"] == source and ctx.now - r["at"] < 600:
        if not r["ok"]:
            out = f'<p class="note"><span class="chip off">{t("refused", "reddedildi")}</span> {_e(r["name"])}: {_e(r["reason"] or t("the user name or the password is wrong", "kullanıcı adı ya da parola yanlış"))}</p>'
        else:
            verdict = (t("would get: ", "alacağı yetki grubu: ") + ", ".join(r["groups"]) if r["groups"] else t("password right, but no permission group matches", "parola doğru, ama eşleşen yetki grubu yok"))
            found = "".join(f'<li class="mono">{_e(x)}</li>' for x in r["found"]) or f'<li>{t("nothing", "hiçbir şey")}</li>'
            out = (f'<p class="note"><span class="chip {"on" if r["groups"] else "warn"}">{t("password right", "parola doğru")}</span> {_e(r["name"])}, {_e(verdict)}</p>'
                   f'<div class="note">{t("The directory answered with:", "Dizinin döndürdükleri:")}<ul>{found}</ul></div>')
    return _open(ctx, "directory_test", inner, _save(t("Test", "Dene")), source=source) + out + (
        f'<p class="note">{t("Tries the saved settings; nobody is signed in and the password is not kept.", "Kaydedilmiş ayarları dener; oturum açılmaz, parola saklanmaz.")}</p>')


def _rules(ctx: Ctx, d: dict[str, Any]) -> str:
    inner = f'<div class="form-grid">{_select("idle", t("Sign out after this long without a click", "İşlem yapılmazsa oturum kapansın"), d["idle"], [(m, t(f"{m} minutes", f"{m} dakika") if m < 60 else t(f"{m // 60} h", f"{m // 60} saat")) for m in accounts.IDLE])}</div>'
    facts = [t("A session ends after 12 hours in any case, and when AgentMirage restarts.", "Oturum her durumda 12 saat sonra ve AgentMirage yeniden başlayınca kapanır."),
             t("After five wrong passwords from one address, that user name waits 15 minutes there.", "Bir adresten beş yanlış paroladan sonra o kullanıcı adı oradan 15 dakika deneme yapamaz."),
             t(f"Passwords have at least {accounts.MIN_PASSWORD} characters and are stored as scrypt hashes.", f"Parolalar en az {accounts.MIN_PASSWORD} karakterdir ve scrypt özeti olarak saklanır."),
             t("Local accounts always work, also when the directory does not answer.", "Yerel hesaplar, dizin yanıt vermediğinde de çalışır.")]
    return _open(ctx, "login_rules", inner, _save()) + '<ul class="note facts">' + "".join(f"<li>{_e(x)}</li>" for x in facts) + "</ul>"


def _off(ctx: Ctx) -> str:
    button = form(ctx, "login_off", t("Switch sign-in off", "Girişi kapat"), cls="btn danger")
    return (f'<p class="note">{t("Everybody who reaches the console could then see and change everything. Users and groups are kept.", "Bu durumda konsola ulaşan herkes her şeyi görebilir ve değiştirebilir. Kullanıcılar ve gruplar silinmez.")}</p>'
            f'<div class="body">{button}</div>')


def users_page(ctx: Ctx, d: dict[str, Any], sessions: list[dict[str, Any]], tested: dict[str, Any] | None, plain: bool) -> str:
    title, sub = t("Users", "Kullanıcı yönetimi"), t("Who may sign in, and what they see and change", "Kimler girebilir, neyi görür ve değiştirir")
    if not d["login"]:
        return shell(ctx, "users", title, sub, f'<div class="grid">{_first(ctx, plain)}</div>', ranges_on=False)
    view = ctx.query.get("view", "users")
    view = view if view in VIEWS else "users"
    names = {"users": t("Users", "Kullanıcılar"), "groups": t("Permission groups", "Yetki grupları"), "ldap": "LDAP", "tacacs": "TACACS+", "rules": t("Sign-in rules", "Giriş kuralları")}
    tabs = "".join(f'<a href="/users{"" if k == "users" else "?view=" + k}"{" aria-current=page" if k == view else ""}>{_e(lab)}</a>' for k, lab in names.items())
    edit, panels = ctx.query.get("edit", ""), []
    if view == "users":
        panels.append(_panel(t("People", "Kişiler"), _people(ctx, d), "c12"))
        u = accounts.local_user(d, edit)
        if u or edit == "new":
            head = t("Edit: ", "Düzenle: ") + u["name"] if u else t("New user", "Yeni kullanıcı")
            panels.append(f'<div id="edit" class="c12">{_panel(head, _user_form(ctx, d, u), "")}</div>')
        panels.append(_panel(t("Open sessions", "Açık oturumlar"), _sessions(ctx, sessions), "c12"))
    elif view == "groups":
        panels.append(_panel(t("Groups and rights", "Gruplar ve yetkiler"), _group_list(ctx, d), "c12"))
        g = next((g for g in d["groups"] if g["id"] == edit), None)
        if g or edit == "new":
            head = t("Edit: ", "Düzenle: ") + g["name"] if g else t("New group", "Yeni grup")
            panels.append(f'<div id="edit" class="c12">{_panel(head, _group_form(ctx, g), "")}</div>')
    elif view in ("ldap", "tacacs"):
        panels.append(_panel(t("Connection", "Bağlantı"), _ldap(ctx, d) if view == "ldap" else _tacacs(ctx, d), "c12"))
        if d[view]["hosts"]:
            panels.append(_panel(t("Try a sign-in", "Girişi dene"), _test(ctx, view, tested), "c12"))
    else:
        panels += [_panel(t("Sessions and passwords", "Oturum ve parola"), _rules(ctx, d), "c12"), _panel(t("Switch off", "Kapat"), _off(ctx), "c12")]
    warn = f'<div class="flash">{_warn(plain)}</div>' if plain else ""
    body = f'<div class="rp-bar views"><nav class="tabs" aria-label="{_e(title)}">{tabs}</nav></div>{warn}' + "".join(f'<div class="grid">{p}</div>' for p in panels)
    return shell(ctx, "users", title, sub, body, ranges_on=False)


# ---------------------------------------------------------------------------------------------- the access log

def _what(ctx_names: dict[str, str], r: dict[str, Any]) -> str:
    from .pages import _change
    if r["kind"] in ("login", "logout"):
        return "—"
    if r["what"].startswith("/"):
        return f'<span class="mono">{_e(r["what"])}</span>'
    return _e(ctx_names.get(r["what"]) or _change(r["what"]))


def action_names() -> dict[str, str]:
    return {"user_save": t("User saved", "Kullanıcı kaydı"), "user_switch": t("User switched on or off", "Kullanıcı açma/kapama"), "user_delete": t("User deleted", "Kullanıcı silme"),
            "group_save": t("Permission group saved", "Yetki grubu kaydı"), "group_delete": t("Permission group deleted", "Yetki grubu silme"), "ldap_save": t("LDAP settings", "LDAP ayarları"),
            "tacacs_save": t("TACACS+ settings", "TACACS+ ayarları"), "directory_test": t("Sign-in test", "Giriş denemesi"), "login_rules": t("Sign-in rules", "Giriş kuralları"),
            "login_off": t("Sign-in switched off", "Giriş kapatıldı"), "session_end": t("Session ended", "Oturum kapatma"), "password": t("Own password", "Kendi parolası"),
            "access_log": t("Access log settings", "Erişim günlüğü ayarları"), "access_test": t("Access log test", "Erişim günlüğü denemesi"), "channel_save": t("Notification channel", "Bildirim kanalı"),
            "channel_switch": t("Notification channel switched", "Bildirim kanalı açma/kapama"), "channel_delete": t("Notification channel deleted", "Bildirim kanalı silme"),
            "channel_test": t("Notification test", "Bildirim denemesi"), "report_now": t("Report sent", "Rapor gönderme"), "syslog_test": t("Syslog test", "Syslog denemesi"),
            "webhook_test": t("Webhook test", "Webhook denemesi"), "feed_run": t("Feed scan", "Kaynak taraması")}


def access_page(ctx: Ctx, rows: list[dict[str, Any]], total: int, page: int, per: int, users: list[str], d: dict[str, Any], target: str) -> str:
    q, names = ctx.query, action_names()

    def pick(name: str, label: str, options: list[tuple[str, str]]) -> str:
        return (f'<select name="{name}" aria-label="{_e(label)}"><option value="">{_e(label)}</option>'
                + "".join(f'<option value="{_e(v)}"{" selected" if q.get(name) == v else ""}>{_e(lab)}</option>' for v, lab in options) + "</select>")
    search = (f'<form method="get" action="/access-log" class="body rowact"><input type="hidden" name="hours" value="{ctx.hours}">'
              f'<input type="search" name="q" value="{_e(q.get("q", ""))}" placeholder="{t("User, IP, page or detail", "Kullanıcı, IP, sayfa ya da ayrıntı")}" size="30">'
              + pick("user", t("All users", "Bütün kullanıcılar"), [(u, u) for u in users]) + pick("kind", t("All entries", "Bütün kayıtlar"), [(k, access.kind_name(k)) for k in access.KINDS])
              + pick("ok", t("Any result", "Bütün sonuçlar"), [("0", t("refused only", "yalnız reddedilen"))])
              + f'<button class="btn primary" type="submit">{t("Search", "Ara")}</button></form>')
    keep = _e(urlencode({k: q[k] for k in ("q", "user", "kind", "ok") if q.get(k)} | {"hours": ctx.hours}))
    out = (f'<div class="rowact"><a class="btn small" href="/access-log/export.csv?{keep}">CSV</a><a class="btn small" href="/access-log/export.jsonl?{keep}">JSONL</a></div>')
    body = "".join(
        f'<tr><td class="time">{_e(_t(r["ts"], "%d.%m.%Y %H:%M:%S"))}</td><td><b>{_e(r["user"] or "—")}</b><div class="sub">{_e(source_name(r["source"]) if r["source"] else "")}</div></td>'
        f'<td class="mono">{_e(r["ip"])}</td><td>{_e(access.kind_name(r["kind"]))}</td><td>{_what(names, r)}</td><td class="wrap">{_e(r["detail"])}</td>'
        f'<td><span class="chip {"on" if r["ok"] else "off"}">{t("done", "tamam") if r["ok"] else t("refused", "reddedildi")}</span></td></tr>' for r in rows)
    heads = (t("Time", "Zaman"), t("User", "Kullanıcı"), "IP", t("Entry", "Kayıt"), t("What", "Ne"), t("Detail", "Ayrıntı"), t("Result", "Sonuç"))
    table = (f'<div class="scroll"><table class="feed"><thead><tr>{"".join(f"<th>{h}</th>" for h in heads)}</tr></thead><tbody>{body}</tbody></table></div>' if body else
             _empty(t("No entries in this range.", "Bu aralıkta kayıt yok.")))
    pager = ""
    if total > per:
        last = (total + per - 1) // per
        pager = (f'<div class="body rowact"><span class="muted small">{t(f"Page {page} of {last}", f"Sayfa {page} / {last}")}</span>'
                 + (f'<a class="btn small" href="{_e(ctx.here(page=page - 1))}">{t("Newer", "Daha yeni")}</a>' if page > 1 else "")
                 + (f'<a class="btn small" href="{_e(ctx.here(page=page + 1))}">{t("Older", "Daha eski")}</a>' if page < last else "") + "</div>")
    siem = _open(ctx, "access_log", '<div class="form-grid">' + _select("siem", t("Send to the SIEM", "SIEM'e gönder"), d["siem"], [
        ("off", t("nothing", "gönderme")), ("changes", t("all but opened pages", "sayfa açma dışında hepsi")), ("all", t("everything", "hepsi"))])
        + _select("keep", t("Keep here for", "Burada sakla"), d["keep"], [(n, t(f"{n} days", f"{n} gün")) for n in (90, 180, 365, 730)]) + "</div>", _save())
    note = (t(f"Goes to {target}, as it happens, in the format set on the Settings page.", f"{target} hedefine, anında, Ayarlar sayfasındaki biçimle gider.") if target else
            t("No syslog target is set. Set it on the Settings page first.", "Syslog hedefi ayarlanmamış. Önce Ayarlar sayfasında ayarlayın."))
    test = form(ctx, "access_test", t("Send test entry", "Deneme kaydı gönder"), cls="btn small") if target else ""
    login = "" if d["login"] else f'<div class="flash">{t("Sign-in is off, so entries carry no user name.", "Giriş kapalı olduğu için kayıtlarda kullanıcı adı yok.")} <a href="/users">{t("Switch it on", "Girişi aç")}</a></div>'
    return shell(ctx, "access", t("Access log", "Erişim günlüğü"), t("Who signed in, opened, changed and tried what", "Kim girdi, neyi açtı, değiştirdi ve denedi"), (
        f'{login}<div class="grid">{_panel(t("Entries", "Kayıtlar"), search + table + pager, "c12", t(f"{total} entries", f"{total} kayıt"), out)}</div>'
        f'<div class="grid">{_panel(t("SIEM and storage", "SIEM ve saklama"), siem + f"""<div class="body rowact"><span class="muted small">{_e(note)}</span>{test}</div>""", "c12")}</div>'))
