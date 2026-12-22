"""The console's door: sign-in and sign-out, which page and which change a user may use, and the access log of it all.

``guard`` runs before every request. While the console has no sign-in it lets everybody pass, as before; changes are logged with the address only. With
sign-in on, a request needs a session cookie (or ``AGENTMIRAGE_ADMIN_TOKEN``, for scripts), its page has to be visible to
the user, and a change has to be one that the user's groups may make. Paths that nobody assigned to a page are refused.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import re
import ssl
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from aiohttp import web

from . import access, accounts, directory, syslog_out, users_page
from .accounts import Who
from .i18n import t

log = logging.getLogger("agentmirage.gate")
COOKIE = "am_session"
# where the signed-in user is kept on the request; the typed key came with aiohttp 3.14
WHO: Any = web.RequestKey("who", object) if hasattr(web, "RequestKey") else "agentmirage.who"
OPEN = ("/healthz", "/metrics")                      # and /feed/: machines, with tokens of their own
PAGE_OF = {"": "overview", "api": "overview", "events": "events", "clients": "clients", "client": "clients", "campaigns": "campaigns", "visitors": "visitors",
           "report": "report", "rules": "rules", "bots": "bots", "proposals": "proposals", "game": "game", "kb": "kb", "notifications": "notifications",
           "settings": "settings", "users": "users", "access-log": "access"}
HOME = {"overview": "/", "access": "/access-log"}
OWN_ACTIONS = ("first_admin", "user_save", "user_switch", "user_delete", "group_save", "group_delete", "ldap_save", "tacacs_save", "directory_test",
               "login_rules", "login_off", "session_end", "access_log", "access_test")


def safe_next(path: str) -> str:
    """A path of this console, or its start page."""
    return path if re.fullmatch(r"/(?![/\\])[^\\\x00-\x20]{0,500}", path) else "/"


def _of_response(exc: web.HTTPException) -> str:
    return (parse_qs(urlsplit(exc.headers.get("Location", "")).query).get("msg") or [""])[0]


class Gate:
    def __init__(self, data: Path, token: str, syslog: Any, token_ok: Any, same_origin: Any, headers: dict[str, str]):
        """``syslog``: gives the syslog target in force; ``token_ok(request)``: whether the request carries the admin token."""
        self.store = accounts.Store(data / accounts.FILE_NAME)
        self.sessions, self.throttle = accounts.Sessions(), accounts.Throttle()
        self.log = access.Log(data / access.FILE_NAME, self._forward)
        self.sender = syslog_out.SyslogSender()
        self._syslog, self._token, self._token_ok, self._same_origin, self._headers = syslog, token, token_ok, same_origin, headers
        self._slots = asyncio.Semaphore(4)
        self._sent = "off"
        self.tested: dict[str, dict[str, Any]] = {}          # results of a directory test, by who asked

    # ------------------------------------------------------------------------------------ the access log

    def _forward(self, rec: dict[str, Any]) -> None:
        now = self.store.load()["siem"]
        # the entry about switching this off still goes out: the SIEM should not simply fall silent
        mode, self._sent = self._sent if now == "off" else now, now
        if mode == "all" or (mode == "changes" and rec["kind"] != "view"):
            self.sender.configure(self._syslog())
            self.sender.emit_audit(rec)

    def note(self, request: web.Request, kind: str, what: str, detail: str = "", ok: bool = True, who: Who | None = None, name: str = "", source: str = "") -> None:
        who = who or request.get(WHO)
        try:
            self.log.add(kind, what, user=who.name if who else name, source=who.source if who else source, ip=request.remote or "", detail=detail, ok=ok)
            self.log.prune(self.store.load()["keep"], time.time())
        except Exception:                  # a full disk must not lock the console
            log.exception("access log failed")

    # ------------------------------------------------------------------------------------ before every request

    async def guard(self, request: web.Request, handler: Any) -> web.StreamResponse:
        path = request.path
        if path in OPEN or path.startswith("/feed/"):
            return await handler(request)
        try:
            d = self.store.load()
        except accounts.Broken as exc:
            log.error("accounts.json cannot be read: %s", exc)
            return web.Response(status=503, text="The console is locked: accounts.json cannot be read. See the admin log.\n")
        request[WHO] = None
        if not d["login"]:
            if self._token and not self._token_ok(request):
                return web.Response(status=401, text="Authentication required.\n", headers={"WWW-Authenticate": 'Basic realm="AgentMirage"', "Cache-Control": "no-store"})
            if path in ("/login", "/logout", "/account"):
                raise web.HTTPSeeOther("/")
            if path == "/action" and str((await request.post()).get("do", "")) in OWN_ACTIONS[1:-2]:
                return web.Response(status=403, text="Switch sign-in on first.\n")
            return await self._run(request, handler, None)
        if path == "/login":
            return await handler(request)
        now, auto = time.time(), request.query.get("auto") == "1"
        who = self.sessions.who(request.cookies.get(COOKIE, ""), d, now, touch=not auto)
        if who is None and self._token and self._token_ok(request):
            who = Who("token", "token", admin=True)
        if who is None:
            if request.method == "GET" and "text/html" in request.headers.get("Accept", "text/html"):
                back = path + ("?" + urlencode({k: v for k, v in request.query.items() if k not in ("auto", "msg")}) if request.query else "")
                raise web.HTTPSeeOther("/login" + ("?" + urlencode({"next": back}) if back not in ("/", "/?") else ""))
            if request.method == "POST":
                raise web.HTTPSeeOther("/login")
            return web.Response(status=401, text="Sign in first.\n", headers={"Cache-Control": "no-store"})
        request[WHO] = who
        if path in ("/account", "/logout"):
            return await handler(request)
        if who.must:
            raise web.HTTPSeeOther("/account")
        if path == "/action":
            form = await request.post()
            do = str(form.get("do", ""))
            if not who.may(do):
                self.note(request, "denied", do, access.of_form(form), False)
                return self._denied(request, who)
            return await self._run(request, handler, who)
        page = PAGE_OF.get(path.split("/")[1])
        if page is None or not who.sees(page):
            if path == "/":
                first = next((p for p in accounts.PAGES if who.sees(p)), None)
                if first:
                    raise web.HTTPSeeOther(HOME.get(first, "/" + first))
            if page is not None:
                self.note(request, "denied", path, "", False)
            return self._denied(request, who)
        return await self._run(request, handler, who)

    def _denied(self, request: web.Request, who: Who) -> web.Response:
        return web.Response(status=403, text=users_page.denied_page(who), content_type="text/html", headers=self._headers)

    async def _run(self, request: web.Request, handler: Any, who: Who | None) -> web.StreamResponse:
        path = request.path
        if request.method == "POST":
            form = await request.post()
            do, detail = str(form.get("do", "")), access.of_form(form)
            try:
                r = await handler(request)
            except web.HTTPSeeOther as exc:
                if do != "first_admin":                          # noted as the sign-in it is
                    self.note(request, "change", do, detail, not _of_response(exc).startswith("!"))
                raise
            except web.HTTPForbidden:
                self.note(request, "denied", do, detail, False)
                raise
            return r
        r = await handler(request)
        query = urlencode([(k, v[:100]) for k, v in request.query.items() if k not in ("msg", "auto", "token") and v])
        if path.startswith(("/events/export", "/access-log/export", "/report/")):
            self.note(request, "export", path, query, r.status < 400)
        elif who and r.status < 400 and request.query.get("auto") != "1":
            try:
                self.log.view(who.sid or who.source, path, query, time.time(), user=who.name, source=who.source, ip=request.remote or "")
            except Exception:
                log.exception("access log failed")
        return r

    # ------------------------------------------------------------------------------------ signing in

    async def _slow(self, fn: Any, *args: Any) -> Any:
        async with self._slots:
            return await asyncio.get_running_loop().run_in_executor(None, fn, *args)

    async def check(self, name: str, password: str, ip: str) -> tuple[str, str, list[str], str]:
        """(name, source, permission groups, reason). No groups: not let in, and the reason is for the log."""
        d = self.store.load()
        u = accounts.local_user(d, name)
        if u:
            right = await self._slow(accounts.check_password, password, u["hash"])
            if not right or not u["on"]:
                return u["name"], "local", [], "wrong password" if not right else "switched off"
            return u["name"], "local", u["groups"], ""
        sources = [s for s in ("ldap", "tacacs") if d[s]["on"]]
        if not sources or not name.isprintable():
            await self._slow(accounts.check_password, password, "")          # as slow as for a user who exists
            return name, "", [], "unknown user"
        reasons = []
        for source in sources:
            a = await self._slow(directory.login, source, d, name, password, ip)
            if not a.ok:
                reasons.append(f"{source}: {a.reason or 'refused'}")
                continue
            groups = directory.groups_for(source, d, a)
            key = f"{source}:{a.name}"
            if not groups:
                return a.name, source, [], "no permission group"
            if not d["outside"].get(key, {"on": True})["on"]:
                return a.name, source, [], "switched off"

            def seen(d: dict[str, Any], key: str = key, a: directory.Answer = a, groups: list[str] = groups) -> None:
                d["outside"][key] = {"full": a.full[:80], "last": time.time(), "on": True, "groups": groups}
                while len(d["outside"]) > 1000:
                    del d["outside"][min(d["outside"], key=lambda k: d["outside"][k]["last"])]
            self.store.change(seen)
            return a.name, source, groups, ""
        return name, "", [], "; ".join(reasons)

    def _cookie(self, request: web.Request, r: web.HTTPException, name: str, source: str, groups: list[str]) -> None:
        d, now = self.store.load(), time.time()
        changed = 0
        if source == "local":
            changed = accounts.local_user(d, name)["changed"]
        secure = request.scheme == "https" or request.headers.get("X-Forwarded-Proto", "").lower() == "https"
        r.set_cookie(COOKIE, self.sessions.start(name, source, groups, request.remote or "", changed, now), path="/", httponly=True, secure=secure, samesite="Lax")

    async def login_view(self, request: web.Request) -> web.Response:
        if self.sessions.who(request.cookies.get(COOKIE, ""), self.store.load(), time.time()):
            raise web.HTTPSeeOther(safe_next(request.query.get("next", "/")))
        return self._login_page(request, "", safe_next(request.query.get("next", "/")))

    def _login_page(self, request: web.Request, error: str, back: str, name: str = "", status: int = 200) -> web.Response:
        return web.Response(status=status, text=users_page.login_page(error, back, name, self._plain(request)), content_type="text/html", headers=self._headers)

    @staticmethod
    def _plain(request: web.Request) -> bool:
        """The password would cross a network unencrypted."""
        return (request.scheme != "https" and request.headers.get("X-Forwarded-Proto", "").lower() != "https"
                and (request.host or "").rsplit(":", 1)[0] not in ("localhost", "127.0.0.1", "[::1]"))

    async def login_post(self, request: web.Request) -> web.Response:
        if not self._same_origin(request):
            raise web.HTTPForbidden(text="Sign in from the console's own page.\n")
        form = await request.post()
        name, password = str(form.get("name", "")).strip()[:64], str(form.get("password", ""))[:500]
        back, ip, now = safe_next(str(form.get("next", "/"))), request.remote or "", time.time()
        if not name or not password:
            return self._login_page(request, t("Enter your user name and password.", "Kullanıcı adınızı ve parolanızı girin."), back, name, 400)
        if self.throttle.blocked(ip, name, now):
            self.note(request, "login", "login", "too many tries", False, name=name)
            return self._login_page(request, t("Too many tries. Wait 15 minutes.", "Çok fazla deneme yapıldı. 15 dakika bekleyin."), back, name, 429)
        self.throttle.failed(ip, name, now)              # counted before the slow check, so parallel tries count too
        real, source, groups, reason = await self.check(name, password, ip)
        if not groups:
            self.note(request, "login", "login", reason, False, name=real, source=source)
            known = reason == "no permission group"
            return self._login_page(request, t("Your account has no permission group. Ask an administrator.", "Hesabınız hiçbir yetki grubunda değil. Yöneticinize başvurun.") if known else
                                    t("The user name or the password is wrong.", "Kullanıcı adı ya da parola yanlış."), back, name, 403 if known else 401)
        self.throttle.worked(ip, name)
        if source == "local":
            self.store.change(lambda d: accounts.local_user(d, real).update(last=now))
        self.note(request, "login", "login", "", name=real, source=source)
        self.sessions.end(request.cookies.get(COOKIE, ""))
        r = web.HTTPSeeOther(back)
        self._cookie(request, r, real, source, groups)
        raise r

    async def logout(self, request: web.Request) -> web.Response:
        if self._same_origin(request):
            self.note(request, "logout", "logout")
            self.sessions.end(request.cookies.get(COOKIE, ""))
        r = web.HTTPSeeOther("/login")
        r.del_cookie(COOKIE, path="/")
        raise r

    async def account_view(self, request: web.Request, ctx: Any) -> web.Response:
        d, who = self.store.load(), request[WHO]
        return web.Response(text=users_page.account_page(ctx, who, d), content_type="text/html", headers=self._headers)

    async def account_post(self, request: web.Request) -> web.Response:
        if not self._same_origin(request):
            raise web.HTTPForbidden(text="Change your password on the console's own page.\n")
        who, form, ip, now = request[WHO], await request.post(), request.remote or "", time.time()

        def back(msg: str) -> web.HTTPSeeOther:
            return web.HTTPSeeOther("/account?" + urlencode({"msg": msg}))
        if who.source != "local":
            raise back("!" + t("Your password is managed in the directory.", "Parolanız dizin sunucusunda yönetilir."))
        old, new = str(form.get("password", ""))[:500], str(form.get("new", ""))[:500]
        u = accounts.local_user(self.store.load(), who.name)
        if self.throttle.blocked(ip, who.name, now):
            raise back("!" + t("Too many tries. Wait 15 minutes.", "Çok fazla deneme yapıldı. 15 dakika bekleyin."))
        self.throttle.failed(ip, who.name, now)
        if not await self._slow(accounts.check_password, old, u["hash"]):
            self.note(request, "change", "password", "wrong current password", False)
            raise back("!" + t("The current password is wrong.", "Mevcut parola yanlış."))
        self.throttle.worked(ip, who.name)
        try:
            if new != str(form.get("again", ""))[:500]:
                raise ValueError(t("The two new passwords differ.", "Yeni parolalar birbirinden farklı."))
            if new == old:
                raise ValueError(t("Choose a password that is new.", "Eskisinden farklı bir parola seçin."))
            accounts.good_password(new, who.name)
        except ValueError as exc:
            raise back("!" + str(exc)) from None
        hashed = await self._slow(accounts.hash_password, new)
        self.store.change(lambda d: accounts.local_user(d, who.name).update(hash=hashed, changed=now, must=False))
        self.note(request, "change", "password")
        self.sessions.end_user(who.name, "local")
        r = web.HTTPSeeOther("/?" + urlencode({"msg": t("Your password is changed. Other browsers were signed out.", "Parolanız değişti. Diğer tarayıcılardaki oturumlar kapatıldı.")}))
        self._cookie(request, r, who.name, "local", [])
        raise r

    # ------------------------------------------------------------------------------------ the forms of the Users and Access log pages

    async def action(self, request: web.Request, do: str, form: Any, st: Any, back: str) -> web.HTTPException:
        """Do one of ``OWN_ACTIONS``; returns the redirect with the message."""
        def to(msg: str, path: str = back) -> web.HTTPSeeOther:
            return web.HTTPSeeOther(path + ("&" if "?" in path else "?") + urlencode({"msg": msg}))
        who, now = request[WHO], time.time()
        by = f"{who.name} ({request.remote})" if who else request.remote or "?"
        if do == "session_end":
            gone = self.sessions.end_short(str(form.get("sid", "")))
            return to(t(f"{gone} is signed out.", f"{gone} oturumu kapatıldı.") if gone else "!" + t("This session has ended already.", "Bu oturum zaten kapanmış."))
        if do == "access_test":
            cfg = self._syslog()
            if not cfg.enabled:
                return to("!" + t("Set the syslog target on the Settings page first.", "Önce Ayarlar sayfasında syslog hedefini ayarlayın."))
            self.sender.configure(cfg)
            ok = self.sender.emit_audit({"ts": now, "user": who.name if who else "", "source": who.source if who else "", "ip": request.remote or "", "kind": "view", "what": "test", "detail": "", "ok": True})
            return to(t(f"Test entry sent to {cfg.host}:{cfg.port}.", f"Deneme kaydı {cfg.host}:{cfg.port} adresine gönderildi.") if ok else
                      "!" + t("The syslog target does not answer; wait half a minute.", "Syslog hedefi yanıt vermiyor; yarım dakika bekleyin."))
        if do == "directory_test":
            source = "tacacs" if form.get("source") == "tacacs" else "ldap"
            d, name = self.store.load(), str(form.get("name", "")).strip()[:64]
            a = await self._slow(directory.login, source, d, name, str(form.get("password", ""))[:500], request.remote or "")
            names = {g["id"]: g["name"] for g in d["groups"]}
            self.tested[who.name if who else ""] = {"source": source, "name": a.name or name, "at": now, "ok": a.ok, "reason": a.reason, "found": a.groups[:100],
                                                   "groups": [names[g] for g in directory.groups_for(source, d, a)] if a.ok else []}
            return to("" if a.ok else "!" + (a.reason or t("The user name or the password was refused.", "Kullanıcı adı ya da parola reddedildi.")))
        hashed = ""
        try:
            if do == "first_admin" or (do == "user_save" and form.get("password")):
                pw, name = str(form.get("password", "")), str(form.get("name") or form.get("old") or "").strip()
                if do == "first_admin" and pw != str(form.get("again", "")):
                    raise ValueError(t("The two passwords differ.", "Parolalar birbirinden farklı."))
                accounts.good_password(pw, name)
                hashed = await self._slow(accounts.hash_password, pw)
            if do in ("ldap_save", "tacacs_save", "access_log"):
                msg, note = self.store.change(lambda d: _settings(do, form, d))
            else:
                msg, note = self.store.change(lambda d: accounts.apply(do, form, d, hashed, now))
        except ValueError as exc:
            return to("!" + str(exc))
        except accounts.Broken:
            return to("!" + t("The accounts cannot be read.", "Hesaplar okunamıyor."))
        st.note({"ldap_save": "ldap", "tacacs_save": "tacacs", "access_log": "access_log"}.get(do, "accounts"), note, by, now)
        if do == "first_admin":
            r = to(msg, "/users")
            self._cookie(request, r, note, "local", [])
            self.note(request, "login", "login", "first administrator created, sign-in switched on", name=note, source="local")
            return r
        if do in ("user_save", "group_save"):
            back = "/users?view=groups" if do == "group_save" else "/users"
            return to(msg, back)
        return to(msg)


def _settings(do: str, form: Any, d: dict[str, Any]) -> tuple[str, str]:
    """The sign-in methods and the access log's settings."""
    def text(name: str, limit: int = 300) -> str:
        return str(form.get(name, "")).strip()[:limit]
    if do == "access_log":
        if text("siem") not in ("off", "changes", "all") or text("keep") not in ("90", "180", "365", "730"):
            raise ValueError(t("Unknown value.", "Bilinmeyen değer."))
        d["siem"], d["keep"] = text("siem"), int(text("keep"))
        return t("Saved.", "Kaydedildi."), f"SIEM {d['siem']}, {d['keep']} days"
    old = d["ldap" if do == "ldap_save" else "tacacs"]
    hosts = [x for x in re.split(r"[\s,;]+", text("hosts", 1000)) if x]
    on = "on" in form
    if (on and not hosts) or len(hosts) > 5 or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.:-]{0,253}[A-Za-z0-9])?", h) for h in hosts):
        raise ValueError(t("Enter one to five server names.", "Bir ile beş arasında sunucu adı girin."))
    try:
        port = int(text("port"))
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        raise ValueError(t("Port must be between 1 and 65535.", "Port 1 ile 65535 arasında olmalı."))
    if do == "tacacs_save":
        # a kept secret goes only to the servers it was typed for
        secret = str(form.get("secret", ""))[:200] or (old["secret"] if set(hosts) <= set(old["hosts"]) else "")
        if on and not (secret or directory.tacacs_secret({"secret": ""})):
            raise ValueError(t("Enter the shared secret.", "Ortak anahtarı girin."))
        old.update(on=on, hosts=hosts, port=port, secret=secret)
        return t("TACACS+ saved.", "TACACS+ ayarları kaydedildi."), f"{'on' if on else 'off'} {', '.join(hosts)}:{port}"
    ca, base, bind = str(form.get("ca", ""))[:100_000].replace("\r", "").strip(), text("base", 500), text("bind", 500)
    if ca:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cadata=ca)
            if "PRIVATE KEY" in ca:
                raise ValueError
        except (ssl.SSLError, ValueError):
            raise ValueError(t("The CA certificate is not readable. Paste it in PEM form, without a private key.",
                               "CA sertifikası okunamadı. PEM biçiminde, özel anahtar olmadan yapıştırın.")) from None
    if on and "=" not in base:
        raise ValueError(t("Enter the search base as a DN, such as DC=example,DC=com.", "Arama kökünü DN olarak girin; örneğin DC=example,DC=com."))
    if text("kind") not in directory.KINDS or text("security") not in ("ldaps", "starttls"):
        raise ValueError(t("Unknown value.", "Bilinmeyen değer."))
    password = str(form.get("password", ""))[:200] or (old["password"] if set(hosts) <= set(old["hosts"]) and hmac.compare_digest(bind.encode(), old["bind"].encode()) else "")
    old.update(on=on, kind=text("kind"), hosts=hosts, port=port, security=text("security"), ca=ca, base=base, bind=bind, password=password)
    return t("LDAP saved.", "LDAP ayarları kaydedildi."), f"{'on' if on else 'off'} {', '.join(hosts)}:{port}"
