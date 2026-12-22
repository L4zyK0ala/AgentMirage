"""Who may use the console: local users, permission groups, sign-in settings and sessions.

``accounts.json`` next to the database (readable by its owner only) holds it all. Without the file, or until the first administrator is
created, the console has no sign-in, as before. A file that is there but cannot be read locks the console instead of opening it.

A permission group gives each page of the console one of three levels: hidden, view, manage. A user has the highest level of all
their groups. Every change the console can make belongs to one or more pages (``ACTIONS``); a change that is not listed there is
refused, except for administrators. Users from LDAP or TACACS+ (directory.py) have no password here; their groups are looked up at every
sign-in. Local accounts always work, so a dead directory server locks nobody out for good.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .i18n import t

FILE_NAME = "accounts.json"
HIDDEN, VIEW, MANAGE = 0, 1, 2
ADMINS = "admins"            # the group that may do everything; it cannot be changed or deleted
PAGES = ("overview", "events", "clients", "campaigns", "visitors", "report", "rules", "bots", "proposals", "game", "kb", "notifications", "settings", "users", "access")
VIEW_ONLY = ("overview", "events", "report", "kb", "access")          # nothing on these pages changes anything
ACTIONS: dict[str, tuple[str, ...]] = {
    "mode": ("settings",), "allow_add": ("settings", "clients"), "allow_remove": ("settings", "clients"), "block": ("clients", "settings"),
    "unblock": ("clients", "settings"), "clear": ("clients",), "pass": ("visitors", "clients"), "pass_remove": ("visitors", "clients"),
    "campaign_defence": ("campaigns",), "pace": ("campaigns",), "site_ai": ("bots",), "site_bots": ("bots",), "crawler": ("bots",), "previews": ("bots",),
    "rule": ("rules",), "game": ("game",), "tarpit": ("settings",), "community_share": ("settings",), "syslog": ("settings",), "syslog_test": ("settings",),
    "webhook": ("settings",), "webhook_test": ("settings",), "access_log": ("settings", "users"), "access_test": ("settings", "users"),
    **{k: ("proposals",) for k in ("feed_run", "feed_approve", "feed_reject", "feed_remove", "feed_approve_high", "feed_watch", "feed_ignore")},
    **{k: ("notifications",) for k in ("channel_save", "channel_switch", "channel_delete", "channel_test", "mail_server", "report_plan", "report_now")},
    **{k: ("users",) for k in ("user_save", "user_switch", "user_delete", "group_save", "group_delete", "ldap_save", "tacacs_save", "directory_test",
                               "login_rules", "login_off", "session_end")},
}
IDLE = (15, 30, 60, 240)     # minutes without a click until a session ends
SESSION_MAX = 12 * 3600
MAX_SESSIONS = 500
MIN_PASSWORD, MAX_PASSWORD = 12, 200
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")
WINDOW = 900                 # failed sign-ins are counted, and refused, for this long
LIMITS = (("pair", 5), ("name", 30), ("ip", 50))
_file_lock = threading.Lock()
_hash_lock = threading.Lock()       # one at a time: each needs 16 MB, and the container is small


# ---------------------------------------------------------------------------------------------- the file

def default_groups() -> list[dict[str, Any]]:
    """What a new installation starts with; all but the first can be changed."""
    return [
        {"id": ADMINS, "name": t("Administrators", "Yöneticiler"), "pages": {}, "ldap": [], "tacacs": []},
        {"id": "analysts", "name": t("Analysts", "Analistler"), "ldap": [], "tacacs": [], "pages": {
            **{p: VIEW for p in PAGES}, "clients": MANAGE, "campaigns": MANAGE, "visitors": MANAGE, "settings": HIDDEN, "users": HIDDEN, "access": HIDDEN}},
        {"id": "readers", "name": t("Report readers", "Rapor okuyanlar"), "ldap": [], "tacacs": [], "pages": {"overview": VIEW, "report": VIEW, "kb": VIEW}},
    ]


def _strings(v: Any, limit: int = 100) -> list[str]:
    return [str(x)[:500] for x in v if isinstance(x, str)][:limit] if isinstance(v, list) else []


def _group(g: Any) -> dict[str, Any] | None:
    if not isinstance(g, dict) or not isinstance(g.get("id"), str):
        return None
    pages = g.get("pages") if isinstance(g.get("pages"), dict) else {}
    return {"id": g["id"], "name": str(g.get("name") or g["id"])[:60], "ldap": _strings(g.get("ldap")), "tacacs": _strings(g.get("tacacs")),
            "pages": {p: pages[p] for p in PAGES if pages.get(p) in (VIEW, MANAGE)}}


def _user(u: Any) -> dict[str, Any] | None:
    if not isinstance(u, dict) or not isinstance(u.get("name"), str) or not NAME.fullmatch(u["name"]):
        return None
    return {"name": u["name"], "full": str(u.get("full") or "")[:80], "hash": str(u.get("hash") or ""), "groups": _strings(u.get("groups")), "on": u.get("on") is True,
            "must": u.get("must") is True, "changed": u.get("changed") or 0, "last": u.get("last") or 0}


def _clean(d: dict[str, Any]) -> dict[str, Any]:
    ldap, tac = (d.get(k) if isinstance(d.get(k), dict) else {} for k in ("ldap", "tacacs"))
    groups = [g for g in map(_group, d.get("groups") or []) if g]
    if not any(g["id"] == ADMINS for g in groups):
        groups = [*default_groups()[:1], *groups] if groups else default_groups()
    outside = d.get("outside") if isinstance(d.get("outside"), dict) else {}
    return {
        "login": d.get("login") is True, "idle": d["idle"] if d.get("idle") in IDLE else 30,
        "users": [u for u in map(_user, d.get("users") or []) if u], "groups": groups,
        # people from a directory who signed in here, by "source:name"
        "outside": {k: {"full": str(v.get("full") or "")[:80], "last": v.get("last") or 0, "on": v.get("on") is not False, "groups": _strings(v.get("groups"))}
                    for k, v in outside.items() if isinstance(v, dict)},
        "ldap": {"on": ldap.get("on") is True, "kind": ldap.get("kind") if ldap.get("kind") in ("ad", "openldap") else "ad", "hosts": _strings(ldap.get("hosts"), 5),
                 "port": ldap["port"] if isinstance(ldap.get("port"), int) else 636, "security": "starttls" if ldap.get("security") == "starttls" else "ldaps",
                 "ca": str(ldap.get("ca") or ""), "base": str(ldap.get("base") or ""), "bind": str(ldap.get("bind") or ""), "password": str(ldap.get("password") or "")},
        "tacacs": {"on": tac.get("on") is True, "hosts": _strings(tac.get("hosts"), 5), "port": tac["port"] if isinstance(tac.get("port"), int) else 49,
                   "secret": str(tac.get("secret") or "")},
        "siem": d["siem"] if d.get("siem") in ("off", "changes", "all") else "off", "keep": d["keep"] if d.get("keep") in (90, 180, 365, 730) else 365,
    }


class Broken(Exception):
    """The file is there but unreadable: nobody gets in until that is settled."""


class Store:
    """The file, reread when it changes (the command line may write it too)."""

    def __init__(self, path: Path):
        self.path = path
        self._stamp: tuple[int, int, int] | None = None
        self._data = _clean({})

    def load(self) -> dict[str, Any]:
        """The current accounts; treat them as read-only and use ``change`` to change them."""
        try:
            s = self.path.stat()
        except FileNotFoundError:
            if self._stamp is not None and self._data["login"]:
                raise Broken("accounts.json is gone") from None
            return self._data
        except OSError as exc:
            raise Broken(type(exc).__name__) from exc
        stamp = (s.st_mtime_ns, s.st_size, s.st_ino)
        if stamp != self._stamp:
            try:
                d = json.loads(self.path.read_text(encoding="utf-8"))
                if not isinstance(d, dict):
                    raise ValueError("not an object")
            except (OSError, ValueError) as exc:
                raise Broken(type(exc).__name__) from exc
            self._data, self._stamp = _clean(d), stamp
        return self._data

    def change(self, fn: Callable[[dict[str, Any]], Any]) -> Any:
        """Run ``fn`` on a copy and store it. An exception from ``fn`` leaves everything as it was."""
        with _file_lock:
            d = json.loads(json.dumps(self.load()))
            out = fn(d)
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.unlink(missing_ok=True)
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
                json.dump(d, fh, indent=1, ensure_ascii=False)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
            return out


# ---------------------------------------------------------------------------------------------- passwords

COST = (14, 8, 5)            # scrypt: log2 of N, r, p (OWASP's figures for 16 MB); kept with each hash, so it can be raised later


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return "$".join(("scrypt", *map(str, COST), salt.hex(), _scrypt(password, salt, *COST).hex()))


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    with _hash_lock:
        return hashlib.scrypt(password.encode(), salt=salt, n=2 ** n, r=r, p=p, maxmem=64 * 2 ** 20, dklen=32)


def check_password(password: str, stored: str) -> bool:
    """Takes the same time for a user who does not exist (``stored`` empty)."""
    try:
        kind, n, r, p, salt, want = (stored or "$".join(("scrypt", *map(str, COST), "00" * 16, "00" * 32))).split("$")
        if kind != "scrypt" or len(password) > MAX_PASSWORD:
            return False
        got = _scrypt(password, bytes.fromhex(salt), int(n), int(r), int(p))
        return hmac.compare_digest(got, bytes.fromhex(want)) and bool(stored)
    except ValueError:
        return False


def good_password(password: str, name: str) -> None:
    """ValueError with the reason when a password is too weak."""
    if len(password) < MIN_PASSWORD:
        raise ValueError(t(f"The password needs at least {MIN_PASSWORD} characters.", f"Parola en az {MIN_PASSWORD} karakter olmalı."))
    if len(password) > MAX_PASSWORD:
        raise ValueError(t("The password is too long.", "Parola çok uzun."))
    low = password.casefold()
    if name.casefold() in low or "agentmirage" in low or len(set(low)) < 5 or low in "abcdefghijklmnopqrstuvwxyz01234567890123456789qwertyuiopasdfghjklzxcvbnm":
        raise ValueError(t("This password is easy to guess. Do not use the user name, the product name or a simple row of characters.",
                           "Bu parola kolay tahmin edilir. Kullanıcı adını, ürün adını ya da basit karakter dizilerini kullanmayın."))


# ---------------------------------------------------------------------------------------------- rights

@dataclass
class Who:
    """The signed-in user of a request."""
    name: str
    source: str                                      # local, ldap, tacacs or token
    full: str = ""
    pages: dict[str, int] = field(default_factory=dict)
    admin: bool = False
    must: bool = False                               # has to choose a new password first
    sid: str = ""

    def level(self, page: str) -> int:
        return MANAGE if self.admin else self.pages.get(page, HIDDEN)

    def sees(self, page: str) -> bool:
        return self.level(page) >= VIEW

    def may(self, action: str) -> bool:
        return self.admin or any(self.level(p) >= MANAGE for p in ACTIONS.get(action, ()))


def rights(d: dict[str, Any], groups: list[str]) -> tuple[bool, dict[str, int]]:
    """(administrator, level per page) for someone in these groups."""
    if ADMINS in groups:
        return True, {}
    out: dict[str, int] = {}
    for g in d["groups"]:
        if g["id"] in groups:
            for p, level in g["pages"].items():
                out[p] = max(out.get(p, HIDDEN), level)
    return False, out


def local_user(d: dict[str, Any], name: str) -> dict[str, Any] | None:
    return next((u for u in d["users"] if u["name"].casefold() == name.casefold()), None)


def admins_left(d: dict[str, Any]) -> bool:
    return any(u["on"] and ADMINS in u["groups"] for u in d["users"])


# ---------------------------------------------------------------------------------------------- sessions

class Sessions:
    """Signed-in browsers, in memory: a restart signs everybody out."""

    def __init__(self) -> None:
        self._all: dict[str, dict[str, Any]] = {}

    @staticmethod
    def _key(cookie: str) -> str:
        return hashlib.sha256(cookie.encode()).hexdigest()

    def start(self, name: str, source: str, groups: list[str], ip: str, changed: float, now: float) -> str:
        for k in [k for k, s in self._all.items() if s["start"] < now - SESSION_MAX]:
            del self._all[k]
        while len(self._all) >= MAX_SESSIONS:
            del self._all[min(self._all, key=lambda k: self._all[k]["seen"])]
        cookie = secrets.token_urlsafe(32)
        self._all[self._key(cookie)] = {"name": name, "source": source, "groups": groups, "ip": ip, "changed": changed, "start": now, "seen": now}
        return cookie

    def who(self, cookie: str, d: dict[str, Any], now: float, touch: bool = True) -> Who | None:
        """The user behind a cookie, with the rights of this moment. ``touch``: the user did something, so the clock starts again."""
        key = self._key(cookie)
        s = self._all.get(key)
        if s is None:
            return None
        if now - s["seen"] > d["idle"] * 60 or now - s["start"] > SESSION_MAX:
            del self._all[key]
            return None
        if s["source"] == "local":
            u = local_user(d, s["name"])
            if u is None or not u["on"] or u["changed"] != s["changed"]:
                del self._all[key]
                return None
            groups, full, must = u["groups"], u["full"], u["must"]
        else:
            o = d["outside"].get(f"{s['source']}:{s['name']}")
            if o is None or not o["on"] or not d[s["source"]]["on"]:
                del self._all[key]
                return None
            groups, full, must = s["groups"], o["full"], False
        if touch:
            s["seen"] = now
        admin, pages = rights(d, groups)
        return Who(s["name"], s["source"], full, pages, admin, must, key[:12])

    def end(self, cookie: str) -> None:
        self._all.pop(self._key(cookie), None)

    def end_short(self, sid: str) -> str | None:
        """End a session by the short id the page shows; returns whose it was."""
        key = next((k for k in self._all if k[:12] == sid), None)
        return self._all.pop(key)["name"] if key else None

    def end_user(self, name: str, source: str) -> None:
        for k in [k for k, s in self._all.items() if s["source"] == source and s["name"].casefold() == name.casefold()]:
            del self._all[k]

    def list(self, d: dict[str, Any], now: float) -> list[dict[str, Any]]:
        return sorted(({**s, "sid": k[:12]} for k, s in self._all.items() if now - s["seen"] <= d["idle"] * 60 and now - s["start"] <= SESSION_MAX), key=lambda s: -s["seen"])


class Throttle:
    """Failed sign-ins per address and name, per name, and per address."""

    def __init__(self) -> None:
        self._fails: dict[tuple[str, str], list[float]] = {}

    @staticmethod
    def _keys(ip: str, name: str) -> dict[str, tuple[str, str]]:
        low = name.casefold()[:64]
        return {"pair": ("pair", f"{ip} {low}"), "name": ("name", low), "ip": ("ip", ip)}

    def blocked(self, ip: str, name: str, now: float) -> bool:
        keys = self._keys(ip, name)
        return any(sum(x > now - WINDOW for x in self._fails.get(keys[kind], ())) >= limit for kind, limit in LIMITS)

    def failed(self, ip: str, name: str, now: float) -> None:
        if len(self._fails) > 5000:
            self._fails = {k: v for k, v in self._fails.items() if v[-1] > now - WINDOW}
        for key in self._keys(ip, name).values():
            self._fails[key] = [*[x for x in self._fails.get(key, ()) if x > now - WINDOW][-60:], now]

    def worked(self, ip: str, name: str) -> None:
        """Take back what ``failed`` counted beforehand, and forget the pair."""
        keys = self._keys(ip, name)
        self._fails.pop(keys["pair"], None)
        for kind in ("name", "ip"):
            left = self._fails.get(keys[kind], [])[:-1]
            if left:
                self._fails[keys[kind]] = left
            else:
                self._fails.pop(keys[kind], None)


# ---------------------------------------------------------------------------------------------- changes from the console

def _groups(form: Any, d: dict[str, Any]) -> list[str]:
    known = {g["id"] for g in d["groups"]}
    got = [g for g in dict.fromkeys(form.getall("group", [])) if g in known]
    if not got:
        raise ValueError(t("Choose at least one permission group.", "En az bir yetki grubu seçin."))
    return got


def _still_an_admin(d: dict[str, Any]) -> None:
    if d["login"] and not admins_left(d):
        raise ValueError(t("At least one active local administrator has to remain.", "En az bir etkin yerel yönetici kalmalı."))


def lines(text: str) -> list[str]:
    return [x for x in (" ".join(x.split()) for x in text.splitlines()) if x]


def new_user(d: dict[str, Any], name: str, full: str, hashed: str, groups: list[str], must: bool, now: float) -> None:
    d["users"].append({"name": name, "full": full, "hash": hashed, "groups": groups, "on": True, "must": must, "changed": now, "last": 0})


def apply(do: str, form: Any, d: dict[str, Any], hashed: str, now: float) -> tuple[str, str]:
    """Change ``d`` for one form of the Users page; returns the message and what to note. ValueError: nothing changed.
    ``hashed``: the hash of the password in the form, worked out before, because that takes a while."""
    def text(name: str, limit: int = 200) -> str:
        return str(form.get(name, "")).strip()[:limit]
    if do == "first_admin":
        if d["login"]:
            raise ValueError(t("Sign-in is on already.", "Giriş zaten açık."))
        name = text("name")
        if not NAME.fullmatch(name):
            raise ValueError(t("Letters, digits and . _ - @ only in a user name.", "Kullanıcı adında yalnız harf, rakam ve . _ - @ kullanın."))
        d["users"] = [u for u in d["users"] if u["name"].casefold() != name.casefold()]
        new_user(d, name, text("full", 80), hashed, [ADMINS], False, now)
        d["login"] = True
        return t(f"Sign-in is on. You are signed in as {name}.", f"Giriş açıldı. {name} olarak oturum açtınız."), name
    if do == "login_off":
        d["login"] = False
        return t("Sign-in is off: everybody who reaches the console may change everything.", "Giriş kapatıldı: konsola ulaşan herkes her şeyi değiştirebilir."), "off"
    if do == "login_rules":
        idle = text("idle")
        if idle not in map(str, IDLE):
            raise ValueError(t("Unknown value.", "Bilinmeyen değer."))
        d["idle"] = int(idle)
        return t("Saved.", "Kaydedildi."), f"idle {idle} min"
    if do in ("user_save", "user_switch", "user_delete"):
        old, source = text("old", 80), text("source") or "local"
        if source != "local":                          # someone from a directory: only switched off, or forgotten
            key = f"{source}:{old}"
            if key not in d["outside"]:
                raise ValueError(t("Unknown user.", "Bilinmeyen kullanıcı."))
            if do == "user_switch":
                d["outside"][key]["on"] = text("value") == "on"
            elif do == "user_delete" and d["outside"][key]["on"]:
                del d["outside"][key]
            elif do == "user_delete":
                raise ValueError(t("Without this entry the user could sign in again. Keep it switched off.", "Bu kayıt silinirse kullanıcı yeniden girebilir. Kapalı kalsın."))
            else:
                raise ValueError(t("This user is managed in the directory.", "Bu kullanıcı dizin sunucusunda yönetilir."))
            return t(f"{old} updated.", f"{old} güncellendi."), f"{key} {do.partition('_')[2]} {text('value')}".strip()
        u = local_user(d, old) if old else None
        if old and u is None:
            raise ValueError(t("Unknown user.", "Bilinmeyen kullanıcı."))
        if do == "user_switch" and u:
            u["on"] = text("value") == "on"
            note = f"{u['name']} {'on' if u['on'] else 'off'}"
        elif do == "user_delete" and u:
            d["users"].remove(u)
            note = f"{u['name']} deleted"
        elif do == "user_save":
            groups, must = _groups(form, d), "must" in form
            if u is None:
                name = text("name")
                if not NAME.fullmatch(name):
                    raise ValueError(t("Letters, digits and . _ - @ only in a user name.", "Kullanıcı adında yalnız harf, rakam ve . _ - @ kullanın."))
                if local_user(d, name):
                    raise ValueError(t("This user exists already.", "Bu kullanıcı zaten var."))
                if len(d["users"]) >= 500:
                    raise ValueError(t("There are too many users.", "Çok fazla kullanıcı var."))
                if not hashed:
                    raise ValueError(t("Enter a password.", "Bir parola girin."))
                new_user(d, name, text("full", 80), hashed, groups, must, now)
                note = f"{name} added: {', '.join(groups)}"
            else:
                name = u["name"]
                u.update(full=text("full", 80), groups=groups)
                if hashed:
                    u.update(hash=hashed, changed=now, must=must)
                note = f"{name}: {', '.join(groups)}" + (", new password" if hashed else "")
            _still_an_admin(d)
            return t(f"{name} saved.", f"{name} kaydedildi."), note
        else:
            raise ValueError(t("Unknown user.", "Bilinmeyen kullanıcı."))
        _still_an_admin(d)
        return t(f"{u['name']} updated.", f"{u['name']} güncellendi."), note
    if do in ("group_save", "group_delete"):
        gid = text("id", 40)
        g = next((x for x in d["groups"] if x["id"] == gid), None)
        if gid and g is None:
            raise ValueError(t("Unknown group.", "Bilinmeyen grup."))
        if do == "group_delete":
            if g is None or gid == ADMINS:
                raise ValueError(t("This group cannot be deleted.", "Bu grup silinemez."))
            if any(gid in u["groups"] for u in d["users"]):
                raise ValueError(t("Users are still in this group. Move them first.", "Bu grupta hâlâ kullanıcı var. Önce onları başka gruba alın."))
            d["groups"].remove(g)
            return t(f"{g['name']} deleted.", f"{g['name']} silindi."), f"{g['name']} deleted"
        name = " ".join(text("name", 60).split())
        if not name or any(x["name"].casefold() == name.casefold() and x is not g for x in d["groups"]):
            raise ValueError(t("Give the group a name of its own.", "Gruba başka grupta olmayan bir ad verin."))
        dns, pairs = lines(str(form.get("ldap", ""))[:20000]), lines(str(form.get("tacacs", ""))[:20000])
        if any("=" not in x or len(x) > 500 for x in [*dns, *pairs]) or len(dns) > 100 or len(pairs) > 100:
            raise ValueError(t("Write LDAP groups as full DN and TACACS+ attributes as name=value, one per line.",
                               "LDAP gruplarını tam DN, TACACS+ özniteliklerini ad=değer olarak, her satıra bir tane yazın."))
        pages = {}
        if gid != ADMINS:
            for p in PAGES:
                level = text("p_" + p)
                if level in ("1", "2"):
                    pages[p] = VIEW if p in VIEW_ONLY else int(level)
            if not pages:
                raise ValueError(t("The group sees no page. Give it at least one.", "Bu grup hiçbir sekmeyi göremiyor. En az birini açın."))
        if g is None:
            if len(d["groups"]) >= 50:
                raise ValueError(t("There are too many groups.", "Çok fazla grup var."))
            g = {"id": secrets.token_hex(4)}
            d["groups"].append(g)
        g.update(name=name, pages=pages, ldap=dns, tacacs=pairs)
        shown = " ".join(f"{p}:{'manage' if v == MANAGE else 'view'}" for p, v in pages.items())
        return t(f"{name} saved.", f"{name} kaydedildi."), f"{name}: {shown or 'all'}"
    raise ValueError(t("Unknown action.", "Bilinmeyen işlem."))


# ---------------------------------------------------------------------------------------------- the command line

def command(db: str, what: str, name: str, ask: Callable[[str], str]) -> int:
    """``agentmirage users``: the way back in for whoever has access to the machine."""
    s = Store(Path(db).parent / FILE_NAME)
    try:
        d = s.load()
    except Broken as exc:
        print(f"{s.path}: {exc}. Restore it from a backup, or move it away to start without sign-in.")
        return 1
    if what == "list":
        print("sign-in is " + ("on" if d["login"] else "off"))
        for u in d["users"]:
            print(f"{u['name']}\t{'on' if u['on'] else 'off'}\t{', '.join(u['groups'])}")
        return 0
    if what == "login-off":
        s.change(lambda d: d.update(login=False))
        print("sign-in is off; create an administrator on the Users page to turn it on again")
        return 0
    if not NAME.fullmatch(name or ""):
        print("which user? agentmirage users passwd NAME")
        return 2
    password = ask(f"New password for {name}: ")
    if password != ask("Again: "):
        print("the two do not match")
        return 1
    try:
        good_password(password, name)
    except ValueError as exc:
        print(exc)
        return 1
    hashed, now = hash_password(password), time.time()

    def change(d: dict[str, Any]) -> bool:
        u = local_user(d, name)
        if u:
            u.update(hash=hashed, changed=now, on=True, must=False)
        else:
            new_user(d, name, "", hashed, [ADMINS], False, now)
        return u is None
    print(f"{name}: " + ("administrator created" if s.change(change) else "password changed"))
    return 0
