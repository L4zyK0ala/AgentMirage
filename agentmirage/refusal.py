"""The 403 answer: what a refused client reads, and the reference code that lets the owner undo a mistake.

One code stands for one address on one site and one day, so a flood of refused requests makes one record. The visitor
passes the code to the site owner, who enters it on the console's Blocked visitors page, sees what was refused and why,
and lets the address through with one click (``passes`` in settings.json). The code is derived with the trap seed and
says nothing about the visitor.

A browser gets a small HTML page, everything else plain text. Both hold the notice to automated agents.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import re
import secrets
from typing import Any

from .i18n import lang

_FROM = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_TO = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"        # Crockford base32: no I, L, O or U to mix up on the phone
_TABLE = str.maketrans(_FROM, _TO)
MAX_OPEN = 20_000                    # records held before an early write
REASONS = ("manual", "campaign", "ai", "bot", "rule", "score")

_PAGE = """<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><title>403 Forbidden</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<style>body{{font:16px/1.6 system-ui,sans-serif;max-width:34rem;margin:12vh auto;padding:0 1.25rem;color:#1c2024;background:#fff}}
h1{{font-size:1.35rem;margin:0 0 .75rem}}code{{display:inline-block;font:600 1.25rem ui-monospace,monospace;letter-spacing:.06em;
padding:.4rem .7rem;border:1px solid #c8ccd1;border-radius:6px;user-select:all}}p{{margin:.75rem 0}}
@media (prefers-color-scheme:dark){{body{{color:#e6e8ea;background:#16191c}}code{{border-color:#444a50}}a{{color:#8ab8ff}}}}</style>
</head><body><h1>{title}</h1><p>{why}</p>{retry}<p>{ask}</p><p><code>{code}</code></p>{pixel}
<!-- {notice} --></body></html>
"""
_TEXT = {
    "en": {"title": "Your request was blocked",
           "why": "It looked like it came from an automated program, not from a person.",
           "retry": "If you are using a browser, reload this page once.",
           "ask": "If this is a mistake, send this code to {who}:", "owner": "the site owner"},
    "tr": {"title": "İsteğiniz engellendi",
           "why": "İstek bir insandan değil, otomatik bir programdan gelmiş gibi göründü.",
           "retry": "Tarayıcı kullanıyorsanız bu sayfayı bir kez yenileyin.",
           "ask": "Bir yanlışlık olduğunu düşünüyorsanız bu kodu {who} iletin:", "owner": "site sahibine"},
}


def new_secret() -> str:
    return secrets.token_hex(16)


def code_for(secret: str, day: str, site: str, client: str) -> str:
    raw = hmac.new(secret.encode(), f"refusal|{day}|{site}|{client}".encode(), hashlib.sha256).digest()[:5]
    c = base64.b32encode(raw).decode().translate(_TABLE)
    return f"{c[:4]}-{c[4:]}"


def normal_code(text: str) -> str | None:
    """What the owner typed, as a stored code: case, spaces and look-alike letters do not matter."""
    c = re.sub(r"[\s\-–—.]", "", text).upper().replace("O", "0").replace("I", "1").replace("L", "1")
    return f"{c[:4]}-{c[4:]}" if re.fullmatch(f"[{_TO}]{{8}}", c) else None


def valid_contact(text: Any) -> str:
    """A site's ``contact``: an e-mail address or an https:// page; ValueError for anything else."""
    if not isinstance(text, str) or not re.fullmatch(r"https://[^\s\"'<>]{3,200}|[^\s@\"'<>:/]{1,64}@[^\s@\"'<>:/]{3,120}", text):
        raise ValueError("contact must be an e-mail address or an https:// address")
    return text


def page_lang(accept_language: str) -> str:
    first = accept_language.split(",")[0].strip().lower()
    return "tr" if first.startswith("tr") else "en" if first else lang()


def page(code: str, notice: str, *, accept_language: str = "", contact: str = "", pixel: str | None = None,
         retry: bool = False) -> str:
    lg = page_lang(accept_language)
    tx = _TEXT[lg]
    if contact:
        href = contact if contact.startswith("https://") else f"mailto:{contact}"
        link = f'<a href="{html.escape(href)}">{html.escape(contact)}</a>'
        who = link if lg == "en" else f"{link} adresine"
    else:
        who = tx["owner"]
    return _PAGE.format(lang=lg, title=tx["title"], why=tx["why"], ask=tx["ask"].format(who=who), code=code,
                        retry=f"<p>{tx['retry']}</p>" if retry else "",
                        pixel=f'<img src="{html.escape(pixel)}" alt="" width="1" height="1">' if pixel else "",
                        notice=html.escape(notice).replace("--", "- -"))


def text(code: str, notice: str, extra: str = "") -> str:
    return f"403 Forbidden\n\n{notice}\n{extra}\nReference: {code}\n"
