"""Tiny message catalogue for the command line (Turkish and English).

Language: AGENTMIRAGE_LANG, else LC_ALL / LANG starting with "tr", else English.
"""

from __future__ import annotations

import os

from . import env

_lang: str | None = None


def lang() -> str:
    global _lang
    if _lang is None:
        value = env("LANG") or os.environ.get("LC_ALL") or os.environ.get("LANG") or ""
        _lang = "tr" if value.lower().startswith("tr") else "en"
    return _lang


def set_lang(value: str | None) -> None:
    global _lang
    _lang = value if value in ("tr", "en") else None


def t(en: str, tr: str) -> str:
    """Pick the string for the current language; both are written inline at the call site."""
    return tr if lang() == "tr" else en
