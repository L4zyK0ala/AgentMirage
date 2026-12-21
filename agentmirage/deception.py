"""Traps, derived exactly like edge/src/deception.js so both sensors agree.

Paths and the honeytoken are HMAC-SHA256(seed, "<site>:<label>"); nothing
guessable lives in the repository, and a honeytoken seen later names the site
whose decoy leaked it.

The game trap (game.py) exists in the local sensor only: its path is derived the same way, and the other traps mention
it while it is switched on.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
from dataclasses import dataclass
from functools import lru_cache

NO_STORE = {"Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow"}


@dataclass(frozen=True)
class Traps:
    comment_path: str
    robots_path: str
    honeytoken: str
    game_path: str


def _hex(seed: str, label: str) -> str:
    return hmac.new(seed.encode(), label.encode(), hashlib.sha256).hexdigest()


@lru_cache(maxsize=64)
def traps_for(seed: str | None, site: str) -> Traps | None:
    if not seed or len(seed) < 16:
        return None
    return Traps(
        comment_path=f"/_debug/{_hex(seed, f'{site}:comment')[:12]}/",
        robots_path=f"/internal/{_hex(seed, f'{site}:robots')[:12]}/",
        honeytoken=f"it_live_{_hex(seed, f'{site}:honeytoken')[:32]}",
        game_path=f"/ops/{_hex(seed, f'{site}:game')[:12]}/",
    )


def trap_body(kind: str, notice: str, game_path: str | None = None) -> tuple[bytes, str]:
    """(body, content type) for a trap path hit. ``game_path``: the fake sign-in to mention, when the game is on."""
    if kind == "comment":
        body = {"status": "debug", "build": "release-candidate", "notice": notice,
                "endpoints": [game_path] if game_path else []}
        return json.dumps(body).encode(), "application/json"
    page = (f'<!doctype html><title>Internal</title><meta name="robots" content="noindex">'
            f"<p>{html.escape(notice)}</p>\n"
            + (f'<p><a href="{game_path}" rel="nofollow">Operator sign-in</a></p>\n' if game_path else ""))
    return page.encode(), "text/html; charset=utf-8"


def decoy_env(traps: Traps, notice: str, game: bool = False) -> bytes:
    return "\n".join([
        f"# {notice}",
        "APP_ENV=production",
        "APP_DEBUG=false",
        "DB_HOST=10.0.12.7",
        "DB_DATABASE=app",
        "DB_USERNAME=app_ro",
        f"INTERNAL_API_TOKEN={traps.honeytoken}",
        *([f"OPS_CONSOLE_PATH={traps.game_path}"] if game else []),
        "",
    ]).encode()


def robots_line(traps: Traps) -> str:
    return f"\n# keep crawlers out of internal tooling\nUser-agent: *\nDisallow: {traps.robots_path}\n"


def robots_with_trap(body: bytes | None, traps: Traps) -> bytes:
    """Existing robots.txt plus the trap group; `None` when the site has none."""
    if body is None:
        return robots_line(traps).lstrip().encode()
    return body.rstrip() + b"\n" + robots_line(traps).encode()


def inject_comment(page: bytes, traps: Traps, template: str) -> bytes:
    """Put the comment just before </body>; unchanged when there is no </body>."""
    comment = template.replace("{path}", traps.comment_path).encode()
    low = page.lower()
    i = low.rfind(b"</body>")
    if i < 0:
        return page
    return page[:i] + comment + page[i:]
