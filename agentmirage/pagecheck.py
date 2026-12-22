"""Did the client load the page the way a browser does?

A browser that opens a page also fetches what the page points at. A script that copies a browser's User-Agent (and,
one day, all of its headers) usually reads the HTML and leaves. The site's own images and styles do not show the
difference, because a CDN answers those before they reach the proxy. So every HTML page carries one extra response
header, ``Link: </assets/px-…>; rel=preload; as=image``, that names a 42-byte picture nobody caches; the 403 page
holds the same picture in an ``<img>``. The page itself is not changed and nothing runs in the browser.

What it is used for:

* counts per day: clients that opened a page and how many of them loaded the picture, passed and refused apart. No
  address is written;
* a refused client that loaded it is probably a person (refusal.py lists those first);
* campaigns.py never takes such a client for part of a campaign.

It never refuses anyone. A missing picture proves little on its own: a site whose Content-Security-Policy forbids its
own images, a text browser or a broken connection look the same. ``proven`` therefore says whether the picture has
been loaded on this site by the same browser engine before; without that nobody may draw a conclusion. A real browser
driven by a script loads the picture too.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from collections import OrderedDict

from .traffic import unit

PIXEL = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
HEADERS = {"Content-Type": "image/gif", "Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow"}
MATCH = 120.0                  # seconds between the page and its picture
REMEMBER = 24 * 3600.0         # a client that loaded the picture stays known this long
MAX_CLIENTS = 100_000
PROVEN_AFTER = 5               # clients of one browser engine on one site
COLS = ("passed", "passed_loaded", "refused", "refused_loaded")
Key = tuple[str, str]          # (day, site)


def path_for(seed: str | None, site: str) -> str | None:
    if not seed or len(seed) < 16:
        return None
    return "/assets/px-" + hmac.new(seed.encode(), f"{site}:pagecheck".encode(), hashlib.sha256).hexdigest()[:12]


def link_header(path: str) -> str:
    return f"<{path}>; rel=preload; as=image"


def engine(ua: str) -> str:
    """The browser engine a User-Agent claims. Every browser on iOS is WebKit whatever its name."""
    if "iPhone" in ua or "iPad" in ua or "CriOS" in ua or "FxiOS" in ua:
        return "webkit"
    if "Firefox/" in ua:
        return "gecko"
    return "chromium" if "Chrome/" in ua else "webkit"


class PageCheck:
    def __init__(self) -> None:
        self.day = ""
        self.clients: dict[tuple[str, str, bool], bool] = {}               # today: (site, client, refused) -> loaded
        self.opened: OrderedDict[tuple[str, str], tuple[float, bool, str]] = OrderedDict()   # -> (time, refused, engine)
        self.loads: OrderedDict[tuple[str, str], float] = OrderedDict()    # (site, client) -> last picture
        self.engines: dict[tuple[str, str], set[str]] = {}                 # (site, engine) -> clients that loaded it
        self.rows: dict[Key, list[int]] = {}

    def _roll(self, day: str) -> None:
        if day != self.day:
            self.day, self.clients = day, {}

    def _count(self, day: str, site: str, client: str, refused: bool, loaded: bool) -> None:
        key = (site, client, refused)
        old = self.clients.get(key)
        if old is None and len(self.clients) >= MAX_CLIENTS:
            return
        row = self.rows.setdefault((day, site), [0] * len(COLS))
        base = 2 if refused else 0
        row[base] += old is None
        row[base + 1] += loaded and not old
        self.clients[key] = bool(old or loaded)

    def _prove(self, site: str, eng: str, client: str) -> None:
        known = self.engines.setdefault((site, eng), set())
        if len(known) < PROVEN_AFTER:
            known.add(client)

    def view(self, day: str, site: str, ip: str, ua: str, refused: bool, now: float) -> None:
        """A page went out. The picture may already have been asked for: a long page is still being sent."""
        self._roll(day)
        client, eng = unit(ip), engine(ua)
        loaded = now - self.loads.get((site, client), -1e18) <= MATCH
        self.opened[site, client] = (now, refused, eng)
        self.opened.move_to_end((site, client))
        while len(self.opened) > MAX_CLIENTS:
            self.opened.popitem(last=False)
        if loaded:
            self._prove(site, eng, client)
        self._count(day, site, client, refused, loaded)

    def load(self, day: str, site: str, ip: str, now: float) -> None:
        """The picture was fetched."""
        self._roll(day)
        client = unit(ip)
        self.loads[site, client] = now
        self.loads.move_to_end((site, client))
        while len(self.loads) > MAX_CLIENTS:
            self.loads.popitem(last=False)
        page = self.opened.get((site, client))
        if page is not None and now - page[0] <= MATCH:
            self._prove(site, page[2], client)
            self._count(day, site, client, page[1], True)

    def known(self, site: str, ip: str, now: float) -> bool:
        """This client loaded the picture within the last day."""
        return now - self.loads.get((site, unit(ip)), -1e18) <= REMEMBER

    def proven(self, site: str, ua: str) -> bool:
        return len(self.engines.get((site, engine(ua)), ())) >= PROVEN_AFTER

    def take(self) -> dict[Key, list[int]]:
        rows, self.rows = self.rows, {}
        return rows

    def restore(self, rows: dict[Key, list[int]]) -> None:
        for key, vals in rows.items():
            cur = self.rows.setdefault(key, [0] * len(COLS))
            for i, v in enumerate(vals):
                cur[i] += v
