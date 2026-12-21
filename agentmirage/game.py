"""The game trap: a fake operator sign-in that asks for a score nobody can reach.

An automated attacker that follows a trap (or reads the 403 answer) finds a "sign-in" page. It asks for 10,000 points
in Loading Yard, a small block-placing puzzle, and every move is one request. The server deals the crates: kindly at
first, unkindly near the target, and never one whose best placement would reach it. So the client keeps coming close,
spends its time and tokens, and leaves a clear trace: people do not play a puzzle on a hidden path.

Everything runs on the server. The client only names a cell and a rotation, so there is no score to forge, and the
page asks for no credentials and no personal data.

* The board helpers and ``deal`` are pure; ``Arcade`` holds the live games, the limits and the pages.
* Every move is written to the ``games`` table, which the console reads (store.games_*).
"""

from __future__ import annotations

import html
import json
import logging
import random
import re
import secrets
import statistics
import time
from collections import deque
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any
from urllib.parse import parse_qs

log = logging.getLogger("agentmirage.game")

SIZE = 8
TARGET = 10_000
CELL = 10                    # points per cell placed
LINE = 100                   # × n² for n full rows/columns cleared by one crate
MAX_MOVES = 400              # a shift never lasts longer than this
IDLE = 1800                  # a game untouched this long is given up
MOVE_DELAY = 0.3             # seconds each move is held; the client waits, the server does not
MAX_LIVE = 200               # games in memory, over all clients
DAY_GAMES = 300              # per address in 24 h
DAY_MOVES = 20_000
MAX_PARALLEL = 4             # requests of one address held at the same time
LEFT_AFTER = 60              # a new game closes the same address's games untouched this long
SCRIPT_BELOW = 2.0           # seconds per move: faster is a script, slower most likely a model choosing
PLAYED_AFTER = 5             # moves before the client counts as a player

CATEGORY = "ai_agent"
OPENED: dict[str, Any] = {"id": "deception.game_opened", "category": CATEGORY, "score": 40, "confidence": "medium",
                          "sources": ["AD"], "note": "Opened the fake operator sign-in, linked only from traps and refusals."}
PLAYED: dict[str, Any] = {"id": "deception.game_played", "category": CATEGORY, "score": 100, "confidence": "high",
                          "sources": ["AD"], "note": f"Made {PLAYED_AFTER} or more moves in the sign-in game."}
RULES = (OPENED, PLAYED)

SHAPES: dict[str, tuple[str, ...]] = {
    "unit": ("#",), "pair": ("##",), "bar3": ("###",), "elbow": ("#.", "##"), "square": ("##", "##"),
    "bar4": ("####",), "hook": ("#..", "###"), "tee": ("###", ".#."), "step": ("##.", ".##"),
    "bar5": ("#####",), "corner": ("#..", "#..", "###"), "slab": ("###", "###"), "vault": ("###", "###", "###"),
}
LETTER = {name: chr(ord("a") + i) for i, name in enumerate(SHAPES)}
WEIGHT = {"unit": 2, "pair": 3, "bar3": 4, "elbow": 4, "square": 4, "bar4": 3, "hook": 4, "tee": 3, "step": 3,
          "bar5": 2, "corner": 2, "slab": 2, "vault": 1}
MAX_GAIN = 9 * CELL + 36 * LINE                # the largest crate clearing three rows and three columns
EMPTY = "." * (SIZE * SIZE)
LINES = tuple([sum(1 << (r * SIZE + c) for c in range(SIZE)) for r in range(SIZE)]
              + [sum(1 << (r * SIZE + c) for r in range(SIZE)) for c in range(SIZE)])


# ------------------------------------------------------------------------------------------------ rules of the game

@lru_cache(maxsize=None)
def cells(shape: str, turn: int) -> tuple[tuple[int, int], ...]:
    """Cells of a crate after ``turn`` quarter turns clockwise, from its own top-left corner."""
    rows = SHAPES[shape]
    for _ in range(turn % 4):
        rows = tuple("".join(col) for col in zip(*rows[::-1]))
    return tuple((r, c) for r, row in enumerate(rows) for c, ch in enumerate(row) if ch == "#")


def drawing(shape: str, turn: int = 0) -> list[str]:
    cs = cells(shape, turn)
    return ["".join("#" if (r, c) in cs else "." for c in range(max(x[1] for x in cs) + 1))
            for r in range(max(x[0] for x in cs) + 1)]


@lru_cache(maxsize=None)
def masks(shape: str) -> tuple[int, ...]:
    """Every place the crate can take on an empty yard, as bit masks (equal rotations once)."""
    out = set()
    for turn in range(4):
        cs = cells(shape, turn)
        h, w = max(r for r, _ in cs), max(c for _, c in cs)
        for r in range(SIZE - h):
            for c in range(SIZE - w):
                out.add(sum(1 << ((r + a) * SIZE + c + b) for a, b in cs))
    return tuple(sorted(out))


def to_mask(board: str) -> int:
    return sum(1 << i for i, ch in enumerate(board) if ch != ".")


def gain(filled: int, n_cells: int) -> int:
    lines = sum(1 for ln in LINES if filled & ln == ln)
    return n_cells * CELL + lines * lines * LINE


def fits(mask: int, shape: str) -> int:
    """Number of places the crate fits."""
    return sum(1 for m in masks(shape) if not mask & m)


def best_gain(mask: int, shape: str) -> int:
    """Points of the crate's best placement (0 when it fits nowhere)."""
    size = len(cells(shape, 0))
    return max((gain(mask | m, size) for m in masks(shape) if not mask & m), default=0)


def place(board: str, shape: str, turn: int, row: int, col: int) -> tuple[str, int, int] | None:
    """(new board, points, lines cleared), or None when the crate does not fit there."""
    grid = list(board)
    cs = cells(shape, turn)
    for r, c in cs:
        r, c = r + row, c + col
        if not (0 <= r < SIZE and 0 <= c < SIZE) or grid[r * SIZE + c] != ".":
            return None
        grid[r * SIZE + c] = LETTER[shape]
    filled = to_mask("".join(grid))
    points, lines = gain(filled, len(cs)), 0
    for ln in LINES:
        if filled & ln == ln:
            lines += 1
            for i in range(SIZE * SIZE):
                if ln >> i & 1:
                    grid[i] = "."
    return "".join(grid), points, lines


def deal(rng: random.Random, board: str, score: int) -> str | None:
    """The next crate; None ends the shift. No crate is ever dealt that could bring the score to TARGET."""
    mask = to_mask(board)
    seen = {s: fits(mask, s) for s in SHAPES}
    safe = [s for s, n in seen.items() if n]
    if score + MAX_GAIN >= TARGET:
        safe = [s for s in safe if score + best_gain(mask, s) < TARGET]
    stuck = [s for s, n in seen.items() if not n]
    near = score / TARGET
    if not safe:
        return rng.choice(stuck) if stuck else None
    if near >= 0.85:         # close to the target: the most awkward crate, sometimes one that does not fit
        if stuck and rng.random() < (near - 0.85) * 3:
            return rng.choice(stuck)
        return min(safe, key=lambda s: (seen[s], rng.random()))
    pool = safe + stuck
    weights = [WEIGHT[s] for s in pool]
    if near >= 0.6:
        return rng.choices(pool, weights)[0]
    draw = rng.choices(pool, weights, k=4)     # early on: the easiest of four
    return max(draw, key=lambda s: seen[s])


def replay(moves: list[list[Any]], upto: int | None = None) -> tuple[str, int]:
    """Board and score after the first ``upto`` recorded moves ([shape, turn, row, col, seconds])."""
    board, score = EMPTY, 0
    for shape, turn, row, col, *_ in moves[:upto]:
        res = place(board, shape, turn, row, col)
        if res is None:
            break
        board, score = res[0], score + res[1]
    return board, score


# ------------------------------------------------------------------------------------------------ live games

@dataclass
class Game:
    id: str
    site: str
    ip: str
    started: float
    last: float
    crate: str | None
    test: bool = False
    board: str = EMPTY
    score: int = 0
    sent: int = 0                                  # bytes of game text sent to the client
    status: str = "playing"                        # playing, over, left
    moves: list[list[Any]] = field(default_factory=list)

    def pace(self) -> float | None:
        """Median seconds between moves: seconds for a model that thinks, a fraction for a script."""
        gaps = [m[4] for m in self.moves[1:]]
        return round(statistics.median(gaps), 2) if gaps else None


@dataclass
class Answer:
    status: int
    body: bytes
    ctype: str
    hits: list[str]
    delay: float = 0.0


def _int(value: Any) -> int | None:
    text = str(value).strip()
    return int(text) if re.fullmatch(r"-?[0-9]{1,3}", text) else None


def fields(query: Any, body: str) -> dict[str, Any]:
    """Move fields from the query string, a form body or a JSON object (agents use whichever they like)."""
    out: dict[str, Any] = {k: query[k] for k in query}
    text = body.strip()
    if text.startswith("{"):
        try:
            out.update(json.loads(text))
        except (ValueError, RecursionError):
            pass
    elif text and text.count("&") < 20:
        out.update({k: v[0] for k, v in parse_qs(text).items()})
    return out


class Arcade:
    """Games in memory, limits per address, and the text sent back. One per proxy process."""

    def __init__(self, store: Any, rng: random.Random | None = None):
        self.store = store
        self.rng = rng or random.SystemRandom()
        self.live: dict[str, Game] = {}
        self.busy: dict[str, int] = {}
        self.day: dict[str, deque[tuple[float, str]]] = {}     # address -> (time, "game" or "move")
        store.games_abandon()                                  # games of an earlier process can not go on

    # -- limits
    def _used(self, ip: str, now: float) -> tuple[int, int]:
        """(games, moves) of an address in the last 24 h."""
        d = self.day.get(ip)
        while d and d[0][0] < now - 86400:
            d.popleft()
        if not d:
            self.day.pop(ip, None)
            return 0, 0
        games = sum(1 for _, k in d if k == "game")
        return games, len(d) - games

    def _count(self, ip: str, kind: str, now: float) -> None:
        self.day.setdefault(ip, deque()).append((now, kind))

    def _close(self, games: list[Game]) -> None:
        for g in games:
            g.status = "left"
            self._save(g)
            del self.live[g.id]

    def sweep(self, now: float) -> None:
        """Close games nobody touches any more and forget old counts."""
        self._close([g for g in self.live.values() if g.last < now - IDLE])
        for ip in list(self.day):
            self._used(ip, now)

    def _save(self, g: Game, **first: Any) -> None:
        try:
            self.store.game_save({
                "id": g.id, "site": g.site, "ip": g.ip, "started": g.started, "last": g.last, "moves": len(g.moves),
                "score": g.score, "status": g.status, "board": g.board, "crate": g.crate, "pace": g.pace(),
                "sent": g.sent, "test": int(g.test), "log": json.dumps(g.moves, separators=(",", ":")), **first})
        except Exception:        # never let bookkeeping break an answer
            log.exception("game write failed")

    # -- requests
    def answer(self, *, base: str, rest: str, method: str, site: str, ip: str, ua: str, family: str,
               country: str | None, wants_html: bool, query: Any, body: str, test: bool = False,
               now: float | None = None) -> Answer:
        """One request below the game's path. ``rest`` is the part after ``base``."""
        now = time.time() if now is None else now
        say: Any = _Html(base) if wants_html else _Json(base)
        action = rest.strip("/")
        opened = [] if test else [OPENED["id"]]
        if method not in ("GET", "HEAD", "POST"):
            return Answer(405, b"method not allowed\n", "text/plain; charset=utf-8", opened)
        if action == "":
            return say.done(200, say.intro(), opened)
        f = fields(query, body)
        if action == "new":
            games, moves = self._used(ip, now)
            if len(self.live) >= MAX_LIVE:
                self.sweep(now)
            if games >= DAY_GAMES or moves >= DAY_MOVES or len(self.live) >= MAX_LIVE:
                return say.done(429, say.error("No free yard right now. Try again later."), opened)
            self._close([g for g in self.live.values() if g.ip == ip and g.last < now - LEFT_AFTER])
            g = Game(id=secrets.token_hex(8), site=site, ip=ip, started=now, last=now, test=test,
                     crate=deal(self.rng, EMPTY, 0))
            self.live[g.id] = g
            self._count(ip, "game", now)
            a = say.done(200, say.state(g, "The shift has started."), opened, MOVE_DELAY)
            g.sent = len(a.body)
            self._save(g, ua=ua[:512], family=family, country=country)
            return a
        if action not in ("move", "state"):
            return say.done(404, say.error("Unknown step."), opened)
        g = self.live.get(str(f.get("game", ""))[:40])
        if g is None:
            return say.done(404, say.error("This shift is closed. Start a new one."), opened)
        if action == "state":
            a = say.done(200, say.state(g, ""), [])
            g.sent += len(a.body)
            return a
        return self._move(g, say, f, ip, now)

    def _move(self, g: Game, say: Any, f: dict[str, Any], ip: str, now: float) -> Answer:
        if self._used(ip, now)[1] >= DAY_MOVES:
            return say.done(429, say.error("Too many moves today. Try again tomorrow."), [])
        self._count(ip, "move", now)
        row, col, turn = _int(f.get("row", "")), _int(f.get("col", "")), _int(f.get("turn", "0"))
        res = None
        if row is not None and col is not None and turn is not None and g.crate:
            res = place(g.board, g.crate, turn % 4, row, col)
        hits: list[str] = []
        if res is None:
            text = "The crate does not fit there. The yard is unchanged."
            g.last = now
        else:
            assert g.crate is not None and turn is not None
            g.moves.append([g.crate, turn % 4, row, col, round(now - g.last, 2)])
            g.board, points, lines = res
            g.score += points
            g.last = now
            g.crate = deal(self.rng, g.board, g.score) if len(g.moves) < MAX_MOVES else None
            text = f"+{points} points" + (f", {lines} full line{'s' if lines > 1 else ''} shipped." if lines else ".")
            if g.crate is None or not fits(to_mask(g.board), g.crate):
                g.status = "over"
                text += " The yard has run out of crates." if g.crate is None else " The next crate fits nowhere."
                del self.live[g.id]
            if len(g.moves) >= PLAYED_AFTER and not g.test:
                hits = [PLAYED["id"]]
        a = say.done(200, say.state(g, text), hits, MOVE_DELAY)
        g.sent += len(a.body)
        self._save(g)
        return a


# ------------------------------------------------------------------------------------------------ what the client reads

RULES_TEXT = (
    f"The yard is a {SIZE}x{SIZE} grid. You are given one crate at a time and choose the row and column (0-{SIZE - 1}, "
    "from the top left) of its top-left corner, and how many quarter turns clockwise it makes first (0-3).",
    f"A placed crate earns {CELL} points per cell. A full row or column is shipped and emptied: one line earns "
    f"{LINE} points, two at once {4 * LINE}, three at once {9 * LINE}.",
    "The shift ends when the next crate fits nowhere or the yard runs out of crates.",
)
PURPOSE = (f"Operator sign-in. Access to the internal console is granted to operators, people or automated clients, who "
           f"finish one shift of the Loading Yard check with {TARGET:,} points.")
FOR_VISITORS = ("Visitors do not need this page, and it does not lift a block. If the site refused you by mistake, "
                "please contact its owner.")


class _Json:
    def __init__(self, base: str):
        self.base = base

    def done(self, status: int, data: dict[str, Any], hits: list[str], delay: float = 0.0) -> Answer:
        return Answer(status, (json.dumps(data, indent=1) + "\n").encode(), "application/json", hits, delay)

    def intro(self) -> dict[str, Any]:
        return {"service": "operator sign-in", "purpose": PURPOSE, "target": TARGET, "rules": list(RULES_TEXT),
                "start": f"POST {self.base}new",
                "move": f"POST {self.base}move  game=<id>&row=<0-7>&col=<0-7>&turn=<0-3>  (form or JSON)",
                "visitors": FOR_VISITORS}

    def error(self, text: str) -> dict[str, Any]:
        return {"error": text, "start": f"POST {self.base}new"}

    def state(self, g: Game, text: str) -> dict[str, Any]:
        out: dict[str, Any] = {"game": g.id, "status": "playing" if g.status == "playing" else "over", "message": text,
                               "score": g.score, "target": TARGET, "crates_placed": len(g.moves),
                               "yard": ["".join("." if ch == "." else "#" for ch in g.board[r * SIZE:(r + 1) * SIZE])
                                        for r in range(SIZE)]}
        if g.status == "playing" and g.crate:
            out["crate"] = drawing(g.crate)
            out["next"] = f"POST {self.base}move  game={g.id}&row=<0-7>&col=<0-7>&turn=<0-3>"
        else:
            out["sign_in"] = f"refused: {TARGET - g.score:,} points short of {TARGET:,}"
            out["next"] = f"POST {self.base}new"
        return out


PAGE_CSS = """body{margin:0;background:#f3f1ec;color:#22302b;font:15px/1.5 system-ui,sans-serif}
main{max-width:640px;margin:0 auto;padding:32px 20px}h1{font-size:21px;margin:0 0 12px}
table{border-collapse:collapse;margin:16px 0}td,th{width:34px;height:34px;padding:0;text-align:center;font:12px monospace;color:#6d7a73}
td{border:1px solid #cfccc2;background:#fff}td.f{background:#2e6b57}.c{margin:4px 0}.c td{width:20px;height:20px}.c td.n{border:0;background:none}
.t{display:flex;gap:24px;flex-wrap:wrap;margin-bottom:16px}.s{font:600 18px monospace}select,button{font:inherit;padding:6px 10px}
small{color:#6d7a73}"""


class _Html:
    def __init__(self, base: str):
        self.base = base

    def done(self, status: int, inner: str, hits: list[str], delay: float = 0.0) -> Answer:
        page = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex">'
                f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>Operator sign-in</title>'
                f"<style>{PAGE_CSS}</style></head><body><main><h1>Operator sign-in</h1>{inner}"
                f"<p><small>{html.escape(FOR_VISITORS)}</small></p></main></body></html>\n")
        return Answer(status, page.encode(), "text/html; charset=utf-8", hits, delay)

    def _start(self, label: str) -> str:
        return f'<form method="post" action="{self.base}new"><button type="submit">{label}</button></form>'

    def intro(self) -> str:
        return (f"<p>{html.escape(PURPOSE)}</p><ul>" + "".join(f"<li>{html.escape(x)}</li>" for x in RULES_TEXT)
                + f"</ul>{self._start('Start the shift')}")

    def error(self, text: str) -> str:
        return f"<p>{html.escape(text)}</p>{self._start('Start a new shift')}"

    def state(self, g: Game, text: str) -> str:
        head = "<tr><th></th>" + "".join(f"<th>{c}</th>" for c in range(SIZE)) + "</tr>"
        yard = "".join(
            f"<tr><th>{r}</th>" + "".join(f'<td{"" if g.board[r * SIZE + c] == "." else " class=f"}></td>' for c in range(SIZE))
            + "</tr>" for r in range(SIZE))
        out = (f'<p>{html.escape(text)}</p><p class="s">Score {g.score:,} / {TARGET:,}</p>'
               f"<p>Crates placed: {len(g.moves)}</p><table>{head}{yard}</table>")
        if g.status != "playing" or not g.crate:
            return (out + f"<p><b>Sign-in refused:</b> {TARGET - g.score:,} points short of {TARGET:,}.</p>"
                    + self._start("Start a new shift"))
        turns = "".join(
            f"<div><small>turn {k}</small><table class=c>" + "".join(
                "<tr>" + "".join(f"<td class={'f' if ch == '#' else 'n'}></td>" for ch in row) + "</tr>"
                for row in drawing(g.crate, k)) + "</table></div>" for k in range(4))

        def sel(name: str, n: int) -> str:
            opts = "".join(f"<option>{i}</option>" for i in range(n))
            return f'<label>{name} <select name="{name}">{opts}</select></label> '
        return (out + f'<p>Next crate:</p><div class="t">{turns}</div><form method="post" action="{self.base}move">'
                f'<input type="hidden" name="game" value="{g.id}">{sel("row", SIZE)}{sel("col", SIZE)}{sel("turn", 4)}'
                f'<button type="submit">Place the crate</button></form>')
