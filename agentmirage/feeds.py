"""Feed watcher: new AI attack framework markers from published sources, as proposals (admin side, daily).

Where it looks is ``rules/feeds.yaml``: indicator lists (User-Agents), framework repositories (the lines new
commits add) and GitHub searches for frameworks nobody watches yet. Everything is read as text and matched with
fixed regular expressions: no model reads it, nothing from it is run, and nothing is applied on its own.

What it finds becomes a proposal in ``feeds.json`` next to the database. A proposal that is too generic to be a
safe User-Agent marker (too short, only browser or library words, already covered by the catalog) is kept as
"filtered" with the reason and can not be approved. The rest wait on the console's Proposals page. Approving one
adds a signature to ``settings.json`` (``signatures``), which the proxy applies within 15 s like any other
console change; removing it there takes it back out. The catalog file is never changed here.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import os
import re
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

import yaml

from . import catalog, community, env, settings
from .i18n import t

log = logging.getLogger("agentmirage.feeds")
FILE_NAME = "feeds.json"
CONFIG_PATH = Path(__file__).resolve().parent / "rules" / "feeds.yaml"
RUN_EVERY = 20 * 3600       # a run is due this long after the last one (the loop checks hourly)
MAX_BODY = 8 * 1024 * 1024
API = "https://api.github.com"
SCORES = (100, 60, 25)      # block, suspect, watch
KEEP_DECIDED = 400          # decided/filtered proposals kept for dedupe and history
_lock = threading.Lock()

Fetch = Callable[[str], bytes]

# ---------------------------------------------------------------------------------------------- reading values

# A User-Agent written in source: headers={"User-Agent": "x"}, .Set("User-Agent", "x"), USER_AGENT = "x", ua: 'x'
_UA_IN_CODE = re.compile(r"""(?i)\b(?:user[-_ ]?agent|ua)["'\]]?\s*[:=,]\s*f?["'`]([^"'`\r\n]{4,200})["'`]""")
CODE_FILES = re.compile(r"\.(py|go|js|mjs|cjs|ts|tsx|rs|java|kt|rb|php|ya?ml|json|toml|sh|ini|cfg|conf)$", re.I)
_TOKEN = re.compile(r"[A-Za-z0-9][\w.+-]*(?:/[\w.+-]*)?")
_TEMPLATE = re.compile(r"[{$%<]|\\[nrt]")
# Words every browser, crawler or HTTP library sends: never the distinctive part of a marker.
COMMON = {
    "mozilla", "compatible", "windows", "nt", "win64", "wow64", "x64", "x11", "linux", "x86_64", "i686", "macintosh",
    "intel", "mac", "os", "x", "applewebkit", "khtml", "like", "gecko", "chrome", "chromium", "safari", "firefox",
    "edg", "edge", "opr", "version", "mobile", "android", "iphone", "ipad", "cpu", "u", "en-us", "rv", "ubuntu",
    "headlesschrome", "trident", "msie", "yabrowser", "samsungbrowser", "crios", "fxios",
    "python", "python-requests", "python-urllib", "python-httpx", "aiohttp", "httpx", "requests", "urllib",
    "curl", "wget", "go-http-client", "okhttp", "axios", "node-fetch", "node", "undici", "got", "java",
    "apache-httpclient", "libwww-perl", "ruby", "php", "guzzlehttp", "dart", "reqwest", "httpclient", "powershell",
    "windowspowershell", "postmanruntime", "insomnia", "scrapy", "playwright", "puppeteer", "selenium",
    "bot", "spider", "crawler", "agent", "client", "http", "https", "www", "com", "org", "net", "security", "test",
    "testing", "scanner", "scan", "browser", "framework", "tool", "tools", "pentest", "audit", "ai", "llm",
}
# Real User-Agents a proposal must not be part of (it would match ordinary visitors or common tools).
ORDINARY = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 15; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
    "TelegramBot (like TwitterBot)", "WhatsApp/2.23.20.0", "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
    "curl/8.7.1", "Wget/1.21.4", "python-requests/2.32.3", "python-httpx/0.28.1", "Go-http-client/1.1",
    "okhttp/4.12.0", "axios/1.7.9", "node-fetch/1.0 (+https://github.com/bitinn/node-fetch)", "Java/17.0.18",
    "Pi-hole/6.0 (+https://pi-hole.net)", "AdGuardHome/v0.107.57", "UptimeRobot/2.0; http://www.uptimerobot.com/",
]
# Legitimate AI assistants and coding agents that fetch pages for their users. A framework that copies one of
# these names would, as a marker, refuse every user of the real product.
# Matched as whole words: "PentestCopilot" is not "copilot".
LEGIT = {"claude-user", "claude-code", "claude-cli", "claudebot", "chatgpt-user", "gptbot", "oai-searchbot",
         "codex_cli_rs", "codex_exec", "perplexity-user", "perplexitybot", "gemini-cli", "google-agent",
         "github-copilot", "githubcopilotchat", "copilot", "cursor", "meta-externalagent", "mistralai-user"}


def _clean(raw: str) -> str:
    """A value cut at the first template piece ({version}, $VAR, %s, \\n) and stripped."""
    m = _TEMPLATE.search(raw)
    return (raw[:m.start()] if m else raw).strip()


def _printable(s: str) -> bool:
    return all(32 <= ord(c) < 127 for c in s)


def marker(raw: str, sigs: list[dict[str, Any]]) -> tuple[str | None, str]:
    """The contains-marker to propose for a User-Agent from a source, or (None, why not).

    ``name/1.2`` becomes ``name/`` (the next version still matches); a browser-like string keeps its whole text
    when its own word is short. The distinctive word must have six or more characters unless the whole string is
    kept, the marker must not be part of an ordinary User-Agent, and no catalog signature may already cover it."""
    v = _clean(raw)
    if not v or not _printable(v):
        return None, "unreadable"
    if len(v) < 4:
        return None, "too short"
    own = [tok for tok in _TOKEN.findall(v) if tok.split("/", 1)[0].lower().strip(".-+_") not in COMMON]
    own = [tok for tok in own if re.search(r"[A-Za-z]", tok.split("/", 1)[0])]
    if not own:
        return None, "only browser or library words"
    word = max((tok.split("/", 1)[0] for tok in own), key=len)
    browserish = v.lower().startswith("mozilla/")
    if len(own) == 1 and not browserish and own[0] == v and "/" in v and len(word) >= 6:
        value = word + "/"
    else:
        value = v
    if len(word) < 6 and not (browserish and len(v) >= 15):
        return None, f"no distinctive word ({word!r} is shorter than 6)"
    if len(value) > 200:
        return None, "too long for a marker"
    low = value.lower()
    named = next((w for w in re.findall(r"[a-z0-9_.-]+", low) if w in LEGIT), None)
    if named:
        return None, f"names a legitimate assistant ({named}): would refuse its users"
    if any(low in o.lower() for o in ORDINARY):
        return None, "part of an ordinary User-Agent"
    for sig in sigs:
        if sig.get("field") != "user_agent":
            continue
        if sig["op"] in ("contains", "prefix") and sig["value"].lower() in low:
            return None, f"already covered by {sig['id']}"
        if sig["op"] == "regex" and re.search(sig["value"], value, re.I if sig.get("ci") else 0):
            return None, f"already covered by {sig['id']}"
    return value, ""


def ua_in_patch(patch: str) -> list[tuple[int, str]]:
    """(line number in the patch, User-Agent) for every User-Agent set on a line the patch adds."""
    out = []
    for i, line in enumerate(patch.splitlines(), 1):
        if line.startswith("+") and not line.startswith("+++"):
            out += [(i, m.group(1)) for m in _UA_IN_CODE.finditer(line[1:])]
    return out


def parse_list(body: bytes, fmt: str) -> list[dict[str, str]]:
    """Rows {value, confidence, framework, source} from a published User-Agent list."""
    text = body.decode("utf-8", "replace").lstrip("﻿")
    if fmt == "aad_csv":
        rows = []
        for r in csv.DictReader(io.StringIO(text)):
            if (r.get("type") or "user_agent") != "user_agent" or not r.get("value"):
                continue
            rows.append({"value": r["value"], "confidence": (r.get("confidence") or "medium").lower(),
                         "framework": r.get("framework") or "", "source": r.get("source") or ""})
        return rows
    if fmt == "lines":
        return [{"value": ln.strip(), "confidence": "medium", "framework": "", "source": ""}
                for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if fmt == "community":
        return community.parse_community_bundle(body)
    raise ValueError(f"unknown list format {fmt!r}")


def slug(name: str) -> str:
    """A framework name as the catalog writes it: lower case, [a-z0-9_]; the first word of a multi-word name."""
    s = re.sub(r"[^a-z0-9]+", "_", (name or "").strip().lower().split(" ")[0]).strip("_")
    return s[:40] or "unknown"


def _pid(framework: str, value: str) -> str:
    return f"feed.{slug(framework)}.{hashlib.sha256(value.lower().encode()).hexdigest()[:8]}"


# ---------------------------------------------------------------------------------------------- state

def load(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    data.setdefault("proposals", [])
    data.setdefault("candidates", [])
    data.setdefault("repos", {})
    data.setdefault("watched", [])
    data.setdefault("errors", [])
    return data


def save(path: Path, data: dict[str, Any]) -> None:
    decided = [p for p in data["proposals"] if p["status"] != "pending"]
    if len(decided) > KEEP_DECIDED:
        drop = {id(p) for p in sorted(decided, key=lambda p: p.get("decided_at") or p["first_seen"])[:-KEEP_DECIDED]
                if p["status"] != "approved"}
        data["proposals"] = [p for p in data["proposals"] if id(p) not in drop]
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1, sort_keys=True, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def load_config(path: Path = CONFIG_PATH) -> dict[str, Any]:
    with path.open(encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    for r in cfg.get("repos") or []:
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", r.get("repo", "")):
            raise ValueError(f"feeds.yaml: bad repo {r!r}")
    return cfg


def _add(data: dict[str, Any], sigs: list[dict[str, Any]], raw: str, framework: str, source: str, url: str,
         confidence: str, now: float) -> bool:
    """Record one finding; False when it is already known (as any proposal, pending or decided)."""
    value, why = marker(raw, sigs)
    key = (value or _clean(raw)).lower()
    if any(p["value"].lower() == key for p in data["proposals"]):
        return False
    status = "pending"
    if value is None:
        status = "filtered"
    elif confidence == "low":
        status, why = "filtered", "the source rates it low confidence"
    data["proposals"].append({
        "id": _pid(framework, value or raw), "value": value or _clean(raw)[:200], "raw": raw[:300],
        "framework": slug(framework), "source": source, "url": url, "confidence": confidence,
        "first_seen": now, "status": status, "reason": why})
    return True


# ---------------------------------------------------------------------------------------------- fetching

def _fetch(url: str) -> bytes:
    headers = {"User-Agent": "AgentMirage feed watcher"}
    if url.startswith(API):
        headers["Accept"] = "application/vnd.github+json"
        if os.environ.get("GITHUB_TOKEN"):
            headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 (https URLs from feeds.yaml / GitHub)
        body = r.read(MAX_BODY + 1)
    if len(body) > MAX_BODY:
        raise ValueError("response too large")
    return body


def _json(fetch: Fetch, url: str) -> Any:
    return json.loads(fetch(url).decode("utf-8", "replace"))


def _err(data: dict[str, Any], where: str, exc: Exception) -> None:
    msg = f"{where}: {type(exc).__name__}"
    detail = str(exc)[:120]
    data["errors"].append(f"{msg} {detail}".strip())
    log.warning("feed %s", msg)


def run(path: Path, sigs: list[dict[str, Any]], *, cfg: dict[str, Any] | None = None, fetch: Fetch = _fetch,
        now: float | None = None) -> dict[str, Any]:
    """One pass over every source. ``sigs``: the catalog's signatures (to leave out what they already cover).
    A source that fails keeps its previous state and is listed in ``errors``. Returns the saved state."""
    now = time.time() if now is None else now
    cfg = load_config() if cfg is None else cfg
    with _lock:
        data = load(path)
    found = {"new": 0}
    work = {"proposals": list(data["proposals"]), "candidates": list(data["candidates"]),
            "repos": dict(data["repos"]), "errors": []}

    def add(*a: Any) -> None:
        if _add(work, sigs, *a, now):
            found["new"] += 1

    ua_lists = list(cfg.get("ua_lists") or [])
    comm_url = env("COMMUNITY_FEED")
    if comm_url:
        ua_lists.append({"name": "MirageNet", "url": comm_url, "format": "community", "home": comm_url})
    for src in ua_lists:
        try:
            for row in parse_list(fetch(src["url"]), src.get("format", "lines")):
                add(row["value"], row["framework"] or src["name"],
                    src["name"] + (f" ({row['source']})" if row["source"] else ""),
                    src.get("home") or src["url"], row["confidence"])
        except Exception as exc:  # noqa: BLE001 (network, format: keep going with the other sources)
            _err(work, src["name"], exc)

    watched = [*(cfg.get("repos") or []), *data["watched"]]
    for r in watched:
        repo, fw = r["repo"], r.get("framework") or r["repo"].split("/")[1]
        try:
            head = _json(fetch, f"{API}/repos/{repo}/commits?per_page=1")[0]["sha"]
            old = (work["repos"].get(repo) or {}).get("sha")
            if old and old != head:
                cmp = _json(fetch, f"{API}/repos/{repo}/compare/{old}...{head}")
                for f in cmp.get("files") or []:
                    if not CODE_FILES.search(f.get("filename", "")) or not f.get("patch"):
                        continue
                    for _, ua in ua_in_patch(f["patch"]):
                        add(ua, fw, f"{repo} {f['filename']}", f"https://github.com/{repo}/commit/{head}", "medium")
            work["repos"][repo] = {"sha": head, "checked": now}
        except Exception as exc:  # noqa: BLE001
            _err(work, repo, exc)

    disc = cfg.get("discover") or {}
    known = {r["repo"].lower() for r in watched} | {c["repo"].lower() for c in work["candidates"]}
    fresh = 0
    for q in disc.get("queries") or []:
        try:
            query = urllib.parse.quote(f"{q} stars:>={int(disc.get('min_stars', 300))}")
            res = _json(fetch, f"{API}/search/repositories?q={query}&sort=stars&order=desc&per_page=20")
            for item in res.get("items") or []:
                name = item.get("full_name") or ""
                if not re.fullmatch(r"[\w.-]+/[\w.-]+", name) or name.lower() in known:
                    continue
                if fresh >= int(disc.get("per_run", 10)):
                    break
                known.add(name.lower())
                fresh += 1
                work["candidates"].append({
                    "repo": name, "stars": int(item.get("stargazers_count") or 0),
                    "description": str(item.get("description") or "")[:200], "first_seen": now,
                    "pushed": str(item.get("pushed_at") or "")[:10], "status": "new"})
        except Exception as exc:  # noqa: BLE001
            _err(work, f"search {q!r}", exc)

    # Merge into the state as it is now: a console decision taken while the run was fetching is kept.
    with _lock:
        cur = load(path)
        ids = {p["id"] for p in cur["proposals"]}
        cur["proposals"] += [p for p in work["proposals"] if p["id"] not in ids]
        repos = {c["repo"].lower() for c in cur["candidates"]}
        cur["candidates"] += [c for c in work["candidates"] if c["repo"].lower() not in repos]
        cur["repos"].update(work["repos"])
        cur["errors"] = work["errors"]
        cur["last_run"] = now
        cur["last_new"] = found["new"]
        save(path, cur)
    log.info("feed run: %d new findings, %d errors", found["new"], len(work["errors"]))
    return cur


def due(path: Path, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    return now - float(load(path).get("last_run") or 0) >= RUN_EVERY


def digest_line(path: Path) -> str | None:
    """One line for the daily digest when proposals or candidates wait, else None."""
    data = load(path)
    p = sum(1 for x in data["proposals"] if x["status"] == "pending")
    c = sum(1 for x in data["candidates"] if x["status"] == "new")
    if not p and not c:
        return None
    return t(f"Feed watcher: {p} marker proposals and {c} new framework candidates wait (console › Proposals)",
             f"Kaynak izleyici: {p} işaret önerisi ve {c} yeni çerçeve adayı onay bekliyor (konsol › Öneriler)")


# ---------------------------------------------------------------------------------------------- console decisions

def _signature(p: dict[str, Any], score: int) -> dict[str, Any]:
    return {"id": p["id"], "framework": p["framework"], "category": "ai_framework", "field": "user_agent",
            "op": "contains", "value": p["value"], "ci": True, "score": score, "confidence": "medium"}


def _cover(data: dict[str, Any], approved: dict[str, Any], now: float) -> int:
    """Set aside waiting proposals the approved marker already matches; returns how many."""
    low, n = approved["value"].lower(), 0
    for q in data["proposals"]:
        if q["status"] == "pending" and q is not approved and low in q["value"].lower():
            q.update(status="filtered", reason=f"already covered by {approved['id']}", decided_at=now)
            n += 1
    return n


def decide(path: Path, st: settings.Settings, do: str, form: Any, who: str, now: float | None = None) -> str:
    """Apply one Proposals-page action to feeds.json and ``st`` (the caller saves ``st``). ValueError: nothing changed."""
    now = time.time() if now is None else now
    key = str(form.get("id", ""))[:80]
    with _lock:
        data = load(path)
        if do in ("feed_approve", "feed_reject", "feed_remove"):
            p = next((x for x in data["proposals"] if x["id"] == key), None)
            if p is None:
                raise ValueError(t("Unknown proposal.", "Bilinmeyen öneri."))
            if do == "feed_approve":
                if p["status"] != "pending":
                    raise ValueError(t("Only a waiting proposal can be approved.", "Yalnız bekleyen bir öneri onaylanabilir."))
                try:
                    score = int(str(form.get("value", "100")))
                except ValueError:
                    score = 0
                if score not in SCORES:
                    raise ValueError(t("Unknown score.", "Bilinmeyen puan."))
                st.signatures = [s for s in st.signatures if s.get("id") != p["id"]]
                st.signatures.append(_signature(p, score))
                p.update(status="approved", score=score, decided_at=now, decided_by=who)
                covered = _cover(data, p, now)
                st.note("feed_approve", f"{p['id']} {p['value']} ({score})", who, now)
                msg = t(f"Rule {p['id']} added; the proxy applies it within 15 s.",
                        f"{p['id']} kuralı eklendi; proxy 15 sn içinde uygular.") + (
                    t(f" {covered} other proposals it already covers were set aside.",
                      f" Kapsadığı {covered} başka öneri ayrıldı.") if covered else "")
            elif do == "feed_reject":
                if p["status"] != "pending":
                    raise ValueError(t("Only a waiting proposal can be rejected.", "Yalnız bekleyen bir öneri reddedilebilir."))
                p.update(status="rejected", decided_at=now, decided_by=who)
                st.note("feed_reject", f"{p['id']} {p['value']}", who, now)
                msg = t("Rejected; it will not be proposed again.", "Reddedildi; bir daha önerilmeyecek.")
            else:
                if p["status"] != "approved":
                    raise ValueError(t("That proposal is not an active rule.", "Bu öneri etkin bir kural değil."))
                st.signatures = [s for s in st.signatures if s.get("id") != p["id"]]
                p.update(status="rejected", decided_at=now, decided_by=who)
                st.note("feed_remove", f"{p['id']} {p['value']}", who, now)
                msg = t(f"Rule {p['id']} removed.", f"{p['id']} kuralı kaldırıldı.")
        elif do == "feed_approve_high":
            todo = [p for p in data["proposals"] if p["status"] == "pending" and p["confidence"] == "high"]
            if not todo:
                raise ValueError(t("No high-confidence proposal waits.", "Güven düzeyi yüksek olan bekleyen öneri yok."))
            done = 0
            for p in sorted(todo, key=lambda p: len(p["value"])):    # shorter first: it covers the longer ones
                if p["status"] != "pending":
                    continue
                st.signatures = [s for s in st.signatures if s.get("id") != p["id"]]
                st.signatures.append(_signature(p, 100))
                p.update(status="approved", score=100, decided_at=now, decided_by=who)
                _cover(data, p, now)
                done += 1
            st.note("feed_approve_high", f"{done} markers (100)", who, now)
            msg = t(f"{done} high-confidence markers added (100 points).",
                    f"Güven düzeyi yüksek {done} işaret eklendi (100 puan).")
        elif do in ("feed_watch", "feed_ignore"):
            c = next((x for x in data["candidates"] if x["repo"] == key), None)
            if c is None or c["status"] != "new":
                raise ValueError(t("Unknown candidate.", "Bilinmeyen aday."))
            if do == "feed_watch":
                c["status"] = "watched"
                data["watched"].append({"repo": c["repo"], "framework": slug(c["repo"].split("/")[1])})
                msg = t(f"{c['repo']} is watched from the next run.", f"{c['repo']} bir sonraki taramadan itibaren izlenir.")
            else:
                c["status"] = "ignored"
                msg = t(f"{c['repo']} ignored.", f"{c['repo']} yok sayıldı.")
            c["decided_at"] = now
            st.note(do, c["repo"], who, now)
        else:
            raise ValueError(t("Unknown action.", "Bilinmeyen işlem."))
        save(path, data)
    return msg


def catalog_signatures() -> list[dict[str, Any]]:
    return catalog.load().signatures
