"""HTTP header fingerprinting and distributed botnet correlation.

Computes AgentMirage's own HTTP header fingerprint purely from request metadata (works even behind
Cloudflare, nginx, or TLS-terminating load balancers). The layout was inspired by FoxIO's JA4H but
it is not JA4H: the fields and hashing are AgentMirage's own and the values are not comparable with
JA4H tools. JA4H and JA4+ belong to FoxIO (FoxIO License 1.1, patent pending); this module uses
neither their code nor their name for its output.

    <method2><ver2><cookie><referer><hdr_count2><lang4>_<hdr_hash12>_<cookie_hash12>

Example: ``ge11nn040000_9f86d081884c_000000000000``

Proxy-added forwarding headers (CF-*, X-Forwarded-*, X-Real-IP, etc.) are excluded before hashing
the ordered header list so the fingerprint reflects the client's HTTP stack rather than the proxy
chain. When the same fingerprint appears across many distinct IPs while triggering strong rules
(``correlates``; rotating proxy scraper / botnet), ``FingerprintTracker`` flags ``client.distributed_fingerprint``.
"""

from __future__ import annotations

import hashlib
from collections import deque
from typing import Any, Iterable

PROXY_HEADERS = {
    "cf-connecting-ip", "cf-ipcountry", "cf-ray", "cf-visitor", "cf-worker", "cdn-loop",
    "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-forwarded-port", "x-forwarded-uri",
    "x-forwarded-method", "x-forwarded-prefix", "x-forwarded-server", "x-real-ip", "true-client-ip",
    "x-original-uri", "x-original-url", "x-original-method", "x-original-host", "forwarded",
}

RULE_ID = "client.distributed_fingerprint"
RULE: dict[str, Any] = {
    "id": RULE_ID,
    "category": "fake_browser",     # the hits that tie the addresses together outrank it when they are worse
    "score": 70,
    "confidence": "medium",
    "sources": ["AD"],
    "note": "Same HTTP header fingerprint triggered rules from many rotating IP addresses in a short window.",
}


def _short_hash(text: str) -> str:
    if not text:
        return "000000000000"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _lang4(accept_lang: str) -> str:
    if not accept_lang:
        return "0000"
    primary = accept_lang.split(",", 1)[0].split(";", 1)[0].strip().lower()
    alnum = "".join(ch for ch in primary if ch.isalnum())
    return (alnum + "0000")[:4]


def header_fingerprint(method: str, headers: Iterable[tuple[str, str]], http_version: str = "11") -> str:
    """Compute the header fingerprint from ``(name, value)`` header pairs."""
    m2 = (method or "GE").lower()[:2].ljust(2, "x")
    v2 = http_version[:2].ljust(2, "1")
    ordered_names: list[str] = []
    cookie_val = ""
    referer_present = False
    accept_lang = ""

    for k, v in headers:
        lk = k.lower()
        if lk in PROXY_HEADERS:
            continue
        if lk == "cookie":
            cookie_val = v
            continue
        if lk == "referer":
            referer_present = True
            continue
        if lk == "accept-language" and not accept_lang:
            accept_lang = v
        ordered_names.append(lk)

    c_flag = "c" if cookie_val else "n"
    r_flag = "r" if referer_present else "n"
    cnt = f"{min(len(ordered_names), 99):02d}"
    lang = _lang4(accept_lang)
    hdr_hash = _short_hash(",".join(ordered_names))

    cookie_names = sorted({part.split("=", 1)[0].strip() for part in cookie_val.split(";") if "=" in part})
    cookie_hash = _short_hash(",".join(cookie_names))
    return f"{m2}{v2}{c_flag}{r_flag}{cnt}{lang}_{hdr_hash}_{cookie_hash}"


# Only hits that say "attack tool" count towards a rotating-IP cluster. A shared fingerprint alone proves
# little: every python-requests, curl or Go client sends the same header set, so five honest API users
# whose queries merely look odd would otherwise be tied together and each get this rule's 70 points.
MIN_SCORE = 20
IGNORED = {"bot.declared"}      # a declared bot is the bot policy's business, not a sign of rotation


def correlates(hits: list[str], index: dict[str, dict[str, Any]], payload_exempt: bool = False) -> bool:
    """True if any of ``hits`` is strong enough to feed the rotating-IP tracker.

    Kept: rules of at least ``MIN_SCORE`` points that are not low-confidence. Payload rules only count
    at high confidence (an honest client can send a quote or ``../`` in a query), and never on a path
    the site marks ``payload_exempt``.
    """
    for h in hits:
        rule = index.get(h)
        if rule is None or h in IGNORED:
            continue
        conf = rule.get("confidence")
        if conf == "low" or float(rule.get("score") or 0) < MIN_SCORE:
            continue
        if h.startswith("payload.") and (payload_exempt or conf != "high"):
            continue
        return True
    return False

class FingerprintTracker:
    """Detect rotating-IP botnets/scrapers sharing an identical header fingerprint."""

    def __init__(self, window_seconds: float = 300.0, min_ips: int = 5, max_fps: int = 10_000):
        self.window = window_seconds
        self.min_ips = min_ips
        self.max_fps = max_fps
        self._seen: dict[str, deque[tuple[float, str]]] = {}

    def record(self, fp: str, ip: str, now: float) -> bool:
        """Record a scored hit for ``(fp, ip)``. Returns True if ``fp`` is a rotating-IP cluster."""
        if not fp:
            return False
        dq = self._seen.get(fp)
        if dq is None:
            if len(self._seen) >= self.max_fps:
                oldest = next(iter(self._seen))
                del self._seen[oldest]
            dq = self._seen[fp] = deque()
        cutoff = now - self.window
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        dq.append((now, ip))
        if len(dq) > 200:
            dq.popleft()
        return len({addr for _, addr in dq}) >= self.min_ips
