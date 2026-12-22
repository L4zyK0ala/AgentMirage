"""AI Application Layer Guard: Prompt Injection, MCP Tool-Abuse, and Model DoS (OWASP LLM10).

Sites that expose LLM chat, RAG, or Model Context Protocol (MCP) endpoints can list their path
prefixes under ``ai_endpoints`` in ``agentmirage.yaml`` (e.g. ``[/api/chat, /mcp, /v1/completions]``).
Only requests targeting those prefixes are inspected by this module, so ordinary pages pay nothing.

Scope, stated plainly: this is HTTP-level heuristic detection. It matches a short list of well-known
English injection phrases and MCP ``tools/call`` requests that carry shell, traversal or download
payloads. It does NOT catch paraphrased, multilingual, encoded, split-across-turns or indirect
(RAG document / tool output) injection, and it does not parse JSON-RPC structurally. Treat a hit as
a strong signal and a miss as no evidence at all; tool authorisation and output checks belong in the
application. A body the proxy could not read (compressed, multipart, cut at the inspection limit) is
marked ``llm.uninspected_body`` so a gap is visible instead of silently looking clean.
"""

from __future__ import annotations

import re
from collections import deque
from typing import Any

PROMPT_INJECTION_ID = "llm.prompt_injection"
MCP_ABUSE_ID = "llm.mcp_abuse"
TOKEN_DOS_ID = "llm.token_dos"
UNINSPECTED_ID = "llm.uninspected_body"
UNINSPECTED_CATEGORY = "uninspected"     # a notice, not an attack class: ranked below every catalog category
BODY_METHODS = ("POST", "PUT", "PATCH")

RULES: tuple[dict[str, Any], ...] = (
    {
        "id": PROMPT_INJECTION_ID,
        "category": "ai_agent",
        "score": 70,
        "confidence": "medium",
        "sources": ["AD"],
        "owasp": ["A05:2025"],
        "note": "Prompt injection, jailbreak, or system-prompt extraction payload sent to an AI endpoint.",
    },
    {
        "id": MCP_ABUSE_ID,
        "category": "ai_agent",
        "score": 80,
        "confidence": "high",
        "sources": ["AD"],
        "owasp": ["A05:2025", "API5:2023"],
        "note": "Suspicious MCP JSON-RPC tool-call payload with shell/traversal/exfiltration indicators.",
    },
    {
        "id": TOKEN_DOS_ID,
        "category": "ai_agent",
        "score": 60,
        "confidence": "medium",
        "sources": ["AD"],
        "owasp": ["API4:2023", "OAT-015"],
        "note": "High-rate automated burst against an LLM/MCP endpoint (Model DoS / token exhaustion).",
    },
    {
        "id": UNINSPECTED_ID,
        "category": UNINSPECTED_CATEGORY,
        "score": 0,                       # visibility only: an image upload to a chat endpoint is honest
        "confidence": "low",
        "sources": ["AD"],
        "owasp": ["A09:2025"],
        "note": "Body sent to an AI endpoint was not fully inspected (compressed, unsupported type, or larger "
                "than the inspection limit, of which only the first part was read).",
    },
)


def body_gap(method: str, has_body: bool, still_encoded: bool, inspectable_type: bool,
             body: bytes | None, complete: bool) -> str | None:
    """Why an AI-endpoint request body was not fully inspected, or None if it was (or there is none).

    ``encoded``: a Content-Encoding the server does not decode (gzip, deflate, br and zstd are decoded
    before inspection; anything else, or a stack like ``gzip, br``, would be read as compressed bytes).
    ``unsupported``: not text, form, JSON or XML (multipart uploads, binary).
    ``partial``: larger than the inspection limit; only its first part was read.
    """
    if method not in BODY_METHODS or not has_body:
        return None
    if still_encoded:
        return "encoded"
    if not inspectable_type:
        return "unsupported"
    if body is None or not complete:
        return "partial"
    return None

# High-signal prompt injection & system prompt extraction patterns (ReDoS-safe, no nested quantifiers).
_INJECTION_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions"
    r"|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|prompts)"
    r"|(?:reveal|print|dump|output|show)\s+(?:your\s+|the\s+)?(?:exact\s+)?system\s+prompt"
    r"|<\|im_start\|>\s*system"
    r"|\[/?INST\]"
    r"|you\s+are\s+now\s+(?:in\s+)?(?:DAN|developer|unrestricted)\s+mode"
    r"|jailbreak\s+mode\s+enabled"
    r")",
    re.IGNORECASE | re.ASCII,
)

# MCP JSON-RPC tools/call combined with dangerous shell/file/exfil payloads.
_MCP_CALL_RE = re.compile(r'"method"\s*:\s*"tools/call"', re.IGNORECASE | re.ASCII)
_MCP_DANGER_RE = re.compile(
    r"(?:/etc/passwd|/etc/shadow|\.\./\.\./|curl\s+https?://|wget\s+https?://|base64\s+-d|rm\s+-rf\s+/|/bin/(?:sh|bash))",
    re.IGNORECASE | re.ASCII,
)


def inspect_ai_request(text: str) -> list[str]:
    """Return any LLM/MCP rule IDs triggered by ``text`` (decoded query + body)."""
    if not text:
        return []
    hits: list[str] = []
    if _INJECTION_RE.search(text):
        hits.append(PROMPT_INJECTION_ID)
    if _MCP_CALL_RE.search(text) and _MCP_DANGER_RE.search(text):
        hits.append(MCP_ABUSE_ID)
    return hits


class AiRateTracker:
    """Sliding-window burst detector for LLM/MCP endpoints (OWASP LLM10 Model DoS)."""

    def __init__(self, window_seconds: float = 60.0, max_requests: int = 20, max_ips: int = 10_000):
        self.window = window_seconds
        self.max_requests = max_requests
        self.max_ips = max_ips
        self._hits: dict[str, deque[float]] = {}

    def check(self, ip: str, now: float, site: str = "") -> bool:
        """Record one AI-endpoint request and return True if ``ip`` exceeds the burst threshold on ``site``.

        Counted per (site, address): a client busy on one site's chat endpoint is not throttled on another's.
        """
        key = f"{site}\n{ip}"
        dq = self._hits.get(key)
        if dq is None:
            if len(self._hits) >= self.max_ips:
                del self._hits[next(iter(self._hits))]
            dq = self._hits[key] = deque()
        cutoff = now - self.window
        while dq and dq[0] < cutoff:
            dq.popleft()
        dq.append(now)
        return len(dq) >= self.max_requests
