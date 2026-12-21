"""AI Application Layer Guard: Prompt Injection, MCP Tool-Abuse, and Model DoS (OWASP LLM10).

Sites that expose LLM chat, RAG, or Model Context Protocol (MCP) endpoints can list their path
prefixes under ``ai_endpoints`` in ``agentmirage.yaml`` (e.g. ``[/api/chat, /mcp, /v1/completions]``).
Only requests targeting those prefixes are inspected by this module, keeping zero overhead and
zero false positives on ordinary web pages.
"""

from __future__ import annotations

import re
from collections import deque
from typing import Any

PROMPT_INJECTION_ID = "llm.prompt_injection"
MCP_ABUSE_ID = "llm.mcp_abuse"
TOKEN_DOS_ID = "llm.token_dos"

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
)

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

    def check(self, ip: str, now: float) -> bool:
        """Record one AI-endpoint request and return True if ``ip`` exceeds the burst threshold."""
        dq = self._hits.get(ip)
        if dq is None:
            if len(self._hits) >= self.max_ips:
                del self._hits[next(iter(self._hits))]
            dq = self._hits[ip] = deque()
        cutoff = now - self.window
        while dq and dq[0] < cutoff:
            dq.popleft()
        dq.append(now)
        return len(dq) >= self.max_requests
