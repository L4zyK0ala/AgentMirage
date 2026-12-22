"""Turn catalog signatures into rules other tools understand.

Only signatures export (per-request checks). Behaviour rules need per-client
state over time and deception needs the trap secret, so those stay with the
AgentMirage sensor or the log replay.

    agentmirage export modsecurity   ModSecurity v2/v3 and Coraza SecRules; --action crs adds to the
                                OWASP CRS anomaly score instead of deciding alone (a CRS plugin)
    agentmirage export nginx-map     nginx / OpenResty `map` on the User-Agent
    agentmirage export haproxy       HAProxy ACL pattern file for `req.hdr(user-agent) -m reg -i -f`
    agentmirage export regex         tab-separated list for WAFs with custom regex signatures
                                (FortiWeb, F5, cloud WAFs): field, PCRE, metadata
"""

from __future__ import annotations

import re
from typing import Any

from . import catalog
from .engine import UA_FAMILY_RULES

CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}

MODSEC_TARGET = {
    "user_agent": "REQUEST_HEADERS:User-Agent",
    "path": "REQUEST_FILENAME",
    "query": "QUERY_STRING",
    "params": "REQUEST_URI|ARGS|REQUEST_BODY",
    "header_names": "REQUEST_HEADERS_NAMES",
}
GENERIC_TARGET = {
    "user_agent": "request header User-Agent",
    "path": "URL path",
    "query": "raw query string",
    "params": "URL-decoded path + query + small form body",
    "header_names": "request header names",
}


def single_regex(sig: dict[str, Any]) -> bool:
    """Fits one regex on one field (not a missing header, not limited to some User-Agent families)."""
    return sig["op"] != "missing_header" and not sig.get("ua_families")


def select(min_confidence: str = "high", categories: list[str] | None = None) -> list[dict[str, Any]]:
    data = catalog.compiled(catalog.load())
    floor = CONFIDENCE_RANK[min_confidence]
    out = []
    for sig in data["signatures"]:
        if CONFIDENCE_RANK[sig["confidence"]] < floor:
            continue
        if categories and sig["category"] not in categories:
            continue
        out.append(sig)
    return out


_META = re.compile(r"([\\.^$|?*+()\[\]{}])")


def _literal(s: str) -> str:
    """Escape only real regex metacharacters (keeps the output readable for humans)."""
    return _META.sub(r"\\\1", s)


def pcre(sig: dict[str, Any]) -> str:
    """The signature as one PCRE pattern (literal ops escaped)."""
    v = sig["value"]
    if sig["op"] == "regex":
        body = v
    elif sig["op"] == "equals":
        body = "^" + _literal(v) + "$"
    elif sig["op"] == "prefix":
        body = "^" + _literal(v)
    else:
        body = _literal(v)
    return ("(?i)" if sig["ci"] else "") + body


def _q(s: str) -> str:
    return s.replace('"', '\\"')


# OWASP CRS anomaly scoring: the CRS severity whose points match AgentMirage's score. With CRS's default inbound
# threshold of 5 only a critical rule refuses alone, like a 100-point rule refuses alone in AgentMirage.
def _crs_severity(score: int) -> tuple[str, str]:
    if score >= 100:
        return "CRITICAL", "critical"
    if score >= 40:
        return "ERROR", "error"
    if score >= 20:
        return "WARNING", "warning"
    return "NOTICE", "notice"


_ATTACK_TAG = [("sqli", "attack-sqli"), ("nosqli", "attack-injection-generic"), ("xss", "attack-xss"),
               ("traversal", "attack-lfi"), ("lfi", "attack-lfi"), ("cmdi", "attack-rce"), ("ssti", "attack-injection-generic"),
               ("ssrf", "attack-ssrf"), ("oast", "attack-ssrf"), ("crlf", "attack-protocol"), ("xxe", "attack-xxe"),
               ("jndi", "attack-injection-java"), ("deserialization", "attack-injection-java"),
               ("proto_pollution", "attack-injection-generic"), ("nextjs", "attack-generic")]


def _attack_tag(sig: dict[str, Any]) -> str:
    rid = sig["id"]
    for key, tag in _ATTACK_TAG:
        if key in rid.split(".", 1)[1]:
            return tag
    return "attack-reputation-scanner" if sig["category"] in ("ai_framework", "ai_agent", "scanner", "fake_browser") else "attack-generic"


def _family_chain(fams: list[str]) -> list[tuple[str, str]]:
    """(operator, PCRE) pairs on the User-Agent that hold for exactly these families: the first family rule that
    matches decides (engine.ua_family), so a family needs its own pattern and none of the earlier ones."""
    order = [name for name, _ in UA_FAMILY_RULES]
    if len(fams) != 1 or fams[0] not in order:
        raise ValueError(f"cannot express families {fams} as SecRules")
    i = order.index(fams[0])
    own = UA_FAMILY_RULES[i][1].pattern
    earlier = "|".join(rx.pattern for _, rx in UA_FAMILY_RULES[:i])
    return [("@rx", "(?i)" + own)] + ([("!@rx", "(?i)" + earlier)] if earlier else [])


def modsecurity(sigs: list[dict[str, Any]], first_id: int = 9_420_000, action: str = "pass") -> str:
    if action not in ("pass", "deny", "crs"):
        raise ValueError("action must be pass, deny or crs")
    lines = [
        "# AgentMirage signatures for ModSecurity / Coraza. Generated by `agentmirage export modsecurity`.",
        "# Per-request markers only; behaviour rules and traps need the AgentMirage sensor.",
        {"pass": "# action=pass: log only (observe first)",
         "deny": "# action=deny: refuse with 403",
         "crs": "# action=crs: add to the OWASP CRS inbound anomaly score; CRS's blocking evaluation decides.\n"
                "# Install as a CRS v4 plugin: plugins/agentmirage-before.conf (loaded after crs-setup.conf,\n"
                "# before the CRS rules, so REQUEST-949-BLOCKING-EVALUATION sees the points)."}[action],
        "",
    ]
    for n, sig in enumerate(sigs):
        transforms = "t:none,t:urlDecodeUni" if sig["field"] == "params" else "t:none"
        sev, level = _crs_severity(sig["score"])
        if action != "crs":
            sev = "CRITICAL" if sig["category"] in ("ai_framework", "attacker") else "WARNING"
        tags = [f"agentmirage/{sig['category']}", _attack_tag(sig), "paranoia-level/1"]
        if sig.get("framework"):
            tags.append(f"agentmirage/framework/{sig['framework']}")
        tags += [f"OWASP/{o}" for o in sig.get("owasp", [])]
        tag_text = ",".join(f"tag:'{t}'" for t in tags)
        meta = (f"msg:'AgentMirage {sig['id']}',{tag_text},severity:'{sev}',ver:'agentmirage/1'")
        if action == "crs":
            head = f"id:{first_id + n},phase:2,pass,log,{transforms},{meta}"
            last = f"setvar:'tx.inbound_anomaly_score_pl1=+%{{tx.{level}_anomaly_score}}'"
        else:
            head = f"id:{first_id + n},phase:2,{'pass' if action == 'pass' else 'deny,status:403'},log,{transforms},{meta}"
            last = ""
        # (target, operator, argument) conditions; all must hold.
        conds: list[tuple[str, str, str]] = []
        for op, rx in _family_chain(sig["ua_families"]) if sig.get("ua_families") else []:
            conds.append(("REQUEST_HEADERS:User-Agent", op, rx))
        if sig["op"] == "missing_header":
            name = "-".join(part.capitalize() for part in sig["value"].split("-"))
            conds.append((f"&REQUEST_HEADERS:{name}", "@eq", "0"))
        else:
            conds.append((MODSEC_TARGET[sig["field"]], "@rx", pcre(sig)))
        for i, (target, op, arg) in enumerate(conds):
            first, final = i == 0, i == len(conds) - 1
            acts = [head] if first else []
            if not final:
                acts.append("chain")
            elif last:
                acts.append(last)
            indent = "" if first else "    "
            lines.append(f'{indent}SecRule {target} "{op} {_q(arg)}"' + (f' "{",".join(acts)}"' if acts else ""))
    return "\n".join(lines) + "\n"


def nginx_map(sigs: list[dict[str, Any]]) -> str:
    ua = [s for s in sigs if s["field"] == "user_agent" and single_regex(s)]
    lines = [
        "# AgentMirage User-Agent markers for nginx / OpenResty. Generated by `agentmirage export nginx-map`.",
        "# In the http {} block:   include agentmirage-ua.map;",
        "# Then log it first:      log_format agentmirage '$remote_addr [$time_local] \"$request\" $status \"$http_user_agent\" ai=$agentmirage_ua';",
        "# And only later refuse:  if ($agentmirage_ua) { return 403; }",
        "map $http_user_agent $agentmirage_ua {",
        "    default \"\";",
    ]
    for sig in ua:
        pat = pcre(sig)
        flag = "~*" if pat.startswith("(?i)") else "~"
        pat = pat[4:] if pat.startswith("(?i)") else pat
        lines.append(f'    {flag}"{_q(pat)}" "{sig["id"]}";')
    lines.append("}")
    return "\n".join(lines) + "\n"


def haproxy(sigs: list[dict[str, Any]]) -> str:
    ua = [s for s in sigs if s["field"] == "user_agent" and single_regex(s)]
    lines = [
        "# AgentMirage User-Agent markers for HAProxy. Generated by `agentmirage export haproxy`.",
        "# In the frontend:  acl agentmirage_ua req.hdr(user-agent) -m reg -i -f /etc/haproxy/agentmirage-ua.lst",
        "# Log it first:     http-request capture req.hdr(user-agent) len 200 if agentmirage_ua",
        "# Then refuse:      http-request deny deny_status 403 if agentmirage_ua",
        "# Rule ids, for reading logs:",
        *[f"#   {s['id']}" for s in ua],
    ]
    for sig in ua:
        pat = pcre(sig)
        lines.append(pat[4:] if pat.startswith("(?i)") else pat)   # -i makes every pattern case-insensitive
    return "\n".join(lines) + "\n"


def regex_list(sigs: list[dict[str, Any]]) -> str:
    lines = ["id\tframework\tcategory\tconfidence\tfield\tpcre\towasp"]
    for sig in [s for s in sigs if single_regex(s)]:
        lines.append("\t".join([sig["id"], sig.get("framework", "") or "", sig["category"], sig["confidence"],
                                GENERIC_TARGET[sig["field"]], pcre(sig), ",".join(sig.get("owasp", []))]))
    return "\n".join(lines) + "\n"


OWASP_NAMES = {
    "A01:2025": "Broken Access Control (incl. SSRF)", "A02:2025": "Security Misconfiguration",
    "A03:2025": "Software Supply Chain Failures", "A04:2025": "Cryptographic Failures", "A05:2025": "Injection",
    "A06:2025": "Insecure Design", "A07:2025": "Authentication Failures",
    "A08:2025": "Software or Data Integrity Failures", "A09:2025": "Security Logging and Alerting Failures",
    "A10:2025": "Mishandling of Exceptional Conditions",
    "API1:2023": "Broken Object Level Authorization", "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization", "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization", "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery", "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management", "API10:2023": "Unsafe Consumption of APIs",
    "OAT-004": "Fingerprinting", "OAT-007": "Credential Cracking", "OAT-008": "Credential Stuffing",
    "OAT-011": "Scraping", "OAT-014": "Vulnerability Scanning", "OAT-015": "Denial of Service",
    "OAT-018": "Footprinting",
}
# What a sensor in front of an application cannot see; said once here instead of left out silently.
OWASP_GAPS = {
    "A04:2025": "a property of the application and its TLS, not of requests",
    "A06:2025": "design; shows up in no single request",
    "A09:2025": "AgentMirage adds a log of automated attackers, but cannot fix the application's own logging",
    "A10:2025": "the application's error handling; `behavior.probe_until_ok` sees a client iterating on errors",
    "API1:2023": "needs to know which object belongs to whom (the application's job)",
    "API3:2023": "same: which properties a user may read or write",
    "API6:2023": "business flows are the application's; rate limits there, AgentMirage scores the clients",
    "API8:2023": "the probes for it are covered under A02:2025",
    "API10:2023": "about the API's own outbound calls",
}
OWASP_INTRO = """# OWASP coverage

Generated by `agentmirage export owasp > docs/OWASP.md` from `agentmirage/rules/catalog.yaml`; a test
fails when the two differ.

AgentMirage looks at requests and at clients over time. That makes the OWASP **Automated Threats to Web
Applications** (OAT) its home ground, and the parts of the **Top 10:2025** and the **API Security Top 10:2023**
that show up as attack traffic (injection, traversal, SSRF, probes for misconfigured or vulnerable software) its
second one. It is not a WAF: payloads are scored by default and refused on the first request only on sites set to
`payloads: refuse`. For full payload inspection put the OWASP Core Rule Set in front or next to it; `agentmirage
export modsecurity --action crs` adds AgentMirage's markers to CRS's own anomaly score (see INTEGRATION.md).

"""


def owasp_markdown() -> str:
    data = catalog.compiled(catalog.load())
    rules = [*data["signatures"], *data["behaviors"],
             *({**data["deception"][k], "id": f"deception.{k}"} for k in ("html_comment_trap", "robots_trap", "honeytoken"))]
    by_ref: dict[str, list[dict[str, Any]]] = {}
    for r in rules:
        for ref in r.get("owasp", []):
            by_ref.setdefault(ref, []).append(r)

    def key(ref: str) -> tuple[int, int]:
        kind = 0 if ref.startswith("A") and not ref.startswith("API") else 1 if ref.startswith("API") else 2
        return kind, int(re.sub(r"\D", "", ref.split(":")[0]))

    def refusal(r: dict[str, Any]) -> str:
        rid = r["id"]
        if r["score"] >= data["scoring"]["levels"]["block"]:
            return "first request (any site)"
        if rid in data["hostile_rules"]:
            return "first request (`bots: hostile` / `block`)"
        if rid in data.get("block_rules", []):
            return "first request (`bots: block`)"
        if rid in data.get("strict_rules", []):
            return "first request (`payloads: refuse`)"
        return "score (block at 100 points)"

    out = [OWASP_INTRO]
    for title, prefix in (("Top 10:2025", "A"), ("API Security Top 10:2023", "API"), ("Automated Threats (OAT)", "OAT")):
        out.append(f"## {title}\n\n| Reference | Rule | Score | Refused at |\n|---|---|---|---|")
        refs = sorted({r for r in [*by_ref, *OWASP_GAPS] if (r.startswith(prefix) and not (prefix == "A" and r.startswith("API")))}, key=key)
        for ref in refs:
            name = f"{ref} {OWASP_NAMES.get(ref, '')}".strip()
            if ref not in by_ref:
                out.append(f"| {name} | not covered: {OWASP_GAPS[ref]} | | |")
                continue
            for r in sorted(by_ref[ref], key=lambda r: r["id"]):
                out.append(f"| {name} | `{r['id']}` | {r['score']} | {refusal(r)} |")
                name = ""
        out.append("")
    return "\n".join(out)


FORMATS = {"modsecurity": modsecurity, "nginx-map": nginx_map, "haproxy": haproxy, "regex": regex_list}
