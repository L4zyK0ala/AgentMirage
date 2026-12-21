"""Load, validate and compile the rule catalog (agentmirage/rules/catalog.yaml)."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

PACKAGE = Path(__file__).resolve().parent
ROOT = PACKAGE.parent
CATALOG_PATH = PACKAGE / "rules" / "catalog.yaml"
VECTORS_PATH = PACKAGE / "rules" / "test_vectors.yaml"
GENERATED_DIR = ROOT / "edge" / "src" / "generated"

FIELDS = {"user_agent", "path", "query", "params", "header_names"}
OPS = {"contains", "equals", "prefix", "regex"}
CONFIDENCE = {"high", "medium", "low"}
SOURCES = {"E", "P", "PT", "A", "T", "AD"}
BEHAVIOR_KINDS = {
    "ua_family_mix",
    "burst_pause",
    "status_ratio",
    "distinct_paths",
    "mark_then_distinct_paths",
    "errors_then_ok",
    "ua_family_count",
    "distinct_categories_hits",
    "paired_request",
}
UA_FAMILIES = {
    "empty", "curl", "wget", "python", "go", "node", "java", "ruby", "php",
    "aws", "headless", "scanner", "bot", "browser", "other",
}
PAIR_FAMILIES = UA_FAMILIES | {"headless_or_browser"}

# Constructs whose meaning differs between Python `re` and JS RegExp, or that
# invite catastrophic backtracking on attacker-controlled input.
_FORBIDDEN_REGEX = [
    (re.compile(r"\(\?<[=!]"), "lookbehind"),
    (re.compile(r"\(\?P?<\w"), "named group"),
    (re.compile(r"\(\?[aiLmsux]+[):]"), "inline flag (use `ci`)"),
    (re.compile(r"\\[1-9]"), "backreference"),
    (re.compile(r"\\[AZz]"), "Python-only anchor"),
    (re.compile(r"\([^()]*[+*]\)[+*{]"), "nested quantifier"),
]


class CatalogError(ValueError):
    pass


@dataclass(frozen=True)
class Catalog:
    raw: dict[str, Any]

    @property
    def signatures(self) -> list[dict[str, Any]]:
        return self.raw["signatures"]

    @property
    def behaviors(self) -> list[dict[str, Any]]:
        return self.raw["behaviors"]


def load(path: Path = CATALOG_PATH) -> Catalog:
    with path.open(encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    validate(raw)
    return Catalog(raw)


def _req(cond: bool, msg: str) -> None:
    if not cond:
        raise CatalogError(msg)


def check_regex(pattern: str, where: str) -> None:
    for rx, what in _FORBIDDEN_REGEX:
        _req(not rx.search(pattern), f"{where}: regex uses {what}: {pattern!r}")
    try:
        re.compile(pattern)
    except re.error as exc:
        raise CatalogError(f"{where}: bad regex: {exc}") from exc


def validate(raw: dict[str, Any]) -> None:
    _req(raw.get("version") == 1, "catalog version must be 1")
    categories = raw.get("categories") or []
    _req(len(categories) == len(set(categories)) > 0, "categories must be a non-empty unique list")

    scoring = raw.get("scoring") or {}
    levels = scoring.get("levels") or {}
    _req(set(levels) == {"block", "suspect", "watch"}, "scoring.levels needs block/suspect/watch")
    _req(levels["block"] > levels["suspect"] > levels["watch"] > 0, "levels must be block > suspect > watch > 0")
    for key in ("half_life_seconds", "dedupe_seconds", "block_seconds"):
        _req(isinstance(scoring.get(key), int) and scoring[key] > 0, f"scoring.{key} must be a positive int")

    shared = raw.get("shared_addresses") or {}
    _req(set(shared) == {"refuse_at", "refuse_rules", "networks"},
         "shared_addresses needs refuse_at/refuse_rules/networks")
    _req(isinstance(shared["refuse_at"], int) and shared["refuse_at"] > 0,
         "shared_addresses.refuse_at must be a positive int")
    for net in shared["networks"]:
        _req(set(net) == {"cidr", "name"} and bool(net["name"]), "shared_addresses.networks need cidr and name")
        try:
            ipaddress.ip_network(net["cidr"])
        except ValueError as exc:
            raise CatalogError(f"shared_addresses: {exc}") from exc

    limits = raw.get("limits") or {}
    _req(set(limits) == {"user_agent", "path", "query", "body"}, "limits needs user_agent/path/query/body")

    seen: set[str] = set()

    def common(rule: dict[str, Any], where: str) -> None:
        rid = rule.get("id")
        _req(isinstance(rid, str) and re.fullmatch(r"[a-z0-9_]+(\.[a-z0-9_]+)+", rid or "") is not None,
             f"{where}: id must look like group.name")
        _req(rid not in seen, f"duplicate id {rid}")
        seen.add(rid)
        _req(rule.get("category") in categories, f"{rid}: unknown category {rule.get('category')}")
        _req(isinstance(rule.get("score"), int) and 0 < rule["score"] <= 100, f"{rid}: score must be 1..100")
        _req(rule.get("confidence") in CONFIDENCE, f"{rid}: confidence must be one of {sorted(CONFIDENCE)}")
        srcs = rule.get("sources") or []
        _req(bool(srcs) and set(srcs) <= SOURCES, f"{rid}: sources must be a non-empty subset of {sorted(SOURCES)}")
        if rule.get("category") == "ai_framework":
            _req(bool(rule.get("framework")), f"{rid}: ai_framework rules need `framework`")

    for i, sig in enumerate(raw.get("signatures") or []):
        where = f"signatures[{i}]"
        common(sig, where)
        rid = sig["id"]
        _req(sig.get("field") in FIELDS, f"{rid}: field must be one of {sorted(FIELDS)}")
        _req(sig.get("op") in OPS, f"{rid}: op must be one of {sorted(OPS)}")
        _req(isinstance(sig.get("value"), str) and sig["value"] != "", f"{rid}: value must be a non-empty string")
        _req(isinstance(sig.get("ci"), bool), f"{rid}: ci must be true/false")
        if sig["op"] == "regex":
            check_regex(sig["value"], rid)
        for mark in sig.get("marks") or []:
            _req(re.fullmatch(r"[a-z_]+", mark) is not None, f"{rid}: bad mark {mark!r}")

    marks = {m for s in raw["signatures"] for m in s.get("marks") or []}
    for i, beh in enumerate(raw.get("behaviors") or []):
        common(beh, f"behaviors[{i}]")
        rid = beh["id"]
        _req(beh.get("kind") in BEHAVIOR_KINDS, f"{rid}: unknown kind {beh.get('kind')}")
        params = beh.get("params") or {}
        _req(isinstance(params.get("window_seconds"), (int, float)) and params["window_seconds"] > 0,
             f"{rid}: params.window_seconds must be > 0")
        if beh["kind"] == "mark_then_distinct_paths":
            _req(params.get("mark") in marks, f"{rid}: mark {params.get('mark')!r} is set by no signature")
        if beh["kind"] == "ua_family_count":
            _req(params.get("family") in UA_FAMILIES, f"{rid}: unknown family")
        if beh["kind"] == "paired_request":
            for k in ("first_family", "second_family"):
                _req(params.get(k) in PAIR_FAMILIES, f"{rid}: unknown {k}")

    for rid in shared["refuse_rules"]:
        _req(rid in seen, f"shared_addresses.refuse_rules: unknown rule {rid}")
    _req(bool(raw.get("hostile_rules")), "hostile_rules is required")
    for rid in raw["hostile_rules"]:
        _req(rid in seen, f"hostile_rules: unknown rule {rid}")

    ft = raw.get("framework_traffic") or {}
    _req(set(ft) <= {"header_names", "query_params", "path_prefixes"}, "framework_traffic: unknown key")
    for key in ("header_names", "query_params", "path_prefixes"):
        _req(all(isinstance(x, str) and x for x in ft.get(key) or []), f"framework_traffic.{key} must be strings")
    _req(all(h == h.lower() for h in ft.get("header_names") or []), "framework_traffic.header_names must be lower case")
    for beh in raw.get("behaviors") or []:
        v = (beh.get("params") or {}).get("ignore_framework_traffic", False)
        _req(isinstance(v, bool), f"{beh.get('id')}: ignore_framework_traffic must be true/false")

    dec = raw.get("deception") or {}
    for key in ("html_comment_trap", "robots_trap", "honeytoken"):
        part = dec.get(key) or {}
        _req(part.get("category") in categories, f"deception.{key}: unknown category")
        _req(isinstance(part.get("score"), int) and 0 < part["score"] <= 100, f"deception.{key}: bad score")
    _req("{path}" in (dec.get("html_comment_trap") or {}).get("comment_template", ""),
         "deception.html_comment_trap.comment_template must contain {path}")
    _req(bool((dec.get("agent_notice") or "").strip()), "deception.agent_notice is required")


def compiled(cat: Catalog) -> dict[str, Any]:
    """The JSON the sensors load: catalog minus prose, sorted for stable diffs."""
    drop = {"note", "sources"}

    def slim(rule: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in rule.items() if k not in drop}

    dec = cat.raw["deception"]
    return {
        "version": cat.raw["version"],
        "scoring": cat.raw["scoring"],
        "shared_addresses": cat.raw["shared_addresses"],
        "hostile_rules": cat.raw["hostile_rules"],
        "categories": cat.raw["categories"],
        "limits": cat.raw["limits"],
        "framework_traffic": cat.raw.get("framework_traffic") or {},
        "signatures": [slim(s) for s in cat.signatures],
        "behaviors": [slim(b) for b in cat.behaviors],
        "deception": {
            "html_comment_trap": slim(dec["html_comment_trap"]),
            "robots_trap": slim(dec["robots_trap"]),
            "honeytoken": slim(dec["honeytoken"]),
            "decoy_env": slim(dec["decoy_env"]),
            "agent_notice": " ".join(dec["agent_notice"].split()),
        },
    }


def dump_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def load_vectors(path: Path = VECTORS_PATH) -> dict[str, Any]:
    with path.open(encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    _req(isinstance(doc.get("ua_samples"), dict), "vectors file needs ua_samples")
    for v in doc["vectors"]:
        _req(isinstance(v.get("name"), str), "every vector needs a name")
        _req(("request" in v) != ("sequence" in v), f"{v['name']}: needs exactly one of request/sequence")
        if "request" in v:
            _req(isinstance(v.get("expect"), list), f"{v['name']}: expect must be a list of rule ids")
    return doc


def write_generated(cat: Catalog, vectors: dict[str, Any]) -> list[Path]:
    GENERATED_DIR.mkdir(parents=True, exist_ok=True)
    out = {
        GENERATED_DIR / "rules.json": dump_json(compiled(cat)),
        GENERATED_DIR / "vectors.json": dump_json(vectors),
    }
    for p, text in out.items():
        p.write_text(text, encoding="utf-8")
    return list(out)


def generated_is_current(cat: Catalog, vectors: dict[str, Any]) -> bool:
    try:
        return (
            (GENERATED_DIR / "rules.json").read_text(encoding="utf-8") == dump_json(compiled(cat))
            and (GENERATED_DIR / "vectors.json").read_text(encoding="utf-8") == dump_json(vectors)
        )
    except FileNotFoundError:
        return False
