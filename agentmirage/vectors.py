"""Run the shared vectors against the Python engine (the JS runner mirrors this)."""

from __future__ import annotations

from typing import Any

from .engine import Event, IpState, Request, Rules, ua_family


def run_request(rules: Rules, vec: dict[str, Any]) -> list[str]:
    r = vec["request"]
    req = Request(
        method=r.get("method", "GET"),
        path=r.get("path", "/"),
        query=r.get("query", ""),
        user_agent=r.get("user_agent", ""),
        header_names=r.get("headers", []),
        body=r.get("body", ""),
    )
    if "framework" in vec and rules.is_framework(req) != vec["framework"]:
        return ["<framework mismatch>"]
    return rules.match(req)[0]


def expand(seq: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for step in seq:
        n = step.get("repeat", 1)
        for i in range(n):
            e = dict(step)
            e["t"] = step["t"] + i * step.get("every", 0)
            e["path"] = step["path"].replace("{i}", str(i))
            out.append(e)
    return out


def run_sequence(rules: Rules, vec: dict[str, Any], samples: dict[str, str]) -> dict[str, Any]:
    shared = rules.shared_name(vec.get("ip", "")) is not None
    st = IpState()
    scored: set[str] = set()
    result: dict[str, Any] = {}
    for step in expand(vec["sequence"]):
        ua = samples.get(step["ua"], step["ua"])
        req = Request(path=step["path"], query=step.get("query", ""), user_agent=ua,
                      header_names=step.get("headers", []))
        hits, marks = rules.match(req)
        ev = Event(t=step["t"], path=step["path"], status=step["status"], family=ua_family(ua),
                   hits=hits, marks=marks, nav=rules.is_framework(req))
        result = st.observe(rules, ev, step.get("extra", []), shared=shared)
        scored.update(result["scored"])
    return {"scored": sorted(scored), "level": result.get("level", "none"), "blocked": st.is_blocked(rules, st.last_t or 0),
            "refuse_alone": rules.refuse_alone(result.get("hits", []))}


def check(rules: Rules, doc: dict[str, Any]) -> list[str]:
    """Return a list of failure messages (empty when every vector passes)."""
    failures = []
    for vec in doc["vectors"]:
        if "request" in vec:
            got = run_request(rules, vec)
            if sorted(got) != sorted(vec["expect"]):
                failures.append(f"{vec['name']}: expected {sorted(vec['expect'])}, got {sorted(got)}")
            continue
        res = run_sequence(rules, vec, doc["ua_samples"])
        missing = [r for r in vec.get("fired", []) if r not in res["scored"]]
        extra = [r for r in vec.get("not_fired", []) if r in res["scored"]]
        if missing:
            failures.append(f"{vec['name']}: never scored {missing} (scored {res['scored']})")
        if extra:
            failures.append(f"{vec['name']}: must not score {extra}")
        if "level" in vec and res["level"] != vec["level"]:
            failures.append(f"{vec['name']}: level {res['level']}, expected {vec['level']}")
        for key in ("blocked", "refuse_alone"):
            if key in vec and res[key] != vec[key]:
                failures.append(f"{vec['name']}: {key} is {res[key]}")
    return failures
