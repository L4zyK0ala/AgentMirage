"""AgentMirage: detect and block AI-driven offensive tooling against web services."""

__version__ = "0.4.0"

import datetime as _dt
import os as _os
import re as _re
from zoneinfo import ZoneInfo as _ZoneInfo, ZoneInfoNotFoundError as _ZoneInfoNotFoundError

DEFAULT_TZ = _dt.timezone(_dt.timedelta(hours=3))
_OFFSET_RE = _re.compile(r"^(?:UTC|GMT)?([+-])(\d{1,2})(?::?(\d{2}))?$", _re.I)


def env(name: str, default: str | None = None) -> str | None:
    """AGENTMIRAGE_<name>, or the pre-rename AIDOME_<name> (kept so older deployments keep working)."""
    for key in (f"AGENTMIRAGE_{name}", f"AIDOME_{name}"):
        value = _os.environ.get(key)
        if value:
            return value
    return default


def local_tz() -> _dt.tzinfo:
    """Display and daily-rollover timezone from AGENTMIRAGE_TZ (IANA name or UTC±HH[:MM]); defaults to UTC+3."""
    spec = (env("TZ") or "").strip()
    if not spec:
        return DEFAULT_TZ
    if spec.upper() in ("UTC", "Z", "GMT"):
        return _dt.timezone.utc
    m = _OFFSET_RE.match(spec)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        hours, mins = int(m.group(2)), int(m.group(3) or 0)
        if hours <= 14 and mins < 60:
            return _dt.timezone(_dt.timedelta(hours=sign * hours, minutes=sign * mins))
    try:
        return _ZoneInfo(spec)
    except (_ZoneInfoNotFoundError, ValueError):
        return DEFAULT_TZ


def tz_label() -> str:
    """Short label for the active timezone (e.g. 'UTC+3', 'Europe/Berlin', 'UTC')."""
    spec = (env("TZ") or "").strip()
    return spec if spec else "UTC+3"
