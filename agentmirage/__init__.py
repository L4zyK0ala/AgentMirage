"""AgentMirage: detect and block AI-driven offensive tooling against web services."""

__version__ = "0.1.0"

import os as _os


def env(name: str, default: str | None = None) -> str | None:
    """AGENTMIRAGE_<name>, or the pre-rename AIDOME_<name> (kept so older deployments keep working)."""
    for key in (f"AGENTMIRAGE_{name}", f"AIDOME_{name}"):
        value = _os.environ.get(key)
        if value:
            return value
    return default
