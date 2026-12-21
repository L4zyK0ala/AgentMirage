"""Serve a built static site the way Cloudflare Workers static assets does.

Covers what a typical static build uses: html_handling "auto-trailing-slash",
not_found_handling "404-page", and the `_headers` file (path patterns with a
trailing `*` splat). Files or folders whose name starts with "." or "_headers"
are never served.
"""

from __future__ import annotations

import hashlib
import mimetypes
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote

EXTRA_TYPES = {
    ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml",
    ".woff2": "font/woff2", ".woff": "font/woff", ".xml": "application/xml", ".webmanifest": "application/manifest+json",
    ".json": "application/json", ".txt": "text/plain", ".html": "text/html", ".webp": "image/webp",
    ".avif": "image/avif", ".ico": "image/x-icon",
}
TEXT_TYPES = ("text/", "application/json", "application/xml", "application/manifest+json", "image/svg+xml")


@dataclass
class Result:
    status: int
    headers: dict[str, str]
    file: Path | None = None
    location: str | None = None


def parse_headers_file(text: str) -> list[tuple[str, list[tuple[str, str]]]]:
    rules: list[tuple[str, list[tuple[str, str]]]] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            rules.append((line.strip(), []))
        elif rules and ":" in line:
            name, value = line.strip().split(":", 1)
            rules[-1][1].append((name.strip(), value.strip()))
    return rules


def _pattern_matches(pattern: str, path: str) -> bool:
    if pattern.endswith("*"):
        return path.startswith(pattern[:-1])
    return path == pattern


class StaticSite:
    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self._headers_mtime: int | None = None
        self.header_rules: list[tuple[str, list[tuple[str, str]]]] = []
        self._reload_headers()

    def _reload_headers(self) -> None:
        """Re-read _headers when a publish changed it (cheap stat per request)."""
        hf = self.root / "_headers"
        try:
            mtime = hf.stat().st_mtime_ns
        except FileNotFoundError:
            self._headers_mtime, self.header_rules = None, []
            return
        if mtime != self._headers_mtime:
            self.header_rules = parse_headers_file(hf.read_text(encoding="utf-8"))
            self._headers_mtime = mtime

    def _file(self, rel: str) -> Path | None:
        parts = [p for p in rel.split("/") if p]
        if any(p.startswith(".") or p == "_headers" or p == ".." for p in parts):
            return None
        p = (self.root / "/".join(parts)).resolve()
        if p != self.root and self.root not in p.parents:
            return None
        return p if p.is_file() else None

    def headers_for(self, path: str) -> dict[str, str]:
        out: dict[str, str] = {}
        for pattern, hdrs in self.header_rules:
            if _pattern_matches(pattern, path):
                for k, v in hdrs:
                    out[k] = v
        return out

    def resolve(self, raw_path: str) -> Result:
        self._reload_headers()
        path = unquote(raw_path)
        if "\x00" in path:
            return self._not_found(raw_path)
        if path.endswith(".html") and self._file(path):
            # Workers serves /page.html at /page; keep one URL per page.
            target = path[:-5]
            if target.endswith("/index"):
                target = target[:-5]
            return Result(307, {}, location=target or "/")
        if path.endswith("/"):
            f = self._file(path + "index.html")
            if f:
                return self._ok(f, raw_path)
            f = self._file(path.rstrip("/") + ".html") if path != "/" else None
            if f:
                return Result(307, {}, location=path.rstrip("/"))
            return self._not_found(raw_path)
        f = self._file(path)
        if f:
            return self._ok(f, raw_path)
        f = self._file(path + ".html")
        if f:
            return self._ok(f, raw_path)
        if self._file(path + "/index.html"):
            return Result(307, {}, location=path + "/")
        return self._not_found(raw_path)

    def _ok(self, f: Path, raw_path: str) -> Result:
        return Result(200, self._file_headers(f, raw_path), file=f)

    def _not_found(self, raw_path: str) -> Result:
        f = self._file("404.html")
        headers = self._file_headers(f, raw_path) if f else {"Content-Type": "text/plain; charset=utf-8"}
        headers.pop("ETag", None)
        headers["Cache-Control"] = "no-store"
        return Result(404, headers, file=f)

    def _file_headers(self, f: Path, raw_path: str) -> dict[str, str]:
        ctype = EXTRA_TYPES.get(f.suffix.lower()) or mimetypes.guess_type(f.name)[0] or "application/octet-stream"
        if ctype.startswith(TEXT_TYPES) and "charset" not in ctype:
            ctype += "; charset=utf-8"
        st = f.stat()
        etag = '"' + hashlib.sha1(f"{st.st_mtime_ns}-{st.st_size}".encode()).hexdigest()[:20] + '"'
        headers = {"Content-Type": ctype, "ETag": etag, "Cache-Control": "public, max-age=0, must-revalidate"}
        headers.update(self.headers_for(unquote(raw_path)))
        return headers


def file_bytes(f: Path) -> bytes:
    with open(f, "rb") as fh:
        return fh.read()


def is_html(headers: dict[str, str]) -> bool:
    return headers.get("Content-Type", "").startswith("text/html")

