"""How much each kind of client asks for, counted without keeping addresses.

``events`` holds only requests that scored, so a client that looks ordinary and copies the data slowly is invisible
there. This counts every request per day, site and kind of client, and how many clients reached 1, 10, 100, 1,000 and
10,000 requests that day. The per-address counts behind those steps live in memory for the current day only and are
never written or logged; a restart starts them again, so a client active before and after it counts twice.
"""

from __future__ import annotations

import ipaddress

STEPS = (1, 10, 100, 1000, 10_000)
MAX_CLIENTS = 200_000          # addresses held in memory; past it requests are still counted, new clients are not
Key = tuple[str, str, str]     # (day, site, kind)


def unit(ip: str) -> str:
    """An IPv6 customer usually holds a whole /64, so that counts as one client."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(addr) if addr.version == 4 else str(ipaddress.ip_network(f"{ip}/64", strict=False).network_address)


class Traffic:
    def __init__(self) -> None:
        self.day = ""
        self.seen: dict[tuple[str, str, str], int] = {}      # (site, kind, client) -> requests today
        self.rows: dict[Key, list[int]] = {}                 # requests, refused, limited, then one per step

    def add(self, day: str, site: str, kind: str, ip: str, status: int) -> None:
        if day != self.day:
            self.day, self.seen = day, {}
        row = self.rows.setdefault((day, site, kind), [0] * (3 + len(STEPS)))
        row[0] += 1
        row[1] += status == 403
        row[2] += status == 429
        key = (site, kind, unit(ip))
        if key not in self.seen and len(self.seen) >= MAX_CLIENTS:
            return
        n = self.seen[key] = self.seen.get(key, 0) + 1
        if n in STEPS:
            row[3 + STEPS.index(n)] += 1

    def take(self) -> dict[Key, list[int]]:
        """The counts since the last call, to be added to the table."""
        rows, self.rows = self.rows, {}
        return rows

    def restore(self, rows: dict[Key, list[int]]) -> None:
        """Merge unsaved counts back after a failed database write."""
        for key, vals in rows.items():
            cur = self.rows.get(key)
            if cur is None:
                self.rows[key] = list(vals)
            else:
                for i, v in enumerate(vals):
                    cur[i] += v
