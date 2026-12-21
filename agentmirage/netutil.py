"""Address helpers shared by the proxy, the log replay and the wizard (no aiohttp needed)."""

from __future__ import annotations

import ipaddress

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _nets(values: list[str] | None) -> list[Network]:
    return [ipaddress.ip_network(v, strict=False) for v in values or []]


CLIENT_IP_HEADERS = ("cf-connecting-ip", "x-forwarded-for", "x-real-ip", "none")


def resolve_client_ip(peer: str, header_name: str, header_value: str | None, trusted: list[Network]) -> str:
    """The visitor's IP, believing a header only when the connection comes from a trusted proxy.

    For X-Forwarded-For the list is walked right to left and trusted hops are skipped, so a
    client cannot plant an address by sending its own X-Forwarded-For.
    """
    if header_name == "none" or not header_value or not _in(peer, trusted):
        return peer
    if header_name == "x-forwarded-for":
        hops = [h.strip() for h in header_value.split(",") if h.strip()]
        for hop in reversed(hops):
            try:
                addr = str(ipaddress.ip_address(hop))
            except ValueError:
                return peer
            if not _in(addr, trusted):
                return addr
        return peer
    try:
        return str(ipaddress.ip_address(header_value.strip()))
    except ValueError:
        return peer


def _in(ip: str, nets: list[Network]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)
