"""Network diagnostics (native, read-only)."""

from __future__ import annotations

import socket
from typing import Any

import psutil

from core.models import ActionResult
from service.operations.base import OperationContext, table_result


def interfaces(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    """List network adapters with their addresses and link state."""

    stats = psutil.net_if_stats()
    rows: list[dict[str, Any]] = []
    for name, addresses in sorted(psutil.net_if_addrs().items()):
        stat = stats.get(name)
        mac = ""
        ipv4: list[str] = []
        ipv6: list[str] = []
        for address in addresses:
            family = getattr(address, "family", None)
            if family == psutil.AF_LINK:
                mac = address.address
            elif family == socket.AF_INET:
                ipv4.append(f"{address.address} ({address.netmask or '-'})")
            elif family == socket.AF_INET6:
                ipv6.append(address.address.split("%")[0])
        rows.append(
            {
                "Adapter": name,
                "State": "up" if stat and stat.isup else "down",
                "Speed (Mb/s)": stat.speed if stat and stat.speed else "-",
                "MTU": stat.mtu if stat else "-",
                "MAC": mac or "-",
                "IPv4": ", ".join(ipv4) or "-",
                "IPv6": ", ".join(ipv6) or "-",
            }
        )
    columns = ["Adapter", "State", "Speed (Mb/s)", "MTU", "MAC", "IPv4", "IPv6"]
    return table_result("network.interfaces", columns, rows)


def dns_lookup(params: dict[str, Any], ctx: OperationContext) -> ActionResult:
    """Resolve a host name using the system resolver."""

    host = params["host"]
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        return ActionResult(
            action_id="network.dns_lookup",
            ok=False,
            exit_code=1,
            stderr=f"DNS lookup failed for {host!r}: {exc.strerror or exc}",
        )
    seen: set[tuple[str, str]] = set()
    rows: list[dict[str, Any]] = []
    for family, _type, _proto, canonical, sockaddr in infos:
        address = sockaddr[0]
        kind = "IPv6" if family == socket.AF_INET6 else "IPv4"
        if (kind, address) in seen:
            continue
        seen.add((kind, address))
        rows.append({"Type": kind, "Address": address, "Canonical name": canonical or "-"})
    return table_result("network.dns_lookup", ["Type", "Address", "Canonical name"], rows)
