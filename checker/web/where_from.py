"""Where a server may let this machine's key in from: step 1 of Connect this server (John,
2026-12-19, plans/server-setup-guide-plan-2026-12-19.md).

The box starts with this machine's own address as the server will see it, when that can be known
here: the local address the system's routing would send from to reach that server. Finding it
sends nothing anywhere: connecting a UDP socket only asks the routing table, and no packet leaves.
A private address on the way to a public server means a router in between rewrites it, so the box
starts empty, and "Find it for me" can ask one outside site, only when someone clicks it."""

from __future__ import annotations

import ipaddress
import socket

from checker.packs.pull import PullError, fetch

LOOKUP = "https://api.ipify.org"
LOOKUP_SITE = "api.ipify.org"
# For a server named rather than numbered: the routing toward anywhere outside this network,
# without asking DNS (a page view contacts nothing). Documentation addresses, which nothing answers:
# a UDP socket "connected" to them only asks the routing table, and sends no packet.
_PUBLIC_V4, _PUBLIC_V6 = "203.0.113.1", "2001:db8::1"


def _literal(address: str):
    try:
        return ipaddress.ip_address(address.strip("[]"))
    except ValueError:
        return None


def _local_toward(target, port: int):
    family = socket.AF_INET6 if target.version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.connect((str(target), port or 22))
            found = probe.getsockname()[0]
    except OSError:
        return None
    local = _literal(found.split("%", 1)[0])
    return None if local is None or local.is_unspecified else local


def suggestion(server_address: str, port: int = 22) -> dict[str, object]:
    """What step 1 starts with: {"address": what to fill in, or "", "behind_router": whether
    only an outside site can tell}. A server on this machine itself gets nothing to fill in."""
    target = _literal(server_address)
    public_server = target is None or target.is_global
    if target is None:
        local = _local_toward(_literal(_PUBLIC_V4), port) or _local_toward(
            _literal(_PUBLIC_V6), port
        )
    else:
        local = _local_toward(target, port)
    if local is None or local.is_loopback:
        return {"address": "", "behind_router": False}
    if public_server and not local.is_global:
        return {"address": "", "behind_router": True}
    return {"address": str(local), "behind_router": False}


class LookupFailed(RuntimeError):
    pass


def ask_outside(fetcher=None) -> str:
    """This machine's address as the internet sees it, from LOOKUP_SITE: one HTTPS request with
    nothing in it but what any request carries. LookupFailed when it can't be had."""
    try:
        body = (fetcher or fetch)(LOOKUP, 64)
    except PullError as exc:
        raise LookupFailed(str(exc)) from None
    seen = _literal((body or b"").decode("ascii", "replace").strip())
    if seen is None or not seen.is_global:
        raise LookupFailed(f"{LOOKUP_SITE} didn't answer with an internet address")
    return str(seen)
