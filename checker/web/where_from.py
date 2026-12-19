"""Where a server may let this machine's key in from: step 1 of Connect this server (John,
2026-12-19, plans/server-setup-guide-plan-2026-12-19.md).

The box starts with this machine's own address as the server will see it, when that can be known
here: the local address the system's routing would send from to reach that server. Asking the
routing sends nothing anywhere: connecting a UDP socket only asks the routing table, and no packet
leaves. A server given by name is first looked up, as a check would look it up, so the address is
the one a check connects to (John, 2026-12-19): that one question goes to this machine's DNS
resolver, and nothing to the server. A private address on the way to a public server means a
router in between rewrites it, so the box starts empty, and "Find it for me" can ask one outside
site, only when someone clicks it."""

from __future__ import annotations

import ipaddress
import socket
import threading

from checker.packs.pull import PullError, fetch

LOOKUP = "https://api.ipify.org"
LOOKUP_SITE = "api.ipify.org"
# For a server named rather than numbered: the routing toward anywhere outside this network,
# when the name didn't resolve in time. Documentation addresses, which nothing answers:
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
    """What step 1 starts with: {"address": what to fill in, or "", "behind_router": whether only
    an outside site can tell, "why": which note goes with it}. "why" is "routed" (this machine's
    address), "network6" (its IPv6 network: the address itself changes now and then), "router",
    "named" (a server given by name that this machine could reach over IPv4 or IPv6, so which
    address it sees can't be told), or "" (nothing to say: a server on this machine itself)."""
    target = _literal(server_address) or _resolve(server_address, port)
    if target is None:
        return _for_a_name(port)
    local = _local_toward(target, port)
    if local is None or local.is_loopback:
        return {"address": "", "behind_router": False, "why": ""}
    if target.is_global and not local.is_global:
        return {"address": "", "behind_router": True, "why": "router"}
    return _filled(local)


RESOLVE_SECONDS = 2.0  # a page waits no longer for DNS than this


def _resolve(name: str, port: int):
    return first_address(name, port)


def first_address(name: str, port: int, lookup=None, wait: float = RESOLVE_SECONDS):
    """The address a check would connect to for `name`: the first that the system's resolver gives,
    as the transport takes it. None if it can't be had within `wait` seconds."""
    got: dict[str, object] = {}
    lookup = lookup or socket.getaddrinfo

    def ask() -> None:
        try:
            infos = lookup(name, port or 22, type=socket.SOCK_STREAM)
            got["address"] = _literal(str(infos[0][4][0]).split("%", 1)[0])
        except (OSError, UnicodeError, IndexError, ValueError):
            pass

    worker = threading.Thread(target=ask, daemon=True)
    worker.start()
    worker.join(wait)
    return got.get("address")


def _for_a_name(port: int) -> dict[str, object]:
    # The name didn't resolve in time, so its addresses aren't known: only which ways out there are.
    four = _local_toward(_literal(_PUBLIC_V4), port)
    six = _local_toward(_literal(_PUBLIC_V6), port)
    if six is not None and six.version == 6 and six.is_global:
        if four is None:
            return _filled(six)
        return {"address": "", "behind_router": not four.is_global, "why": "named"}
    if four is None or four.is_loopback:
        return {"address": "", "behind_router": False, "why": ""}
    if not four.is_global:
        return {"address": "", "behind_router": True, "why": "router"}
    return _filled(four)


def _filled(local) -> dict[str, object]:
    """This machine's own address; for an IPv6 one, its /64, since a desktop's IPv6 address is
    usually a temporary one that changes within hours or days, and the network stays."""
    if local.version == 6 and local.is_global:
        network = ipaddress.ip_network(f"{local}/64", strict=False)
        return {"address": str(network), "behind_router": False, "why": "network6"}
    return {"address": str(local), "behind_router": False, "why": "routed"}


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
