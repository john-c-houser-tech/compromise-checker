"""Where a server may let this machine's key in from: step 1 of Connect this server (John,
2026-12-19, plans/server-setup-guide-plan-2026-12-19.md).

The box starts with this machine's own address as the server will see it, when that can be known
here: the local address the system's routing would send from to reach that server. Asking the
routing sends nothing anywhere: connecting a UDP socket only asks the routing table, and no packet
leaves. A server given by name is first looked up, as a check would look it up, so the address is
the one a check connects to (John, 2026-12-19): that one question goes to this machine's DNS
resolver, and nothing to the server. Only an answer that holds for every address the name has is
filled in. A private address on the way to a public server means a
router in between rewrites it, so the box starts empty, and "Find it for me" can ask one outside
site, only when someone clicks it."""

from __future__ import annotations

import ipaddress
import socket
import threading

from checker.packs.pull import PullError, fetch

LOOKUP = "https://api.ipify.org"  # it answers over IPv4 only, so with an IPv4 address
LOOKUP_SITE = "api.ipify.org"
RESOLVE_SECONDS = 2.0  # a page waits no longer for DNS than this


def _literal(address: str):
    """The address, with an IPv4 one written as IPv6 (::ffff:198.51.100.7) as the IPv4 one it is:
    that's what a server sees, and what a from= line must name."""
    try:
        found = ipaddress.ip_address(address.strip("[]"))
    except ValueError:
        return None
    return getattr(found, "ipv4_mapped", None) or found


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


def targets(server_address: str, port: int = 22) -> list:
    """Every address a check might connect to: the server's own, or each that its name resolves
    to, since a connection tries the next when one fails. Empty if the name can't be resolved."""
    literal = _literal(server_address)
    return [literal] if literal is not None else _resolve(server_address, port)


def suggestion(server_address: str, port: int = 22) -> dict[str, object]:
    """What step 1 starts with: {"address": what to fill in, or "", "behind_router": whether only
    an outside site can tell, "why": which note goes with it}. "why" is "routed" (this machine's
    address), "network6" (its IPv6 network: the address itself changes now and then), "router",
    "unresolved" (a name that couldn't be looked up), "several" (a name whose addresses this
    machine reaches from different addresses of its own), or "" (nothing to say). Nothing is
    guessed: a wrong address would lock this machine out."""
    found = targets(server_address, port)
    if not found:
        return {"address": "", "behind_router": False, "why": "unresolved"}
    each = [_for(target, port) for target in found]
    if any(one != each[0] for one in each):
        return {"address": "", "behind_router": False, "why": "several"}
    return each[0]


def _for(target, port: int) -> dict[str, object]:
    local = _local_toward(target, port)
    if local is None or local.is_loopback:
        return {"address": "", "behind_router": False, "why": ""}
    if target.is_global and not local.is_global:
        # Find it for me can only tell an IPv4 address, so it's offered for an IPv4 server only.
        return {"address": "", "behind_router": target.version == 4, "why": "router"}
    return _filled(local)


def _resolve(name: str, port: int) -> list:
    return all_addresses(name, port)


def all_addresses(name: str, port: int, lookup=None, wait: float = RESOLVE_SECONDS) -> list:
    """Each address the system's resolver gives for `name`, in its order, once each: [] if none
    within `wait` seconds."""
    got: dict[str, list] = {}
    lookup = lookup or socket.getaddrinfo

    def ask() -> None:
        try:
            infos = lookup(name, port or 22, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError, ValueError):
            return
        seen: list = []
        for info in infos:
            address = _literal(str(info[4][0]).split("%", 1)[0])
            if address is not None and address not in seen:
                seen.append(address)
        got["addresses"] = seen

    worker = threading.Thread(target=ask, daemon=True)
    worker.start()
    worker.join(wait)
    return got.get("addresses", [])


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
    """This machine's IPv4 address as the internet sees it, from LOOKUP_SITE: one HTTPS request
    with nothing in it but what any request carries. LookupFailed when it can't be had, or the
    answer isn't one IPv4 internet address."""
    try:
        body = (fetcher or fetch)(LOOKUP, 64)
    except PullError as exc:
        raise LookupFailed(str(exc)) from None
    seen = _literal((body or b"").decode("ascii", "replace").strip())
    if seen is None or seen.version != 4 or not seen.is_global:
        raise LookupFailed(f"{LOOKUP_SITE} didn't answer with an IPv4 internet address")
    return str(seen)
