"""An outside view of a server's open TCP ports (plans/outside-port-scan-plan-2026-12-11.md).

Before a collection, the controller tries every TCP port at each address of the server it can
reach: a bare connection, nothing sent, reset at once. After the collection it tries the ports
that answered again. A port that answered both times was open while the collector read the
server's socket tables, so a check can compare the two (P.2). Nothing here judges anything:
it records what answered, what didn't, and what wasn't tried.

Decisions (John, 2026-12-11): on by default with a per-server off switch (`Host.port_scan`);
every TCP port on every run, with a time limit per server; every public address the
controller can reach, each other than the login address tried first at the SSH port, and
scanned only if it presents the server's own trusted SSH host key (Copilot's point, John's yes,
2026-12-11): the server names those addresses, and mustn't be able to aim the scan elsewhere.
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import socket
import struct
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

FORMAT = 2  # 2: the control try (control, intercepted)
PORTS = range(1, 65536)
SSH_PORT = 22  # sshd's usual port: where a server's own address is tried behind a forward
# A gentle rate: at most this many attempts under way at once for one address, each given up
# after CONNECT_SECONDS, and at most RATE begun each second. A server that refuses closed ports
# takes about a minute an address; one that drops them, about three.
CONCURRENCY = 512
CONNECT_SECONDS = 1.5
RATE = 1000
# The whole scan of one server, all its addresses, before and after the collection.
SECONDS = 15 * 60
ADDRESSES = 8  # at most, per server: the login address's and the server's own public ones
# The control try (John, 2026-12-11): addresses set aside for documentation, which the internet
# never routes, so nothing should answer there. If something does, a device on the
# controller's own network answers for every address (a transparent proxy), and an open port
# then says nothing about the server.
CONTROL_ADDRESSES = {4: "192.0.2.1", 6: "2001:db8::1"}
CONTROL_PORTS = (80, 443, 61999)
# This many attempts in a row that the network says can't arrive (no route, unreachable):
# the address isn't reachable from here, and the rest of it isn't tried.
UNREACHABLE_IN_A_ROW = 64
_UNREACHABLE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT}
# IPv6 address flags (if_inet6): still being checked as unique (tentative), or found not to
# be (dadfailed): not an address the server answers on.
_NOT_IN_USE = 0x40 | 0x08
_RESET = struct.pack("ii", 1, 0)  # SO_LINGER on, 0 s: close with a reset, not a goodbye


@dataclass
class Scan:
    """A scan under way: its record, and how many of its seconds are left for the second try
    after the collection (the collection's own time isn't the scan's)."""

    record: dict[str, Any]
    seconds_left: float


@dataclass
class Target:
    address: str
    source: str  # "login": the address the controller logs in to; "server": one it lists


def _now() -> str:
    return datetime.now(UTC).isoformat()


def public(address: str) -> bool:
    """An address worth trying from outside: global, not loopback, link-local or multicast."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


async def login_addresses(name: str, port: int) -> list[str]:
    """What the address the controller logs in to resolves to, as SSH would look it up."""
    loop = asyncio.get_running_loop()
    try:
        found = await loop.getaddrinfo(name, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    seen: list[str] = []
    for _family, _type, _proto, _canon, where in found:
        address = str(where[0])
        if "%" in address:  # IPv6 needing an interface named to connect: the scan can't
            continue  # (a link-local login address without one, as IPv4's, is tried)
        if address not in seen:
            seen.append(address)
    return seen


def server_addresses(recorded: Any) -> list[str]:
    """The public addresses in a snapshot's `addresses` (the collector's network module), of
    any shape a bundle can hold: what isn't a usable address is left out."""
    if not isinstance(recorded, dict):
        return []
    found: list[str] = []
    ipv4 = recorded.get("ipv4")
    ipv6 = recorded.get("ipv6")
    for address in ipv4 if isinstance(ipv4, list) else []:
        if isinstance(address, str):
            found.append(address)
    for item in ipv6 if isinstance(ipv6, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("address"), str):
            continue
        flags = item.get("flags")
        if isinstance(flags, int) and flags & _NOT_IN_USE:
            continue
        found.append(item["address"])
    return [a for a in found if public(a)]


def targets(login: list[str], server: list[str]) -> list[Target]:
    """The login address's own addresses first, then the server's public ones, once each."""
    out: list[Target] = []
    for address, source in [*((a, "login") for a in login), *((a, "server") for a in server)]:
        if source == "server" and not public(address):
            continue
        if address not in {t.address for t in out}:
            out.append(Target(address, source))
    return out


def raise_file_limit(wanted: int) -> None:
    """Room for the attempts under way: the soft limit on open files, up to the hard one."""
    try:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        goal = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
        if soft != resource.RLIM_INFINITY and soft < goal:
            resource.setrlimit(resource.RLIMIT_NOFILE, (goal, hard))
    except (ImportError, OSError, ValueError):
        pass  # fewer at once, then: attempts wait for a free socket


async def attempt(address: str, port: int, timeout: float = CONNECT_SECONDS) -> str:
    """One bare connection: "open", "closed" (refused), "silent" (no answer in time),
    "unreachable" (the network says it can't arrive) or "error"."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
    except OSError as exc:
        return "unreachable" if exc.errno in _UNREACHABLE else "error"
    try:
        sock.setblocking(False)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _RESET)
        loop = asyncio.get_running_loop()
        await asyncio.wait_for(loop.sock_connect(sock, (address, port)), timeout)
        return "open"
    except ConnectionRefusedError:
        return "closed"
    except TimeoutError:
        return "silent"
    except OSError as exc:
        return "unreachable" if exc.errno in _UNREACHABLE else "error"
    finally:
        sock.close()


class _Pace:
    """At most `rate` attempts begun each second, across all of one server's addresses."""

    def __init__(self, rate: int):
        self.gap = 1 / rate
        self.next = time.monotonic()
        self.lock = asyncio.Lock()

    async def wait(self) -> None:
        async with self.lock:
            now = time.monotonic()
            if self.next > now:
                await asyncio.sleep(self.next - now)
            self.next = max(self.next, now) + self.gap


def _ranges(ports: list[int]) -> list[list[int]]:
    """[1, 2, 3, 7] -> [[1, 3], [7, 7]]: ports not tried, kept short."""
    out: list[list[int]] = []
    for port in sorted(ports):
        if out and port == out[-1][1] + 1:
            out[-1][1] = port
        else:
            out.append([port, port])
    return out


async def scan_address(
    address: str,
    ports: range | list[int],
    deadline: float,
    pace: _Pace,
    *,
    concurrency: int = CONCURRENCY,
    timeout: float = CONNECT_SECONDS,
) -> dict[str, Any]:
    """Every port in `ports` at one address, until the deadline (monotonic). A port counts as
    tried only when it gave an answer: open, closed (refused) or silent. One whose try failed
    here ("error": out of sockets, say) or that the network couldn't reach is left untried, so
    a scan that couldn't really look never reads as a clean one."""
    started = _now()
    counts: dict[str, int] = {}
    opened: list[int] = []
    tried: set[int] = set()
    unreachable_run = 0
    gave_up = False  # the network said, again and again, that nothing arrives
    timed_out = False
    stop = asyncio.Event()
    queue = iter(ports)

    async def worker() -> None:
        nonlocal unreachable_run, gave_up, timed_out
        while not stop.is_set():
            port = next(queue, None)
            if port is None:
                return
            if time.monotonic() >= deadline:
                timed_out = True
                stop.set()
                return
            await pace.wait()
            if stop.is_set():  # given up while this one waited its turn
                return
            if time.monotonic() >= deadline:  # the wait for its turn can pass the limit
                timed_out = True
                stop.set()
                return
            result = await attempt(address, port, timeout)
            counts[result] = counts.get(result, 0) + 1
            if result in ("open", "closed", "silent"):
                tried.add(port)
            if result == "open":
                opened.append(port)
            unreachable_run = unreachable_run + 1 if result == "unreachable" else 0
            if unreachable_run >= UNREACHABLE_IN_A_ROW and not stop.is_set():
                gave_up = True
                stop.set()

    await asyncio.gather(*(worker() for _ in range(max(1, concurrency))))
    untried = [p for p in ports if p not in tried]
    return {
        "address": address,
        "started_at": started,
        "ended_at": _now(),
        "open": sorted(opened),
        "counts": counts,
        "unreachable": gave_up,
        "untried": _ranges(untried),
        "timed_out": timed_out,
    }


async def _control(found: list[Target], timeout: float) -> dict[str, str]:
    """The control try: each control port at the reserved address of each family the scan
    tries, all at once. "open" there means something near the controller answered."""
    families = {ipaddress.ip_address(t.address).version for t in found if _literal(t.address)}
    tries = [
        (CONTROL_ADDRESSES[family], port)
        for family in sorted(families)
        if family in CONTROL_ADDRESSES
        for port in CONTROL_PORTS
    ]
    results = await asyncio.gather(*(attempt(a, p, timeout) for a, p in tries))
    return {f"{a} {p}": result for (a, p), result in zip(tries, results, strict=True)}


def _literal(address: str) -> bool:
    """A literal address of either family (the targets always are)."""
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return False
    return True


async def before(
    found: list[Target],
    ssh_port: int,
    *,
    seconds: float | None = None,
    ports: range | list[int] | None = None,
    concurrency: int = CONCURRENCY,
    timeout: float = CONNECT_SECONDS,
    rate: int = RATE,
    same_server: Callable[[str, int], Awaitable[str]] | None = None,
) -> Scan:
    """The scan before a collection: each address is first tried at the SSH port, and one
    that doesn't answer there isn't scanned (decision 3).

    The SSH port is touched once an address, by that first try, and not again by the scan or
    the second try: sshd logs each touch, and fail2ban's sshd filter in its aggressive mode
    counts them, so more could have the controller banned. The collection's own login shows
    it is open."""
    seconds = SECONDS if seconds is None else seconds
    ports = PORTS if ports is None else ports  # read now, so tests can make it small
    raise_file_limit(concurrency * 8)
    deadline = time.monotonic() + seconds
    pace = _Pace(rate)
    record: dict[str, Any] = {
        "format": FORMAT,
        "ports": _ranges(list(ports)),
        "ssh_port": ssh_port,
        "deadline_seconds": seconds,
        "addresses": [],
    }
    record["control"] = await _control(found, timeout)
    record["intercepted"] = [
        where for where, result in record["control"].items() if result == "open"
    ]
    for number, target in enumerate(found):
        entry: dict[str, Any] = {"address": target.address, "source": target.source}
        if number >= ADDRESSES:  # named, so an address left out never looks scanned
            entry.update(scanned=False, over_limit=True)
            record["addresses"].append(entry)
            continue
        if time.monotonic() >= deadline:
            entry.update(scanned=False, timed_out=True)
            record["addresses"].append(entry)
            continue
        if target.source == "server" and same_server is not None:
            # One of the addresses the server says it has: scanned only if it is this server,
            # by its trusted SSH host key, so a broken-into server can't aim the scan elsewhere.
            # The key exchange is the try at the SSH port. Logged in through a forward to another
            # port (a NAT box's 2222 to the server's 22), the server's own address has sshd at
            # its usual port: tried there when the login port can't be reached.
            tried = [ssh_port]
            entry["host_key"] = await same_server(target.address, ssh_port)
            if entry["host_key"] == "unreachable" and ssh_port != SSH_PORT:
                tried.append(SSH_PORT)
                entry["host_key"] = await same_server(target.address, SSH_PORT)
            entry["ssh_tried"] = tried
            if entry["host_key"] in ("same", "different"):
                entry["ssh_at"] = tried[-1]  # where SSH answered
            reached = (
                "open" if entry["host_key"] in ("same", "different")
                else "unreachable" if entry["host_key"] == "unreachable"
                else "unknown"
            )  # fmt: skip
        else:
            reached = await attempt(target.address, ssh_port, max(timeout, 5.0))
            if target.source == "server":
                entry["host_key"] = "unknown"
        entry["ssh_port"] = reached
        if reached != "open" or entry.get("host_key", "same") != "same":
            entry["scanned"] = False
        else:
            entry["scanned"] = True
            at = entry.get("ssh_at", ssh_port)
            others = [p for p in ports if p != at] if at in ports else ports
            entry.update(
                await scan_address(
                    target.address,
                    others,
                    deadline,
                    pace,
                    concurrency=concurrency,
                    timeout=timeout,
                )  # fmt: skip
            )
            if at in ports:  # answered the first try
                entry["open"] = sorted([*entry["open"], at])
        record["addresses"].append(entry)
    return Scan(record, max(0.0, deadline - time.monotonic()))


async def after(
    scan: Scan, *, timeout: float = CONNECT_SECONDS, rate: int = RATE
) -> dict[str, Any]:
    """After the collection: each port that answered before, tried once more, within what
    the scan has left of its time limit. A port then is open in `again` too, or it isn't.
    The SSH port isn't tried again (before()'s note): the collection logged in through it."""
    record = scan.record
    deadline = time.monotonic() + scan.seconds_left
    pace = _Pace(rate)
    for entry in record["addresses"]:
        at = entry.get("ssh_at", record.get("ssh_port"))
        retry = [p for p in entry.get("open") or [] if p != at]
        if not entry.get("scanned") or not retry:
            continue
        if time.monotonic() >= deadline:
            entry["again_timed_out"] = True
            continue
        again = await scan_address(
            entry["address"], retry, deadline, pace,
            concurrency=min(CONCURRENCY, len(retry)), timeout=timeout,
        )  # fmt: skip
        entry["again"] = again["open"]
        entry["again_at"] = again["ended_at"]
        entry["again_timed_out"] = again["timed_out"]
        # A port not open again may not have been tried again: say which, and why.
        entry["again_untried"] = again["untried"]
        entry["again_counts"] = again["counts"]
        entry["again_unreachable"] = again["unreachable"]
    return record
