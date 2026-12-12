"""The outside port scan (checker.outside; plans/outside-port-scan-plan-2026-12-11.md, P.1b),
against listeners on loopback."""

import asyncio
import socket
import time

import pytest

from checker import outside


def _listener(family=socket.AF_INET, host="127.0.0.1"):
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, 0))
    sock.listen(16)
    return sock


def _closed_port() -> int:
    """A port nothing listens on: bound and released."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


async def test_one_attempt_tells_open_from_closed():
    listener = _listener()
    try:
        port = listener.getsockname()[1]
        assert await outside.attempt("127.0.0.1", port) == "open"
        assert await outside.attempt("127.0.0.1", _closed_port()) == "closed"
    finally:
        listener.close()


async def test_a_scan_finds_the_open_ports_among_the_closed():
    listeners = [_listener() for _ in range(2)]
    try:
        open_ports = sorted(sock.getsockname()[1] for sock in listeners)
        ports = sorted({*open_ports, *(_closed_port() for _ in range(20))})
        found = await outside.scan_address(
            "127.0.0.1", ports, time.monotonic() + 30, outside._Pace(10_000), concurrency=8
        )
        assert found["open"] == open_ports
        assert found["untried"] == [] and not found["timed_out"] and not found["unreachable"]
        assert found["counts"]["open"] == 2
    finally:
        for sock in listeners:
            sock.close()


async def test_the_time_limit_leaves_ports_untried_and_says_so():
    found = await outside.scan_address(
        "127.0.0.1", list(range(40000, 40010)), time.monotonic() - 1, outside._Pace(10_000)
    )
    assert found["timed_out"] and found["untried"] == [[40000, 40009]] and found["open"] == []


async def test_an_address_the_network_cant_reach_is_given_up(monkeypatch):
    async def unreachable(address, port, timeout=0):
        return "unreachable"

    monkeypatch.setattr(outside, "attempt", unreachable)
    found = await outside.scan_address(
        "192.0.2.1", range(1, 65536), time.monotonic() + 30, outside._Pace(1_000_000),
        concurrency=4,
    )  # fmt: skip
    assert found["unreachable"] and not found["timed_out"]
    assert sum(found["counts"].values()) < 200  # stopped soon, not after 65,535 tries


async def test_before_and_after_a_port_that_closed_meanwhile_isnt_open_again():
    ssh = _listener()
    other = _listener()
    try:
        ssh_port, other_port = ssh.getsockname()[1], other.getsockname()[1]
        ports = sorted({ssh_port, other_port, _closed_port()})
        scan = await outside.before(
            [outside.Target("127.0.0.1", "login")], ssh_port, ports=ports, rate=10_000
        )
        [entry] = scan.record["addresses"]
        assert entry["ssh_port"] == "open" and entry["scanned"]
        assert entry["open"] == sorted([ssh_port, other_port])
        other.close()  # it stops during the collection
        record = await outside.after(scan, rate=10_000)
        [entry] = record["addresses"]
        assert entry["again"] == []  # the SSH port isn't tried again: the login showed it
        assert record["ports"] == outside._ranges(ports) and record["format"] == outside.FORMAT
    finally:
        ssh.close()
        other.close()


async def test_an_address_not_answering_at_the_ssh_port_isnt_scanned():
    ssh_port = _closed_port()
    scan = await outside.before(
        [outside.Target("127.0.0.1", "server")], ssh_port, ports=[1, 2], rate=10_000
    )
    [entry] = scan.record["addresses"]
    assert entry == {
        "address": "127.0.0.1", "source": "server", "host_key": "unknown", "ssh_port": "closed",
        "scanned": False,
    }  # fmt: skip
    record = await outside.after(scan)
    assert "again" not in record["addresses"][0]


async def test_ipv6_loopback_is_scanned_too():
    if not socket.has_ipv6:
        pytest.skip("no IPv6 here")
    try:
        listener = _listener(socket.AF_INET6, "::1")
    except OSError:
        pytest.skip("no IPv6 loopback here")
    try:
        port = listener.getsockname()[1]
        assert await outside.attempt("::1", port) == "open"
    finally:
        listener.close()


def test_targets_put_the_login_addresses_first_and_only_public_server_ones():
    found = outside.targets(
        ["192.168.1.5", "2600:3c0a::1"],
        ["203.0.113.9", "10.0.0.2", "2600:3c0a::1", "8.8.8.8", "fe80::1", "not an address"],
    )
    # The login addresses are tried whatever they are; the server's own only when public, once.
    # (203.0.113.0/24 is a documentation range, not global.)
    assert [(t.address, t.source) for t in found] == [
        ("192.168.1.5", "login"), ("2600:3c0a::1", "login"), ("8.8.8.8", "server"),
    ]  # fmt: skip


async def test_at_most_so_many_addresses_a_server_and_the_rest_are_named(monkeypatch):
    async def closed(address, port, timeout=0):
        return "closed"

    monkeypatch.setattr(outside, "attempt", closed)
    many = outside.targets(["8.8.8.8"], [f"8.8.{n // 256}.{n % 256}" for n in range(50)])
    scan = await outside.before(many, 22, ports=[1], rate=1_000_000)
    entries = scan.record["addresses"]
    assert len(entries) == 51  # the login address and fifty of its own
    assert all(e.get("over_limit") for e in entries[outside.ADDRESSES :])
    assert not any(e.get("over_limit") for e in entries[: outside.ADDRESSES])


async def test_a_try_waiting_for_its_turn_past_the_limit_isnt_made(monkeypatch):
    tried = []

    async def counted(address, port, timeout=0):
        tried.append(port)
        return "closed"

    class Late:
        async def wait(self):
            await asyncio.sleep(0.05)

    monkeypatch.setattr(outside, "attempt", counted)
    found = await outside.scan_address(
        "127.0.0.1", range(1, 100), time.monotonic() + 0.01, Late(), concurrency=4
    )
    assert tried == [] and found["timed_out"] and found["untried"] == [[1, 99]]


async def test_the_second_trys_failures_are_kept(monkeypatch):
    async def by_round(address, port, timeout=0):
        return "open" if not done else "error"

    done = False
    monkeypatch.setattr(outside, "attempt", by_round)
    scan = await outside.before(
        [outside.Target("127.0.0.1", "login")], 22, ports=[22, 80, 81], rate=1_000_000
    )
    done = True
    [entry] = (await outside.after(scan, rate=1_000_000))["addresses"]
    assert entry["again"] == [] and entry["again_untried"] == [[80, 81]]
    assert entry["again_counts"] == {"error": 2}


@pytest.mark.parametrize(
    ("recorded", "wanted"),
    [
        (None, []),
        ("text", []),
        ({"ipv4": "8.8.8.8"}, []),
        ({"ipv4": ["8.8.8.8", 5, "10.0.0.1"], "ipv6": "x"}, ["8.8.8.8"]),
        (
            {"ipv6": [{"address": "2600:3c0a::1", "flags": 128}, {"address": 7}, "x",
                      {"address": "2600:3c0a::2", "flags": 0x40}]},  # tentative: not in use
            ["2600:3c0a::1"],
        ),
    ],
)  # fmt: skip
def test_the_servers_own_addresses_from_a_snapshot_of_any_shape(recorded, wanted):
    assert outside.server_addresses(recorded) == wanted


async def test_the_login_address_resolves_as_ssh_would():
    assert await outside.login_addresses("127.0.0.1", 22) == ["127.0.0.1"]
    assert await outside.login_addresses("no such host.invalid", 22) == []


def test_the_pace_keeps_to_its_rate():
    async def go():
        pace = outside._Pace(200)
        started = time.monotonic()
        for _ in range(21):
            await pace.wait()
        return time.monotonic() - started

    assert asyncio.run(go()) >= 0.09  # 20 gaps of 5 ms


async def test_a_stop_during_the_scan_leaves_no_bundle(home, monkeypatch):
    """Stopped before its collection began: nothing was collected, so nothing is recorded."""
    from checker.collect import collect_hosts
    from checker.inventory import Host

    path, store, _, config = home
    started = asyncio.Event()

    async def slow(found, ssh_port, **kwargs):
        started.set()
        await asyncio.sleep(60)

    monkeypatch.setattr(outside, "before", slow)
    task = asyncio.create_task(
        collect_hosts(path, config, [Host(name="h", address="127.0.0.1", user="u", auth="agent")])
    )
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert list(store.bundles("h")) == []


async def test_an_unreachable_address_is_given_up_even_with_other_answers_mixed_in(monkeypatch):
    """Rate-limited ICMP: some tries go silent among the unreachable ones, and those under way
    when the scan gives up mustn't turn it into a timed-out one."""
    seen = {"n": 0}

    async def mostly_unreachable(address, port, timeout=0):
        seen["n"] += 1
        return "silent" if seen["n"] > 64 and port % 10 == 0 else "unreachable"

    monkeypatch.setattr(outside, "attempt", mostly_unreachable)
    found = await outside.scan_address(
        "192.0.2.1", range(1, 5000), time.monotonic() + 60, outside._Pace(1_000_000),
        concurrency=512,
    )  # fmt: skip
    assert found["unreachable"] and not found["timed_out"]


async def test_tries_that_failed_here_are_left_untried_not_clean(monkeypatch):
    async def out_of_sockets(address, port, timeout=0):
        return "open" if port == 3 else "error"

    monkeypatch.setattr(outside, "attempt", out_of_sockets)
    found = await outside.scan_address(
        "127.0.0.1", range(1, 6), time.monotonic() + 60, outside._Pace(1_000_000)
    )
    assert found["open"] == [3] and found["untried"] == [[1, 2], [4, 5]]
    assert found["counts"] == {"error": 4, "open": 1} and not found["timed_out"]


async def test_the_collections_own_time_isnt_taken_from_the_second_try(monkeypatch):
    listener, ssh = _listener(), _listener()
    try:
        port = listener.getsockname()[1]
        scan = await outside.before(
            [outside.Target("127.0.0.1", "login")], ssh.getsockname()[1], ports=[port],
            seconds=30, rate=10_000,
        )  # fmt: skip
        assert 25 < scan.seconds_left <= 30
        real = time.monotonic
        monkeypatch.setattr(outside.time, "monotonic", lambda: real() + 3600)  # an hour's check
        record = await outside.after(scan, rate=10_000)
        assert record["addresses"][0]["again"] == [port]
    finally:
        listener.close()
        ssh.close()


async def test_a_stop_during_the_second_try_still_records_the_bundle(home, monkeypatch):
    """The bundle is sealed by then: it must be recorded before the stop goes on."""
    from checker import collect as collect_module
    from checker.inventory import Host
    from checker.transport import Session

    path, store, _, config = home
    second = asyncio.Event()

    async def scanned(found, ssh_port, **kwargs):
        return outside.Scan({"format": outside.FORMAT, "addresses": []}, 60)

    async def slow_again(scan, **kwargs):
        second.set()
        await asyncio.sleep(60)

    async def collected(host, program, sink, **kwargs):
        from datetime import UTC, datetime

        return Session(host.name, host.address, 22, "u", "nopasswd", datetime.now(UTC))

    monkeypatch.setattr(outside, "before", scanned)
    monkeypatch.setattr(outside, "after", slow_again)
    monkeypatch.setattr(collect_module, "collect", collected)
    task = asyncio.create_task(
        collect_module.collect_hosts(
            path, config, [Host(name="h", address="127.0.0.1", user="u", auth="agent")]
        )
    )
    await second.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(list(store.bundles("h"))) == 1


def test_the_servers_addresses_come_from_its_newest_stored_snapshot(monkeypatch):
    """`checker collect` stores a bundle without analysing it: an older one's snapshot does."""
    from types import SimpleNamespace

    from checker import analysis, baseline, schedule

    rows = [{"id": n} for n in range(8)]
    snapshots = {
        5: SimpleNamespace(live={"addresses": {"ipv4": ["8.8.4.4"]}}),
        6: SimpleNamespace(live={"addresses": {"ipv4": ["8.8.8.8"]}}),
    }
    monkeypatch.setattr(baseline, "usable_bundles", lambda store, host: rows)
    monkeypatch.setattr(analysis, "load_snapshot", lambda store, row, i: snapshots.get(row["id"]))
    assert schedule.own_addresses(None, "h", None) == ["8.8.8.8"]  # 7 has none stored
    snapshots.clear()
    assert schedule.own_addresses(None, "h", None) == []


async def test_a_servers_own_address_is_scanned_only_with_its_trusted_host_key():
    """The server names its own addresses; a broken-into one mustn't aim the scan elsewhere."""
    listener = _listener()
    try:
        port = listener.getsockname()[1]
        found = [outside.Target("127.0.0.1", "server")]
        answers = {}
        for said in ("same", "different", "unknown", None):

            async def check(address, port, said=said):
                return said

            scan = await outside.before(
                found, port, ports=[port], rate=10_000, same_server=check if said else None
            )
            [entry] = scan.record["addresses"]
            answers[said] = (entry["scanned"], entry["host_key"])
        assert answers == {
            "same": (True, "same"),
            "different": (False, "different"),
            "unknown": (False, "unknown"),
            None: (False, "unknown"),
        }
        # The login address the operator chose needs no such check.
        scan = await outside.before(
            [outside.Target("127.0.0.1", "login")], port, ports=[port], rate=10_000
        )
        assert scan.record["addresses"][0]["scanned"]
        assert "host_key" not in scan.record["addresses"][0]
    finally:
        listener.close()


async def test_an_address_with_no_trusted_key_is_unknown(tmp_path):
    from checker.inventory import Host
    from checker.transport import same_server

    host = Host(name="h", address="192.0.2.1", user="u", auth="agent")
    assert await same_server(host, "127.0.0.1", tmp_path / "known_hosts") == "unknown"


async def test_tries_waiting_their_turn_when_an_address_is_given_up_arent_made(monkeypatch):
    tried = []

    async def unreachable(address, port, timeout=0):
        tried.append(port)
        return "unreachable"

    class Slow:
        async def wait(self):
            await asyncio.sleep(0.01)

    monkeypatch.setattr(outside, "attempt", unreachable)
    found = await outside.scan_address(
        "192.0.2.1", range(1, 5000), time.monotonic() + 60, Slow(), concurrency=128
    )
    assert found["unreachable"]
    assert len(tried) < 2 * 128  # those already connecting finish; none start after


async def test_the_ssh_port_is_touched_once_an_address(monkeypatch):
    """sshd logs each touch, and fail2ban's aggressive mode counts them."""
    touched = []

    async def counted(address, port, timeout=0):
        touched.append((address, port))
        return "open"

    async def key_exchange(address, port):
        touched.append((address, "handshake", port))
        return "same"

    monkeypatch.setattr(outside, "attempt", counted)
    found = [outside.Target("192.0.2.1", "login"), outside.Target("198.51.100.1", "server")]
    scan = await outside.before(
        found, 22, ports=range(20, 25), rate=1_000_000, same_server=key_exchange
    )
    assert all(entry["open"] == [20, 21, 22, 23, 24] for entry in scan.record["addresses"])
    await outside.after(scan, rate=1_000_000)
    assert [t for t in touched if t[1] in (22, "handshake")] == [
        ("192.0.2.1", 22),
        ("198.51.100.1", "handshake", 22),
    ]


async def test_the_control_try_finds_something_answering_for_every_address(monkeypatch):
    """A transparent proxy on the controller's network answers at the reserved addresses too."""
    tried = []

    async def proxied(address, port, timeout=0):
        tried.append((address, port))
        return "open" if port in (80, 443) else "silent"

    monkeypatch.setattr(outside, "attempt", proxied)
    monkeypatch.setattr(outside, "CONTROL_PORTS", (80, 443, 61999))
    found = [outside.Target("192.0.2.77", "login"), outside.Target("2001:db8::77", "server")]
    scan = await outside.before(found, 22, ports=[1], rate=1_000_000)
    assert scan.record["intercepted"] == ["192.0.2.1 80", "192.0.2.1 443", "2001:db8::1 80",
                                          "2001:db8::1 443"]  # fmt: skip
    assert scan.record["control"]["192.0.2.1 61999"] == "silent"
    assert ("192.0.2.1", 61999) in tried and ("2001:db8::1", 443) in tried


async def test_the_control_try_tries_only_the_families_scanned(monkeypatch):
    async def silent(address, port, timeout=0):
        return "silent"

    monkeypatch.setattr(outside, "attempt", silent)
    monkeypatch.setattr(outside, "CONTROL_PORTS", (80,))
    scan = await outside.before([outside.Target("192.0.2.77", "login")], 22, ports=[1])
    assert scan.record["control"] == {"192.0.2.1 80": "silent"}
    assert scan.record["intercepted"] == []


async def test_behind_a_forward_the_servers_own_address_is_tried_at_ssh_s_usual_port(monkeypatch):
    """Logged in through a NAT box's 2222 to the server's 22 (#359): its own address has sshd at
    22. That's where it is reached, scanned around, and not tried again."""
    touched = []

    async def counted(address, port, timeout=0):
        touched.append((address, port))
        return "open"

    async def key_exchange(address, port):
        touched.append((address, "handshake", port))
        return "same" if port == 22 else "unreachable"

    monkeypatch.setattr(outside, "attempt", counted)
    found = [outside.Target("192.0.2.9", "login"), outside.Target("198.51.100.1", "server")]
    scan = await outside.before(
        found, 2222, ports=range(20, 25), rate=1_000_000, same_server=key_exchange
    )
    _, own = scan.record["addresses"]
    assert own["scanned"] and own["ssh_at"] == 22 and own["ssh_tried"] == [2222, 22]
    assert own["open"] == [20, 21, 22, 23, 24]
    await outside.after(scan, rate=1_000_000)
    assert 22 not in own["again"]
    assert [t for t in touched if t[0] == "198.51.100.1" and 22 in t] == [
        ("198.51.100.1", "handshake", 22)
    ]


async def test_an_address_the_tool_cant_reach_is_said_so(monkeypatch):
    async def no_route(address, port):
        return "unreachable"

    found = [outside.Target("2001:db8::5", "server")]
    scan = await outside.before(found, 22, ports=[22], rate=1_000_000, same_server=no_route)
    [entry] = scan.record["addresses"]
    assert entry["host_key"] == "unreachable" and not entry["scanned"]
    assert entry["ssh_tried"] == [22]  # the login port is sshd's usual one: no second try
