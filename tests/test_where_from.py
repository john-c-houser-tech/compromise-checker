import socket
import time

import pytest

from checker.web import where_from


def routing(monkeypatch, routes):
    """The routing table, as {server address: this machine's address toward it}."""
    monkeypatch.setattr(
        where_from,
        "_local_toward",
        lambda target, port: (
            where_from._literal(routes[str(target)]) if routes.get(str(target)) else None
        ),
    )


def resolves(monkeypatch, *addresses):
    found = [where_from._literal(address) for address in addresses]
    monkeypatch.setattr(where_from, "_resolve", lambda name, port: found)


@pytest.mark.parametrize(
    ("server", "local", "expected"),
    [
        ("203.0.113.24", "198.51.100.7", {"address": "198.51.100.7", "why": "routed"}),
        ("8.8.8.8", "192.168.1.5", {"address": "", "behind_router": True, "why": "router"}),
        ("10.0.0.9", "10.0.0.2", {"address": "10.0.0.2", "why": "routed"}),
        ("127.0.0.1", "127.0.0.1", {"address": "", "why": ""}),
        ("203.0.113.24", None, {"address": "", "why": ""}),
    ],
)  # fmt: skip
def test_the_box_starts_with_the_address_the_server_will_see(monkeypatch, server, local, expected):
    routing(monkeypatch, {server: local})
    found = where_from.suggestion(server)
    assert {key: found[key] for key in expected} == expected


def test_an_ipv6_address_is_filled_in_as_its_network(monkeypatch):
    routing(monkeypatch, {"2001:4860:9::1": "2001:4860:1:2::77"})
    found = where_from.suggestion("2001:4860:9::1")
    assert found == {"address": "2001:4860:1:2::/64", "behind_router": False, "why": "network6"}


def test_behind_a_router_to_an_ipv6_server_find_it_for_me_isn_t_offered(monkeypatch):
    routing(monkeypatch, {"2001:4860:9::1": "fd00::5"})
    found = where_from.suggestion("2001:4860:9::1")
    assert found == {"address": "", "behind_router": False, "why": "router"}


def test_a_named_server_is_filled_in_only_when_every_address_agrees(monkeypatch):
    resolves(monkeypatch, "9.9.9.9", "9.9.9.10")
    routing(monkeypatch, {"9.9.9.9": "45.33.1.7", "9.9.9.10": "45.33.1.7"})
    assert where_from.suggestion("web-1.example.org")["address"] == "45.33.1.7"
    # Reached from different addresses (a VPN for one, say): whichever a check uses, a guess
    # would lock it out the other time.
    routing(monkeypatch, {"9.9.9.9": "45.33.1.7", "9.9.9.10": "10.8.0.2"})
    assert where_from.suggestion("web-1.example.org") == {
        "address": "", "behind_router": False, "why": "several"
    }  # fmt: skip
    resolves(monkeypatch, "2001:4860:9::1", "9.9.9.9")
    routing(monkeypatch, {"2001:4860:9::1": "2001:4860:1:2::77", "9.9.9.9": "45.33.1.7"})
    assert where_from.suggestion("web-1.example.org")["why"] == "several"


def test_a_name_that_doesn_t_resolve_isn_t_guessed(monkeypatch):
    resolves(monkeypatch)
    asked = []
    monkeypatch.setattr(where_from, "_local_toward", lambda target, port: asked.append(target))
    assert where_from.suggestion("web-1.example.org") == {
        "address": "", "behind_router": False, "why": "unresolved"
    }  # fmt: skip
    assert asked == [], "no routing to stand-in addresses"


def test_a_lookup_gives_every_address_once_and_one_that_hangs_is_given_up():
    def answers(name, port, type):
        assert type == socket.SOCK_STREAM
        return [(socket.AF_INET6, type, 6, "", ("2001:4860:9::1", port, 0, 0)),
                (socket.AF_INET, type, 6, "", ("9.9.9.9", port)),
                (socket.AF_INET6, type, 6, "", ("2001:4860:9::1", port, 0, 0))]  # fmt: skip

    def hangs(name, port, type):
        time.sleep(5)

    def fails(name, port, type):
        raise socket.gaierror("no such name")

    found = where_from.all_addresses("web-1", 22, answers)
    assert [str(address) for address in found] == ["2001:4860:9::1", "9.9.9.9"]
    started = time.monotonic()
    assert where_from.all_addresses("web-1", 22, hangs, wait=0.2) == []
    assert time.monotonic() - started < 2
    assert where_from.all_addresses("web-1", 22, fails) == []


def test_the_routing_answer_is_an_address_or_nothing():
    # A real socket: connecting UDP to a documentation address sends no packet. All this can
    # check is the shape of the answer: an IPv4 address, or None on a machine with no route.
    found = where_from._local_toward(where_from._literal("203.0.113.1"), 22)
    assert found is None or found.version == 4


def test_the_outside_answer_must_be_one_ipv4_internet_address():
    assert where_from.ask_outside(lambda url, limit: b"9.9.9.9\n") == "9.9.9.9"
    for answer in (b"", b"<html>", b"10.0.0.1", b"203.0.113.77", b"9.9.9.9, 1.1.1.1",
                   b"2001:4860:1:2::77", None):  # fmt: skip
        with pytest.raises(where_from.LookupFailed):
            where_from.ask_outside(lambda url, limit, answer=answer: answer)


@pytest.mark.parametrize(
    ("local", "expected"),
    [("::ffff:45.33.1.7", {"address": "45.33.1.7", "why": "routed"}),
     ("::ffff:192.168.1.5", {"address": "", "behind_router": True, "why": "router"})],
)  # fmt: skip
def test_an_ipv4_address_written_as_ipv6_is_the_ipv4_one(monkeypatch, local, expected):
    asked = []

    def toward(target, port):
        asked.append(target)
        return where_from._literal(local)

    monkeypatch.setattr(where_from, "_local_toward", toward)
    found = where_from.suggestion("::ffff:8.8.8.8")
    assert {key: found[key] for key in expected} == expected
    assert [str(target) for target in asked] == ["8.8.8.8"], "routed as the IPv4 address it is"
