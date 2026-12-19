import pytest

from checker.web import where_from


@pytest.mark.parametrize(
    ("server", "local", "expected"),
    [
        ("203.0.113.24", "198.51.100.7", {"address": "198.51.100.7", "behind_router": False}),
        ("8.8.8.8", "192.168.1.5", {"address": "", "behind_router": True}),
        ("10.0.0.9", "10.0.0.2", {"address": "10.0.0.2", "behind_router": False}),
        ("web-1.example.org", "192.168.1.5", {"address": "", "behind_router": True}),
        ("web-1.example.org", "9.9.9.9", {"address": "9.9.9.9", "behind_router": False}),
        ("127.0.0.1", "127.0.0.1", {"address": "", "behind_router": False}),
        ("203.0.113.24", None, {"address": "", "behind_router": False}),
    ],
)  # fmt: skip
def test_the_box_starts_with_the_address_the_server_will_see(monkeypatch, server, local, expected):
    asked = []

    def routing(target, port):
        asked.append(str(target))
        return where_from._literal(local) if local else None

    monkeypatch.setattr(where_from, "_local_toward", routing)
    found = where_from.suggestion(server)
    assert {key: found[key] for key in expected} == expected
    if "example" in server:
        assert "203.0.113.1" in asked, "a name isn't looked up: only the routing is asked"


def test_the_routing_answer_is_an_address_or_nothing():
    # A real socket: connecting UDP to a documentation address sends no packet, and gives the
    # address the system would send from (or None on a machine with no route at all).
    found = where_from._local_toward(where_from._literal("203.0.113.1"), 22)
    assert found is None or found.version == 4


def test_the_outside_answer_must_be_one_internet_address():
    assert where_from.ask_outside(lambda url, limit: b"9.9.9.9\n") == "9.9.9.9"
    for answer in (b"", b"<html>", b"10.0.0.1", b"203.0.113.77", b"9.9.9.9, 1.1.1.1", None):
        with pytest.raises(where_from.LookupFailed):
            where_from.ask_outside(lambda url, limit, answer=answer: answer)


def test_an_ipv6_address_is_filled_in_as_its_network(monkeypatch):
    monkeypatch.setattr(
        where_from, "_local_toward", lambda target, port: where_from._literal("2001:4860:1:2::77")
    )
    found = where_from.suggestion("2001:4860:9::1")
    assert found == {"address": "2001:4860:1:2::/64", "behind_router": False, "why": "network6"}


def test_a_named_server_reachable_both_ways_isn_t_guessed(monkeypatch):
    routes = {"203.0.113.1": "9.9.9.9", "2001:db8::1": "2001:4860:1:2::77"}
    monkeypatch.setattr(
        where_from,
        "_local_toward",
        lambda target, port: where_from._literal(routes[str(target)]),
    )
    found = where_from.suggestion("web-1.example.org")
    assert found == {"address": "", "behind_router": False, "why": "named"}
