"""net.hidden_listener (P.2b of plans/outside-port-scan-plan-2026-12-11.md): a port that
answered the outside port scan, before and after the collection, at one of the server's own
addresses, with no listener in the server's tables and nothing else that answers for it."""

from __future__ import annotations

from typing import Any

from checker.checks import Context
from checker.checks.network import hidden_listener
from checker.snapshot import Section, Snapshot

HOST = "203.0.113.5"


def listener(port: int, address: str = "0.0.0.0", protocol: str = "tcp") -> dict[str, Any]:  # noqa: S104
    return {
        "protocol": protocol,
        "state": "LISTEN",
        "local": [address, port],
        "remote": [],
        "pids": [],
    }


def scan(*entries: dict[str, Any], **more: Any) -> dict[str, Any]:
    return {"format": 2, "ports": [[1, 65535]], "ssh_port": 22, "addresses": list(entries), **more}


def _as_given(value: Any) -> Any:
    return list(value) if isinstance(value, (list, tuple)) else value


def entry(
    address: str = HOST, open_=(22, 80, 4444), again=(80, 4444), **more: Any
) -> dict[str, Any]:
    return {
        "address": address, "source": "login", "ssh_port": "open", "scanned": True,
        "started_at": "2026-12-11T10:00:00+00:00", "ended_at": "2026-12-11T10:03:00+00:00",
        "open": _as_given(open_), "counts": {}, "unreachable": False, "untried": [],
        "timed_out": False, "again": _as_given(again), "again_at": "2026-12-11T10:09:00+00:00",
        **more,
    }  # fmt: skip


def context(
    outside: dict[str, Any] | None,
    sockets=None,
    listeners_complete: bool = True,
    **live: Any,
) -> Context:
    values = {
        "sockets": list(sockets) if sockets is not None else [listener(22), listener(80)],
        "addresses": {"ipv4": [HOST], "ipv6": [], "truncated": False},
        "firewall_loaded": {"nf_tables": True, "ip_tables": False, "ip6_tables": False},
        "forwarding": {"ports": [], "all_ports": False, "rules": [], "listings": ["nft"],
                       "cut": False},
        **live,
    }  # fmt: skip
    section = Section(complete=listeners_complete)
    snapshot = Snapshot(meta={}, sections={"listeners": section}, live=values)
    return Context(host="h", bundle_id="b", events=[], snapshot=snapshot, outside=outside)


def test_a_port_answering_twice_with_no_listener_is_critical():
    c = context(scan(entry()))
    [finding] = hidden_listener(c)
    assert finding.band == "critical" and finding.category == "compromise indicator"
    assert finding.entities == [f"address:{HOST}", "port:4444"]
    assert finding.evidence == [{"outside": [HOST, 4444]}]
    assert "Cilium" in finding.summary and c.gaps == []


def test_explained_ports_arent_reported():
    # Bound to this address, forwarded (a range), served by IPVS, or in another namespace.
    for c in (
        context(scan(entry()), sockets=[listener(80), listener(4444, HOST)]),
        context(scan(entry()), sockets=[listener(80), listener(4444, "::", "tcp6")]),
        context(scan(entry()), forwarding={"ports": [[4000, 5000]], "all_ports": False,
                                           "rules": [], "listings": ["nft"], "cut": False}),
        context(scan(entry()), ip_vs={"ports": [4444], "all_ports": False, "truncated": False}),
    ):  # fmt: skip
        assert hidden_listener(c) == []


def test_a_listener_on_another_address_doesnt_explain_it():
    c = context(scan(entry()), sockets=[listener(80), listener(4444, "127.0.0.1")])
    assert [f.entities[1] for f in hidden_listener(c)] == ["port:4444"]


def test_a_port_that_answered_once_or_is_the_ssh_port_isnt_reported():
    assert hidden_listener(context(scan(entry(again=[80])))) == []
    # The SSH port isn't tried again, and the login went through it.
    assert hidden_listener(context(scan(entry(open_=[22], again=[])), sockets=[])) == []


def test_no_scan_is_said():
    c = context(None)
    assert hidden_listener(c) == []
    assert any("no outside port scan with this collection" in g for g in c.gaps)


def test_what_stops_the_comparison_is_said():
    cases = {
        "problem": (context(scan(problem="stopped")), "stopped"),
        "format": (context({"format": 3}), "doesn't read"),
        # Before the control try: a transparent proxy's answers can't be told apart.
        "before control": (context(scan(entry(), format=1)), "doesn't read"),
        "flags": (context(scan(entry()), firewall_loaded={}), "whether a firewall is loaded"),
        "flag odd": (
            context(scan(entry()), firewall_loaded={"nf_tables": None, "ip_tables": False,
                                                    "ip6_tables": False}),
            "whether a firewall is loaded",
        ),
        "ipvs set aside": (context(scan(entry()), ip_vs={"unknown": True}), "IPVS"),
        "ip_tables unknown": (
            context(scan(entry()), firewall_loaded={"nf_tables": True, "ip_tables": None,
                                                    "ip6_tables": False}),
            "whether a firewall is loaded",
        ),
        "ipvs unread": (
            context(scan(entry()), ip_vs={"ports": [], "all_ports": False, "truncated": True}),
            "IPVS",
        ),
        "sockets": (context(scan(entry()), listeners_complete=False), "listening sockets"),
        "listing": (
            context(scan(entry()), forwarding={"ports": [], "all_ports": False, "rules": [],
                                               "listings": [], "cut": False}),
            "weren't read whole (nft)",
        ),
        "every": (
            context(scan(entry()), forwarding={"ports": [], "all_ports": True, "rules": [],
                                               "listings": ["nft"], "cut": False}),
            "every port",
        ),
        "cut": (
            context(scan(entry()), forwarding={"ports": [], "all_ports": False, "rules": [],
                                               "listings": ["nft"], "cut": True}),
            "cut short",
        ),
        "ipvs": (
            context(scan(entry()), ip_vs={"ports": [], "all_ports": True, "truncated": False}),
            "IPVS",
        ),
        "nat": (context(scan(entry(address="198.51.100.9"))), "isn't one of the server's own"),
        "own unread": (
            context(scan(entry(address="198.51.100.9")),
                    addresses={"ipv4": [], "ipv6": [], "truncated": True}),
            "weren't all read",
        ),
    }  # fmt: skip
    for name, (c, words) in cases.items():
        assert hidden_listener(c) == [], name
        assert any(words in gap for gap in c.gaps), (name, c.gaps)


def test_no_firewall_loaded_needs_no_listing():
    c = context(scan(entry()), firewall_loaded={"nf_tables": False, "ip_tables": False,
                "ip6_tables": False}, forwarding=None)  # fmt: skip
    assert [f.entities[1] for f in hidden_listener(c)] == ["port:4444"]


def test_addresses_not_scanned_and_ports_not_tried_are_named():
    not_scanned = {"address": "2001:db8::5", "source": "server", "host_key": "different",
                   "ssh_port": "open", "scanned": False}  # fmt: skip
    c = context(scan(entry(untried=[[60000, 65535]], timed_out=True), not_scanned))
    hidden_listener(c)
    assert any("2001:db8::5" in g and "another server's SSH host key" in g for g in c.gaps)
    assert any("60000-65535" in g and "time ran out" in g for g in c.gaps)


def test_an_ipv6_address_of_the_servers_own_is_compared():
    c = context(
        scan(entry(address="2001:db8::5", open_=[8443], again=[8443])),
        addresses={"ipv4": [], "ipv6": [{"address": "2001:db8::5"}], "truncated": False},
    )
    assert [f.entities for f in hidden_listener(c)] == [["address:2001:db8::5", "port:8443"]]


def test_the_scan_kept_with_the_session_reaches_the_check(home):
    """End to end from the store: the session's sealed scan record, the snapshot's sockets and
    addresses, one assessment."""
    from test_snapshot import add_bundle, host_records, rec

    from checker.assess import analyze

    _, store, identity, config = home
    records = host_records(
        extra=[
            rec("network", "addresses", ipv4=[HOST], ipv6=[], truncated=False),
            rec("network", "firewall_loaded", nf_tables=False, ip_tables=False, ip6_tables=False),
        ]
    )
    session = {"user": "scanner", "outside": scan(entry(open_=[22, 4444], again=[4444]))}
    add_bundle(home, "b1", 0, records, session=session)
    assessment = analyze(store, "web01", identity, config.recipients)
    [finding] = [f for f in assessment["findings"] if f["check"] == "net.hidden_listener"]
    assert finding["band"] == "critical" and "port:4444" in finding["entities"]
    assert finding["attack"] == ["T1014"]


def test_the_reports_evidence_line_says_what_answered():
    from checker.report import excerpts

    finding = {"evidence": [{"outside": [HOST, 4444]}]}
    [line] = excerpts(finding, [], Snapshot(meta={}, sections={}), {})
    assert line["where"] == "the outside port scan"
    assert line["text"].startswith(f"{HOST} port 4444 answered before and after")


def test_a_firewall_listing_that_failed_isnt_relied_on():
    """It may have sent part of its rules before it failed: a forwarded port could be missing."""
    c = context(scan(entry()), forwarding={"ports": [], "all_ports": False, "rules": [],
                "listings": ["nft"], "cut": False, "failed": ["nft"]})  # fmt: skip
    assert hidden_listener(c) == []
    assert any("weren't read whole (nft)" in g for g in c.gaps)


def test_a_port_the_second_try_didnt_reach_is_named_not_dropped():
    cases = [
        entry(again=[80], again_timed_out=True, again_untried=[[4444, 4444]]),
        entry(again=[], again_unreachable=True),
        entry(again=None),
        {k: v for k, v in entry().items() if k != "again"},
    ]
    for case in cases:
        c = context(scan(case))
        assert hidden_listener(c) == []
        assert any("4444" in g and "weren't tried again" in g for g in c.gaps), (case, c.gaps)
    # A whole second try that didn't get an answer: the port came or went, nothing to say.
    c = context(scan(entry(again=[80])))
    assert hidden_listener(c) == [] and c.gaps == []


def test_odd_values_in_the_scans_record_never_raise():
    for odd in ({"addresses": 5}, {"addresses": [5, None, "x"]}):
        assert hidden_listener(context(scan(**odd))) == []
    for field in ("untried", "open", "again", "again_untried"):
        hidden_listener(context(scan(entry(**{field: True}))))
        hidden_listener(context(scan(entry(**{field: 5}))))


def test_the_snapshot_marks_a_firewall_listing_that_failed(tmp_path):
    from test_snapshot import command_source, host_records, rec, snapshot_of_records

    records = host_records(
        extra=[
            rec("network", "firewall_loaded", nf_tables=True, ip_tables=False, ip6_tables=False),
            *command_source(40, "network", ["/usr/sbin/nft", "list", "ruleset"], ""),
            rec("network", "command_failed", command="nft", reason="nft exited with status 1"),
        ]
    )
    forwarding = snapshot_of_records(records, tmp_path).live["forwarding"]
    assert forwarding["listings"] == ["nft"] and forwarding["failed"] == ["nft"]


def test_a_scan_something_near_the_tool_answered_isnt_compared():
    c = context(scan(entry(), intercepted=["192.0.2.1 80"]))
    assert hidden_listener(c) == []
    assert any("transparent proxy" in g for g in c.gaps)


def test_an_ipv4_wildcard_listener_doesnt_explain_an_ipv6_address():
    six = {"ipv4": [HOST], "ipv6": [{"address": "2001:db8::5"}], "truncated": False}
    hit = entry(address="2001:db8::5", open_=[4444], again=[4444])
    c = context(scan(hit), addresses=six, sockets=[listener(4444)])
    assert [f.entities[1] for f in hidden_listener(c)] == ["port:4444"]
    # :: is taken as dual-stack: it explains both.
    for address in ("2001:db8::5", HOST):
        c = context(scan(entry(address=address, open_=[4444], again=[4444])), addresses=six,
                    sockets=[listener(4444, "::", "tcp6")])  # fmt: skip
        assert hidden_listener(c) == []


def test_an_odd_range_in_the_second_trys_record_never_raises():
    c = context(scan(entry(again=[80], again_untried=[[None, 4444], "x", [1]])))
    assert hidden_listener(c) == []


def test_a_set_aside_network_record_reads_as_unknown(tmp_path, monkeypatch):
    """A record not as the collector sends it isn't read: what it would have said is unknown,
    never none (no IPVS, no firewall)."""
    from test_snapshot import host_records, rec, snapshot_of_records

    from checker import record_shapes

    monkeypatch.setattr(record_shapes, "STRICT_SHAPES", False)
    records = host_records(
        extra=[
            rec("network", "ip_vs", lines="TCP x", truncated=False),
            rec("network", "firewall_loaded", nf_tables="yes", ip_tables=False, ip6_tables=False),
        ]
    )
    live = snapshot_of_records(records, tmp_path).live
    assert live["ip_vs"] == {"unknown": True} and live["firewall_loaded"] == {"unknown": True}


def test_an_address_the_tool_couldnt_reach_is_worded_so():
    """Not as a host key that isn't the server's: a tool with no IPv6 route sees this for every
    server's IPv6 address (#359)."""
    lost = {"address": "2001:db8::5", "scanned": False, "host_key": "unreachable",
            "ssh_tried": [2222, 22]}  # fmt: skip
    c = context(scan(entry(), lost))
    hidden_listener(c)
    [gap] = [g for g in c.gaps if "2001:db8::5" in g]
    assert "couldn't reach its SSH port at port 2222 or 22" in gap and "host key" not in gap
