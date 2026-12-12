"""What the snapshot keeps for the outside port scan's check (P.2a of
plans/outside-port-scan-plan-2026-12-11.md): the ports the firewall forwards, from every rule,
other software's chains too, and the ports IPVS serves."""

from __future__ import annotations

import pytest

from checker.record_shapes import misshapen
from checker.snapshot import forwarded_ports, ip_vs_ports

TO = "--to-destination 172.17.0.2:80"
WEB = [(80, 80), (443, 443)]


@pytest.mark.parametrize(
    ("lines", "ranges", "every"),
    [
        # Docker's published port, with its userland proxy off (iptables-legacy).
        ([f"-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT {TO}"], [(8080, 8080)],
         False),
        (["tcp dport { 80, 443, 8000-8100 } dnat to 10.0.0.5"], [*WEB, (8000, 8100)], False),
        (["-A PREROUTING -p tcp -m multiport --dports 80,443,9000:9010 -j REDIRECT --to-ports 1"],
         [*WEB, (9000, 9010)], False),
        # Not forwarding: accepted, jumped, masqueraded on the way out.
        (["tcp dport 22 accept", "tcp dport vmap { 80 : jump x }",
          "-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE"], [], False),
        # A word in a comment isn't a rule.
        (['iifname "eth0" accept comment "dnat to the old box"'], [], False),
        # Every port: none named, a negation, a named set, a service name, iptables-nft's compat
        # target with its match unprinted.
        (["ip daddr 203.0.113.5 dnat to 10.0.0.5"], [], True),
        (["tcp dport != 22 redirect to :8080"], [], True),
        ([f"-A PREROUTING -p tcp ! --dport 22 -j DNAT {TO}"], [], True),
        (["tcp dport @web dnat to 10.0.0.5"], [], True),
        (["tcp dport http dnat to 10.0.0.5"], [], True),
        (['meta l4proto tcp xt match "tcp" xt target "DNAT"'], [], True),
        # Answered with no listener: a 1:1 map of every port, the kernel's own handshake,
        # xtables-addons' tarpit, an untranslated compat target as an older nft prints it.
        (["-A PREROUTING -d 203.0.113.0/24 -j NETMAP --to 10.0.0.0/24"], [], True),
        (['meta l4proto tcp xt target "NETMAP"'], [], True),
        (["-A INPUT -p tcp -m tcp --dport 80 -m conntrack --ctstate INVALID -j SYNPROXY"],
         [(80, 80)], False),
        (["tcp dport 80 synproxy mss 1460 wscale 7"], [(80, 80)], False),
        (["-A INPUT -p tcp --dport 1:65535 -j TARPIT"], [(1, 65535)], False),
        (["meta l4proto tcp tcp dport 8080 counter packets 0 bytes 0 # xt_DNAT"], [(8080, 8080)],
         False),
        # A chain named dnat, a jump to it, a comment's later lines: no rule's action.
        (["chain dnat {", "tcp dport 8080 dnat to 10.0.0.5", "}"], [(8080, 8080)], False),
        (["tcp dport 22 jump dnat", "-A PREROUTING -j dnat", ":dnat - [0:0]"], [], False),
        (['tcp dport 22 accept comment "first line', 'dnat to the old box"'], [], False),
        # Only another protocol: not a TCP port's explanation. Negated, or with TCP: still one.
        ([f"-A PREROUTING -p udp --dport 8080 -j DNAT {TO}", "udp dport 53 dnat to 10.0.0.5",
          "meta l4proto udp dnat to 10.0.0.5"], [], False),
        ([f"-A PREROUTING ! -p udp --dport 8080 -j DNAT {TO}"], [(8080, 8080)], False),
        (["meta l4proto { tcp, udp } th dport 53 dnat to 10.0.0.5"], [(53, 53)], False),
        # Quoted values aren't syntax; a quoted plain word (iptables-nft's target) still is.
        (['log prefix "dport 80 x" dnat to 10.0.0.5'], [], True),
        (['log prefix "a dnat b" accept', 'iifname "eth0" tcp dport 8080 dnat to 10.0.0.5'],
         [(8080, 8080)], False),
        (['meta l4proto tcp tcp dport 443 xt target "DNAT"'], [(443, 443)], False),
        # A chain named like a target isn't the target.
        (["-A PREROUTING -j DNAT-LOG", f"-A DOCKER -p tcp --dport 8080 -j DNAT {TO}"],
         [(8080, 8080)], False),
        # A number int() won't read counts for every port, and stops nothing.
        (["tcp dport " + "9" * 5000 + " dnat to 10.0.0.5", "tcp dport 22 dnat to 10.0.0.5"],
         [(22, 22)], True),
        # Root's odd text: a digit int() won't read counts for every port, and stops nothing.
        (['iifname "a dport ² b" dnat to 1.2.3.4', "tcp dport 9999 dnat to 1.2.3.4"],
         [(9999, 9999)], True),
    ],
)  # fmt: skip
def test_the_ports_a_forwarding_rule_matches(lines, ranges, every):
    found, all_ports, rules = forwarded_ports(lines)
    assert (found, all_ports) == (ranges, every)
    assert bool(rules) == bool(ranges or every)


def test_ipvs_services_ports():
    lines = [
        "IP Virtual Server version 1.2.1 (size=4096)",
        "Prot LocalAddress:Port Scheduler Flags",
        "  -> RemoteAddress:Port Forward Weight ActiveConn InActConn",
        "TCP  CB007105:7530 rr",
        "  -> 0A000002:0050      Masq    1      0          0",
        "TCP  [2001:0db8:0000:0000:0000:0000:0000:0001]:01BB rr",
        "UDP  0A000001:0035 rr",
    ]
    assert ip_vs_ports(lines) == ([443, 30000], False)
    assert ip_vs_ports([*lines, "FWM  00000001 rr"]) == ([443, 30000], True)


def test_the_addresses_and_ipvs_records_are_held_to_their_shapes():
    good = {"ipv4": ["203.0.113.5"], "ipv6": [{"address": "2001:db8::1", "prefix": 64,
            "scope": 0, "flags": 128, "interface": "eth0"}], "truncated": False}  # fmt: skip
    assert misshapen("network", "addresses", good) is None
    assert misshapen("network", "addresses", {**good, "ipv4": [1]}) == "ipv4"
    assert misshapen("network", "addresses", {**good, "truncated": "no"}) == "truncated"
    assert misshapen("network", "ip_vs", {"lines": ["TCP x"], "truncated": False}) is None
    assert misshapen("network", "ip_vs", {"lines": "TCP x", "truncated": False}) == "lines"


def test_a_snapshot_keeps_the_forwarded_ports_of_chains_it_doesnt_compare(tmp_path):
    """Docker's own chains are one line in the compared rules (other software rewrites them),
    but the ports they forward are kept for the check."""
    from test_snapshot import command_source, host_records, rec, snapshot_of_records

    nft = (
        "table ip nat {\n\tchain DOCKER {\n"
        '\t\tiifname != "docker0" tcp dport 8080 counter packets 1 bytes 60 dnat to 172.17.0.2:80\n'
        "\t}\n}\n"
    )
    ipvs = ["IP Virtual Server version 1.2.1 (size=4096)", "TCP  CB007105:7530 rr"]
    records = host_records(
        extra=[
            rec("network", "firewall_loaded", nf_tables=True, ip_tables=False, ip6_tables=False),
            *command_source(40, "network", ["/usr/sbin/nft", "list", "ruleset"], nft),
            rec("network", "ip_vs", lines=ipvs, truncated=False),
        ]
    )
    snapshot = snapshot_of_records(records, tmp_path)
    assert not any("8080" in key for key in snapshot.sections["firewall_rules"].items)
    forwarding = snapshot.live["forwarding"]
    assert forwarding["ports"] == [(8080, 8080)] and not forwarding["all_ports"]
    assert forwarding["listings"] == ["nft"] and not forwarding["cut"]
    assert snapshot.live["ip_vs"] == {"ports": [30000], "all_ports": False, "truncated": False}


def test_an_unclosed_brace_doesnt_make_reading_slow():
    import time

    started = time.monotonic()
    forwarded_ports(["dport {" * 80000 + " dnat"])
    assert time.monotonic() - started < 2
