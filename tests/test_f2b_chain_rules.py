"""Rules in fail2ban's chains that fail2ban doesn't write
(plans/f2b-chain-rules-plan-2026-11-30.md).

The rules are modelled on what `nft -j list ruleset` and `iptables-nft-save` printed in Ubuntu
22.04 (nftables 1.0.2) and 24.04 (1.0.9) and Rocky 9 (1.0.9) containers after fail2ban's own
commands, and an intruder's, were run there; documentation addresses only."""

import json

from test_checks_live import snap
from test_snapshot import _firewall_sources, nft_objects

from checker.checks import Context, run_checks
from checker.snapshot import (
    F2B_UNNAMED,
    SnapshotBuilder,
    f2b_chain_rules_iptables,
    f2b_chain_rules_json,
    firewall_json_lines,
    firewall_lines,
)

COUNTER = {"counter": {"packets": 0, "bytes": 0}}
METAINFO = {"metainfo": {"version": "1.0.9", "json_schema_version": 1}}


def listing(*objects):
    """nft's JSON as nft lists it: its metainfo, then each table and chain the rules are in."""
    tables, chains = {}, {}
    for obj in objects:
        r = obj.get("rule")
        if r:
            tables.setdefault((r["family"], r["table"]), None)
            chains.setdefault((r["family"], r["table"], r["chain"]), None)
    return nft_objects(
        METAINFO,
        *({"table": {"family": f, "name": t}} for f, t in tables),
        *({"chain": {"family": f, "table": t, "name": c}} for f, t, c in chains),
        *objects,
    )


def json_found(*objects):
    found, whole = f2b_chain_rules_json(nft_objects(METAINFO, *objects))
    assert whole
    return found


def saddr(address, protocol="ip"):
    return {"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": "saddr"}},
                      "right": address}}  # fmt: skip


def xt(kind, name):
    return {"xt": {"type": kind, "name": name}}


def rule(chain, *expr, family="ip", table="filter"):
    return {"rule": {"family": family, "table": table, "chain": chain, "handle": 4,
                     "expr": list(expr)}}  # fmt: skip


# What fail2ban writes: iptables-multiport (and its -log variant) through iptables-nft, and its
# own nftables action.
FAIL2BANS_OWN = [
    rule("f2b-sshd", saddr("203.0.113.7"), COUNTER, xt("target", "REJECT")),
    rule("f2b-sshd", saddr("198.51.100.9"), COUNTER, {"drop": None}),
    rule("f2b-sshd", saddr("192.0.2.44"), COUNTER, {"return": None}),  # pass2allow's ban
    rule("f2b-sshd", saddr("203.0.113.9"), xt("match", "comment"), COUNTER, {"drop": None}),
    rule("f2b-sshd", COUNTER, {"return": None}),
    rule("f2b-web", saddr("203.0.113.8"), COUNTER, {"jump": {"target": "f2b-web-log"}}),
    rule(
        "f2b-web-log",
        {"limit": {"rate": 6, "burst": 2, "per": "minute"}},
        COUNTER,
        xt("target", "LOG"),
    ),  # fmt: skip
    rule("f2b-web-log", COUNTER, xt("target", "REJECT")),
    rule("f2b-sshd", saddr("2001:db8::5", "ip6"), COUNTER, xt("target", "REJECT"), family="ip6"),
    rule(
        "f2b-chain",
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                "right": 22,
            }
        },
        saddr("@addr-set-sshd"),
        {"reject": {"type": "icmp", "expr": "port-unreachable"}},
        family="inet",
        table="f2b-table",
    ),  # fmt: skip
    rule(
        "f2b-chain",
        {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"}},
        saddr("@addr-set-sshd"),
        {"drop": None},
        family="inet",
        table="f2b-table",
    ),  # fmt: skip
    rule(
        "f2b-chain",
        saddr("203.0.113.63"),
        COUNTER,
        {"log": {"prefix": "x "}},
        {"drop": None},
        family="inet",
        table="f2b-table",
    ),  # fmt: skip
    # pass2allow with the nftables action: its set rule's verdict is return.
    rule(
        "f2b-chain",
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                "right": 21,
            }
        },
        saddr("@addr-set-ftp"),
        {"return": None},
        family="inet",
        table="f2b-table",
    ),  # fmt: skip
    # Two bare returns end a chain: a restart that didn't stop cleanly can leave a second.
    rule("f2b-web", COUNTER, {"return": None}),
]


def test_fail2bans_own_rules_arent_reported():
    assert json_found(*FAIL2BANS_OWN) == []


def test_an_extension_nft_doesnt_name_is_unknown_unless_something_else_gives_it_away():
    # nft 1.0.2 (Ubuntu 22.04) prints iptables-nft's REJECT and LOG as {"xt": null}.
    own = [
        rule("f2b-sshd", saddr("203.0.113.7"), COUNTER, {"xt": None}),
        rule(
            "f2b-web-log",
            {"limit": {"rate": 6, "burst": 2, "per": "minute"}},
            COUNTER,
            {"xt": None},
        ),  # fmt: skip
        rule("f2b-sshd", COUNTER, {"return": None}),
    ]
    assert [f["why"] for f in json_found(*own)] == [F2B_UNNAMED, F2B_UNNAMED]
    accept = rule("f2b-sshd", saddr("203.0.113.50"), {"xt": None}, {"accept": None})
    assert [f["why"] for f in json_found(accept)] == ["accept"]
    assert [f["why"] for f in json_found(rule("f2b-sshd", {"xt": {"type": "target"}}))] == [
        "xt target None"
    ]


RETURN = "a return fail2ban doesn't write"


def test_a_return_is_fail2bans_only_ending_its_chain_or_testing_one_source():
    l4proto = {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"}}
    prefix = saddr({"prefix": {"addr": "0.0.0.0", "len": 1}})
    negated = {"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                         "right": "203.0.113.7"}}  # fmt: skip
    early = [
        rule("f2b-sshd", COUNTER, {"return": None}),  # bare, before a ban
        rule("f2b-sshd", l4proto, {"return": None}),  # a protocol isn't a source
        rule("f2b-sshd", prefix, {"return": None}),  # half the addresses
        rule("f2b-sshd", saddr("0.0.0.0/1"), {"return": None}),
        rule("f2b-sshd", negated, {"return": None}),  # everyone but one
        rule("f2b-sshd", saddr("203.0.113.7"), {"limit": {"rate": 1}}, {"return": None}),
        rule("f2b-sshd", {"xt": None}, {"return": None}),  # unnamed, so not bare
        rule("f2b-sshd", {"goto": {"target": "f2b-other"}}),  # fail2ban writes no goto
        rule("f2b-sshd", saddr("203.0.113.8"), COUNTER, {"drop": None}),
        rule("f2b-sshd", saddr("192.0.2.44"), COUNTER, {"return": None}),  # pass2allow
        rule("f2b-sshd", COUNTER, {"return": None}),
        rule("f2b-web", COUNTER, {"return": None}),  # another chain's last
    ]
    found = json_found(*early)
    assert [f["why"] for f in found] == [RETURN] * 7 + ["goto f2b-other"]


def test_what_fail2ban_doesnt_write_is_reported_with_why():
    foreign = [
        rule("f2b-sshd", saddr("203.0.113.50"), COUNTER, {"accept": None}),
        # A comment saying it's a ban changes nothing: the accept is still there.
        rule("f2b-sshd", saddr("203.0.113.52"), xt("match", "comment"), COUNTER, {"accept": None}),
        rule("f2b-sshd", saddr("203.0.113.51"), COUNTER, {"jump": {"target": "mine"}}),
        rule("f2b-sshd", {"goto": {"target": "mine"}}),
        rule("f2b-x", COUNTER, xt("target", "MARK"), table="mangle"),
        rule("f2b-y", COUNTER, xt("target", "DNAT"), table="nat"),
        rule(
            "f2b-chain",
            saddr("203.0.113.62"),
            {"mangle": {"key": {"meta": {"key": "mark"}}, "value": 9}},
            family="inet",
            table="f2b-table",
        ),  # fmt: skip
        rule("f2b-sshd", xt("match", "recent"), {"drop": None}),  # a match that writes
        rule("f2b-sshd", {"vmap": {"key": "x", "data": {"set": []}}}),
        rule("f2b-sshd", {"queue": {"num": 1}}),
        rule("f2b-sshd", {"jump": {"target": "f2b-x y"}}),  # not a plain name
        rule("f2b-sshd", "accept"),  # not a statement
        {"rule": {"family": "ip", "table": "filter", "chain": "f2b-sshd", "expr": "accept"}},
    ]
    found = json_found(*foreign)
    assert [f["why"] for f in found] == [
        "accept", "accept", "jump mine", "goto mine", "xt target MARK", "xt target DNAT",
        "mangle", "xt match recent", "vmap", "queue", "jump f2b-x y", "not a statement",
        "not a list of statements",
    ]  # fmt: skip
    assert found[0]["where"] == "ip filter / chain f2b-sshd"
    assert "203.0.113.50" in found[0]["rule"] and "packets" not in found[0]["rule"]
    assert found[4]["where"] == "ip mangle / chain f2b-x"


def test_only_fail2bans_chains_are_looked_at():
    others = [
        rule("INPUT", saddr("203.0.113.50"), {"accept": None}),
        rule("DOCKER", saddr("203.0.113.50"), {"accept": None}),
        rule("xf2b-sshd", saddr("203.0.113.50"), {"accept": None}),
        {"chain": {"family": "ip", "table": "filter", "name": "f2b-sshd"}},
        {"set": {"family": "inet", "table": "f2b-table", "name": "addr-set-sshd"}},
    ]
    assert json_found(*others) == []
    upper = rule("F2B-sshd", saddr("203.0.113.50"), {"accept": None})
    assert [f["why"] for f in json_found(upper)] == ["accept"]


def test_json_not_read_whole_isnt_whole():
    accept = rule("f2b-sshd", saddr("203.0.113.50"), {"accept": None})
    assert f2b_chain_rules_json([]) == ([], False)
    assert f2b_chain_rules_json(["[MASKED:oversized_line 9000000 bytes]"]) == ([], False)
    assert f2b_chain_rules_json(nft_objects(accept))[1] is False  # no metainfo
    found, whole = f2b_chain_rules_json([*nft_objects(METAINFO, accept), "{not json"])
    assert [f["why"] for f in found] == ["accept"] and not whole


IPTABLES_SAVE = """\
*filter
:INPUT ACCEPT [0:0]
:f2b-sshd - [0:0]
:f2b-web - [0:0]
:f2b-web-log - [0:0]
-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd
-A INPUT -s 203.0.113.99/32 -j ACCEPT
-A f2b-sshd -s 192.0.2.44/32 -j RETURN
-A f2b-sshd -s 198.51.100.9/32 -j DROP
-A f2b-sshd -s 203.0.113.7/32 -j REJECT --reject-with icmp-port-unreachable
-A f2b-sshd -j RETURN
-A f2b-web -s 203.0.113.8/32 -j f2b-web-log
-A f2b-web -j RETURN
-A f2b-web-log -m limit --limit 6/min --limit-burst 2 -j LOG --log-prefix "f2b-web:DROP "
-A f2b-web-log -j REJECT --reject-with icmp-port-unreachable
-A f2b-web-log -s 203.0.113.11/32
-A f2b-ftp -s 192.0.2.45/32 -j RETURN
-A f2b-ftp -s 2001:db8::7/128 -p tcp -m multiport --dports 21 -j RETURN
-A f2b-ftp -j DROP
-A f2b-ftp -j RETURN
-A f2b-ftp -j RETURN
COMMIT
""".splitlines()


def test_iptables_save_fail2bans_own_rules_arent_reported():
    assert f2b_chain_rules_iptables(IPTABLES_SAVE) == []


def test_iptables_save_what_fail2ban_doesnt_write_is_reported():
    added = [
        "*filter",
        "-A f2b-sshd -p tcp -m tcp --dport 2222 -j ACCEPT",
        '-A f2b-sshd -s 203.0.113.52/32 -m comment --comment "f2b ban" -j ACCEPT',
        "-A f2b-sshd -s 203.0.113.51/32 -j mine",
        "-A f2b-sshd -s 203.0.113.53/32 -g mine",
        "-A f2b-sshd -m recent --set --name x -j DROP",
        # A comment can't pass for the target: read as iptables-save quotes it.
        '-A f2b-sshd -s 203.0.113.54/32 -m comment --comment "-j DROP" -j ACCEPT',
        "-A f2b-sshd -m comment --comment -j -j DROP",
        '-A f2b-sshd -s 203.0.113.55/32 -m comment --comment "unclosed -j DROP',
        "-A f2b-sshd -s 203.0.113.56/32 -j DROP -j ACCEPT",
        "-A f2b-sshd -s 203.0.113.57/32 -j",
        "-A f2b-sshd -c 1 2 -j DROP",
        # A comment that reads as a test can't swallow the target (iptables takes `-s` as the
        # comment's value, and iptables-save prints it unquoted).
        "-A f2b-sshd -s 203.0.113.50/32 -m comment --comment -s -j ACCEPT",
        '-A f2b-sshd -s 203.0.113.50/32 -m comment --comment "--source" -j ACCEPT',
        "-A f2b-sshd -m comment --comment -i -g mine",
        "-A f2b-sshd -s -p -j DROP",
        "-A f2b-sshd -j RETURN",  # a return testing nothing, not last
        "-A f2b-sshd -s 203.0.113.7/32 -j DROP",
        "-A f2b-sshd -p tcp -j RETURN",
        "-A f2b-sshd -s 0.0.0.0/1 -j RETURN",
        "-A f2b-sshd ! -s 203.0.113.12/32 -j RETURN",
        "-A f2b-sshd -m limit --limit 9/sec -j RETURN",
        "-A f2b-sshd -m comment --comment x -j RETURN",
        "-A f2b-sshd -s 203.0.113.10/32 -g f2b-web",
        "-A f2b-sshd -j RETURN",
        "COMMIT",
        "*mangle",
        "-A f2b-x -j MARK --set-xmark 0x7/0xffffffff",
        "COMMIT",
    ]
    found = f2b_chain_rules_iptables(added)
    assert [f["why"] for f in found] == [
        "jump ACCEPT", "jump ACCEPT", "jump mine", "goto mine", "match recent", "jump ACCEPT",
        "two targets", "not read", "two targets", "no target", "option -c", "jump ACCEPT",
        "jump ACCEPT", "goto mine", "option -s without a value",
        RETURN, RETURN, RETURN, RETURN, RETURN, RETURN, "goto f2b-web", "jump MARK",
    ]  # fmt: skip
    assert found[0] == {
        "where": "filter / chain f2b-sshd",
        "why": "jump ACCEPT",
        "rule": "-A f2b-sshd -p tcp -m tcp --dport 2222 -j ACCEPT",
    }
    assert found[-1]["where"] == "mangle / chain f2b-x"


# --- the snapshot ----------------------------------------------------------------------------


def _legacy(builder, name, lines, truncated=False):
    import hashlib
    from types import SimpleNamespace

    builder._text[9] = (("", hashlib.sha256()), lines)
    start = SimpleNamespace(source_id=9, kind="command", name=name, module="network")
    builder.source_end(start, SimpleNamespace(truncated=truncated))


def test_the_snapshot_keeps_them_apart_from_the_compared_lines():
    text = ["table ip filter {", "\tchain f2b-sshd {", "\t\tip saddr 203.0.113.50 accept", "\t}",
            "}"]  # fmt: skip
    accept = rule("f2b-sshd", saddr("203.0.113.50"), COUNTER, {"accept": None})
    builder = SnapshotBuilder()
    listed = [METAINFO, {"table": {"family": "ip", "name": "filter"}},
              {"chain": {"family": "ip", "table": "filter", "name": "f2b-sshd"}}]  # fmt: skip
    _firewall_sources(builder, text, nft_objects(*listed, accept, *FAIL2BANS_OWN[:2]))
    assert builder.live["f2b_chain_sources"] == ["nft-json"]
    assert [(r["program"], r["why"]) for r in builder.live["f2b_chain_rules"]] == [
        ("nft-json", "accept")
    ]
    # The compared lines still summarise the chain: one finding, not two.
    keys = builder.section("firewall_rules").items
    assert not any("203.0.113.50" in key for key in keys)

    _legacy(builder, "/usr/sbin/iptables-legacy-save", ["*filter", "-A f2b-x -j ACCEPT"])
    assert builder.live["f2b_chain_sources"] == ["nft-json", "iptables-legacy-save"]
    assert [r["program"] for r in builder.live["f2b_chain_rules"]] == [
        "nft-json", "iptables-legacy-save"
    ]  # fmt: skip


def test_a_listing_cut_short_keeps_what_it_read_but_isnt_counted_as_checked():
    cut = SnapshotBuilder()
    _legacy(cut, "/usr/sbin/ip6tables-legacy-save", ["*filter", "-A f2b-x -j ACCEPT"], True)
    assert cut.live["f2b_chain_sources"] == []
    assert [r["why"] for r in cut.live["f2b_chain_rules"]] == ["jump ACCEPT"]

    accept = rule("f2b-sshd", saddr("203.0.113.50"), {"accept": None})
    json_cut = SnapshotBuilder()
    for source_id, name, lines in (
        (1, "/usr/sbin/nft list ruleset", ["table ip filter {", "}"]),
        (2, "/usr/sbin/nft -j list ruleset", [*nft_objects(METAINFO, accept), '{"rule": {"fam']),
    ):
        import hashlib
        from types import SimpleNamespace

        json_cut._text[source_id] = (("", hashlib.sha256()), lines)
        start = SimpleNamespace(source_id=source_id, kind="command", name=name, module="network")
        json_cut.source_end(start, SimpleNamespace(truncated=source_id == 2))  # fmt: skip
    assert json_cut.live["f2b_chain_sources"] == []
    assert [r["why"] for r in json_cut.live["f2b_chain_rules"]] == ["accept"]


def test_json_that_wasnt_read_isnt_counted_as_checked():
    # What the collector sends when nft's JSON couldn't be read: nothing, or one line saying it
    # was too long; then a record saying it wasn't read.
    for lines in ([], ["[MASKED:oversized_line 9000000 bytes]"], ["{not json"]):
        builder = SnapshotBuilder()
        _firewall_sources(builder, ["table ip filter {", "}"], lines)
        assert not builder.live.get("f2b_chain_sources")
    builder = SnapshotBuilder()
    _firewall_sources(builder, ["table ip filter {", "}"], nft_objects(METAINFO))
    assert builder.live["f2b_chain_sources"] == ["nft-json"]
    builder._on_network("nft_json_unread", {"reason": "too long"})
    assert builder.live["f2b_chain_sources"] == []


def test_fail2bans_chain_settings_are_compared():
    base = {"chain": {"family": "inet", "table": "f2b-table", "name": "f2b-chain", "handle": 1,
                      "type": "filter", "hook": "input", "prio": -1,
                      "policy": "accept"}}  # fmt: skip
    moved = {"chain": {**base["chain"], "hook": "output"}}
    plain = {"chain": {"family": "inet", "table": "f2b-table", "name": "f2b-chain"}}
    lines = {name: firewall_json_lines(nft_objects(obj)) for name, obj in
             (("base", base), ("moved", moved), ("plain", plain))}  # fmt: skip
    assert lines["base"] == [
        '[inet f2b-table / chain f2b-chain] settings {"hook": "input", "policy": "accept",'
        ' "prio": -1, "type": "filter"}',
        f"[inet f2b-table / chain f2b-chain] {MANAGED}",
    ]
    assert lines["base"] != lines["moved"] != lines["plain"] != lines["base"]
    assert lines["plain"][0] == "[inet f2b-table / chain f2b-chain] settings {}"
    # Another program's chain stays summarised whole.
    docker = {"chain": {"family": "ip", "table": "nat", "name": "DOCKER", "hook": "prerouting"}}
    assert firewall_json_lines(nft_objects(docker)) == [f"[ip nat / chain DOCKER] {MANAGED}"]
    text = ["table inet f2b-table {", "\tchain f2b-chain {",
            "\t\ttype filter hook input priority filter - 1; policy accept;",
            "\t\ttcp dport 22 ip saddr @addr-set-sshd reject", "\t}", "}"]  # fmt: skip
    assert firewall_lines(text)[1:] == [
        f"[inet f2b-table / chain f2b-chain] {MANAGED}",
        "[inet f2b-table / chain f2b-chain] type filter hook input priority filter - 1; policy"
        " accept;",
        "[inet f2b-table / chain f2b-chain] tcp dport 22 ip saddr @addr-set-sshd reject",
    ]


SET_RULE = rule("f2b-chain", {"match": {"op": "==", "left": {"payload": {"protocol": "tcp",
                "field": "dport"}}, "right": 22}}, saddr("@addr-set-sshd"), {"reject": None},
                family="inet", table="f2b-table")  # fmt: skip


def test_fail2bans_own_rule_in_its_nftables_table_is_compared():
    out = firewall_json_lines(nft_objects(SET_RULE))
    assert out[0].startswith('[inet f2b-table / chain f2b-chain] {"expr": [')
    assert "@addr-set-sshd" in out[0]
    # Not in fail2ban's own table (iptables-nft's, where bans are rules): summarised.
    other = {"rule": {**SET_RULE["rule"], "family": "ip", "table": "filter"}}
    assert firewall_json_lines(nft_objects(other)) == [f"[ip filter / chain f2b-chain] {MANAGED}"]
    # Anything else in fail2ban's table stays summarised: net.f2b_chain_rule reports it.
    accept = rule("f2b-chain", saddr("203.0.113.60"), {"accept": None}, family="inet",
                  table="f2b-table")  # fmt: skip
    assert firewall_json_lines(nft_objects(accept)) == [
        f"[inet f2b-table / chain f2b-chain] {MANAGED}"
    ]
    text = ["table inet f2b-table {", "\tchain f2b-chain {",
            "\t\tmeta l4proto { tcp, udp } ip saddr @addr-set-sshd counter packets 4 bytes 9 drop",
            "\t\tip saddr 203.0.113.60 accept", "\t}", "}"]  # fmt: skip
    assert firewall_lines(text)[1:] == [
        f"[inet f2b-table / chain f2b-chain] {MANAGED}",
        "[inet f2b-table / chain f2b-chain] meta l4proto { tcp, udp } ip saddr @addr-set-sshd"
        " counter drop",
    ]


# nft 1.0.2's text, as Ubuntu 22.04 printed it, for rules its JSON leaves unnamed.
OLD_TEXT = [
    "table ip filter {",
    "\tchain f2b-sshd {",
    "\t\tip saddr 203.0.113.53 counter packets 0 bytes 0 drop",
    '\t\tlimit rate 6/minute counter packets 0 bytes 0 log prefix "f2b:DROP "',
    "\t\tip saddr 203.0.113.50 counter packets 0 bytes 0 queue num 7 bypass",
    "\t\tip saddr 203.0.113.7 counter packets 0 bytes 0 reject",
    "\t\tcounter packets 0 bytes 0 return",
    "\t}",
    "}",
]
OLD_JSON = [
    rule("f2b-sshd", saddr("203.0.113.53"), COUNTER, {"drop": None}),
    rule("f2b-sshd", {"limit": {"rate": 6, "per": "minute"}}, COUNTER, {"xt": None}),
    rule("f2b-sshd", saddr("203.0.113.50"), COUNTER, {"xt": None}),
    rule("f2b-sshd", saddr("203.0.113.7"), COUNTER, {"xt": None}),
    rule("f2b-sshd", COUNTER, {"return": None}),
]


def test_an_unnamed_extension_is_read_from_the_text_in_the_same_place():
    found, whole = f2b_chain_rules_json(listing(*OLD_JSON), OLD_TEXT)
    assert whole
    assert [(f["why"], f["rule"]) for f in found] == [
        ("read from the text: ip saddr 203.0.113.50 counter queue num 7 bypass",
         "ip saddr 203.0.113.50 counter queue num 7 bypass")
    ]  # fmt: skip
    # Text that doesn't line up (a rule more or less), or looks forged: left unknown.
    short = OLD_TEXT[:4] + OLD_TEXT[5:]
    found, _ = f2b_chain_rules_json(listing(*OLD_JSON), short)
    assert [f["why"] for f in found] == [F2B_UNNAMED] * 3
    forged = [*OLD_TEXT, 'table ip x { chain y { comment "a']
    found, _ = f2b_chain_rules_json(listing(*OLD_JSON), forged)
    assert [f["why"] for f in found] == [F2B_UNNAMED] * 3
    found, _ = f2b_chain_rules_json(nft_objects(METAINFO, *OLD_JSON))
    assert [f["why"] for f in found] == [F2B_UNNAMED] * 3


def test_the_snapshot_reads_an_unnamed_extension_from_its_text():
    builder = SnapshotBuilder()
    listed = [{"table": {"family": "ip", "name": "filter"}},
              {"chain": {"family": "ip", "table": "filter", "name": "f2b-sshd"}}]  # fmt: skip
    _firewall_sources(builder, OLD_TEXT, nft_objects(METAINFO, *listed, *OLD_JSON))
    assert [r["rule"] for r in builder.live["f2b_chain_rules"]] == [
        "ip saddr 203.0.113.50 counter queue num 7 bypass"
    ]


# --- the check -------------------------------------------------------------------------------

MANAGED = "(managed by other software: rules not compared)"
ACCEPT = {
    "program": "nft-json",
    "where": "ip filter / chain f2b-sshd",
    "why": "accept",
    "rule": json.dumps([saddr("203.0.113.50"), {"accept": None}]),
}
JSON_CHAIN = {f"nft-json: [ip filter / chain f2b-sshd] {MANAGED}": {}}


def check(live, rules=None, previous=None, baseline=None):
    snapshot = snap(live, firewall_rules=rules or {})
    context = Context(
        host="web01",
        bundle_id="b2",
        events=[],
        snapshot=snapshot,
        previous_snapshot=previous,
        baseline_snapshot=baseline,
    )
    findings, ran = run_checks(context)
    assert not [r for r in ran if r["status"].startswith("failed")], ran
    return [f for f in findings if f.check == "net.f2b_chain_rule"], context.gaps


def test_a_rule_fail2ban_doesnt_write_is_a_medium_whenever_its_there():
    live = {"f2b_chain_sources": ["nft-json"], "f2b_chain_rules": [ACCEPT]}
    found, gaps = check(live, JSON_CHAIN)
    assert [(f.band, f.new) for f in found] == [("medium", True)]
    assert "ip filter / chain f2b-sshd: accept" in found[0].summary
    assert "203.0.113.50" in found[0].summary
    assert found[0].evidence == [{"item": ["firewall_rules", next(iter(JSON_CHAIN))]}]
    assert not [g for g in gaps if "fail2ban's chains" in g]
    # Already there at the previous collection, or in the baseline: still reported, not new.
    found, _ = check(live, JSON_CHAIN, previous=snap(dict(live)), baseline=snap(dict(live)))
    assert [(f.band, f.new) for f in found] == [("medium", False)]
    moved = {**ACCEPT, "rule": ACCEPT["rule"].replace("50", "51")}
    found, _ = check({**live, "f2b_chain_rules": [moved]}, previous=snap(dict(live)))
    assert found[0].new


def test_nothing_foreign_nothing_reported_and_odd_entries_are_reported_unread():
    assert check({"f2b_chain_sources": ["nft-json"], "f2b_chain_rules": []})[0] == []
    odd = {"f2b_chain_sources": ["nft-json", {"x": 1}], "f2b_chain_rules": ["x", {"where": 1}]}
    found, _ = check(odd)
    assert found and found[0].summary.startswith("2 rule(s)") and "not read" in found[0].summary
    assert check({"f2b_chain_rules": "x"})[0][0].summary.startswith("1 rule(s)")


def test_many_rules_are_summed_up():
    rules = [{**ACCEPT, "rule": f"r{i}"} for i in range(5)]
    found, _ = check({"f2b_chain_sources": ["nft-json"], "f2b_chain_rules": rules})
    assert found[0].summary.startswith("5 rule(s)") and "and 2 more" in found[0].summary


def test_an_extension_nft_doesnt_name_is_a_gap_not_a_finding():
    unnamed = {**ACCEPT, "why": F2B_UNNAMED}
    found, gaps = check({"f2b_chain_sources": ["nft-json"], "f2b_chain_rules": [unnamed]})
    assert found == [] and any("1 rule(s) in fail2ban's chains use" in g for g in gaps)
    found, _ = check({"f2b_chain_sources": ["nft-json"], "f2b_chain_rules": [unnamed, ACCEPT]})
    assert found[0].summary.startswith("1 rule(s)")


def test_fail2bans_chains_read_only_as_text_are_a_gap():
    text = {f"nft: [ip filter / chain f2b-sshd] {MANAGED}": {}}
    found, gaps = check({}, text)
    assert found == [] and any("fail2ban's chains weren't checked" in g for g in gaps)
    assert any("nft's rules read only as text" in g for g in gaps)
    _, gaps = check({"f2b_chain_sources": ["nft-json"]}, {**text, **JSON_CHAIN})
    assert not any("fail2ban's chains" in g for g in gaps)
    # JSON said to be read, but without the chain the text shows, or then said unread.
    _, gaps = check({"f2b_chain_sources": ["nft-json"]}, text)
    assert any("nft's rules read only as text" in g for g in gaps)
    unread = {"f2b_chain_sources": ["nft-json"], "nft_json_unread": "too long"}
    _, gaps = check(unread, {**text, **JSON_CHAIN})
    assert any("nft's rules read only as text" in g for g in gaps)
    legacy = {f"iptables-legacy-save: [filter / chain f2b-sshd] {MANAGED}": {}}
    _, gaps = check({"f2b_chain_sources": ["nft-json"]}, legacy)
    assert any("iptables-legacy-save's output cut short" in g for g in gaps)
    _, gaps = check({"f2b_chain_sources": ["iptables-legacy-save"]}, legacy)
    assert not any("fail2ban's chains" in g for g in gaps)
    # No fail2ban chain, no gap.
    _, gaps = check({}, {f"nft: [ip filter / chain DOCKER] {MANAGED}": {}})
    assert not any("fail2ban's chains" in g for g in gaps)


# A string an extension prints raw (nft 1.0.2 translating `-m helper ! --helper …`, as Ubuntu
# 22.04 printed it) passing for a line of the chain; and the bans' less common forms.
FORGED_TEXT = [
    "table ip filter {",
    "\tchain f2b-sshd {",
    "\t\tip saddr 203.0.113.0/24 counter packets 0 bytes 0 drop",
    '\t\tip saddr 203.0.113.50 ct helper != "a" {',
    "drop",
    "}",
    '#"" counter packets 0 bytes 0 queue num 7 bypass',
    "\t\tip saddr 203.0.113.7 counter packets 0 bytes 0 reject with icmp type host-prohibited",
    "\t\tcounter packets 0 bytes 0 return",
    "\t}",
    "}",
    "table ip6 filter {",
    "\tchain f2b-sshd {",
    "\t\tip6 saddr 2001:db8::5 counter packets 0 bytes 0 reject with icmpv6 type admin-prohibited",
    "\t}",
    "}",
]
FORGED_JSON = [
    rule(
        "f2b-sshd", saddr({"prefix": {"addr": "203.0.113.0", "len": 24}}), COUNTER, {"drop": None}
    ),
    rule("f2b-sshd", saddr("203.0.113.50"), {"xt": None}, COUNTER, {"xt": None}),
    rule("f2b-sshd", saddr("203.0.113.7"), COUNTER, {"xt": None}),
    rule("f2b-sshd", COUNTER, {"return": None}),
    rule("f2b-sshd", saddr("2001:db8::5", "ip6"), COUNTER, {"xt": None}, family="ip6"),
]


def test_a_chain_whose_text_isnt_one_plain_line_a_rule_isnt_paired():
    found, _ = f2b_chain_rules_json(listing(*FORGED_JSON), FORGED_TEXT)
    # A listing not in nft's own shape names nothing: every unnamed rule stays unknown.
    assert [(f["where"], f["why"]) for f in found] == [
        ("ip filter / chain f2b-sshd", F2B_UNNAMED),
        ("ip filter / chain f2b-sshd", F2B_UNNAMED),
        ("ip6 filter / chain f2b-sshd", F2B_UNNAMED),
    ]
    plain = FORGED_TEXT[:3] + [
        "\t\tip saddr 203.0.113.50  counter packets 0 bytes 0 queue num 7 bypass"
    ] + FORGED_TEXT[7:]  # fmt: skip
    found, _ = f2b_chain_rules_json(listing(*FORGED_JSON), plain)
    assert [f["why"] for f in found] == [
        "read from the text: ip saddr 203.0.113.50 counter queue num 7 bypass"
    ]


def test_a_text_line_pairs_only_with_the_same_source_and_a_named_extension():
    json_rules = [rule("f2b-sshd", saddr("203.0.113.50"), COUNTER, {"xt": None})]

    def why(line):
        text = ["table ip filter {", "\tchain f2b-sshd {", f"\t\t{line}", "\t}", "}"]
        return [f["why"] for f in f2b_chain_rules_json(listing(*json_rules), text)[0]]

    assert why("ip saddr 203.0.113.50 counter packets 0 bytes 0 reject") == []
    assert why("ip saddr 203.0.113.9 counter packets 0 bytes 0 reject") == [F2B_UNNAMED]
    assert why("counter packets 0 bytes 0 reject") == [F2B_UNNAMED]
    assert why('ip saddr 203.0.113.50 counter packets 0 bytes 0 xt target "NFQUEUE"') == [
        F2B_UNNAMED
    ]


def test_text_the_json_shows_a_comment_in_isnt_used_to_name_anything():
    accept_comment = {"rule": {"family": "ip", "table": "filter", "chain": "x",
                               "comment": "a\nb", "expr": []}}  # fmt: skip
    listed = [{"table": {"family": "ip", "name": "filter"}},
              {"chain": {"family": "ip", "table": "filter", "name": "f2b-sshd"}}]  # fmt: skip
    builder = SnapshotBuilder()
    _firewall_sources(builder, OLD_TEXT, nft_objects(METAINFO, *listed, *OLD_JSON, accept_comment))
    assert [r["why"] for r in builder.live["f2b_chain_rules"]] == [F2B_UNNAMED] * 3


def test_a_return_testing_a_set_is_fail2bans_only_with_its_own_set_in_its_own_table():
    def found(name, table, family="ip"):
        r = rule("f2b-sshd", saddr(f"@{name}"), {"return": None}, family=family, table=table)
        return [f["why"] for f in json_found(r, rule("f2b-sshd", COUNTER, {"drop": None},
                                                       family=family, table=table))]  # fmt: skip

    assert found("addr-set-ftp", "f2b-table", "inet") == []
    assert found("everyone", "f2b-table", "inet") == [RETURN]
    assert found("addr-set-ftp", "filter") == [RETURN]  # not fail2ban's table


def test_a_negated_match_option_isnt_taken_for_a_value():
    lines = ["*filter", "-A f2b-sshd -s 203.0.113.9/32 -p tcp -m tcp --sport 1024:65535 ! --dport"
             " 22 -j RETURN", "-A f2b-sshd -j RETURN", "COMMIT"]  # fmt: skip
    assert [f["why"] for f in f2b_chain_rules_iptables(lines)] == [RETURN]


def test_a_string_that_ends_the_chain_early_or_brings_a_quote_names_nothing():
    json_rules = [
        rule("f2b-sshd", xt("match", "iprange"), {"xt": None}, COUNTER, {"xt": None}),
        rule("f2b-sshd", COUNTER, {"xt": None}),  # a queue, in truth
        rule("f2b-sshd", COUNTER, {"return": None}),
    ]
    head = ["table ip filter {", "\tchain f2b-sshd {"]
    # The string closes the chain itself, and the real rest of its line follows.
    early = [*head, '\t\tct helper != "a" x', "\t\tcounter drop", "\t}",
             '" counter packets 0 bytes 0 reject', "\t\tcounter packets 0 bytes 0 queue num 7",
             "\t\tcounter packets 0 bytes 0 return", "\t}", "}"]  # fmt: skip
    found, _ = f2b_chain_rules_json(listing(*json_rules), early)
    assert [f["why"] for f in found] == [F2B_UNNAMED, F2B_UNNAMED]
    # A quote anywhere but a log prefix spoils the chain, however the lines fall.
    quoted = [*head, '\t\tct helper != "a" counter packets 0 bytes 0 reject',
              "\t\tcounter packets 0 bytes 0 drop", "\t\tcounter packets 0 bytes 0 return",
              "\t}", "}"]  # fmt: skip
    found, _ = f2b_chain_rules_json(listing(*json_rules), quoted)
    assert [f["why"] for f in found] == [F2B_UNNAMED, F2B_UNNAMED]


def test_a_chain_whose_pairs_dont_agree_isnt_read_from_its_text():
    json_rules = [
        rule("f2b-sshd", COUNTER, {"xt": None}),
        rule("f2b-sshd", COUNTER, {"return": None}),
    ]
    head = ["table ip filter {", "\tchain f2b-sshd {"]

    def whys(*lines):
        text = [*head, *(f"\t\t{line}" for line in lines), "\t}", "}"]
        return [f["why"] for f in f2b_chain_rules_json(listing(*json_rules), text)[0]]

    assert whys("counter packets 0 bytes 0 drop", "counter packets 0 bytes 0 return") == []
    # Shifted: the JSON's return meets a drop.
    assert whys("counter packets 0 bytes 0 drop", "counter packets 0 bytes 0 drop") == [F2B_UNNAMED]
    # A counter on one side only.
    assert whys("drop", "counter packets 0 bytes 0 return") == [F2B_UNNAMED]


def test_a_block_the_json_doesnt_have_names_nothing():
    # A string closing the chain and opening a block of its own keeps the text's shape; the
    # JSON has no such block, so the text isn't used.
    head = ["table ip filter {", "\tchain f2b-sshd {"]
    plain = [*head, "\t\tip saddr 203.0.113.50 counter packets 0 bytes 0 queue num 7 bypass",
             "\t}", "}"]  # fmt: skip
    json_rules = [rule("f2b-sshd", saddr("203.0.113.50"), COUNTER, {"xt": None})]
    found, _ = f2b_chain_rules_json(listing(*json_rules), plain)
    assert [f["why"] for f in found] == [
        "read from the text: ip saddr 203.0.113.50 counter queue num 7 bypass"
    ]
    warned = ["# Warning: table ip filter is managed by iptables-nft, do not touch!", *plain, ""]
    found, _ = f2b_chain_rules_json(listing(*json_rules), warned)
    assert [f["why"] for f in found][0].startswith("read from the text")
    extra = [*plain[:-1], "\tct helper h {", '\t\ttype "ftp" protocol tcp', "\t}", "}"]
    found, _ = f2b_chain_rules_json(listing(*json_rules), extra)
    assert [f["why"] for f in found] == [F2B_UNNAMED]
    helper = {"ct helper": {"family": "ip", "table": "filter", "name": "h"}}
    found, _ = f2b_chain_rules_json(listing(*json_rules, helper), extra)
    assert [f["why"] for f in found][0].startswith("read from the text")


def test_a_type_line_is_skipped_only_in_a_hooked_chain_and_a_tables_flags_are_fine():
    head = ["table ip filter {", "\tflags dormant", "\tchain f2b-sshd {"]
    json_rules = [rule("f2b-sshd", COUNTER, {"xt": None})]
    # A regular chain's first line is a rule, whatever it starts with: here it can't pair.
    text = [*head, "\t\ttype x", "\t\tcounter packets 0 bytes 0 drop", "\t}", "}"]
    assert [f["why"] for f in f2b_chain_rules_json(listing(*json_rules), text)[0]] == [F2B_UNNAMED]
    text = [*head, "\t\tcounter packets 0 bytes 0 drop", "\t}", "}"]
    assert f2b_chain_rules_json(listing(*json_rules), text)[0] == []
