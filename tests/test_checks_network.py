"""Network and data transfer checks (PR 2.4b, DESIGN.md §8.8)."""

import pytest
from test_checks import accounts, of, run
from test_checks_live import proc, snap

from checker.checks.network import ssh_forwarding

ROOT = [0, 0, 0, 0]


def sock(remote, pids, state="established", protocol="tcp", local=("10.0.0.5", 40000), uid=0):
    return {
        "protocol": protocol,
        "local": list(local),
        "remote": list(remote),
        "state": state,
        "pids": list(pids),
        "netns": "net:[1]",
        "uid": uid,
    }


def live(processes, sockets, **more):
    return {"processes": processes, "sockets": sockets, **more}


def found(check, processes=(), sockets=(), **sections):
    return of(
        run([], snap(live(list(processes), list(sockets)), accounts=accounts(), **sections)),
        check,
    )


# --- the metadata address ---------------------------------------------------------------------


def test_metadata_by_the_file_a_process_runs_not_its_name():
    processes = [
        proc(5, "bash", exe="/usr/bin/bash", uids=ROOT),
        proc(
            6,
            "cloud-init",
            exe="/usr/bin/python3",
            cmdline="/usr/bin/python3 /usr/bin/cloud-init",
            uids=ROOT,
        ),
        proc(
            7,
            "python3",
            exe="/usr/bin/python3",
            cmdline="python3 -u /usr/sbin/waagent -run-exthandlers",
            uids=ROOT,
        ),
        # A copy of curl renamed to look like the agent, outside the system dirs.
        proc(8, "cloud-init", exe="/tmp/cloud-init", uids=ROOT),
        proc(9, "aws", exe="/usr/local/bin/aws", uids=ROOT),
    ]
    sockets = [sock(["169.254.169.254", 80], [p["pid"]]) for p in processes]
    bands = {
        f.summary.split(" (")[0] + f" {f.summary.split('pid ')[1].split(',')[0]}": f.band
        for f in found("net.metadata", processes, sockets)
    }
    # A root shell is medium even from /usr/bin; an SDK-like program, low.
    assert bands == {"bash 5": "medium", "cloud-init 8": "medium", "aws 9": "low"}


def test_the_ipv6_metadata_address_and_mapped_forms():
    processes = [proc(5, "x", exe="/home/eve/x", uids=[1000] * 4)]
    for remote in ("fd00:ec2::254", "::ffff:169.254.169.254"):
        assert found("net.metadata", processes, [sock([remote, 80], [5])])[0].band == "medium"


def test_a_closing_connection_counts_but_a_listener_doesnt():
    processes = [proc(5, "x", exe="/home/eve/x", uids=[1000] * 4)]
    assert found("net.metadata", processes, [sock(["169.254.169.254", 80], [5], "close_wait")])
    assert not found("net.metadata", processes, [sock(["169.254.169.254", 80], [5], "time_wait")])


def test_a_socket_whose_process_isnt_visible_still_counts():
    [finding] = found("net.metadata", [], [sock(["169.254.169.254", 80], [], uid=33)])
    assert "an unseen process" in finding.summary and "account:www-data" in finding.entities


# --- directory services -------------------------------------------------------------------------


def test_smb_and_winrm_from_a_web_account_are_high_ldap_and_kerberos_medium():
    processes = [
        proc(7, "php-fpm", exe="/usr/sbin/php-fpm8.3", uids=[33] * 4),
        proc(8, "sssd_be", exe="/usr/libexec/sssd/sssd_be", uids=ROOT),
    ]
    sockets = [
        sock(["192.0.2.10", 445], [7], state="syn_sent"),
        sock(["192.0.2.10", 389], [7]),
        sock(["192.0.2.10", 389], [8]),  # a domain-joined host's own lookup
    ]
    bands = sorted((f.variant, f.band) for f in found("net.directory", processes, sockets))
    assert bands == [("ldap_kerberos", "medium"), ("smb_winrm", "high")]


def test_arch_s_web_account_http_is_a_web_account():
    processes = [proc(7, "php-fpm", exe="/usr/bin/php-fpm", uids=[33] * 4)]
    sockets = [sock(["192.0.2.10", 445], [7], state="syn_sent")]
    http = {"http": {"uid": 33, "shell": "/usr/bin/nologin", "shadow_status": "locked"}}
    without = {k: v for k, v in accounts(**http).items() if k != "www-data"}
    findings = of(run([], snap(live(processes, sockets), accounts=without)), "net.directory")
    assert [(f.variant, f.band) for f in findings] == [("smb_winrm", "high")]


def test_the_effective_uid_decides_the_account():
    # Judged by the effective uid: a setuid helper run by www-data acts as root.
    processes = [proc(7, "x", exe="/usr/bin/x", uids=[33, 0, 0, 0])]
    assert not found("net.directory", processes, [sock(["192.0.2.10", 445], [7])])


# --- tunnels ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cmdline", "forwards"),
    [
        ("ssh -N -R 2222:localhost:22 root@203.0.113.9", "-R 2222:localhost:22"),
        ("ssh -fNR 2222:localhost:22 h", "-R 2222:localhost:22"),
        ("ssh -Llocalhost:80:intranet:80 h", "-L localhost:80:intranet:80"),
        ("ssh -D 1080 h", "-D 1080"),
        ("ssh -J jump h", "-J jump"),
        ("ssh -W intranet:22 h", "-W intranet:22"),
        ("ssh -o RemoteForward=2222:localhost:22 h", "-o RemoteForward=2222:localhost:22"),
        ("ssh -p 2222 -i /root/k -o LocalForward=8080:x:80 h", "-o LocalForward=8080:x:80"),
        ("ssh admin@h ls -lR", None),
        ("ssh h cp -R a b", None),
        ("ssh -p 2222 h grep -RD x", None),
        ("ssh -o ServerAliveInterval=30 h", None),
        ("ssh h", None),
    ],
)
def test_ssh_forwarding_is_read_as_ssh_reads_its_options(cmdline, forwards):
    assert ssh_forwarding(cmdline) == forwards


def test_tunnels_client_and_remote_forward_but_not_x11():
    processes = [
        proc(9, "ssh", exe="/usr/bin/ssh", cmdline="ssh -N -R 2222:localhost:22 root@h", uids=ROOT),
        proc(10, "ssh", exe="/usr/bin/ssh", cmdline="ssh admin@h uptime", uids=ROOT),
        proc(11, "sshd", ppid=1),
        {**proc(12, "sshd-session"), "ppid": 11},
    ]
    sockets = [
        sock(["0.0.0.0", 0], [11], state="listen", local=("0.0.0.0", 22)),
        sock(["0.0.0.0", 0], [12], state="listen", local=("127.0.0.1", 2222)),
        sock(["0.0.0.0", 0], [12], state="listen", local=("127.0.0.1", 6010)),  # X11
    ]
    titles = sorted(f.title for f in found("net.tunnel", processes, sockets))
    assert titles == [
        "An SSH client forwarding ports (a tunnel)",
        "An SSH session listening on a port (a remote forward)",
    ]


# --- baseline-based ------------------------------------------------------------------------------


def test_new_listeners_peers_and_tor():
    before = snap(
        listeners={"tcp 0.0.0.0:8080 netns=net:[1]": {"programs": ["docker-proxy"]}},
        peers={"curl 203.0.113.0/24 port 443": {"program": "curl"}},
    )
    after = snap(
        listeners={
            "tcp 0.0.0.0:8080 netns=net:[2]": {"programs": ["docker-proxy"]},  # restarted
            "tcp 0.0.0.0:31337 netns=net:[1]": {"programs": ["nc"], "uids": [0], "sockets": 1},
        },
        peers={
            "curl 203.0.113.0/24 port 443": {"program": "curl"},
            "python3 198.51.100.0/24 port 8443": {"program": "python3"},
            "minio 198.51.100.0/24 port 9001": {"program": "minio"},
            "tor 198.51.100.0/24 port 9001": {"program": "tor"},
        },
        accounts=accounts(),
    )
    results = run([], after, baseline=before)
    listeners = of(results, "net.listener")
    assert [f.summary.split(":")[0] + ":" + f.summary.split(":")[1] for f in listeners] == [
        "tcp 0.0.0.0:31337 netns=net"
    ]
    assert "address:0.0.0.0" in listeners[0].entities and "account:root" in listeners[0].entities
    peers = {f.summary.split(" ")[0]: f for f in of(results, "net.peer")}
    assert peers["tor"].band == "medium" and peers["tor"].variant == "tor"
    assert peers["minio"].band == "low" and "Tor relay port" in peers["minio"].summary
    assert "address:198.51.100.0" in peers["python3"].entities


def test_containerds_new_random_local_port_at_a_restart_isnt_a_new_listener():
    # containerd's streaming server takes a random port on 127.0.0.1 at each start.
    def listening(port, program="containerd", address="127.0.0.1", uids=(0,), netns="1"):
        item = {"programs": [program] if program else [], "uids": list(uids), "sockets": 1}
        return {f"tcp {address}:{port} netns=net:[{netns}]": item}

    def held(port, exe="/usr/bin/containerd", comm="containerd", address="127.0.0.1"):
        processes = [proc(7, comm, exe=exe)] if exe else []
        sockets = [sock([], [7] if exe else [], state="listen", local=(address, port))]
        return live(processes, sockets)

    def found_after(listeners, now):
        later = snap(now, listeners=listeners, accounts=accounts())
        return of(run([], later, baseline=before), "net.listener")

    before = snap(listeners={**listening(44551), **listening(38001, program="kubelet")})
    kubelet = listening(38001, program="kubelet")
    assert found_after({**listening(40127), **kubelet}, held(40127)) == []
    for listeners, now in (
        # Only containerd, as /usr/bin/containerd: a backdoor that calls itself containerd...
        ({**listening(40127), **kubelet}, held(40127, exe="/tmp/.x/containerd")),
        ({**listening(40127), **kubelet}, held(40127, exe="/usr/bin/containerd (deleted)")),
        # ...or kubelet doing the same, or no owner to be seen.
        ({**listening(44551), **listening(40127, program="kubelet")}, held(40127)),
        ({**listening(40127, program=None), **kubelet}, held(40127, exe=None)),
        ({**listening(40127, uids=(1000,)), **kubelet}, held(40127)),  # another account
        # Reachable from outside, a fixed port, or the old port still open.
        ({**listening(40127, address="0.0.0.0"), **kubelet}, held(40127, address="0.0.0.0")),
        ({**listening(8080), **kubelet}, held(8080)),
        ({**listening(44551), **listening(40127), **kubelet}, held(40127)),
        # The old port in a new namespace is the old listener: it can't excuse another.
        ({**listening(44551, netns="2"), **listening(40127), **kubelet}, held(40127)),
    ):
        assert len(found_after(listeners, now)) == 1, (listeners, now)


def test_resolver_and_firewall_changes_both_directions():
    before = snap(
        network_files={"/etc/hosts": {"content_sha256": "a"}},
        firewall_rules={
            "nft: [inet filter / chain input] tcp dport 22 accept": {},
            "nft: [inet filter / chain input] tcp dport 23 accept": {},
        },
    )
    after = snap(
        network_files={"/etc/hosts": {"content_sha256": "b"}},
        firewall_rules={
            "nft: [inet filter / chain input] tcp dport 22 accept": {},
            "nft: [inet filter / chain input] tcp dport 31337 accept": {},
        },
    )
    results = of(run([], after, baseline=before), "net.config")
    assert sorted(f.title for f in results) == [
        "A network configuration file was changed",
        "Firewall rules added since the baseline",
        "Firewall rules removed since the baseline",
    ]


def test_a_network_file_whose_dates_alone_changed_is_no_change():
    """Rocky's updates have authselect make /etc/nsswitch.conf again (2026-12-26)."""
    link = {"type": "l", "link_target": "/etc/authselect/nsswitch.conf", "uid": 0, "gid": 0,
            "mode": "0777", "inode": 5, "mtime": "a", "ctime": "a",
            "resolved": "/etc/authselect/nsswitch.conf"}  # fmt: skip
    plain = {"content_sha256": "a" * 64, "size": 9, "content_bytes": 9, "mode": "0644",
             "uid": 0, "gid": 0, "inode": 5, "mtime": "a", "ctime": "a"}  # fmt: skip

    def changed(before, collected=True, **now):
        path = "/etc/nsswitch.conf"
        places = ("/etc/authselect/nsswitch.conf", "/etc/hosts") if collected else ()
        there = {place: {"content_sha256": "c"} for place in places}
        after = snap(network_files={**there, path: {**before, **now}})
        found = run([], after, baseline=snap(network_files={**there, path: before}))
        return [f.band for f in of(found, "net.config")]

    assert changed(link, mtime="b", ctime="b", inode=9) == []
    assert changed(link, mtime="b", link_target="/tmp/nsswitch.conf") == ["medium"]
    assert changed(link, mtime="b", uid=1000) == ["medium"]
    assert changed(link, mtime="b", mode="0755") == ["medium"]
    # The same words, leading elsewhere now: a folder on the way became a link.
    assert changed(link, mtime="b", resolved="/opt/nsswitch.conf") == ["medium"]
    assert changed(link, mtime="b", resolved="/etc/hosts") == ["medium"]
    assert changed(link, collected=False, mtime="b") == ["medium"]
    assert changed(link, type="-", mtime="b", link_target=None) == ["medium"]
    assert changed(plain, ctime="b") == changed(plain, ctime="b", inode=9) == []
    for other in ({"content_sha256": "b" * 64}, {"mode": "0666"}, {"uid": 1000}):
        assert changed(plain, ctime="b", **other) == ["medium"], other
    # Cut short, or with something masked: the same hash doesn't say it's the same file.
    assert changed({**plain, "size": 99}, ctime="b") == ["medium"]
    assert changed({**plain, "content_masked": 1}, ctime="b") == ["medium"]


# --- interfaces and transfer ---------------------------------------------------------------------


def test_promiscuous_interfaces():
    processes = [proc(3, "tcpdump", exe="/usr/bin/tcpdump")]
    sockets = [sock([], [3], state="", protocol="packet")]
    interfaces = {
        "eth0": {"promiscuous": True},
        "docker0": {"promiscuous": True, "bridge": True},
        "vethx": {"promiscuous": True, "bridge_port": True},
        "ovs-port": {"promiscuous": True, "master": True},
        "eth1": {"promiscuous": False},
    }
    results = found("net.promiscuous", processes, sockets, interfaces=interfaces)
    assert [(f.summary.split(" ")[0], f.band) for f in results] == [("eth0", "low")]
    # A sniffer merely named tcpdump doesn't lower anything.
    fake = [proc(3, "tcpdump", exe="/tmp/x")]
    assert found("net.promiscuous", fake, sockets, interfaces=interfaces)[0].band == "medium"


def test_weak_transfer_signs():
    processes = [proc(4, "rclone", exe="/usr/bin/rclone", uids=[1000] * 4)]
    sockets = [sock(["203.0.113.5", 443], [4]), sock(["10.0.0.9", 443], [4])]
    interfaces = [
        {"name": "eth0", "rx_bytes": 10 * 1024**2, "tx_bytes": 5 * 1024**3},
        {"name": "docker0", "rx_bytes": 1, "tx_bytes": 5 * 1024**3},
        {"name": "lo", "rx_bytes": 1, "tx_bytes": 5 * 1024**3},
        {"name": "eth1", "rx_bytes": 1, "tx_bytes": 900 * 1024**2},  # under 1 GB
    ]
    results = of(
        run(
            [],
            snap(
                live(processes, sockets, interfaces=interfaces),
                accounts=accounts(),
                unusual_files={
                    "/tmp/dump.tar.zst": {"size": 200 * 1024**2},
                    "/tmp/small.zip": {"size": 1024},
                },
            ),
        ),
        "net.transfer",
    )
    assert sorted((f.variant, f.summary.split(":")[0].split(" ")[0]) for f in results) == [
        ("archive", "/tmp/dump.tar.zst"),
        ("counters", "eth0"),
        ("tool", "rclone"),
    ]


def test_an_archive_names_its_owner_and_when_it_was_written():
    # For the data-leaving chain (first-check scoring plan, decision 4): the owner by name, and
    # the change time, which a program can't set back as it can the modification time.
    known = accounts()
    uid, name = next((i["uid"], n) for n, i in known.items() if i.get("uid", 0) >= 1000)
    files = {
        "/tmp/dump.tar.zst": {"size": 200 * 1024**2, "uid": uid, "mtime": "2020-01-01T00:00:00Z",
                              "ctime": "2026-11-01T10:00:00Z"},
        "/tmp/odd.tgz": {"size": 200 * 1024**2, "uid": 4242, "mtime": "2026-11-01T09:00:00Z"},
        "/tmp/none.zip": {"size": 200 * 1024**2},
    }  # fmt: skip
    results = of(run([], snap(live([], []), accounts=known, unusual_files=files)), "net.transfer")
    by_path = {f.summary.split(" ")[0]: f for f in results}
    dump = by_path["/tmp/dump.tar.zst"]
    assert f"account:{name}" in dump.entities
    assert dump.first_seen == dump.last_seen == "2026-11-01T10:00:00Z"
    assert "account:4242" in by_path["/tmp/odd.tgz"].entities  # an owner with no account
    assert by_path["/tmp/odd.tgz"].first_seen == "2026-11-01T09:00:00Z"  # no change time
    assert not [e for e in by_path["/tmp/none.zip"].entities if e.startswith("account:")]
    assert by_path["/tmp/none.zip"].first_seen is None


def at_collection(snapshot):
    """The checks' findings, run as a collection at COLLECTED would run them."""
    from checker.checks import Context, run_checks

    context = Context(host="web01", bundle_id="b2", events=[], snapshot=snapshot,
                      collected_at=COLLECTED)  # fmt: skip
    return run_checks(context)[0]


def test_a_tool_sending_over_ssh_is_the_tool_and_runs_until_the_collection():
    processes = [
        proc(10, "rsync", exe="/usr/bin/rsync", uids=[1000] * 4),
        {**proc(11, "ssh", exe="/usr/bin/ssh", uids=[1000] * 4), "ppid": 10},
        {**proc(21, "ssh", exe="/usr/bin/ssh", uids=[1000] * 4), "ppid": 1},  # an ssh of its own
    ]
    sockets = [sock(["203.0.113.5", 22], [11]), sock(["203.0.113.6", 22], [21])]
    results = of(
        at_collection(snap(live(processes, sockets), accounts=accounts())),
        "net.transfer",
    )
    assert [(f.variant, f.summary.split(" ")[0]) for f in results] == [("tool", "rsync")]
    assert results[0].last_seen == COLLECTED


def test_an_archive_and_a_tool_from_the_snapshot_make_the_data_chain():
    from checker.correlate import find_chains

    known = accounts()
    uid, name = next((i["uid"], n) for n, i in known.items() if i.get("uid", 0) >= 1000)
    started = "2026-11-30T19:00:00+00:00"
    processes = [proc(4, "curl", exe="/usr/bin/curl", uids=[uid] * 4, start_time=started)]
    files = {"/tmp/dump.tar.gz": {"size": 200 * 1024**2, "uid": uid, "ctime": COLLECTED}}
    snapshot = snap(live(processes, [sock(["203.0.113.5", 443], [4])]), accounts=known,
                    unusual_files=files)  # fmt: skip
    found = [f.as_dict() for f in of(at_collection(snapshot), "net.transfer")]
    for f in found:
        f["category"] = "compromise indicator"
    [chain] = find_chains(found, [])
    assert chain["chain"] == "data-gathered-sent" and chain["account"] == name


def test_a_set_in_a_table_named_like_fail2bans_needs_it_running():
    rules = {
        "nft: [inet f2b-table / set addr-set-sshd] (managed by other software: rules not"
        " compared)": {},
    }
    rules[
        "nft: [inet f2b-table / set addr6-set-sshd] (managed by other software: rules not compared)"
    ] = {}  # a table's several sets: said once
    results = found("net.managed_chain", [], [], firewall_rules=rules)
    assert [f.summary.split(":")[0] for f in results] == ["f2b-table"]


def test_a_rules_comment_cant_read_as_a_managed_chain():
    rules = {'nft: [inet filter / chain c] accept comment "[a f2b-x / set c] (managed by other'
             ' software: rules not compared)"': {}}  # fmt: skip
    assert found("net.managed_chain", [], [], firewall_rules=rules) == []
    ending = {"nft: accept [a f2b-x / set c] (managed by other software: rules not compared)": {}}
    assert found("net.managed_chain", [], [], firewall_rules=ending) == []


def test_a_managed_looking_chain_whose_owner_isnt_running():
    rules = {
        "nft: [ip filter / chain DOCKER] (managed by other software: rules not compared)": {},
        "nft: [ip filter / chain f2b-x] (managed by other software: rules not compared)": {},
    }
    dockerd = proc(2, "dockerd", exe="/usr/bin/dockerd", uids=ROOT)
    results = found("net.managed_chain", [dockerd], [], firewall_rules=rules)
    assert [f.summary.split(":")[0] for f in results] == ["f2b-x"]
    # A process merely named fail2ban-server doesn't vouch for the chain.
    fake = proc(3, "fail2ban-server", exe="/tmp/x", uids=ROOT)
    assert len(found("net.managed_chain", [dockerd, fake], [], firewall_rules=rules)) == 1
    real = proc(
        4,
        "fail2ban-server",
        exe="/usr/bin/python3",
        cmdline="/usr/bin/python3 /usr/bin/fail2ban-server -xf start",
        uids=ROOT,
    )
    assert not found("net.managed_chain", [dockerd, real], [], firewall_rules=rules)


def test_docker_user_is_compared_rule_by_rule():
    from checker.snapshot import firewall_lines

    out = firewall_lines(["*filter", "-A DOCKER-USER -p tcp --dport 31337 -j ACCEPT"])
    assert out == [
        "[filter] *filter",
        "[filter / chain DOCKER-USER] -A DOCKER-USER -p tcp --dport 31337 -j ACCEPT",
    ]


def test_a_shared_uid_is_named_after_its_first_account():
    from test_checks import Context  # noqa: F401 - the run helper builds one

    from checker.checks.network import _accounts_by_uid

    snapshot = snap(
        accounts={
            "cc-toor": {"uid": 0, "line": 30},
            "root": {"uid": 0, "line": 1},
            "a": {"uid": 1001, "line": 5},
            "b": {"uid": 1001, "line": 4},
        }
    )

    class Ctx:
        def items(self, section):
            return snapshot.sections[section].items

    names = _accounts_by_uid(Ctx())
    assert names[0] == "root" and names[1001] == "b"


@pytest.mark.parametrize(
    "exe", ["/usr/bin/sleep", "/usr/bin/curl", "/usr/bin/nc", "/usr/bin/python3"]
)
def test_generic_tools_reaching_the_metadata_address_stay_medium(exe):
    processes = [proc(5, exe.rsplit("/", 1)[-1], exe=exe, cmdline=exe, uids=ROOT)]
    [finding] = found("net.metadata", processes, [sock(["169.254.169.254", 80], [5])])
    assert finding.band == "medium"


def rule_check(items, diff=None, live=None):
    from checker.checks import Context
    from checker.checks.network import config, managed_chains
    from checker.snapshot import Section, Snapshot

    snapshot = Snapshot({}, {"firewall_rules": Section(items)}, live or {})
    context = Context("h", "b", [], snapshot, since_baseline={}, baseline_id="a")
    context.since_baseline = {"firewall_rules": diff} if diff else {}
    managed_chains(context)
    return config(context), context.gaps


def test_rules_read_only_as_text_are_said():
    assert any("only as text" in g for g in rule_check({"nft: [inet t] x": {}})[1])
    both = {"nft: [inet t] x": {}, "nft-json: [inet t] {}": {}}
    assert rule_check(both)[1] == []


def json_change(how):
    return {"added": {}, "removed": {}, "changed": {}, "comparable": True, "notes": [],
            "nft_json": how}  # fmt: skip


def test_json_starting_is_a_gap_and_json_lost_a_finding():
    from checker.snapshot import NFT_JSON_LOST, NFT_JSON_STARTED

    found_now, gaps = rule_check({"nft-json: x": {}, "nft: y": {}}, json_change(NFT_JSON_STARTED))
    assert not found_now and any("a new baseline compares both" in g for g in gaps)
    live = {"nft_json_unread": "too long"}
    found_now, _ = rule_check({"nft: y": {}}, json_change(NFT_JSON_LOST), live)
    assert [f.variant for f in found_now] == ["json_lost"] and "too long" in found_now[0].summary


def test_an_odd_firewall_comment_is_a_finding():
    from checker.checks import Context
    from checker.checks.network import firewall_comment
    from checker.snapshot import Snapshot

    def findings(live):
        return firewall_comment(Context("h", "b", [], Snapshot({}, {}, live)))

    assert findings({}) == []
    assert "2 sign(s)" in findings({"nft_odd_comments": 2})[0].summary


def test_the_text_comes_first_and_json_is_counted_apart():
    rules = {"nft-json: a": {}, "nft: b": {}, "nft: c": {}}
    diff = {"added": rules, "removed": {}, "changed": {}, "comparable": True, "notes": []}
    found_now, _ = rule_check(rules, diff)
    assert found_now[0].summary.startswith("2 rule line(s) added (1 read as JSON): nft: b;")


def test_losing_json_is_new_unless_the_last_collection_had_lost_it_too():
    from checker.checks import Context
    from checker.checks.network import config
    from checker.snapshot import NFT_JSON_LOST, Section, Snapshot

    def lost(*keys):
        previous = Snapshot({}, {"firewall_rules": Section({k: {} for k in keys})}, {})
        context = Context("h", "b", [], Snapshot({}, {}, {}), previous_snapshot=previous)
        context.since_baseline = {
            "firewall_rules": {"nft_json": NFT_JSON_LOST, "comparable": True, "added": {},
                               "removed": {}, "changed": {}, "notes": []}
        }  # fmt: skip
        return [f for f in config(context) if f.variant == "json_lost"]

    assert lost("nft: a", "nft-json: a")[0].new
    assert lost()[0].new  # an empty ruleset, or no network module: not known lost
    assert not lost("nft: a")[0].new


def test_an_odd_comment_is_new_only_when_it_wasnt_there_last_time():
    from checker.checks import Context
    from checker.checks.network import firewall_comment
    from checker.snapshot import Snapshot

    def found(before):
        previous = Snapshot({}, {}, before)
        now = Snapshot({}, {}, {"nft_odd_comments": 1})
        return firewall_comment(Context("h", "b", [], now, previous_snapshot=previous))[0]

    assert found({}).new
    assert not found({"nft_odd_comments": 2}).new


def test_new_since_previous_cant_rule_out_a_json_line_when_json_came_or_went():
    from checker.checks import Context
    from checker.snapshot import Snapshot

    context = Context("h", "b", [], Snapshot({}, {}, {}))
    context.since_previous = {"firewall_rules": {"nft_json": "x", "added": {}}}
    assert context.new_since_previous("firewall_rules", "nft-json: a")
    assert not context.new_since_previous("firewall_rules", "nft: a")  # the text still compares
    context.since_previous = {"firewall_rules": {"added": {}}}
    assert not context.new_since_previous("firewall_rules", "nft-json: a")


def test_resolv_conf_rewritten_with_the_same_settings_is_no_change():
    from checker.checks import Context, run_checks
    from checker.snapshot import Section, Snapshot, compare

    servers = ["search members.linode.com", "nameserver 192.0.2.53", "nameserver 192.0.2.54"]

    def found(before, after, fields=None, whole=(True, True)):
        file = {"content_sha256": "a" * 64, "size": 90, "mode": "0644"}
        then = {"directives": before, "whole": whole[0]}
        sections = {"network_files": Section({"/etc/resolv.conf": file})}
        if before is not None:
            sections["resolver"] = Section({"/etc/resolv.conf": then})
        old = Snapshot({"masking_version": 8}, sections)
        new = Snapshot({"masking_version": 8}, {
            "network_files": Section({"/etc/resolv.conf": dict(file, content_sha256="b" * 64,
                                                               **(fields or {}))}),
            "resolver": Section({"/etc/resolv.conf": {"directives": after, "whole": whole[1]}}),
        })  # fmt: skip
        context = Context(host="h", bundle_id="b", events=[], snapshot=new, baseline_id="a",
                          since_baseline=compare(old, new), baseline_snapshot=old)  # fmt: skip
        findings, _ = run_checks(context)
        return [(f.band, f.variant) for f in findings if f.check == "net.config"]

    assert found(servers, servers) == []  # NetworkManager's rewrite at a boot
    assert found(servers, servers[:1] + ["nameserver 203.0.113.66"]) == [("medium", "file")]
    assert found(servers, [servers[0], servers[2], servers[1]]) == [("medium", "file")]  # order
    assert found(servers, servers, {"mode": "0666"}) == [("medium", "file")]
    assert found(None, servers) == [("medium", "file")]  # a baseline from before: not known
    assert found(servers, servers, whole=(True, False)) == [("medium", "file")]


def test_an_empty_accepting_chain_or_table_is_low_anything_else_medium():
    from checker.checks import Context, run_checks
    from checker.snapshot import Section, Snapshot, compare

    def found(before, after):
        old = Snapshot({"masking_version": 8}, {"firewall_rules": Section(before)})
        new = Snapshot({"masking_version": 8}, {"firewall_rules": Section(after)})
        context = Context(host="h", bundle_id="b", events=[], snapshot=new, baseline_id="a",
                          since_baseline=compare(old, new), baseline_snapshot=old)  # fmt: skip
        findings, _ = run_checks(context)
        return sorted((f.band, f.variant) for f in findings if f.check == "net.config")

    item = {"program": "nft"}
    raw = {  # Ubuntu's, gone at the reboot: an empty raw table with an accepting PREROUTING
        'nft-json: [ip raw / chain PREROUTING] {"hook": "prerouting", "policy": "accept", '
        '"prio": -300, "type": "filter"}': item,
        "nft-json: [ip raw] {}": item,
        "nft: [ip raw / chain PREROUTING] chain PREROUTING {": item,
        "nft: [ip raw / chain PREROUTING] type filter hook prerouting priority raw; "
        "policy accept;": item,
        "nft: [ip raw] table ip raw {": item,
    }  # fmt: skip
    assert found(raw, {}) == [("low", "empty_chain")]
    assert found({}, raw) == [("low", "empty_chain")]
    # A drop policy, or a rule in it, does stop traffic: medium as before.
    dropping = {k.replace("accept", "drop"): v for k, v in raw.items()}
    assert found(dropping, {}) == [("medium", "firewall")]
    ruled = dict(raw, **{"nft: [ip raw / chain PREROUTING] tcp dport 22 notrack": item})
    assert found(ruled, {}) == [("medium", "firewall")]
    # A table with another chain that holds a rule, kept: the table's removal isn't empty.
    other = {"nft: [ip raw / chain OUTPUT] udp dport 53 notrack": item,
             'nft-json: [ip raw / chain OUTPUT] {"expr": [{"notrack": null}]}': item}  # fmt: skip
    assert found(dict(raw, **other), other) == [("low", "empty_chain"), ("medium", "firewall")]
    # A chain with no hook can only be jumped or gone to (going to an empty one ends the
    # caller's rules): medium.
    regular = {"nft: [inet filter / chain X] chain X {": item,
               "nft-json: [inet filter / chain X] {}": item}  # fmt: skip
    assert found({}, regular) == [("medium", "firewall")]
    # Another program's chain in the table; a policy that was drop at the baseline: medium.
    managed = {"nft: [ip raw / chain DOCKER] (managed by other software: rules not compared)":
               item}  # fmt: skip
    assert ("medium", "firewall") in found(dict(raw, **managed), managed)
    was_drop = {"nft: [ip raw / chain PREROUTING] type filter hook prerouting priority raw; "
                "policy drop;": item}  # fmt: skip
    assert ("medium", "firewall") in found(dict(raw, **was_drop), {})
    # A set's definition isn't counted as empty (a rule may use what it holds).
    assert found({"nft: [ip raw / set banned] set banned {": item}, {}) == [("medium", "firewall")]


def test_a_big_flushed_ruleset_is_judged_in_linear_time():
    import time

    from checker.checks import Context, run_checks
    from checker.snapshot import Section, Snapshot, compare

    item = {"program": "nft"}
    before = {}
    for n in range(3000):  # 3,000 chains, half empty base chains, half with rules
        place = f"nft: [inet t / chain c{n}]"
        before[f"{place} chain c{n} {{"] = item
        before[f"{place} type filter hook input priority filter; policy accept;"] = item
        if n % 2:
            before[f"{place} tcp dport {n} accept"] = item
    old = Snapshot({"masking_version": 8}, {"firewall_rules": Section(before)})
    new = Snapshot({"masking_version": 8}, {"firewall_rules": Section({})})
    context = Context(host="h", bundle_id="b", events=[], snapshot=new, baseline_id="a",
                      since_baseline=compare(old, new), baseline_snapshot=old)  # fmt: skip
    started = time.monotonic()
    run_checks(context)
    assert time.monotonic() - started < 10


# --- fail2ban's table missing after a reboot (plans/f2b-table-after-reboot-plan-2026-11-30.md) --

_MANAGED = "(managed by other software: rules not compared)"
_F2B = {"program": "nft"}
F2B_TABLE = {
    "nft: [inet f2b-table] table inet f2b-table {": _F2B,
    f"nft: [inet f2b-table / chain f2b-chain] {_MANAGED}": _F2B,
    f"nft: [inet f2b-table / set addr-set-sshd] {_MANAGED}": _F2B,
    "nft-json: [inet f2b-table] {}": _F2B,
    f"nft-json: [inet f2b-table / chain f2b-chain] {_MANAGED}": _F2B,
    f"nft-json: [inet f2b-table / set addr-set-sshd] {_MANAGED}": _F2B,
    # Its chain's settings, compared since plans/f2b-chain-rules-plan-2026-11-30.md (decision 7).
    "nft: [inet f2b-table / chain f2b-chain] type filter hook input priority filter - 1;"
    " policy accept;": _F2B,
    'nft-json: [inet f2b-table / chain f2b-chain] settings {"hook": "input", "policy":'
    ' "accept", "prio": -1, "type": "filter"}': _F2B,
    # The rule its nftables action writes, compared since then too (decision 10).
    "nft: [inet f2b-table / chain f2b-chain] tcp dport 22 ip saddr @addr-set-sshd reject with"
    " icmp port-unreachable": _F2B,
    'nft-json: [inet f2b-table / chain f2b-chain] {"expr": [{"match": {"left": {"payload":'
    ' {"field": "dport", "protocol": "tcp"}}, "op": "==", "right": 22}}, {"match": {"left":'
    ' {"payload": {"field": "saddr", "protocol": "ip"}}, "op": "==", "right":'
    ' "@addr-set-sshd"}}, {"reject": {"expr": "port-unreachable", "type": "icmp"}}]}': _F2B,
}
UFW = {
    "nft: [ip filter / chain ufw-user-input] tcp dport 22 accept": _F2B,
    'nft-json: [ip filter / chain ufw-user-input] {"expr": [{"accept": null}]}': _F2B,
}
BASELINE_AT = "2026-11-30T19:17:34+00:00"
BOOTED = "2026-11-30T19:40:40+00:00"
F2B_STARTED = "2026-11-30T19:40:46+00:00"
COLLECTED = "2026-11-30T19:41:46+00:00"
F2B_LOG = {"files": ["/var/log/fail2ban.log"], "complete_from": "2026-11-01T00:00:00+00:00",
           "cut": False}  # fmt: skip


def f2b_server(pid=871, **fields):
    values = {"exe": "/usr/bin/python3.12", "uids": ROOT, "start_time": F2B_STARTED,
              "cmdline": "/usr/bin/python3 /usr/bin/fail2ban-server -xf start"}  # fmt: skip
    values.update(fields)
    return proc(pid, "fail2ban-server", **values)


def f2b_event(kind, when, jail=None, pid=871):
    from checker.events import Event

    fields = {"pid": pid}
    if jail:
        fields["jail"] = jail
    return Event(when, when, "network:/var/log/fail2ban.log", f"fail2ban.{kind}", fields)


F2B_START = f2b_event("start", "2026-11-30T19:40:47+00:00")


def f2b_log_file(path="/var/log/fail2ban.log", inode=10, size=1000):
    return {"path": path, "type": "f", "size": size, "inode": inode, "mtime": 0, "ctime": 0}


F2B_DB = {"found": True, "read": True, "pending": False,
          "newest_ban": "2026-11-29T10:00:00+00:00"}  # fmt: skip
LOG_THEN = [f2b_log_file()]
LOG_NOW = [f2b_log_file(size=1200)]


def f2b_case(
    *,
    events=(F2B_START,),
    processes=None,
    boot=BOOTED,
    log=F2B_LOG,
    now=UFW,
    before=None,
    previous=None,
    previous_at=None,
    baseline_live=None,
    log_then=LOG_THEN,
    log_now=LOG_NOW,
    db=F2B_DB,
):
    """net.config's (band, variant) pairs for fail2ban's table at the baseline and `now`'s
    rules after a reboot. The previous collection is the baseline's unless `previous` is given;
    `log_then` and `log_now` are the previous collection's and this one's /var/log listing."""
    from checker.checks import Context, run_checks
    from checker.snapshot import Section, Snapshot, compare

    def snapshot(rules, at, live=None):
        return Snapshot({"masking_version": 8, "host_time": at},
                        {"firewall_rules": Section(dict(rules))}, live or {})  # fmt: skip

    live = {"processes": [f2b_server()] if processes is None else processes, "sockets": [],
            "boot": {"boot_time": boot, "boot_id": "b2"}, "log_files": log_now}  # fmt: skip
    if log is not None:
        live["fail2ban_log"] = log
    if db is not None:
        live["fail2ban_db"] = db
    old_live = {**(baseline_live or {}), "log_files": log_then}
    old = snapshot(before or {**F2B_TABLE, **UFW}, BASELINE_AT, old_live)
    new = snapshot(now, COLLECTED, live)
    last = snapshot(previous, previous_at, {"log_files": log_then}) if previous is not None else old
    context = Context(host="h", bundle_id="b", events=list(events), snapshot=new,
                      baseline_id="a", since_baseline=compare(old, new), baseline_snapshot=old,
                      previous_snapshot=last, since_previous=compare(last, new))  # fmt: skip
    findings, ran = run_checks(context)
    [status] = [r for r in ran if r["check"] == "net.config"]
    assert status["status"] == "ran", status
    return sorted((f.band, f.variant) for f in findings if f.check == "net.config")


def test_fail2bans_table_missing_after_a_reboot_before_its_first_ban_is_informational():
    assert f2b_case() == [("info", "f2b_after_reboot")]
    # A ban before this fail2ban started, and an unban since, don't count.
    old_ban = f2b_event("ban", "2026-11-30T18:00:00+00:00", "sshd")
    unban = f2b_event("unban", "2026-11-30T19:41:00+00:00", "sshd")
    assert f2b_case(events=(old_ban, F2B_START, unban)) == [("info", "f2b_after_reboot")]


def test_the_explained_finding_names_the_boot_and_shows_its_evidence():
    from checker.checks import Context, run_checks
    from checker.snapshot import Section, Snapshot, compare

    old = Snapshot({"masking_version": 8, "host_time": BASELINE_AT},
                   {"firewall_rules": Section({**F2B_TABLE, **UFW})},
                   {"log_files": LOG_THEN})  # fmt: skip
    live = {"processes": [f2b_server()], "sockets": [], "fail2ban_log": F2B_LOG,
            "boot": {"boot_time": BOOTED, "boot_id": "b2"}, "log_files": LOG_NOW,
            "fail2ban_db": F2B_DB}  # fmt: skip
    new = Snapshot({"masking_version": 8, "host_time": COLLECTED},
                   {"firewall_rules": Section(dict(UFW))}, live)  # fmt: skip
    context = Context(host="h", bundle_id="b", events=[F2B_START], snapshot=new, baseline_id="a",
                      since_baseline=compare(old, new), baseline_snapshot=old,
                      previous_snapshot=old)  # fmt: skip
    [finding] = [f for f in run_checks(context)[0] if f.variant == "f2b_after_reboot"]
    assert "inet f2b-table" in finding.summary and BOOTED in finding.summary
    assert {"event": 0} in finding.evidence
    assert sum("change" in e for e in finding.evidence) == len(F2B_TABLE)


def test_a_ban_since_fail2ban_came_back_leaves_it_medium():
    # It banned, so it made the table: something deleted it afterwards.
    for kind in ("ban", "restore_ban"):
        since = f2b_event(kind, "2026-11-30T19:41:10+00:00", "sshd")
        assert f2b_case(events=(F2B_START, since)) == [("medium", "firewall")]
    # A ban whose time can't be read counts as one.
    assert f2b_case(events=(F2B_START, f2b_event("ban", None, "sshd"))) == [("medium", "firewall")]


def test_no_reboot_since_the_table_was_seen_leaves_it_medium():
    # Booted before the baseline was collected: deleted in this boot.
    assert f2b_case(boot="2026-11-30T19:00:00+00:00") == [("medium", "firewall")]
    # The previous collection saw the table after this boot.
    seen = {**F2B_TABLE, **UFW}
    assert f2b_case(previous=seen, previous_at="2026-11-30T19:41:00+00:00") == [
        ("medium", "firewall")
    ]
    # The previous collection saw it before the boot: still explained.
    assert f2b_case(previous=seen, previous_at="2026-11-30T19:30:00+00:00") == [
        ("info", "f2b_after_reboot")
    ]
    # No boot time known.
    assert f2b_case(boot=None) == [("medium", "firewall")]


def test_fail2ban_restarted_without_a_reboot_leaves_it_medium():
    restarted = f2b_server(start_time="2026-11-30T19:39:00+00:00")
    assert f2b_case(processes=[restarted], boot="2026-11-30T18:00:00+00:00") == [
        ("medium", "firewall")
    ]


def test_fail2ban_not_running_or_not_the_packaged_one_leaves_it_medium():
    assert f2b_case(processes=[]) == [("medium", "firewall")]
    fake = f2b_server(cmdline="/usr/bin/python3 /tmp/fail2ban-server -xf start")
    assert f2b_case(processes=[fake]) == [("medium", "firewall")]
    hidden = f2b_server(hidden=True)
    assert f2b_case(processes=[hidden]) == [("medium", "firewall")]
    two = [f2b_server(), f2b_server(pid=872)]
    assert f2b_case(processes=two) == [("medium", "firewall")]


def test_a_log_that_cant_show_no_ban_leaves_it_medium():
    assert f2b_case(log=None) == [("medium", "firewall")]  # an older collector
    assert f2b_case(log={**F2B_LOG, "cut": True}) == [("medium", "firewall")]
    assert f2b_case(log={"files": [], "complete_from": None, "cut": False}) == [
        ("medium", "firewall")
    ]
    # Complete only from after fail2ban started: a ban could have come before.
    late = {**F2B_LOG, "complete_from": "2026-11-30T19:41:00+00:00"}
    assert f2b_case(log=late) == [("medium", "firewall")]
    # No start line from this fail2ban: it isn't writing to this log.
    assert f2b_case(events=()) == [("medium", "firewall")]
    elsewhere = f2b_event("start", "2026-11-30T19:20:00+00:00")
    assert f2b_case(events=(elsewhere,)) == [("medium", "firewall")]


def test_fail2bans_log_made_anew_with_its_old_inode_number_leaves_it_medium():
    then = {**f2b_log_file(), "created": 100.5}
    kept = {**f2b_log_file(size=1200), "created": 100.5}
    assert f2b_case(log_then=[then], log_now=[kept]) == [("info", "f2b_after_reboot")]
    anew = {**kept, "created": 200.5}
    assert f2b_case(log_then=[then], log_now=[anew]) == [("medium", "firewall")]
    # The same where the earlier collection didn't read it; and for its renamed copy.
    older = {**f2b_log_file(), "ctime": 150.0}
    assert f2b_case(log_then=[older], log_now=[kept]) == [("info", "f2b_after_reboot")]
    assert f2b_case(log_then=[older], log_now=[anew]) == [("medium", "firewall")]
    live = f2b_log_file(inode=11, size=10)
    renamed = {"path": "/var/log/fail2ban.log.1"}
    assert f2b_case(log_then=[then], log_now=[live, {**kept, **renamed}]) == [
        ("info", "f2b_after_reboot")
    ]
    assert f2b_case(log_then=[then], log_now=[live, {**anew, **renamed}]) == [
        ("medium", "firewall")
    ]


def test_only_a_whole_table_of_fail2bans_is_explained():
    # Part of the table still there: something took the rest.
    kept = {"nft: [inet f2b-table] table inet f2b-table {": _F2B, **UFW}
    assert f2b_case(now=kept) == [("medium", "firewall")]
    # Another rule removed too: that one stays medium, the table is explained.
    assert f2b_case(now={}) == [("info", "f2b_after_reboot"), ("medium", "firewall")]
    # Another table's removal isn't fail2ban's to explain.
    other = {
        "nft: [inet filter / chain input] tcp dport 80 accept": _F2B,
        'nft-json: [inet filter / chain input] {"expr": [{"accept": null}]}': _F2B,
        **UFW,
    }
    assert f2b_case(before=other) == [("medium", "firewall")]


def test_fail2bans_entries_become_events_and_its_log_and_the_boot_reach_the_snapshot(tmp_path):
    from test_snapshot import host_records, rec, snapshot_of_records

    from checker.events import EventBuilder
    from checker.protocol import Record

    builder = EventBuilder()
    entries = [
        {"time": "2026-11-30T19:40:47+00:00", "local_time": "2026-11-30 19:40:47",
         "action": "start", "jail": None, "pid": 871, "source": "/var/log/fail2ban.log"},
        {"time": "2026-11-30T19:41:10+00:00", "local_time": "2026-11-30 19:41:10",
         "action": "ban", "jail": "sshd", "pid": 871, "time_uncertain": True,
         "source": "/var/log/fail2ban.log"},
        {"time": "2026-11-30 19:41:11", "action": "ban", "jail": "sshd"},  # no zone: no time
        {"time": "2026-11-30T19:41:12+00:00", "action": "explode"},
    ]  # fmt: skip
    for data in entries:
        builder.record(Record(type="record", module="network", name="fail2ban_entry", data=data))
    start, ban, unzoned, unknown = builder.events
    assert (start.type, start.time, start.fields) == (
        "fail2ban.start",
        entries[0]["time"],
        {"pid": 871},
    )
    assert (ban.type, ban.fields, ban.source) == (
        "fail2ban.ban",
        {"jail": "sshd", "pid": 871, "time_uncertain": True},
        "network:/var/log/fail2ban.log",
    )
    assert unzoned.type == "fail2ban.ban" and unzoned.time is None
    # An action this doesn't know is kept, and net.config reads it as a ban.
    assert (unknown.type, unknown.fields) == ("fail2ban.unknown", {"action": "explode"})

    records = host_records(
        extra=[
            # The record every collector has sent since PR 0.4 (2026-10-25): a snapshot rebuilt
            # from an older bundle, after SNAPSHOT_VERSION 25, has the boot id too.
            rec("host_facts", "uptime", seconds=61.0, boot_time=BOOTED, boot_id="b2"),
            rec(
                "network",
                "fail2ban_log",
                files=["/var/log/fail2ban.log"],
                complete_from="2026-11-01T00:00:00+00:00",
                cut=False,
                kept=2,
                found=2,
            ),
        ]  # fmt: skip
    )
    snapshot = snapshot_of_records(records, tmp_path)
    assert snapshot.live["boot"] == {"boot_time": BOOTED, "boot_id": "b2"}
    assert snapshot.live["fail2ban_log"] == F2B_LOG
    # Anything not as the collector sends it reads as cut: never a missing `cut` as "not cut".
    odd = ({"files": ["/var/log/fail2ban.log"]}, {"files": "x", "cut": False},
           {"files": [], "cut": 0, "complete_from": 5})  # fmt: skip
    for n, data in enumerate(odd):
        (tmp_path / str(n)).mkdir()
        odd_records = host_records(extra=[rec("network", "fail2ban_log", **data)])
        kept = snapshot_of_records(odd_records, tmp_path / str(n)).live
        assert kept["fail2ban_log"]["cut"] is True
        assert kept["fail2ban_log"]["complete_from"] is None


def test_a_restart_since_the_boot_leaves_it_medium():
    # After the boot fail2ban banned (making the table), stopped and started again: the second
    # start's process runs now, with no ban since it. A restart never explains it (decision 1).
    first = f2b_event("start", "2026-11-30T19:40:47+00:00", pid=800)
    ban = f2b_event("ban", "2026-11-30T19:40:50+00:00", "sshd", pid=800)
    stop = f2b_event("stop", "2026-11-30T19:40:55+00:00", pid=800)
    again = f2b_server(start_time="2026-11-30T19:41:00+00:00")
    second = f2b_event("start", "2026-11-30T19:41:01+00:00")
    medium = [("medium", "firewall")]
    assert f2b_case(events=(first, ban, stop, second), processes=[again]) == medium
    # A restart without a ban, too; and a stop alone.
    assert f2b_case(events=(first, stop, second), processes=[again]) == medium
    assert f2b_case(events=(F2B_START, f2b_event("stop", None))) == medium
    # An action this doesn't know reads as a ban.
    assert f2b_case(events=(F2B_START, f2b_event("unknown", COLLECTED))) == medium


def test_a_rule_of_its_own_in_a_table_named_like_fail2bans_leaves_it_medium():
    rule = {"nft: [inet f2b-table / chain input] tcp dport 22 drop": _F2B}
    assert f2b_case(before={**F2B_TABLE, **rule, **UFW}) == [("medium", "firewall")]
    # A chain of its own there, however much its lines look like fail2ban's chain's.
    chain = {"nft: [inet f2b-table / chain evil] type filter hook input priority 0; policy accept;":
             _F2B}  # fmt: skip
    found = f2b_case(before={**F2B_TABLE, **chain, **UFW})
    assert ("medium", "firewall") in found and ("info", "f2b_after_reboot") not in found
    accept = {'nft-json: [inet f2b-table / chain f2b-chain] {"expr": [{"accept": null}]}': _F2B}
    assert f2b_case(before={**F2B_TABLE, **accept, **UFW}) == [("medium", "firewall")]


def test_the_same_boot_by_its_id_or_by_a_few_seconds_leaves_it_medium():
    same = {"boot": {"boot_time": "2026-11-30T19:00:00+00:00", "boot_id": "b2"}}
    assert f2b_case(baseline_live=same) == [("medium", "firewall")]
    other = {"boot": {"boot_time": "2026-11-30T19:00:00+00:00", "boot_id": "b1"}}
    assert f2b_case(baseline_live=other) == [("info", "f2b_after_reboot")]
    # Collected two seconds before the boot: within the slack, so not shown to be before it.
    seen = {**F2B_TABLE, **UFW}
    assert f2b_case(previous=seen, previous_at="2026-11-30T19:40:38+00:00") == [
        ("medium", "firewall")
    ]


def test_times_that_cant_be_compared_leave_it_medium_without_failing():
    # f2b_case asserts net.config ran: none of these may make it fail.
    medium = [("medium", "firewall")]
    assert f2b_case(boot="2026-11-30T19:40:40") == medium  # no zone
    assert f2b_case(log={**F2B_LOG, "complete_from": 5}) == medium
    assert f2b_case(log={**F2B_LOG, "complete_from": "2026-11-01T00:00:00"}) == medium
    assert f2b_case(processes=[f2b_server(start_time="2026-11-30T19:40:46")]) == medium
    assert f2b_case(previous={**F2B_TABLE, **UFW}, previous_at="2026-11-30T19:30:00") == medium


def test_the_log_must_be_the_live_one_read_from_before_the_boot():
    medium = [("medium", "firewall")]
    rotated_only = {**F2B_LOG, "files": ["/var/log/fail2ban.log.1"]}
    assert f2b_case(log=rotated_only) == medium
    # Complete only from after the boot: a ban could have come before it began.
    after_boot = {**F2B_LOG, "complete_from": "2026-11-30T19:40:42+00:00"}
    assert f2b_case(log=after_boot) == medium


def test_the_start_line_must_be_this_servers():
    medium = [("medium", "firewall")]
    assert f2b_case(events=(f2b_event("start", "2026-11-30T19:40:47+00:00", pid=12),)) == medium
    late = f2b_event("start", "2026-11-30T19:43:00+00:00")
    assert f2b_case(events=(late,)) == medium


def test_the_packaged_server_from_pip_or_with_pythons_own_flags():
    pip = f2b_server(cmdline="/usr/bin/python3 /usr/local/bin/fail2ban-server -xf start")
    assert f2b_case(processes=[pip]) == [("info", "f2b_after_reboot")]
    shebang = f2b_server(cmdline="/usr/bin/python3 -s /usr/bin/fail2ban-server -xf start")
    assert f2b_case(processes=[shebang]) == [("info", "f2b_after_reboot")]
    # An option that takes a value: the script that runs may be another.
    other = f2b_server(cmdline="/usr/bin/python3 -X /usr/bin/fail2ban-server /tmp/x.py")
    assert f2b_case(processes=[other]) == [("medium", "firewall")]
    # Not an interpreter at all.
    binary = f2b_server(exe="/usr/bin/fail2ban-server", cmdline="/usr/bin/fail2ban-server")
    assert f2b_case(processes=[binary]) == [("medium", "firewall")]
    # Rocky's system Python; a copy of Python elsewhere, or another interpreter, doesn't count.
    rocky = f2b_server(exe="/usr/bin/python3.9")
    assert f2b_case(processes=[rocky]) == [("info", "f2b_after_reboot")]
    for exe in ("/tmp/python3", "/usr/bin/bash", "/usr/bin/perl", "/opt/py/bin/python3"):
        fake = f2b_server(exe=exe, cmdline=f"{exe} /usr/bin/fail2ban-server -xf start")
        assert f2b_case(processes=[fake]) == [("medium", "firewall")], exe


def test_absent_at_the_previous_collection_too_in_the_same_boot():
    # The baseline saw it; the previous collection, in this boot, didn't; nor does this one.
    assert f2b_case(previous=dict(UFW), previous_at="2026-11-30T19:41:00+00:00") == [
        ("info", "f2b_after_reboot")
    ]


def test_the_shutdowns_own_stop_just_before_the_boot_doesnt_count():
    # A fast reboot: fail2ban's "Exiting" at the shutdown reads three seconds before the boot's
    # whole-second time, and the new server starts a second after the boot.
    shutdown = f2b_event("stop", "2026-11-30T19:40:37+00:00", pid=700)
    quick = f2b_server(start_time="2026-11-30T19:40:41+00:00")
    start = f2b_event("start", "2026-11-30T19:40:42+00:00")
    assert f2b_case(events=(shutdown, start), processes=[quick]) == [("info", "f2b_after_reboot")]
    # A stop after the start is a restart.
    later = f2b_event("stop", "2026-11-30T19:41:30+00:00")
    assert f2b_case(events=(shutdown, start, later), processes=[quick]) == [("medium", "firewall")]


def test_the_live_log_must_carry_on_from_the_previous_collection():
    info, medium = [("info", "f2b_after_reboot")], [("medium", "firewall")]
    # Rotated once since: its old inode is now the uncompressed .1 (or a dateext copy), no smaller.
    for name in ("/var/log/fail2ban.log.1", "/var/log/fail2ban.log-20261130"):
        rotated = [f2b_log_file(inode=11, size=40), f2b_log_file(name, inode=10, size=1000)]
        assert f2b_case(log_now=rotated) == info, name
    # A dateext name with dashes (a `dateformat`) is one rotation too.
    dashed = [f2b_log_file(inode=11), f2b_log_file("/var/log/fail2ban.log-2026-11-30", inode=10)]
    assert f2b_case(log_now=dashed) == info
    # The rotated copy smaller than the live log was; or renamed further than one rotation.
    smaller = [f2b_log_file(inode=11), f2b_log_file("/var/log/fail2ban.log.1", inode=10, size=9)]
    assert f2b_case(log_now=smaller) == medium
    further = [f2b_log_file(inode=11), f2b_log_file("/var/log/fail2ban.log.2", inode=10)]
    assert f2b_case(log_now=further) == medium
    # Gone now; emptied in place, or replaced by a new file, or rotated twice (compressed).
    assert f2b_case(log_now=[f2b_log_file("/var/log/fail2ban.log.1", inode=10)]) == medium
    assert f2b_case(log_now=[f2b_log_file(size=0)]) == medium
    assert f2b_case(log_now=[f2b_log_file(inode=11, size=5000)]) == medium
    twice = [f2b_log_file(inode=12), f2b_log_file("/var/log/fail2ban.log.2.gz", inode=10)]
    assert f2b_case(log_now=twice) == medium
    # The old inode on another file, or not a regular file: not the log carrying on.
    elsewhere = [f2b_log_file(inode=11), f2b_log_file("/var/log/other.log", inode=10)]
    assert f2b_case(log_now=elsewhere) == medium
    linked = [dict(f2b_log_file(), type="l")]
    assert f2b_case(log_now=linked) == medium
    # No listing then, or the live log not in it: can't tell, so a host collected rarely (or by
    # an older listing) keeps the medium.
    assert f2b_case(log_then=[]) == medium
    assert f2b_case(log_then=[f2b_log_file(inode="10")]) == medium


def test_fail2bans_database_must_hold_no_ban_since_the_boot():
    info, medium = [("info", "f2b_after_reboot")], [("medium", "firewall")]
    # A ban since the boot that the log doesn't show (its tail cut): the database still has it.
    assert f2b_case(db={**F2B_DB, "newest_ban": "2026-11-30T19:41:05+00:00"}) == medium
    # None ever kept, or the newest from before the boot.
    assert f2b_case(db={**F2B_DB, "newest_ban": None}) == info
    assert f2b_case(db={**F2B_DB, "newest_ban": "2026-11-30T19:40:00+00:00"}) == info
    # Not there, not read, changes waiting beside it, or a time that can't be compared.
    assert f2b_case(db=None) == medium
    assert f2b_case(db={**F2B_DB, "found": False, "read": False}) == medium
    assert f2b_case(db={**F2B_DB, "read": False}) == medium
    assert f2b_case(db={**F2B_DB, "pending": True}) == medium
    assert f2b_case(db={**F2B_DB, "newest_ban": "2026-11-30 19:41:05"}) == medium
    assert f2b_case(db={**F2B_DB, "pending": None}) == medium


def test_fail2bans_database_reaches_the_snapshot_strictly(tmp_path):
    from test_snapshot import host_records, rec, snapshot_of_records

    day = "2026-11-29T10:00:00+00:00"
    whole = {"found": True, "read": True, "pending": False, "newest_ban": day}
    cases = [
        (whole, whole),
        ({"found": True, "read": True}, {**whole, "pending": True, "newest_ban": None}),
        ({**whole, "read": "yes"}, {**whole, "read": False}),
        ({**whole, "newest_ban": 5}, {**whole, "read": False, "newest_ban": None}),
        ({**whole, "read": False}, {**whole, "read": False}),
    ]  # fmt: skip
    for n, (sent, kept) in enumerate(cases):
        (tmp_path / str(n)).mkdir()
        records = host_records(extra=[rec("network", "fail2ban_db", path="x", **sent)])
        assert snapshot_of_records(records, tmp_path / str(n)).live["fail2ban_db"] == kept, n
