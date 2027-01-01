"""Checks 8.1–8.3 and `checker analyze` (PR 1.7a)."""

import sqlite3
from datetime import UTC, datetime, timedelta

import pytest
from test_snapshot import add_bundle, host_records

from checker import cli
from checker.assess import analyze, load_assessment
from checker.checks import Context, run_checks
from checker.checks.accounts import pam_module
from checker.checks.kernel import taint_flags
from checker.events import Event
from checker.snapshot import Section, Snapshot, compare

T0 = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)


def ev(kind, minutes=0, source="auth_journal", own=False, line="", **fields):
    moment = (T0 + timedelta(minutes=minutes)).isoformat()
    return Event(moment, moment, source, kind, fields, line=line, own_session=own)


def snap(**sections):
    return Snapshot(
        {"masking_version": 6, "full": True},
        {name: Section(dict(items)) for name, items in sections.items()},
    )


def run(
    events=(), snapshot=None, baseline=None, previous=None, earlier=(), baseline_events=None,
    baseline_snapshot=None, previous_snapshot=None,
):  # fmt: skip
    snapshot = snapshot or snap()
    context = Context(
        host="web01",
        bundle_id="b2",
        events=list(events),
        snapshot=snapshot,
        baseline_id="b0" if baseline else None,
        since_baseline=compare(baseline, snapshot) if baseline else None,
        since_previous=compare(previous, snapshot) if previous else None,
        earlier_events=lambda: [list(e) for e in earlier],
        baseline_events=lambda: list(baseline_events or []),
        baseline_snapshot=baseline_snapshot,
        previous_snapshot=previous_snapshot,
    )
    findings, ran = run_checks(context)
    assert not [r for r in ran if r["status"].startswith("failed")], ran
    return findings


def of(findings, check):
    return [f for f in findings if f.check == check]


# --- 8.1 -----------------------------------------------------------------------------------


def test_oom_of_a_security_service_matters_more():
    found = of(
        run([ev("kernel.oom_kill", comm="auditd"), ev("kernel.oom_kill", comm="php-fpm")]),
        "kernel.oom_kill",
    )
    assert [(f.summary.split(":")[0], f.band, f.category) for f in found] == [
        ("auditd", "medium", "compromise indicator"),
        ("php-fpm", "low", "hygiene"),
    ]


def test_segfaults_in_network_facing_services():
    listeners = {"tcp 0.0.0.0:443 netns=host": {"programs": ["nginx"], "uids": [0], "sockets": 1}}
    events = [ev("kernel.segfault", i, comm="nginx") for i in range(3)]
    events += [ev("kernel.segfault", comm="vim")]  # once, not network-facing: nothing
    found = of(run(events, snap(listeners=listeners)), "kernel.segfault")
    assert [(f.title, f.band) for f in found] == [
        ("A network-facing service crashed repeatedly", "medium")
    ]
    assert len(found[0].evidence) == 3


def test_taint_flags():
    assert taint_flags(512) == {"W"}
    assert taint_flags(4096 + 8192) == {"O", "E"}
    assert taint_flags("junk") == set()


def test_taint_no_module_explains_is_critical():
    hidden = snap(host={"kernel_taint": {"value": 4096}}, kernel_modules={"ext4": {"taint": ""}})
    [finding] = of(run([], hidden), "kernel.taint")
    assert finding.band == "critical" and "hiding" in finding.summary
    assert finding.variant == "unexplained"
    # A tainting module loaded and since unloaded explains it, more mildly.
    unloaded = [ev("kernel.module_taint", source="system_journal", module="vboxdrv")]
    found = of(run(unloaded, hidden), "kernel.taint")
    assert found[0].band == "medium" and "vboxdrv" in found[0].summary


def test_taint_without_a_modules_flag_is_its_own_kind():
    before = snap(host={"kernel_taint": {"value": 0}}, kernel_modules={"ext4": {"taint": ""}})
    warned = snap(host={"kernel_taint": {"value": 512}}, kernel_modules={"ext4": {"taint": ""}})
    [finding] = of(run([], warned, baseline=before), "kernel.taint")
    assert (finding.band, finding.variant) == ("low", "flags")  # W: a kernel warning
    out_of_tree = snap(host={"kernel_taint": {"value": 4096}}, kernel_modules={"x": {"taint": "O"}})
    became = [
        f
        for f in of(run([], out_of_tree, baseline=before), "kernel.taint")
        if f.title == "The kernel became tainted since the baseline"
    ]
    assert [(f.band, f.variant) for f in became] == [("high", None)]


def test_added_start_up_cron_and_at_files_are_told_apart_by_kind():
    def file(digest):
        return {"sha256": digest * 64, "type": "-", "mode": "0644", "uid": 0}

    before = snap(startup={}, cron={})
    after = snap(
        startup={"/etc/ld.so.preload": file("a"), "/etc/profile.d/x.sh": file("b")},
        cron={"/etc/cron.d/x": file("c"), "/var/spool/cron/atjobs/a0001": file("d")},
    )
    found = of(run([], after, baseline=before), "persistence.changes")
    assert sorted((f.summary.split(" ")[0], f.variant) for f in found) == [
        ("/etc/cron.d/x", "cron"),
        ("/etc/ld.so.preload", "loader"),
        ("/etc/profile.d/x.sh", "startup"),
        ("/var/spool/cron/atjobs/a0001", "at"),
    ]


def test_taint_and_out_of_tree_modules_against_the_baseline():
    before = snap(host={"kernel_taint": {"value": 0}}, kernel_modules={"ext4": {"taint": ""}})
    after = snap(
        host={"kernel_taint": {"value": 4096}},
        kernel_modules={"ext4": {"taint": ""}, "rootkit": {"taint": "OE"}},
    )
    found = of(run([], after, baseline=before), "kernel.taint")
    titles = {f.title: f.band for f in found}
    assert titles["The kernel became tainted since the baseline"] == "high"
    assert (
        titles[
            "An out-of-tree, unsigned or proprietary kernel module was loaded since the baseline"
        ]
        == "high"
    )
    # Without a baseline: such a module is reported as present, medium.
    found = of(run([], after), "kernel.taint")
    assert [f.band for f in found if "rootkit" in f.summary] == ["medium"]


def test_core_dumps():
    listeners = {"tcp :::22 netns=host": {"programs": ["sshd"], "uids": [0], "sockets": 1}}
    events = [ev("process.core_dump", comm="sshd", pid="5"), ev("process.core_dump", comm="x")]
    found = of(run(events, snap(listeners=listeners)), "kernel.core_dump")
    assert [(f.band, f.category) for f in found] == [
        ("medium", "compromise indicator"),
        ("info", "hygiene"),
    ]


# --- 8.2 -----------------------------------------------------------------------------------


def boot(minutes, boot_id):
    return ev("system.boot_journal", minutes, source="boots", boot_id=boot_id)


def test_reboots_are_classified():
    events = [
        ev("unit.started", -1, source="system_journal", what="x"),  # the logs' reach
        boot(0, "a"),
        # Unclean: nothing between boot a and boot b.
        boot(100, "b"),
        # Operator: sudo reboot, then a shutdown, then boot c.
        ev("sudo.command", 150, user="jch", command="/usr/sbin/reboot"),
        ev("system.shutdown", 151, source="system_journal", target="Reboot"),
        boot(155, "c"),
        # Planned: an automatic update, then a shutdown.
        ev("unit.started", 200, source="system_journal", what="Unattended Upgrades Shutdown"),
        ev("system.shutdown", 210, source="system_journal", target="Reboot"),
        boot(215, "d"),
        # Unexplained: a clean shutdown and nothing to say why.
        ev("system.shutdown_record", 300, source="login_records:/var/log/wtmp"),
        boot(305, "e"),
    ]
    found = sorted(of(run(events), "system.reboot"), key=lambda f: f.last_seen)
    assert [(f.title, f.band) for f in found] == [
        ("An unclean reboot: no shutdown was recorded before it", "medium"),
        ("A reboot by an operator", "info"),
        ("A planned reboot (automatic updates)", "info"),
        ("An unexplained reboot", "low"),
    ]
    assert "account:jch" in found[1].entities


def test_boots_before_the_logs_reach_are_not_classified():
    events = [
        boot(0, "a"),
        boot(100, "b"),
        ev("unit.started", 50, source="system_journal", what="x"),
    ]
    assert of(run(events), "system.reboot") == []


# --- 8.3 -----------------------------------------------------------------------------------


def accounts(**extra):
    base = {
        "root": {"uid": 0, "shell": "/bin/bash", "shadow_status": "set"},
        "jch": {"uid": 1000, "shell": "/bin/bash", "shadow_status": "set"},
        "www-data": {"uid": 33, "shell": "/usr/sbin/nologin", "shadow_status": "locked"},
    }
    base.update(extra)
    return base


def test_uid0_duplicates_and_shared_uids():
    found = of(
        run(
            [],
            snap(
                accounts=accounts(
                    toor={"uid": 0},
                    **{"jch #2": {"uid": 0}},
                    alias={"uid": 1000},
                )
            ),
        ),
        "account.uid0",
    )
    titles = sorted(f.title for f in found)
    assert titles == [
        "Accounts sharing a UID",
        "An account name listed twice",
        "An account other than root has UID 0",
    ]


def test_account_changes_need_a_baseline():
    before = snap(accounts=accounts(), groups={})
    after = snap(
        accounts=accounts(
            eve={"uid": 1001, "shell": "/bin/bash"},
            **{"www-data": {"uid": 33, "shell": "/bin/bash", "shadow_status": "set"}},
        ),
        groups={},
    )
    assert of(run([], after), "account.changes") == []  # no baseline: not run
    found = of(run([], after, baseline=before), "account.changes")
    assert [f.title for f in found] == ["A new account", "A service account can now log in"]
    assert "a login shell (/bin/bash) and a password" in found[1].summary


def test_removed_accounts_only_when_comparable():
    before = snap(accounts=accounts())
    after = Snapshot({"masking_version": 6}, {"accounts": Section({"root": {"uid": 0}})})
    assert len(of(run([], after, baseline=before), "account.changes")) == 2
    after.sections["accounts"].complete = False
    after.sections["accounts"].gaps = ["unreadable_file: /etc/passwd"]
    assert of(run([], after, baseline=before), "account.changes") == []


def test_account_changes_in_the_logs():
    events = [
        ev("account.created", user="eve", uid="0"),
        ev("group.member_added", user="eve", group="sudo"),
        ev("group.member_added", user="bob", group="users"),
        ev("account.created", user="tool", uid="1", own=True),  # the tool's own: never
    ]
    found = of(run(events), "account.log_changes")
    assert [f.band for f in found] == ["high", "medium", "medium"]


TOOL = "compromise-checker"


def setup_bands(events, previous_time=None, scanner=TOOL, new=True, uid=1002, gid=1002,
                group_gid=1002):  # fmt: skip
    """account.log_changes' bands and summaries, at a check ten minutes after T0, with the
    tool's account as the snapshot has it now."""
    accounts = {TOOL: {"uid": uid, "gid": gid}, "root": {"uid": 0, "gid": 0}}
    groups = {TOOL: {"gid": group_gid}, "root": {"gid": 0}, "sudo": {"gid": 27}}
    context = Context(
        host="web01", bundle_id="b1", events=list(events),
        snapshot=snap(accounts=accounts, groups=groups),
        scanner=scanner, scanner_new=new, previous_time=previous_time,
        collected_at=(T0 + timedelta(minutes=10)).isoformat(),
    )  # fmt: skip
    findings, _ = run_checks(context)
    return {
        f.entities[0]: (f.band, f.summary) for f in findings if f.check == "account.log_changes"
    }


def setup_findings(events):
    """(variant, band) of the tool's account's log findings, in time order."""
    context = Context(
        host="web01", bundle_id="b1", events=list(events),
        snapshot=snap(accounts={TOOL: {"uid": 1002, "gid": 1002}}, groups={TOOL: {"gid": 1002}}),
        scanner=TOOL, scanner_new=True, collected_at=(T0 + timedelta(minutes=10)).isoformat(),
    )  # fmt: skip
    findings, _ = run_checks(context)
    ours = [f for f in findings if f.check == "account.log_changes" and TOOL in f.summary]
    return [(f.variant, f.band) for f in sorted(ours, key=lambda f: f.first_seen or "")]


def made(minutes=0, uid="1002"):
    return ev("account.created", minutes, user=TOOL, uid=uid, shell="/bin/sh")


def test_the_account_made_by_this_tool_s_setup_before_its_first_check_is_information():
    # Plan first-check-false-alarms, decision 3: the guided setup's own useradd.
    group = ev("group.created", 0, group=TOOL)
    gone = ev("account.deleted", -60, user="scanner")
    other = ev("account.created", 1, user="mallory", uid="1003")
    first = setup_bands([made(), group, gone, other])
    assert first[f"account:{TOOL}"][0] == "info"
    assert "made by this tool's setup" in first[f"account:{TOOL}"][1]
    assert first[f"group:{TOOL}"][0] == "info"
    # An earlier attempt's deletion, and any other account, still count.
    assert first["account:scanner"][0] == "low"
    assert first["account:mallory"][0] == "medium"


def test_only_an_account_the_setup_made_and_only_at_the_first_check():
    # An account that was there (the operator's own, root): the setup made none.
    assert setup_bands([made()], new=False)[f"account:{TOOL}"][0] == "medium"
    assert setup_bands([made()], scanner=None)[f"account:{TOOL}"][0] == "medium"
    assert setup_bands([made()], scanner="deploy")[f"account:{TOOL}"][0] == "medium"
    # A later check.
    again = setup_bands([made()], previous_time=(T0 - timedelta(days=1)).isoformat())
    assert again[f"account:{TOOL}"][0] == "medium"


def test_only_the_last_creation_within_a_day_and_not_undone():
    # After the check started, or more than a day before it.
    assert setup_bands([made(20)])[f"account:{TOOL}"][0] == "medium"
    assert setup_bands([made(-60 * 25)])[f"account:{TOOL}"][0] == "medium"
    assert setup_bands([made(-60 * 23)])[f"account:{TOOL}"][0] == "info"
    # Made, deleted, made again: only the last can be the setup's.
    gone = ev("account.deleted", -5, user=TOOL)
    found = setup_findings([made(-30, uid="1001"), gone, made(-1)])
    assert found == [("created", "medium"), ("deleted", "low"), ("created", "info")]
    # Deleted or renamed after it was made: none is.
    found = setup_findings([made(-2), ev("account.deleted", -1, user=TOOL)])
    assert found == [("created", "medium"), ("deleted", "low")]
    renamed = ev("account.renamed", -1, old_user=TOOL, user="x")
    assert ("created", "medium") in setup_findings([made(-2), renamed])


def test_only_with_its_uid_now_and_no_root_group():
    assert setup_bands([made(uid="1005")])[f"account:{TOOL}"][0] == "medium"
    assert setup_bands([made()], gid=0)[f"account:{TOOL}"][0] == "medium"
    assert setup_bands([made()], gid=27)[f"account:{TOOL}"][0] == "medium"  # sudo's


def test_its_group_only_with_it_and_its_gid():
    group = ev("group.created", 0, group=TOOL)
    assert setup_bands([made(), group])[f"group:{TOOL}"][0] == "info"
    # Its group's GID isn't the account's: groupadd -o -g 0, say.
    assert setup_bands([made(), group], group_gid=0)[f"group:{TOOL}"][0] == "low"
    # Minutes away from the account.
    late = ev("group.created", 5, group=TOOL)
    assert setup_bands([made(), late])[f"group:{TOOL}"][0] == "low"
    # With no account made, a group alone.
    assert setup_bands([group])[f"group:{TOOL}"][0] == "low"


def test_account_changes_the_baseline_logged_count_only_in_its_own_result():
    # A server's setup makes accounts and groups a minute before its first check, which
    # became the baseline: still in the logs at every later check, they were in the
    # baseline's own result already. A privileged change keeps counting.
    setup = [
        ev("group.created", -2, line="new group: name=postfix", group="postfix"),
        ev(
            "account.created",
            -1,
            line="new user: name=postfix",
            user="postfix",
            uid="110",
            shell="/usr/sbin/nologin",
        ),
        ev("group.member_added", -1, line="add 'eve' to group 'sudo'", user="eve", group="sudo"),
    ]
    # Before the baseline too, but its log reading was cut short: it never showed this one.
    unseen = ev("account.created", -1, line="new user: name=mallory", user="mallory", uid="1002")
    events = [*setup, unseen, ev("account.created", minutes=5, user="bob", uid="1001")]

    def bands(found):
        return {f.entities[0]: f.band for f in found}

    first = of(run(events), "account.log_changes")  # this bundle is the baseline
    assert bands(first) == {
        "group:postfix": "low",
        "account:postfix": "medium",
        "account:eve": "high",
        "account:mallory": "medium",
        "account:bob": "medium",
    }
    later = of(run(events, baseline_events=setup), "account.log_changes")
    assert bands(later) == {
        "group:postfix": "info",
        "account:postfix": "info",
        "account:eve": "high",
        "account:mallory": "medium",
        "account:bob": "medium",
    }
    summaries = {f.entities[0]: f.summary for f in later}
    assert "before the baseline" in summaries["account:postfix"]
    assert "baseline" not in summaries["account:mallory"] + summaries["account:bob"]


def test_a_change_the_baseline_logged_is_known_from_another_log_too():
    # #253: the baseline read the journal (to the microsecond); after a reboot a host whose
    # journal doesn't survive it has the same change only in /var/log/secure (to the second,
    # syslog's line). It's still the change the baseline showed.
    journal = ev("account.created", -1, line="new user: name=ops, UID=1002", user="ops",
                 uid="1002", pid=5237)  # fmt: skip
    journal.time = journal.time.replace("+00:00", ".137404+00:00")
    secure = ev("account.created", -1, source="auth_log:/var/log/secure",
                line="Nov 28 18:22:51 h useradd[5237]: new user: name=ops, UID=1002",
                user="ops", uid="1002", pid=5237)  # fmt: skip
    # Another useradd in the same second (another process) is another change.
    other = ev(
        "account.created",
        -1,
        source="auth_log:/var/log/secure",
        line="useradd[6001]: new user: name=ops2",
        user="ops2",
        uid="1003",
        pid=6001,
    )
    [same, new] = sorted(
        of(run([secure, other], baseline_events=[journal]), "account.log_changes"),
        key=lambda f: f.entities[0],
    )
    assert same.entities[0] == "account:ops" and same.band == "info"
    assert "before the baseline" in same.summary
    assert new.entities[0] == "account:ops2" and new.band == "medium"


def change(minutes, pid, uid, user="eve", seconds=0, source="auth_journal", **fields):
    """A useradd change, logged as useradd logs it (the line carries what the fields do)."""
    line = f"useradd[{pid}]: new user: name={user}, UID={uid}"
    event = ev("account.created", minutes, source=source, line=line, user=user, uid=uid,
               pid=pid, **fields)  # fmt: skip
    if seconds:
        moment = (T0 + timedelta(minutes=minutes, seconds=seconds)).isoformat()
        event.time = event.corrected = moment
    return event


def test_a_change_with_a_different_process_time_or_field_isnt_the_baselines():
    base = change(-1, 100, "1004", shell="/sbin/nologin")
    for later in (
        change(-1, 101, "1004", shell="/sbin/nologin"),  # another process
        change(1, 100, "1004", shell="/sbin/nologin"),  # two minutes on
        change(-1, 100, "1005", shell="/sbin/nologin"),  # another UID
        change(-1, 100, "1004", shell="/bin/bash"),  # remade with a login shell
    ):
        later.source = "auth_log:/var/log/secure"  # read from another log, as after a reboot
        [finding] = of(run([later], baseline_events=[base]), "account.log_changes")
        assert finding.band == "medium", later


def test_a_change_logged_either_side_of_a_second_is_the_same():
    # The journal stamps the line when useradd sent it, rsyslog when it got it.
    base = change(-1, 200, "1006", seconds=-0.001)
    later = change(-1, 200, "1006", seconds=0.001, source="auth_log:/var/log/auth.log")
    [finding] = of(run([later], baseline_events=[base]), "account.log_changes")
    assert finding.band == "info"


def test_group_members_set_differently_isnt_the_baselines_change():
    def members(who, source="auth_journal"):
        line = f"gpasswd[300]: members of group adm set by root to {who}"
        return ev(
            "group.members_set", -1, source=source, pid=300, group="adm", by="root",
            members=who, line=line,
        )  # fmt: skip

    later = members("syslog,mallory", source="auth_log:/var/log/auth.log")
    [finding] = of(run([later], baseline_events=[members("syslog")]), "account.log_changes")
    assert finding.band != "info"


def test_new_sudo_rules():
    before = snap(sudo_rules={"/etc/sudoers: root ALL=(ALL) ALL": {"path": "/etc/sudoers"}})
    after = snap(
        sudo_rules={
            "/etc/sudoers: root ALL=(ALL) ALL": {"path": "/etc/sudoers"},
            "/etc/sudoers.d/x: eve ALL=(ALL) NOPASSWD: ALL": {"path": "/etc/sudoers.d/x"},
        }
    )
    [finding] = of(run([], after, baseline=before, previous=before), "sudo.rules")
    assert finding.band == "high" and "NOPASSWD" in finding.title and finding.new


def test_new_members_of_root_groups():
    before = snap(groups={"sudo": {"gid": 27, "members": ["jch"]}, "adm": {"members": []}})
    after = snap(
        groups={"sudo": {"gid": 27, "members": ["eve", "jch"]}, "adm": {"members": ["bob"]}},
    )
    found = of(run([], after, baseline=before), "group.privileged")
    assert [(f.summary, f.band) for f in found] == [("sudo: eve", "high"), ("adm: bob", "medium")]


def test_authorized_keys():
    key = {"account": "jch", "fingerprint": "SHA256:a", "type": "ssh-ed25519", "path": "/p"}
    stray = {
        "account": None,
        "fingerprint": "SHA256:z",
        "path": "/etc/ssh/keys/x",
        "unattributed": True,
    }
    before = snap(authorized_keys={"jch SHA256:a /p": key})
    after = snap(
        authorized_keys={
            "jch SHA256:a /p": dict(key, options=[["command", "x"]]),
            "root SHA256:b /root": dict(key, account="root", fingerprint="SHA256:b"),
            "? SHA256:z /etc/ssh/keys/x": stray,
        }
    )
    found = of(run([], after, baseline=before), "ssh.authorized_keys")
    assert sorted((f.title, f.band) for f in found) == [
        ("A new authorized SSH key", "high"),
        ("A new authorized SSH key", "high"),  # the stray one is new too
        ("An authorized SSH key's options changed", "medium"),
        ("An authorized key that belongs to no local account", "medium"),
    ]


def test_success_after_guessing():
    def attempt(minute, port):
        # One wrong password, as sshd and PAM both log it.
        return [
            ev("ssh.login.failed", minute, address="198.51.100.9", user="root", port=port),
            ev("auth.failure", minute, rest=" uid=0 rhost=198.51.100.9 user=root"),
        ]

    events = [e for i in range(5) for e in attempt(i, 4000 + i)]
    events.append(
        ev("ssh.login.accepted", 6, address="198.51.100.9", user="root", method="password")
    )
    events.append(
        ev("ssh.login.accepted", 6, address="203.0.113.1", user="jch", method="publickey")
    )
    [finding] = of(run(events), "ssh.guessed")
    assert finding.band == "high" and "5 failures" in finding.summary
    assert finding.first_seen == events[0].corrected
    # Two typos, each logged three ways, and a "too many" line: not guessing.
    typos = attempt(0, 4000) + attempt(1, 4000)
    typos.append(ev("ssh.invalid_user", 1, address="198.51.100.9", user="root", port=4000))
    typos.append(
        ev("ssh.login.too_many_failures", 1, address="198.51.100.9", user="root", port=4000)
    )
    typos.append(
        ev("ssh.login.accepted", 2, address="198.51.100.9", user="root", method="password")
    )
    assert of(run(typos), "ssh.guessed") == []
    # Only PAM saw the failures (no sshd lines): they count.
    pam_only = [ev("auth.failure", i, rest=" rhost=198.51.100.9 user=root") for i in range(5)]
    pam_only.append(
        ev("ssh.login.accepted", 6, address="198.51.100.9", user="root", method="password")
    )
    assert len(of(run(pam_only), "ssh.guessed")) == 1


def test_root_logins_and_new_sources():
    earlier = [[ev("ssh.login.accepted", -900, address="203.0.113.1", user="jch")]]
    events = [
        ev("ssh.login.accepted", 0, address="203.0.113.1", user="jch"),
        ev("ssh.login.accepted", 1, address="198.51.100.7", user="root", method="password"),
        ev("ssh.login.accepted", 2, address="192.0.2.50", user="scanner", own=True),
    ]
    found = of(run(events, earlier=earlier), "ssh.login")
    assert sorted(f.title for f in found) == [
        "A direct root login over SSH",
        "Logins from an address never seen before",
    ]
    # No earlier bundle: "never seen before" can't be said yet.
    assert [f.title for f in of(run(events), "ssh.login")] == ["A direct root login over SSH"]


def test_su_passwords_and_refused_sudo():
    events = [
        ev("su.switch", user="jch", target="root"),
        ev("su.switch", 1, user="jch", target="root"),
        ev("sudo.failed", user="eve", reason="3 incorrect password attempts"),
    ]
    found = of(run(events), "account.password")
    assert [(f.title, f.summary) for f in found] == [
        ("sudo failed (wrong password)", "eve: 1 time(s)"),
        ("su was used", "jch → root: 2 time(s)"),
    ]


def test_sshd_changes():
    line = {"path": "/etc/ssh/sshd_config", "match": None}
    before = snap(
        sshd_config={
            "/etc/ssh/sshd_config: permitrootlogin no": dict(
                line, keyword="permitrootlogin", value="no"
            )
        }
    )
    after = snap(
        sshd_config={
            "/etc/ssh/sshd_config: permitrootlogin yes": dict(
                line, keyword="permitrootlogin", value="yes"
            ),
            "/etc/ssh/sshd_config: banner /x": dict(line, keyword="banner", value="/x"),
        }
    )
    found = of(run([], after, baseline=before), "sshd.config")
    assert sorted((f.title, f.band) for f in found) == [
        ("An sshd setting was added", "high"),
        ("An sshd setting was added", "medium"),
        ("An sshd setting was removed", "high"),
    ]
    # By what the setting governs: who may log in, or (a banner) nothing an intruder needs.
    assert sorted(f.variant for f in found) == ["authentication", "authentication", "other"]


def test_pam_module_parsing():
    assert pam_module("/etc/pam.d/sshd: auth required pam_unix.so") == "pam_unix.so"
    assert pam_module("f: -session optional /lib/security/pam_exec.so /x") == "pam_exec.so"
    assert pam_module("f: auth [success=1 default=ignore] pam_exec.so quiet /x") == "pam_exec.so"
    assert pam_module("f: auth include common-auth") is None
    assert pam_module("f: @include common-auth") is None


def test_pam_changes():
    before = snap(
        pam_rules={"/etc/pam.d/sshd: auth required pam_unix.so": {"path": "/etc/pam.d/sshd"}},
        pam={"/usr/lib/security/pam_unix.so": {"sha256": "a", "size": 1}},
        unowned_executables={},
    )
    after = snap(
        pam_rules={
            "/etc/pam.d/sshd: auth required pam_unix.so": {"path": "/etc/pam.d/sshd"},
            "/etc/pam.d/sshd: auth optional pam_exec.so /tmp/x": {"path": "/etc/pam.d/sshd"},
        },
        pam={
            "/usr/lib/security/pam_unix.so": {"sha256": "b", "size": 1},
            "/usr/lib/security/pam_evil.so": {"sha256": "c"},
        },
        unowned_executables={"/usr/lib/security/pam_evil.so": {}},
    )
    found = of(run([], after, baseline=before), "pam.changes")
    assert sorted(f.title for f in found) == [
        "A PAM line was added that runs a program (pam_exec)",
        "A PAM module file changed",
        "A PAM module that no package installed",
        "A new file in a PAM module directory",
    ]
    # Without a baseline: the pam_exec line and the unowned module still show.
    found = of(run([], after), "pam.changes")
    assert sorted(f.title for f in found) == [
        "A PAM module that no package installed",
        "PAM runs a program (pam_exec)",
    ]


def test_a_broken_check_is_reported_not_fatal(monkeypatch):
    from checker import checks

    def broken(context):
        raise RuntimeError("bug")

    # The real checks register themselves when first loaded, into whatever REGISTRY is then:
    # load them before swapping it, or they land in this test's list and are gone for every
    # later test in the process.
    checks.load_checks()
    monkeypatch.setattr(checks, "REGISTRY", [checks.Check("x.broken", "x", False, broken)])
    findings, ran = run_checks(Context("h", "b", [], snap()))
    assert findings == [] and ran == [{"check": "x.broken", "status": "failed: RuntimeError: bug"}]


# --- Analyze ----------------------------------------------------------------------------------


@pytest.mark.sqlite_only
def test_analyze_stores_an_assessment_with_coverage(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    first = analyze(store, "web01", identity, config.recipients)
    assert first["baseline_set_now"] and "first analysis" in first["notes"][0]
    waiting = {c["check"] for c in first["checks"] if c["status"] == "no baseline yet"}
    assert "sudo.rules" in waiting
    assert any("no authentication log events" in g for g in first["coverage"]["gaps"])
    add_bundle(
        home,
        "b2",
        10,
        host_records(
            accounts=(("root", 0), ("jch", 1000), ("evil", 0)),
            sudoers="root ALL=(ALL) ALL\nevil ALL=(ALL) NOPASSWD: ALL\n",
        ),
    )
    second = analyze(store, "web01", identity, config.recipients)
    checks = {f["check"] for f in second["findings"]}
    assert {"account.uid0", "account.changes", "sudo.rules"} <= checks
    assert second["counts"]["compromise indicator/high"] >= 2
    stored = load_assessment(store, "b2", identity)
    assert stored["findings"] == second["findings"]
    row = store.assessments("b2")[-1]
    assert b"evil" not in open(row["path"], "rb").read()  # encrypted
    assert [c["action"] for c in store.custody_of("b2")][-1] == "analysed"
    with pytest.raises(sqlite3.DatabaseError, match="append-only"), store._db:
        store._db.execute("DELETE FROM assessments")


def test_cli_analyze(home, capsys):
    add_bundle(home, "b1", 0, host_records())
    add_bundle(home, "b2", 10, host_records(accounts=(("root", 0), ("jch", 1000), ("toor", 0))))
    add_bundle(home, "d1", 0, host_records(), host="db01")
    assert cli.main(["analyze", "web01"]) == 0
    out = capsys.readouterr().out
    assert (
        "Compromise indicators:" in out and "CRITICAL An account other than root has UID 0" in out
    )
    assert "Coverage:" in out
    assert cli.main(["analyze", "--all"]) == 0
    out = capsys.readouterr().out
    assert "Host       db01" in out and "Host       web01" in out


def test_cli_analyze_checks_unfinished_hosts_first_and_prints_in_order(home, capsys, monkeypatch):
    add_bundle(home, "b1", 0, host_records())
    add_bundle(home, "d1", 0, host_records(), host="db01")
    assert cli.main(["analyze", "--all"]) == 0  # both analysed once: stored
    capsys.readouterr()
    real, order = cli.analyze, []

    def analyze(store, host, *args, **kwargs):
        order.append(host)
        return real(store, host, *args, **kwargs)

    monkeypatch.setattr(cli, "analyze", analyze)
    # web01's last check left package lookups unfinished (its stored analysis).
    monkeypatch.setattr(cli, "unfinished", lambda found: (found or {}).get("host") == "web01")
    assert cli.main(["analyze", "--all"]) == 0
    assert order == ["web01", "db01"]
    out = capsys.readouterr().out
    assert out.index("Host       db01") < out.index("Host       web01")  # printed in order

    # Stopped part-way (Ctrl-C, say): what was already analysed is still shown.
    def stopped(store, host, *args, **kwargs):
        if host == "db01":
            raise KeyboardInterrupt
        return real(store, host, *args, **kwargs)

    monkeypatch.setattr(cli, "analyze", stopped)
    with pytest.raises(KeyboardInterrupt):
        cli.main(["analyze", "--all"])
    assert "Host       web01" in capsys.readouterr().out


def test_changes_that_are_not_findings():
    # An out-of-tree module already there at the baseline: still reported
    # (the baseline's bundle may never have been analysed), but not as new.
    modules = {"zfs": {"taint": "PO"}}
    same = snap(host={"kernel_taint": {"value": 4097}}, kernel_modules=modules)
    [finding] = of(run([], same, baseline=same), "kernel.taint")
    assert finding.band == "medium" and not finding.new
    # A person's account (UID 1000+) getting a shell is not a service account.
    before = snap(accounts=accounts(ann={"uid": 1002, "shell": "/usr/sbin/nologin"}))
    after = snap(accounts=accounts(ann={"uid": 1002, "shell": "/bin/bash"}))
    assert of(run([], after, baseline=before), "account.changes") == []
    # New members of an ordinary group.
    before = snap(groups={"users": {"members": []}})
    after = snap(groups={"users": {"members": ["bob"]}})
    assert of(run([], after, baseline=before), "group.privileged") == []


def test_service_accounts_that_can_log_in_in_every_way():
    before = snap(
        accounts=accounts(
            daemon={"uid": 1, "shell": "/usr/sbin/nologin", "shadow_status": "locked"},
            nobody={"uid": 65534, "shell": "/usr/sbin/nologin", "shadow_status": "locked"},
            bin={"uid": 2, "shell": "/usr/sbin/nologin", "password": {"status": "shadowed"}},
        )
    )
    after = snap(
        accounts=accounts(
            daemon={"uid": 1, "shell": "", "shadow_status": "locked"},  # empty: /bin/sh
            nobody={"uid": 65534, "shell": "/usr/sbin/nologin", "shadow_status": "empty"},
            bin={"uid": 2, "shell": "/usr/sbin/nologin", "password": {"status": "set"}},
        )
    )
    found = of(run([], after, baseline=before), "account.changes")
    assert sorted(f.summary for f in found) == [
        "bin (UID 2) gained a password in /etc/passwd",
        "daemon (UID 1) gained a login shell (/bin/sh)",
        "nobody (UID 65534) gained no password at all",
    ]


def test_primary_group_root_equivalent():
    groups = {"sudo": {"gid": 27, "members": []}, "adm": {"gid": 4, "members": []}}
    before = snap(accounts=accounts(eve={"uid": 1001, "gid": 1001}), groups=groups)
    after = snap(
        accounts=accounts(eve={"uid": 1001, "gid": 27}, mal={"uid": 1002, "gid": 0}),
        groups=groups,
    )
    found = of(run([], after, baseline=before), "account.changes")
    assert sorted((f.title, f.band) for f in found if "primary" in f.title) == [
        ("A new account whose primary group is root-equivalent", "high"),
        ("An account's primary group became root-equivalent", "high"),
    ]


def test_new_flags():
    previous = "2027-01-02T12:30:00+00:00"
    old, recent = (
        ev("su.failed", 0, user="a", target="root"),
        ev("su.failed", 60, user="b", target="root"),
    )
    context = Context("h", "b", [old, recent], snap(), previous_time=previous)
    findings, _ = run_checks(context)
    assert {f.summary.split(" ")[0]: f.new for f in of(findings, "account.password")} == {
        "a": False,
        "b": True,
    }
    # A previous bundle that didn't collect a section can't say a change isn't new.
    partial = Snapshot({"masking_version": 6}, {"host": Section({})})
    before = snap(accounts=accounts())
    after = snap(accounts=accounts(eve={"uid": 1001}))
    [finding] = [
        f for f in of(run([], after, baseline=before, previous=partial), "account.changes")
    ]
    assert finding.new


def test_reboots_from_wtmp_when_the_journal_has_one_boot():
    events = [
        ev("unit.started", -1, source="system_journal", what="x"),
        boot(200, "current"),  # a volatile journal: this boot only
        ev("system.boot", 0, source="login_records:/var/log/wtmp"),
        ev("system.boot", 100, source="login_records:/var/log/wtmp"),
    ]
    [finding] = of(run(events), "system.reboot")
    assert finding.title.startswith("An unclean reboot") and "wtmp" in finding.summary


def test_a_power_button_reboot():
    events = [
        ev("unit.started", -1, source="system_journal", what="x"),
        boot(0, "a"),
        ev("system.shutdown_requested", 50, source="system_journal"),
        boot(60, "b"),
    ]
    [finding] = of(run(events), "system.reboot")
    assert finding.title == "A reboot by the power button" and finding.band == "info"


def test_core_dump_of_a_journal_event_keeps_its_program():
    from checker.events import EventBuilder
    from checker.protocol import SourceStart

    builder = EventBuilder()
    start = SourceStart(
        type="source_start", source_id=1, module="system_journal", kind="command", name="j"
    )
    builder.line(
        start,
        b'{"MESSAGE": "Process 4242 (nginx) of user 33 dumped core.", "SYSLOG_IDENTIFIER":'
        b' "systemd-coredump", "_COMM": "systemd-coredump", "_UID": "0",'
        b' "__REALTIME_TIMESTAMP": "1798891200000000"}',
    )
    [event] = builder.events
    assert event.fields["comm"] == "nginx" and event.fields["uid"] == "33"
    assert event.fields["journal_comm"] == "systemd-coredump"
    listeners = {"tcp 0.0.0.0:80 netns=host": {"programs": ["nginx"], "uids": [0], "sockets": 1}}
    [finding] = of(run([event], snap(listeners=listeners)), "kernel.core_dump")
    assert finding.band == "medium"


def test_new_sources_need_earlier_logins():
    events = [ev("ssh.login.accepted", 0, address="203.0.113.1", user="jch")]
    # Earlier bundles with no logins at all: "never seen" can't be said.
    assert of(run(events, earlier=[[], []]), "ssh.login") == []


def test_cli_analyze_with_nothing_to_analyze(home, capsys):
    assert cli.main(["analyze", "--all"]) == 1
    assert "no host has a usable bundle" in capsys.readouterr().err


def test_coverage_names_missing_system_logs(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    gaps = analyze(store, "web01", identity, config.recipients)["coverage"]["gaps"]
    assert any("no system journal events" in g for g in gaps)
    assert any("reboots can't be classified" in g for g in gaps)
    # Mail's event sources have no module of their own to be missing.
    assert not any("mail_log" in g or "mail_journal" in g for g in gaps)


def test_an_invalid_user_attempt_counts_once():
    # sshd logs an invalid user twice per attempt ("Invalid user", then
    # "Failed password for invalid user"): three attempts are three.
    events = []
    for i in range(3):
        events.append(ev("ssh.invalid_user", i, address="198.51.100.9", user="x", port=5000 + i))
        events.append(ev("ssh.login.failed", i, address="198.51.100.9", user="x", port=5000 + i))
    events.append(
        ev("ssh.login.accepted", 4, address="198.51.100.9", user="jch", method="password")
    )
    assert of(run(events), "ssh.guessed") == []


def _links(before, after):
    """The service_link findings across these two sets of /etc/pam.d entries."""
    line = {"/etc/pam.d/sshd: auth required pam_unix.so": {"path": "/etc/pam.d/sshd"}}
    found = of(
        run([], snap(pam=after, pam_rules=line), baseline=snap(pam=before, pam_rules=line)),
        "pam.changes",
    )
    return [(f.band, f.summary, f.entities) for f in found if f.variant == "service_link"]


def link(target, resolved=None, **more):
    return {"type": "l", "link_target": target, "resolved": resolved or target, **more}


def bands(before, after):
    return [band for band, *_ in _links(before, after)]


def test_a_pam_d_link_is_reported_by_where_it_leads_not_authselects_own():
    system = link("/etc/authselect/system-auth", inode=1)
    # authselect's own links (the update's switchable-auth), re-made, or spelled another way.
    assert _links({}, {"/etc/pam.d/switchable-auth": link("/etc/authselect/switchable-auth")}) == []
    assert _links({"/etc/pam.d/system-auth": system},
                  {"/etc/pam.d/system-auth": dict(system, inode=2)}) == []  # fmt: skip
    assert _links({"/etc/pam.d/x": link("/etc/pam.d/su")},
                  {"/etc/pam.d/x": link("./su", "/etc/pam.d/su")}) == []  # fmt: skip
    # authselect select: a file made its link.
    assert _links({"/etc/pam.d/system-auth": {"sha256": "a" * 64}},
                  {"/etc/pam.d/system-auth": system}) == []  # fmt: skip
    # A new service given a stack: medium, shown where it leads; also one that only looks
    # like authselect's.
    assert _links({}, {"/etc/pam.d/vsftpd": link("su", "/etc/pam.d/su")}) == [
        ("medium", "/etc/pam.d/vsftpd -> su (leads to /etc/pam.d/su)",
         ["path:/etc/pam.d/vsftpd", "path:/etc/pam.d/su"])
    ]  # fmt: skip
    looks = link("/etc/authselect/switchable-auth", "/etc/pam.d/runuser")
    assert bands({}, {"/etc/pam.d/switchable-auth": looks}) == ["medium"]
    # An existing service now leading elsewhere, by its own target or further down the chain.
    smtp = link("/etc/alternatives/mta-pam", "/etc/pam.d/smtp.postfix")
    for now in (link("/etc/pam.d/runuser"),
                link("/etc/alternatives/mta-pam", "/etc/pam.d/runuser")):  # fmt: skip
        assert bands({"/etc/pam.d/smtp": smtp}, {"/etc/pam.d/smtp": now}) == ["high"]
    assert bands({"/etc/pam.d/sshd": {"sha256": "a" * 64}},
                 {"/etc/pam.d/sshd": link("/etc/pam.d/su")}) == ["high"]  # fmt: skip
    # A mail server through the alternatives: low when installed, medium when switched.
    assert bands({}, {"/etc/pam.d/smtp": smtp}) == ["low"]
    sendmail = link("/etc/alternatives/mta-pam", "/etc/pam.d/smtp.sendmail")
    assert bands({"/etc/pam.d/smtp": smtp}, {"/etc/pam.d/smtp": sendmail}) == ["medium"]
    # A link removed: the service falls back to /etc/pam.d/other.
    assert bands({"/etc/pam.d/sshd": link("/etc/pam.d/sshd-mfa")}, {}) == ["medium"]
    # Only mail services, and never an update's leftover file.
    cockpit = link("/etc/alternatives/z", "/etc/pam.d/cockpit.rpmsave")
    assert bands({}, {"/etc/pam.d/cockpit": cockpit}) == ["medium"]
    leftover = link("/etc/alternatives/mta-pam", "/etc/pam.d/smtp.rpmsave")
    assert bands({}, {"/etc/pam.d/smtp": leftover}) == ["medium"]
    # A mail server removed, its file with it: low; its link alone: medium.
    assert bands({"/etc/pam.d/smtp": smtp, "/etc/pam.d/smtp.postfix": {"sha256": "a" * 64}},
                 {}) == ["low"]  # fmt: skip
    assert bands({"/etc/pam.d/smtp": smtp, "/etc/pam.d/smtp.postfix": {"sha256": "a" * 64}},
                 {"/etc/pam.d/smtp.postfix": {"sha256": "a" * 64}}) == ["medium"]  # fmt: skip
    # A baseline that didn't say where its links end: their own targets compared.
    old = {"type": "l", "link_target": "/etc/alternatives/mta-pam"}
    assert bands({"/etc/pam.d/smtp": old}, {"/etc/pam.d/smtp": smtp}) == []


def test_a_pam_file_the_collector_couldnt_read_is_reported_every_time():
    # Its login rules can't be seen: reported in every collection, baseline or not.
    snapshot = snap(pam={})
    snapshot.live["pam_unexamined"] = {
        "/etc/pam.d/sshd": "too many symbolic links",
        "/etc/pam.d": "network_filesystem",
    }
    expected = [
        ("high", "/etc/pam.d: on a network file system", ["path:/etc/pam.d"]),
        ("medium", "/etc/pam.d/sshd: a link that loops", ["path:/etc/pam.d/sshd"]),
    ]
    for baseline in (None, snap(pam={})):
        found = [f for f in of(run([], snapshot, baseline=baseline), "pam.changes")
                 if f.variant == "unexamined"]  # fmt: skip
        assert [(f.band, f.summary, f.entities) for f in found] == expected
    assert not [f for f in of(run([], snap(pam={})), "pam.changes") if f.variant == "unexamined"]


def test_only_a_rule_naming_it_hides_a_pam_file_that_couldnt_be_read():
    from checker.whitelist import Match, matches

    finding = {
        "check": "pam.changes",
        "variant": "unexamined",
        "entities": ["path:/etc/pam.d/sshd"],
    }
    assert not matches(Match(check="pam.changes", path="/etc/pam.d/sshd"), finding)
    assert matches(
        Match(check="pam.changes", variant="unexamined", path="/etc/pam.d/sshd"), finding
    )


def test_a_new_accounts_copies_of_etc_skel_are_one_low_finding():
    bashrc, profile = "a" * 64, "b" * 64
    skel = {"/etc/skel/.bashrc": {"sha256": bashrc, "mode": "0644", "type": "-"},
            "/etc/skel/.profile": {"sha256": profile, "mode": "0644", "type": "-"}}  # fmt: skip
    deploy = {"deploy": {"uid": 1003, "home": "/home/deploy"}}
    ops = {"ops": {"uid": 1002, "home": "/home/ops"}}

    def copy(digest, home="/home/deploy", uid=1003, **more):
        return {"sha256": digest, "mode": "0644", "type": "-", "home": home, "uid": uid, **more}

    def found(home_files, before_files=None, skel_before=None, accounts_now=deploy,
              accounts_then=ops):  # fmt: skip
        before = snap(startup={**(skel_before if skel_before is not None else skel),
                               **(before_files or {})}, accounts=accounts_then)  # fmt: skip
        after = snap(startup={**skel, **home_files}, accounts={**accounts_then, **accounts_now})
        hits = of(run([], after, baseline=before), "persistence.changes")
        return sorted((f.band, f.variant or "") for f in hits)

    copies = {"/home/deploy/.bashrc": copy(bashrc), "/home/deploy/.profile": copy(profile)}
    assert found(copies) == [("low", "skel_copy")]
    # Not a new account's fresh home, or not its own file: each keeps its medium.
    medium = [("medium", "startup")]  # a start-up file, by its kind
    assert found({"/root/.bashrc": copy(bashrc, home="/root", uid=0)},
                 accounts_now={"r": {"uid": 0, "home": "/root"}}) == medium  # fmt: skip
    existing = {"/home/ops/.profile": copy("c" * 64, home="/home/ops", uid=1002)}
    assert found({**existing, "/home/ops/.bash_profile": copy(bashrc, home="/home/ops",
                                                             uid=1002)},
                 existing, accounts_now={}) == medium  # an existing home  # fmt: skip
    assert found({"/home/deploy/.bashrc": copy(bashrc, uid=1000)}) == medium  # another owner
    assert found({"/home/deploy/.bashrc": copy(bashrc)}, accounts_now={}) == medium  # no account
    # Unlike its /etc/skel copy, with no copy there, writable by others, or a link: medium.
    for planted in ({"/home/deploy/.bashrc": copy("c" * 64)},
                    {"/home/deploy/.bash_aliases": copy(bashrc)},
                    {"/home/deploy/.bashrc": copy(bashrc, mode="0666")},
                    {"/home/deploy/.bashrc": copy(bashrc, type="l")}):  # fmt: skip
        assert found(planted) == medium
    # /etc/skel changed, or added, since the baseline: not vouched for.
    # (The copy is today's /etc/skel file: it was something else at the baseline, or wasn't there.)
    late = {"/home/deploy/.bashrc": copy(bashrc)}
    changed = {**skel, "/etc/skel/.bashrc": dict(skel["/etc/skel/.bashrc"], sha256="d" * 64)}
    assert found(late, skel_before=changed) == medium * 2  # /etc/skel's own change too
    only_profile = {"/etc/skel/.profile": skel["/etc/skel/.profile"]}
    assert found(late, skel_before=only_profile) == medium * 2  # and its new file


def test_a_home_file_the_baselines_collector_didnt_look_for_isnt_new():
    from checker.checks import Context, run_checks

    full = {"files": [".bashrc", ".bash_aliases"], "dirs": [".config/autostart", ".bashrc.d"]}

    def found(baseline_scope, path="/home/amy/.bash_aliases", ctime="2026-11-01T00:00:00+00:00"):
        before = snap(startup={})
        if baseline_scope is not None:
            before.live["home_startup_scope"] = baseline_scope
        item = {"sha256": "a" * 64, "mode": "0644", "type": "-", "home": "/home/amy",
                "ctime": ctime}  # fmt: skip
        after = snap(startup={path: item})
        after.live["home_startup_scope"] = full
        context = Context(
            host="h",
            bundle_id="b",
            events=[],
            snapshot=after,
            baseline_id="a",
            since_baseline=compare(before, after),
            baseline_snapshot=before,
            baseline_time="2026-11-20T00:00:00+00:00",
        )
        findings, _ = run_checks(context)
        hits = [f for f in findings if f.check == "persistence.changes"]
        return [(f.band, bool(f.uncertain)) for f in hits], context.gaps

    # A baseline whose collector didn't say, or didn't look for it: not judged new, said so.
    for then in (None, {"files": [".bashrc"], "dirs": [".config/autostart"]}):
        bands, gaps = found(then)
        assert bands == [] and any("didn't look for" in g for g in gaps)
    # Changed after the baseline all the same: judged, as uncertain.
    assert found(None, ctime="2026-11-25T00:00:00+00:00")[0] == [("medium", True)]
    # One whose collector looked: judged.
    assert found(full)[0] == [("medium", False)]
    # Reached through a link (stow's ~/.bashrc.d -> ~/dotfiles/bashrc.d): no scope names it, so
    # judged as any new file, never skipped.
    assert found(full, path="/home/amy/dotfiles/bashrc.d/evil")[0] == [("medium", False)]
    assert found(None, path="/home/amy/dotfiles/bashrc.d/evil")[0] == [("medium", False)]


def test_a_homes_bin_file_is_judged_by_its_name_in_three_tiers():
    from checker.checks import Context, run_checks

    def found(after_files, before_files=None, commands=None, baseline=True):
        scope = {"files": [".bashrc"], "dirs": ["bin", ".local/bin"]}
        before = snap(startup=before_files or {})
        before.live["home_startup_scope"] = scope
        after = snap(startup=after_files)
        after.live["home_startup_scope"] = scope
        after.live["system_commands"] = commands or {
            "names": ["ls", "pip3", "ssh", "sudo"], "truncated": False}  # fmt: skip
        diff = compare(before, after) if baseline else None
        context = Context(host="h", bundle_id="b", events=[], snapshot=after,
                          baseline_id="a" if baseline else None, since_baseline=diff,
                          baseline_snapshot=before if baseline else None)  # fmt: skip
        findings, _ = run_checks(context)
        return sorted((f.check, f.band, f.variant) for f in findings
                      if f.check in ("persistence.changes", "persistence.homes"))  # fmt: skip

    def binfile(digest):
        return {
            "sha256": digest,
            "mode": "0755",
            "type": "-",
            "home": "/home/amy",
            "home_bin": True,
        }

    sudo = {"/home/amy/.local/bin/sudo": binfile("a" * 64)}
    shadow = ("persistence.homes", "high", "home_bin_shadow")
    # A privilege command's name: high, in every collection, baseline or not.
    assert found(sudo) == [shadow]
    assert found(sudo, sudo) == [shadow]
    assert found(sudo, baseline=False) == [shadow]
    # Another system command's name (pip upgrading itself): medium, on a change.
    assert found({"/home/amy/.local/bin/pip3": binfile("b" * 64)}) == [
        ("persistence.changes", "medium", "home_bin_system")]  # fmt: skip
    # Anything else there: one low finding.
    assert found({"/home/amy/.local/bin/black": binfile("c" * 64),
                  "/home/amy/bin/mytool": binfile("d" * 64)}) == [
        ("persistence.changes", "low", "home_bin")]  # fmt: skip
    # The system's names not known whole: medium, never "named like nothing"; a privilege
    # command's name is high whatever they hold.
    for commands in ({"names": [], "truncated": True}, {"names": ["ls"], "truncated": True}):
        assert found({"/home/amy/.local/bin/pip3": binfile("e" * 64)}, commands=commands) == [
            ("persistence.changes", "medium", "home_bin_unchecked")]  # fmt: skip
        assert found(sudo, commands=commands) == [shadow]
    # kubectl isn't the system's, but its name is a credential tool's: high all the same.
    assert found({"/home/amy/bin/kubectl": binfile("f" * 64)}) == [
        ("persistence.homes", "high", "home_bin_shadow")]  # fmt: skip
    # Only a link to the system's own command of that name: not a takeover.
    same = dict(binfile("a" * 64), type="l", resolved="/usr/bin/ls")
    assert found({"/home/amy/bin/ls": same}) == [("persistence.changes", "low", "home_bin")]


def test_an_assessment_lists_every_foreign_package_with_its_version(home):
    from test_snapshot import rec

    _, store, identity, config = home
    yay = rec("software", "package", name="yay", version="12.5-1", arch="x86_64",
              manager="pacman", installed=10, built=5, validation="none", reason=0)  # fmt: skip
    pam = rec("software", "package", name="pam", version="1.7.3-1", arch="x86_64",
              manager="pacman", installed=10, built=5, validation="pgp", reason=0)  # fmt: skip
    add_bundle(home, "b1", 0, host_records(extra=[yay, pam]))
    coverage = analyze(store, "web01", identity, config.recipients)["coverage"]
    assert coverage["foreign_packages"] == [
        {"package": "yay", "arch": "x86_64", "version": "12.5-1"}
    ]
    assert any(g.startswith("checked on the machine only: 1 package") for g in coverage["gaps"])


def test_a_linked_start_up_file_s_target_is_judged_once_hashed():
    from checker.checks import Context, run_checks

    path = "/home/amy/.config/hypr/autostart.lua"
    link = {"type": "l", "link_target": "/home/amy/dotfiles/autostart.lua", "mode": "0777",
            "home": "/home/amy", "startup_dir": ".config/hypr", "record": "file"}  # fmt: skip
    hashed = {**link, "resolved": "/home/amy/dotfiles/autostart.lua"}

    def bands(before_item, after_item):
        before, after = snap(startup={path: before_item}), snap(startup={path: after_item})
        context = Context(
            host="h", bundle_id="b", events=[], snapshot=after, baseline_id="a",
            since_baseline=compare(before, after), baseline_snapshot=before,
        )  # fmt: skip
        findings, _ = run_checks(context)
        return [f.band for f in findings if f.check == "persistence.changes"]

    # The file it leads to edited: a change.
    assert bands({**hashed, "target_sha256": "a" * 64}, {**hashed, "target_sha256": "b" * 64}) == [
        "medium"
    ]
    # A baseline whose collector didn't follow it: the first hash isn't a change.
    assert bands(link, {**hashed, "target_sha256": "b" * 64}) == []
    # Followed then and not hashed (refused, say): judged.
    assert bands({**hashed, "hash_skipped": "x"}, {**hashed, "target_sha256": "b" * 64}) == [
        "medium"
    ]


def test_systemd_s_places_are_judged_new_only_once_read():
    from checker.checks import Context, run_checks
    from checker.checks.persistence import NEW_UNIT_PLACES

    old = {"dirs": [".config/systemd/user"], "system": ["/etc/systemd/system", "/etc/systemd/user"]}
    now = {k: old[k] + NEW_UNIT_PLACES[k] for k in old}

    def found(path, then=None, ctime="2026-11-01T00:00:00+00:00", scope=now):
        before, home = snap(systemd={}), path.startswith("/home/")
        if then is not None:  # None: a baseline from before the scope record
            before.live["systemd_scope"] = then
        item = {"sha256": "a" * 64, "mode": "0644", "type": "-", "ctime": ctime,
                **({"home": "/home/amy"} if home else {})}  # fmt: skip
        after = snap(systemd={path: item})
        if scope is not None:
            after.live["systemd_scope"] = scope
        context = Context(
            host="h", bundle_id="b", events=[], snapshot=after, baseline_id="a",
            since_baseline=compare(before, after), baseline_snapshot=before,
            baseline_time="2026-11-20T00:00:00+00:00",
        )  # fmt: skip
        findings, _ = run_checks(context)
        said = any("didn't look for" in g for g in context.gaps)
        return [f.band for f in findings if f.check == "persistence.changes"], said

    late = "2026-11-21T00:00:00+00:00"
    for path in (
        "/etc/systemd/system.attached/evil.service",
        "/usr/lib/systemd/system-environment-generators/10-arch",
        "/usr/lib/systemd/system.conf",
        "/etc/xdg/systemd/user",  # the link itself, on the RHEL family and Arch
        "/home/amy/.config/systemd/user.attached/evil.service",
    ):
        # Not read at the baseline: there before it, as far as is known, and said so.
        assert found(path) == found(path, then=old) == ([], True), path
        # Changed after the baseline, or read then too: new.
        assert found(path, ctime=late) == (["medium"], False), path
        assert found(path, then=now) == (["medium"], False), path
    # A folder there reached through a link: its files are listed elsewhere, so no scope has them.
    assert found("/opt/units/evil.service", then=old) == (["medium"], False)
    for path in ("/etc/systemd/system/a.service", "/home/amy/.config/systemd/user/a.service"):
        assert found(path) == found(path, then=old) == (["medium"], False), path
        assert found(path, scope=None) == (["medium"], False), path


def test_boot_settings_and_followed_links_are_judged_new_only_once_read():
    from checker.checks import Context, run_checks
    from checker.checks.persistence import NEW_UNIT_PLACES

    now = {"dirs": [], "system": ["/etc/systemd/system", *NEW_UNIT_PLACES["system"]], "links": True}
    early, late = "2026-11-01T00:00:00+00:00", "2026-11-21T00:00:00+00:00"
    stock, evil = "/usr/lib/tmpfiles.d/systemd.conf", "/usr/lib/tmpfiles.d/evil.conf"
    whole = {"paths": [evil], "complete": True}

    def found(
        path,
        then=None,
        ctime=early,
        unowned=whole,
        before=None,
        updated=False,
        official=None,
        **fields,
    ):
        old, new = snap(systemd={path: before} if before else {}), None
        item = {"sha256": "a" * 64, "mode": "0644", "type": "-", "ctime": ctime, **fields}
        new = snap(systemd={path: item})
        if then is not None:
            old.live["systemd_scope"] = then
        new.live.update(systemd_scope=now, unowned_boot_files=unowned)
        context = Context(
            host="h", bundle_id="b", events=[], snapshot=new, baseline_id="a",
            since_baseline=compare(old, new), baseline_snapshot=old,
            baseline_time="2026-11-20T00:00:00+00:00",
            official={"config_files": {path: official}} if official else None,
        )  # fmt: skip
        with pytest.MonkeyPatch.context() as patched:
            patched.setattr("checker.checks.persistence._installing", lambda _: updated)
            findings, _ = run_checks(context)
        bands = [f.band for f in findings if f.check == "persistence.changes"]
        return bands, " ".join(g for g in context.gaps if "didn't look for" in g)

    # A package's, by the server's records: counted, but one changed since the baseline only if
    # packages were updated (a line in dpkg's lists claims a file). One nobody owns: judged if
    # it's late, else named.
    assert found(stock, ctime=late)[0] == ["medium"]
    below = "/usr/lib/tmpfiles.d/sub/x.conf"  # not listed by the collector: not known
    assert found(below, ctime=late, updated=True)[0] == ["low"] and below in found(below)[1]
    for ctime, updated in ((early, False), (early, True), (late, True)):
        bands, said = found(stock, ctime=ctime, updated=updated)
        assert bands == [] and said.startswith("1 more") and stock not in said
    for updated in (False, True):  # an update doesn't explain a file no package owns
        assert found(evil, ctime=late, updated=updated)[0] == ["medium"]
        assert found(evil, then=now, updated=updated)[0] == ["medium"]
    assert evil in found(evil)[1]
    for unknown in ({"paths": [], "complete": False}, None):
        assert found(stock, ctime=late, unowned=unknown)[0] == ["medium"]
        assert stock in found(stock, unowned=unknown)[1]
    # Not outside those folders, and not once the baseline has them.
    assert found("/etc/modprobe.d/x.conf", ctime=late)[0] == ["medium"]
    assert found(stock, then=now)[0] == ["medium"]
    # /run's list of this kernel's devices, new or changed.
    nodes = "/run/tmpfiles.d/static-nodes.conf"
    was = {"sha256": "b" * 64, "mode": "0644", "type": "-"}
    assert (
        found(nodes, devices_only=True) == found(nodes, before=was, devices_only=True) == ([], "")
    )
    assert found(nodes, devices_only=False, ctime=late)[0] == ["medium"]
    assert found(nodes, before={**was, "devices_only": True}, devices_only=False)[0] == ["medium"]
    # A drop-in behind a linked folder.
    link = {"reached_from": "/etc/systemd/system/sshd.service.d"}
    assert found("/opt/over/x.conf", **link)[0] == []
    assert found("/opt/over/x.conf", ctime=late, **link)[0] == ["medium"]
    assert found("/opt/over/x.conf", then=now, **link)[0] == ["medium"]
    # The unit a link leads to: its first hash is no change, a later one is.
    unit = {"type": "l", "link_target": "/opt/a.service", "record": "file"}
    first = {**unit, "resolved": "/opt/a.service", "target_sha256": "b" * 64, "sha256": None}
    path = "/etc/systemd/system/a.service"
    linked = {**unit, "sha256": None, "mode": "0644"}
    bands, said = found(path, before=linked, target_ctime=early, **first)
    assert bands == [] and path in said
    for since in (late, None):  # edited after the baseline, or not known
        assert found(path, before=linked, target_ctime=since, **first)[0] == ["medium"]
    was = {**first, "mode": "0644", "target_sha256": "c" * 64}
    assert found(path, before=was, **first)[0] == ["medium"]
    # A new link to a file edited since the baseline, in a place first read now; the same for a
    # link in a linked folder.
    new = "/etc/tmpfiles.d/x.conf"
    assert found(new, target_ctime=late, **first)[0] == ["medium"]
    assert new in found(new, target_ctime=early, **first)[1]
    assert found("/opt/over/y.conf", target_ctime=late, **first, **link)[0] == ["medium"]
    # A package's own link (podman's generator, netplan's) follows an update; not one out of
    # /usr, or into /usr/local, which no package writes.
    path = "/usr/lib/systemd/system-generators/podman"
    for target, band in (("/usr/libexec/podman/quadlet", "low"), ("/usr/local/x", "medium"),
                         ("/opt/x", "medium")):  # fmt: skip
        to = {**first, "resolved": target}
        was = {**to, "mode": "0644", "target_sha256": "c" * 64}
        assert found(path, before=was, updated=True, **to)[0] == [band]
        assert found(path, before=was, **to)[0] == ["medium"]
        assert found(path, then=now, updated=True, **to)[0] == [band]
    # A file a package owns by the server's records (dracut's services): counted when first read,
    # and all of them in one low finding when packages were updated.
    known = {"paths": ["/usr/libexec/nobody"], "complete": True,
             "linked": ["/usr/libexec/podman/quadlet"],
             "linked_unowned": ["/usr/libexec/nobody"]}  # fmt: skip
    to = {**first, "resolved": "/usr/libexec/podman/quadlet"}
    was = {**to, "mode": "0644", "target_sha256": "c" * 64}
    bands, said = found(path, before=linked, target_ctime=early, unowned=known, **to)
    assert bands == [] and said.startswith("1 more") and path not in said
    assert found(path, before=was, updated=True, unowned=known, **to)[0] == ["low"]
    assert found(path, before=was, unowned=known, **to)[0] == ["medium"]
    for unknown in ({**known, "linked": []}, {**known, "complete": False}):
        assert path in found(path, before=linked, target_ctime=early, unowned=unknown, **to)[1]
    never = "/usr/libexec/never-looked-up"  # as what a home's link leads to
    assert never not in str(known)
    home, was = "/home/jch/.config/systemd/user/a.service", {**was, "resolved": never}
    assert found(home, before=was, unowned=known, **{**to, "resolved": never})[0] == ["medium"]
    assert path in found(path, before=linked, target_ctime=early, unowned=known,
                         **{**to, "resolved": never})[1]  # fmt: skip
    to["resolved"] = "/usr/libexec/nobody"
    assert path in found(path, before=linked, target_ctime=early, unowned=known, **to)[1]
    # One the collector looked up and no package owns: no update brought its change.
    was = {**to, "mode": "0644", "target_sha256": "c" * 64}
    assert found(path, before=was, updated=True, unowned=known, **to)[0] == ["medium"]
    # The link says the same and leads elsewhere, to another package's file even: a link on the
    # way there was moved. A baseline whose collector followed links has nothing to look at first.
    to = {**unit, "resolved": "/usr/libexec/podman/quadlet"}
    was = {**to, "mode": "0644", "resolved": "/usr/libexec/other", "target_sha256": "c" * 64}
    for digest in ({"target_sha256": "b" * 64}, {}):
        assert found(path, before=was, updated=True, unowned=known, **to, **digest)[0] == ["medium"]
    inside = {"sha256": None, "mode": "0644", "type": "l", "link_target": "/opt/l",
              "record": "file"}  # fmt: skip
    was = {**inside, "resolved": "/usr/lib/systemd/system/good.service"}
    to = {**inside, "resolved": "/usr/lib/systemd/system/debug-shell.service"}
    unit_path = "/etc/systemd/system/a.service"
    assert found(unit_path, before=was, then=now, **to)[0] == ["medium"]
    assert found(unit_path, before={**inside}, **to)[0] == []  # an older one didn't say
    to = {**inside, "resolved": "/opt/evil.service", "target_sha256": "b" * 64}
    for old in (was, {**inside, "resolved": "/dev/null"}, inside):
        assert found(unit_path, before=old, then=now, target_ctime=early, **to)[0] == ["medium"]
    # A file that isn't hashed (a second name, its size, its name): its change time tells.
    for why in ("larger than 8388608 bytes", "is named like a shell history"):
        file = {"sha256": None, "mode": "0644", "type": "-", "hash_skipped": why}
        was = {**file, "ctime": early}
        assert found(unit_path, before=was, ctime=late, **file)[0] == ["medium"], why
    # A link's own dates are nothing, nor are those of a folder it leads to.
    for why in ("[Errno 2] No such file or directory", "not a regular file"):
        link = {**inside, "resolved": "/opt/x", "hash_skipped": why}
        assert found(unit_path, before={**link, "ctime": early}, ctime=late, **link)[0] == [], why
    skipped = {"hash_skipped": "is hard-linked, so it could be a protected file"}
    path, plain = "/etc/systemd/system/a.service", {"sha256": None, "mode": "0644", "type": "-"}
    was = {**plain, **skipped, "ctime": early}
    assert found(path, before=was, ctime=late, **{**plain, **skipped})[0] == ["medium"]
    assert found(path, before=was, ctime=early, **{**plain, **skipped})[0] == []
    was = {**plain, "ctime": early, "sha256": "a" * 64}  # hashed: its dates alone are nothing
    assert found(path, before=was, ctime=late)[0] == []
    to = {**unit, **skipped, "resolved": "/opt/a.service", "sha256": None}
    was = {**to, "mode": "0644", "target_ctime": early}
    assert found(path, before=was, target_ctime=late, **to)[0] == ["medium"]
    assert found(path, before=was, target_ctime=early, **to)[0] == []
    bands, said = found(path, before=linked, target_ctime=early, **to)
    assert bands == [] and path in said
    assert found(path, before=linked, target_ctime=late, **to)[0] == ["medium"]
    # One no package owns, changed while packages were updated.
    was = {"sha256": "b" * 64, "mode": "0644", "type": "-"}
    assert found(evil, before=was, updated=True)[0] == ["medium"]
    assert found(stock, before=was, updated=True)[0] == ["low"]
    path = "/usr/lib/systemd/system-generators/podman"
    # The signed package vouches for where its link points, never for that file.
    signed = {
        "outcome": "matched", "older_than_seen": False, "older_than_baseline": False,
        "baseline_was_package": True, "baseline_lacked": True, "publisher": "ubuntu",
        "package": "kmod", "link_target": "../modules",
    }  # fmt: skip
    path, plain = "/etc/modules-load.d/modules.conf", {**unit, "link_target": "../modules"}
    to = {**plain, "resolved": "/etc/modules", "target_sha256": "b" * 64, "sha256": None}
    was = {**to, "mode": "0644", "target_sha256": "c" * 64}
    as_signed = {"updated": True, "official": signed}
    assert found(path, before=was, **as_signed, **to)[0] == ["medium"]
    assert found(path, ctime=late, target_ctime=late, **as_signed, **to)[0] == ["medium"]
    # Nor for one with a second name, whose change time is all that tells.
    unread = {**plain, **skipped, "resolved": "/etc/modules", "sha256": None}
    was = {**unread, "mode": "0644", "target_ctime": early}
    assert found(path, before=was, target_ctime=late, **as_signed, **unread)[0] == ["medium"]
    # An update that only remade the link: the file there, as old as the baseline, is named.
    remade = {"ctime": late, "target_ctime": early}
    named = f"/etc/modules (through {path})"
    bands, said = found(path, **remade, **as_signed, **to)
    assert bands == [] and named in said
    # With no result of package checking too, or no version to compare, but only systemd's own link,
    # and not against what the check found.
    for result in (None, {**signed, "outcome": "not_checked"},
                   {**signed, "older_than_baseline": None}):  # fmt: skip
        bands, said = found(path, **remade, official=result, **to)
        assert bands == [] and named in said
    for result in ({**signed, "outcome": "differs"}, {**signed, "outcome": "owner_differs"},
                   {**signed, "older_than_baseline": True},
                   {**signed, "outcome": "not_checked", "older_than_seen": True}):  # fmt: skip
        assert found(path, **remade, official=result, **to)[0] == ["medium"], result
    # The same for its link to the folder of users' units, which has no file to go by.
    units = {"type": "l", "link_target": "../../systemd/user", "resolved": "/etc/systemd/user",
             "sha256": None, "ctime": late}  # fmt: skip
    own = {**signed, "package": "systemd", "link_target": "../../systemd/user"}
    for outcome, bands in (("not_checked", []), ("differs", ["medium"]), ("absent", ["medium"]),
                           ("owner_differs", ["medium"])):  # fmt: skip
        result = {**own, "outcome": outcome}
        assert found("/etc/xdg/systemd/user", official=result, **units)[0] == bands, outcome
    for other in ({"resolved": "/opt/a"}, {"link_target": "/home/amy/m"}):
        assert found(path, **remade, **{**to, **other})[0] == ["medium"], other
    assert found(path, then=now, ctime=late, target_ctime=early, **as_signed, **to)[0] == ["medium"]
    was = {**plain, "mode": "0644", "link_target": "/usr/lib/b", "sha256": None}
    assert found(path, before=was, **as_signed, **{**plain, "sha256": None})[0] == ["low"]


def test_linked_files_an_update_changed_are_one_finding():
    """dracut's services on the RHEL family: a dozen links, one update."""
    from checker.checks import Context, run_checks

    folder, targets = "/etc/systemd/system", ["/usr/lib/dracut/a.service", "/usr/lib/dracut/b"]

    def links(digest):
        return {
            f"{folder}/{n}.service": {
                "type": "l", "mode": "0777", "link_target": target, "resolved": target,
                "target_sha256": digest * 64, "target_ctime": "2026-11-21T00:00:00+00:00",
            } for n, target in enumerate(targets)
        }  # fmt: skip

    old, new = snap(systemd=links("a")), snap(systemd=links("b"))
    new.live["unowned_boot_files"] = {
        "paths": [], "complete": True, "linked": targets, "linked_unowned": [],
    }  # fmt: skip
    context = Context(
        host="h", bundle_id="b", events=[], snapshot=new, baseline_id="a",
        since_baseline=compare(old, new), baseline_snapshot=old,
        baseline_time="2026-11-20T00:00:00+00:00",
    )  # fmt: skip
    with pytest.MonkeyPatch.context() as patched:
        patched.setattr("checker.checks.persistence._installing", lambda _: True)
        [found] = [f for f in run_checks(context)[0] if f.check == "persistence.changes"]
    assert found.band == "low" and found.summary.startswith("2 link(s)")
    assert len(found.evidence) == 2


def test_a_link_moved_as_a_packaged_unit_became_an_alias_is_medium():
    """Also with packages updated: nothing here says that an update made the alias."""
    from checker.checks import Context, run_checks

    a, b = "/usr/lib/systemd/system/a.service", "/usr/lib/systemd/system/b.service"
    wants = "/etc/systemd/system/multi-user.target.wants/a.service"
    file = {"type": "-", "mode": "0644", "sha256": "a" * 64}
    alias = {"type": "l", "mode": "0777", "link_target": "b.service", "resolved": b}
    link = {"type": "l", "mode": "0777", "link_target": a, "resolved": a}

    def bands(old, new, updated):
        old, new = snap(systemd=old), snap(systemd=new)
        context = Context(
            host="h", bundle_id="b", events=[], snapshot=new, baseline_id="a",
            since_baseline=compare(old, new), baseline_snapshot=old,
            baseline_time="2026-11-20T00:00:00+00:00",
        )  # fmt: skip
        with pytest.MonkeyPatch.context() as patched:
            patched.setattr("checker.checks.persistence._installing", lambda _: updated)
            found = [f for f in run_checks(context)[0] if f.check == "persistence.changes"]
        return {f.entities[0].removeprefix("path:"): f.band for f in found}

    was, now = {a: file, wants: link}, {a: alias, wants: {**link, "resolved": b}}
    assert bands(was, now, True) == {a: "low", wants: "medium"}
    assert bands(was, now, False) == {a: "medium", wants: "medium"}


def test_the_loader_s_file_is_high_whatever_its_link_leads_to():
    from checker.checks import Context, run_checks

    preload, target = "/etc/ld.so.preload", "/usr/lib/x"
    link = {"type": "l", "mode": "0777", "link_target": "/opt/cur/x", "record": "config_link"}
    unread = {
        **link, "resolved": target, "target_ctime": "2026-11-19T00:00:00+00:00",
        "hash_skipped": "is hard-linked",
    }  # fmt: skip
    later = "2026-11-21T00:00:00+00:00"
    sent = {"type": "-", "mode": "0644", "content_sha256": "a" * 64}
    for old, new, where in (
        ({preload: {**link, "resolved": "/opt/a"}}, {preload: {**link, "resolved": "/opt/b"}}, 0),
        ({preload: unread}, {preload: {**unread, "target_ctime": later}}, 0),
        (
            {preload: {**link, "resolved": target}, target: sent},
            {
                preload: {**link, "resolved": target},
                target: {**sent, "content_sha256": "b" * 64},
            },
            1,
        ),
    ):
        old, new = snap(startup=old), snap(startup=new)
        for one in (old, new):
            one.live["home_startup_scope"] = {"files": [], "dirs": [], "links": True}
        new.live["unowned_boot_files"] = {
            "paths": [], "complete": True, "linked": [], "linked_unowned": [target],
        }  # fmt: skip
        context = Context(
            host="h", bundle_id="b", events=[], snapshot=new, baseline_id="a",
            since_baseline=compare(old, new), baseline_snapshot=old,
            baseline_time="2026-11-20T00:00:00+00:00",
        )  # fmt: skip
        with pytest.MonkeyPatch.context() as patched:
            patched.setattr("checker.checks.persistence._installing", lambda _: True)
            [found] = [f for f in run_checks(context)[0] if f.check == "persistence.changes"]
        assert (found.band, found.entities) == ("high", [f"path:{(preload, target)[where]}"])


def test_an_unread_start_up_link_s_target_against_an_older_baseline():
    """0.3.11 didn't send when the file behind ~/.bashrc's link changed."""
    from checker.checks import Context, run_checks

    path, then = "/home/jch/.bashrc", "2026-11-20T00:00:00+00:00"
    link = {
        "type": "l", "mode": "0777", "record": "file", "resolved": "/home/jch/d/rc",
        "link_target": "d/rc", "hash_skipped": "is hard-linked, so it could be a protected file",
    }  # fmt: skip
    for when, bands in (("2026-11-01", []), ("2026-11-21", ["medium"])):
        old = snap(startup={path: link})
        new = snap(startup={path: {**link, "target_ctime": f"{when}T00:00:00+00:00"}})
        context = Context(
            host="h", bundle_id="b", events=[], snapshot=new, baseline_id="a",
            since_baseline=compare(old, new), baseline_snapshot=old, baseline_time=then,
        )  # fmt: skip
        found = [f.band for f in run_checks(context)[0] if f.check == "persistence.changes"]
        assert found == bands
        assert any(path in gap for gap in context.gaps) is (not bands)


def test_links_out_of_the_cron_start_up_and_hook_folders():
    from checker.checks import Context, run_checks

    early, late = "2026-11-01T00:00:00+00:00", "2026-11-21T00:00:00+00:00"
    link = {"type": "l", "mode": "0777", "record": "file", "link_target": "/opt/a"}
    hashed = {**link, "resolved": "/opt/a", "target_sha256": "a" * 64, "target_ctime": early}
    edited = {**hashed, "target_sha256": "b" * 64, "target_ctime": late}
    packaged = {"resolved": "/usr/share/a"}
    places = {"cron": "/etc/cron.daily/a", "startup": "/etc/profile.d/a.sh",
              "hooks": "/etc/apt/apt.conf.d/a"}  # fmt: skip

    def found(section, old, new, updated=False):
        path = places[section]
        old, new = snap(**{section: {path: old}}), snap(**{section: {path: new}})
        new.live["unowned_boot_files"] = {
            "paths": [], "complete": True, "linked": ["/usr/share/a"], "linked_unowned": [],
        }  # fmt: skip
        context = Context(
            host="h", bundle_id="b", events=[], snapshot=new, baseline_id="a",
            since_baseline=compare(old, new), baseline_snapshot=old,
            baseline_time="2026-11-20T00:00:00+00:00",
        )  # fmt: skip
        with pytest.MonkeyPatch.context() as patched:
            patched.setattr("checker.checks.persistence._installing", lambda _: updated)
            findings = [f for f in run_checks(context)[0] if f.check == "persistence.changes"]
        return [(f.band, f.variant) for f in findings], any(path in gap for gap in context.gaps)

    for section in places:
        medium = ([("medium", section)], False)
        assert found(section, hashed, edited) == medium
        assert found(section, hashed, edited, updated=True) == medium  # /opt: no package's
        # 0.3.11 recorded the link alone: changed since, a finding; else named.
        assert found(section, link, edited) == medium
        assert found(section, link, hashed) == ([], True)
        # An update of the package that owns it.
        old, new = {**hashed, **packaged}, {**edited, **packaged}
        assert found(section, old, new, updated=True) == ([("low", section)], False)
        assert found(section, old, new) == medium
        # A link on the way moved, to a file that differs, or one that isn't hashed.
        assert found(section, hashed, {**hashed, "resolved": "/opt/b"}) == ([], False)
        assert found(section, old, {**edited, "resolved": "/usr/b"}, updated=True) == medium
        inside = {**link, "resolved": "/etc/init.d/a"}
        assert found(section, inside, {**inside, "resolved": "/etc/init.d/b"}) == medium


def test_the_desktop_s_start_up_places_are_judged_new_only_once_looked_for():
    from checker.checks import Context, run_checks

    now = {
        "files": [".bashrc"], "dirs": [".config/hypr", ".config/uwsm"],
        "system": ["/etc/profile.d", "/usr/share/wayland-sessions", "/etc/greetd"],
    }  # fmt: skip
    older = {"files": [".bashrc"], "dirs": [".config/autostart"]}  # no "system": before A.5c

    def found(path, then=now, ctime="2026-11-01T00:00:00+00:00", home=True, place=None):
        before = snap(startup={})
        if then is not None:  # None: a baseline from before the scope record
            before.live["home_startup_scope"] = then
        item = {"sha256": "a" * 64, "mode": "0644", "type": "-", "ctime": ctime,
                **({"home": "/home/amy"} if home else {}),
                **({"startup_dir": place} if place else {})}  # fmt: skip
        after = snap(startup={path: item})
        after.live["home_startup_scope"] = now
        context = Context(
            host="h", bundle_id="b", events=[], snapshot=after, baseline_id="a",
            since_baseline=compare(before, after), baseline_snapshot=before,
            baseline_time="2026-11-20T00:00:00+00:00",
        )  # fmt: skip
        findings, _ = run_checks(context)
        return [f.band for f in findings if f.check == "persistence.changes"], context.gaps

    # Hyprland's configuration, the session's environment, a display manager's session: medium.
    assert found("/home/amy/.config/hypr/autostart.lua")[0] == ["medium"]
    assert found("/home/amy/.config/hypr/hyprsunset.conf")[0] == ["medium"]
    assert found("/home/amy/.config/uwsm/env")[0] == ["medium"]
    assert found("/usr/share/wayland-sessions/evil.desktop", home=False)[0] == ["medium"]
    assert found("/etc/greetd/config.toml", home=False)[0] == ["medium"]
    # Omarchy's backups: nothing, found under ~/.config/hypr wherever it leads (a dotfiles link).
    hypr = ".config/hypr"
    assert found("/home/amy/.config/hypr/hyprland.lua.bak.1793220217", place=hypr)[0] == []
    assert found("/home/amy/dotfiles/hyprland/monitors.lua.bak.1788644632", place=hypr)[0] == []
    # A ".bak" name elsewhere runs all the same (bash sources every file in ~/.bashrc.d), in a
    # home named hypr too.
    assert found("/home/amy/.bashrc.d/prompt.conf.bak", place=".bashrc.d")[0] == ["medium"]
    assert found("/home/hypr/.bashrc.d/prompt.conf.bak", place=".bashrc.d")[0] == ["medium"]
    # A baseline from before the scope record: Hyprland's files there aren't new either.
    bands, gaps = found("/home/amy/.config/hypr/hyprland.lua", then=None)
    assert bands == [] and any("didn't look for" in g for g in gaps)
    # A script the configuration runs, or a file another one loads: judged.
    assert found("/home/amy/.config/hypr/scripts/start.sh", place=hypr)[0] == ["medium"]
    assert found("/home/amy/.config/hypr/lua.bak.d/x.lua", place=hypr)[0] == ["medium"]
    # Where Omarchy's Lua finds a module first, and what it loads whole.
    now["dirs"] += [".local/state/hypr", ".local/state/omarchy/toggles/hypr"]
    assert found("/home/amy/.local/state/hypr/autostart.lua")[0] == ["medium"]
    assert found("/home/amy/.local/state/omarchy/toggles/hypr/evil.lua")[0] == ["medium"]
    # Omarchy's hooks: a hook runs; an example (.sample) doesn't.
    now["dirs"] += [".config/omarchy/hooks"]
    assert found("/home/amy/.config/omarchy/hooks/post-boot.d/evil")[0] == ["medium"]
    assert found("/home/amy/.config/omarchy/hooks/post-update")[0] == ["medium"]
    hooks = ".config/omarchy/hooks"
    assert found("/home/amy/.config/omarchy/hooks/post-boot.d/weather.sample", place=hooks)[0] == []
    assert found("/home/amy/dotfiles/hooks/post-boot.d/weather.sample", place=hooks)[0] == []
    assert found("/home/amy/.config/omarchy/hooks/post-boot.d/x.sample", place=".bashrc.d")[0] == [
        "medium"
    ]
    # A baseline from before these were read: not judged new, said so; changed since: judged.
    for path, home in (("/home/amy/.config/hypr/hyprland.lua", True),
                       ("/usr/share/wayland-sessions/hyprland.desktop", False)):  # fmt: skip
        bands, gaps = found(path, then=older, home=home)
        assert bands == [] and any("didn't look for" in g for g in gaps)
        assert found(path, then=older, home=home, ctime="2026-11-25T00:00:00+00:00")[0] == [
            "medium"
        ]
    # A system place read before A.5c is still judged against an older baseline.
    assert found("/etc/profile.d/evil.sh", then=older, home=False)[0] == ["medium"]
