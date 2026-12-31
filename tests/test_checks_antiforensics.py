"""Anti-forensics checks (PR 2.5, DESIGN.md §8.10)."""

from dataclasses import replace
from datetime import timedelta

import pytest
from test_checks import T0, ev, of
from test_checks_live import proc, snap

from checker.checks import Context, antiforensics, run_checks
from checker.snapshot import compare

PREVIOUS = (T0 - timedelta(days=1)).isoformat()


def run(events=(), snapshot=None, baseline=None, previous=None):
    snapshot = snapshot or snap()
    context = Context(
        host="web01",
        bundle_id="b2",
        events=list(events),
        snapshot=snapshot,
        baseline_id="b0" if baseline else None,
        since_baseline=compare(baseline, snapshot) if baseline else None,
        since_previous=compare(previous, snapshot) if previous else None,
        previous_time=PREVIOUS if previous else None,
        previous_snapshot=previous,
    )
    findings, ran = run_checks(context)
    assert not [r for r in ran if r["status"].startswith("failed")], ran
    return findings


def logs(*files):
    return {"log_files": [{"type": "f", **f} for f in files], "processes": [], "sockets": []}


def test_a_key_log_truncated_or_deleted():
    before = snap(
        logs(
            {"path": "/var/log/wtmp", "size": 9000, "inode": 1},
            {"path": "/var/log/auth.log", "size": 5000, "inode": 2},
            {"path": "/var/log/app.log", "size": 800, "inode": 3},
        )
    )
    after = snap(
        logs(
            {"path": "/var/log/wtmp", "size": 384, "inode": 1},
            {"path": "/var/log/app.log", "size": 100, "inode": 3},
        )
    )
    found = {
        f.summary.split(":")[0]: f for f in of(run([], after, previous=before), "logs.cleared")
    }
    assert found["/var/log/wtmp"].band == "high" and found["/var/log/wtmp"].variant == "truncated"
    assert found["/var/log/auth.log"].variant == "deleted"
    assert found["/var/log/app.log"].band == "medium"


def test_rotation_is_not_clearing():
    later = (T0 + timedelta(hours=1)).timestamp()
    before = snap(
        logs(
            {"path": "/var/log/auth.log", "size": 5000, "inode": 2},
            {"path": "/var/log/app.log", "size": 800, "inode": 3},
        )
    )
    after = snap(
        logs(
            {"path": "/var/log/auth.log", "size": 10, "inode": 9},  # new file
            {"path": "/var/log/auth.log.1", "size": 5000, "inode": 2, "mtime": later},
            {"path": "/var/log/app.log", "size": 0, "inode": 3},  # copytruncate
            {"path": "/var/log/app.log.1", "size": 800, "inode": 7, "mtime": later},
        )
    )
    assert of(run([], after, previous=before), "logs.cleared") == []


APRIL = T0.timestamp() - 30 * 86400
CHANGED = (T0 - timedelta(hours=1)).timestamp()
SINCE = (T0 + timedelta(hours=9)).timestamp()


def cleared(old, new, *others, earlier=()):
    before = snap(logs(old, *earlier))
    after = snap(logs(*([new] if new else []), *others))
    return [(f.variant, f.band) for f in of(run([], after, previous=before), "logs.cleared")]


def test_a_new_log_given_the_old_ones_inode_number_is_not_truncated():
    # apt deletes and writes eipp.log.xz again: another file, the same number.
    eipp = {"path": "/var/log/apt/eipp.log.xz", "inode": 3}
    old, new = {**eipp, "size": 32024}, {**eipp, "size": 31712}
    assert cleared({**old, "created": APRIL}, {**new, "created": SINCE}) == []
    # The previous collection, from an older version, didn't read it.
    assert cleared({**old, "ctime": CHANGED}, {**new, "created": SINCE}) == []
    # Rotated twice: .1 was compressed and deleted, and the new log got its number.
    log = {"path": "/var/log/nginx/app.error.log", "inode": 5}
    copies = (
        {"path": "/var/log/nginx/app.error.log.1", "size": 426, "inode": 6, "mtime": SINCE},
        {"path": "/var/log/nginx/app.error.log.2.gz", "size": 275, "inode": 7, "mtime": SINCE},
    )
    old, new = {**log, "size": 634, "created": APRIL}, {**log, "size": 0, "created": SINCE}
    assert cleared(old, new, *copies) == []


def test_a_log_really_cut_short_is_still_truncated():
    log = {"path": "/var/log/app.log", "inode": 3}
    old, new = {**log, "size": 800}, {**log, "size": 0}
    truncated = [("truncated", "medium")]
    assert cleared({**old, "created": APRIL}, {**new, "created": APRIL}) == truncated
    # Only one of the two says, and the old log was changed after that, or doesn't say when.
    assert cleared({**old, "ctime": CHANGED}, {**new, "created": APRIL}) == truncated
    assert cleared({**old, "ctime": CHANGED}, {**new, "created": CHANGED}) == truncated
    assert cleared(old, {**new, "created": SINCE}) == truncated
    # Unknown: read as the same file.
    for unknown in ({}, {"created": None}):
        assert cleared({**old, "created": APRIL}, {**new, **unknown}) == truncated
        assert cleared({**old, "ctime": CHANGED}, {**new, **unknown}) == truncated


def test_a_creation_time_that_is_no_number_is_refused():
    from checker.record_shapes import misshapen

    for bad in ("tomorrow", True, float("nan"), float("inf"), [1]):
        assert misshapen("logging_state", "log_file", {"path": "/var/log/a", "created": bad}), bad
    for good in (None, 1, 1.5):
        data = {"path": "/var/log/a", "created": good, "ctime": 2.5}
        assert not misshapen("logging_state", "log_file", data)


def test_a_key_log_made_anew_with_its_old_inode_number_is_replaced():
    log = {"path": "/var/log/auth.log", "inode": 2}
    old = {**log, "size": 5000, "created": APRIL}
    assert cleared(old, {**log, "size": 0, "created": SINCE}) == [("replaced", "high")]
    # The same where the previous collection, from an older version, didn't read it.
    older = {**log, "size": 5000, "ctime": CHANGED}
    assert cleared(older, {**log, "size": 0, "created": SINCE}) == [("replaced", "high")]
    # Even where the new one has grown past it.
    assert cleared(old, {**log, "size": 6000, "created": SINCE}) == [("replaced", "high")]
    assert cleared(old, {**log, "size": 6000, "created": APRIL}) == []


def test_a_rotated_copy_holds_the_old_log_only_as_the_same_file_whole():
    log = {"path": "/var/log/auth.log"}
    old = {**log, "inode": 2, "size": 5000, "created": APRIL, "ctime": CHANGED}
    new = {**log, "inode": 9, "size": 0, "created": SINCE}
    copy = {"path": "/var/log/auth.log.1", "inode": 2, "mtime": SINCE}
    lost = [("replaced", "high")]
    assert cleared(old, new, {**copy, "size": 5200, "created": APRIL}) == []  # renamed
    assert cleared(old, new, {**copy, "size": 5200}) == []  # no creation time: its number
    assert cleared(old, new, {**copy, "size": 0, "created": SINCE}) == lost  # another file
    assert cleared(old, new, {**copy, "size": 0, "created": APRIL}) == lost  # emptied
    assert cleared(old, new, {**copy, "size": 0}) == lost


def test_a_rotated_copy_that_was_already_there_holds_nothing():
    log = {"path": "/var/log/auth.log"}
    old = {**log, "inode": 2, "size": 5000, "mtime": CHANGED, "ctime": CHANGED}
    week = {"path": "/var/log/auth.log.1", "inode": 3, "size": 90000, "mtime": APRIL}
    touched = {**week, "mtime": SINCE, "ctime": SINCE}
    renamed = {**touched, "path": "/var/log/auth.log.2"}
    packed = {**touched, "path": "/var/log/auth.log.2.gz"}
    for created in ({}, {"created": APRIL}):
        was = {**old, **created}
        before = [{**week, **created, "ctime": APRIL}]
        for copy in (week, touched, renamed, packed):
            there = {**copy, **created}
            emptied = {**was, "size": 0, "mtime": SINCE, "ctime": SINCE}
            assert cleared(was, emptied, there, earlier=before) == [("truncated", "high")]
            assert cleared(was, None, there, earlier=before) == [("deleted", "high")]
            anew = {**log, "inode": 9, "size": 0, "mtime": SINCE}
            assert cleared(was, anew, there, earlier=before) == [("replaced", "high")]
        # copytruncate: last week's copy moved on, and a new one was made.
        made = {**log, "path": "/var/log/auth.log.1", "inode": 7, "size": 5100, "mtime": SINCE}
        if created:
            made["created"] = SINCE
        assert cleared(was, emptied, made, {**renamed, **created}, earlier=before) == [
            ("truncated", "low")
        ]


def test_a_copy_made_since_explains_only_a_log_cut_short_in_place():
    log = {"path": "/var/log/auth.log"}
    old = {**log, "inode": 2, "size": 5000, "created": APRIL}
    made = {**log, "path": "/var/log/auth.log.1", "inode": 7, "size": 5000, "created": SINCE}
    # copytruncate, or someone doing the same: worth a line, naming the copy (John, 2026-12-22).
    [found] = of(
        run([], snap(logs({**old, "size": 0}, made)), previous=snap(logs(old))), "logs.cleared"
    )
    assert (found.variant, found.band) == ("truncated", "low")
    assert "made since, unverified: /var/log/auth.log.1" in found.summary
    app = {"path": "/var/log/app.log", "inode": 2, "size": 5000, "created": APRIL}
    copy = {**made, "path": "/var/log/app.log.1"}
    assert cleared(app, {**app, "size": 0}, copy) == []  # not a key log
    # A copy that is smaller explains nothing.
    assert cleared(old, {**old, "size": 0}, {**made, "size": 4999}) == [("truncated", "high")]
    # Rotation that puts a new file there, or leaves none, renames the old one.
    assert cleared(old, {**log, "inode": 9, "size": 0, "created": SINCE}, made) == [
        ("replaced", "high")
    ]
    assert cleared(old, None, made) == [("deleted", "high")]


def test_an_empty_key_log_deleted_is_still_reported():
    old = {"path": "/var/log/btmp", "size": 0, "inode": 2, "created": APRIL}
    other = {"path": "/var/log/wtmp", "size": 9, "inode": 3}
    assert cleared(old, None, other) == [("deleted", "high")]


def test_an_empty_key_log_made_anew_lost_nothing():
    log = {"path": "/var/log/btmp", "size": 0}
    old = {**log, "inode": 2, "created": APRIL}
    assert cleared(old, {**log, "inode": 2, "created": SINCE}) == []
    assert cleared(old, {**log, "inode": 5, "created": SINCE}) == []


def test_logging_stopped_outside_a_shutdown():
    events = [
        ev("unit.stopped", 0, what="Security Auditing Service"),
        ev("unit.stopped", 60, what="System Logging Service"),
        ev("system.shutdown", 65, target="Shutdown"),
        ev("unit.stopped", 5, what="nginx"),
    ]
    found = of(run(events), "logs.stopped")
    assert [f.summary.split(" (")[0] for f in found] == ["Security Auditing Service"]


def test_audit_switched_off_and_its_daemon_ended():
    at = int(T0.timestamp())
    records = [
        f"type=CONFIG_CHANGE msg=audit({at}.200:6): op=set audit_enabled=0 old=1 auid=0 res=1",
        f"type=DAEMON_END msg=audit({at}.400:8): op=terminate auid=0 res=success",
    ]
    found = of(run([], snap({"audit_records": records, "processes": []})), "logs.stopped")
    assert sorted(f.variant for f in found) == ["audit_daemon", "audit_rules"]


def test_an_augenrules_reload_and_a_restart_are_routine():
    at = int(T0.timestamp())
    records = (
        [
            f"type=CONFIG_CHANGE msg=audit({at}.1:{n}): auid=0 op=remove_rule key=k{n} res=1"
            for n in range(120)
        ]
        + [
            f"type=CONFIG_CHANGE msg=audit({at + 2}.1:{200 + n}): auid=0 op=add_rule key=k{n} res=1"
            for n in range(120)
        ]
        + [
            f"type=DAEMON_END msg=audit({at + 10}.1:400): op=terminate auid=0 res=success",
            f"type=DAEMON_START msg=audit({at + 12}.1:401): op=start ver=3.1 res=success",
        ]
    )
    assert of(run([], snap({"audit_records": records, "processes": []})), "logs.stopped") == []
    # Removed and never loaded again: one finding, however many rules.
    removed = records[:120]
    [found] = of(run([], snap({"audit_records": removed, "processes": []})), "logs.stopped")
    assert "(120)" in found.title


def test_a_logging_service_restarted_is_not_stopped():
    events = [
        ev("unit.stopped", 0, what="System Logging Service"),
        ev("unit.started", 1, what="System Logging Service"),
    ]
    assert of(run(events), "logs.stopped") == []


def test_journald_storage_and_services_and_agents():
    before = snap(
        logging={
            "journald": {"storage": "persistent"},
            "service: auditd": {"running": True},
            "agent: fail2ban-server": {"running": True},
        }
    )
    after = snap(logging={"journald": {"storage": "none"}})
    found = run([], after, baseline=before)
    assert of(found, "logs.journald_config")[0].band == "high"
    assert [f.variant for f in of(found, "logs.stopped")] == ["not_running"]
    assert of(found, "agent.stopped")[0].summary == "fail2ban-server"


def test_history_switched_off():
    before = snap(shell_history={"/root/.bash_history": {"type": "-", "size": 4000}})
    after = snap(
        shell_history={
            "/root/.bash_history": {"type": "-", "size": 0},
            "/home/eve/.bash_history": {"type": "l", "link_target": "/dev/null"},
        },
        startup={"/etc/profile.d/x.sh": {"disables_history": True}},
    )
    found = {f.variant: f for f in of(run([], after, baseline=before), "history.disabled")}
    assert found["link"].band == "high" and found["startup"].band == "high"
    assert found["emptied"].band == "medium"


def test_selinux_and_apparmor_turned_down():
    at = int(T0.timestamp())
    record = f"type=MAC_STATUS msg=audit({at}.1:9): enforcing=0 old_enforcing=1 auid=0 ses=2"
    before = snap(
        logging={
            "selinux": {"mode": "enforcing", "configured": "enforcing"},
            "apparmor: /usr/sbin/cupsd": {"mode": "enforce"},
            "apparmor: nginx": {"mode": "enforce"},
        }
    )
    after = snap(
        {"audit_records": [record], "processes": []},
        logging={
            "selinux": {"mode": "permissive", "configured": "enforcing"},
            "apparmor: nginx": {"mode": "complain"},
        },
    )
    found = {f.variant: f for f in of(run([], after, baseline=before), "mac.disabled")}
    assert set(found) == {"selinux", "selinux_audit", "apparmor"}
    assert "1 unloaded, 1 no longer enforcing" in found["apparmor"].summary


def test_clock_changes_after_boot_with_and_without_time_sync():
    events = [
        ev("system.boot", 0),
        ev("system.clock_changed", 5),  # minutes after boot: normal
        ev("system.clock_changed", 180),
    ]
    found = of(run(events), "clock.jump")
    assert len(found) == 1 and found[0].band == "medium"
    synced = snap({"processes": [proc(9, "chronyd", exe="/usr/sbin/chronyd")]})
    assert of(run(events, synced), "clock.jump")[0].band == "low"


def test_the_snapshot_flags_history_off_and_reads_logging_state(tmp_path):
    from test_snapshot import host_records, rec, snapshot_of_records, text_source

    records = host_records(
        extra=[
            *text_source(50, "startup", "/etc/profile.d/quiet.sh", "export HISTSIZE=0\n"),
            *text_source(
                51, "logging_state", "/etc/systemd/journald.conf", "[Journal]\nStorage=volatile\n"
            ),
            *text_source(52, "logging_state", "/etc/selinux/config", "SELINUX=permissive\n"),
            rec(
                "logging_state",
                "mac_state",
                selinux="enforcing",
                apparmor={"profiles": {"/usr/sbin/cupsd": "enforce"}},
            ),
            rec("logging_state", "log_file", path="/var/log/wtmp", type="f", size=10, inode=4),
            rec("processes", "process", pid=30, comm="auditd", exe="/usr/sbin/auditd"),
        ]
    )
    snapshot = snapshot_of_records(records, tmp_path)
    assert snapshot.sections["startup"].items["/etc/profile.d/quiet.sh"]["disables_history"]
    logging = snapshot.sections["logging"].items
    assert logging["journald"] == {"storage": "volatile"}
    assert logging["selinux"] == {"mode": "enforcing", "configured": "permissive"}
    assert logging["apparmor: /usr/sbin/cupsd"] == {"mode": "enforce"}
    assert logging["service: auditd"] == {"running": True, "exe": "/usr/sbin/auditd"}
    assert snapshot.live["log_files"][0]["path"] == "/var/log/wtmp"


def test_a_file_merely_named_like_a_rotated_copy_hides_nothing():
    later = (T0 + timedelta(hours=1)).timestamp()
    before = snap(logs({"path": "/var/log/auth.log", "size": 5000, "inode": 2}))
    faked = snap(
        logs(
            {"path": "/var/log/auth.log", "size": 0, "inode": 2},
            {"path": "/var/log/auth.log.1", "size": 0, "inode": 8, "mtime": later},  # touch
        )
    )
    [found] = of(run([], faked, previous=before), "logs.cleared")
    assert found.band == "high" and found.variant == "truncated"
    compressed = snap(
        logs(
            {"path": "/var/log/auth.log", "size": 0, "inode": 2},
            {"path": "/var/log/auth.log.1.gz", "size": 700, "inode": 8, "mtime": later},
        )
    )
    [found] = of(run([], compressed, previous=before), "logs.cleared")
    assert found.band == "medium" and "auth.log.1.gz" in found.summary


def test_a_fake_agent_and_no_process_listing():
    before = snap(
        logging={
            "agent: osqueryd": {"running": True, "exe": "/opt/osquery/bin/osqueryd"},
            "service: auditd": {"running": True, "exe": "/usr/sbin/auditd"},
        }
    )
    after = snap(
        logging={
            "agent: osqueryd": {"running": True, "exe": "/dev/shm/osqueryd"},
            "service: auditd": {"running": True, "exe": "/usr/sbin/auditd"},
        }
    )
    found = run([], after, baseline=before)
    assert [f.variant for f in of(found, "agent.stopped")] == ["moved"]
    unknown = snap(logging={"services": {"known": False}})
    found = run([], unknown, baseline=before)
    assert of(found, "agent.stopped") == [] and of(found, "logs.stopped") == []


def test_replaced_logs_and_a_removed_journal():
    before = snap(
        logs(
            {"path": "/var/log/auth.log", "size": 5000, "inode": 2, "mtime": 100},
            {"path": "/var/log/journal", "size": 0, "inode": 5, "type": "d"},
            {"path": "/var/log/journal/abc/system.journal", "size": 9, "inode": 6},
        )
    )
    after = snap(logs({"path": "/var/log/auth.log", "size": 4900, "inode": 9, "mtime": 200}))
    found = {f.variant for f in of(run([], after, previous=before), "logs.cleared")}
    assert found == {"replaced", "journal_removed"}


def test_a_cut_short_listing_reads_nothing_as_deleted():
    before = snap(logs({"path": "/var/log/audit/audit.log", "size": 5000, "inode": 2}))
    after = snap({**logs(), "log_manifest_truncated": True})
    assert of(run([], after, previous=before), "logs.cleared") == []


def test_transient_apparmor_profiles_and_a_few_changes_are_not_high():
    profiles = {f"apparmor: p{n}": {"mode": "enforce"} for n in range(10)}
    before = snap(
        logging={
            **profiles,
            "apparmor: snap.lxd.daemon": {"mode": "enforce"},
            "apparmor: libvirt-1234": {"mode": "enforce"},
        }
    )
    after = snap(logging={k: v for k, v in profiles.items() if k != "apparmor: p0"})
    [found] = of(run([], after, baseline=before), "mac.disabled")
    assert found.band == "medium" and "1 unloaded" in found.summary
    gone = snap(logging={})
    [found] = of(run([], gone, baseline=before), "mac.disabled")
    assert found.band == "high"


def test_history_deleted_and_quoted_forms():
    from checker.snapshot import HISTORY_OFF

    before = snap(shell_history={"/root/.bash_history": {"type": "-", "size": 10}})
    after = snap(shell_history={})
    [found] = of(run([], after, baseline=before), "history.disabled")
    assert found.variant == "deleted"
    for line in ('export HISTFILE="/dev/null"', "HISTSIZE='0'", "unset -v HISTFILE"):
        assert HISTORY_OFF.search(line), line
    assert not HISTORY_OFF.search("HISTSIZE=10000")


def test_a_user_managers_clock_message_is_not_the_systems():
    events = [ev("system.clock_changed", 180, pid="2345")]
    assert of(run(events), "clock.jump") == []


def test_journald_precedence_follows_systemd():
    from checker.snapshot import journald_storage

    settings = [
        ("/usr/lib/systemd/journald.conf", ["Storage=auto"]),
        ("/etc/systemd/journald.conf", ["[Journal]"]),
        ("/usr/lib/systemd/journald.conf.d/50-x.conf", ["Storage=persistent"]),
        ("/etc/systemd/journald.conf.d/10-y.conf", ["Storage=volatile"]),
        ("/etc/systemd/journald.conf.d/50-x.conf", ["Storage=none"]),  # masks /usr/lib's
        ("/run/systemd/journald.conf.d/notes.txt", ["Storage=bogus"]),
    ]
    assert journald_storage(settings) == "none"


def image_log(end=0, start=40000, *more):
    """An audit log from the making of an image (minutes from T0), and the server's own after."""
    at = [int((T0 + timedelta(minutes=m)).timestamp()) for m in (end, start)]
    return snap(
        {
            "audit_records": [
                f"type=DAEMON_END msg=audit({at[0]}.268:9649): op=terminate auid=0 pid=1",
                f"type=DAEMON_START msg=audit({at[1]}.275:6190): op=start ver=3.1.5",
                *more,
            ],
            "processes": [],
        }
    )


WTMP = "login_records:/var/log/wtmp"
IMAGE_EVENTS = [
    ev("package.install", -5, source="software:dnf"),
    ev("system.shutdown_record", 0, source=WTMP),
    ev("system.boot_journal", 40000, source="boots"),
    ev("system.boot", 40000, source=WTMP),
    ev("login.accepted", 40001),
]


def test_an_audit_log_from_the_making_of_the_image_is_low():
    [found] = of(run(IMAGE_EVENTS, image_log()), "logs.stopped")
    assert (found.variant, found.band) == ("audit_image", "low")


@pytest.mark.parametrize(
    "events",
    [
        [e for e in IMAGE_EVENTS if e.type != "system.shutdown_record"],
        [e for e in IMAGE_EVENTS if not e.type.startswith("system.boot")],
        # The shutdown was another one, or another event.
        [*IMAGE_EVENTS[2:], ev("system.shutdown_record", 2, source=WTMP)],
        [*IMAGE_EVENTS[2:], ev("system.shutdown_record", -2, source=WTMP)],
        [*IMAGE_EVENTS[2:], ev("login.ended", 0, source=WTMP)],
        # In use long before it, its own start older than the logs reach.
        [*IMAGE_EVENTS, ev("login.accepted", -1500)],
        # Started before it, or in use between it and the start.
        [*IMAGE_EVENTS, ev("system.boot", -300, source=WTMP)],
        [*IMAGE_EVENTS, ev("system.boot_journal", -300, source="boots")],
        [*IMAGE_EVENTS, ev("login.accepted", 700)],
        [*IMAGE_EVENTS, ev("login.accepted", 700, own=True)],
    ],
)
def test_an_audit_daemon_stopped_on_a_server_in_use_stays_high(events):
    [found] = of(run(events, image_log()), "logs.stopped")
    assert (found.variant, found.band) == ("audit_daemon", "high")


def test_the_audit_log_itself_must_agree():
    at = int((T0 + timedelta(minutes=700)).timestamp())
    between = f"type=MAC_STATUS msg=audit({at}.1:5): enforcing=1 old_enforcing=1"
    never_again = snap({"audit_records": image_log().live["audit_records"][:1], "processes": []})
    only_before = image_log(0, -300)
    long_before = f"type=DAEMON_START msg=audit({at - 700 * 60 - 172800}.1:5): op=start"
    other = snap(
        {
            "audit_records": [
                line.replace("DAEMON_START", "MAC_STATUS")
                for line in image_log().live["audit_records"]
            ],
            "processes": [],
        }
    )
    for log in (
        image_log(0, 40000, between),
        image_log(0, 40000, long_before),
        never_again,
        only_before,
        other,
    ):
        [found] = of(run(IMAGE_EVENTS, log), "logs.stopped")
        assert (found.variant, found.band) == ("audit_daemon", "high")


def test_the_images_stop_is_told_from_a_later_one():
    later = int((T0 + timedelta(minutes=50000)).timestamp())
    log = image_log(0, 40000, f"type=DAEMON_END msg=audit({later}.1:9): op=terminate auid=0")
    found = of(run(IMAGE_EVENTS, log), "logs.stopped")
    assert sorted((f.variant, f.band) for f in found) == [
        ("audit_daemon", "high"),
        ("audit_image", "low"),
    ]


def test_a_check_time_that_cant_be_read_never_makes_it_low():
    for field in ("baseline_time", "previous_time"):
        context = Context("host1", "b1", IMAGE_EVENTS, image_log(), **{field: "no time"})
        [found] = [f for f in run_checks(context)[0] if f.check == "logs.stopped"]
        assert found.band == "high", field


def test_the_servers_own_clock_decides():
    """`corrected` moves every event by the clock's offset; the audit log's times don't."""
    late = [replace(e, corrected=(T0 + timedelta(days=99)).isoformat()) for e in IMAGE_EVENTS]
    [found] = of(run(late, image_log()), "logs.stopped")
    assert found.variant == "audit_image"


def test_many_stops_in_a_long_log_take_no_longer(monkeypatch):
    reads = []
    real = antiforensics.parse_time
    monkeypatch.setattr(antiforensics, "parse_time", lambda t: reads.append(t) or real(t))
    ends = [
        f"type=DAEMON_END msg=audit({int(T0.timestamp()) + 60 * n}.1:{n}): op=terminate"
        for n in range(50000, 50400)
    ]
    run(
        [*IMAGE_EVENTS, *(ev("login.accepted", 40001) for _ in range(500))],
        image_log(0, 40000, *ends),
    )
    assert len(reads) < 5000


def test_a_server_checked_before_the_stop_was_in_use():
    def bands(**times):
        context = Context("web01", "b2", IMAGE_EVENTS, image_log(), **times)
        return [f.band for f in run_checks(context)[0] if f.check == "logs.stopped"]

    before = (T0 - timedelta(days=1)).isoformat()
    after = (T0 + timedelta(days=30)).isoformat()
    assert bands(baseline_time=after, previous_time=after) == ["low"]
    assert bands(baseline_time=before, previous_time=after) == ["high"]
    assert bands(previous_time=before) == ["high"]


def test_the_audit_daemon_ending_during_a_shutdown_is_routine():
    at = int(T0.timestamp())
    records = [f"type=DAEMON_END msg=audit({at}.400:8): op=terminate auid=0 res=success"]
    events = [ev("system.shutdown", 1, target="Shutdown")]
    assert of(run(events, snap({"audit_records": records, "processes": []})), "logs.stopped") == []


def test_a_compressed_copy_older_than_the_log_doesnt_soften_it():
    before = snap(logs({"path": "/var/log/auth.log", "size": 5000, "inode": 2, "mtime": 500}))
    after = snap(
        logs(
            {"path": "/var/log/auth.log", "size": 0, "inode": 2, "mtime": 600},
            {"path": "/var/log/auth.log.2.gz", "size": 700, "inode": 8, "mtime": 100},
        )
    )
    [found] = of(run([], after, previous=before), "logs.cleared")
    assert found.band == "high"


def test_many_profiles_unloaded_is_high_even_when_most_remain():
    profiles = {f"apparmor: p{n}": {"mode": "enforce"} for n in range(100)}
    before = snap(logging=profiles)
    after = snap(logging=dict(list(profiles.items())[12:]))
    [found] = of(run([], after, baseline=before), "mac.disabled")
    assert found.band == "high" and "12 unloaded" in found.summary
