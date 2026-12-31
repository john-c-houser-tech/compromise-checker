"""A forged collection whose records, sources or manifest hold values of
another type than the collector sends (GHSA-96cr-658g-hm2c): what can't be
read is set aside, the coverage says so, and the rest of the analysis runs,
every check with it."""

import pytest
from test_snapshot import START, add_bundle, host_records, rec, stream, text_source

from checker import analysis, assess, record_shapes
from checker.assess import analyze
from checker.bundle import Tee, _Walk
from checker.events import EventBuilder
from checker.record_shapes import misshapen, misshapen_meta
from checker.snapshot import SnapshotBuilder

AT = START.isoformat()
PROCESS = {
    "pid": 902,
    "ppid": 1,
    "state": "S",
    "uids": [33, 33, 33, 33],
    "gids": [33, 33, 33, 33],
    "threads": 1,
    "loginuid": 4294967295,
    "comm": "php-fpm",
    "exe": "/usr/sbin/php-fpm8.3",
    "cwd": "/var/www",
    "root": "/",
    "argc": 1,
    "cmdline": "php-fpm: pool www",
    "cgroup": "0::/system.slice/php8.3-fpm.service",
    "netns": "net:[4026531840]",
    "start_time": AT,
    "cpu_seconds": 0.5,
    "fds": {"file": 3, "socket": 1},
    "std_streams": {"0": {"kind": "file"}},
}

# Kinds host_records doesn't hold, as the collector writes them (made up).
EXTRA = [
    rec("processes", "process", **PROCESS),
    rec("processes", "hidden_process", **dict(PROCESS, pid=903, comm="kworker/0:1")),
    rec(
        "processes",
        "process",
        pid=904,
        covered={
            "mounts": 1,
            "whole": True,
            "point": "/proc/904",
            "root": "/1",
            "fstype": "proc",
        },
    ),
    rec(
        "containers",
        "container",
        runtime="docker",
        id="a" * 64,
        name="web",
        image="docker.io/library/nginx",
        mounts=[{"type": "bind", "source": "/srv", "destination": "/srv", "rw": False}],
        capabilities=[],
        devices=[],
    ),
    rec("containers", "containers_summary", not_inventoried=[]),
    rec("network", "interface", name="eth0", flags=4099, state="up", rx_bytes=10, tx_bytes=20),
    rec("logging_state", "audit_records", lines=[], truncated=False),
    rec("logging_state", "mac_state", selinux="absent", apparmor={"profiles": {"x": "enforce"}}),
    rec("logging_state", "log_file", path="/var/log/syslog", size=10, mtime=1.0e9),
    rec(
        "mail", "mail_queue", server="postfix", directory="/var/spool/postfix", queues={"active": 0}
    ),
    rec("web_logs", "web_accounts", names=["www-data"]),
    rec("web_logs", "exec_record", time=AT, pid=950, ppid=1, uid=33, euid=33, comm="sh", argv="sh"),
    rec("unusual_files", "unusual_file", path="/tmp/x", type="-", mode="0644", uid=0, size=1),
    rec(
        "login_records",
        "login_record",
        path="/var/log/wtmp",
        type="user_process",
        user="jch",
        host="203.0.113.5",
        time=AT,
    ),
    rec(
        "package_verify",
        "package_file_changed",
        package="coreutils",
        path="/usr/bin/ps",
        result="changed",
    ),
    rec(
        "software",
        "package",
        manager="dpkg",
        name="openssh-server",
        version="1:9.6",
        installed=1.0e9,
    ),
    rec("cron", "walk_summary", top="/etc/cron.d", not_descended={"depth": 0}),
]


def _records(module=None, name=None, field=None, value=None):
    records = host_records(extra=[dict(r, data=dict(r["data"])) for r in EXTRA])
    if module is None:
        return records
    for record in records:
        if record.get("type") == "record" and (record["module"], record["name"]) == (module, name):
            record["data"][field] = value
            return records
    raise AssertionError(f"no {module} {name} record")


def _failed(assessment):
    return [c for c in assessment["checks"] if c["status"].startswith("failed")]


def _gaps(assessment):
    return " | ".join(assessment["coverage"]["gaps"])


# Each field that stopped an analysis or failed a check before the fix (found
# by the fuzzer, a sweep of every field the collector's tests write, and two
# reviews), given a value of another type, or an odd one.
WRONG = [
    ("host_facts", "kernel_taint", "value", float("inf")),
    ("accounts", "account", "name", 7),
    ("accounts", "account", "uid", [0]),
    ("accounts", "account", "gid", {"a": 1}),
    ("accounts", "account", "password", "set"),
    ("accounts", "account", "password", {"status": ["set"]}),
    ("accounts", "group", "name", 1.5),
    ("accounts", "group", "gid", []),
    ("accounts", "group", "members", 1),
    ("accounts", "password_status", "name", ["x"]),
    ("accounts", "password_status", "status", {}),
    ("kernel_modules", "kernel_module", "name", ["ext4"]),
    ("processes", "process", "comm", 5),
    ("processes", "process", "ppid", []),
    ("processes", "process", "std_streams", "x"),
    ("processes", "process", "loader_environment", 5),
    ("processes", "process", "suspicious_mappings", 5),
    ("processes", "process", "start_time", "2020-01-01T00:00:00"),
    ("processes", "process", "covered", "x"),
    ("processes", "process", "covered", {"root": ["/"]}),
    ("processes", "hidden_process", "comm", ["x"]),
    ("processes", "hidden_process", "cmdline", ["a"]),
    ("processes", "socket", "uid", "0"),
    ("processes", "socket", "pids", True),
    ("processes", "socket", "local", 1),
    ("processes", "socket", "remote", ["0.0.0.0"]),
    ("processes", "socket", "netns", ["x"]),
    ("containers", "container", "id", []),
    ("containers", "container", "image", 7),
    ("containers", "container", "mounts", [{"source": 1}]),
    ("containers", "containers_summary", "not_inventoried", 5),
    ("network", "interface", "rx_bytes", "x"),
    ("logging_state", "audit_records", "lines", 7),
    ("logging_state", "mac_state", "apparmor", {"profiles": ["x"]}),
    ("logging_state", "log_file", "path", 7),
    ("logging_state", "log_file", "size", {}),
    ("mail", "mail_queue", "queues", True),
    ("web_logs", "web_accounts", "names", 5),
    ("web_logs", "exec_record", "pid", [1]),
    ("web_logs", "exec_record", "euid", {}),
    ("unusual_files", "unusual_file", "size", {}),
    ("unusual_files", "unusual_file", "name_flags", 7),
    ("unusual_files", "unusual_file", "changed_after_modified_seconds", "x"),
    ("login_records", "login_record", "user", 5),
    ("login_records", "login_record", "time", 5),
    ("package_verify", "package_file_changed", "result", ["changed"]),
    ("software", "package", "name", 5),
    ("cron", "walk_summary", "not_descended", "x"),
]


@pytest.mark.lenient
@pytest.mark.sqlite_only
@pytest.mark.parametrize(("module", "name", "field", "value"), WRONG)
def test_a_value_not_as_the_collector_sends_it_is_set_aside_and_every_check_runs(
    home, module, name, field, value
):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, _records())
    first = analyze(store, "web01", identity, config.recipients)
    assert _failed(first) == [] and "set aside" not in _gaps(first)
    add_bundle(home, "b2", 10, _records(module, name, field, value))
    second = analyze(store, "web01", identity, config.recipients)
    assert _failed(second) == []
    assert f"set aside: {module}: {name} record not as the collector sends it ({field})" in _gaps(
        second
    )


def test_the_tests_records_are_as_the_collector_sends_them():
    """tests/collector checks every record the collector itself writes."""
    for record in _records():
        if record["type"] == "record":
            assert misshapen(record["module"], record["name"], record["data"]) is None, record
        elif record["type"] == "source_start":
            assert misshapen_meta(record["meta"]) is None


def _walk(records):
    builder, state = EventBuilder(controller_started=START), SnapshotBuilder()
    walker = _Walk(Tee(builder, state))
    walker.write(stream(records))
    walker.finish()
    return builder, state.finish(), walker.problem


@pytest.mark.lenient
def test_a_file_whose_facts_are_not_as_the_collector_sends_them_is_set_aside():
    records = host_records()
    for record in records:
        if record.get("type") == "source_start" and record["name"] == "/etc/sudoers":
            record["meta"]["mtime"] = 1
    _, snapshot, problem = _walk(records)
    assert problem is None
    assert "/etc/sudoers" not in snapshot.sections["sudo_rules"].items
    assert not snapshot.sections["sudo_rules"].complete
    assert any("(mtime)" in note for note in snapshot.live["set_aside"])


@pytest.mark.lenient
@pytest.mark.sqlite_only
def test_a_log_set_aside_is_in_the_coverage(home):
    """A module that feeds no section of the snapshot (a log) still has its
    set-aside files listed."""
    _, store, identity, config = home
    line = (
        "Jan  2 12:00:01 web01 sshd[10]: Accepted password for jch from 203.0.113.5 port 5 ssh2\n"
    )
    log = text_source(90, "auth_log", "/var/log/auth.log.1", line)
    log[0]["meta"]["mtime"] = ["2027-01-02T12:00:00+00:00"]
    add_bundle(home, "b1", 0, host_records(extra=log))
    first = analyze(store, "web01", identity, config.recipients)
    assert "set aside: auth_log: /var/log/auth.log.1: its facts not" in _gaps(first)


@pytest.mark.sqlite_only
@pytest.mark.parametrize(
    "path, said",
    [("/var/lib/wtmpdb/wtmp.db", 1), ("/var/lib/lastlog/lastlog2.db", 0), ("/x", 0)],
)
def test_a_login_database_left_unread_is_in_the_coverage(home, path, said):
    """Newer systems keep logins in SQLite (wtmpdb), which the collector describes only.
    lastlog2 holds no more than each account's last login."""
    from checker.advisor.case import gap_kind
    from checker.web.finding_words import gap_words

    _, store, identity, config = home
    found = {"type": "record", "module": "login_records", "name": "login_database"}
    record = {**found, "data": {"path": path, "size": 1}}
    add_bundle(home, "b1", 0, host_records(extra=[record]))
    first = analyze(store, "web01", identity, config.recipients)
    gaps = [g for g in first["coverage"]["gaps"] if g.startswith("login database not read")]
    assert len(gaps) == said
    for gap in gaps:
        assert gap_kind(gap) == "a login database not read" and gap_words(gap) != gap


@pytest.mark.sqlite_only
def test_a_login_database_new_to_the_coverage_is_no_cover_up(home):
    """An upgrade, of the server or of this tool, isn't a server that shows less than before."""
    from checker.fleet import fleet_host

    _, store, identity, config = home
    found = {"type": "record", "module": "login_records", "name": "login_database"}
    record = {**found, "data": {"path": "/var/lib/wtmpdb/wtmp.db", "size": 1}}
    add_bundle(home, "b1", 0, host_records())
    analyze(store, "web01", identity, config.recipients)
    add_bundle(home, "b2", 1, host_records(extra=[record]))
    second = analyze(store, "web01", identity, config.recipients)
    assert any(g.startswith("login database not read") for g in second["coverage"]["gaps"])
    host = fleet_host(store, "web01", identity)
    assert not [d for d in host.doubts if "login database" in d or "less than before" in d]


@pytest.mark.lenient
def test_a_record_that_breaks_a_builder_is_noted_and_the_rest_read(monkeypatch):
    def broken(*_args):
        raise RuntimeError("as a bug in a handler would")

    monkeypatch.setattr(SnapshotBuilder, "_on_kernel_modules", broken)
    monkeypatch.setattr(EventBuilder, "_login_record", broken)
    builder, snapshot, problem = _walk(_records())
    assert problem is None
    notes = snapshot.live["set_aside"]
    assert "kernel_modules: kernel_module record that couldn't be read (RuntimeError)" in notes
    assert builder.problems == ["login_record record that couldn't be read (RuntimeError)"]
    assert snapshot.sections["accounts"].complete  # the rest read


@pytest.mark.lenient
def test_a_step_of_finishing_that_fails_is_a_gap(monkeypatch):
    def broken(*_args):
        raise TypeError("as a bad value would")

    monkeypatch.setattr(SnapshotBuilder, "_logging", broken)
    _, snapshot, problem = _walk(_records())
    assert problem is None
    assert any(
        "logging_state: what it sent couldn't be put" in n for n in snapshot.live["set_aside"]
    )


@pytest.mark.lenient
@pytest.mark.sqlite_only
def test_own_session_and_coverage_that_fail_are_said(home, monkeypatch):
    def broken(*_args, **_kwargs):
        raise TypeError("as a bad value would")

    monkeypatch.setattr(analysis, "mark_own_session", broken)
    monkeypatch.setattr(assess, "coverage", broken)
    _, store, identity, config = home
    add_bundle(home, "b1", 0, _records())
    first = analyze(store, "web01", identity, config.recipients)
    assert "coverage couldn't be worked out (TypeError)" in _gaps(first)
    parsed = analysis.parse_bundle(store.bundle("b1"), identity)
    assert "this tool's own session couldn't be marked" in parsed.summary["record_problems"][0]


def test_with_the_tests_strictness_a_value_set_aside_is_raised():
    records = _records("accounts", "account", "name", 7)
    with pytest.raises(ValueError, match="set aside: accounts"):
        _walk(records)


def test_with_the_tests_strictness_a_handler_bug_is_raised(monkeypatch):
    def broken(*_args):
        raise RuntimeError("a bug")

    monkeypatch.setattr(SnapshotBuilder, "_on_kernel_modules", broken)
    with pytest.raises(RuntimeError):
        _walk(_records())


def test_a_manifest_time_without_its_offset_is_a_protocol_error():
    records = host_records()
    records[0]["started_at"] = START.replace(tzinfo=None).isoformat()
    _, _, problem = _walk(records)
    assert problem is not None and "started_at" in problem


@pytest.mark.lenient
@pytest.mark.sqlite_only
def test_what_is_set_aside_past_the_listed_notes_is_counted_by_module(home):
    """A flood of made-up records can't hide a log set aside after it."""
    _, store, identity, config = home
    junk = [rec("zz", f"junk{n}", size="x") for n in range(25)]
    line = (
        "Jan  2 12:00:01 web01 sshd[10]: Accepted password for jch from 203.0.113.5 port 5 ssh2\n"
    )
    log = text_source(90, "auth_log", "/var/log/auth.log.1", line)
    log[0]["meta"]["mtime"] = ["x"]
    add_bundle(home, "b1", 0, host_records(extra=junk + log))
    first = analyze(store, "web01", identity, config.recipients)
    assert "set aside, more than listed: auth_log 1, other 5" in _gaps(first)


def test_os_release_keys_are_the_files_own():
    assert misshapen("host_facts", "os_release", {"ID": "ubuntu", "size": "large"}) is None


def test_the_collectors_modules_are_known():
    from collector.test_modules import load_collector

    assert set(load_collector("/").MODULES) == record_shapes.COLLECTOR_MODULES


@pytest.mark.lenient
@pytest.mark.sqlite_only
def test_a_changed_package_file_without_its_result_fails_no_check(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, _records())
    analyze(store, "web01", identity, config.recipients)
    bare = rec("package_verify", "conffile_changed", package="openssh-server", path="/etc/ssh/x")
    add_bundle(home, "b2", 10, host_records(extra=[*EXTRA, bare]))
    second = analyze(store, "web01", identity, config.recipients)
    assert _failed(second) == []
    assert "conffile_changed record not as the collector sends it (result)" in _gaps(second)


def test_a_walks_counts_are_numbers():
    for key in ("entered", "unseen"):
        assert misshapen("system_files", "walk_summary", {key: 1}) is None
        assert misshapen("system_files", "walk_summary", {key: "1"})
