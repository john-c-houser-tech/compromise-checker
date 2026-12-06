"""A forged collection whose records, sources or manifest hold values of
another type than the collector sends (GHSA-96cr-658g-hm2c): what can't be
read is a gap, and the rest of the analysis runs, every check with it."""

import pytest
from test_snapshot import START, add_bundle, host_records, rec, text_source

from checker.assess import analyze
from checker.events import EventBuilder
from checker.record_shapes import SHAPES, misshapen, misshapen_meta
from checker.snapshot import SnapshotBuilder


def _changed(records, module, name, field, value):
    for record in records:
        if record.get("type") == "record" and (record["module"], record["name"]) == (module, name):
            record["data"][field] = value
            return records
    raise AssertionError(f"no {module} {name} record")


def _failed(assessment):
    return [c for c in assessment["checks"] if c["status"].startswith("failed")]


# Fields that stopped an analysis or failed checks before the fix, each with a
# value of another type.
WRONG = [
    ("accounts", "account", "name", 7),
    ("accounts", "account", "uid", [0]),
    ("accounts", "account", "gid", {"a": 1}),
    ("accounts", "account", "password", "set"),
    ("accounts", "group", "name", 1.5),
    ("accounts", "group", "gid", []),
    ("accounts", "group", "members", 1),
    ("accounts", "password_status", "name", ["x"]),
    ("accounts", "password_status", "status", {}),
    ("kernel_modules", "kernel_module", "name", ["ext4"]),
    ("processes", "process", "comm", 5),
    ("processes", "socket", "uid", "0"),
    ("processes", "socket", "pids", True),
    ("processes", "socket", "local", 1),
    ("processes", "socket", "remote", ["0.0.0.0"]),
    ("processes", "socket", "netns", ["x"]),
]


@pytest.mark.sqlite_only
@pytest.mark.parametrize(("module", "name", "field", "value"), WRONG)
def test_a_field_of_another_type_is_a_gap_and_every_check_runs(home, module, name, field, value):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    analyze(store, "web01", identity, config.recipients)
    add_bundle(home, "b2", 10, _changed(host_records(), module, name, field, value))
    second = analyze(store, "web01", identity, config.recipients)
    assert _failed(second) == []
    gaps = " ".join(second["coverage"]["gaps"]) + repr(second.get("notes"))
    assert f"{name} record not as the collector sends it ({field})" in gaps


def test_records_the_collector_sends_pass():
    """host_records's records are the collector's shapes (and test_modules
    checks every record the collector itself writes)."""
    for record in host_records():
        if record["type"] == "record":
            assert misshapen(record["module"], record["name"], record["data"]) is None
        elif record["type"] == "source_start":
            assert misshapen_meta(record["meta"]) is None


def test_every_listed_field_has_a_check():
    for shape in SHAPES.values():
        assert all(callable(check) for check in shape.values())


def _walk(records, finished=True):
    from test_snapshot import stream

    from checker.bundle import Tee, _Walk

    builder, state = EventBuilder(controller_started=START), SnapshotBuilder()
    walker = _Walk(Tee(builder, state))
    walker.write(stream(records))
    walker.finish()
    return builder, state.finish() if finished else state, walker.problem


def test_a_source_whose_facts_are_of_another_type_is_set_aside():
    records = host_records()
    for record in records:
        if record.get("type") == "source_start" and record["name"] == "/etc/sudoers":
            record["meta"]["mtime"] = 1
    _, snapshot, problem = _walk(records)
    assert problem is None
    assert "/etc/sudoers" not in snapshot.sections["sudo_rules"].items
    assert not snapshot.sections["sudo_rules"].complete
    assert any("(mtime)" in gap for gap in snapshot.sections["sudo_rules"].gaps)


def test_a_log_whose_time_is_of_another_type_ends_nothing():
    line = (
        "Jan  2 12:00:01 web01 sshd[10]: Accepted password for jch from 203.0.113.5 port 5 ssh2\n"
    )
    log = text_source(90, "auth_log", "/var/log/auth.log", line)
    log[0]["meta"]["mtime"] = ["2027-01-02T12:00:00+00:00"]
    builder, state, problem = _walk(host_records(extra=log), finished=False)
    assert problem is None
    assert builder.events == [] and builder.problems == []  # set aside, not read
    assert any("/var/log/auth.log: its facts" in why for why, _ in state._gaps["auth_log"])


def test_a_record_that_breaks_a_builder_is_noted_and_the_rest_read(monkeypatch):
    def broken(self, name, data):
        raise RuntimeError("as a bug in a handler would")

    monkeypatch.setattr(SnapshotBuilder, "_on_kernel_modules", broken)
    monkeypatch.setattr(EventBuilder, "_login_record", lambda self, data: broken(self, "", data))
    records = host_records(
        extra=[rec("login_records", "login_record", path="/var/log/wtmp", type="user_process")]
    )
    builder, snapshot, problem = _walk(records)
    assert problem is None
    assert any(
        "kernel_module record that couldn't be read" in g
        for s in snapshot.sections.values()
        for g in s.gaps
    )
    assert builder.problems == ["login_record record that couldn't be read (RuntimeError)"]
    assert snapshot.sections["accounts"].complete  # the rest read


def test_a_manifest_time_without_its_offset_is_a_protocol_error():
    records = host_records()
    records[0]["started_at"] = START.replace(tzinfo=None).isoformat()
    _, _, problem = _walk(records)
    assert problem is not None and "started_at" in problem
