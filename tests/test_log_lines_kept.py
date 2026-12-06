"""A log line anyone can write never costs the lines around it
(GHSA-6crw-9x4p-h2r5): numbers with more digits than Python reads, a
program name that isn't text, or any line the builder still can't read, is
read as far as it can be or skipped alone, and noted."""

import json
from datetime import UTC, datetime

import pytest

from checker import events
from checker.events import EventBuilder
from checker.protocol import SourceEnd, SourceStart

NINES = "9" * 5000  # past the 4,300 digits int() reads


def _read(module: str, kind: str, name: str, lines: list[str]) -> tuple[list[str], list[str]]:
    builder = EventBuilder(controller_started=datetime(2027, 1, 2, 12, tzinfo=UTC))
    start = SourceStart(type="source_start", source_id=1, module=module, kind=kind, name=name)
    builder.source_start(start)
    for line in lines:
        builder.line(start, line.encode() + b"\n")
    end = SourceEnd(type="source_end", source_id=1, chunks=1, bytes=0, truncated=False)
    builder.source_end(start, end)
    return [e.fields.get("user") for e in builder.events], builder.problems


def _journal(**entry) -> str:
    return json.dumps({"__REALTIME_TIMESTAMP": "1798890005000000", **entry})


def _login(user: str) -> str:
    return f"Accepted password for {user} from 203.0.113.5 port 5 ssh2"


def test_a_syslog_line_with_a_long_port_or_pid_costs_nothing_else():
    users, problems = _read(
        "auth_log",
        "file",
        "/var/log/auth.log",
        [
            f"Jan  2 12:00:01 web01 sshd[10]: {_login('mallory')}",
            f"Jan  2 12:00:02 web01 sshd[11]: Failed password for root from 203.0.113.9 port"
            f" {NINES} ssh2",
            f"Jan  2 12:00:03 web01 sshd[{NINES}]: {_login('eve')}",
        ],
    )
    assert users == ["mallory", "root", "eve"] and problems == []


def test_journal_entries_with_odd_fields_cost_nothing_else():
    users, problems = _read(
        "auth_journal",
        "command",
        "journalctl --output=json",
        [
            _journal(MESSAGE=_login("a"), SYSLOG_IDENTIFIER="sshd", _PID="10"),
            _journal(MESSAGE=_login("x"), SYSLOG_IDENTIFIER=["sshd", "x"]),
            _journal(MESSAGE=_login("b"), SYSLOG_IDENTIFIER="sshd", SYSLOG_PID=NINES),
            _journal(MESSAGE=_login("c"), SYSLOG_IDENTIFIER="sshd", SYSLOG_PID="²"),
            json.dumps({"__REALTIME_TIMESTAMP": [1], "MESSAGE": _login("d"), "_COMM": "sshd"}),
        ],
    )
    assert users == ["a", "b", "c", "d"] and problems == []


def test_mail_lines_with_odd_fields_cost_nothing_else():
    builder_users, problems = _read(
        "mail",
        "command",
        "journalctl --output=json --unit=postfix",
        [
            _journal(MESSAGE=f"4F1A: uid={NINES} from=<x>", SYSLOG_IDENTIFIER="postfix/pickup"),
            _journal(MESSAGE="4F1B: uid=33 from=<x>", SYSLOG_IDENTIFIER=["postfix/pickup"]),
            _journal(MESSAGE="4F1C: uid=33 from=<y>", SYSLOG_IDENTIFIER="postfix/pickup"),
        ],
    )
    assert len(builder_users) == 2 and problems == []


@pytest.mark.lenient
@pytest.mark.parametrize(
    ("module", "kind", "name", "line"),
    [
        ("auth_log", "file", "/var/log/auth.log", "Jan  2 12:00:0{n} web01 sshd[1]: {login}"),
        ("auth_journal", "command", "journalctl --output=json", None),
    ],
)
def test_a_line_that_still_cant_be_read_is_skipped_alone(monkeypatch, module, kind, name, line):
    """Whatever else a line may make fail, only that line is lost, and noted."""
    real = events.EventBuilder._emit

    def emit(self, moment, source, program, found, pid, text, extra=None):
        if "victim" in text:
            raise RuntimeError("a bug a line reaches")
        return real(self, moment, source, program, found, pid, text, extra)

    monkeypatch.setattr(events.EventBuilder, "_emit", emit)
    users = ["mallory", "victim", "eve"]
    if line is None:
        lines = [_journal(MESSAGE=_login(u), SYSLOG_IDENTIFIER="sshd") for u in users]
    else:
        lines = [line.format(n=n, login=_login(u)) for n, u in enumerate(users, 1)]
    found, problems = _read(module, kind, name, lines)
    assert found == ["mallory", "eve"]
    assert problems == [f"{name}: a line couldn't be read (RuntimeError)"]
