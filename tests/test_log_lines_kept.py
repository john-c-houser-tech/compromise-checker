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


def _events(module: str, kind: str, name: str, lines: list[str]) -> tuple[list, list[str]]:
    builder = EventBuilder(controller_started=datetime(2027, 1, 2, 12, tzinfo=UTC))
    start = SourceStart(type="source_start", source_id=1, module=module, kind=kind, name=name)
    builder.source_start(start)
    for line in lines:
        builder.line(start, line.encode() + b"\n")
    end = SourceEnd(type="source_end", source_id=1, chunks=1, bytes=0, truncated=False)
    builder.source_end(start, end)
    return builder.events, builder.problems


def _read(module: str, kind: str, name: str, lines: list[str]) -> tuple[list[str], list[str]]:
    found, problems = _events(module, kind, name, lines)
    return [e.fields.get("user") for e in found], problems


def _journal(**entry) -> str:
    return json.dumps({"__REALTIME_TIMESTAMP": "1798890005000000", **entry})


def _login(user: str) -> str:
    return f"Accepted password for {user} from 203.0.113.5 port 5 ssh2"


@pytest.mark.parametrize(
    "stamp",
    [lambda n: f"Jan  2 12:00:0{n}", lambda n: f"2027-01-02T12:00:0{n}.000000+00:00"],
    ids=["syslog date", "RFC 3339 date"],
)
def test_a_log_line_with_a_long_port_or_pid_costs_nothing_else(stamp):
    found, problems = _events(
        "auth_log",
        "file",
        "/var/log/auth.log",
        [
            f"{stamp(1)} web01 sshd[10]: {_login('mallory')}",
            f"{stamp(2)} web01 sshd[11]: Failed password for root from 203.0.113.9 port"
            f" {NINES} ssh2",
            f"{stamp(3)} web01 sshd[{NINES}]: {_login('eve')}",
        ],
    )
    assert [e.fields.get("user") for e in found] == ["mallory", "root", "eve"]
    # Honest numbers are read as before; a long one is left off its event.
    assert [(e.fields.get("pid"), e.fields.get("port")) for e in found] == [
        (10, 5),
        (11, None),
        (None, 5),
    ]
    assert problems == []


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
    found, problems = _events(
        "mail",
        "command",
        "journalctl --output=json --unit=postfix",
        [
            _journal(MESSAGE=f"4F1A: uid={NINES} from=<x>", SYSLOG_IDENTIFIER="postfix/pickup"),
            _journal(MESSAGE="4F1B: uid=33 from=<x>", SYSLOG_IDENTIFIER=["postfix/pickup"]),
            _journal(MESSAGE="4F1C: uid=33 from=<y>", SYSLOG_IDENTIFIER="postfix/pickup"),
        ],
    )
    # The second has no program to read it by; the others are kept, uid only where honest.
    assert [(e.fields.get("queue_id"), e.fields.get("uid")) for e in found] == [
        ("4F1A", None),
        ("4F1C", 33),
    ]
    assert problems == []


def test_a_mail_log_file_line_with_a_long_uid_costs_nothing_else():
    found, problems = _events(
        "mail",
        "file",
        "/var/log/mail.log",
        [
            f"Jan  2 12:00:01 web01 postfix/pickup[7]: 4F1A: uid={NINES} from=<x>",
            "Jan  2 12:00:02 web01 postfix/pickup[7]: 4F1C: uid=33 from=<y>",
        ],
    )
    assert [(e.fields.get("queue_id"), e.fields.get("uid")) for e in found] == [
        ("4F1A", None),
        ("4F1C", 33),
    ]
    assert problems == []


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
    users = ["mallory", "victim", "eve", "victim"]
    if line is None:
        lines = [_journal(MESSAGE=_login(u), SYSLOG_IDENTIFIER="sshd") for u in users]
    else:
        lines = [line.format(n=n, login=_login(u)) for n, u in enumerate(users, 1)]
    found, problems = _read(module, kind, name, lines)
    assert found == ["mallory", "eve"]
    assert problems == [f"{name}: 2 lines couldn't be read (RuntimeError)"]
