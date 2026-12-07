"""Every pattern the controller searches lines from a server with takes time
in step with the line's length (GHSA-385g-frwq-wq4j).

A pattern searched from each position of a long run of characters, without
the text it looks for, can take time growing with the square of the run's
length: lines reach the controller at up to 1 MiB, where that is hours. Each
pattern here is searched over long runs of the characters such patterns
stall on; doubling the length must not much more than double the time."""

import importlib
import importlib.util
import pkgutil
import re
import signal
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from re import _parser  # type: ignore[attr-defined]
from types import ModuleType
from typing import Any

import pytest

import checker
from checker import authselect, events, releases
from checker.advisor import roles
from checker.packs import format as packs_format

FILLS = (
    "a", " ", "1", "a ", "a1", "[", "a[", "[1", "a:", ": ", "-", "a-", ".", "a.", "/", "=",
    "a=", '"', "x\t", "@", "a@", "(", "1.", "1:", "%", "a,", " ,", "\\", "a , ", "u : ",
)  # fmt: skip
Pattern = re.Pattern[str] | re.Pattern[bytes]
# Seconds one search of one line may take (LINE_LIMIT), and one of the other
# tests' cases. A pattern in step with the line's length takes well under them;
# one growing with the square can take hours, so the test stops it there
# instead of hanging.
LINE_LIMIT = 2
LIMIT = 10


class _TooSlow(BaseException):  # not caught by code under test that catches Exception
    pass


@contextmanager
def _time_limit(seconds: float = LIMIT) -> Iterator[None]:
    """Stops whatever runs inside after `seconds`, a regex search included: the
    search checks for signals as it goes."""

    def stop(signum, frame):
        raise _TooSlow

    old = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def _patterns(module: ModuleType) -> dict[str | bytes, Pattern]:
    found: dict[str | bytes, Pattern] = {}

    def add(value, depth=0):
        if isinstance(value, re.Pattern):
            found.setdefault(value.pattern, value)
        elif isinstance(value, (list, tuple, dict, frozenset, set)) and depth < 3:
            for item in value.values() if isinstance(value, dict) else value:
                add(item, depth + 1)
        elif isinstance(value, type) and value.__module__ == module.__name__ and depth == 0:
            for item in vars(value).values():  # patterns kept on a class (_BOOT)
                add(item, depth + 1)

    for value in vars(module).values():
        add(value)
    return found


def _load_collector() -> ModuleType:
    """The collector is a script sent to servers, not a package module."""
    path = Path(checker.__file__).parent / "collector" / "collector.py"
    spec = importlib.util.spec_from_file_location("collector_for_timing", path)
    assert spec is not None and spec.loader is not None
    collector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(collector)
    return collector


COLLECTOR = _load_collector()


def _every_pattern() -> dict[str | bytes, Pattern]:
    """Every compiled pattern any module of the controller keeps, the collector's
    included: walked, not listed, so a new module's are timed too."""
    found: dict[str | bytes, Pattern] = {}
    for info in pkgutil.walk_packages(checker.__path__, "checker."):
        if info.name.endswith("__main__"):  # runs the program when imported
            continue
        if info.name.startswith("checker.web"):  # reads its own users' forms, not servers
            continue
        found.update(_patterns(importlib.import_module(info.name)))
    found.update(_patterns(COLLECTOR))
    return found


# Patterns only ever tried at one place (`match`, `fullmatch`), timed that way: a
# search from every position isn't how they read. Each read where it is used in one
# pass of the line (the sudo user list's names one after another, from where the last
# ended; a mysql password after each -p).
ANCHORED: dict[str | bytes, Any] = {
    authselect._CONDITION.pattern: "fullmatch",
    authselect._MAP_LINE.pattern: "match",
    packs_format._CHECK.pattern: "fullmatch",
    packs_format._HOST.pattern: "fullmatch",
    releases._VERSION.pattern: "fullmatch",
    COLLECTOR._NSS_LINE.pattern: "fullmatch",
    COLLECTOR._NSS_COMMENTED.pattern: "fullmatch",
    COLLECTOR._SUDO_FIRST_USER.pattern: "match",
    COLLECTOR._SUDO_NEXT_USER.pattern: "match",
    COLLECTOR._LOGIN_VALUE.pattern: "match",
    events._SudoCommand._user.pattern: "match",
    events._SudoCommand._reason.pattern: "match",
    # Matched only up to the line's last "=" (sudo_rule_users).
    COLLECTOR._SUDO_RULE_USERS.pattern: COLLECTOR.sudo_rule_users,
}
# Patterns that never read text from a server, and why.
NOT_FROM_SERVERS = {
    # The advisor's check of its own replies, which the model's token limit keeps short.
    roles.DESTINATION.pattern,
}


PATTERNS = _every_pattern()


def _pieces(pattern: Pattern) -> list[str]:
    """The pattern's own literal runs (two characters or more): a line repeating a
    pattern's start without its end is where a search stalls (`Process 1 (` many
    times, `() {` and blanks)."""
    flags = re.ASCII if isinstance(pattern.pattern, bytes) else 0
    text = (
        pattern.pattern.decode("latin-1") if isinstance(pattern.pattern, bytes) else pattern.pattern
    )
    runs: list[str] = []

    def walk(items):
        run = ""
        for op, value in items:
            if op is _parser.LITERAL:
                run += chr(value)
                continue
            if len(run) > 1:
                runs.append(run)
            run = ""
            for part in value if isinstance(value, (list, tuple)) else [value]:
                if isinstance(part, _parser.SubPattern):
                    walk(part)
                elif isinstance(part, (list, tuple)):
                    for sub in part:
                        if isinstance(sub, _parser.SubPattern):
                            walk(sub)
        if len(run) > 1:
            runs.append(run)

    walk(_parser.parse(text, flags))
    return sorted(set(runs))[:16]


def _search_time(pattern: Pattern, text: str) -> float:
    subject = text.encode("latin-1", "replace") if isinstance(pattern.pattern, bytes) else text
    how = ANCHORED.get(pattern.pattern, "search")
    read = how if callable(how) else getattr(pattern, how)
    best = float("inf")
    for _ in range(3):  # the least of three: a pause elsewhere isn't the pattern's
        started = time.perf_counter()
        read(subject)
        best = min(best, time.perf_counter() - started)
    return best


def _lines(pattern: Pattern, length: int) -> Iterator[tuple[str, str]]:
    """Long lines a pattern could stall on, each with how it was made: a fill
    repeated; one of the pattern's own pieces and then a fill repeated (its start
    met, `access_log` then blanks); or a fill once and then one long run
    (`name = x`, blanks, a last word: a lazy value up to trailing blanks reads a
    square of it)."""
    pieces = _pieces(pattern)
    fills = FILLS + tuple(p + " " for p in pieces) + tuple(pieces)
    for fill in fills:
        yield f"{fill!r} repeated", (fill * (length // len(fill) + 1))[:length]
    for lead in ["x"] + pieces + ["x" + p for p in pieces]:  # a word before it too: `u : `
        for fill in FILLS:
            yield f"{lead!r}, {fill!r} repeated", lead + (fill * (length // len(fill) + 1))[:length]
    for fill in fills:
        for first, run, last in (("", " ", "x"), ("x", " ", "x"), ("", "a", " ")):
            head = fill + first
            yield (
                f"{head!r}, {run!r}s, {last!r}",
                head + run * (length - len(head) - len(last)) + last,
            )


def _times(pattern: Pattern, length: int) -> dict[str, float]:
    """Each line's time, by how it was made: compared line by line, a slow line
    in step with its length can't hide a quick one growing with the square."""
    times = {}
    for made, text in _lines(pattern, length):
        try:
            with _time_limit(LINE_LIMIT):
                times[made] = _search_time(pattern, text)
        except _TooSlow:
            pytest.fail(f"still searching after {LINE_LIMIT} s: {made} to {length:,}")
    return times


def test_the_rules_are_found():
    assert len(PATTERNS) > 150
    assert any(isinstance(p, str) and "segfault" in p for p in PATTERNS)
    assert any(isinstance(p, bytes) and p.startswith(rb"\(\s*\)") for p in PATTERNS)
    assert set(ANCHORED) <= set(PATTERNS) and NOT_FROM_SERVERS <= set(PATTERNS)


# Below this at 32,000 characters, a line isn't slow whatever its ratio: the
# mildest of GHSA-385g's patterns growing with the square took about a third
# of a second there, while on a busy CI runner a linear one has measured 36 ms
# (Python 3.15, #313).
FLOOR = 0.05


@pytest.mark.parametrize(
    "pattern",
    sorted(set(PATTERNS) - NOT_FROM_SERVERS, key=repr),
    ids=lambda p: repr(p)[:60],
)
def test_a_long_line_takes_time_in_step_with_its_length(pattern):
    compiled = PATTERNS[pattern]
    # Four times the length: about four times the time for a pattern in step
    # with it, sixteen for one growing with the square, above a floor (FLOOR).
    # Measured again when it fails, as a pattern growing with the square is
    # slow on the same line every time, and a busy machine (the whole suite in
    # parallel) slows one line or another now and then. A line fails only if
    # slow every time.
    slow = None
    for _ in range(3):
        short, long = _times(compiled, 8_000), _times(compiled, 32_000)
        now = {made for made in short if long[made] >= max(FLOOR, short[made] * 8)}
        slow = now if slow is None else slow & now
        if not slow:
            return
    made = sorted(slow)[0]
    pytest.fail(f"{made}: {short[made]:.4f}s at 8,000, {long[made]:.4f}s at 32,000")


# A lazy value up to blanks at the line's end, `(.*?)\s*$` and the like.
LAZY_TO_END = re.compile(r"\.[*+]\?\)?(?:\\\"\?)?(?:\\s\*;\?)?\(?\\s\*\)?\$")


def test_no_lazy_value_reads_up_to_blanks_at_the_line_end():
    r"""`name = (.*?)\s*$` retries the blanks at the end from each blank before a
    last word, a square of their number; the timed lines can't build every name
    before it, so no pattern may have it. A value to the line's end is read with
    snapshot._to_end or the collector's to_line_end."""
    found = [
        p
        for p in PATTERNS
        if LAZY_TO_END.search(p.decode("latin-1") if isinstance(p, bytes) else p)
    ]
    assert not found


def test_the_kernel_rules_match_as_before():
    """Starting only where a word does finds what the search found before:
    the leftmost match began where its word did."""
    for program, message, kind in [
        ("kernel", "a.out[123]: segfault at 0 ip 0 sp 0 error 4", "kernel.segfault"),
        ("kernel", "[  5.1] node:main[77]: segfault at 10 ip", "kernel.segfault"),
        ("kernel", "rootkit: loading out-of-tree module taints kernel.", "kernel.module_taint"),
        ("kernel", "[ 2.0] my-mod: module verification failed: signature", "kernel.module_taint"),
    ]:
        found = events.classify(program, message)
        assert found and found[0] == kind, message


def test_a_sudoers_line_of_spaces_takes_time_in_step_with_its_length():
    from checker.checks.accounts import _sudo_who

    def took(length: int) -> float:
        started = time.perf_counter()
        _sudo_who("eve" + " " * length + "x ALL=(ALL) ALL")
        return time.perf_counter() - started

    try:
        with _time_limit():
            assert took(128_000) < max(0.02, took(32_000) * 8)
    except _TooSlow:
        pytest.fail(f"still searching after {LIMIT} s")
    assert _sudo_who("eve , %wheel ,bob\tALL=(ALL) ALL") == _sudo_who(
        "eve,%wheel,bob ALL=(ALL) ALL"
    )


def test_a_process_name_up_to_its_bracket_takes_time_in_step_with_the_line():
    """The OOM and core-dump rules read a name up to the first ")": many starts
    before one, or none after them, read once (GHSA-385g-frwq-wq4j)."""
    lines = [
        ("kernel", "Out of memory: Killed process 1 (", ""),
        ("kernel", "Out of memory: Killed process 1 (", ")"),
        ("systemd-coredump", "Process 1 (", ""),
        ("systemd-coredump", "Process 1 (", ") of user 0 dumped cor"),
        ("systemd-coredump", "Process 1 (x) of user ", "1"),
    ]

    def took(program: str, piece: str, end: str, length: int) -> float:
        text = piece * (length // len(piece)) + end
        best = float("inf")
        for _ in range(3):
            started = time.perf_counter()
            events.classify(program, text)
            best = min(best, time.perf_counter() - started)
        return best

    for program, piece, end in lines:
        for _ in range(3):  # measured again on a busy machine, as above
            try:
                with _time_limit():
                    short, long = (
                        took(program, piece, end, 32_000),
                        took(program, piece, end, 128_000),
                    )
            except _TooSlow:
                pytest.fail(f"still searching after {LIMIT} s: {piece!r} repeated")
            if long < max(0.02, short * 8):
                break
        else:
            pytest.fail(f"{piece!r}: {short:.4f}s at 32,000, {long:.4f}s at 128,000")


def test_a_sudo_line_takes_time_in_step_with_its_length():
    """sudo's command line is read by _SudoCommand, not a pattern the walk above
    times: its own hostile lines, long enough that one growing with the square
    can't stay under the floor (GHSA-385g-frwq-wq4j)."""
    lines = [
        ("u : ", "a=", ""),
        ("u : r ; ", "a=", ""),
        ("u : ", "a=b; ", ""),
        ("u : ", "a=b;", " "),
        ("u : ", "COMMAND=x; ", "\ny"),
        ("u : ", "x", " ; "),
        ("u : ", " ", "COMMAND=x"),
    ]

    def took(lead: str, piece: str, end: str, length: int) -> float:
        text = lead + piece * (length // len(piece)) + end
        best = float("inf")
        for _ in range(3):
            started = time.perf_counter()
            events.classify("sudo", text)
            best = min(best, time.perf_counter() - started)
        return best

    for lead, piece, end in lines:
        for _ in range(3):  # measured again on a busy machine, as above
            try:
                with _time_limit():
                    short = took(lead, piece, end, 128_000)
                    long = took(lead, piece, end, 512_000)
            except _TooSlow:
                pytest.fail(f"still reading after {LIMIT} s: {piece!r} repeated")
            if long < max(0.02, short * 8):
                break
        else:
            pytest.fail(f"{piece!r}: {short:.4f}s at 128,000, {long:.4f}s at 512,000")
