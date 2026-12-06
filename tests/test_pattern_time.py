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
import time
from pathlib import Path
from re import _parser  # type: ignore[attr-defined]
from types import ModuleType

import pytest

import checker
from checker import events

FILLS = (
    "a", " ", "1", "a ", "a1", "[", "a[", "[1", "a:", ": ", "-", "a-", ".", "a.", "/", "=",
    "a=", '"', "x\t", "@", "a@", "(", "1.", "1:", "%", "a,", " ,", "\\",
)  # fmt: skip
Pattern = re.Pattern[str] | re.Pattern[bytes]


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
    # The collector is a script sent to servers, not a package module.
    path = Path(checker.__file__).parent / "collector" / "collector.py"
    spec = importlib.util.spec_from_file_location("collector_for_timing", path)
    assert spec is not None and spec.loader is not None
    collector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(collector)
    found.update(_patterns(collector))
    return found


# Patterns only ever tried at a line's start (`match`, `fullmatch`), timed that way:
# a search from every position isn't how they read.
ANCHORED = {
    r'[ \t]*(?:([nN][oO][tT])[ \t]*)?"([^"]+)"[ \t]*': "fullmatch",  # authselect _CONDITION
    r"[ \t\r\f\v]*([^ \t\n\r\f\v:]+):": "match",  # authselect _MAP_LINE
    r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+": "fullmatch",  # packs.format _CHECK
    r"(?:(?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}": "fullmatch",  # packs.format _HOST
}
# Patterns that never read text from a server, and why.
NOT_FROM_SERVERS = {
    # The advisor's check of its own replies, which the model's token limit keeps short.
    r"\b(?:IP|DOMAIN|EMAIL|HOST)[-\u2010-\u2015\u2212\u2011]\d+|https?://|ftp://|"
    r"[\w.-]+@[\w.-]+|\b[\w-]+(?:\.[\w-]+)+/[\w./%?=&-]*",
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
    read = getattr(pattern, ANCHORED.get(pattern.pattern, "search"))  # type: ignore[arg-type]
    best = float("inf")
    for _ in range(3):  # the least of three: a pause elsewhere isn't the pattern's
        started = time.perf_counter()
        read(subject)
        best = min(best, time.perf_counter() - started)
    return best


def _worst(pattern: Pattern, length: int) -> float:
    worst = 0.0
    for fill in FILLS + tuple(p + " " for p in _pieces(pattern)) + tuple(_pieces(pattern)):
        text = (fill * (length // len(fill) + 1))[:length]
        worst = max(worst, _search_time(pattern, text))
    return worst


def test_the_rules_are_found():
    assert len(PATTERNS) > 150
    assert any(isinstance(p, str) and "segfault" in p for p in PATTERNS)
    assert any(isinstance(p, bytes) and p.startswith(rb"\(\s*\)") for p in PATTERNS)
    assert set(ANCHORED) <= set(PATTERNS) and NOT_FROM_SERVERS <= set(PATTERNS)


@pytest.mark.parametrize(
    "pattern",
    sorted(set(PATTERNS) - NOT_FROM_SERVERS, key=repr),
    ids=lambda p: repr(p)[:60],
)
def test_a_long_line_takes_time_in_step_with_its_length(pattern):
    compiled = PATTERNS[pattern]
    short, long = _worst(compiled, 8_000), _worst(compiled, 32_000)
    # Four times the length: about four times the time for a pattern in step
    # with it, sixteen for one growing with the square. A floor keeps the
    # timer's noise out of patterns that take next to nothing.
    assert long < max(0.02, short * 8), f"{short:.4f}s at 8,000, {long:.4f}s at 32,000"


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

    assert took(128_000) < max(0.02, took(32_000) * 8)
    assert _sudo_who("eve , %wheel ,bob\tALL=(ALL) ALL") == _sudo_who(
        "eve,%wheel,bob ALL=(ALL) ALL"
    )
