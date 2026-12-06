"""Every pattern the controller searches lines from a server with takes time
in step with the line's length (GHSA-385g-frwq-wq4j).

A pattern searched from each position of a long run of characters, without
the text it looks for, can take time growing with the square of the run's
length: lines reach the controller at up to 1 MiB, where that is hours. Each
pattern here is searched over long runs of the characters such patterns
stall on; doubling the length must not much more than double the time."""

import inspect
import re
import time
from types import ModuleType

import pytest

from checker import checks, events, snapshot

FILLS = (
    "a", " ", "1", "a ", "a1", "[", "a[", "[1", "a:", ": ", "-", "a-", ".", "a.", "/", "=",
    "a=", '"', "x\t", "@", "a@", "(", "1.", "1:", "%", "a,", " ,", "\\",
)  # fmt: skip


def _patterns(module: ModuleType) -> dict[str, re.Pattern[str]]:
    found = {}

    def add(value, name):
        if isinstance(value, re.Pattern) and isinstance(value.pattern, str):
            found.setdefault(value.pattern, value)
        elif isinstance(value, (list, tuple)):
            for item in value:
                add(item, name)

    for name, value in vars(module).items():
        add(value, name)
    return found


def _every_pattern() -> dict[str, re.Pattern[str]]:
    found = {}
    modules = [events, snapshot] + [
        m
        for _, m in inspect.getmembers(checks, inspect.ismodule)
        if m.__name__.startswith("checker.")
    ]
    for module in modules:
        found.update(_patterns(module))
    return found


PATTERNS = _every_pattern()


def _worst(pattern: re.Pattern[str], length: int) -> float:
    worst = 0.0
    for fill in FILLS:
        text = (fill * (length // len(fill) + 1))[:length]
        started = time.perf_counter()
        pattern.search(text)
        worst = max(worst, time.perf_counter() - started)
    return worst


def test_the_rules_are_found():
    assert len(PATTERNS) > 100
    assert any("segfault" in p for p in PATTERNS)


@pytest.mark.parametrize("pattern", sorted(PATTERNS), ids=lambda p: p[:60])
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
