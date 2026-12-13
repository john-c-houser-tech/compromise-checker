"""The alert strip under the top bar: which servers need attention now (U.3-3, John,
2026-12-12), counted as the Servers headline counts them: break-in signs, or a result that can't
be read. Working that out reads every server's latest result, which takes a moment, so the
answer is kept for a short while: a new alarm reaches the other pages within that time, and the
Servers page itself always works it out afresh."""

from __future__ import annotations

import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

KEPT_FOR = 30.0  # seconds
# "Strong signs of a break-in" and "Signs of a break-in"; an unreadable result is critical too.
URGENT = ("critical", "high")
_kept: dict[str, tuple[float, Urgent | None]] = {}
_working_out = threading.Lock()  # one read at a time: the others wait for its answer
_forgotten = 0  # how many times the answer was forgotten: a read begun before that isn't kept


@dataclass(frozen=True)
class Urgent:
    names: tuple[str, ...]  # worst first, as the Servers page lists them
    tone: str  # the most serious among them
    verdict: str  # the first one's own words, for a strip about one server
    unreadable: bool = False  # the results couldn't be read at all: no answer is not "all clear"


UNREADABLE = Urgent((), "unknown", "", unreadable=True)


def urgent(base: Path) -> Urgent | None:
    key = str(base)
    if (found := _fresh(key)) is not None:
        return found[0]
    with _working_out:
        if (found := _fresh(key)) is not None:  # worked out while this one waited
            return found[0]
        began = _forgotten
        try:
            answer = _work_out(base)
        except Exception as exc:  # noqa: BLE001 - a page goes on; Servers says what's wrong
            # Only the kind: details may quote a settings file. Kept like any answer, so a store
            # that's out of reach doesn't hold up every page while it's tried again.
            print(f"checker web: can't read the results: {type(exc).__name__}", file=sys.stderr)
            answer = UNREADABLE
        if began == _forgotten:  # nothing changed while it was read; else the next page reads again
            _kept[key] = (time.monotonic(), answer)
        return answer


def _fresh(key: str) -> tuple[Urgent | None] | None:
    kept = _kept.get(key)
    if kept and time.monotonic() - kept[0] < KEPT_FOR:
        return (kept[1],)
    return None


def forget() -> None:
    """After anything done from these pages or a check they started, which may have changed the
    answer, and for tests. A scheduled check run elsewhere shows within KEPT_FOR."""
    global _forgotten
    _forgotten += 1
    _kept.clear()


def _work_out(base: Path) -> Urgent | None:
    from checker.web import views, wording

    hosts, _ = views.read_fleet(base)
    rows = [r for r in wording.rows_for(hosts) if r.tone in URGENT]
    if not rows:
        return None
    tone = "critical" if any(r.tone == "critical" for r in rows) else "high"
    return Urgent(tuple(r.host.host for r in rows), tone, rows[0].verdict)
