"""The alert strip under the top bar: which servers need attention now (U.3-3, John,
2026-12-12). Working that out reads every server's latest result, which takes a moment, so the
answer is kept for a short while: a new alarm reaches the other pages within that time, and the
Servers page itself always works it out afresh."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

KEPT_FOR = 30.0  # seconds
URGENT = ("critical", "high")  # "Strong signs of a break-in" and "Signs of a break-in"
_kept: dict[str, tuple[float, Urgent | None]] = {}


@dataclass(frozen=True)
class Urgent:
    names: tuple[str, ...]  # worst first, as the Servers page lists them
    tone: str  # the most serious among them
    verdict: str  # the first one's own words, for a strip about one server


def urgent(base: Path) -> Urgent | None:
    key = str(base)
    now = time.monotonic()
    if (kept := _kept.get(key)) and now - kept[0] < KEPT_FOR:
        return kept[1]
    found = _work_out(base)
    _kept[key] = (now, found)
    return found


def forget() -> None:
    """For tests, and anything that knows the answer has just changed."""
    _kept.clear()


def _work_out(base: Path) -> Urgent | None:
    from checker.web import views, wording

    hosts, _ = views.read_fleet(base)
    rows = [r for r in wording.rows_for(hosts) if r.tone in URGENT]
    if not rows:
        return None
    tone = "critical" if any(r.tone == "critical" for r in rows) else "high"
    return Urgent(tuple(r.host.host for r in rows), tone, rows[0].verdict)
