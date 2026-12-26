"""Which logged events a finding cites when it rests on more than it can list.

Whoever controls a server controls how many lines it logs, and roughly when. A finding that
cited its first or newest events could be flooded: hundreds of harmless ones around the one that
matters. So the most serious are cited first, then one of each different kind, then the first and
the newest, and the finding says how many it left out (`Finding.uncited`): a whitelist rule about
every event must not vouch for ones nobody looked at (checker/correlate.py)."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Hashable, Iterable, Iterator
from itertools import islice
from typing import Any

from checker.events import Event

MAX_CITED = 50


def about(event: Event) -> Hashable:
    """What an event is about, apart from when: its command, or its request's path and how it was
    sent and answered, or its recipient or sender. Two with the same are one kind."""
    f = event.fields
    if f.get("argv") or f.get("exe"):
        return event.type, f.get("exe"), f.get("argv")
    if f.get("path"):
        return event.type, f.get("method"), f["path"], _hundreds(f.get("status")), _attacks(f)
    for name in ("command", "recipient", "sender", "message"):
        if f.get(name):
            return event.type, name, str(f[name])
    return event.type, str(f.get("user") or ""), str(f.get("address") or f.get("network") or "")


def _hundreds(status: Any) -> int | None:
    return status // 100 if isinstance(status, int) else None


def _attacks(fields: dict[str, Any]) -> tuple[str, ...]:
    return tuple(str(a) for name in ("attacks", "agent_attacks") for a in fields.get(name) or ())


def _from_both_ends(items: Iterable) -> Iterator:
    """The first, the last, the second, the last but one…"""
    left = deque(items)
    while left:
        yield left.popleft()
        if left:
            yield left.pop()


def cite(
    found: Iterable[tuple[int, Event]], serious: Callable[[Event], int] = lambda event: 0
) -> tuple[list[dict[str, int]], int]:
    """The references to cite for `found`, (index, event) pairs in time order, the most serious
    first, and how many events were left out. `serious` weighs an event: it is asked once for
    each different kind (`about`), so it must depend on nothing else."""
    kinds: dict[Hashable, list[int]] = {}
    weights: dict[Hashable, int] = {}
    for index, event in found:
        kind = about(event)
        if kind not in kinds:
            kinds[kind], weights[kind] = [], serious(event)
        kinds[kind].append(index)
    total = sum(map(len, kinds.values()))
    # The most serious kinds first, and of those the rarest: a flood is mostly of one kind. Among
    # equals, from both ends: neither lines logged before nor after push the others out.
    alike: dict[tuple[int, int], list[Hashable]] = {}
    for kind, indexes in kinds.items():
        alike.setdefault((-weights[kind], len(indexes)), []).append(kind)
    ranked = [k for rank in sorted(alike) for k in _from_both_ends(alike[rank])]
    weight_of = {kinds[k][0]: weights[k] for k in ranked[:MAX_CITED]}
    room = MAX_CITED - len(weight_of)
    if room:
        rest = sorted((i, weights[k]) for k, indexes in kinds.items() for i in indexes[1:])
        weight_of |= dict(sorted(islice(_from_both_ends(rest), room)))
    # One of each kind stays ahead of its repeats: a sort keeps the order of equals.
    cited = sorted(weight_of, key=lambda i: -weight_of[i])
    return [{"event": i} for i in cited], total - len(cited)
