"""Which logged events a finding cites when it rests on more than it can list, and in what order.

Whoever controls a server controls what it logs, how many lines, and roughly when. A finding that
cited its first or newest events could be flooded: hundreds of harmless ones around the one that
matters. So the most serious are cited first, one of each different sort, then one of each
different command, path or recipient; the first and the newest always have places. The finding
says how many it left out (`Finding.uncited`): a whitelist rule about every event must not vouch
for ones nobody looked at (checker/correlate.py)."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Hashable, Iterable, Iterator
from itertools import islice
from typing import NamedTuple

from checker.events import Event

MAX_CITED = 50
ENDS = 5  # places kept for the first events, and as many for the newest

# What differs between two events that say the same.
_PASSING = frozenset(
    "pid ppid session port queue_id size boot_id audit_session year_inferred time_uncertain"
    " zone_assumed source_cut also_in journal_comm journal_uid systemd_unit".split()
)
# Who, where from and to what kind of target: events alike in these are one sort.
_SORT = ("user", "uid", "euid", "auid", "runas", "target", "address", "network", "method",
         "sender", "domain", "comm")  # fmt: skip


class Look(NamedTuple):
    """How an event stands among the others of its finding. It rates nothing."""

    weight: int  # the more it matters, the higher
    sort: Hashable  # those alike in this differ only in detail (a number, a file's name)


def sort_of(event: Event, *more: Hashable) -> Hashable:
    return (event.type, *(str(event.fields.get(name, "")) for name in _SORT), *more)


def plain(event: Event) -> Look:
    return Look(0, sort_of(event))


def _kind(event: Event) -> Hashable:
    """All an event says, apart from when: those alike in it are repeats."""
    fields = event.fields
    return event.type, *(f"{k}={fields[k]}" for k in sorted(fields) if k not in _PASSING)


def _from_both_ends(items: Iterable) -> Iterator:
    """The first, the last, the second, the last but one…: among equals, neither lines logged
    before nor lines logged after push the others out."""
    left = deque(items)
    while left:
        yield left.popleft()
        if left:
            yield left.pop()


def _by_weight(indexes: list[int], looks: dict[int, Look]) -> Iterator[int]:
    alike: dict[int, list[int]] = {}
    for index in indexes:
        alike.setdefault(looks[index].weight, []).append(index)
    for weight in sorted(alike, reverse=True):
        yield from _from_both_ends(alike[weight])


def cite(
    found: Iterable[tuple[int, Event]],
    look: Callable[[Event], Look] = plain,
    limit: int | None = MAX_CITED,
) -> tuple[list[dict[str, int]], int]:
    """The references to cite for `found`, (index, event) pairs in time order, the most serious
    first, and how many events were left out: none without a `limit`. `look` is asked once for
    each different event, so it must depend on nothing but what the event says."""
    every: list[int] = []
    looks: dict[int, Look] = {}
    seen: dict[Hashable, Look] = {}
    kinds: list[int] = []  # the first of each different event
    sorts: dict[Hashable, int] = {}  # and of each sort, the first
    for index, event in found:
        every.append(index)
        kind = _kind(event)
        if kind not in seen:
            seen[kind] = look(event)
            kinds.append(index)
            sorts.setdefault(seen[kind], index)
        looks[index] = seen[kind]
    # In order of choice, with what each is there for: a sort, a different event, or a repeat.
    chosen: dict[int, int] = {}
    room = len(every) if limit is None else limit
    if len(every) > room:
        chosen |= dict.fromkeys(every[:ENDS] + every[-ENDS:], 2)
    ones, others = set(sorts.values()), set(kinds)
    # In turns, one of the next sort and the next most serious event there is: many sorts that
    # matter less don't push out the second event of one that matters more.
    first = deque(_by_weight(list(sorts.values()), looks))
    second = deque(_by_weight([i for i in kinds if i not in ones], looks))
    ranked = []
    while first or second:
        if first:
            ranked.append((first.popleft(), 0))
        if second:
            ranked.append((second.popleft(), 1))
    ranked += [(i, 2) for i in _from_both_ends(i for i in every if i not in others)]
    places = {i: (tier, n if tier == 0 else i) for n, (i, tier) in enumerate(ranked)}
    chosen |= dict(islice(((i, t) for i, t in ranked if i not in chosen), room - len(chosen)))
    cited = sorted(chosen, key=lambda i: (-looks[i].weight, *places[i]))
    return [{"event": i} for i in cited], len(every) - len(cited)
