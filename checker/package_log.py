"""Lines of the package history (dpkg's log, pacman's, dnf's) that earlier checks read and this
one doesn't find: someone with root can delete the line for a fix, and the server then looks as
if it had been vulnerable for less time. What earlier checks stored has the lines (DESIGN.md §8.10,
§8.14)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from checker.events import Event
from checker.snapshot import Snapshot

# How far apart one line's times can be in two checks: dpkg writes the local time, and the
# server's time zone can have changed between them. pacman's and dnf's times don't depend on it.
SAME = {"dpkg": timedelta(hours=26)}
EXACT = timedelta(seconds=1)
# How long a line stays at least. Debian and Ubuntu keep dpkg's log for twelve months, and the
# collector reads 400 days; pacman's log and dnf's history aren't rotated.
KEPT = {"dpkg": timedelta(days=300)}
READ = timedelta(days=395)


@dataclass
class Lost:
    """What one package manager's history lacks. `holes`: lines missing though older ones are
    there. `emptied`: those of them that were all a log file had, in each check that read them.
    `early`: those from before all that is there. `all_gone`: nothing an earlier check read is
    left."""

    manager: str
    holes: list[Event] = field(default_factory=list)
    emptied: list[Event] = field(default_factory=list)
    early: list[Event] = field(default_factory=list)
    all_gone: bool = False

    def cut(self, now: datetime) -> list[Event]:
        """The early ones that rotation, or the collector's own limit, doesn't explain. dpkg's log
        can be set to keep less than usual: only when nothing is left does it count."""
        if self.manager == "dpkg" and not self.all_gone:
            return []
        since = now - KEPT.get(self.manager, READ)
        return [e for e in self.early if (when := _when(e)) is not None and when > since]


@dataclass
class Check:
    """An earlier check: its events, when it ran, and whether it read the package history whole
    (asked only where it matters: it takes that check's snapshot)."""

    events: list[Event]
    collected: datetime
    whole: Callable[[], bool]
    snapshot: Callable[[], Snapshot | None] = lambda: None


def _moment(text: str | None) -> datetime | None:
    try:
        when = datetime.fromisoformat(str(text))
    except (ValueError, OverflowError):
        return None
    if not 1970 <= when.year < 9000:
        return None  # a made-up time, and no room to add a day to it
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def _when(event: Event) -> datetime | None:
    return _moment(event.corrected or event.time)


def _written(event: Event) -> datetime | None:
    """The time as the line has it. Each check corrects times by the clock error it measured,
    which says nothing of whether two lines are the same."""
    return _moment(event.time)


def _manager(event: Event) -> str:
    return str(event.fields.get("manager"))


def _lines(events: Iterable[Event]) -> list[tuple[datetime, Event]]:
    """The package history's lines by their written time. One said twice in the same second (a log
    copied while it was rotated) is one line."""
    found, seen = [], set()
    for event in events:
        if event.type.startswith("package.") and (when := _written(event)) is not None:
            same = when, _key(event, True)
            if same not in seen:
                seen.add(same)
                found.append((when, event))
    found.sort(key=lambda line: line[0])
    return found


def _key(event: Event, replaced: bool) -> tuple:
    """What a line says: with the version it replaced, if `replaced`."""
    fields = event.fields
    said = (_manager(event), event.type, *(fields.get(k) for k in ("name", "arch", "version")))
    return (*said, fields.get("previous")) if replaced else said


def _says_replaced(event: Event) -> bool:
    """Before 0.3.14 the collector didn't send the version an rpm update replaced."""
    return not (
        event.fields.get("manager") == "rpm"
        and event.type in ("package.upgrade", "package.downgrade")
        and not event.fields.get("previous")
    )


def _without(
    lines: list[tuple[datetime, Event]], there: list[tuple[datetime, Event]]
) -> list[tuple[datetime, Event]]:
    """Those of `lines` that `there` lacks. One line there stands for one: first for that of the
    very same time, then for the earliest left that its time zone could have moved."""
    exact: dict[tuple, list[int]] = defaultdict(list)
    index: dict[tuple, list[int]] = defaultdict(list)
    for number, (when, event) in enumerate(there):
        for replaced in (True, False):
            key = _key(event, replaced)
            exact[(when, *key)].append(number)
            index[key].append(number)
    used, left = [False] * len(there), []
    for when, event in lines:
        same = exact.get((when, *_key(event, _says_replaced(event))), [])
        while same and used[same[-1]]:
            same.pop()
        if same:
            used[same.pop()] = True
        else:
            left.append((when, event))
    gone = []
    reached: dict[tuple, int] = defaultdict(int)
    for when, event in left:
        key, near = _key(event, _says_replaced(event)), SAME.get(_manager(event), EXACT)
        numbers, at = index.get(key, []), reached[key]
        while at < len(numbers) and (used[numbers[at]] or there[numbers[at]][0] < when - near):
            at += 1
        if at < len(numbers) and there[numbers[at]][0] <= when + near:
            used[numbers[at]] = True
            at += 1
        else:
            gone.append((when, event))
        reached[key] = at
    return gone


def lost(events: list[Event], earlier: list[list[Event]]) -> dict[str, Lost]:
    """Each package manager's missing lines, oldest first, by what the earlier checks read."""
    there = _lines(events)
    found: dict[str, Lost] = {}
    still: set[str] = set()
    known: list[tuple[datetime, Event]] = []  # the missing ones, from the checks so far
    beside: list[tuple[datetime, Event]] = []  # those whose file has others still
    for listed in earlier:
        lines = _lines(listed)
        gone = _without(lines, there)
        missing = {id(event) for _, event in gone}
        # The oldest line of this check that is still there: rotation took nothing after it. By
        # one check's own times, so a changed time zone moves no line past another.
        oldest: dict[str, datetime] = {}
        for when, event in lines:
            if id(event) not in missing:
                oldest.setdefault(_manager(event), when)
        still |= set(oldest)
        if not gone:
            continue
        kept = {(_manager(e), e.source) for _, e in lines if id(e) not in missing}
        beside += [(when, e) for when, e in gone if (_manager(e), e.source) in kept]
        more = _without(gone, known)  # not the same line, in another earlier check
        for when, event in more:
            manager = _manager(event)
            mine = found.setdefault(manager, Lost(manager))
            inside = manager in oldest and when > oldest[manager]
            (mine.holes if inside else mine.early).append(event)
        if more:
            known = sorted([*known, *more], key=lambda line: line[0])
    beside.sort(key=lambda line: line[0])
    whole = {id(event) for _, event in _without(known, beside)}
    for manager, mine in found.items():
        mine.all_gone = manager not in still
        mine.emptied = [e for e in mine.holes if id(e) in whole]
        mine.holes = [e for e in mine.holes if id(e) not in whole]
        mine.holes.sort(key=lambda e: str(e.corrected or e.time))
        mine.emptied.sort(key=lambda e: str(e.corrected or e.time))
        mine.early.sort(key=lambda e: str(e.corrected or e.time))
    return found


def of_this_server(checks: list[Check], baseline: datetime | None) -> list[Check]:
    """The checks since the baseline, and those before it that read a line the baseline's check
    has too. A server made anew under the same name shares none with the one before it."""
    since = [c for c in checks if baseline is None or c.collected >= baseline]
    if len(since) == len(checks) or not since:
        return since
    its = {(when, _key(event, False)) for when, event in _lines(since[0].events)}
    return [
        c for c in checks
        if c.collected >= since[0].collected
        or any((when, _key(event, False)) in its for when, event in _lines(c.events))
    ]  # fmt: skip


def unread(
    mine: dict[str, Lost], events: list[Event], checks: list[Check]
) -> dict[str, list[tuple[datetime, datetime]]]:
    """The times that no check's history covers, once the missing lines are put back, for each
    package manager: a record that was emptied says nothing of the time between the last check
    before and its new start."""
    found = {}
    for manager, one in mine.items():
        early = [when for e in one.early if (when := _when(e)) is not None]
        if early and (holes := _unread(manager, min(early), events, checks)):
            found[manager] = holes
    return found


def _unread(
    manager: str, start: datetime, events: list[Event], checks: list[Check]
) -> list[tuple[datetime, datetime]]:
    def first(listed: list[Event]) -> datetime | None:
        times = [_when(e) for e in listed if e.type.startswith("package.")
                 and _manager(e) == manager]  # fmt: skip
        return min((t for t in times if t is not None), default=None)

    # From this check's oldest line back: each step takes the check that reaches back furthest.
    spans = [(began, c) for c in checks if (began := first(c.events)) is not None]
    spans.sort(key=lambda span: span[0])
    reached = first(events) or datetime.max.replace(tzinfo=UTC)
    holes: list[tuple[datetime, datetime]] = []
    while reached > start:
        back = next(
            (b for b, c in spans if b < reached and c.collected >= reached and c.whole()), None
        )
        if back is None:
            before = [(b, c) for b, c in spans if b < reached and c.collected < reached]
            before.sort(key=lambda span: span[1].collected, reverse=True)
            back, ended = next(((b, c.collected) for b, c in before if c.whole()), (start, start))
            holes.append((ended, reached))
        reached = back
    return holes[::-1]
