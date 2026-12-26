"""Correlation (DESIGN.md §11.3, plan 2.3): findings and events that belong
together in time.

Two uses:

- **Whitelist conditions** (`correlated_with`): a finding is suppressed
  only when every event behind it has a partner event: a login from a new
  address, then that same account's `sudo -u deploy git pull` within 30
  seconds. A condition lowers the score, so its partner must be real: an
  event the journal recorded from the program that writes it, running as
  root. A line anyone can write with `logger -t sudo` is not a partner.
- **Chains**: findings that together tell an attack's story (a new account
  given privilege and then used; a guessed password followed by a new key
  or privilege) earn a bonus in the score, once per chain, on top of what
  each finding counts alone.

Times are the corrected event times (docs/events.md). A finding about
state (a snapshot change) has no time of its own: it joins a chain only
when it is new since the previous bundle."""

from __future__ import annotations

import math
import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from checker.events import Event

# Event types a condition may name, the programs that write them (as the
# journal knows them, _COMM, not the name a message gives itself), and the
# fields they carry for `same`.
WRITERS: dict[str, tuple[frozenset[str], frozenset[str]]] = {}
for _types, _programs, _fields in (
    ("sudo.command sudo.failed sudo.denied", "sudo", "account"),
    ("su.switch su.failed", "su", "account"),
    (
        "ssh.login.accepted ssh.login.failed ssh.invalid_user ssh.login.too_many_failures"
        " ssh.login.abandoned",
        "sshd sshd-session sshd-auth",
        "account address",
    ),
    (
        "session.opened session.closed",
        "sshd sshd-session sudo su login cron crond systemd",
        "account",
    ),
    (
        "account.created account.deleted account.modified account.renamed account.locked"
        " account.unlocked account.password_changed",
        "useradd userdel usermod passwd chpasswd chage",
        "account",
    ),
    (
        "group.created group.member_added group.member_removed group.members_set",
        "groupadd groupmod gpasswd usermod useradd",
        "account",
    ),
    ("logind.session_new logind.session_end", "systemd-logind", "account"),
):
    for _type in _types.split():
        WRITERS[_type] = (frozenset(_programs.split()), frozenset(_fields.split()))
EVENT_TYPES = frozenset(WRITERS)
SAME_FIELD = {"account": "user", "address": "address"}

MAX_WITHIN = timedelta(days=1)  # for whitelist conditions
MAX_PARTNERS = 5000  # more candidate partners than this: the condition fails closed
MAX_COMMAND = 2048
_DURATION = re.compile(r"([1-9]\d{0,5})([smhd])")
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


def parse_duration(text: str) -> timedelta:
    match = _DURATION.fullmatch(str(text).strip())
    if not match:
        raise ValueError("a duration such as 30s, 10m, 2h or 1d")
    return timedelta(**{_UNITS[match.group(2)]: int(match.group(1))})


def time_of(text: str | None) -> datetime | None:
    """An ISO time with its offset; a naive one can't be placed, so None."""
    try:
        moment = datetime.fromisoformat(text) if text else None
    except ValueError:
        return None
    return moment if moment is not None and moment.tzinfo is not None else None


def _moved(at: datetime, by: timedelta) -> datetime:
    """`at` moved by `by`, or the first or last time there is: a server can date a line in the
    year 1 or 9999."""
    try:
        return at + by
    except OverflowError:
        end = datetime.max if by > timedelta(0) else datetime.min
        return end.replace(tzinfo=UTC)


def command_matches(pattern: str, text: str) -> bool:
    """The whole command against a pattern: `*` any run of characters
    (spaces and slashes too), `?` one, the rest literal. Without
    backtracking: at most len × len."""
    if len(text) > MAX_COMMAND:
        return False
    previous = [True] + [False] * len(text)
    for p in pattern:
        current = [previous[0] and p == "*"] + [False] * len(text)
        for k in range(1, len(text) + 1):
            if p == "*":
                current[k] = previous[k] or current[k - 1]
            else:
                current[k] = previous[k - 1] and (p == "?" or p == text[k - 1])
        previous = current
    return previous[-1]


def trusted(event: Event) -> bool:
    """Recorded by the journal from the program that writes this kind of
    event, running as root. An event from a log file alone, or one whose
    sender only named itself after the program, is not."""
    writers = WRITERS.get(event.type)
    if writers is None:
        return False
    return (
        event.fields.get("journal_comm") in writers[0]
        and str(event.fields.get("journal_uid")) == "0"
    )


# --- Whitelist conditions ----------------------------------------------------------------


class Partners:
    """A condition's candidate partners in one bundle's events, worked out
    once (type, provenance, command), however many findings it is tried
    on."""

    def __init__(self, condition, events: list[Event]) -> None:
        self.condition = condition
        self.within = parse_duration(condition.within)
        found = []
        for i, e in enumerate(events):
            if e.type != condition.event or e.own_session or not trusted(e):
                continue
            when = time_of(e.corrected)
            if when is None:
                continue
            found.append((i, e, when))
            if len(found) > MAX_PARTNERS:
                break
        self.failed_closed = len(found) > MAX_PARTNERS
        if self.failed_closed:
            found = []
        if condition.command is not None:
            found = [
                (i, e, t)
                for i, e, t in found
                if command_matches(condition.command, str(e.fields.get("command") or ""))
            ]
        self.found = found
        self._alike: dict[tuple, list[tuple[datetime, int]]] = {}
        for i, e, when in found:
            self._alike.setdefault(self._same(e), []).append((when, i))
        for times in self._alike.values():
            times.sort()

    def _same(self, event: Event) -> tuple:
        return tuple(event.fields.get(SAME_FIELD[name]) for name in self.condition.same)

    def near(self, event: Event, at: datetime) -> Iterator[int]:
        """Those with the same account (and address, when asked), within the time on its side."""
        side = self.condition.direction
        start = at if side == "after" else _moved(at, -self.within)
        end = at if side == "before" else _moved(at, self.within)
        times = self._alike.get(self._same(event), [])
        for when, index in times[bisect_left(times, (start, -1)) :]:
            if when > end:
                return
            yield index


# A finding stored before findings counted what they leave out (CHECKS_VERSION 57) may have left
# some out once it cites this many: the fewest any check then stopped at.
_CITED_THEN = 20


def cites_every_event(finding: dict[str, Any]) -> bool:
    """Whether a finding cites every logged event it rests on. What is said of all its events
    (each has a partner, each has a sure time) can't be said when it doesn't."""
    left_out = finding.get("uncited")
    if isinstance(left_out, int) and not isinstance(left_out, bool):
        return left_out == 0
    refs = finding.get("evidence") or []
    return sum(1 for r in refs if isinstance(r, dict) and "event" in r) < _CITED_THEN


def correlated(
    condition, finding: dict[str, Any], events: list[Event] | None, cache: dict | None = None
) -> bool:
    """Every event the finding cites has a partner: a trusted event of the
    condition's type, not the tool's own, within its time on the side it
    says, by the same account (and from the same address, when asked),
    running a matching command when it names one, and not itself one of
    the events the finding cites. No events, or a finding citing none, or only some of
    those it rests on: no match."""
    if not events or not cites_every_event(finding):
        return False
    cited_at = [
        ref["event"]
        for ref in finding.get("evidence") or []
        if isinstance(ref.get("event"), int) and 0 <= ref["event"] < len(events)
    ]
    if not cited_at:
        return False
    if cache is None:
        cache = {}
    key = id(condition)
    if key not in cache:
        cache[key] = Partners(condition, events)
    partners = cache[key]
    cited = set(cited_at)
    return all(_partnered(partners, events[i], cited) for i in cited_at)


def _partnered(partners: Partners, event: Event, cited: set[int]) -> bool:
    at = time_of(event.corrected)
    if at is None or not all(event.fields.get(SAME_FIELD[n]) for n in partners.condition.same):
        return False  # no time, or nothing to be the same as
    # A finding's own events don't vouch for each other.
    return any(index not in cited for index in partners.near(event, at))


# --- Chains ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Step:
    """Findings of these (check, variant) kinds about the account (a
    variant of None: any of the check's), or events of this type by it."""

    title: str
    kinds: tuple[tuple[str, str | None], ...] = ()
    event: str | None = None

    def takes(self, finding: dict[str, Any]) -> bool:
        check = finding["check"]
        return (check, finding.get("variant")) in self.kinds or (check, None) in self.kinds


@dataclass(frozen=True)
class Chain:
    id: str
    title: str
    steps: tuple[Step, ...]
    within: timedelta
    ratio: float  # the bonus likelihood ratio, once per chain
    # Ordered: each later step overlaps the time from the first step's
    # first event to `within` after its last (not either side of it).
    ordered: bool = False


PRIVILEGE = (
    ("sudo.rules", None),
    ("group.privileged", None),
    ("account.log_changes", "group_member_added"),
    ("account.log_changes", "group_members_set"),
)

CHAINS = (
    Chain(
        "new-account-escalated-used",
        "A new account or key, given privilege, then used to log in",
        (
            Step(
                "a new account or key",
                (
                    ("account.changes", "new"),
                    ("account.changes", "root_group"),
                    ("account.log_changes", "created"),
                    ("ssh.authorized_keys", "new_key"),
                ),
            ),
            Step("privilege for it", PRIVILEGE),
            Step("a login by it", event="ssh.login.accepted"),
        ),
        timedelta(days=7),
        5.0,
    ),
    Chain(
        "guessed-then-entrenched",
        "A guessed login, then a new key or privilege for that account",
        (
            Step("a login after repeated failures", (("ssh.guessed", None),)),
            Step("a new key or privilege", (("ssh.authorized_keys", "new_key"), *PRIVILEGE)),
        ),
        timedelta(hours=24),
        5.0,
    ),
    Chain(
        "web-shell-used",
        "A script new since the baseline answered requests, then the web account started a"
        " shell or tool",
        (
            Step("a new script answering requests", (("web.new_script_hit", None),)),
            Step("the web account starting a shell or tool", (("web.worker_child", None),)),
        ),
        timedelta(hours=1),
        5.0,
        ordered=True,
    ),
    # DESIGN.md §11.3's outbound transfer, which the weak-findings ceiling made matter more:
    # weak signs telling one story count as one (plans/first-check-scoring-plan-2026-12-20.md,
    # decisions 3 and 4, John 2026-12-20). Either order: archive first, or the tool already
    # running.
    Chain(
        "data-gathered-sent",
        "A large archive in a scratch place, and a transfer tool talking out, by one account",
        (
            Step("a large archive in a scratch place", (("net.transfer", "archive"),)),
            Step("a transfer tool talking to a public address", (("net.transfer", "tool"),)),
        ),
        timedelta(hours=24),
        5.0,
    ),
)


@dataclass
class Found:
    chain: Chain
    account: str
    findings: list[int] = field(default_factory=list)
    events: list[int] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "chain": self.chain.id,
            "title": self.chain.title,
            "account": self.account,
            "ratio": self.chain.ratio,
            "findings": self.findings,
            "events": self.events,
        }


def _accounts(finding: dict[str, Any]) -> set[str]:
    return {e.split(":", 1)[1] for e in finding.get("entities") or [] if e.startswith("account:")}


def _counted(finding: dict[str, Any]) -> bool:
    """What the score counts: compromise indicators, not suppressed, not
    informational (a maintenance window may have made them so). A step a window over
    planned work made informational still counts here, at its own band: the work's
    findings weigh nothing alone, but a chain through them is a chain (#283's review)."""
    if finding.get("category") != "compromise indicator" or finding.get("suppressed_by"):
        return False
    if (finding.get("maintenance") or {}).get("span"):
        return finding["maintenance"].get("band") not in (None, "info")
    return finding.get("band") != "info"


def find_chains(
    findings: list[dict[str, Any]],
    events: list[Event],
    previous_time: str | None = None,
    chains=CHAINS,
) -> list[dict[str, Any]]:
    """Each chain at most once (for the first account, by name, that
    completes it), from the findings the score counts. The tool's own
    account (the one its current session logged in as) never completes a
    chain with a login step: its earlier visits' logins are in the logs too.
    A chain of findings alone counts for it as for any account: the tool's
    own processes are left out of the findings already, and an account that
    can read everything is the one data is taken with
    (plans/first-check-scoring-plan-2026-12-20.md, John 2026-12-20)."""
    own = {e.fields.get("user") for e in events if e.own_session and e.type == "ssh.login.accepted"}
    live = [(i, f) for i, f in enumerate(findings) if _counted(f)]
    accounts = sorted(set().union(*(_accounts(f) for _, f in live))) if live else []
    # Each account's findings and events, in order, found once: looking through them
    # all for each account took time growing with accounts times findings and events,
    # and anyone who can make accounts or log lines adds to both (GHSA-385g-frwq-wq4j).
    by_account: dict[str, list[tuple[int, dict[str, Any]]]] = {a: [] for a in accounts}
    for i, f in live:
        for account in _accounts(f):
            if account in by_account:
                by_account[account].append((i, f))
    logins: dict[tuple[str, str], list[tuple[int, Event]]] = {}
    for i, e in enumerate(events):
        user = e.fields.get("user")
        if not e.own_session and isinstance(user, str) and user in by_account:
            logins.setdefault((e.type, user), []).append((i, e))
    found = []
    for chain in chains:
        logs_in = any(step.event is not None for step in chain.steps)
        for account in accounts:
            if logs_in and account in own:
                continue
            hit = _complete(chain, account, by_account[account], logins, time_of(previous_time))
            if hit is not None:
                found.append(hit.as_dict())
                break
    return found


# The most first-step findings tried as a chain's time anchor, for one account: each is tried
# in turn (an old archive mustn't hide a new one), the first in the list and then the newest,
# and the bound keeps that from growing with what anyone on the server can make
# (GHSA-385g-frwq-wq4j).
MAX_ANCHORS = 20
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _complete(chain, account, live, logins, previous: datetime | None) -> Found | None:
    """The chain for this account, from its counted findings (`live`, in order) and the
    events by type and account (`logins`), or None. Each finding of the first step that may
    set its time is tried in turn, up to MAX_ANCHORS of them."""
    for pick in range(MAX_ANCHORS):
        hit, anchors = _attempt(chain, account, live, logins, previous, pick)
        if hit is not None or pick + 1 >= anchors:
            return hit
    return None


def _attempt(chain, account, live, logins, previous, pick: int) -> tuple[Found | None, int]:
    """One try, taking the `pick`th finding of the first step that may set the chain's time
    (the first, before this, was tried first). Returns the chain or None, and how many findings
    that step had (0 when the chain failed before it)."""
    hit = Found(chain, account)
    anchor: datetime | None = None
    until: datetime | None = None  # ordered chains: the first step's last event
    used_events: set[int] = set()
    anchors = 0
    for step in chain.steps:
        if step.event is not None:
            # After the chain's first timed step; with none, after the
            # previous bundle (the state steps are new since then).
            after = anchor if anchor is not None else previous
            if after is None:
                return None, anchors
            login = None
            for i, e in logins.get((step.event, account), []):
                when = time_of(e.corrected)
                if when is not None and after <= when <= _moved(after, chain.within):
                    login = i
                    break
            if login is None:
                return None, anchors
            hit.events.append(login)
            continue
        matching = []
        for i, f in live:
            if not step.takes(f) or i in hit.findings:
                continue
            cites = {r["event"] for r in f.get("evidence") or [] if "event" in r}
            if cites & used_events:
                continue  # one log line is one step, not two
            when = time_of(f.get("first_seen"))
            last = time_of(f.get("last_seen")) or when
            if chain.ordered and anchor is not None:
                if (
                    when is not None
                    and last >= anchor
                    and when <= _moved(until or anchor, chain.within)
                ):
                    matching.append((i, when, cites))
            elif when is None:
                if f.get("new"):  # state, changed since the previous bundle
                    matching.append((i, None, cites))
            elif anchor is None or (
                when <= _moved(anchor, chain.within) and last >= _moved(anchor, -chain.within)
            ):  # its time, from first seen to last, comes within the chain's of the anchor
                matching.append((i, when, cites))
        if not matching:
            return None, anchors
        choice = 0
        if anchor is None:  # this step sets the time, or may: each of its findings in turn
            anchors = len(matching)
            if pick >= anchors:
                return None, anchors
            # The first in the list, then the rest newest first: which are tried, past the
            # bound, mustn't depend on where a finding sits in the list.
            rest = sorted(
                range(1, anchors),
                key=lambda k: (matching[k][1] is None, -(matching[k][1] or _EPOCH).timestamp()),
            )
            choice = ([0, *rest])[pick]
        index, when, cites = matching[choice]
        hit.findings.append(index)
        used_events |= cites
        if anchor is None and when is not None:
            anchor = when
            until = time_of(dict(live)[index].get("last_seen")) or when
    return hit, anchors


def chain_contribution(found: dict[str, Any]) -> float:
    return math.log(found["ratio"])
